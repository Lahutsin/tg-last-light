use crate::mtproto::{
    dc_from_init, is_http_transport, is_telegram_ip, known_dc_for_ip, patch_init_dc, DcRoute,
    MsgSplitter,
};
use crate::{
    config::{RouteAction, RouteProtocol, UpstreamSocks5Config},
    routing::{RoutingPolicy, RoutingTarget},
};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use native_tls::TlsConnector as NativeTlsConnector;
use rand::RngCore;
use sha1::{Digest, Sha1};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    future::{pending, Future},
    fmt, io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{lookup_host, TcpListener, TcpStream, UdpSocket},
    sync::mpsc,
    time::timeout,
};
use tokio_native_tls::{TlsConnector, TlsStream};
use tracing::{debug, error, info, warn};

const SOCKS_TIMEOUT: Duration = Duration::from_secs(10);
const INIT_TIMEOUT: Duration = Duration::from_secs(15);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const STATS_INTERVAL: Duration = Duration::from_secs(60);
const DC_FAIL_COOLDOWN: Duration = Duration::from_secs(60);
const READ_CHUNK_SIZE: usize = 65_536;
const UDP_BUFFER_SIZE: usize = 65_536;
const USER_AGENT: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

pub struct ProxyOptions {
    pub host: String,
    pub port: u16,
    pub dc_map: BTreeMap<u8, Ipv4Addr>,
    pub upstream_socks5: Option<UpstreamSocks5Config>,
    pub routing_policy: RoutingPolicy,
}

pub async fn run(options: ProxyOptions) -> io::Result<()> {
    run_until(options, async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await
}

pub async fn run_until<F>(options: ProxyOptions, shutdown: F) -> io::Result<()>
where
    F: Future<Output = ()> + Send,
{
    let listener = TcpListener::bind((options.host.as_str(), options.port)).await?;
    run_on_listener(listener, options, shutdown).await
}

pub async fn run_on_listener<F>(
    listener: TcpListener,
    options: ProxyOptions,
    shutdown: F,
) -> io::Result<()>
where
    F: Future<Output = ()> + Send,
{
    let tls_connector = NativeTlsConnector::builder()
        .build()
        .map(TlsConnector::from)
        .map_err(other_io_error)?;

    let listen_addr = listener.local_addr()?;
    let state = Arc::new(AppState {
        dc_map: options.dc_map,
        upstream_socks5: options.upstream_socks5,
        routing_policy: options.routing_policy,
        ws_blacklist: Mutex::new(HashSet::new()),
        dc_fail_until: Mutex::new(HashMap::new()),
        tls_connector,
        stats: Stats::default(),
    });

    info!("============================================================");
    info!("  tg2l");
    info!("  Listening on   {}", listen_addr);
    info!("  Target DC IPs:");
    for (dc, ip) in &state.dc_map {
        info!("    DC{}: {}", dc, ip);
    }
    if let Some(upstream) = &state.upstream_socks5 {
        info!("  Non-Telegram TCP: upstream SOCKS5 {}", upstream.endpoint());
        info!("  Generic UDP: upstream SOCKS5 {}", upstream.endpoint());
    } else {
        info!("  Non-Telegram TCP: direct passthrough");
        info!("  Generic UDP: direct relay");
    }
    info!("============================================================");
    info!("  Local SOCKS5 endpoint: {} (no user/pass)", listen_addr);
    info!("============================================================");

    let stats_state = Arc::clone(&state);
    tokio::spawn(async move {
        stats_logger(stats_state).await;
    });

    tokio::pin!(shutdown);

    loop {
        let shutdown_state = Arc::clone(&state);
        tokio::select! {
            _ = &mut shutdown => {
                info!("Shutting down. Final stats: {}", shutdown_state.stats.summary());
                break;
            }
            accepted = listener.accept() => {
                let (stream, peer) = match accepted {
                    Ok(values) => values,
                    Err(error) => {
                        error!("Accept failed: {}", error);
                        continue;
                    }
                };

                let connection_state = Arc::clone(&state);
                tokio::spawn(async move {
                    handle_client(stream, peer, connection_state).await;
                });
            }
        }
    }

    Ok(())
}

async fn stats_logger(state: Arc<AppState>) {
    loop {
        tokio::time::sleep(STATS_INTERVAL).await;
        let blacklist = state.blacklist_snapshot();
        let blacklist_text = if blacklist.is_empty() {
            "none".to_string()
        } else {
            blacklist.join(", ")
        };

        info!(
            "stats: {} | ws_bl: {}",
            state.stats.summary(),
            blacklist_text
        );
    }
}

async fn handle_client(client: TcpStream, peer: SocketAddr, state: Arc<AppState>) {
    state
        .stats
        .connections_total
        .fetch_add(1, Ordering::Relaxed);
    let label = peer.to_string();

    if let Err(error) = client.set_nodelay(true) {
        debug!("[{}] failed to enable TCP_NODELAY: {}", label, error);
    }

    match handle_client_inner(client, &label, state).await {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
            debug!("[{}] client disconnected", label);
        }
        Err(error) if error.kind() == io::ErrorKind::TimedOut => {
            warn!("[{}] timeout during SOCKS5 handshake", label);
        }
        Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {
            debug!("[{}] connection reset", label);
        }
        Err(error) => {
            error!("[{}] unexpected: {}", label, error);
        }
    }
}

async fn handle_client_inner(
    mut client: TcpStream,
    label: &str,
    state: Arc<AppState>,
) -> io::Result<()> {
    let mut hdr = [0_u8; 2];
    read_exact_timeout(&mut client, &mut hdr, SOCKS_TIMEOUT).await?;
    if hdr[0] != 5 {
        debug!("[{}] not SOCKS5 (ver={})", label, hdr[0]);
        return Ok(());
    }

    let mut methods = vec![0_u8; hdr[1] as usize];
    read_exact_timeout(&mut client, &mut methods, SOCKS_TIMEOUT).await?;
    client.write_all(b"\x05\x00").await?;

    let mut req = [0_u8; 4];
    read_exact_timeout(&mut client, &mut req, SOCKS_TIMEOUT).await?;
    let cmd = req[1];
    let atyp = req[3];

    let destination = match atyp {
        1 => {
            let mut raw = [0_u8; 4];
            read_exact_timeout(&mut client, &mut raw, SOCKS_TIMEOUT).await?;
            Destination::Ipv4(Ipv4Addr::from(raw))
        }
        3 => {
            let mut len = [0_u8; 1];
            read_exact_timeout(&mut client, &mut len, SOCKS_TIMEOUT).await?;
            let mut raw = vec![0_u8; len[0] as usize];
            read_exact_timeout(&mut client, &mut raw, SOCKS_TIMEOUT).await?;
            Destination::Domain(String::from_utf8_lossy(&raw).into_owned())
        }
        4 => {
            let mut raw = [0_u8; 16];
            read_exact_timeout(&mut client, &mut raw, SOCKS_TIMEOUT).await?;
            Destination::Ipv6(Ipv6Addr::from(raw))
        }
        _ => {
            client.write_all(&socks5_reply(0x08)).await?;
            return Ok(());
        }
    };

    let mut port_raw = [0_u8; 2];
    read_exact_timeout(&mut client, &mut port_raw, SOCKS_TIMEOUT).await?;
    let port = u16::from_be_bytes(port_raw);

    if cmd == 3 {
        return handle_udp_associate(client, destination, port, label, state).await;
    }

    if cmd != 1 {
        client.write_all(&socks5_reply(0x07)).await?;
        return Ok(());
    }

    if let Destination::Ipv6(ipv6) = &destination {
        error!(
            "[{}] IPv6 address detected: {}:{} — IPv6 is not supported",
            label, ipv6, port
        );
        client.write_all(&socks5_reply(0x05)).await?;
        return Ok(());
    }

    let telegram_ip = match destination {
        Destination::Ipv4(ip) if is_telegram_ip(&ip) => Some(ip),
        _ => None,
    };

    if telegram_ip.is_none() {
        let route_action = state.route_for_destination(&destination, RouteProtocol::Tcp);
        state
            .stats
            .connections_passthrough
            .fetch_add(1, Ordering::Relaxed);
        debug!(
            "[{}] passthrough -> {}:{} via {:?}",
            label,
            destination,
            port,
            route_action,
        );
        return passthrough(client, &destination, port, label, &state, route_action).await;
    }

    let dst_ip = telegram_ip.expect("telegram_ip checked above");

    client.write_all(&socks5_reply(0x00)).await?;

    let mut init = vec![0_u8; 64];
    read_exact_timeout(&mut client, &mut init, INIT_TIMEOUT).await?;

    if is_http_transport(&init) {
        state
            .stats
            .connections_http_rejected
            .fetch_add(1, Ordering::Relaxed);
        debug!(
            "[{}] HTTP transport to {}:{} (rejected)",
            label, dst_ip, port
        );
        return Ok(());
    }

    let mut route = dc_from_init(&init);
    let mut init_patched = false;

    if route.is_none() {
        if let Some(mapped_route) = known_dc_for_ip(&dst_ip) {
            if state.dc_map.contains_key(&mapped_route.dc) {
                init = patch_init_dc(&init, mapped_route.raw_dc());
                route = Some(mapped_route);
                init_patched = true;
            }
        }
    }

    let Some(route) = route.filter(|route| state.dc_map.contains_key(&route.dc)) else {
        warn!(
            "[{}] unknown DC for {}:{} -> TCP fallback",
            label, dst_ip, port
        );
        return tcp_fallback(client, dst_ip, port, &init, label, &state, None).await;
    };

    let dc_key = DcKey {
        dc: route.dc,
        is_media: route.is_media,
    };
    let dc_label = dc_tag(route.dc, route.is_media);

    if state.is_blacklisted(dc_key) {
        debug!(
            "[{}] {} WS blacklisted -> TCP {}:{}",
            label, dc_label, dst_ip, port
        );
        return tcp_fallback(client, dst_ip, port, &init, label, &state, Some(route)).await;
    }

    if let Some(remaining) = state.cooldown_remaining(dc_key) {
        debug!(
            "[{}] {} WS cooldown ({}s) -> TCP",
            label,
            dc_label,
            remaining.as_secs()
        );
        return tcp_fallback(client, dst_ip, port, &init, label, &state, Some(route)).await;
    }

    let target_ip = state.dc_map[&route.dc];
    let mut websocket = None;
    let mut saw_redirect = false;
    let mut all_redirects = true;

    for domain in ws_domains(route.dc, route.is_media) {
        info!(
            "[{}] {} ({}:{}) -> wss://{}/apiws via {}",
            label, dc_label, dst_ip, port, domain, target_ip
        );

        match RawWebSocket::connect(&state.tls_connector, target_ip, &domain).await {
            Ok(ws) => {
                websocket = Some(ws);
                all_redirects = false;
                break;
            }
            Err(WsConnectError::Handshake(error)) => {
                state.stats.ws_errors.fetch_add(1, Ordering::Relaxed);
                if error.is_redirect() {
                    saw_redirect = true;
                    warn!(
                        "[{}] {} got {} from {} -> {}",
                        label,
                        dc_label,
                        error.status_code,
                        domain,
                        error.location().unwrap_or("?")
                    );
                    continue;
                }

                all_redirects = false;
                warn!(
                    "[{}] {} WS handshake: {}",
                    label, dc_label, error.status_line
                );
            }
            Err(error) => {
                state.stats.ws_errors.fetch_add(1, Ordering::Relaxed);
                all_redirects = false;
                warn!("[{}] {} WS connect failed: {}", label, dc_label, error);
            }
        }
    }

    let Some(mut websocket) = websocket else {
        if saw_redirect && all_redirects {
            state.mark_blacklisted(dc_key);
            warn!(
                "[{}] {} blacklisted for WS (all redirects)",
                label, dc_label
            );
        } else {
            state.set_cooldown(dc_key, DC_FAIL_COOLDOWN);
            info!(
                "[{}] {} WS cooldown for {}s",
                label,
                dc_label,
                DC_FAIL_COOLDOWN.as_secs()
            );
        }

        info!(
            "[{}] {} -> TCP fallback to {}:{}",
            label, dc_label, dst_ip, port
        );
        return tcp_fallback(client, dst_ip, port, &init, label, &state, Some(route)).await;
    };

    state.clear_cooldown(dc_key);
    state.stats.connections_ws.fetch_add(1, Ordering::Relaxed);

    let splitter = if init_patched {
        MsgSplitter::new(&init)
    } else {
        None
    };

    websocket.send(&init).await?;
    bridge_ws(
        client, websocket, label, dst_ip, port, route, splitter, state,
    )
    .await
}

async fn passthrough(
    mut client: TcpStream,
    destination: &Destination,
    port: u16,
    label: &str,
    state: &AppState,
    route_action: RouteAction,
) -> io::Result<()> {
    let mut remote = match timeout(
        CONNECT_TIMEOUT,
        connect_destination(destination, port, state.upstream_for_route(route_action)),
    )
    .await
    {
        Ok(Ok(stream)) => stream,
        Ok(Err(error)) => {
            warn!(
                "[{}] passthrough failed to {}:{}: {}",
                label, destination, port, error
            );
            client.write_all(&socks5_reply(0x05)).await?;
            return Ok(());
        }
        Err(_) => {
            warn!(
                "[{}] passthrough connect timeout to {}:{}",
                label, destination, port
            );
            client.write_all(&socks5_reply(0x05)).await?;
            return Ok(());
        }
    };

    if matches!(route_action, RouteAction::Upstream) {
        state
            .stats
            .connections_upstream
            .fetch_add(1, Ordering::Relaxed);
    }

    client.write_all(&socks5_reply(0x00)).await?;
    let _ = tokio::io::copy_bidirectional(&mut client, &mut remote).await;
    Ok(())
}

async fn handle_udp_associate(
    mut client: TcpStream,
    requested_client: Destination,
    requested_port: u16,
    label: &str,
    state: Arc<AppState>,
) -> io::Result<()> {
    let tcp_peer = client.peer_addr()?;
    let udp_bind_addr = SocketAddr::new(client.local_addr()?.ip(), 0);
    let udp_socket = UdpSocket::bind(udp_bind_addr).await?;
    let udp_listen_addr = udp_socket.local_addr()?;

    client
        .write_all(&socks5_reply_addr(0x00, udp_listen_addr))
        .await?;

    state
        .stats
        .udp_associations
        .fetch_add(1, Ordering::Relaxed);

    info!(
        "[{}] UDP associate ready on {}",
        label,
        udp_listen_addr,
    );

    let mut client_guard = tokio::spawn(async move {
        let mut probe = [0_u8; 1];
        let _ = client.read(&mut probe).await;
    });
    let mut upstream_guard = None;
    let mut upstream_relay_addr = None;

    let expected_client_ip = client_udp_ip_hint(tcp_peer, &requested_client);
    let mut client_udp_addr = requested_client_udp_addr(&requested_client, requested_port);
    let mut buffer = vec![0_u8; UDP_BUFFER_SIZE];
    let started_at = Instant::now();
    let mut up_packets = 0_u64;
    let mut down_packets = 0_u64;
    let mut up_bytes = 0_u64;
    let mut down_bytes = 0_u64;

    loop {
        tokio::select! {
            _ = &mut client_guard => {
                debug!("[{}] UDP associate control connection closed", label);
                break;
            }
            _ = async {
                if let Some(handle) = upstream_guard.as_mut() {
                    let _ = handle.await;
                } else {
                    pending::<()>().await;
                }
            } => {
                warn!("[{}] upstream UDP control connection closed", label);
                break;
            }
            received = udp_socket.recv_from(&mut buffer) => {
                let (bytes_read, source_addr) = received?;
                let packet = &buffer[..bytes_read];

                if is_udp_client_source(source_addr, client_udp_addr, expected_client_ip) {
                    if client_udp_addr.is_none() {
                        client_udp_addr = Some(source_addr);
                    }

                    let (destination, port, payload) = match parse_socks5_udp_packet(packet) {
                        Ok(values) => values,
                        Err(error) => {
                            debug!("[{}] invalid UDP packet from client {}: {}", label, source_addr, error);
                            continue;
                        }
                    };

                    let route_action = state.route_for_destination(&destination, RouteProtocol::Udp);

                    if matches!(route_action, RouteAction::Upstream) {
                        ensure_upstream_udp_association(
                            label,
                            &state,
                            &mut upstream_relay_addr,
                            &mut upstream_guard,
                        )
                        .await?;

                        let relay_addr = upstream_relay_addr.expect("upstream relay must be initialized");
                        let request = build_socks5_udp_packet(&destination, port, payload)?;
                        udp_socket.send_to(&request, relay_addr).await?;
                    } else {
                        send_udp_payload(&udp_socket, &destination, port, payload).await?;
                    }

                    up_packets += 1;
                    up_bytes += payload.len() as u64;
                    state
                        .stats
                        .bytes_up
                        .fetch_add(payload.len() as u64, Ordering::Relaxed);
                    continue;
                }

                let Some(client_addr) = client_udp_addr else {
                    debug!("[{}] dropping UDP packet before client source is known", label);
                    continue;
                };

                let response = if upstream_relay_addr.is_some_and(|relay_addr| source_addr == relay_addr) {
                    let (destination, port, payload) = match parse_socks5_udp_packet(packet) {
                        Ok(values) => values,
                        Err(error) => {
                            debug!("[{}] invalid UDP packet from upstream {}: {}", label, source_addr, error);
                            continue;
                        }
                    };

                    down_packets += 1;
                    down_bytes += payload.len() as u64;
                    state
                        .stats
                        .bytes_down
                        .fetch_add(payload.len() as u64, Ordering::Relaxed);

                    build_socks5_udp_packet(&destination, port, payload)?
                } else {
                    let payload = packet;
                    down_packets += 1;
                    down_bytes += payload.len() as u64;
                    state
                        .stats
                        .bytes_down
                        .fetch_add(payload.len() as u64, Ordering::Relaxed);

                    build_socks5_udp_packet(
                        &destination_from_socket_addr(source_addr),
                        source_addr.port(),
                        payload,
                    )?
                };

                udp_socket.send_to(&response, client_addr).await?;
            }
        }
    }

    if !client_guard.is_finished() {
        client_guard.abort();
    }
    if let Some(handle) = upstream_guard.as_mut() {
        if !handle.is_finished() {
            handle.abort();
        }
    }

    info!(
        "[{}] UDP associate closed: ^{} ({} pkts) v{} ({} pkts) in {:.1}s",
        label,
        human_bytes(up_bytes),
        up_packets,
        human_bytes(down_bytes),
        down_packets,
        started_at.elapsed().as_secs_f32()
    );

    Ok(())
}

async fn tcp_fallback(
    mut client: TcpStream,
    dst: Ipv4Addr,
    port: u16,
    init: &[u8],
    label: &str,
    state: &AppState,
    route: Option<DcRoute>,
) -> io::Result<()> {
    let destination = Destination::Ipv4(dst);
    let route_action = state.route_for_destination(&destination, RouteProtocol::Tcp);
    let mut remote = match timeout(
        CONNECT_TIMEOUT,
        connect_destination(&destination, port, state.upstream_for_route(route_action)),
    )
    .await
    {
        Ok(Ok(stream)) => stream,
        Ok(Err(error)) => {
            warn!(
                "[{}] TCP fallback connect to {}:{} failed: {}",
                label, dst, port, error
            );
            return Ok(());
        }
        Err(_) => {
            warn!(
                "[{}] TCP fallback connect timeout to {}:{}",
                label, dst, port
            );
            return Ok(());
        }
    };

    state
        .stats
        .connections_tcp_fallback
        .fetch_add(1, Ordering::Relaxed);
    if matches!(route_action, RouteAction::Upstream) {
        state
            .stats
            .connections_upstream
            .fetch_add(1, Ordering::Relaxed);
    }
    remote.write_all(init).await?;
    let _ = tokio::io::copy_bidirectional(&mut client, &mut remote).await;

    if let Some(route) = route {
        info!(
            "[{}] {} TCP fallback closed",
            label,
            dc_tag(route.dc, route.is_media)
        );
    }

    Ok(())
}

async fn bridge_ws(
    client: TcpStream,
    mut websocket: RawWebSocket,
    label: &str,
    dst: Ipv4Addr,
    port: u16,
    route: DcRoute,
    splitter: Option<MsgSplitter>,
    state: Arc<AppState>,
) -> io::Result<()> {
    let dc_label = dc_tag(route.dc, route.is_media);
    let started_at = Instant::now();
    let (client_reader, mut client_writer) = client.into_split();
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(64);

    let read_task = tokio::spawn(read_client_to_channel(client_reader, tx, splitter));

    let mut up_bytes = 0_u64;
    let mut down_bytes = 0_u64;
    let mut up_packets = 0_u64;
    let mut down_packets = 0_u64;

    loop {
        tokio::select! {
            outbound = rx.recv() => {
                let Some(frame) = outbound else {
                    break;
                };

                websocket.send(&frame).await?;
                up_bytes += frame.len() as u64;
                up_packets += 1;
                state.stats.bytes_up.fetch_add(frame.len() as u64, Ordering::Relaxed);
            }
            inbound = websocket.recv() => {
                match inbound? {
                    Some(frame) => {
                        client_writer.write_all(&frame).await?;
                        down_bytes += frame.len() as u64;
                        down_packets += 1;
                        state.stats.bytes_down.fetch_add(frame.len() as u64, Ordering::Relaxed);
                    }
                    None => break,
                }
            }
        }
    }

    if !read_task.is_finished() {
        read_task.abort();
    }

    match read_task.await {
        Ok(Ok(())) => {}
        Ok(Err(error)) if error.kind() != io::ErrorKind::UnexpectedEof => {
            debug!("[{}] tcp->ws reader ended: {}", label, error);
        }
        Ok(Err(_)) => {}
        Err(error) if !error.is_cancelled() => {
            debug!("[{}] tcp->ws task join error: {}", label, error);
        }
        Err(_) => {}
    }

    let _ = websocket.close().await;
    let _ = client_writer.shutdown().await;

    info!(
        "[{}] {} ({}:{}) WS session closed: ^{} ({} pkts) v{} ({} pkts) in {:.1}s",
        label,
        dc_label,
        dst,
        port,
        human_bytes(up_bytes),
        up_packets,
        human_bytes(down_bytes),
        down_packets,
        started_at.elapsed().as_secs_f32()
    );

    Ok(())
}

async fn read_client_to_channel(
    mut reader: tokio::net::tcp::OwnedReadHalf,
    sender: mpsc::Sender<Vec<u8>>,
    mut splitter: Option<MsgSplitter>,
) -> io::Result<()> {
    let mut buffer = vec![0_u8; READ_CHUNK_SIZE];
    let sender = sender;

    loop {
        let bytes_read = reader.read(&mut buffer).await?;
        if bytes_read == 0 {
            return Ok(());
        }

        let chunk = &buffer[..bytes_read];
        if let Some(splitter) = splitter.as_mut() {
            for part in splitter.split(chunk) {
                if sender.send(part).await.is_err() {
                    return Ok(());
                }
            }
        } else if sender.send(chunk.to_vec()).await.is_err() {
            return Ok(());
        }
    }
}

async fn connect_destination(
    destination: &Destination,
    port: u16,
    upstream: Option<&UpstreamSocks5Config>,
) -> io::Result<TcpStream> {
    if let Some(upstream) = upstream {
        return connect_via_upstream_socks5(destination, port, upstream).await;
    }

    match destination {
        Destination::Ipv4(ip) => TcpStream::connect((*ip, port)).await,
        Destination::Domain(host) => TcpStream::connect((host.as_str(), port)).await,
        Destination::Ipv6(ip) => TcpStream::connect((*ip, port)).await,
    }
}

async fn connect_via_upstream_socks5(
    destination: &Destination,
    port: u16,
    upstream: &UpstreamSocks5Config,
) -> io::Result<TcpStream> {
    let mut stream = connect_to_upstream_socks5(upstream).await?;
    let request = upstream_socks5_request(0x01, destination, port)?;
    stream.write_all(&request).await?;

    let mut header = [0_u8; 4];
    read_exact_timeout(&mut stream, &mut header, SOCKS_TIMEOUT).await?;
    if header[0] != 0x05 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "upstream SOCKS5 connect reply returned invalid version",
        ));
    }
    if header[1] != 0x00 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!(
                "upstream SOCKS5 connect to {}:{} failed with status 0x{:02x}",
                destination, port, header[1]
            ),
        ));
    }

    consume_upstream_socks5_bound_address(&mut stream, header[3]).await?;
    Ok(stream)
}

async fn connect_to_upstream_socks5(upstream: &UpstreamSocks5Config) -> io::Result<TcpStream> {
    let mut stream = TcpStream::connect((upstream.host.as_str(), upstream.port)).await?;
    if let Err(error) = stream.set_nodelay(true) {
        debug!(
            "failed to enable TCP_NODELAY for upstream {}: {}",
            upstream.endpoint(),
            error
        );
    }

    let use_password_auth = upstream.username.is_some() || upstream.password.is_some();
    let mut greeting = Vec::with_capacity(4);
    greeting.push(0x05);
    if use_password_auth {
        greeting.push(2);
        greeting.extend_from_slice(&[0x00, 0x02]);
    } else {
        greeting.push(1);
        greeting.push(0x00);
    }
    stream.write_all(&greeting).await?;

    let mut method_reply = [0_u8; 2];
    read_exact_timeout(&mut stream, &mut method_reply, SOCKS_TIMEOUT).await?;
    if method_reply[0] != 0x05 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "upstream SOCKS5 server returned invalid version",
        ));
    }

    match method_reply[1] {
        0x00 => {}
        0x02 => upstream_socks5_auth(&mut stream, upstream).await?,
        0xFF => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "upstream SOCKS5 server rejected all auth methods",
            ));
        }
        method => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("upstream SOCKS5 server selected unsupported auth method 0x{method:02x}"),
            ));
        }
    }

    Ok(stream)
}

async fn establish_upstream_udp_association(
    upstream: &UpstreamSocks5Config,
) -> io::Result<(TcpStream, SocketAddr)> {
    let mut stream = connect_to_upstream_socks5(upstream).await?;
    let peer_addr = stream.peer_addr()?;
    let request = upstream_socks5_request(0x03, &Destination::Ipv4(Ipv4Addr::UNSPECIFIED), 0)?;
    stream.write_all(&request).await?;

    let mut header = [0_u8; 4];
    read_exact_timeout(&mut stream, &mut header, SOCKS_TIMEOUT).await?;
    if header[0] != 0x05 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "upstream SOCKS5 UDP reply returned invalid version",
        ));
    }
    if header[1] != 0x00 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!(
                "upstream SOCKS5 UDP associate failed with status 0x{:02x}",
                header[1]
            ),
        ));
    }

    let (relay_destination, relay_port) = read_socks5_destination(&mut stream, header[3]).await?;
    let relay_addr = resolve_udp_relay_addr(peer_addr, &relay_destination, relay_port).await?;
    Ok((stream, relay_addr))
}

async fn upstream_socks5_auth(
    stream: &mut TcpStream,
    upstream: &UpstreamSocks5Config,
) -> io::Result<()> {
    let username = upstream.username.as_deref().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "upstream SOCKS5 password auth requires username",
        )
    })?;
    let password = upstream.password.as_deref().unwrap_or("");

    let username_len = u8::try_from(username.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "upstream SOCKS5 username must be at most 255 bytes",
        )
    })?;
    let password_len = u8::try_from(password.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "upstream SOCKS5 password must be at most 255 bytes",
        )
    })?;

    let mut request = Vec::with_capacity(3 + username.len() + password.len());
    request.push(0x01);
    request.push(username_len);
    request.extend_from_slice(username.as_bytes());
    request.push(password_len);
    request.extend_from_slice(password.as_bytes());
    stream.write_all(&request).await?;

    let mut reply = [0_u8; 2];
    read_exact_timeout(stream, &mut reply, SOCKS_TIMEOUT).await?;
    if reply[1] != 0x00 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "upstream SOCKS5 username/password auth failed",
        ));
    }

    Ok(())
}

fn upstream_socks5_request(cmd: u8, destination: &Destination, port: u16) -> io::Result<Vec<u8>> {
    let mut request = Vec::with_capacity(22);
    request.extend_from_slice(&[0x05, cmd, 0x00]);

    match destination {
        Destination::Ipv4(ip) => {
            request.push(0x01);
            request.extend_from_slice(&ip.octets());
        }
        Destination::Domain(host) => {
            let host_len = u8::try_from(host.len()).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "destination domain must be at most 255 bytes for SOCKS5",
                )
            })?;
            request.push(0x03);
            request.push(host_len);
            request.extend_from_slice(host.as_bytes());
        }
        Destination::Ipv6(ip) => {
            request.push(0x04);
            request.extend_from_slice(&ip.octets());
        }
    }

    request.extend_from_slice(&port.to_be_bytes());
    Ok(request)
}

async fn consume_upstream_socks5_bound_address(
    stream: &mut TcpStream,
    atyp: u8,
) -> io::Result<()> {
    let _ = read_socks5_destination(stream, atyp).await?;

    Ok(())
}

async fn read_socks5_destination(
    stream: &mut TcpStream,
    atyp: u8,
) -> io::Result<(Destination, u16)> {
    let destination = match atyp {
        0x01 => {
            let mut raw = [0_u8; 4];
            read_exact_timeout(stream, &mut raw, SOCKS_TIMEOUT).await?;
            Destination::Ipv4(Ipv4Addr::from(raw))
        }
        0x03 => {
            let mut len = [0_u8; 1];
            read_exact_timeout(stream, &mut len, SOCKS_TIMEOUT).await?;
            let mut raw = vec![0_u8; len[0] as usize];
            read_exact_timeout(stream, &mut raw, SOCKS_TIMEOUT).await?;
            Destination::Domain(String::from_utf8_lossy(&raw).into_owned())
        }
        0x04 => {
            let mut raw = [0_u8; 16];
            read_exact_timeout(stream, &mut raw, SOCKS_TIMEOUT).await?;
            Destination::Ipv6(Ipv6Addr::from(raw))
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("upstream SOCKS5 returned unsupported address type 0x{atyp:02x}"),
            ));
        }
    };

    let mut port_raw = [0_u8; 2];
    read_exact_timeout(stream, &mut port_raw, SOCKS_TIMEOUT).await?;
    Ok((destination, u16::from_be_bytes(port_raw)))
}

async fn resolve_udp_relay_addr(
    peer_addr: SocketAddr,
    destination: &Destination,
    port: u16,
) -> io::Result<SocketAddr> {
    match destination {
        Destination::Ipv4(ip) if ip.is_unspecified() => Ok(SocketAddr::new(peer_addr.ip(), port)),
        Destination::Ipv6(ip) if ip.is_unspecified() => Ok(SocketAddr::new(peer_addr.ip(), port)),
        _ => resolve_destination(destination, port).await,
    }
}

async fn resolve_destination(destination: &Destination, port: u16) -> io::Result<SocketAddr> {
    match destination {
        Destination::Ipv4(ip) => Ok(SocketAddr::new(IpAddr::V4(*ip), port)),
        Destination::Ipv6(ip) => Ok(SocketAddr::new(IpAddr::V6(*ip), port)),
        Destination::Domain(host) => {
            let mut addresses = lookup_host((host.as_str(), port)).await?;
            addresses.next().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    format!("failed to resolve destination {host}:{port}"),
                )
            })
        }
    }
}

async fn send_udp_payload(
    socket: &UdpSocket,
    destination: &Destination,
    port: u16,
    payload: &[u8],
) -> io::Result<()> {
    match destination {
        Destination::Ipv4(ip) => {
            socket.send_to(payload, (*ip, port)).await?;
        }
        Destination::Domain(host) => {
            socket.send_to(payload, (host.as_str(), port)).await?;
        }
        Destination::Ipv6(ip) => {
            socket.send_to(payload, (*ip, port)).await?;
        }
    }

    Ok(())
}

async fn ensure_upstream_udp_association(
    label: &str,
    state: &AppState,
    upstream_relay_addr: &mut Option<SocketAddr>,
    upstream_guard: &mut Option<tokio::task::JoinHandle<()>>,
) -> io::Result<()> {
    if upstream_relay_addr.is_some() {
        return Ok(());
    }

    let upstream = state.upstream_socks5.as_ref().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotConnected,
            "routing requested upstream UDP but upstream_socks5 is not configured",
        )
    })?;

    let (mut control, relay_addr) = match timeout(CONNECT_TIMEOUT, establish_upstream_udp_association(upstream)).await {
        Ok(Ok(values)) => values,
        Ok(Err(error)) => {
            warn!(
                "[{}] UDP associate upstream setup failed via {}: {}",
                label,
                upstream.endpoint(),
                error
            );
            return Err(error);
        }
        Err(_) => {
            let error = io::Error::new(io::ErrorKind::TimedOut, "upstream UDP associate timed out");
            warn!(
                "[{}] UDP associate upstream setup timed out via {}",
                label,
                upstream.endpoint()
            );
            return Err(error);
        }
    };

    state
        .stats
        .connections_upstream
        .fetch_add(1, Ordering::Relaxed);

    *upstream_relay_addr = Some(relay_addr);
    *upstream_guard = Some(tokio::spawn(async move {
        let mut probe = [0_u8; 1];
        let _ = control.read(&mut probe).await;
    }));

    info!("[{}] UDP upstream relay active on {}", label, relay_addr);
    Ok(())
}

async fn read_exact_timeout(
    stream: &mut TcpStream,
    buffer: &mut [u8],
    duration: Duration,
) -> io::Result<()> {
    timeout(duration, stream.read_exact(buffer))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "operation timed out"))??;
    Ok(())
}

fn socks5_reply(status: u8) -> [u8; 10] {
    [0x05, status, 0x00, 0x01, 0, 0, 0, 0, 0, 0]
}

fn socks5_reply_addr(status: u8, address: SocketAddr) -> Vec<u8> {
    let mut reply = Vec::with_capacity(22);
    reply.extend_from_slice(&[0x05, status, 0x00]);

    match address {
        SocketAddr::V4(address) => {
            reply.push(0x01);
            reply.extend_from_slice(&address.ip().octets());
            reply.extend_from_slice(&address.port().to_be_bytes());
        }
        SocketAddr::V6(address) => {
            reply.push(0x04);
            reply.extend_from_slice(&address.ip().octets());
            reply.extend_from_slice(&address.port().to_be_bytes());
        }
    }

    reply
}

fn parse_socks5_udp_packet(packet: &[u8]) -> io::Result<(Destination, u16, &[u8])> {
    if packet.len() < 4 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "UDP packet too short for SOCKS5 header",
        ));
    }
    if packet[0] != 0 || packet[1] != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid SOCKS5 UDP reserved bytes",
        ));
    }
    if packet[2] != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SOCKS5 UDP fragmentation is not supported",
        ));
    }

    let mut offset = 4_usize;
    let destination = match packet[3] {
        0x01 => {
            if packet.len() < offset + 4 + 2 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "SOCKS5 UDP packet truncated for IPv4 address",
                ));
            }
            let ip = Ipv4Addr::from([packet[offset], packet[offset + 1], packet[offset + 2], packet[offset + 3]]);
            offset += 4;
            Destination::Ipv4(ip)
        }
        0x03 => {
            if packet.len() < offset + 1 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "SOCKS5 UDP packet truncated for domain length",
                ));
            }
            let len = packet[offset] as usize;
            offset += 1;
            if packet.len() < offset + len + 2 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "SOCKS5 UDP packet truncated for domain name",
                ));
            }
            let host = String::from_utf8_lossy(&packet[offset..offset + len]).into_owned();
            offset += len;
            Destination::Domain(host)
        }
        0x04 => {
            if packet.len() < offset + 16 + 2 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "SOCKS5 UDP packet truncated for IPv6 address",
                ));
            }
            let mut raw = [0_u8; 16];
            raw.copy_from_slice(&packet[offset..offset + 16]);
            offset += 16;
            Destination::Ipv6(Ipv6Addr::from(raw))
        }
        atyp => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported SOCKS5 UDP address type 0x{atyp:02x}"),
            ));
        }
    };

    let port = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
    offset += 2;

    Ok((destination, port, &packet[offset..]))
}

fn build_socks5_udp_packet(destination: &Destination, port: u16, payload: &[u8]) -> io::Result<Vec<u8>> {
    let mut packet = Vec::with_capacity(payload.len() + 22);
    packet.extend_from_slice(&[0x00, 0x00, 0x00]);

    match destination {
        Destination::Ipv4(ip) => {
            packet.push(0x01);
            packet.extend_from_slice(&ip.octets());
        }
        Destination::Domain(host) => {
            let host_len = u8::try_from(host.len()).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "UDP destination domain must be at most 255 bytes",
                )
            })?;
            packet.push(0x03);
            packet.push(host_len);
            packet.extend_from_slice(host.as_bytes());
        }
        Destination::Ipv6(ip) => {
            packet.push(0x04);
            packet.extend_from_slice(&ip.octets());
        }
    }

    packet.extend_from_slice(&port.to_be_bytes());
    packet.extend_from_slice(payload);
    Ok(packet)
}

fn destination_from_socket_addr(address: SocketAddr) -> Destination {
    match address {
        SocketAddr::V4(address) => Destination::Ipv4(*address.ip()),
        SocketAddr::V6(address) => Destination::Ipv6(*address.ip()),
    }
}

fn requested_client_udp_addr(destination: &Destination, port: u16) -> Option<SocketAddr> {
    if port == 0 {
        return None;
    }

    match destination {
        Destination::Ipv4(ip) if !ip.is_unspecified() => Some(SocketAddr::new(IpAddr::V4(*ip), port)),
        Destination::Ipv6(ip) if !ip.is_unspecified() => Some(SocketAddr::new(IpAddr::V6(*ip), port)),
        _ => None,
    }
}

fn client_udp_ip_hint(tcp_peer: SocketAddr, destination: &Destination) -> IpAddr {
    match destination {
        Destination::Ipv4(ip) if !ip.is_unspecified() => IpAddr::V4(*ip),
        Destination::Ipv6(ip) if !ip.is_unspecified() => IpAddr::V6(*ip),
        _ => tcp_peer.ip(),
    }
}

fn is_udp_client_source(
    source_addr: SocketAddr,
    client_udp_addr: Option<SocketAddr>,
    expected_client_ip: IpAddr,
) -> bool {
    if let Some(client_udp_addr) = client_udp_addr {
        source_addr == client_udp_addr
    } else {
        source_addr.ip() == expected_client_ip
    }
}

fn ws_domains(dc: u8, is_media: bool) -> [String; 2] {
    if is_media {
        [
            format!("kws{}-1.web.telegram.org", dc),
            format!("kws{}.web.telegram.org", dc),
        ]
    } else {
        [
            format!("kws{}.web.telegram.org", dc),
            format!("kws{}-1.web.telegram.org", dc),
        ]
    }
}

fn dc_tag(dc: u8, is_media: bool) -> String {
    if is_media {
        format!("DC{}m", dc)
    } else {
        format!("DC{}", dc)
    }
}

fn human_bytes(mut value: u64) -> String {
    let mut size = value as f64;
    for unit in ["B", "KB", "MB", "GB"] {
        if value < 1024 {
            return format!("{size:.1}{unit}");
        }
        size /= 1024.0;
        value /= 1024;
    }
    format!("{size:.1}TB")
}

fn other_io_error(error: impl std::error::Error + Send + Sync + 'static) -> io::Error {
    io::Error::new(io::ErrorKind::Other, error)
}

#[derive(Debug, Clone, Copy, Eq, Hash, PartialEq)]
struct DcKey {
    dc: u8,
    is_media: bool,
}

struct AppState {
    dc_map: BTreeMap<u8, Ipv4Addr>,
    upstream_socks5: Option<UpstreamSocks5Config>,
    routing_policy: RoutingPolicy,
    ws_blacklist: Mutex<HashSet<DcKey>>,
    dc_fail_until: Mutex<HashMap<DcKey, Instant>>,
    tls_connector: TlsConnector,
    stats: Stats,
}

impl AppState {
    fn route_for_destination(&self, destination: &Destination, protocol: RouteProtocol) -> RouteAction {
        self.routing_policy
            .decide(routing_target(destination), protocol)
    }

    fn upstream_for_route(&self, route_action: RouteAction) -> Option<&UpstreamSocks5Config> {
        if matches!(route_action, RouteAction::Upstream) {
            self.upstream_socks5.as_ref()
        } else {
            None
        }
    }

    fn is_blacklisted(&self, key: DcKey) -> bool {
        self.ws_blacklist
            .lock()
            .expect("ws_blacklist mutex poisoned")
            .contains(&key)
    }

    fn mark_blacklisted(&self, key: DcKey) {
        self.ws_blacklist
            .lock()
            .expect("ws_blacklist mutex poisoned")
            .insert(key);
    }

    fn set_cooldown(&self, key: DcKey, duration: Duration) {
        self.dc_fail_until
            .lock()
            .expect("dc_fail_until mutex poisoned")
            .insert(key, Instant::now() + duration);
    }

    fn clear_cooldown(&self, key: DcKey) {
        self.dc_fail_until
            .lock()
            .expect("dc_fail_until mutex poisoned")
            .remove(&key);
    }

    fn cooldown_remaining(&self, key: DcKey) -> Option<Duration> {
        let mut guard = self
            .dc_fail_until
            .lock()
            .expect("dc_fail_until mutex poisoned");
        let until = guard.get(&key).copied()?;
        if Instant::now() >= until {
            guard.remove(&key);
            return None;
        }

        Some(until.saturating_duration_since(Instant::now()))
    }

    fn blacklist_snapshot(&self) -> Vec<String> {
        let mut items = self
            .ws_blacklist
            .lock()
            .expect("ws_blacklist mutex poisoned")
            .iter()
            .map(|entry| dc_tag(entry.dc, entry.is_media))
            .collect::<Vec<_>>();
        items.sort();
        items
    }
}

#[derive(Default)]
struct Stats {
    connections_total: AtomicU64,
    connections_ws: AtomicU64,
    connections_tcp_fallback: AtomicU64,
    connections_http_rejected: AtomicU64,
    connections_passthrough: AtomicU64,
    udp_associations: AtomicU64,
    connections_upstream: AtomicU64,
    ws_errors: AtomicU64,
    bytes_up: AtomicU64,
    bytes_down: AtomicU64,
}

impl Stats {
    fn summary(&self) -> String {
        format!(
            "total={} ws={} tcp_fb={} udp_assoc={} http_skip={} pass={} upstream={} err={} up={} down={}",
            self.connections_total.load(Ordering::Relaxed),
            self.connections_ws.load(Ordering::Relaxed),
            self.connections_tcp_fallback.load(Ordering::Relaxed),
            self.udp_associations.load(Ordering::Relaxed),
            self.connections_http_rejected.load(Ordering::Relaxed),
            self.connections_passthrough.load(Ordering::Relaxed),
            self.connections_upstream.load(Ordering::Relaxed),
            self.ws_errors.load(Ordering::Relaxed),
            human_bytes(self.bytes_up.load(Ordering::Relaxed)),
            human_bytes(self.bytes_down.load(Ordering::Relaxed)),
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Destination {
    Ipv4(Ipv4Addr),
    Domain(String),
    Ipv6(Ipv6Addr),
}

impl fmt::Display for Destination {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ipv4(ip) => write!(formatter, "{}", ip),
            Self::Domain(host) => write!(formatter, "{}", host),
            Self::Ipv6(ip) => write!(formatter, "{}", ip),
        }
    }
}

fn routing_target(destination: &Destination) -> RoutingTarget<'_> {
    match destination {
        Destination::Ipv4(ip) => RoutingTarget::Ip(IpAddr::V4(*ip)),
        Destination::Domain(host) => RoutingTarget::Domain(host.as_str()),
        Destination::Ipv6(ip) => RoutingTarget::Ip(IpAddr::V6(*ip)),
    }
}

struct RawWebSocket {
    stream: TlsStream<TcpStream>,
    closed: bool,
}

struct WebSocketFrame {
    fin: bool,
    opcode: u8,
    payload: Vec<u8>,
}

impl RawWebSocket {
    async fn connect(
        connector: &TlsConnector,
        ip: Ipv4Addr,
        domain: &str,
    ) -> Result<Self, WsConnectError> {
        let tcp_stream = timeout(CONNECT_TIMEOUT, TcpStream::connect((ip, 443)))
            .await
            .map_err(|_| WsConnectError::Timeout)??;
        let _ = tcp_stream.set_nodelay(true);

        let tls_stream = timeout(CONNECT_TIMEOUT, connector.connect(domain, tcp_stream))
            .await
            .map_err(|_| WsConnectError::Timeout)??;

        let mut stream = BufReader::new(tls_stream);
        let mut ws_key = [0_u8; 16];
        rand::thread_rng().fill_bytes(&mut ws_key);
        let ws_key = BASE64.encode(ws_key);
        let expected_accept = websocket_accept(&ws_key);

        let request = format!(
            "GET /apiws HTTP/1.1\r\nHost: {domain}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: binary\r\nOrigin: https://web.telegram.org\r\nUser-Agent: {USER_AGENT}\r\n\r\n"
        );

        timeout(
            CONNECT_TIMEOUT,
            stream.get_mut().write_all(request.as_bytes()),
        )
        .await
        .map_err(|_| WsConnectError::Timeout)??;

        let mut response_lines = Vec::new();
        loop {
            let mut line = Vec::new();
            let bytes_read = timeout(CONNECT_TIMEOUT, stream.read_until(b'\n', &mut line))
                .await
                .map_err(|_| WsConnectError::Timeout)??;

            if bytes_read == 0 {
                break;
            }
            if line == b"\r\n" || line == b"\n" {
                break;
            }

            response_lines.push(String::from_utf8_lossy(&line).trim().to_string());
        }

        if response_lines.is_empty() {
            return Err(WsConnectError::Handshake(WsHandshakeError::empty()));
        }

        let first_line = &response_lines[0];
        let mut parts = first_line.splitn(3, ' ');
        let _http_version = parts.next();
        let status_code = parts
            .next()
            .and_then(|value| value.parse::<u16>().ok())
            .unwrap_or(0);

        let mut headers = HashMap::new();
        for line in response_lines.iter().skip(1) {
            if let Some((key, value)) = line.split_once(':') {
                headers.insert(key.trim().to_ascii_lowercase(), value.trim().to_string());
            }
        }

        let handshake = WsHandshakeError {
            status_code,
            status_line: first_line.to_string(),
            headers,
            detail: None,
        };

        if status_code != 101 {
            return Err(WsConnectError::Handshake(handshake));
        }

        handshake
            .validate_success(&expected_accept, Some("binary"))
            .map_err(WsConnectError::Handshake)?;

        Ok(Self {
            stream: stream.into_inner(),
            closed: false,
        })
    }

    async fn send(&mut self, data: &[u8]) -> io::Result<()> {
        if self.closed {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "websocket already closed",
            ));
        }

        let frame = build_frame(0x2, data, true);
        self.stream.write_all(&frame).await
    }

    async fn recv(&mut self) -> io::Result<Option<Vec<u8>>> {
        let mut fragmented = Vec::new();
        let mut expecting_continuation = false;

        while !self.closed {
            let frame = self.read_frame().await?;

            if matches!(frame.opcode, 0x8 | 0x9 | 0xA) && !frame.fin {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "fragmented control frame is not allowed",
                ));
            }

            match frame.opcode {
                0x8 => {
                    self.closed = true;
                    let response = if frame.payload.len() >= 2 {
                        &frame.payload[..2]
                    } else {
                        &[]
                    };
                    let _ = self.send_control(0x8, response).await;
                    return Ok(None);
                }
                0x9 => {
                    let _ = self.send_control(0xA, &frame.payload).await;
                }
                0xA => {}
                0x1 | 0x2 => {
                    if expecting_continuation {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "received a new data frame before completing a fragmented message",
                        ));
                    }

                    if frame.fin {
                        return Ok(Some(frame.payload));
                    }

                    fragmented = frame.payload;
                    expecting_continuation = true;
                }
                0x0 => {
                    if !expecting_continuation {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "unexpected continuation frame",
                        ));
                    }

                    fragmented.extend_from_slice(&frame.payload);
                    if frame.fin {
                        return Ok(Some(std::mem::take(&mut fragmented)));
                    }
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unsupported websocket opcode {}", frame.opcode),
                    ));
                }
            }
        }

        Ok(None)
    }

    async fn close(&mut self) -> io::Result<()> {
        if self.closed {
            return Ok(());
        }

        self.closed = true;
        let frame = build_frame(0x8, &[], true);
        let _ = self.stream.write_all(&frame).await;
        self.stream.shutdown().await
    }

    async fn send_control(&mut self, opcode: u8, data: &[u8]) -> io::Result<()> {
        let frame = build_frame(opcode, data, true);
        self.stream.write_all(&frame).await
    }

    async fn read_frame(&mut self) -> io::Result<WebSocketFrame> {
        let mut header = [0_u8; 2];
        self.stream.read_exact(&mut header).await?;

        let fin = header[0] & 0x80 != 0;
        let rsv = header[0] & 0x70;
        let opcode = header[0] & 0x0F;
        let masked = header[1] & 0x80 != 0;
        let mut length = u64::from(header[1] & 0x7F);

        if rsv != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "websocket extensions are not supported",
            ));
        }

        if length == 126 {
            let mut raw = [0_u8; 2];
            self.stream.read_exact(&mut raw).await?;
            length = u16::from_be_bytes(raw) as u64;
        } else if length == 127 {
            let mut raw = [0_u8; 8];
            self.stream.read_exact(&mut raw).await?;
            length = u64::from_be_bytes(raw);
        }

        let length = usize::try_from(length)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "frame too large"))?;

        let mut mask = [0_u8; 4];
        if masked {
            self.stream.read_exact(&mut mask).await?;
        }

        let mut payload = vec![0_u8; length];
        self.stream.read_exact(&mut payload).await?;
        if masked {
            apply_mask_in_place(&mut payload, &mask);
        }

        Ok(WebSocketFrame {
            fin,
            opcode,
            payload,
        })
    }
}

#[derive(Debug)]
enum WsConnectError {
    Timeout,
    Io(io::Error),
    Tls(native_tls::Error),
    Handshake(WsHandshakeError),
}

impl fmt::Display for WsConnectError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Timeout => write!(formatter, "connection timed out"),
            Self::Io(error) => write!(formatter, "{}", error),
            Self::Tls(error) => write!(formatter, "{}", error),
            Self::Handshake(error) => write!(formatter, "{}", error),
        }
    }
}

impl std::error::Error for WsConnectError {}

impl From<io::Error> for WsConnectError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<native_tls::Error> for WsConnectError {
    fn from(error: native_tls::Error) -> Self {
        Self::Tls(error)
    }
}

#[derive(Debug)]
struct WsHandshakeError {
    status_code: u16,
    status_line: String,
    headers: HashMap<String, String>,
    detail: Option<String>,
}

impl WsHandshakeError {
    fn empty() -> Self {
        Self {
            status_code: 0,
            status_line: "empty response".to_string(),
            headers: HashMap::new(),
            detail: None,
        }
    }

    fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    fn validate_success(self, expected_accept: &str, expected_protocol: Option<&str>) -> Result<(), Self> {
        if !self.header_equals("upgrade", "websocket") {
            return Err(self.with_detail("missing or invalid Upgrade header"));
        }

        if !self.header_contains_token("connection", "upgrade") {
            return Err(self.with_detail("missing or invalid Connection header"));
        }

        match self.headers.get("sec-websocket-accept") {
            Some(value) if value.trim() == expected_accept => {}
            Some(_) => {
                return Err(self.with_detail("invalid Sec-WebSocket-Accept header"));
            }
            None => {
                return Err(self.with_detail("missing Sec-WebSocket-Accept header"));
            }
        }

        if let Some(expected_protocol) = expected_protocol {
            let actual_protocol = self.headers.get("sec-websocket-protocol").cloned();
            if let Some(actual) = actual_protocol {
                if !actual.eq_ignore_ascii_case(expected_protocol) {
                    return Err(self.with_detail(format!(
                        "unexpected Sec-WebSocket-Protocol header {actual:?}",
                    )));
                }
            }
        }

        Ok(())
    }

    fn is_redirect(&self) -> bool {
        matches!(self.status_code, 301 | 302 | 303 | 307 | 308)
    }

    fn location(&self) -> Option<&str> {
        self.headers.get("location").map(String::as_str)
    }

    fn header_equals(&self, name: &str, expected: &str) -> bool {
        self.headers
            .get(name)
            .is_some_and(|value| value.eq_ignore_ascii_case(expected))
    }

    fn header_contains_token(&self, name: &str, token: &str) -> bool {
        self.headers.get(name).is_some_and(|value| {
            value
                .split(',')
                .any(|item| item.trim().eq_ignore_ascii_case(token))
        })
    }
}

impl fmt::Display for WsHandshakeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(detail) = &self.detail {
            write!(formatter, "HTTP {}: {} ({detail})", self.status_code, self.status_line)
        } else {
            write!(formatter, "HTTP {}: {}", self.status_code, self.status_line)
        }
    }
}

impl std::error::Error for WsHandshakeError {}

fn build_frame(opcode: u8, data: &[u8], mask: bool) -> Vec<u8> {
    let mut frame = Vec::with_capacity(data.len() + 14);
    frame.push(0x80 | opcode);

    let mask_bit = if mask { 0x80 } else { 0x00 };
    match data.len() {
        0..=125 => frame.push(mask_bit | data.len() as u8),
        126..=65535 => {
            frame.push(mask_bit | 126);
            frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
        }
        _ => {
            frame.push(mask_bit | 127);
            frame.extend_from_slice(&(data.len() as u64).to_be_bytes());
        }
    }

    if mask {
        let mut mask_key = [0_u8; 4];
        rand::thread_rng().fill_bytes(&mut mask_key);
        frame.extend_from_slice(&mask_key);
        let mut masked = data.to_vec();
        apply_mask_in_place(&mut masked, &mask_key);
        frame.extend_from_slice(&masked);
    } else {
        frame.extend_from_slice(data);
    }

    frame
}

fn apply_mask_in_place(data: &mut [u8], mask: &[u8; 4]) {
    for (index, byte) in data.iter_mut().enumerate() {
        *byte ^= mask[index % mask.len()];
    }
}

fn websocket_accept(key: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(key.as_bytes());
    hasher.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    BASE64.encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::{
        build_socks5_udp_packet, parse_socks5_udp_packet, socks5_reply_addr, Destination,
    };
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

    #[test]
    fn socks5_udp_packet_roundtrip_ipv4() {
        let packet = build_socks5_udp_packet(
            &Destination::Ipv4(Ipv4Addr::new(1, 2, 3, 4)),
            9000,
            b"hello",
        )
        .expect("expected UDP packet to build");

        let (destination, port, payload) =
            parse_socks5_udp_packet(&packet).expect("expected UDP packet to parse");

        assert_eq!(destination, Destination::Ipv4(Ipv4Addr::new(1, 2, 3, 4)));
        assert_eq!(port, 9000);
        assert_eq!(payload, b"hello");
    }

    #[test]
    fn socks5_udp_packet_roundtrip_domain() {
        let packet = build_socks5_udp_packet(
            &Destination::Domain("example.com".to_string()),
            443,
            b"payload",
        )
        .expect("expected UDP packet to build");

        let (destination, port, payload) =
            parse_socks5_udp_packet(&packet).expect("expected UDP packet to parse");

        assert_eq!(destination, Destination::Domain("example.com".to_string()));
        assert_eq!(port, 443);
        assert_eq!(payload, b"payload");
    }

    #[test]
    fn fragmented_socks5_udp_packets_are_rejected() {
        let packet = [0x00, 0x00, 0x01, 0x01, 127, 0, 0, 1, 0x00, 0x35];
        let error = parse_socks5_udp_packet(&packet).expect_err("expected fragmentation to fail");

        assert!(error.to_string().contains("fragmentation"));
    }

    #[test]
    fn socks5_reply_uses_bound_ipv6_address() {
        let reply = socks5_reply_addr(
            0x00,
            SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 5353),
        );

        assert_eq!(reply[0], 0x05);
        assert_eq!(reply[1], 0x00);
        assert_eq!(reply[3], 0x04);
        assert_eq!(&reply[20..22], &5353_u16.to_be_bytes());
    }
}
