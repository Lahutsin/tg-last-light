use crate::mtproto::{
    dc_from_init, is_http_transport, is_telegram_ip, known_dc_for_ip, patch_init_dc, DcRoute,
    MsgSplitter,
};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use native_tls::TlsConnector as NativeTlsConnector;
use rand::RngCore;
use sha1::{Digest, Sha1};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fmt, io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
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
const USER_AGENT: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

pub struct ProxyOptions {
    pub host: String,
    pub port: u16,
    pub dc_map: BTreeMap<u8, Ipv4Addr>,
}

pub async fn run(options: ProxyOptions) -> io::Result<()> {
    let tls_connector = NativeTlsConnector::builder()
        .build()
        .map(TlsConnector::from)
        .map_err(other_io_error)?;

    let listener = TcpListener::bind((options.host.as_str(), options.port)).await?;
    let state = Arc::new(AppState {
        dc_map: options.dc_map,
        ws_blacklist: Mutex::new(HashSet::new()),
        dc_fail_until: Mutex::new(HashMap::new()),
        tls_connector,
        stats: Stats::default(),
    });

    info!("============================================================");
    info!("  tg2l");
    info!("  Listening on   {}:{}", options.host, options.port);
    info!("  Target DC IPs:");
    for (dc, ip) in &state.dc_map {
        info!("    DC{}: {}", dc, ip);
    }
    info!("============================================================");
    info!(
        "  Configure Telegram Desktop: SOCKS5 {}:{} (no user/pass)",
        options.host, options.port
    );
    info!("============================================================");

    let stats_state = Arc::clone(&state);
    tokio::spawn(async move {
        stats_logger(stats_state).await;
    });

    loop {
        let shutdown_state = Arc::clone(&state);
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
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
    if cmd != 1 {
        client.write_all(&socks5_reply(0x07)).await?;
        return Ok(());
    }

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
        state
            .stats
            .connections_passthrough
            .fetch_add(1, Ordering::Relaxed);
        debug!("[{}] passthrough -> {}:{}", label, destination, port);
        return passthrough(client, &destination, port, label).await;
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
) -> io::Result<()> {
    let mut remote = match timeout(CONNECT_TIMEOUT, connect_destination(destination, port)).await {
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

    client.write_all(&socks5_reply(0x00)).await?;
    let _ = tokio::io::copy_bidirectional(&mut client, &mut remote).await;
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
    let mut remote = match timeout(CONNECT_TIMEOUT, TcpStream::connect((dst, port))).await {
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

async fn connect_destination(destination: &Destination, port: u16) -> io::Result<TcpStream> {
    match destination {
        Destination::Ipv4(ip) => TcpStream::connect((*ip, port)).await,
        Destination::Domain(host) => TcpStream::connect((host.as_str(), port)).await,
        Destination::Ipv6(ip) => TcpStream::connect((*ip, port)).await,
    }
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
    ws_blacklist: Mutex<HashSet<DcKey>>,
    dc_fail_until: Mutex<HashMap<DcKey, Instant>>,
    tls_connector: TlsConnector,
    stats: Stats,
}

impl AppState {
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
    ws_errors: AtomicU64,
    bytes_up: AtomicU64,
    bytes_down: AtomicU64,
}

impl Stats {
    fn summary(&self) -> String {
        format!(
            "total={} ws={} tcp_fb={} http_skip={} pass={} err={} up={} down={}",
            self.connections_total.load(Ordering::Relaxed),
            self.connections_ws.load(Ordering::Relaxed),
            self.connections_tcp_fallback.load(Ordering::Relaxed),
            self.connections_http_rejected.load(Ordering::Relaxed),
            self.connections_passthrough.load(Ordering::Relaxed),
            self.ws_errors.load(Ordering::Relaxed),
            human_bytes(self.bytes_up.load(Ordering::Relaxed)),
            human_bytes(self.bytes_down.load(Ordering::Relaxed)),
        )
    }
}

#[derive(Debug)]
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
