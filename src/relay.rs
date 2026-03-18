use anyhow::{bail, Result};
use std::{
    future::Future,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::timeout,
};
use tracing::{debug, error, info, warn};

const SOCKS_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const UDP_BUFFER_SIZE: usize = 65_536;

#[derive(Debug, Clone)]
pub struct RelayOptions {
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
}

impl RelayOptions {
    pub fn validate(&self) -> Result<()> {
        if self.host.trim().is_empty() {
            bail!("relay host must not be empty");
        }
        if self.port == 0 {
            bail!("relay port must be greater than zero");
        }
        if self.password.is_some() && self.username.is_none() {
            bail!("relay password requires relay username");
        }

        Ok(())
    }
}

pub async fn run(options: RelayOptions) -> io::Result<()> {
    run_until(options, async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await
}

pub async fn run_until<F>(options: RelayOptions, shutdown: F) -> io::Result<()>
where
    F: Future<Output = ()> + Send,
{
    options
        .validate()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))?;
    let listener = TcpListener::bind((options.host.as_str(), options.port)).await?;
    run_on_listener(listener, options, shutdown).await
}

pub async fn run_on_listener<F>(
    listener: TcpListener,
    options: RelayOptions,
    shutdown: F,
) -> io::Result<()>
where
    F: Future<Output = ()> + Send,
{
    let local_addr = listener.local_addr()?;
    let state = Arc::new(RelayState {
        username: options.username,
        password: options.password,
    });

    info!("============================================================");
    info!("  tg2l relay");
    info!("  Listening on   {}", local_addr);
    if state.username.is_some() {
        info!("  Authentication: username/password");
    } else {
        info!("  Authentication: none");
    }
    info!("  Commands: CONNECT, UDP ASSOCIATE");
    info!("============================================================");

    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            _ = &mut shutdown => {
                info!("Relay shutting down");
                break;
            }
            accepted = listener.accept() => {
                let (stream, peer) = match accepted {
                    Ok(values) => values,
                    Err(error) => {
                        error!("Relay accept failed: {}", error);
                        continue;
                    }
                };

                let state = Arc::clone(&state);
                tokio::spawn(async move {
                    handle_client(stream, peer, state).await;
                });
            }
        }
    }

    Ok(())
}

struct RelayState {
    username: Option<String>,
    password: Option<String>,
}

async fn handle_client(client: TcpStream, peer: SocketAddr, state: Arc<RelayState>) {
    let label = peer.to_string();

    if let Err(error) = client.set_nodelay(true) {
        debug!("[{}] failed to enable TCP_NODELAY: {}", label, error);
    }

    match handle_client_inner(client, &label, state).await {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
            debug!("[{}] relay client disconnected", label);
        }
        Err(error) if error.kind() == io::ErrorKind::TimedOut => {
            warn!("[{}] relay handshake timeout", label);
        }
        Err(error) => {
            error!("[{}] relay error: {}", label, error);
        }
    }
}

async fn handle_client_inner(
    mut client: TcpStream,
    label: &str,
    state: Arc<RelayState>,
) -> io::Result<()> {
    let mut hdr = [0_u8; 2];
    read_exact_timeout(&mut client, &mut hdr, SOCKS_TIMEOUT).await?;
    if hdr[0] != 5 {
        debug!("[{}] relay ignored non-SOCKS5 client", label);
        return Ok(());
    }

    let mut methods = vec![0_u8; hdr[1] as usize];
    read_exact_timeout(&mut client, &mut methods, SOCKS_TIMEOUT).await?;

    let selected_method = if state.username.is_some() {
        if methods.contains(&0x02) {
            0x02
        } else {
            0xFF
        }
    } else if methods.contains(&0x00) {
        0x00
    } else {
        0xFF
    };

    client.write_all(&[0x05, selected_method]).await?;
    if selected_method == 0xFF {
        return Ok(());
    }

    if selected_method == 0x02 && !authenticate_client(&mut client, &state).await? {
        debug!("[{}] relay auth rejected", label);
        return Ok(());
    }

    let (cmd, destination, port) = read_request_destination(&mut client).await?;
    match cmd {
        0x01 => relay_connect(client, destination, port, label).await,
        0x03 => relay_udp_associate(client, destination, port, label).await,
        _ => {
            client.write_all(&socks5_reply(0x07)).await?;
            Ok(())
        }
    }
}

async fn authenticate_client(client: &mut TcpStream, state: &RelayState) -> io::Result<bool> {
    let mut version = [0_u8; 1];
    read_exact_timeout(client, &mut version, SOCKS_TIMEOUT).await?;
    if version[0] != 0x01 {
        client.write_all(&[0x01, 0x01]).await?;
        return Ok(false);
    }

    let mut username_len = [0_u8; 1];
    read_exact_timeout(client, &mut username_len, SOCKS_TIMEOUT).await?;
    let mut username = vec![0_u8; username_len[0] as usize];
    read_exact_timeout(client, &mut username, SOCKS_TIMEOUT).await?;

    let mut password_len = [0_u8; 1];
    read_exact_timeout(client, &mut password_len, SOCKS_TIMEOUT).await?;
    let mut password = vec![0_u8; password_len[0] as usize];
    read_exact_timeout(client, &mut password, SOCKS_TIMEOUT).await?;

    let username = String::from_utf8_lossy(&username);
    let password = String::from_utf8_lossy(&password);
    let expected_user = state.username.as_deref().unwrap_or("");
    let expected_pass = state.password.as_deref().unwrap_or("");

    let accepted = username == expected_user && password == expected_pass;
    client
        .write_all(&[0x01, if accepted { 0x00 } else { 0x01 }])
        .await?;
    Ok(accepted)
}

async fn read_request_destination(client: &mut TcpStream) -> io::Result<(u8, Destination, u16)> {
    let mut req = [0_u8; 4];
    read_exact_timeout(client, &mut req, SOCKS_TIMEOUT).await?;
    let cmd = req[1];
    let atyp = req[3];

    let destination = match atyp {
        0x01 => {
            let mut raw = [0_u8; 4];
            read_exact_timeout(client, &mut raw, SOCKS_TIMEOUT).await?;
            Destination::Ipv4(Ipv4Addr::from(raw))
        }
        0x03 => {
            let mut len = [0_u8; 1];
            read_exact_timeout(client, &mut len, SOCKS_TIMEOUT).await?;
            let mut raw = vec![0_u8; len[0] as usize];
            read_exact_timeout(client, &mut raw, SOCKS_TIMEOUT).await?;
            Destination::Domain(String::from_utf8_lossy(&raw).into_owned())
        }
        0x04 => {
            let mut raw = [0_u8; 16];
            read_exact_timeout(client, &mut raw, SOCKS_TIMEOUT).await?;
            Destination::Ipv6(Ipv6Addr::from(raw))
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported SOCKS5 address type 0x{atyp:02x}"),
            ));
        }
    };

    let mut port_raw = [0_u8; 2];
    read_exact_timeout(client, &mut port_raw, SOCKS_TIMEOUT).await?;
    Ok((cmd, destination, u16::from_be_bytes(port_raw)))
}

async fn relay_connect(
    mut client: TcpStream,
    destination: Destination,
    port: u16,
    label: &str,
) -> io::Result<()> {
    let mut remote = match timeout(CONNECT_TIMEOUT, connect_destination(&destination, port)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(error)) => {
            warn!("[{}] relay connect to {}:{} failed: {}", label, destination, port, error);
            client.write_all(&socks5_reply(0x05)).await?;
            return Ok(());
        }
        Err(_) => {
            warn!("[{}] relay connect to {}:{} timed out", label, destination, port);
            client.write_all(&socks5_reply(0x05)).await?;
            return Ok(());
        }
    };

    let bound_addr = remote
        .local_addr()
        .unwrap_or_else(|_| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
    client.write_all(&socks5_reply_addr(0x00, bound_addr)).await?;
    let _ = tokio::io::copy_bidirectional(&mut client, &mut remote).await;
    Ok(())
}

async fn relay_udp_associate(
    mut client: TcpStream,
    requested_client: Destination,
    requested_port: u16,
    label: &str,
) -> io::Result<()> {
    let tcp_peer = client.peer_addr()?;
    let udp_bind_addr = SocketAddr::new(client.local_addr()?.ip(), 0);
    let udp_socket = UdpSocket::bind(udp_bind_addr).await?;
    let udp_listen_addr = udp_socket.local_addr()?;

    client
        .write_all(&socks5_reply_addr(0x00, udp_listen_addr))
        .await?;

    info!("[{}] relay UDP associate ready on {}", label, udp_listen_addr);

    let mut client_guard = tokio::spawn(async move {
        let mut probe = [0_u8; 1];
        let _ = client.read(&mut probe).await;
    });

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
                debug!("[{}] relay UDP control connection closed", label);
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
                            debug!("[{}] invalid relay UDP packet from client {}: {}", label, source_addr, error);
                            continue;
                        }
                    };

                    send_udp_payload(&udp_socket, &destination, port, payload).await?;
                    up_packets += 1;
                    up_bytes += payload.len() as u64;
                    continue;
                }

                let Some(client_addr) = client_udp_addr else {
                    debug!("[{}] dropping relay UDP packet before client source is known", label);
                    continue;
                };

                let payload = packet;
                let response = build_socks5_udp_packet(
                    &destination_from_socket_addr(source_addr),
                    source_addr.port(),
                    payload,
                )?;

                udp_socket.send_to(&response, client_addr).await?;
                down_packets += 1;
                down_bytes += payload.len() as u64;
            }
        }
    }

    if !client_guard.is_finished() {
        client_guard.abort();
    }

    info!(
        "[{}] relay UDP associate closed: ^{} ({} pkts) v{} ({} pkts) in {:.1}s",
        label,
        human_bytes(up_bytes),
        up_packets,
        human_bytes(down_bytes),
        down_packets,
        started_at.elapsed().as_secs_f32()
    );

    Ok(())
}

async fn connect_destination(destination: &Destination, port: u16) -> io::Result<TcpStream> {
    match destination {
        Destination::Ipv4(ip) => TcpStream::connect((*ip, port)).await,
        Destination::Domain(host) => TcpStream::connect((host.as_str(), port)).await,
        Destination::Ipv6(ip) => TcpStream::connect((*ip, port)).await,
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
            let ip = Ipv4Addr::from([
                packet[offset],
                packet[offset + 1],
                packet[offset + 2],
                packet[offset + 3],
            ]);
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

fn build_socks5_udp_packet(
    destination: &Destination,
    port: u16,
    payload: &[u8],
) -> io::Result<Vec<u8>> {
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
        Destination::Ipv4(ip) if !ip.is_unspecified() => {
            Some(SocketAddr::new(IpAddr::V4(*ip), port))
        }
        Destination::Ipv6(ip) if !ip.is_unspecified() => {
            Some(SocketAddr::new(IpAddr::V6(*ip), port))
        }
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

#[derive(Debug, Clone, PartialEq, Eq)]
enum Destination {
    Ipv4(Ipv4Addr),
    Domain(String),
    Ipv6(Ipv6Addr),
}

impl std::fmt::Display for Destination {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ipv4(ip) => write!(formatter, "{}", ip),
            Self::Domain(host) => write!(formatter, "{}", host),
            Self::Ipv6(ip) => write!(formatter, "{}", ip),
        }
    }
}