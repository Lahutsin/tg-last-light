use std::{
    collections::BTreeMap,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

use tg2l::{
    config::{DefaultRoute, RouteAction, RouteProtocol, RoutingRuleConfig, UpstreamSocks5Config},
    proxy::{run_on_listener as run_proxy_on_listener, ProxyOptions},
    relay::{run_on_listener as run_relay_on_listener, RelayOptions},
    routing::RoutingPolicy,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::oneshot,
    time::timeout,
};

#[tokio::test]
async fn relay_mode_supports_tcp_and_udp() -> io::Result<()> {
    let (tcp_echo_addr, tcp_echo_task) = spawn_tcp_echo_server().await?;
    let (udp_echo_addr, udp_echo_task) = spawn_udp_echo_server().await?;

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let relay_addr = listener.local_addr()?;
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let relay_task = tokio::spawn(async move {
        run_relay_on_listener(
            listener,
            RelayOptions {
                host: "127.0.0.1".to_string(),
                port: relay_addr.port(),
                username: Some("alice".to_string()),
                password: Some("secret".to_string()),
            },
            async {
                let _ = shutdown_rx.await;
            },
        )
        .await
    });

    let mut tcp_client = TcpStream::connect(relay_addr).await?;
    socks5_handshake(&mut tcp_client, Some(("alice", "secret"))).await?;
    socks5_connect_ipv4(&mut tcp_client, ipv4_of(tcp_echo_addr), tcp_echo_addr.port()).await?;
    tcp_client.write_all(b"relay-tcp").await?;
    let mut tcp_response = [0_u8; 9];
    tcp_client.read_exact(&mut tcp_response).await?;
    assert_eq!(&tcp_response, b"relay-tcp");

    let mut udp_control = TcpStream::connect(relay_addr).await?;
    socks5_handshake(&mut udp_control, Some(("alice", "secret"))).await?;
    let relay_udp_addr = socks5_udp_associate(&mut udp_control).await?;

    let udp_client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let udp_packet = build_udp_packet_ipv4(ipv4_of(udp_echo_addr), udp_echo_addr.port(), b"relay-udp");
    udp_client.send_to(&udp_packet, relay_udp_addr).await?;

    let mut udp_buffer = [0_u8; 1024];
    let (udp_len, udp_source) = timeout(Duration::from_secs(5), udp_client.recv_from(&mut udp_buffer)).await??;
    assert_eq!(udp_source, relay_udp_addr);
    let (udp_destination, udp_port, udp_payload) = parse_udp_packet(&udp_buffer[..udp_len])?;
    assert_eq!(udp_destination, Destination::Ipv4(ipv4_of(udp_echo_addr)));
    assert_eq!(udp_port, udp_echo_addr.port());
    assert_eq!(udp_payload, b"relay-udp");

    let _ = shutdown_tx.send(());
    relay_task.abort();
    tcp_echo_task.abort();
    udp_echo_task.abort();

    Ok(())
}

#[tokio::test]
async fn proxy_respects_direct_rules_even_when_default_is_upstream() -> io::Result<()> {
    let (tcp_echo_addr, tcp_echo_task) = spawn_tcp_echo_server().await?;
    let (udp_echo_addr, udp_echo_task) = spawn_udp_echo_server().await?;

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let proxy_addr = listener.local_addr()?;
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let policy = RoutingPolicy::compile(
        DefaultRoute::Upstream,
        &[RoutingRuleConfig {
            name: Some("loopback-direct".to_string()),
            domains: Vec::new(),
            cidrs: vec!["127.0.0.0/8".to_string()],
            protocols: vec![RouteProtocol::Tcp, RouteProtocol::Udp],
            action: RouteAction::Direct,
        }],
        true,
    )
    .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))?;

    let proxy_task = tokio::spawn(async move {
        run_proxy_on_listener(
            listener,
            ProxyOptions {
                host: "127.0.0.1".to_string(),
                port: proxy_addr.port(),
                dc_map: default_dc_map(),
                upstream_socks5: Some(UpstreamSocks5Config {
                    host: "127.0.0.1".to_string(),
                    port: 9,
                    username: None,
                    password: None,
                }),
                routing_policy: policy,
            },
            async {
                let _ = shutdown_rx.await;
            },
        )
        .await
    });

    let mut tcp_client = TcpStream::connect(proxy_addr).await?;
    socks5_handshake(&mut tcp_client, None).await?;
    socks5_connect_ipv4(&mut tcp_client, ipv4_of(tcp_echo_addr), tcp_echo_addr.port()).await?;
    tcp_client.write_all(b"direct-tcp").await?;
    let mut tcp_response = [0_u8; 10];
    tcp_client.read_exact(&mut tcp_response).await?;
    assert_eq!(&tcp_response, b"direct-tcp");

    let mut udp_control = TcpStream::connect(proxy_addr).await?;
    socks5_handshake(&mut udp_control, None).await?;
    let proxy_udp_addr = socks5_udp_associate(&mut udp_control).await?;

    let udp_client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let udp_packet = build_udp_packet_ipv4(ipv4_of(udp_echo_addr), udp_echo_addr.port(), b"direct-udp");
    udp_client.send_to(&udp_packet, proxy_udp_addr).await?;

    let mut udp_buffer = [0_u8; 1024];
    let (udp_len, udp_source) = timeout(Duration::from_secs(5), udp_client.recv_from(&mut udp_buffer)).await??;
    assert_eq!(udp_source, proxy_udp_addr);
    let (_, udp_port, udp_payload) = parse_udp_packet(&udp_buffer[..udp_len])?;
    assert_eq!(udp_port, udp_echo_addr.port());
    assert_eq!(udp_payload, b"direct-udp");

    let _ = shutdown_tx.send(());
    proxy_task.abort();
    tcp_echo_task.abort();
    udp_echo_task.abort();

    Ok(())
}

async fn spawn_tcp_echo_server() -> io::Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    let task = tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut buffer = [0_u8; 1024];
            if let Ok(bytes_read) = stream.read(&mut buffer).await {
                let _ = stream.write_all(&buffer[..bytes_read]).await;
            }
        }
    });

    Ok((addr, task))
}

async fn spawn_udp_echo_server() -> io::Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = socket.local_addr()?;
    let task = tokio::spawn(async move {
        let mut buffer = [0_u8; 1024];
        if let Ok((bytes_read, peer)) = socket.recv_from(&mut buffer).await {
            let _ = socket.send_to(&buffer[..bytes_read], peer).await;
        }
    });

    Ok((addr, task))
}

async fn socks5_handshake(
    stream: &mut TcpStream,
    credentials: Option<(&str, &str)>,
) -> io::Result<()> {
    match credentials {
        Some((username, password)) => {
            stream.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
            let mut method = [0_u8; 2];
            stream.read_exact(&mut method).await?;
            assert_eq!(method, [0x05, 0x02]);

            let mut auth = Vec::with_capacity(3 + username.len() + password.len());
            auth.push(0x01);
            auth.push(username.len() as u8);
            auth.extend_from_slice(username.as_bytes());
            auth.push(password.len() as u8);
            auth.extend_from_slice(password.as_bytes());
            stream.write_all(&auth).await?;

            let mut reply = [0_u8; 2];
            stream.read_exact(&mut reply).await?;
            assert_eq!(reply, [0x01, 0x00]);
        }
        None => {
            stream.write_all(&[0x05, 0x01, 0x00]).await?;
            let mut method = [0_u8; 2];
            stream.read_exact(&mut method).await?;
            assert_eq!(method, [0x05, 0x00]);
        }
    }

    Ok(())
}

async fn socks5_connect_ipv4(stream: &mut TcpStream, ip: Ipv4Addr, port: u16) -> io::Result<()> {
    let mut request = vec![0x05, 0x01, 0x00, 0x01];
    request.extend_from_slice(&ip.octets());
    request.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&request).await?;
    let _ = read_socks5_reply(stream).await?;
    Ok(())
}

async fn socks5_udp_associate(stream: &mut TcpStream) -> io::Result<SocketAddr> {
    stream
        .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;
    read_socks5_reply(stream).await
}

async fn read_socks5_reply(stream: &mut TcpStream) -> io::Result<SocketAddr> {
    let mut header = [0_u8; 4];
    stream.read_exact(&mut header).await?;
    if header[0] != 0x05 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid SOCKS5 reply version",
        ));
    }
    if header[1] != 0x00 {
        return Err(io::Error::new(
            io::ErrorKind::Other,
            format!("SOCKS5 reply failed with status 0x{:02x}", header[1]),
        ));
    }

    match header[3] {
        0x01 => {
            let mut raw = [0_u8; 6];
            stream.read_exact(&mut raw).await?;
            Ok(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3])),
                u16::from_be_bytes([raw[4], raw[5]]),
            ))
        }
        0x04 => {
            let mut raw = [0_u8; 18];
            stream.read_exact(&mut raw).await?;
            let mut ip = [0_u8; 16];
            ip.copy_from_slice(&raw[..16]);
            Ok(SocketAddr::new(
                IpAddr::V6(Ipv6Addr::from(ip)),
                u16::from_be_bytes([raw[16], raw[17]]),
            ))
        }
        atyp => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported SOCKS5 reply address type 0x{atyp:02x}"),
        )),
    }
}

fn build_udp_packet_ipv4(ip: Ipv4Addr, port: u16, payload: &[u8]) -> Vec<u8> {
    let mut packet = vec![0x00, 0x00, 0x00, 0x01];
    packet.extend_from_slice(&ip.octets());
    packet.extend_from_slice(&port.to_be_bytes());
    packet.extend_from_slice(payload);
    packet
}

fn parse_udp_packet(packet: &[u8]) -> io::Result<(Destination, u16, &[u8])> {
    if packet.len() < 4 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "UDP packet too short",
        ));
    }

    let mut offset = 4_usize;
    let destination = match packet[3] {
        0x01 => {
            let ip = Ipv4Addr::new(packet[4], packet[5], packet[6], packet[7]);
            offset += 4;
            Destination::Ipv4(ip)
        }
        0x03 => {
            let len = packet[offset] as usize;
            offset += 1;
            let host = String::from_utf8_lossy(&packet[offset..offset + len]).into_owned();
            offset += len;
            Destination::Domain(host)
        }
        0x04 => {
            let mut ip = [0_u8; 16];
            ip.copy_from_slice(&packet[offset..offset + 16]);
            offset += 16;
            Destination::Ipv6(Ipv6Addr::from(ip))
        }
        atyp => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported UDP address type 0x{atyp:02x}"),
            ));
        }
    };

    let port = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
    offset += 2;
    Ok((destination, port, &packet[offset..]))
}

fn default_dc_map() -> BTreeMap<u8, Ipv4Addr> {
    BTreeMap::from([
        (2, Ipv4Addr::new(149, 154, 167, 220)),
        (4, Ipv4Addr::new(149, 154, 167, 220)),
    ])
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Destination {
    Ipv4(Ipv4Addr),
    Domain(String),
    Ipv6(Ipv6Addr),
}

fn ipv4_of(address: SocketAddr) -> Ipv4Addr {
    match address.ip() {
        IpAddr::V4(ip) => ip,
        IpAddr::V6(_) => panic!("expected IPv4 address"),
    }
}