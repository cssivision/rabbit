#![allow(dead_code)]

pub mod bench;
pub mod rabbit;

use std::fs::DirBuilder;
use std::io;
use std::net::{
    Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, TcpListener as StdTcpListener,
    UdpSocket as StdUdpSocket,
};
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;

use ::rabbit::addr::Address;
use ::rabbit::cipher::Method;
use awak::net::{TcpListener, TcpStream};
use futures_util::io::BufReader;
use futures_util::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use socket2::{Domain, Protocol, SockRef, Socket, Type};

pub const LOOPBACK: (Ipv4Addr, u16) = (Ipv4Addr::LOCALHOST, 0);
pub const LOOPBACK_V6: (Ipv6Addr, u16) = (Ipv6Addr::LOCALHOST, 0);
pub const PSK_16_B64: &str = "cCOgj5XnbkAoGKhaT/qBqA==";
pub const PSK_32_B64: &str = "cCOgj5XnbkAoGKhaT/qBqHBj6I+V525AKBioWF/+gag=";

pub const METHODS: &[Method] = &[
    Method::Aes128Cfb,
    Method::Aes128Gcm,
    Method::ChaCha20IetfPoly1305,
    Method::Blake3Aes128Gcm,
    Method::Blake3Aes256Gcm,
    Method::Blake3ChaCha20Poly1305,
];

pub fn method_name(method: Method) -> String {
    match toml::Value::try_from(method) {
        Ok(toml::Value::String(name)) => name,
        _ => unreachable!("Method always serializes as a string"),
    }
}

pub fn parse_method(name: &str) -> io::Result<Method> {
    toml::Value::String(name.to_owned())
        .try_into()
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unknown method: {name}"),
            )
        })
}

pub fn parse_methods(names: &[String]) -> io::Result<Vec<Method>> {
    if names.is_empty() {
        return Ok(METHODS.to_vec());
    }
    let mut out = Vec::new();
    for name in names {
        let m = parse_method(name)?;
        if !out.contains(&m) {
            out.push(m);
        }
    }
    Ok(out)
}

pub fn password_for(method: Method) -> &'static str {
    match method {
        Method::Blake3Aes128Gcm => PSK_16_B64,
        Method::Blake3Aes256Gcm | Method::Blake3ChaCha20Poly1305 => PSK_32_B64,
        _ => "password",
    }
}

fn next_candidate_port() -> u16 {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    const BASE: u64 = 20_000;
    const SPAN: u64 = 12_000;
    let seed = (std::process::id() as u64).wrapping_mul(137) % SPAN;
    let step = NEXT.fetch_add(1, Ordering::Relaxed);
    (BASE + (seed + step) % SPAN) as u16
}

pub fn bind_tcp_listener() -> io::Result<(TcpListener, SocketAddrV4)> {
    let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&SocketAddr::from(LOOPBACK).into())?;
    socket.listen(128)?;
    let listener = TcpListener::from_std(socket.into())?;
    let SocketAddr::V4(addr) = listener.local_addr()? else {
        unreachable!("bound to IPv4 loopback");
    };
    Ok((listener, addr))
}

pub fn bind_tcp_listener_v6() -> io::Result<(TcpListener, SocketAddr)> {
    let socket = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&SocketAddr::from(LOOPBACK_V6).into())?;
    socket.listen(128)?;
    let listener = TcpListener::from_std(socket.into())?;
    let addr = listener.local_addr()?;
    Ok((listener, addr))
}

/// Reserved loopback address whose port was verified unused and closed immediately so
/// concurrent `Command::spawn` (`fork`+`exec`) in other test threads cannot inherit the FD.
pub struct ReservedPort(SocketAddr);

impl ReservedPort {
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.0)
    }
}

impl Drop for ReservedPort {
    fn drop(&mut self) {}
}

pub fn reserve_tcp() -> io::Result<ReservedPort> {
    for _ in 0..1024 {
        let port = next_candidate_port();
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
        match socket.bind(&addr.into()) {
            Ok(()) => return Ok(ReservedPort(addr)),
            Err(e) if e.kind() == io::ErrorKind::AddrInUse => continue,
            Err(e) => return Err(e),
        }
    }
    let sock = StdTcpListener::bind(LOOPBACK)?;
    Ok(ReservedPort(sock.local_addr()?))
}

pub fn reserve_udp() -> io::Result<ReservedPort> {
    for _ in 0..1024 {
        let port = next_candidate_port();
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        match StdUdpSocket::bind(addr) {
            Ok(_) => return Ok(ReservedPort(addr)),
            Err(e) if e.kind() == io::ErrorKind::AddrInUse => continue,
            Err(e) => return Err(e),
        }
    }
    let sock = StdUdpSocket::bind(LOOPBACK)?;
    Ok(ReservedPort(sock.local_addr()?))
}

pub fn reserve_both() -> io::Result<(ReservedPort, ReservedPort, SocketAddr)> {
    for _ in 0..1024 {
        let port = next_candidate_port();
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
        if socket.bind(&addr.into()).is_err() {
            continue;
        }
        if StdUdpSocket::bind(addr).is_ok() {
            return Ok((ReservedPort(addr), ReservedPort(addr), addr));
        }
    }
    loop {
        let tcp = StdTcpListener::bind(LOOPBACK)?;
        let addr = tcp.local_addr()?;
        match StdUdpSocket::bind(addr) {
            Ok(_) => return Ok((ReservedPort(addr), ReservedPort(addr), addr)),
            Err(e) if e.kind() == io::ErrorKind::AddrInUse => continue,
            Err(e) => return Err(e),
        }
    }
}

pub fn reserve_dual_stack() -> io::Result<(ReservedPort, SocketAddr)> {
    for _ in 0..1024 {
        let port = next_candidate_port();
        let addr = SocketAddr::from((Ipv6Addr::UNSPECIFIED, port));
        let tcp = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP))?;
        tcp.set_only_v6(false)?;
        if tcp.bind(&addr.into()).is_err() {
            continue;
        }
        let udp = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
        udp.set_only_v6(false)?;
        if udp.bind(&addr.into()).is_ok() {
            return Ok((ReservedPort(addr), addr));
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AddrInUse,
        "failed to reserve dual-stack port",
    ))
}

/// Background synchronous UDP echo peer on loopback; replies with the 2-byte big-endian peer port
/// when sent `b"what-port"`, and echoes the payload verbatim otherwise.
pub struct UdpEcho {
    pub addr: SocketAddr,
    stop_addr: SocketAddr,
    handle: Option<thread::JoinHandle<()>>,
}

impl UdpEcho {
    pub fn start() -> io::Result<Self> {
        Self::start_on(LOOPBACK.into())
    }

    pub fn start_v6() -> io::Result<Self> {
        Self::start_on(LOOPBACK_V6.into())
    }

    fn start_on(bind_addr: SocketAddr) -> io::Result<Self> {
        let sock = StdUdpSocket::bind(bind_addr)?;
        let sock_ref = SockRef::from(&sock);
        let _ = sock_ref.set_recv_buffer_size(4 * 1024 * 1024);
        let _ = sock_ref.set_send_buffer_size(4 * 1024 * 1024);
        let addr = sock.local_addr()?;
        let handle = thread::spawn(move || {
            let mut buf = vec![0u8; 65_536];
            while let Ok((n, peer)) = sock.recv_from(&mut buf) {
                if &buf[..n] == b"__stop__" {
                    break;
                }
                if &buf[..n] == b"what-port" {
                    let _ = sock.send_to(&peer.port().to_be_bytes(), peer);
                } else {
                    let _ = sock.send_to(&buf[..n], peer);
                }
            }
        });
        Ok(Self {
            addr,
            stop_addr: addr,
            handle: Some(handle),
        })
    }
}

impl Drop for UdpEcho {
    fn drop(&mut self) {
        let local: SocketAddr = if self.stop_addr.is_ipv4() {
            LOOPBACK.into()
        } else {
            LOOPBACK_V6.into()
        };
        if let Ok(sock) = StdUdpSocket::bind(local) {
            let _ = sock.send_to(b"__stop__", self.stop_addr);
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

pub async fn socks5_connect<S>(client: &mut S, target_addr: impl Into<SocketAddr>) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    client.write_all(&[5, 1, 0]).await?;
    let mut greeting = [0; 2];
    client.read_exact(&mut greeting).await?;
    assert_eq!(greeting, [5, 0]);

    let target = Address::Socket(target_addr.into());
    let mut request = Vec::with_capacity(3 + target.encoded_len());
    request.extend_from_slice(&[5, 1, 0]);
    target.encode(&mut request);
    client.write_all(&request).await?;

    let mut head = [0; 3];
    client.read_exact(&mut head).await?;
    assert_eq!(head, [5, 0, 0]);
    let (_, bnd) = Address::read(client).await?;
    assert_eq!(bnd, target);
    Ok(())
}

pub async fn socks5_udp_associate<S>(client: &mut S) -> io::Result<SocketAddr>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    client.write_all(&[5, 1, 0]).await?;
    let mut greeting = [0; 2];
    client.read_exact(&mut greeting).await?;
    assert_eq!(greeting, [5, 0]);

    client.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    let mut head = [0; 3];
    client.read_exact(&mut head).await?;
    assert_eq!(head[0], 5);
    assert_eq!(head[2], 0);
    let (_, bnd) = Address::read(client).await?;
    if head[1] != 0 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("SOCKS5 UDP associate rejected with reply {:#x}", head[1]),
        ));
    }
    match bnd {
        Address::Socket(addr) => Ok(addr),
        Address::Domain(host, port) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("expected socket BND.ADDR, got {host}:{port}"),
        )),
    }
}

pub fn socks5_udp_pack(target: &Address, payload: &[u8]) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(3 + target.encoded_len() + payload.len());
    pkt.extend_from_slice(&[0, 0, 0]);
    target.encode(&mut pkt);
    pkt.extend_from_slice(payload);
    pkt
}

pub fn socks5_udp_unpack(packet: &[u8]) -> io::Result<(Address, &[u8])> {
    let [0, 0, 0, rest @ ..] = packet else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid SOCKS5 UDP header",
        ));
    };
    let (consumed, addr) = Address::decode(rest)?;
    Ok((addr, &rest[consumed..]))
}

pub async fn check_headers<S>(reader: &mut BufReader<S>, expected_start: &str) -> io::Result<()>
where
    S: AsyncRead + Unpin,
{
    let mut line = String::new();
    reader.read_line(&mut line).await?;
    assert_eq!(line, expected_start);
    loop {
        line.clear();
        assert_ne!(reader.read_line(&mut line).await?, 0, "incomplete headers");
        if line == "\r\n" {
            break;
        }
    }
    Ok(())
}

pub async fn check_payload(reader: &mut (impl AsyncRead + Unpin), body: &[u8]) -> io::Result<()> {
    let mut buf = [0; 16 * 1024];
    for (i, expected) in body.chunks(buf.len()).enumerate() {
        let actual = &mut buf[..expected.len()];
        reader.read_exact(actual).await?;
        assert!(actual == expected, "body differs in chunk {i}");
    }
    Ok(())
}

pub async fn serve_http_echo(
    listener: TcpListener,
    upload: &[u8],
    download: &[u8],
) -> io::Result<()> {
    let (socket, _) = listener.accept().await?;
    let mut reader = BufReader::new(socket);
    check_headers(&mut reader, "POST /echo HTTP/1.1\r\n").await?;
    check_payload(&mut reader, upload).await?;
    let mut socket = reader.into_inner();
    let headers = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        download.len()
    );
    socket.write_all(headers.as_bytes()).await?;
    socket.write_all(download).await
}

pub async fn send_http_request(
    mut client: TcpStream,
    target_addr: impl Into<SocketAddr>,
    via_socks5: bool,
    upload: &[u8],
    download: &[u8],
) -> io::Result<()> {
    let target_addr = target_addr.into();
    let path = if via_socks5 {
        socks5_connect(&mut client, target_addr).await?;
        "/echo".to_owned()
    } else {
        format!("http://{target_addr}/echo")
    };
    let headers = format!(
        "POST {path} HTTP/1.1\r\nHost: {target_addr}\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n",
        upload.len()
    );
    client.write_all(headers.as_bytes()).await?;
    client.write_all(upload).await?;

    let mut reader = BufReader::new(client);
    check_headers(&mut reader, "HTTP/1.1 200 OK\r\n").await?;
    check_payload(&mut reader, download).await?;
    assert_eq!(reader.read(&mut [0]).await?, 0, "unexpected response data");
    Ok(())
}

pub fn temp_dir(label: &str) -> io::Result<PathBuf> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    loop {
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("rabbit-{label}-{}-{id}", std::process::id()));
        match DirBuilder::new().mode(0o700).create(&path) {
            Ok(()) => return Ok(path),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
}
