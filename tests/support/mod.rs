#![allow(dead_code)]

use std::fs;
use std::io;
use std::net::{
    Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener as StdTcpListener, UdpSocket as StdUdpSocket,
};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;

use awak::net::{TcpListener, TcpStream};
use futures_util::io::BufReader;
use futures_util::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use rabbit::cipher::Method;
use socket2::{Domain, Protocol, Socket, Type};

pub const LOOPBACK: (Ipv4Addr, u16) = (Ipv4Addr::LOCALHOST, 0);
pub const PSK_16_B64: &str = "cCOgj5XnbkAoGKhaT/qBqA==";
pub const PSK_32_B64: &str = "cCOgj5XnbkAoGKhaT/qBqHBj6I+V525AKBioWF/+gag=";

pub fn password_for(method: Method) -> &'static str {
    match method {
        Method::Blake3Aes128Gcm => PSK_16_B64,
        Method::Blake3Aes256Gcm | Method::Blake3ChaCha20Poly1305 => PSK_32_B64,
        _ => "password",
    }
}

pub fn bind_tcp_listener() -> io::Result<(TcpListener, SocketAddrV4)> {
    let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    #[cfg(unix)]
    socket.set_reuse_port(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&SocketAddr::from(LOOPBACK).into())?;
    socket.listen(128)?;
    let listener = TcpListener::from_std(socket.into())?;
    let SocketAddr::V4(addr) = listener.local_addr()? else {
        unreachable!("bound to IPv4 loopback");
    };
    Ok((listener, addr))
}

pub fn reserve_tcp() -> io::Result<StdTcpListener> {
    StdTcpListener::bind(LOOPBACK)
}

pub fn reserve_udp() -> io::Result<StdUdpSocket> {
    StdUdpSocket::bind(LOOPBACK)
}

pub fn reserve_both() -> io::Result<(StdTcpListener, StdUdpSocket, SocketAddr)> {
    loop {
        let tcp = StdTcpListener::bind(LOOPBACK)?;
        let addr = tcp.local_addr()?;
        match StdUdpSocket::bind(addr) {
            Ok(udp) => return Ok((tcp, udp, addr)),
            Err(e) if e.kind() == io::ErrorKind::AddrInUse => continue,
            Err(e) => return Err(e),
        }
    }
}

/// Temporary Unix domain socket path cleaned up on drop.
pub struct TempUnixPath(PathBuf);

impl TempUnixPath {
    pub fn new(label: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("rabbit-{label}-{}-{id}.sock", std::process::id()));
        let _ = fs::remove_file(&path);
        Self(path)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempUnixPath {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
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
        let sock = StdUdpSocket::bind(LOOPBACK)?;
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
        if let Ok(sock) = StdUdpSocket::bind(LOOPBACK) {
            let _ = sock.send_to(b"__stop__", self.stop_addr);
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

pub async fn socks5_connect<S>(client: &mut S, target_addr: SocketAddrV4) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    client.write_all(&[5, 1, 0]).await?;
    let mut greeting = [0; 2];
    client.read_exact(&mut greeting).await?;
    assert_eq!(greeting, [5, 0]);

    let mut request = [5, 1, 0, 1, 0, 0, 0, 0, 0, 0];
    request[4..8].copy_from_slice(&target_addr.ip().octets());
    request[8..].copy_from_slice(&target_addr.port().to_be_bytes());
    client.write_all(&request).await?;
    let mut reply = [0; 10];
    client.read_exact(&mut reply).await?;
    assert_eq!(reply[..4], [5, 0, 0, 1]);
    Ok(())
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
    target_addr: SocketAddrV4,
    via_socks5: bool,
    upload: &[u8],
    download: &[u8],
) -> io::Result<()> {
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
