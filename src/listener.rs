use std::fs;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};

use awak::net::{TcpListener, TcpStream, UdpSocket, UnixListener, UnixStream};
use futures_util::{AsyncRead, AsyncWrite};
use socket2::{Domain, Protocol, Socket, Type};

use crate::config::Addr;

fn bind_socket(addr: SocketAddr, ty: Type, protocol: Protocol) -> io::Result<Socket> {
    let socket = Socket::new(Domain::for_address(addr), ty, Some(protocol))?;
    socket.set_reuse_address(true)?;
    #[cfg(all(
        unix,
        not(any(target_os = "solaris", target_os = "illumos", target_os = "cygwin"))
    ))]
    socket.set_reuse_port(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    Ok(socket)
}

pub fn bind_tcp(addr: SocketAddr) -> io::Result<TcpListener> {
    let socket = bind_socket(addr, Type::STREAM, Protocol::TCP)?;
    socket.listen(1024)?;
    TcpListener::from_std(socket.into())
}

/// Outbound/inbound socket buffer for UDP relays. A relay handles bursts of
/// datagrams, so the default (~200 KiB) buffer drops far too easily.
pub const UDP_SOCKET_BUFFER: usize = 4 << 20;

/// Give a UDP socket room for bursts; failures are not fatal because the
/// kernel may cap the value.
pub fn tune_udp_socket(socket: &UdpSocket) {
    use std::os::unix::io::{AsRawFd, BorrowedFd};

    // SAFETY: the descriptor stays open for as long as `socket` is borrowed.
    let fd = unsafe { BorrowedFd::borrow_raw(socket.as_raw_fd()) };
    let sock = socket2::SockRef::from(&fd);
    let _ = sock.set_recv_buffer_size(UDP_SOCKET_BUFFER);
    let _ = sock.set_send_buffer_size(UDP_SOCKET_BUFFER);
}

pub fn bind_udp(addr: SocketAddr) -> io::Result<UdpSocket> {
    let socket = bind_socket(addr, Type::DGRAM, Protocol::UDP)?;
    let _ = socket.set_recv_buffer_size(UDP_SOCKET_BUFFER);
    let _ = socket.set_send_buffer_size(UDP_SOCKET_BUFFER);
    UdpSocket::from_std(socket.into())
}

pub enum Listener {
    Tcp(TcpListener),
    Unix(UnixListener),
}

pub enum Stream {
    Tcp(TcpStream),
    Unix(UnixStream),
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            Stream::Tcp(s) => Pin::new(s).poll_read(cx, buf),
            Stream::Unix(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            Stream::Tcp(s) => Pin::new(s).poll_write(cx, buf),
            Stream::Unix(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Stream::Tcp(s) => Pin::new(s).poll_flush(cx),
            Stream::Unix(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Stream::Tcp(s) => Pin::new(s).poll_close(cx),
            Stream::Unix(s) => Pin::new(s).poll_close(cx),
        }
    }
}

impl Listener {
    pub async fn bind(addr: Addr) -> io::Result<Listener> {
        match addr {
            Addr::Path(addr) => {
                let _ = fs::remove_file(&addr);
                Ok(Listener::Unix(UnixListener::bind(addr)?))
            }
            Addr::Socket(addr) => Ok(Listener::Tcp(bind_tcp(addr)?)),
        }
    }

    pub async fn accept(&self) -> io::Result<Stream> {
        match self {
            Listener::Unix(lis) => {
                let (stream, addr) = lis.accept().await?;
                log::debug!("accept stream from addr {:?}", addr);
                Ok(Stream::Unix(stream))
            }
            Listener::Tcp(lis) => {
                let (stream, addr) = lis.accept().await?;
                let _ = stream.set_nodelay(true);
                log::debug!("accept stream from addr {:?}", addr);
                Ok(Stream::Tcp(stream))
            }
        }
    }
}

/// A stream that replays one already-consumed byte before reading from its
/// inner stream.
///
/// The local listener peeks at the first byte to tell HTTP from SOCKS5; the
/// protocol handler that gets picked still has to see that byte.
pub struct Prefixed<S> {
    inner: S,
    prefix: Option<u8>,
}

impl<S> Prefixed<S> {
    pub fn new(inner: S, byte: u8) -> Self {
        Prefixed {
            inner,
            prefix: Some(byte),
        }
    }
}

impl<S> AsyncRead for Prefixed<S>
where
    S: AsyncRead + Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        if let Some(byte) = this.prefix.take() {
            if buf.is_empty() {
                this.prefix = Some(byte);
                return Poll::Ready(Ok(0));
            }
            buf[0] = byte;
            return Poll::Ready(Ok(1));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S> AsyncWrite for Prefixed<S>
where
    S: AsyncWrite + Unpin,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.as_mut().get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.as_mut().get_mut().inner).poll_flush(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.as_mut().get_mut().inner).poll_close(cx)
    }
}
