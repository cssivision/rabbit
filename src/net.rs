use std::io;
use std::net::SocketAddr;

use awak::net::{TcpListener, UdpSocket};
use socket2::{Domain, Protocol, SockRef, Socket, Type};

/// Outbound/inbound socket buffer for UDP relays (4 MiB).
pub(crate) const SOCKET_BUF_SIZE: usize = 4 * 1024 * 1024;

fn bind_raw_socket(addr: SocketAddr, ty: Type, protocol: Protocol) -> io::Result<Socket> {
    let socket = Socket::new(Domain::for_address(addr), ty, Some(protocol))?;
    if addr.is_ipv6() && addr.ip().is_unspecified() {
        socket.set_only_v6(false)?;
    }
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

pub(crate) fn bind_tcp(addr: SocketAddr) -> io::Result<TcpListener> {
    let socket = bind_raw_socket(addr, Type::STREAM, Protocol::TCP)?;
    socket.listen(1024)?;
    TcpListener::from_std(socket.into())
}

pub(crate) fn bind_udp(addr: SocketAddr) -> io::Result<UdpSocket> {
    let socket = bind_raw_socket(addr, Type::DGRAM, Protocol::UDP)?;
    let _ = socket.set_recv_buffer_size(SOCKET_BUF_SIZE);
    let _ = socket.set_send_buffer_size(SOCKET_BUF_SIZE);
    UdpSocket::from_std(socket.into())
}

pub(crate) fn open_udp_upstream(target: SocketAddr) -> io::Result<UdpSocket> {
    let bind_addr: SocketAddr = if target.is_ipv4() {
        ([0u8; 4], 0).into()
    } else {
        ([0u16; 8], 0).into()
    };
    let std_sock = std::net::UdpSocket::bind(bind_addr)?;
    let sock = SockRef::from(&std_sock);
    let _ = sock.set_recv_buffer_size(SOCKET_BUF_SIZE);
    let _ = sock.set_send_buffer_size(SOCKET_BUF_SIZE);
    let socket = UdpSocket::from_std(std_sock)?;
    socket.connect(target)?;
    Ok(socket)
}

/// Bind an unconnected dual-stack (`IPV6_V6ONLY = false`) upstream UDP socket for Full-Cone NAT.
pub(crate) fn bind_udp_upstream() -> io::Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_only_v6(false)?;
    socket.set_nonblocking(true)?;
    let _ = socket.set_recv_buffer_size(SOCKET_BUF_SIZE);
    let _ = socket.set_send_buffer_size(SOCKET_BUF_SIZE);
    let addr = SocketAddr::from(([0u16; 8], 0));
    socket.bind(&addr.into())?;
    UdpSocket::from_std(socket.into())
}
