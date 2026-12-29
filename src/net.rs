use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroU32;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use awak::io::Async;
use awak::net::{TcpListener, TcpStream, UdpSocket};
use socket2::{Domain, Protocol, Socket, Type};

const SOCKET_BUF_SIZE: usize = 4 * 1024 * 1024;

fn bind_socket(addr: SocketAddr, ty: Type, protocol: Protocol) -> io::Result<Socket> {
    let socket = Socket::new(Domain::for_address(addr), ty, Some(protocol))?;
    if addr.is_ipv6() && addr.ip().is_unspecified() {
        socket.set_only_v6(false)?;
    }
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    Ok(socket)
}

pub(crate) fn bind_tcp(addr: SocketAddr) -> io::Result<TcpListener> {
    let socket = bind_socket(addr, Type::STREAM, Protocol::TCP)?;
    socket.listen(1024)?;
    TcpListener::from_std(socket.into())
}

pub(crate) fn bind_udp(addr: SocketAddr) -> io::Result<UdpSocket> {
    let socket = bind_socket(addr, Type::DGRAM, Protocol::UDP)?;
    let _ = socket.set_recv_buffer_size(SOCKET_BUF_SIZE);
    let _ = socket.set_send_buffer_size(SOCKET_BUF_SIZE);
    UdpSocket::from_std(socket.into())
}

/// Controls optional physical-interface binding (`IP_BOUND_IF` / `SO_BINDTOIFINDEX`)
/// for client outbound sockets, packing `(generation: u32, ifindex: u32)` into a single atomic.
#[derive(Clone)]
pub(crate) struct Connector(Arc<AtomicU64>);

impl Connector {
    /// Unbound outbound mode used when TUN routing is not active.
    pub(crate) fn direct() -> Self {
        Self(Arc::new(AtomicU64::new(0)))
    }

    fn snapshot(&self) -> (Option<NonZeroU32>, u32) {
        let raw = self.0.load(Ordering::Acquire);
        (NonZeroU32::new(raw as u32), (raw >> 32) as u32)
    }

    pub(crate) fn generation(&self) -> u32 {
        self.snapshot().1
    }

    /// Updates the bound physical interface index and increments `generation` if changed.
    #[allow(dead_code)] // Driven by `src/tun/route.rs` in Module 5.
    pub(crate) fn set_interface_index(&self, index: Option<NonZeroU32>) -> bool {
        let next_idx = index.map_or(0, NonZeroU32::get);
        self.0
            .try_update(Ordering::AcqRel, Ordering::Acquire, |raw| {
                if raw as u32 == next_idx {
                    None
                } else {
                    let next_gen = ((raw >> 32) as u32).wrapping_add(1);
                    Some((u64::from(next_gen) << 32) | u64::from(next_idx))
                }
            })
            .is_ok()
    }

    pub(crate) async fn connect_tcp(&self, target: SocketAddr) -> io::Result<TcpStream> {
        let target = canonical_addr(target);
        let (index, _) = self.snapshot();
        if index.is_none() || target.ip().is_loopback() {
            return TcpStream::connect(target).await;
        }

        let socket = Socket::new(
            Domain::for_address(target),
            Type::STREAM,
            Some(Protocol::TCP),
        )?;
        apply_device_index(&socket, index, target)?;
        connect_bound_tcp(socket, target).await
    }

    pub(crate) fn connect_udp(&self, target: SocketAddr) -> io::Result<UdpSocket> {
        self.connect_udp_tagged(target).map(|(udp, _)| udp)
    }

    /// Creates a connected outbound UDP socket together with the exact `generation` snapshot
    /// whose interface index was applied to it.
    pub(crate) fn connect_udp_tagged(&self, target: SocketAddr) -> io::Result<(UdpSocket, u32)> {
        let target = canonical_addr(target);
        let (udp, generation) = self.bind_udp_for(target.is_ipv4(), target.ip().is_loopback())?;
        udp.connect(target)?;
        Ok((udp, generation))
    }

    /// Creates an unconnected outbound UDP socket together with the exact `generation` snapshot
    /// whose interface index was applied to it (used for Full-Cone `DIRECT` NAT sessions).
    pub(crate) fn bind_udp_tagged(&self, ipv4: bool) -> io::Result<(UdpSocket, u32)> {
        self.bind_udp_for(ipv4, false)
    }

    fn bind_udp_for(&self, ipv4: bool, exempt_bind: bool) -> io::Result<(UdpSocket, u32)> {
        let (index, generation) = self.snapshot();
        let local = if ipv4 {
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
        } else {
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
        };
        let socket = Socket::new(Domain::for_address(local), Type::DGRAM, Some(Protocol::UDP))?;
        if !exempt_bind && let Some(index) = index {
            if ipv4 {
                socket.bind_device_by_index_v4(Some(index))?;
            } else {
                socket.bind_device_by_index_v6(Some(index))?;
            }
        }
        socket.set_nonblocking(true)?;
        socket.bind(&local.into())?;
        let _ = socket.set_recv_buffer_size(SOCKET_BUF_SIZE);
        let _ = socket.set_send_buffer_size(SOCKET_BUF_SIZE);
        let udp = UdpSocket::from_std(socket.into())?;
        Ok((udp, generation))
    }
}

impl dns_resolver::Connector for Connector {
    fn connect_udp(&self, addr: SocketAddr) -> io::Result<UdpSocket> {
        self.connect_udp(addr)
    }

    fn connect_tcp(&self, addr: SocketAddr) -> impl Future<Output = io::Result<TcpStream>> + Send {
        self.connect_tcp(addr)
    }
}

fn canonical_addr(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(addr.ip().to_canonical(), addr.port())
}

fn apply_device_index(
    socket: &Socket,
    index: Option<NonZeroU32>,
    target: SocketAddr,
) -> io::Result<()> {
    let Some(index) = index else {
        return Ok(());
    };
    if target.ip().is_loopback() {
        return Ok(());
    }
    if target.is_ipv4() {
        socket.bind_device_by_index_v4(Some(index))?;
    } else {
        socket.bind_device_by_index_v6(Some(index))?;
    }
    Ok(())
}

async fn connect_bound_tcp(socket: Socket, target: SocketAddr) -> io::Result<TcpStream> {
    socket.set_nonblocking(true)?;
    match socket.connect(&target.into()) {
        Ok(()) => {}
        #[cfg(unix)]
        Err(err) if err.raw_os_error() == Some(libc::EINPROGRESS) => {}
        Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
        Err(err) => return Err(err),
    }

    let stream = Async::new(std::net::TcpStream::from(socket))?;
    stream.writable().await?;
    if let Some(err) = stream.get_ref().take_error()? {
        return Err(err);
    }
    TcpStream::from_std(stream.into_inner()?)
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use futures_util::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[test]
    fn generation_bumps_only_when_interface_changes() {
        let connector = Connector::direct();
        assert_eq!(connector.snapshot(), (None, 0));

        assert!(!connector.set_interface_index(None));
        assert_eq!(connector.snapshot(), (None, 0));

        let idx2 = NonZeroU32::new(2);
        assert!(connector.set_interface_index(idx2));
        assert_eq!(connector.snapshot(), (idx2, 1));

        assert!(!connector.set_interface_index(idx2));
        assert_eq!(connector.snapshot(), (idx2, 1));

        let idx5 = NonZeroU32::new(5);
        assert!(connector.set_interface_index(idx5));
        assert_eq!(connector.snapshot(), (idx5, 2));

        assert!(connector.set_interface_index(None));
        assert_eq!(connector.snapshot(), (None, 3));
    }

    #[test]
    fn loopback_exempts_invalid_interface_while_public_targets_bind() {
        awak::block_on(async {
            let listener = bind_tcp((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
            let tcp_local = listener.local_addr().unwrap();

            let connector = Connector::direct();
            connector.set_interface_index(NonZeroU32::new(999_999));

            // IPv4, IPv6, and IPv4-mapped IPv6 loopback targets bypass device binding.
            let _accepted = awak::spawn(async move { listener.accept().await.unwrap() });
            let _stream = connector.connect_tcp(tcp_local).await.unwrap();
            let _udp_v4 = connector
                .connect_udp((Ipv4Addr::LOCALHOST, 9000).into())
                .unwrap();
            let _udp_v6 = connector
                .connect_udp((Ipv6Addr::LOCALHOST, 9000).into())
                .unwrap();
            let mapped = IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped());
            let udp_mapped = connector.connect_udp((mapped, 9000).into()).unwrap();
            assert!(udp_mapped.local_addr().unwrap().is_ipv4());

            // Non-loopback targets attempt kernel device binding with bogus index 999_999 and fail.
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            {
                let mapped_pub = IpAddr::V6(Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped());
                assert!(
                    connector
                        .connect_udp((Ipv4Addr::new(192, 0, 2, 1), 9000).into())
                        .is_err()
                );
                assert!(connector.connect_udp((mapped_pub, 9000).into()).is_err());
                assert!(
                    connector
                        .connect_tcp((Ipv4Addr::new(192, 0, 2, 1), 443).into())
                        .await
                        .is_err()
                );
            }
        });
    }

    #[test]
    fn connect_bound_tcp_completes_handshake_and_propagates_refused() {
        awak::block_on(async {
            let listener = bind_tcp((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
            let addr = listener.local_addr().unwrap();

            let server = awak::spawn(async move {
                let (mut peer, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 4];
                peer.read_exact(&mut buf).await.unwrap();
                peer.write_all(&buf).await.unwrap();
            });

            let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
            let mut client = connect_bound_tcp(socket, addr).await.unwrap();
            client.write_all(b"ping").await.unwrap();
            let mut echo = [0u8; 4];
            client.read_exact(&mut echo).await.unwrap();
            assert_eq!(&echo, b"ping");
            server.await;

            // Listener dropped -> closed port must surface ECONNREFUSED via SO_ERROR.
            let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
            let err = connect_bound_tcp(socket, addr).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);
        });
    }
}
