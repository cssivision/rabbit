use std::io;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::task::{Context, Poll};

use awak::io::Async;
use cfg_if::cfg_if;

const AF_HEADER_LEN: usize = 4;
const AF_HEADER_IPV4: [u8; AF_HEADER_LEN] = (libc::AF_INET as u32).to_be_bytes();
const AF_HEADER_IPV6: [u8; AF_HEADER_LEN] = (libc::AF_INET6 as u32).to_be_bytes();

/// Concrete dual-stack Unix TUN device backed by `awak::io::Async<OwnedFd>`.
///
/// Accepts externally managed datagram descriptors (Darwin `utunN` or a `NEPacketTunnelFlow`
/// `AF_UNIX`/`SOCK_DGRAM` `socketpair` bridge) and uses scatter-gather `readv` / `writev` when
/// `af_header` is set (`utunN`) so L3 packets are read and written in place without shifting a
/// 4-byte protocol header.
pub(super) struct Device {
    io: Async<OwnedFd>,
    mtu: u16,
    af_header: bool,
}

impl Device {
    pub(super) fn new(fd: OwnedFd, mtu: u16, af_header: bool) -> io::Result<Self> {
        validate_dgram_socket(fd.as_raw_fd())?;
        Ok(Self {
            io: Async::new(fd)?,
            mtu,
            af_header,
        })
    }

    pub(super) fn mtu(&self) -> u16 {
        self.mtu
    }

    pub(super) fn poll_recv(&self, cx: &mut Context, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        self.io.poll_read_with(cx, |_| self.try_recv(buf))
    }

    pub(super) fn poll_send(&self, cx: &mut Context, pkt: &[u8]) -> Poll<io::Result<()>> {
        self.io
            .poll_write_with(cx, |_| self.try_send_resilient(pkt))
    }

    pub(super) async fn send(&self, pkt: &[u8]) -> io::Result<()> {
        self.io.write_with(|_| self.try_send_resilient(pkt)).await
    }

    fn raw_fd(&self) -> RawFd {
        self.io.get_ref().as_raw_fd()
    }

    fn try_recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty receive buffer",
            ));
        }

        let fd = self.raw_fd();
        loop {
            let mut af = [0u8; AF_HEADER_LEN];
            let rc = if self.af_header {
                let mut iov = [
                    libc::iovec {
                        iov_base: af.as_mut_ptr().cast(),
                        iov_len: AF_HEADER_LEN,
                    },
                    libc::iovec {
                        iov_base: buf.as_mut_ptr().cast(),
                        iov_len: buf.len(),
                    },
                ];
                unsafe { libc::readv(fd, iov.as_mut_ptr(), 2) }
            } else {
                unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) }
            };

            let n = match cvt_ssize(rc) {
                Ok(0) => {
                    log::debug!("dropping empty TUN datagram");
                    continue;
                }
                Ok(n) => n,
                Err(e) if is_transient_recv_error(&e) => {
                    if e.kind() != io::ErrorKind::Interrupted {
                        log::debug!("dropping unreadable TUN frame: {e}");
                    }
                    continue;
                }
                Err(e) => return Err(e),
            };

            if !self.af_header {
                return Ok(n);
            }

            let Some(len) = n.checked_sub(AF_HEADER_LEN).filter(|&len| len > 0) else {
                log::debug!("dropping short TUN frame ({n}B)");
                continue;
            };
            let af_num = u32::from_be_bytes(af) as libc::c_int;
            let version = buf[0] >> 4;
            let valid = (af_num == libc::AF_INET && version == 4)
                || (af_num == libc::AF_INET6 && version == 6);
            if !valid {
                log::debug!(
                    "dropping TUN frame with mismatched AF header (af={af_num}, ver={version})"
                );
                continue;
            }
            return Ok(len);
        }
    }

    fn try_send_resilient(&self, pkt: &[u8]) -> io::Result<()> {
        match self.try_send(pkt) {
            Ok(()) => Ok(()),
            // A full macOS AF_UNIX/SOCK_DGRAM reports ENOBUFS instead of EAGAIN.
            // For the socketpair bridge this is backpressure, not a dropped packet:
            // wait for writability through awak. utun keeps the drop policy below.
            Err(e) if !self.af_header && e.raw_os_error() == Some(libc::ENOBUFS) => {
                Err(io::Error::new(io::ErrorKind::WouldBlock, e))
            }
            Err(e) if is_transient_send_error(&e) => {
                log::debug!("dropping outbound TUN packet ({}B): {e}", pkt.len());
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    fn try_send(&self, pkt: &[u8]) -> io::Result<()> {
        let af = match pkt.first().map(|b| b >> 4) {
            Some(4) => &AF_HEADER_IPV4,
            Some(6) => &AF_HEADER_IPV6,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "packet is neither IPv4 nor IPv6",
                ));
            }
        };

        let fd = self.raw_fd();
        loop {
            let rc = if self.af_header {
                let iov = [
                    libc::iovec {
                        iov_base: af.as_ptr().cast_mut().cast(),
                        iov_len: AF_HEADER_LEN,
                    },
                    libc::iovec {
                        iov_base: pkt.as_ptr().cast_mut().cast(),
                        iov_len: pkt.len(),
                    },
                ];
                unsafe { libc::writev(fd, iov.as_ptr(), 2) }
            } else {
                unsafe { libc::write(fd, pkt.as_ptr().cast(), pkt.len()) }
            };

            match cvt_ssize(rc) {
                Ok(_) => return Ok(()),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    }
}

fn validate_dgram_socket(fd: RawFd) -> io::Result<()> {
    let mut sock_type: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            (&raw mut sock_type).cast(),
            &raw mut len,
        )
    };
    if rc < 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOTSOCK) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TUN descriptor is not a socket",
            ));
        }
        return Err(err);
    }
    if sock_type != libc::SOCK_DGRAM {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TUN descriptor must be a SOCK_DGRAM socket",
        ));
    }

    cfg_if! {
        if #[cfg(target_vendor = "apple")] {
            let one: libc::c_int = 1;
            let _ = unsafe {
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_NOSIGPIPE,
                    (&raw const one).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
        }
    }

    Ok(())
}

fn cvt_ssize(rc: isize) -> io::Result<usize> {
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc as usize)
    }
}

fn is_transient_recv_error(err: &io::Error) -> bool {
    // EAGAIN is intentionally not included: try_recv returns it to awak so the
    // task waits for readability instead of retrying in a synchronous loop.
    matches!(
        err.raw_os_error(),
        Some(libc::EINTR) | Some(libc::ENOBUFS) | Some(libc::ENOMEM)
    )
}

fn is_transient_send_error(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::InvalidInput
        || matches!(
            err.raw_os_error(),
            Some(
                libc::ENOBUFS
                    | libc::ENOMEM
                    | libc::ENOSPC
                    | libc::EMSGSIZE
                    | libc::EHOSTUNREACH
                    | libc::EHOSTDOWN
                    | libc::ENETUNREACH
                    | libc::ENETDOWN
                    | libc::EADDRNOTAVAIL
            )
        )
}

#[cfg(test)]
impl Device {
    /// Creates an unprivileged packet-preserving `AF_UNIX` `SOCK_DGRAM` pair for unit tests.
    pub(super) fn pair(mtu: u16) -> io::Result<(Self, Async<OwnedFd>)> {
        Self::pair_sized(mtu, 256 * 1024)
    }

    pub(super) fn pair_sized(mtu: u16, buf_size: usize) -> io::Result<(Self, Async<OwnedFd>)> {
        use socket2::{Domain, Socket, Type};

        let (a, b) = Socket::pair(Domain::UNIX, Type::DGRAM, None)?;
        for s in [&a, &b] {
            let _ = s.set_recv_buffer_size(buf_size);
            let _ = s.set_send_buffer_size(buf_size);
        }
        let dev = Self::new(OwnedFd::from(a), mtu, false)?;
        let peer = Async::new(OwnedFd::from(b))?;
        Ok((dev, peer))
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::{UnixDatagram, UnixStream};

    use futures_util::future::poll_fn;

    use super::*;

    #[test]
    fn pair_l3_packet_roundtrip() {
        awak::block_on(async {
            let (dev, peer) = Device::pair(1500).unwrap();
            assert_eq!(dev.mtu(), 1500);

            let mut v4_pkt = [0u8; 20];
            v4_pkt[0] = 0x45;
            v4_pkt[19] = 0x99;

            poll_fn(|cx| dev.poll_send(cx, &v4_pkt)).await.unwrap();
            let mut rx = [0u8; 64];
            let n = peer
                .read_with(|fd| {
                    let rc =
                        unsafe { libc::recv(fd.as_raw_fd(), rx.as_mut_ptr().cast(), rx.len(), 0) };
                    cvt_ssize(rc)
                })
                .await
                .unwrap();
            assert_eq!(&rx[..n], &v4_pkt);

            let mut v6_pkt = [0u8; 40];
            v6_pkt[0] = 0x60;
            v6_pkt[39] = 0x42;
            peer.write_with(|fd| {
                let rc =
                    unsafe { libc::send(fd.as_raw_fd(), v6_pkt.as_ptr().cast(), v6_pkt.len(), 0) };
                cvt_ssize(rc)
            })
            .await
            .unwrap();

            let mut out = [0u8; 64];
            let n = poll_fn(|cx| dev.poll_recv(cx, &mut out)).await.unwrap();
            assert_eq!(&out[..n], &v6_pkt);
        });
    }

    #[test]
    fn af_header_scatter_gather_and_invalid_frame_filtering() {
        let (a, b) = UnixDatagram::pair().unwrap();
        let dev = Device::new(OwnedFd::from(a), 1500, true).unwrap();

        // 1. Outbound IPv4 and IPv6 packets prepend 4-byte BE AF header without mutating payload.
        let mut v4_pkt = [0u8; 20];
        v4_pkt[0] = 0x45;
        v4_pkt[12..16].copy_from_slice(&[198, 18, 0, 1]);
        dev.try_send(&v4_pkt).unwrap();

        let mut raw = [0u8; 64];
        let n = b.recv(&mut raw).unwrap();
        assert_eq!(n, 24);
        assert_eq!(
            i32::from_be_bytes(raw[..4].try_into().unwrap()),
            libc::AF_INET
        );
        assert_eq!(&raw[4..24], &v4_pkt);

        let mut v6_pkt = [0u8; 40];
        v6_pkt[0] = 0x60;
        v6_pkt[39] = 0x7f;
        dev.try_send(&v6_pkt).unwrap();
        let n = b.recv(&mut raw).unwrap();
        assert_eq!(n, 44);
        assert_eq!(
            i32::from_be_bytes(raw[..4].try_into().unwrap()),
            libc::AF_INET6
        );
        assert_eq!(&raw[4..44], &v6_pkt);

        // 2. Short, header-only, unknown-AF, and AF/version-mismatched frames are skipped in-loop.
        b.send(&[]).unwrap();
        b.send(&[0x00, 0x02]).unwrap();
        b.send(&AF_HEADER_IPV4).unwrap();

        let mut unknown_af = Vec::from(99u32.to_be_bytes());
        unknown_af.extend_from_slice(&v4_pkt);
        b.send(&unknown_af).unwrap();

        let mut af4_with_v6 = Vec::from(AF_HEADER_IPV4);
        af4_with_v6.extend_from_slice(&v6_pkt);
        b.send(&af4_with_v6).unwrap();

        let mut af6_with_v4 = Vec::from(AF_HEADER_IPV6);
        af6_with_v4.extend_from_slice(&v4_pkt);
        b.send(&af6_with_v4).unwrap();

        let mut valid_v4 = Vec::from(AF_HEADER_IPV4);
        valid_v4.extend_from_slice(&v4_pkt);
        b.send(&valid_v4).unwrap();

        let mut rx_buf = [0xeeu8; 64];
        let n = dev.try_recv(&mut rx_buf).unwrap();
        assert_eq!(n, 20);
        assert_eq!(&rx_buf[..20], &v4_pkt);
    }

    #[test]
    fn rejects_non_dgram_fd_and_survives_empty_and_transient_errors() {
        // 1. Stream sockets and pipes must be rejected synchronously at construction.
        let (s1, _s2) = UnixStream::pair().unwrap();
        let err = Device::new(OwnedFd::from(s1), 1500, false).err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

        let (pipe_rx, _pipe_tx) = io::pipe().unwrap();
        let err = Device::new(OwnedFd::from(pipe_rx), 1500, false)
            .err()
            .unwrap();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

        // 2. Transient send error table includes Darwin utun netif `ENOSPC` alongside `ENOBUFS`.
        assert!(is_transient_send_error(&io::Error::from_raw_os_error(
            libc::ENOSPC
        )));
        assert!(is_transient_send_error(&io::Error::from_raw_os_error(
            libc::ENOBUFS
        )));
        assert!(!is_transient_send_error(&io::Error::from_raw_os_error(
            libc::EBADF
        )));

        // 3. Empty inbound datagrams, empty caller buffers, malformed packets, and oversized
        //    (`EMSGSIZE`) packets never kill `Device` or return `Ok(0)`.
        awak::block_on(async {
            let (dev, peer) = Device::pair_sized(1500, 4096).unwrap();
            assert_eq!(
                dev.try_recv(&mut []).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );

            // Send a 0-byte datagram followed by a valid IPv4 packet on bare L3 mode.
            peer.write_with(|fd| {
                let rc = unsafe { libc::send(fd.as_raw_fd(), std::ptr::null(), 0, 0) };
                cvt_ssize(rc)
            })
            .await
            .unwrap();

            let mut valid = [0u8; 20];
            valid[0] = 0x45;
            valid[19] = 0x5a;
            peer.write_with(|fd| {
                let rc =
                    unsafe { libc::send(fd.as_raw_fd(), valid.as_ptr().cast(), valid.len(), 0) };
                cvt_ssize(rc)
            })
            .await
            .unwrap();

            let mut out = [0u8; 64];
            let n = poll_fn(|cx| dev.poll_recv(cx, &mut out)).await.unwrap();
            assert_eq!(&out[..n], &valid);

            // Outbound malformed and oversized (`EMSGSIZE`) packets are dropped cleanly.
            dev.send(&[0x00, 0x01]).await.unwrap();

            let mut huge = vec![0u8; 256 * 1024];
            huge[0] = 0x45;
            dev.send(&huge).await.unwrap();

            dev.send(&valid).await.unwrap();

            let mut rx = [0u8; 64];
            let n = peer
                .read_with(|fd| {
                    let rc =
                        unsafe { libc::recv(fd.as_raw_fd(), rx.as_mut_ptr().cast(), rx.len(), 0) };
                    cvt_ssize(rc)
                })
                .await
                .unwrap();
            assert_eq!(&rx[..n], &valid);
        });
    }

    #[test]
    fn transient_recv_errors_are_matched_per_errno() {
        for errno in [libc::EINTR, libc::ENOMEM, libc::ENOBUFS] {
            let err = io::Error::from_raw_os_error(errno);
            assert!(
                is_transient_recv_error(&err),
                "errno {errno} must be retried by try_recv"
            );
        }
        for errno in [libc::EAGAIN, libc::EBADF] {
            let err = io::Error::from_raw_os_error(errno);
            assert!(
                !is_transient_recv_error(&err),
                "errno {errno} must not be retried inside try_recv"
            );
        }
    }
}
