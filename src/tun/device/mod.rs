#[cfg(target_os = "linux")]
#[path = "linux.rs"]
mod sys;
#[cfg(target_os = "macos")]
#[path = "macos.rs"]
mod sys;
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
mod sys {
    use super::*;

    pub(super) fn create(
        _tun_v4: Ipv4Addr,
        _peer_v4: Ipv4Addr,
        _tun_v6: Ipv6Cidr,
        _mtu: u16,
    ) -> io::Result<TunDevice> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "TUN device creation is only supported on Linux and macOS",
        ))
    }
}

use std::io;
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::task::{Context, Poll};

use awak::io::Async;
use smoltcp::wire::Ipv6Cidr;

/// Concrete dual-stack Unix TUN device backed by `awak::io::Async<OwnedFd>`.
///
/// Uses scatter-gather `readv` / `writev` when `af_header` is set (macOS `utunN`) so L3 packets
/// are read and written in place without shifting a 4-byte protocol header.
pub(super) struct TunDevice {
    io: Async<OwnedFd>,
    name: String,
    mtu: u16,
    af_header: bool,
}

impl TunDevice {
    pub(super) fn create(
        tun_v4: Ipv4Addr,
        peer_v4: Ipv4Addr,
        tun_v6: Ipv6Cidr,
        mtu: u16,
    ) -> io::Result<Self> {
        sys::create(tun_v4, peer_v4, tun_v6, mtu)
    }

    fn new(fd: OwnedFd, name: String, mtu: u16, af_header: bool) -> io::Result<Self> {
        Ok(Self {
            io: Async::new(fd)?,
            name,
            mtu,
            af_header,
        })
    }

    /// Creates an unprivileged packet-preserving `AF_UNIX` `SOCK_DGRAM` pair for unit tests.
    #[cfg(test)]
    pub(super) fn pair(mtu: u16) -> io::Result<(Self, Async<OwnedFd>)> {
        Self::pair_sized(mtu, 256 * 1024)
    }

    #[cfg(test)]
    pub(super) fn pair_sized(mtu: u16, buf_size: usize) -> io::Result<(Self, Async<OwnedFd>)> {
        use socket2::{Domain, Socket, Type};

        let (a, b) = Socket::pair(Domain::UNIX, Type::DGRAM, None)?;
        for s in [&a, &b] {
            let _ = s.set_recv_buffer_size(buf_size);
            let _ = s.set_send_buffer_size(buf_size);
        }
        let dev = Self::new(OwnedFd::from(a), "utun-test0".to_owned(), mtu, false)?;
        let peer = Async::new(OwnedFd::from(b))?;
        Ok((dev, peer))
    }

    pub(super) fn name(&self) -> &str {
        &self.name
    }

    pub(super) fn mtu(&self) -> u16 {
        self.mtu
    }

    pub(super) fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let af_header = self.af_header;
        self.io
            .poll_read_with(cx, |fd| raw_recv(fd.as_raw_fd(), buf, af_header))
    }

    pub(super) fn poll_send(&self, cx: &mut Context<'_>, pkt: &[u8]) -> Poll<io::Result<()>> {
        let af_header = self.af_header;
        self.io
            .poll_write_with(cx, |fd| raw_send(fd.as_raw_fd(), pkt, af_header))
    }

    pub(super) async fn send(&self, pkt: &[u8]) -> io::Result<()> {
        let af_header = self.af_header;
        self.io
            .write_with(|fd| raw_send(fd.as_raw_fd(), pkt, af_header))
            .await
    }
}

fn cvt_ssize(rc: isize) -> io::Result<usize> {
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc as usize)
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn cvt(rc: libc::c_int) -> io::Result<libc::c_int> {
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc)
    }
}

fn raw_recv(fd: RawFd, buf: &mut [u8], af_header: bool) -> io::Result<usize> {
    loop {
        let rc = if af_header {
            let mut af = [0u8; 4];
            let mut iov = [
                libc::iovec {
                    iov_base: af.as_mut_ptr().cast(),
                    iov_len: 4,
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

        match cvt_ssize(rc) {
            Ok(n) if af_header => return Ok(n.saturating_sub(4)),
            Ok(n) => return Ok(n),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

fn raw_send(fd: RawFd, pkt: &[u8], af_header: bool) -> io::Result<()> {
    let af_num: i32 = match pkt.first().map(|b| b >> 4) {
        Some(4) => libc::AF_INET,
        Some(6) => libc::AF_INET6,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "packet is neither IPv4 nor IPv6",
            ));
        }
    };

    loop {
        let rc = if af_header {
            let af = (af_num as u32).to_be_bytes();
            let mut iov = [
                libc::iovec {
                    iov_base: af.as_ptr().cast_mut().cast(),
                    iov_len: 4,
                },
                libc::iovec {
                    iov_base: pkt.as_ptr().cast_mut().cast(),
                    iov_len: pkt.len(),
                },
            ];
            unsafe { libc::writev(fd, iov.as_mut_ptr(), 2) }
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

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn open_ctl_socket(domain: libc::c_int) -> io::Result<OwnedFd> {
    let fd = cvt(unsafe { libc::socket(domain, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) })?;
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn copy_ifname(dst: &mut [libc::c_char; libc::IFNAMSIZ], name: &str) -> io::Result<()> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() >= libc::IFNAMSIZ {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid TUN interface name {name:?}"),
        ));
    }
    dst.fill(0);
    for (slot, &b) in dst.iter_mut().zip(bytes) {
        *slot = b as libc::c_char;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixDatagram;

    use futures_util::future::poll_fn;

    use super::*;

    #[test]
    fn pair_l3_packet_roundtrip() {
        awak::block_on(async {
            let (dev, peer) = TunDevice::pair(1500).unwrap();
            assert_eq!(dev.name(), "utun-test0");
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
                    if rc < 0 {
                        Err(io::Error::last_os_error())
                    } else {
                        Ok(rc as usize)
                    }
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
                if rc < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(rc as usize)
                }
            })
            .await
            .unwrap();

            let mut out = [0u8; 64];
            let n = poll_fn(|cx| dev.poll_recv(cx, &mut out)).await.unwrap();
            assert_eq!(&out[..n], &v6_pkt);
        });
    }

    #[test]
    fn af_header_scatter_gather_roundtrip() {
        let (a, b) = UnixDatagram::pair().unwrap();
        let dev = TunDevice::new(OwnedFd::from(a), "utun-sim".to_string(), 1500, true).unwrap();
        let fd = dev.io.get_ref().as_raw_fd();

        // 1. Outbound IPv4 and IPv6 packets prepend 4-byte BE AF header without mutating payload.
        let mut v4_pkt = [0u8; 20];
        v4_pkt[0] = 0x45;
        v4_pkt[12..16].copy_from_slice(&[198, 18, 0, 1]);
        raw_send(fd, &v4_pkt, true).unwrap();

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
        raw_send(fd, &v6_pkt, true).unwrap();
        let n = b.recv(&mut raw).unwrap();
        assert_eq!(n, 44);
        assert_eq!(
            i32::from_be_bytes(raw[..4].try_into().unwrap()),
            libc::AF_INET6
        );
        assert_eq!(&raw[4..44], &v6_pkt);

        // 2. Inbound short frame (< 4 bytes) is safely discarded as 0 bytes.
        b.send(&[0x00, 0x02]).unwrap();
        let mut rx_buf = [0xeeu8; 64];
        assert_eq!(raw_recv(fd, &mut rx_buf, true).unwrap(), 0);

        // 3. Inbound frame strips 4-byte AF header via `readv` directly into `rx_buf[..n]`.
        let mut framed = Vec::with_capacity(24);
        framed.extend_from_slice(&(libc::AF_INET as u32).to_be_bytes());
        framed.extend_from_slice(&v4_pkt);
        b.send(&framed).unwrap();

        let n = raw_recv(fd, &mut rx_buf, true).unwrap();
        assert_eq!(n, 20);
        assert_eq!(&rx_buf[..20], &v4_pkt);
    }
}
