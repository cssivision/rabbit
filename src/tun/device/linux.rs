use std::ffi::CStr;
use std::io;
use std::mem::zeroed;
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use smoltcp::wire::Ipv6Cidr;

use super::{TunDevice, copy_ifname, cvt, open_ctl_socket};

pub(super) fn create(
    tun_v4: Ipv4Addr,
    peer_v4: Ipv4Addr,
    tun_v6: Ipv6Cidr,
    mtu: u16,
) -> io::Result<TunDevice> {
    let raw_fd =
        cvt(unsafe { libc::open(c"/dev/net/tun".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) })?;
    let tun_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    let mut ifr: libc::ifreq = unsafe { zeroed() };
    ifr.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short;
    cvt(unsafe { libc::ioctl(tun_fd.as_raw_fd(), libc::TUNSETIFF as _, &mut ifr) })?;

    let name = unsafe { CStr::from_ptr(ifr.ifr_name.as_ptr()) }
        .to_string_lossy()
        .into_owned();

    configure_linux(&name, tun_v4, peer_v4, tun_v6, mtu)?;
    TunDevice::new(tun_fd, name, mtu, false)
}

fn configure_linux(
    name: &str,
    tun_v4: Ipv4Addr,
    peer_v4: Ipv4Addr,
    tun_v6: Ipv6Cidr,
    mtu: u16,
) -> io::Result<()> {
    let ctl4 = open_ctl_socket(libc::AF_INET)?;

    let mut ifr: libc::ifreq = unsafe { zeroed() };
    copy_ifname(&mut ifr.ifr_name, name)?;

    // Point-to-point IPv4 address (`tun_v4 -> peer_v4`, `/30`).
    ifr.ifr_ifru.ifru_addr = sockaddr_v4(tun_v4);
    cvt(unsafe { libc::ioctl(ctl4.as_raw_fd(), libc::SIOCSIFADDR as _, &mut ifr) })?;

    ifr.ifr_ifru.ifru_dstaddr = sockaddr_v4(peer_v4);
    cvt(unsafe { libc::ioctl(ctl4.as_raw_fd(), libc::SIOCSIFDSTADDR as _, &mut ifr) })?;

    ifr.ifr_ifru.ifru_netmask = sockaddr_v4(Ipv4Addr::new(255, 255, 255, 252));
    cvt(unsafe { libc::ioctl(ctl4.as_raw_fd(), libc::SIOCSIFNETMASK as _, &mut ifr) })?;

    // Interface MTU.
    ifr.ifr_ifru.ifru_mtu = i32::from(mtu);
    cvt(unsafe { libc::ioctl(ctl4.as_raw_fd(), libc::SIOCSIFMTU as _, &mut ifr) })?;

    // IPv6 address (`SIOCSIFADDR` on `AF_INET6` uses `in6_ifreq`).
    let ifindex = unsafe { libc::if_nametoindex(ifr.ifr_name.as_ptr()) } as libc::c_int;
    if ifindex <= 0 {
        return Err(io::Error::last_os_error());
    }

    let ctl6 = open_ctl_socket(libc::AF_INET6)?;
    let mut ifr6 = libc::in6_ifreq {
        ifr6_addr: libc::in6_addr {
            s6_addr: tun_v6.address().octets(),
        },
        ifr6_prefixlen: u32::from(tun_v6.prefix_len()),
        ifr6_ifindex: ifindex,
    };
    if let Err(err) =
        cvt(unsafe { libc::ioctl(ctl6.as_raw_fd(), libc::SIOCSIFADDR as _, &mut ifr6) })
        && err.raw_os_error() != Some(libc::EEXIST)
    {
        return Err(err);
    }

    // Bring interface UP | RUNNING.
    let mut flags_ifr: libc::ifreq = unsafe { zeroed() };
    copy_ifname(&mut flags_ifr.ifr_name, name)?;
    cvt(unsafe { libc::ioctl(ctl4.as_raw_fd(), libc::SIOCGIFFLAGS as _, &mut flags_ifr) })?;
    unsafe {
        flags_ifr.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
    }
    cvt(unsafe { libc::ioctl(ctl4.as_raw_fd(), libc::SIOCSIFFLAGS as _, &mut flags_ifr) })?;
    Ok(())
}

fn sockaddr_v4(ip: Ipv4Addr) -> libc::sockaddr {
    let sin = libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: 0,
        sin_addr: libc::in_addr {
            s_addr: u32::from_ne_bytes(ip.octets()),
        },
        sin_zero: [0; 8],
    };
    unsafe { std::mem::transmute::<libc::sockaddr_in, libc::sockaddr>(sin) }
}
