use std::ffi::CStr;
use std::io;
use std::mem::{size_of, zeroed};
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use smoltcp::wire::Ipv6Cidr;

use super::{TunDevice, copy_ifname, cvt, open_ctl_socket};

const UTUN_CONTROL_NAME: &[u8] = b"com.apple.net.utun_control\0";
// XNU `bsd/netinet6/in6_var.h`: `_IOW('i', 26, struct in6_aliasreq_64)` (`sizeof == 128`).
const SIOCAIFADDR_IN6: libc::c_ulong = 0x8080_691a;
const ND6_INFINITE_LIFETIME: u32 = u32::MAX;

#[repr(C)]
struct IfAliasReq {
    ifra_name: [libc::c_char; libc::IFNAMSIZ],
    ifra_addr: libc::sockaddr_in,
    ifra_dstaddr: libc::sockaddr_in,
    ifra_mask: libc::sockaddr_in,
}
const _: () = assert!(size_of::<IfAliasReq>() == 64);

#[repr(C)]
struct In6AddrLifetime {
    ia6t_expire: u64,
    ia6t_preferred: u64,
    ia6t_vltime: u32,
    ia6t_pltime: u32,
}

#[repr(C)]
struct In6AliasReq {
    ifra_name: [libc::c_char; libc::IFNAMSIZ],
    ifra_addr: libc::sockaddr_in6,
    ifra_dstaddr: libc::sockaddr_in6,
    ifra_prefixmask: libc::sockaddr_in6,
    ifra_flags: libc::c_int,
    ifra_lifetime: In6AddrLifetime,
}
const _: () = assert!(size_of::<In6AliasReq>() == 128);

pub(super) fn create(
    tun_v4: Ipv4Addr,
    peer_v4: Ipv4Addr,
    tun_v6: Ipv6Cidr,
    mtu: u16,
) -> io::Result<TunDevice> {
    let raw_fd = cvt(unsafe {
        libc::socket(
            libc::PF_SYSTEM,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
            libc::SYSPROTO_CONTROL,
        )
    })?;
    let tun_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    let mut info: libc::ctl_info = unsafe { zeroed() };
    for (dst, &b) in info.ctl_name.iter_mut().zip(UTUN_CONTROL_NAME) {
        *dst = b as libc::c_char;
    }
    cvt(unsafe { libc::ioctl(tun_fd.as_raw_fd(), libc::CTLIOCGINFO, &mut info) })?;

    let sc = libc::sockaddr_ctl {
        sc_len: size_of::<libc::sockaddr_ctl>() as libc::c_uchar,
        sc_family: libc::AF_SYSTEM as libc::c_uchar,
        ss_sysaddr: libc::AF_SYS_CONTROL as u16,
        sc_id: info.ctl_id,
        sc_unit: 0, // Kernel dynamically allocates next free `utunN`.
        sc_reserved: [0; 5],
    };
    cvt(unsafe {
        libc::connect(
            tun_fd.as_raw_fd(),
            (&raw const sc).cast(),
            size_of::<libc::sockaddr_ctl>() as libc::socklen_t,
        )
    })?;

    let mut raw_name = [0 as libc::c_char; libc::IFNAMSIZ];
    let mut name_len = raw_name.len() as libc::socklen_t;
    cvt(unsafe {
        libc::getsockopt(
            tun_fd.as_raw_fd(),
            libc::SYSPROTO_CONTROL,
            libc::UTUN_OPT_IFNAME,
            raw_name.as_mut_ptr().cast(),
            &mut name_len,
        )
    })?;
    let name = unsafe { CStr::from_ptr(raw_name.as_ptr()) }
        .to_string_lossy()
        .into_owned();

    configure_macos(&name, tun_v4, peer_v4, tun_v6, mtu)?;
    TunDevice::new(tun_fd, name, mtu, true)
}

fn configure_macos(
    name: &str,
    tun_v4: Ipv4Addr,
    peer_v4: Ipv4Addr,
    tun_v6: Ipv6Cidr,
    mtu: u16,
) -> io::Result<()> {
    let ctl4 = open_ctl_socket(libc::AF_INET)?;

    // Point-to-point IPv4 (`tun_v4 -> peer_v4`, `/30`).
    let mut alias4: IfAliasReq = unsafe { zeroed() };
    copy_ifname(&mut alias4.ifra_name, name)?;
    alias4.ifra_addr = sockaddr_in(tun_v4);
    alias4.ifra_dstaddr = sockaddr_in(peer_v4);
    alias4.ifra_mask = sockaddr_in(Ipv4Addr::new(255, 255, 255, 252));
    cvt(unsafe { libc::ioctl(ctl4.as_raw_fd(), libc::SIOCAIFADDR, &mut alias4) })?;

    // Interface MTU.
    let mut ifr: libc::ifreq = unsafe { zeroed() };
    copy_ifname(&mut ifr.ifr_name, name)?;
    ifr.ifr_ifru.ifru_mtu = i32::from(mtu);
    cvt(unsafe { libc::ioctl(ctl4.as_raw_fd(), libc::SIOCSIFMTU, &mut ifr) })?;

    // IPv6 address (`SIOCAIFADDR_IN6`).
    let ctl6 = open_ctl_socket(libc::AF_INET6)?;
    let mask_bits = if tun_v6.prefix_len() == 0 {
        0u128
    } else {
        u128::MAX << (128 - tun_v6.prefix_len())
    };
    let mut alias6: In6AliasReq = unsafe { zeroed() };
    copy_ifname(&mut alias6.ifra_name, name)?;
    alias6.ifra_addr = sockaddr_in6(tun_v6.address().octets());
    alias6.ifra_prefixmask = sockaddr_in6(mask_bits.to_be_bytes());
    alias6.ifra_lifetime = In6AddrLifetime {
        ia6t_expire: 0,
        ia6t_preferred: 0,
        ia6t_vltime: ND6_INFINITE_LIFETIME,
        ia6t_pltime: ND6_INFINITE_LIFETIME,
    };
    cvt(unsafe { libc::ioctl(ctl6.as_raw_fd(), SIOCAIFADDR_IN6, &mut alias6) })?;

    // Bring interface UP | RUNNING.
    let mut flags_ifr: libc::ifreq = unsafe { zeroed() };
    copy_ifname(&mut flags_ifr.ifr_name, name)?;
    cvt(unsafe { libc::ioctl(ctl4.as_raw_fd(), libc::SIOCGIFFLAGS, &mut flags_ifr) })?;
    unsafe {
        flags_ifr.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
    }
    cvt(unsafe { libc::ioctl(ctl4.as_raw_fd(), libc::SIOCSIFFLAGS, &mut flags_ifr) })?;
    Ok(())
}

fn sockaddr_in(ip: Ipv4Addr) -> libc::sockaddr_in {
    libc::sockaddr_in {
        sin_len: size_of::<libc::sockaddr_in>() as u8,
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: 0,
        sin_addr: libc::in_addr {
            s_addr: u32::from_ne_bytes(ip.octets()),
        },
        sin_zero: [0; 8],
    }
}

fn sockaddr_in6(octets: [u8; 16]) -> libc::sockaddr_in6 {
    libc::sockaddr_in6 {
        sin6_len: size_of::<libc::sockaddr_in6>() as u8,
        sin6_family: libc::AF_INET6 as libc::sa_family_t,
        sin6_port: 0,
        sin6_flowinfo: 0,
        sin6_addr: libc::in6_addr { s6_addr: octets },
        sin6_scope_id: 0,
    }
}
