use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use smoltcp::phy::{Checksum, ChecksumCapabilities};
use smoltcp::wire::{
    Icmpv4DstUnreachable, Icmpv4Packet, Icmpv4Repr, Icmpv6DstUnreachable, Icmpv6Packet, Icmpv6Repr,
    IpAddress, IpProtocol, Ipv4Packet, Ipv4Repr, Ipv6Packet, Ipv6Repr, TcpPacket, UdpPacket,
    UdpRepr,
};

use crate::consts;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) struct FlowKey {
    pub(super) src: SocketAddr,
    pub(super) dst: SocketAddr,
}

pub(super) enum Packet<'a> {
    Drop,
    Udp(Datagram<'a>),
    TcpOrIcmp { syn: Option<FlowKey> },
}

impl<'a> Packet<'a> {
    pub(super) fn parse(pkt: &'a [u8], v4_broadcast: Option<Ipv4Addr>) -> Self {
        try_parse(pkt, v4_broadcast).unwrap_or(Self::Drop)
    }
}

#[derive(Clone, Copy)]
pub(super) struct Datagram<'a> {
    pub(super) raw: &'a [u8],
    pub(super) src: SocketAddr,
    pub(super) dst: SocketAddr,
    pub(super) payload: &'a [u8],
}

impl<'a> Datagram<'a> {
    pub(super) fn flow(&self) -> FlowKey {
        FlowKey {
            src: self.src,
            dst: self.dst,
        }
    }

    pub(super) fn encode(
        src: SocketAddr,
        dst: SocketAddr,
        payload: &[u8],
        out: &mut Vec<u8>,
    ) -> io::Result<()> {
        let caps = ChecksumCapabilities::default();
        let udp_repr = UdpRepr {
            src_port: src.port(),
            dst_port: dst.port(),
        };
        let udp_len = udp_repr.header_len() + payload.len();
        if udp_len > usize::from(u16::MAX) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "UDP datagram exceeds maximum IP payload length",
            ));
        }

        match (src, dst) {
            (SocketAddr::V4(s4), SocketAddr::V4(d4)) => {
                let ip_repr = Ipv4Repr {
                    src_addr: *s4.ip(),
                    dst_addr: *d4.ip(),
                    next_header: IpProtocol::Udp,
                    payload_len: udp_len,
                    hop_limit: consts::TUN_DEFAULT_HOP_LIMIT,
                };
                let total = ip_repr.buffer_len() + udp_len;
                if total > usize::from(u16::MAX) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "IPv4 UDP packet exceeds 65535 bytes",
                    ));
                }
                out.clear();
                out.resize(total, 0);
                let mut ip_pkt = Ipv4Packet::new_unchecked(out.as_mut_slice());
                ip_repr.emit(&mut ip_pkt, &caps);
                let mut udp_pkt = UdpPacket::new_unchecked(ip_pkt.payload_mut());
                udp_repr.emit(
                    &mut udp_pkt,
                    &IpAddress::Ipv4(*s4.ip()),
                    &IpAddress::Ipv4(*d4.ip()),
                    payload.len(),
                    |buf| buf.copy_from_slice(payload),
                    &caps,
                );
                Ok(())
            }
            (SocketAddr::V6(s6), SocketAddr::V6(d6)) => {
                let ip_repr = Ipv6Repr {
                    src_addr: *s6.ip(),
                    dst_addr: *d6.ip(),
                    next_header: IpProtocol::Udp,
                    payload_len: udp_len,
                    hop_limit: consts::TUN_DEFAULT_HOP_LIMIT,
                };
                let total = ip_repr.buffer_len() + udp_len;
                out.clear();
                out.resize(total, 0);
                let mut ip_pkt = Ipv6Packet::new_unchecked(out.as_mut_slice());
                ip_repr.emit(&mut ip_pkt);
                let mut udp_pkt = UdpPacket::new_unchecked(ip_pkt.payload_mut());
                udp_repr.emit(
                    &mut udp_pkt,
                    &IpAddress::Ipv6(*s6.ip()),
                    &IpAddress::Ipv6(*d6.ip()),
                    payload.len(),
                    |buf| buf.copy_from_slice(payload),
                    &caps,
                );
                Ok(())
            }
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "mismatched IP families in Datagram::encode",
            )),
        }
    }
}

fn try_parse<'a>(pkt: &'a [u8], v4_broadcast: Option<Ipv4Addr>) -> Option<Packet<'a>> {
    match pkt.first()? >> 4 {
        4 => {
            let ip = Ipv4Packet::new_checked(pkt).ok()?;
            let (src, dst) = (ip.src_addr(), ip.dst_addr());
            if is_non_unicast_v4(src, v4_broadcast) || is_non_unicast_v4(dst, v4_broadcast) {
                return None;
            }
            let unfragmented = !ip.more_frags() && ip.frag_offset() == 0;
            match ip.next_header() {
                IpProtocol::Udp if unfragmented => {
                    parse_udp(pkt, ip.payload(), IpAddr::V4(src), IpAddr::V4(dst)).map(Packet::Udp)
                }
                IpProtocol::Tcp => Some(Packet::TcpOrIcmp {
                    syn: unfragmented
                        .then(|| extract_tcp_syn(ip.payload(), IpAddr::V4(src), IpAddr::V4(dst)))
                        .flatten(),
                }),
                IpProtocol::Icmp => Some(Packet::TcpOrIcmp { syn: None }),
                _ => None,
            }
        }
        6 => {
            let ip = Ipv6Packet::new_checked(pkt).ok()?;
            let (src, dst) = (ip.src_addr(), ip.dst_addr());
            if is_non_unicast_v6(src) || is_non_unicast_v6(dst) {
                return None;
            }
            match ip.next_header() {
                IpProtocol::Udp => {
                    parse_udp(pkt, ip.payload(), IpAddr::V6(src), IpAddr::V6(dst)).map(Packet::Udp)
                }
                IpProtocol::Tcp => Some(Packet::TcpOrIcmp {
                    syn: extract_tcp_syn(ip.payload(), IpAddr::V6(src), IpAddr::V6(dst)),
                }),
                IpProtocol::Icmpv6 => Some(Packet::TcpOrIcmp { syn: None }),
                _ => None,
            }
        }
        _ => None,
    }
}

fn parse_udp<'a>(
    raw: &'a [u8],
    l4: &'a [u8],
    src_ip: IpAddr,
    dst_ip: IpAddr,
) -> Option<Datagram<'a>> {
    const UDP_HEADER_LEN: u16 = 8;

    let udp = UdpPacket::new_checked(l4).ok()?;
    if udp.len() < UDP_HEADER_LEN || udp.dst_port() == 0 {
        return None;
    }
    Some(Datagram {
        raw,
        src: SocketAddr::new(src_ip, udp.src_port()),
        dst: SocketAddr::new(dst_ip, udp.dst_port()),
        payload: udp.payload(),
    })
}

pub(super) fn encode_icmp_unreachable(orig_pkt: &[u8], out: &mut Vec<u8>) -> bool {
    try_encode_icmp_unreachable(orig_pkt, out).is_some()
}

fn try_encode_icmp_unreachable(orig_pkt: &[u8], out: &mut Vec<u8>) -> Option<()> {
    let mut caps = ChecksumCapabilities::default();
    caps.ipv4 = Checksum::Tx;
    match orig_pkt.first()? >> 4 {
        4 => {
            let orig_ip = Ipv4Packet::new_checked(orig_pkt).ok()?;
            let orig_repr = Ipv4Repr::parse(&orig_ip, &caps).ok()?;
            let quoted = &orig_ip.payload()[..orig_ip.payload().len().min(8)];
            let icmp_repr = Icmpv4Repr::DstUnreachable {
                reason: Icmpv4DstUnreachable::PortUnreachable,
                header: orig_repr,
                data: quoted,
            };
            let outer_ip = Ipv4Repr {
                src_addr: orig_repr.dst_addr,
                dst_addr: orig_repr.src_addr,
                next_header: IpProtocol::Icmp,
                payload_len: icmp_repr.buffer_len(),
                hop_limit: consts::TUN_DEFAULT_HOP_LIMIT,
            };
            out.clear();
            out.resize(outer_ip.buffer_len() + icmp_repr.buffer_len(), 0);
            let mut ip_pkt = Ipv4Packet::new_unchecked(out.as_mut_slice());
            outer_ip.emit(&mut ip_pkt, &caps);
            let mut icmp_pkt = Icmpv4Packet::new_unchecked(ip_pkt.payload_mut());
            icmp_repr.emit(&mut icmp_pkt, &caps);
            Some(())
        }
        6 => {
            let orig_ip = Ipv6Packet::new_checked(orig_pkt).ok()?;
            let orig_repr = Ipv6Repr::parse(&orig_ip).ok()?;
            let quoted = &orig_ip.payload()[..orig_ip.payload().len().min(64)];
            let icmp_repr = Icmpv6Repr::DstUnreachable {
                reason: Icmpv6DstUnreachable::PortUnreachable,
                header: orig_repr,
                data: quoted,
            };
            let outer_ip = Ipv6Repr {
                src_addr: orig_repr.dst_addr,
                dst_addr: orig_repr.src_addr,
                next_header: IpProtocol::Icmpv6,
                payload_len: icmp_repr.buffer_len(),
                hop_limit: consts::TUN_DEFAULT_HOP_LIMIT,
            };
            out.clear();
            out.resize(outer_ip.buffer_len() + icmp_repr.buffer_len(), 0);
            let mut ip_pkt = Ipv6Packet::new_unchecked(out.as_mut_slice());
            outer_ip.emit(&mut ip_pkt);
            let mut icmp_pkt = Icmpv6Packet::new_unchecked(ip_pkt.payload_mut());
            icmp_repr.emit(
                &orig_repr.dst_addr,
                &orig_repr.src_addr,
                &mut icmp_pkt,
                &caps,
            );
            Some(())
        }
        _ => None,
    }
}

pub(super) fn to_smol_ip(ip: IpAddr) -> IpAddress {
    match ip {
        IpAddr::V4(v4) => IpAddress::Ipv4(v4),
        IpAddr::V6(v6) => IpAddress::Ipv6(v6),
    }
}

fn is_non_unicast_v4(ip: Ipv4Addr, subnet_bcast: Option<Ipv4Addr>) -> bool {
    ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || ip.is_broadcast()
        || subnet_bcast == Some(ip)
}

fn is_non_unicast_v6(ip: Ipv6Addr) -> bool {
    ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || ip.is_unicast_link_local()
        || ip.to_ipv4_mapped().is_some()
}

fn extract_tcp_syn(l4: &[u8], src_ip: IpAddr, dst_ip: IpAddr) -> Option<FlowKey> {
    let tcp = TcpPacket::new_checked(l4).ok()?;
    (tcp.syn() && !tcp.ack() && !tcp.rst() && tcp.dst_port() != 0).then(|| FlowKey {
        src: SocketAddr::new(src_ip, tcp.src_port()),
        dst: SocketAddr::new(dst_ip, tcp.dst_port()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_udp_accepts_tx_unverified_and_rejects_invalid_headers() {
        let mut pkt = Vec::new();
        let src4 = SocketAddr::from((Ipv4Addr::new(198, 18, 0, 1), 50_000));
        let dst4 = SocketAddr::from((Ipv4Addr::new(198, 18, 0, 2), 53));
        Datagram::encode(src4, dst4, b"ping", &mut pkt).unwrap();
        // Zero IPv4 & UDP checksums as seen on local in-memory `utun` interfaces.
        pkt[10..12].fill(0);
        pkt[26..28].fill(0);
        match Packet::parse(&pkt, None) {
            Packet::Udp(dgram) => {
                assert_eq!(dgram.src, src4);
                assert_eq!(dgram.dst, dst4);
                assert_eq!(dgram.payload, b"ping");
            }
            _ => panic!("expected valid UDP datagram"),
        }

        // Malformed UDP length (< 8) must be dropped without panicking.
        let mut short_len = pkt.clone();
        short_len[24..26].copy_from_slice(&4u16.to_be_bytes());
        assert!(matches!(Packet::parse(&short_len, None), Packet::Drop));

        // Destination port 0 must be dropped symmetrically with TCP SYN.
        let mut zero_port = pkt;
        zero_port[22..24].fill(0);
        assert!(matches!(Packet::parse(&zero_port, None), Packet::Drop));
    }
}
