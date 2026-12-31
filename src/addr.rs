use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;

use bytes::BufMut;
use futures_util::{AsyncRead, AsyncReadExt};

use crate::consts;

/// SOCKS5 target address (`[atyp][addr][port]`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Address {
    Socket(SocketAddr),
    Domain(String, u16),
}

impl Address {
    pub fn from_host_port(host: &str, port: u16) -> io::Result<Self> {
        if let Ok(ip) = IpAddr::from_str(host) {
            return Ok(Self::Socket(SocketAddr::new(ip, port)));
        }
        if host.is_empty() || host.len() > u8::MAX as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid domain length",
            ));
        }
        Ok(Self::Domain(host.to_owned(), port))
    }

    pub fn port(&self) -> u16 {
        match self {
            Self::Socket(addr) => addr.port(),
            Self::Domain(_, port) => *port,
        }
    }

    pub(crate) async fn resolve(&self) -> io::Result<SocketAddr> {
        match self {
            Self::Socket(addr) => Ok(*addr),
            Self::Domain(host, port) => {
                let ip = crate::resolver::resolve(host).await?;
                Ok(SocketAddr::new(ip, *port))
            }
        }
    }

    /// Wire byte length written by [`Self::encode`].
    pub fn encoded_len(&self) -> usize {
        match self {
            Self::Socket(SocketAddr::V4(_)) => 1 + 4 + 2,
            Self::Socket(SocketAddr::V6(_)) => 1 + 16 + 2,
            Self::Domain(host, _) => 1 + 1 + host.len() + 2,
        }
    }

    /// Encode this address in SOCKS5 wire format (`[atyp][addr][port]`) into `dst`.
    pub fn encode(&self, dst: &mut impl BufMut) {
        match self {
            Self::Socket(SocketAddr::V4(v4)) => {
                dst.put_u8(consts::ATYP_IPV4);
                dst.put_slice(&v4.ip().octets());
                dst.put_u16(v4.port());
            }
            Self::Socket(SocketAddr::V6(v6)) => {
                dst.put_u8(consts::ATYP_IPV6);
                dst.put_slice(&v6.ip().octets());
                dst.put_u16(v6.port());
            }
            Self::Domain(host, port) => {
                dst.put_u8(consts::ATYP_DOMAIN);
                dst.put_u8(host.len() as u8);
                dst.put_slice(host.as_bytes());
                dst.put_u16(*port);
            }
        }
    }

    /// Decode a SOCKS5 address prefix from `buf`, returning `(consumed_len, Address)`.
    pub fn decode(buf: &[u8]) -> io::Result<(usize, Self)> {
        let Some((&atyp, rest)) = buf.split_first() else {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "empty address",
            ));
        };
        match atyp {
            consts::ATYP_IPV4 => {
                let Some(chunk) = rest.first_chunk::<6>() else {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short ipv4"));
                };
                let [a, b, c, d, p0, p1] = *chunk;
                let ip = Ipv4Addr::new(a, b, c, d);
                let port = u16::from_be_bytes([p0, p1]);
                Ok((7, Self::Socket(SocketAddr::from((ip, port)))))
            }
            consts::ATYP_IPV6 => {
                let Some(chunk) = rest.first_chunk::<18>() else {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short ipv6"));
                };
                let [octets @ .., p0, p1] = *chunk;
                let ip = Ipv6Addr::from(octets);
                let port = u16::from_be_bytes([p0, p1]);
                Ok((19, Self::Socket(SocketAddr::from((ip, port)))))
            }
            consts::ATYP_DOMAIN => {
                let Some((&len, tail)) = rest.split_first() else {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short domain"));
                };
                if len == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "empty domain name",
                    ));
                }
                let len = usize::from(len);
                let Some((raw_domain, after)) = tail.split_at_checked(len) else {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short domain"));
                };
                let Some(port_bytes) = after.first_chunk::<2>() else {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short domain"));
                };
                let host = std::str::from_utf8(raw_domain).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "hostname contains invalid utf8")
                })?;
                let port = u16::from_be_bytes(*port_bytes);
                Ok((2 + len + 2, Self::Domain(host.to_owned(), port)))
            }
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported address type {other}"),
            )),
        }
    }

    /// Read a SOCKS5 address from an async stream, returning its verbatim wire bytes and value.
    pub async fn read<R>(reader: &mut R) -> io::Result<(Vec<u8>, Self)>
    where
        R: AsyncRead + Unpin + ?Sized,
    {
        let mut prefix = [0u8; 2];
        reader.read_exact(&mut prefix[..1]).await?;

        let (head_len, total) = match prefix[0] {
            consts::ATYP_IPV4 => (1, 1 + 6),
            consts::ATYP_IPV6 => (1, 1 + 18),
            consts::ATYP_DOMAIN => {
                reader.read_exact(&mut prefix[1..2]).await?;
                if prefix[1] == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "empty domain name",
                    ));
                }
                (2, 2 + usize::from(prefix[1]) + 2)
            }
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unsupported address type {other}"),
                ));
            }
        };

        let mut buf = vec![0u8; total];
        buf[..head_len].copy_from_slice(&prefix[..head_len]);
        reader.read_exact(&mut buf[head_len..]).await?;
        let (_, addr) = Self::decode(&buf)?;
        Ok((buf, addr))
    }
}

impl From<SocketAddr> for Address {
    fn from(addr: SocketAddr) -> Self {
        Self::Socket(addr)
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Socket(addr) => addr.fmt(f),
            Self::Domain(host, port) => write!(f, "{host}:{port}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use futures_util::io::Cursor;

    use super::*;

    #[test]
    fn decode_and_read_reject_empty_and_invalid_utf8_domains() {
        awak::block_on(async {
            for addr in [
                Address::Socket("127.0.0.1:8080".parse().unwrap()),
                Address::Socket("[::1]:8443".parse().unwrap()),
                Address::Domain("example.com".to_owned(), 443),
            ] {
                let mut wire = Vec::new();
                addr.encode(&mut wire);
                wire.extend_from_slice(b"trailing");
                assert_eq!(
                    Address::decode(&wire).unwrap(),
                    (addr.encoded_len(), addr.clone())
                );
                let mut cur = Cursor::new(&wire);
                let (raw, read_addr) = Address::read(&mut cur).await.unwrap();
                assert_eq!(raw, &wire[..addr.encoded_len()]);
                assert_eq!(read_addr, addr);
            }

            let empty_domain = [consts::ATYP_DOMAIN, 0, 0x01, 0xbb];
            assert_eq!(
                Address::decode(&empty_domain).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
            assert_eq!(
                Address::read(&mut Cursor::new(&empty_domain[..]))
                    .await
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidData
            );

            let bad_utf8 = [consts::ATYP_DOMAIN, 2, 0xff, 0xfe, 0x01, 0xbb];
            assert_eq!(
                Address::decode(&bad_utf8).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
            assert_eq!(
                Address::read(&mut Cursor::new(&bad_utf8[..]))
                    .await
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidData
            );
        });
    }
}
