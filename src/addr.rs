use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::time::Duration;

use awak::time::timeout;
use bytes::BufMut;
use futures_util::{AsyncRead, AsyncReadExt};

pub const ATYP_IPV4: u8 = 1;
pub const ATYP_DOMAIN: u8 = 3;
pub const ATYP_IPV6: u8 = 4;

const RESOLVE_TIMEOUT: Duration = Duration::from_secs(1);

/// Shadowsocks / SOCKS5 target address (`[atyp][addr][port]`).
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

    pub async fn resolve(&self) -> io::Result<SocketAddr> {
        match self {
            Self::Socket(addr) => Ok(*addr),
            Self::Domain(host, port) => {
                let ip = timeout(RESOLVE_TIMEOUT, crate::resolver::resolve(host))
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::TimedOut, format!("resolve {self} timeout"))
                    })??;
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
                dst.put_u8(ATYP_IPV4);
                dst.put_slice(&v4.ip().octets());
                dst.put_u16(v4.port());
            }
            Self::Socket(SocketAddr::V6(v6)) => {
                dst.put_u8(ATYP_IPV6);
                dst.put_slice(&v6.ip().octets());
                dst.put_u16(v6.port());
            }
            Self::Domain(host, port) => {
                dst.put_u8(ATYP_DOMAIN);
                dst.put_u8(host.len() as u8);
                dst.put_slice(host.as_bytes());
                dst.put_u16(*port);
            }
        }
    }

    /// Decode a SOCKS5 address prefix from `buf`, returning `(consumed_len, Address)`.
    pub fn decode(buf: &[u8]) -> io::Result<(usize, Self)> {
        let Some(&atyp) = buf.first() else {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "empty address",
            ));
        };
        match atyp {
            ATYP_IPV4 => {
                if buf.len() < 7 {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short ipv4"));
                }
                let ip = Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
                let port = u16::from_be_bytes([buf[5], buf[6]]);
                Ok((7, Self::Socket(SocketAddr::from((ip, port)))))
            }
            ATYP_IPV6 => {
                if buf.len() < 19 {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short ipv6"));
                }
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&buf[1..17]);
                let ip = Ipv6Addr::from(octets);
                let port = u16::from_be_bytes([buf[17], buf[18]]);
                Ok((19, Self::Socket(SocketAddr::from((ip, port)))))
            }
            ATYP_DOMAIN => {
                let Some(&len) = buf.get(1) else {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short domain"));
                };
                let len = len as usize;
                let end = 2 + len + 2;
                if buf.len() < end {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short domain"));
                }
                let raw_domain = &buf[2..2 + len];
                let port = u16::from_be_bytes([buf[2 + len], buf[3 + len]]);
                let host = String::from_utf8_lossy(raw_domain).into_owned();
                Ok((end, Self::Domain(host, port)))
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
        let mut buf = vec![0u8; 1];
        reader.read_exact(&mut buf).await?;

        let total = match buf[0] {
            ATYP_IPV4 => 1 + 6,
            ATYP_IPV6 => 1 + 18,
            ATYP_DOMAIN => {
                let mut len = [0u8; 1];
                reader.read_exact(&mut len).await?;
                buf.push(len[0]);
                2 + len[0] as usize + 2
            }
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unknown address type {other}"),
                ));
            }
        };

        let filled = buf.len();
        buf.resize(total, 0);
        reader.read_exact(&mut buf[filled..]).await?;

        if buf[0] == ATYP_DOMAIN && std::str::from_utf8(&buf[2..buf.len() - 2]).is_err() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "hostname contains invalid utf8",
            ));
        }

        let (consumed, addr) = Self::decode(&buf)?;
        buf.truncate(consumed);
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
