use std::io;
use std::net::{Ipv4Addr, SocketAddr};

use awak::net::TcpStream;
use awak::time::timeout;
use futures_util::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::client::Dialer;
use super::tunnel;
use crate::addr::Address;
use crate::consts;

enum Command {
    Connect(Address),
    UdpAssociate,
}

pub(super) async fn serve(
    mut stream: TcpStream,
    dialer: Dialer,
    udp_addr: Option<SocketAddr>,
) -> io::Result<()> {
    let udp_addr = udp_addr.map(|addr| match addr {
        SocketAddr::V6(v6) if v6.ip().is_unspecified() => match stream.local_addr() {
            Ok(local) if local.ip().to_canonical().is_ipv4() => {
                SocketAddr::from((Ipv4Addr::UNSPECIFIED, v6.port()))
            }
            _ => addr,
        },
        _ => addr,
    });

    match handshake(&mut stream, udp_addr).await? {
        Command::Connect(target) => {
            log::debug!("socks5 proxy to {}", target);
            let mut upstream = dialer.connect(&target).await?;
            tunnel(&mut stream, &mut upstream, dialer.max_payload_len()).await?;
            Ok(())
        }
        Command::UdpAssociate => {
            log::debug!("socks5 udp associate bound to {:?}", udp_addr);
            hold_until_eof(&mut stream).await
        }
    }
}

async fn handshake<S>(stream: &mut S, udp_addr: Option<SocketAddr>) -> io::Result<Command>
where
    S: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    timeout(consts::SOCKS5_HANDSHAKE_TIMEOUT, async move {
        let mut greeting = [0u8; 2];
        stream.read_exact(&mut greeting).await?;
        if greeting[0] != consts::SOCKS5_VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported socks version",
            ));
        }

        let mut methods = vec![0u8; greeting[1] as usize];
        stream.read_exact(&mut methods).await?;
        stream
            .write_all(&[consts::SOCKS5_VERSION, consts::SOCKS5_AUTH_NONE])
            .await?;

        let mut req_head = [0u8; 3];
        stream.read_exact(&mut req_head).await?;
        if req_head[0] != consts::SOCKS5_VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid socks5 request version",
            ));
        }

        let (raw_addr, target) = Address::read(stream).await?;

        match req_head[1] {
            consts::SOCKS5_CMD_CONNECT => {
                let mut resp = Vec::with_capacity(3 + raw_addr.len());
                resp.extend_from_slice(&[
                    consts::SOCKS5_VERSION,
                    consts::SOCKS5_REPLY_SUCCESS,
                    0x00,
                ]);
                resp.extend_from_slice(&raw_addr);
                stream.write_all(&resp).await?;
                stream.flush().await?;
                Ok(Command::Connect(target))
            }
            consts::SOCKS5_CMD_UDP_ASSOCIATE => {
                let Some(bind_addr) = udp_addr else {
                    write_error_reply(stream, consts::SOCKS5_REPLY_CMD_NOT_SUPPORTED).await?;
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "socks5 UDP associate is not enabled on this listener",
                    ));
                };
                let bnd = Address::Socket(bind_addr);
                let mut resp = Vec::with_capacity(3 + bnd.encoded_len());
                resp.extend_from_slice(&[
                    consts::SOCKS5_VERSION,
                    consts::SOCKS5_REPLY_SUCCESS,
                    0x00,
                ]);
                bnd.encode(&mut resp);
                stream.write_all(&resp).await?;
                stream.flush().await?;
                Ok(Command::UdpAssociate)
            }
            cmd => {
                write_error_reply(stream, consts::SOCKS5_REPLY_CMD_NOT_SUPPORTED).await?;
                Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!("unsupported socks5 command {cmd:#x}"),
                ))
            }
        }
    })
    .await?
}

async fn write_error_reply<S>(stream: &mut S, rep: u8) -> io::Result<()>
where
    S: AsyncWrite + Unpin + ?Sized,
{
    stream
        .write_all(&[consts::SOCKS5_VERSION, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;
    stream.flush().await
}

async fn hold_until_eof<S>(stream: &mut S) -> io::Result<()>
where
    S: AsyncRead + Unpin + ?Sized,
{
    let mut buf = [0u8; 64];
    loop {
        if stream.read(&mut buf).await? == 0 {
            return Ok(());
        }
    }
}
