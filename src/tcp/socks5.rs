use std::io;
use std::time::Duration;

use awak::time::timeout;
use futures_util::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::client::Dialer;
use super::relay;
use crate::addr::Address;
use crate::net::Stream;

pub(crate) const VERSION: u8 = 5;

const METH_NO_AUTH: u8 = 0;
const CMD_CONNECT: u8 = 1;
const REPLY_SUCCESS: u8 = 0;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(3);

pub(crate) async fn serve(mut socket: Stream, dialer: Dialer) -> io::Result<()> {
    let target = handshake(&mut socket).await?;
    log::debug!("socks5 proxy to {}", target);

    let mut upstream = dialer.connect(&target).await?;
    relay(&mut socket, &mut upstream, dialer.max_payload_len()).await?;
    Ok(())
}

async fn handshake<S>(conn: &mut S) -> io::Result<Address>
where
    S: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    timeout(HANDSHAKE_TIMEOUT, async move {
        let mut greeting = [0u8; 2];
        conn.read_exact(&mut greeting).await?;
        if greeting[0] != VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported socks version",
            ));
        }

        let mut methods = vec![0u8; greeting[1] as usize];
        conn.read_exact(&mut methods).await?;
        conn.write_all(&[VERSION, METH_NO_AUTH]).await?;

        let mut req_head = [0u8; 3];
        conn.read_exact(&mut req_head).await?;
        if req_head[0] != VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid socks5 request version",
            ));
        }
        if req_head[1] != CMD_CONNECT {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "unsupported socks5 command",
            ));
        }

        let (raw_addr, target) = Address::read(conn).await?;

        let mut resp = Vec::with_capacity(3 + raw_addr.len());
        resp.extend_from_slice(&[VERSION, REPLY_SUCCESS, 0x00]);
        resp.extend_from_slice(&raw_addr);
        conn.write_all(&resp).await?;

        Ok(target)
    })
    .await?
}
