pub(crate) mod client;
mod http;
mod server;
mod socks5;
mod stream;

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use awak::net::{TcpListener, TcpStream};
use awak::time::timeout;
use awak::util::{IdleTimeout, copy_bidirectional_with_sizes};
use bytes::{BufMut, BytesMut};
use futures_util::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
pub(crate) use server::serve;
use stream::CryptoStream;

use crate::addr::Address;
use crate::{CHECK_INTERVAL, IDLE_TIMEOUT};

/// Buffer size for bidirectional stream relay (64 KiB).
const COPY_BUFFER_SIZE: usize = 64 * 1024;
const MAX_BATCH_ACCEPTS: usize = 64;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(1);
const INITIAL_PADDING_LEN: usize = 16;
const MAX_AEAD2022_PADDING: usize = 900;

fn poll_accept(
    listener: &TcpListener,
    cx: &mut Context<'_>,
) -> Poll<io::Result<(TcpStream, SocketAddr)>> {
    loop {
        match ready!(pin!(listener.accept()).poll(cx)) {
            Ok((socket, peer)) => {
                let _ = socket.set_nodelay(true);
                return Poll::Ready(Ok((socket, peer)));
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::ConnectionReset
                        | io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::Interrupted
                ) =>
            {
                log::debug!("accept tcp transient error: {e}");
            }
            Err(e) => return Poll::Ready(Err(e)),
        }
    }
}

async fn tunnel<A, B>(a: &mut A, b: &mut B, buf_size: usize) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    let (n1, n2) = IdleTimeout::new(
        copy_bidirectional_with_sizes(a, b, buf_size),
        IDLE_TIMEOUT,
        CHECK_INTERVAL,
    )
    .await??;
    log::debug!("proxy local => remote: {}, remote => local: {}", n1, n2);
    Ok((n1, n2))
}

async fn write_target_header<W>(
    writer: &mut W,
    target: &Address,
    is_aead2022: bool,
) -> io::Result<()>
where
    W: AsyncWrite + Unpin + ?Sized,
{
    let mut buf = BytesMut::with_capacity(64);
    target.encode(&mut buf);
    if is_aead2022 {
        buf.put_u16(INITIAL_PADDING_LEN as u16);
        buf.put_bytes(0, INITIAL_PADDING_LEN);
    }
    writer.write_all(&buf).await?;
    writer.flush().await
}

async fn read_target_header<S>(
    reader: &mut CryptoStream<S>,
    is_aead2022: bool,
) -> io::Result<Address>
where
    S: AsyncRead + Unpin,
{
    timeout(HANDSHAKE_TIMEOUT, async {
        let (_, target) = Address::read(reader).await?;
        if is_aead2022 {
            let mut len_buf = [0u8; 2];
            reader.read_exact(&mut len_buf).await?;
            let padding_len = u16::from_be_bytes(len_buf) as usize;
            if padding_len > MAX_AEAD2022_PADDING {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "AEAD-2022 padding length exceeds 900",
                ));
            }
            if padding_len > 0 {
                let mut padding = vec![0u8; padding_len];
                reader.read_exact(&mut padding).await?;
            }
            if padding_len == 0 {
                let (chunk_count, chunk_remaining) = reader.current_data_chunk_remaining();
                if chunk_count == 1 && chunk_remaining == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "no payload in first data chunk, and padding is 0",
                    ));
                }
                if chunk_count > 1 {
                    log::warn!("AEAD-2022 TCP header spans multiple chunks");
                }
            }
        }
        Ok(target)
    })
    .await?
}
