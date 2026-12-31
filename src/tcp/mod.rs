pub(crate) mod client;
mod http;
pub(crate) mod server;
mod socks5;
mod stream;

use std::io;

use awak::time::timeout;
use awak::util::{IdleTimeout, copy_bidirectional_with_sizes};
use bytes::{BufMut, BytesMut};
use futures_util::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
pub(crate) use stream::CryptoStream;
use stream::SaltFilter;

use crate::addr::Address;
use crate::consts;

fn is_transient_accept_error(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::Interrupted
    )
}

pub(crate) async fn tunnel<L, R>(
    local: &mut L,
    remote: &mut R,
    buf_size: usize,
) -> io::Result<(u64, u64)>
where
    L: AsyncRead + AsyncWrite + Unpin + ?Sized,
    R: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    let buf_size = buf_size.min(consts::COPY_BUF_SIZE);
    let (n1, n2) = IdleTimeout::new(
        copy_bidirectional_with_sizes(local, remote, buf_size),
        consts::TCP_IDLE_TIMEOUT,
        consts::CHECK_INTERVAL,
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
        buf.put_u16(consts::AEAD2022_INITIAL_PADDING_LEN as u16);
        buf.put_bytes(0, consts::AEAD2022_INITIAL_PADDING_LEN);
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
    timeout(consts::TCP_HANDSHAKE_READ_TIMEOUT, async {
        let (_, target) = Address::read(reader).await?;
        if is_aead2022 {
            let mut len_buf = [0u8; 2];
            reader.read_exact(&mut len_buf).await?;
            let padding_len = u16::from_be_bytes(len_buf) as usize;
            if padding_len > consts::AEAD2022_MAX_PADDING_LEN {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "AEAD-2022 padding length exceeds 900",
                ));
            }
            if padding_len > 0 {
                let mut padding = [0u8; consts::AEAD2022_MAX_PADDING_LEN];
                reader.read_exact(&mut padding[..padding_len]).await?;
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

#[cfg(test)]
mod tests {
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use super::*;

    struct RecordingEndpoint {
        rx: Vec<u8>,
        rx_pos: usize,
        tx_len: usize,
        max_write_chunk: usize,
    }

    impl RecordingEndpoint {
        fn new(rx: Vec<u8>) -> Self {
            Self {
                rx,
                rx_pos: 0,
                tx_len: 0,
                max_write_chunk: 0,
            }
        }
    }

    impl AsyncRead for RecordingEndpoint {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context,
            buf: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            let rem = &self.rx[self.rx_pos..];
            let n = rem.len().min(buf.len());
            buf[..n].copy_from_slice(&rem[..n]);
            self.rx_pos += n;
            Poll::Ready(Ok(n))
        }
    }

    impl AsyncWrite for RecordingEndpoint {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.max_write_chunk = self.max_write_chunk.max(buf.len());
            self.tx_len += buf.len();
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_close(self: Pin<&mut Self>, _cx: &mut Context) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn tunnel_caps_chunk_size_at_copy_buf_size() {
        awak::block_on(async {
            let payload_len = consts::COPY_BUF_SIZE * 2 + 123;
            let mut a = RecordingEndpoint::new(vec![0x5a; payload_len]);
            let mut b = RecordingEndpoint::new(Vec::new());
            let (n1, n2) = tunnel(&mut a, &mut b, usize::MAX).await.unwrap();
            assert_eq!(n1, payload_len as u64);
            assert_eq!(n2, 0);
            assert_eq!(b.tx_len, payload_len);
            assert_eq!(b.max_write_chunk, consts::COPY_BUF_SIZE);

            let mut c = RecordingEndpoint::new(vec![0xa5; 4096]);
            let mut d = RecordingEndpoint::new(Vec::new());
            let (n1, _) = tunnel(&mut c, &mut d, 1024).await.unwrap();
            assert_eq!(n1, 4096);
            assert_eq!(d.max_write_chunk, 1024);
        });
    }
}
