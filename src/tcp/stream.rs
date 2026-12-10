use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::{BufMut, BytesMut};
use futures_util::{AsyncRead, AsyncWrite};

use super::COPY_BUFFER_SIZE;
use crate::cipher::{Decryptor, Encryptor, Key};

const MAX_PAYLOAD_SIZE: usize = 0xffff;
const MAX_MESSAGE_AGE_SECS: u64 = 30;

#[derive(Clone, Copy)]
enum Role {
    Client,
    Server,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum StreamType {
    Request = 0,
    Response = 1,
}

/// Lock-free async stream wrapper providing transparent Shadowsocks encryption and decryption.
pub(crate) struct CryptoStream<S> {
    stream: S,
    reader: Reader,
    writer: Writer,
}

struct Reader {
    key: Key,
    peer_seed: Vec<u8>,
    seed_filled: usize,
    dec: Option<Decryptor>,
    buf: BytesMut,
    pos: usize,
    cap: usize,
    aead: Option<AeadReader>,
}

struct Writer {
    enc: Encryptor,
    started: bool,
    buf: BytesMut,
    pos: usize,
    cap: usize,
    max_payload: usize,
    aead: Option<AeadWriter>,
}

impl<S> CryptoStream<S> {
    pub(crate) fn client(key: Key, stream: S) -> Self {
        Self::new(key, stream, Role::Client)
    }

    pub(crate) fn server(key: Key, stream: S) -> Self {
        Self::new(key, stream, Role::Server)
    }

    fn new(key: Key, stream: S, role: Role) -> Self {
        let (read_type, write_type) = match role {
            Role::Client => (StreamType::Response, StreamType::Request),
            Role::Server => (StreamType::Request, StreamType::Response),
        };
        let method = key.method();
        let is_aead = method.is_aead();
        let is_aead2022 = method.is_aead2022();
        let tag_len = method.tag_len();
        let seed_len = method.seed_len();
        let max_payload = method.max_payload_len();
        let enc = key.encryptor();

        Self {
            stream,
            reader: Reader {
                key,
                peer_seed: vec![0u8; seed_len],
                seed_filled: 0,
                dec: None,
                buf: BytesMut::with_capacity(4096),
                pos: 0,
                cap: 0,
                aead: is_aead.then_some(AeadReader {
                    tag_len,
                    seed_len,
                    state: AeadReaderState::Header,
                    is_aead2022,
                    stream_type: read_type,
                }),
            },
            writer: Writer {
                enc,
                started: false,
                buf: BytesMut::with_capacity(4096),
                pos: 0,
                cap: 0,
                max_payload,
                aead: is_aead.then_some(AeadWriter {
                    tag_len,
                    state: AeadWriterState::Header,
                    is_aead2022,
                    stream_type: write_type,
                }),
            },
        }
    }
}

enum AeadWriterState {
    Header,
    Payload,
}

struct AeadWriter {
    tag_len: usize,
    state: AeadWriterState,
    is_aead2022: bool,
    stream_type: StreamType,
}

impl AeadWriter {
    fn write_aead2022_header(
        &mut self,
        out: &mut BytesMut,
        payload_len: usize,
        peer_seed: Option<&[u8]>,
        enc: &mut Encryptor,
    ) -> io::Result<()> {
        let start = out.len();
        out.put_u8(self.stream_type as u8);
        out.put_u64(unix_timestamp());
        if self.stream_type == StreamType::Response {
            let Some(peer_seed) = peer_seed else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "AEAD-2022 response written before request salt was read",
                ));
            };
            out.put_slice(peer_seed);
        }
        out.put_u16(payload_len as u16);
        out.resize(out.len() + self.tag_len, 0u8);
        enc.seal_in_place(&mut out[start..])
    }

    fn seal_record(
        &mut self,
        out: &mut BytesMut,
        payload: &[u8],
        peer_seed: Option<&[u8]>,
        enc: &mut Encryptor,
    ) -> io::Result<()> {
        let mut with_length = true;
        if let AeadWriterState::Header = self.state {
            if self.is_aead2022 {
                self.write_aead2022_header(out, payload.len(), peer_seed, enc)?;
                with_length = false;
            }
            self.state = AeadWriterState::Payload;
        }

        if with_length {
            let start = out.len();
            out.put_u16(payload.len() as u16);
            out.resize(out.len() + self.tag_len, 0u8);
            enc.seal_in_place(&mut out[start..])?;
        }

        let start = out.len();
        out.put_slice(payload);
        out.resize(out.len() + self.tag_len, 0u8);
        enc.seal_in_place(&mut out[start..])
    }
}

enum AeadReaderState {
    Header,
    Length,
    Payload(usize),
}

struct AeadReader {
    tag_len: usize,
    seed_len: usize,
    state: AeadReaderState,
    is_aead2022: bool,
    stream_type: StreamType,
}

impl AeadReader {
    fn parse_aead2022_header(&self, header: &[u8], request_seed: &[u8]) -> io::Result<usize> {
        let stream_type = header[0];
        if stream_type != self.stream_type as u8 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "stream type mismatch",
            ));
        }
        let timestamp = u64::from_be_bytes(header[1..9].try_into().unwrap());
        if timestamp.abs_diff(unix_timestamp()) > MAX_MESSAGE_AGE_SECS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "AEAD-2022 header timestamp skew exceeds 30s",
            ));
        }
        let mut rest = &header[9..];
        if stream_type == StreamType::Response as u8 {
            let (seed, tail) = rest.split_at(self.seed_len);
            if seed != request_seed {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "AEAD-2022 response salt mismatch",
                ));
            }
            rest = tail;
        }
        let size = u16::from_be_bytes([rest[0], rest[1]]) as usize;
        if size > MAX_PAYLOAD_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "payload size is too large",
            ));
        }
        Ok(size)
    }

    fn poll_read_record<S>(
        &mut self,
        cx: &mut Context<'_>,
        stream: &mut S,
        dec: &mut Decryptor,
        request_seed: &[u8],
        buf: &mut BytesMut,
    ) -> Poll<io::Result<usize>>
    where
        S: AsyncRead + Unpin + ?Sized,
    {
        loop {
            match self.state {
                AeadReaderState::Header => {
                    if !self.is_aead2022 {
                        self.state = AeadReaderState::Length;
                        continue;
                    }
                    let header_size = match self.stream_type {
                        StreamType::Request => 11 + self.tag_len,
                        StreamType::Response => 11 + self.seed_len + self.tag_len,
                    };
                    let n = ready!(poll_read_exact(stream, cx, buf, header_size))?;
                    if n < header_size {
                        return Poll::Ready(Ok(0));
                    }
                    dec.open_in_place(&mut buf[..header_size])?;
                    let size = self
                        .parse_aead2022_header(&buf[..header_size - self.tag_len], request_seed)?;
                    buf.clear();
                    self.state = AeadReaderState::Payload(size);
                }
                AeadReaderState::Length => {
                    let length_size = 2 + self.tag_len;
                    let n = ready!(poll_read_exact(stream, cx, buf, length_size))?;
                    if n < length_size {
                        return Poll::Ready(Ok(0));
                    }
                    dec.open_in_place(&mut buf[..length_size])?;
                    let size = u16::from_be_bytes([buf[0], buf[1]]) as usize;
                    if size > MAX_PAYLOAD_SIZE {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "payload size is too large",
                        )));
                    }
                    buf.clear();
                    self.state = AeadReaderState::Payload(size);
                }
                AeadReaderState::Payload(size) => {
                    let record_size = size + self.tag_len;
                    let n = ready!(poll_read_exact(stream, cx, buf, record_size))?;
                    if n < record_size {
                        return Poll::Ready(Ok(0));
                    }
                    dec.open_in_place(&mut buf[..record_size])?;
                    buf.truncate(size);
                    self.state = AeadReaderState::Length;
                    return Poll::Ready(Ok(size));
                }
            }
        }
    }
}

fn unix_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn poll_read_uninit<S>(
    stream: &mut S,
    cx: &mut Context<'_>,
    buf: &mut BytesMut,
    len: usize,
) -> Poll<io::Result<usize>>
where
    S: AsyncRead + Unpin + ?Sized,
{
    if len == 0 {
        return Poll::Ready(Ok(0));
    }
    buf.reserve(len);
    // SAFETY: `chunk_mut` yields at least `len` bytes of spare capacity, and `poll_read`
    // reports the exact count of bytes initialized at the front of that slice.
    let spare = unsafe { std::slice::from_raw_parts_mut(buf.chunk_mut().as_mut_ptr(), len) };
    let n = ready!(Pin::new(stream).poll_read(cx, spare))?;
    if n > 0 {
        unsafe { buf.advance_mut(n) };
    }
    Poll::Ready(Ok(n))
}

fn poll_read_exact<S>(
    stream: &mut S,
    cx: &mut Context<'_>,
    buf: &mut BytesMut,
    len: usize,
) -> Poll<io::Result<usize>>
where
    S: AsyncRead + Unpin + ?Sized,
{
    while buf.len() < len {
        let want = len - buf.len();
        let n = ready!(poll_read_uninit(stream, cx, buf, want))?;
        if n == 0 {
            break;
        }
    }
    Poll::Ready(Ok(buf.len()))
}

impl<S> AsyncRead for CryptoStream<S>
where
    S: AsyncRead + Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let Self {
            stream,
            reader,
            writer,
        } = &mut *self;

        if reader.dec.is_none() {
            while reader.seed_filled < reader.peer_seed.len() {
                let n = ready!(
                    Pin::new(&mut *stream)
                        .poll_read(cx, &mut reader.peer_seed[reader.seed_filled..])
                )?;
                if n == 0 {
                    return Poll::Ready(Ok(0));
                }
                reader.seed_filled += n;
            }
            reader.dec = Some(reader.key.decryptor(&reader.peer_seed));
        }

        loop {
            if reader.pos < reader.cap {
                let n = buf.len().min(reader.cap - reader.pos);
                buf[..n].copy_from_slice(&reader.buf[reader.pos..reader.pos + n]);
                reader.pos += n;
                if reader.pos == reader.cap {
                    reader.buf.clear();
                    reader.pos = 0;
                    reader.cap = 0;
                }
                return Poll::Ready(Ok(n));
            }

            let dec = reader.dec.as_mut().expect("decryptor initialized");
            let len = match &mut reader.aead {
                Some(aead) => ready!(aead.poll_read_record(
                    cx,
                    &mut *stream,
                    dec,
                    writer.enc.seed(),
                    &mut reader.buf,
                ))?,
                None => {
                    reader.buf.clear();
                    let n = ready!(poll_read_uninit(
                        &mut *stream,
                        cx,
                        &mut reader.buf,
                        COPY_BUFFER_SIZE
                    ))?;
                    if n == 0 {
                        return Poll::Ready(Ok(0));
                    }
                    dec.open_in_place(&mut reader.buf[..n])?;
                    n
                }
            };
            if len == 0 {
                return Poll::Ready(Ok(0));
            }
            reader.pos = 0;
            reader.cap = len;
        }
    }
}

impl<S> AsyncWrite for CryptoStream<S>
where
    S: AsyncWrite + Unpin,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let Self {
            stream,
            reader,
            writer,
        } = &mut *self;

        let buf = &buf[..buf.len().min(writer.max_payload)];
        let first_chunk = !writer.started;
        let mut accepted = false;

        loop {
            while writer.pos < writer.cap {
                let result =
                    Pin::new(&mut *stream).poll_write(cx, &writer.buf[writer.pos..writer.cap]);
                if accepted && result.is_pending() {
                    return Poll::Ready(Ok(buf.len()));
                }
                let n = ready!(result)?;
                if n == 0 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero byte into writer",
                    )));
                }
                writer.pos += n;
            }

            if accepted || buf.is_empty() {
                return Poll::Ready(Ok(buf.len()));
            }

            writer.buf.clear();
            if first_chunk {
                writer.started = true;
                writer.buf.put_slice(writer.enc.seed());
            }
            let seed_len = if first_chunk {
                writer.enc.seed().len()
            } else {
                0
            };

            let peer_seed = reader.dec.is_some().then_some(reader.peer_seed.as_slice());
            match &mut writer.aead {
                Some(aead) => aead.seal_record(&mut writer.buf, buf, peer_seed, &mut writer.enc)?,
                None => {
                    writer.buf.put_slice(buf);
                    writer.enc.seal_in_place(&mut writer.buf[seed_len..])?;
                }
            }
            writer.pos = 0;
            writer.cap = writer.buf.len();
            accepted = true;
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_write(cx, &[]))?;
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        Pin::new(&mut self.stream).poll_close(cx)
    }
}

#[cfg(test)]
mod tests {
    use std::task::Waker;

    use futures_util::io::Cursor;
    use futures_util::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::cipher::Method;

    #[derive(Default)]
    struct LimitedWriter {
        remaining: usize,
        wire: Vec<u8>,
        closed: bool,
    }

    impl AsyncWrite for LimitedWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.remaining == 0 {
                return Poll::Pending;
            }
            let n = self.remaining.min(buf.len());
            self.wire.extend_from_slice(&buf[..n]);
            self.remaining -= n;
            Poll::Ready(Ok(n))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_close(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.closed = true;
            Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn cipher_write_with_growing_input_under_backpressure() {
        let key = Key::new(Method::Aes128Gcm, "password").unwrap();
        let mut writer = CryptoStream::client(
            key.clone(),
            LimitedWriter {
                remaining: 1,
                ..LimitedWriter::default()
            },
        );
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(
            Pin::new(&mut writer).poll_write(&mut cx, &[]),
            Poll::Ready(Ok(0))
        ));
        assert!(!writer.writer.started);

        let input = b"first chunk and the rest of the input";
        let accepted = match Pin::new(&mut writer).poll_write(&mut cx, &input[..11]) {
            Poll::Pending => 0,
            Poll::Ready(result) => result.unwrap(),
        };
        assert!(
            Pin::new(&mut writer)
                .poll_write(&mut cx, &input[accepted..])
                .is_pending()
        );
        writer.stream.remaining = usize::MAX;

        awak::block_on(async {
            writer.write_all(&input[accepted..]).await.unwrap();

            let tail = b" buffered tail";
            writer.stream.remaining = 0;
            assert!(matches!(
                Pin::new(&mut writer).poll_write(&mut cx, tail),
                Poll::Ready(Ok(n)) if n == tail.len()
            ));
            assert!(Pin::new(&mut writer).poll_flush(&mut cx).is_pending());
            assert!(Pin::new(&mut writer).poll_close(&mut cx).is_pending());
            assert!(!writer.stream.closed);
            writer.stream.remaining = usize::MAX;

            writer.close().await.unwrap();
            assert!(writer.stream.closed);
            let mut reader = CryptoStream::server(key, Cursor::new(writer.stream.wire));
            let mut plaintext = Vec::new();
            reader.read_to_end(&mut plaintext).await.unwrap();
            assert_eq!(plaintext, [input.as_slice(), tail].concat());
        });
    }
}
