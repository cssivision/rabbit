use std::collections::HashSet;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::{BufMut, BytesMut};
use futures_util::{AsyncRead, AsyncWrite};

use crate::cipher::{Decryptor, Encryptor, Key};

const MAX_MESSAGE_AGE_SECS: u64 = 30;
const SALT_ROTATE_INTERVAL: Duration = Duration::from_secs(2 * MAX_MESSAGE_AGE_SECS);
const INITIAL_BUF_CAP: usize = 4096;

/// Rotating two-bucket salt replay filter covering the full `±30s` AEAD-2022 timestamp window.
///
/// Each bucket spans 60s (`2 * MAX_MESSAGE_AGE_SECS`), ensuring every authenticated request
/// salt remains recorded for `[60s, 120s)` — strictly outliving its timestamp validity.
pub(super) struct SaltFilter {
    inner: Mutex<SaltBuckets>,
}

struct SaltBuckets {
    current: HashSet<[u8; 32]>,
    previous: HashSet<[u8; 32]>,
    last_rotate: Instant,
}

impl SaltFilter {
    pub(super) fn new(now: Instant) -> Self {
        Self {
            inner: Mutex::new(SaltBuckets {
                current: HashSet::new(),
                previous: HashSet::new(),
                last_rotate: now,
            }),
        }
    }

    pub(super) fn check_and_insert(&self, salt: &[u8], now: Instant) -> io::Result<()> {
        let mut key = [0u8; 32];
        let copy_len = salt.len().min(key.len());
        key[..copy_len].copy_from_slice(&salt[..copy_len]);

        let mut guard = self.inner.lock().unwrap();
        let buckets = &mut *guard;
        let elapsed = now.saturating_duration_since(buckets.last_rotate);
        if elapsed >= SALT_ROTATE_INTERVAL * 2 {
            buckets.current.clear();
            buckets.previous.clear();
            buckets.last_rotate = now;
        } else if elapsed >= SALT_ROTATE_INTERVAL {
            buckets.previous.clear();
            std::mem::swap(&mut buckets.current, &mut buckets.previous);
            buckets.last_rotate += SALT_ROTATE_INTERVAL;
        }

        if buckets.current.contains(&key) || buckets.previous.contains(&key) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "replayed AEAD-2022 TCP request salt",
            ));
        }
        buckets.current.insert(key);
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum StreamType {
    Request = 0,
    Response = 1,
}

impl StreamType {
    fn header_len(self, seed_len: usize, tag_len: usize) -> usize {
        let fixed = 1 + 8 + 2 + tag_len;
        match self {
            Self::Request => fixed,
            Self::Response => fixed + seed_len,
        }
    }

    fn encode_header(
        self,
        out: &mut BytesMut,
        payload_len: usize,
        peer_seed: Option<&[u8]>,
    ) -> io::Result<()> {
        let response_seed = match self {
            Self::Request => None,
            Self::Response => Some(peer_seed.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "AEAD-2022 response written before request salt was read",
                )
            })?),
        };

        out.put_u8(self as u8);
        out.put_u64(unix_timestamp());
        if let Some(seed) = response_seed {
            out.put_slice(seed);
        }
        out.put_u16(payload_len as u16);
        Ok(())
    }

    fn decode_header(
        self,
        header: &[u8],
        seed_len: usize,
        max_payload: usize,
        local_seed: &[u8],
    ) -> io::Result<usize> {
        let Some((head, rest)) = header.split_first_chunk::<9>() else {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated AEAD-2022 header",
            ));
        };
        let [ty, ts @ ..] = *head;
        if ty != self as u8 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "stream type mismatch",
            ));
        }

        let timestamp = u64::from_be_bytes(ts);
        if timestamp.abs_diff(unix_timestamp()) > MAX_MESSAGE_AGE_SECS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "AEAD-2022 header timestamp skew exceeds 30s",
            ));
        }

        let rest = match self {
            Self::Request => rest,
            Self::Response => {
                let Some((seed, tail)) = rest.split_at_checked(seed_len) else {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated AEAD-2022 header",
                    ));
                };
                if seed != local_seed {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "AEAD-2022 response salt mismatch",
                    ));
                }
                tail
            }
        };

        let Some(size_bytes) = rest.first_chunk::<2>() else {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated AEAD-2022 header",
            ));
        };
        let size = u16::from_be_bytes(*size_bytes) as usize;
        if (self == Self::Request && size == 0) || size > max_payload {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid AEAD-2022 initial payload size",
            ));
        }
        Ok(size)
    }
}

/// Lock-free async stream wrapper providing transparent stream encryption and decryption.
pub(crate) struct CryptoStream<S> {
    stream: S,
    reader: Reader,
    writer: Writer,
}

impl<S> CryptoStream<S> {
    pub(super) fn client(key: Key, stream: S) -> Self {
        Self::new(key, stream, StreamType::Response, StreamType::Request, None)
    }

    #[cfg(test)]
    pub(super) fn server(key: Key, stream: S) -> Self {
        Self::server_with_filter(key, stream, None)
    }

    pub(super) fn server_with_filter(
        key: Key,
        stream: S,
        salt_filter: Option<Arc<SaltFilter>>,
    ) -> Self {
        Self::new(
            key,
            stream,
            StreamType::Request,
            StreamType::Response,
            salt_filter,
        )
    }

    pub(super) fn current_data_chunk_remaining(&self) -> (u64, usize) {
        self.reader.current_data_chunk_remaining()
    }

    fn new(
        key: Key,
        stream: S,
        read_type: StreamType,
        write_type: StreamType,
        salt_filter: Option<Arc<SaltFilter>>,
    ) -> Self {
        let writer = Writer::new(&key, write_type);
        let reader = Reader::new(key, read_type, salt_filter);
        Self {
            stream,
            reader,
            writer,
        }
    }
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
        reader.poll_read(cx, stream, buf, writer.local_seed())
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
        writer.poll_write(cx, stream, buf, reader.peer_seed())
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Self { stream, writer, .. } = &mut *self;
        writer.poll_flush(cx, stream)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Self { stream, writer, .. } = &mut *self;
        ready!(writer.poll_flush(cx, stream))?;
        Pin::new(stream).poll_close(cx)
    }
}

struct Reader {
    key: Key,
    peer_seed: Vec<u8>,
    seed_filled: usize,
    dec: Option<Decryptor>,
    decoder: Decoder,
    salt_filter: Option<Arc<SaltFilter>>,
}

enum Decoder {
    Stream,
    Aead(AeadDecoder),
}

impl Reader {
    fn new(key: Key, read_type: StreamType, salt_filter: Option<Arc<SaltFilter>>) -> Self {
        let method = key.method();
        let seed_len = method.seed_len();
        let decoder = if method.is_aead() {
            Decoder::Aead(AeadDecoder::new(
                method.tag_len(),
                seed_len,
                method.max_payload_len(),
                method.is_aead2022().then_some(read_type),
            ))
        } else {
            Decoder::Stream
        };

        Self {
            key,
            peer_seed: vec![0u8; seed_len],
            seed_filled: 0,
            dec: None,
            decoder,
            salt_filter,
        }
    }

    fn peer_seed(&self) -> Option<&[u8]> {
        self.dec.is_some().then_some(self.peer_seed.as_slice())
    }

    fn current_data_chunk_remaining(&self) -> (u64, usize) {
        match &self.decoder {
            Decoder::Aead(aead) => aead.current_data_chunk_remaining(),
            Decoder::Stream => (0, 0),
        }
    }

    fn poll_read_seed<S>(
        key: &Key,
        peer_seed: &mut [u8],
        seed_filled: &mut usize,
        cx: &mut Context<'_>,
        stream: &mut S,
    ) -> Poll<io::Result<Option<Decryptor>>>
    where
        S: AsyncRead + Unpin + ?Sized,
    {
        while *seed_filled < peer_seed.len() {
            let n = ready!(Pin::new(&mut *stream).poll_read(cx, &mut peer_seed[*seed_filled..]))?;
            if n == 0 {
                return if *seed_filled == 0 {
                    Poll::Ready(Ok(None))
                } else {
                    Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated cipher seed",
                    )))
                };
            }
            *seed_filled += n;
        }
        Poll::Ready(Ok(Some(key.decryptor(peer_seed))))
    }

    fn poll_read<S>(
        &mut self,
        cx: &mut Context<'_>,
        stream: &mut S,
        dst: &mut [u8],
        local_seed: &[u8],
    ) -> Poll<io::Result<usize>>
    where
        S: AsyncRead + Unpin + ?Sized,
    {
        if dst.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let dec = match &mut self.dec {
            Some(dec) => dec,
            None => match ready!(Self::poll_read_seed(
                &self.key,
                &mut self.peer_seed,
                &mut self.seed_filled,
                cx,
                stream,
            ))? {
                Some(dec) => self.dec.insert(dec),
                None => return Poll::Ready(Ok(0)),
            },
        };

        match &mut self.decoder {
            Decoder::Stream => {
                let n = ready!(Pin::new(stream).poll_read(cx, dst))?;
                if n > 0 {
                    dec.open_in_place(&mut dst[..n])?;
                }
                Poll::Ready(Ok(n))
            }
            Decoder::Aead(aead) => {
                if !aead.has_buffered()
                    && ready!(aead.poll_next_record(
                        cx,
                        stream,
                        dec,
                        local_seed,
                        &self.peer_seed,
                        self.salt_filter.as_deref(),
                    ))? == 0
                {
                    return Poll::Ready(Ok(0));
                }
                Poll::Ready(Ok(aead.drain(dst)))
            }
        }
    }
}

enum FrameState {
    Aead2022Header(StreamType),
    Length,
    Payload(usize),
}

struct AeadDecoder {
    tag_len: usize,
    seed_len: usize,
    max_payload: usize,
    state: FrameState,
    buf: Vec<u8>,
    filled: usize,
    pos: usize,
    cap: usize,
    data_chunk_count: u64,
}

impl AeadDecoder {
    fn new(
        tag_len: usize,
        seed_len: usize,
        max_payload: usize,
        aead2022_header: Option<StreamType>,
    ) -> Self {
        let state = match aead2022_header {
            Some(stream_type) => FrameState::Aead2022Header(stream_type),
            None => FrameState::Length,
        };
        Self {
            tag_len,
            seed_len,
            max_payload,
            state,
            buf: Vec::with_capacity(INITIAL_BUF_CAP),
            filled: 0,
            pos: 0,
            cap: 0,
            data_chunk_count: 0,
        }
    }

    fn has_buffered(&self) -> bool {
        self.pos < self.cap
    }

    fn current_data_chunk_remaining(&self) -> (u64, usize) {
        (self.data_chunk_count, self.cap.saturating_sub(self.pos))
    }

    fn drain(&mut self, dst: &mut [u8]) -> usize {
        let n = dst.len().min(self.cap - self.pos);
        dst[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
        self.pos += n;
        if self.pos == self.cap {
            self.pos = 0;
            self.cap = 0;
        }
        n
    }

    fn poll_read_exact<S>(
        &mut self,
        cx: &mut Context<'_>,
        stream: &mut S,
        len: usize,
    ) -> Poll<io::Result<usize>>
    where
        S: AsyncRead + Unpin + ?Sized,
    {
        if self.buf.len() < len {
            self.buf.resize(len, 0);
        }
        while self.filled < len {
            let want = len - self.filled;
            let n = ready!(Pin::new(&mut *stream).poll_read(cx, &mut self.buf[self.filled..len]))?;
            if n == 0 {
                break;
            }
            if n > want {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "reader returned more bytes than requested",
                )));
            }
            self.filled += n;
        }
        Poll::Ready(Ok(self.filled))
    }

    fn poll_next_record<S>(
        &mut self,
        cx: &mut Context<'_>,
        stream: &mut S,
        dec: &mut Decryptor,
        local_seed: &[u8],
        peer_seed: &[u8],
        salt_filter: Option<&SaltFilter>,
    ) -> Poll<io::Result<usize>>
    where
        S: AsyncRead + Unpin + ?Sized,
    {
        loop {
            match self.state {
                FrameState::Aead2022Header(stream_type) => {
                    let header_size = stream_type.header_len(self.seed_len, self.tag_len);
                    let n = ready!(self.poll_read_exact(cx, stream, header_size))?;
                    if n < header_size {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "truncated AEAD-2022 header",
                        )));
                    }
                    self.filled = 0;
                    dec.open_in_place(&mut self.buf[..header_size])?;
                    let size = stream_type.decode_header(
                        &self.buf[..header_size - self.tag_len],
                        self.seed_len,
                        self.max_payload,
                        local_seed,
                    )?;
                    if stream_type == StreamType::Request
                        && let Some(filter) = salt_filter
                    {
                        filter.check_and_insert(peer_seed, Instant::now())?;
                    }
                    self.state = FrameState::Payload(size);
                }
                FrameState::Length => {
                    let length_size = 2 + self.tag_len;
                    let n = ready!(self.poll_read_exact(cx, stream, length_size))?;
                    if n == 0 {
                        return Poll::Ready(Ok(0));
                    }
                    if n < length_size {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "truncated AEAD length header",
                        )));
                    }
                    self.filled = 0;
                    dec.open_in_place(&mut self.buf[..length_size])?;
                    let size = u16::from_be_bytes([self.buf[0], self.buf[1]]) as usize;
                    if size == 0 || size > self.max_payload {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid AEAD payload size",
                        )));
                    }
                    self.state = FrameState::Payload(size);
                }
                FrameState::Payload(size) => {
                    let record_size = size + self.tag_len;
                    let n = ready!(self.poll_read_exact(cx, stream, record_size))?;
                    if n < record_size {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "truncated AEAD payload",
                        )));
                    }
                    self.filled = 0;
                    dec.open_in_place(&mut self.buf[..record_size])?;
                    self.state = FrameState::Length;
                    if size > 0 {
                        self.data_chunk_count += 1;
                        self.pos = 0;
                        self.cap = size;
                        return Poll::Ready(Ok(size));
                    }
                }
            }
        }
    }
}

enum Encoder {
    Stream,
    Aead {
        tag_len: usize,
    },
    Aead2022Header {
        tag_len: usize,
        stream_type: StreamType,
    },
}

struct Writer {
    enc: Encryptor,
    started: bool,
    buf: BytesMut,
    pos: usize,
    cap: usize,
    max_payload: usize,
    encoder: Encoder,
}

impl Writer {
    fn new(key: &Key, write_type: StreamType) -> Self {
        let method = key.method();
        let encoder = if method.is_aead2022() {
            Encoder::Aead2022Header {
                tag_len: method.tag_len(),
                stream_type: write_type,
            }
        } else if method.is_aead() {
            Encoder::Aead {
                tag_len: method.tag_len(),
            }
        } else {
            Encoder::Stream
        };

        Self {
            enc: key.encryptor(),
            started: false,
            buf: BytesMut::with_capacity(INITIAL_BUF_CAP),
            pos: 0,
            cap: 0,
            max_payload: method.max_payload_len(),
            encoder,
        }
    }

    fn local_seed(&self) -> &[u8] {
        self.enc.seed()
    }

    fn poll_drain<S>(&mut self, cx: &mut Context<'_>, stream: &mut S) -> Poll<io::Result<()>>
    where
        S: AsyncWrite + Unpin + ?Sized,
    {
        while self.pos < self.cap {
            let n = ready!(Pin::new(&mut *stream).poll_write(cx, &self.buf[self.pos..self.cap]))?;
            if n == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "write zero byte into writer",
                )));
            }
            self.pos += n;
        }
        Poll::Ready(Ok(()))
    }

    fn encode_chunk(&mut self, payload: &[u8], peer_seed: Option<&[u8]>) -> io::Result<()> {
        self.buf.clear();
        let seed_len = if !self.started {
            self.buf.put_slice(self.enc.seed());
            self.enc.seed().len()
        } else {
            0
        };

        let res = match self.encoder {
            Encoder::Stream => {
                self.buf.put_slice(payload);
                self.enc.seal_in_place(&mut self.buf[seed_len..])
            }
            Encoder::Aead { tag_len } => seal_block(&mut self.buf, &mut self.enc, tag_len, |out| {
                out.put_u16(payload.len() as u16);
                Ok(())
            })
            .and_then(|()| {
                seal_block(&mut self.buf, &mut self.enc, tag_len, |out| {
                    out.put_slice(payload);
                    Ok(())
                })
            }),
            Encoder::Aead2022Header {
                tag_len,
                stream_type,
            } => seal_block(&mut self.buf, &mut self.enc, tag_len, |out| {
                stream_type.encode_header(out, payload.len(), peer_seed)
            })
            .and_then(|()| {
                seal_block(&mut self.buf, &mut self.enc, tag_len, |out| {
                    out.put_slice(payload);
                    Ok(())
                })
            })
            .map(|()| {
                self.encoder = Encoder::Aead { tag_len };
            }),
        };

        if let Err(err) = res {
            self.buf.clear();
            return Err(err);
        }

        self.started = true;
        self.pos = 0;
        self.cap = self.buf.len();
        Ok(())
    }

    fn poll_write<S>(
        &mut self,
        cx: &mut Context<'_>,
        stream: &mut S,
        src: &[u8],
        peer_seed: Option<&[u8]>,
    ) -> Poll<io::Result<usize>>
    where
        S: AsyncWrite + Unpin + ?Sized,
    {
        ready!(self.poll_drain(cx, stream))?;
        let chunk = &src[..src.len().min(self.max_payload)];
        if chunk.is_empty() {
            return Poll::Ready(Ok(0));
        }

        self.encode_chunk(chunk, peer_seed)?;
        match self.poll_drain(cx, stream) {
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Ready(Ok(())) | Poll::Pending => Poll::Ready(Ok(chunk.len())),
        }
    }

    fn poll_flush<S>(&mut self, cx: &mut Context<'_>, stream: &mut S) -> Poll<io::Result<()>>
    where
        S: AsyncWrite + Unpin + ?Sized,
    {
        ready!(self.poll_drain(cx, stream))?;
        Pin::new(stream).poll_flush(cx)
    }
}

fn seal_block(
    out: &mut BytesMut,
    enc: &mut Encryptor,
    tag_len: usize,
    write_body: impl FnOnce(&mut BytesMut) -> io::Result<()>,
) -> io::Result<()> {
    let start = out.len();
    write_body(out)?;
    out.resize(out.len() + tag_len, 0u8);
    enc.seal_in_place(&mut out[start..])
}

fn unix_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use std::task::Waker;

    use futures_util::io::Cursor;
    use futures_util::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::addr::Address;
    use crate::cipher::Method;
    use crate::tcp::read_target_header;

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

    struct DripReader {
        wire: Vec<u8>,
        pos: usize,
        yield_pending: bool,
    }

    impl AsyncRead for DripReader {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            if self.pos >= self.wire.len() {
                return Poll::Ready(Ok(0));
            }
            self.yield_pending = !self.yield_pending;
            if self.yield_pending {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            let n = buf.len().min(3).min(self.wire.len() - self.pos);
            buf[..n].copy_from_slice(&self.wire[self.pos..self.pos + n]);
            self.pos += n;
            Poll::Ready(Ok(n))
        }
    }

    struct MockDuplex {
        inbound: Cursor<Vec<u8>>,
        outbound: Vec<u8>,
    }

    impl AsyncRead for MockDuplex {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.inbound).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for MockDuplex {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.outbound.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    fn seal_aead2022_response(
        key: &Key,
        req_salt: &[u8],
        first: &[u8],
        follow_ups: &[&[u8]],
    ) -> Vec<u8> {
        let tag_len = key.method().tag_len();
        let mut enc = key.encryptor();
        let mut wire = BytesMut::new();
        wire.put_slice(enc.seed());

        seal_block(&mut wire, &mut enc, tag_len, |out| {
            StreamType::Response.encode_header(out, first.len(), Some(req_salt))
        })
        .unwrap();
        seal_block(&mut wire, &mut enc, tag_len, |out| {
            out.put_slice(first);
            Ok(())
        })
        .unwrap();

        for chunk in follow_ups {
            seal_block(&mut wire, &mut enc, tag_len, |out| {
                out.put_u16(chunk.len() as u16);
                Ok(())
            })
            .unwrap();
            seal_block(&mut wire, &mut enc, tag_len, |out| {
                out.put_slice(chunk);
                Ok(())
            })
            .unwrap();
        }
        wire.to_vec()
    }

    async fn client_wire(key: &Key, chunks: &[&[u8]]) -> Vec<u8> {
        let mut client = CryptoStream::client(key.clone(), Vec::new());
        for chunk in chunks {
            client.write_all(chunk).await.unwrap();
        }
        client.close().await.unwrap();
        client.stream
    }

    fn target_header(target: &Address, padding_len: u16, payload: &[u8]) -> Vec<u8> {
        let mut header = Vec::new();
        target.encode(&mut header);
        header.extend_from_slice(&padding_len.to_be_bytes());
        header.resize(header.len() + padding_len as usize, 0);
        header.extend_from_slice(payload);
        header
    }

    #[test]
    fn aead2022_rejects_padding_over_900() {
        let key = Key::new(Method::Blake3Aes128Gcm, "cCOgj5XnbkAoGKhaT/qBqA==").unwrap();
        let target = Address::from_host_port("example.com", 8080).unwrap();
        let header = target_header(&target, 901, &[]);

        awak::block_on(async {
            let wire = client_wire(&key, &[&header]).await;
            let mut server = CryptoStream::server(key, Cursor::new(wire));
            let err = read_target_header(&mut server, true).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert!(err.to_string().contains("padding length exceeds 900"));
        });
    }

    #[test]
    fn aead2022_rejects_zero_padding_without_initial_payload() {
        let key = Key::new(Method::Blake3Aes128Gcm, "cCOgj5XnbkAoGKhaT/qBqA==").unwrap();
        let target = Address::from_host_port("example.com", 8080).unwrap();
        let header = target_header(&target, 0, &[]);

        awak::block_on(async {
            let wire = client_wire(&key, &[&header]).await;
            let mut server = CryptoStream::server(key, Cursor::new(wire));
            let err = read_target_header(&mut server, true).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert!(err.to_string().contains("no payload in first data chunk"));
        });
    }

    #[test]
    fn aead2022_accepts_zero_padding_with_initial_payload() {
        let key = Key::new(Method::Blake3Aes128Gcm, "cCOgj5XnbkAoGKhaT/qBqA==").unwrap();
        let target = Address::from_host_port("example.com", 8080).unwrap();
        let header = target_header(&target, 0, b"initial");

        awak::block_on(async {
            let wire = client_wire(&key, &[&header]).await;
            let mut server = CryptoStream::server(key, Cursor::new(wire));
            let parsed = read_target_header(&mut server, true).await.unwrap();
            assert_eq!(parsed, target);
        });
    }

    #[test]
    fn aead2022_accepts_padding_without_initial_payload() {
        let key = Key::new(Method::Blake3Aes128Gcm, "cCOgj5XnbkAoGKhaT/qBqA==").unwrap();
        let target = Address::from_host_port("example.com", 8080).unwrap();
        let header = target_header(&target, 16, &[]);

        awak::block_on(async {
            let wire = client_wire(&key, &[&header]).await;
            let mut server = CryptoStream::server(key, Cursor::new(wire));
            let parsed = read_target_header(&mut server, true).await.unwrap();
            assert_eq!(parsed, target);
        });
    }

    #[test]
    fn aead2022_accepts_header_spanning_chunks() {
        let key = Key::new(Method::Blake3Aes128Gcm, "cCOgj5XnbkAoGKhaT/qBqA==").unwrap();
        let target = Address::from_host_port("example.com", 8080).unwrap();
        let header = target_header(&target, 0, &[]);
        let split = header.len() - 2;

        awak::block_on(async {
            let wire = client_wire(&key, &[&header[..split], &header[split..]]).await;
            let mut server = CryptoStream::server(key, Cursor::new(wire));
            let parsed = read_target_header(&mut server, true).await.unwrap();
            assert_eq!(parsed, target);
        });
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

    #[test]
    fn cipher_read_across_fragmented_records_and_stream() {
        for (method, password) in [
            (Method::Aes128Gcm, "password"),
            (Method::Blake3Aes128Gcm, "cCOgj5XnbkAoGKhaT/qBqA=="),
            (Method::Aes256Cfb, "password"),
        ] {
            let key = Key::new(method, password).unwrap();
            let chunks: &[&[u8]] = &[b"alpha", &[0x5au8; 512], b"omega"];
            let expected = chunks.concat();

            awak::block_on(async {
                let mut writer = CryptoStream::client(key.clone(), Vec::new());
                for chunk in chunks {
                    writer.write_all(chunk).await.unwrap();
                }
                writer.close().await.unwrap();

                let mut reader = CryptoStream::server(
                    key,
                    DripReader {
                        wire: writer.stream,
                        pos: 0,
                        yield_pending: false,
                    },
                );
                let mut decoded = Vec::new();
                let mut scratch = [0u8; 7];
                loop {
                    let n = reader.read(&mut scratch).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    decoded.extend_from_slice(&scratch[..n]);
                }
                assert_eq!(decoded, expected);
            });
        }
    }

    #[test]
    fn aead2022_zero_length_initial_response_payload_does_not_spoof_eof() {
        let key = Key::new(Method::Blake3Aes128Gcm, "cCOgj5XnbkAoGKhaT/qBqA==").unwrap();

        awak::block_on(async {
            let mut client = CryptoStream::client(
                key.clone(),
                MockDuplex {
                    inbound: Cursor::new(Vec::new()),
                    outbound: Vec::new(),
                },
            );
            client.write_all(b"ping").await.unwrap();
            let req_salt = client.writer.local_seed().to_vec();

            client.stream.inbound =
                Cursor::new(seal_aead2022_response(&key, &req_salt, &[], &[b"world"]));
            let mut out = Vec::new();
            client.read_to_end(&mut out).await.unwrap();
            assert_eq!(out, b"world");

            // 0-length initial response followed by clean EOF returns 0 cleanly.
            let mut client_eof = CryptoStream::client(
                key.clone(),
                MockDuplex {
                    inbound: Cursor::new(Vec::new()),
                    outbound: Vec::new(),
                },
            );
            let eof_salt = client_eof.writer.local_seed().to_vec();
            client_eof.stream.inbound =
                Cursor::new(seal_aead2022_response(&key, &eof_salt, &[], &[]));
            let mut empty_out = Vec::new();
            client_eof.read_to_end(&mut empty_out).await.unwrap();
            assert!(empty_out.is_empty());
        });
    }

    #[test]
    fn truncated_streams_report_unexpected_eof_while_boundary_eof_is_clean() {
        let aead_key = Key::new(Method::Aes128Gcm, "password").unwrap();
        let aead2022_key = Key::new(Method::Blake3Aes128Gcm, "cCOgj5XnbkAoGKhaT/qBqA==").unwrap();

        awak::block_on(async {
            let mut empty_reader = CryptoStream::server(aead_key.clone(), Cursor::new(Vec::new()));
            let mut out = Vec::new();
            empty_reader.read_to_end(&mut out).await.unwrap();
            assert!(out.is_empty());

            // Valid SIP004 stream: 16B salt + 18B length + (5 + 16)B payload.
            let mut writer = CryptoStream::client(aead_key.clone(), Vec::new());
            writer.write_all(b"hello").await.unwrap();
            let wire = writer.stream;
            for cut in [5usize, 16 + 5, 16 + 18 + 3] {
                let mut reader =
                    CryptoStream::server(aead_key.clone(), Cursor::new(wire[..cut].to_vec()));
                let err = reader.read_to_end(&mut Vec::new()).await.unwrap_err();
                assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof, "cut={cut}");
            }

            // Valid AEAD-2022 stream truncated right after salt or mid-header.
            let mut w2022 = CryptoStream::client(aead2022_key.clone(), Vec::new());
            w2022.write_all(b"hello").await.unwrap();
            let wire2022 = w2022.stream;
            for cut in [16usize, 16 + 10] {
                let mut reader = CryptoStream::server(
                    aead2022_key.clone(),
                    Cursor::new(wire2022[..cut].to_vec()),
                );
                let err = reader.read_to_end(&mut Vec::new()).await.unwrap_err();
                assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof, "cut2022={cut}");
            }
        });
    }

    #[test]
    fn sip004_rejects_zero_or_oversized_length_above_0x3fff() {
        let key = Key::new(Method::Aes128Gcm, "password").unwrap();
        let tag_len = key.method().tag_len();

        awak::block_on(async {
            for bad_len in [0u16, 0x4000u16] {
                let mut enc = key.encryptor();
                let mut wire = BytesMut::new();
                wire.put_slice(enc.seed());
                seal_block(&mut wire, &mut enc, tag_len, |out| {
                    out.put_u16(bad_len);
                    Ok(())
                })
                .unwrap();

                let mut reader = CryptoStream::server(key.clone(), Cursor::new(wire.to_vec()));
                let err = reader.read(&mut [0u8; 16]).await.unwrap_err();
                assert_eq!(err.kind(), io::ErrorKind::InvalidData, "len={bad_len:#x}");
            }
        });
    }

    #[test]
    fn aead2022_server_write_before_reading_seed_recovers_cleanly() {
        let key = Key::new(Method::Blake3Aes128Gcm, "cCOgj5XnbkAoGKhaT/qBqA==").unwrap();

        awak::block_on(async {
            let mut client = CryptoStream::client(
                key.clone(),
                MockDuplex {
                    inbound: Cursor::new(Vec::new()),
                    outbound: Vec::new(),
                },
            );
            client.write_all(b"ping").await.unwrap();

            let mut server = CryptoStream::server(
                key,
                MockDuplex {
                    inbound: Cursor::new(client.stream.outbound.clone()),
                    outbound: Vec::new(),
                },
            );

            let err = server.write(b"pong").await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
            assert!(!server.writer.started);

            let mut req = [0u8; 4];
            server.read_exact(&mut req).await.unwrap();
            assert_eq!(&req, b"ping");

            server.write_all(b"pong").await.unwrap();
            server.close().await.unwrap();

            client.stream.inbound = Cursor::new(server.stream.outbound);
            let mut resp = Vec::new();
            client.read_to_end(&mut resp).await.unwrap();
            assert_eq!(resp, b"pong");
        });
    }

    #[test]
    fn aead2022_salt_filter_rejects_replays_and_ignores_unauthenticated_garbage() {
        let cases = [
            (Method::Blake3Aes128Gcm, "cCOgj5XnbkAoGKhaT/qBqA=="),
            (
                Method::Blake3ChaCha20Poly1305,
                "kN7w/y5xR2mP8qL4vT9zB1cF6hJ3sW0dY7gU2eA5nM8=",
            ),
        ];

        awak::block_on(async {
            for (method, psk) in cases {
                let key = Key::new(method, psk).unwrap();
                let filter = Arc::new(SaltFilter::new(Instant::now()));

                let mut client_wire = Vec::new();
                {
                    let mut client = CryptoStream::client(key.clone(), &mut client_wire);
                    client.write_all(b"hello-2022").await.unwrap();
                    client.flush().await.unwrap();
                }

                // 1) Tampered header tag must fail AEAD auth without poisoning the salt filter.
                let mut corrupted = client_wire.clone();
                let seed_len = method.seed_len();
                corrupted[seed_len] ^= 0xff;
                let mut bad_server = CryptoStream::server_with_filter(
                    key.clone(),
                    Cursor::new(corrupted),
                    Some(Arc::clone(&filter)),
                );
                assert!(bad_server.read(&mut [0u8; 16]).await.is_err());

                // 2) First authentic delivery succeeds and records the request salt.
                let mut ok_server = CryptoStream::server_with_filter(
                    key.clone(),
                    Cursor::new(client_wire.clone()),
                    Some(Arc::clone(&filter)),
                );
                let mut plain = Vec::new();
                ok_server.read_to_end(&mut plain).await.unwrap();
                assert_eq!(plain, b"hello-2022");

                // 3) Replaying the exact same authentic stream is rejected immediately.
                let mut replay_server =
                    CryptoStream::server_with_filter(key, Cursor::new(client_wire), Some(filter));
                let err = replay_server.read(&mut [0u8; 16]).await.unwrap_err();
                assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            }
        });
    }

    #[test]
    fn salt_filter_retains_across_single_rotation_and_evicts_after_two_rotations() {
        let t0 = Instant::now();
        let filter = SaltFilter::new(t0);
        let salt = [0x42u8; 32];

        filter.check_and_insert(&salt, t0).unwrap();
        assert!(
            filter
                .check_and_insert(&salt, t0 + Duration::from_secs(1))
                .is_err()
        );

        // After 1 rotation (60s), `salt` moves to `previous` and is STILL rejected.
        let t1 = t0 + SALT_ROTATE_INTERVAL + Duration::from_secs(5);
        assert!(filter.check_and_insert(&salt, t1).is_err());

        // After 2 rotations (120s+), `previous` is cleared (timestamp check already rejects >30s).
        let t2 = t0 + SALT_ROTATE_INTERVAL * 2 + Duration::from_secs(5);
        filter.check_and_insert(&salt, t2).unwrap();
    }
}
