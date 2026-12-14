//! AEAD-2022 (SIP022) UDP wire framing and session codecs.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;

use crate::addr::Address;
use crate::cipher::{AeadCipher, BlockCipher, Key, Method, TAG_LEN};

const TIMESTAMP_MAX_DIFF: u64 = 30;
const AES_HEADER_LEN: usize = 16;
const CHACHA_NONCE_LEN: usize = 24;

const BLOCK_BIT_LOG: u32 = 6;
const RING_BLOCKS: u64 = 128;
const WINDOW_SIZE: u64 = (RING_BLOCKS - 1) * (1 << BLOCK_BIT_LOG);
const BLOCK_MASK: u64 = RING_BLOCKS - 1;
const BIT_MASK: u64 = (1 << BLOCK_BIT_LOG) - 1;

#[derive(Clone, Copy)]
enum Header {
    Client,
    Server(u64),
}

impl Header {
    const fn packet_type(self) -> u8 {
        match self {
            Self::Client => 0,
            Self::Server(_) => 1,
        }
    }

    const fn fixed_len(self) -> usize {
        match self {
            Self::Client => 1 + 8 + 2,
            Self::Server(_) => 1 + 8 + 8 + 2,
        }
    }

    fn encode(self, buf: &mut Vec<u8>, addr: &Address, payload: &[u8]) {
        buf.push(self.packet_type());
        buf.extend_from_slice(&unix_secs().to_be_bytes());
        if let Self::Server(client_session_id) = self {
            buf.extend_from_slice(&client_session_id.to_be_bytes());
        }
        buf.extend_from_slice(&0u16.to_be_bytes());
        addr.encode(buf);
        buf.extend_from_slice(payload);
    }

    fn decode(self, plaintext: Bytes, offset: usize) -> io::Result<(Address, Bytes)> {
        let mut cursor = &plaintext[offset..];
        let expected_type = self.packet_type();
        let actual_type = take(&mut cursor, 1)?[0];
        if actual_type != expected_type {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid socket type {actual_type:#x}, expecting {expected_type:#x}"),
            ));
        }

        let ts = take_u64(&mut cursor)?;
        let diff = unix_secs().abs_diff(ts);
        if diff > TIMESTAMP_MAX_DIFF {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid timestamp, clock skew {diff}s"),
            ));
        }

        if let Self::Server(client_session_id) = self
            && take_u64(&mut cursor)? != client_session_id
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "mismatched client session id",
            ));
        }

        let pad_len = u16::from_be_bytes(take(&mut cursor, 2)?.try_into().unwrap()) as usize;
        take(&mut cursor, pad_len)?;
        let (consumed, addr) = Address::decode(cursor)?;
        Ok((addr, plaintext.slice_ref(&cursor[consumed..])))
    }
}

enum Cipher {
    AesGcm { key: Key, header: BlockCipher },
    XChaCha(AeadCipher),
}

impl Cipher {
    fn new(key: &Key) -> io::Result<Self> {
        let method = key.method();
        let psk = key.as_bytes();
        match method {
            Method::Blake3ChaCha20Poly1305 => Ok(Self::XChaCha(AeadCipher::new_xchacha(psk)?)),
            Method::Blake3Aes128Gcm | Method::Blake3Aes256Gcm => Ok(Self::AesGcm {
                key: key.clone(),
                header: BlockCipher::new(method, psk)?,
            }),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not an AEAD 2022 method",
            )),
        }
    }

    fn subkey(&self, session_id: u64) -> io::Result<Option<AeadCipher>> {
        match self {
            Self::XChaCha(_) => Ok(None),
            Self::AesGcm { key, .. } => AeadCipher::new_blake3_subkey(
                key.method(),
                key.as_bytes(),
                &session_id.to_be_bytes(),
            )
            .map(Some),
        }
    }

    fn seal(
        &self,
        session_id: u64,
        packet_id: u64,
        subkey: Option<&AeadCipher>,
        header: Header,
        addr: &Address,
        payload: &[u8],
    ) -> io::Result<Bytes> {
        let body_len = header.fixed_len() + addr.encoded_len() + payload.len();
        match self {
            Self::XChaCha(aead) => {
                let mut packet = Vec::with_capacity(CHACHA_NONCE_LEN + 16 + body_len + TAG_LEN);
                packet.resize(CHACHA_NONCE_LEN, 0);
                rand::fill(&mut packet[..CHACHA_NONCE_LEN]);
                packet.extend_from_slice(&session_id.to_be_bytes());
                packet.extend_from_slice(&packet_id.to_be_bytes());
                header.encode(&mut packet, addr, payload);
                packet.resize(packet.len() + TAG_LEN, 0);

                let (nonce, body) = packet.split_at_mut(CHACHA_NONCE_LEN);
                aead.seal_in_place(nonce, body)?;
                Ok(Bytes::from(packet))
            }
            Self::AesGcm { header: block, .. } => {
                let mut packet = Vec::with_capacity(AES_HEADER_LEN + body_len + TAG_LEN);
                let mut hdr = [0u8; AES_HEADER_LEN];
                hdr[..8].copy_from_slice(&session_id.to_be_bytes());
                hdr[8..].copy_from_slice(&packet_id.to_be_bytes());
                let mut nonce = [0u8; 12];
                nonce.copy_from_slice(&hdr[4..16]);
                block.encrypt(&mut hdr);

                packet.extend_from_slice(&hdr);
                header.encode(&mut packet, addr, payload);
                packet.resize(packet.len() + TAG_LEN, 0);

                subkey
                    .expect("AES-GCM requires session subkey")
                    .seal_in_place(&nonce, &mut packet[AES_HEADER_LEN..])?;
                Ok(Bytes::from(packet))
            }
        }
    }

    fn open<'a>(
        &self,
        packet: &[u8],
        header: Header,
        cached: impl FnOnce(u64) -> Option<&'a AeadCipher>,
    ) -> io::Result<(u64, u64, Address, Bytes, Option<AeadCipher>)> {
        match self {
            Self::XChaCha(aead) => {
                if packet.len() < CHACHA_NONCE_LEN + 16 + header.fixed_len() + TAG_LEN {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "packet too short",
                    ));
                }
                let mut body = packet[CHACHA_NONCE_LEN..].to_vec();
                let plain_len = aead.open_in_place(&packet[..CHACHA_NONCE_LEN], &mut body)?;
                body.truncate(plain_len);
                let plaintext = Bytes::from(body);
                let session_id = u64::from_be_bytes(plaintext[..8].try_into().unwrap());
                let packet_id = u64::from_be_bytes(plaintext[8..16].try_into().unwrap());
                let (addr, payload) = header.decode(plaintext, 16)?;
                Ok((session_id, packet_id, addr, payload, None))
            }
            Self::AesGcm {
                key,
                header: block_cipher,
            } => {
                if packet.len() < AES_HEADER_LEN + header.fixed_len() + TAG_LEN {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "packet too short",
                    ));
                }
                let mut block = [0u8; AES_HEADER_LEN];
                block.copy_from_slice(&packet[..AES_HEADER_LEN]);
                block_cipher.decrypt(&mut block);
                let session_id = u64::from_be_bytes(block[..8].try_into().unwrap());
                let packet_id = u64::from_be_bytes(block[8..16].try_into().unwrap());
                let mut nonce = [0u8; 12];
                nonce.copy_from_slice(&block[4..16]);

                let mut body = packet[AES_HEADER_LEN..].to_vec();
                let (plain_len, derived) = match cached(session_id) {
                    Some(subkey) => (subkey.open_in_place(&nonce, &mut body)?, None),
                    None => {
                        let subkey = AeadCipher::new_blake3_subkey(
                            key.method(),
                            key.as_bytes(),
                            &session_id.to_be_bytes(),
                        )?;
                        let len = subkey.open_in_place(&nonce, &mut body)?;
                        (len, Some(subkey))
                    }
                };
                body.truncate(plain_len);
                let (addr, payload) = header.decode(Bytes::from(body), 0)?;
                Ok((session_id, packet_id, addr, payload, derived))
            }
        }
    }
}

/// Outbound SIP022 session sealer with pre-derived subkey and monotonic packet counter.
pub(super) struct Sealer {
    cipher: Arc<Cipher>,
    subkey: Option<AeadCipher>,
    session_id: u64,
    header: Header,
    next_packet_id: AtomicU64,
}

impl Sealer {
    fn client(cipher: Arc<Cipher>, session_id: u64) -> io::Result<Self> {
        Self::new(cipher, session_id, Header::Client)
    }

    fn server(cipher: Arc<Cipher>, client_session_id: u64) -> io::Result<Self> {
        Self::new(
            cipher,
            random_session_id(),
            Header::Server(client_session_id),
        )
    }

    fn new(cipher: Arc<Cipher>, session_id: u64, header: Header) -> io::Result<Self> {
        let subkey = cipher.subkey(session_id)?;
        Ok(Self {
            cipher,
            subkey,
            session_id,
            header,
            next_packet_id: AtomicU64::new(1),
        })
    }

    pub(super) fn seal(&self, addr: &Address, payload: &[u8]) -> io::Result<Bytes> {
        let packet_id = self.next_packet_id.fetch_add(1, Ordering::Relaxed);
        self.cipher.seal(
            self.session_id,
            packet_id,
            self.subkey.as_ref(),
            self.header,
            addr,
            payload,
        )
    }
}

struct PeerSession {
    session_id: u64,
    subkey: Option<AeadCipher>,
    window: PacketWindow,
}

/// Inbound SIP022 client session opener tracking current and previous server sessions.
pub(super) struct Opener {
    cipher: Arc<Cipher>,
    client_session_id: u64,
    current: Option<Box<PeerSession>>,
    previous: Option<Box<PeerSession>>,
}

impl Opener {
    fn new(cipher: Arc<Cipher>, client_session_id: u64) -> Self {
        Self {
            cipher,
            client_session_id,
            current: None,
            previous: None,
        }
    }

    fn cached_subkey(&self, session_id: u64) -> Option<&AeadCipher> {
        [self.current.as_deref(), self.previous.as_deref()]
            .into_iter()
            .flatten()
            .find(|p| p.session_id == session_id)
            .and_then(|p| p.subkey.as_ref())
    }

    pub(super) fn open(&mut self, packet: &[u8]) -> io::Result<(Address, Bytes)> {
        let header = Header::Server(self.client_session_id);
        let (server_session_id, packet_id, source, payload, new_key) =
            self.cipher
                .open(packet, header, |id| self.cached_subkey(id))?;

        if let Some(cur) = self.current.as_deref_mut()
            && cur.session_id == server_session_id
        {
            cur.window.validate(server_session_id, packet_id)?;
        } else if let Some(prev) = self.previous.as_deref_mut()
            && prev.session_id == server_session_id
        {
            prev.window.validate(server_session_id, packet_id)?;
            std::mem::swap(&mut self.current, &mut self.previous);
        } else {
            let window = PacketWindow::accept_first(server_session_id, packet_id)?;
            self.previous = self.current.take();
            self.current = Some(Box::new(PeerSession {
                session_id: server_session_id,
                subkey: new_key,
                window,
            }));
        }
        Ok((source, payload))
    }
}

struct Session {
    inbound_key: Option<AeadCipher>,
    window: PacketWindow,
    last_active: Instant,
    sealer: Arc<Sealer>,
}

/// Server-side SIP022 codec unifying inbound subkey caching, replay protection, and outbound state.
pub(super) struct Server {
    cipher: Arc<Cipher>,
    sessions: HashMap<u64, Session>,
}

impl Server {
    pub(super) fn new(key: &Key) -> io::Result<Self> {
        Ok(Self {
            cipher: Arc::new(Cipher::new(key)?),
            sessions: HashMap::new(),
        })
    }

    pub(super) fn open(
        &mut self,
        packet: &[u8],
        now: Instant,
    ) -> io::Result<(Address, u64, Bytes)> {
        let (session_id, packet_id, target, payload, new_key) =
            self.cipher.open(packet, Header::Client, |id| {
                self.sessions.get(&id).and_then(|s| s.inbound_key.as_ref())
            })?;

        match self.sessions.entry(session_id) {
            Entry::Occupied(mut occupied) => {
                let s = occupied.get_mut();
                s.window.validate(session_id, packet_id)?;
                s.last_active = now;
            }
            Entry::Vacant(vacant) => {
                let window = PacketWindow::accept_first(session_id, packet_id)?;
                let sealer = Arc::new(Sealer::server(Arc::clone(&self.cipher), session_id)?);
                vacant.insert(Session {
                    inbound_key: new_key,
                    window,
                    last_active: now,
                    sealer,
                });
            }
        }
        Ok((target, session_id, payload))
    }

    pub(super) fn sealer(&self, client_session_id: u64) -> io::Result<Arc<Sealer>> {
        self.sessions
            .get(&client_session_id)
            .map(|s| Arc::clone(&s.sealer))
            .ok_or_else(|| io::Error::other("missing SIP022 session"))
    }

    pub(super) fn sweep_idle(&mut self, now: Instant, idle: Duration) {
        self.sessions.retain(|_, s| {
            Arc::strong_count(&s.sealer) > 1 || now.saturating_duration_since(s.last_active) < idle
        });
    }
}

pub(super) fn client_pair(key: &Key) -> io::Result<(Sealer, Opener)> {
    let cipher = Arc::new(Cipher::new(key)?);
    let session_id = random_session_id();
    let sealer = Sealer::client(Arc::clone(&cipher), session_id)?;
    let opener = Opener::new(cipher, session_id);
    Ok((sealer, opener))
}

fn take<'a>(cursor: &mut &'a [u8], n: usize) -> io::Result<&'a [u8]> {
    if cursor.len() < n {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "packet too short",
        ));
    }
    let (head, tail) = cursor.split_at(n);
    *cursor = tail;
    Ok(head)
}

fn take_u64(cursor: &mut &[u8]) -> io::Result<u64> {
    Ok(u64::from_be_bytes(take(cursor, 8)?.try_into().unwrap()))
}

fn unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn random_session_id() -> u64 {
    let mut buf = [0u8; 8];
    rand::fill(&mut buf[..]);
    let id = u64::from_be_bytes(buf);
    if id == 0 { 1 } else { id }
}

/// Sliding replay window over 64-bit SIP022 packet IDs.
struct PacketWindow {
    last: u64,
    ring: [u64; RING_BLOCKS as usize],
}

impl PacketWindow {
    fn new() -> Self {
        Self {
            last: 0,
            ring: [0; RING_BLOCKS as usize],
        }
    }

    fn accept_first(session_id: u64, packet_id: u64) -> io::Result<Self> {
        let mut window = Self::new();
        window.validate(session_id, packet_id)?;
        Ok(window)
    }

    fn validate(&mut self, session_id: u64, packet_id: u64) -> io::Result<()> {
        if !self.insert(packet_id) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("replayed 2022 udp packet: session {session_id:x}, packet id {packet_id}"),
            ));
        }
        Ok(())
    }

    fn insert(&mut self, packet_id: u64) -> bool {
        if packet_id == u64::MAX {
            return false;
        }

        let mut index_block = packet_id >> BLOCK_BIT_LOG;
        if packet_id > self.last {
            let current = self.last >> BLOCK_BIT_LOG;
            let diff = (index_block - current).min(RING_BLOCKS);
            for d in 1..=diff {
                self.ring[((current + d) & BLOCK_MASK) as usize] = 0;
            }
            self.last = packet_id;
        } else if self.last - packet_id > WINDOW_SIZE {
            return false;
        }

        index_block &= BLOCK_MASK;
        let index_bit = packet_id & BIT_MASK;
        let old = self.ring[index_block as usize];
        let new = old | (1 << index_bit);
        self.ring[index_block as usize] = new;
        old != new
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PSK16: &str = "cCOgj5XnbkAoGKhaT/qBqA==";
    const PSK32: &str = "Lc3+5p2N+vP0fP5p2N+vP0fP5p2N+vP0fP5p2N+vP0c=";

    #[test]
    fn client_and_server_round_trip_across_2022_methods() {
        for (method, pass) in [
            (Method::Blake3Aes128Gcm, PSK16),
            (Method::Blake3Aes256Gcm, PSK32),
            (Method::Blake3ChaCha20Poly1305, PSK32),
        ] {
            let key = Key::new(method, pass).unwrap();
            let (sealer, mut opener) = client_pair(&key).unwrap();
            let (_, mut other_opener) = client_pair(&key).unwrap();
            let mut server = Server::new(&key).unwrap();
            let target = Address::from_host_port("example.com", 8080).unwrap();

            let req = sealer.seal(&target, b"ping").unwrap();
            let (decoded_target, sid, body) = server.open(&req, Instant::now()).unwrap();
            assert_eq!(decoded_target, target);
            assert_eq!(sid, sealer.session_id);
            assert_eq!(&body[..], b"ping");

            let reply = server.sealer(sid).unwrap().seal(&target, b"pong").unwrap();
            assert!(other_opener.open(&reply).is_err());

            let (source, payload) = opener.open(&reply).unwrap();
            assert_eq!(source, target);
            assert_eq!(&payload[..], b"pong");
            assert!(opener.previous.is_none());
            assert_eq!(
                opener.current.as_ref().unwrap().subkey.is_some(),
                method != Method::Blake3ChaCha20Poly1305
            );
        }
    }

    #[test]
    fn client_rejects_replayed_replies_and_tracks_rotated_server_sessions() {
        for (method, pass) in [
            (Method::Blake3Aes128Gcm, PSK16),
            (Method::Blake3ChaCha20Poly1305, PSK32),
        ] {
            let key = Key::new(method, pass).unwrap();
            let (sealer, mut opener) = client_pair(&key).unwrap();
            let mut server_1 = Server::new(&key).unwrap();
            let mut server_2 = Server::new(&key).unwrap();
            let target = Address::from_host_port("127.0.0.1", 5353).unwrap();

            let req = sealer.seal(&target, b"q").unwrap();
            let (_, sid, _) = server_1.open(&req, Instant::now()).unwrap();
            let (_, _, _) = server_2.open(&req, Instant::now()).unwrap();

            let reply_s1_1 = server_1.sealer(sid).unwrap().seal(&target, b"r1").unwrap();
            let reply_s1_2 = server_1
                .sealer(sid)
                .unwrap()
                .seal(&target, b"r1-late")
                .unwrap();
            let reply_s2_1 = server_2.sealer(sid).unwrap().seal(&target, b"r2").unwrap();

            assert_eq!(opener.open(&reply_s1_1).unwrap().1, &b"r1"[..]);
            // Direct replay on server_1 session must fail.
            assert!(opener.open(&reply_s1_1).is_err());

            // Reply from rotated server_2 shifts server_1 to `previous` while keeping both windows.
            assert_eq!(opener.open(&reply_s2_1).unwrap().1, &b"r2"[..]);
            assert!(opener.current.is_some() && opener.previous.is_some());
            assert!(opener.open(&reply_s1_1).is_err());
            assert!(opener.open(&reply_s2_1).is_err());

            // Late out-of-order reply from previous server_1 still succeeds once.
            assert_eq!(opener.open(&reply_s1_2).unwrap().1, &b"r1-late"[..]);
            assert!(opener.open(&reply_s1_2).is_err());
        }
    }

    #[test]
    fn server_replay_window_survives_sweep_and_replays_do_not_refresh_idle_timer() {
        let base = Instant::now();
        let t0 = base + Duration::from_secs(10);
        let t1 = t0 + Duration::from_secs(10);
        let key = Key::new(Method::Blake3Aes128Gcm, PSK16).unwrap();
        let mut server = Server::new(&key).unwrap();
        let (sealer_a, mut opener_a) = client_pair(&key).unwrap();
        let (sealer_b, _) = client_pair(&key).unwrap();

        let target = Address::from_host_port("127.0.0.1", 8080).unwrap();
        let pkt_a = sealer_a.seal(&target, b"ping-a").unwrap();
        let pkt_b = sealer_b.seal(&target, b"ping-b").unwrap();

        let (_, sid_b, _) = server.open(&pkt_b, base).unwrap();
        let (_, sid_a, _) = server.open(&pkt_a, t0).unwrap();

        // Corrupt packet must neither pollute the session table nor allocate outbound state.
        let mut bad = pkt_a.to_vec();
        bad[0] ^= 0xff;
        assert!(server.open(&bad, t0).is_err());
        assert_eq!(server.sessions.len(), 2);

        // Replaying at a later timestamp must fail without refreshing activity.
        assert!(server.open(&pkt_a, t1).is_err());
        assert_eq!(server.sessions[&sid_a].last_active, t0);

        // Sweep with a 15s idle window: sid_a (idle 10s) stays, sid_b (idle 20s) is evicted.
        server.sweep_idle(t1, Duration::from_secs(15));
        assert!(!server.sessions.contains_key(&sid_b));
        assert!(server.sessions.contains_key(&sid_a));
        assert!(server.open(&pkt_a, t1).is_err());

        // While a live flow holds Arc<Sealer>, sweep must not evict sid_a.
        let outbound = server.sealer(sid_a).unwrap();
        let reply = outbound.seal(&target, b"pong").unwrap();
        assert_eq!(opener_a.open(&reply).unwrap().1, &b"pong"[..]);

        server.sweep_idle(t1, Duration::from_secs(5));
        assert!(server.sessions.contains_key(&sid_a));

        // Once all flows release the handle, sweeping with a 5s window evicts sid_a.
        drop(outbound);
        server.sweep_idle(t1, Duration::from_secs(5));
        assert!(!server.sessions.contains_key(&sid_a));
    }
}
