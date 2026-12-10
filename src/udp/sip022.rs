//! AEAD-2022 (SIP022) UDP packet codec.

use std::io;
use std::time::{SystemTime, UNIX_EPOCH};

use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use aes::{Aes128, Aes256, Block};
use bytes::{Buf, Bytes};

use crate::addr::Address;
use crate::cipher::{Key, Method, derive_blake3_subkey, udp_open, udp_seal};

const CLIENT_TYPE: u8 = 0;
const SERVER_TYPE: u8 = 1;
const TIMESTAMP_MAX_DIFF: u64 = 30;
const AES_HEADER_LEN: usize = 16;
const CHACHA_NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;

pub struct ClientPacket {
    pub client_session_id: u64,
    pub packet_id: u64,
    pub target: Address,
    pub payload: Bytes,
}

pub struct ServerPacket {
    pub server_session_id: u64,
    pub packet_id: u64,
    pub client_session_id: u64,
    pub source: Address,
    pub payload: Bytes,
}

/// Lock-free SIP022 packet codec with single-slot session subkey cache.
pub struct Sip022 {
    method: Method,
    psk: Vec<u8>,
    cached_subkey: Option<(u64, [u8; 32])>,
}

impl Sip022 {
    pub fn new(method: Method, psk: &[u8]) -> io::Result<Self> {
        if !method.is_aead2022() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not an AEAD 2022 method",
            ));
        }
        if psk.len() != method.key_len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "key length must be {} for 2022 AEAD ciphers",
                    method.key_len()
                ),
            ));
        }
        Ok(Self {
            method,
            psk: psk.to_vec(),
            cached_subkey: None,
        })
    }

    pub fn from_key(key: &Key) -> io::Result<Option<Self>> {
        if key.method().is_aead2022() {
            Ok(Some(Self::new(key.method(), key.as_bytes())?))
        } else {
            Ok(None)
        }
    }

    fn subkey(&mut self, session_id: u64) -> &[u8] {
        let key_len = self.method.key_len();
        if self.cached_subkey.as_ref().map(|(id, _)| *id) != Some(session_id) {
            let derived = derive_blake3_subkey(&self.psk, &session_id.to_be_bytes());
            self.cached_subkey = Some((session_id, derived));
        }
        &self.cached_subkey.as_ref().expect("populated").1[..key_len]
    }

    fn packet_key(&mut self, session_id: u64) -> &[u8] {
        if self.method.is_chacha2022() {
            &self.psk
        } else {
            self.subkey(session_id)
        }
    }

    fn seal_body(
        &mut self,
        session_id: u64,
        nonce: &[u8],
        mut body: Vec<u8>,
    ) -> io::Result<Vec<u8>> {
        let method = self.method;
        let key = self.packet_key(session_id);
        udp_seal(method, key, nonce, &mut body)?;
        Ok(body)
    }

    fn open_body(
        &mut self,
        session_id: u64,
        nonce: &[u8],
        mut body: Vec<u8>,
    ) -> io::Result<Vec<u8>> {
        if body.len() < TAG_LEN {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "packet shorter than AEAD tag",
            ));
        }
        let method = self.method;
        let key = self.packet_key(session_id);
        udp_open(method, key, nonce, &mut body)?;
        Ok(body)
    }

    pub fn open_client(&mut self, packet: &[u8]) -> io::Result<ClientPacket> {
        let (session_id, packet_id, mut plaintext) = self.open_envelope(packet)?;
        if self.method.is_chacha2022() {
            let body_sid = plaintext.try_get_u64()?;
            let body_pid = plaintext.try_get_u64()?;
            if body_sid != session_id || body_pid != packet_id {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "session id or packet id mismatch in packet header",
                ));
            }
        }
        let socket_type = plaintext.try_get_u8()?;
        if socket_type != CLIENT_TYPE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid socket type {socket_type:#x}, expecting {CLIENT_TYPE:#x}"),
            ));
        }
        check_timestamp(plaintext.try_get_u64()?)?;
        skip_padding(&mut plaintext)?;
        let (consumed, target) = Address::decode(&plaintext)?;
        plaintext.advance(consumed);

        Ok(ClientPacket {
            client_session_id: session_id,
            packet_id,
            target,
            payload: plaintext,
        })
    }

    pub fn open_server(&mut self, packet: &[u8]) -> io::Result<ServerPacket> {
        let (session_id, packet_id, mut plaintext) = self.open_envelope(packet)?;
        if self.method.is_chacha2022() {
            let body_sid = plaintext.try_get_u64()?;
            let body_pid = plaintext.try_get_u64()?;
            if body_sid != session_id || body_pid != packet_id {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "session id or packet id mismatch in packet header",
                ));
            }
        }
        let socket_type = plaintext.try_get_u8()?;
        if socket_type != SERVER_TYPE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid socket type {socket_type:#x}, expecting {SERVER_TYPE:#x}"),
            ));
        }
        check_timestamp(plaintext.try_get_u64()?)?;
        let client_session_id = plaintext.try_get_u64()?;
        skip_padding(&mut plaintext)?;
        let (consumed, source) = Address::decode(&plaintext)?;
        plaintext.advance(consumed);

        Ok(ServerPacket {
            server_session_id: session_id,
            packet_id,
            client_session_id,
            source,
            payload: plaintext,
        })
    }

    pub fn seal_client(
        &mut self,
        client_session_id: u64,
        packet_id: u64,
        target: &Address,
        payload: &[u8],
    ) -> io::Result<Bytes> {
        let mut body = Vec::with_capacity(64 + payload.len());
        if self.method.is_chacha2022() {
            body.extend_from_slice(&client_session_id.to_be_bytes());
            body.extend_from_slice(&packet_id.to_be_bytes());
        }
        body.push(CLIENT_TYPE);
        body.extend_from_slice(&now().to_be_bytes());
        body.extend_from_slice(&0u16.to_be_bytes());
        target.encode(&mut body);
        body.extend_from_slice(payload);
        self.seal_envelope(client_session_id, packet_id, body)
    }

    pub fn seal_server(
        &mut self,
        server_session_id: u64,
        packet_id: u64,
        client_session_id: u64,
        source: &Address,
        payload: &[u8],
    ) -> io::Result<Bytes> {
        let mut body = Vec::with_capacity(64 + payload.len());
        if self.method.is_chacha2022() {
            body.extend_from_slice(&server_session_id.to_be_bytes());
            body.extend_from_slice(&packet_id.to_be_bytes());
        }
        body.push(SERVER_TYPE);
        body.extend_from_slice(&now().to_be_bytes());
        body.extend_from_slice(&client_session_id.to_be_bytes());
        body.extend_from_slice(&0u16.to_be_bytes());
        source.encode(&mut body);
        body.extend_from_slice(payload);
        self.seal_envelope(server_session_id, packet_id, body)
    }

    fn seal_envelope(
        &mut self,
        session_id: u64,
        packet_id: u64,
        body: Vec<u8>,
    ) -> io::Result<Bytes> {
        if self.method.is_chacha2022() {
            let mut nonce = vec![0u8; CHACHA_NONCE_LEN];
            rand::fill(&mut nonce[..]);
            let sealed = self.seal_body(session_id, &nonce, body)?;
            let mut packet = nonce;
            packet.extend_from_slice(&sealed);
            return Ok(Bytes::from(packet));
        }

        let mut header = Block::default();
        header[..8].copy_from_slice(&session_id.to_be_bytes());
        header[8..].copy_from_slice(&packet_id.to_be_bytes());
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&header[4..16]);
        self.encrypt_header(&mut header)?;
        let sealed = self.seal_body(session_id, &nonce, body)?;

        let mut packet = Vec::with_capacity(AES_HEADER_LEN + sealed.len());
        packet.extend_from_slice(&header);
        packet.extend_from_slice(&sealed);
        Ok(Bytes::from(packet))
    }

    fn encrypt_header(&self, header: &mut Block) -> io::Result<()> {
        match self.method {
            Method::Blake3Aes128Gcm => {
                let cipher = Aes128::new_from_slice(&self.psk).map_err(io::Error::other)?;
                cipher.encrypt_block(header);
            }
            _ => {
                let cipher = Aes256::new_from_slice(&self.psk).map_err(io::Error::other)?;
                cipher.encrypt_block(header);
            }
        }
        Ok(())
    }

    fn decrypt_header(&self, header: &mut Block) -> io::Result<()> {
        match self.method {
            Method::Blake3Aes128Gcm => {
                let cipher = Aes128::new_from_slice(&self.psk).map_err(io::Error::other)?;
                cipher.decrypt_block(header);
            }
            _ => {
                let cipher = Aes256::new_from_slice(&self.psk).map_err(io::Error::other)?;
                cipher.decrypt_block(header);
            }
        }
        Ok(())
    }

    fn open_envelope(&mut self, packet: &[u8]) -> io::Result<(u64, u64, Bytes)> {
        if self.method.is_chacha2022() {
            if packet.len() < CHACHA_NONCE_LEN + 16 + TAG_LEN {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "packet too short",
                ));
            }
            let nonce = &packet[..CHACHA_NONCE_LEN];
            let body = self.open_body(0, nonce, packet[CHACHA_NONCE_LEN..].to_vec())?;
            if body.len() < 16 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "packet too short",
                ));
            }
            let session_id = u64::from_be_bytes(body[..8].try_into().unwrap());
            let packet_id = u64::from_be_bytes(body[8..16].try_into().unwrap());
            return Ok((session_id, packet_id, Bytes::from(body)));
        }

        if packet.len() < AES_HEADER_LEN + 16 + TAG_LEN {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "packet too short",
            ));
        }
        let mut header = Block::default();
        header.copy_from_slice(&packet[..AES_HEADER_LEN]);
        self.decrypt_header(&mut header)?;
        let session_id = u64::from_be_bytes(header[..8].try_into().unwrap());
        let packet_id = u64::from_be_bytes(header[8..16].try_into().unwrap());
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&header[4..16]);

        let body = self.open_body(session_id, &nonce, packet[AES_HEADER_LEN..].to_vec())?;
        Ok((session_id, packet_id, Bytes::from(body)))
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn check_timestamp(ts: u64) -> io::Result<()> {
    let diff = now().abs_diff(ts);
    if diff > TIMESTAMP_MAX_DIFF {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid timestamp, clock skew {diff}s"),
        ));
    }
    Ok(())
}

fn skip_padding(cursor: &mut Bytes) -> io::Result<()> {
    let n = cursor.try_get_u16()? as usize;
    if cursor.remaining() < n {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "packet too short",
        ));
    }
    cursor.advance(n);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PSK16: [u8; 16] = [0x11; 16];
    const PSK32: [u8; 32] = [0x22; 32];

    #[test]
    fn subkey_cache_returns_same_bytes_and_handles_switches() {
        let mut codec = Sip022::new(Method::Blake3Aes128Gcm, &PSK16).unwrap();
        let first = codec.subkey(0x0102_0304_0506_0708).to_vec();
        let expected = &derive_blake3_subkey(&PSK16, &0x0102_0304_0506_0708u64.to_be_bytes())[..16];
        assert_eq!(first, expected);
        assert_eq!(codec.subkey(0x0102_0304_0506_0708), first.as_slice());

        let other = codec.subkey(2).to_vec();
        assert_ne!(first, other);
        assert_eq!(codec.subkey(0x0102_0304_0506_0708), first.as_slice());
    }

    #[test]
    fn packet_round_trip_after_session_switch() {
        let mut codec = Sip022::new(Method::Blake3Aes128Gcm, &PSK16).unwrap();
        let warm_addr = Address::from_host_port("127.0.0.1", 1).unwrap();
        let warm = codec.seal_client(0xaaa, 1, &warm_addr, b"other").unwrap();
        let _ = codec.open_client(&warm).unwrap();

        let target = Address::from_host_port("example.com", 8080).unwrap();
        let packet = codec.seal_client(0xbbb, 1, &target, b"payload").unwrap();
        let decoded = codec.open_client(&packet).unwrap();
        assert_eq!(decoded.client_session_id, 0xbbb);
        assert_eq!(decoded.target, target);
        assert_eq!(&decoded.payload[..], b"payload");
    }

    #[test]
    fn chacha_method_round_trips_without_subkey_cache() {
        let mut codec = Sip022::new(Method::Blake3ChaCha20Poly1305, &PSK32).unwrap();
        let source = Address::from_host_port("1.2.3.4", 53).unwrap();
        let packet = codec.seal_server(7, 3, 0x1234, &source, b"reply").unwrap();
        let decoded = codec.open_server(&packet).unwrap();
        assert_eq!(decoded.server_session_id, 7);
        assert_eq!(decoded.packet_id, 3);
        assert_eq!(decoded.client_session_id, 0x1234);
        assert_eq!(decoded.source, source);
        assert_eq!(&decoded.payload[..], b"reply");
        assert!(codec.cached_subkey.is_none());
    }
}
