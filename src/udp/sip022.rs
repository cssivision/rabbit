//! AEAD-2022 (SIP022) UDP packet codec.

use std::collections::HashMap;
use std::io;
use std::time::{SystemTime, UNIX_EPOCH};

use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use aes::{Aes128, Aes256, Block};
use bytes::{Buf, Bytes};

use crate::addr::Address;
use crate::cipher::{Key, Method, UdpAeadKey, derive_blake3_subkey};

const CLIENT_TYPE: u8 = 0;
const SERVER_TYPE: u8 = 1;
const TIMESTAMP_MAX_DIFF: u64 = 30;
const AES_HEADER_LEN: usize = 16;
const CHACHA_NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
const MAX_CACHED_KEYS: usize = 4096;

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

enum HeaderCipher {
    Aes128(Box<Aes128>),
    Aes256(Box<Aes256>),
}

impl HeaderCipher {
    fn encrypt(&self, header: &mut Block) {
        match self {
            Self::Aes128(cipher) => cipher.encrypt_block(header),
            Self::Aes256(cipher) => cipher.encrypt_block(header),
        }
    }

    fn decrypt(&self, header: &mut Block) {
        match self {
            Self::Aes128(cipher) => cipher.decrypt_block(header),
            Self::Aes256(cipher) => cipher.decrypt_block(header),
        }
    }
}

enum PacketCipher {
    AesGcm {
        method: Method,
        header: HeaderCipher,
        psk: [u8; 32],
        key_len: usize,
        subkeys: HashMap<u64, UdpAeadKey>,
    },
    XChaCha(UdpAeadKey),
}

/// Lock-free SIP022 packet codec with pre-scheduled header/PSK ciphers and per-session subkey cache.
pub struct Sip022 {
    cipher: PacketCipher,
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
        let cipher = match method {
            Method::Blake3ChaCha20Poly1305 => PacketCipher::XChaCha(UdpAeadKey::new(method, psk)?),
            Method::Blake3Aes128Gcm => {
                let mut key = [0u8; 32];
                key[..16].copy_from_slice(psk);
                PacketCipher::AesGcm {
                    method,
                    header: HeaderCipher::Aes128(Box::new(
                        Aes128::new_from_slice(psk).map_err(io::Error::other)?,
                    )),
                    psk: key,
                    key_len: 16,
                    subkeys: HashMap::new(),
                }
            }
            Method::Blake3Aes256Gcm => {
                let mut key = [0u8; 32];
                key.copy_from_slice(psk);
                PacketCipher::AesGcm {
                    method,
                    header: HeaderCipher::Aes256(Box::new(
                        Aes256::new_from_slice(psk).map_err(io::Error::other)?,
                    )),
                    psk: key,
                    key_len: 32,
                    subkeys: HashMap::new(),
                }
            }
            _ => unreachable!("checked is_aead2022"),
        };
        Ok(Self { cipher })
    }

    pub fn from_key(key: &Key) -> io::Result<Option<Self>> {
        if key.method().is_aead2022() {
            Ok(Some(Self::new(key.method(), key.as_bytes())?))
        } else {
            Ok(None)
        }
    }

    fn is_chacha(&self) -> bool {
        matches!(self.cipher, PacketCipher::XChaCha(_))
    }

    fn prefix_len(&self) -> usize {
        if self.is_chacha() {
            CHACHA_NONCE_LEN
        } else {
            AES_HEADER_LEN
        }
    }

    pub fn open_client(&mut self, packet: &[u8]) -> io::Result<ClientPacket> {
        let (session_id, packet_id, mut plaintext) = self.open_envelope(packet)?;
        if self.is_chacha() {
            check_chacha_header(&mut plaintext, session_id, packet_id)?;
        }
        check_socket_type(plaintext.try_get_u8()?, CLIENT_TYPE)?;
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
        if self.is_chacha() {
            check_chacha_header(&mut plaintext, session_id, packet_id)?;
        }
        check_socket_type(plaintext.try_get_u8()?, SERVER_TYPE)?;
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
        let mut packet = self.begin_packet(payload.len());
        if self.is_chacha() {
            packet.extend_from_slice(&client_session_id.to_be_bytes());
            packet.extend_from_slice(&packet_id.to_be_bytes());
        }
        packet.push(CLIENT_TYPE);
        packet.extend_from_slice(&now().to_be_bytes());
        packet.extend_from_slice(&0u16.to_be_bytes());
        target.encode(&mut packet);
        packet.extend_from_slice(payload);
        self.finish_packet(client_session_id, packet_id, packet)
    }

    pub fn seal_server(
        &mut self,
        server_session_id: u64,
        packet_id: u64,
        client_session_id: u64,
        source: &Address,
        payload: &[u8],
    ) -> io::Result<Bytes> {
        let mut packet = self.begin_packet(payload.len());
        if self.is_chacha() {
            packet.extend_from_slice(&server_session_id.to_be_bytes());
            packet.extend_from_slice(&packet_id.to_be_bytes());
        }
        packet.push(SERVER_TYPE);
        packet.extend_from_slice(&now().to_be_bytes());
        packet.extend_from_slice(&client_session_id.to_be_bytes());
        packet.extend_from_slice(&0u16.to_be_bytes());
        source.encode(&mut packet);
        packet.extend_from_slice(payload);
        self.finish_packet(server_session_id, packet_id, packet)
    }

    fn begin_packet(&self, payload_len: usize) -> Vec<u8> {
        let prefix_len = self.prefix_len();
        let mut packet = Vec::with_capacity(prefix_len + 64 + payload_len + TAG_LEN);
        packet.resize(prefix_len, 0);
        packet
    }

    fn finish_packet(
        &mut self,
        session_id: u64,
        packet_id: u64,
        mut packet: Vec<u8>,
    ) -> io::Result<Bytes> {
        packet.resize(packet.len() + TAG_LEN, 0);
        match &mut self.cipher {
            PacketCipher::XChaCha(key) => {
                rand::fill(&mut packet[..CHACHA_NONCE_LEN]);
                let (nonce, body) = packet.split_at_mut(CHACHA_NONCE_LEN);
                key.seal_in_place(nonce, body)?;
            }
            PacketCipher::AesGcm {
                method,
                header,
                psk,
                key_len,
                subkeys,
            } => {
                let mut block = Block::default();
                block[..8].copy_from_slice(&session_id.to_be_bytes());
                block[8..].copy_from_slice(&packet_id.to_be_bytes());
                let mut nonce = [0u8; 12];
                nonce.copy_from_slice(&block[4..16]);
                header.encrypt(&mut block);
                packet[..AES_HEADER_LEN].copy_from_slice(&block);

                if !subkeys.contains_key(&session_id) {
                    if subkeys.len() >= MAX_CACHED_KEYS {
                        subkeys.clear();
                    }
                    let derived = derive_blake3_subkey(&psk[..*key_len], &session_id.to_be_bytes());
                    subkeys.insert(session_id, UdpAeadKey::new(*method, &derived[..*key_len])?);
                }
                subkeys[&session_id].seal_in_place(&nonce, &mut packet[AES_HEADER_LEN..])?;
            }
        }
        Ok(Bytes::from(packet))
    }

    fn open_envelope(&mut self, packet: &[u8]) -> io::Result<(u64, u64, Bytes)> {
        match &mut self.cipher {
            PacketCipher::XChaCha(key) => {
                if packet.len() < CHACHA_NONCE_LEN + 16 + TAG_LEN {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "packet too short",
                    ));
                }
                let mut body = packet[CHACHA_NONCE_LEN..].to_vec();
                let plain_len = key.open_in_place(&packet[..CHACHA_NONCE_LEN], &mut body)?;
                body.truncate(plain_len);
                if body.len() < 16 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "packet too short",
                    ));
                }
                let session_id = u64::from_be_bytes(body[..8].try_into().unwrap());
                let packet_id = u64::from_be_bytes(body[8..16].try_into().unwrap());
                Ok((session_id, packet_id, Bytes::from(body)))
            }
            PacketCipher::AesGcm {
                method,
                header,
                psk,
                key_len,
                subkeys,
            } => {
                if packet.len() < AES_HEADER_LEN + 16 + TAG_LEN {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "packet too short",
                    ));
                }
                let mut block = Block::default();
                block.copy_from_slice(&packet[..AES_HEADER_LEN]);
                header.decrypt(&mut block);
                let session_id = u64::from_be_bytes(block[..8].try_into().unwrap());
                let packet_id = u64::from_be_bytes(block[8..16].try_into().unwrap());
                let mut nonce = [0u8; 12];
                nonce.copy_from_slice(&block[4..16]);

                let mut body = packet[AES_HEADER_LEN..].to_vec();
                let plain_len = if let Some(key) = subkeys.get(&session_id) {
                    key.open_in_place(&nonce, &mut body)?
                } else {
                    let derived = derive_blake3_subkey(&psk[..*key_len], &session_id.to_be_bytes());
                    let key = UdpAeadKey::new(*method, &derived[..*key_len])?;
                    let plain_len = key.open_in_place(&nonce, &mut body)?;
                    if subkeys.len() >= MAX_CACHED_KEYS {
                        subkeys.clear();
                    }
                    subkeys.insert(session_id, key);
                    plain_len
                };
                body.truncate(plain_len);
                Ok((session_id, packet_id, Bytes::from(body)))
            }
        }
    }
}

fn check_chacha_header(plaintext: &mut Bytes, session_id: u64, packet_id: u64) -> io::Result<()> {
    let body_sid = plaintext.try_get_u64()?;
    let body_pid = plaintext.try_get_u64()?;
    if body_sid != session_id || body_pid != packet_id {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "session id or packet id mismatch in packet header",
        ));
    }
    Ok(())
}

fn check_socket_type(actual: u8, expected: u8) -> io::Result<()> {
    if actual != expected {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid socket type {actual:#x}, expecting {expected:#x}"),
        ));
    }
    Ok(())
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

    fn cached_len(codec: &Sip022) -> usize {
        match &codec.cipher {
            PacketCipher::AesGcm { subkeys, .. } => subkeys.len(),
            PacketCipher::XChaCha(_) => 0,
        }
    }

    #[test]
    fn subkey_cache_retains_sessions_and_ignores_corrupt_packets() {
        let mut client = Sip022::new(Method::Blake3Aes128Gcm, &PSK16).unwrap();
        let mut server = Sip022::new(Method::Blake3Aes128Gcm, &PSK16).unwrap();
        let target = Address::from_host_port("127.0.0.1", 8080).unwrap();

        let p1 = client.seal_client(0x1001, 1, &target, b"one").unwrap();
        let p2 = client.seal_client(0x2002, 1, &target, b"two").unwrap();
        assert_eq!(server.open_client(&p1).unwrap().payload, &b"one"[..]);
        assert_eq!(server.open_client(&p2).unwrap().payload, &b"two"[..]);
        assert_eq!(cached_len(&server), 2);

        let mut bad = p1.to_vec();
        bad[0] ^= 0xff;
        assert!(server.open_client(&bad).is_err());
        assert_eq!(cached_len(&server), 2);
    }

    #[test]
    fn packet_round_trip_after_session_switch() {
        let mut codec = Sip022::new(Method::Blake3Aes256Gcm, &PSK32).unwrap();
        let warm_addr = Address::from_host_port("127.0.0.1", 1).unwrap();
        let warm = codec.seal_client(0xaaa, 1, &warm_addr, b"other").unwrap();
        let _ = codec.open_client(&warm).unwrap();

        let target = Address::from_host_port("example.com", 8080).unwrap();
        let packet = codec.seal_client(0xbbb, 1, &target, b"payload").unwrap();
        let decoded = codec.open_client(&packet).unwrap();
        assert_eq!(decoded.client_session_id, 0xbbb);
        assert_eq!(decoded.target, target);
        assert_eq!(&decoded.payload[..], b"payload");
        assert_eq!(cached_len(&codec), 2);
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
        assert_eq!(cached_len(&codec), 0);
    }
}
