mod aead;
mod block;
mod stream;

use std::io;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) use aead::AeadCipher;
use base64::Engine;
pub(crate) use block::BlockCipher;
use hkdf::Hkdf;
use md5::compute;
use serde::{Deserialize, Serialize};
use sha1::Sha1;

use crate::consts;

#[derive(Clone, Copy)]
pub(super) enum Direction {
    Seal,
    Open,
}

pub(super) trait Core: Send + Sync {
    fn apply(&mut self, data: &mut [u8]) -> io::Result<()>;
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    #[serde(rename = "aes-128-cfb")]
    Aes128Cfb,
    #[serde(rename = "aes-192-cfb")]
    Aes192Cfb,
    #[serde(rename = "aes-256-cfb")]
    Aes256Cfb,
    #[serde(rename = "camellia-128-cfb")]
    Camellia128Cfb,
    #[serde(rename = "camellia-192-cfb")]
    Camellia192Cfb,
    #[serde(rename = "camellia-256-cfb")]
    Camellia256Cfb,
    #[serde(rename = "aes-128-ctr")]
    Aes128Ctr,
    #[serde(rename = "aes-192-ctr")]
    Aes192Ctr,
    #[serde(rename = "aes-256-ctr")]
    Aes256Ctr,
    #[serde(rename = "chacha20")]
    ChaCha20,
    #[serde(rename = "chacha20-ietf")]
    ChaCha20Ietf,
    #[serde(rename = "salsa20")]
    Salsa20,
    #[serde(rename = "2022-blake3-aes-128-gcm")]
    Blake3Aes128Gcm,
    #[serde(rename = "2022-blake3-aes-256-gcm")]
    Blake3Aes256Gcm,
    #[serde(rename = "2022-blake3-chacha20-poly1305")]
    Blake3ChaCha20Poly1305,
    #[serde(rename = "aes-128-gcm")]
    Aes128Gcm,
    #[serde(rename = "aes-192-gcm")]
    Aes192Gcm,
    #[serde(rename = "aes-256-gcm")]
    Aes256Gcm,
    #[serde(rename = "chacha20-poly1305")]
    ChaCha20Poly1305,
    #[serde(rename = "chacha20-ietf-poly1305")]
    ChaCha20IetfPoly1305,
    #[serde(rename = "xchacha20-ietf-poly1305")]
    XChaCha20IetfPoly1305,
}

impl Method {
    pub(crate) fn is_aead(self) -> bool {
        matches!(
            self,
            Self::Aes128Gcm
                | Self::Aes192Gcm
                | Self::Aes256Gcm
                | Self::ChaCha20Poly1305
                | Self::ChaCha20IetfPoly1305
                | Self::XChaCha20IetfPoly1305
                | Self::Blake3Aes128Gcm
                | Self::Blake3Aes256Gcm
                | Self::Blake3ChaCha20Poly1305
        )
    }

    pub(crate) fn is_aead2022(self) -> bool {
        matches!(
            self,
            Self::Blake3Aes128Gcm | Self::Blake3Aes256Gcm | Self::Blake3ChaCha20Poly1305
        )
    }

    pub(crate) fn key_len(self) -> usize {
        match self {
            Self::Aes128Cfb
            | Self::Camellia128Cfb
            | Self::Aes128Ctr
            | Self::Blake3Aes128Gcm
            | Self::Aes128Gcm => 16,
            Self::Aes192Cfb | Self::Camellia192Cfb | Self::Aes192Ctr | Self::Aes192Gcm => 24,
            Self::Aes256Cfb
            | Self::Camellia256Cfb
            | Self::Aes256Ctr
            | Self::ChaCha20
            | Self::ChaCha20Ietf
            | Self::Salsa20
            | Self::Blake3Aes256Gcm
            | Self::Blake3ChaCha20Poly1305
            | Self::Aes256Gcm
            | Self::ChaCha20Poly1305
            | Self::ChaCha20IetfPoly1305
            | Self::XChaCha20IetfPoly1305 => 32,
        }
    }

    pub(crate) fn seed_len(self) -> usize {
        match self {
            Self::ChaCha20 | Self::Salsa20 => 8,
            Self::ChaCha20Ietf => 12,
            Self::Aes128Cfb
            | Self::Aes192Cfb
            | Self::Aes256Cfb
            | Self::Camellia128Cfb
            | Self::Camellia192Cfb
            | Self::Camellia256Cfb
            | Self::Aes128Ctr
            | Self::Aes192Ctr
            | Self::Aes256Ctr
            | Self::Blake3Aes128Gcm
            | Self::Aes128Gcm => 16,
            Self::Aes192Gcm => 24,
            Self::Blake3Aes256Gcm
            | Self::Blake3ChaCha20Poly1305
            | Self::Aes256Gcm
            | Self::ChaCha20Poly1305
            | Self::ChaCha20IetfPoly1305
            | Self::XChaCha20IetfPoly1305 => 32,
        }
    }

    pub(crate) fn tag_len(self) -> usize {
        if self.is_aead() {
            consts::AEAD_TAG_LEN
        } else {
            0
        }
    }

    pub(crate) fn max_payload_len(self) -> usize {
        if self.is_aead2022() {
            0xffff
        } else if self.is_aead() {
            0x3fff
        } else {
            64 * 1024
        }
    }
}

/// Immutable, cheaply cloneable cipher key validated at startup.
#[derive(Clone, Debug)]
pub(crate) struct Key {
    method: Method,
    bytes: Arc<[u8]>,
}

impl Key {
    pub(crate) fn new(method: Method, password: &str) -> io::Result<Self> {
        let key_len = method.key_len();
        let raw = if method.is_aead2022() {
            let psk = base64::prelude::BASE64_STANDARD
                .decode(password)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            if psk.len() != key_len {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("key length must be {key_len} for 2022 AEAD ciphers"),
                ));
            }
            psk
        } else {
            derive_evp_key(password.as_bytes(), key_len)
        };

        Ok(Self {
            method,
            bytes: raw.into(),
        })
    }

    pub(crate) fn method(&self) -> Method {
        self.method
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub(crate) fn encryptor(&self) -> Encryptor {
        let mut seed = vec![0u8; self.method.seed_len()];
        rand::fill(&mut seed[..]);
        let core = self.build_core(&seed, Direction::Seal);
        Encryptor {
            seed: seed.into_boxed_slice(),
            core,
        }
    }

    pub(crate) fn decryptor(&self, seed: &[u8]) -> Decryptor {
        Decryptor {
            core: self.build_core(seed, Direction::Open),
        }
    }

    fn build_core(&self, seed: &[u8], dir: Direction) -> Box<dyn Core> {
        let key = self.as_bytes();
        if self.method.is_aead() {
            aead::build(self.method, key, seed, dir)
        } else {
            stream::build(self.method, key, seed, dir)
        }
    }
}

/// Unidirectional session encryptor paired with its randomly generated seed.
pub(crate) struct Encryptor {
    seed: Box<[u8]>,
    core: Box<dyn Core>,
}

impl Encryptor {
    pub(crate) fn seed(&self) -> &[u8] {
        &self.seed
    }

    pub(crate) fn seal_in_place(&mut self, data: &mut [u8]) -> io::Result<()> {
        self.core.apply(data)
    }
}

/// Unidirectional session decryptor initialized from a peer's wire seed.
pub(crate) struct Decryptor {
    core: Box<dyn Core>,
}

impl Decryptor {
    pub(crate) fn open_in_place(&mut self, data: &mut [u8]) -> io::Result<()> {
        self.core.apply(data)
    }
}

pub(crate) fn unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(super) fn derive_blake3_subkey(key: &[u8], salt: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key(consts::AEAD2022_SUBKEY_CONTEXT);
    hasher.update(key);
    hasher.update(salt);
    *hasher.finalize().as_bytes()
}

pub(super) fn hkdf_sha1(secret: &[u8], salt: &[u8], info: &[u8], out: &mut [u8]) -> io::Result<()> {
    let hk = Hkdf::<Sha1>::new(Some(salt), secret);
    hk.expand(info, out)
        .map_err(|e| io::Error::other(e.to_string()))
}

fn derive_evp_key(password: &[u8], key_len: usize) -> Vec<u8> {
    let rounds = key_len.div_ceil(consts::MD5_LEN);
    let mut key = Vec::with_capacity(rounds * consts::MD5_LEN);
    key.extend_from_slice(compute(password).as_slice());
    for round in 1..rounds {
        let prev = &key[(round - 1) * consts::MD5_LEN..round * consts::MD5_LEN];
        let mut material = Vec::with_capacity(consts::MD5_LEN + password.len());
        material.extend_from_slice(prev);
        material.extend_from_slice(password);
        key.extend_from_slice(compute(material).as_slice());
    }
    key.truncate(key_len);
    key
}
