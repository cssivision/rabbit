mod aead;
mod stream;

use std::io;
use std::sync::Arc;

use base64::Engine;
use hkdf::Hkdf;
use md5::compute;
use serde::{Deserialize, Serialize};
use sha1::Sha1;

pub use aead::{udp_open, udp_seal};

use aead::{AwsLcAead, ChaCha20Poly1305, XChaCha20IetfPoly1305};
use stream::{
    Aes128CfbDec, Aes128CfbEnc, Aes128Ctr, Aes192CfbDec, Aes192CfbEnc, Aes192Ctr, Aes256CfbDec,
    Aes256CfbEnc, Aes256Ctr, Camellia128CfbDec, Camellia128CfbEnc, Camellia192CfbDec,
    Camellia192CfbEnc, Camellia256CfbDec, Camellia256CfbEnc, ChaCha20, ChaCha20Ietf, Salsa20,
    new_ctr_or_stream,
};

const MD5_LEN: usize = 16;
const AEAD2022_SUBKEY_CONTEXT: &str = "shadowsocks 2022 session subkey";

pub(crate) trait CipherCore: Send + Sync {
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
    pub fn is_aead(self) -> bool {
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

    pub fn is_aead2022(self) -> bool {
        matches!(
            self,
            Self::Blake3Aes128Gcm | Self::Blake3Aes256Gcm | Self::Blake3ChaCha20Poly1305
        )
    }

    pub fn is_chacha2022(self) -> bool {
        matches!(self, Self::Blake3ChaCha20Poly1305)
    }

    pub fn key_len(self) -> usize {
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

    pub fn seed_len(self) -> usize {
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

    pub fn tag_len(self) -> usize {
        if self.is_aead() { 16 } else { 0 }
    }

    pub fn max_payload_len(self) -> usize {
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
pub struct Key {
    method: Method,
    bytes: Arc<[u8]>,
}

impl Key {
    pub fn new(method: Method, password: &str) -> io::Result<Self> {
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

    pub fn method(&self) -> Method {
        self.method
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub(crate) fn encryptor(&self) -> Encryptor {
        let mut seed = vec![0u8; self.method.seed_len()];
        rand::fill(&mut seed[..]);
        let core = self.make_encrypt_core(&seed);
        Encryptor {
            seed: seed.into_boxed_slice(),
            core,
        }
    }

    pub(crate) fn decryptor(&self, seed: &[u8]) -> Decryptor {
        let core = self.make_decrypt_core(seed);
        Decryptor { core }
    }

    fn make_encrypt_core(&self, seed: &[u8]) -> Box<dyn CipherCore> {
        let key = self.as_bytes();
        match self.method {
            Method::Aes128Cfb => Box::new(Aes128CfbEnc::new(key, seed)),
            Method::Aes192Cfb => Box::new(Aes192CfbEnc::new(key, seed)),
            Method::Aes256Cfb => Box::new(Aes256CfbEnc::new(key, seed)),
            Method::Camellia128Cfb => Box::new(Camellia128CfbEnc::new(key, seed)),
            Method::Camellia192Cfb => Box::new(Camellia192CfbEnc::new(key, seed)),
            Method::Camellia256Cfb => Box::new(Camellia256CfbEnc::new(key, seed)),
            Method::Aes128Ctr => new_ctr_or_stream::<Aes128Ctr>(key, seed),
            Method::Aes192Ctr => new_ctr_or_stream::<Aes192Ctr>(key, seed),
            Method::Aes256Ctr => new_ctr_or_stream::<Aes256Ctr>(key, seed),
            Method::ChaCha20 => new_ctr_or_stream::<ChaCha20>(key, seed),
            Method::ChaCha20Ietf => new_ctr_or_stream::<ChaCha20Ietf>(key, seed),
            Method::Salsa20 => new_ctr_or_stream::<Salsa20>(key, seed),
            Method::Blake3Aes128Gcm => Box::new(AwsLcAead::new_blake3_enc(
                &aws_lc_rs::aead::AES_128_GCM,
                key,
                seed,
                16,
            )),
            Method::Blake3Aes256Gcm => Box::new(AwsLcAead::new_blake3_enc(
                &aws_lc_rs::aead::AES_256_GCM,
                key,
                seed,
                32,
            )),
            Method::Blake3ChaCha20Poly1305 => Box::new(AwsLcAead::new_blake3_enc(
                &aws_lc_rs::aead::CHACHA20_POLY1305,
                key,
                seed,
                32,
            )),
            Method::Aes128Gcm => Box::new(AwsLcAead::new_legacy_enc(
                &aws_lc_rs::aead::AES_128_GCM,
                key,
                seed,
            )),
            Method::Aes192Gcm => Box::new(AwsLcAead::new_legacy_enc(
                &aws_lc_rs::aead::AES_192_GCM,
                key,
                seed,
            )),
            Method::Aes256Gcm => Box::new(AwsLcAead::new_legacy_enc(
                &aws_lc_rs::aead::AES_256_GCM,
                key,
                seed,
            )),
            Method::ChaCha20Poly1305 => Box::new(ChaCha20Poly1305::new_enc(key, seed)),
            Method::ChaCha20IetfPoly1305 => Box::new(AwsLcAead::new_legacy_enc(
                &aws_lc_rs::aead::CHACHA20_POLY1305,
                key,
                seed,
            )),
            Method::XChaCha20IetfPoly1305 => Box::new(XChaCha20IetfPoly1305::new_enc(key, seed)),
        }
    }

    fn make_decrypt_core(&self, seed: &[u8]) -> Box<dyn CipherCore> {
        let key = self.as_bytes();
        match self.method {
            Method::Aes128Cfb => Box::new(Aes128CfbDec::new(key, seed)),
            Method::Aes192Cfb => Box::new(Aes192CfbDec::new(key, seed)),
            Method::Aes256Cfb => Box::new(Aes256CfbDec::new(key, seed)),
            Method::Camellia128Cfb => Box::new(Camellia128CfbDec::new(key, seed)),
            Method::Camellia192Cfb => Box::new(Camellia192CfbDec::new(key, seed)),
            Method::Camellia256Cfb => Box::new(Camellia256CfbDec::new(key, seed)),
            Method::Aes128Ctr => new_ctr_or_stream::<Aes128Ctr>(key, seed),
            Method::Aes192Ctr => new_ctr_or_stream::<Aes192Ctr>(key, seed),
            Method::Aes256Ctr => new_ctr_or_stream::<Aes256Ctr>(key, seed),
            Method::ChaCha20 => new_ctr_or_stream::<ChaCha20>(key, seed),
            Method::ChaCha20Ietf => new_ctr_or_stream::<ChaCha20Ietf>(key, seed),
            Method::Salsa20 => new_ctr_or_stream::<Salsa20>(key, seed),
            Method::Blake3Aes128Gcm => Box::new(AwsLcAead::new_blake3_dec(
                &aws_lc_rs::aead::AES_128_GCM,
                key,
                seed,
                16,
            )),
            Method::Blake3Aes256Gcm => Box::new(AwsLcAead::new_blake3_dec(
                &aws_lc_rs::aead::AES_256_GCM,
                key,
                seed,
                32,
            )),
            Method::Blake3ChaCha20Poly1305 => Box::new(AwsLcAead::new_blake3_dec(
                &aws_lc_rs::aead::CHACHA20_POLY1305,
                key,
                seed,
                32,
            )),
            Method::Aes128Gcm => Box::new(AwsLcAead::new_legacy_dec(
                &aws_lc_rs::aead::AES_128_GCM,
                key,
                seed,
            )),
            Method::Aes192Gcm => Box::new(AwsLcAead::new_legacy_dec(
                &aws_lc_rs::aead::AES_192_GCM,
                key,
                seed,
            )),
            Method::Aes256Gcm => Box::new(AwsLcAead::new_legacy_dec(
                &aws_lc_rs::aead::AES_256_GCM,
                key,
                seed,
            )),
            Method::ChaCha20Poly1305 => Box::new(ChaCha20Poly1305::new_dec(key, seed)),
            Method::ChaCha20IetfPoly1305 => Box::new(AwsLcAead::new_legacy_dec(
                &aws_lc_rs::aead::CHACHA20_POLY1305,
                key,
                seed,
            )),
            Method::XChaCha20IetfPoly1305 => Box::new(XChaCha20IetfPoly1305::new_dec(key, seed)),
        }
    }
}

/// Unidirectional session encryptor paired with its randomly generated seed.
pub(crate) struct Encryptor {
    seed: Box<[u8]>,
    core: Box<dyn CipherCore>,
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
    core: Box<dyn CipherCore>,
}

impl Decryptor {
    pub(crate) fn open_in_place(&mut self, data: &mut [u8]) -> io::Result<()> {
        self.core.apply(data)
    }
}

pub(crate) fn derive_blake3_subkey(key: &[u8], salt: &[u8]) -> [u8; 32] {
    let mut material = Vec::with_capacity(key.len() + salt.len());
    material.extend_from_slice(key);
    material.extend_from_slice(salt);
    blake3::derive_key(AEAD2022_SUBKEY_CONTEXT, &material)
}

pub(crate) fn hkdf_sha1(secret: &[u8], salt: &[u8], info: &[u8], out: &mut [u8]) -> io::Result<()> {
    let hk = Hkdf::<Sha1>::new(Some(salt), secret);
    hk.expand(info, out)
        .map_err(|e| io::Error::other(e.to_string()))
}

fn derive_evp_key(password: &[u8], key_len: usize) -> Vec<u8> {
    let rounds = key_len.div_ceil(MD5_LEN);
    let mut key = Vec::with_capacity(rounds * MD5_LEN);
    key.extend_from_slice(&compute(password).0);
    for round in 1..rounds {
        let prev = &key[(round - 1) * MD5_LEN..round * MD5_LEN];
        let mut material = Vec::with_capacity(MD5_LEN + password.len());
        material.extend_from_slice(prev);
        material.extend_from_slice(password);
        key.extend_from_slice(&compute(material).0);
    }
    key.truncate(key_len);
    key
}
