use std::io;

use aws_lc_rs::aead::{Aad, Algorithm, LessSafeKey, Nonce as RawNonce, UnboundKey};
use chacha20::{ChaCha20Legacy, R20, hchacha};
use chacha20poly1305::aead::{AeadInOut, KeyInit, Nonce, Tag, inout::InOutBuf};
use cipher::{array::Array, consts::U8};

use super::{CipherCore, Direction, Method, derive_blake3_subkey, hkdf_sha1};
use crate::consts;

/// Stateless explicit-nonce AEAD cipher shared by both stream chunks and UDP datagrams.
pub(crate) enum AeadCipher {
    AwsLc(LessSafeKey),
    ChaChaLegacy(chacha20poly1305::ChaChaPoly1305<ChaCha20Legacy, U8>),
    XChaCha([u8; 32]),
}

impl AeadCipher {
    pub(crate) fn new_xchacha(key: &[u8]) -> io::Result<Self> {
        let key: [u8; 32] = key.try_into().map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "invalid XChaCha20 key length")
        })?;
        Ok(Self::XChaCha(key))
    }

    pub(crate) fn new_blake3_subkey(method: Method, psk: &[u8], salt: &[u8]) -> io::Result<Self> {
        let key_len = method.key_len();
        let derived = derive_blake3_subkey(&psk[..key_len], salt);
        let algorithm = match method {
            Method::Blake3Aes128Gcm => &aws_lc_rs::aead::AES_128_GCM,
            Method::Blake3Aes256Gcm => &aws_lc_rs::aead::AES_256_GCM,
            Method::Blake3ChaCha20Poly1305 => &aws_lc_rs::aead::CHACHA20_POLY1305,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("{method:?} is not a 2022 AEAD method"),
                ));
            }
        };
        Self::new_aws_lc(algorithm, &derived[..key_len])
    }

    pub(crate) fn new_hkdf_subkey(
        method: Method,
        master_key: &[u8],
        salt: &[u8],
    ) -> io::Result<Self> {
        let mut subkey = [0u8; 32];
        let subkey = &mut subkey[..master_key.len()];
        hkdf_sha1(master_key, salt, consts::AEAD_SUBKEY_INFO, subkey)?;

        match method {
            Method::Aes128Gcm => Self::new_aws_lc(&aws_lc_rs::aead::AES_128_GCM, subkey),
            Method::Aes192Gcm => Self::new_aws_lc(&aws_lc_rs::aead::AES_192_GCM, subkey),
            Method::Aes256Gcm => Self::new_aws_lc(&aws_lc_rs::aead::AES_256_GCM, subkey),
            Method::ChaCha20IetfPoly1305 => {
                Self::new_aws_lc(&aws_lc_rs::aead::CHACHA20_POLY1305, subkey)
            }
            Method::ChaCha20Poly1305 => {
                let cipher =
                    chacha20poly1305::ChaChaPoly1305::<ChaCha20Legacy, U8>::new_from_slice(subkey)
                        .map_err(|e| io::Error::other(e.to_string()))?;
                Ok(Self::ChaChaLegacy(cipher))
            }
            Method::XChaCha20IetfPoly1305 => Self::new_xchacha(subkey),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{method:?} is not an HKDF AEAD method"),
            )),
        }
    }

    fn new_aws_lc(algorithm: &'static Algorithm, key: &[u8]) -> io::Result<Self> {
        let unbound = UnboundKey::new(algorithm, key)
            .map_err(|e| io::Error::other(format!("invalid AEAD key length: {e:?}")))?;
        Ok(Self::AwsLc(LessSafeKey::new(unbound)))
    }

    pub(crate) fn nonce_len(&self) -> usize {
        match self {
            Self::AwsLc(_) => 12,
            Self::ChaChaLegacy(_) => 8,
            Self::XChaCha(_) => 24,
        }
    }

    /// Encrypt `data[..data.len() - consts::AEAD_TAG_LEN]` in place and write the tag into the trailing bytes.
    pub(crate) fn seal_in_place(&self, nonce: &[u8], data: &mut [u8]) -> io::Result<()> {
        if data.len() < consts::AEAD_TAG_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "buffer too small for AEAD tag",
            ));
        }
        let (plaintext, tag_space) = data.split_at_mut(data.len() - consts::AEAD_TAG_LEN);
        match self {
            Self::AwsLc(key) => {
                let nonce = RawNonce::try_assume_unique_for_key(nonce)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid nonce"))?;
                let tag = key
                    .seal_in_place_separate_tag(nonce, Aad::empty(), plaintext)
                    .map_err(|e| io::Error::other(format!("AEAD encryption failed: {e:?}")))?;
                tag_space.copy_from_slice(tag.as_ref());
            }
            Self::ChaChaLegacy(cipher) => {
                let nonce = Array::<u8, U8>::try_from(nonce)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid nonce"))?;
                seal_detached(cipher, &nonce, plaintext, tag_space)?;
            }
            Self::XChaCha(key) => {
                let (subkey, nonce) = xchacha_key_nonce(key, nonce)?;
                let tag = subkey
                    .seal_in_place_separate_tag(nonce, Aad::empty(), plaintext)
                    .map_err(|e| io::Error::other(format!("AEAD encryption failed: {e:?}")))?;
                tag_space.copy_from_slice(tag.as_ref());
            }
        }
        Ok(())
    }

    /// Authenticate and decrypt `data` in place, returning the plaintext length (`data.len() - consts::AEAD_TAG_LEN`).
    pub(crate) fn open_in_place(&self, nonce: &[u8], data: &mut [u8]) -> io::Result<usize> {
        if data.len() < consts::AEAD_TAG_LEN {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "buffer shorter than AEAD tag",
            ));
        }
        let plain_len = data.len() - consts::AEAD_TAG_LEN;
        match self {
            Self::AwsLc(key) => {
                let nonce = RawNonce::try_assume_unique_for_key(nonce)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid nonce"))?;
                key.open_in_place(nonce, Aad::empty(), data).map_err(|e| {
                    io::Error::other(format!(
                        "AEAD decryption failed (authentication failed): {e:?}"
                    ))
                })?;
            }
            Self::ChaChaLegacy(cipher) => {
                let nonce = Array::<u8, U8>::try_from(nonce)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid nonce"))?;
                let (body, tag_bytes) = data.split_at_mut(plain_len);
                open_detached(cipher, &nonce, body, tag_bytes)?;
            }
            Self::XChaCha(key) => {
                let (subkey, nonce) = xchacha_key_nonce(key, nonce)?;
                subkey
                    .open_in_place(nonce, Aad::empty(), data)
                    .map_err(|e| {
                        io::Error::other(format!(
                            "AEAD decryption failed (authentication failed): {e:?}"
                        ))
                    })?;
            }
        }
        Ok(plain_len)
    }
}

fn xchacha_key_nonce(key: &[u8; 32], nonce: &[u8]) -> io::Result<(LessSafeKey, RawNonce)> {
    if nonce.len() != 24 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid nonce"));
    }
    let h_nonce: &[u8; 16] = nonce[..16].try_into().unwrap();
    let subkey = hchacha::<R20>(key.into(), h_nonce.into());
    let unbound = UnboundKey::new(&aws_lc_rs::aead::CHACHA20_POLY1305, subkey.as_slice())
        .map_err(|e| io::Error::other(format!("invalid AEAD key length: {e:?}")))?;
    let mut ietf_nonce = [0u8; 12];
    ietf_nonce[4..].copy_from_slice(&nonce[16..]);
    Ok((
        LessSafeKey::new(unbound),
        RawNonce::assume_unique_for_key(ietf_nonce),
    ))
}

pub(super) fn build(
    method: Method,
    key: &[u8],
    seed: &[u8],
    dir: Direction,
) -> Box<dyn CipherCore> {
    let cipher = if method.is_aead2022() {
        AeadCipher::new_blake3_subkey(method, key, seed).expect("invalid 2022 AEAD key")
    } else {
        AeadCipher::new_hkdf_subkey(method, key, seed).expect("invalid HKDF AEAD key")
    };
    let nonce_len = cipher.nonce_len();
    Box::new(StatefulAead {
        cipher,
        nonce: [0u8; 24],
        nonce_len,
        dir,
    })
}

/// Stateful auto-incrementing AEAD wrapper implementing `CipherCore` for all AEAD methods.
struct StatefulAead {
    cipher: AeadCipher,
    nonce: [u8; 24],
    nonce_len: usize,
    dir: Direction,
}

impl CipherCore for StatefulAead {
    fn apply(&mut self, data: &mut [u8]) -> io::Result<()> {
        let nonce = &self.nonce[..self.nonce_len];
        match self.dir {
            Direction::Seal => self.cipher.seal_in_place(nonce, data)?,
            Direction::Open => {
                self.cipher.open_in_place(nonce, data)?;
            }
        }
        increment_nonce(&mut self.nonce[..self.nonce_len]);
        Ok(())
    }
}

fn seal_detached<A: AeadInOut>(
    aead: &A,
    nonce: &Nonce<A>,
    plaintext: &mut [u8],
    tag_space: &mut [u8],
) -> io::Result<()> {
    let tag = aead
        .encrypt_inout_detached(nonce, &[], InOutBuf::from(plaintext))
        .map_err(|e| io::Error::other(format!("AEAD encryption failed: {e}")))?;
    tag_space.copy_from_slice(&tag);
    Ok(())
}

fn open_detached<A: AeadInOut>(
    aead: &A,
    nonce: &Nonce<A>,
    body: &mut [u8],
    tag_bytes: &[u8],
) -> io::Result<()> {
    let tag = Tag::<A>::try_from(tag_bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "AEAD tag length mismatch"))?;
    aead.decrypt_inout_detached(nonce, &[], InOutBuf::from(body), &tag)
        .map_err(|e| {
            io::Error::other(format!(
                "AEAD decryption failed (authentication failed): {e}"
            ))
        })
}

fn increment_nonce(nonce: &mut [u8]) {
    for byte in nonce.iter_mut() {
        *byte = byte.wrapping_add(1);
        if *byte != 0 {
            return;
        }
    }
}
