use std::io;

use aes_gcm::aead::{AeadInOut, Buffer, KeyInit, Tag, inout::InOutBuf};
use aws_lc_rs::aead::{Aad, Algorithm, LessSafeKey, Nonce as RawNonce, UnboundKey};
use chacha20::ChaCha20Legacy;
use cipher::{array::Array, consts::U8};

use super::{CipherCore, Method, derive_blake3_subkey, hkdf_sha1};

const AEAD_SUBKEY_INFO: &[u8] = b"ss-subkey";
const TAG_LEN: usize = 16;

#[derive(Clone, Copy)]
enum Direction {
    Seal,
    Open,
}

/// AEAD engine backed by AWS-LC (AES-GCM and IETF ChaCha20-Poly1305).
pub(super) struct AwsLcAead {
    key: LessSafeKey,
    nonce: [u8; 12],
    dir: Direction,
}

impl AwsLcAead {
    fn new(algorithm: &'static Algorithm, key: &[u8], dir: Direction) -> Self {
        let key = UnboundKey::new(algorithm, key).expect("invalid AEAD key length");
        Self {
            key: LessSafeKey::new(key),
            nonce: [0u8; 12],
            dir,
        }
    }

    pub(super) fn new_legacy_enc(algorithm: &'static Algorithm, key: &[u8], salt: &[u8]) -> Self {
        Self::new_legacy(algorithm, key, salt, Direction::Seal)
    }

    pub(super) fn new_legacy_dec(algorithm: &'static Algorithm, key: &[u8], salt: &[u8]) -> Self {
        Self::new_legacy(algorithm, key, salt, Direction::Open)
    }

    fn new_legacy(algorithm: &'static Algorithm, key: &[u8], salt: &[u8], dir: Direction) -> Self {
        let mut subkey = vec![0u8; key.len()];
        hkdf_sha1(key, salt, AEAD_SUBKEY_INFO, &mut subkey)
            .expect("HKDF-SHA1 key derivation failed");
        Self::new(algorithm, &subkey, dir)
    }

    pub(super) fn new_blake3_enc(
        algorithm: &'static Algorithm,
        key: &[u8],
        salt: &[u8],
        key_len: usize,
    ) -> Self {
        let subkey = derive_blake3_subkey(key, salt);
        Self::new(algorithm, &subkey[..key_len], Direction::Seal)
    }

    pub(super) fn new_blake3_dec(
        algorithm: &'static Algorithm,
        key: &[u8],
        salt: &[u8],
        key_len: usize,
    ) -> Self {
        let subkey = derive_blake3_subkey(key, salt);
        Self::new(algorithm, &subkey[..key_len], Direction::Open)
    }
}

impl CipherCore for AwsLcAead {
    fn apply(&mut self, data: &mut [u8]) -> io::Result<()> {
        if data.len() < TAG_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "buffer too small for AEAD tag",
            ));
        }
        let nonce = RawNonce::assume_unique_for_key(self.nonce);
        match self.dir {
            Direction::Seal => {
                let (plaintext, tag_space) = data.split_at_mut(data.len() - TAG_LEN);
                let tag = self
                    .key
                    .seal_in_place_separate_tag(nonce, Aad::empty(), plaintext)
                    .map_err(|e| io::Error::other(format!("AEAD encryption failed: {e:?}")))?;
                tag_space.copy_from_slice(tag.as_ref());
            }
            Direction::Open => {
                self.key
                    .open_in_place(nonce, Aad::empty(), data)
                    .map_err(|e| {
                        io::Error::other(format!(
                            "AEAD decryption failed (authentication failed): {e:?}"
                        ))
                    })?;
            }
        }
        increment_nonce(&mut self.nonce);
        Ok(())
    }
}

/// Legacy 8-byte-nonce ChaCha20-Poly1305 (not provided by AWS-LC).
pub(super) struct ChaCha20Poly1305 {
    inner: chacha20poly1305::ChaChaPoly1305<ChaCha20Legacy, U8>,
    nonce: [u8; 8],
    dir: Direction,
}

impl ChaCha20Poly1305 {
    pub(super) fn new_enc(key: &[u8], salt: &[u8]) -> Self {
        Self::new(key, salt, Direction::Seal)
    }

    pub(super) fn new_dec(key: &[u8], salt: &[u8]) -> Self {
        Self::new(key, salt, Direction::Open)
    }

    fn new(key: &[u8], salt: &[u8], dir: Direction) -> Self {
        let mut subkey = vec![0u8; key.len()];
        hkdf_sha1(key, salt, AEAD_SUBKEY_INFO, &mut subkey)
            .expect("HKDF-SHA1 key derivation failed");
        let key = chacha20poly1305::Key::try_from(subkey.as_slice()).expect("invalid key length");
        Self {
            inner: chacha20poly1305::ChaChaPoly1305::<ChaCha20Legacy, U8>::new(&key),
            nonce: [0u8; 8],
            dir,
        }
    }
}

impl CipherCore for ChaCha20Poly1305 {
    fn apply(&mut self, data: &mut [u8]) -> io::Result<()> {
        let nonce = Array::<u8, U8>::try_from(self.nonce.as_slice()).expect("invalid nonce length");
        apply_rustcrypto_aead(&self.inner, &nonce, self.dir, data)?;
        increment_nonce(&mut self.nonce);
        Ok(())
    }
}

/// XChaCha20-Poly1305 (24-byte nonce, not provided by AWS-LC).
pub(super) struct XChaCha20IetfPoly1305 {
    inner: chacha20poly1305::XChaCha20Poly1305,
    nonce: [u8; 24],
    dir: Direction,
}

impl XChaCha20IetfPoly1305 {
    pub(super) fn new_enc(key: &[u8], salt: &[u8]) -> Self {
        Self::new(key, salt, Direction::Seal)
    }

    pub(super) fn new_dec(key: &[u8], salt: &[u8]) -> Self {
        Self::new(key, salt, Direction::Open)
    }

    fn new(key: &[u8], salt: &[u8], dir: Direction) -> Self {
        let mut subkey = vec![0u8; key.len()];
        hkdf_sha1(key, salt, AEAD_SUBKEY_INFO, &mut subkey)
            .expect("HKDF-SHA1 key derivation failed");
        let key = chacha20poly1305::Key::try_from(subkey.as_slice()).expect("invalid key length");
        Self {
            inner: chacha20poly1305::XChaCha20Poly1305::new(&key),
            nonce: [0u8; 24],
            dir,
        }
    }
}

impl CipherCore for XChaCha20IetfPoly1305 {
    fn apply(&mut self, data: &mut [u8]) -> io::Result<()> {
        let nonce = chacha20poly1305::XNonce::try_from(self.nonce.as_slice())
            .expect("invalid nonce length");
        apply_rustcrypto_aead(&self.inner, &nonce, self.dir, data)?;
        increment_nonce(&mut self.nonce);
        Ok(())
    }
}

fn apply_rustcrypto_aead<A: AeadInOut>(
    aead: &A,
    nonce: &aes_gcm::aead::Nonce<A>,
    dir: Direction,
    data: &mut [u8],
) -> io::Result<()> {
    if data.len() < TAG_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "buffer too small for AEAD tag",
        ));
    }
    let (body, tag_space) = data.split_at_mut(data.len() - TAG_LEN);
    match dir {
        Direction::Seal => {
            let tag = aead
                .encrypt_inout_detached(nonce, &[], InOutBuf::from(body))
                .map_err(|e| io::Error::other(format!("AEAD encryption failed: {e}")))?;
            tag_space.copy_from_slice(&tag);
        }
        Direction::Open => {
            let tag = Tag::<A>::try_from(&tag_space[..]).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "AEAD tag length mismatch")
            })?;
            aead.decrypt_inout_detached(nonce, &[], InOutBuf::from(body), &tag)
                .map_err(|e| {
                    io::Error::other(format!(
                        "AEAD decryption failed (authentication failed): {e}"
                    ))
                })?;
        }
    }
    Ok(())
}

/// Seal `buffer` in place with the per-packet AEAD of a SIP022 method, appending the 16-byte tag.
pub fn udp_seal(method: Method, key: &[u8], nonce: &[u8], buffer: &mut Vec<u8>) -> io::Result<()> {
    match method {
        Method::Blake3Aes128Gcm => aead_seal(&aws_lc_rs::aead::AES_128_GCM, key, nonce, buffer),
        Method::Blake3Aes256Gcm => aead_seal(&aws_lc_rs::aead::AES_256_GCM, key, nonce, buffer),
        Method::Blake3ChaCha20Poly1305 => xchacha_seal(key, nonce, buffer),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{method:?} is not a 2022 AEAD method"),
        )),
    }
}

/// Open `buffer` in place with the per-packet AEAD of a SIP022 method, stripping the 16-byte tag.
pub fn udp_open(method: Method, key: &[u8], nonce: &[u8], buffer: &mut Vec<u8>) -> io::Result<()> {
    match method {
        Method::Blake3Aes128Gcm => aead_open(&aws_lc_rs::aead::AES_128_GCM, key, nonce, buffer),
        Method::Blake3Aes256Gcm => aead_open(&aws_lc_rs::aead::AES_256_GCM, key, nonce, buffer),
        Method::Blake3ChaCha20Poly1305 => xchacha_open(key, nonce, buffer),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{method:?} is not a 2022 AEAD method"),
        )),
    }
}

fn aead_seal(
    algorithm: &'static Algorithm,
    key: &[u8],
    nonce: &[u8],
    buffer: &mut Vec<u8>,
) -> io::Result<()> {
    let key = UnboundKey::new(algorithm, key)
        .map_err(|e| io::Error::other(format!("invalid AEAD key length: {e:?}")))?;
    let nonce = RawNonce::try_assume_unique_for_key(nonce)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid nonce"))?;
    let tag = LessSafeKey::new(key)
        .seal_in_place_separate_tag(nonce, Aad::empty(), buffer.as_mut_slice())
        .map_err(|e| io::Error::other(format!("AEAD encryption failed: {e:?}")))?;
    buffer.extend_from_slice(tag.as_ref());
    Ok(())
}

fn aead_open(
    algorithm: &'static Algorithm,
    key: &[u8],
    nonce: &[u8],
    buffer: &mut Vec<u8>,
) -> io::Result<()> {
    let key = UnboundKey::new(algorithm, key)
        .map_err(|e| io::Error::other(format!("invalid AEAD key length: {e:?}")))?;
    let nonce = RawNonce::try_assume_unique_for_key(nonce)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid nonce"))?;
    let plaintext_len = LessSafeKey::new(key)
        .open_in_place(nonce, Aad::empty(), buffer.as_mut_slice())
        .map_err(|e| {
            io::Error::other(format!(
                "AEAD decryption failed (authentication failed): {e:?}"
            ))
        })?
        .len();
    buffer.truncate(plaintext_len);
    Ok(())
}

fn xchacha_seal(key: &[u8], nonce: &[u8], buffer: &mut Vec<u8>) -> io::Result<()> {
    let cipher = chacha20poly1305::XChaCha20Poly1305::new_from_slice(key)
        .map_err(|e| io::Error::other(e.to_string()))?;
    let nonce = chacha20poly1305::XNonce::try_from(nonce)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid nonce"))?;
    cipher
        .encrypt_in_place(&nonce, &[], buffer as &mut dyn Buffer)
        .map_err(|e| io::Error::other(format!("AEAD encryption failed: {e}")))
}

fn xchacha_open(key: &[u8], nonce: &[u8], buffer: &mut Vec<u8>) -> io::Result<()> {
    let cipher = chacha20poly1305::XChaCha20Poly1305::new_from_slice(key)
        .map_err(|e| io::Error::other(e.to_string()))?;
    let nonce = chacha20poly1305::XNonce::try_from(nonce)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid nonce"))?;
    cipher
        .decrypt_in_place(&nonce, &[], buffer as &mut dyn Buffer)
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
