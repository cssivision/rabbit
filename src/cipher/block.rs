use std::io;

use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use aes::{Aes128, Aes256};

use super::Method;

/// Stateless 16-byte AES block cipher (ECB single-block encrypt/decrypt).
pub(crate) enum BlockCipher {
    Aes128(Box<Aes128>),
    Aes256(Box<Aes256>),
}

impl BlockCipher {
    pub(crate) fn new(method: Method, key: &[u8]) -> io::Result<Self> {
        match method {
            Method::Blake3Aes128Gcm | Method::Aes128Cfb | Method::Aes128Ctr | Method::Aes128Gcm => {
                let cipher = Aes128::new_from_slice(key).map_err(io::Error::other)?;
                Ok(Self::Aes128(Box::new(cipher)))
            }
            Method::Blake3Aes256Gcm | Method::Aes256Cfb | Method::Aes256Ctr | Method::Aes256Gcm => {
                let cipher = Aes256::new_from_slice(key).map_err(io::Error::other)?;
                Ok(Self::Aes256(Box::new(cipher)))
            }
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{method:?} does not use an AES-128/256 block cipher"),
            )),
        }
    }

    pub(crate) fn encrypt(&self, block: &mut [u8; 16]) {
        let block = block.into();
        match self {
            Self::Aes128(cipher) => cipher.encrypt_block(block),
            Self::Aes256(cipher) => cipher.encrypt_block(block),
        }
    }

    pub(crate) fn decrypt(&self, block: &mut [u8; 16]) {
        let block = block.into();
        match self {
            Self::Aes128(cipher) => cipher.decrypt_block(block),
            Self::Aes256(cipher) => cipher.decrypt_block(block),
        }
    }
}
