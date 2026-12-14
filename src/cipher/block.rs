use std::io;

use aws_lc_rs::cipher::{
    AES_128, AES_192, AES_256, DecryptingKey, DecryptionContext, EncryptingKey, EncryptionContext,
    UnboundCipherKey,
};

use super::Method;

/// Stateless 16-byte AES block cipher (ECB single-block encrypt/decrypt).
pub(crate) struct BlockCipher(Box<Keys>);

struct Keys {
    enc: EncryptingKey,
    dec: DecryptingKey,
}

impl BlockCipher {
    pub(crate) fn new(method: Method, key: &[u8]) -> io::Result<Self> {
        let algorithm = match method {
            Method::Blake3Aes128Gcm | Method::Aes128Cfb | Method::Aes128Ctr | Method::Aes128Gcm => {
                &AES_128
            }
            Method::Aes192Cfb | Method::Aes192Ctr | Method::Aes192Gcm => &AES_192,
            Method::Blake3Aes256Gcm | Method::Aes256Cfb | Method::Aes256Ctr | Method::Aes256Gcm => {
                &AES_256
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("{method:?} does not use an AES block cipher"),
                ));
            }
        };
        let enc_key = UnboundCipherKey::new(algorithm, key).map_err(io::Error::other)?;
        let dec_key = UnboundCipherKey::new(algorithm, key).map_err(io::Error::other)?;
        let enc = EncryptingKey::ecb(enc_key).map_err(io::Error::other)?;
        let dec = DecryptingKey::ecb(dec_key).map_err(io::Error::other)?;
        Ok(Self(Box::new(Keys { enc, dec })))
    }

    pub(crate) fn encrypt(&self, block: &mut [u8; 16]) {
        self.0
            .enc
            .less_safe_encrypt(block, EncryptionContext::None)
            .expect("AES-ECB single-block encryption failed");
    }

    pub(crate) fn decrypt(&self, block: &mut [u8; 16]) {
        self.0
            .dec
            .decrypt(block, DecryptionContext::None)
            .expect("AES-ECB single-block decryption failed");
    }
}
