use std::io;

use aes::{Aes128, Aes192, Aes256};
use camellia::{Camellia128, Camellia192, Camellia256};
use cipher::{BlockCipherEncrypt, KeyIvInit, StreamCipher};
use ctr::Ctr128BE;

use super::CipherCore;

pub(super) struct CfbEnc<C: BlockCipherEncrypt>(cfb_mode::BufEncryptor<C>);
pub(super) struct CfbDec<C: BlockCipherEncrypt>(cfb_mode::BufDecryptor<C>);

pub(super) type Aes128CfbEnc = CfbEnc<Aes128>;
pub(super) type Aes192CfbEnc = CfbEnc<Aes192>;
pub(super) type Aes256CfbEnc = CfbEnc<Aes256>;
pub(super) type Camellia128CfbEnc = CfbEnc<Camellia128>;
pub(super) type Camellia192CfbEnc = CfbEnc<Camellia192>;
pub(super) type Camellia256CfbEnc = CfbEnc<Camellia256>;

pub(super) type Aes128CfbDec = CfbDec<Aes128>;
pub(super) type Aes192CfbDec = CfbDec<Aes192>;
pub(super) type Aes256CfbDec = CfbDec<Aes256>;
pub(super) type Camellia128CfbDec = CfbDec<Camellia128>;
pub(super) type Camellia192CfbDec = CfbDec<Camellia192>;
pub(super) type Camellia256CfbDec = CfbDec<Camellia256>;

pub(super) type Aes128Ctr = Ctr128BE<Aes128>;
pub(super) type Aes192Ctr = Ctr128BE<Aes192>;
pub(super) type Aes256Ctr = Ctr128BE<Aes256>;
pub(super) type ChaCha20 = chacha20::ChaCha20Legacy;
pub(super) type ChaCha20Ietf = chacha20::ChaCha20;
pub(super) type Salsa20 = salsa20::Salsa20;

macro_rules! impl_cfb {
    ($enc:ident, $dec:ident, $block:ty) => {
        impl $enc {
            pub(super) fn new(key: &[u8], iv: &[u8]) -> Self {
                Self(
                    cfb_mode::BufEncryptor::<$block>::new_from_slices(key, iv)
                        .expect("invalid CFB key/iv length"),
                )
            }
        }

        impl CipherCore for $enc {
            fn apply(&mut self, data: &mut [u8]) -> io::Result<()> {
                self.0.encrypt(data);
                Ok(())
            }
        }

        impl $dec {
            pub(super) fn new(key: &[u8], iv: &[u8]) -> Self {
                Self(
                    cfb_mode::BufDecryptor::<$block>::new_from_slices(key, iv)
                        .expect("invalid CFB key/iv length"),
                )
            }
        }

        impl CipherCore for $dec {
            fn apply(&mut self, data: &mut [u8]) -> io::Result<()> {
                self.0.decrypt(data);
                Ok(())
            }
        }
    };
}

impl_cfb!(Aes128CfbEnc, Aes128CfbDec, Aes128);
impl_cfb!(Aes192CfbEnc, Aes192CfbDec, Aes192);
impl_cfb!(Aes256CfbEnc, Aes256CfbDec, Aes256);
impl_cfb!(Camellia128CfbEnc, Camellia128CfbDec, Camellia128);
impl_cfb!(Camellia192CfbEnc, Camellia192CfbDec, Camellia192);
impl_cfb!(Camellia256CfbEnc, Camellia256CfbDec, Camellia256);

struct KeystreamCipher<S>(S);

impl<S: StreamCipher + Send + Sync> CipherCore for KeystreamCipher<S> {
    fn apply(&mut self, data: &mut [u8]) -> io::Result<()> {
        self.0.apply_keystream(data);
        Ok(())
    }
}

pub(super) fn new_ctr_or_stream<S>(key: &[u8], iv: &[u8]) -> Box<dyn CipherCore>
where
    S: KeyIvInit + StreamCipher + Send + Sync + 'static,
{
    Box::new(KeystreamCipher(
        S::new_from_slices(key, iv).expect("invalid stream cipher key/iv length"),
    ))
}
