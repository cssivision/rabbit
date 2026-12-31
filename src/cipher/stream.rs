use std::io;

use aes::{Aes128, Aes192, Aes256};
use camellia::{Camellia128, Camellia192, Camellia256};
use cipher::{BlockCipherEncrypt, KeyInit, KeyIvInit, StreamCipher};
use ctr::Ctr128BE;

use super::{CipherCore, Direction, Method};

struct CfbEncryptor<C: BlockCipherEncrypt>(cfb_mode::BufEncryptor<C>);
struct CfbDecryptor<C: BlockCipherEncrypt>(cfb_mode::BufDecryptor<C>);

impl<C: BlockCipherEncrypt + Send + Sync> CipherCore for CfbEncryptor<C> {
    fn apply(&mut self, data: &mut [u8]) -> io::Result<()> {
        self.0.encrypt(data);
        Ok(())
    }
}

impl<C: BlockCipherEncrypt + Send + Sync> CipherCore for CfbDecryptor<C> {
    fn apply(&mut self, data: &mut [u8]) -> io::Result<()> {
        self.0.decrypt(data);
        Ok(())
    }
}

struct KeystreamCipher<S>(S);

impl<S: StreamCipher + Send + Sync> CipherCore for KeystreamCipher<S> {
    fn apply(&mut self, data: &mut [u8]) -> io::Result<()> {
        self.0.apply_keystream(data);
        Ok(())
    }
}

pub(super) fn build(method: Method, key: &[u8], iv: &[u8], dir: Direction) -> Box<dyn CipherCore> {
    match method {
        Method::Aes128Cfb => new_cfb::<Aes128>(key, iv, dir),
        Method::Aes192Cfb => new_cfb::<Aes192>(key, iv, dir),
        Method::Aes256Cfb => new_cfb::<Aes256>(key, iv, dir),
        Method::Camellia128Cfb => new_cfb::<Camellia128>(key, iv, dir),
        Method::Camellia192Cfb => new_cfb::<Camellia192>(key, iv, dir),
        Method::Camellia256Cfb => new_cfb::<Camellia256>(key, iv, dir),
        Method::Aes128Ctr => new_stream::<Ctr128BE<Aes128>>(key, iv),
        Method::Aes192Ctr => new_stream::<Ctr128BE<Aes192>>(key, iv),
        Method::Aes256Ctr => new_stream::<Ctr128BE<Aes256>>(key, iv),
        Method::ChaCha20 => new_stream::<chacha20::ChaCha20Legacy>(key, iv),
        Method::ChaCha20Ietf => new_stream::<chacha20::ChaCha20>(key, iv),
        Method::Salsa20 => new_stream::<salsa20::Salsa20>(key, iv),
        _ => unreachable!("non-stream method routed to stream::build"),
    }
}

fn new_cfb<C>(key: &[u8], iv: &[u8], dir: Direction) -> Box<dyn CipherCore>
where
    C: BlockCipherEncrypt + KeyInit + Send + Sync + 'static,
{
    match dir {
        Direction::Seal => Box::new(CfbEncryptor(
            cfb_mode::BufEncryptor::<C>::new_from_slices(key, iv)
                .expect("invalid CFB key/iv length"),
        )),
        Direction::Open => Box::new(CfbDecryptor(
            cfb_mode::BufDecryptor::<C>::new_from_slices(key, iv)
                .expect("invalid CFB key/iv length"),
        )),
    }
}

fn new_stream<S>(key: &[u8], iv: &[u8]) -> Box<dyn CipherCore>
where
    S: KeyIvInit + StreamCipher + Send + Sync + 'static,
{
    Box::new(KeystreamCipher(
        S::new_from_slices(key, iv).expect("invalid stream cipher key/iv length"),
    ))
}
