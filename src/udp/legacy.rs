//! Datagram framing of the pre-SIP022 ("legacy" stream and SIP004 AEAD) UDP protocol.

use std::io;

use crate::addr::Address;
use crate::cipher::{AeadCipher, Key};

/// Seal a single UDP datagram into `dst` with a fresh random seed (`seed | address | payload [| tag]`).
pub(super) fn seal(
    key: &Key,
    target: &Address,
    payload: &[u8],
    dst: &mut Vec<u8>,
) -> io::Result<()> {
    let method = key.method();
    let seed_len = method.seed_len();
    let tag_len = method.tag_len();

    dst.clear();
    dst.reserve(seed_len + target.encoded_len() + payload.len() + tag_len);

    if method.is_aead() {
        dst.resize(seed_len, 0);
        rand::fill(&mut dst[..seed_len]);
        target.encode(dst);
        dst.extend_from_slice(payload);
        dst.resize(dst.len() + tag_len, 0);

        let (seed, body) = dst.split_at_mut(seed_len);
        let cipher = AeadCipher::new_hkdf_subkey(method, key.as_bytes(), seed)?;
        let nonce = [0u8; 24];
        cipher.seal_in_place(&nonce[..cipher.nonce_len()], body)
    } else {
        let mut enc = key.encryptor();
        dst.extend_from_slice(enc.seed());
        target.encode(dst);
        dst.extend_from_slice(payload);
        enc.seal_in_place(&mut dst[seed_len..])
    }
}

/// Open a single UDP datagram in place, verifying its tag (if AEAD) and decoding its target address.
pub(super) fn open<'a>(key: &Key, packet: &'a mut [u8]) -> io::Result<(Address, &'a [u8])> {
    let method = key.method();
    let seed_len = method.seed_len();
    let tag_len = method.tag_len();

    if packet.len() < seed_len + tag_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "datagram shorter than seed and tag",
        ));
    }

    let (seed, body) = packet.split_at_mut(seed_len);
    let plain = if method.is_aead() {
        let cipher = AeadCipher::new_hkdf_subkey(method, key.as_bytes(), seed)?;
        let nonce = [0u8; 24];
        let plain_len = cipher.open_in_place(&nonce[..cipher.nonce_len()], body)?;
        &body[..plain_len]
    } else {
        let mut dec = key.decryptor(seed);
        dec.open_in_place(body)?;
        &body[..]
    };

    let (consumed, target) = Address::decode(plain)?;
    Ok((target, &plain[consumed..]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cipher::Method;

    #[test]
    fn round_trip_aead_and_stream() {
        let target: Address = "127.0.0.1:8080"
            .parse::<std::net::SocketAddr>()
            .unwrap()
            .into();
        let mut wire = Vec::new();
        for method in [
            Method::Aes128Gcm,
            Method::ChaCha20Poly1305,
            Method::XChaCha20IetfPoly1305,
            Method::Aes256Cfb,
            Method::ChaCha20Ietf,
        ] {
            let key = Key::new(method, "password").unwrap();
            for payload in [&b"hello legacy udp"[..], &b"x"[..], &[0xab; 1024]] {
                seal(&key, &target, payload, &mut wire).unwrap();
                let mut recv = wire.clone();
                let (decoded_target, body) = open(&key, &mut recv).unwrap();
                assert_eq!(decoded_target, target);
                assert_eq!(body, payload);
            }
        }
    }
}
