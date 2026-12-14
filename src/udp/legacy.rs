//! Datagram framing of the pre-SIP022 ("legacy" stream and SIP004 AEAD) UDP protocol.

use std::io;

use bytes::Bytes;

use crate::addr::Address;
use crate::cipher::Key;

/// Seal a single UDP datagram with a fresh random seed (`seed | address | payload [| tag]`).
pub(super) fn seal(key: &Key, target: &Address, payload: &[u8]) -> io::Result<Bytes> {
    let mut enc = key.encryptor();
    let seed_len = enc.seed().len();
    let tag_len = key.method().tag_len();

    let mut data = Vec::with_capacity(seed_len + target.encoded_len() + payload.len() + tag_len);
    data.extend_from_slice(enc.seed());
    target.encode(&mut data);
    data.extend_from_slice(payload);
    if tag_len > 0 {
        data.resize(data.len() + tag_len, 0);
    }

    enc.seal_in_place(&mut data[seed_len..])?;
    Ok(Bytes::from(data))
}

/// Open a single UDP datagram, verifying its tag (if AEAD) and decoding its target address.
pub(super) fn open(key: &Key, packet: &[u8]) -> io::Result<(Address, Bytes)> {
    let method = key.method();
    let seed_len = method.seed_len();
    let tag_len = method.tag_len();

    if packet.len() < seed_len + tag_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "datagram shorter than seed and tag",
        ));
    }

    let mut dec = key.decryptor(&packet[..seed_len]);
    let mut body = packet[seed_len..].to_vec();
    dec.open_in_place(&mut body)?;
    body.truncate(body.len() - tag_len);

    let (consumed, target) = Address::decode(&body)?;
    Ok((target, Bytes::from(body).slice(consumed..)))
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
        for method in [Method::Aes128Gcm, Method::Aes256Cfb, Method::ChaCha20Ietf] {
            let key = Key::new(method, "password").unwrap();
            let payload = b"hello legacy udp";
            let datagram = seal(&key, &target, payload).unwrap();
            let (decoded_target, body) = open(&key, &datagram).unwrap();
            assert_eq!(decoded_target, target);
            assert_eq!(&body[..], payload);
        }
    }
}
