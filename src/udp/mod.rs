pub(crate) mod client;
mod legacy;
pub(crate) mod server;
mod sip022;

use std::cell::RefCell;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use crate::addr::Address;
use crate::cipher::Key;
use crate::consts;

pub(crate) fn is_transient_recv_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::ConnectionRefused | io::ErrorKind::Interrupted
    )
}

/// Borrows the current worker thread's `(recv, send)` buffers for a synchronous poll step.
pub(crate) fn with_bufs<R>(f: impl FnOnce(&mut [u8], &mut Vec<u8>) -> R) -> R {
    thread_local! {
        static BUFS: RefCell<(Box<[u8]>, Vec<u8>)> = RefCell::new((
            vec![0u8; consts::RECV_BUF_SIZE].into_boxed_slice(),
            Vec::with_capacity(2048),
        ));
    }
    BUFS.with_borrow_mut(|(recv, send)| f(recv, send))
}

static EPOCH: LazyLock<Instant> = LazyLock::new(Instant::now);

/// Lock-free monotonic timestamp shared between UDP `Relay`s and per-session reply tasks.
#[derive(Clone)]
pub(crate) struct AtomicInstant(Arc<AtomicU64>);

impl AtomicInstant {
    pub(crate) fn new(now: Instant) -> Self {
        Self(Arc::new(AtomicU64::new(Self::encode(now))))
    }

    pub(crate) fn update(&self, now: Instant) {
        self.0.store(Self::encode(now), Ordering::Relaxed);
    }

    pub(crate) fn get(&self) -> Instant {
        *EPOCH + Duration::from_millis(self.0.load(Ordering::Relaxed))
    }

    fn encode(now: Instant) -> u64 {
        let base = *EPOCH;
        now.saturating_duration_since(base).as_millis() as u64
    }
}

/// Per-flow outbound datagram sealer used by client flows and server reply tasks.
#[derive(Clone)]
pub(crate) enum Sealer {
    Legacy(Key),
    Sip022(Arc<sip022::Sealer>),
}

impl Sealer {
    pub(crate) fn seal(&self, addr: &Address, payload: &[u8], dst: &mut Vec<u8>) -> io::Result<()> {
        match self {
            Self::Legacy(key) => legacy::seal(key, addr, payload, dst),
            Self::Sip022(session) => session.seal(addr, payload, dst),
        }
    }
}

/// Per-flow inbound datagram opener owned by a client session's reply task.
enum Opener {
    Legacy(Key),
    Sip022(sip022::Opener),
}

impl Opener {
    fn open<'a>(&mut self, packet: &'a mut [u8]) -> io::Result<(Address, &'a [u8])> {
        match self {
            Self::Legacy(key) => legacy::open(key, packet),
            Self::Sip022(session) => session.open(packet),
        }
    }
}

fn client_pair(key: &Key) -> io::Result<(Sealer, Opener)> {
    if key.method().is_aead2022() {
        let (sealer, opener) = sip022::client_pair(key)?;
        Ok((Sealer::Sip022(Arc::new(sealer)), Opener::Sip022(opener)))
    } else {
        Ok((Sealer::Legacy(key.clone()), Opener::Legacy(key.clone())))
    }
}

/// Server-side UDP datagram codec dispatching between stateless Legacy and stateful SIP022.
pub(crate) enum Codec {
    Legacy(Key),
    Sip022(sip022::Server),
}

impl Codec {
    pub(crate) fn new(key: Key) -> io::Result<Self> {
        if key.method().is_aead2022() {
            Ok(Self::Sip022(sip022::Server::new(&key)?))
        } else {
            Ok(Self::Legacy(key))
        }
    }

    pub(crate) fn open<'a>(
        &mut self,
        packet: &'a mut [u8],
        now: Instant,
    ) -> io::Result<(Address, u64, &'a [u8])> {
        match self {
            Self::Legacy(key) => {
                let (target, payload) = legacy::open(key, packet)?;
                Ok((target, 0, payload))
            }
            Self::Sip022(server) => server.open(packet, now),
        }
    }

    pub(crate) fn sealer(&self, session_id: u64) -> io::Result<Sealer> {
        match self {
            Self::Legacy(key) => Ok(Sealer::Legacy(key.clone())),
            Self::Sip022(server) => Ok(Sealer::Sip022(server.sealer(session_id)?)),
        }
    }

    fn sweep(&mut self, now: Instant, idle: Duration) {
        if let Self::Sip022(server) = self {
            server.sweep(now, idle);
        }
    }
}

mod socks5 {
    use std::io;

    use bytes::BufMut;

    use crate::addr::Address;

    pub(super) fn encode(addr: &Address, payload: &[u8], dst: &mut Vec<u8>) {
        dst.clear();
        dst.reserve(3 + addr.encoded_len() + payload.len());
        dst.put_bytes(0, 3);
        addr.encode(dst);
        dst.put_slice(payload);
    }

    pub(super) fn decode(packet: &[u8]) -> io::Result<(Address, &[u8])> {
        match packet {
            [0, 0, 0, rest @ ..] => {
                let (consumed, target) = Address::decode(rest)?;
                Ok((target, &rest[consumed..]))
            }
            [0, 0, _, ..] => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "SOCKS5 UDP fragmentation is not supported",
            )),
            [_, _, _, ..] => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "non-zero SOCKS5 UDP reserved bytes",
            )),
            _ => Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "SOCKS5 UDP packet too short",
            )),
        }
    }

    #[cfg(test)]
    mod tests {
        use std::net::{Ipv4Addr, Ipv6Addr};

        use super::*;

        #[test]
        fn frame_round_trip_and_fragment_rejection() {
            let mut buf = Vec::new();
            let cases = [
                Address::Socket((Ipv4Addr::new(1, 1, 1, 1), 53).into()),
                Address::Socket((Ipv6Addr::LOCALHOST, 8080).into()),
                Address::Domain("dns.google".to_owned(), 853),
            ];
            for addr in cases {
                encode(&addr, b"hello-socks5-udp", &mut buf);
                let (decoded, payload) = decode(&buf).unwrap();
                assert_eq!(decoded, addr);
                assert_eq!(payload, b"hello-socks5-udp");
            }

            assert!(decode(&[0, 0]).is_err());
            assert!(decode(&[0, 0, 0]).is_err());

            encode(
                &Address::from_host_port("127.0.0.1", 53).unwrap(),
                b"x",
                &mut buf,
            );
            buf[1] = 1;
            assert!(decode(&buf).is_err());

            encode(
                &Address::from_host_port("127.0.0.1", 53).unwrap(),
                b"x",
                &mut buf,
            );
            buf[2] = 1;
            assert_eq!(decode(&buf).unwrap_err().kind(), io::ErrorKind::Unsupported);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn with_bufs_reuses_thread_local_buffers() {
        let (recv_ptr, send_ptr) = with_bufs(|recv, send| {
            assert_eq!(recv.len(), consts::RECV_BUF_SIZE);
            send.extend_from_slice(b"frame");
            (recv.as_ptr(), send.as_ptr())
        });

        with_bufs(|recv, send| {
            assert_eq!(recv.as_ptr(), recv_ptr);
            assert_eq!(send.as_ptr(), send_ptr);
        });
    }
}
