pub(crate) mod client;
mod legacy;
mod server;
mod sip022;

use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

pub(crate) use server::serve;

use crate::addr::Address;
use crate::cipher::Key;

const MAX_PAYLOAD: usize = 65_507;
const RECV_SIZE: usize = 65_536;
const MAX_PENDING_PACKETS: usize = 64;

static EPOCH: LazyLock<Instant> = LazyLock::new(Instant::now);

/// Lock-free monotonic timestamp shared between UDP `Relay`s and per-session reply tasks.
#[derive(Clone)]
struct AtomicInstant(Arc<AtomicU64>);

impl AtomicInstant {
    fn new(now: Instant) -> Self {
        Self(Arc::new(AtomicU64::new(Self::encode(now))))
    }

    fn update(&self, now: Instant) {
        self.0.store(Self::encode(now), Ordering::Relaxed);
    }

    fn get(&self) -> Instant {
        *EPOCH + Duration::from_millis(self.0.load(Ordering::Relaxed))
    }

    fn encode(now: Instant) -> u64 {
        let base = *EPOCH;
        now.saturating_duration_since(base).as_millis() as u64
    }
}

/// Per-flow outbound datagram sealer used by client flows and server reply tasks.
#[derive(Clone)]
enum Sealer {
    Legacy(Key),
    Sip022(Arc<sip022::Sealer>),
}

impl Sealer {
    fn seal(&self, addr: &Address, payload: &[u8], dst: &mut Vec<u8>) -> io::Result<()> {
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

fn client_session(key: &Key) -> io::Result<(Sealer, Opener)> {
    if key.method().is_aead2022() {
        let (sealer, opener) = sip022::client_pair(key)?;
        Ok((Sealer::Sip022(Arc::new(sealer)), Opener::Sip022(opener)))
    } else {
        Ok((Sealer::Legacy(key.clone()), Opener::Legacy(key.clone())))
    }
}

/// Server-side UDP datagram codec dispatching between stateless Legacy and stateful SIP022.
enum Codec {
    Legacy(Key),
    Sip022(sip022::Server),
}

impl Codec {
    fn new(key: Key) -> io::Result<Self> {
        if key.method().is_aead2022() {
            Ok(Self::Sip022(sip022::Server::new(&key)?))
        } else {
            Ok(Self::Legacy(key))
        }
    }

    fn open<'a>(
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

    fn sealer(&self, session_id: u64) -> io::Result<Sealer> {
        match self {
            Self::Legacy(key) => Ok(Sealer::Legacy(key.clone())),
            Self::Sip022(server) => Ok(Sealer::Sip022(server.sealer(session_id)?)),
        }
    }

    fn sweep_idle(&mut self, now: Instant, idle: Duration) {
        if let Self::Sip022(server) = self {
            server.sweep_idle(now, idle);
        }
    }
}
