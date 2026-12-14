pub mod legacy;
pub(crate) mod server;
pub mod sip022;

use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
pub(crate) use server::serve;

use crate::addr::Address;
use crate::cipher::Key;

pub(crate) const MAX_PAYLOAD: usize = 65_507;
pub(crate) const RECV_SIZE: usize = 65_536;

/// Per-flow outbound datagram sealer shared with a session's reply task.
#[derive(Clone)]
pub(crate) enum Sealer {
    Legacy(Key),
    Sip022(Arc<sip022::Sealer>),
}

impl Sealer {
    pub(crate) fn seal(&self, source: &Address, payload: &[u8]) -> io::Result<Bytes> {
        match self {
            Self::Legacy(key) => legacy::seal(key, source, payload),
            Self::Sip022(session) => session.seal(source, payload),
        }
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

    pub(crate) fn open(
        &mut self,
        packet: &[u8],
        now: Instant,
    ) -> io::Result<(Address, u64, Bytes)> {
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

    pub(crate) fn sweep_idle(&mut self, now: Instant, idle: Duration) {
        if let Self::Sip022(server) = self {
            server.sweep_idle(now, idle);
        }
    }
}
