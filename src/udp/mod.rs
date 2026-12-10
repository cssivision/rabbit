pub mod legacy;
pub(crate) mod server;
pub mod sip022;

use std::time::Duration;

pub(crate) use server::Forwarder;

pub(crate) const MAX_PAYLOAD: usize = 65_507;
pub(crate) const RECV_SIZE: usize = 65_536;
pub(crate) const IDLE_TIMEOUT: Duration = Duration::from_secs(300);

const BLOCK_BIT_LOG: u32 = 6;
const RING_BLOCKS: u64 = 128;
const WINDOW_SIZE: u64 = (RING_BLOCKS - 1) * (1 << BLOCK_BIT_LOG);
const BLOCK_MASK: u64 = RING_BLOCKS - 1;
const BIT_MASK: u64 = (1 << BLOCK_BIT_LOG) - 1;

/// Generate a non-zero random 64-bit SIP022 session ID.
pub fn random_session_id() -> u64 {
    let mut buf = [0u8; 8];
    rand::fill(&mut buf[..]);
    let id = u64::from_be_bytes(buf);
    if id == 0 { 1 } else { id }
}

/// Sliding replay window over 64-bit packet IDs.
pub struct PacketWindow {
    last: u64,
    ring: [u64; RING_BLOCKS as usize],
}

impl Default for PacketWindow {
    fn default() -> Self {
        Self {
            last: 0,
            ring: [0u64; RING_BLOCKS as usize],
        }
    }
}

impl PacketWindow {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn validate(&mut self, packet_id: u64) -> bool {
        if packet_id == u64::MAX {
            return false;
        }

        let mut index_block = packet_id >> BLOCK_BIT_LOG;
        if packet_id > self.last {
            let current = self.last >> BLOCK_BIT_LOG;
            let diff = (index_block - current).min(RING_BLOCKS);
            for d in 1..=diff {
                self.ring[((current + d) & BLOCK_MASK) as usize] = 0;
            }
            self.last = packet_id;
        } else if self.last - packet_id > WINDOW_SIZE {
            return false;
        }

        index_block &= BLOCK_MASK;
        let index_bit = packet_id & BIT_MASK;
        let old = self.ring[index_block as usize];
        let new = old | (1 << index_bit);
        self.ring[index_block as usize] = new;
        old != new
    }
}
