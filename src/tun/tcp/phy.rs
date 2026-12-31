use std::collections::VecDeque;
use std::io;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use smoltcp::phy::{self, Checksum, DeviceCapabilities, Medium};
use smoltcp::time::Instant as SmolInstant;

use crate::consts;
use crate::tun::device::Device;

struct PacketQueue {
    queue: VecDeque<Vec<u8>>,
    pool: Vec<Vec<u8>>,
    mtu: usize,
}

impl PacketQueue {
    fn new(mtu: usize) -> Self {
        Self {
            queue: VecDeque::new(),
            pool: Vec::new(),
            mtu,
        }
    }

    fn len(&self) -> usize {
        self.queue.len()
    }

    fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    fn front(&self) -> Option<&[u8]> {
        self.queue.front().map(Vec::as_slice)
    }

    fn pop_front(&mut self) -> Option<Vec<u8>> {
        self.queue.pop_front()
    }

    fn push(&mut self, pkt: &[u8]) {
        let mut buf = self
            .pool
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(self.mtu.max(pkt.len())));
        buf.clear();
        buf.extend_from_slice(pkt);
        self.queue.push_back(buf);
    }

    fn push_with<R, F: FnOnce(&mut [u8]) -> R>(&mut self, len: usize, f: F) -> R {
        let mut pkt = self
            .pool
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(self.mtu.max(len)));
        pkt.resize(len, 0);
        let res = f(&mut pkt);
        self.queue.push_back(pkt);
        res
    }

    fn recycle(&mut self, mut buf: Vec<u8>) {
        if self.pool.len() < consts::TUN_TCP_MAX_POOLED_PACKETS
            && buf.capacity() <= self.mtu.max(2048)
        {
            buf.clear();
            self.pool.push(buf);
        }
    }
}

/// Virtual L3 wire bridging `tun::Device` with `smoltcp::phy::Device` via bounded pooled queues.
pub(super) struct PhyDevice {
    device: Arc<Device>,
    rx: PacketQueue,
    tx: PacketQueue,
    tx_stalled: bool,
}

impl PhyDevice {
    pub(super) fn new(device: Arc<Device>) -> Self {
        let mtu = usize::from(device.mtu());
        Self {
            device,
            rx: PacketQueue::new(mtu),
            tx: PacketQueue::new(mtu),
            tx_stalled: false,
        }
    }

    pub(super) fn can_ingest(&self) -> bool {
        self.rx.len() < consts::TUN_TCP_MAX_RX_PACKETS
            && self.tx.len() < consts::TUN_TCP_MAX_TX_QUEUE
    }

    pub(super) fn push_rx(&mut self, pkt: &[u8]) {
        if self.can_ingest() {
            self.rx.push(pkt);
        }
    }

    pub(super) fn has_pending_rx(&self) -> bool {
        !self.rx.is_empty() && self.tx.len() < consts::TUN_TCP_MAX_TX_QUEUE
    }

    pub(super) fn is_rx_empty(&self) -> bool {
        self.rx.is_empty()
    }

    pub(super) fn can_resume_tx(&self) -> bool {
        self.tx_stalled && self.tx.len() < consts::TUN_TCP_MAX_TX_PACKETS
    }

    pub(super) fn clear_tx_stall(&mut self) {
        if self.tx.len() < consts::TUN_TCP_MAX_TX_PACKETS {
            self.tx_stalled = false;
        }
    }

    pub(super) fn poll_flush_tx(&mut self, cx: &mut Context) -> Poll<io::Result<()>> {
        while let Some(pkt) = self.tx.front() {
            ready!(self.device.poll_send(cx, pkt))?;
            if let Some(sent) = self.tx.pop_front() {
                self.tx.recycle(sent);
            }
        }
        Poll::Ready(Ok(()))
    }

    #[cfg(test)]
    pub(super) fn push_tx(&mut self, pkt: Vec<u8>) {
        self.tx.queue.push_back(pkt);
    }

    #[cfg(test)]
    pub(super) fn clear_tx(&mut self) {
        self.tx.queue.clear();
    }
}

pub(super) struct RxToken<'a> {
    pkt: Vec<u8>,
    rx: &'a mut PacketQueue,
}

impl Drop for RxToken<'_> {
    fn drop(&mut self) {
        self.rx.recycle(std::mem::take(&mut self.pkt));
    }
}

impl phy::RxToken for RxToken<'_> {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.pkt)
    }
}

pub(super) struct TxToken<'a> {
    tx: &'a mut PacketQueue,
}

impl phy::TxToken for TxToken<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        self.tx.push_with(len, f)
    }
}

impl phy::Device for PhyDevice {
    type RxToken<'a> = RxToken<'a>;
    type TxToken<'a> = TxToken<'a>;

    fn receive(&mut self, _: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        if self.tx.len() >= consts::TUN_TCP_MAX_TX_QUEUE {
            self.tx_stalled = true;
            return None;
        }
        let pkt = self.rx.pop_front()?;
        Some((
            RxToken {
                pkt,
                rx: &mut self.rx,
            },
            TxToken { tx: &mut self.tx },
        ))
    }

    fn transmit(&mut self, _: SmolInstant) -> Option<Self::TxToken<'_>> {
        if self.tx.len() >= consts::TUN_TCP_MAX_TX_PACKETS {
            self.tx_stalled = true;
            return None;
        }
        Some(TxToken { tx: &mut self.tx })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.rx.mtu;
        caps.checksum.ipv4 = Checksum::Tx;
        caps.checksum.tcp = Checksum::Tx;
        caps.checksum.icmpv4 = Checksum::Tx;
        caps.checksum.icmpv6 = Checksum::Tx;
        caps
    }
}
