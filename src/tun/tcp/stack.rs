use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::Ipv4Addr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use awak::time::{Delay, delay_for};
use smoltcp::iface::{self, Interface, SocketHandle};
use smoltcp::socket::tcp;
use smoltcp::time::{Duration as SmolDuration, Instant as SmolInstant};
use smoltcp::wire::{HardwareAddress, IpCidr, Ipv4Cidr, Ipv6Cidr};

use super::super::device::Device;
use super::super::packet::FlowKey;
use super::phy::PhyDevice;
use super::stream::{SocketTable, TableGuard, TunStream};
use crate::consts;

struct Timer {
    epoch: Instant,
    armed: Option<(SmolInstant, Delay)>,
}

impl Timer {
    fn new() -> Self {
        Self {
            epoch: Instant::now(),
            armed: None,
        }
    }

    fn now(&self) -> SmolInstant {
        let micros = self.epoch.elapsed().as_micros().min(i64::MAX as u128) as i64;
        SmolInstant::from_micros(micros)
    }

    fn poll_expired(&mut self, cx: &mut Context) -> bool {
        let fired = self
            .armed
            .as_mut()
            .is_some_and(|(_, delay)| Pin::new(delay).poll(cx).is_ready());
        if fired {
            self.armed = None;
        }
        fired
    }

    fn rearm(&mut self, cx: &mut Context, now: SmolInstant, next_delay: Option<SmolDuration>) {
        match next_delay {
            Some(d) => {
                let target_at = now + d;
                if self
                    .armed
                    .as_ref()
                    .is_none_or(|(armed_at, _)| target_at != *armed_at)
                {
                    self.armed = Some((
                        target_at,
                        delay_for(Duration::from_micros(d.total_micros())),
                    ));
                }
                if let Some((_, delay)) = &mut self.armed
                    && Pin::new(delay).poll(cx).is_ready()
                {
                    self.armed = None;
                    cx.waker().wake_by_ref();
                }
            }
            None => self.armed = None,
        }
    }

    fn clear(&mut self) {
        self.armed = None;
    }
}

/// Pure transport-layer SYN admission decision supplied by the upper session policy.
pub(super) enum SynVerdict<T> {
    Accept { buf_size: usize, data: T },
    Reject,
    Drop,
}

struct Handshake<T> {
    flow: FlowKey,
    data: T,
    created_at: Instant,
}

/// User-space L3/L4 TCP/ICMP state machine decoupling `smoltcp` mechanics from routing and sessions.
pub(super) struct Stack<T> {
    phy: PhyDevice,
    iface: Interface,
    sockets: SocketTable,
    handshakes: HashMap<SocketHandle, Handshake<T>>,
    timer: Timer,
}

impl<T> Stack<T> {
    pub(super) fn new(device: Arc<Device>, tun_ipv4: Ipv4Addr, tun_ipv6: Ipv6Cidr) -> Self {
        let mut phy = PhyDevice::new(device);
        let mut cfg = iface::Config::new(HardwareAddress::Ip);
        cfg.random_seed = rand::random();
        let mut iface = Interface::new(cfg, &mut phy, SmolInstant::from_micros(0));
        iface.set_any_ip(true);
        iface.update_ip_addrs(|list| {
            let _ = list.push(IpCidr::Ipv4(Ipv4Cidr::new(tun_ipv4, 30)));
            let _ = list.push(IpCidr::Ipv6(tun_ipv6));
        });
        let _ = iface.routes_mut().add_default_ipv4_route(tun_ipv4);
        let _ = iface
            .routes_mut()
            .add_default_ipv6_route(tun_ipv6.address());

        Self {
            phy,
            iface,
            sockets: SocketTable::new(),
            handshakes: HashMap::new(),
            timer: Timer::new(),
        }
    }

    pub(super) fn ingest(
        &mut self,
        pkt: &[u8],
        syn: Option<FlowKey>,
        now: Instant,
        decide: impl FnOnce(FlowKey) -> SynVerdict<T>,
    ) {
        if !self.phy.can_ingest() {
            return;
        }

        let Some(flow) = syn else {
            self.phy.push_rx(pkt);
            return;
        };

        if !self.sockets.can_accept(flow) {
            self.phy.push_rx(pkt);
            return;
        }

        match decide(flow) {
            SynVerdict::Drop => {}
            SynVerdict::Reject => self.phy.push_rx(pkt),
            SynVerdict::Accept { buf_size, data } => {
                if let Some(handle) = self.sockets.listen(flow, buf_size) {
                    self.phy.push_rx(pkt);
                    self.handshakes.insert(
                        handle,
                        Handshake {
                            flow,
                            data,
                            created_at: now,
                        },
                    );
                } else {
                    self.phy.push_rx(pkt);
                }
            }
        }
    }

    pub(super) fn poll_flush_tx(&mut self, cx: &mut Context) -> Poll<io::Result<()>> {
        self.phy.poll_flush_tx(cx)
    }

    pub(super) fn poll_accept(&mut self, cx: &mut Context) -> io::Result<Vec<(TunStream, T)>> {
        let timer_fired = self.timer.poll_expired(cx);
        let has_work = self.phy.has_pending_rx() || timer_fired || self.phy.can_resume_tx();

        let Some(mut guard) = self.sockets.lock_step(cx.waker(), has_work) else {
            return Ok(Vec::new());
        };

        let now = self.timer.now();
        self.phy.clear_tx_stall();
        guard.poll_iface(&mut self.iface, now, &mut self.phy);

        let accepted =
            Self::settle_handshakes(&mut self.handshakes, self.phy.is_rx_empty(), &mut guard);
        guard.reap_closed();
        let next_delay = guard.next_delay(&mut self.iface, now);
        drop(guard);

        self.timer.rearm(cx, now, next_delay);
        if self.phy.poll_flush_tx(cx)?.is_ready() && self.phy.can_resume_tx() {
            cx.waker().wake_by_ref();
        }
        Ok(accepted)
    }

    pub(super) fn sweep(&mut self, now: Instant) {
        if self.handshakes.is_empty() {
            return;
        }
        let mut expired = Vec::new();
        self.handshakes.retain(|&handle, hs| {
            if now.saturating_duration_since(hs.created_at) >= consts::TUN_TCP_HANDSHAKE_TIMEOUT {
                expired.push((handle, hs.flow));
                false
            } else {
                true
            }
        });
        self.sockets.abort_many(&expired);
    }

    pub(super) fn shutdown(&mut self) {
        self.handshakes.clear();
        self.timer.clear();
        self.sockets.shutdown();
    }

    fn settle_handshakes(
        handshakes: &mut HashMap<SocketHandle, Handshake<T>>,
        rx_empty: bool,
        guard: &mut TableGuard<'_>,
    ) -> Vec<(TunStream, T)> {
        if handshakes.is_empty() {
            return Vec::new();
        }
        Self::reconcile_handshakes(handshakes, guard);

        let settled: Vec<SocketHandle> = handshakes
            .keys()
            .copied()
            .filter(|&handle| {
                let state = guard.state(handle);
                matches!(
                    state,
                    tcp::State::Established
                        | tcp::State::CloseWait
                        | tcp::State::Closed
                        | tcp::State::TimeWait
                ) || (rx_empty && state == tcp::State::Listen)
            })
            .collect();

        let mut accepted = Vec::new();
        for handle in settled {
            let Some(hs) = handshakes.remove(&handle) else {
                continue;
            };
            if matches!(
                guard.state(handle),
                tcp::State::Established | tcp::State::CloseWait
            ) {
                accepted.push((guard.accept_stream(handle, hs.flow), hs.data));
            } else {
                guard.remove(handle, hs.flow);
            }
        }
        accepted
    }

    fn reconcile_handshakes(
        handshakes: &mut HashMap<SocketHandle, Handshake<T>>,
        guard: &TableGuard<'_>,
    ) {
        if handshakes.len() < 2 {
            return;
        }
        let mismatched: Vec<(SocketHandle, FlowKey)> = handshakes
            .iter()
            .filter_map(|(&handle, hs)| {
                let actual_src = guard.remote_addr(handle)?;
                (actual_src != hs.flow.src).then_some((
                    handle,
                    FlowKey {
                        src: actual_src,
                        dst: hs.flow.dst,
                    },
                ))
            })
            .collect();
        for (handle, actual_flow) in mismatched {
            let Some(&other_handle) = handshakes
                .iter()
                .find_map(|(h, hs)| (hs.flow == actual_flow).then_some(h))
            else {
                continue;
            };
            if handle != other_handle
                && let (Some(hs_a), Some(hs_b)) =
                    (handshakes.remove(&handle), handshakes.remove(&other_handle))
            {
                handshakes.insert(handle, hs_b);
                handshakes.insert(other_handle, hs_a);
            }
        }
    }
}

impl<T> Drop for Stack<T> {
    fn drop(&mut self) {
        self.sockets.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv6Addr, SocketAddr};
    use std::os::fd::AsRawFd;

    use futures_util::task::noop_waker_ref;
    use smoltcp::phy::ChecksumCapabilities;
    use smoltcp::wire::{
        IpAddress, IpProtocol, Ipv4Packet, Ipv4Repr, TcpControl, TcpPacket, TcpRepr, TcpSeqNumber,
    };

    use super::*;

    fn build_tcp_v4(
        src: SocketAddr,
        dst: SocketAddr,
        control: TcpControl,
        seq: i32,
        ack: Option<i32>,
    ) -> Vec<u8> {
        let (SocketAddr::V4(s), SocketAddr::V4(d)) = (src, dst) else {
            unreachable!();
        };
        let caps = ChecksumCapabilities::default();
        let tcp_repr = TcpRepr {
            src_port: s.port(),
            dst_port: d.port(),
            control,
            seq_number: TcpSeqNumber(seq),
            ack_number: ack.map(TcpSeqNumber),
            window_len: 65535,
            window_scale: None,
            max_seg_size: Some(1460),
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload: &[],
        };
        let ip_repr = Ipv4Repr {
            src_addr: *s.ip(),
            dst_addr: *d.ip(),
            next_header: IpProtocol::Tcp,
            payload_len: tcp_repr.buffer_len(),
            hop_limit: 64,
        };
        let mut out = vec![0u8; ip_repr.buffer_len() + tcp_repr.buffer_len()];
        let mut ip = Ipv4Packet::new_unchecked(out.as_mut_slice());
        ip_repr.emit(&mut ip, &caps);
        let mut tcp = TcpPacket::new_unchecked(ip.payload_mut());
        tcp_repr.emit(
            &mut tcp,
            &IpAddress::Ipv4(*s.ip()),
            &IpAddress::Ipv4(*d.ip()),
            &caps,
        );
        out
    }

    fn make_test_stack<T>(dev: Arc<Device>) -> Stack<T> {
        Stack::new(
            dev,
            Ipv4Addr::new(198, 18, 0, 1),
            Ipv6Cidr::new(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1), 126),
        )
    }

    #[test]
    fn pending_syn_survives_tx_hard_cap_stall_and_completes_handshake() {
        awak::block_on(async {
            let (dev, peer) = Device::pair_sized(1500, 4096).unwrap();
            let dev = Arc::new(dev);
            let mut cx = Context::from_waker(noop_waker_ref());

            // Fill kernel socket buffer until `Device::poll_send` genuinely returns `Poll::Pending`.
            let mut filler = vec![0u8; 1400];
            filler[0] = 0x45;
            while dev.poll_send(&mut cx, &filler).is_ready() {}

            let mut stack = make_test_stack::<u32>(Arc::clone(&dev));
            for _ in 0..(consts::TUN_TCP_MAX_TX_QUEUE - 1) {
                let mut dummy = vec![0u8; 20];
                dummy[0] = 0x45;
                stack.phy.push_tx(dummy);
            }

            let src_ip = Ipv4Addr::new(198, 18, 0, 2);
            let dst_ip = Ipv4Addr::new(93, 184, 216, 34);
            let trigger_syn = build_tcp_v4(
                (src_ip, 40000).into(),
                (dst_ip, 80).into(),
                TcpControl::Syn,
                1,
                None,
            );
            stack.phy.push_rx(&trigger_syn);

            let flow = FlowKey {
                src: (src_ip, 40001).into(),
                dst: (dst_ip, 443).into(),
            };
            let target_syn = build_tcp_v4(flow.src, flow.dst, TcpControl::Syn, 100, None);
            let now = Instant::now();
            stack.ingest(&target_syn, Some(flow), now, |_| SynVerdict::Accept {
                buf_size: consts::TUN_TCP_BUF_SIZE,
                data: 42,
            });

            // `trigger_syn` emits RST hitting `TUN_TCP_MAX_TX_QUEUE`; `target_syn` must stay queued
            // in `rx` and keep its pending `Handshake` intact instead of being falsely reaped.
            assert!(stack.poll_accept(&mut cx).unwrap().is_empty());
            assert_eq!(stack.handshakes.len(), 1);
            assert!(!stack.phy.is_rx_empty());

            // Drain kernel peer socket and queued dummy TX frames, then resume `poll_accept`.
            let mut drain_buf = [0u8; 2048];
            loop {
                let rc = unsafe {
                    libc::recv(
                        peer.as_raw_fd(),
                        drain_buf.as_mut_ptr().cast(),
                        drain_buf.len(),
                        libc::MSG_DONTWAIT,
                    )
                };
                if rc < 0 {
                    break;
                }
            }
            stack.phy.clear_tx();

            assert!(stack.poll_accept(&mut cx).unwrap().is_empty());
            assert!(stack.phy.is_rx_empty());
            assert_eq!(stack.handshakes.len(), 1);

            // Read emitted SYN-ACK from `peer` and complete the 3-way handshake.
            let n = unsafe {
                libc::recv(
                    peer.as_raw_fd(),
                    drain_buf.as_mut_ptr().cast(),
                    drain_buf.len(),
                    libc::MSG_DONTWAIT,
                )
            };
            assert!(n > 0);
            let ip = Ipv4Packet::new_checked(&drain_buf[..n as usize]).unwrap();
            let syn_ack = TcpPacket::new_checked(ip.payload()).unwrap();
            assert_eq!(syn_ack.src_port(), 443);
            assert_eq!(syn_ack.dst_port(), 40001);
            assert!(syn_ack.syn() && syn_ack.ack() && !syn_ack.rst());

            let ack = build_tcp_v4(
                flow.src,
                flow.dst,
                TcpControl::None,
                101,
                Some(syn_ack.seq_number().0.wrapping_add(1)),
            );
            stack.ingest(&ack, None, now, |_| unreachable!());
            let accepted = stack.poll_accept(&mut cx).unwrap();
            assert_eq!(accepted.len(), 1);
            assert_eq!(accepted[0].0.flow(), flow);
            assert_eq!(accepted[0].1, 42);
            assert!(stack.handshakes.is_empty());
        });
    }

    #[test]
    fn malformed_syn_releases_slot_immediately_and_preserves_batched_sibling() {
        awak::block_on(async {
            let (dev, peer) = Device::pair(1500).unwrap();
            let mut stack = make_test_stack::<u32>(Arc::new(dev));
            let mut cx = Context::from_waker(noop_waker_ref());

            let src_ip = Ipv4Addr::new(198, 18, 0, 2);
            let dst = SocketAddr::from((Ipv4Addr::new(93, 184, 216, 34), 443));
            let bad_flow = FlowKey {
                src: (src_ip, 41000).into(),
                dst,
            };
            let mut bad_syn = build_tcp_v4(bad_flow.src, bad_flow.dst, TcpControl::Syn, 10, None);
            // Corrupt MSS option length (`[2, 4, ...]` -> `[2, 1, ...]`) so `TcpPacket::new_checked`
            // still sees a SYN, while `smoltcp` `TcpRepr::parse` drops it as malformed.
            bad_syn[41] = 1;

            // 1. Standalone malformed SYN is reaped on the very first `poll_accept` once `is_rx_empty`.
            let now = Instant::now();
            stack.ingest(&bad_syn, Some(bad_flow), now, |_| SynVerdict::Accept {
                buf_size: consts::TUN_TCP_BUF_SIZE,
                data: 1,
            });
            assert_eq!(stack.handshakes.len(), 1);
            assert!(!stack.sockets.can_accept(bad_flow));

            assert!(stack.poll_accept(&mut cx).unwrap().is_empty());
            assert!(stack.handshakes.is_empty());
            assert!(stack.sockets.can_accept(bad_flow));

            // 2. Corrupt SYN + valid SYN to the same `dst` in one batch: corrupt slot is freed
            //    immediately while the valid sibling preserves its own `FlowKey` and data.
            let good_flow = FlowKey {
                src: (src_ip, 41001).into(),
                dst,
            };
            let good_syn = build_tcp_v4(good_flow.src, good_flow.dst, TcpControl::Syn, 200, None);

            stack.ingest(&bad_syn, Some(bad_flow), now, |_| SynVerdict::Accept {
                buf_size: consts::TUN_TCP_BUF_SIZE,
                data: 10,
            });
            stack.ingest(&good_syn, Some(good_flow), now, |_| SynVerdict::Accept {
                buf_size: consts::TUN_TCP_BUF_SIZE,
                data: 20,
            });
            assert_eq!(stack.handshakes.len(), 2);

            assert!(stack.poll_accept(&mut cx).unwrap().is_empty());
            assert_eq!(stack.handshakes.len(), 1);
            assert!(stack.sockets.can_accept(bad_flow));
            assert!(!stack.sockets.can_accept(good_flow));

            let mut rx = [0u8; 2048];
            let n = unsafe {
                libc::recv(
                    peer.as_raw_fd(),
                    rx.as_mut_ptr().cast(),
                    rx.len(),
                    libc::MSG_DONTWAIT,
                )
            };
            assert!(n > 0);
            let syn_ack = TcpPacket::new_checked(
                Ipv4Packet::new_checked(&rx[..n as usize])
                    .unwrap()
                    .payload(),
            )
            .unwrap();
            let ack = build_tcp_v4(
                good_flow.src,
                good_flow.dst,
                TcpControl::None,
                201,
                Some(syn_ack.seq_number().0.wrapping_add(1)),
            );
            stack.ingest(&ack, None, now, |_| unreachable!());

            let accepted = stack.poll_accept(&mut cx).unwrap();
            assert_eq!(accepted.len(), 1);
            assert_eq!(accepted[0].0.flow(), good_flow);
            assert_eq!(accepted[0].1, 20);
        });
    }
}
