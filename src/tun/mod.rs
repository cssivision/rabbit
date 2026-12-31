mod device;
mod dns;
mod packet;
mod router;
mod rule;
mod tcp;
mod udp;

use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroU32;
use std::os::fd::OwnedFd;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker, ready};
use std::time::Instant;

use awak::time::{Interval, interval_at};
use device::Device;
use dns::{DnsEngine, FakeIpPool};
use packet::Packet;
use router::Router;
use rule::RuleEngine;

use crate::cipher::Key;
use crate::config::TunClient;
use crate::consts;
use crate::net::Connector;
use crate::raise_nofile_limit;

#[derive(Default)]
struct Shutdown {
    triggered: AtomicBool,
    waker: Mutex<Option<Waker>>,
}

impl Shutdown {
    fn trigger(&self) {
        self.triggered.store(true, Ordering::Release);
        if let Some(waker) = self.waker.lock().unwrap().take() {
            waker.wake();
        }
    }

    fn poll(&self, cx: &mut Context) -> Poll<()> {
        if self.triggered.load(Ordering::Acquire) {
            return Poll::Ready(());
        }
        *self.waker.lock().unwrap() = Some(cx.waker().clone());
        if self.triggered.load(Ordering::Acquire) {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

/// Thread-safe control handle driving network transitions (`NWPathMonitor`) and graceful shutdown
/// on an active TUN session.
#[derive(Clone)]
pub(crate) struct Handle {
    connector: Connector,
    router: Arc<Router>,
    dns: Arc<DnsEngine>,
    shutdown: Arc<Shutdown>,
}

impl Handle {
    pub(crate) fn update_network(
        &self,
        ifindex: Option<NonZeroU32>,
        dns_upstreams: &[IpAddr],
        ipv6_enabled: bool,
    ) {
        self.connector.update_network(ifindex);
        self.router.set_ipv6_enabled(ipv6_enabled);
        self.dns.set_upstreams(dns_upstreams, ipv6_enabled);
    }

    pub(crate) fn shutdown(&self) {
        self.shutdown.trigger();
    }
}

/// Validates config/rules, attaches an externally managed `utun` fd (`NEPacketTunnelProvider`
/// or `NEPacketTunnelFlow` bridge), and returns `(Handle, runner_future)`.
pub(crate) fn open(
    fd: OwnedFd,
    af_header: bool,
    cfg: &TunClient,
) -> io::Result<(
    Handle,
    impl Future<Output = io::Result<()>> + Send + 'static,
)> {
    let key = Key::new(cfg.method, &cfg.password)?;
    raise_nofile_limit();
    let tun_cfg = &cfg.tun;
    let pool = Arc::new(FakeIpPool::new(
        tun_cfg.ipv4_cidr,
        tun_cfg.ipv6_cidr,
        &[cfg.server_addr.ip(), tun_cfg.dns_upstream.ip()],
        &tun_cfg.fake_ip_snapshot,
    )?);
    let rules = RuleEngine::new(tun_cfg)?;
    let tun = Device::from_owned_fd(fd, tun_cfg.mtu, af_header)?;
    let connector = Connector::direct();

    let (tun_ipv4, tun_ipv6) = (pool.tun_ipv4_addr(), pool.tun_ipv6_cidr());
    log::info!(
        "listening on TUN (v4={}, v6={}, mtu={})",
        tun_ipv4,
        tun_ipv6,
        tun.mtu()
    );

    let tun = Arc::new(tun);
    let dns = Arc::new(DnsEngine::new(
        Arc::clone(&pool),
        connector.clone(),
        tun_cfg.dns_upstream,
    ));
    let tcp_dialer = cfg.mode.has_tcp().then(|| {
        crate::tcp::client::Dialer::with_connector(cfg.server_addr, key.clone(), connector.clone())
    });
    let udp_dialer = cfg.mode.has_udp().then(|| {
        crate::udp::client::Dialer::with_connector(cfg.server_addr, key, connector.clone())
    });
    let router = Arc::new(Router::new(
        Arc::clone(&pool),
        Arc::clone(&dns),
        rules,
        tcp_dialer.is_some(),
        udp_dialer.is_some(),
    ));
    let tcp = tcp::Relay::new(
        Arc::clone(&tun),
        tun_ipv4,
        tun_ipv6,
        Arc::clone(&router),
        tcp_dialer,
        connector.clone(),
    );
    let udp = udp::Relay::new(
        Arc::clone(&tun),
        Arc::clone(&router),
        udp_dialer,
        connector.clone(),
    );

    let shutdown = Arc::new(Shutdown::default());
    let handle = Handle {
        connector,
        router,
        dns,
        shutdown: Arc::clone(&shutdown),
    };
    let stack = Stack {
        tun,
        v4_broadcast: pool.ipv4_cidr().broadcast(),
        pool,
        tcp,
        udp,
        recv_buf: vec![0u8; consts::RECV_BUF_SIZE],
        ticks: interval_at(
            Instant::now() + consts::CHECK_INTERVAL,
            consts::CHECK_INTERVAL,
        ),
        snapshot_ticks: 0,
        shutdown,
    };

    Ok((handle, stack.run()))
}

/// Dual-stack L3 packet scheduler coordinating `Device`, `FakeIpPool`, `tcp::Relay`, and `udp::Relay`.
struct Stack {
    tun: Arc<Device>,
    pool: Arc<FakeIpPool>,
    v4_broadcast: Option<Ipv4Addr>,
    tcp: tcp::Relay,
    udp: udp::Relay,
    recv_buf: Vec<u8>,
    ticks: Interval,
    snapshot_ticks: u32,
    shutdown: Arc<Shutdown>,
}

impl Stack {
    async fn run(mut self) -> io::Result<()> {
        let res = (&mut self).await;
        self.tcp.shutdown().await;
        self.udp.shutdown().await;
        let _ = self.pool.save_snapshot();
        res
    }

    fn poll_recv(&mut self, cx: &mut Context) -> Poll<io::Result<()>> {
        for _ in 0..consts::MAX_BATCH_PACKETS {
            let n = ready!(self.tun.poll_recv(cx, &mut self.recv_buf))?;
            debug_assert!(n > 0);

            match Packet::parse(&self.recv_buf[..n], self.v4_broadcast) {
                Packet::Drop => {}
                Packet::Udp(dgram) => self.udp.ingest(cx, dgram),
                Packet::TcpOrIcmp { syn } => self.tcp.ingest(&self.recv_buf[..n], syn),
            }
        }
        cx.waker().wake_by_ref();
        Poll::Ready(Ok(()))
    }

    fn sweep(&mut self, now: Instant) {
        self.udp.sweep(now, consts::UDP_IDLE_TIMEOUT);
        self.tcp.sweep(now);
        self.snapshot_ticks = (self.snapshot_ticks + 1) % consts::FAKE_IP_FLUSH_TICKS;
        if self.snapshot_ticks == 0
            && let Err(e) = self.pool.save_snapshot()
        {
            log::warn!("failed to flush Fake-IP snapshot: {e}");
        }
    }
}

impl Drop for Stack {
    fn drop(&mut self) {
        let _ = self.pool.save_snapshot();
    }
}

impl Future for Stack {
    type Output = io::Result<()>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context) -> Poll<Self::Output> {
        let this = self.get_mut();

        if this.shutdown.poll(cx).is_ready() {
            return Poll::Ready(Ok(()));
        }

        let _ = this.tcp.poll_flush_tx(cx)?;
        let _ = this.poll_recv(cx)?;

        while this.ticks.poll_tick(cx).is_ready() {
            this.sweep(Instant::now());
        }

        this.udp.step(cx);
        this.tcp.step(cx)?;

        if this.shutdown.poll(cx).is_ready() {
            return Poll::Ready(Ok(()));
        }

        Poll::Pending
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv6Addr, SocketAddr};
    use std::os::fd::{AsRawFd, OwnedFd};
    use std::time::Duration;

    use awak::io::Async;
    use awak::time::timeout;
    use domain::base::iana::{Class, Rcode, Rtype};
    use domain::base::{Message, MessageBuilder, Name};
    use domain::rdata::A;
    use futures_util::{AsyncReadExt, AsyncWriteExt};
    use smoltcp::phy::ChecksumCapabilities;
    use smoltcp::wire::{
        Icmpv4Message, Icmpv4Packet, Icmpv4Repr, Ipv4Packet, Ipv4Repr, TcpControl, TcpPacket,
        TcpRepr, TcpSeqNumber, UdpPacket,
    };

    use super::packet::Datagram;
    use super::*;
    use crate::addr::Address;
    use crate::cipher::Method;
    use crate::config::{Mode, TunConfig};
    use crate::net::{bind_tcp, bind_udp};

    fn build_test_stack(
        tun: Device,
        cfg: &TunConfig,
        tcp_dialer: Option<crate::tcp::client::Dialer>,
        udp_dialer: Option<crate::udp::client::Dialer>,
    ) -> (Stack, Arc<FakeIpPool>) {
        let connector = Connector::direct();
        let pool = Arc::new(
            FakeIpPool::new(
                cfg.ipv4_cidr,
                cfg.ipv6_cidr,
                &[cfg.dns_upstream.ip()],
                &cfg.fake_ip_snapshot,
            )
            .unwrap(),
        );
        let (tun_ipv4, tun_ipv6) = (pool.tun_ipv4_addr(), pool.tun_ipv6_cidr());
        let tun = Arc::new(tun);
        let dns = Arc::new(DnsEngine::new(
            Arc::clone(&pool),
            connector.clone(),
            cfg.dns_upstream,
        ));
        let rules = RuleEngine::new(cfg).unwrap();
        let router = Arc::new(Router::new(
            Arc::clone(&pool),
            dns,
            rules,
            tcp_dialer.is_some(),
            udp_dialer.is_some(),
        ));
        let tcp = tcp::Relay::new(
            Arc::clone(&tun),
            tun_ipv4,
            tun_ipv6,
            Arc::clone(&router),
            tcp_dialer,
            connector.clone(),
        );
        let udp = udp::Relay::new(Arc::clone(&tun), router, udp_dialer, connector);
        let stack = Stack {
            tun,
            v4_broadcast: pool.ipv4_cidr().broadcast(),
            pool: Arc::clone(&pool),
            tcp,
            udp,
            recv_buf: vec![0u8; consts::RECV_BUF_SIZE],
            ticks: interval_at(
                Instant::now() + consts::CHECK_INTERVAL,
                consts::CHECK_INTERVAL,
            ),
            snapshot_ticks: 0,
            shutdown: Arc::new(Shutdown::default()),
        };
        (stack, pool)
    }

    async fn peer_send(peer: &Async<OwnedFd>, pkt: &[u8]) {
        peer.write_with(|fd| {
            let rc = unsafe { libc::send(fd.as_raw_fd(), pkt.as_ptr().cast(), pkt.len(), 0) };
            if rc < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            }
        })
        .await
        .unwrap();
    }

    async fn peer_recv(peer: &Async<OwnedFd>, buf: &mut [u8]) -> usize {
        peer.read_with(|fd| {
            let rc = unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
            if rc < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(rc as usize)
            }
        })
        .await
        .unwrap()
    }

    fn build_dns_query(id: u16, host: &str, qtype: Rtype) -> Vec<u8> {
        let mut msg = MessageBuilder::new_vec();
        msg.header_mut().set_id(id);
        msg.header_mut().set_rd(true);
        let mut q = msg.question();
        q.push((
            Name::<Vec<u8>>::from_chars(host.chars()).unwrap(),
            qtype,
            Class::IN,
        ))
        .unwrap();
        q.finish()
    }

    fn decode_udp_v4(pkt: &[u8]) -> (SocketAddr, SocketAddr, &[u8]) {
        let ip = Ipv4Packet::new_checked(pkt).unwrap();
        let udp = UdpPacket::new_checked(ip.payload()).unwrap();
        (
            SocketAddr::from((ip.src_addr(), udp.src_port())),
            SocketAddr::from((ip.dst_addr(), udp.dst_port())),
            udp.payload(),
        )
    }

    fn build_tcp_v4(
        src: SocketAddr,
        dst: SocketAddr,
        control: TcpControl,
        seq: i32,
        ack: Option<i32>,
        payload: &[u8],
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
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload,
        };
        let ip_repr = Ipv4Repr {
            src_addr: *s.ip(),
            dst_addr: *d.ip(),
            next_header: smoltcp::wire::IpProtocol::Tcp,
            payload_len: tcp_repr.buffer_len(),
            hop_limit: 64,
        };
        let mut out = vec![0u8; ip_repr.buffer_len() + tcp_repr.buffer_len()];
        let mut ip_pkt = Ipv4Packet::new_unchecked(&mut out);
        ip_repr.emit(&mut ip_pkt, &caps);
        let mut tcp_pkt = TcpPacket::new_unchecked(ip_pkt.payload_mut());
        tcp_repr.emit(
            &mut tcp_pkt,
            &smoltcp::wire::IpAddress::Ipv4(*s.ip()),
            &smoltcp::wire::IpAddress::Ipv4(*d.ip()),
            &caps,
        );
        out
    }

    #[test]
    fn open_rejects_bad_rules() {
        let (a, _b) = std::os::unix::net::UnixDatagram::pair().unwrap();
        let snap =
            std::env::temp_dir().join(format!("rabbit_tun_init_check_{}.db", std::process::id()));
        let cfg = TunClient {
            server_addr: "127.0.0.1:8388".parse().unwrap(),
            password: "pw".to_owned(),
            method: Method::Aes128Gcm,
            mode: Mode::TcpAndUdp,
            tun: TunConfig {
                fake_ip_snapshot: snap.clone(),
                rules: vec!["UNKNOWN-RULE,foo,PROXY".to_owned()],
                ..Default::default()
            },
        };
        let err = match open(a.into(), false, &cfg) {
            Ok(_) => panic!("expected open to fail on unknown rule"),
            Err(e) => e,
        };
        let _ = std::fs::remove_file(&snap);
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn end_to_end_tun_dns_proxy_direct_reject_and_icmp() {
        awak::block_on(async {
            let dns_sock = bind_udp((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
            let dns_addr = dns_sock.local_addr().unwrap();
            let _dns_task = awak::spawn(async move {
                let mut buf = [0u8; 512];
                while let Ok((n, peer)) = dns_sock.recv_from(&mut buf).await {
                    let Ok(msg) = Message::from_octets(&buf[..n]) else {
                        continue;
                    };
                    let Some(Ok(q)) = msg.question().next() else {
                        continue;
                    };
                    let name = q.qname().to_string();
                    let resp = MessageBuilder::new_vec();
                    let bytes = if name.contains("nx.test") {
                        resp.start_answer(&msg, Rcode::NXDOMAIN).unwrap().finish()
                    } else {
                        let mut ans = resp.start_answer(&msg, Rcode::NOERROR).unwrap();
                        if q.qtype() == Rtype::A {
                            ans.push((q.qname(), 60, A::new(Ipv4Addr::LOCALHOST)))
                                .unwrap();
                        }
                        ans.finish()
                    };
                    let _ = dns_sock.send_to(&bytes, peer).await;
                }
            });

            let proxy_echo_tcp = bind_tcp((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
            let proxy_echo_port = proxy_echo_tcp.local_addr().unwrap().port();
            let _proxy_tcp_echo = awak::spawn(async move {
                while let Ok((mut s, _)) = proxy_echo_tcp.accept().await {
                    awak::spawn(async move {
                        let mut b = [0u8; 64];
                        let n = s.read(&mut b).await.unwrap_or(0);
                        let mut out = b"PROXY:".to_vec();
                        out.extend_from_slice(&b[..n]);
                        let _ = s.write_all(&out).await;
                    })
                    .detach();
                }
            });

            let direct_echo_tcp = bind_tcp((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
            let direct_echo_port = direct_echo_tcp.local_addr().unwrap().port();
            let _direct_tcp_echo = awak::spawn(async move {
                while let Ok((mut s, _)) = direct_echo_tcp.accept().await {
                    awak::spawn(async move {
                        let mut b = [0u8; 64];
                        let n = s.read(&mut b).await.unwrap_or(0);
                        let mut out = b"DIRECT:".to_vec();
                        out.extend_from_slice(&b[..n]);
                        let _ = s.write_all(&out).await;
                    })
                    .detach();
                }
            });

            let proxy_echo_udp = bind_udp((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
            let proxy_udp_port = proxy_echo_udp.local_addr().unwrap().port();
            let _proxy_udp_echo = awak::spawn(async move {
                let mut b = [0u8; 128];
                while let Ok((n, peer)) = proxy_echo_udp.recv_from(&mut b).await {
                    let mut out = b"PUDP:".to_vec();
                    out.extend_from_slice(&b[..n]);
                    let _ = proxy_echo_udp.send_to(&out, peer).await;
                }
            });

            let direct_echo_udp = bind_udp((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
            let direct_udp_port = direct_echo_udp.local_addr().unwrap().port();
            let _direct_udp_echo = awak::spawn(async move {
                let mut b = [0u8; 128];
                while let Ok((n, peer)) = direct_echo_udp.recv_from(&mut b).await {
                    let mut out = b"DUDP:".to_vec();
                    out.extend_from_slice(&b[..n]);
                    let _ = direct_echo_udp.send_to(&out, peer).await;
                }
            });

            let ss_key = Key::new(Method::Blake3Aes128Gcm, "cCOgj5XnbkAoGKhaT/qBqA==").unwrap();
            let ss_probe = bind_tcp((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
            let ss_addr = ss_probe.local_addr().unwrap();
            drop(ss_probe);
            let ss_tcp_key = ss_key.clone();
            let _ss_tcp = awak::spawn(async move {
                let _ = crate::tcp::server::serve(ss_addr, ss_tcp_key).await;
            });
            let ss_udp_key = ss_key.clone();
            let _ss_udp = awak::spawn(async move {
                let _ = crate::udp::server::serve(ss_addr, ss_udp_key).await;
            });
            awak::time::delay_for(Duration::from_millis(20)).await;

            let snap =
                std::env::temp_dir().join(format!("rabbit_stack_test_{}.db", std::process::id()));
            let _ = std::fs::remove_file(&snap);
            let tun_cfg = TunConfig {
                mtu: 1500,
                dns_upstream: dns_addr,
                rules: vec![
                    "AND,((PROTOCOL,UDP),(DST-PORT,443)),REJECT-NO-DROP,pre-matching".into(),
                    "DOMAIN,ads.test,REJECT".into(),
                    "DOMAIN,drop.test,REJECT-DROP".into(),
                    "DOMAIN-SUFFIX,direct.test,DIRECT".into(),
                    "DOMAIN-SUFFIX,localhost,PROXY".into(),
                    "FINAL,PROXY".into(),
                ],
                fake_ip_snapshot: snap.clone(),
                ..TunConfig::default()
            };
            let (dev, peer) = Device::pair(1500).unwrap();
            let tcp_dialer = crate::tcp::client::Dialer::with_connector(
                ss_addr,
                ss_key.clone(),
                Connector::direct(),
            );
            let udp_dialer =
                crate::udp::client::Dialer::with_connector(ss_addr, ss_key, Connector::direct());
            let (stack, pool) = build_test_stack(dev, &tun_cfg, Some(tcp_dialer), Some(udp_dialer));
            let _stack = awak::spawn(stack);

            let client_v4 = SocketAddr::from((Ipv4Addr::new(198, 18, 0, 1), 50000));
            let dns_v4 = SocketAddr::from((Ipv4Addr::new(198, 18, 0, 2), 53));
            let mut pkt = Vec::new();
            let mut rx = [0u8; 2048];

            // A) UDP `:53` Fake-IP resolution for `localhost` (PROXY) & `app.direct.test` (DIRECT).
            for (qid, domain) in [
                (1u16, "localhost"),
                (2u16, "app.direct.test"),
                (3u16, "ads.test"),
            ] {
                let q = build_dns_query(qid, domain, Rtype::A);
                Datagram::encode(client_v4, dns_v4, &q, &mut pkt).unwrap();
                peer_send(&peer, &pkt).await;
                let n = timeout(Duration::from_secs(2), peer_recv(&peer, &mut rx))
                    .await
                    .unwrap();
                let (_, _, resp_payload) = decode_udp_v4(&rx[..n]);
                let msg = Message::from_octets(resp_payload).unwrap();
                assert_eq!(msg.header().id(), qid);
                assert_eq!(msg.header().rcode(), Rcode::NOERROR);
            }
            let fake_proxy_ip = pool.allocate_v4("localhost").unwrap();
            let fake_direct_ip = pool.allocate_v4("app.direct.test").unwrap();
            let fake_ads_ip = pool.allocate_v4("ads.test").unwrap();

            // B) Virtual DNS non-53 (`198.18.0.2:853`) and QUIC `UDP/443` rule return ICMP Unreachable.
            for reject_dst in [
                SocketAddr::from((Ipv4Addr::new(198, 18, 0, 2), 853)),
                SocketAddr::from((fake_proxy_ip, 443)),
            ] {
                Datagram::encode(client_v4, reject_dst, b"quic-hello", &mut pkt).unwrap();
                peer_send(&peer, &pkt).await;
                let n = timeout(Duration::from_secs(2), peer_recv(&peer, &mut rx))
                    .await
                    .unwrap();
                let ip = Ipv4Packet::new_checked(&rx[..n]).unwrap();
                assert_eq!(ip.next_header(), smoltcp::wire::IpProtocol::Icmp);
            }

            // C) UDP PROXY (`localhost`) & UDP DIRECT (`app.direct.test`) roundtrip with Fake-IP source restored.
            let proxy_udp_dst = SocketAddr::from((fake_proxy_ip, proxy_udp_port));
            Datagram::encode(client_v4, proxy_udp_dst, b"hello", &mut pkt).unwrap();
            peer_send(&peer, &pkt).await;
            let n = timeout(Duration::from_secs(2), peer_recv(&peer, &mut rx))
                .await
                .unwrap();
            let (reply_src, reply_dst, reply_payload) = decode_udp_v4(&rx[..n]);
            assert_eq!(reply_src, proxy_udp_dst);
            assert_eq!(reply_dst, client_v4);
            assert_eq!(reply_payload, b"PUDP:hello");

            let direct_udp_dst = SocketAddr::from((fake_direct_ip, direct_udp_port));
            Datagram::encode(client_v4, direct_udp_dst, b"world", &mut pkt).unwrap();
            peer_send(&peer, &pkt).await;
            let n = timeout(Duration::from_secs(2), peer_recv(&peer, &mut rx))
                .await
                .unwrap();
            let (reply_src, reply_dst, reply_payload) = decode_udp_v4(&rx[..n]);
            assert_eq!(reply_src, direct_udp_dst);
            assert_eq!(reply_dst, client_v4);
            assert_eq!(reply_payload, b"DUDP:world");

            // D) ICMPv4 Echo Request auto-reply.
            let caps = ChecksumCapabilities::default();
            let icmp_req = Icmpv4Repr::EchoRequest {
                ident: 7,
                seq_no: 1,
                data: b"ping",
            };
            let ip_repr = Ipv4Repr {
                src_addr: Ipv4Addr::new(198, 18, 0, 1),
                dst_addr: fake_proxy_ip,
                next_header: smoltcp::wire::IpProtocol::Icmp,
                payload_len: icmp_req.buffer_len(),
                hop_limit: 64,
            };
            pkt.resize(ip_repr.buffer_len() + icmp_req.buffer_len(), 0);
            let mut ip_p = Ipv4Packet::new_unchecked(&mut pkt);
            ip_repr.emit(&mut ip_p, &caps);
            let mut ic_p = Icmpv4Packet::new_unchecked(ip_p.payload_mut());
            icmp_req.emit(&mut ic_p, &caps);
            peer_send(&peer, &pkt).await;
            let n = timeout(Duration::from_secs(2), peer_recv(&peer, &mut rx))
                .await
                .unwrap();
            let ip_r = Ipv4Packet::new_checked(&rx[..n]).unwrap();
            let ic_r = Icmpv4Packet::new_checked(ip_r.payload()).unwrap();
            assert_eq!(ic_r.msg_type(), Icmpv4Message::EchoReply);

            // E) TCP `ads.test` synchronous REJECT immediately replies TCP RST.
            let syn_reject = build_tcp_v4(
                SocketAddr::from((Ipv4Addr::new(198, 18, 0, 1), 51001)),
                SocketAddr::from((fake_ads_ip, 80)),
                TcpControl::Syn,
                1000,
                None,
                &[],
            );
            peer_send(&peer, &syn_reject).await;
            let n = timeout(Duration::from_secs(2), peer_recv(&peer, &mut rx))
                .await
                .unwrap();
            let ip_rst = Ipv4Packet::new_checked(&rx[..n]).unwrap();
            let tcp_rst = TcpPacket::new_checked(ip_rst.payload()).unwrap();
            assert!(tcp_rst.rst());

            // F) TCP PROXY (`localhost`) & TCP DIRECT (`app.direct.test`) full handshake + payload roundtrip.
            for (sport, dst_ip, port, req_body, expected) in [
                (
                    51010u16,
                    fake_proxy_ip,
                    proxy_echo_port,
                    &b"hi-p"[..],
                    &b"PROXY:hi-p"[..],
                ),
                (
                    51011u16,
                    fake_direct_ip,
                    direct_echo_port,
                    &b"hi-d"[..],
                    &b"DIRECT:hi-d"[..],
                ),
            ] {
                let c_addr = SocketAddr::from((Ipv4Addr::new(198, 18, 0, 1), sport));
                let s_addr = SocketAddr::from((dst_ip, port));
                peer_send(
                    &peer,
                    &build_tcp_v4(c_addr, s_addr, TcpControl::Syn, 100, None, &[]),
                )
                .await;
                let n = timeout(Duration::from_secs(2), peer_recv(&peer, &mut rx))
                    .await
                    .unwrap();
                let syn_ack =
                    TcpPacket::new_checked(Ipv4Packet::new_checked(&rx[..n]).unwrap().payload())
                        .unwrap();
                assert!(syn_ack.syn() && syn_ack.ack());
                let srv_seq = syn_ack.seq_number().0;

                peer_send(
                    &peer,
                    &build_tcp_v4(
                        c_addr,
                        s_addr,
                        TcpControl::None,
                        101,
                        Some(srv_seq + 1),
                        req_body,
                    ),
                )
                .await;

                let mut got = Vec::new();
                while got.len() < expected.len() {
                    let n = timeout(Duration::from_secs(2), peer_recv(&peer, &mut rx))
                        .await
                        .unwrap();
                    let tp = TcpPacket::new_checked(
                        Ipv4Packet::new_checked(&rx[..n]).unwrap().payload(),
                    )
                    .unwrap();
                    if !tp.payload().is_empty() {
                        got.extend_from_slice(tp.payload());
                    }
                }
                assert_eq!(got, expected);
            }

            // G) IPv6 UDP Fake-IP lookup check.
            let fake_v6: Ipv6Addr = pool.allocate_v6("localhost").unwrap();
            assert!(pool.contains(fake_v6));
            let _ = std::fs::remove_file(&snap);
        });
    }

    #[test]
    fn tx_backpressure_does_not_block_inbound_udp_and_resumes_tcp_cleanly() {
        awak::block_on(async {
            const STREAM_LEN: usize = 256 * 1024;
            let expected: Vec<u8> = (0..STREAM_LEN)
                .map(|i| (i.wrapping_mul(31).wrapping_add(7)) as u8)
                .collect();

            let tcp_srv = bind_tcp((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
            let tcp_srv_addr = tcp_srv.local_addr().unwrap();
            let srv_payload = expected.clone();
            let _tcp_task = awak::spawn(async move {
                let (mut s, _) = tcp_srv.accept().await.unwrap();
                let mut trig = [0u8; 2];
                s.read_exact(&mut trig).await.unwrap();
                s.write_all(&srv_payload).await.unwrap();
            });

            let udp_sink = bind_udp((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
            let udp_sink_addr = udp_sink.local_addr().unwrap();

            let dns_sock = bind_udp((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
            let dns_addr = dns_sock.local_addr().unwrap();
            let _dns_task = awak::spawn(async move {
                let mut buf = [0u8; 512];
                while let Ok((n, peer)) = dns_sock.recv_from(&mut buf).await {
                    let msg = Message::from_octets(&buf[..n]).unwrap();
                    let q = msg.first_question().unwrap();
                    let mut ans = MessageBuilder::new_vec()
                        .start_answer(&msg, Rcode::NOERROR)
                        .unwrap();
                    if q.qtype() == Rtype::A {
                        ans.push((q.qname(), 60, A::new(Ipv4Addr::LOCALHOST)))
                            .unwrap();
                    }
                    let _ = dns_sock.send_to(&ans.finish(), peer).await;
                }
            });

            let snap = std::env::temp_dir()
                .join(format!("rabbit_stack_bp_test_{}.db", std::process::id()));
            let _ = std::fs::remove_file(&snap);
            let tun_cfg = TunConfig {
                mtu: 1500,
                dns_upstream: dns_addr,
                rules: vec!["FINAL,DIRECT".into()],
                fake_ip_snapshot: snap.clone(),
                ..TunConfig::default()
            };
            // Tiny 4 KiB socket buffer forces `Device::poll_send` into `Poll::Pending`
            // after just a few 1500B TCP segments.
            let (dev, peer) = Device::pair_sized(1500, 4096).unwrap();
            let (stack, pool) = build_test_stack(dev, &tun_cfg, None, None);
            let fake_ip = pool.allocate_v4("target.test").unwrap();
            let fake_tcp_dst = SocketAddr::from((fake_ip, tcp_srv_addr.port()));
            let fake_udp_dst = SocketAddr::from((fake_ip, udp_sink_addr.port()));
            let _stack = awak::spawn(stack);

            let c_tcp = SocketAddr::from((Ipv4Addr::new(198, 18, 0, 1), 52000));
            let mut rx = [0u8; 2048];

            peer_send(
                &peer,
                &build_tcp_v4(c_tcp, fake_tcp_dst, TcpControl::Syn, 100, None, &[]),
            )
            .await;
            let n = timeout(Duration::from_secs(2), peer_recv(&peer, &mut rx))
                .await
                .unwrap();
            let syn_ack =
                TcpPacket::new_checked(Ipv4Packet::new_checked(&rx[..n]).unwrap().payload())
                    .unwrap();
            let mut next_seq = syn_ack.seq_number().0.wrapping_add(1);

            peer_send(
                &peer,
                &build_tcp_v4(
                    c_tcp,
                    fake_tcp_dst,
                    TcpControl::None,
                    101,
                    Some(next_seq),
                    b"go",
                ),
            )
            .await;

            awak::time::delay_for(Duration::from_millis(30)).await;

            // While TCP TX is blocked in `Poll::Pending`, an inbound UDP datagram must still
            // be received by `Stack::poll_recv` and forwarded without HOL blocking.
            let c_udp = SocketAddr::from((Ipv4Addr::new(198, 18, 0, 1), 52001));
            let mut udp_pkt = Vec::new();
            Datagram::encode(c_udp, fake_udp_dst, b"no-hol-block", &mut udp_pkt).unwrap();
            peer_send(&peer, &udp_pkt).await;

            let mut ubuf = [0u8; 64];
            let (un, _) = timeout(Duration::from_secs(2), udp_sink.recv_from(&mut ubuf))
                .await
                .expect("inbound UDP must not be blocked by TCP TX backpressure")
                .unwrap();
            assert_eq!(&ubuf[..un], b"no-hol-block");

            let mut got = Vec::with_capacity(STREAM_LEN);
            while got.len() < STREAM_LEN {
                let n = timeout(Duration::from_secs(5), peer_recv(&peer, &mut rx))
                    .await
                    .unwrap();
                let Ok(ip) = Ipv4Packet::new_checked(&rx[..n]) else {
                    continue;
                };
                if ip.next_header() != smoltcp::wire::IpProtocol::Tcp {
                    continue;
                }
                let tp = TcpPacket::new_checked(ip.payload()).unwrap();
                if tp.seq_number().0 == next_seq && !tp.payload().is_empty() {
                    got.extend_from_slice(tp.payload());
                    next_seq = next_seq.wrapping_add(tp.payload().len() as i32);
                }
                peer_send(
                    &peer,
                    &build_tcp_v4(
                        c_tcp,
                        fake_tcp_dst,
                        TcpControl::None,
                        103,
                        Some(next_seq),
                        &[],
                    ),
                )
                .await;
            }
            assert_eq!(got, expected);
            let _ = std::fs::remove_file(&snap);
        });
    }

    #[test]
    fn tcp_half_close_preserves_client_upload_after_server_fin() {
        awak::block_on(async {
            let dns_sock = bind_udp((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
            let dns_addr = dns_sock.local_addr().unwrap();
            let _dns_task = awak::spawn(async move {
                let mut buf = [0u8; 512];
                while let Ok((n, peer)) = dns_sock.recv_from(&mut buf).await {
                    let msg = Message::from_octets(&buf[..n]).unwrap();
                    let q = msg.first_question().unwrap();
                    let mut ans = MessageBuilder::new_vec()
                        .start_answer(&msg, Rcode::NOERROR)
                        .unwrap();
                    if q.qtype() == Rtype::A {
                        ans.push((q.qname(), 60, A::new(Ipv4Addr::LOCALHOST)))
                            .unwrap();
                    }
                    let _ = dns_sock.send_to(&ans.finish(), peer).await;
                }
            });

            let tcp_srv = Arc::new(bind_tcp((Ipv4Addr::LOCALHOST, 0).into()).unwrap());
            let tcp_srv_addr = tcp_srv.local_addr().unwrap();
            let tcp_srv_first = Arc::clone(&tcp_srv);
            let first_conn = awak::spawn(async move {
                let (mut s, _) = tcp_srv_first.accept().await.unwrap();
                s.write_all(b"server-bye").await.unwrap();
                s.close().await.unwrap();

                let mut uploaded = Vec::new();
                s.read_to_end(&mut uploaded).await.unwrap();
                uploaded
            });

            let snap = std::env::temp_dir()
                .join(format!("rabbit_stack_hc_test_{}.db", std::process::id()));
            let _ = std::fs::remove_file(&snap);
            let tun_cfg = TunConfig {
                mtu: 1500,
                dns_upstream: dns_addr,
                rules: vec!["FINAL,DIRECT".into()],
                fake_ip_snapshot: snap.clone(),
                ..TunConfig::default()
            };
            let (dev, peer) = Device::pair(1500).unwrap();
            let (stack, pool) = build_test_stack(dev, &tun_cfg, None, None);
            let fake_ip = pool.allocate_v4("halfclose.test").unwrap();
            let fake_dst = SocketAddr::from((fake_ip, tcp_srv_addr.port()));
            let _stack = awak::spawn(stack);

            let c_addr = SocketAddr::from((Ipv4Addr::new(198, 18, 0, 1), 53000));
            let mut rx = [0u8; 2048];

            peer_send(
                &peer,
                &build_tcp_v4(c_addr, fake_dst, TcpControl::Syn, 500, None, &[]),
            )
            .await;
            let n = timeout(Duration::from_secs(2), peer_recv(&peer, &mut rx))
                .await
                .unwrap();
            let syn_ack =
                TcpPacket::new_checked(Ipv4Packet::new_checked(&rx[..n]).unwrap().payload())
                    .unwrap();
            let mut srv_next = syn_ack.seq_number().0.wrapping_add(1);
            let mut cli_seq: i32 = 501;

            peer_send(
                &peer,
                &build_tcp_v4(
                    c_addr,
                    fake_dst,
                    TcpControl::None,
                    cli_seq,
                    Some(srv_next),
                    &[],
                ),
            )
            .await;

            let mut down = Vec::new();
            let mut saw_srv_fin = false;
            while !saw_srv_fin {
                let n = timeout(Duration::from_secs(2), peer_recv(&peer, &mut rx))
                    .await
                    .unwrap();
                let tp =
                    TcpPacket::new_checked(Ipv4Packet::new_checked(&rx[..n]).unwrap().payload())
                        .unwrap();
                if tp.seq_number().0 == srv_next {
                    down.extend_from_slice(tp.payload());
                    srv_next = srv_next.wrapping_add(tp.payload().len() as i32);
                    if tp.fin() {
                        srv_next = srv_next.wrapping_add(1);
                        saw_srv_fin = true;
                    }
                }
            }
            assert_eq!(down, b"server-bye");
            peer_send(
                &peer,
                &build_tcp_v4(
                    c_addr,
                    fake_dst,
                    TcpControl::None,
                    cli_seq,
                    Some(srv_next),
                    &[],
                ),
            )
            .await;

            for (chunk, ctrl) in [
                (&b"client-part-1-"[..], TcpControl::None),
                (&b"client-part-2"[..], TcpControl::Fin),
            ] {
                peer_send(
                    &peer,
                    &build_tcp_v4(c_addr, fake_dst, ctrl, cli_seq, Some(srv_next), chunk),
                )
                .await;
                cli_seq = cli_seq.wrapping_add(chunk.len() as i32);
                if ctrl == TcpControl::Fin {
                    cli_seq = cli_seq.wrapping_add(1);
                }
                let n = timeout(Duration::from_secs(2), peer_recv(&peer, &mut rx))
                    .await
                    .unwrap();
                let ack_pkt =
                    TcpPacket::new_checked(Ipv4Packet::new_checked(&rx[..n]).unwrap().payload())
                        .unwrap();
                assert_eq!(ack_pkt.ack_number().0, cli_seq);
            }

            let uploaded = timeout(Duration::from_secs(2), first_conn).await.unwrap();
            assert_eq!(uploaded, b"client-part-1-client-part-2");

            awak::time::delay_for(Duration::from_millis(10)).await;
            let second_conn = awak::spawn(async move { tcp_srv.accept().await.unwrap() });
            peer_send(
                &peer,
                &build_tcp_v4(c_addr, fake_dst, TcpControl::Syn, 900, None, &[]),
            )
            .await;
            let n = timeout(Duration::from_secs(2), peer_recv(&peer, &mut rx))
                .await
                .unwrap();
            let syn_ack2 =
                TcpPacket::new_checked(Ipv4Packet::new_checked(&rx[..n]).unwrap().payload())
                    .unwrap();
            assert!(syn_ack2.syn() && syn_ack2.ack());
            peer_send(
                &peer,
                &build_tcp_v4(
                    c_addr,
                    fake_dst,
                    TcpControl::None,
                    901,
                    Some(syn_ack2.seq_number().0.wrapping_add(1)),
                    &[],
                ),
            )
            .await;
            let _ = timeout(Duration::from_secs(2), second_conn).await.unwrap();
            let _ = std::fs::remove_file(&snap);
        });
    }

    #[test]
    fn udp_proxy_isolates_same_port_fake_ips_and_direct_is_full_cone() {
        awak::block_on(async {
            let dns_sock = bind_udp((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
            let dns_addr = dns_sock.local_addr().unwrap();
            let _dns_task = awak::spawn(async move {
                let mut buf = [0u8; 512];
                while let Ok((n, peer)) = dns_sock.recv_from(&mut buf).await {
                    let msg = Message::from_octets(&buf[..n]).unwrap();
                    let q = msg.first_question().unwrap();
                    let mut ans = MessageBuilder::new_vec()
                        .start_answer(&msg, Rcode::NOERROR)
                        .unwrap();
                    if q.qtype() == Rtype::A {
                        ans.push((q.qname(), 60, A::new(Ipv4Addr::LOCALHOST)))
                            .unwrap();
                    }
                    let _ = dns_sock.send_to(&ans.finish(), peer).await;
                }
            });

            let ss_key = Key::new(Method::Blake3Aes128Gcm, "cCOgj5XnbkAoGKhaT/qBqA==").unwrap();
            let ss_sock = bind_udp((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
            let ss_addr = ss_sock.local_addr().unwrap();

            let mut srv_codec = crate::udp::Codec::new(ss_key.clone()).unwrap();
            let _mock_ss = awak::spawn(async move {
                let mut buf = [0u8; 2048];
                let mut held = Vec::new();
                for _ in 0..3 {
                    let (n, peer) = ss_sock.recv_from(&mut buf).await.unwrap();
                    let (target, sid, plain) =
                        srv_codec.open(&mut buf[..n], Instant::now()).unwrap();
                    held.push((peer, target, sid, plain.to_vec()));
                }
                let mut out = Vec::new();
                for (peer, target, sid, plain) in held.into_iter().rev() {
                    let reply_src = match &target {
                        Address::Socket(sa) => Address::Socket(*sa),
                        Address::Domain(_, port) => {
                            Address::Socket((Ipv4Addr::LOCALHOST, *port).into())
                        }
                    };
                    let body = format!("{target}:{}", String::from_utf8_lossy(&plain));
                    srv_codec
                        .sealer(sid)
                        .unwrap()
                        .seal(&reply_src, body.as_bytes(), &mut out)
                        .unwrap();
                    ss_sock.send_to(&out, peer).await.unwrap();
                }
            });

            let direct_a = bind_udp((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
            let direct_b = bind_udp((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
            let direct_c = bind_udp((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
            let addr_a = direct_a.local_addr().unwrap();
            let addr_b = direct_b.local_addr().unwrap();
            let addr_c = direct_c.local_addr().unwrap();

            let snap = std::env::temp_dir()
                .join(format!("rabbit_stack_udp_test_{}.db", std::process::id()));
            let _ = std::fs::remove_file(&snap);
            let tun_cfg = TunConfig {
                mtu: 1500,
                dns_upstream: dns_addr,
                rules: vec![
                    "DOMAIN-SUFFIX,proxy.test,PROXY".into(),
                    "DOMAIN-SUFFIX,direct.test,DIRECT".into(),
                    "FINAL,PROXY".into(),
                ],
                fake_ip_snapshot: snap.clone(),
                ..TunConfig::default()
            };
            let (dev, peer) = Device::pair(1500).unwrap();
            let udp_dialer =
                crate::udp::client::Dialer::with_connector(ss_addr, ss_key, Connector::direct());
            let (stack, pool) = build_test_stack(dev, &tun_cfg, None, Some(udp_dialer));
            let fake_alpha = pool.allocate_v4("alpha.proxy.test").unwrap();
            let fake_beta = pool.allocate_v4("beta.proxy.test").unwrap();
            let fake_da = pool.allocate_v4("a.direct.test").unwrap();
            let fake_db = pool.allocate_v4("b.direct.test").unwrap();
            let real_proxy_ip = Ipv4Addr::new(203, 0, 113, 10);
            let _stack = awak::spawn(stack);

            let client_v4 = SocketAddr::from((Ipv4Addr::new(198, 18, 0, 1), 54000));
            let mut pkt = Vec::new();
            let mut rx = [0u8; 2048];

            // 1. Unmapped Fake-IP (`198.18.0.99:8443`) must return ICMP Port Unreachable.
            Datagram::encode(
                client_v4,
                SocketAddr::from((Ipv4Addr::new(198, 18, 0, 99), 8443)),
                b"stale",
                &mut pkt,
            )
            .unwrap();
            peer_send(&peer, &pkt).await;
            let n = timeout(Duration::from_secs(2), peer_recv(&peer, &mut rx))
                .await
                .unwrap();
            let icmp_ip = Ipv4Packet::new_checked(&rx[..n]).unwrap();
            assert_eq!(icmp_ip.next_header(), smoltcp::wire::IpProtocol::Icmp);

            // 2. Send 3 concurrent PROXY UDP flows from the exact same `client_v4` and `:8443`.
            let dst_alpha = SocketAddr::from((fake_alpha, 8443));
            let dst_beta = SocketAddr::from((fake_beta, 8443));
            let dst_real = SocketAddr::from((real_proxy_ip, 8443));
            for (dst, body) in [
                (dst_alpha, &b"one"[..]),
                (dst_beta, &b"two"[..]),
                (dst_real, &b"three"[..]),
            ] {
                Datagram::encode(client_v4, dst, body, &mut pkt).unwrap();
                peer_send(&peer, &pkt).await;
            }

            let mut seen = Vec::new();
            for _ in 0..3 {
                let n = timeout(Duration::from_secs(2), peer_recv(&peer, &mut rx))
                    .await
                    .unwrap();
                let (src, dst, payload) = decode_udp_v4(&rx[..n]);
                assert_eq!(dst, client_v4);
                seen.push((src, payload.to_vec()));
            }
            assert!(seen.contains(&(dst_alpha, b"alpha.proxy.test:8443:one".to_vec())));
            assert!(seen.contains(&(dst_beta, b"beta.proxy.test:8443:two".to_vec())));
            assert!(seen.contains(&(dst_real, b"203.0.113.10:8443:three".to_vec())));

            // 3. DIRECT Full-Cone: `direct_cli` talking to `fake_da -> addr_a` and `fake_db -> addr_b`
            // shares one host source port, and an unsolicited packet from `addr_c` reaches `direct_cli`.
            let direct_cli = SocketAddr::from((Ipv4Addr::new(198, 18, 0, 1), 54001));
            Datagram::encode(
                direct_cli,
                SocketAddr::from((fake_da, addr_a.port())),
                b"ping-a",
                &mut pkt,
            )
            .unwrap();
            peer_send(&peer, &pkt).await;
            Datagram::encode(
                direct_cli,
                SocketAddr::from((fake_db, addr_b.port())),
                b"ping-b",
                &mut pkt,
            )
            .unwrap();
            peer_send(&peer, &pkt).await;

            let mut abuf = [0u8; 64];
            let (na, nat_a) = timeout(Duration::from_secs(2), direct_a.recv_from(&mut abuf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&abuf[..na], b"ping-a");
            let (nb, nat_b) = timeout(Duration::from_secs(2), direct_b.recv_from(&mut abuf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&abuf[..nb], b"ping-b");
            assert_eq!(nat_a, nat_b);

            direct_c.send_to(b"unsolicited-c", nat_a).await.unwrap();
            let n = timeout(Duration::from_secs(2), peer_recv(&peer, &mut rx))
                .await
                .unwrap();
            let (in_src, in_dst, in_payload) = decode_udp_v4(&rx[..n]);
            assert_eq!(in_src, addr_c);
            assert_eq!(in_dst, direct_cli);
            assert_eq!(in_payload, b"unsolicited-c");

            let _ = std::fs::remove_file(&snap);
        });
    }

    #[test]
    fn shutdown_cancels_active_tcp_and_dns_immediately_and_same_ifindex_bumps_gen() {
        awak::block_on(async {
            // Silent upstream DNS socket that never answers so `spawn_dns` (`time.apple.com` ->
            // `always-real-ip`) genuinely blocks on the 2s upstream timeout until cancelled.
            let silent_dns = bind_udp((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
            let dns_addr = silent_dns.local_addr().unwrap();

            // Local mock proxy server accepting an active TCP session and holding it idle.
            let proxy_listener = bind_tcp((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
            let proxy_addr = proxy_listener.local_addr().unwrap();

            let snap =
                std::env::temp_dir().join(format!("rabbit_weak_tun_{}.db", std::process::id()));
            let _ = std::fs::remove_file(&snap);
            let cfg = TunClient {
                server_addr: proxy_addr,
                password: "pw".to_owned(),
                method: Method::Aes128Gcm,
                mode: Mode::TcpAndUdp,
                tun: TunConfig {
                    mtu: 1500,
                    dns_upstream: dns_addr,
                    fake_ip_snapshot: snap.clone(),
                    rules: vec!["FINAL,PROXY".to_owned()],
                    ..Default::default()
                },
            };
            let (a, peer) = std::os::unix::net::UnixDatagram::pair().unwrap();
            let peer_async = Async::new(OwnedFd::from(peer)).unwrap();

            let (handle, runner) = open(a.into(), false, &cfg).unwrap();
            let runner_task = awak::spawn(runner);

            // 1. Establish a real TCP session through TUN so `serve_flow` enters 5-min `IdleTimeout`.
            let cli_addr = SocketAddr::from((Ipv4Addr::new(198, 18, 0, 1), 41000));
            let dst_addr = SocketAddr::from((Ipv4Addr::new(203, 0, 113, 5), 443));
            peer_send(
                &peer_async,
                &build_tcp_v4(cli_addr, dst_addr, TcpControl::Syn, 1000, None, &[]),
            )
            .await;
            let mut rx = [0u8; 2048];
            let n = timeout(Duration::from_secs(2), peer_recv(&peer_async, &mut rx))
                .await
                .unwrap();
            let syn_ack_ip = Ipv4Packet::new_checked(&rx[..n]).unwrap();
            let syn_ack = TcpPacket::new_checked(syn_ack_ip.payload()).unwrap();
            assert!(syn_ack.syn() && syn_ack.ack());
            peer_send(
                &peer_async,
                &build_tcp_v4(
                    cli_addr,
                    dst_addr,
                    TcpControl::None,
                    1001,
                    Some(syn_ack.seq_number().0 + 1),
                    b"hello",
                ),
            )
            .await;

            let (mut accepted_proxy, _) = timeout(Duration::from_secs(2), proxy_listener.accept())
                .await
                .unwrap()
                .unwrap();
            let mut hdr_buf = [0u8; 64];
            let read_n = timeout(Duration::from_secs(2), accepted_proxy.read(&mut hdr_buf))
                .await
                .unwrap()
                .unwrap();
            assert!(read_n > 0);

            // 2. Inject an `always-real-ip` DNS query so `spawn_dns` blocks on `silent_dns`.
            let mut q = MessageBuilder::new_vec().question();
            q.push(("time.apple.com".parse::<Name<Vec<u8>>>().unwrap(), Rtype::A))
                .unwrap();
            let mut pkt = Vec::new();
            Datagram::encode(
                SocketAddr::from((Ipv4Addr::new(198, 18, 0, 1), 50000)),
                SocketAddr::from((Ipv4Addr::new(198, 18, 0, 2), 53)),
                &q.finish(),
                &mut pkt,
            )
            .unwrap();
            peer_send(&peer_async, &pkt).await;
            awak::time::delay_for(Duration::from_millis(20)).await;

            // 3. `update_network` must bump `Connector` generation even when `ifindex` stays `7`
            // (e.g. `en0` Wi-Fi SSID switch or `pdp_ip0` cellular IP refresh).
            assert_eq!(handle.connector.generation(), 0);
            handle.update_network(
                NonZeroU32::new(7),
                &[
                    "1.1.1.1".parse().unwrap(),
                    "2606:4700:4700::1111".parse().unwrap(),
                ],
                false,
            );
            assert_eq!(handle.connector.generation(), 1);
            handle.update_network(NonZeroU32::new(7), &["1.1.1.1".parse().unwrap()], true);
            assert_eq!(handle.connector.generation(), 2);

            // 4. Shutdown must cancel both `serve_flow` (closing `accepted_proxy` immediately,
            // NOT after 5-min `TCP_IDLE_TIMEOUT`) and `spawn_dns` (well before 2s DNS timeout).
            handle.shutdown();
            timeout(Duration::from_millis(400), runner_task)
                .await
                .unwrap()
                .unwrap();

            // Upstream proxy socket must see immediate EOF/reset because `serve_flow` was cancelled.
            let mut rest = Vec::new();
            let eof_res = timeout(
                Duration::from_millis(300),
                accepted_proxy.read_to_end(&mut rest),
            )
            .await
            .unwrap();
            assert!(matches!(eof_res, Ok(_) | Err(_)));

            let peer_std = std::os::unix::net::UnixDatagram::from(peer_async.into_inner().unwrap());
            peer_std.set_nonblocking(true).unwrap();
            let send_err = peer_std.send(b"after-stop").unwrap_err();
            assert!(
                matches!(
                    send_err.kind(),
                    io::ErrorKind::ConnectionRefused | io::ErrorKind::NotConnected
                ),
                "expected peer socket to see closed fd immediately, got {send_err:?}"
            );

            // 5. Non-datagram fds are rejected upfront (closing the owned fd), and 0-byte
            //    datagrams on a valid SOCK_DGRAM fd are discarded without terminating `runner`.
            let (s1, mut s2) = std::os::unix::net::UnixStream::pair().unwrap();
            let sub_cfg = TunClient {
                mode: Mode::TcpOnly,
                ..cfg
            };
            let err = match open(s1.into(), false, &sub_cfg) {
                Ok(_) => panic!("expected SOCK_STREAM fd to be rejected"),
                Err(e) => e,
            };
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
            s2.set_nonblocking(true).unwrap();
            let mut probe = [0u8; 1];
            assert_eq!(io::Read::read(&mut s2, &mut probe).unwrap(), 0);

            let (d1, d2) = std::os::unix::net::UnixDatagram::pair().unwrap();
            let (dgram_handle, dgram_runner) = open(d1.into(), false, &sub_cfg).unwrap();
            let mut dgram_runner = std::pin::pin!(dgram_runner);
            d2.send(&[]).unwrap();
            assert!(
                timeout(Duration::from_millis(30), &mut dgram_runner)
                    .await
                    .is_err(),
                "0-byte datagram must not terminate TUN runner"
            );
            dgram_handle.shutdown();
            timeout(Duration::from_millis(300), dgram_runner)
                .await
                .unwrap()
                .unwrap();

            drop(silent_dns);
            let _ = std::fs::remove_file(&snap);
        });
    }
}
