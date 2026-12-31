#[path = "../support/mod.rs"]
mod support;

use std::collections::VecDeque;
use std::ffi::{CStr, CString, c_int};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket as StdUdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use domain::base::iana::{Rcode, Rtype};
use domain::base::{Message, MessageBuilder, Name};
use domain::rdata::A;
use getopts::Options;
use rabbit::cipher::Method;
use rabbit::ffi::{
    RabbitTunOptions, rabbit_last_error, rabbit_tun_start, rabbit_tun_stop,
    rabbit_tun_update_network,
};
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{self as smol_tcp, SocketBuffer};
use smoltcp::time::{Duration as SmolDuration, Instant as SmolInstant};
use smoltcp::wire::{
    HardwareAddress, IpAddress, IpCidr, IpProtocol, Ipv4Cidr, Ipv4Packet, Ipv4Repr, UdpPacket,
    UdpRepr,
};
use socket2::{Domain, Socket, Type};
use support::bench::{
    Direction, MIB, Metrics, ProcessMetrics, Report, TcpUpstream, arguments, invalid, list,
    pattern_block, percentiles, process_metrics, string_list, value,
};
use support::rabbit::RabbitProc;
use support::{LOOPBACK, UdpEcho, method_name, parse_methods, password_for, temp_dir};

const SOCKET_BUF: usize = 4 * 1024 * 1024;
const RECV_BUF: usize = 65_536;
const PING: [u8; 64] = [0x5a; 64];
const TIMEOUT: Duration = Duration::from_secs(20);

const CLIENT_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
const TUN_DNS_ADDR: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 2), 53);
const PROXY_FAKE_IP: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 10);
const CLIENT_TCP_BUF: usize = 256 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
enum ProtoSuite {
    All,
    Dns,
    Tcp,
    Udp,
}

impl ProtoSuite {
    fn parse(s: &str) -> io::Result<Self> {
        match s {
            "all" => Ok(Self::All),
            "dns" => Ok(Self::Dns),
            "tcp" => Ok(Self::Tcp),
            "udp" => Ok(Self::Udp),
            _ => Err(invalid(format!("invalid --proto value: {s}"))),
        }
    }

    fn has_dns(self) -> bool {
        matches!(self, Self::All | Self::Dns)
    }

    fn has_tcp(self) -> bool {
        matches!(self, Self::All | Self::Tcp)
    }

    fn has_udp(self) -> bool {
        matches!(self, Self::All | Self::Udp)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RouteFilter {
    All,
    Direct,
    Proxy,
}

impl RouteFilter {
    fn parse(s: &str) -> io::Result<Self> {
        match s {
            "all" => Ok(Self::All),
            "direct" => Ok(Self::Direct),
            "proxy" => Ok(Self::Proxy),
            _ => Err(invalid(format!("invalid --route value: {s}"))),
        }
    }
}

#[derive(Clone)]
enum Variant {
    Direct,
    Proxy(Method),
}

impl Variant {
    fn label(&self) -> String {
        match self {
            Self::Direct => "DIRECT".to_owned(),
            Self::Proxy(m) => method_name(*m),
        }
    }
}

// ---------------------------------------------------------------------------
// Isolated `--tun-worker` child process hosting `rabbit_tun_start`
// ---------------------------------------------------------------------------

fn run_tun_worker(args: &[String]) -> io::Result<()> {
    if args.len() != 6 {
        return Err(invalid("expected 6 --tun-worker arguments"));
    }
    let tun_fd: c_int = args[0].parse().map_err(invalid)?;
    let ctrl_fd: RawFd = args[1].parse().map_err(invalid)?;
    let mtu: u16 = args[2].parse().map_err(invalid)?;
    let af_header = args[3] == "1";
    let workers: u16 = args[4].parse().map_err(invalid)?;
    let base_dir = PathBuf::from(&args[5]);

    let mut ctrl = unsafe { UnixStream::from_raw_fd(ctrl_fd) };
    let cfg_path = base_dir.join("tun.toml");
    let cfg_path_c = CString::new(cfg_path.to_str().ok_or_else(|| invalid("non-utf8 path"))?)
        .map_err(invalid)?;

    let opts = RabbitTunOptions {
        tun_fd,
        af_header,
        mtu,
        workers,
        config_path: cfg_path_c.as_ptr(),
    };
    let handle = unsafe { rabbit_tun_start(&opts) };
    if handle.is_null() {
        let err_ptr = rabbit_last_error();
        let detail = if err_ptr.is_null() {
            "unknown error".to_owned()
        } else {
            unsafe { CStr::from_ptr(err_ptr) }
                .to_string_lossy()
                .into_owned()
        };
        return Err(io::Error::other(format!(
            "rabbit_tun_start failed: {detail}"
        )));
    }

    unsafe {
        rabbit_tun_update_network(handle, ptr::null());
    }

    ctrl.write_all(b"R")?;
    let mut eof = [0u8; 1];
    let _ = ctrl.read(&mut eof);

    unsafe {
        rabbit_tun_stop(handle);
    }
    Ok(())
}

/// Host-side L3 packet pipe paired with `Device` inside `TunWorker`.
struct PacketPipe {
    fd: OwnedFd,
    af_header: bool,
}

impl PacketPipe {
    fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        let fd = self.fd.as_raw_fd();
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        let next = if nonblocking {
            flags | libc::O_NONBLOCK
        } else {
            flags & !libc::O_NONBLOCK
        };
        if unsafe { libc::fcntl(fd, libc::F_SETFL, next) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn send(&self, pkt: &[u8]) -> io::Result<()> {
        loop {
            let rc = if self.af_header {
                let af = (libc::AF_INET as u32).to_be_bytes();
                let mut iov = [
                    libc::iovec {
                        iov_base: af.as_ptr().cast_mut().cast(),
                        iov_len: 4,
                    },
                    libc::iovec {
                        iov_base: pkt.as_ptr().cast_mut().cast(),
                        iov_len: pkt.len(),
                    },
                ];
                unsafe { libc::writev(self.fd.as_raw_fd(), iov.as_mut_ptr(), 2) }
            } else {
                unsafe { libc::write(self.fd.as_raw_fd(), pkt.as_ptr().cast(), pkt.len()) }
            };
            if rc >= 0 {
                return Ok(());
            }
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(err);
            }
        }
    }

    fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let rc = if self.af_header {
                let mut af = [0u8; 4];
                let mut iov = [
                    libc::iovec {
                        iov_base: af.as_mut_ptr().cast(),
                        iov_len: 4,
                    },
                    libc::iovec {
                        iov_base: buf.as_mut_ptr().cast(),
                        iov_len: buf.len(),
                    },
                ];
                unsafe { libc::readv(self.fd.as_raw_fd(), iov.as_mut_ptr(), 2) }
            } else {
                unsafe { libc::read(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) }
            };
            if rc > 0 {
                let n = rc as usize;
                return Ok(if self.af_header {
                    n.saturating_sub(4)
                } else {
                    n
                });
            }
            if rc == 0 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(err);
            }
        }
    }

    fn poll_wait(&self, events: i16, wait: Duration) -> io::Result<i16> {
        let timeout_ms = wait.as_nanos().div_ceil(1_000_000).min(i32::MAX as u128) as i32;
        let mut pfd = libc::pollfd {
            fd: self.fd.as_raw_fd(),
            events,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            return if err.kind() == io::ErrorKind::Interrupted {
                Ok(0)
            } else {
                Err(err)
            };
        }
        Ok(pfd.revents)
    }
}

struct TunWorker {
    pipe: PacketPipe,
    ctrl: Option<UnixStream>,
    child: Child,
    dir: PathBuf,
    log: PathBuf,
}

impl TunWorker {
    fn start(
        variant: &Variant,
        server_addr: SocketAddr,
        dns_upstream: SocketAddr,
        mtu: u16,
        af_header: bool,
        workers: Option<usize>,
    ) -> io::Result<Self> {
        let dir = temp_dir("tun-bench")?;
        let (method, final_rule) = match variant {
            Variant::Direct => (Method::Aes128Gcm, "FINAL,DIRECT"),
            Variant::Proxy(m) => (*m, "FINAL,PROXY"),
        };
        let config = format!(
            "server_addr = \"{server_addr}\"\n\
             password = \"{}\"\n\
             method = \"{}\"\n\
             mode = \"tcp_and_udp\"\n\n\
             [tun]\n\
             mtu = {mtu}\n\
             dns_upstream = \"{dns_upstream}\"\n\
             fake_ip_snapshot = \"fakeip.db\"\n\
             rules = [\"{final_rule}\"]\n",
            password_for(method),
            method_name(method),
        );
        fs::write(dir.join("tun.toml"), config)?;
        fs::write(
            dir.join("fakeip.db"),
            format!("{PROXY_FAKE_IP}\tlocalhost\n"),
        )?;

        let (tun_child, tun_peer) = Socket::pair(Domain::UNIX, Type::DGRAM, None)?;
        for s in [&tun_child, &tun_peer] {
            let _ = s.set_recv_buffer_size(SOCKET_BUF);
            let _ = s.set_send_buffer_size(SOCKET_BUF);
        }
        let (ctrl_child, mut ctrl_parent) = UnixStream::pair()?;
        ctrl_parent.set_read_timeout(Some(Duration::from_secs(5)))?;

        let tun_raw = tun_child.as_raw_fd();
        let ctrl_raw = ctrl_child.as_raw_fd();
        let log = dir.join("tun.log");
        let output = File::create(&log)?;

        let workers_u16 = workers
            .map(|w| u16::try_from(w).map_err(invalid))
            .transpose()?
            .unwrap_or(0);

        let exe = std::env::current_exe()?;
        let mut cmd = Command::new(exe);
        cmd.args([
            "--tun-worker",
            &tun_raw.to_string(),
            &ctrl_raw.to_string(),
            &mtu.to_string(),
            if af_header { "1" } else { "0" },
            &workers_u16.to_string(),
            dir.to_str().ok_or_else(|| invalid("non-utf8 temp dir"))?,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::from(output.try_clone()?))
        .stderr(Stdio::from(output));

        // SAFETY: Clears `FD_CLOEXEC` only inside the forked child right before `exec`.
        unsafe {
            cmd.pre_exec(move || {
                for fd in [tun_raw, ctrl_raw] {
                    let flags = libc::fcntl(fd, libc::F_GETFD);
                    if flags < 0 || libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }

        let mut child = cmd.spawn()?;
        drop((tun_child, ctrl_child));

        let mut ready = [0u8; 1];
        match ctrl_parent.read_exact(&mut ready) {
            Ok(()) if ready == *b"R" => Ok(Self {
                pipe: PacketPipe {
                    fd: OwnedFd::from(tun_peer),
                    af_header,
                },
                ctrl: Some(ctrl_parent),
                child,
                dir,
                log,
            }),
            res => {
                let _ = child.kill();
                let _ = child.wait();
                let log_body = fs::read_to_string(&log).unwrap_or_default();
                let _ = fs::remove_dir_all(&dir);
                Err(io::Error::other(format!(
                    "TUN worker failed to become ready ({res:?}):\n{log_body}"
                )))
            }
        }
    }

    fn pid(&self) -> u32 {
        self.child.id()
    }
}

impl Drop for TunWorker {
    fn drop(&mut self) {
        drop(self.ctrl.take());
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            match self.child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) if Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(5));
                }
                _ => {
                    let _ = self.child.kill();
                    let _ = self.child.wait();
                    break;
                }
            }
        }
        let _ = fs::remove_dir_all(&self.dir);
        let _ = &self.log;
    }
}

// ---------------------------------------------------------------------------
// Local authoritative DNS stub (`*.bench.test` / `localhost` -> `127.0.0.1`)
// ---------------------------------------------------------------------------

struct DnsStub {
    addr: SocketAddr,
    handle: Option<JoinHandle<()>>,
}

impl DnsStub {
    fn start() -> io::Result<Self> {
        let sock = StdUdpSocket::bind(LOOPBACK)?;
        let addr = sock.local_addr()?;
        let handle = thread::spawn(move || {
            let mut buf = [0u8; 1500];
            while let Ok((n, peer)) = sock.recv_from(&mut buf) {
                if &buf[..n] == b"__stop__" {
                    break;
                }
                let Ok(msg) = Message::from_octets(&buf[..n]) else {
                    continue;
                };
                let Some(q) = msg.first_question() else {
                    continue;
                };
                let Ok(mut ans) = MessageBuilder::new_vec().start_answer(&msg, Rcode::NOERROR)
                else {
                    continue;
                };
                if q.qtype() == Rtype::A {
                    let _ = ans.push((q.qname(), 300, A::new(Ipv4Addr::LOCALHOST)));
                }
                let _ = sock.send_to(&ans.finish(), peer);
            }
        });
        Ok(Self {
            addr,
            handle: Some(handle),
        })
    }
}

impl Drop for DnsStub {
    fn drop(&mut self) {
        if let Ok(sock) = StdUdpSocket::bind(LOOPBACK) {
            let _ = sock.send_to(b"__stop__", self.addr);
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

// ---------------------------------------------------------------------------
// L3 IPv4+UDP framing & `:53` Fake-IP DNS client helpers
// ---------------------------------------------------------------------------

fn encode_udp_v4(src: SocketAddrV4, dst: SocketAddrV4, payload: &[u8], out: &mut Vec<u8>) {
    let caps = ChecksumCapabilities::default();
    let udp_repr = UdpRepr {
        src_port: src.port(),
        dst_port: dst.port(),
    };
    let ip_repr = Ipv4Repr {
        src_addr: *src.ip(),
        dst_addr: *dst.ip(),
        next_header: IpProtocol::Udp,
        payload_len: udp_repr.header_len() + payload.len(),
        hop_limit: 64,
    };
    out.resize(ip_repr.buffer_len() + ip_repr.payload_len, 0);
    let mut ip = Ipv4Packet::new_unchecked(out.as_mut_slice());
    ip_repr.emit(&mut ip, &caps);
    let mut udp = UdpPacket::new_unchecked(ip.payload_mut());
    udp_repr.emit(
        &mut udp,
        &IpAddress::Ipv4(*src.ip()),
        &IpAddress::Ipv4(*dst.ip()),
        payload.len(),
        |buf| buf.copy_from_slice(payload),
        &caps,
    );
}

fn decode_udp_v4(pkt: &[u8]) -> Option<(SocketAddrV4, SocketAddrV4, &[u8])> {
    if pkt.first()? >> 4 != 4 {
        return None;
    }
    let ip = Ipv4Packet::new_checked(pkt).ok()?;
    if ip.next_header() != IpProtocol::Udp || ip.more_frags() || ip.frag_offset() != 0 {
        return None;
    }
    let src_ip = ip.src_addr();
    let dst_ip = ip.dst_addr();
    let udp = UdpPacket::new_checked(ip.payload()).ok()?;
    let payload_len = usize::from(udp.len()).checked_sub(8)?;
    let payload = udp.payload().get(..payload_len)?;
    Some((
        SocketAddrV4::new(src_ip, udp.src_port()),
        SocketAddrV4::new(dst_ip, udp.dst_port()),
        payload,
    ))
}

fn build_dns_a_query(id: u16, domain: &str) -> io::Result<Vec<u8>> {
    let mut msg = MessageBuilder::new_vec();
    msg.header_mut().set_id(id);
    msg.header_mut().set_rd(true);
    let mut q = msg.question();
    let name: Name<Vec<u8>> = domain.parse().map_err(invalid)?;
    q.push((name, Rtype::A)).map_err(invalid)?;
    Ok(q.finish())
}

fn parse_dns_a_reply(payload: &[u8]) -> Option<(u16, Ipv4Addr)> {
    let msg = Message::from_octets(payload).ok()?;
    if !msg.header().qr() || msg.header().rcode() != Rcode::NOERROR {
        return None;
    }
    let id = msg.header().id();
    for rr in msg.answer().ok()? {
        if let Ok(Some(rec)) = rr.ok()?.into_record::<A>() {
            return Some((id, rec.data().addr()));
        }
    }
    None
}

fn resolve_fake_ip(pipe: &PacketPipe, domain: &str) -> io::Result<Ipv4Addr> {
    pipe.set_nonblocking(true)?;
    let wire_q = build_dns_a_query(0x4242, domain)?;
    let mut pkt = Vec::new();
    encode_udp_v4(
        SocketAddrV4::new(CLIENT_IP, 53000),
        TUN_DNS_ADDR,
        &wire_q,
        &mut pkt,
    );

    let mut rx = [0u8; 2048];
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        pipe.send(&pkt)?;
        let step_end = (Instant::now() + Duration::from_millis(200)).min(deadline);
        while Instant::now() < step_end {
            let rev = pipe.poll_wait(
                libc::POLLIN,
                step_end.saturating_duration_since(Instant::now()),
            )?;
            if rev & libc::POLLIN == 0 {
                break;
            }
            while let Ok(n) = pipe.recv(&mut rx) {
                if let Some((src, _, dns_bytes)) = decode_udp_v4(&rx[..n])
                    && src == TUN_DNS_ADDR
                    && let Some((0x4242, ip)) = parse_dns_a_reply(dns_bytes)
                {
                    return Ok(ip);
                }
            }
        }
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        format!("timed out resolving Fake-IP for {domain}"),
    ))
}

fn bench_dns_rtt(pipe: &PacketPipe, queries: usize, pid: u32) -> io::Result<Metrics> {
    pipe.set_nonblocking(true)?;
    let cidr = Ipv4Cidr::new(Ipv4Addr::new(198, 18, 0, 0), 15);
    let client = SocketAddrV4::new(CLIENT_IP, 53001);
    let mut pkt = Vec::with_capacity(128);
    let mut rx = [0u8; 2048];
    let mut samples = Vec::with_capacity(queries);

    let before = process_metrics(pid);
    let overall_start = Instant::now();
    for i in 0..queries {
        let id = ((i & 0xffff) as u16) ^ 0x1000;
        let q = build_dns_a_query(id, &format!("rtt-{i}.bench.test"))?;
        encode_udp_v4(client, TUN_DNS_ADDR, &q, &mut pkt);

        let start = Instant::now();
        pipe.send(&pkt)?;
        loop {
            match pipe.recv(&mut rx) {
                Ok(n) => {
                    if let Some((src, dst, body)) = decode_udp_v4(&rx[..n])
                        && src == TUN_DNS_ADDR
                        && dst == client
                        && let Some((rid, ip)) = parse_dns_a_reply(body)
                        && rid == id
                    {
                        if !cidr.contains_addr(&ip) {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("synthesized IP {ip} outside Fake-IP CIDR"),
                            ));
                        }
                        samples.push(start.elapsed());
                        break;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if start.elapsed() >= Duration::from_secs(3) {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "DNS RTT query timed out",
                        ));
                    }
                    pipe.poll_wait(libc::POLLIN, Duration::from_millis(50))?;
                }
                Err(e) => return Err(e),
            }
        }
    }
    let elapsed = overall_start.elapsed().as_secs_f64();
    let after = process_metrics(pid);

    let mut m = percentiles(&mut samples)?;
    m.insert("qps", queries as f64 / elapsed);
    if let (Some(b), Some(a)) = (before, after) {
        m.extend([
            ("cpu_ms", a.cpu_ms - b.cpu_ms),
            ("rss_mib", a.rss_mib),
            ("fds", a.fds as f64),
        ]);
    }
    Ok(m)
}

fn bench_dns_burst(
    pipe: &PacketPipe,
    queries: usize,
    window: usize,
    run_salt: usize,
    pid: u32,
) -> io::Result<Metrics> {
    pipe.set_nonblocking(true)?;
    let cidr = Ipv4Cidr::new(Ipv4Addr::new(198, 18, 0, 0), 15);
    let mut pkt = Vec::with_capacity(128);
    let mut rx = [0u8; 2048];
    let mut sent_at: Vec<Option<Instant>> = vec![None; queries];
    let mut rtts = Vec::with_capacity(queries);
    let mut next_send = 0usize;
    let mut inflight = 0usize;

    let before = process_metrics(pid);
    let overall_start = Instant::now();
    let deadline = overall_start + Duration::from_secs(10);

    while rtts.len() < queries {
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("DNS burst timed out ({}/{} replies)", rtts.len(), queries),
            ));
        }

        while next_send < queries && inflight < window {
            let idx = next_send;
            let sport = 54000 + (idx % 2048) as u16;
            let qid = (idx & 0xffff) as u16;
            let q = build_dns_a_query(qid, &format!("b-{run_salt}-{idx}.bench.test"))?;
            encode_udp_v4(
                SocketAddrV4::new(CLIENT_IP, sport),
                TUN_DNS_ADDR,
                &q,
                &mut pkt,
            );
            let t = Instant::now();
            match pipe.send(&pkt) {
                Ok(()) => {
                    sent_at[idx] = Some(t);
                    next_send += 1;
                    inflight += 1;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(e),
            }
        }

        let drained_any = loop {
            match pipe.recv(&mut rx) {
                Ok(n) => {
                    if let Some((src, dst, body)) = decode_udp_v4(&rx[..n])
                        && src == TUN_DNS_ADDR
                        && let Some((rid, ip)) = parse_dns_a_reply(body)
                    {
                        if !cidr.contains_addr(&ip) {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("synthesized IP {ip} outside Fake-IP CIDR"),
                            ));
                        }
                        // Recover exact query index across >65535 queries via `(qid, sport)`.
                        let mut candidate = usize::from(rid);
                        while candidate < next_send {
                            if 54000 + (candidate % 2048) as u16 == dst.port()
                                && let Some(t0) = sent_at[candidate].take()
                            {
                                rtts.push(t0.elapsed());
                                inflight = inflight.saturating_sub(1);
                                break;
                            }
                            candidate += 65_536;
                        }
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break false,
                Err(e) => return Err(e),
            }
            if rtts.len() == queries {
                break true;
            }
        };

        if !drained_any && (next_send == queries || inflight >= window) {
            pipe.poll_wait(libc::POLLIN, Duration::from_millis(10))?;
        }
    }

    let elapsed = overall_start.elapsed().as_secs_f64();
    let after = process_metrics(pid);
    let mut m = percentiles(&mut rtts)?;
    m.insert("qps", queries as f64 / elapsed);
    if let (Some(b), Some(a)) = (before, after) {
        m.extend([
            ("cpu_ms", a.cpu_ms - b.cpu_ms),
            ("rss_mib", a.rss_mib),
            ("fds", a.fds as f64),
        ]);
    }
    Ok(m)
}

// ---------------------------------------------------------------------------
// Single-threaded client `smoltcp` stack driving TUN TCP streams
// ---------------------------------------------------------------------------

struct ClientDevice {
    mtu: usize,
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
    rx_pool: Vec<Vec<u8>>,
    tx_pool: Vec<Vec<u8>>,
}

impl ClientDevice {
    fn new(mtu: usize) -> Self {
        Self {
            mtu,
            rx_queue: VecDeque::with_capacity(256),
            tx_queue: VecDeque::with_capacity(256),
            rx_pool: Vec::with_capacity(256),
            tx_pool: Vec::with_capacity(256),
        }
    }

    fn alloc_rx(&mut self, cap: usize) -> Vec<u8> {
        self.rx_pool
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(self.mtu.max(cap)))
    }

    fn recycle_tx(&mut self, mut buf: Vec<u8>) {
        if self.tx_pool.len() < 512 && buf.capacity() <= self.mtu.max(2048) {
            buf.clear();
            self.tx_pool.push(buf);
        }
    }
}

struct ClientRxToken<'a> {
    pkt: Vec<u8>,
    pool: &'a mut Vec<Vec<u8>>,
    max_cap: usize,
}

impl Drop for ClientRxToken<'_> {
    fn drop(&mut self) {
        if self.pool.len() < 512 && self.pkt.capacity() <= self.max_cap {
            let mut buf = std::mem::take(&mut self.pkt);
            buf.clear();
            self.pool.push(buf);
        }
    }
}

impl RxToken for ClientRxToken<'_> {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.pkt)
    }
}

struct ClientTxToken<'a> {
    tx_queue: &'a mut VecDeque<Vec<u8>>,
    pool: &'a mut Vec<Vec<u8>>,
    mtu: usize,
}

impl TxToken for ClientTxToken<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut pkt = self
            .pool
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(self.mtu.max(len)));
        pkt.resize(len, 0);
        let res = f(&mut pkt);
        self.tx_queue.push_back(pkt);
        res
    }
}

impl Device for ClientDevice {
    type RxToken<'a> = ClientRxToken<'a>;
    type TxToken<'a> = ClientTxToken<'a>;

    fn receive(&mut self, _: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        if self.tx_queue.len() >= 1024 {
            return None;
        }
        let max_cap = self.mtu.max(2048);
        let pkt = self.rx_queue.pop_front()?;
        Some((
            ClientRxToken {
                pkt,
                pool: &mut self.rx_pool,
                max_cap,
            },
            ClientTxToken {
                tx_queue: &mut self.tx_queue,
                pool: &mut self.tx_pool,
                mtu: self.mtu,
            },
        ))
    }

    fn transmit(&mut self, _: SmolInstant) -> Option<Self::TxToken<'_>> {
        if self.tx_queue.len() >= 512 {
            return None;
        }
        Some(ClientTxToken {
            tx_queue: &mut self.tx_queue,
            pool: &mut self.tx_pool,
            mtu: self.mtu,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

struct TcpClientStack {
    epoch: Instant,
    dev: ClientDevice,
    iface: Interface,
    sockets: SocketSet<'static>,
    next_port: u16,
    rx_scratch: Vec<u8>,
}

impl TcpClientStack {
    fn new(mtu: u16) -> Self {
        let mut dev = ClientDevice::new(usize::from(mtu));
        let mut cfg = IfaceConfig::new(HardwareAddress::Ip);
        cfg.random_seed = rand::random();
        let mut iface = Interface::new(cfg, &mut dev, SmolInstant::from_micros(0));
        iface.set_any_ip(true);
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::Ipv4(Ipv4Cidr::new(CLIENT_IP, 30)));
        });
        let _ = iface.routes_mut().add_default_ipv4_route(CLIENT_IP);

        Self {
            epoch: Instant::now(),
            dev,
            iface,
            sockets: SocketSet::new(Vec::new()),
            next_port: 20_000,
            rx_scratch: vec![0u8; RECV_BUF],
        }
    }

    fn now(&self) -> SmolInstant {
        let micros = self.epoch.elapsed().as_micros().min(i64::MAX as u128) as i64;
        SmolInstant::from_micros(micros)
    }

    fn alloc_port(&mut self) -> u16 {
        let p = self.next_port;
        self.next_port = if self.next_port >= 60_000 {
            20_000
        } else {
            self.next_port + 1
        };
        p
    }

    fn connect(&mut self, dst: SocketAddrV4, buf_size: usize) -> io::Result<SocketHandle> {
        let mut sock = smol_tcp::Socket::new(
            SocketBuffer::new(vec![0u8; buf_size]),
            SocketBuffer::new(vec![0u8; buf_size]),
        );
        sock.set_nagle_enabled(false);
        sock.set_ack_delay(None);
        sock.set_timeout(Some(SmolDuration::from_secs(30)));
        let local_port = self.alloc_port();
        let handle = self.sockets.add(sock);
        self.sockets
            .get_mut::<smol_tcp::Socket>(handle)
            .connect(self.iface.context(), dst, (CLIENT_IP, local_port))
            .map_err(|e| io::Error::other(format!("smoltcp connect failed: {e}")))?;
        Ok(handle)
    }

    fn flush_tx(&mut self, pipe: &PacketPipe) -> io::Result<usize> {
        let mut sent = 0usize;
        while let Some(pkt) = self.dev.tx_queue.pop_front() {
            match pipe.send(&pkt) {
                Ok(()) => {
                    self.dev.recycle_tx(pkt);
                    sent += 1;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    self.dev.tx_queue.push_front(pkt);
                    break;
                }
                Err(e) => return Err(e),
            }
        }
        Ok(sent)
    }

    fn drain_rx(&mut self, pipe: &PacketPipe) -> io::Result<usize> {
        let mut count = 0usize;
        while count < 128 && self.dev.rx_queue.len() < 512 {
            match pipe.recv(&mut self.rx_scratch) {
                Ok(0) => continue,
                Ok(n) => {
                    let mut pkt = self.dev.alloc_rx(n);
                    pkt.clear();
                    pkt.extend_from_slice(&self.rx_scratch[..n]);
                    self.dev.rx_queue.push_back(pkt);
                    count += 1;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(e),
            }
        }
        Ok(count)
    }

    fn step(&mut self, pipe: &PacketPipe, max_wait: Duration) -> io::Result<()> {
        self.iface
            .poll(self.now(), &mut self.dev, &mut self.sockets);
        self.flush_tx(pipe)?;
        let rx_n = self.drain_rx(pipe)?;

        if rx_n == 0 && self.dev.rx_queue.is_empty() && !max_wait.is_zero() {
            let wait = match self.iface.poll_delay(self.now(), &self.sockets) {
                Some(d) => Duration::from_micros(d.total_micros()).min(max_wait),
                None => max_wait,
            };
            if !wait.is_zero() {
                let mut events = libc::POLLIN;
                if !self.dev.tx_queue.is_empty() {
                    events |= libc::POLLOUT;
                }
                pipe.poll_wait(events, wait)?;
                self.flush_tx(pipe)?;
                self.drain_rx(pipe)?;
            }
        }

        if !self.dev.rx_queue.is_empty() {
            self.iface
                .poll(self.now(), &mut self.dev, &mut self.sockets);
            self.flush_tx(pipe)?;
        }
        Ok(())
    }

    fn close_and_reap(&mut self, pipe: &PacketPipe, handles: &[SocketHandle]) -> io::Result<()> {
        for &h in handles {
            self.sockets.get_mut::<smol_tcp::Socket>(h).close();
        }
        let deadline = Instant::now() + Duration::from_millis(200);
        while Instant::now() < deadline {
            self.step(pipe, Duration::from_millis(5))?;
            let all_done = handles.iter().all(|&h| {
                matches!(
                    self.sockets.get::<smol_tcp::Socket>(h).state(),
                    smol_tcp::State::Closed | smol_tcp::State::TimeWait
                )
            });
            if all_done && self.dev.tx_queue.is_empty() {
                break;
            }
        }
        for &h in handles {
            self.sockets.remove(h);
        }
        Ok(())
    }
}

struct BulkStream {
    handle: SocketHandle,
    tx_remaining: usize,
    tx_offset: usize,
    rx_verify_remaining: usize,
    rx_offset: usize,
    got_ack_k: bool,
}

fn send_all_bytes(
    stack: &mut TcpClientStack,
    pipe: &PacketPipe,
    handles: &[SocketHandle],
    payload: &[u8],
    deadline: Instant,
) -> io::Result<()> {
    let mut offsets = vec![0usize; handles.len()];
    while offsets.iter().any(|&off| off < payload.len()) {
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "TCP send timed out",
            ));
        }
        let mut progressed = false;
        for (i, &h) in handles.iter().enumerate() {
            if offsets[i] >= payload.len() {
                continue;
            }
            let sock = stack.sockets.get_mut::<smol_tcp::Socket>(h);
            if sock.can_send() {
                let n = sock
                    .send_slice(&payload[offsets[i]..])
                    .map_err(|e| io::Error::other(format!("smoltcp send failed: {e}")))?;
                if n > 0 {
                    offsets[i] += n;
                    progressed = true;
                }
            } else if !sock.may_send()
                && !matches!(
                    sock.state(),
                    smol_tcp::State::SynSent | smol_tcp::State::SynReceived
                )
            {
                return Err(io::Error::from(io::ErrorKind::BrokenPipe));
            }
        }
        let wait = if progressed {
            Duration::ZERO
        } else {
            Duration::from_millis(5)
        };
        stack.step(pipe, wait)?;
    }
    stack.step(pipe, Duration::ZERO)
}

fn recv_exact_all(
    stack: &mut TcpClientStack,
    pipe: &PacketPipe,
    handles: &[SocketHandle],
    expected: &[u8],
    deadline: Instant,
) -> io::Result<()> {
    let mut filled = vec![0usize; handles.len()];
    while filled.iter().any(|&n| n < expected.len()) {
        if Instant::now() >= deadline {
            let states: Vec<_> = handles
                .iter()
                .map(|&h| stack.sockets.get::<smol_tcp::Socket>(h).state())
                .collect();
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "TCP recv timed out (want={}B, filled={filled:?}, states={states:?})",
                    expected.len()
                ),
            ));
        }
        let mut progressed = false;
        for (i, &h) in handles.iter().enumerate() {
            if filled[i] >= expected.len() {
                continue;
            }
            let sock = stack.sockets.get_mut::<smol_tcp::Socket>(h);
            if sock.can_recv() {
                let want = expected.len() - filled[i];
                let mut mismatch = false;
                let got = sock
                    .recv(|buf| {
                        let take = buf.len().min(want);
                        if buf[..take] != expected[filled[i]..filled[i] + take] {
                            mismatch = true;
                        }
                        (take, take)
                    })
                    .map_err(|e| io::Error::other(format!("smoltcp recv failed: {e}")))?;
                if mismatch {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unexpected TCP control byte",
                    ));
                }
                if got > 0 {
                    filled[i] += got;
                    progressed = true;
                }
            } else if !sock.may_recv()
                && !matches!(
                    sock.state(),
                    smol_tcp::State::SynSent | smol_tcp::State::SynReceived
                )
            {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
        }
        let wait = if progressed {
            Duration::ZERO
        } else {
            Duration::from_millis(5)
        };
        stack.step(pipe, wait)?;
    }
    Ok(())
}

fn tcp_transfer(
    stack: &mut TcpClientStack,
    pipe: &PacketPipe,
    dst: SocketAddrV4,
    count: usize,
    total: usize,
    direction: Direction,
) -> io::Result<f64> {
    pipe.set_nonblocking(true)?;
    let size = (total / count).max(1);
    let mut header = [direction.tag(); 9];
    header[1..].copy_from_slice(&(size as u64).to_be_bytes());

    let setup_deadline = Instant::now() + TIMEOUT;
    let mut handles = Vec::with_capacity(count);
    for _ in 0..count {
        handles.push(stack.connect(dst, CLIENT_TCP_BUF)?);
    }
    send_all_bytes(stack, pipe, &handles, &header, setup_deadline)?;
    recv_exact_all(stack, pipe, &handles, b"R", setup_deadline)?;

    let block = pattern_block();
    let mut streams: Vec<BulkStream> = handles
        .iter()
        .map(|&handle| BulkStream {
            handle,
            tx_remaining: match direction {
                Direction::Upload | Direction::Duplex => size,
                Direction::Download => 0,
            },
            tx_offset: 0,
            rx_verify_remaining: match direction {
                Direction::Download | Direction::Duplex => size,
                Direction::Upload => 0,
            },
            rx_offset: 0,
            got_ack_k: false,
        })
        .collect();

    let deadline = Instant::now() + TIMEOUT * 2;
    let start = Instant::now();
    if matches!(direction, Direction::Download | Direction::Duplex) {
        send_all_bytes(stack, pipe, &handles, b"G", deadline)?;
    }

    while streams
        .iter()
        .any(|s| s.tx_remaining > 0 || s.rx_verify_remaining > 0 || !s.got_ack_k)
    {
        if Instant::now() >= deadline {
            let _ = stack.close_and_reap(pipe, &handles);
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("TUN TCP {} transfer timed out", direction.label()),
            ));
        }

        let mut progressed = false;
        for s in &mut streams {
            let sock = stack.sockets.get_mut::<smol_tcp::Socket>(s.handle);

            while s.tx_remaining > 0 && sock.can_send() {
                let rem_in_block = block.len() - s.tx_offset;
                let slice = &block[s.tx_offset..s.tx_offset + s.tx_remaining.min(rem_in_block)];
                let n = sock
                    .send_slice(slice)
                    .map_err(|e| io::Error::other(format!("smoltcp bulk send failed: {e}")))?;
                if n == 0 {
                    break;
                }
                s.tx_remaining -= n;
                s.tx_offset = (s.tx_offset + n) % block.len();
                progressed = true;
            }

            while (s.rx_verify_remaining > 0 || !s.got_ack_k) && sock.can_recv() {
                let mut verify_err = None::<&'static str>;
                let rx_rem = s.rx_verify_remaining;
                let mut rx_off = s.rx_offset;
                let mut got_k = s.got_ack_k;

                let consumed = sock
                    .recv(|raw| {
                        let mut buf: &[u8] = raw;
                        let orig_len = buf.len();
                        let mut used = 0usize;
                        let mut body_rem = rx_rem;
                        while body_rem > 0 && !buf.is_empty() {
                            let step = buf.len().min(body_rem).min(block.len() - rx_off);
                            if buf[..step] != block[rx_off..rx_off + step] {
                                verify_err = Some("TCP bulk payload verification failed");
                                return (orig_len, orig_len);
                            }
                            buf = &buf[step..];
                            used += step;
                            body_rem -= step;
                            rx_off = (rx_off + step) % block.len();
                        }
                        if body_rem == 0 && !got_k && !buf.is_empty() {
                            if buf[0] != b'K' {
                                verify_err = Some("unexpected final TCP completion byte");
                                return (orig_len, orig_len);
                            }
                            used += 1;
                            got_k = true;
                        }
                        (used, used)
                    })
                    .map_err(|e| io::Error::other(format!("smoltcp bulk recv failed: {e}")))?;

                if let Some(msg) = verify_err {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, msg));
                }
                if consumed == 0 {
                    break;
                }
                let body_delta = consumed - usize::from(!s.got_ack_k && got_k);
                s.rx_verify_remaining -= body_delta;
                s.rx_offset = rx_off;
                s.got_ack_k = got_k;
                progressed = true;
            }

            if (s.rx_verify_remaining > 0 || !s.got_ack_k) && !sock.may_recv() {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "TUN TCP stream closed before transfer completed",
                ));
            }
        }

        let wait = if progressed {
            Duration::ZERO
        } else {
            Duration::from_millis(2)
        };
        stack.step(pipe, wait)?;
    }

    let elapsed = start.elapsed().as_secs_f64();
    stack.close_and_reap(pipe, &handles)?;

    let transferred = match direction {
        Direction::Duplex => size * count * 2,
        Direction::Upload | Direction::Download => size * count,
    };
    Ok(transferred as f64 / MIB as f64 / elapsed)
}

fn tcp_latency(
    stack: &mut TcpClientStack,
    pipe: &PacketPipe,
    dst: SocketAddrV4,
    requests: usize,
    connect_each: bool,
) -> io::Result<Metrics> {
    pipe.set_nonblocking(true)?;
    let mut setup = [b'E'; 65];
    setup[1..].copy_from_slice(&PING);
    let mut samples = Vec::with_capacity(requests);

    if connect_each {
        for _ in 0..requests {
            let deadline = Instant::now() + TIMEOUT;
            let start = Instant::now();
            let h = stack.connect(dst, 16 * 1024)?;
            let slice = [h];
            send_all_bytes(stack, pipe, &slice, &setup, deadline)?;
            recv_exact_all(stack, pipe, &slice, &PING, deadline)?;
            samples.push(start.elapsed());
            stack.close_and_reap(pipe, &slice)?;
        }
    } else {
        let deadline = Instant::now() + TIMEOUT;
        let h = stack.connect(dst, 16 * 1024)?;
        let slice = [h];
        send_all_bytes(stack, pipe, &slice, &setup, deadline)?;
        recv_exact_all(stack, pipe, &slice, &PING, deadline)?;

        for _ in 0..requests {
            let req_deadline = Instant::now() + TIMEOUT;
            let start = Instant::now();
            send_all_bytes(stack, pipe, &slice, &PING, req_deadline)?;
            recv_exact_all(stack, pipe, &slice, &PING, req_deadline)?;
            samples.push(start.elapsed());
        }
        stack.close_and_reap(pipe, &slice)?;
    }

    percentiles(&mut samples)
}

// ---------------------------------------------------------------------------
// TUN UDP traffic generator (mirrors `tests/udp/bench.rs`)
// ---------------------------------------------------------------------------

struct UdpSettings {
    seconds: Duration,
    rates: Vec<usize>,
    peers: Vec<usize>,
    churn: usize,
    size: usize,
    burst: Option<usize>,
}

fn warmup_udp_peers(
    pipe: &PacketPipe,
    dst: SocketAddrV4,
    base_port: u16,
    count: usize,
) -> io::Result<()> {
    pipe.set_nonblocking(true)?;
    let mut pkt = Vec::with_capacity(128);
    let mut rx = [0u8; 2048];
    let mut pending: Vec<bool> = vec![true; count];
    let mut remaining = count;

    let deadline = Instant::now() + Duration::from_secs(5);
    while remaining > 0 && Instant::now() < deadline {
        for (i, need) in pending.iter().enumerate() {
            if *need {
                let src = SocketAddrV4::new(CLIENT_IP, base_port + i as u16);
                encode_udp_v4(src, dst, b"warmup", &mut pkt);
                match pipe.send(&pkt) {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => return Err(e),
                }
            }
        }

        let step_end = (Instant::now() + Duration::from_millis(100)).min(deadline);
        while remaining > 0 && Instant::now() < step_end {
            let rev = pipe.poll_wait(
                libc::POLLIN,
                step_end.saturating_duration_since(Instant::now()),
            )?;
            if rev & libc::POLLIN == 0 {
                break;
            }
            while let Ok(n) = pipe.recv(&mut rx) {
                if let Some((src, rdst, body)) = decode_udp_v4(&rx[..n])
                    && src == dst
                    && body == b"warmup"
                    && let Some(idx) = rdst
                        .port()
                        .checked_sub(base_port)
                        .map(usize::from)
                        .filter(|&i| i < count)
                    && pending[idx]
                {
                    pending[idx] = false;
                    remaining -= 1;
                }
            }
        }
    }

    if remaining == 0 {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("TUN UDP warmup timed out ({remaining}/{count} peers unanswered)"),
        ))
    }
}

struct TunUdpTraffic<'a> {
    pipe: &'a PacketPipe,
    dst: SocketAddrV4,
    base_port: u16,
    peer_count: usize,
    tag: [u8; 8],
    payload_template: Vec<u8>,
    frame: Vec<u8>,
    rx_buf: Vec<u8>,
    sent: Vec<Option<Instant>>,
    rtts: Vec<Duration>,
}

impl<'a> TunUdpTraffic<'a> {
    fn new(
        pipe: &'a PacketPipe,
        dst: SocketAddrV4,
        base_port: u16,
        peer_count: usize,
        size: usize,
    ) -> io::Result<Self> {
        static NEXT_TAG: AtomicU64 = AtomicU64::new(1);
        pipe.set_nonblocking(true)?;
        let tag = NEXT_TAG.fetch_add(1, Ordering::Relaxed).to_be_bytes();
        let mut payload_template = vec![0u8; size];
        payload_template[..8].copy_from_slice(&tag);
        for (i, byte) in payload_template[16..].iter_mut().enumerate() {
            *byte = ((i.wrapping_mul(73).wrapping_add(11)) & 0xff) as u8;
        }
        Ok(Self {
            pipe,
            dst,
            base_port,
            peer_count,
            tag,
            payload_template,
            frame: Vec::with_capacity(28 + size),
            rx_buf: vec![0u8; RECV_BUF],
            sent: Vec::new(),
            rtts: Vec::new(),
        })
    }

    fn send(&mut self) -> io::Result<()> {
        let seq = self.sent.len();
        self.payload_template[8..16].copy_from_slice(&(seq as u64).to_be_bytes());
        let tail = self.payload_template.len() - 1;
        self.payload_template[tail] = (seq as u8) ^ 0xa5;

        let sport = self.base_port + (seq % self.peer_count) as u16;
        encode_udp_v4(
            SocketAddrV4::new(CLIENT_IP, sport),
            self.dst,
            &self.payload_template,
            &mut self.frame,
        );

        let start = Instant::now();
        match self.pipe.send(&self.frame) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) => return Err(e),
        }
        self.sent.push(Some(start));
        Ok(())
    }

    fn drain(&mut self, wait: Duration, deadline: Instant) -> io::Result<()> {
        if !wait.is_zero() {
            let rev = self.pipe.poll_wait(libc::POLLIN, wait)?;
            if rev & libc::POLLIN == 0 {
                return Ok(());
            }
        }

        let expected_len = self.payload_template.len();
        for _ in 0..256 {
            match self.pipe.recv(&mut self.rx_buf) {
                Ok(n) => {
                    let Some((src, rdst, plain)) = decode_udp_v4(&self.rx_buf[..n]) else {
                        continue;
                    };
                    if src != self.dst || plain.len() != expected_len || plain[..8] != self.tag {
                        continue;
                    }
                    let seq = u64::from_be_bytes(plain[8..16].try_into().unwrap());
                    let expected_tail = (seq as u8) ^ 0xa5;
                    if plain[expected_len - 1] != expected_tail
                        || plain[16..expected_len - 1]
                            != self.payload_template[16..expected_len - 1]
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "TUN UDP payload verification mismatch",
                        ));
                    }
                    if let Ok(seq_idx) = usize::try_from(seq)
                        && self.base_port + (seq_idx % self.peer_count) as u16 == rdst.port()
                        && let Some(start) = self.sent.get_mut(seq_idx).and_then(Option::take)
                    {
                        self.rtts.push(start.elapsed());
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(e),
            }

            if Instant::now() >= deadline {
                break;
            }
        }
        Ok(())
    }
}

fn udp_workload(
    mut traffic: TunUdpTraffic<'_>,
    duration: Duration,
    rate: usize,
    burst_override: Option<usize>,
    churn: bool,
) -> io::Result<Metrics> {
    let size = traffic.payload_template.len();
    let packets = if churn {
        traffic.peer_count
    } else {
        (duration.as_secs_f64() * rate as f64).ceil() as usize
    };
    let burst = burst_override.unwrap_or_else(|| (rate / 1000).max(1));
    let interval = Duration::try_from_secs_f64(burst as f64 / rate as f64).map_err(invalid)?;

    let start = Instant::now();
    let end = start
        .checked_add(duration)
        .ok_or_else(|| invalid("duration out of range"))?;
    let mut tick = start;

    while traffic.sent.len() < packets {
        let now = Instant::now();
        if !churn && now >= end {
            break;
        }
        if now < tick {
            let deadline = if churn { tick } else { tick.min(end) };
            traffic.drain(deadline.saturating_duration_since(now), deadline)?;
            continue;
        }

        for _ in 0..burst.min(packets - traffic.sent.len()) {
            traffic.send()?;
        }
        tick = tick
            .checked_add(interval)
            .ok_or_else(|| invalid("burst interval out of range"))?
            .max(now);
        traffic.drain(Duration::ZERO, tick)?;
    }

    let elapsed = start.elapsed().as_secs_f64();
    let deadline = Instant::now() + Duration::from_millis(300);
    while traffic.rtts.len() < traffic.sent.len() && Instant::now() < deadline {
        traffic.drain(deadline.saturating_duration_since(Instant::now()), deadline)?;
    }

    let sent = traffic.sent.len() as f64;
    let echoed = traffic.rtts.len() as f64;
    let mut result = percentiles(&mut traffic.rtts)?;
    result.extend([
        ("sent_pps", sent / elapsed),
        ("echo_pps", echoed / elapsed),
        ("mib_s", echoed * size as f64 / MIB as f64 / elapsed),
        ("loss_pct", (sent - echoed) * 100.0 / sent),
    ]);
    Ok(result)
}

struct ProcSnapshot {
    client_pid: u32,
    client_before: Option<ProcessMetrics>,
    srv_pid: Option<u32>,
    srv_before: Option<ProcessMetrics>,
}

impl ProcSnapshot {
    fn capture(client_pid: u32, srv_pid: Option<u32>) -> Self {
        Self {
            client_pid,
            client_before: process_metrics(client_pid),
            srv_pid,
            srv_before: srv_pid.and_then(process_metrics),
        }
    }

    fn finish(self, result: &mut Metrics) {
        if let (Some(b), Some(a)) = (self.client_before, process_metrics(self.client_pid)) {
            result.extend([
                ("cpu_ms", a.cpu_ms - b.cpu_ms),
                ("rss_mib", a.rss_mib),
                ("fds", a.fds as f64),
            ]);
        }
        if let (Some(pid), Some(b)) = (self.srv_pid, self.srv_before)
            && let Some(a) = process_metrics(pid)
        {
            result.insert("srv_cpu_ms", a.cpu_ms - b.cpu_ms);
        }
    }
}

fn exercise_udp(
    mut make_worker: impl FnMut() -> io::Result<(TunWorker, SocketAddrV4)>,
    srv_pid: Option<u32>,
    settings: &UdpSettings,
    mut report: impl FnMut(String, Metrics),
) -> io::Result<()> {
    let mut port_cursor: u16 = 30_000;

    for count in std::iter::once(1).chain(settings.peers.iter().copied()) {
        let (worker, dst) = make_worker()?;
        let pid = worker.pid();
        let base_port = port_cursor;
        port_cursor = port_cursor.wrapping_add(count as u16 + 16);
        warmup_udp_peers(&worker.pipe, dst, base_port, count)?;

        for &rate in &settings.rates {
            let traffic = TunUdpTraffic::new(&worker.pipe, dst, base_port, count, settings.size)?;
            let snap = ProcSnapshot::capture(pid, srv_pid);
            let mut result = udp_workload(traffic, settings.seconds, rate, settings.burst, false)?;
            snap.finish(&mut result);
            let unit = if count == 1 { "peer" } else { "peers" };
            report(format!("{count} {unit} @ {rate} pps"), result);
        }
    }

    if settings.churn > 0 {
        let (worker, dst) = make_worker()?;
        let pid = worker.pid();
        let base_port = 45_000;
        let traffic = TunUdpTraffic::new(&worker.pipe, dst, base_port, settings.churn, 64)?;
        let snap = ProcSnapshot::capture(pid, srv_pid);
        let mut result = udp_workload(traffic, settings.seconds, 4000, settings.burst, true)?;
        snap.finish(&mut result);
        report(format!("{} new peers", settings.churn), result);
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Benchmark CLI entry point
// ---------------------------------------------------------------------------

fn main() -> io::Result<()> {
    let raw_args: Vec<String> = std::env::args().collect();
    if raw_args.get(1).map(String::as_str) == Some("--tun-worker") {
        return run_tun_worker(&raw_args[2..]);
    }

    let mut options = Options::new();
    options.optopt(
        "",
        "proto",
        "protocol suite: all | dns | tcp | udp (default: all)",
        "SUITE",
    );
    options.optopt(
        "",
        "route",
        "routing mode: all | direct | proxy (default: all)",
        "MODE",
    );
    options.optmulti(
        "",
        "methods",
        "comma-separated cipher methods for proxy mode (default: 6 representative ciphers)",
        "NAME,...",
    );
    options.optopt("", "runs", "number of repetitions (default: 3)", "N");
    options.optopt("", "mtu", "TUN interface MTU (default: 1500)", "N");
    options.optflag("", "af-header", "enable 4-byte BSD utun AF header framing");
    options.optopt(
        "",
        "dns-queries",
        "queries per DNS case (default: 2000)",
        "N",
    );
    options.optopt(
        "",
        "mib",
        "aggregate MiB per TCP bulk case (default: 64)",
        "N",
    );
    options.optopt(
        "",
        "parallel",
        "number of streams in parallel TCP cases (default: 8)",
        "N",
    );
    options.optopt("", "requests", "warm TCP round trips (default: 1000)", "N");
    options.optopt("", "connections", "new TCP connections (default: 200)", "N");
    options.optopt(
        "",
        "seconds",
        "duration per steady-state UDP case (default: 2)",
        "N",
    );
    options.optmulti(
        "",
        "rates",
        "target UDP packets/s (default: 20000,60000)",
        "N,...",
    );
    options.optmulti(
        "",
        "peers",
        "UDP peer counts in addition to one peer (default: 64)",
        "N,...",
    );
    options.optopt(
        "",
        "churn",
        "UDP new-peer count (default: 256; 0 disables)",
        "N",
    );
    options.optopt(
        "",
        "payload-size",
        "bytes per UDP datagram (default: 1200)",
        "N",
    );
    options.optopt(
        "",
        "burst-packets",
        "UDP datagrams per burst (default: rate / 1000)",
        "N",
    );
    options.optopt("", "workers", "worker thread count override", "N");
    let Some(args) = arguments(options, "TUN loopback benchmark")? else {
        return Ok(());
    };

    let proto = match args.opt_str("proto") {
        Some(s) => ProtoSuite::parse(&s)?,
        None => ProtoSuite::All,
    };
    let route = match args.opt_str("route") {
        Some(s) => RouteFilter::parse(&s)?,
        None => RouteFilter::All,
    };
    let methods = parse_methods(&string_list(&args, "methods"))?;
    let runs = value(&args, "runs")?.unwrap_or(3_usize);
    let mtu = value(&args, "mtu")?.unwrap_or(1500_u16);
    let af_header = args.opt_present("af-header");
    let dns_queries = value(&args, "dns-queries")?.unwrap_or(2000_usize);
    let tcp_total = value(&args, "mib")?
        .unwrap_or(64_usize)
        .checked_mul(MIB)
        .ok_or_else(|| invalid("--mib is too large"))?;
    let parallel = value(&args, "parallel")?.unwrap_or(8_usize);
    let requests = value(&args, "requests")?.unwrap_or(1000_usize);
    let connections = value(&args, "connections")?.unwrap_or(200_usize);
    let workers = value(&args, "workers")?;

    let mut udp_settings = UdpSettings {
        seconds: Duration::try_from_secs_f64(value(&args, "seconds")?.unwrap_or(2.0))
            .map_err(invalid)?,
        rates: list(&args, "rates")?,
        peers: list(&args, "peers")?,
        churn: value(&args, "churn")?.unwrap_or(256),
        size: value(&args, "payload-size")?.unwrap_or(1200),
        burst: value(&args, "burst-packets")?,
    };
    if udp_settings.rates.is_empty() {
        udp_settings.rates.extend([20_000, 60_000]);
    }
    if udp_settings.peers.is_empty() {
        udp_settings.peers.push(64);
    }

    let max_unfrag_udp = usize::from(mtu).saturating_sub(28);
    if runs == 0
        || mtu < 1280
        || dns_queries == 0
        || tcp_total == 0
        || !(2..=32).contains(&parallel)
        || requests == 0
        || connections == 0
        || udp_settings.seconds.is_zero()
        || udp_settings.rates.contains(&0)
        || udp_settings.peers.iter().any(|&c| c <= 1 || c > 256)
        || !(17..=max_unfrag_udp).contains(&udp_settings.size)
        || udp_settings.burst == Some(0)
        || workers == Some(0)
    {
        return Err(invalid(format!(
            "invalid TUN benchmark parameters (note: --payload-size must be in 17..={max_unfrag_udp} for --mtu {mtu})"
        )));
    }

    let mut variants = Vec::new();
    if matches!(route, RouteFilter::All | RouteFilter::Direct) {
        variants.push(Variant::Direct);
    }
    if matches!(route, RouteFilter::All | RouteFilter::Proxy) {
        variants.extend(methods.into_iter().map(Variant::Proxy));
    }

    let _ = pattern_block();
    let dns_stub = DnsStub::start()?;
    let tcp_upstream = proto
        .has_tcp()
        .then(|| TcpUpstream::start(parallel + 4))
        .transpose()?;
    let udp_echo = (proto.has_udp() || variants.iter().any(|v| matches!(v, Variant::Proxy(_))))
        .then(UdpEcho::start)
        .transpose()?;

    let mut dns_report = Report::new(runs);
    let mut tcp_report = Report::new(runs);
    let mut udp_report = Report::new(runs);

    for run in 0..runs {
        dns_report.start_run(run + 1);

        if proto.has_dns() {
            let worker = TunWorker::start(
                &Variant::Direct,
                SocketAddr::from((Ipv4Addr::LOCALHOST, 8388)),
                dns_stub.addr,
                mtu,
                af_header,
                workers,
            )?;
            let pid = worker.pid();
            dns_report.record(
                "Fake-IP",
                "DNS Fake-IP A RTT".to_owned(),
                bench_dns_rtt(&worker.pipe, dns_queries, pid)?,
            );
            dns_report.record(
                "Fake-IP",
                format!("DNS Fake-IP burst ({dns_queries} domains)"),
                bench_dns_burst(&worker.pipe, dns_queries, 64, run, pid)?,
            );
        }

        if proto.has_tcp() || proto.has_udp() {
            for index in 0..variants.len() {
                let order = if run % 2 == 0 {
                    index
                } else {
                    variants.len() - 1 - index
                };
                let variant = &variants[(order + run / 2) % variants.len()];
                let label = variant.label();

                let server_proc = match variant {
                    Variant::Direct => None,
                    Variant::Proxy(m) => Some(RabbitProc::start_both(
                        *m,
                        udp_echo.as_ref().unwrap().addr,
                        workers,
                    )?),
                };
                let server_addr = server_proc.as_ref().map_or_else(
                    || SocketAddr::from((Ipv4Addr::LOCALHOST, 8388)),
                    |p| p.server_addr,
                );
                let srv_pid = server_proc.as_ref().map(RabbitProc::pid);

                let start_stage = || -> io::Result<(TunWorker, Ipv4Addr)> {
                    let worker = TunWorker::start(
                        variant,
                        server_addr,
                        dns_stub.addr,
                        mtu,
                        af_header,
                        workers,
                    )?;
                    let fake_ip = match variant {
                        Variant::Direct => resolve_fake_ip(&worker.pipe, "direct.bench.test")?,
                        Variant::Proxy(_) => PROXY_FAKE_IP,
                    };
                    Ok((worker, fake_ip))
                };

                if let Some(upstream) = &tcp_upstream {
                    let (worker, target_fake_ip) = start_stage()?;
                    let pid = worker.pid();
                    let tcp_dst = SocketAddrV4::new(target_fake_ip, upstream.addr.port());
                    let mut client_stack = TcpClientStack::new(mtu);

                    // Warmup echo stream so DNS caches & session pools are primed before timing.
                    let _ = tcp_latency(&mut client_stack, &worker.pipe, tcp_dst, 1, true)?;

                    for (count, dir) in [
                        (1, Direction::Upload),
                        (1, Direction::Download),
                        (parallel, Direction::Upload),
                        (parallel, Direction::Download),
                        (parallel, Direction::Duplex),
                    ] {
                        let snap = ProcSnapshot::capture(pid, srv_pid);
                        let speed = tcp_transfer(
                            &mut client_stack,
                            &worker.pipe,
                            tcp_dst,
                            count,
                            tcp_total,
                            dir,
                        )?;
                        let mut result = Metrics::from([("mib_s", speed)]);
                        snap.finish(&mut result);
                        let unit = if count == 1 { "stream" } else { "streams" };
                        tcp_report.record(
                            &label,
                            format!("{count} {unit} {}", dir.label()),
                            result,
                        );
                    }

                    let snap_rtt = ProcSnapshot::capture(pid, srv_pid);
                    let mut rtt_metrics =
                        tcp_latency(&mut client_stack, &worker.pipe, tcp_dst, requests, false)?;
                    snap_rtt.finish(&mut rtt_metrics);
                    tcp_report.record(&label, "64-byte RTT".to_owned(), rtt_metrics);

                    let snap_conn = ProcSnapshot::capture(pid, srv_pid);
                    let mut conn_metrics =
                        tcp_latency(&mut client_stack, &worker.pipe, tcp_dst, connections, true)?;
                    snap_conn.finish(&mut conn_metrics);
                    tcp_report.record(
                        &label,
                        "new connection + first reply".to_owned(),
                        conn_metrics,
                    );
                }

                if proto.has_udp() {
                    let echo_port = udp_echo.as_ref().unwrap().addr.port();
                    exercise_udp(
                        || {
                            let (worker, fake_ip) = start_stage()?;
                            Ok((worker, SocketAddrV4::new(fake_ip, echo_port)))
                        },
                        srv_pid,
                        &udp_settings,
                        |case, result| {
                            udp_report.record(&label, case, result);
                        },
                    )?;
                }
            }
        }
    }

    if proto.has_dns() {
        dns_report.finish(
            "TUN DNS benchmark",
            false,
            &[
                ("qps", "QPS", 0),
                ("p50_us", "p50 us", 1),
                ("p99_us", "p99 us", 1),
                ("cpu_ms", "CPU ms", 0),
                ("rss_mib", "RSS MiB", 2),
                ("fds", "FDs", 0),
            ],
        );
    }

    if proto.has_tcp() {
        tcp_report.finish(
            "TUN TCP benchmark",
            true,
            &[
                ("mib_s", "MiB/s", 2),
                ("p50_us", "p50 us", 1),
                ("p99_us", "p99 us", 1),
                ("cpu_ms", "CPU ms", 0),
                ("srv_cpu_ms", "Srv CPU", 0),
                ("rss_mib", "RSS MiB", 2),
                ("fds", "FDs", 0),
            ],
        );
    }

    if proto.has_udp() {
        udp_report.finish(
            "TUN UDP benchmark",
            true,
            &[
                ("sent_pps", "Sent pps", 0),
                ("echo_pps", "Echo pps", 0),
                ("mib_s", "MiB/s", 2),
                ("loss_pct", "Loss %", 3),
                ("p50_us", "p50 us", 1),
                ("p99_us", "p99 us", 1),
                ("cpu_ms", "CPU ms", 0),
                ("srv_cpu_ms", "Srv CPU", 0),
                ("rss_mib", "RSS MiB", 2),
                ("fds", "FDs", 0),
            ],
        );
    }

    Ok(())
}
