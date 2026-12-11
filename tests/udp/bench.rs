#[path = "../support/bench.rs"]
mod bench_support;
#[path = "../support/rabbit.rs"]
mod rabbit_proc;
#[path = "../support/mod.rs"]
mod support;

use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bench_support::{
    Metrics, Report, arguments, invalid, list, percentiles, process_metrics, string_list, value,
};
use getopts::Options;
use rabbit::addr::Address;
use rabbit::cipher::{Key, Method};
use rabbit::udp::legacy;
use rabbit::udp::sip022::Sip022;
use rabbit_proc::RabbitProc;
use socket2::SockRef;
use support::{LOOPBACK, UdpEcho, method_name, parse_methods, password_for};

const MIB: f64 = (1024 * 1024) as f64;
const SOCKET_BUF: usize = 4 * 1024 * 1024;
const RECV_BUF: usize = 65_536;

struct Settings {
    runs: usize,
    seconds: Duration,
    rates: Vec<usize>,
    peers: Vec<usize>,
    churn: usize,
    size: usize,
    large_size: usize,
    large_rate: usize,
    burst: Option<usize>,
}

enum ClientCodec {
    Direct,
    Legacy(Key),
    Sip022 {
        codec: Sip022,
        session_id: u64,
        next_packet_id: u64,
    },
}

impl ClientCodec {
    fn new(method: Option<Method>, session_id: u64) -> io::Result<Self> {
        let Some(method) = method else {
            return Ok(Self::Direct);
        };
        let key = Key::new(method, password_for(method))?;
        match Sip022::from_key(&key)? {
            Some(codec) => Ok(Self::Sip022 {
                codec,
                session_id,
                next_packet_id: 1,
            }),
            None => Ok(Self::Legacy(key)),
        }
    }

    fn seal(&mut self, target: &Address, payload: &[u8]) -> io::Result<Vec<u8>> {
        match self {
            Self::Direct => Ok(payload.to_vec()),
            Self::Legacy(key) => Ok(legacy::seal(key, target, payload)?.to_vec()),
            Self::Sip022 {
                codec,
                session_id,
                next_packet_id,
            } => {
                let packet_id = *next_packet_id;
                *next_packet_id = packet_id.wrapping_add(1);
                Ok(codec
                    .seal_client(*session_id, packet_id, target, payload)?
                    .to_vec())
            }
        }
    }

    fn open(&mut self, packet: &[u8]) -> io::Result<Vec<u8>> {
        match self {
            Self::Direct => Ok(packet.to_vec()),
            Self::Legacy(key) => Ok(legacy::open(key, packet)?.1.to_vec()),
            Self::Sip022 { codec, .. } => Ok(codec.open_server(packet)?.payload.to_vec()),
        }
    }
}

struct Peer {
    socket: UdpSocket,
    codec: ClientCodec,
}

impl Peer {
    fn connect(addr: SocketAddr, method: Option<Method>, session_id: u64) -> io::Result<Self> {
        let socket = UdpSocket::bind(LOOPBACK)?;
        let sock_ref = SockRef::from(&socket);
        let _ = sock_ref.set_recv_buffer_size(SOCKET_BUF);
        let _ = sock_ref.set_send_buffer_size(SOCKET_BUF);
        socket.connect(addr)?;
        let codec = ClientCodec::new(method, session_id)?;
        Ok(Self { socket, codec })
    }

    fn handshake(&mut self, target: &Address) -> io::Result<()> {
        self.socket.set_nonblocking(false)?;
        self.socket
            .set_read_timeout(Some(Duration::from_millis(200)))?;
        let wire = self.codec.seal(target, b"warmup")?;
        let mut buf = [0u8; 256];
        for _ in 0..10 {
            self.socket.send(&wire)?;
            if let Ok(n) = self.socket.recv(&mut buf)
                && self
                    .codec
                    .open(&buf[..n])
                    .is_ok_and(|plain| plain == b"warmup")
            {
                return Ok(());
            }
        }
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "UDP peer warmup timed out",
        ))
    }
}

struct Traffic<'a> {
    peers: &'a mut [Peer],
    target: Address,
    fds: Vec<libc::pollfd>,
    tag: [u8; 8],
    payload: Vec<u8>,
    buf: Vec<u8>,
    sent: Vec<Option<Instant>>,
    rtts: Vec<Duration>,
}

impl<'a> Traffic<'a> {
    fn new(peers: &'a mut [Peer], target: Address, size: usize) -> io::Result<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        for peer in peers.iter() {
            peer.socket.set_nonblocking(true)?;
        }
        let tag = NEXT.fetch_add(1, Ordering::Relaxed).to_be_bytes();
        let mut payload = vec![0u8; size];
        payload[..8].copy_from_slice(&tag);
        for (i, byte) in payload[16..].iter_mut().enumerate() {
            *byte = ((i.wrapping_mul(73).wrapping_add(11)) & 0xff) as u8;
        }
        let fds = peers
            .iter()
            .map(|peer| libc::pollfd {
                fd: peer.socket.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            })
            .collect();
        Ok(Self {
            peers,
            target,
            fds,
            tag,
            payload,
            buf: vec![0; RECV_BUF],
            sent: Vec::new(),
            rtts: Vec::new(),
        })
    }

    fn send(&mut self) -> io::Result<()> {
        let seq = self.sent.len();
        self.payload[8..16].copy_from_slice(&(seq as u64).to_be_bytes());
        let tail = self.payload.len() - 1;
        self.payload[tail] = (seq as u8) ^ 0xa5;
        let peer = &mut self.peers[seq % self.peers.len()];
        let wire = peer.codec.seal(&self.target, &self.payload)?;
        let start = Instant::now();
        match peer.socket.send(&wire) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) => return Err(e),
        }
        self.sent.push(Some(start));
        Ok(())
    }

    fn drain(&mut self, wait: Duration, deadline: Instant) -> io::Result<()> {
        let timeout = wait.as_nanos().div_ceil(1_000_000).min(i32::MAX as u128) as i32;
        // SAFETY: fds points to initialized pollfd entries for live sockets.
        let ready = unsafe {
            libc::poll(
                self.fds.as_mut_ptr(),
                self.fds.len() as libc::nfds_t,
                timeout,
            )
        };
        if ready < 0 {
            let err = io::Error::last_os_error();
            return if err.kind() == io::ErrorKind::Interrupted {
                Ok(())
            } else {
                Err(err)
            };
        }
        if ready == 0 {
            return Ok(());
        }

        let peer_count = self.peers.len();
        let expected_len = self.payload.len();
        for (i, (fd, peer)) in self.fds.iter().zip(self.peers.iter_mut()).enumerate() {
            if fd.revents == 0 {
                continue;
            }

            for _ in 0..64 {
                match peer.socket.recv(&mut self.buf) {
                    Ok(n) => {
                        let Ok(plain) = peer.codec.open(&self.buf[..n]) else {
                            continue;
                        };
                        if plain.len() != expected_len || plain[..8] != self.tag {
                            continue;
                        }
                        let seq = u64::from_be_bytes(plain[8..16].try_into().unwrap());
                        let expected_tail = (seq as u8) ^ 0xa5;
                        if plain[expected_len - 1] != expected_tail
                            || plain[16..expected_len - 1] != self.payload[16..expected_len - 1]
                        {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "UDP payload verification mismatch",
                            ));
                        }
                        if let Ok(seq) = usize::try_from(seq)
                            && seq % peer_count == i
                            && let Some(start) = self.sent.get_mut(seq).and_then(Option::take)
                        {
                            self.rtts.push(start.elapsed());
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => return Err(e),
                }
            }

            if Instant::now() >= deadline {
                break;
            }
        }

        Ok(())
    }
}

fn workload(
    peers: &mut [Peer],
    target: Address,
    duration: Duration,
    size: usize,
    rate: usize,
    burst_override: Option<usize>,
    churn: bool,
) -> io::Result<Metrics> {
    let mut traffic = Traffic::new(peers, target, size)?;
    let packets = if churn {
        traffic.peers.len()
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
        ("mib_s", echoed * size as f64 / MIB / elapsed),
        ("loss_pct", (sent - echoed) * 100.0 / sent),
    ]);
    Ok(result)
}

fn exercise(
    addr: SocketAddr,
    echo_addr: SocketAddr,
    method: Option<Method>,
    pid: Option<u32>,
    settings: &Settings,
    mut report: impl FnMut(String, Metrics),
) -> io::Result<()> {
    static SESSION_ID: AtomicU64 = AtomicU64::new(0x1000);
    let target = Address::Socket(echo_addr);

    for count in std::iter::once(1).chain(settings.peers.iter().copied()) {
        let mut peers = Vec::with_capacity(count);
        for _ in 0..count {
            let sid = SESSION_ID.fetch_add(1, Ordering::Relaxed);
            let mut peer = Peer::connect(addr, method, sid)?;
            peer.handshake(&target)?;
            peers.push(peer);
        }
        for &rate in &settings.rates {
            let before = pid.and_then(process_metrics);
            let mut result = workload(
                &mut peers,
                target.clone(),
                settings.seconds,
                settings.size,
                rate,
                settings.burst,
                false,
            )?;
            if let (Some(before), Some(after)) = (before, pid.and_then(process_metrics)) {
                result.extend([
                    ("cpu_ms", after.cpu_ms - before.cpu_ms),
                    ("rss_mib", after.rss_mib),
                    ("fds", after.fds as f64),
                ]);
            }
            let unit = if count == 1 { "peer" } else { "peers" };
            report(format!("{count} {unit} @ {rate} pps"), result);
        }
    }

    if settings.large_size > 0 {
        let sid = SESSION_ID.fetch_add(1, Ordering::Relaxed);
        let mut peer = Peer::connect(addr, method, sid)?;
        peer.handshake(&target)?;
        let before = pid.and_then(process_metrics);
        let mut result = workload(
            std::slice::from_mut(&mut peer),
            target.clone(),
            settings.seconds,
            settings.large_size,
            settings.large_rate,
            settings.burst,
            false,
        )?;
        if let (Some(before), Some(after)) = (before, pid.and_then(process_metrics)) {
            result.extend([
                ("cpu_ms", after.cpu_ms - before.cpu_ms),
                ("rss_mib", after.rss_mib),
                ("fds", after.fds as f64),
            ]);
        }
        report(
            format!(
                "1 peer large {}B @ {} pps",
                settings.large_size, settings.large_rate
            ),
            result,
        );
    }

    if settings.churn > 0 {
        let mut peers: Vec<_> = (0..settings.churn)
            .map(|_| {
                let sid = SESSION_ID.fetch_add(1, Ordering::Relaxed);
                Peer::connect(addr, method, sid)
            })
            .collect::<io::Result<_>>()?;
        report(
            format!("{} new peers", settings.churn),
            workload(
                &mut peers,
                target,
                settings.seconds,
                64,
                4000,
                settings.burst,
                true,
            )?,
        );
    }
    Ok(())
}

fn main() -> io::Result<()> {
    let mut options = Options::new();
    options.optmulti(
        "",
        "methods",
        "comma-separated cipher methods (default: 6 representative ciphers)",
        "NAME,...",
    );
    options.optopt(
        "",
        "seconds",
        "duration per steady-state case (default: 2)",
        "N",
    );
    options.optopt("", "runs", "number of repetitions (default: 3)", "N");
    options.optmulti(
        "",
        "rates",
        "target packets/s (default: 20000,60000)",
        "N,...",
    );
    options.optmulti(
        "",
        "peers",
        "peer counts in addition to one peer (default: 64)",
        "N,...",
    );
    options.optopt(
        "",
        "churn",
        "new-peer count (default: 256; 0 disables)",
        "N",
    );
    options.optopt(
        "",
        "payload-size",
        "bytes per datagram (default: 1200)",
        "N",
    );
    options.optopt(
        "",
        "large-size",
        "large datagram bytes (default: 16384; 0 disables)",
        "N",
    );
    options.optopt(
        "",
        "large-rate",
        "large datagram target pps (default: 4000)",
        "N",
    );
    options.optopt(
        "",
        "burst-packets",
        "datagrams per burst (default: rate / 1000)",
        "N",
    );
    options.optopt("", "workers", "AWAK_WORKERS override", "N");
    let Some(args) = arguments(options, "UDP loopback benchmark")? else {
        return Ok(());
    };

    let methods = parse_methods(&string_list(&args, "methods"))?;
    let workers = value(&args, "workers")?;
    let mut settings = Settings {
        runs: value(&args, "runs")?.unwrap_or(3),
        seconds: Duration::try_from_secs_f64(value(&args, "seconds")?.unwrap_or(2.0))
            .map_err(invalid)?,
        rates: list(&args, "rates")?,
        peers: list(&args, "peers")?,
        churn: value(&args, "churn")?.unwrap_or(256),
        size: value(&args, "payload-size")?.unwrap_or(1200),
        large_size: value(&args, "large-size")?.unwrap_or(16_384),
        large_rate: value(&args, "large-rate")?.unwrap_or(4000),
        burst: value(&args, "burst-packets")?,
    };
    if settings.rates.is_empty() {
        settings.rates.extend([20_000, 60_000]);
    }
    if settings.peers.is_empty() {
        settings.peers.push(64);
    }
    if settings.runs == 0
        || settings.seconds.is_zero()
        || settings.rates.contains(&0)
        || settings.peers.iter().any(|&count| count <= 1)
        || !(17..=60_000).contains(&settings.size)
        || (settings.large_size > 0 && !(17..=60_000).contains(&settings.large_size))
        || (settings.large_size > 0 && settings.large_rate == 0)
        || settings.burst == Some(0)
        || workers == Some(0)
    {
        return Err(invalid("invalid UDP benchmark parameters"));
    }

    let mut variants: Vec<(String, Option<Method>)> = methods
        .into_iter()
        .map(|m| (method_name(m), Some(m)))
        .collect();
    variants.push(("native UDP".into(), None));

    let echo = UdpEcho::start()?;
    let mut report = Report::new(settings.runs);

    for run in 0..settings.runs {
        report.start_run(run + 1);
        for index in 0..variants.len() {
            let order = if run % 2 == 0 {
                index
            } else {
                variants.len() - 1 - index
            };
            let (label, method) = &variants[(order + run / 2) % variants.len()];
            let proc = method
                .map(|m| RabbitProc::start_udp(m, echo.addr, workers))
                .transpose()?;
            let addr = proc.as_ref().map_or(echo.addr, |p| p.server_addr);
            exercise(
                addr,
                echo.addr,
                *method,
                proc.as_ref().map(RabbitProc::pid),
                &settings,
                |case, result| report.record(label, case, result),
            )?;
        }
    }

    report.finish(
        "UDP loopback benchmark",
        true,
        &[
            ("sent_pps", "Sent pps", 0),
            ("echo_pps", "Echo pps", 0),
            ("mib_s", "MiB/s", 2),
            ("loss_pct", "Loss %", 3),
            ("p50_us", "p50 us", 1),
            ("p99_us", "p99 us", 1),
            ("cpu_ms", "CPU ms", 0),
            ("rss_mib", "RSS MiB", 2),
            ("fds", "FDs", 0),
        ],
    );
    Ok(())
}
