#[path = "../support/bench.rs"]
mod bench_support;
#[path = "../support/rabbit.rs"]
mod rabbit_proc;
#[path = "../support/mod.rs"]
mod support;

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier, Mutex, OnceLock, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use bench_support::{
    Metrics, Report, arguments, invalid, percentiles, process_metrics, string_list, value,
};
use getopts::Options;
use rabbit_proc::RabbitProc;
use support::{LOOPBACK, method_name, parse_methods};

const MIB: usize = 1024 * 1024;
const PING: [u8; 64] = [0x5a; 64];
const TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Clone, Copy)]
enum Frontend {
    Socks5,
    HttpConnect,
}

impl Frontend {
    fn parse(s: &str) -> io::Result<Self> {
        match s {
            "socks5" => Ok(Self::Socks5),
            "http-connect" | "http" => Ok(Self::HttpConnect),
            _ => Err(invalid(format!("invalid --frontend value: {s}"))),
        }
    }
}

fn pattern_block() -> &'static [u8] {
    static BLOCK: OnceLock<Vec<u8>> = OnceLock::new();
    BLOCK.get_or_init(|| {
        (0..MIB)
            .map(|i| ((i.wrapping_mul(131).wrapping_add(17)) & 0xff) as u8)
            .collect()
    })
}

fn configure(socket: &TcpStream) -> io::Result<()> {
    socket.set_nodelay(true)?;
    socket.set_read_timeout(Some(TIMEOUT))?;
    socket.set_write_timeout(Some(TIMEOUT))
}

fn dial_proxy(
    proxy_addr: SocketAddr,
    target_addr: SocketAddr,
    frontend: Frontend,
) -> io::Result<TcpStream> {
    let mut socket = TcpStream::connect_timeout(&proxy_addr, TIMEOUT)?;
    configure(&socket)?;
    match frontend {
        Frontend::Socks5 => {
            socket.write_all(&[5, 1, 0])?;
            let mut greeting = [0u8; 2];
            socket.read_exact(&mut greeting)?;
            if greeting != [5, 0] {
                return Err(io::Error::other(format!(
                    "bad socks5 greeting: {greeting:?}"
                )));
            }
            let SocketAddr::V4(v4) = target_addr else {
                return Err(invalid("expected IPv4 loopback target"));
            };
            let mut req = [5, 1, 0, 1, 0, 0, 0, 0, 0, 0];
            req[4..8].copy_from_slice(&v4.ip().octets());
            req[8..].copy_from_slice(&v4.port().to_be_bytes());
            socket.write_all(&req)?;
            let mut rep = [0u8; 10];
            socket.read_exact(&mut rep)?;
            if rep[..4] != [5, 0, 0, 1] {
                return Err(io::Error::other(format!("bad socks5 reply: {rep:?}")));
            }
            Ok(socket)
        }
        Frontend::HttpConnect => {
            let req = format!("CONNECT {target_addr} HTTP/1.1\r\nHost: {target_addr}\r\n\r\n");
            socket.write_all(req.as_bytes())?;
            let mut reader = BufReader::new(socket);
            let mut line = String::new();
            reader.read_line(&mut line)?;
            if !line.starts_with("HTTP/1.1 200") {
                return Err(io::Error::other(format!("bad CONNECT status: {line}")));
            }
            loop {
                line.clear();
                if reader.read_line(&mut line)? == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "incomplete CONNECT response headers",
                    ));
                }
                if line == "\r\n" {
                    break;
                }
            }
            if !reader.buffer().is_empty() {
                return Err(io::Error::other(
                    "unexpected extra bytes after CONNECT headers",
                ));
            }
            Ok(reader.into_inner())
        }
    }
}

fn check_reply<const N: usize>(socket: &mut TcpStream, expected: &[u8; N]) -> io::Result<()> {
    let mut actual = [0; N];
    socket.read_exact(&mut actual)?;
    if &actual != expected {
        return Err(io::Error::other(format!(
            "unexpected TCP reply: {actual:?}"
        )));
    }
    Ok(())
}

fn send_body(socket: &mut TcpStream, size: usize) -> io::Result<()> {
    let block = pattern_block();
    for _ in 0..size / block.len() {
        socket.write_all(block)?;
    }
    socket.write_all(&block[..size % block.len()])
}

fn read_and_verify_body(socket: &mut TcpStream, mut size: usize) -> io::Result<()> {
    let block = pattern_block();
    let mut buf = vec![0u8; size.min(64 * 1024)];
    let mut offset = 0usize;
    while size > 0 {
        let block_rem = block.len() - offset;
        let chunk = size.min(buf.len()).min(block_rem);
        socket.read_exact(&mut buf[..chunk])?;
        if buf[..chunk] != block[offset..offset + chunk] {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "TCP bulk payload verification failed",
            ));
        }
        size -= chunk;
        offset = (offset + chunk) % block.len();
    }
    Ok(())
}

fn session(mut socket: TcpStream) -> io::Result<()> {
    configure(&socket)?;
    let mut mode = [0; 1];
    socket.read_exact(&mut mode)?;
    if mode == *b"E" {
        let mut buf = [0; 65_536];
        loop {
            let n = socket.read(&mut buf)?;
            if n == 0 {
                return Ok(());
            }
            socket.write_all(&buf[..n])?;
        }
    }
    let mut bytes = [0; 8];
    socket.read_exact(&mut bytes)?;
    let size = usize::try_from(u64::from_be_bytes(bytes)).map_err(invalid)?;
    socket.write_all(b"R")?;
    match mode[0] {
        b'U' => read_and_verify_body(&mut socket, size)?,
        b'D' => {
            check_reply(&mut socket, b"G")?;
            send_body(&mut socket, size)?;
        }
        b'B' => {
            check_reply(&mut socket, b"G")?;
            let mut writer = socket.try_clone()?;
            thread::scope(|scope| -> io::Result<()> {
                let send_task = scope.spawn(move || send_body(&mut writer, size));
                read_and_verify_body(&mut socket, size)?;
                send_task
                    .join()
                    .map_err(|_| io::Error::other("upstream duplex writer panicked"))?
            })?;
        }
        _ => return Err(invalid("unexpected TCP test mode")),
    }
    socket.write_all(b"K")
}

struct Upstream {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    accept: Option<JoinHandle<()>>,
}

impl Upstream {
    fn start(workers: usize) -> io::Result<Self> {
        let listener = TcpListener::bind(LOOPBACK)?;
        let addr = listener.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = stop.clone();
        let accept = thread::spawn(move || {
            let (tx, rx) = mpsc::sync_channel(workers);
            let rx = Mutex::new(rx);
            thread::scope(|scope| {
                for _ in 0..workers {
                    scope.spawn(|| {
                        loop {
                            let next = rx.lock().unwrap().recv();
                            let Ok(socket) = next else { break };
                            if let Err(e) = session(socket) {
                                eprintln!("TCP upstream: {e}");
                            }
                        }
                    });
                }
                for result in listener.incoming() {
                    if stopped.load(Ordering::Relaxed) {
                        break;
                    }
                    match result {
                        Ok(socket) => {
                            if tx.send(socket).is_err() {
                                break;
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                        Err(e) => {
                            eprintln!("TCP upstream accept: {e}");
                            break;
                        }
                    }
                }
                drop(tx);
            });
        });
        Ok(Self {
            addr,
            stop,
            accept: Some(accept),
        })
    }
}

impl Drop for Upstream {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_secs(1));
        if let Some(handle) = self.accept.take() {
            let _ = handle.join();
        }
    }
}

fn warm_echo(
    proxy_addr: SocketAddr,
    target_addr: SocketAddr,
    frontend: Frontend,
) -> io::Result<TcpStream> {
    let mut socket = dial_proxy(proxy_addr, target_addr, frontend)?;
    let mut setup = [b'E'; 65];
    setup[1..].copy_from_slice(&PING);
    socket.write_all(&setup)?;
    check_reply(&mut socket, &PING)?;
    Ok(socket)
}

#[derive(Clone, Copy)]
enum Direction {
    Upload,
    Download,
    Duplex,
}

impl Direction {
    fn tag(self) -> u8 {
        match self {
            Self::Upload => b'U',
            Self::Download => b'D',
            Self::Duplex => b'B',
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Upload => "upload",
            Self::Download => "download",
            Self::Duplex => "duplex",
        }
    }
}

fn transfer(
    proxy_addr: SocketAddr,
    target_addr: SocketAddr,
    frontend: Frontend,
    count: usize,
    total: usize,
    direction: Direction,
) -> io::Result<f64> {
    let size = (total / count).max(1);
    let mut sockets = Vec::with_capacity(count);
    let mut header = [direction.tag(); 9];
    header[1..].copy_from_slice(&(size as u64).to_be_bytes());

    for _ in 0..count {
        let mut socket = dial_proxy(proxy_addr, target_addr, frontend)?;
        socket.write_all(&header)?;
        check_reply(&mut socket, b"R")?;
        sockets.push(socket);
    }

    let gate = Barrier::new(count);
    thread::scope(|scope| -> io::Result<f64> {
        let handles: Vec<_> = sockets
            .into_iter()
            .map(|mut socket| {
                let gate = &gate;
                scope.spawn(move || -> io::Result<_> {
                    gate.wait();
                    let start = Instant::now();
                    match direction {
                        Direction::Upload => send_body(&mut socket, size)?,
                        Direction::Download => {
                            socket.write_all(b"G")?;
                            read_and_verify_body(&mut socket, size)?;
                        }
                        Direction::Duplex => {
                            socket.write_all(b"G")?;
                            let mut writer = socket.try_clone()?;
                            thread::scope(|inner| -> io::Result<()> {
                                let tx = inner.spawn(move || send_body(&mut writer, size));
                                read_and_verify_body(&mut socket, size)?;
                                tx.join()
                                    .map_err(|_| io::Error::other("duplex sender panicked"))?
                            })?;
                        }
                    }
                    check_reply(&mut socket, b"K")?;
                    Ok((start, Instant::now()))
                })
            })
            .collect();

        let mut first = None::<Instant>;
        let mut last = None::<Instant>;
        for handle in handles {
            let (start, end) = handle
                .join()
                .map_err(|_| io::Error::other("TCP transfer thread panicked"))??;
            first = Some(first.map_or(start, |p| p.min(start)));
            last = Some(last.map_or(end, |p| p.max(end)));
        }

        let transferred = match direction {
            Direction::Duplex => size * count * 2,
            Direction::Upload | Direction::Download => size * count,
        };
        Ok(transferred as f64
            / MIB as f64
            / last.unwrap().duration_since(first.unwrap()).as_secs_f64())
    })
}

fn latency(
    proxy_addr: SocketAddr,
    target_addr: SocketAddr,
    frontend: Frontend,
    requests: usize,
    connect: bool,
) -> io::Result<Metrics> {
    let mut samples = Vec::with_capacity(requests);
    if connect {
        for _ in 0..requests {
            let start = Instant::now();
            let _socket = warm_echo(proxy_addr, target_addr, frontend)?;
            samples.push(start.elapsed());
        }
    } else {
        let mut socket = warm_echo(proxy_addr, target_addr, frontend)?;
        for _ in 0..requests {
            let start = Instant::now();
            socket.write_all(&PING)?;
            check_reply(&mut socket, &PING)?;
            samples.push(start.elapsed());
        }
    }
    percentiles(&mut samples)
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
        "frontend",
        "proxy frontend: socks5 | http-connect (default: socks5)",
        "MODE",
    );
    options.optopt("", "runs", "number of repetitions (default: 3)", "N");
    options.optopt("", "mib", "aggregate MiB per bulk case (default: 128)", "N");
    options.optopt(
        "",
        "parallel",
        "number of streams in parallel cases (default: 8)",
        "N",
    );
    options.optopt("", "requests", "warm round trips (default: 1000)", "N");
    options.optopt("", "connections", "new connections (default: 200)", "N");
    options.optopt("", "workers", "AWAK_WORKERS override", "N");
    let Some(args) = arguments(options, "TCP loopback benchmark")? else {
        return Ok(());
    };

    let methods = parse_methods(&string_list(&args, "methods"))?;
    let frontend = match args.opt_str("frontend") {
        Some(val) => Frontend::parse(&val)?,
        None => Frontend::Socks5,
    };
    let runs = value(&args, "runs")?.unwrap_or(3_usize);
    let total = value(&args, "mib")?
        .unwrap_or(128_usize)
        .checked_mul(MIB)
        .ok_or_else(|| invalid("--mib is too large"))?;
    let parallel = value(&args, "parallel")?.unwrap_or(8_usize);
    let requests = value(&args, "requests")?.unwrap_or(1000_usize);
    let connections = value(&args, "connections")?.unwrap_or(200_usize);
    let workers = value(&args, "workers")?;
    if runs == 0
        || total == 0
        || !(2..=32).contains(&parallel)
        || requests == 0
        || connections == 0
        || workers == Some(0)
    {
        return Err(invalid("invalid TCP benchmark parameters"));
    }

    let _ = pattern_block();
    let upstream = Upstream::start(parallel + 4)?;
    let mut report = Report::new(runs);

    for run in 0..runs {
        report.start_run(run + 1);
        for index in 0..methods.len() {
            let order = if run % 2 == 0 {
                index
            } else {
                methods.len() - 1 - index
            };
            let method = methods[(order + run / 2) % methods.len()];
            let label = method_name(method);
            let proc = RabbitProc::start_tcp(method, workers)?;
            let proxy_addr = proc.client_addr.expect("TCP client addr");
            let _ = warm_echo(proxy_addr, upstream.addr, frontend)?;

            for (count, dir) in [
                (1, Direction::Upload),
                (1, Direction::Download),
                (parallel, Direction::Upload),
                (parallel, Direction::Download),
                (parallel, Direction::Duplex),
            ] {
                let before = process_metrics(proc.pid());
                let speed = transfer(proxy_addr, upstream.addr, frontend, count, total, dir)?;
                let mut result = Metrics::from([("mib_s", speed)]);
                if let (Some(before), Some(after)) = (before, process_metrics(proc.pid())) {
                    result.extend([
                        ("cpu_ms", after.cpu_ms - before.cpu_ms),
                        ("rss_mib", after.rss_mib),
                    ]);
                }
                let unit = if count == 1 { "stream" } else { "streams" };
                report.record(&label, format!("{count} {unit} {}", dir.label()), result);
            }

            report.record(
                &label,
                "64-byte RTT".into(),
                latency(proxy_addr, upstream.addr, frontend, requests, false)?,
            );
            report.record(
                &label,
                "new connection + first reply".into(),
                latency(proxy_addr, upstream.addr, frontend, connections, true)?,
            );
        }
    }

    report.finish(
        "TCP loopback benchmark",
        true,
        &[
            ("mib_s", "MiB/s", 2),
            ("p50_us", "p50 us", 1),
            ("p99_us", "p99 us", 1),
            ("cpu_ms", "CPU ms", 0),
            ("rss_mib", "RSS MiB", 2),
        ],
    );
    Ok(())
}
