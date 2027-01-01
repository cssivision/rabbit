use std::cell::RefCell;
use std::ffi::{CStr, CString, c_char, c_int, c_uint, c_void};
use std::fmt::Write as _;
use std::net::IpAddr;
use std::num::NonZeroU32;
use std::os::fd::{FromRawFd, OwnedFd};
use std::path::Path;
use std::ptr;
use std::sync::{Once, RwLock, mpsc};
use std::thread::{self, JoinHandle};

use log::{LevelFilter, Log, Metadata, Record};

use crate::config::TunClient;
use crate::consts;
use crate::tun::Handle;

/// ABI-safe representation of C `enum RabbitLogLevel` (`0 = Off .. 5 = Trace`).
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RabbitLogLevel(pub c_uint);

impl RabbitLogLevel {
    pub const OFF: Self = Self(0);
    pub const ERROR: Self = Self(1);
    pub const WARN: Self = Self(2);
    pub const INFO: Self = Self(3);
    pub const DEBUG: Self = Self(4);
    pub const TRACE: Self = Self(5);

    fn to_level_filter(self) -> LevelFilter {
        match self.0 {
            1 => LevelFilter::Error,
            2 => LevelFilter::Warn,
            3 => LevelFilter::Info,
            4 => LevelFilter::Debug,
            5.. => LevelFilter::Trace,
            _ => LevelFilter::Off,
        }
    }

    fn from_level(level: log::Level) -> Self {
        Self(level as c_uint)
    }
}

/// C callback receiving `(context, level, nul_terminated_utf8_message)` from Rust `log` records.
pub type RabbitLogCallback =
    unsafe extern "C" fn(context: *mut c_void, level: RabbitLogLevel, message: *const c_char);

/// Startup configuration descriptor passed to `rabbit_tun_start`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct RabbitTunOptions {
    pub tun_fd: c_int,
    pub af_header: bool,
    pub mtu: u16,
    pub workers: u16,
    pub config_path: *const c_char,
}

/// Physical outbound network state passed to `rabbit_tun_update_network`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct RabbitNetwork {
    pub ifindex: u32,
    pub has_ipv6: bool,
    pub dns_servers: *const c_char,
}

/// Opaque handle representing a running `NEPacketTunnelProvider` TUN engine instance.
pub struct RabbitTun {
    handle: Handle,
    worker: Option<JoinHandle<()>>,
}

#[derive(Clone, Copy)]
struct LoggerSink {
    callback: RabbitLogCallback,
    context: usize,
}

struct FfiLogger {
    sink: RwLock<Option<LoggerSink>>,
}

fn sanitize_cstring(msg: &str) -> CString {
    let mut bytes = msg.as_bytes().to_vec();
    for b in &mut bytes {
        if *b == 0 {
            *b = b' ';
        }
    }
    // SAFETY: All interior NUL bytes were replaced with ASCII spaces above.
    unsafe { CString::from_vec_unchecked(bytes) }
}

impl Log for FfiLogger {
    fn enabled(&self, metadata: &Metadata) -> bool {
        metadata.level() <= log::max_level()
    }

    fn log(&self, record: &Record) {
        if !self.enabled(record.metadata()) {
            return;
        }
        // Hold the read guard for the whole callback so rabbit_set_logger's
        // write lock waits for in-flight callbacks and the caller may free the
        // context after replacing/clearing the logger. Callbacks must not call
        // rabbit_set_logger or re-enter this logger (that would self-deadlock).
        let sink_guard = self.sink.read().unwrap_or_else(|e| e.into_inner());
        let Some(sink) = *sink_guard else {
            return;
        };

        let mut buf = String::with_capacity(128);
        let _ = write!(&mut buf, "[{}] {}", record.target(), record.args());
        let cstr = sanitize_cstring(&buf);
        let level = RabbitLogLevel::from_level(record.level());

        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
            (sink.callback)(sink.context as *mut c_void, level, cstr.as_ptr());
        }));
    }

    fn flush(&self) {}
}

static FFI_LOGGER: FfiLogger = FfiLogger {
    sink: RwLock::new(None),
};
static LOGGER_INIT: Once = Once::new();

thread_local! {
    static LAST_ERROR: RefCell<Option<CString>> = const { RefCell::new(None) };
}

fn clear_last_error() {
    LAST_ERROR.with(|slot| {
        *slot.borrow_mut() = None;
    });
}

fn set_last_error(msg: &str) {
    log::error!("{msg}");
    let sanitized = sanitize_cstring(msg);
    LAST_ERROR.with(|slot| {
        *slot.borrow_mut() = Some(sanitized);
    });
}

/// Returns the last error message recorded on the calling thread, or `NULL` if the most recent
/// fallible call succeeded. The pointer remains valid until the next `rabbit_*` call on the same
/// thread and must not be freed by the caller.
#[unsafe(no_mangle)]
pub extern "C" fn rabbit_last_error() -> *const c_char {
    LAST_ERROR.with(|slot| slot.borrow().as_ref().map_or(ptr::null(), |s| s.as_ptr()))
}

/// Installs or updates the process-wide C log callback, user context pointer, and maximum level.
///
/// # Safety
/// If `callback` is `Some`, both `callback` and `context` must remain valid and thread-safe to
/// invoke from any Rust thread until replaced or cleared by passing `None` / `RabbitLogLevel::OFF`.
/// Replacing the logger waits for in-flight callbacks to finish. The callback must not call
/// `rabbit_set_logger` or re-enter the Rust `log` facade from inside the callback; doing so would
/// deadlock while it waits for itself to finish.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rabbit_set_logger(
    max_level: RabbitLogLevel,
    callback: Option<RabbitLogCallback>,
    context: *mut c_void,
) {
    LOGGER_INIT.call_once(|| {
        let _ = log::set_logger(&FFI_LOGGER);
    });
    let filter = match callback {
        Some(_) => max_level.to_level_filter(),
        None => LevelFilter::Off,
    };
    let next_sink = match (callback, filter) {
        (Some(cb), f) if f != LevelFilter::Off => Some(LoggerSink {
            callback: cb,
            context: context as usize,
        }),
        _ => None,
    };
    // This write lock waits for in-flight callbacks; callbacks must not call
    // this function (see FfiLogger::log) or they would wait on themselves.
    *FFI_LOGGER.sink.write().unwrap_or_else(|e| e.into_inner()) = next_sink;
    log::set_max_level(filter);
}

unsafe fn cstr_to_str<'a>(ptr: *const c_char, field: &str) -> Result<&'a str, String> {
    if ptr.is_null() {
        return Err(format!("{field} is null"));
    }
    unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .map_err(|e| format!("{field} is not valid UTF-8: {e}"))
}

fn parse_dns_csv(csv: &str) -> Vec<IpAddr> {
    let mut out = Vec::new();
    for raw in csv.split(',') {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        match trimmed.parse::<IpAddr>() {
            Ok(ip) => out.push(ip),
            Err(err) => log::warn!("ignoring invalid upstream DNS {trimmed:?}: {err}"),
        }
    }
    out
}

fn resolve_tun_workers(workers: u16) -> usize {
    if workers > 0 {
        usize::from(workers)
    } else {
        thread::available_parallelism().map_or(1, |n| n.get().min(consts::TUN_DEFAULT_WORKERS))
    }
}

/// Starts the TUN engine according to `options`.
///
/// # Safety
/// - `options` must be null or point to a valid `RabbitTunOptions` struct.
/// - When `options` is non-null and `options.tun_fd >= 0`, `tun_fd` ownership is always consumed
///   (closed on failure or when `rabbit_tun_stop` finishes).
/// - `options.config_path` must be a valid non-null NUL-terminated UTF-8 file path string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rabbit_tun_start(options: *const RabbitTunOptions) -> *mut RabbitTun {
    clear_last_error();
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if options.is_null() {
            return Err("options is null".to_owned());
        }
        let opts = unsafe { *options };
        if opts.tun_fd < 0 {
            return Err("invalid tun_fd (< 0)".to_owned());
        }
        let owned_fd = unsafe { OwnedFd::from_raw_fd(opts.tun_fd) };

        let path_str = unsafe { cstr_to_str(opts.config_path, "config_path") }?;
        if path_str.is_empty() {
            return Err("config_path is empty".to_owned());
        }
        let cfg = TunClient::from_file(Path::new(path_str), opts.mtu)
            .map_err(|e| format!("invalid config: {e}"))?;
        let worker_count = resolve_tun_workers(opts.workers);

        let (init_tx, init_rx) = mpsc::sync_channel::<Result<Handle, String>>(1);
        let worker = thread::Builder::new()
            .name("rabbit-tun".to_owned())
            .spawn(
                move || match crate::tun::open(owned_fd, opts.af_header, &cfg) {
                    Ok((handle, runner)) => {
                        let res = awak::Builder::new().worker_threads(worker_count).block_on(
                            async move {
                                let _ = init_tx.send(Ok(handle));
                                runner.await
                            },
                        );
                        if let Err(err) = res {
                            log::error!("TUN engine exited with error: {err}");
                        }
                    }
                    Err(err) => {
                        let _ = init_tx.send(Err(err.to_string()));
                    }
                },
            )
            .map_err(|e| format!("failed to spawn TUN worker thread: {e}"))?;

        match init_rx.recv() {
            Ok(Ok(handle)) => Ok(Box::into_raw(Box::new(RabbitTun {
                handle,
                worker: Some(worker),
            }))),
            Ok(Err(msg)) => {
                let _ = worker.join();
                Err(msg)
            }
            Err(_) => {
                let _ = worker.join();
                Err("TUN worker panicked during initialization".to_owned())
            }
        }
    }));

    match res {
        Ok(Ok(ptr)) => ptr,
        Ok(Err(msg)) => {
            set_last_error(&msg);
            ptr::null_mut()
        }
        Err(_) => {
            set_last_error("unexpected panic in rabbit_tun_start");
            ptr::null_mut()
        }
    }
}

/// Updates physical outbound network state reported by `NWPathMonitor`.
/// Passing `network = NULL` clears outbound interface binding, dynamic DNS servers, and IPv6.
///
/// # Safety
/// - `tun` must be null or a valid pointer returned by `rabbit_tun_start` that has not yet been
///   passed to `rabbit_tun_stop`. The caller must serialize this call with `rabbit_tun_stop`;
///   concurrent stop/free may otherwise invalidate `tun` while it is being used.
/// - `network`, if non-null, must point to a valid `RabbitNetwork` whose `dns_servers` is either
///   null or a valid NUL-terminated UTF-8 string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rabbit_tun_update_network(
    tun: *mut RabbitTun,
    network: *const RabbitNetwork,
) {
    if tun.is_null() {
        return;
    }
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let tun_ref = unsafe { &*tun };
        if network.is_null() {
            tun_ref.handle.update_network(None, &[], false);
            return;
        }
        let net = unsafe { *network };
        let upstreams = if net.dns_servers.is_null() {
            Vec::new()
        } else {
            match unsafe { cstr_to_str(net.dns_servers, "dns_servers") } {
                Ok(csv) => parse_dns_csv(csv),
                Err(err) => {
                    log::warn!("{err}");
                    return;
                }
            }
        };
        tun_ref
            .handle
            .update_network(NonZeroU32::new(net.ifindex), &upstreams, net.has_ipv6);
    }));
}

/// Requests graceful shutdown, waits for the worker thread to flush `FakeIpPool` and close
/// `tun_fd`, and frees `tun`. Passing `NULL` is a no-op.
///
/// # Safety
/// `tun` must be null or a valid pointer returned by `rabbit_tun_start` that has not already been
/// stopped. The caller must serialize this call with `rabbit_tun_update_network`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rabbit_tun_stop(tun: *mut RabbitTun) {
    if tun.is_null() {
        return;
    }
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut boxed = unsafe { Box::from_raw(tun) };
        boxed.handle.shutdown();
        if let Some(worker) = boxed.worker.take() {
            let _ = worker.join();
        }
    }));
}

#[cfg(test)]
mod tests {
    use std::ffi::CString;
    use std::fs;
    use std::os::fd::IntoRawFd;
    use std::os::unix::net::UnixDatagram;
    use std::sync::Mutex;
    use std::time::Duration;

    use super::*;

    static LOGGER_TEST_LOCK: Mutex<()> = Mutex::new(());

    fn last_error_string() -> Option<String> {
        let ptr = rabbit_last_error();
        if ptr.is_null() {
            None
        } else {
            Some(
                unsafe { CStr::from_ptr(ptr) }
                    .to_string_lossy()
                    .into_owned(),
            )
        }
    }

    #[test]
    fn set_logger_forwards_context_filters_levels_and_disables_cleanly() {
        let _logger_guard = LOGGER_TEST_LOCK.lock().unwrap();

        struct CaptureState {
            tag: u32,
            records: Mutex<Vec<(u32, RabbitLogLevel, String)>>,
        }

        unsafe extern "C" fn capture(ctx: *mut c_void, level: RabbitLogLevel, msg: *const c_char) {
            let state = unsafe { &*ctx.cast::<CaptureState>() };
            let text = unsafe { CStr::from_ptr(msg) }
                .to_string_lossy()
                .into_owned();
            state.records.lock().unwrap().push((state.tag, level, text));
        }

        let state = CaptureState {
            tag: 0xdead_beef,
            records: Mutex::new(Vec::new()),
        };
        unsafe {
            rabbit_set_logger(
                RabbitLogLevel::WARN,
                Some(capture),
                (&raw const state).cast_mut().cast(),
            );
        }
        log::info!("ffi-test-info-filtered");
        log::warn!("ffi-test-warn-kept");
        log::error!("ffi-test-err\0sanitized");

        unsafe {
            rabbit_set_logger(RabbitLogLevel::TRACE, None, ptr::null_mut());
        }
        log::error!("ffi-test-after-disable");

        let snapshot: Vec<_> = state
            .records
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, _, msg)| msg.contains("ffi-test-"))
            .cloned()
            .collect();
        assert_eq!(snapshot.len(), 2, "got: {snapshot:?}");
        assert_eq!(snapshot[0].0, 0xdead_beef);
        assert_eq!(snapshot[0].1, RabbitLogLevel::WARN);
        assert!(snapshot[0].2.contains("ffi-test-warn-kept"));
        assert_eq!(snapshot[1].1, RabbitLogLevel::ERROR);
        assert!(snapshot[1].2.contains("ffi-test-err sanitized"));
    }

    #[test]
    fn set_logger_waits_for_in_flight_callback_before_clearing() {
        let _logger_guard = LOGGER_TEST_LOCK.lock().unwrap();

        struct BlockState {
            entered: Mutex<bool>,
            entered_cv: std::sync::Condvar,
            release: Mutex<bool>,
            release_cv: std::sync::Condvar,
        }

        unsafe extern "C" fn block(ctx: *mut c_void, _: RabbitLogLevel, msg: *const c_char) {
            let text = unsafe { CStr::from_ptr(msg) }.to_string_lossy();
            if !text.contains("ffi-test-inflight") {
                return;
            }
            let state = unsafe { &*ctx.cast::<BlockState>() };
            {
                let mut entered = state.entered.lock().unwrap();
                *entered = true;
                state.entered_cv.notify_all();
            }
            let mut release = state.release.lock().unwrap();
            while !*release {
                release = state.release_cv.wait(release).unwrap();
            }
        }

        let state = BlockState {
            entered: Mutex::new(false),
            entered_cv: std::sync::Condvar::new(),
            release: Mutex::new(false),
            release_cv: std::sync::Condvar::new(),
        };
        unsafe {
            rabbit_set_logger(
                RabbitLogLevel::WARN,
                Some(block),
                (&raw const state).cast_mut().cast(),
            );
        }

        let log_thread = std::thread::spawn(|| log::error!("ffi-test-inflight"));
        let entered = {
            let guard = state.entered.lock().unwrap();
            let (guard, _) = state
                .entered_cv
                .wait_timeout_while(guard, Duration::from_secs(2), |v| !*v)
                .unwrap();
            *guard
        };
        if !entered {
            *state.release.lock().unwrap() = true;
            state.release_cv.notify_all();
            log_thread.join().unwrap();
            unsafe { rabbit_set_logger(RabbitLogLevel::TRACE, None, ptr::null_mut()) };
            panic!("callback did not start");
        }

        let (tx, rx) = std::sync::mpsc::channel();
        let disable = std::thread::spawn(move || {
            unsafe { rabbit_set_logger(RabbitLogLevel::TRACE, None, ptr::null_mut()) };
            let _ = tx.send(());
        });

        let returned_early = rx.recv_timeout(Duration::from_millis(200)).is_ok();
        *state.release.lock().unwrap() = true;
        state.release_cv.notify_all();
        log_thread.join().unwrap();
        disable.join().unwrap();
        assert!(
            !returned_early,
            "rabbit_set_logger returned while the old callback was still running"
        );
    }

    #[test]
    fn invalid_options_populate_last_error_and_consume_fd() {
        let dir = std::env::temp_dir().join(format!("rabbit_ffi_invalid_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // 1. NULL options pointer.
        assert!(unsafe { rabbit_tun_start(ptr::null()) }.is_null());
        assert!(last_error_string().unwrap().contains("options is null"));

        // 2. Negative `tun_fd`.
        let cfg_path = dir.join("bad.toml");
        fs::write(&cfg_path, "not valid = [toml").unwrap();
        let bad_path_c = CString::new(cfg_path.to_str().unwrap()).unwrap();
        let neg_opts = RabbitTunOptions {
            tun_fd: -1,
            af_header: false,
            mtu: 0,
            workers: 0,
            config_path: bad_path_c.as_ptr(),
        };
        assert!(unsafe { rabbit_tun_start(&neg_opts) }.is_null());
        assert!(last_error_string().unwrap().contains("tun_fd"));

        // 3. Invalid TOML syntax closes `tun_fd` immediately and sets `rabbit_last_error()`.
        let (a, peer) = UnixDatagram::pair().unwrap();
        let bad_opts = RabbitTunOptions {
            tun_fd: a.into_raw_fd(),
            af_header: false,
            mtu: 1500,
            workers: 0,
            config_path: bad_path_c.as_ptr(),
        };
        assert!(unsafe { rabbit_tun_start(&bad_opts) }.is_null());
        assert!(last_error_string().unwrap().contains("invalid config"));
        peer.set_nonblocking(true).unwrap();
        assert!(peer.send(b"closed").is_err());

        // 4. CLI-only fields like `local_addr` must be rejected by `TunClient`.
        let cli_path = dir.join("cli.toml");
        fs::write(
            &cli_path,
            "local_addr = \"127.0.0.1:1080\"\nserver_addr = \"127.0.0.1:8388\"\n\
             password = \"secret\"\nmethod = \"aes-128-gcm\"\n",
        )
        .unwrap();
        let cli_path_c = CString::new(cli_path.to_str().unwrap()).unwrap();
        let (a2, _b2) = UnixDatagram::pair().unwrap();
        let cli_opts = RabbitTunOptions {
            tun_fd: a2.into_raw_fd(),
            af_header: false,
            mtu: 0,
            workers: 0,
            config_path: cli_path_c.as_ptr(),
        };
        assert!(unsafe { rabbit_tun_start(&cli_opts) }.is_null());
        assert!(last_error_string().unwrap().contains("local_addr"));

        // 5. Sub-1280 MTU override must be rejected consistently with `config::Tun`.
        let valid_path = dir.join("valid.toml");
        fs::write(
            &valid_path,
            "server_addr = \"127.0.0.1:8388\"\npassword = \"secret\"\nmethod = \"aes-128-gcm\"\n",
        )
        .unwrap();
        let valid_path_c = CString::new(valid_path.to_str().unwrap()).unwrap();
        let (a3, _b3) = UnixDatagram::pair().unwrap();
        let mtu_opts = RabbitTunOptions {
            tun_fd: a3.into_raw_fd(),
            af_header: false,
            mtu: 500,
            workers: 0,
            config_path: valid_path_c.as_ptr(),
        };
        assert!(unsafe { rabbit_tun_start(&mtu_opts) }.is_null());
        assert!(last_error_string().unwrap().contains("1280"));

        // 6. NULL, empty, directory, or non-existent `config_path` fails fast.
        let empty_c = CString::new("").unwrap();
        let dir_c = CString::new(dir.to_str().unwrap()).unwrap();
        let missing_c = CString::new(dir.join("missing.toml").to_str().unwrap()).unwrap();
        for bad_path in [
            ptr::null(),
            empty_c.as_ptr(),
            dir_c.as_ptr(),
            missing_c.as_ptr(),
        ] {
            let (fd, _peer) = UnixDatagram::pair().unwrap();
            let opts = RabbitTunOptions {
                tun_fd: fd.into_raw_fd(),
                af_header: false,
                mtu: 1400,
                workers: 0,
                config_path: bad_path,
            };
            assert!(unsafe { rabbit_tun_start(&opts) }.is_null());
            assert!(last_error_string().is_some());
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_workers_honors_explicit_override_and_caps_default() {
        assert_eq!(resolve_tun_workers(1), 1);
        assert_eq!(resolve_tun_workers(6), 6);
        let default_n = resolve_tun_workers(0);
        assert!((1..=consts::TUN_DEFAULT_WORKERS).contains(&default_n));
    }

    #[test]
    fn start_update_stop_twice_reuses_snapshot_clears_last_error_and_closes_fd() {
        use std::net::Ipv4Addr;

        use domain::base::iana::Rtype;
        use domain::base::{Message, MessageBuilder, Name};
        use domain::rdata::A;
        use smoltcp::phy::ChecksumCapabilities;
        use smoltcp::wire::{IpAddress, IpProtocol, Ipv4Packet, Ipv4Repr, UdpPacket, UdpRepr};

        fn build_dns_a_packet(domain: &str) -> Vec<u8> {
            let mut q = MessageBuilder::new_vec().question();
            q.push((domain.parse::<Name<Vec<u8>>>().unwrap(), Rtype::A))
                .unwrap();
            let dns = q.finish();
            let caps = ChecksumCapabilities::default();
            let udp_repr = UdpRepr {
                src_port: 53530,
                dst_port: 53,
            };
            let ip_repr = Ipv4Repr {
                src_addr: Ipv4Addr::new(198, 18, 0, 1),
                dst_addr: Ipv4Addr::new(198, 18, 0, 2),
                next_header: IpProtocol::Udp,
                payload_len: udp_repr.header_len() + dns.len(),
                hop_limit: 64,
            };
            let mut pkt = vec![0u8; ip_repr.buffer_len() + ip_repr.payload_len];
            let mut ip = Ipv4Packet::new_unchecked(&mut pkt);
            ip_repr.emit(&mut ip, &caps);
            let mut udp = UdpPacket::new_unchecked(ip.payload_mut());
            udp_repr.emit(
                &mut udp,
                &IpAddress::Ipv4(ip_repr.src_addr),
                &IpAddress::Ipv4(ip_repr.dst_addr),
                dns.len(),
                |buf| buf.copy_from_slice(&dns),
                &caps,
            );
            pkt
        }

        fn extract_dns_a(pkt: &[u8]) -> Ipv4Addr {
            let ip = Ipv4Packet::new_checked(pkt).unwrap();
            let udp = UdpPacket::new_checked(ip.payload()).unwrap();
            let msg = Message::from_octets(udp.payload()).unwrap();
            let rr = msg.answer().unwrap().next().unwrap().unwrap();
            rr.into_record::<A>().unwrap().unwrap().data().addr()
        }

        let dir = std::env::temp_dir().join(format!("rabbit_ffi_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let cfg_path = dir.join("tun.toml");
        fs::write(
            &cfg_path,
            r#"
server_addr = "127.0.0.1:8388"
password = "secret"
method = "aes-128-gcm"
mode = "tcp_and_udp"

[tun]
mtu = 1400
fake_ip_snapshot = "fakeip.db"
rules = ["FINAL,PROXY"]
"#,
        )
        .unwrap();
        let cfg_path_c = CString::new(cfg_path.to_str().unwrap()).unwrap();
        let dns_c = CString::new("1.1.1.1, 2606:4700:4700::1111, 8.8.8.8").unwrap();
        let query_pkt = build_dns_a_packet("snapshot-reuse.test");
        let mut assigned_ip = None;

        // Seed a prior error to verify a successful start clears `rabbit_last_error()`.
        set_last_error("stale error");
        assert!(last_error_string().is_some());

        for cycle in 1..=2 {
            let (a, peer) = UnixDatagram::pair().unwrap();
            peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let opts = RabbitTunOptions {
                tun_fd: a.into_raw_fd(),
                af_header: false,
                mtu: 1400,
                workers: 0,
                config_path: cfg_path_c.as_ptr(),
            };
            let ptr = unsafe { rabbit_tun_start(&opts) };
            assert!(
                !ptr.is_null(),
                "cycle {cycle} failed: {:?}",
                last_error_string()
            );
            assert!(rabbit_last_error().is_null());

            let net = RabbitNetwork {
                ifindex: cycle,
                has_ipv6: cycle == 1,
                dns_servers: dns_c.as_ptr(),
            };
            unsafe {
                rabbit_tun_update_network(ptr, &net);
                if cycle == 2 {
                    rabbit_tun_update_network(ptr, ptr::null());
                }
            }

            peer.send(&query_pkt).unwrap();
            let mut rx = [0u8; 1024];
            let n = peer.recv(&mut rx).unwrap();
            let ip = extract_dns_a(&rx[..n]);
            if let Some(prev) = assigned_ip {
                assert_eq!(
                    ip, prev,
                    "cycle {cycle} did not reuse persisted Fake-IP snapshot"
                );
            } else {
                assigned_ip = Some(ip);
            }

            unsafe {
                rabbit_tun_stop(ptr);
            }

            // Once `rabbit_tun_stop` returns, `OwnedFd` must already be closed so `peer` sees ECONNREFUSED/ENOTCONN on send.
            peer.set_nonblocking(true).unwrap();
            let send_err = peer.send(b"ping").unwrap_err();
            assert!(
                matches!(
                    send_err.kind(),
                    std::io::ErrorKind::ConnectionRefused
                        | std::io::ErrorKind::NotConnected
                        | std::io::ErrorKind::ConnectionReset
                ),
                "unexpected send error after stop on cycle {cycle}: {send_err:?}"
            );
        }

        // Snapshot file must have been resolved relative to `config_path`'s parent directory.
        assert!(dir.join("fakeip.db").exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
