#![allow(dead_code)]

use std::fs::{self, DirBuilder, File};
use std::io;
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use rabbit::addr::Address;
use rabbit::cipher::Method;

use crate::support::{
    LOOPBACK, method_name, password_for, reserve_both, reserve_tcp, reserve_udp, socks5_udp_pack,
    socks5_udp_unpack,
};

/// Spawned `rabbit` child process running both `[[server]]` and `[[client]]` in an isolated config dir.
pub struct RabbitProc {
    pub client_addr: SocketAddr,
    pub server_addr: SocketAddr,
    child: Child,
    dir: PathBuf,
    log: PathBuf,
}

impl RabbitProc {
    pub fn start_tcp(method: Method, workers: Option<usize>) -> io::Result<Self> {
        let dir = temp_dir("tcp")?;
        let client_res = reserve_tcp()?;
        let server_res = reserve_tcp()?;
        let client_addr = client_res.local_addr()?;
        let server_addr = server_res.local_addr()?;
        let config = render_config(server_addr, client_addr, method, "tcp_only");

        drop((client_res, server_res));
        let mut proc = Self::spawn(dir, client_addr, server_addr, &config, workers)?;
        proc.wait_tcp_ready(server_addr)?;
        proc.wait_tcp_ready(client_addr)?;
        Ok(proc)
    }

    pub fn start_udp(
        method: Method,
        probe_echo: SocketAddr,
        workers: Option<usize>,
    ) -> io::Result<Self> {
        let dir = temp_dir("udp")?;
        let client_res = reserve_udp()?;
        let server_res = reserve_udp()?;
        let client_addr = client_res.local_addr()?;
        let server_addr = server_res.local_addr()?;
        let config = render_config(server_addr, client_addr, method, "udp_only");

        drop((client_res, server_res));
        let mut proc = Self::spawn(dir, client_addr, server_addr, &config, workers)?;
        proc.wait_udp_ready(probe_echo)?;
        Ok(proc)
    }

    pub fn start_both(
        method: Method,
        probe_echo: SocketAddr,
        workers: Option<usize>,
    ) -> io::Result<Self> {
        let dir = temp_dir("both")?;
        let (srv_tcp, srv_udp, server_addr) = reserve_both()?;
        let (cli_tcp, cli_udp, client_addr) = reserve_both()?;
        let config = render_config(server_addr, client_addr, method, "tcp_and_udp");

        drop((srv_tcp, srv_udp, cli_tcp, cli_udp));
        let mut proc = Self::spawn(dir, client_addr, server_addr, &config, workers)?;
        proc.wait_tcp_ready(server_addr)?;
        proc.wait_tcp_ready(client_addr)?;
        proc.wait_udp_ready(probe_echo)?;
        Ok(proc)
    }

    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    fn spawn(
        dir: PathBuf,
        client_addr: SocketAddr,
        server_addr: SocketAddr,
        config: &str,
        workers: Option<usize>,
    ) -> io::Result<Self> {
        let binary = Path::new(env!("CARGO_BIN_EXE_rabbit")).canonicalize()?;
        fs::write(dir.join("rabbit.toml"), config)?;
        let log = dir.join("rabbit.log");
        let output = File::create(&log)?;

        let mut command = Command::new(binary);
        command
            .current_dir(&dir)
            .args(["-c", "rabbit.toml"])
            .stdout(Stdio::from(output.try_clone()?))
            .stderr(Stdio::from(output));
        if let Some(workers) = workers {
            command.env("AWAK_WORKERS", workers.to_string());
        }

        Ok(Self {
            client_addr,
            server_addr,
            child: command.spawn()?,
            dir,
            log,
        })
    }

    fn wait_tcp_ready(&mut self, addr: SocketAddr) -> io::Result<()> {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(status) = self.child.try_wait()? {
                return Err(self.start_error(format!("rabbit exited: {status}")));
            }
            if TcpStream::connect_timeout(&addr, Duration::from_millis(100)).is_ok() {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(self.start_error(format!("timed out waiting for TCP {addr}")));
            }
            thread::sleep(Duration::from_millis(15));
        }
    }

    fn wait_udp_ready(&mut self, probe_echo: SocketAddr) -> io::Result<()> {
        let target = Address::Socket(probe_echo);
        let probe = socks5_udp_pack(&target, b"ready");
        let sock = UdpSocket::bind(LOOPBACK)?;
        sock.connect(self.client_addr)?;
        sock.set_read_timeout(Some(Duration::from_millis(50)))?;

        let mut buf = [0u8; 256];
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(status) = self.child.try_wait()? {
                return Err(self.start_error(format!("rabbit exited: {status}")));
            }
            let _ = sock.send(&probe);
            if let Ok(n) = sock.recv(&mut buf)
                && socks5_udp_unpack(&buf[..n]).is_ok_and(|(_, p)| p == b"ready")
            {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(
                    self.start_error(format!("timed out waiting for UDP {}", self.client_addr))
                );
            }
        }
    }

    fn start_error(&self, message: String) -> io::Error {
        let log = fs::read_to_string(&self.log).unwrap_or_default();
        if log.is_empty() {
            io::Error::other(message)
        } else {
            io::Error::other(format!("{message}\n{log}"))
        }
    }
}

impl Drop for RabbitProc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn render_config(
    server_addr: SocketAddr,
    client_addr: SocketAddr,
    method: Method,
    mode: &str,
) -> String {
    let method_str = method_name(method);
    let password = password_for(method);
    format!(
        "[[server]]\n\
         local_addr = \"{server_addr}\"\n\
         password = \"{password}\"\n\
         method = \"{method_str}\"\n\
         mode = \"{mode}\"\n\n\
         [[client]]\n\
         local_addr = \"{client_addr}\"\n\
         server_addr = \"{server_addr}\"\n\
         password = \"{password}\"\n\
         method = \"{method_str}\"\n\
         mode = \"{mode}\"\n"
    )
}

fn temp_dir(label: &str) -> io::Result<PathBuf> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    loop {
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("rabbit-{label}-{}-{id}", std::process::id()));
        match DirBuilder::new().mode(0o700).create(&path) {
            Ok(()) => return Ok(path),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
}
