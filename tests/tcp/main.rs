#[path = "../support/mod.rs"]
mod support;

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use awak::net::TcpStream;
use awak::time::timeout;
use futures_util::future::{Either, select, try_join, try_join_all};
use futures_util::io::BufReader;
use futures_util::{AsyncReadExt, AsyncWriteExt};
use rabbit::cipher::Method;
use rabbit::client::Client;
use rabbit::config::{self, Mode};
use rabbit::server::Server;
use rand::{Rng, SeedableRng, rngs::StdRng};
use support::rabbit::RabbitProc;
use support::{
    METHODS, bind_tcp_listener, bind_tcp_listener_v6, check_headers, check_payload, password_for,
    reserve_dual_stack, reserve_tcp, send_http_request, serve_http_echo, socks5_connect,
    socks5_udp_associate,
};

const SMOKE_TIMEOUT: Duration = Duration::from_secs(5);
const BULK_TIMEOUT: Duration = Duration::from_secs(25);
const BULK_BODY_SIZE: usize = 16 * 1024 * 1024 + 17;

#[derive(Clone, Copy, Debug)]
enum Frontend {
    Http,
    Socks5,
}

#[derive(Clone, Copy, Debug)]
enum Transfer {
    RequestResponse,
    FullDuplex,
}

#[test]
fn http_and_socks5_across_cipher_families() {
    for &method in METHODS {
        for frontend in [Frontend::Http, Frontend::Socks5] {
            check_relay(
                method,
                frontend,
                Transfer::RequestResponse,
                b"ping-http-or-socks5",
                b"pong-http-or-socks5",
                SMOKE_TIMEOUT,
            );
        }
        check_relay(
            method,
            Frontend::Http,
            Transfer::FullDuplex,
            b"connect-upload-payload",
            b"connect-download-payload",
            SMOKE_TIMEOUT,
        );
    }
}

#[test]
fn large_payloads_across_cipher_families() {
    for method in [
        Method::Aes128Cfb,
        Method::Aes128Gcm,
        Method::Blake3Aes128Gcm,
    ] {
        check_bulk(method, Transfer::RequestResponse);
    }
}

#[test]
fn simultaneous_bidirectional_payloads_across_cipher_families() {
    for method in [
        Method::ChaCha20Ietf,
        Method::ChaCha20IetfPoly1305,
        Method::Blake3Aes256Gcm,
    ] {
        check_bulk(method, Transfer::FullDuplex);
    }
}

#[test]
fn concurrent_multi_stream_bulk_relay() {
    const STREAMS: usize = 8;
    const PER_STREAM: usize = 2 * 1024 * 1024 + 31;

    let mut upload = vec![0u8; PER_STREAM];
    let mut download = vec![0u8; PER_STREAM];
    let mut rng = StdRng::seed_from_u64(99);
    rng.fill_bytes(&mut upload);
    rng.fill_bytes(&mut download);

    awak::block_on(timeout(BULK_TIMEOUT, async {
        let (target, target_addr) = bind_tcp_listener()?;
        let relay_port = reserve_tcp()?;
        let local_port = reserve_tcp()?;
        let relay_addr = relay_port.local_addr()?;
        let local_addr = local_port.local_addr()?;

        let method = Method::Blake3ChaCha20Poly1305;
        let password = password_for(method).to_owned();
        let server = Server::new(&config::Server {
            local_addr: relay_addr,
            password: password.clone(),
            method,
            mode: Mode::TcpOnly,
        })?;
        let client = Client::new(&config::Client {
            local_addr,
            server_addr: relay_addr,
            password,
            method,
            mode: Mode::TcpOnly,
            udp_associate_addr: None,
        })?;

        let relay = pin!(async {
            drop(relay_port);
            server.serve().await
        });
        let proxy = pin!(async {
            drop(local_port);
            client.serve().await
        });
        let services = select(relay, proxy);

        let upload = &upload;
        let download = &download;
        let work = async {
            let accept_all = async {
                let mut tasks = Vec::with_capacity(STREAMS);
                for _ in 0..STREAMS {
                    let (sock, _) = target.accept().await?;
                    let up = upload.clone();
                    let down = download.clone();
                    tasks.push(awak::spawn(async move {
                        exchange_duplex(BufReader::new(sock), &down, &up).await
                    }));
                }
                for task in tasks {
                    task.await?;
                }
                Ok::<(), io::Error>(())
            };

            let dial_all = try_join_all((0..STREAMS).map(|idx| async move {
                let frontend = if idx % 2 == 0 {
                    Frontend::Socks5
                } else {
                    Frontend::Http
                };
                let sock = connect_tunnel(local_addr, target_addr, frontend).await?;
                exchange_duplex(sock, upload, download).await
            }));

            let ((), _) = try_join(accept_all, dial_all).await?;
            Ok::<(), io::Error>(())
        };

        match select(services, pin!(work)).await {
            Either::Right((res, _)) => res,
            Either::Left(_) => Err(io::Error::other("service exited early")),
        }
    }))
    .unwrap()
    .unwrap();
}

#[test]
fn domain_target_and_wrong_key_rejection() {
    awak::block_on(timeout(SMOKE_TIMEOUT, async {
        let (target, target_addr) = bind_tcp_listener()?;
        let relay_port = reserve_tcp()?;
        let good_client_port = reserve_tcp()?;
        let bad_client_port = reserve_tcp()?;
        let relay_addr = relay_port.local_addr()?;
        let good_client_addr = good_client_port.local_addr()?;
        let bad_client_addr = bad_client_port.local_addr()?;

        let method = Method::Blake3Aes128Gcm;
        let good_password = password_for(method).to_owned();
        let bad_password = "AAAAAAAAAAAAAAAAAAAAAA==".to_owned();

        let server = Server::new(&config::Server {
            local_addr: relay_addr,
            password: good_password.clone(),
            method,
            mode: Mode::TcpOnly,
        })?;
        let good_client = Client::new(&config::Client {
            local_addr: good_client_addr,
            server_addr: relay_addr,
            password: good_password,
            method,
            mode: Mode::TcpOnly,
            udp_associate_addr: None,
        })?;
        let bad_client = Client::new(&config::Client {
            local_addr: bad_client_addr,
            server_addr: relay_addr,
            password: bad_password,
            method,
            mode: Mode::TcpOnly,
            udp_associate_addr: None,
        })?;

        let relay = pin!(async {
            drop(relay_port);
            server.serve().await
        });
        let good_fut = pin!(async {
            drop(good_client_port);
            good_client.serve().await
        });
        let bad_fut = pin!(async {
            drop(bad_client_port);
            bad_client.serve().await
        });
        let services = select(relay, select(good_fut, bad_fut));

        let check = async {
            // Wrong-key client must fail to relay data and must not kill the server.
            let mut bad_sock = TcpStream::connect(bad_client_addr).await?;
            socks5_connect(&mut bad_sock, target_addr).await?;
            bad_sock.write_all(b"should-fail").await?;
            let mut buf = [0u8; 16];
            let n = bad_sock.read(&mut buf).await.unwrap_or(0);
            assert_eq!(n, 0, "wrong-key connection must not receive upstream data");

            // Good client using SOCKS5 ATYP_DOMAIN ("127.0.0.1") must succeed afterwards.
            let accept_fut = async {
                let (mut sock, _) = target.accept().await?;
                let mut req = [0u8; 11];
                sock.read_exact(&mut req).await?;
                assert_eq!(&req, b"domain-ping");
                sock.write_all(b"domain-pong").await
            };
            let dial_fut = async {
                let mut sock = TcpStream::connect(good_client_addr).await?;
                sock.write_all(&[5, 1, 0]).await?;
                let mut greeting = [0u8; 2];
                sock.read_exact(&mut greeting).await?;
                assert_eq!(greeting, [5, 0]);

                let host = b"127.0.0.1";
                let mut req = Vec::with_capacity(7 + host.len());
                req.extend_from_slice(&[5, 1, 0, 3, host.len() as u8]);
                req.extend_from_slice(host);
                req.extend_from_slice(&target_addr.port().to_be_bytes());
                sock.write_all(&req).await?;
                let mut rep = vec![0u8; 7 + host.len()];
                sock.read_exact(&mut rep).await?;
                assert_eq!(rep[..4], [5, 0, 0, 3]);

                sock.write_all(b"domain-ping").await?;
                let mut resp = [0u8; 11];
                sock.read_exact(&mut resp).await?;
                assert_eq!(&resp, b"domain-pong");
                Ok::<(), io::Error>(())
            };

            try_join(accept_fut, dial_fut).await?;
            Ok::<(), io::Error>(())
        };

        match select(services, pin!(check)).await {
            Either::Right((res, _)) => res,
            Either::Left(_) => Err(io::Error::other("service exited early")),
        }
    }))
    .unwrap()
    .unwrap();
}

#[test]
fn cli_binary_end_to_end_tcp_relay() {
    let bin = env!("CARGO_BIN_EXE_rabbit");
    assert!(
        std::process::Command::new(bin)
            .arg("-h")
            .status()
            .unwrap()
            .success()
    );
    assert!(!std::process::Command::new(bin).status().unwrap().success());

    let proc = RabbitProc::start_tcp(Method::Blake3Aes128Gcm, Some(2)).unwrap();
    let client_addr = proc.client_addr;

    // Binding an already-occupied port must fail fast (not hang) and must not log passwords.
    let dir = support::temp_dir("cli-conflict").unwrap();
    let cfg_path = dir.join("conflict.toml");
    let secret = password_for(Method::Blake3Aes128Gcm);
    std::fs::write(
        &cfg_path,
        format!(
            "[[server]]\nlocal_addr = \"{}\"\npassword = \"{secret}\"\nmethod = \"2022-blake3-aes-128-gcm\"\n",
            proc.server_addr
        ),
    )
    .unwrap();
    let conflict = std::process::Command::new(bin)
        .env("RUST_LOG", "info")
        .args(["-c", cfg_path.to_str().unwrap()])
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(!conflict.status.success());
    let combined_log = format!(
        "{}{}",
        String::from_utf8_lossy(&conflict.stdout),
        String::from_utf8_lossy(&conflict.stderr),
    );
    assert!(
        !combined_log.contains(secret),
        "CLI logs must never leak password/PSK"
    );

    awak::block_on(timeout(SMOKE_TIMEOUT, async {
        let (target, target_addr) = bind_tcp_listener()?;
        let dial = async {
            let sock = TcpStream::connect(client_addr).await?;
            send_http_request(sock, target_addr, true, b"cli-ping", b"cli-pong").await
        };
        try_join(serve_http_echo(target, b"cli-ping", b"cli-pong"), dial).await?;
        Ok::<(), io::Error>(())
    }))
    .unwrap()
    .unwrap();
}

#[test]
fn tcp_only_listener_rejects_udp_associate() {
    awak::block_on(async {
        timeout(SMOKE_TIMEOUT, async {
            let client_port = reserve_tcp()?;
            let client_addr = client_port.local_addr()?;

            let client = Client::new(&config::Client {
                local_addr: client_addr,
                server_addr: "127.0.0.1:9000".parse().unwrap(),
                password: password_for(Method::Blake3Aes128Gcm).to_owned(),
                method: Method::Blake3Aes128Gcm,
                mode: Mode::TcpOnly,
                udp_associate_addr: None,
            })?;

            drop(client_port);
            let client_fut = pin!(client.serve());
            let check_fut = async {
                awak::time::delay_for(Duration::from_millis(10)).await;
                let mut udp_req = TcpStream::connect(client_addr).await?;
                assert_eq!(
                    socks5_udp_associate(&mut udp_req).await.unwrap_err().kind(),
                    io::ErrorKind::Unsupported
                );
                Ok(())
            };

            match select(client_fut, pin!(check_fut)).await {
                Either::Right((res, _)) => res,
                Either::Left((res, _)) => Err(io::Error::other(format!(
                    "service exited unexpectedly: {res:?}"
                ))),
            }
        })
        .await?
    })
    .unwrap();
}

#[test]
fn invalid_aead2022_psk_fails_synchronously_in_new() {
    let bad_client = config::Client {
        local_addr: "127.0.0.1:0".parse().unwrap(),
        server_addr: "127.0.0.1:9000".parse().unwrap(),
        password: "not-a-valid-16b-psk".to_owned(),
        method: Method::Blake3Aes128Gcm,
        mode: Mode::TcpOnly,
        udp_associate_addr: None,
    };
    assert!(Client::new(&bad_client).is_err());

    let bad_server = config::Server {
        local_addr: "127.0.0.1:0".parse().unwrap(),
        password: "short".to_owned(),
        method: Method::Blake3Aes256Gcm,
        mode: Mode::TcpOnly,
    };
    assert!(Server::new(&bad_server).is_err());
}

#[test]
fn aead2022_tcp_wire_replay_is_rejected_by_server() {
    awak::block_on(timeout(SMOKE_TIMEOUT, async {
        let method = Method::Blake3Aes128Gcm;
        let password = password_for(method).to_owned();

        let (origin_listener, origin_addr) = bind_tcp_listener()?;
        let origin_hits = Arc::new(AtomicUsize::new(0));
        let origin_hits_bg = Arc::clone(&origin_hits);
        let _origin_task = awak::spawn(async move {
            loop {
                let Ok((mut s, _)) = origin_listener.accept().await else {
                    break;
                };
                origin_hits_bg.fetch_add(1, Ordering::SeqCst);
                awak::spawn(async move {
                    let mut buf = [0u8; 64];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let _ = s.write_all(&buf[..n]).await;
                })
                .detach();
            }
        });

        let server_port = reserve_tcp()?;
        let server_addr = server_port.local_addr()?;
        let (tap_listener, tap_addr) = bind_tcp_listener()?;
        let client_port = reserve_tcp()?;
        let client_addr = client_port.local_addr()?;

        let server = Server::new(&config::Server {
            local_addr: server_addr,
            password: password.clone(),
            method,
            mode: Mode::TcpOnly,
        })?;
        let client = Client::new(&config::Client {
            local_addr: client_addr,
            server_addr: SocketAddr::V4(tap_addr),
            password,
            method,
            mode: Mode::TcpOnly,
            udp_associate_addr: None,
        })?;

        let srv_fut = pin!(async {
            drop(server_port);
            server.serve().await
        });
        let cli_fut = pin!(async {
            drop(client_port);
            client.serve().await
        });
        let services = select(srv_fut, cli_fut);

        let check_fut = async {
            awak::time::delay_for(Duration::from_millis(15)).await;

            // Tap one authentic client -> server TCP stream while forwarding both directions.
            let captured_task = awak::spawn(async move {
                let (c, _) = tap_listener.accept().await?;
                let s = TcpStream::connect(server_addr).await?;
                let (mut cr, mut cw) = c.split();
                let (mut sr, mut sw) = s.split();
                let mut captured = Vec::new();
                let c2s = async {
                    let mut buf = [0u8; 4096];
                    loop {
                        let n = cr.read(&mut buf).await?;
                        if n == 0 {
                            let _ = sw.close().await;
                            break;
                        }
                        captured.extend_from_slice(&buf[..n]);
                        sw.write_all(&buf[..n]).await?;
                    }
                    Ok::<_, io::Error>(captured)
                };
                let s2c = futures_util::io::copy(&mut sr, &mut cw);
                let (recorded, _) = try_join(c2s, s2c).await?;
                Ok::<_, io::Error>(recorded)
            });

            let mut socks = TcpStream::connect(client_addr).await?;
            socks5_connect(&mut socks, origin_addr).await?;
            socks.write_all(b"once-only").await?;
            let mut reply = [0u8; 9];
            socks.read_exact(&mut reply).await?;
            assert_eq!(&reply, b"once-only");
            drop(socks);

            let recorded_wire = captured_task.await?;
            assert!(!recorded_wire.is_empty());
            assert_eq!(origin_hits.load(Ordering::SeqCst), 1);

            // Replay the exact captured encrypted stream to the server: must get EOF with 0 reply bytes
            // and must NEVER dial `origin_listener` a second time.
            let mut attacker = TcpStream::connect(server_addr).await?;
            attacker.write_all(&recorded_wire).await?;
            attacker.flush().await?;
            let mut attacker_resp = Vec::new();
            let _ = attacker.read_to_end(&mut attacker_resp).await;
            assert!(attacker_resp.is_empty());
            assert_eq!(origin_hits.load(Ordering::SeqCst), 1);

            Ok::<_, io::Error>(())
        };

        match select(services, pin!(check_fut)).await {
            Either::Right((res, _)) => res,
            Either::Left(_) => Err(io::Error::other("service exited early")),
        }
    }))
    .unwrap()
    .unwrap();
}

fn check_bulk(method: Method, transfer: Transfer) {
    let mut upload = vec![0; BULK_BODY_SIZE];
    let mut download = vec![0; BULK_BODY_SIZE];
    let mut rng = StdRng::seed_from_u64(42);
    rng.fill_bytes(&mut upload);
    rng.fill_bytes(&mut download);

    for frontend in [Frontend::Http, Frontend::Socks5] {
        check_relay(method, frontend, transfer, &upload, &download, BULK_TIMEOUT);
    }
}

fn check_relay(
    method: Method,
    frontend: Frontend,
    transfer: Transfer,
    upload: &[u8],
    download: &[u8],
    deadline: Duration,
) {
    let result = awak::block_on(timeout(
        deadline,
        run_relay(method, frontend, transfer, upload, download),
    ));
    match result {
        Ok(Ok(())) => {}
        Ok(Err(err)) => panic!("{method:?} {frontend:?} {transfer:?} relay failed: {err}"),
        Err(_) => panic!("{method:?} {frontend:?} {transfer:?} relay timed out"),
    }
}

async fn run_relay(
    method: Method,
    frontend: Frontend,
    transfer: Transfer,
    upload: &[u8],
    download: &[u8],
) -> io::Result<()> {
    let (target, target_addr) = bind_tcp_listener()?;
    let relay_port = reserve_tcp()?;
    let local_port = reserve_tcp()?;
    let relay_addr = relay_port.local_addr()?;
    let local_addr = local_port.local_addr()?;
    let password = password_for(method).to_owned();

    let server = Server::new(&config::Server {
        local_addr: relay_addr,
        password: password.clone(),
        method,
        mode: Mode::TcpOnly,
    })?;
    let client = Client::new(&config::Client {
        local_addr,
        server_addr: relay_addr,
        password,
        method,
        mode: Mode::TcpOnly,
        udp_associate_addr: None,
    })?;

    let relay = pin!(async {
        drop(relay_port);
        server.serve().await
    });
    let proxy = pin!(async {
        drop(local_port);
        client.serve().await
    });
    let services = select(relay, proxy);

    let round_trip = async {
        match transfer {
            Transfer::RequestResponse => {
                let dial = async {
                    let socket = TcpStream::connect(local_addr).await?;
                    send_http_request(
                        socket,
                        target_addr,
                        matches!(frontend, Frontend::Socks5),
                        upload,
                        download,
                    )
                    .await
                };
                try_join(serve_http_echo(target, upload, download), dial).await
            }
            Transfer::FullDuplex => {
                let serve_tunnel = async {
                    let (socket, _) = target.accept().await?;
                    exchange_duplex(BufReader::new(socket), download, upload).await
                };
                let use_tunnel = async {
                    let socket = connect_tunnel(local_addr, target_addr, frontend).await?;
                    exchange_duplex(socket, upload, download).await
                };
                try_join(serve_tunnel, use_tunnel).await
            }
        }
    };

    match select(services, pin!(round_trip)).await {
        Either::Left((Either::Left((result, _)), _)) => {
            result.and_then(|()| Err(io::Error::other("server stopped before round trip")))
        }
        Either::Left((Either::Right((result, _)), _)) => {
            result.and_then(|()| Err(io::Error::other("client stopped before round trip")))
        }
        Either::Right((result, _)) => result.map(|((), ())| ()),
    }
}

async fn connect_tunnel(
    local_addr: SocketAddr,
    target_addr: impl Into<SocketAddr>,
    frontend: Frontend,
) -> io::Result<BufReader<TcpStream>> {
    let target_addr = target_addr.into();
    let mut socket = TcpStream::connect(local_addr).await?;
    match frontend {
        Frontend::Http => {
            let request = format!("CONNECT {target_addr} HTTP/1.1\r\nHost: {target_addr}\r\n\r\n");
            socket.write_all(request.as_bytes()).await?;
            let mut reader = BufReader::new(socket);
            check_headers(&mut reader, "HTTP/1.1 200 OK\r\n").await?;
            Ok(reader)
        }
        Frontend::Socks5 => {
            socks5_connect(&mut socket, target_addr).await?;
            Ok(BufReader::new(socket))
        }
    }
}

#[test]
fn ipv6_and_dual_stack_tcp_relay() {
    awak::block_on(timeout(SMOKE_TIMEOUT, async {
        let method = Method::Blake3Aes128Gcm;
        let password = password_for(method).to_owned();
        let (srv_res, srv_bind) = reserve_dual_stack()?;
        let (cli_res, cli_bind) = reserve_dual_stack()?;
        let srv_v6 = SocketAddr::from((Ipv6Addr::LOCALHOST, srv_bind.port()));
        let cli_v6 = SocketAddr::from((Ipv6Addr::LOCALHOST, cli_bind.port()));
        let cli_v4 = SocketAddr::from((Ipv4Addr::LOCALHOST, cli_bind.port()));

        let server = Server::new(&config::Server {
            local_addr: srv_bind,
            password: password.clone(),
            method,
            mode: Mode::TcpOnly,
        })?;
        let client = Client::new(&config::Client {
            local_addr: cli_bind,
            server_addr: srv_v6,
            password,
            method,
            mode: Mode::TcpOnly,
            udp_associate_addr: None,
        })?;

        let srv_fut = pin!(async {
            drop(srv_res);
            server.serve().await
        });
        let cli_fut = pin!(async {
            drop(cli_res);
            client.serve().await
        });
        let services = select(srv_fut, cli_fut);

        let check_fut = async {
            awak::time::delay_for(Duration::from_millis(15)).await;
            let upload = b"ipv6-upload-payload";
            let download = b"ipv6-download-payload";

            // 1. IPv6 HTTP forward proxy -> IPv6 upstream.
            let (listener_v6, target_v6) = bind_tcp_listener_v6()?;
            try_join(serve_http_echo(listener_v6, upload, download), async {
                let conn = TcpStream::connect(cli_v6).await?;
                send_http_request(conn, target_v6, false, upload, download).await
            })
            .await?;

            // 2. IPv6 SOCKS5 CONNECT (ATYP_IPV6) -> IPv6 upstream.
            let (listener_v6, target_v6) = bind_tcp_listener_v6()?;
            try_join(serve_http_echo(listener_v6, upload, download), async {
                let conn = TcpStream::connect(cli_v6).await?;
                send_http_request(conn, target_v6, true, upload, download).await
            })
            .await?;

            // 3. IPv6 HTTP CONNECT tunnel (`CONNECT [::1]:port`) -> IPv6 upstream.
            let (listener_v6, target_v6) = bind_tcp_listener_v6()?;
            try_join(
                async {
                    let (sock, _) = listener_v6.accept().await?;
                    exchange_duplex(BufReader::new(sock), download, upload).await
                },
                async {
                    let tunnel = connect_tunnel(cli_v6, target_v6, Frontend::Http).await?;
                    exchange_duplex(tunnel, upload, download).await
                },
            )
            .await?;

            // 4. Dual-stack listener (`[::]:port`) also accepts IPv4 clients (`127.0.0.1:port`).
            let (listener_v4, target_v4) = bind_tcp_listener()?;
            try_join(serve_http_echo(listener_v4, upload, download), async {
                let conn = TcpStream::connect(cli_v4).await?;
                send_http_request(conn, target_v4, true, upload, download).await
            })
            .await?;

            Ok::<(), io::Error>(())
        };

        match select(services, pin!(check_fut)).await {
            Either::Right((res, _)) => res,
            Either::Left(_) => Err(io::Error::other("service exited early")),
        }
    }))
    .unwrap()
    .unwrap();
}

async fn exchange_duplex(
    socket: BufReader<TcpStream>,
    outgoing: &[u8],
    incoming: &[u8],
) -> io::Result<()> {
    let (mut reader, mut writer) = socket.split();
    let (out_first, out_rest) = outgoing.split_at(outgoing.len() / 2);
    let (in_first, in_rest) = incoming.split_at(incoming.len() / 2);

    try_join(
        writer.write_all(out_first),
        check_payload(&mut reader, in_first),
    )
    .await?;

    try_join(
        async {
            writer.write_all(out_rest).await?;
            writer.close().await
        },
        async {
            check_payload(&mut reader, in_rest).await?;
            assert_eq!(reader.read(&mut [0]).await?, 0, "unexpected tunnel data");
            Ok(())
        },
    )
    .await?;
    Ok(())
}
