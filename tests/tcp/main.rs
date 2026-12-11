#[path = "../support/rabbit.rs"]
mod rabbit_proc;
#[path = "../support/mod.rs"]
mod support;

use std::io;
use std::net::{SocketAddr, SocketAddrV4};
use std::pin::pin;
use std::time::Duration;

use awak::net::{TcpStream, UnixStream};
use awak::time::timeout;
use futures_util::future::{Either, select, try_join, try_join_all};
use futures_util::io::BufReader;
use futures_util::{AsyncReadExt, AsyncWriteExt};
use rabbit::cipher::Method;
use rabbit::client::Client;
use rabbit::config::{self, Addr, Transport};
use rabbit::server::Server;
use rabbit_proc::RabbitProc;
use rand::{Rng, SeedableRng, rngs::StdRng};

use support::{
    METHODS, TempUnixPath, bind_tcp_listener, check_headers, check_payload, password_for,
    reserve_tcp, send_http_request, serve_http_echo, socks5_connect,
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
            local_addr: Addr::Socket(relay_addr),
            password: password.clone(),
            method,
            transport: Transport::Stream,
        })?;
        let client = Client::new(&config::Client {
            local_addr: Addr::Socket(local_addr),
            server_addr: relay_addr,
            password,
            method,
        })?;

        let relay = pin!(async {
            drop(relay_port);
            server.serve().await
        });
        let proxy = pin!(async {
            drop(local_port);
            client.listen().await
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
            local_addr: Addr::Socket(relay_addr),
            password: good_password.clone(),
            method,
            transport: Transport::Stream,
        })?;
        let good_client = Client::new(&config::Client {
            local_addr: Addr::Socket(good_client_addr),
            server_addr: relay_addr,
            password: good_password,
            method,
        })?;
        let bad_client = Client::new(&config::Client {
            local_addr: Addr::Socket(bad_client_addr),
            server_addr: relay_addr,
            password: bad_password,
            method,
        })?;

        let relay = pin!(async {
            drop(relay_port);
            server.serve().await
        });
        let good_fut = pin!(async {
            drop(good_client_port);
            good_client.listen().await
        });
        let bad_fut = pin!(async {
            drop(bad_client_port);
            bad_client.listen().await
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
    let proc = RabbitProc::start_tcp(Method::Blake3Aes128Gcm, Some(2)).unwrap();
    let client_addr = proc.client_addr.unwrap();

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
fn unix_domain_socket_listener_relays_traffic() {
    let sock_client = TempUnixPath::new("client");
    let sock_server = TempUnixPath::new("server");

    awak::block_on(async {
        timeout(SMOKE_TIMEOUT, async {
            let (target, target_addr) = bind_tcp_listener()?;
            let server_port = reserve_tcp()?;
            let server_addr = server_port.local_addr()?;

            let server = Server::new(&config::Server {
                local_addr: Addr::Socket(server_addr),
                password: password_for(Method::Blake3Aes128Gcm).to_owned(),
                method: Method::Blake3Aes128Gcm,
                transport: Transport::Stream,
            })?;
            let client = Client::new(&config::Client {
                local_addr: Addr::Path(sock_client.path().to_path_buf()),
                server_addr,
                password: password_for(Method::Blake3Aes128Gcm).to_owned(),
                method: Method::Blake3Aes128Gcm,
            })?;

            // Also verify Server::new accepts Unix stream path and rejects UDP on Unix path.
            assert!(
                Server::new(&config::Server {
                    local_addr: Addr::Path(sock_server.path().to_path_buf()),
                    password: "password".to_owned(),
                    method: Method::Aes128Gcm,
                    transport: Transport::Stream,
                })
                .is_ok()
            );
            assert!(
                Server::new(&config::Server {
                    local_addr: Addr::Path(sock_server.path().to_path_buf()),
                    password: "password".to_owned(),
                    method: Method::Aes128Gcm,
                    transport: Transport::Packet,
                })
                .is_err()
            );

            drop(server_port);
            let server_fut = pin!(server.serve());
            let client_fut = pin!(client.listen());
            let services = select(server_fut, client_fut);

            let round_trip = async {
                let echo_fut = serve_http_echo(target, b"unix-ping", b"unix-pong");
                let dial_fut = async {
                    let mut stream = loop {
                        match UnixStream::connect(sock_client.path()).await {
                            Ok(s) => break s,
                            Err(_) => awak::time::delay_for(Duration::from_millis(10)).await,
                        }
                    };
                    socks5_connect(&mut stream, target_addr).await?;
                    let req = format!(
                        "POST /echo HTTP/1.1\r\nHost: {target_addr}\r\n\
                         Content-Length: 9\r\nConnection: close\r\n\r\nunix-ping"
                    );
                    stream.write_all(req.as_bytes()).await?;
                    let mut reader = BufReader::new(stream);
                    check_headers(&mut reader, "HTTP/1.1 200 OK\r\n").await?;
                    check_payload(&mut reader, b"unix-pong").await
                };
                try_join(echo_fut, dial_fut).await
            };

            match select(services, pin!(round_trip)).await {
                Either::Right((res, _)) => res.map(|((), ())| ()),
                Either::Left(_) => Err(io::Error::other("service exited unexpectedly")),
            }
        })
        .await?
    })
    .unwrap();
}

#[test]
fn invalid_aead2022_psk_fails_synchronously_in_new() {
    let bad_client = config::Client {
        local_addr: Addr::Socket("127.0.0.1:0".parse().unwrap()),
        server_addr: "127.0.0.1:9000".parse().unwrap(),
        password: "not-a-valid-16b-psk".to_owned(),
        method: Method::Blake3Aes128Gcm,
    };
    assert!(Client::new(&bad_client).is_err());

    let bad_server = config::Server {
        local_addr: Addr::Socket("127.0.0.1:0".parse().unwrap()),
        password: "short".to_owned(),
        method: Method::Blake3Aes256Gcm,
        transport: Transport::Stream,
    };
    assert!(Server::new(&bad_server).is_err());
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
        local_addr: Addr::Socket(relay_addr),
        password: password.clone(),
        method,
        transport: Transport::Stream,
    })?;
    let client = Client::new(&config::Client {
        local_addr: Addr::Socket(local_addr),
        server_addr: relay_addr,
        password,
        method,
    })?;

    let relay = pin!(async {
        drop(relay_port);
        server.serve().await
    });
    let proxy = pin!(async {
        drop(local_port);
        client.listen().await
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
    target_addr: SocketAddrV4,
    frontend: Frontend,
) -> io::Result<BufReader<TcpStream>> {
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
