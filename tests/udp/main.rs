#[path = "../support/rabbit.rs"]
mod rabbit_proc;
#[path = "../support/mod.rs"]
mod support;

use std::io;
use std::net::{SocketAddr, SocketAddrV4};
use std::pin::pin;
use std::time::Duration;

use awak::net::{TcpStream, UdpSocket};
use awak::time::timeout;
use futures_util::future::{Either, select, try_join, try_join_all};
use rabbit::addr::Address;
use rabbit::cipher::{Key, Method};
use rabbit::config::{self, Addr, Transport};
use rabbit::server::Server;
use rabbit::udp::legacy;
use rabbit::udp::sip022::Sip022;
use rabbit_proc::RabbitProc;
use rand::{Rng, SeedableRng, rngs::StdRng};

use support::{
    LOOPBACK, METHODS, UdpEcho, bind_tcp_listener, password_for, reserve_udp, send_http_request,
    serve_http_echo,
};

const TEST_TIMEOUT: Duration = Duration::from_secs(15);

#[test]
fn udp_loopback_across_cipher_families() {
    let echo = UdpEcho::start().unwrap();

    for &method in METHODS {
        awak::block_on(async {
            timeout(TEST_TIMEOUT, run_udp_round_trip(method, echo.addr))
                .await
                .unwrap_or_else(|_| panic!("{method:?} UDP test timed out"))
                .unwrap_or_else(|e| panic!("{method:?} UDP test failed: {e}"));
        });
    }
}

#[test]
fn udp_large_datagrams_across_cipher_families() {
    let echo = UdpEcho::start().unwrap();
    let target = Address::Socket(echo.addr);

    for method in [
        Method::Aes128Ctr,
        Method::Aes256Gcm,
        Method::Blake3Aes256Gcm,
        Method::Blake3ChaCha20Poly1305,
    ] {
        awak::block_on(timeout(TEST_TIMEOUT, async {
            let port = reserve_udp()?;
            let server_addr = port.local_addr()?;
            let password = password_for(method);
            let key = Key::new(method, password)?;

            let server = Server::new(&config::Server {
                local_addr: Addr::Socket(server_addr),
                password: password.to_owned(),
                method,
                transport: Transport::Packet,
            })?;

            let serve_fut = pin!(async {
                drop(port);
                server.serve().await
            });

            let check_fut = async {
                let sock = bind_connected_client(server_addr).await?;
                let mut sip = Sip022::from_key(&key)?;
                let mut recv_buf = vec![0u8; 65_536];
                let mut rng = StdRng::seed_from_u64(7);

                for (idx, size) in [48 * 1024usize, 60 * 1024].into_iter().enumerate() {
                    let mut payload = vec![0u8; size];
                    rng.fill_bytes(&mut payload);
                    let wire = match &mut sip {
                        Some(codec) => {
                            codec.seal_client(0x9001, idx as u64 + 1, &target, &payload)?
                        }
                        None => legacy::seal(&key, &target, &payload)?,
                    };
                    sock.send(&wire).await?;
                    let n = sock.recv(&mut recv_buf).await?;
                    let decoded = match &mut sip {
                        Some(codec) => codec.open_server(&recv_buf[..n])?.payload,
                        None => legacy::open(&key, &recv_buf[..n])?.1,
                    };
                    assert_eq!(&decoded[..], &payload[..], "{method:?} size={size}");
                }
                Ok::<(), io::Error>(())
            };

            match select(serve_fut, pin!(check_fut)).await {
                Either::Right((res, _)) => res,
                Either::Left((res, _)) => {
                    res.and_then(|()| Err(io::Error::other("server stopped early")))
                }
            }
        }))
        .unwrap()
        .unwrap();
    }
}

#[test]
fn udp_multi_peer_concurrent_high_volume() {
    const PEERS: usize = 16;
    const PACKETS_PER_PEER: usize = 100;

    let echo = UdpEcho::start().unwrap();
    let target = Address::Socket(echo.addr);

    for method in [Method::Aes128Gcm, Method::Blake3Aes128Gcm] {
        awak::block_on(timeout(TEST_TIMEOUT, async {
            let port = reserve_udp()?;
            let server_addr = port.local_addr()?;
            let password = password_for(method);
            let key = Key::new(method, password)?;

            let server = Server::new(&config::Server {
                local_addr: Addr::Socket(server_addr),
                password: password.to_owned(),
                method,
                transport: Transport::Packet,
            })?;

            let serve_fut = pin!(async {
                drop(port);
                server.serve().await
            });

            let check_fut = async {
                awak::time::delay_for(Duration::from_millis(5)).await;
                try_join_all((0..PEERS).map(|peer_idx| {
                    let key = key.clone();
                    let target = target.clone();
                    async move {
                        let sock = UdpSocket::bind(SocketAddr::from(LOOPBACK))?;
                        sock.connect(server_addr)?;
                        let mut sip = Sip022::from_key(&key)?;
                        let mut recv_buf = vec![0u8; 4096];
                        let session_id = 0x5000 + peer_idx as u64;

                        for seq in 0..PACKETS_PER_PEER {
                            let mut payload = vec![0u8; 1024];
                            payload[0..4].copy_from_slice(&(peer_idx as u32).to_be_bytes());
                            payload[4..8].copy_from_slice(&(seq as u32).to_be_bytes());
                            for (i, b) in payload[8..].iter_mut().enumerate() {
                                *b = ((peer_idx + seq + i) & 0xff) as u8;
                            }

                            let wire = match &mut sip {
                                Some(codec) => codec.seal_client(
                                    session_id,
                                    seq as u64 + 1,
                                    &target,
                                    &payload,
                                )?,
                                None => legacy::seal(&key, &target, &payload)?,
                            };
                            sock.send(&wire).await?;
                            let n = sock.recv(&mut recv_buf).await?;
                            let decoded = match &mut sip {
                                Some(codec) => codec.open_server(&recv_buf[..n])?.payload,
                                None => legacy::open(&key, &recv_buf[..n])?.1,
                            };
                            assert_eq!(&decoded[..], &payload[..]);
                        }
                        Ok::<(), io::Error>(())
                    }
                }))
                .await?;
                Ok::<(), io::Error>(())
            };

            match select(serve_fut, pin!(check_fut)).await {
                Either::Right((res, _)) => res,
                Either::Left((res, _)) => {
                    res.and_then(|()| Err(io::Error::other("server stopped early")))
                }
            }
        }))
        .unwrap()
        .unwrap();
    }
}

#[test]
fn udp_sessions_keep_isolated_upstream_sockets_and_reject_replays() {
    let echo = UdpEcho::start().unwrap();
    let target = Address::Socket(echo.addr);

    awak::block_on(async {
        timeout(TEST_TIMEOUT, async {
            let port = reserve_udp()?;
            let server_addr = port.local_addr()?;
            let password = password_for(Method::Blake3Aes128Gcm);
            let key = Key::new(Method::Blake3Aes128Gcm, password)?;

            let server = Server::new(&config::Server {
                local_addr: Addr::Socket(server_addr),
                password: password.to_owned(),
                method: Method::Blake3Aes128Gcm,
                transport: Transport::Packet,
            })?;

            let serve_fut = pin!(async {
                drop(port);
                server.serve().await
            });

            let check_fut = async {
                let sock_a = bind_connected_client(server_addr).await?;
                let sock_b = bind_connected_client(server_addr).await?;
                let mut codec_a = Sip022::new(key.method(), key.as_bytes())?;
                let mut codec_b = Sip022::new(key.method(), key.as_bytes())?;

                // Distinct client sessions must receive distinct upstream UDP ports.
                let pkt_a1 = codec_a.seal_client(0x1001, 1, &target, b"what-port")?;
                let pkt_b1 = codec_b.seal_client(0x2002, 1, &target, b"what-port")?;
                sock_a.send(&pkt_a1).await?;
                sock_b.send(&pkt_b1).await?;

                let mut buf = vec![0u8; 2048];
                let na = sock_a.recv(&mut buf).await?;
                let rep_a = codec_a.open_server(&buf[..na])?;
                let nb = sock_b.recv(&mut buf).await?;
                let rep_b = codec_b.open_server(&buf[..nb])?;

                assert_eq!(rep_a.client_session_id, 0x1001);
                assert_eq!(rep_b.client_session_id, 0x2002);
                assert_eq!(rep_a.payload.len(), 2);
                assert_eq!(rep_b.payload.len(), 2);
                assert_ne!(
                    rep_a.payload, rep_b.payload,
                    "distinct sessions shared the same upstream UDP port"
                );

                // Replaying packet_id = 1 must be dropped without producing a reply.
                sock_a.send(&pkt_a1).await?;
                assert!(
                    timeout(Duration::from_millis(150), sock_a.recv(&mut buf))
                        .await
                        .is_err(),
                    "replayed SIP022 datagram produced an unexpected reply"
                );

                // Next packet_id = 2 on the same session must still succeed.
                let pkt_a2 = codec_a.seal_client(0x1001, 2, &target, b"after-replay")?;
                sock_a.send(&pkt_a2).await?;
                let n2 = sock_a.recv(&mut buf).await?;
                let rep_a2 = codec_a.open_server(&buf[..n2])?;
                assert_eq!(&rep_a2.payload[..], b"after-replay");
                assert_eq!(rep_a2.packet_id, 2);
                Ok::<(), io::Error>(())
            };

            match select(serve_fut, pin!(check_fut)).await {
                Either::Right((res, _)) => res,
                Either::Left((res, _)) => {
                    res.and_then(|()| Err(io::Error::other("server stopped early")))
                }
            }
        })
        .await
        .unwrap()
        .unwrap();
    });
}

#[test]
fn udp_corrupt_and_wrong_key_packets_are_dropped_without_disrupting_valid_peers() {
    let echo = UdpEcho::start().unwrap();
    let target = Address::Socket(echo.addr);

    for (method, wrong_pass) in [
        (Method::Aes128Gcm, "wrong-password"),
        (Method::Blake3Aes128Gcm, "AAAAAAAAAAAAAAAAAAAAAA=="),
    ] {
        awak::block_on(timeout(TEST_TIMEOUT, async {
            let port = reserve_udp()?;
            let server_addr = port.local_addr()?;
            let password = password_for(method);
            let good_key = Key::new(method, password)?;
            let bad_key = Key::new(method, wrong_pass)?;

            let server = Server::new(&config::Server {
                local_addr: Addr::Socket(server_addr),
                password: password.to_owned(),
                method,
                transport: Transport::Packet,
            })?;

            let serve_fut = pin!(async {
                drop(port);
                server.serve().await
            });

            let check_fut = async {
                let good_sock = bind_connected_client(server_addr).await?;
                let bad_sock = bind_connected_client(server_addr).await?;
                let mut good_sip = Sip022::from_key(&good_key)?;
                let mut bad_sip = Sip022::from_key(&bad_key)?;

                // Send truncated, random garbage, and wrong-key datagrams.
                bad_sock.send(&[0x01, 0x02, 0x03]).await?;
                bad_sock.send(&[0xff; 64]).await?;
                let wrong_wire = match &mut bad_sip {
                    Some(codec) => codec.seal_client(0xbad1, 1, &target, b"bad")?,
                    None => legacy::seal(&bad_key, &target, b"bad")?,
                };
                bad_sock.send(&wrong_wire).await?;

                let mut buf = vec![0u8; 2048];
                assert!(
                    timeout(Duration::from_millis(100), bad_sock.recv(&mut buf))
                        .await
                        .is_err(),
                    "corrupt/wrong-key UDP packets must be dropped"
                );

                // Valid peer must still get immediate replies.
                let good_wire = match &mut good_sip {
                    Some(codec) => codec.seal_client(0x600d, 1, &target, b"still-alive")?,
                    None => legacy::seal(&good_key, &target, b"still-alive")?,
                };
                good_sock.send(&good_wire).await?;
                let n = good_sock.recv(&mut buf).await?;
                let decoded = match &mut good_sip {
                    Some(codec) => codec.open_server(&buf[..n])?.payload,
                    None => legacy::open(&good_key, &buf[..n])?.1,
                };
                assert_eq!(&decoded[..], b"still-alive");
                Ok::<(), io::Error>(())
            };

            match select(serve_fut, pin!(check_fut)).await {
                Either::Right((res, _)) => res,
                Either::Left((res, _)) => {
                    res.and_then(|()| Err(io::Error::other("server stopped early")))
                }
            }
        }))
        .unwrap()
        .unwrap();
    }
}

#[test]
fn both_transport_serves_concurrent_tcp_and_udp_traffic() {
    let echo = UdpEcho::start().unwrap();
    let udp_target = Address::Socket(echo.addr);
    let method = Method::Blake3Aes256Gcm;
    let proc = RabbitProc::start_both(method, echo.addr, Some(2)).unwrap();
    let client_addr = proc.client_addr.unwrap();
    let server_addr = proc.server_addr;

    let mut tcp_upload = vec![0u8; 4 * 1024 * 1024 + 13];
    let mut tcp_download = vec![0u8; 4 * 1024 * 1024 + 19];
    let mut rng = StdRng::seed_from_u64(123);
    rng.fill_bytes(&mut tcp_upload);
    rng.fill_bytes(&mut tcp_download);

    awak::block_on(timeout(TEST_TIMEOUT, async {
        let (tcp_target, tcp_target_addr): (_, SocketAddrV4) = bind_tcp_listener()?;
        let key = Key::new(method, password_for(method))?;

        let tcp_work = async {
            let dial_tcp = async {
                let sock = TcpStream::connect(client_addr).await?;
                send_http_request(sock, tcp_target_addr, true, &tcp_upload, &tcp_download).await
            };
            try_join(
                serve_http_echo(tcp_target, &tcp_upload, &tcp_download),
                dial_tcp,
            )
            .await
        };

        let udp_work = async {
            let udp_sock = UdpSocket::bind(SocketAddr::from(LOOPBACK))?;
            udp_sock.connect(server_addr)?;
            let mut sip = Sip022::new(key.method(), key.as_bytes())?;
            let mut buf = vec![0u8; 4096];

            for seq in 1..=200u64 {
                let msg = format!("both-udp-packet-{seq:04}");
                let pkt = sip.seal_client(0x99, seq, &udp_target, msg.as_bytes())?;
                udp_sock.send(&pkt).await?;
                let n = udp_sock.recv(&mut buf).await?;
                let rep = sip.open_server(&buf[..n])?;
                assert_eq!(&rep.payload[..], msg.as_bytes());
            }
            Ok::<(), io::Error>(())
        };

        let (((), ()), ()) = try_join(tcp_work, udp_work).await?;
        Ok::<(), io::Error>(())
    }))
    .unwrap()
    .unwrap();
}

async fn run_udp_round_trip(method: Method, echo_addr: SocketAddr) -> io::Result<()> {
    let port = reserve_udp()?;
    let server_addr = port.local_addr()?;
    let password = password_for(method);
    let key = Key::new(method, password)?;
    let target = Address::Socket(echo_addr);

    let server = Server::new(&config::Server {
        local_addr: Addr::Socket(server_addr),
        password: password.to_owned(),
        method,
        transport: Transport::Packet,
    })?;

    let serve_fut = pin!(async {
        drop(port);
        server.serve().await
    });

    let check_fut = async {
        let sock = bind_connected_client(server_addr).await?;
        let mut sip = Sip022::from_key(&key)?;
        let mut recv_buf = vec![0u8; 65_536];

        for (idx, size) in [0usize, 1, 1400, 16_384, 32_000].into_iter().enumerate() {
            let payload: Vec<u8> = (0..size).map(|i| ((i + idx) % 251) as u8).collect();
            let wire = match &mut sip {
                Some(codec) => codec.seal_client(0x7777, idx as u64 + 1, &target, &payload)?,
                None => legacy::seal(&key, &target, &payload)?,
            };

            sock.send(&wire).await?;
            let n = sock.recv(&mut recv_buf).await?;
            let decoded = match &mut sip {
                Some(codec) => codec.open_server(&recv_buf[..n])?.payload,
                None => legacy::open(&key, &recv_buf[..n])?.1,
            };
            assert_eq!(&decoded[..], &payload[..]);
        }

        // Also test Domain("127.0.0.1", port) target path through UDP relay.
        let domain_target = Address::Domain("127.0.0.1".to_owned(), echo_addr.port());
        let wire = match &mut sip {
            Some(codec) => codec.seal_client(0x7777, 100, &domain_target, b"domain-echo")?,
            None => legacy::seal(&key, &domain_target, b"domain-echo")?,
        };
        sock.send(&wire).await?;
        let n = sock.recv(&mut recv_buf).await?;
        let decoded = match &mut sip {
            Some(codec) => codec.open_server(&recv_buf[..n])?.payload,
            None => legacy::open(&key, &recv_buf[..n])?.1,
        };
        assert_eq!(&decoded[..], b"domain-echo");

        Ok::<(), io::Error>(())
    };

    match select(serve_fut, pin!(check_fut)).await {
        Either::Right((res, _)) => res,
        Either::Left((res, _)) => res.and_then(|()| Err(io::Error::other("server stopped early"))),
    }
}

async fn bind_connected_client(server_addr: SocketAddr) -> io::Result<UdpSocket> {
    // Yield once so the pinned server future binds its UDP socket first.
    awak::time::delay_for(Duration::from_millis(5)).await;
    let sock = UdpSocket::bind(SocketAddr::from(LOOPBACK))?;
    sock.connect(server_addr)?;
    Ok(sock)
}
