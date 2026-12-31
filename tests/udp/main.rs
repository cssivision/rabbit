#[path = "../support/mod.rs"]
mod support;

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
use std::pin::pin;
use std::sync::Mutex;
use std::time::Duration;

use awak::net::{TcpStream, UdpSocket};
use awak::time::timeout;
use cfg_if::cfg_if;
use futures_util::future::{Either, select, try_join, try_join_all};
use rabbit::addr::Address;
use rabbit::cipher::Method;
use rabbit::client::Client;
use rabbit::config::{self, Mode};
use rabbit::server::Server;
use rand::{Rng, SeedableRng, rngs::StdRng};
use support::rabbit::RabbitProc;
use support::{
    LOOPBACK, LOOPBACK_V6, METHODS, UdpEcho, bind_tcp_listener, password_for, reserve_both,
    reserve_dual_stack, reserve_tcp, reserve_udp, send_http_request, serve_http_echo,
    socks5_udp_associate, socks5_udp_pack, socks5_udp_unpack,
};

const TEST_TIMEOUT: Duration = Duration::from_secs(15);

// awak's executor/reactor is process-wide. These tests wait for individual UDP datagrams,
// so running independent block_on test runtimes in parallel can make them flaky.
static TEST_LOCK: Mutex<()> = Mutex::new(());

fn test_guard() -> std::sync::MutexGuard<'static, ()> {
    TEST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

cfg_if! {
    if #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))] {
        const RELAY_PAYLOAD_SIZES: &[usize] = &[0, 1, 1400, 4096, 8192];
        const LARGE_DATAGRAM_SIZES: &[usize] = &[4096, 8192];
    } else {
        const RELAY_PAYLOAD_SIZES: &[usize] = &[0, 1, 1400, 16_384, 32_000];
        const LARGE_DATAGRAM_SIZES: &[usize] = &[48 * 1024, 60 * 1024];
    }
}

#[test]
fn udp_relay_across_cipher_families_and_isolates_peers() {
    let _guard = test_guard();
    let echo = UdpEcho::start().unwrap();
    let echo_2 = UdpEcho::start().unwrap();
    let target = Address::Socket(echo.addr);
    let target_2 = Address::Socket(echo_2.addr);
    let domain_target = Address::Domain("127.0.0.1".to_owned(), echo.addr.port());

    for &method in METHODS {
        awak::block_on(timeout(TEST_TIMEOUT, async {
            let srv_port = reserve_udp()?;
            let server_addr = srv_port.local_addr()?;
            let (cli_tcp, cli_udp, client_addr) = reserve_both()?;
            let password = password_for(method).to_owned();

            let server = Server::new(&config::Server {
                local_addr: server_addr,
                password: password.clone(),
                method,
                mode: Mode::UdpOnly,
            })?;
            let client = Client::new(&config::Client {
                local_addr: client_addr,
                server_addr,
                password,
                method,
                mode: Mode::TcpAndUdp,
                udp_associate_addr: None,
            })?;

            let srv_fut = pin!(async {
                drop(srv_port);
                server.serve().await
            });
            let cli_fut = pin!(async {
                drop((cli_tcp, cli_udp));
                client.serve().await
            });
            let services = select(srv_fut, cli_fut);

            let check_fut = async {
                awak::time::delay_for(Duration::from_millis(10)).await;
                let mut ctrl = TcpStream::connect(client_addr).await?;
                let relay_addr = socks5_udp_associate(&mut ctrl).await?;
                assert_eq!(relay_addr, client_addr);

                let sock_a = bind_local_udp(relay_addr)?;
                let sock_b = bind_local_udp(relay_addr)?;
                let mut recv_buf = vec![0u8; 65_536];

                // Fragmented datagram (FRAG = 1) must be dropped without breaking subsequent packets.
                let mut frag = socks5_udp_pack(&target, b"fragment");
                frag[2] = 1;
                sock_a.send(&frag).await?;

                for (idx, &size) in RELAY_PAYLOAD_SIZES.iter().enumerate() {
                    let payload: Vec<u8> = (0..size).map(|i| ((i + idx) % 251) as u8).collect();
                    sock_a.send(&socks5_udp_pack(&target, &payload)).await?;
                    let n = sock_a.recv(&mut recv_buf).await?;
                    let (source, decoded) = socks5_udp_unpack(&recv_buf[..n])?;
                    assert_eq!(source, target);
                    assert_eq!(decoded, &payload[..]);
                }

                // Domain target encrypted end-to-end and resolved on the server.
                sock_a
                    .send(&socks5_udp_pack(&domain_target, b"domain-echo"))
                    .await?;
                let n = sock_a.recv(&mut recv_buf).await?;
                let (source, decoded) = socks5_udp_unpack(&recv_buf[..n])?;
                assert_eq!(source, target);
                assert_eq!(decoded, b"domain-echo");

                // Distinct local UDP peers get isolated upstream sockets, while a single peer
                // reuses the same Full-Cone NAT port across distinct upstream targets.
                let probe = socks5_udp_pack(&target, b"what-port");
                let probe_2 = socks5_udp_pack(&target_2, b"what-port");
                sock_a.send(&probe).await?;
                sock_b.send(&probe).await?;
                let na = sock_a.recv(&mut recv_buf).await?;
                let port_a = socks5_udp_unpack(&recv_buf[..na])?.1.to_vec();
                let nb = sock_b.recv(&mut recv_buf).await?;
                let port_b = socks5_udp_unpack(&recv_buf[..nb])?.1.to_vec();
                assert_eq!(port_a.len(), 2);
                assert_eq!(port_b.len(), 2);
                assert_ne!(port_a, port_b, "{method:?} shared upstream UDP port");

                sock_a.send(&probe_2).await?;
                let na_2 = sock_a.recv(&mut recv_buf).await?;
                let (src_2, port_a_2) = socks5_udp_unpack(&recv_buf[..na_2])?;
                assert_eq!(src_2, target_2);
                assert_eq!(
                    port_a, port_a_2,
                    "{method:?} allocated multiple ports for one session"
                );

                Ok::<(), io::Error>(())
            };

            match select(services, pin!(check_fut)).await {
                Either::Right((res, _)) => res,
                Either::Left(_) => Err(io::Error::other("service stopped early")),
            }
        }))
        .unwrap_or_else(|_| panic!("{method:?} UDP test timed out"))
        .unwrap_or_else(|e| panic!("{method:?} UDP test failed: {e}"));
    }
}

#[test]
fn udp_large_datagrams_across_cipher_families() {
    let _guard = test_guard();
    let echo = UdpEcho::start().unwrap();
    let target = Address::Socket(echo.addr);

    for method in [
        Method::Aes128Ctr,
        Method::Aes256Gcm,
        Method::Blake3Aes256Gcm,
        Method::Blake3ChaCha20Poly1305,
    ] {
        awak::block_on(timeout(TEST_TIMEOUT, async {
            let (srv_port, cli_port, server, client, client_addr) = setup_udp_pair(method)?;
            let srv_fut = pin!(async {
                drop(srv_port);
                server.serve().await
            });
            let cli_fut = pin!(async {
                drop(cli_port);
                client.serve().await
            });
            let services = select(srv_fut, cli_fut);

            let check_fut = async {
                awak::time::delay_for(Duration::from_millis(10)).await;
                let sock = bind_local_udp(client_addr)?;
                let mut recv_buf = vec![0u8; 65_536];
                let mut rng = StdRng::seed_from_u64(7);

                for &size in LARGE_DATAGRAM_SIZES {
                    let mut payload = vec![0u8; size];
                    rng.fill_bytes(&mut payload);
                    sock.send(&socks5_udp_pack(&target, &payload)).await?;
                    let n = sock.recv(&mut recv_buf).await?;
                    let (_, decoded) = socks5_udp_unpack(&recv_buf[..n])?;
                    assert_eq!(decoded, &payload[..], "{method:?} size={size}");
                }
                Ok::<(), io::Error>(())
            };

            match select(services, pin!(check_fut)).await {
                Either::Right((res, _)) => res,
                Either::Left(_) => Err(io::Error::other("service stopped early")),
            }
        }))
        .unwrap()
        .unwrap();
    }
}

#[test]
fn udp_multi_peer_concurrent_high_volume() {
    let _guard = test_guard();
    const PEERS: usize = 16;
    const PACKETS_PER_PEER: usize = 100;

    let echo = UdpEcho::start().unwrap();
    let target = Address::Socket(echo.addr);

    for method in [Method::Aes128Gcm, Method::Blake3Aes128Gcm] {
        awak::block_on(timeout(TEST_TIMEOUT, async {
            let (srv_port, cli_port, server, client, client_addr) = setup_udp_pair(method)?;
            let srv_fut = pin!(async {
                drop(srv_port);
                server.serve().await
            });
            let cli_fut = pin!(async {
                drop(cli_port);
                client.serve().await
            });
            let services = select(srv_fut, cli_fut);

            let check_fut = async {
                awak::time::delay_for(Duration::from_millis(10)).await;
                try_join_all((0..PEERS).map(|peer_idx| {
                    let target = target.clone();
                    async move {
                        let sock = bind_local_udp(client_addr)?;
                        let mut recv_buf = vec![0u8; 4096];

                        for seq in 0..PACKETS_PER_PEER {
                            let mut payload = vec![0u8; 1024];
                            payload[0..4].copy_from_slice(&(peer_idx as u32).to_be_bytes());
                            payload[4..8].copy_from_slice(&(seq as u32).to_be_bytes());
                            for (i, b) in payload[8..].iter_mut().enumerate() {
                                *b = ((peer_idx + seq + i) & 0xff) as u8;
                            }

                            sock.send(&socks5_udp_pack(&target, &payload)).await?;
                            let n = sock.recv(&mut recv_buf).await?;
                            let (_, decoded) = socks5_udp_unpack(&recv_buf[..n])?;
                            assert_eq!(decoded, &payload[..]);
                        }
                        Ok::<(), io::Error>(())
                    }
                }))
                .await?;
                Ok::<(), io::Error>(())
            };

            match select(services, pin!(check_fut)).await {
                Either::Right((res, _)) => res,
                Either::Left(_) => Err(io::Error::other("service stopped early")),
            }
        }))
        .unwrap()
        .unwrap();
    }
}

#[test]
fn udp_wire_replays_are_dropped_in_both_directions() {
    let _guard = test_guard();
    let echo = UdpEcho::start().unwrap();
    let target = Address::Socket(echo.addr);
    let method = Method::Blake3Aes128Gcm;
    let password = password_for(method).to_owned();

    awak::block_on(timeout(TEST_TIMEOUT, async {
        let srv_port = reserve_udp()?;
        let server_addr = srv_port.local_addr()?;
        let cli_port = reserve_udp()?;
        let client_addr = cli_port.local_addr()?;

        // Duplicating MITM UDP socket between Client and Server: forwards every wire packet twice
        // in both directions so both Server and Client SIP022 replay windows are exercised.
        let mitm_client_side = UdpSocket::bind(SocketAddr::from(LOOPBACK))?;
        let mitm_addr = mitm_client_side.local_addr()?;
        let mitm_server_side = UdpSocket::bind(SocketAddr::from(LOOPBACK))?;
        mitm_server_side.connect(server_addr)?;

        let server = Server::new(&config::Server {
            local_addr: server_addr,
            password: password.clone(),
            method,
            mode: Mode::UdpOnly,
        })?;
        let client = Client::new(&config::Client {
            local_addr: client_addr,
            server_addr: mitm_addr,
            password,
            method,
            mode: Mode::UdpOnly,
            udp_associate_addr: None,
        })?;

        let mitm_fut = pin!(async {
            let mut buf_up = vec![0u8; 4096];
            let mut buf_down = vec![0u8; 4096];
            loop {
                let (n_up, client_peer) = mitm_client_side.recv_from(&mut buf_up).await?;
                mitm_server_side.send(&buf_up[..n_up]).await?;
                mitm_server_side.send(&buf_up[..n_up]).await?;

                let n_down = mitm_server_side.recv(&mut buf_down).await?;
                mitm_client_side
                    .send_to(&buf_down[..n_down], client_peer)
                    .await?;
                mitm_client_side
                    .send_to(&buf_down[..n_down], client_peer)
                    .await?;
            }
            #[allow(unreachable_code)]
            Ok::<(), io::Error>(())
        });
        let srv_fut = pin!(async {
            drop(srv_port);
            server.serve().await
        });
        let cli_fut = pin!(async {
            drop(cli_port);
            client.serve().await
        });
        let services = select(select(srv_fut, cli_fut), mitm_fut);

        let check_fut = async {
            awak::time::delay_for(Duration::from_millis(10)).await;
            let sock = bind_local_udp(client_addr)?;
            let mut buf = [0u8; 256];

            for msg in [b"pkt-1".as_slice(), b"pkt-2"] {
                sock.send(&socks5_udp_pack(&target, msg)).await?;
                let n = sock.recv(&mut buf).await?;
                assert_eq!(socks5_udp_unpack(&buf[..n])?.1, msg);

                // Neither the replayed request nor the replayed reply may produce a duplicate.
                assert!(
                    timeout(Duration::from_millis(100), sock.recv(&mut buf))
                        .await
                        .is_err(),
                    "replayed SIP022 wire packet leaked a duplicate datagram"
                );
            }
            Ok::<(), io::Error>(())
        };

        match select(services, pin!(check_fut)).await {
            Either::Right((res, _)) => res,
            Either::Left(_) => Err(io::Error::other("service stopped early")),
        }
    }))
    .unwrap()
    .unwrap();
}

#[test]
fn udp_corrupt_and_wrong_key_packets_are_dropped_without_disrupting_valid_peers() {
    let _guard = test_guard();
    let echo = UdpEcho::start().unwrap();
    let target = Address::Socket(echo.addr);

    for (method, wrong_pass) in [
        (Method::Aes128Gcm, "wrong-password"),
        (Method::Blake3Aes128Gcm, "AAAAAAAAAAAAAAAAAAAAAA=="),
    ] {
        awak::block_on(timeout(TEST_TIMEOUT, async {
            let (srv_port, good_cli_port, server, good_client, good_client_addr) =
                setup_udp_pair(method)?;
            let server_addr = srv_port.local_addr()?;
            let bad_cli_port = reserve_udp()?;
            let bad_client_addr = bad_cli_port.local_addr()?;
            let bad_client = Client::new(&config::Client {
                local_addr: bad_client_addr,
                server_addr,
                password: wrong_pass.to_owned(),
                method,
                mode: Mode::UdpOnly,
                udp_associate_addr: None,
            })?;

            let srv_fut = pin!(async {
                drop(srv_port);
                server.serve().await
            });
            let good_fut = pin!(async {
                drop(good_cli_port);
                good_client.serve().await
            });
            let bad_fut = pin!(async {
                drop(bad_cli_port);
                bad_client.serve().await
            });
            let services = select(srv_fut, select(good_fut, bad_fut));

            let check_fut = async {
                awak::time::delay_for(Duration::from_millis(10)).await;
                let raw_garbage_sock = bind_local_udp(server_addr)?;
                let bad_sock = bind_local_udp(bad_client_addr)?;
                let good_sock = bind_local_udp(good_client_addr)?;

                // Truncated/garbage packets to both server and client, plus wrong-key relay.
                raw_garbage_sock.send(&[0x01, 0x02, 0x03]).await?;
                raw_garbage_sock.send(&[0xff; 64]).await?;
                good_sock.send(&[0x01, 0x02]).await?;
                bad_sock.send(&socks5_udp_pack(&target, b"bad")).await?;

                let mut buf = [0u8; 256];
                assert!(
                    timeout(Duration::from_millis(100), bad_sock.recv(&mut buf))
                        .await
                        .is_err(),
                    "wrong-key UDP client must not receive upstream replies"
                );

                // Valid client must still get immediate replies.
                good_sock
                    .send(&socks5_udp_pack(&target, b"still-alive"))
                    .await?;
                let n = good_sock.recv(&mut buf).await?;
                assert_eq!(socks5_udp_unpack(&buf[..n])?.1, b"still-alive");
                Ok::<(), io::Error>(())
            };

            match select(services, pin!(check_fut)).await {
                Either::Right((res, _)) => res,
                Either::Left(_) => Err(io::Error::other("service stopped early")),
            }
        }))
        .unwrap()
        .unwrap();
    }
}

#[test]
fn udp_associate_advertises_configured_addr_and_supports_override() {
    let _guard = test_guard();
    let echo = UdpEcho::start().unwrap();
    let target = Address::Socket(echo.addr);
    let method = Method::Blake3Aes128Gcm;
    let password = password_for(method).to_owned();

    awak::block_on(timeout(TEST_TIMEOUT, async {
        let srv_port = reserve_udp()?;
        let server_addr = srv_port.local_addr()?;

        let tcp_res = reserve_tcp()?;
        let tcp_port = tcp_res.local_addr()?.port();
        let wildcard_tcp: SocketAddr = ([0, 0, 0, 0], tcp_port).into();

        let udp_res = reserve_udp()?;
        let udp_listen_addr = udp_res.local_addr()?;
        let advertised_addr: SocketAddr = ([0, 0, 0, 0], udp_listen_addr.port()).into();

        let server = Server::new(&config::Server {
            local_addr: server_addr,
            password: password.clone(),
            method,
            mode: Mode::UdpOnly,
        })?;
        let tcp_client = Client::new(&config::Client {
            local_addr: wildcard_tcp,
            server_addr,
            password: password.clone(),
            method,
            mode: Mode::TcpOnly,
            udp_associate_addr: Some(advertised_addr),
        })?;
        let udp_client = Client::new(&config::Client {
            local_addr: udp_listen_addr,
            server_addr,
            password,
            method,
            mode: Mode::UdpOnly,
            udp_associate_addr: None,
        })?;

        let srv_fut = pin!(async {
            drop(srv_port);
            server.serve().await
        });
        let cli_fut = pin!(async {
            drop((tcp_res, udp_res));
            try_join(tcp_client.serve(), udp_client.serve())
                .await
                .map(|_| ())
        });
        let services = select(srv_fut, cli_fut);

        let check_fut = async {
            awak::time::delay_for(Duration::from_millis(10)).await;
            let mut ctrl = TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], tcp_port))).await?;
            let bnd = socks5_udp_associate(&mut ctrl).await?;
            assert_eq!(bnd, advertised_addr);

            let sock = bind_local_udp(SocketAddr::from(([127, 0, 0, 1], bnd.port())))?;
            sock.send(&socks5_udp_pack(&target, b"nat-mapped")).await?;

            let mut buf = [0u8; 128];
            let n = sock.recv(&mut buf).await?;
            let (source, payload) = socks5_udp_unpack(&buf[..n])?;
            assert_eq!(source, target);
            assert_eq!(payload, b"nat-mapped");
            Ok::<(), io::Error>(())
        };

        match select(services, pin!(check_fut)).await {
            Either::Right((res, _)) => res,
            Either::Left(_) => Err(io::Error::other("service stopped early")),
        }
    }))
    .unwrap()
    .unwrap();
}

#[test]
fn tcp_and_udp_mode_serves_concurrent_traffic() {
    let _guard = test_guard();
    let echo = UdpEcho::start().unwrap();
    let udp_target = Address::Socket(echo.addr);
    let method = Method::Blake3Aes256Gcm;
    let proc = RabbitProc::start_both(method, echo.addr, Some(2)).unwrap();
    let client_addr = proc.client_addr;

    let mut tcp_upload = vec![0u8; 4 * 1024 * 1024 + 13];
    let mut tcp_download = vec![0u8; 4 * 1024 * 1024 + 19];
    let mut rng = StdRng::seed_from_u64(123);
    rng.fill_bytes(&mut tcp_upload);
    rng.fill_bytes(&mut tcp_download);

    awak::block_on(timeout(TEST_TIMEOUT, async {
        let (tcp_target, tcp_target_addr): (_, SocketAddrV4) = bind_tcp_listener()?;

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
            let mut ctrl = TcpStream::connect(client_addr).await?;
            let relay_udp_addr = socks5_udp_associate(&mut ctrl).await?;
            let udp_sock = bind_local_udp(relay_udp_addr)?;
            let mut buf = vec![0u8; 4096];

            for seq in 1..=200u64 {
                let msg = format!("both-udp-packet-{seq:04}");
                udp_sock
                    .send(&socks5_udp_pack(&udp_target, msg.as_bytes()))
                    .await?;
                let n = udp_sock.recv(&mut buf).await?;
                let (source, payload) = socks5_udp_unpack(&buf[..n])?;
                assert_eq!(source, udp_target);
                assert_eq!(payload, msg.as_bytes());
            }
            Ok::<(), io::Error>(())
        };

        let (((), ()), ()) = try_join(tcp_work, udp_work).await?;
        Ok::<(), io::Error>(())
    }))
    .unwrap()
    .unwrap();
}

fn setup_udp_pair(
    method: Method,
) -> io::Result<(
    support::ReservedPort,
    support::ReservedPort,
    Server,
    Client,
    SocketAddr,
)> {
    let srv_port = reserve_udp()?;
    let server_addr = srv_port.local_addr()?;
    let cli_port = reserve_udp()?;
    let client_addr = cli_port.local_addr()?;
    let password = password_for(method).to_owned();

    let server = Server::new(&config::Server {
        local_addr: server_addr,
        password: password.clone(),
        method,
        mode: Mode::UdpOnly,
    })?;
    let client = Client::new(&config::Client {
        local_addr: client_addr,
        server_addr,
        password,
        method,
        mode: Mode::UdpOnly,
        udp_associate_addr: None,
    })?;
    Ok((srv_port, cli_port, server, client, client_addr))
}

fn bind_local_udp(peer: SocketAddr) -> io::Result<UdpSocket> {
    let local = if peer.is_ipv4() {
        SocketAddr::from(LOOPBACK)
    } else {
        SocketAddr::from(LOOPBACK_V6)
    };
    let sock = UdpSocket::bind(local)?;
    sock.connect(peer)?;
    Ok(sock)
}

#[test]
fn ipv6_and_dual_stack_udp_relay_and_associate() {
    let _guard = test_guard();
    let echo_v6 = UdpEcho::start_v6().unwrap();
    let echo_v4 = UdpEcho::start().unwrap();
    let target_v6 = Address::Socket(echo_v6.addr);
    let target_v4 = Address::Socket(echo_v4.addr);

    awak::block_on(timeout(TEST_TIMEOUT, async {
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
            mode: Mode::UdpOnly,
        })?;
        let client = Client::new(&config::Client {
            local_addr: cli_bind,
            server_addr: srv_v6,
            password,
            method,
            mode: Mode::TcpAndUdp,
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
            let mut buf = vec![0u8; 4096];

            // 1. IPv6 SOCKS5 control connection receives ATYP_IPV6 `[::]:port` and relays both V6 and V4 targets.
            let mut ctrl_v6 = TcpStream::connect(cli_v6).await?;
            let bnd_v6 = socks5_udp_associate(&mut ctrl_v6).await?;
            assert_eq!(
                bnd_v6,
                SocketAddr::from((Ipv6Addr::UNSPECIFIED, cli_bind.port()))
            );

            let udp_v6 = bind_local_udp(cli_v6)?;
            for (target, msg) in [(&target_v6, b"v6->v6".as_slice()), (&target_v4, b"v6->v4")] {
                udp_v6.send(&socks5_udp_pack(target, msg)).await?;
                let n = udp_v6.recv(&mut buf).await?;
                let (source, plain) = socks5_udp_unpack(&buf[..n])?;
                assert_eq!(&source, target);
                assert_eq!(plain, msg);
            }

            // 2. IPv4 SOCKS5 control connection on the same `[::]:port` listener receives ATYP_IPV4 `0.0.0.0:port`.
            let mut ctrl_v4 = TcpStream::connect(cli_v4).await?;
            let bnd_v4 = socks5_udp_associate(&mut ctrl_v4).await?;
            assert_eq!(
                bnd_v4,
                SocketAddr::from((Ipv4Addr::UNSPECIFIED, cli_bind.port()))
            );

            let udp_v4 = bind_local_udp(cli_v4)?;
            for (target, msg) in [(&target_v4, b"v4->v4".as_slice()), (&target_v6, b"v4->v6")] {
                udp_v4.send(&socks5_udp_pack(target, msg)).await?;
                let n = udp_v4.recv(&mut buf).await?;
                let (source, plain) = socks5_udp_unpack(&buf[..n])?;
                assert_eq!(&source, target);
                assert_eq!(plain, msg);
            }

            Ok::<(), io::Error>(())
        };

        match select(services, pin!(check_fut)).await {
            Either::Right((res, _)) => res,
            Either::Left(_) => Err(io::Error::other("service stopped early")),
        }
    }))
    .unwrap()
    .unwrap();
}
