// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! M1 cross-provider interoperability tests: verifies that `osm-peer-tls`
//! (pure-Rust `CryptoProvider` built for native + `wasm32-unknown-unknown`)
//! interoperates byte-for-byte with `osm-vault-peer`'s `ring` + `libcrux-ml-kem`
//! TLS 1.3 stack and live `osm-relay` wire protocol.

use std::io::{Read, Write};
use std::sync::Arc;
use std::time::Duration;

use osm_peer_tls::{
    client_config, client_config_with_provider, decode_body_within, encode_frame_within, pin_of,
    pure_rust_classical_provider, pure_rust_provider, server_config, server_config_with_provider,
    server_name, ClientPinPolicy, FixedTimeProvider, FrameDecoder, FromRelay, PinnedTlsStream,
    ToRelay, TransportCert, MAX_RELAY_FRAME_BYTES, RELAY_CONTROL, RELAY_JOIN,
    RELAY_PROTOCOL_VERSION,
};
use osm_vault_peer::{serve_relay, tls_crypto_provider, PeerStore, Relay, RelayCode};
use rustls::{
    client::{
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        Resumption,
    },
    crypto::{ring, verify_tls13_signature, CryptoProvider},
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime},
    server::{
        danger::{ClientCertVerified, ClientCertVerifier},
        NoServerSessionStorage,
    },
    sign::{CertifiedKey, SingleCertAndKey},
    CertificateError, ClientConfig, ClientConnection, DigitallySignedStruct, DistinguishedName,
    NamedGroup, ServerConfig, ServerConnection, SignatureScheme,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn fixed_time() -> Arc<dyn rustls::time_provider::TimeProvider> {
    Arc::new(FixedTimeProvider(1_765_000_000))
}

/// Generates a native `ring`-backed Ed25519 self-signed certificate identical
/// to `osm_vault_peer::peers::generate_identity`.
fn generate_ring_cert() -> (Vec<u8>, Vec<u8>) {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let cert = rcgen::CertificateParams::new(vec!["osm-peer".to_owned()])
        .and_then(|params| params.self_signed(&key))
        .unwrap();
    (cert.der().to_vec(), key.serialize_der())
}

fn ring_resolver(cert_der: &[u8], pkcs8_der: &[u8]) -> Arc<SingleCertAndKey> {
    let key = ring::sign::any_supported_type(&PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        pkcs8_der.to_vec(),
    )))
    .unwrap();
    let certified = Arc::new(CertifiedKey::new(
        vec![CertificateDer::from(cert_der.to_vec())],
        key,
    ));
    Arc::new(SingleCertAndKey::from(certified))
}

#[derive(Debug)]
struct TestPinnedServer {
    pin: [u8; 32],
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for TestPinnedServer {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if intermediates.is_empty() && pin_of(end_entity.as_ref()) == self.pin {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 unsupported".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[derive(Debug)]
struct TestPinnedClient {
    pin: [u8; 32],
    provider: Arc<CryptoProvider>,
}

impl ClientCertVerifier for TestPinnedClient {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        if intermediates.is_empty() && pin_of(end_entity.as_ref()) == self.pin {
            Ok(ClientCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 unsupported".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn native_server_config(
    cert_der: &[u8],
    pkcs8_der: &[u8],
    client_pin: [u8; 32],
    provider: Arc<CryptoProvider>,
) -> Arc<ServerConfig> {
    let mut cfg = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_client_cert_verifier(Arc::new(TestPinnedClient {
            pin: client_pin,
            provider,
        }))
        .with_cert_resolver(ring_resolver(cert_der, pkcs8_der));
    cfg.session_storage = Arc::new(NoServerSessionStorage {});
    cfg.send_tls13_tickets = 0;
    Arc::new(cfg)
}

fn native_client_config(
    cert_der: &[u8],
    pkcs8_der: &[u8],
    server_pin: [u8; 32],
    provider: Arc<CryptoProvider>,
) -> Arc<ClientConfig> {
    let mut cfg = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(TestPinnedServer {
            pin: server_pin,
            provider,
        }))
        .with_client_cert_resolver(ring_resolver(cert_der, pkcs8_der));
    cfg.resumption = Resumption::disabled();
    Arc::new(cfg)
}

#[test]
fn pure_rust_client_interops_with_native_osm_server_both_suites_and_key_update() {
    for suite in [
        osm_peer_tls::provider::TLS13_CHACHA20_POLY1305_SHA256,
        osm_peer_tls::provider::TLS13_AES_256_GCM_SHA384,
    ] {
        let client_id = TransportCert::generate().unwrap();
        let (server_cert, server_key) = generate_ring_cert();
        let server_pin = pin_of(&server_cert);

        let mut client_prov = pure_rust_provider();
        client_prov.cipher_suites = vec![suite];
        let c_cfg = client_config_with_provider(
            &client_id,
            server_pin,
            Arc::new(client_prov),
            fixed_time(),
        )
        .unwrap();
        let s_cfg = native_server_config(
            &server_cert,
            &server_key,
            client_id.pin(),
            Arc::new(tls_crypto_provider()),
        );

        let (mut client, mut c_out) = PinnedTlsStream::new_client(c_cfg).unwrap();
        let mut server = ServerConnection::new(s_cfg).unwrap();

        for _ in 0..16 {
            if !c_out.is_empty() {
                let mut slice = c_out.as_slice();
                while !slice.is_empty() {
                    server.read_tls(&mut slice).unwrap();
                    server.process_new_packets().unwrap();
                }
                c_out.clear();
            }
            let mut s_out = Vec::new();
            while server.wants_write() {
                server.write_tls(&mut s_out).unwrap();
            }
            if !s_out.is_empty() {
                let step = client.feed_tls(&s_out).unwrap();
                c_out = step.outbound_tls;
            }
            if !client.is_handshaking() && !server.is_handshaking() && c_out.is_empty() {
                break;
            }
        }
        assert!(!client.is_handshaking());
        assert!(!server.is_handshaking());
        assert_eq!(
            client.negotiated_kx_group(),
            Some(NamedGroup::X25519MLKEM768)
        );
        assert_eq!(
            server.negotiated_key_exchange_group().map(|g| g.name()),
            Some(NamedGroup::X25519MLKEM768)
        );

        // Multi-record (> 16 KiB) client -> native server.
        let payload: Vec<u8> = (0..36_000usize).map(|i| (i % 251) as u8).collect();
        let wire = client.write_plain(&payload).unwrap();
        let mut received = Vec::new();
        let mut slice = wire.as_slice();
        while !slice.is_empty() {
            server.read_tls(&mut slice).unwrap();
            let io = server.process_new_packets().unwrap();
            if io.plaintext_bytes_to_read() > 0 {
                let start = received.len();
                received.resize(start + io.plaintext_bytes_to_read(), 0);
                let n = server.reader().read(&mut received[start..]).unwrap();
                received.truncate(start + n);
            }
        }
        assert_eq!(received, payload);

        // TLS 1.3 KeyUpdate from pure-Rust client to native ring server.
        let ku = client.refresh_traffic_keys().unwrap();
        let mut slice = ku.as_slice();
        while !slice.is_empty() {
            server.read_tls(&mut slice).unwrap();
            server.process_new_packets().unwrap();
        }
        let mut s_ku_reply = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut s_ku_reply).unwrap();
        }
        if !s_ku_reply.is_empty() {
            let _ = client.feed_tls(&s_ku_reply).unwrap();
        }

        // Native server -> pure-Rust client after KeyUpdate.
        let reply = b"native ring server post-KeyUpdate payload";
        server.writer().write_all(reply).unwrap();
        let mut s_wire = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut s_wire).unwrap();
        }
        let step = client.feed_tls(&s_wire).unwrap();
        assert_eq!(step.inbound_plain, reply);
    }
}

#[test]
fn native_osm_client_interops_with_pure_rust_server() {
    let (client_cert, client_key) = generate_ring_cert();
    let client_pin = pin_of(&client_cert);
    let server_id = TransportCert::generate().unwrap();

    // Also verify osm-peer-tls can load a ring-generated PKCS#8 Ed25519 key.
    let reloaded = TransportCert::from_der_and_pkcs8(client_cert.clone(), &client_key).unwrap();
    assert_eq!(reloaded.pin(), client_pin);

    let c_cfg = native_client_config(
        &client_cert,
        &client_key,
        server_id.pin(),
        Arc::new(tls_crypto_provider()),
    );
    let s_cfg = server_config(
        &server_id,
        ClientPinPolicy::Pinned(vec![client_pin]),
        fixed_time(),
    )
    .unwrap();

    let mut client = ClientConnection::new(c_cfg, server_name()).unwrap();
    let mut server = PinnedTlsStream::new_server(s_cfg).unwrap();

    for _ in 0..16 {
        let mut c_out = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut c_out).unwrap();
        }
        if !c_out.is_empty() {
            let s_step = server.feed_tls(&c_out).unwrap();
            if !s_step.outbound_tls.is_empty() {
                let mut slice = s_step.outbound_tls.as_slice();
                while !slice.is_empty() {
                    client.read_tls(&mut slice).unwrap();
                    client.process_new_packets().unwrap();
                }
            }
        }
        if !client.is_handshaking() && !server.is_handshaking() {
            break;
        }
    }
    assert!(!client.is_handshaking());
    assert!(!server.is_handshaking());
    assert_eq!(
        client.negotiated_key_exchange_group().map(|g| g.name()),
        Some(NamedGroup::X25519MLKEM768)
    );
    assert_eq!(
        server.negotiated_kx_group(),
        Some(NamedGroup::X25519MLKEM768)
    );

    client
        .writer()
        .write_all(b"hello pure-rust server")
        .unwrap();
    let mut wire = Vec::new();
    while client.wants_write() {
        client.write_tls(&mut wire).unwrap();
    }
    let step = server.feed_tls(&wire).unwrap();
    assert_eq!(step.inbound_plain, b"hello pure-rust server");
}

#[test]
fn one_rtt_classical_fallback_works_in_both_directions() {
    // 1. Pure-Rust hybrid client -> classical ring server.
    let client_id = TransportCert::generate().unwrap();
    let (server_cert, server_key) = generate_ring_cert();
    #[allow(deprecated)]
    let classical_ring = Arc::new(ring::default_provider());
    let c_cfg = client_config(&client_id, pin_of(&server_cert), fixed_time()).unwrap();
    let s_cfg = native_server_config(&server_cert, &server_key, client_id.pin(), classical_ring);

    let (mut client, mut c_out) = PinnedTlsStream::new_client(c_cfg).unwrap();
    let mut server = ServerConnection::new(s_cfg).unwrap();
    for _ in 0..16 {
        if !c_out.is_empty() {
            let mut slice = c_out.as_slice();
            while !slice.is_empty() {
                server.read_tls(&mut slice).unwrap();
                server.process_new_packets().unwrap();
            }
            c_out.clear();
        }
        let mut s_out = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut s_out).unwrap();
        }
        if !s_out.is_empty() {
            c_out = client.feed_tls(&s_out).unwrap().outbound_tls;
        }
        if !client.is_handshaking() && !server.is_handshaking() && c_out.is_empty() {
            break;
        }
    }
    assert_eq!(client.negotiated_kx_group(), Some(NamedGroup::X25519));
    assert_eq!(
        server.negotiated_key_exchange_group().map(|g| g.name()),
        Some(NamedGroup::X25519)
    );

    // 2. Native hybrid client -> pure-Rust classical server.
    let (native_cert, native_key) = generate_ring_cert();
    let pure_server_id = TransportCert::generate().unwrap();
    let c_cfg = native_client_config(
        &native_cert,
        &native_key,
        pure_server_id.pin(),
        Arc::new(tls_crypto_provider()),
    );
    let s_cfg = server_config_with_provider(
        &pure_server_id,
        ClientPinPolicy::Pinned(vec![pin_of(&native_cert)]),
        Arc::new(pure_rust_classical_provider()),
        fixed_time(),
    )
    .unwrap();
    let mut client = ClientConnection::new(c_cfg, server_name()).unwrap();
    let mut server = PinnedTlsStream::new_server(s_cfg).unwrap();
    for _ in 0..16 {
        let mut c_out = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut c_out).unwrap();
        }
        if !c_out.is_empty() {
            let s_step = server.feed_tls(&c_out).unwrap();
            if !s_step.outbound_tls.is_empty() {
                let mut slice = s_step.outbound_tls.as_slice();
                while !slice.is_empty() {
                    client.read_tls(&mut slice).unwrap();
                    client.process_new_packets().unwrap();
                }
            }
        }
        if !client.is_handshaking() && !server.is_handshaking() {
            break;
        }
    }
    assert_eq!(
        client.negotiated_key_exchange_group().map(|g| g.name()),
        Some(NamedGroup::X25519)
    );
    assert_eq!(server.negotiated_kx_group(), Some(NamedGroup::X25519));
}

/// Drives a sans-IO `PinnedTlsStream` over an async `TcpStream` until the
/// TLS 1.3 handshake finishes.
async fn finish_sans_io_handshake(
    tcp: &mut TcpStream,
    tls: &mut PinnedTlsStream,
    initial_out: Vec<u8>,
) -> Vec<u8> {
    if !initial_out.is_empty() {
        tcp.write_all(&initial_out).await.unwrap();
    }
    let mut buffered_plain = Vec::new();
    let mut buf = [0u8; 8192];
    while tls.is_handshaking() {
        let n = tcp.read(&mut buf).await.unwrap();
        assert!(n > 0, "unexpected EOF during handshake");
        let step = tls.feed_tls(&buf[..n]).unwrap();
        if !step.outbound_tls.is_empty() {
            tcp.write_all(&step.outbound_tls).await.unwrap();
        }
        buffered_plain.extend_from_slice(&step.inbound_plain);
    }
    buffered_plain
}

#[tokio::test]
async fn pure_rust_sans_io_client_dials_native_peer_through_live_osm_relay() {
    // Start a real osm-relay instance.
    let relay_id = PeerStore::open_in_memory()
        .unwrap()
        .transport_identity()
        .unwrap();
    let relay_pin = relay_id.pin();
    let token = [0x5Au8; 32];
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = listener.local_addr().unwrap().to_string();
    let relay_task = tokio::spawn(async move {
        let _ = serve_relay(listener, relay_id, token).await;
    });

    // Register an unmodified native OSM peer with the relay.
    let native_peer_id = PeerStore::open_in_memory()
        .unwrap()
        .transport_identity()
        .unwrap();
    let native_peer_pin = native_peer_id.pin();
    let relay_code = RelayCode::new(&relay_addr, relay_pin, token).unwrap();
    let (native_relay, mut native_incoming) = Relay::start(relay_code, native_peer_id.clone());

    // Wait for the native peer to finish registering on the relay.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !native_relay.connected() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "native peer failed to connect to relay"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Now connect as a pure-Rust sans-IO browser client: CONTROL + inner PQ-mTLS.
    let browser_id = TransportCert::generate().unwrap();
    let browser_pin = browser_id.pin();
    let mut ctrl_tcp = TcpStream::connect(&relay_addr).await.unwrap();
    ctrl_tcp.write_all(&[RELAY_CONTROL]).await.unwrap();
    let ctrl_cfg = client_config(&browser_id, relay_pin, fixed_time()).unwrap();
    let (mut ctrl_tls, hello) = PinnedTlsStream::new_client(ctrl_cfg).unwrap();
    let mut decoder = FrameDecoder::new(MAX_RELAY_FRAME_BYTES);
    let initial_plain = finish_sans_io_handshake(&mut ctrl_tcp, &mut ctrl_tls, hello).await;
    assert_eq!(
        ctrl_tls.negotiated_kx_group(),
        Some(NamedGroup::X25519MLKEM768)
    );
    decoder.push(&initial_plain).unwrap();

    // Send Register inside inner TLS 1.3 and expect Registered.
    let reg = encode_frame_within(
        &ToRelay::Register {
            version: RELAY_PROTOCOL_VERSION,
            token,
        },
        MAX_RELAY_FRAME_BYTES,
    )
    .unwrap();
    ctrl_tcp
        .write_all(&ctrl_tls.write_plain(&reg).unwrap())
        .await
        .unwrap();

    let mut raw = [0u8; 4096];
    let first_reply = loop {
        if let Some(body) = decoder.next_body().unwrap() {
            break decode_body_within::<FromRelay>(&body, MAX_RELAY_FRAME_BYTES).unwrap();
        }
        let n = ctrl_tcp.read(&mut raw).await.unwrap();
        assert!(n > 0);
        let step = ctrl_tls.feed_tls(&raw[..n]).unwrap();
        if !step.outbound_tls.is_empty() {
            ctrl_tcp.write_all(&step.outbound_tls).await.unwrap();
        }
        decoder.push(&step.inbound_plain).unwrap();
    };
    assert_eq!(first_reply, FromRelay::Registered);

    // Dial the native peer through the relay.
    let dial = encode_frame_within(
        &ToRelay::Dial {
            request: 1,
            to: native_peer_pin,
        },
        MAX_RELAY_FRAME_BYTES,
    )
    .unwrap();
    ctrl_tcp
        .write_all(&ctrl_tls.write_plain(&dial).unwrap())
        .await
        .unwrap();

    let ticket = loop {
        if let Some(msg) = decoder
            .next_body()
            .unwrap()
            .map(|b| decode_body_within::<FromRelay>(&b, MAX_RELAY_FRAME_BYTES).unwrap())
        {
            match msg {
                FromRelay::Ticket { request: 1, ticket } => break ticket,
                other => panic!("unexpected relay reply: {other:?}"),
            }
        }
        let n = ctrl_tcp.read(&mut raw).await.unwrap();
        assert!(n > 0);
        let step = ctrl_tls.feed_tls(&raw[..n]).unwrap();
        if !step.outbound_tls.is_empty() {
            ctrl_tcp.write_all(&step.outbound_tls).await.unwrap();
        }
        decoder.push(&step.inbound_plain).unwrap();
    };

    // Open JOIN connection with the ticket, while native peer accepts the bridge.
    let (native_cert, native_key) = generate_ring_cert();
    let native_accept_pin = pin_of(&native_cert);
    let peer_task = tokio::spawn(async move {
        let joined_tcp = tokio::time::timeout(Duration::from_secs(5), native_incoming.recv())
            .await
            .expect("native peer timed out waiting for relayed join")
            .expect("relay incoming channel closed");
        let acceptor = tokio_rustls::TlsAcceptor::from(native_server_config(
            &native_cert,
            &native_key,
            browser_pin,
            Arc::new(tls_crypto_provider()),
        ));
        let mut tls = acceptor.accept(joined_tcp).await.unwrap();
        assert_eq!(
            tls.get_ref()
                .1
                .negotiated_key_exchange_group()
                .map(|g| g.name()),
            Some(NamedGroup::X25519MLKEM768)
        );
        let mut msg = [0u8; 19];
        tls.read_exact(&mut msg).await.unwrap();
        assert_eq!(&msg, b"ping-over-osm-relay");
        tls.write_all(b"pong-from-native-pq").await.unwrap();
        tls.flush().await.unwrap();
    });

    let mut join_tcp = TcpStream::connect(&relay_addr).await.unwrap();
    let mut join_header = [0u8; 33];
    join_header[0] = RELAY_JOIN;
    join_header[1..].copy_from_slice(&ticket);
    join_tcp.write_all(&join_header).await.unwrap();

    let peer_cfg = client_config(&browser_id, native_accept_pin, fixed_time()).unwrap();
    let (mut peer_tls, peer_hello) = PinnedTlsStream::new_client(peer_cfg).unwrap();
    let mut peer_plain = finish_sans_io_handshake(&mut join_tcp, &mut peer_tls, peer_hello).await;
    assert_eq!(
        peer_tls.negotiated_kx_group(),
        Some(NamedGroup::X25519MLKEM768)
    );
    assert_eq!(peer_tls.peer_pin(), Some(native_accept_pin));

    let enc = peer_tls.write_plain(b"ping-over-osm-relay").unwrap();
    join_tcp.write_all(&enc).await.unwrap();
    while peer_plain.len() < 19 {
        let n = join_tcp.read(&mut raw).await.unwrap();
        assert!(n > 0);
        let step = peer_tls.feed_tls(&raw[..n]).unwrap();
        if !step.outbound_tls.is_empty() {
            join_tcp.write_all(&step.outbound_tls).await.unwrap();
        }
        peer_plain.extend_from_slice(&step.inbound_plain);
    }
    assert_eq!(&peer_plain, b"pong-from-native-pq");

    peer_task.await.unwrap();
    drop(native_relay);
    relay_task.abort();
}
