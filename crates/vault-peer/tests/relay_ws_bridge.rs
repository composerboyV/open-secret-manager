// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! M3 integration tests: verifies `osm-relay`'s WebSocket adapter (`relay-ws`)
//! bridging a pure-Rust `osm-peer-tls` WebSocket client to an unmodified native
//! TCP `osm-vault-peer` device, plus CSWSH Origin rejection, non-binary frame
//! `1003` close, and untrusted proxy MITM fail-closed behavior.
#![cfg(feature = "relay-ws")]

use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use osm_peer_tls::{
    client_config, decode_body_within, encode_frame_within, pin_of, server_config, ClientPinPolicy,
    Error as PeerTlsError, FixedTimeProvider, FrameDecoder, FromRelay, PinnedTlsStream, ToRelay,
    TransportCert, MAX_PREAUTH_FRAME_BYTES, MAX_RELAY_FRAME_BYTES, RELAY_CONTROL, RELAY_JOIN,
    RELAY_PROTOCOL_VERSION,
};
use osm_vault_peer::{
    serve_relay_with_ws, tls_crypto_provider, wire, PeerStore, ProxyIpHeader, Relay, RelayCode,
    RelayWsConfig, SyncMessage, OSM_CHROME_EXTENSION_ORIGIN, PROTOCOL_VERSION, WS_PATH,
};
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
    CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, NamedGroup,
    ServerConfig, SignatureScheme,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::{
    client_async,
    tungstenite::{
        client::IntoClientRequest, http::StatusCode, protocol::frame::coding::CloseCode, Bytes,
        Error as WsError, Message,
    },
    WebSocketStream,
};

fn fixed_time() -> Arc<dyn rustls::time_provider::TimeProvider> {
    Arc::new(FixedTimeProvider(1_765_000_000))
}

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
) -> Arc<ServerConfig> {
    let provider = Arc::new(tls_crypto_provider());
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
) -> Arc<ClientConfig> {
    let provider = Arc::new(tls_crypto_provider());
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

async fn connect_ws(
    ws_addr: &str,
    path: &str,
    origin: Option<&str>,
) -> Result<WebSocketStream<TcpStream>, WsError> {
    let url = format!("ws://{ws_addr}{path}");
    let mut req = url.into_client_request().unwrap();
    if let Some(origin) = origin {
        req.headers_mut().insert("Origin", origin.parse().unwrap());
    }
    let tcp = TcpStream::connect(ws_addr).await.unwrap();
    let (ws, _resp) = client_async(req, tcp).await?;
    Ok(ws)
}

async fn ws_finish_handshake(
    ws: &mut WebSocketStream<TcpStream>,
    tls: &mut PinnedTlsStream,
    initial_bytes: Vec<u8>,
) -> Result<Vec<u8>, PeerTlsError> {
    if !initial_bytes.is_empty() {
        ws.send(Message::Binary(Bytes::from(initial_bytes)))
            .await
            .unwrap();
    }
    let mut plain = Vec::new();
    while tls.is_handshaking() {
        let msg = tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .expect("WS handshake timed out")
            .expect("WS closed unexpectedly")
            .expect("WS transport error");
        let Message::Binary(data) = msg else {
            panic!("unexpected non-binary WS message: {msg:?}");
        };
        let step = tls.feed_tls(&data)?;
        if !step.outbound_tls.is_empty() {
            ws.send(Message::Binary(Bytes::from(step.outbound_tls)))
                .await
                .unwrap();
        }
        plain.extend_from_slice(&step.inbound_plain);
    }
    Ok(plain)
}

async fn ws_read_plain(
    ws: &mut WebSocketStream<TcpStream>,
    tls: &mut PinnedTlsStream,
) -> Result<Vec<u8>, PeerTlsError> {
    loop {
        let msg = tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .expect("WS read timed out")
            .expect("WS closed")
            .expect("WS error");
        let Message::Binary(data) = msg else {
            panic!("unexpected non-binary WS message: {msg:?}");
        };
        let step = tls.feed_tls(&data)?;
        if !step.outbound_tls.is_empty() {
            ws.send(Message::Binary(Bytes::from(step.outbound_tls)))
                .await
                .unwrap();
        }
        if !step.inbound_plain.is_empty() {
            return Ok(step.inbound_plain);
        }
    }
}

async fn spawn_dual_relay(
    ws_config: RelayWsConfig,
) -> (
    String,
    String,
    [u8; 32],
    [u8; 32],
    tokio::task::JoinHandle<()>,
) {
    let relay_id = PeerStore::open_in_memory()
        .unwrap()
        .transport_identity()
        .unwrap();
    let relay_pin = relay_id.pin();
    let token = [0x6Bu8; 32];
    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = tcp_listener.local_addr().unwrap().to_string();
    let ws_addr = ws_listener.local_addr().unwrap().to_string();
    let task = tokio::spawn(async move {
        let _ =
            serve_relay_with_ws(tcp_listener, Some(ws_listener), ws_config, relay_id, token).await;
    });
    (tcp_addr, ws_addr, relay_pin, token, task)
}

#[tokio::test]
async fn ws_pure_rust_client_dials_native_tcp_peer_and_exchanges_sync_hello_summary() {
    let (tcp_addr, ws_addr, relay_pin, token, relay_task) =
        spawn_dual_relay(RelayWsConfig::default()).await;

    // Unmodified native TCP peer registered on osm-relay.
    let native_peer_id = PeerStore::open_in_memory()
        .unwrap()
        .transport_identity()
        .unwrap();
    let native_peer_pin = native_peer_id.pin();
    let code = RelayCode::new(&tcp_addr, relay_pin, token).unwrap();
    let (native_relay, mut native_incoming) = Relay::start(code, native_peer_id);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !native_relay.connected() {
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Browser WS client connects on `/osm-relay` with OSM's CWS extension Origin.
    let browser_id = TransportCert::generate().unwrap();
    let browser_pin = browser_id.pin();
    let mut ctrl_ws = connect_ws(&ws_addr, WS_PATH, Some(OSM_CHROME_EXTENSION_ORIGIN))
        .await
        .unwrap();
    let ctrl_cfg = client_config(&browser_id, relay_pin, fixed_time()).unwrap();
    let (mut ctrl_tls, client_hello) = PinnedTlsStream::new_client(ctrl_cfg).unwrap();
    let mut opening = Vec::with_capacity(1 + client_hello.len());
    opening.push(RELAY_CONTROL);
    opening.extend_from_slice(&client_hello);
    let initial_plain = ws_finish_handshake(&mut ctrl_ws, &mut ctrl_tls, opening)
        .await
        .unwrap();
    assert_eq!(
        ctrl_tls.negotiated_kx_group(),
        Some(NamedGroup::X25519MLKEM768)
    );

    // Register inside inner pinned TLS 1.3.
    let mut ctrl_dec = FrameDecoder::new(MAX_RELAY_FRAME_BYTES);
    ctrl_dec.push(&initial_plain).unwrap();
    let reg = encode_frame_within(
        &ToRelay::Register {
            version: RELAY_PROTOCOL_VERSION,
            token,
        },
        MAX_RELAY_FRAME_BYTES,
    )
    .unwrap();
    ctrl_ws
        .send(Message::Binary(Bytes::from(
            ctrl_tls.write_plain(&reg).unwrap(),
        )))
        .await
        .unwrap();

    let reg_reply = loop {
        if let Some(body) = ctrl_dec.next_body().unwrap() {
            break decode_body_within::<FromRelay>(&body, MAX_RELAY_FRAME_BYTES).unwrap();
        }
        let plain = ws_read_plain(&mut ctrl_ws, &mut ctrl_tls).await.unwrap();
        ctrl_dec.push(&plain).unwrap();
    };
    assert_eq!(reg_reply, FromRelay::Registered);

    // Dial native TCP peer by its pin.
    let dial = encode_frame_within(
        &ToRelay::Dial {
            request: 42,
            to: native_peer_pin,
        },
        MAX_RELAY_FRAME_BYTES,
    )
    .unwrap();
    ctrl_ws
        .send(Message::Binary(Bytes::from(
            ctrl_tls.write_plain(&dial).unwrap(),
        )))
        .await
        .unwrap();
    let ticket = loop {
        if let Some(body) = ctrl_dec.next_body().unwrap() {
            match decode_body_within::<FromRelay>(&body, MAX_RELAY_FRAME_BYTES).unwrap() {
                FromRelay::Ticket {
                    request: 42,
                    ticket,
                } => break ticket,
                other => panic!("unexpected relay reply: {other:?}"),
            }
        }
        let plain = ws_read_plain(&mut ctrl_ws, &mut ctrl_tls).await.unwrap();
        ctrl_dec.push(&plain).unwrap();
    };

    // Native TCP peer accepts the bridged stream and exchanges SyncMessage::Hello + Summary.
    let (native_cert, native_key) = generate_ring_cert();
    let native_accept_pin = pin_of(&native_cert);
    let vault_id = [0x11u8; 32];
    let expected_buckets = vec![[0x22u8; 32]; 256];
    let expected_buckets_peer = expected_buckets.clone();

    let peer_task = tokio::spawn(async move {
        let joined_tcp = tokio::time::timeout(Duration::from_secs(5), native_incoming.recv())
            .await
            .expect("native peer timed out waiting for join")
            .expect("incoming closed");
        let acceptor = tokio_rustls::TlsAcceptor::from(native_server_config(
            &native_cert,
            &native_key,
            browser_pin,
        ));
        let mut tls = acceptor.accept(joined_tcp).await.unwrap();
        assert_eq!(
            tls.get_ref()
                .1
                .negotiated_key_exchange_group()
                .map(|g| g.name()),
            Some(NamedGroup::X25519MLKEM768)
        );

        // Read browser's Hello frame.
        let mut len_buf = [0u8; 4];
        tls.read_exact(&mut len_buf).await.unwrap();
        let len = u32::from_be_bytes(len_buf) as usize;
        let mut body = vec![0u8; len];
        tls.read_exact(&mut body).await.unwrap();
        let hello: SyncMessage = wire::decode_body(&body).unwrap();
        match hello {
            SyncMessage::Hello {
                version,
                vault_id: got_vault_id,
                listen_port,
            } => {
                assert_eq!(version, PROTOCOL_VERSION);
                assert_eq!(got_vault_id, vault_id);
                assert_eq!(listen_port, None);
            }
            other => panic!("expected SyncMessage::Hello, got {other:?}"),
        }

        // Send Hello + Summary (256 x 32B = ~8.2 KiB) back over TCP -> WS bridge.
        let reply_hello = wire::encode_frame(&SyncMessage::Hello {
            version: PROTOCOL_VERSION,
            vault_id,
            listen_port: Some(47820),
        })
        .unwrap();
        let reply_summary = wire::encode_frame(&SyncMessage::Summary {
            buckets: expected_buckets_peer,
        })
        .unwrap();
        tls.write_all(&reply_hello).await.unwrap();
        tls.write_all(&reply_summary).await.unwrap();
        tls.flush().await.unwrap();
    });

    // Browser opens JOIN WebSocket, sends `J || ticket(32B)` + inner PQ-mTLS ClientHello.
    let mut join_ws = connect_ws(&ws_addr, WS_PATH, Some(OSM_CHROME_EXTENSION_ORIGIN))
        .await
        .unwrap();
    let peer_cfg = client_config(&browser_id, native_accept_pin, fixed_time()).unwrap();
    let (mut peer_tls, peer_hello) = PinnedTlsStream::new_client(peer_cfg).unwrap();
    let mut join_opening = Vec::with_capacity(33 + peer_hello.len());
    join_opening.push(RELAY_JOIN);
    join_opening.extend_from_slice(&ticket);
    join_opening.extend_from_slice(&peer_hello);
    let initial_peer_plain = ws_finish_handshake(&mut join_ws, &mut peer_tls, join_opening)
        .await
        .unwrap();
    assert_eq!(
        peer_tls.negotiated_kx_group(),
        Some(NamedGroup::X25519MLKEM768)
    );
    assert_eq!(peer_tls.peer_pin(), Some(native_accept_pin));

    // Send SyncMessage::Hello over WS -> TCP bridge.
    let hello_frame = encode_frame_within(
        &SyncMessage::Hello {
            version: PROTOCOL_VERSION,
            vault_id,
            listen_port: None,
        },
        MAX_PREAUTH_FRAME_BYTES,
    )
    .unwrap();
    join_ws
        .send(Message::Binary(Bytes::from(
            peer_tls.write_plain(&hello_frame).unwrap(),
        )))
        .await
        .unwrap();

    // Receive Hello + Summary from native TCP peer.
    let mut peer_dec = FrameDecoder::new(MAX_PREAUTH_FRAME_BYTES);
    peer_dec.push(&initial_peer_plain).unwrap();
    let mut received = Vec::new();
    while received.len() < 2 {
        while let Some(body) = peer_dec.next_body().unwrap() {
            received
                .push(decode_body_within::<SyncMessage>(&body, MAX_PREAUTH_FRAME_BYTES).unwrap());
        }
        if received.len() < 2 {
            let plain = ws_read_plain(&mut join_ws, &mut peer_tls).await.unwrap();
            peer_dec.push(&plain).unwrap();
        }
    }
    match &received[0] {
        SyncMessage::Hello {
            version,
            vault_id: got_vault_id,
            listen_port,
        } => {
            assert_eq!(*version, PROTOCOL_VERSION);
            assert_eq!(*got_vault_id, vault_id);
            assert_eq!(*listen_port, Some(47820));
        }
        other => panic!("expected SyncMessage::Hello, got {other:?}"),
    }
    match &received[1] {
        SyncMessage::Summary { buckets } => {
            assert_eq!(buckets, &expected_buckets);
        }
        other => panic!("expected SyncMessage::Summary, got {other:?}"),
    }

    peer_task.await.unwrap();
    drop(native_relay);
    relay_task.abort();
}

#[tokio::test]
async fn native_tcp_peer_dials_ws_registered_browser_client() {
    let (tcp_addr, ws_addr, relay_pin, token, relay_task) =
        spawn_dual_relay(RelayWsConfig::default()).await;

    // Browser registers over WS.
    let browser_id = TransportCert::generate().unwrap();
    let browser_pin = browser_id.pin();
    let mut ctrl_ws = connect_ws(
        &ws_addr,
        WS_PATH,
        Some("moz-extension://01234567-89ab-cdef-0123-456789abcdef"),
    )
    .await
    .unwrap();
    let ctrl_cfg = client_config(&browser_id, relay_pin, fixed_time()).unwrap();
    let (mut ctrl_tls, hello) = PinnedTlsStream::new_client(ctrl_cfg).unwrap();
    let mut opening = vec![RELAY_CONTROL];
    opening.extend_from_slice(&hello);
    let initial_plain = ws_finish_handshake(&mut ctrl_ws, &mut ctrl_tls, opening)
        .await
        .unwrap();
    let mut ctrl_dec = FrameDecoder::new(MAX_RELAY_FRAME_BYTES);
    ctrl_dec.push(&initial_plain).unwrap();
    let reg = encode_frame_within(
        &ToRelay::Register {
            version: RELAY_PROTOCOL_VERSION,
            token,
        },
        MAX_RELAY_FRAME_BYTES,
    )
    .unwrap();
    ctrl_ws
        .send(Message::Binary(Bytes::from(
            ctrl_tls.write_plain(&reg).unwrap(),
        )))
        .await
        .unwrap();
    loop {
        if let Some(body) = ctrl_dec.next_body().unwrap() {
            assert_eq!(
                decode_body_within::<FromRelay>(&body, MAX_RELAY_FRAME_BYTES).unwrap(),
                FromRelay::Registered
            );
            break;
        }
        let plain = ws_read_plain(&mut ctrl_ws, &mut ctrl_tls).await.unwrap();
        ctrl_dec.push(&plain).unwrap();
    }

    // Native TCP peer connects and dials the WS-registered browser pin.
    let native_id = PeerStore::open_in_memory()
        .unwrap()
        .transport_identity()
        .unwrap();
    let code = RelayCode::new(&tcp_addr, relay_pin, token).unwrap();
    let (native_relay, _incoming) = Relay::start(code, native_id);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !native_relay.connected() {
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let (native_cert, native_key) = generate_ring_cert();
    let native_pin = pin_of(&native_cert);
    let dial_task = tokio::spawn(async move {
        let tcp = native_relay.dial(browser_pin).await.unwrap();
        let connector = tokio_rustls::TlsConnector::from(native_client_config(
            &native_cert,
            &native_key,
            browser_pin,
        ));
        let mut tls = connector
            .connect(osm_peer_tls::server_name(), tcp)
            .await
            .unwrap();
        assert_eq!(
            tls.get_ref()
                .1
                .negotiated_key_exchange_group()
                .map(|g| g.name()),
            Some(NamedGroup::X25519MLKEM768)
        );
        tls.write_all(b"native-dialed-ws").await.unwrap();
        tls.flush().await.unwrap();
        let mut ack = [0u8; 10];
        tls.read_exact(&mut ack).await.unwrap();
        assert_eq!(&ack, b"ws-got-it!");
    });

    // Browser receives FromRelay::Incoming { ticket } over WS control and joins as TLS server.
    let incoming_ticket = loop {
        if let Some(body) = ctrl_dec.next_body().unwrap() {
            match decode_body_within::<FromRelay>(&body, MAX_RELAY_FRAME_BYTES).unwrap() {
                FromRelay::Incoming { ticket } => break ticket,
                other => panic!("unexpected relay event: {other:?}"),
            }
        }
        let plain = ws_read_plain(&mut ctrl_ws, &mut ctrl_tls).await.unwrap();
        ctrl_dec.push(&plain).unwrap();
    };

    let mut join_ws = connect_ws(&ws_addr, WS_PATH, None).await.unwrap();
    let mut join_hdr = [0u8; 33];
    join_hdr[0] = RELAY_JOIN;
    join_hdr[1..].copy_from_slice(&incoming_ticket);
    let srv_cfg = server_config(
        &browser_id,
        ClientPinPolicy::Pinned(vec![native_pin]),
        fixed_time(),
    )
    .unwrap();
    let mut srv_tls = PinnedTlsStream::new_server(srv_cfg).unwrap();
    let mut plain = ws_finish_handshake(&mut join_ws, &mut srv_tls, join_hdr.to_vec())
        .await
        .unwrap();
    assert_eq!(
        srv_tls.negotiated_kx_group(),
        Some(NamedGroup::X25519MLKEM768)
    );
    while plain.len() < 16 {
        plain.extend_from_slice(&ws_read_plain(&mut join_ws, &mut srv_tls).await.unwrap());
    }
    assert_eq!(&plain, b"native-dialed-ws");
    join_ws
        .send(Message::Binary(Bytes::from(
            srv_tls.write_plain(b"ws-got-it!").unwrap(),
        )))
        .await
        .unwrap();

    dial_task.await.unwrap();
    relay_task.abort();
}

#[tokio::test]
async fn cswsh_origin_and_path_checks_reject_before_upgrade() {
    let dev_origin = "chrome-extension://hjgekjgkjnakgmiopldddikdkcjhnmge";
    let (_tcp_addr, ws_addr, _relay_pin, _token, relay_task) = spawn_dual_relay(RelayWsConfig {
        allow_origins: vec![dev_origin.to_owned()],
        trust_proxy_header: Some(ProxyIpHeader::XForwardedFor),
    })
    .await;

    // Evil web origin -> 403 Forbidden.
    let err = connect_ws(&ws_addr, WS_PATH, Some("https://evil.example"))
        .await
        .unwrap_err();
    assert!(matches!(err, WsError::Http(resp) if resp.status() == StatusCode::FORBIDDEN));

    // Unknown Chrome extension -> 403 Forbidden.
    let err = connect_ws(
        &ws_addr,
        WS_PATH,
        Some("chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, WsError::Http(resp) if resp.status() == StatusCode::FORBIDDEN));

    // Wrong HTTP path or unexpected query string -> 404 Not Found.
    let err = connect_ws(&ws_addr, "/wrong-path", Some(OSM_CHROME_EXTENSION_ORIGIN))
        .await
        .unwrap_err();
    assert!(matches!(err, WsError::Http(resp) if resp.status() == StatusCode::NOT_FOUND));

    let err = connect_ws(
        &ws_addr,
        "/osm-relay?extra=1",
        Some(OSM_CHROME_EXTENSION_ORIGIN),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, WsError::Http(resp) if resp.status() == StatusCode::NOT_FOUND));

    // Burst of 24 rejected origins must not exhaust MAX_UNAUTH_PER_IP (16).
    for _ in 0..24 {
        let err = connect_ws(&ws_addr, WS_PATH, Some("https://spam.example"))
            .await
            .unwrap_err();
        assert!(matches!(err, WsError::Http(resp) if resp.status() == StatusCode::FORBIDDEN));
    }

    // Explicitly allowlisted dev extension origin succeeds immediately after.
    let mut ws = connect_ws(&ws_addr, WS_PATH, Some(dev_origin))
        .await
        .unwrap();
    let _ = ws.close(None).await;

    relay_task.abort();
}

#[tokio::test]
async fn text_websocket_frame_receives_1003_unsupported_close() {
    let (_tcp_addr, ws_addr, _relay_pin, _token, relay_task) =
        spawn_dual_relay(RelayWsConfig::default()).await;

    let mut ws = connect_ws(&ws_addr, WS_PATH, Some(OSM_CHROME_EXTENSION_ORIGIN))
        .await
        .unwrap();
    ws.send(Message::text("plaintext frames forbidden"))
        .await
        .unwrap();

    let reply = tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await
        .expect("timed out waiting for 1003 close")
        .expect("stream ended without close frame")
        .expect("WS error reading close frame");
    match reply {
        Message::Close(Some(frame)) => {
            assert_eq!(frame.code, CloseCode::Unsupported);
        }
        other => panic!("expected Close(1003 Unsupported), got {other:?}"),
    }

    relay_task.abort();
}

#[tokio::test]
async fn malicious_ws_proxy_presenting_wrong_cert_fails_closed_at_inner_tls() {
    // Simulate a compromised reverse proxy that intercepts `/osm-relay` and
    // terminates inner TLS with an attacker-controlled Ed25519 certificate.
    let real_relay_pin = [0x99u8; 32];
    let attacker_id = TransportCert::generate().unwrap();
    let attacker_cfg =
        server_config(&attacker_id, ClientPinPolicy::AnySingleCert, fixed_time()).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap().to_string();
    let mitm_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
        let mut srv_tls = PinnedTlsStream::new_server(attacker_cfg).unwrap();
        let first = ws.next().await.unwrap().unwrap();
        let Message::Binary(data) = first else {
            panic!("expected binary");
        };
        assert_eq!(data[0], RELAY_CONTROL);
        let step = srv_tls.feed_tls(&data[1..]).unwrap();
        ws.send(Message::Binary(Bytes::from(step.outbound_tls)))
            .await
            .unwrap();
        // Browser should reject attacker's cert pin before ever sending the relay token.
        let next = ws.next().await;
        if let Some(Ok(Message::Binary(alert_bytes))) = next {
            // Feeding client's alert must fail handshake and never yield application plaintext.
            let res = srv_tls.feed_tls(&alert_bytes);
            assert!(res.is_err() || res.unwrap().inbound_plain.is_empty());
        }
    });

    let browser_id = TransportCert::generate().unwrap();
    let mut ws = connect_ws(&proxy_addr, WS_PATH, Some(OSM_CHROME_EXTENSION_ORIGIN))
        .await
        .unwrap();
    let cfg = client_config(&browser_id, real_relay_pin, fixed_time()).unwrap();
    let (mut tls, hello) = PinnedTlsStream::new_client(cfg).unwrap();
    let mut opening = vec![RELAY_CONTROL];
    opening.extend_from_slice(&hello);
    let outcome = ws_finish_handshake(&mut ws, &mut tls, opening).await;
    assert!(
        matches!(outcome, Err(PeerTlsError::PinMismatch)),
        "expected PinMismatch against MITM proxy, got {outcome:?}"
    );
    drop(ws);

    mitm_task.await.unwrap();
}
