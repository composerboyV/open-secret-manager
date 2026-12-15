// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! End-to-end test of `osm_mobile::Device`'s Track 1 remote browser API:
//! pairing via `OSM-BROWSER1-` + 6-digit SAS, approving a remote login fill
//! through `Desk` over `b'B'`, and revoking the paired browser immediately.

use std::sync::Arc;
use std::time::Duration;

use osm_browser_link::{FillRequest, Request, Response, VERSION};
use osm_mobile::{Device, RemoteBrowserKind};
use osm_peer_tls::{
    browser_pair_sas_code, client_config, decode_body_within, encode_frame_within,
    encode_raw_frame_within, BrowserKind, BrowserLinkCode, BrowserPairChallenge,
    BrowserPairDecision, BrowserPairHello, FixedTimeProvider, FrameDecoder, FromRelay,
    PinnedTlsStream, ToRelay, TransportCert, BROWSER_FILL_OPENING, BROWSER_PAIR_SUB_OPENING,
    BROWSER_PAIR_VERSION, MAX_BROWSER_JSON_FRAME_BYTES, MAX_BROWSER_PAIR_FRAME_BYTES,
    MAX_RELAY_FRAME_BYTES, RELAY_CONTROL, RELAY_JOIN, RELAY_PROTOCOL_VERSION,
};
use osm_vault_core::{Item, Vault};
use osm_vault_membership::{device_id_from_bytes, NodeOptions};
use osm_vault_peer::{
    control, serve_relay, start_node, AddressBook, MemberEndpoint, NoKeystore, PeerStore, RelayCode,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn fixed_time() -> Arc<FixedTimeProvider> {
    Arc::new(FixedTimeProvider(1_765_000_000))
}

async fn finish_tls_tcp(
    tcp: &mut TcpStream,
    tls: &mut PinnedTlsStream,
    opening: &[u8],
) -> Result<Vec<u8>, String> {
    tcp.write_all(opening)
        .await
        .map_err(|e| format!("write opening: {e}"))?;
    tcp.flush().await.map_err(|e| format!("flush: {e}"))?;
    let mut plain = Vec::new();
    let mut buf = [0u8; 8192];
    while tls.is_handshaking() {
        let n = tokio::time::timeout(Duration::from_secs(5), tcp.read(&mut buf))
            .await
            .map_err(|_| "handshake timed out".to_owned())?
            .map_err(|e| format!("read: {e}"))?;
        if n == 0 {
            return Err("eof during handshake".to_owned());
        }
        let step = tls
            .feed_tls(&buf[..n])
            .map_err(|e| format!("tls error: {e}"))?;
        if !step.outbound_tls.is_empty() {
            tcp.write_all(&step.outbound_tls)
                .await
                .map_err(|e| format!("write outbound: {e}"))?;
            tcp.flush().await.map_err(|e| format!("flush: {e}"))?;
        }
        plain.extend_from_slice(&step.inbound_plain);
    }
    Ok(plain)
}

async fn read_plain_tcp(tcp: &mut TcpStream, tls: &mut PinnedTlsStream) -> Result<Vec<u8>, String> {
    let mut buf = [0u8; 8192];
    loop {
        let n = tokio::time::timeout(Duration::from_secs(5), tcp.read(&mut buf))
            .await
            .map_err(|_| "read timed out".to_owned())?
            .map_err(|e| format!("read: {e}"))?;
        if n == 0 {
            return Err("eof".to_owned());
        }
        let step = tls
            .feed_tls(&buf[..n])
            .map_err(|e| format!("tls error: {e}"))?;
        if !step.outbound_tls.is_empty() {
            tcp.write_all(&step.outbound_tls)
                .await
                .map_err(|e| format!("write outbound: {e}"))?;
            tcp.flush().await.map_err(|e| format!("flush: {e}"))?;
        }
        if !step.inbound_plain.is_empty() {
            return Ok(step.inbound_plain);
        }
    }
}

async fn dial_ticket_tcp(
    relay_addr: &str,
    browser_id: &TransportCert,
    relay_pin: [u8; 32],
    relay_token: [u8; 32],
    device_pin: [u8; 32],
) -> [u8; 32] {
    let mut tcp = TcpStream::connect(relay_addr).await.unwrap();
    let cfg = client_config(browser_id, relay_pin, fixed_time()).unwrap();
    let (mut tls, hello) = PinnedTlsStream::new_client(cfg).unwrap();
    let mut opening = vec![RELAY_CONTROL];
    opening.extend_from_slice(&hello);
    let initial = finish_tls_tcp(&mut tcp, &mut tls, &opening).await.unwrap();

    let mut dec = FrameDecoder::new(MAX_RELAY_FRAME_BYTES);
    dec.push(&initial).unwrap();
    let reg = encode_frame_within(
        &ToRelay::Register {
            version: RELAY_PROTOCOL_VERSION,
            token: relay_token,
        },
        MAX_RELAY_FRAME_BYTES,
    )
    .unwrap();
    tcp.write_all(&tls.write_plain(&reg).unwrap())
        .await
        .unwrap();
    tcp.flush().await.unwrap();
    loop {
        if let Some(body) = dec.next_body().unwrap() {
            assert_eq!(
                decode_body_within::<FromRelay>(&body, MAX_RELAY_FRAME_BYTES).unwrap(),
                FromRelay::Registered
            );
            break;
        }
        let plain = read_plain_tcp(&mut tcp, &mut tls).await.unwrap();
        dec.push(&plain).unwrap();
    }

    let dial = encode_frame_within(
        &ToRelay::Dial {
            request: 1,
            to: device_pin,
        },
        MAX_RELAY_FRAME_BYTES,
    )
    .unwrap();
    tcp.write_all(&tls.write_plain(&dial).unwrap())
        .await
        .unwrap();
    tcp.flush().await.unwrap();
    loop {
        if let Some(body) = dec.next_body().unwrap() {
            match decode_body_within::<FromRelay>(&body, MAX_RELAY_FRAME_BYTES).unwrap() {
                FromRelay::Ticket { request: 1, ticket } => return ticket,
                other => panic!("unexpected relay reply: {other:?}"),
            }
        }
        let plain = read_plain_tcp(&mut tcp, &mut tls).await.unwrap();
        dec.push(&plain).unwrap();
    }
}

#[test]
fn mobile_device_pairs_remote_browser_approves_login_and_revokes() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    let dir = tempfile::tempdir().unwrap();
    let phone_dir = dir.path().join("phone");
    std::fs::create_dir_all(&phone_dir).unwrap();

    // Start a local osm-relay on loopback.
    let relay_id = PeerStore::open_in_memory()
        .unwrap()
        .transport_identity()
        .unwrap();
    let relay_pin = relay_id.pin();
    let relay_token = [0x33u8; 32];
    let (relay_addr, relay_task) = rt.block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let task = tokio::spawn(async move {
            let _ = serve_relay(listener, relay_id, relay_token).await;
        });
        (addr, task)
    });
    let relay_code = RelayCode::new(&relay_addr, relay_pin, relay_token)
        .unwrap()
        .encode()
        .unwrap();
    let ws_url = "wss://relay.example/osm-relay".to_owned();

    // Provision a founded vault + peer store inside `phone_dir` so `Device`
    // comes online directly with a login and relay code.
    let (mut vault, _) = Vault::create(
        phone_dir.join("vault.sqlite3"),
        "correct horse battery staple",
    )
    .unwrap();
    let mut login = Item::new("Work Portal");
    login.username = "owner@portal.example".to_owned();
    login.password = "mobile-approved-secret!".to_owned();
    login.url = "https://portal.example/login".to_owned();
    let login_id = login.id.clone();
    vault.put(login).unwrap();
    vault
        .set_relay_with_ws(Some(relay_code.as_str()), Some(&ws_url))
        .unwrap();
    let mut peers = PeerStore::open(phone_dir.join("peers.sqlite3"), Arc::new(NoKeystore)).unwrap();
    peers.set_relay_code(Some(relay_code.as_str())).unwrap();
    rt.block_on(async {
        let endpoint = MemberEndpoint::new(
            vault.vault_id(),
            &mut peers,
            AddressBook::open_allowing_loopback(phone_dir.join("peers.sqlite3")).unwrap(),
        )
        .unwrap();
        let node = start_node(
            phone_dir.join("control.sqlite3"),
            device_id_from_bytes(vault.device_id().unwrap()),
            &endpoint,
            NodeOptions::default(),
        )
        .await
        .unwrap();
        control::found(&vault, &mut peers, &node).await.unwrap();
        node.shutdown().await;
    });
    drop(peers);
    drop(vault);

    // Open mobile `Device`, unlock, and go online (connecting to `osm-relay`).
    let device = Arc::new(Device::open_listening_on(phone_dir, 0).unwrap());
    device.allow_loopback_for_tests();
    device
        .unlock("correct horse battery staple".to_owned())
        .unwrap();
    assert_eq!(
        device.relay_ws_url().unwrap().as_deref(),
        Some(ws_url.as_str())
    );
    assert!(device.paired_browsers().is_empty());

    let start = device
        .start_browser_pairing(ws_url.clone(), "My Phone".to_owned())
        .unwrap();
    let link_code = BrowserLinkCode::decode(&start.link_code).unwrap();
    assert_eq!(link_code.relay_ws_url, ws_url);
    assert_eq!(link_code.relay_pin, relay_pin);

    // Give the phone's Relay connection a brief moment to register on osm-relay.
    std::thread::sleep(Duration::from_millis(150));

    // Phone awaits browser connection on a background thread while pure-Rust browser dials.
    let device_for_await = device.clone();
    let await_handle = std::thread::spawn(move || device_for_await.await_browser_pairing());

    let browser_id = TransportCert::generate().unwrap();
    let browser_pin = browser_id.pin();
    let browser_nonce = [0x77u8; 32];

    let (browser_sas, mut pair_tcp, mut pair_tls, mut pair_dec) = rt.block_on(async {
        let ticket = dial_ticket_tcp(
            &relay_addr,
            &browser_id,
            link_code.relay_pin,
            link_code.relay_token,
            link_code.device_pin,
        )
        .await;
        let mut tcp = TcpStream::connect(&relay_addr).await.unwrap();
        let cfg = client_config(&browser_id, link_code.device_pin, fixed_time()).unwrap();
        let (mut tls, hello) = PinnedTlsStream::new_client(cfg).unwrap();
        let mut opening = vec![RELAY_JOIN];
        opening.extend_from_slice(&ticket);
        opening.push(BROWSER_FILL_OPENING);
        opening.push(BROWSER_PAIR_SUB_OPENING);
        opening.extend_from_slice(&hello);
        let initial = finish_tls_tcp(&mut tcp, &mut tls, &opening).await.unwrap();

        let hello_msg = BrowserPairHello {
            version: BROWSER_PAIR_VERSION,
            pair_token: link_code.pair_token,
            browser_kind: BrowserKind::Firefox,
            label: "Laptop Firefox".to_owned(),
            browser_nonce,
        };
        let frame = encode_frame_within(&hello_msg, MAX_BROWSER_PAIR_FRAME_BYTES).unwrap();
        tcp.write_all(&tls.write_plain(&frame).unwrap())
            .await
            .unwrap();
        tcp.flush().await.unwrap();

        let mut dec = FrameDecoder::new(MAX_BROWSER_PAIR_FRAME_BYTES);
        dec.push(&initial).unwrap();
        let challenge: BrowserPairChallenge = loop {
            if let Some(body) = dec.next_body().unwrap() {
                break decode_body_within(&body, MAX_BROWSER_PAIR_FRAME_BYTES).unwrap();
            }
            let plain = read_plain_tcp(&mut tcp, &mut tls).await.unwrap();
            dec.push(&plain).unwrap();
        };
        assert_eq!(challenge.device_label, "My Phone");
        let sas = browser_pair_sas_code(
            &link_code.device_pin,
            &browser_pin,
            &link_code.pair_token,
            &challenge.device_nonce,
            &browser_nonce,
        );
        (sas, tcp, tls, dec)
    });

    let prompt = await_handle.join().unwrap().unwrap();
    assert_eq!(prompt.sas, browser_sas);
    assert_eq!(prompt.label, "Laptop Firefox");
    assert_eq!(prompt.browser_kind, "firefox");

    // Owner confirms on phone -> persisted in browsers.sqlite3 & Approved sent.
    let paired = device
        .confirm_browser_pairing(true)
        .unwrap()
        .expect("paired browser info");
    assert_eq!(paired.pin_hex, prompt.browser_pin_hex);
    assert_eq!(device.paired_browsers(), vec![paired.clone()]);

    rt.block_on(async {
        let decision: BrowserPairDecision = loop {
            if let Some(body) = pair_dec.next_body().unwrap() {
                break decode_body_within(&body, MAX_BROWSER_PAIR_FRAME_BYTES).unwrap();
            }
            let plain = read_plain_tcp(&mut pair_tcp, &mut pair_tls).await.unwrap();
            pair_dec.push(&plain).unwrap();
        };
        assert_eq!(decision, BrowserPairDecision::Approved);
    });

    // Paired browser sends a remote login FillRequest over `b'B' || 0x16`.
    let (mut fill_tcp, mut fill_tls, mut fill_dec) = rt.block_on(async {
        let ticket = dial_ticket_tcp(
            &relay_addr,
            &browser_id,
            relay_pin,
            relay_token,
            link_code.device_pin,
        )
        .await;
        let mut tcp = TcpStream::connect(&relay_addr).await.unwrap();
        let cfg = client_config(&browser_id, link_code.device_pin, fixed_time()).unwrap();
        let (mut tls, hello) = PinnedTlsStream::new_client(cfg).unwrap();
        let mut opening = vec![RELAY_JOIN];
        opening.extend_from_slice(&ticket);
        opening.push(BROWSER_FILL_OPENING);
        opening.extend_from_slice(&hello);
        let initial = finish_tls_tcp(&mut tcp, &mut tls, &opening).await.unwrap();

        let req = Request::FillRequest(FillRequest {
            version: VERSION,
            request_id: "mob-req-01".to_owned(),
            tab_id: 3,
            frame_id: 0,
            document_id: "mob-doc-01".to_owned(),
            origin: "https://portal.example".to_owned(),
        });
        let frame = encode_raw_frame_within(
            &serde_json::to_vec(&req).unwrap(),
            MAX_BROWSER_JSON_FRAME_BYTES,
        )
        .unwrap();
        tcp.write_all(&tls.write_plain(&frame).unwrap())
            .await
            .unwrap();
        tcp.flush().await.unwrap();

        let mut dec = FrameDecoder::new(MAX_BROWSER_JSON_FRAME_BYTES);
        dec.push(&initial).unwrap();
        let waiting: Response = loop {
            if let Some(body) = dec.next_body().unwrap() {
                break serde_json::from_slice(&body).unwrap();
            }
            let plain = read_plain_tcp(&mut tcp, &mut tls).await.unwrap();
            dec.push(&plain).unwrap();
        };
        assert!(matches!(waiting, Response::Waiting(w) if w.request_id == "mob-req-01"));
        (tcp, tls, dec)
    });

    // Phone inspects the pending remote browser request and approves the login.
    let pending = device
        .remote_browser_request()
        .unwrap()
        .expect("pending remote request");
    assert_eq!(pending.request_id, "mob-req-01");
    assert_eq!(pending.origin, "https://portal.example");
    assert_eq!(pending.browser, "Firefox");
    assert_eq!(pending.browser_label, "Laptop Firefox");
    assert_eq!(pending.kind, RemoteBrowserKind::Login);
    assert!(!pending.locked);
    assert_eq!(pending.logins.len(), 1);
    assert_eq!(pending.logins[0].id, login_id);

    device
        .approve_remote_login("mob-req-01".to_owned(), login_id)
        .unwrap();

    rt.block_on(async {
        let reply: Response = loop {
            if let Some(body) = fill_dec.next_body().unwrap() {
                break serde_json::from_slice(&body).unwrap();
            }
            let plain = read_plain_tcp(&mut fill_tcp, &mut fill_tls).await.unwrap();
            fill_dec.push(&plain).unwrap();
        };
        match reply {
            Response::FillReply(fill) => {
                assert_eq!(fill.username, "owner@portal.example");
                assert_eq!(fill.password, "mobile-approved-secret!");
            }
            other => panic!("expected FillReply, got {other:?}"),
        }
    });

    // Revoke paired browser on phone -> immediately rejected on next `b'B'` connect.
    assert!(device
        .remove_paired_browser(paired.pin_hex.clone())
        .unwrap());
    assert!(device.paired_browsers().is_empty());

    rt.block_on(async {
        let ticket = dial_ticket_tcp(
            &relay_addr,
            &browser_id,
            relay_pin,
            relay_token,
            link_code.device_pin,
        )
        .await;
        let mut tcp = TcpStream::connect(&relay_addr).await.unwrap();
        let cfg = client_config(&browser_id, link_code.device_pin, fixed_time()).unwrap();
        let (mut tls, hello) = PinnedTlsStream::new_client(cfg).unwrap();
        let mut opening = vec![RELAY_JOIN];
        opening.extend_from_slice(&ticket);
        opening.push(BROWSER_FILL_OPENING);
        opening.extend_from_slice(&hello);
        if finish_tls_tcp(&mut tcp, &mut tls, &opening).await.is_ok() {
            let frame = encode_raw_frame_within(b"{}", MAX_BROWSER_JSON_FRAME_BYTES).unwrap();
            let _ = tcp.write_all(&tls.write_plain(&frame).unwrap()).await;
            let _ = tcp.flush().await;
            assert!(read_plain_tcp(&mut tcp, &mut tls).await.is_err());
        }
    });

    device.go_offline();
    relay_task.abort();
}
