// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Track 1 end-to-end integration and security tests:
//! verifies pure-Rust `osm-peer-tls` browser pairing (`OSM-BROWSER1-` + 6-digit
//! SAS over `b'B' || b'P'`), remote login fill (`b'B' || 0x16` -> `Desk` ->
//! `FillReply`), disconnect withdrawal, instant revocation, and strict
//! isolation from the vault's `0x16` membership control plane.
#![cfg(feature = "relay-ws")]

use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use osm_browser_link::{
    Caller, FillRequest, Request, Response, CHROMIUM_STORE_EXTENSION_ID, FIREFOX_EXTENSION_ID,
    VERSION,
};
use osm_peer_tls::{
    browser_pair_sas_code, client_config, decode_body_within, encode_frame_within,
    encode_raw_frame_within, BrowserKind, BrowserLinkCode, BrowserPairChallenge,
    BrowserPairDecision, BrowserPairHello, FixedTimeProvider, FrameDecoder, FromRelay,
    PinnedTlsStream, ToRelay, TransportCert, BROWSER_FILL_OPENING, BROWSER_PAIR_SUB_OPENING,
    BROWSER_PAIR_VERSION, MAX_BROWSER_JSON_FRAME_BYTES, MAX_BROWSER_PAIR_FRAME_BYTES,
    MAX_RELAY_FRAME_BYTES, RELAY_CONTROL, RELAY_JOIN, RELAY_PROTOCOL_VERSION,
};
use osm_vault_browser::{Config as DeskConfig, Desk};
use osm_vault_core::{Item, Vault};
use osm_vault_membership::{device_id_from_bytes, ControlNode, NodeOptions};
use osm_vault_peer::{
    control, serve_browser_fills, serve_relay_with_ws, serve_relayed, start_node, AddressBook,
    BrowserPairingListener, BrowserRegistry, MemberEndpoint, PeerStore, Relay, RelayCode,
    RelayWsConfig, OSM_CHROME_EXTENSION_ORIGIN, WS_PATH,
};
use rustls::NamedGroup;
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::{
    client_async,
    tungstenite::{client::IntoClientRequest, Bytes, Message},
    WebSocketStream,
};

fn fixed_time() -> Arc<dyn rustls::time_provider::TimeProvider> {
    Arc::new(FixedTimeProvider(1_765_000_000))
}

async fn connect_ws(ws_url: &str) -> WebSocketStream<TcpStream> {
    let addr = ws_url
        .strip_prefix("ws://")
        .unwrap()
        .strip_suffix(WS_PATH)
        .unwrap();
    let mut req = ws_url.into_client_request().unwrap();
    req.headers_mut()
        .insert("Origin", OSM_CHROME_EXTENSION_ORIGIN.parse().unwrap());
    let tcp = TcpStream::connect(addr).await.unwrap();
    let (ws, _) = client_async(req, tcp).await.unwrap();
    ws
}

async fn ws_finish_handshake(
    ws: &mut WebSocketStream<TcpStream>,
    tls: &mut PinnedTlsStream,
    opening: Vec<u8>,
) -> Result<Vec<u8>, String> {
    ws.send(Message::Binary(Bytes::from(opening)))
        .await
        .map_err(|e| format!("ws send: {e}"))?;
    let mut plain = Vec::new();
    while tls.is_handshaking() {
        let next = tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .map_err(|_| "handshake timed out".to_owned())?;
        let Some(Ok(Message::Binary(data))) = next else {
            return Err(format!(
                "ws closed or non-binary during handshake: {next:?}"
            ));
        };
        let step = tls
            .feed_tls(&data)
            .map_err(|e| format!("tls handshake error: {e}"))?;
        if !step.outbound_tls.is_empty() {
            ws.send(Message::Binary(Bytes::from(step.outbound_tls)))
                .await
                .map_err(|e| format!("ws send outbound: {e}"))?;
        }
        plain.extend_from_slice(&step.inbound_plain);
    }
    Ok(plain)
}

async fn ws_read_plain(
    ws: &mut WebSocketStream<TcpStream>,
    tls: &mut PinnedTlsStream,
) -> Result<Vec<u8>, String> {
    loop {
        let next = tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .map_err(|_| "read timed out".to_owned())?;
        let Some(Ok(Message::Binary(data))) = next else {
            return Err(format!("ws closed: {next:?}"));
        };
        let step = tls.feed_tls(&data).map_err(|e| format!("tls error: {e}"))?;
        if !step.outbound_tls.is_empty() {
            ws.send(Message::Binary(Bytes::from(step.outbound_tls)))
                .await
                .map_err(|e| format!("ws send: {e}"))?;
        }
        if !step.inbound_plain.is_empty() {
            return Ok(step.inbound_plain);
        }
    }
}

async fn dial_device_ticket(
    ws_url: &str,
    browser_id: &TransportCert,
    relay_pin: [u8; 32],
    relay_token: [u8; 32],
    device_pin: [u8; 32],
) -> [u8; 32] {
    let mut ctrl_ws = connect_ws(ws_url).await;
    let ctrl_cfg = client_config(browser_id, relay_pin, fixed_time()).unwrap();
    let (mut ctrl_tls, hello) = PinnedTlsStream::new_client(ctrl_cfg).unwrap();
    let mut opening = vec![RELAY_CONTROL];
    opening.extend_from_slice(&hello);
    let initial = ws_finish_handshake(&mut ctrl_ws, &mut ctrl_tls, opening)
        .await
        .unwrap();
    assert_eq!(
        ctrl_tls.negotiated_kx_group(),
        Some(NamedGroup::X25519MLKEM768)
    );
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
    ctrl_ws
        .send(Message::Binary(Bytes::from(
            ctrl_tls.write_plain(&reg).unwrap(),
        )))
        .await
        .unwrap();
    loop {
        if let Some(body) = dec.next_body().unwrap() {
            assert_eq!(
                decode_body_within::<FromRelay>(&body, MAX_RELAY_FRAME_BYTES).unwrap(),
                FromRelay::Registered
            );
            break;
        }
        let plain = ws_read_plain(&mut ctrl_ws, &mut ctrl_tls).await.unwrap();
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
    ctrl_ws
        .send(Message::Binary(Bytes::from(
            ctrl_tls.write_plain(&dial).unwrap(),
        )))
        .await
        .unwrap();
    loop {
        if let Some(body) = dec.next_body().unwrap() {
            match decode_body_within::<FromRelay>(&body, MAX_RELAY_FRAME_BYTES).unwrap() {
                FromRelay::Ticket { request: 1, ticket } => return ticket,
                other => panic!("unexpected relay response: {other:?}"),
            }
        }
        let plain = ws_read_plain(&mut ctrl_ws, &mut ctrl_tls).await.unwrap();
        dec.push(&plain).unwrap();
    }
}

fn caller_for(kind: BrowserKind) -> Caller {
    match kind {
        BrowserKind::Chromium => {
            Caller::Chromium(format!("chrome-extension://{CHROMIUM_STORE_EXTENSION_ID}/"))
        }
        BrowserKind::Firefox => Caller::Firefox(FIREFOX_EXTENSION_ID.to_owned()),
    }
}

#[tokio::test]
async fn track1_browser_pairing_remote_fill_isolation_withdraw_and_revocation() {
    let dir = tempfile::tempdir().unwrap();

    // 1. Start dual TCP + WS osm-relay.
    let relay_id = PeerStore::open_in_memory()
        .unwrap()
        .transport_identity()
        .unwrap();
    let relay_pin = relay_id.pin();
    let relay_token = [0x5Au8; 32];
    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = tcp_listener.local_addr().unwrap().to_string();
    let ws_addr = ws_listener.local_addr().unwrap().to_string();
    let ws_url = format!("ws://{ws_addr}{WS_PATH}");
    let relay_task = tokio::spawn(async move {
        let _ = serve_relay_with_ws(
            tcp_listener,
            Some(ws_listener),
            RelayWsConfig::default(),
            relay_id,
            relay_token,
        )
        .await;
    });

    // 2. Start a real device (vault + control plane + MemberEndpoint + Desk + isolated BrowserRegistry).
    let vault_path = dir.path().join("vault.sqlite3");
    let (mut vault, _recovery) =
        Vault::create(&vault_path, "correct horse battery staple").unwrap();
    let mut login = Item::new("Example Login");
    login.username = "alice@example.test".to_owned();
    login.password = "hunter2-super-secret".to_owned();
    login.url = "https://login.example/signin".to_owned();
    let login_id = login.id.clone();
    vault.put(login).unwrap();

    let mut peers = PeerStore::open_in_memory().unwrap();
    let device_identity = peers.transport_identity().unwrap();
    let device_pin = device_identity.pin();
    let endpoint =
        MemberEndpoint::new(vault.vault_id(), &mut peers, AddressBook::with_loopback()).unwrap();
    let node: Arc<ControlNode> = start_node(
        dir.path().join("control.sqlite3"),
        device_id_from_bytes(vault.device_id().unwrap()),
        &endpoint,
        NodeOptions::default(),
    )
    .await
    .unwrap();
    control::found(&vault, &mut peers, &node).await.unwrap();

    let relay_code = RelayCode::new(&tcp_addr, relay_pin, relay_token).unwrap();
    let (relay, relayed) = Relay::start(relay_code.clone(), device_identity);
    endpoint.set_relay(Some(relay.clone()));
    let serve_relayed_task =
        tokio::spawn(serve_relayed(relayed, endpoint.clone(), node.clone(), None));

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !relay.connected() {
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let browser_registry = BrowserRegistry::open(dir.path().join("browsers.sqlite3")).unwrap();
    let desk = Desk::new(DeskConfig::default());
    let desk_for_fills = desk.clone();
    let browser_fills_task = tokio::spawn(serve_browser_fills(
        endpoint.clone(),
        browser_registry.clone(),
        move |tls_stream, paired| {
            let desk = desk_for_fills.clone();
            async move {
                osm_vault_browser::serve_remote(
                    tls_stream,
                    caller_for(paired.browser_kind),
                    Some(paired.label),
                    &desk,
                )
                .await;
            }
        },
    ));
    // Give serve_browser_fills a tick to register its sink.
    tokio::time::sleep(Duration::from_millis(25)).await;

    let browser_id = TransportCert::generate().unwrap();
    let browser_pin = browser_id.pin();

    // 3. Security check A: Unpaired browser cannot connect on `b'B' || 0x16`.
    {
        let ticket =
            dial_device_ticket(&ws_url, &browser_id, relay_pin, relay_token, device_pin).await;
        let mut ws = connect_ws(&ws_url).await;
        let cfg = client_config(&browser_id, device_pin, fixed_time()).unwrap();
        let (mut tls, hello) = PinnedTlsStream::new_client(cfg).unwrap();
        let mut opening = vec![RELAY_JOIN];
        opening.extend_from_slice(&ticket);
        opening.push(BROWSER_FILL_OPENING);
        opening.extend_from_slice(&hello);
        // Must fail closed during handshake or be closed right after client Finished.
        if ws_finish_handshake(&mut ws, &mut tls, opening)
            .await
            .is_ok()
        {
            let req = encode_raw_frame_within(b"{}", MAX_BROWSER_JSON_FRAME_BYTES).unwrap();
            let _ = ws
                .send(Message::Binary(Bytes::from(tls.write_plain(&req).unwrap())))
                .await;
            assert!(ws_read_plain(&mut ws, &mut tls).await.is_err());
        }
    }

    // 4. Security check B: `b'B' || b'P'` is dropped when no pairing window is open.
    {
        let ticket =
            dial_device_ticket(&ws_url, &browser_id, relay_pin, relay_token, device_pin).await;
        let mut ws = connect_ws(&ws_url).await;
        let cfg = client_config(&browser_id, device_pin, fixed_time()).unwrap();
        let (mut tls, hello) = PinnedTlsStream::new_client(cfg).unwrap();
        let mut opening = vec![RELAY_JOIN];
        opening.extend_from_slice(&ticket);
        opening.push(BROWSER_FILL_OPENING);
        opening.push(BROWSER_PAIR_SUB_OPENING);
        opening.extend_from_slice(&hello);
        assert!(ws_finish_handshake(&mut ws, &mut tls, opening)
            .await
            .is_err());
    }

    // 5. Pair browser via `OSM-BROWSER1-` + 6-digit SAS over `b'B' || b'P'`.
    {
        let pair_listener =
            BrowserPairingListener::start(&endpoint, &relay_code, &ws_url, "Owner Phone").unwrap();
        let link_code = BrowserLinkCode::decode(pair_listener.link_code()).unwrap();
        assert_eq!(link_code.device_pin, device_pin);
        assert_eq!(link_code.relay_ws_url, ws_url);

        let reg_clone = browser_registry.clone();
        let (sas_tx, sas_rx) = tokio::sync::oneshot::channel::<String>();
        let device_pair_task = tokio::spawn(async move {
            let incoming = pair_listener.next_request().await.unwrap();
            assert_eq!(incoming.browser_pin(), browser_pin);
            assert_eq!(incoming.browser_kind(), BrowserKind::Chromium);
            assert_eq!(incoming.label(), "Work Chrome");
            let device_sas = incoming.sas().to_owned();
            let _ = sas_tx.send(device_sas);
            incoming.approve(&reg_clone).await.unwrap()
        });

        let ticket = dial_device_ticket(
            &link_code.relay_ws_url,
            &browser_id,
            link_code.relay_pin,
            link_code.relay_token,
            link_code.device_pin,
        )
        .await;
        let mut ws = connect_ws(&link_code.relay_ws_url).await;
        let cfg = client_config(&browser_id, link_code.device_pin, fixed_time()).unwrap();
        let (mut tls, hello) = PinnedTlsStream::new_client(cfg).unwrap();
        let mut opening = vec![RELAY_JOIN];
        opening.extend_from_slice(&ticket);
        opening.push(BROWSER_FILL_OPENING);
        opening.push(BROWSER_PAIR_SUB_OPENING);
        opening.extend_from_slice(&hello);
        let initial_plain = ws_finish_handshake(&mut ws, &mut tls, opening)
            .await
            .unwrap();
        assert_eq!(tls.negotiated_kx_group(), Some(NamedGroup::X25519MLKEM768));

        let browser_nonce = [0xABu8; 32];
        let pair_hello = BrowserPairHello {
            version: BROWSER_PAIR_VERSION,
            pair_token: link_code.pair_token,
            browser_kind: BrowserKind::Chromium,
            label: "Work Chrome".to_owned(),
            browser_nonce,
        };
        let hello_frame = encode_frame_within(&pair_hello, MAX_BROWSER_PAIR_FRAME_BYTES).unwrap();
        ws.send(Message::Binary(Bytes::from(
            tls.write_plain(&hello_frame).unwrap(),
        )))
        .await
        .unwrap();

        let mut dec = FrameDecoder::new(MAX_BROWSER_PAIR_FRAME_BYTES);
        dec.push(&initial_plain).unwrap();
        let challenge: BrowserPairChallenge = loop {
            if let Some(body) = dec.next_body().unwrap() {
                break decode_body_within(&body, MAX_BROWSER_PAIR_FRAME_BYTES).unwrap();
            }
            let plain = ws_read_plain(&mut ws, &mut tls).await.unwrap();
            dec.push(&plain).unwrap();
        };
        assert_eq!(challenge.device_label, "Owner Phone");

        let browser_sas = browser_pair_sas_code(
            &link_code.device_pin,
            &browser_pin,
            &link_code.pair_token,
            &challenge.device_nonce,
            &browser_nonce,
        );
        let device_sas = sas_rx.await.unwrap();
        assert_eq!(browser_sas, device_sas);

        let decision: BrowserPairDecision = loop {
            if let Some(body) = dec.next_body().unwrap() {
                break decode_body_within(&body, MAX_BROWSER_PAIR_FRAME_BYTES).unwrap();
            }
            let plain = ws_read_plain(&mut ws, &mut tls).await.unwrap();
            dec.push(&plain).unwrap();
        };
        assert_eq!(decision, BrowserPairDecision::Approved);

        let paired = device_pair_task.await.unwrap();
        assert_eq!(paired.transport_pin, browser_pin);
    }

    // 6. Security check C: Paired browser is NEVER accepted on `0x16` member control/sync plane.
    {
        let ticket =
            dial_device_ticket(&ws_url, &browser_id, relay_pin, relay_token, device_pin).await;
        let mut ws = connect_ws(&ws_url).await;
        let cfg = client_config(&browser_id, device_pin, fixed_time()).unwrap();
        let (mut tls, hello) = PinnedTlsStream::new_client(cfg).unwrap();
        let mut opening = vec![RELAY_JOIN];
        opening.extend_from_slice(&ticket);
        // No `b'B'` byte -> goes straight to `serve_relayed` member `0x16` acceptor!
        opening.extend_from_slice(&hello);
        if ws_finish_handshake(&mut ws, &mut tls, opening)
            .await
            .is_ok()
        {
            let _ = ws
                .send(Message::Binary(Bytes::from(
                    tls.write_plain(b"probe").unwrap(),
                )))
                .await;
            assert!(ws_read_plain(&mut ws, &mut tls).await.is_err());
        }
    }

    // 7. Remote login fill over `b'B' || 0x16` -> Desk -> owner approves -> FillReply!
    {
        let ticket =
            dial_device_ticket(&ws_url, &browser_id, relay_pin, relay_token, device_pin).await;
        let mut ws = connect_ws(&ws_url).await;
        let cfg = client_config(&browser_id, device_pin, fixed_time()).unwrap();
        let (mut tls, hello) = PinnedTlsStream::new_client(cfg).unwrap();
        let mut opening = vec![RELAY_JOIN];
        opening.extend_from_slice(&ticket);
        opening.push(BROWSER_FILL_OPENING);
        opening.extend_from_slice(&hello);
        let initial_plain = ws_finish_handshake(&mut ws, &mut tls, opening)
            .await
            .unwrap();
        assert_eq!(tls.negotiated_kx_group(), Some(NamedGroup::X25519MLKEM768));

        let fill_req = Request::FillRequest(FillRequest {
            version: VERSION,
            request_id: "req-track1-001".to_owned(),
            tab_id: 7,
            frame_id: 0,
            document_id: "doc-track1-001".to_owned(),
            origin: "https://login.example".to_owned(),
        });
        let req_json = serde_json::to_vec(&fill_req).unwrap();
        let req_frame = encode_raw_frame_within(&req_json, MAX_BROWSER_JSON_FRAME_BYTES).unwrap();
        ws.send(Message::Binary(Bytes::from(
            tls.write_plain(&req_frame).unwrap(),
        )))
        .await
        .unwrap();

        let mut dec = FrameDecoder::new(MAX_BROWSER_JSON_FRAME_BYTES);
        dec.push(&initial_plain).unwrap();
        let first_resp: Response = loop {
            if let Some(body) = dec.next_body().unwrap() {
                break serde_json::from_slice(&body).unwrap();
            }
            let plain = ws_read_plain(&mut ws, &mut tls).await.unwrap();
            dec.push(&plain).unwrap();
        };
        assert!(matches!(first_resp, Response::Waiting(w) if w.request_id == "req-track1-001"));

        // Phone/desktop Desk displays the request with authenticated label + matching login.
        let choices = desk.choices(Some(&vault)).unwrap().expect("pending choice");
        assert_eq!(choices.request_id, "req-track1-001");
        assert_eq!(choices.origin, "https://login.example");
        assert_eq!(choices.browser, "Chromium");
        assert_eq!(choices.browser_label.as_deref(), Some("Work Chrome"));
        assert_eq!(choices.logins.len(), 1);
        assert_eq!(choices.logins[0].id, login_id);

        // Owner approves on phone -> FillReply travels back over X25519MLKEM768 -> WS.
        let session = choices.session.unwrap();
        desk.approve("req-track1-001", &login_id, session, &vault)
            .unwrap();

        let final_resp: Response = loop {
            if let Some(body) = dec.next_body().unwrap() {
                break serde_json::from_slice(&body).unwrap();
            }
            let plain = ws_read_plain(&mut ws, &mut tls).await.unwrap();
            dec.push(&plain).unwrap();
        };
        match final_resp {
            Response::FillReply(reply) => {
                assert_eq!(reply.request_id, "req-track1-001");
                assert_eq!(reply.origin, "https://login.example");
                assert_eq!(reply.username, "alice@example.test");
                assert_eq!(reply.password, "hunter2-super-secret");
            }
            other => panic!("expected FillReply, got {other:?}"),
        }
    }

    // 8. Closing WebSocket mid-wait withdraws the pending request from Desk immediately.
    {
        let ticket =
            dial_device_ticket(&ws_url, &browser_id, relay_pin, relay_token, device_pin).await;
        let mut ws = connect_ws(&ws_url).await;
        let cfg = client_config(&browser_id, device_pin, fixed_time()).unwrap();
        let (mut tls, hello) = PinnedTlsStream::new_client(cfg).unwrap();
        let mut opening = vec![RELAY_JOIN];
        opening.extend_from_slice(&ticket);
        opening.push(BROWSER_FILL_OPENING);
        opening.extend_from_slice(&hello);
        let initial_plain = ws_finish_handshake(&mut ws, &mut tls, opening)
            .await
            .unwrap();

        let fill_req = Request::FillRequest(FillRequest {
            version: VERSION,
            request_id: "req-track1-withdraw".to_owned(),
            tab_id: 8,
            frame_id: 0,
            document_id: "doc-track1-withdraw".to_owned(),
            origin: "https://login.example".to_owned(),
        });
        let req_frame = encode_raw_frame_within(
            &serde_json::to_vec(&fill_req).unwrap(),
            MAX_BROWSER_JSON_FRAME_BYTES,
        )
        .unwrap();
        ws.send(Message::Binary(Bytes::from(
            tls.write_plain(&req_frame).unwrap(),
        )))
        .await
        .unwrap();
        let mut dec = FrameDecoder::new(MAX_BROWSER_JSON_FRAME_BYTES);
        dec.push(&initial_plain).unwrap();
        loop {
            if dec.next_body().unwrap().is_some() {
                break;
            }
            let plain = ws_read_plain(&mut ws, &mut tls).await.unwrap();
            dec.push(&plain).unwrap();
        }
        assert!(desk.choices(Some(&vault)).unwrap().is_some());

        // Browser drops connection -> Desk withdraws prompt automatically.
        let _ = ws.close(None).await;
        drop(ws);
        let withdraw_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while desk.choices(Some(&vault)).unwrap().is_some() {
            assert!(tokio::time::Instant::now() < withdraw_deadline);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    // 9. Revoking browser in BrowserRegistry immediately blocks future `b'B'` connections.
    assert!(browser_registry.remove(&browser_pin).unwrap());
    {
        let ticket =
            dial_device_ticket(&ws_url, &browser_id, relay_pin, relay_token, device_pin).await;
        let mut ws = connect_ws(&ws_url).await;
        let cfg = client_config(&browser_id, device_pin, fixed_time()).unwrap();
        let (mut tls, hello) = PinnedTlsStream::new_client(cfg).unwrap();
        let mut opening = vec![RELAY_JOIN];
        opening.extend_from_slice(&ticket);
        opening.push(BROWSER_FILL_OPENING);
        opening.extend_from_slice(&hello);
        if ws_finish_handshake(&mut ws, &mut tls, opening)
            .await
            .is_ok()
        {
            let req = encode_raw_frame_within(b"{}", MAX_BROWSER_JSON_FRAME_BYTES).unwrap();
            let _ = ws
                .send(Message::Binary(Bytes::from(tls.write_plain(&req).unwrap())))
                .await;
            assert!(ws_read_plain(&mut ws, &mut tls).await.is_err());
        }
    }

    browser_fills_task.abort();
    serve_relayed_task.abort();
    relay_task.abort();
    node.shutdown().await;
}
