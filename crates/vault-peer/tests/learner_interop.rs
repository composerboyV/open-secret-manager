// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! End-to-end native interop tests for Track 2 non-voting Raft learner
//! enrollment, hybrid `OSK2` epoch-key unwrapping, bidirectional Sync v2,
//! epoch rotation, and removal over live `osm-relay --ws-listen` + unmodified
//! `osm-vault-peer` (`ControlNode`, `MemberEndpoint`, `PairingListener`).
#![cfg(feature = "relay-ws")]

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures_util::{SinkExt, StreamExt};
use osm_vault_core::{Item, StandaloneVault, Vault};
use osm_vault_membership::{device_id_from_bytes, ControlNode, NodeOptions};
use osm_vault_peer::{
    control::{self, Voting},
    invite, invite_through_relay, serve_relay_with_ws, serve_relayed, start_node, AddressBook,
    MemberEndpoint, MemberSync, PairingListener, PeerStore, Relay, RelayCode, RelayWsConfig,
    MAX_INVITATION_TTL_SECS, OSM_CHROME_EXTENSION_ORIGIN, WS_PATH,
};
use osm_vault_sync::{InvitationPolicy, InvitationStore};
use osm_wasm_vault::session::{
    learner_sync_overview, LearnerJoinDriver, LearnerSyncDriver, SessionAction,
};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Mutex};
use tokio_tungstenite::{
    client_async,
    tungstenite::{client::IntoClientRequest, Bytes, Message},
};

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(1_765_000_000, |d| d.as_secs())
}

async fn connect_ws(
    ws_url: &str,
) -> tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>> {
    let addr = ws_url
        .strip_prefix("ws://")
        .unwrap()
        .strip_suffix(WS_PATH)
        .unwrap();
    let mut req = ws_url.into_client_request().unwrap();
    req.headers_mut()
        .insert("Origin", OSM_CHROME_EXTENSION_ORIGIN.parse().unwrap());
    let tcp = TcpStream::connect(addr).await.unwrap();
    let (ws, _) = client_async(req, tokio_tungstenite::MaybeTlsStream::Plain(tcp))
        .await
        .unwrap();
    ws
}

enum WsEvent {
    Bytes(u32, Vec<u8>),
    Closed(u32),
}

struct WsMux {
    ws_url: String,
    writers: HashMap<u32, mpsc::UnboundedSender<Vec<u8>>>,
    events_tx: mpsc::UnboundedSender<WsEvent>,
    events_rx: mpsc::UnboundedReceiver<WsEvent>,
}

impl WsMux {
    fn new(ws_url: String) -> Self {
        let (events_tx, events_rx) = mpsc::unbounded_channel();
        Self {
            ws_url,
            writers: HashMap::new(),
            events_tx,
            events_rx,
        }
    }

    async fn apply(&mut self, actions: Vec<SessionAction>) {
        for action in actions {
            match action {
                SessionAction::OpenSocket {
                    socket_id,
                    initial_bytes,
                } => {
                    let ws = connect_ws(&self.ws_url).await;
                    let (mut sink, mut stream) = ws.split();
                    let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
                    if !initial_bytes.is_empty() {
                        let _ = tx.send(initial_bytes);
                    }
                    self.writers.insert(socket_id, tx);
                    let events_tx = self.events_tx.clone();
                    tokio::spawn(async move {
                        let writer = tokio::spawn(async move {
                            while let Some(chunk) = rx.recv().await {
                                if sink
                                    .send(Message::Binary(Bytes::from(chunk)))
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                            let _ = sink.close().await;
                        });
                        while let Some(msg) = stream.next().await {
                            match msg {
                                Ok(Message::Binary(data)) => {
                                    if events_tx
                                        .send(WsEvent::Bytes(socket_id, data.to_vec()))
                                        .is_err()
                                    {
                                        break;
                                    }
                                }
                                Ok(Message::Ping(_) | Message::Pong(_)) => continue,
                                _ => break,
                            }
                        }
                        writer.abort();
                        let _ = events_tx.send(WsEvent::Closed(socket_id));
                    });
                }
                SessionAction::SendBytes { socket_id, bytes } => {
                    if let Some(tx) = self.writers.get(&socket_id) {
                        let _ = tx.send(bytes);
                    }
                }
                SessionAction::CloseSocket { socket_id } => {
                    self.writers.remove(&socket_id);
                }
            }
        }
    }

    async fn next_event(&mut self, timeout: Duration) -> Option<WsEvent> {
        tokio::time::timeout(timeout, self.events_rx.recv())
            .await
            .ok()
            .flatten()
    }
}

struct TestCluster {
    _dir: tempfile::TempDir,
    ws_url: String,
    relay_code: RelayCode,
    vault: Arc<Mutex<Vault>>,
    peers: Arc<Mutex<PeerStore>>,
    invitations: Arc<Mutex<InvitationStore>>,
    endpoint: MemberEndpoint,
    node: Arc<ControlNode>,
}

impl TestCluster {
    async fn start() -> Self {
        let dir = tempfile::tempdir().unwrap();

        // Start live osm-relay with both TCP and WebSocket listeners.
        let relay_id = PeerStore::open_in_memory()
            .unwrap()
            .transport_identity()
            .unwrap();
        let relay_pin = relay_id.pin();
        let relay_token = [0x42u8; 32];
        let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_addr = tcp_listener.local_addr().unwrap();
        let ws_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ws_addr = ws_listener.local_addr().unwrap();
        let ws_url = format!("ws://{ws_addr}{WS_PATH}");
        let relay_code = RelayCode::new(&tcp_addr.to_string(), relay_pin, relay_token).unwrap();

        tokio::spawn(async move {
            let _ = serve_relay_with_ws(
                tcp_listener,
                Some(ws_listener),
                RelayWsConfig::default(),
                relay_id,
                relay_token,
            )
            .await;
        });

        // Start unmodified native Desktop device.
        let vault_path = dir.path().join("desktop.osm");
        let (mut vault, _) = Vault::create(&vault_path, "desktop-pass").unwrap();
        let mut item = Item::new("Desktop Login");
        item.username = "alice@example.com".into();
        item.password = "SuperSecret!42".into();
        item.url = "https://example.com".into();
        vault.put(item).unwrap();

        let mut peers = PeerStore::open_in_memory().unwrap();
        let endpoint =
            MemberEndpoint::new(vault.vault_id(), &mut peers, AddressBook::with_loopback())
                .unwrap();
        let desktop_device = device_id_from_bytes(vault.device_id().unwrap());
        let node = start_node(
            dir.path().join("desktop-control.db"),
            desktop_device,
            &endpoint,
            NodeOptions {
                write_timeout: Duration::from_secs(5),
                ..NodeOptions::default()
            },
        )
        .await
        .unwrap();

        control::found(&vault, &mut peers, &node).await.unwrap();

        let (sync_tx, mut sync_rx) = mpsc::channel::<MemberSync>(8);
        let transport = peers.transport_identity().unwrap();
        let (relay, relayed) = Relay::start(relay_code.clone(), transport);
        endpoint.set_relay(Some(relay.clone()));
        tokio::spawn(serve_relayed(
            relayed,
            endpoint.clone(),
            node.clone(),
            Some(sync_tx),
        ));

        for _ in 0..100 {
            if relay.connected() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(relay.connected(), "desktop failed to connect to relay");

        let vault = Arc::new(Mutex::new(vault));
        let peers = Arc::new(Mutex::new(peers));
        let invitations = Arc::new(Mutex::new(
            InvitationStore::open_in_memory(InvitationPolicy::default()).unwrap(),
        ));

        // Background catch-up task (same as `osm-peer`): auto-grants OSK2 keys
        // once learner enrollment completes and reconciles state updates.
        let v_catch = vault.clone();
        let n_catch = node.clone();
        tokio::spawn(async move {
            let mut applied = n_catch.subscribe();
            loop {
                let state = n_catch.state();
                let grants = {
                    let mut v = v_catch.lock().await;
                    let _ = control::reconcile(&mut v, &state);
                    let _ = v.process_staged();
                    control::grant_requests(&v, &state).unwrap_or_default()
                };
                for req in grants {
                    let _ = control::submit(&n_catch, req).await;
                }
                if applied.changed().await.is_err() {
                    break;
                }
            }
        });

        // Background incoming sync server (same as `osm-peer`).
        let v_sync = vault.clone();
        let n_sync = node.clone();
        tokio::spawn(async move {
            while let Some(conn) = sync_rx.recv().await {
                let state = n_sync.state();
                let _ = conn.run_shared(&*v_sync, &state).await;
            }
        });

        Self {
            _dir: dir,
            ws_url,
            relay_code,
            vault,
            peers,
            invitations,
            endpoint,
            node,
        }
    }
}

async fn run_browser_sync(
    vault: &mut StandaloneVault,
    ws_url: &str,
    catchup_wait_ms: u64,
) -> osm_wasm_vault::session::LearnerSyncStatus {
    let (mut driver, init_actions) = LearnerSyncDriver::start(vault).unwrap();
    assert_eq!(driver.relay_ws_url(), ws_url);
    let mut mux = WsMux::new(ws_url.to_owned());
    mux.apply(init_actions).await;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    let mut registered_at: Option<tokio::time::Instant> = None;

    loop {
        let st = driver.status();
        if st.done {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "learner sync timed out: {st:?}"
        );
        if st.relay_registered && !st.peers_dialed {
            let since = *registered_at.get_or_insert_with(tokio::time::Instant::now);
            if st.control_heartbeat_received
                || since.elapsed() >= Duration::from_millis(catchup_wait_ms)
            {
                let dial_actions = driver.dial_peers(vault).unwrap();
                mux.apply(dial_actions).await;
                if driver.status().done {
                    break;
                }
            }
        }
        if let Some(ev) = mux.next_event(Duration::from_millis(100)).await {
            match ev {
                WsEvent::Bytes(id, data) => {
                    let actions = driver.on_socket_bytes(vault, id, &data).unwrap();
                    mux.apply(actions).await;
                }
                WsEvent::Closed(id) => {
                    driver.on_socket_closed(id);
                }
            }
        }
    }

    driver.save_state(vault, now_unix()).unwrap();
    let final_status = driver.status();
    mux.apply(driver.close_all()).await;
    final_status
}

#[tokio::test]
async fn join_sync_rotate_and_remove_over_ws_relay() {
    let cluster = TestCluster::start().await;

    // 1. Desktop creates an away non-voting invitation.
    let listener = {
        let mut peers = cluster.peers.lock().await;
        PairingListener::bind("127.0.0.1:0", &mut peers)
            .await
            .unwrap()
    };
    let invitation = {
        let vault = cluster.vault.lock().await;
        let mut invs = cluster.invitations.lock().await;
        let mut peers = cluster.peers.lock().await;
        invite_through_relay(
            &vault,
            &mut invs,
            &mut peers,
            Vec::new(),
            &cluster.relay_code,
            now_unix(),
            MAX_INVITATION_TTL_SECS,
        )
        .unwrap()
    };
    listener.expect_token(invitation.token_digest());
    listener.through(&cluster.endpoint);
    let code = invitation.encode().unwrap().to_string();

    // Spawn Desktop pairing acceptor task.
    let (desktop_sas_tx, desktop_sas_rx) = tokio::sync::oneshot::channel::<String>();
    let (desktop_approve_tx, desktop_approve_rx) = tokio::sync::oneshot::channel::<()>();
    let d_vault = cluster.vault.clone();
    let d_invs = cluster.invitations.clone();
    let d_peers = cluster.peers.clone();
    let d_endpoint = cluster.endpoint.clone();
    let d_node = cluster.node.clone();
    let d_relay = cluster.relay_code.clone();

    let desktop_pair = tokio::spawn(async move {
        let incoming = listener.next_request().await.unwrap();
        let challenged = {
            let v = d_vault.lock().await;
            let invs = d_invs.lock().await;
            let mut p = d_peers.lock().await;
            incoming
                .review(
                    &v,
                    &invs,
                    &mut p,
                    Voting::WithoutVote,
                    Some(&d_relay),
                    now_unix(),
                )
                .unwrap()
        };
        let pending = challenged.complete().await.unwrap();
        let _ = desktop_sas_tx.send(pending.sas());
        desktop_approve_rx.await.unwrap();

        let (proposal, approved) = {
            let v = d_vault.lock().await;
            let mut invs = d_invs.lock().await;
            pending
                .approve_enrollment(
                    &v,
                    &mut invs,
                    &d_node.state(),
                    d_endpoint.roster(),
                    Voting::WithoutVote,
                    d_endpoint.listen_port(),
                    now_unix(),
                )
                .unwrap()
        };
        control::submit(&d_node, proposal).await.unwrap();
        approved.send(&d_node).await.unwrap();
    });

    // 2. Browser starts LearnerJoinDriver over real WebSockets.
    let (mut join_driver, init_actions) =
        LearnerJoinDriver::start(&code, &cluster.ws_url, now_unix()).unwrap();
    let mut join_mux = WsMux::new(cluster.ws_url.clone());
    join_mux.apply(init_actions).await;

    let mut desktop_sas_rx = Some(desktop_sas_rx);
    let mut desktop_approve_tx = Some(desktop_approve_tx);
    let mut confirmed = false;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        let st = join_driver.status();
        assert!(st.error.is_none(), "join failed: {:?}", st.error);
        if !confirmed {
            if let Some(browser_sas) = st.sas.clone() {
                let desktop_sas = desktop_sas_rx.take().unwrap().await.unwrap();
                assert_eq!(browser_sas, desktop_sas, "6-digit SAS must match");
                join_driver.confirm_sas().unwrap();
                let _ = desktop_approve_tx.take().unwrap().send(());
                confirmed = true;
            }
        }
        if st.ready_to_finish {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "enrollment timed out: {st:?}"
        );
        if let Some(ev) = join_mux.next_event(Duration::from_millis(100)).await {
            match ev {
                WsEvent::Bytes(id, data) => {
                    let actions = join_driver.on_socket_bytes(id, &data).unwrap();
                    join_mux.apply(actions).await;
                }
                WsEvent::Closed(id) => join_driver.on_socket_closed(id),
            }
        }
    }

    desktop_pair.await.unwrap();
    let browser_vault = join_driver
        .finish("browser-master-pass", now_unix())
        .unwrap();
    join_mux.apply(join_driver.close_all()).await;

    let browser_id = device_id_from_bytes(browser_vault.device_id());
    assert!(
        cluster.node.state().is_settled_member(browser_id),
        "browser must be an enrolled member"
    );
    assert!(
        !cluster.node.state().votes(browser_id),
        "browser must be strictly non-voting"
    );

    // 3. Verify OSM-SV1 persistence and locked-state confidentiality (iOS model).
    let snapshot = browser_vault.to_snapshot_bytes().unwrap();
    let mut reloaded = StandaloneVault::from_snapshot_bytes(&snapshot).unwrap();
    assert!(!reloaded.is_unlocked());
    assert!(
        learner_sync_overview(&reloaded).is_err(),
        "network state must remain unreadable while locked"
    );
    assert!(
        LearnerSyncDriver::start(&reloaded).is_err(),
        "sync must refuse to start while locked"
    );
    reloaded.unlock("browser-master-pass").unwrap();
    let overview = learner_sync_overview(&reloaded).unwrap();
    assert!(overview.enrolled);
    assert!(!overview.removed);
    assert_eq!(overview.epoch, 1);
    assert_eq!(overview.member_count, 2);
    assert_eq!(overview.peer_count, 1);

    // 4. Bidirectional Sync v2: Desktop -> Browser AND Browser -> Desktop.
    let mut browser_item = Item::new("Browser Created Secret");
    browser_item.username = "bob@example.org".into();
    browser_item.password = "BrowserPass#99".into();
    browser_item.url = "https://example.org".into();
    reloaded.put(browser_item, now_unix()).unwrap();

    let sync1 = run_browser_sync(&mut reloaded, &cluster.ws_url, 600).await;
    assert!(sync1.error.is_none(), "sync1 error: {:?}", sync1.error);
    assert!(!sync1.removed);
    assert_eq!(sync1.peers_synced, 1);
    assert!(sync1.sync.applied >= 1);
    assert!(sync1.sync.sent >= 1);

    let browser_titles: Vec<String> = reloaded
        .list()
        .unwrap()
        .into_iter()
        .map(|s| s.title)
        .collect();
    assert!(browser_titles.contains(&"Desktop Login".to_owned()));
    assert!(browser_titles.contains(&"Browser Created Secret".to_owned()));

    let desktop_titles: Vec<String> = cluster
        .vault
        .lock()
        .await
        .list()
        .unwrap()
        .into_iter()
        .map(|s| s.title)
        .collect();
    assert!(desktop_titles.contains(&"Browser Created Secret".to_owned()));

    // 5. Key epoch rotation on Desktop (OSK2 hybrid envelope) -> Browser reconciles & decrypts.
    let rot_req = {
        let v = cluster.vault.lock().await;
        control::rotation_request(&v, &cluster.node.state()).unwrap()
    };
    control::submit(&cluster.node, rot_req).await.unwrap();
    // Wait for Desktop's catch_up task to activate epoch 2.
    for _ in 0..50 {
        if cluster.vault.lock().await.current_epoch() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(cluster.vault.lock().await.current_epoch(), 2);
    {
        let mut v = cluster.vault.lock().await;
        let mut e2 = Item::new("Epoch 2 Secret");
        e2.password = "PostRotation!2".into();
        v.put(e2).unwrap();
    }

    let sync2 = run_browser_sync(&mut reloaded, &cluster.ws_url, 1500).await;
    assert!(sync2.error.is_none(), "sync2 error: {:?}", sync2.error);
    assert!(!sync2.removed);
    assert_eq!(reloaded.current_epoch(), 2, "browser must activate epoch 2");
    assert_eq!(sync2.reconcile.activated, Some(2));
    let titles_after_rot: Vec<String> = reloaded
        .list()
        .unwrap()
        .into_iter()
        .map(|s| s.title)
        .collect();
    assert!(
        titles_after_rot.contains(&"Epoch 2 Secret".to_owned()),
        "browser must decrypt epoch 2 revisions after hybrid OSK2 unwrap"
    );

    // 6. Desktop removes browser learner -> browser detects revocation on next sync.
    let rm_req = {
        let v = cluster.vault.lock().await;
        control::removal_request(&v, &cluster.node.state(), reloaded.device_id()).unwrap()
    };
    control::submit(&cluster.node, rm_req).await.unwrap();
    for _ in 0..50 {
        if cluster.node.state().removed.contains_key(&browser_id) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(cluster.node.state().removed.contains_key(&browser_id));

    let sync3 = run_browser_sync(&mut reloaded, &cluster.ws_url, 600).await;
    assert!(
        sync3.removed,
        "browser learner must detect confirmed removal"
    );
    let overview_after = learner_sync_overview(&reloaded).unwrap();
    assert!(overview_after.removed);

    cluster.node.shutdown().await;
}

#[tokio::test]
async fn voting_invitation_is_rejected_by_browser_learner() {
    let cluster = TestCluster::start().await;

    let listener = {
        let mut peers = cluster.peers.lock().await;
        PairingListener::bind("127.0.0.1:0", &mut peers)
            .await
            .unwrap()
    };
    let invitation = {
        let vault = cluster.vault.lock().await;
        let mut invs = cluster.invitations.lock().await;
        let mut peers = cluster.peers.lock().await;
        invite_through_relay(
            &vault,
            &mut invs,
            &mut peers,
            Vec::new(),
            &cluster.relay_code,
            now_unix(),
            MAX_INVITATION_TTL_SECS,
        )
        .unwrap()
    };
    listener.expect_token(invitation.token_digest());
    listener.through(&cluster.endpoint);
    let code = invitation.encode().unwrap().to_string();

    let d_vault = cluster.vault.clone();
    let d_invs = cluster.invitations.clone();
    let d_peers = cluster.peers.clone();
    let d_relay = cluster.relay_code.clone();
    tokio::spawn(async move {
        if let Ok(incoming) = listener.next_request().await {
            let challenged = {
                let v = d_vault.lock().await;
                let invs = d_invs.lock().await;
                let mut p = d_peers.lock().await;
                incoming.review(&v, &invs, &mut p, Voting::Votes, Some(&d_relay), now_unix())
            };
            if let Ok(ch) = challenged {
                let _ = ch.complete().await;
            }
        }
    });

    let (mut driver, init_actions) =
        LearnerJoinDriver::start(&code, &cluster.ws_url, now_unix()).unwrap();
    let mut mux = WsMux::new(cluster.ws_url.clone());
    mux.apply(init_actions).await;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let mut failed_err = None;
    while tokio::time::Instant::now() < deadline {
        if let Some(ev) = mux.next_event(Duration::from_millis(100)).await {
            match ev {
                WsEvent::Bytes(id, data) => match driver.on_socket_bytes(id, &data) {
                    Ok(actions) => mux.apply(actions).await,
                    Err(e) => {
                        failed_err = Some(e);
                        break;
                    }
                },
                WsEvent::Closed(id) => driver.on_socket_closed(id),
            }
        }
    }
    let err = failed_err.expect("browser learner must reject voting invitation");
    assert!(
        err.contains("non-voting learner"),
        "unexpected error message: {err}"
    );
    assert_eq!(driver.status().stage, "failed");

    cluster.node.shutdown().await;
}

#[tokio::test]
async fn lan_only_invitation_without_relay_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let (vault, _) = Vault::create(dir.path().join("v.osm"), "pass").unwrap();
    let mut peers = PeerStore::open_in_memory().unwrap();
    let mut invs = InvitationStore::open_in_memory(InvitationPolicy::default()).unwrap();
    let lan_inv = invite(
        &vault,
        &mut invs,
        &mut peers,
        vec!["127.0.0.1:47830".into()],
        now_unix(),
        MAX_INVITATION_TTL_SECS,
    )
    .unwrap();
    let code = lan_inv.encode().unwrap().to_string();

    let res = LearnerJoinDriver::start(&code, "ws://127.0.0.1:47831/osm-relay", now_unix());
    let Err(err) = res else {
        panic!("expected LAN-only invitation to be rejected");
    };
    assert!(err.contains("away invitation"), "unexpected error: {err}");
}
