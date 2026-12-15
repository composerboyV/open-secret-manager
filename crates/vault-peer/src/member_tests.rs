// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! The control plane between devices over real TLS connections on
//! localhost. Each device has its own transport identity, listener, and
//! control-plane database; nothing is delivered in process.

use std::{collections::BTreeSet, path::PathBuf, sync::Arc, time::Duration};

use ed25519_dalek::SigningKey;
use openraft::{
    raft::{AppendEntriesRequest, InstallSnapshotRequest, VoteRequest},
    Config, ServerState, SnapshotMeta, Vote,
};
use osm_vault_core::{PendingDevice, Vault};
use osm_vault_membership::{
    device_id_from_bytes, ControlNode, ControlReply, ControlRequest, ControlRpc, ControlState,
    DeviceId, DeviceNode, Dialer, KeySigner, Link, MembershipChange, NodeOptions, Outcome,
    Rejection, Rotation, SignedRequest,
};
use osm_vault_sync::{
    seal_epoch_key, HpkeKeyPair, InvitationPolicy, InvitationStore, VaultId as SyncVaultId,
};
use tempfile::TempDir;
use tokio::{io::AsyncWriteExt, net::TcpListener, sync::mpsc, task::JoinHandle};

use crate::{
    control,
    control_tests::{titles, until},
    invite, invite_through_relay, serve_members, serve_relay, serve_relayed, start_node,
    start_pairing, start_pairing_with_vault,
    tests::login,
    transport::{client_config_for_tests, server_name_for_tests},
    AddressBook, Error, Invitation, MemberContact, MemberEndpoint, MemberSync, PairingListener,
    PeerStore, Relay, RelayCode, SyncReport, Voting,
};
use tokio_rustls::TlsConnector;

const VAULT: [u8; 32] = [42; 32];
const NOW: u64 = 1_800_000_000;
const PASSWORD: &str = "member password";

/// Slower than the in-process tests use: a connection takes a TLS
/// handshake, debug builds are slow, and the full test suite runs dozens of
/// clusters concurrently.
fn tls_config() -> Arc<Config> {
    osm_vault_membership::timing(200, 1200, 2400).unwrap()
}

fn options() -> NodeOptions {
    NodeOptions {
        config: tls_config(),
        write_timeout: Duration::from_secs(15),
        ..NodeOptions::default()
    }
}

/// A device's network side: its transport identity, its endpoint and
/// listener, and its control-plane node.
struct Host {
    id: DeviceId,
    peers: PeerStore,
    addresses: AddressBook,
    database: PathBuf,
    endpoint: MemberEndpoint,
    node: Arc<ControlNode>,
    server: Option<JoinHandle<()>>,
    /// Sync connections the accept loop took in.
    incoming: Option<mpsc::Receiver<MemberSync>>,
    /// Where the accept loop sends them, for connections through a relay.
    sync: Option<mpsc::Sender<MemberSync>>,
    /// Serving what comes through the relay, once there is one.
    relayed: Option<JoinHandle<()>>,
}

impl Host {
    async fn start(dir: &TempDir, id: DeviceId, vault_id: [u8; 32]) -> Self {
        let mut peers = PeerStore::open_in_memory().unwrap();
        let addresses = AddressBook::with_loopback();
        let database = dir.path().join(format!("{id}.raft"));
        let (endpoint, node) = Self::node(&mut peers, &addresses, &database, id, vault_id).await;
        let mut host = Self {
            id,
            peers,
            addresses,
            database,
            endpoint,
            node,
            server: None,
            incoming: None,
            sync: None,
            relayed: None,
        };
        host.listen().await;
        host
    }

    async fn node(
        peers: &mut PeerStore,
        addresses: &AddressBook,
        database: &PathBuf,
        id: DeviceId,
        vault_id: [u8; 32],
    ) -> (MemberEndpoint, Arc<ControlNode>) {
        let endpoint = MemberEndpoint::new(vault_id, peers, addresses.clone()).unwrap();
        let node = start_node(database, id, &endpoint, options())
            .await
            .unwrap();
        (endpoint, node)
    }

    /// Accepts connections on a new port, over IPv6 and IPv4 alike, as the
    /// apps do. The device names its address on this machine as its own,
    /// not those of the machine's networks.
    async fn listen(&mut self) {
        let listener = crate::listen(0).unwrap();
        let port = listener.local_addr().unwrap().port();
        self.endpoint.set_listen_port(port);
        self.endpoint
            .set_own_addresses(Some(vec![format!("127.0.0.1:{port}")]));
        let (sync, incoming) = mpsc::channel(4);
        self.incoming = Some(incoming);
        self.sync = Some(sync.clone());
        self.server = Some(tokio::spawn(serve_members(
            listener,
            self.endpoint.clone(),
            self.node.clone(),
            Some(sync),
        )));
    }

    /// Uses the relay `code` names, as the apps do once the owner set it
    /// up: dials through it, and serves what comes through it.
    async fn use_relay(&mut self, code: &RelayCode) -> Relay {
        let identity = self.peers.transport_identity().unwrap();
        let (relay, relayed) = Relay::start(code.clone(), identity);
        self.endpoint.set_relay(Some(relay.clone()));
        self.relayed = Some(tokio::spawn(serve_relayed(
            relayed,
            self.endpoint.clone(),
            self.node.clone(),
            self.sync.clone(),
        )));
        until("the device is registered with the relay", || {
            relay.connected()
        })
        .await;
        relay
    }

    /// Stops the device as a crash would. Its database, transport
    /// identity, and address book remain.
    async fn stop(&mut self) {
        if let Some(server) = self.server.take() {
            server.abort();
            let _ = server.await;
        }
        self.node.shutdown().await;
    }

    /// Starts the stopped device again, without listening yet.
    async fn restart(&mut self, vault_id: [u8; 32]) {
        let (endpoint, node) = Self::node(
            &mut self.peers,
            &self.addresses,
            &self.database,
            self.id,
            vault_id,
        )
        .await;
        self.endpoint = endpoint;
        self.node = node;
    }

    fn pin(&self) -> [u8; 32] {
        self.endpoint.pin()
    }

    fn contact(&self) -> MemberContact {
        MemberContact {
            device_id: self.id.to_be_bytes(),
            transport_pin: self.pin(),
            address: self
                .endpoint
                .listen_port()
                .map(|port| format!("127.0.0.1:{port}")),
        }
    }

    fn state(&self) -> ControlState {
        self.node.state()
    }

    fn leads(&self) -> bool {
        let metrics = self.node.raft().metrics().borrow().clone();
        metrics.running_state.is_ok() && metrics.state == ServerState::Leader
    }
}

/// A device with signing and recipient keys but no vault: enough to
/// exercise the transport without deriving a vault key per device.
struct Bare {
    host: Host,
    key: SigningKey,
}

impl std::ops::Deref for Bare {
    type Target = Host;

    fn deref(&self) -> &Host {
        &self.host
    }
}

impl std::ops::DerefMut for Bare {
    fn deref_mut(&mut self) -> &mut Host {
        &mut self.host
    }
}

impl Bare {
    async fn start(dir: &TempDir, id: u8) -> Self {
        Self {
            host: Host::start(dir, DeviceId::from(id), VAULT).await,
            key: SigningKey::from_bytes(&[id; 32]),
        }
    }

    fn hpke(&self) -> HpkeKeyPair {
        HpkeKeyPair::from_secret(&[self.id as u8 + 50; 32])
    }

    fn info(&self) -> DeviceNode {
        DeviceNode {
            public_key: self.key.verifying_key().to_bytes(),
            transport_pin: self.pin(),
            recipient_key: self.hpke().public().as_bytes(),
            pq_recipient_key: None,
        }
    }

    fn request(&self, id: u8, request: ControlRequest) -> SignedRequest {
        SignedRequest::sign(
            &VAULT,
            [id; 16],
            self.id,
            request,
            &KeySigner {
                device: self.id,
                key: self.key.clone(),
            },
        )
    }

    /// An epoch key for `epoch` sealed to this device.
    fn envelope(&self, epoch: u64) -> Vec<u8> {
        seal_epoch_key(
            SyncVaultId(VAULT),
            epoch,
            osm_vault_sync::DeviceId(self.info().public_key),
            self.hpke().public(),
            &[epoch as u8 + 100; 32],
        )
        .unwrap()
        .to_bytes()
        .to_vec()
    }

    /// Founds the control plane with this device as its only voter.
    async fn found(&self) {
        self.node
            .initialize([(self.id, self.info())].into())
            .await
            .unwrap();
        let genesis = self.request(
            0,
            ControlRequest::Genesis {
                epoch: 1,
                checks: vec![[201; 32]],
                authors: Vec::new(),
            },
        );
        assert_eq!(self.node.submit(genesis).await.unwrap(), Outcome::Accepted);
    }

    /// Enrolls `joiner` as pairing would: this device proposes it, and the
    /// joiner is told who the members are and announces itself to them.
    async fn enroll(&self, id: u8, joiner: &Bare, members: &[&Bare]) {
        let proposal = self.request(
            id,
            ControlRequest::ProposeChange(MembershipChange::Enroll {
                device: joiner.id,
                node: joiner.info(),
                votes: true,
            }),
        );
        assert_eq!(self.node.submit(proposal).await.unwrap(), Outcome::Accepted);
        let contacts: Vec<MemberContact> = members.iter().map(|member| member.contact()).collect();
        joiner.endpoint.introduce(&contacts).unwrap();
        // A member accepts the joiner once it has applied the proposal.
        for member in members {
            let mut announced = false;
            for _ in 0..300 {
                if joiner
                    .endpoint
                    .announce(member.id, member.pin())
                    .await
                    .is_ok()
                {
                    announced = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert!(
                announced,
                "joiner {} could not announce itself to member {} (pending={:?}, voters={:?})",
                joiner.id,
                member.id,
                member.state().pending.is_some(),
                member.state().voters(),
            );
        }
        // Members that are away stay voters, so wait for the joiner
        // rather than for a particular voter set.
        let mut online: Vec<&Bare> = members.to_vec();
        online.push(joiner);
        for _ in 0..1200 {
            if online
                .iter()
                .all(|device| device.state().is_settled_member(joiner.id))
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let seen: Vec<_> = online
            .iter()
            .map(|device| {
                let state = device.state();
                let metrics = device.node.raft().metrics().borrow().clone();
                (
                    device.id,
                    state.is_settled_member(joiner.id),
                    state.voters(),
                    state.pending.is_some(),
                    metrics.current_term,
                    metrics.current_leader,
                    metrics.last_applied,
                    device.addresses.get(joiner.id),
                )
            })
            .collect();
        panic!(
            "timed out waiting until the joiner {} is a member on every device: {seen:?}",
            joiner.id
        );
    }

    fn removal(&self, id: u8, removed: &Bare, remaining: &[&Bare], epoch: u64) -> SignedRequest {
        self.request(
            id,
            ControlRequest::ProposeChange(MembershipChange::Remove {
                device: removed.id,
                rotation: Rotation {
                    epoch,
                    check: [epoch as u8 + 200; 32],
                    envelopes: remaining
                        .iter()
                        .map(|device| (device.id, device.envelope(epoch)))
                        .collect(),
                },
            }),
        )
    }
}

/// Waits until every device has applied a uniform membership of exactly
/// `voters` with no change pending.
async fn settle(devices: &[&Bare], voters: &BTreeSet<DeviceId>) {
    for _ in 0..1200 {
        let settled = devices.iter().all(|device| {
            let state = device.state();
            state.pending.is_none() && state.is_uniform() && &state.voters() == voters
        });
        if settled {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let seen: Vec<_> = devices
        .iter()
        .map(|device| {
            let state = device.state();
            let metrics = device.node.raft().metrics().borrow().clone();
            (
                device.id,
                state.voters(),
                state.pending.is_some(),
                metrics.current_term,
                metrics.current_leader,
            )
        })
        .collect();
    panic!("membership did not settle on {voters:?}: {seen:?}");
}

async fn leader<'a>(devices: &[&'a Bare]) -> &'a Bare {
    for _ in 0..1200 {
        if let Some(leader) = devices.iter().find(|device| device.leads()) {
            return leader;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let seen: Vec<_> = devices
        .iter()
        .map(|device| {
            let metrics = device.node.raft().metrics().borrow().clone();
            (
                device.id,
                metrics.state,
                metrics.current_term,
                metrics.current_leader,
            )
        })
        .collect();
    panic!("no leader was elected: {seen:?}");
}

/// Three devices in one control plane, founded by the first.
async fn three(dir: &TempDir) -> (Bare, Bare, Bare) {
    let a = Bare::start(dir, 1).await;
    let b = Bare::start(dir, 2).await;
    let c = Bare::start(dir, 3).await;
    a.found().await;
    a.enroll(1, &b, &[&a]).await;
    a.enroll(2, &c, &[&a, &b]).await;
    (a, b, c)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_control_plane_runs_between_devices_over_pinned_tls() {
    let dir = tempfile::tempdir().unwrap();
    let (mut a, b, c) = three(&dir).await;
    for device in [&a, &b, &c] {
        assert_eq!(device.state().members(), BTreeSet::from([1, 2, 3]));
        assert_eq!(device.endpoint.roster().len(), 3);
    }
    // Every device learned where the others listen, first hand or from a
    // roster.
    for (device, others) in [(&a, [&b, &c]), (&b, [&a, &c]), (&c, [&a, &b])] {
        for other in others {
            assert_eq!(device.addresses.get(other.id), other.contact().address);
        }
        // What the others said of it is not kept: it names its own.
        assert!(device.addresses.all(device.id).is_empty());
    }

    // A follower's request reaches the leader over TLS.
    assert!(a.leads());
    let grant = b.request(
        10,
        ControlRequest::GrantKeys {
            device: b.id,
            envelopes: vec![b.envelope(1)],
        },
    );
    assert_eq!(b.node.submit(grant).await.unwrap(), Outcome::Accepted);
    until("the grant reaches every device", || {
        [&a, &b, &c]
            .iter()
            .all(|device| device.state().missing_epochs(2).is_empty())
    })
    .await;

    // The leader is lost. The other two elect one of themselves and remove
    // it; the removal completes without it.
    a.stop().await;
    let survivor = leader(&[&b, &c]).await;
    let removal = survivor.removal(11, &a, &[&b, &c], 2);
    assert_eq!(
        survivor.node.submit(removal).await.unwrap(),
        Outcome::Accepted
    );
    settle(&[&b, &c], &BTreeSet::from([2, 3])).await;
    for device in [&b, &c] {
        assert_eq!(device.state().epoch, 2);
        assert_eq!(device.state().removed.get(&1), Some(&survivor.id));
        // What the apps do when the state changes: the removed device's
        // addresses go, and any this device kept for itself, as builds
        // before 2026-10-13 kept what others said of it.
        assert!(!device.addresses.all(a.id).is_empty());
        device.addresses.observe(device.id, "192.0.2.50:47820");
        device.endpoint.forget_departed(&device.state());
        assert_eq!(device.addresses.all(a.id), Vec::<String>::new());
        assert_eq!(device.addresses.all(device.id), Vec::<String>::new());
        let other = if device.id == b.id { &c } else { &b };
        assert!(!device.addresses.all(other.id).is_empty());
    }

    // The removed device comes back: its certificate is no longer accepted,
    // so it can neither announce itself nor disturb the others. Restarting A
    // also starts its OpenRaft background task, which may already dial both
    // surviving voters B and C and learn its removal before the explicit
    // announce calls below run.
    a.restart(VAULT).await;
    a.listen().await;
    for device in [&b, &c] {
        // Each remaining voter answers Removed; quorum confirmation settles
        // once both surviving voters have refused A (the first alone returns
        // NotAMember until the second confirms removal, or Removed at once if
        // A's background Raft RPCs already received both refusals).
        assert!(matches!(
            a.endpoint.announce(device.id, device.pin()).await,
            Err(Error::Removed | Error::NotAMember)
        ));
        assert_eq!(
            device.node.directory().device_for_pin(&a.pin()),
            None::<DeviceId>
        );
        // Nothing it says is taken in, such as where it now listens.
        assert_eq!(device.addresses.all(a.id), Vec::<String>::new());
    }
    assert!(a.endpoint.told_removed());
    for device in [&b, &c] {
        assert!(matches!(
            a.endpoint.announce(device.id, device.pin()).await,
            Err(Error::Removed)
        ));
    }
    tokio::time::sleep(Duration::from_secs(3)).await;
    let term = b.node.raft().metrics().borrow().current_term;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(b.node.raft().metrics().borrow().current_term, term);
    assert_eq!(a.state().removed.get(&1), None);
    settle(&[&b, &c], &BTreeSet::from([2, 3])).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_joining_device_catches_up_over_tls_and_remote_snapshots_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let a = Bare::start(&dir, 1).await;
    let b = Bare::start(&dir, 2).await;
    a.found().await;
    a.enroll(1, &b, &[&a]).await;

    // Even over an authenticated member's pinned TLS link, remote
    // InstallSnapshot RPCs are refused because v1 snapshots carry no quorum
    // signatures.
    let mut link = a.endpoint.link(b.id, &b.info());
    let snapshot_rpc = ControlRpc::InstallSnapshot(InstallSnapshotRequest {
        vote: Vote::new_committed(99, a.id),
        meta: SnapshotMeta {
            last_log_id: None,
            last_membership: Default::default(),
            snapshot_id: "remote".into(),
        },
        offset: 0,
        data: serde_json::to_vec(&a.state()).unwrap(),
        done: true,
    });
    assert!(matches!(
        link.call(snapshot_rpc, Duration::from_secs(5)).await,
        Ok(ControlReply::Refused)
    ));

    // A joining device catches up over TLS by replaying the retained signed
    // log from genesis and ends up with the same enrolled state.
    let c = Bare::start(&dir, 3).await;
    a.enroll(2, &c, &[&a, &b]).await;
    let state = c.state();
    assert_eq!(state.members(), BTreeSet::from([1, 2, 3]));
    assert_eq!(state.epoch, 1);
    assert_eq!(state.vault_id, VAULT);
    assert_eq!(state.authors, a.state().authors);
    assert_eq!(state.enrolled_node(3), Some(&c.info()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn strangers_other_vaults_and_forged_senders_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b, c) = three(&dir).await;
    let term = a.node.raft().metrics().borrow().current_term;

    // A device that was never enrolled fails the handshake, however much
    // it knows about the members.
    let stranger = Bare::start(&dir, 9).await;
    stranger
        .endpoint
        .introduce(&[a.contact(), b.contact()])
        .unwrap();
    assert!(stranger.endpoint.announce(a.id, a.pin()).await.is_err());
    assert_eq!(a.addresses.get(stranger.id), None);
    assert_eq!(a.node.directory().device_for_pin(&stranger.pin()), None);

    // A member's certificate does not open another vault's control plane,
    // and a device dials only the certificate membership records.
    let mut b_peers = PeerStore::open_in_memory().unwrap();
    let other_vault = MemberEndpoint::new([7; 32], &mut b_peers, AddressBook::default()).unwrap();
    other_vault
        .addresses()
        .observe(a.id, &a.contact().address.unwrap());
    assert!(other_vault.announce(a.id, a.pin()).await.is_err());
    assert!(matches!(
        b.endpoint.announce(a.id, c.pin()).await,
        Err(Error::PinMismatch)
    ));

    // Over its own authenticated connection, B claims to be A.
    let mut link = b.endpoint.link(c.id, &c.info());
    let ttl = Duration::from_secs(5);
    let forged_append = AppendEntriesRequest {
        vote: Vote::new_committed(99, a.id),
        prev_log_id: None,
        entries: Vec::new(),
        leader_commit: None,
    };
    assert!(matches!(
        link.call(ControlRpc::AppendEntries(forged_append), ttl)
            .await,
        Ok(ControlReply::Refused)
    ));
    let forged_vote = VoteRequest {
        vote: Vote::new(99, a.id),
        last_log_id: None,
    };
    assert!(matches!(
        link.call(ControlRpc::Vote(forged_vote), ttl).await,
        Ok(ControlReply::Refused)
    ));
    // Nor may it pass on a request another device signed.
    let borrowed = a.removal(20, &c, &[&a, &b], 2);
    assert!(matches!(
        link.call(ControlRpc::Submit(borrowed), ttl).await,
        Ok(ControlReply::Refused)
    ));
    // The same link still carries B's own requests.
    let unauthorized = stranger.request(
        21,
        ControlRequest::CancelEnrollment {
            request_id: [0; 16],
        },
    );
    assert!(matches!(
        link.call(ControlRpc::Submit(unauthorized), ttl).await,
        Ok(ControlReply::Refused)
    ));
    let own = b.request(
        22,
        ControlRequest::CancelEnrollment {
            request_id: [0; 16],
        },
    );
    match link.call(ControlRpc::Submit(own), ttl).await.unwrap() {
        ControlReply::Submit(Ok(outcome)) => {
            assert_eq!(outcome, Outcome::Rejected(Rejection::NotPending))
        }
        // C is a follower: it names the leader instead.
        ControlReply::Submit(Err(_)) => {}
        other => panic!("{other:?}"),
    }

    // Nothing above disturbed the cluster.
    assert!(a.node.raft().metrics().borrow().current_term < 99);
    assert_eq!(a.node.raft().metrics().borrow().current_term, term);
    assert_eq!(a.state().epoch, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_that_missed_an_enrollment_accepts_the_new_member() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b, mut c) = three(&dir).await;
    c.stop().await;

    // D joins while C is away; A and B are a majority.
    let d = Bare::start(&dir, 4).await;
    a.enroll(3, &d, &[&a, &b]).await;

    // C returns knowing nothing of D: it would refuse D as leader.
    c.restart(VAULT).await;
    let directory = c.node.directory();
    assert_eq!(directory.device_for_pin(&d.pin()), None);
    assert!(!c.state().voters().contains(&d.id));

    // Announcing itself to the members it knows, C receives their roster.
    // It accepts D on their word before its own log names D.
    assert_eq!(c.endpoint.announce_all().await, 2);
    assert_eq!(directory.device_for_pin(&d.pin()), Some(d.id));
    assert_eq!(c.addresses.get(d.id), d.contact().address);
    assert!(!c.state().voters().contains(&d.id));

    // Once it listens again it catches up, whoever leads.
    c.listen().await;
    assert_eq!(c.endpoint.announce_all().await, 3);
    settle(&[&a, &b, &c, &d], &BTreeSet::from([1, 2, 3, 4])).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_sync_channel_is_open_to_members_only() {
    let dir = tempfile::tempdir().unwrap();
    let (a, mut b, c) = three(&dir).await;
    assert_eq!(a.endpoint.sync_peers(), vec![b.id, c.id]);
    drop(a.endpoint.connect_sync(c.id).await.unwrap());

    // A device still being enrolled may open control connections, so it
    // can catch up, but nobody syncs with it.
    let d = Bare::start(&dir, 4).await;
    assert!(matches!(
        d.endpoint.connect_sync(a.id).await,
        Err(Error::NotAMember)
    ));
    assert!(matches!(
        a.endpoint.connect_sync(d.id).await,
        Err(Error::NotAMember)
    ));

    // C's removal is proposed but cannot complete while B is away. C has
    // applied the proposal and still counts A as a member; A refuses it.
    b.stop().await;
    let removal = a.removal(30, &c, &[&a, &b], 2);
    assert_eq!(a.node.submit(removal).await.unwrap(), Outcome::Accepted);
    until("C applies the proposal", || c.state().pending.is_some()).await;
    assert!(c.node.directory().is_member(a.id));
    assert!(matches!(
        c.endpoint.connect_sync(a.id).await,
        Err(Error::NotAMember)
    ));
    assert!(matches!(
        a.endpoint.connect_sync(c.id).await,
        Err(Error::NotAMember)
    ));
    assert_eq!(a.endpoint.sync_peers(), vec![b.id]);
    // The pending change does not stop the others from syncing.
    assert!(a.node.directory().is_member(b.id));

    // B returns and the removal completes; C is then told it was removed.
    b.restart(VAULT).await;
    b.listen().await;
    b.endpoint.announce_all().await;
    settle(&[&a, &b], &BTreeSet::from([1, 2])).await;
    // Both remaining voters confirm C's removal (quorum of {1, 2, 3}); the
    // first answer alone may return NotAMember until the second confirms.
    assert!(matches!(
        c.endpoint.connect_sync(a.id).await,
        Err(Error::Removed | Error::NotAMember)
    ));
    assert!(matches!(
        c.endpoint.connect_sync(b.id).await,
        Err(Error::Removed)
    ));
    assert!(c.endpoint.told_removed());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_oversized_frame_from_a_member_ends_the_connection() {
    let dir = tempfile::tempdir().unwrap();
    let a = Bare::start(&dir, 1).await;
    let mut b = Bare::start(&dir, 2).await;
    a.found().await;
    a.enroll(1, &b, &[&a]).await;

    // B, a member, opens a connection of its own to A and declares a frame
    // far beyond the limit.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let identity = b.peers.transport_identity().unwrap();
    let (accepted, _) = tokio::join!(
        async {
            let (tcp, _) = listener.accept().await.unwrap();
            a.endpoint.accept(tcp).await.map(|_| ())
        },
        async {
            let connector =
                tokio_rustls::TlsConnector::from(client_config_for_tests(&identity, a.pin()));
            let tcp = tokio::net::TcpStream::connect(address).await.unwrap();
            let mut stream = connector
                .connect(server_name_for_tests(), tcp)
                .await
                .unwrap();
            stream.write_all(&u32::MAX.to_be_bytes()).await.unwrap();
            stream.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    );
    assert!(matches!(accepted, Err(Error::FrameTooLarge)));
}

#[test]
fn the_address_book_survives_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("peers.db");
    // The peer store and the address book share one file.
    let mut peers = PeerStore::open(&path, std::sync::Arc::new(crate::NoKeystore)).unwrap();
    let pin = peers.transport_identity().unwrap().pin();
    let book = AddressBook::open(&path).unwrap();
    book.observe(1, "192.0.2.1:47820");
    book.suggest(1, "192.0.2.9:47820");
    book.suggest(2, "192.0.2.2:47820");
    book.observe(3, "");
    book.observe(4, &"x".repeat(200));
    drop(book);

    let book = AddressBook::open(&path).unwrap();
    assert_eq!(book.get(1).as_deref(), Some("192.0.2.1:47820"));
    assert_eq!(book.get(2).as_deref(), Some("192.0.2.2:47820"));
    assert_eq!(book.get(3), None);
    assert_eq!(book.get(4), None);
    assert_eq!(
        PeerStore::open(&path, std::sync::Arc::new(crate::NoKeystore))
            .unwrap()
            .transport_identity()
            .unwrap()
            .pin(),
        pin
    );
}

/// An address in a range kept for documentation (RFC 5737), which leads
/// nowhere: a connection to it fails or never answers.
const NOWHERE: &str = "192.0.2.1:1";

#[test]
fn several_addresses_are_kept_for_a_device_best_first() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("peers.db");
    let book = AddressBook::open(&path).unwrap();
    // Where it was reached comes first, then what others said, in turn.
    book.suggest(1, "192.0.2.5:47820");
    book.observe(1, "192.0.2.1:47820");
    book.suggest(1, "[2001:db8::1]:47820");
    book.suggest(1, "192.0.2.5:47820");
    assert_eq!(
        book.all(1),
        ["192.0.2.1:47820", "192.0.2.5:47820", "[2001:db8::1]:47820"]
    );
    // One that failed goes last; reached again, first.
    book.failed(1, "192.0.2.1:47820");
    assert_eq!(
        book.all(1),
        ["192.0.2.5:47820", "[2001:db8::1]:47820", "192.0.2.1:47820"]
    );
    book.observe(1, "[2001:db8::1]:47820");
    assert_eq!(book.get(1).as_deref(), Some("[2001:db8::1]:47820"));
    // A suggestion comes before those that failed.
    book.suggest(1, "192.0.2.6:47820");
    assert_eq!(
        book.all(1),
        [
            "[2001:db8::1]:47820",
            "192.0.2.5:47820",
            "192.0.2.6:47820",
            "192.0.2.1:47820"
        ]
    );
    // Eight are kept, and suggestions never push out one that works.
    for n in 10..20 {
        book.suggest(1, &format!("192.0.2.{n}:47820"));
    }
    let kept = book.all(1);
    assert_eq!(kept.len(), 8);
    assert!(!kept.contains(&"192.0.2.1:47820".to_owned()));
    for n in 10..20 {
        book.observe(2, &format!("192.0.2.{n}:47820"));
    }
    book.suggest(2, "192.0.2.99:47820");
    assert_eq!(book.all(2).len(), 8);
    assert_eq!(book.get(2).as_deref(), Some("192.0.2.19:47820"));
    assert!(!book.all(2).contains(&"192.0.2.99:47820".to_owned()));
    drop(book);

    // They are kept across a restart, in their order.
    let book = AddressBook::open(&path).unwrap();
    assert_eq!(book.all(1), kept);
    assert_eq!(book.all(2).len(), 8);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_is_reached_past_addresses_that_lead_nowhere_and_over_ipv6() {
    let dir = tempfile::tempdir().unwrap();
    let mut a = Member::found(&dir).await;
    let mut b = a.invite(&dir, "b", None).await;
    let port = b.host.endpoint.listen_port().unwrap();
    let at = format!("127.0.0.1:{port}");
    assert_eq!(
        a.host.addresses.get(b.host.id).as_deref(),
        Some(at.as_str())
    );

    // Two addresses that lead nowhere come first: one refuses, one may
    // never answer. B is reached all the same, without waiting out either,
    // and the address it was reached at comes first again.
    a.host.addresses.observe(b.host.id, "127.0.0.1:1");
    a.host
        .addresses
        .observe(b.host.id, &format!("192.0.2.1:{port}"));
    let started = std::time::Instant::now();
    sync(&mut a, &mut b).await;
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(
        a.host.addresses.get(b.host.id).as_deref(),
        Some(at.as_str())
    );

    // Over IPv6, where this machine has it: B listens there too.
    if std::net::TcpListener::bind("[::1]:0").is_ok() {
        let v6 = format!("[::1]:{port}");
        a.host.addresses.observe(b.host.id, &v6);
        sync(&mut a, &mut b).await;
        assert_eq!(
            a.host.addresses.get(b.host.id).as_deref(),
            Some(v6.as_str())
        );
    }
    // A connection over IPv4 is recorded with its IPv4 address, not as the
    // IPv6 form a listener for both sees it in.
    sync(&mut b, &mut a).await;
    assert!(b
        .host
        .addresses
        .all(a.host.id)
        .iter()
        .all(|address| !address.starts_with("[::ffff:")));
    assert!(a
        .host
        .addresses
        .all(b.host.id)
        .iter()
        .all(|address| !address.starts_with("[::ffff:")));
}

/// An address on this machine that leads to `port`, as a device's address
/// on a home network does while the device is there: once the task is
/// stopped, nothing answers at it.
async fn forward_to(port: u16) -> (String, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let task = tokio::spawn(async move {
        while let Ok((mut inbound, _)) = listener.accept().await {
            tokio::spawn(async move {
                if let Ok(mut outbound) = tokio::net::TcpStream::connect(("127.0.0.1", port)).await
                {
                    let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                }
            });
        }
    });
    (address, task)
}

/// A phone that knows its computer only by the address it had on the home
/// network, as one paired before invitations named more did, learns the
/// computer's other addresses when they sync at home, and reaches it at
/// one of them once the home address leads nowhere.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_known_by_its_home_address_alone_is_reached_away_at_one_it_names() {
    let dir = tempfile::tempdir().unwrap();
    let mut a = Member::found(&dir).await;
    let mut b = a.invite_without_vote(&dir, "b").await;
    let a_id = a.host.id;
    let a_port = a.host.endpoint.listen_port().unwrap();
    let elsewhere = format!("127.0.0.1:{a_port}");

    // B forgets every address it has for A but the home one.
    let (home, network) = forward_to(a_port).await;
    b.host.stop().await;
    b.host.addresses = AddressBook::with_loopback();
    b.host.restart(b.vault.vault_id()).await;
    b.host.listen().await;
    b.host.addresses.observe(a_id, &home);
    assert_eq!(b.host.addresses.all(a_id), std::slice::from_ref(&home));
    // B names an address A could not have seen it come from.
    let (b_named, _b_network) = forward_to(b.host.endpoint.listen_port().unwrap()).await;
    b.host
        .endpoint
        .set_own_addresses(Some(vec![b_named.clone()]));

    // At home: they sync, and each says where else it listens. A's Raft
    // heartbeat may also reach B directly once A learns B's new port,
    // putting `elsewhere` first, so check membership and restore `home` as
    // the first address to try before cutting `home` off.
    sync(&mut b, &mut a).await;
    let known = b.host.addresses.all(a_id);
    assert_eq!(known.len(), 2, "{known:?}");
    assert!(known.contains(&home), "{known:?}");
    assert!(known.contains(&elsewhere), "{known:?}");
    assert!(a.host.addresses.all(b.host.id).contains(&b_named));
    b.host.addresses.observe(a_id, &home);
    assert_eq!(
        b.host.addresses.all(a_id),
        [home.clone(), elsewhere.clone()]
    );

    // Away: the home address leads nowhere, and B reaches A all the same.
    network.abort();
    let _ = network.await;
    a.vault.put(login("Made while B was away", "p")).unwrap();
    let (received, _) = sync(&mut b, &mut a).await;
    assert_eq!(received.applied, 1);
    assert!(titles(&b.vault).contains(&"Made while B was away".to_owned()));
    assert_eq!(
        b.host.addresses.get(a_id).as_deref(),
        Some(elsewhere.as_str())
    );
}

/// A device names itself in the roster it opens a connection with once for
/// each of its own addresses, best first, and every other member once.
/// The receiver tries them right after where it reached the device. A
/// receiver of an earlier build, which takes in every address in a roster
/// as a member's report, takes such a roster too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_names_itself_once_for_each_of_its_addresses_and_the_others_once() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b, c) = three(&dir).await;
    let named = vec![
        a.contact().address.unwrap(),
        "192.0.2.7:47820".to_owned(),
        "[2001:db8::7]:47820".to_owned(),
    ];
    a.endpoint.set_own_addresses(Some(named.clone()));
    let roster = a.endpoint.opening_roster();
    let of = |roster: &[MemberContact], id: DeviceId| -> Vec<Option<String>> {
        roster
            .iter()
            .filter(|contact| device_id_from_bytes(contact.device_id) == id)
            .map(|contact| contact.address.clone())
            .collect()
    };
    assert_eq!(
        of(&roster, a.id),
        named.iter().cloned().map(Some).collect::<Vec<_>>()
    );
    assert_eq!(of(&roster, b.id), [a.addresses.get(b.id)]);
    assert_eq!(of(&roster, c.id), [a.addresses.get(c.id)]);
    // The roster an enrollment grant names is as it was: each member once.
    assert_eq!(a.endpoint.roster().len(), 3);

    // B, told by A, tries A where it reached it, then where A said.
    b.endpoint.announce(a.id, a.pin()).await.unwrap();
    assert_eq!(b.addresses.all(a.id)[..3], named[..]);
    // As an earlier build takes it in, every address is a member's report.
    let earlier = Bare::start(&dir, 9).await;
    earlier.endpoint.introduce(&roster).unwrap();
    for address in &named {
        assert!(earlier.addresses.all(a.id).contains(address));
    }

    // Naming none, or not listening, it is named once without an address.
    a.endpoint.set_own_addresses(Some(Vec::new()));
    assert_eq!(of(&a.endpoint.opening_roster(), a.id), [None]);
    a.endpoint.set_own_addresses(None);
    a.endpoint.set_listen_port(0);
    assert_eq!(of(&a.endpoint.opening_roster(), a.id), [None]);
}

#[test]
fn the_addresses_a_device_names_for_itself_come_right_after_where_it_was_reached() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("peers.db");
    let book = AddressBook::open(&path).unwrap();
    book.observe(1, "192.0.2.1:47820");
    for n in 10..17 {
        book.suggest(1, &format!("192.0.2.{n}:47820"));
    }
    assert_eq!(book.all(1).len(), 8);
    // With as many as are kept, what it names pushes the last ones out,
    // as a suggestion never does.
    let own = [
        "[2001:db8::1]:47820".to_owned(),
        "192.0.2.2:47820".to_owned(),
    ];
    book.claim(1, &own);
    let named = book.all(1);
    assert_eq!(
        named[..3],
        ["192.0.2.1:47820", "[2001:db8::1]:47820", "192.0.2.2:47820"]
    );
    assert_eq!(named.len(), 8);
    assert!(!named.contains(&"192.0.2.15:47820".to_owned()));
    assert!(!named.contains(&"192.0.2.16:47820".to_owned()));
    // Named again, nothing changes.
    book.claim(1, &own);
    assert_eq!(book.all(1), named);

    // Repeats, what is not an IP address and port, and more than four are
    // left out.
    let offered: Vec<String> = [
        "192.0.2.3:1",
        "192.0.2.3:1",
        "",
        "vault.example:47820",
        "not an address",
        "192.0.2.4:1",
        "192.0.2.5:1",
        "192.0.2.6:1",
        "192.0.2.7:1",
    ]
    .map(str::to_owned)
    .to_vec();
    book.claim(2, &offered);
    assert_eq!(
        book.all(2),
        ["192.0.2.3:1", "192.0.2.4:1", "192.0.2.5:1", "192.0.2.6:1"]
    );
    // Once where it was reached has failed, what it names comes first.
    book.observe(3, "192.0.2.1:1");
    book.failed(3, "192.0.2.1:1");
    book.claim(3, &["192.0.2.8:1".to_owned()]);
    assert_eq!(book.all(3), ["192.0.2.8:1", "192.0.2.1:1"]);
    drop(book);

    // They are kept across a restart, in their order.
    let book = AddressBook::open(&path).unwrap();
    assert_eq!(book.all(1), named);
}

#[test]
fn a_roster_names_every_other_member_and_never_more_than_it_may() {
    let own_pin = [0xee; 32];
    let own: Vec<String> = (1..=4).map(|n| format!("192.0.2.{n}:47820")).collect();
    let count = |others: u8, own: &[String]| -> (usize, usize) {
        let mut members: std::collections::BTreeMap<DeviceId, [u8; 32]> =
            (1..=others).map(|n| (DeviceId::from(n), [n; 32])).collect();
        members.insert(DeviceId::from(200u8), own_pin);
        let contacts = crate::members::opening_contacts(members, own_pin, own, |device| {
            Some(format!("192.0.2.100:{device}"))
        });
        assert!(contacts.len() <= crate::MAX_CONTACTS);
        let itself = contacts
            .iter()
            .filter(|contact| contact.transport_pin == own_pin)
            .count();
        (contacts.len() - itself, itself)
    };
    assert_eq!(count(3, &own), (3, 4));
    assert_eq!(count(60, &own), (60, 4));
    assert_eq!(count(62, &own), (62, 2));
    assert_eq!(count(70, &own), (63, 1));
    assert_eq!(count(3, &[]), (3, 1));
}

/// A relay on this machine, and the code its devices use.
async fn relay() -> (RelayCode, JoinHandle<()>) {
    let identity = PeerStore::open_in_memory()
        .unwrap()
        .transport_identity()
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let code = RelayCode::new(&address, identity.pin(), [0x5a; 32]).unwrap();
    let task = tokio::spawn(async move {
        let _ = serve_relay(listener, identity, [0x5a; 32]).await;
    });
    (code, task)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn members_that_cannot_reach_each_other_sync_through_the_relay() {
    let dir = tempfile::tempdir().unwrap();
    let mut a = Member::found(&dir).await;
    a.vault.put(login("From A", "a-secret")).unwrap();
    let mut b = a.invite(&dir, "b", None).await;
    b.vault.put(login("From B", "b-secret")).unwrap();
    let (code, _relay) = relay().await;
    a.host.use_relay(&code).await;
    b.host.use_relay(&code).await;

    // B's listener goes, as behind a router that lets nothing in: A cannot
    // reach it at any address, and reaches it through the relay.
    b.host.server.take().unwrap().abort();
    let before = a.host.addresses.all(b.host.id);
    let (sent, received) = sync(&mut a, &mut b).await;
    assert!(
        sent.sent >= 1 && received.sent >= 1,
        "{sent:?} {received:?}"
    );
    assert_eq!(titles(&a.vault), ["From A", "From B"]);
    assert_eq!(titles(&b.vault), ["From A", "From B"]);
    // The relay's address is not taken for B's, on either side.
    assert!(a
        .host
        .addresses
        .all(b.host.id)
        .iter()
        .all(|address| before.contains(address)));
    assert!(!b
        .host
        .addresses
        .all(a.host.id)
        .contains(&code.address().to_owned()));

    // The other way too: A's listener goes as well, and B reaches A
    // through the relay.
    a.host.server.take().unwrap().abort();
    a.vault.put(login("Later on A", "later")).unwrap();
    sync(&mut b, &mut a).await;
    assert_eq!(titles(&b.vault), ["From A", "From B", "Later on A"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_relay_refuses_a_wrong_token_and_a_stranger_gets_no_further_than_it_would_directly() {
    let dir = tempfile::tempdir().unwrap();
    let mut a = Member::found(&dir).await;
    let (code, _relay) = relay().await;
    a.host.use_relay(&code).await;
    let a_pin = a.host.pin();

    // A wrong token: never registered, and nothing can be asked.
    let stranger = PeerStore::open_in_memory()
        .unwrap()
        .transport_identity()
        .unwrap();
    let wrong = RelayCode::new(code.address(), code.pin(), [0x11; 32]).unwrap();
    let (refused, _) = Relay::start(wrong, stranger.clone());
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!refused.connected());
    assert!(matches!(
        refused.dial(a_pin).await,
        Err(Error::RelayUnavailable)
    ));
    // A relay that is not the code's: its certificate is not the pin.
    let impostor = RelayCode::new(code.address(), [0x22; 32], [0x5a; 32]).unwrap();
    let (fooled, _) = Relay::start(impostor, stranger.clone());
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!fooled.connected());

    // With the token, a device that is no member: a device the relay does
    // not have is absent, and a member is reached only to refuse it, as it
    // would directly.
    let (with_token, _) = Relay::start(code.clone(), stranger.clone());
    until("the stranger is registered", || with_token.connected()).await;
    assert!(matches!(
        with_token.dial([0x33; 32]).await,
        Err(Error::RelayAbsent)
    ));
    let tcp = with_token.dial(a_pin).await.unwrap();
    let connector = TlsConnector::from(crate::transport::client_config(&stranger, a_pin).unwrap());
    let refused = async {
        let mut stream = connector
            .connect(crate::transport::server_name(), tcp)
            .await?;
        // TLS 1.3: the server judges the client's certificate after the
        // client's handshake is done, and closes before answering.
        stream.write_all(b"anything").await?;
        let mut byte = [0u8; 1];
        tokio::io::AsyncReadExt::read(&mut stream, &mut byte).await
    };
    assert!(!matches!(refused.await, Ok(n) if n > 0));
}

/// A device with a vault.
struct Member {
    host: Host,
    vault: Vault,
    invitations: InvitationStore,
}

impl Member {
    /// Creates a vault and founds its control plane.
    async fn found(dir: &TempDir) -> Self {
        let (vault, _) = Vault::create(dir.path().join("founder.db"), PASSWORD).unwrap();
        Self::found_with(dir, vault).await
    }

    /// Founds the control plane of an existing vault.
    async fn found_with(dir: &TempDir, vault: Vault) -> Self {
        let id = device_id_from_bytes(vault.device_id().unwrap());
        let mut host = Host::start(dir, id, vault.vault_id()).await;
        control::found(&vault, &mut host.peers, &host.node)
            .await
            .unwrap();
        Self {
            host,
            vault,
            invitations: InvitationStore::open_in_memory(InvitationPolicy::default()).unwrap(),
        }
    }

    /// Pairs a new device with this one over TLS: invitation, matching
    /// short codes, the owner's confirmation, the enrollment proposal, and
    /// the grant. `granter` is unlocked and gives the new voter the keys.
    async fn invite(&mut self, dir: &TempDir, name: &str, granter: Option<&Member>) -> Member {
        self.enroll(dir, name, granter, None, Voting::Votes).await
    }

    /// As [`Self::invite`], for a device that will not vote.
    async fn invite_without_vote(&mut self, dir: &TempDir, name: &str) -> Member {
        self.enroll(dir, name, None, None, Voting::WithoutVote)
            .await
    }

    /// As [`Self::invite`]; with `existing`, the joining device already
    /// holds that copy of the vault and joins with it instead of creating
    /// one.
    async fn enroll(
        &mut self,
        dir: &TempDir,
        name: &str,
        granter: Option<&Member>,
        existing: Option<Vault>,
        voting: Voting,
    ) -> Member {
        let pairing = PairingListener::bind("127.0.0.1:0", &mut self.host.peers)
            .await
            .unwrap();
        // An address that leads nowhere comes first, as one of an
        // inviter's networks the joiner is not on would.
        let invitation = invite(
            &self.vault,
            &mut self.invitations,
            &mut self.host.peers,
            vec![
                NOWHERE.to_owned(),
                pairing.local_addr().unwrap().to_string(),
            ],
            NOW,
            300,
        )
        .unwrap();

        // The joiner runs its control-plane node from the start.
        let mut peers = PeerStore::open_in_memory().unwrap();
        let (pending, connection) = tokio::join!(
            async {
                let incoming = pairing.next_request().await.unwrap();
                incoming
                    .review(
                        &self.vault,
                        &self.invitations,
                        &mut self.host.peers,
                        voting,
                        None,
                        NOW,
                    )
                    .unwrap()
                    .complete()
                    .await
                    .unwrap()
            },
            async {
                match &existing {
                    Some(vault) => {
                        start_pairing_with_vault(invitation, vault, &mut peers, NOW).await
                    }
                    None => start_pairing(invitation, &mut peers, NOW).await,
                }
            }
        );
        let connection = connection.unwrap();
        let device = connection.joiner().control_device();
        let vault_id = connection.joiner().vault_id();
        let mut host = Host::start(dir, device, vault_id).await;
        // `Host::start` made its own identity; the joiner uses the one the
        // join request named.
        host.stop().await;
        host.peers = peers;
        host.restart(vault_id).await;
        host.listen().await;

        assert_eq!(pending.sas(), connection.sas());
        let (proposal, approved) = pending
            .approve_enrollment(
                &self.vault,
                &mut self.invitations,
                &self.host.node.state(),
                self.host.endpoint.roster(),
                voting,
                self.host.endpoint.listen_port(),
                NOW,
            )
            .unwrap();
        control::submit(&self.host.node, proposal).await.unwrap();
        let (sent, received) = tokio::join!(
            approved.send(&self.host.node),
            connection.receive_enrollment()
        );
        sent.unwrap();
        let (joiner, grant) = received.unwrap();

        // The grant names the members; the joiner accepts them, with every
        // address the invitation named for the inviter, and tells them
        // where it listens.
        let members = joiner.members(&grant).unwrap();
        host.endpoint.introduce_grant(&joiner, &grant).unwrap();
        let inviter = device_id_from_bytes(self.vault.device_id().unwrap());
        let port = self.host.endpoint.listen_port().unwrap();
        assert_eq!(
            host.addresses.all(inviter),
            [format!("192.0.2.1:{port}"), format!("127.0.0.1:{port}")]
        );
        until("the joiner reaches a member", || {
            members.iter().any(|member| {
                host.addresses
                    .get(device_id_from_bytes(member.device_id))
                    .is_some()
            })
        })
        .await;
        let mut announced = false;
        for _ in 0..300 {
            if host.endpoint.announce_all().await == members.len() {
                announced = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            announced,
            "joiner could not announce itself to all {} members",
            members.len()
        );
        let mut settled = false;
        for _ in 0..1200 {
            if self.host.state().is_settled_member(device) {
                settled = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        if !settled {
            let inviter_state = self.host.state();
            let inviter_metrics = self.host.node.raft().metrics().borrow().clone();
            let joiner_state = host.state();
            let joiner_metrics = host.node.raft().metrics().borrow().clone();
            panic!(
                "timed out waiting until the joiner {device} is a member:\n\
                 inviter {}: voters={:?} pending={:?} term={} leader={:?} last_log={:?} applied={:?} repl={:?} joiner_addrs={:?}\n\
                 joiner {}: voters={:?} pending={:?} term={} leader={:?} last_log={:?} applied={:?} inviter_addrs={:?}",
                self.host.id,
                inviter_state.voters(),
                inviter_state.pending.is_some(),
                inviter_metrics.current_term,
                inviter_metrics.current_leader,
                inviter_metrics.last_log_index,
                inviter_metrics.last_applied,
                inviter_metrics.replication,
                self.host.addresses.all(device),
                host.id,
                joiner_state.voters(),
                joiner_state.pending.is_some(),
                joiner_metrics.current_term,
                joiner_metrics.current_leader,
                joiner_metrics.last_log_index,
                joiner_metrics.last_applied,
                host.addresses.all(self.host.id),
            );
        }
        let granter = granter.unwrap_or(self);
        for request in control::grant_requests(&granter.vault, &granter.host.state()).unwrap() {
            control::submit(&granter.host.node, request).await.unwrap();
        }
        until("the joiner holds every key", || {
            joiner.enrolled(&host.state())
        })
        .await;
        let vault = match existing {
            Some(mut vault) => {
                assert!(joiner.has_vault());
                joiner
                    .finish_in_place(&grant, true, &host.state(), &mut vault)
                    .unwrap();
                vault
            }
            None => joiner
                .finish_enrollment(
                    &grant,
                    true,
                    &host.state(),
                    dir.path().join(format!("{name}.db")),
                    PASSWORD,
                )
                .unwrap(),
        };
        Member {
            host,
            vault,
            invitations: InvitationStore::open_in_memory(InvitationPolicy::default()).unwrap(),
        }
    }
}

impl Member {
    /// As [`Self::invite`], for a device away from every network the inviter
    /// listens on: the invitation names one address that leads nowhere and
    /// the vault's relay, and the joiner listens nowhere. Its pairing, and
    /// then the leader's way to it, are through the relay. The inviter has
    /// the relay in use already.
    async fn invite_through_the_relay(
        &mut self,
        dir: &TempDir,
        name: &str,
        relay: &RelayCode,
    ) -> Member {
        let pairing = PairingListener::bind("127.0.0.1:0", &mut self.host.peers)
            .await
            .unwrap();
        pairing.through(&self.host.endpoint);
        let invitation = invite_through_relay(
            &self.vault,
            &mut self.invitations,
            &mut self.host.peers,
            vec![NOWHERE.to_owned()],
            relay,
            NOW,
            300,
        )
        .unwrap();
        // What the joiner scans: the text, not the value.
        let invitation = Invitation::decode(&invitation.encode().unwrap()).unwrap();
        assert_eq!(
            invitation.relay().map(RelayCode::address),
            Some(relay.address())
        );

        let mut peers = PeerStore::open_in_memory().unwrap();
        let (pending, connection) = tokio::join!(
            async {
                let incoming = pairing.next_request().await.unwrap();
                incoming
                    .review(
                        &self.vault,
                        &self.invitations,
                        &mut self.host.peers,
                        Voting::Votes,
                        Some(relay),
                        NOW,
                    )
                    .unwrap()
                    .complete()
                    .await
                    .unwrap()
            },
            async { start_pairing(invitation, &mut peers, NOW).await }
        );
        let mut connection = connection.unwrap();
        let (joiner_relay, relayed) = connection.take_relay().unwrap();
        let device = connection.joiner().control_device();
        let vault_id = connection.joiner().vault_id();
        let mut host = Host::start(dir, device, vault_id).await;
        host.stop().await;
        host.peers = peers;
        host.restart(vault_id).await;
        // No listener: the joiner is reached through the relay or not at all.
        host.endpoint.set_relay(Some(joiner_relay.clone()));
        host.relayed = Some(tokio::spawn(serve_relayed(
            relayed,
            host.endpoint.clone(),
            host.node.clone(),
            host.sync.clone(),
        )));

        assert_eq!(pending.sas(), connection.sas());
        let (proposal, approved) = pending
            .approve_enrollment(
                &self.vault,
                &mut self.invitations,
                &self.host.node.state(),
                self.host.endpoint.roster(),
                Voting::Votes,
                self.host.endpoint.listen_port(),
                NOW,
            )
            .unwrap();
        control::submit(&self.host.node, proposal).await.unwrap();
        let (sent, received) = tokio::join!(
            approved.send(&self.host.node),
            connection.receive_enrollment()
        );
        sent.unwrap();
        let (joiner, grant) = received.unwrap();
        let members = joiner.members(&grant).unwrap();
        host.endpoint.introduce_grant(&joiner, &grant).unwrap();
        let mut announced = false;
        for _ in 0..300 {
            if host.endpoint.announce_all().await == members.len() {
                announced = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            announced,
            "joiner could not announce itself to all {} members",
            members.len()
        );
        let mut settled = false;
        for _ in 0..1200 {
            if self.host.state().is_settled_member(device) {
                settled = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        if !settled {
            let inviter_state = self.host.state();
            let inviter_metrics = self.host.node.raft().metrics().borrow().clone();
            let joiner_state = host.state();
            let joiner_metrics = host.node.raft().metrics().borrow().clone();
            panic!(
                "timed out waiting until the joiner {device} is a member:\n\
                 inviter {}: voters={:?} pending={:?} term={} leader={:?} last_log={:?} applied={:?} repl={:?} joiner_addrs={:?}\n\
                 joiner {}: voters={:?} pending={:?} term={} leader={:?} last_log={:?} applied={:?} inviter_addrs={:?}",
                self.host.id,
                inviter_state.voters(),
                inviter_state.pending.is_some(),
                inviter_metrics.current_term,
                inviter_metrics.current_leader,
                inviter_metrics.last_log_index,
                inviter_metrics.last_applied,
                inviter_metrics.replication,
                self.host.addresses.all(device),
                host.id,
                joiner_state.voters(),
                joiner_state.pending.is_some(),
                joiner_metrics.current_term,
                joiner_metrics.current_leader,
                joiner_metrics.last_log_index,
                joiner_metrics.last_applied,
                host.addresses.all(self.host.id),
            );
        }
        for request in control::grant_requests(&self.vault, &self.host.state()).unwrap() {
            control::submit(&self.host.node, request).await.unwrap();
        }
        until("the joiner holds every key", || {
            joiner.enrolled(&host.state())
        })
        .await;
        let vault = joiner
            .finish_enrollment(
                &grant,
                true,
                &host.state(),
                dir.path().join(format!("{name}.db")),
                PASSWORD,
            )
            .unwrap();
        Member {
            host,
            vault,
            invitations: InvitationStore::open_in_memory(InvitationPolicy::default()).unwrap(),
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_away_from_every_network_joins_through_the_relay_and_syncs_there() {
    let dir = tempfile::tempdir().unwrap();
    let mut a = Member::found(&dir).await;
    a.vault.put(login("From A", "a-secret")).unwrap();
    let (code, _relay) = relay().await;
    a.host.use_relay(&code).await;

    // The only address the invitation names leads nowhere, and the joiner
    // listens nowhere: all of it, the pairing and the catching up, goes
    // through the relay.
    let mut b = a.invite_through_the_relay(&dir, "b", &code).await;
    assert!(b.host.endpoint.listen_port().is_none());

    // And the two sync (the joiner learned A's own address in the roster,
    // so this may go direct; the join and the catching up did not).
    b.vault.put(login("From B", "b-secret")).unwrap();
    let (sent, received) = sync(&mut b, &mut a).await;
    assert!(
        sent.sent >= 1 || received.sent >= 1,
        "{sent:?} {received:?}"
    );
    assert_eq!(titles(&a.vault), ["From A", "From B"]);
    assert_eq!(titles(&b.vault), ["From A", "From B"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_joiner_through_the_relay_is_refused_once_its_invitations_listener_is_gone() {
    let dir = tempfile::tempdir().unwrap();
    let mut a = Member::found(&dir).await;
    let (code, _relay) = relay().await;
    a.host.use_relay(&code).await;

    // An invitation made, and its listener gone, as when it was used up or
    // closed: the joiner's connection is dropped, not taken as a member's.
    let pairing = PairingListener::bind("127.0.0.1:0", &mut a.host.peers)
        .await
        .unwrap();
    pairing.through(&a.host.endpoint);
    // An address that refuses at once, so that the refusal is what ends it.
    let closed = {
        let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        socket.local_addr().unwrap().to_string()
    };
    let invitation = invite_through_relay(
        &a.vault,
        &mut a.invitations,
        &mut a.host.peers,
        vec![closed],
        &code,
        NOW,
        300,
    )
    .unwrap();
    drop(pairing);
    let mut peers = PeerStore::open_in_memory().unwrap();
    // Refused, and not merely left waiting: the connection is dropped at
    // once, as no one holds the sink any longer.
    let outcome = tokio::time::timeout(
        Duration::from_secs(10),
        start_pairing(invitation, &mut peers, NOW),
    )
    .await;
    assert!(
        matches!(outcome, Ok(Err(_))),
        "expected a refusal, got {:?}",
        outcome.map(|result| result.map(|_| ()))
    );
}

/// Syncs two members over the member endpoint: `dialer` opens the
/// connection and `server` takes it from its accept loop. Each brings its
/// vault in line with its committed state first.
async fn sync(dialer: &mut Member, server: &mut Member) -> (SyncReport, SyncReport) {
    let target = server.host.id;
    let dial = async {
        let connection = dialer.host.endpoint.connect_sync(target).await.unwrap();
        let state = dialer.host.state();
        connection.run(&mut dialer.vault, &state).await.unwrap()
    };
    let serve = async {
        let incoming = server.host.incoming.as_mut().unwrap();
        let connection = incoming.recv().await.unwrap();
        assert_eq!(connection.device(), dialer.host.id);
        let state = server.host.state();
        connection.run(&mut server.vault, &state).await.unwrap()
    };
    tokio::join!(dial, serve)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn devices_pair_sync_and_rotate_over_tls() {
    let dir = tempfile::tempdir().unwrap();
    let mut a = Member::found(&dir).await;
    a.vault.put(login("From A", "a-secret")).unwrap();
    let mut b = a.invite(&dir, "b", None).await;
    // B, a follower, invites the third device: its proposal is passed to
    // the leader, and the grant tells C about A, which leads.
    assert!(a.host.leads());
    let mut c = b.invite(&dir, "c", None).await;

    let voters: BTreeSet<DeviceId> = [&a, &b, &c].iter().map(|member| member.host.id).collect();
    until("every device applies the enrollments", || {
        [&a, &b, &c].iter().all(|member| {
            let state = member.host.state();
            state.pending.is_none()
                && state.members() == voters
                && voters
                    .iter()
                    .all(|voter| state.missing_epochs(*voter).is_empty())
        })
    })
    .await;
    assert_eq!(c.vault.vault_id(), a.vault.vault_id());
    assert_eq!(c.vault.current_epoch(), 1);
    assert_eq!(
        c.host.addresses.get(a.host.id),
        a.host.contact().address,
        "the joiner learned the leader's address from the grant"
    );

    // Any member syncs with any other: C fetches the vault from A, which
    // did not invite it, and C's edit reaches A through B.
    let (received, sent) = sync(&mut c, &mut a).await;
    assert_eq!((received.applied, sent.sent), (1, 1));
    c.vault.put(login("From C", "c-secret")).unwrap();
    let (_, received) = sync(&mut c, &mut b).await;
    assert_eq!((received.applied, received.quarantined), (2, 0));
    let (_, received) = sync(&mut b, &mut a).await;
    assert_eq!((received.applied, received.quarantined), (1, 0));
    assert_eq!(titles(&a.vault), vec!["From A", "From C"]);

    // A removes C; A and B take the new epoch from their envelopes.
    let removal =
        control::removal_request(&a.vault, &a.host.state(), c.vault.device_id().unwrap()).unwrap();
    control::submit(&a.host.node, removal).await.unwrap();
    until("the removal completes", || {
        [&a, &b].iter().all(|member| {
            let state = member.host.state();
            state.epoch == 2 && state.pending.is_none()
        })
    })
    .await;
    let state = a.host.state();
    let reconciled = control::reconcile(&mut a.vault, &state).unwrap();
    assert_eq!(reconciled.activated, Some(2));
    assert_eq!(reconciled.revoked, 1);
    a.vault.put(login("After removal", "new secret")).unwrap();
    // Syncing brings B's vault in line with the removal before anything is
    // exchanged, so it can read what A wrote under the new epoch.
    let (_, received) = sync(&mut a, &mut b).await;
    assert!(received.applied >= 1);
    assert_eq!(b.vault.current_epoch(), 2);
    assert_eq!(b.vault.revoked_devices().unwrap().len(), 1);
    assert_eq!(titles(&b.vault), vec!["After removal", "From A", "From C"]);

    // C is cut off in both directions and learns it was removed once a quorum
    // of remaining voters confirms it (or 1 if C already applied its pending
    // removal). Nothing gives it the new key or the new revisions.
    let first = c.host.endpoint.connect_sync(a.host.id).await;
    let second = c.host.endpoint.connect_sync(b.host.id).await;
    assert!(matches!(first, Err(Error::Removed | Error::NotAMember)));
    assert!(matches!(second, Err(Error::Removed)));
    assert!(c.host.endpoint.told_removed());
    assert!(matches!(
        a.host.endpoint.connect_sync(c.host.id).await,
        Err(Error::NotAMember)
    ));
    let state = c.host.state();
    control::reconcile(&mut c.vault, &state).unwrap();
    assert_eq!(c.vault.current_epoch(), 1);
    assert_eq!(c.vault.epoch_keys().unwrap().len(), 1);
    assert_eq!(titles(&c.vault), vec!["From A", "From C"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_phone_joins_without_a_vote_syncs_and_is_removed_by_the_one_voter_while_it_is_off() {
    let dir = tempfile::tempdir().unwrap();
    let mut a = Member::found(&dir).await;
    a.vault.put(login("From A", "a-secret")).unwrap();
    let mut phone = a.invite_without_vote(&dir, "phone").await;
    let (a_id, phone_id) = (a.host.id, phone.host.id);

    // A votes; the phone is a member without a vote, and holds the key.
    until("both devices apply the enrollment", || {
        [&a, &phone].iter().all(|member| {
            let state = member.host.state();
            state.pending.is_none()
                && state.members() == BTreeSet::from([a_id, phone_id])
                && state.voters() == BTreeSet::from([a_id])
                && state.without_vote == BTreeSet::from([phone_id])
                && state.missing_epochs(phone_id).is_empty()
        })
    })
    .await;
    assert_eq!(phone.vault.current_epoch(), 1);

    // It syncs both ways like any member.
    let (received, _) = sync(&mut phone, &mut a).await;
    assert_eq!(received.applied, 1);
    phone
        .vault
        .put(login("From the phone", "phone-secret"))
        .unwrap();
    let (_, received) = sync(&mut phone, &mut a).await;
    assert_eq!((received.applied, received.quarantined), (1, 0));
    assert_eq!(titles(&a.vault), vec!["From A", "From the phone"]);

    // The phone is lost while off. A, the one voter, is a majority alone
    // and removes it, rotating the key to itself.
    phone.host.stop().await;
    let removal =
        control::removal_request(&a.vault, &a.host.state(), phone.vault.device_id().unwrap())
            .unwrap();
    control::submit(&a.host.node, removal).await.unwrap();
    until("the removal completes", || {
        let state = a.host.state();
        state.epoch == 2 && state.pending.is_none() && state.removed.contains_key(&phone_id)
    })
    .await;
    let state = a.host.state();
    assert_eq!(state.members(), BTreeSet::from([a_id]));
    assert!(state.node(phone_id).is_none());
    let reconciled = control::reconcile(&mut a.vault, &state).unwrap();
    assert_eq!(reconciled.activated, Some(2));
    assert_eq!(reconciled.revoked, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn devices_that_dial_each_other_at_once_both_finish() {
    let dir = tempfile::tempdir().unwrap();
    let mut a = Member::found(&dir).await;
    let mut b = a.invite(&dir, "b", None).await;
    a.vault.put(login("From A", "a-secret")).unwrap();
    b.vault.put(login("From B", "b-secret")).unwrap();

    // Each device runs an outgoing session and serves the other's incoming
    // one on the same vault. A session takes the vault per message, so
    // neither waits for the other while holding it.
    let (a_id, b_id) = (a.host.id, b.host.id);
    let (a_state, b_state) = (a.host.state(), b.host.state());
    let mut a_incoming = a.host.incoming.take().unwrap();
    let mut b_incoming = b.host.incoming.take().unwrap();
    let (a_endpoint, b_endpoint) = (a.host.endpoint.clone(), b.host.endpoint.clone());
    let a_vault = tokio::sync::Mutex::new(&mut a.vault);
    let b_vault = tokio::sync::Mutex::new(&mut b.vault);
    let all = async {
        tokio::join!(
            async {
                let connection = a_endpoint.connect_sync(b_id).await?;
                connection.run_shared(&a_vault, &a_state).await
            },
            async {
                let connection = b_endpoint.connect_sync(a_id).await?;
                connection.run_shared(&b_vault, &b_state).await
            },
            async {
                let connection = a_incoming.recv().await.unwrap();
                connection.run_shared(&a_vault, &a_state).await
            },
            async {
                let connection = b_incoming.recv().await.unwrap();
                connection.run_shared(&b_vault, &b_state).await
            },
        )
    };
    let (a_out, b_out, a_in, b_in) = tokio::time::timeout(Duration::from_secs(20), all)
        .await
        .expect("the sessions waited on each other");
    for report in [a_out, b_out, a_in, b_in] {
        report.unwrap();
    }
    assert_eq!(titles(&a.vault), vec!["From A", "From B"]);
    assert_eq!(titles(&b.vault), titles(&a.vault));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_paired_before_the_control_plane_joins_with_its_vault() {
    let dir = tempfile::tempdir().unwrap();
    // A and B were paired when the owner's confirmation alone authorized a
    // device: each has a vault and accepts the other's revisions, and
    // neither has a control plane. B has an edit A has not seen.
    let (mut a_vault, _) = Vault::create(dir.path().join("a.db"), PASSWORD).unwrap();
    let device = PendingDevice::generate();
    let material = a_vault.enrollment_material().unwrap();
    a_vault
        .authorize_device(device.device_id(), device.public_key())
        .unwrap();
    let mut b_vault = Vault::join(dir.path().join("b.db"), PASSWORD, device, material).unwrap();
    a_vault.put(login("From A", "a-secret")).unwrap();
    b_vault.put(login("Unsynced on B", "b-secret")).unwrap();
    let b_device = b_vault.device_id().unwrap();
    let b_key = b_vault.device_public_key().unwrap();

    // A founds the control plane; B is an author from the start but not a
    // voter, so it cannot be removed yet.
    let mut a = Member::found_with(&dir, a_vault).await;
    let b_id = device_id_from_bytes(b_device);
    assert_eq!(a.host.state().authors.get(&b_id), Some(&b_key));
    assert!(!a.host.state().is_enrolled(b_id));

    // An invitation for another vault is refused before anything is sent.
    let other = Member::found(&dir).await;
    let mut other_inviter = other;
    let foreign = invite(
        &other_inviter.vault,
        &mut other_inviter.invitations,
        &mut other_inviter.host.peers,
        vec!["127.0.0.1:1".to_owned()],
        NOW,
        300,
    )
    .unwrap();
    let mut scratch = PeerStore::open_in_memory().unwrap();
    assert!(matches!(
        start_pairing_with_vault(foreign, &b_vault, &mut scratch, NOW).await,
        Err(Error::VaultMismatch)
    ));

    // B joins with the vault it has: same device, same key, nothing
    // re-created, and its unsynced edit is still there.
    let mut b = a
        .enroll(&dir, "b", None, Some(b_vault), Voting::Votes)
        .await;
    assert_eq!(b.vault.device_id(), Some(b_device));
    assert_eq!(b.host.id, b_id);
    let state = a.host.state();
    assert!(state.is_active_member(b_id) && state.is_settled_member(b_id));
    assert_eq!(state.members().len(), 2);
    let (_, received) = sync(&mut b, &mut a).await;
    assert_eq!((received.applied, received.quarantined), (1, 0));
    assert_eq!(titles(&a.vault), vec!["From A", "Unsynced on B"]);
    assert_eq!(titles(&b.vault), titles(&a.vault));

    // Now a voter, B takes part in changes like any member: with two
    // voters both are needed, and it can no longer be skipped.
    let c = b.invite(&dir, "c", Some(&a)).await;
    assert!(a.host.state().members().contains(&c.host.id));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_refuses_self_dial() {
    let (code, _relay) = relay().await;
    let identity = PeerStore::open_in_memory()
        .unwrap()
        .transport_identity()
        .unwrap();
    let pin = identity.pin();
    let (client, _incoming) = Relay::start(code, identity);
    until("the device is registered with the relay", || {
        client.connected()
    })
    .await;
    assert!(matches!(client.dial(pin).await, Err(Error::RelayAbsent)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_single_peer_claiming_removed_cannot_wipe_a_member_without_quorum() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b, mut c) = three(&dir).await;
    // Start a spoofed member listener holding C's transport identity that
    // replies OpenReply::Removed to A (e.g. a compromised minority voter).
    let fake = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fake_addr = fake.local_addr().unwrap().to_string();
    let c_identity = c.peers.transport_identity().unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(
        crate::transport::server_config(&c_identity, crate::transport::ClientPolicy::AnyForPairing)
            .unwrap(),
    );
    let rogue = tokio::spawn(async move {
        if let Ok((tcp, _)) = fake.accept().await {
            if let Ok(mut stream) = acceptor.accept(tcp).await {
                crate::members::read_open_and_reply_removed(&mut stream).await;
            }
        }
    });
    a.addresses.observe(c.id, &fake_addr);
    // In a 3-voter cluster {a, b, c}, one voter claiming Removed must NOT set
    // `told_removed()` or return `Error::Removed` to A.
    let result = a.endpoint.connect_sync(c.id).await;
    assert!(matches!(result, Err(Error::NotAMember)));
    assert!(!a.endpoint.told_removed());
    // B is still healthy and reachable.
    let _ = b.endpoint.announce(a.id, a.pin()).await;
    let _ = rogue.await;
}

#[test]
fn address_book_rejects_hostnames_link_local_and_loopback_by_default() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("peers.db");
    let book = AddressBook::open(&path).unwrap();
    for rejected in [
        "attacker.example:47820",
        "169.254.169.254:80",
        "127.0.0.1:47820",
        "[::1]:47820",
        "0.0.0.0:47820",
        "255.255.255.255:47820",
        "[fe80::1]:47820",
        "[::ffff:192.168.1.2]:47820",
        "192.0.2.10:0",
    ] {
        book.observe(1, rejected);
        book.suggest(1, rejected);
        book.claim(1, &[rejected.to_owned()]);
    }
    assert!(book.all(1).is_empty());

    // Reachable literal IP:port addresses are still accepted.
    book.observe(1, "192.0.2.10:47820");
    book.suggest(1, "[2001:db8::10]:47820");
    assert_eq!(book.all(1), ["192.0.2.10:47820", "[2001:db8::10]:47820"]);

    // Loopback opt-in accepts 127.0.0.1 / [::1] while still refusing metadata & hostnames.
    let local = AddressBook::with_loopback();
    local.observe(2, "127.0.0.1:47820");
    local.suggest(2, "[::1]:47820");
    local.suggest(2, "169.254.169.254:80");
    local.suggest(2, "metadata.internal:80");
    assert_eq!(local.all(2), ["127.0.0.1:47820", "[::1]:47820"]);

    // Session-scoped inviter loopback is usable in memory but never persisted
    // to SQLite and never relaxes suggest/claim/observe on a default book.
    book.suggest_inviter_loopback(3, "127.0.0.1:47820");
    book.suggest_inviter_loopback(3, "169.254.169.254:80");
    book.suggest_inviter_loopback(3, "192.0.2.10:47820");
    assert_eq!(book.all(3), ["127.0.0.1:47820"]);
    book.suggest(3, "127.0.0.1:6379");
    assert_eq!(book.all(3), ["127.0.0.1:47820"]);
    drop(book);
    let reopened = AddressBook::open(&path).unwrap();
    assert!(reopened.all(3).is_empty());
    assert_eq!(
        reopened.all(1),
        ["192.0.2.10:47820", "[2001:db8::10]:47820"]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn direct_loopback_pairing_reaches_inviter_on_default_address_book() {
    let dir = tempfile::tempdir().unwrap();
    let mut a = Member::found(&dir).await;
    a.vault.put(login("Local", "local-secret")).unwrap();
    let a_port = a.host.endpoint.listen_port().unwrap();

    // B opens a production AddressBook (allow_loopback = false) and pairs
    // directly over 127.0.0.1, as Android/iOS do over adb reverse / simulator.
    let listener = PairingListener::bind("127.0.0.1:0", &mut a.host.peers)
        .await
        .unwrap();
    let inv_addr = listener.local_addr().unwrap().to_string();
    let invitation = invite(
        &a.vault,
        &mut a.invitations,
        &mut a.host.peers,
        vec![inv_addr, "[::1]:6379".to_owned()],
        NOW,
        300,
    )
    .unwrap();
    listener.expect_token(invitation.token_digest());

    let b_peers_path = dir.path().join("b-peers.db");
    let mut b_peers = PeerStore::open(&b_peers_path, Arc::new(crate::NoKeystore)).unwrap();
    let prepared = crate::PreparedJoin::new(invitation, &mut b_peers, NOW).unwrap();
    let connect = tokio::spawn(prepared.connect());

    let incoming = listener.next_request().await.unwrap();
    let challenged = incoming
        .review(
            &a.vault,
            &a.invitations,
            &mut a.host.peers,
            Voting::WithoutVote,
            None,
            NOW,
        )
        .unwrap();
    let pending = challenged.complete().await.unwrap();
    let connection = connect.await.unwrap().unwrap();
    assert_eq!(pending.sas(), connection.sas());

    let b_addresses = AddressBook::open(&b_peers_path).unwrap();
    let b_endpoint = MemberEndpoint::new(
        connection.joiner().vault_id(),
        &mut b_peers,
        b_addresses.clone(),
    )
    .unwrap();
    let b_id = connection.joiner().control_device();
    let b_node = start_node(
        dir.path().join("b-control.db"),
        b_id,
        &b_endpoint,
        NodeOptions::default(),
    )
    .await
    .unwrap();
    let b_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    b_endpoint.set_listen_port(b_listener.local_addr().unwrap().port());
    let b_server = tokio::spawn(serve_members(
        b_listener,
        b_endpoint.clone(),
        b_node.clone(),
        None,
    ));

    let (proposal, approved) = pending
        .approve_enrollment(
            &a.vault,
            &mut a.invitations,
            &a.host.node.state(),
            a.host.endpoint.roster(),
            Voting::WithoutVote,
            Some(a_port),
            NOW,
        )
        .unwrap();
    control::submit(&a.host.node, proposal).await.unwrap();
    approved.send(&a.host.node).await.unwrap();

    let (joiner, grant) = connection.receive_enrollment().await.unwrap();
    b_endpoint.introduce_grant(&joiner, &grant).unwrap();
    // Only the connected loopback IP (127.0.0.1) is recorded, NOT [::1]:6379.
    assert_eq!(b_addresses.all(a.host.id), [format!("127.0.0.1:{a_port}")]);
    // Peer hints/claims on the same production AddressBook still refuse loopback.
    b_addresses.suggest(a.host.id, "127.0.0.1:6379");
    b_addresses.claim(a.host.id, &["127.0.0.1:6379".to_owned()]);
    assert_eq!(b_addresses.all(a.host.id), [format!("127.0.0.1:{a_port}")]);

    // Announcing to A succeeds over 127.0.0.1 and A brings B up to date.
    assert_eq!(b_endpoint.announce_all().await, 1);
    until("B settles as a member", || {
        a.host.state().is_settled_member(b_id)
    })
    .await;
    for request in control::grant_requests(&a.vault, &a.host.state()).unwrap() {
        control::submit(&a.host.node, request).await.unwrap();
    }
    until("B holds every key", || joiner.enrolled(&b_node.state())).await;

    b_server.abort();
    let _ = b_node.shutdown().await;
    // Reopening from disk does not persist loopback entries.
    assert!(AddressBook::open(&b_peers_path)
        .unwrap()
        .all(a.host.id)
        .is_empty());
}

/// A sync connection opened while its peer was a member is cut off once the
/// peer stops being one, here by a removal that is pending: its revisions
/// would still count as an author's until the removal completed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sync_connection_ends_once_its_peer_is_being_removed() {
    let dir = tempfile::tempdir().unwrap();
    let mut a = Member::found(&dir).await;
    let mut b = a.invite(&dir, "b", None).await;
    let mut c = a.invite(&dir, "c", None).await;
    let c_id = c.host.id;
    let dial = c.host.endpoint.connect_sync(a.host.id).await.unwrap();
    let incoming = a.host.incoming.as_mut().unwrap().recv().await.unwrap();
    assert_eq!(incoming.device(), c_id);

    // With B away, C's removal is proposed and stays pending.
    b.host.stop().await;
    let removal =
        control::removal_request(&a.vault, &a.host.state(), c.vault.device_id().unwrap()).unwrap();
    control::submit(&a.host.node, removal).await.unwrap();
    until("A applies the proposal", || {
        a.host.state().pending.is_some()
    })
    .await;
    assert!(!a.host.node.directory().is_member(c_id));

    let a_state = a.host.state();
    let c_state = c.host.state();
    let (served, dialed) = tokio::join!(
        incoming.run(&mut a.vault, &a_state),
        dial.run(&mut c.vault, &c_state)
    );
    assert!(matches!(served, Err(Error::NotAMember)), "{served:?}");
    assert!(dialed.is_err());
}

/// A vault that is unlocked right before its `at`-th use, as one another
/// task unlocks between two of a session's turns is.
struct UnlockedAt<'a> {
    vault: tokio::sync::Mutex<&'a mut Vault>,
    uses: std::sync::atomic::AtomicUsize,
    at: usize,
}

impl crate::SharedVault for UnlockedAt<'_> {
    async fn with<R: Send>(&self, f: impl FnOnce(&mut Vault) -> R + Send) -> Option<R> {
        let mut vault = self.vault.lock().await;
        let used = self.uses.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
        if used == self.at && !vault.is_unlocked() {
            vault.unlock(PASSWORD).unwrap();
        }
        Some(f(&mut vault))
    }
}

/// What a device removed while this one was locked sent it in the meantime
/// is judged only once the removal is in this device's vault: here B is
/// unlocked in the middle of a sync session that began while it was
/// locked, before anything the session receives is handled, and the
/// removed device's edit is held for the owner, not taken in.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removal_committed_while_locked_is_applied_before_what_waited_is_judged() {
    let dir = tempfile::tempdir().unwrap();
    let mut a = Member::found(&dir).await;
    let mut b = a.invite(&dir, "b", None).await;
    let mut r = a.invite(&dir, "r", None).await;
    let base = a.vault.put(login("Shared", "first")).unwrap();
    sync(&mut b, &mut a).await;
    sync(&mut r, &mut a).await;

    // R edits; B, locked, takes the edit in without judging it.
    let mut edited = r.vault.get(&base.item_id).unwrap().item;
    edited.password = "from R".into();
    let from_r = r.vault.update(edited, &base.revision).unwrap();
    b.vault.lock();
    sync(&mut b, &mut r).await;
    assert_eq!(
        b.vault.staged_revision_ids().unwrap(),
        std::slice::from_ref(&from_r.revision)
    );

    // R is removed while B is locked; B's control plane applies it.
    let r_id = r.host.id;
    let removal =
        control::removal_request(&a.vault, &a.host.state(), r.vault.device_id().unwrap()).unwrap();
    control::submit(&a.host.node, removal).await.unwrap();
    until("B applies the removal", || {
        b.host.state().removed.contains_key(&r_id)
    })
    .await;
    assert!(!b.vault.is_unlocked());

    // A session with A begins while B is locked; B is unlocked after the
    // session has brought it in line with membership, before anything A
    // sends is handled.
    let dial = a.host.endpoint.connect_sync(b.host.id).await.unwrap();
    let incoming = b.host.incoming.as_mut().unwrap().recv().await.unwrap();
    let (a_state, b_state) = (a.host.state(), b.host.state());
    let unlocking = UnlockedAt {
        vault: tokio::sync::Mutex::new(&mut b.vault),
        uses: std::sync::atomic::AtomicUsize::new(0),
        at: 2,
    };
    let (served, dialed) = tokio::join!(
        incoming.run_shared(&unlocking, &b_state),
        dial.run(&mut a.vault, &a_state)
    );
    served.unwrap();
    dialed.unwrap();
    assert!(b.vault.is_unlocked());
    assert_eq!(b.vault.get(&base.item_id).unwrap().revision, base.revision);
    assert!(b
        .vault
        .quarantined()
        .unwrap()
        .iter()
        .any(|held| held.revision == from_r.revision));
}

/// A session is handed the state its caller read, which may be older than
/// what the device has applied since: it is brought in line with the newer
/// one, so a removal applied in between counts before anything is judged.
/// Here B is already unlocked when the session starts, and the state it is
/// handed was read before R's removal.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_handed_an_older_state_judges_against_the_one_applied_since() {
    let dir = tempfile::tempdir().unwrap();
    let mut a = Member::found(&dir).await;
    let mut b = a.invite(&dir, "b", None).await;
    let mut r = a.invite(&dir, "r", None).await;
    let base = a.vault.put(login("Shared", "first")).unwrap();
    sync(&mut b, &mut a).await;
    sync(&mut r, &mut a).await;

    let mut edited = r.vault.get(&base.item_id).unwrap().item;
    edited.password = "from R".into();
    let from_r = r.vault.update(edited, &base.revision).unwrap();
    b.vault.lock();
    sync(&mut b, &mut r).await;
    let older = b.host.state();

    let r_id = r.host.id;
    let removal =
        control::removal_request(&a.vault, &a.host.state(), r.vault.device_id().unwrap()).unwrap();
    control::submit(&a.host.node, removal).await.unwrap();
    until("B applies the removal", || {
        b.host.state().removed.contains_key(&r_id)
    })
    .await;
    // Unlocked by itself, nothing reconciled.
    b.vault.unlock(PASSWORD).unwrap();

    let dial = a.host.endpoint.connect_sync(b.host.id).await.unwrap();
    let incoming = b.host.incoming.as_mut().unwrap().recv().await.unwrap();
    let a_state = a.host.state();
    let (served, dialed) = tokio::join!(
        incoming.run(&mut b.vault, &older),
        dial.run(&mut a.vault, &a_state)
    );
    served.unwrap();
    dialed.unwrap();
    assert_eq!(b.vault.get(&base.item_id).unwrap().revision, base.revision);
    assert!(b
        .vault
        .quarantined()
        .unwrap()
        .iter()
        .any(|held| held.revision == from_r.revision));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pull_only_blob_sync_from_locked_peer_with_resume_relay_and_removal() {
    use osm_vault_core::{
        attachment::{ATTACHMENT_CHUNK_SIZE, BLOB_HEADER_LEN, MAX_ENCRYPTED_CHUNK_BYTES},
        Error as CoreError,
    };

    let dir = tempfile::tempdir().unwrap();
    let mut a = Member::found(&dir).await;
    let mut b = a.invite(&dir, "b", None).await;
    let c = a.invite_without_vote(&dir, "c").await;
    a.host.endpoint.set_blob_store(Some(a.vault.blob_store()));
    b.host.endpoint.set_blob_store(Some(b.vault.blob_store()));

    // 1. Device A attaches a 3-chunk binary file (600 KiB) and a 0-byte file.
    let item = a.vault.put(login("Passport", "secret")).unwrap();
    let big: Vec<u8> = (0..(ATTACHMENT_CHUNK_SIZE * 2 + 80_000))
        .map(|i| ((i * 29) ^ (i >> 5)) as u8)
        .collect();
    let (big_att, r1) = a
        .vault
        .attach_bytes(
            &item.item_id,
            &item.revision,
            "passport.pdf",
            Some("application/pdf"),
            &big,
        )
        .unwrap();
    let (empty_att, _) = a
        .vault
        .attach_bytes(
            &item.item_id,
            &r1.revision,
            "empty.txt",
            Some("text/plain"),
            b"",
        )
        .unwrap();

    // 2. Sync revisions from A -> B.
    sync(&mut b, &mut a).await;
    assert_eq!(b.vault.missing_attachments().unwrap().len(), 2);

    // 3. LOCK Device A (must still serve encrypted chunks read-only).
    a.vault.lock();
    assert!(!a.vault.is_unlocked());

    // 4. LOCK Device B (must REFUSE pulling blobs while locked).
    b.vault.lock();
    let locked_client = b.host.endpoint.connect_blobs(a.host.id).await.unwrap();
    assert!(matches!(
        locked_client.pull_missing(&mut b.vault).await,
        Err(Error::Vault(CoreError::Locked))
    ));
    assert!(!b.vault.blob_store().has(&big_att.id));

    // 5. Unlock Device B and pull both missing blobs from LOCKED Device A.
    b.vault.unlock(PASSWORD).unwrap();
    let client = b.host.endpoint.connect_blobs(a.host.id).await.unwrap();
    let report = client.pull_missing(&mut b.vault).await.unwrap();
    assert_eq!(report.downloaded, 2);
    assert_eq!(report.chunks_fetched, 4);
    assert_eq!(report.chunks_resumed, 0);
    assert_eq!(report.unavailable_on_peer, 0);
    assert!(b.vault.missing_attachments().unwrap().is_empty());

    let mut out_big = Vec::new();
    b.vault
        .export_attachment_to_writer(&item.item_id, &big_att.id, &mut out_big)
        .unwrap();
    assert_eq!(out_big, big);
    let mut out_empty = Vec::new();
    b.vault
        .export_attachment_to_writer(&item.item_id, &empty_att.id, &mut out_empty)
        .unwrap();
    assert!(out_empty.is_empty());

    // 6. Resumable chunk transfer: seed `.part/<id>.sync` with header + chunk 0,
    //    remove `<id>.osmblob`, and re-pull -> resumes chunk 0 and fetches chunks 1..2 only.
    let full_blob = std::fs::read(b.vault.blob_store().blob_path(&big_att.id).unwrap()).unwrap();
    let part_file = b
        .vault
        .attachments_dir()
        .join(".part")
        .join(format!("{}.sync", big_att.id));
    std::fs::write(
        &part_file,
        &full_blob[..BLOB_HEADER_LEN + MAX_ENCRYPTED_CHUNK_BYTES],
    )
    .unwrap();
    b.vault.blob_store().remove_blob(&big_att.id).unwrap();

    let resume_client = b.host.endpoint.connect_blobs(a.host.id).await.unwrap();
    let resume_report = resume_client.pull_missing(&mut b.vault).await.unwrap();
    assert_eq!(resume_report.downloaded, 1);
    assert_eq!(resume_report.chunks_resumed, 1);
    assert_eq!(resume_report.chunks_fetched, 2);
    let mut out_resumed = Vec::new();
    b.vault
        .export_attachment_to_writer(&item.item_id, &big_att.id, &mut out_resumed)
        .unwrap();
    assert_eq!(out_resumed, big);

    // 7. Relay-only blob pull while A is STILL locked and its direct listener is stopped.
    let (code, relay_task) = relay().await;
    let _ra = a.host.use_relay(&code).await;
    let _rb = b.host.use_relay(&code).await;
    if let Some(server) = a.host.server.take() {
        server.abort();
        let _ = server.await;
    }
    b.vault.blob_store().remove_blob(&big_att.id).unwrap();
    let relayed_client = b.host.endpoint.connect_blobs(a.host.id).await.unwrap();
    let relayed_report = relayed_client.pull_missing(&mut b.vault).await.unwrap();
    assert_eq!(relayed_report.downloaded, 1);
    assert_eq!(relayed_report.chunks_fetched, 3);
    let mut out_relayed = Vec::new();
    b.vault
        .export_attachment_to_writer(&item.item_id, &big_att.id, &mut out_relayed)
        .unwrap();
    assert_eq!(out_relayed, big);

    // 8. Removing a device cuts off blob access immediately.
    a.vault.unlock(PASSWORD).unwrap();
    let removal =
        control::removal_request(&a.vault, &a.host.state(), c.vault.device_id().unwrap()).unwrap();
    control::submit(&a.host.node, removal).await.unwrap();
    let c_id = c.host.id;
    until("A applies removal of C", || {
        a.host.state().removed.contains_key(&c_id)
    })
    .await;
    assert!(c.host.endpoint.connect_blobs(a.host.id).await.is_err());

    relay_task.abort();
}
