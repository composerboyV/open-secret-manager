// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Vaults coupled to a real control plane: OpenRaft nodes with SQLite
//! storage on an in-process network, pairing messages through the real
//! frame encoding, and revisions exchanged by sync sessions.

use std::{collections::BTreeMap, sync::Arc, time::Duration};

use openraft::Config;
use osm_vault_core::{Item, Vault};
use osm_vault_membership::{
    device_id_from_bytes, ControlNode, ControlRequest, ControlState, DeviceId, DeviceNode,
    MembershipChange, NodeOptions, Router, SignedRequest,
};
use osm_vault_sync::{InvitationPolicy, InvitationStore};
use tempfile::TempDir;

use crate::{
    approve_enrollment,
    control::{self, Reconciled},
    invite, review_commit,
    tests::{address, login, over_wire, sync, NOW},
    EnrollmentGrant, Error, Invitation, JoinReview, Joiner, PeerStore, Voting,
};

const PASSWORD: &str = "member password";

fn fast_config() -> Arc<Config> {
    Arc::new(
        Config {
            cluster_name: "test".into(),
            heartbeat_interval: 50,
            election_timeout_min: 300,
            election_timeout_max: 600,
            ..Config::default()
        }
        .validate()
        .unwrap(),
    )
}

struct Member {
    vault: Vault,
    peers: PeerStore,
    invitations: InvitationStore,
    node: ControlNode,
}

impl Member {
    fn id(&self) -> DeviceId {
        device_id_from_bytes(self.vault.device_id().unwrap())
    }

    fn state(&self) -> ControlState {
        self.node.state()
    }

    fn reconcile(&mut self) -> Reconciled {
        control::reconcile(&mut self.vault, &self.node.state()).unwrap()
    }

    /// Grants every enrolled voter the keys it lacks.
    async fn grant_keys(&self) {
        for request in control::grant_requests(&self.vault, &self.state()).unwrap() {
            control::submit(&self.node, request).await.unwrap();
        }
    }
}

/// Polls until `condition` holds.
pub(crate) async fn until(what: &str, mut condition: impl FnMut() -> bool) {
    for _ in 0..1200 {
        if condition() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("timed out waiting until {what}");
}

/// Devices on one in-process control-plane network.
struct Net {
    dir: TempDir,
    router: Router,
}

impl Net {
    fn new() -> Self {
        Self {
            dir: tempfile::tempdir().unwrap(),
            router: Router::default(),
        }
    }

    async fn node(&self, name: &str, device: DeviceId, vault_id: [u8; 32]) -> ControlNode {
        let node = ControlNode::start(
            self.dir.path().join(format!("{name}.raft")),
            device,
            vault_id,
            self.router.dialer(device),
            NodeOptions {
                config: fast_config(),
                write_timeout: Duration::from_secs(3),
                ..NodeOptions::default()
            },
        )
        .await
        .unwrap();
        self.router.register(&node);
        node
    }

    /// Creates a vault and founds its control plane with it as sole voter.
    async fn found(&self, name: &str) -> Member {
        let (vault, _) =
            Vault::create(self.dir.path().join(format!("{name}.db")), PASSWORD).unwrap();
        let mut peers = PeerStore::open_in_memory().unwrap();
        let device = device_id_from_bytes(vault.device_id().unwrap());
        let node = self.node(name, device, vault.vault_id()).await;
        control::found(&vault, &mut peers, &node).await.unwrap();
        Member {
            vault,
            peers,
            invitations: InvitationStore::open_in_memory(InvitationPolicy::default()).unwrap(),
            node,
        }
    }

    /// Pairs a new device with `inviter` up to the owner's confirmation:
    /// both devices show the same short code.
    fn review(&self, inviter: &mut Member, name: &str) -> (Joiner, JoinReview) {
        let invitation = invite(
            &inviter.vault,
            &mut inviter.invitations,
            &mut inviter.peers,
            address(),
            NOW,
            300,
        )
        .unwrap();
        let code = invitation.encode().unwrap();
        // A certificate identifies one device, so each joiner has its own.
        let pin = [name.as_bytes()[0]; 32];
        let (pending, commit) =
            Joiner::start(Invitation::decode(&code).unwrap(), pin, NOW + 1).unwrap();
        let (verified, challenge) = review_commit(
            &inviter.vault,
            &inviter.invitations,
            &mut inviter.peers,
            over_wire(&commit),
            Voting::Votes,
            None,
            NOW + 2,
        )
        .unwrap();
        let (joiner, reveal) = pending.accept_challenge(&over_wire(&challenge)).unwrap();
        let review = verified.complete(over_wire(&reveal)).unwrap();
        assert_eq!(review.sas(), joiner.sas());
        (joiner, review)
    }

    /// Pairs a new device with `inviter` up to the committed enrollment
    /// proposal. With `online`, the joiner's node is running, so the leader
    /// can bring it up to date.
    async fn propose(
        &self,
        inviter: &mut Member,
        name: &str,
        online: bool,
    ) -> (Joiner, EnrollmentGrant, Option<ControlNode>) {
        let (joiner, review) = self.review(inviter, name);
        let node = if online {
            Some(
                self.node(name, joiner.control_device(), joiner.vault_id())
                    .await,
            )
        } else {
            None
        };
        let state = inviter.state();
        let (proposal, grant) = approve_enrollment(
            &inviter.vault,
            &mut inviter.invitations,
            &state,
            review,
            Vec::new(),
            Voting::Votes,
            None,
            NOW + 3,
        )
        .unwrap();
        control::submit(&inviter.node, proposal).await.unwrap();
        (joiner, over_wire(&grant), node)
    }

    /// Runs a full enrollment through `inviter`: proposal, catch-up, voter,
    /// key grant, and the joiner's vault.
    async fn enroll(&self, inviter: &mut Member, name: &str) -> Member {
        let (joiner, grant, node) = self.propose(inviter, name, true).await;
        let node = node.unwrap();
        let device = joiner.control_device();
        until("the joiner is a voter", || {
            inviter.state().is_settled_member(device)
        })
        .await;
        inviter.grant_keys().await;
        until("the joiner holds every key", || {
            joiner.enrolled(&node.state())
        })
        .await;
        let vault = joiner
            .finish_enrollment(
                &grant,
                true,
                &node.state(),
                self.dir.path().join(format!("{name}.db")),
                PASSWORD,
            )
            .unwrap();
        Member {
            vault,
            peers: PeerStore::open_in_memory().unwrap(),
            invitations: InvitationStore::open_in_memory(InvitationPolicy::default()).unwrap(),
            node,
        }
    }
}

pub(crate) fn titles(vault: &Vault) -> Vec<String> {
    let mut titles: Vec<String> = vault
        .list()
        .unwrap()
        .into_iter()
        .map(|item| item.title)
        .collect();
    titles.sort();
    titles
}

fn epochs(vault: &Vault) -> Vec<u64> {
    vault
        .epoch_keys()
        .unwrap()
        .into_iter()
        .map(|(epoch, _)| epoch)
        .collect()
}

fn edited(item: &Item, password: &str) -> Item {
    let mut item = item.clone();
    item.password = password.into();
    item
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn devices_join_through_the_control_plane_beyond_two() {
    let net = Net::new();
    let mut a = net.found("a").await;
    a.vault.put(login("From A", "a-secret")).unwrap();
    let mut b = net.enroll(&mut a, "b").await;
    // B invites the third device; its proposal is forwarded to the leader.
    let mut c = net.enroll(&mut b, "c").await;
    for member in [&a, &b, &c] {
        let state = member.state();
        assert_eq!(state.voters().len(), 3);
        assert_eq!(state.missing_epochs(member.id()), Vec::<u64>::new());
    }
    // Joined devices hold the vault's epoch keys under their own roots.
    assert_eq!(epochs(&c.vault), vec![1]);
    assert_eq!(c.vault.current_epoch(), 1);

    sync(&mut a.vault, &mut b.vault);
    sync(&mut b.vault, &mut c.vault);
    assert_eq!(titles(&c.vault), vec!["From A"]);

    // C's edit reaches A before A has caught up with C's enrollment: it is
    // held, then applied as-is once A reconciles.
    c.vault.put(login("From C", "c-secret")).unwrap();
    let (report, _) = sync(&mut a.vault, &mut c.vault);
    assert_eq!(report.quarantined, 1);
    let reconciled = a.reconcile();
    assert_eq!(reconciled.authorized, 2);
    assert_eq!(reconciled.released, 1);
    assert!(a.vault.quarantined().unwrap().is_empty());
    assert_eq!(titles(&a.vault), vec!["From A", "From C"]);
    // Reconciling again changes nothing.
    assert_eq!(a.reconcile(), Reconciled::default());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn removal_rotates_the_epoch_for_the_remaining_devices_only() {
    let net = Net::new();
    let mut a = net.found("a").await;
    let item = login("Shared", "v1");
    let base = a.vault.put(item.clone()).unwrap().revision;
    let mut b = net.enroll(&mut a, "b").await;
    let mut c = net.enroll(&mut a, "c").await;
    for member in [&mut a, &mut b, &mut c] {
        member.reconcile();
    }
    sync(&mut a.vault, &mut b.vault);
    sync(&mut a.vault, &mut c.vault);
    // C's last edit before removal is accepted everywhere.
    c.vault.update(edited(&item, "from C"), &base).unwrap();
    sync(&mut c.vault, &mut a.vault);
    sync(&mut a.vault, &mut b.vault);

    // B is locked when the removal happens.
    b.vault.lock();
    let removal =
        control::removal_request(&a.vault, &a.state(), c.vault.device_id().unwrap()).unwrap();
    control::submit(&a.node, removal).await.unwrap();
    until("the removal completes", || {
        [&a, &b]
            .iter()
            .all(|member| member.state().epoch == 2 && member.state().pending.is_none())
    })
    .await;

    // A, which removed C, takes the new epoch and endorses C's last edit.
    let reconciled = a.reconcile();
    assert_eq!(reconciled.installed, vec![2]);
    assert_eq!(reconciled.activated, Some(2));
    assert_eq!(reconciled.revoked, 1);
    assert_eq!(reconciled.endorsed, 1);
    a.vault.put(login("After removal", "new secret")).unwrap();
    assert!(a
        .vault
        .encrypted_revisions()
        .unwrap()
        .iter()
        .rev()
        .take(2)
        .all(|revision| revision.key_epoch == 2));

    // Locked, B can only stop writing under the old epoch; after unlock it
    // must reconcile before it can write again.
    let reconciled = b.reconcile();
    assert!(reconciled.installed.is_empty());
    assert_eq!(b.vault.write_fence(), 2);
    b.vault.unlock(PASSWORD).unwrap();
    assert!(matches!(
        b.vault.put(login("Too early", "x")),
        Err(osm_vault_core::Error::EpochPending)
    ));
    assert_eq!(b.reconcile().activated, Some(2));
    b.vault.put(login("From B", "b-secret")).unwrap();

    // C never receives the new key: what A writes now stays unreadable to
    // it, waiting in its queue.
    assert_eq!(epochs(&c.vault), vec![1]);
    let (_, report) = sync(&mut a.vault, &mut c.vault);
    assert!(report.pending >= 2);
    assert!(!titles(&c.vault).contains(&"After removal".to_owned()));
    assert_eq!(c.vault.get(&item.id).unwrap().item.password, "from C");

    // What C writes after removal is held for review by the others.
    let head = c.vault.get(&item.id).unwrap().revision;
    c.vault
        .update(edited(&item, "after removal"), &head)
        .unwrap();
    let (report, _) = sync(&mut a.vault, &mut c.vault);
    assert_eq!(report.quarantined, 1);
    assert_eq!(a.vault.get(&item.id).unwrap().item.password, "from C");

    // B accepted C's edits before removal; A's endorsement only adds a
    // child, so nothing is held there.
    sync(&mut a.vault, &mut b.vault);
    assert!(b.vault.quarantined().unwrap().is_empty());
    assert_eq!(b.vault.get(&item.id).unwrap().item.password, "from C");

    // A device joining now receives both epochs, treats C as removed, and
    // still ends up with A's view of C's history.
    let mut d = net.enroll(&mut a, "d").await;
    assert_eq!(epochs(&d.vault), vec![1, 2]);
    assert_eq!(d.vault.current_epoch(), 2);
    assert_eq!(
        d.vault.revoked_devices().unwrap(),
        vec![c.vault.device_id().unwrap()]
    );
    sync(&mut a.vault, &mut d.vault);
    assert!(d.vault.quarantined().unwrap().is_empty());
    assert_eq!(d.vault.get(&item.id).unwrap().item.password, "from C");
    assert_eq!(titles(&d.vault), titles(&a.vault));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removal_takes_effect_only_once_a_quorum_completes_it() {
    let net = Net::new();
    let mut a = net.found("a").await;
    let mut b = net.enroll(&mut a, "b").await;
    let mut c = net.enroll(&mut a, "c").await;
    for member in [&mut a, &mut b, &mut c] {
        member.reconcile();
    }
    let c_device = c.vault.device_id().unwrap();

    // Without B and C nothing commits, and nothing changes on A.
    net.router.isolate(b.id());
    net.router.isolate(c.id());
    let removal = control::removal_request(&a.vault, &a.state(), c_device).unwrap();
    match control::submit(&a.node, removal.clone()).await {
        Err(Error::Membership(error)) => assert!(matches!(
            *error,
            osm_vault_membership::Error::QuorumUnavailable
        )),
        other => panic!("{other:?}"),
    }
    assert_eq!(a.state().epoch, 1);
    assert_eq!(a.reconcile(), Reconciled::default());
    a.vault.put(login("Still epoch 1", "x")).unwrap();

    // With C back but B still away, the proposal commits, but the change
    // needs B in the new configuration: it stays pending, and the new
    // epoch is not active anywhere.
    net.router.heal(c.id());
    // The leader reaches C again within a few heartbeats, which on a busy
    // machine once took longer than one write may wait. Submitting again is
    // safe: the request's ID makes it the same request.
    let mut submitted = control::submit(&a.node, removal.clone()).await;
    for _ in 0..10 {
        if !matches!(&submitted, Err(Error::Membership(error))
            if matches!(**error, osm_vault_membership::Error::QuorumUnavailable))
        {
            break;
        }
        submitted = control::submit(&a.node, removal.clone()).await;
    }
    submitted.unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    for member in [&a, &c] {
        let state = member.state();
        assert!(state.pending.is_some());
        assert_eq!(state.epoch, 1);
    }
    assert_eq!(a.reconcile(), Reconciled::default());
    assert_eq!(a.vault.write_fence(), 1);

    // Once B returns, the leader completes it; resubmitting the request
    // whose outcome was unknown is recognized, not a second rotation.
    net.router.heal(b.id());
    until("the removal completes", || {
        a.state().pending.is_none() && b.state().pending.is_none()
    })
    .await;
    assert!(a.node.submit(removal).await.unwrap().is_accepted());
    for member in [&a, &b] {
        assert_eq!(member.state().epoch, 2);
    }
    assert_eq!(a.reconcile().activated, Some(2));
    assert_eq!(b.reconcile().activated, Some(2));
    assert_eq!(epochs(&c.vault), vec![1]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cancelled_enrollment_never_receives_keys() {
    let net = Net::new();
    let mut a = net.found("a").await;
    let mut b = net.enroll(&mut a, "b").await;
    b.reconcile();
    // The joiner never comes online to catch up.
    let (joiner, grant, _) = net.propose(&mut a, "j", false).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(a.state().pending.is_some());
    assert!(!joiner.enrolled(&a.state()));

    let cancel = control::cancel_request(&b.vault, grant.request_id()).unwrap();
    control::submit(&b.node, cancel).await.unwrap();
    until("the cancellation completes", || {
        a.state().pending.is_none() && a.state().voters().len() == 2
    })
    .await;
    let state = a.state();
    assert!(control::grant_requests(&a.vault, &state)
        .unwrap()
        .is_empty());
    assert!(!state.authors.contains_key(&joiner.control_device()));
    assert!(matches!(
        joiner.finish_enrollment(&grant, true, &state, net.dir.path().join("j.db"), PASSWORD),
        Err(Error::EnrollmentPending)
    ));

    // The control plane can change again.
    let removal =
        control::removal_request(&a.vault, &a.state(), b.vault.device_id().unwrap()).unwrap();
    control::submit(&a.node, removal).await.unwrap();
    until("the removal completes", || a.state().epoch == 2).await;
    assert_eq!(a.reconcile().activated, Some(2));
}

/// An HPKE public key and an Ed25519 key that no device of the vault has.
fn strangers_keys() -> ([u8; 32], [u8; 32]) {
    let recipient = osm_vault_sync::HpkeKeyPair::generate().unwrap();
    let signing = ed25519_dalek::SigningKey::from_bytes(&[0x66; 32]);
    (
        recipient.public().as_bytes(),
        signing.verifying_key().to_bytes(),
    )
}

/// The control-plane database is not under the vault's password, so a
/// device does not take what it holds on its word. Whoever changed that
/// file while the app was off, and can read it later, gets no epoch key
/// sealed to a key of their choosing, and no device of theirs taken in as
/// an author: keys go only to the recipient keys that a member's signed
/// enrollment names, an author is taken in only on a signature this vault
/// can trace to a device it already knows, and the device is told. Here
/// the founding device is handed a changed state; the tests after it
/// change the file itself, on other devices too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_changed_control_database_gets_no_key_sealed_and_no_author_taken_in() {
    let net = Net::new();
    let mut a = net.found("a").await;
    let mut b = net.enroll(&mut a, "b").await;
    let c = net.enroll(&mut a, "c").await;
    for member in [&mut a, &mut b] {
        member.reconcile();
    }
    let (a_id, b_id) = (a.id(), b.id());
    let c_device = c.vault.device_id().unwrap();
    let honest = a.state();
    assert!(control::grant_requests(&a.vault, &honest)
        .unwrap()
        .is_empty());
    control::removal_request(&a.vault, &honest, c_device).unwrap();
    let (strangers_recipient, strangers_signing) = strangers_keys();

    // B's recipient key replaced, and B said to hold no key yet.
    let mut changed = honest.clone();
    changed.enrolled_nodes.get_mut(&b_id).unwrap().recipient_key = strangers_recipient;
    changed.keys_held.remove(&b_id);
    assert!(matches!(
        control::grant_requests(&a.vault, &changed),
        Err(Error::UntracedMembership)
    ));
    assert!(matches!(
        control::removal_request(&a.vault, &changed, c_device),
        Err(Error::UntracedMembership)
    ));
    assert!(matches!(
        control::reconcile(&mut a.vault, &changed),
        Err(Error::UntracedMembership)
    ));

    // This device's own recipient key replaced: a removal seals the next
    // key to every remaining member, this one included.
    let mut changed = honest.clone();
    changed.enrolled_nodes.get_mut(&a_id).unwrap().recipient_key = strangers_recipient;
    assert!(matches!(
        control::removal_request(&a.vault, &changed, c_device),
        Err(Error::UntracedMembership)
    ));

    // A device nobody enrolled, as an author.
    let mut changed = honest.clone();
    changed.authors.insert(0x77, strangers_signing);
    assert!(matches!(
        control::reconcile(&mut a.vault, &changed),
        Err(Error::UntracedMembership)
    ));
    assert!(!a
        .vault
        .authorized_devices()
        .unwrap()
        .iter()
        .any(|(_, key)| *key == strangers_signing));

    // A member said to be removed, with no removal anyone signed: a
    // revocation is for good, so it is not made on the file's word.
    let mut changed = honest.clone();
    changed.removed.insert(b_id, a_id);
    assert!(matches!(
        control::reconcile(&mut a.vault, &changed),
        Err(Error::UntracedMembership)
    ));
    assert!(a.vault.revoked_devices().unwrap().is_empty());

    // What the vault's devices committed is still taken as it was.
    assert_eq!(a.reconcile(), Reconciled::default());
    assert_eq!(b.reconcile(), Reconciled::default());
}

/// A joining device has no vault yet to check the log it is given against:
/// what it trusts is its inviter, whose key the invitation carried and the
/// owner confirmed with the short code. The inviter's grant names the vault
/// as the inviter's committed state held it when it approved, and the
/// joiner builds its vault only from a log in which its enrollment was
/// proposed under the same. Here another cluster, under the inviter's
/// device ID and with its keys (more than whoever holds a member's TLS key
/// has), feeds the joiner a log that founds the vault with one more author;
/// everything in it verifies, and the joiner still refuses it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_joiner_builds_its_vault_only_from_the_log_its_inviter_vouched_for() {
    let net = Net::new();
    let mut a = net.found("a").await;
    let vault_id = a.vault.vault_id();
    let (joiner, grant, _) = net.propose(&mut a, "j", false).await;
    let device = joiner.control_device();
    // The proposal as the inviter signed it.
    let pending = a.state().pending.unwrap();
    let proposal = SignedRequest {
        request_id: pending.request_id,
        requester: pending.requester,
        request: ControlRequest::ProposeChange(pending.change),
        signature: pending.signature,
    };

    let other = Net::new();
    let (a_id, a_node) = control::local_node(&a.vault, &mut a.peers).unwrap();
    let forger = other.node("f", a_id, vault_id).await;
    forger
        .initialize(BTreeMap::from([(a_id, a_node)]))
        .await
        .unwrap();
    let mut genesis = control::genesis_request(&a.vault).unwrap();
    let (_, strangers_signing) = strangers_keys();
    let ControlRequest::Genesis { authors, .. } = &mut genesis.request else {
        unreachable!("a genesis request")
    };
    authors.push((0x77, strangers_signing));
    let genesis = SignedRequest::sign_with(
        &vault_id,
        genesis.request_id,
        genesis.requester,
        genesis.request,
        |message| a.vault.sign_control(message),
    )
    .unwrap();
    control::submit(&forger, genesis).await.unwrap();
    control::submit(&forger, proposal).await.unwrap();
    let node = other.node("j", device, joiner.vault_id()).await;
    until("the joiner is a voter there", || {
        forger.state().is_settled_member(device)
    })
    .await;
    for request in control::grant_requests(&a.vault, &forger.state()).unwrap() {
        control::submit(&forger, request).await.unwrap();
    }
    until("the joiner holds every key there", || {
        joiner.enrolled(&node.state())
    })
    .await;
    assert!(matches!(
        joiner.finish_enrollment(
            &grant,
            true,
            &node.state(),
            other.dir.path().join("j.db"),
            PASSWORD,
        ),
        Err(Error::UnvouchedMembership)
    ));
}

/// The grant names the vault as it was when the joiner's enrollment was
/// proposed, so what changes after that, as another device pairing before
/// the joiner finishes, does not count against it: a joiner whose
/// enrollment completed is not left a voter without a vault.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_joiner_finishes_after_another_device_joined_in_between() {
    let net = Net::new();
    let mut a = net.found("a").await;
    let (joiner, grant, node) = net.propose(&mut a, "j", true).await;
    let node = node.unwrap();
    let device = joiner.control_device();
    until("the joiner is a voter", || {
        a.state().is_settled_member(device)
    })
    .await;
    a.grant_keys().await;
    until("the joiner holds every key", || {
        joiner.enrolled(&node.state())
    })
    .await;
    let _k = net.enroll(&mut a, "k").await;
    until("the joiner sees the other device", || {
        node.state().authors.len() == a.state().authors.len()
    })
    .await;
    joiner
        .finish_enrollment(
            &grant,
            true,
            &node.state(),
            net.dir.path().join("j.db"),
            PASSWORD,
        )
        .unwrap();
}

/// An inviter vouches, in its grant, only for a state its vault can trace.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_inviter_vouches_only_for_a_state_it_can_trace() {
    let net = Net::new();
    let mut a = net.found("a").await;
    let (_, review) = net.review(&mut a, "j");
    let mut state = a.state();
    state.authors.insert(0x77, strangers_keys().1);
    assert!(matches!(
        approve_enrollment(
            &a.vault,
            &mut a.invitations,
            &state,
            review,
            Vec::new(),
            Voting::Votes,
            None,
            NOW + 3,
        ),
        Err(Error::UntracedMembership)
    ));
}

/// Rewrites the saved control state in a stopped node's database, as
/// whoever can write that file while the app is off can, and starts the
/// node again, so that the change goes through the store's opening.
async fn restart_with(
    net: &Net,
    member: &mut Member,
    name: &str,
    change: impl FnOnce(&mut ControlState),
) {
    member.node.shutdown().await;
    let connection =
        rusqlite::Connection::open(net.dir.path().join(format!("{name}.raft"))).unwrap();
    let text: String = connection
        .query_row(
            "SELECT state FROM control_state WHERE singleton = 1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let mut state: ControlState = serde_json::from_str(&text).unwrap();
    change(&mut state);
    connection
        .execute(
            "UPDATE control_state SET state = ?1 WHERE singleton = 1",
            [serde_json::to_string(&state).unwrap()],
        )
        .unwrap();
    drop(connection);
    let (id, vault_id) = (member.id(), member.vault.vault_id());
    member.node = net.node(name, id, vault_id).await;
}

/// A removed device written back into the file as a member is given
/// nothing: its vault revoked it, and that stands.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removed_device_written_back_into_the_file_gets_no_key() {
    let net = Net::new();
    let mut a = net.found("a").await;
    let mut b = net.enroll(&mut a, "b").await;
    let c = net.enroll(&mut a, "c").await;
    for member in [&mut a, &mut b] {
        member.reconcile();
    }
    let c_id = c.id();
    let before = a.state();
    let removal =
        control::removal_request(&a.vault, &before, c.vault.device_id().unwrap()).unwrap();
    control::submit(&a.node, removal).await.unwrap();
    until("the removal completes", || {
        let state = a.state();
        state.epoch == 2 && state.pending.is_none() && state.removed.contains_key(&c_id)
    })
    .await;
    a.reconcile();
    // A state that only forgets the removal is refused as well.
    let mut forgotten = a.state();
    forgotten.removed.remove(&c_id);
    assert!(matches!(
        control::reconcile(&mut a.vault, &forgotten),
        Err(Error::UntracedMembership)
    ));
    let c_node = before.enrolled_node(c_id).unwrap().clone();
    let membership = before.membership.clone();
    restart_with(&net, &mut a, "a", move |state| {
        state.membership = membership;
        state.removed.remove(&c_id);
        state.enrolled_nodes.insert(c_id, c_node);
        state.keys_held.remove(&c_id);
    })
    .await;
    let state = a.state();
    assert!(state.is_enrolled(c_id), "the file says C is a member again");
    assert!(matches!(
        control::reconcile(&mut a.vault, &state),
        Err(Error::UntracedMembership)
    ));
    assert!(matches!(
        control::grant_requests(&a.vault, &state),
        Err(Error::UntracedMembership)
    ));
}

/// On a device that is not the founder, the founder's recipient key is the
/// one record nothing signed; the founder is never granted keys, since it
/// was given every epoch, so a file that says it lacks them is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_founders_recipient_key_changed_in_the_file_gets_no_grant() {
    let net = Net::new();
    let mut a = net.found("a").await;
    let mut b = net.enroll(&mut a, "b").await;
    a.reconcile();
    b.reconcile();
    let a_id = a.id();
    let (strangers_recipient, _) = strangers_keys();
    restart_with(&net, &mut b, "b", move |state| {
        state.enrolled_nodes.get_mut(&a_id).unwrap().recipient_key = strangers_recipient;
        state.keys_held.remove(&a_id);
    })
    .await;
    let state = b.state();
    assert!(matches!(
        control::reconcile(&mut b.vault, &state),
        Err(Error::UntracedMembership)
    ));
    assert!(matches!(
        control::grant_requests(&b.vault, &state),
        Err(Error::UntracedMembership)
    ));
}

/// After a real removal, while a device is locked, its epoch check and
/// envelope for the new epoch are replaced in the file by ones for a key
/// the writer chose. The check is not the one the removal signed, so the
/// key is not installed, and the device writes nothing under it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_epoch_key_written_into_the_file_is_not_installed() {
    let net = Net::new();
    let mut a = net.found("a").await;
    let mut b = net.enroll(&mut a, "b").await;
    let c = net.enroll(&mut a, "c").await;
    for member in [&mut a, &mut b] {
        member.reconcile();
    }
    let (b_id, c_id) = (b.id(), c.id());
    let vault_id = b.vault.vault_id();
    b.vault.lock();
    let removal =
        control::removal_request(&a.vault, &a.state(), c.vault.device_id().unwrap()).unwrap();
    control::submit(&a.node, removal).await.unwrap();
    until("B applied the removal", || {
        let state = b.state();
        state.epoch == 2 && state.pending.is_none() && state.removed.contains_key(&c_id)
    })
    .await;
    let chosen = [0x42u8; 32];
    let node = b.state().enrolled_node(b_id).unwrap().clone();
    let envelope = osm_vault_sync::seal_epoch_key(
        osm_vault_sync::VaultId(vault_id),
        2,
        osm_vault_sync::DeviceId(node.public_key),
        osm_vault_sync::HpkePublicKey::from_bytes(node.recipient_key).unwrap(),
        &chosen,
    )
    .unwrap()
    .to_bytes()
    .to_vec();
    restart_with(&net, &mut b, "b", move |state| {
        state
            .epoch_checks
            .insert(2, osm_vault_core::epoch_key_check(&vault_id, 2, &chosen));
        state.envelopes.entry(b_id).or_default().insert(2, envelope);
    })
    .await;
    b.vault.unlock(PASSWORD).unwrap();
    let state = b.state();
    assert!(matches!(
        control::reconcile(&mut b.vault, &state),
        Err(Error::UntracedMembership)
    ));
    assert!(!b
        .vault
        .epoch_keys()
        .unwrap()
        .iter()
        .any(|(epoch, key)| *epoch == 2 && **key == chosen));
    assert!(b.vault.put(login("Written after", "new secret")).is_err());
}

/// A member that has not taken a removal in yet, because it was locked when
/// the removal committed, is not made to give the removed device the new
/// key by a file that undoes the removal: the log still shows the removal,
/// signed, and the epoch it introduced has no other signed check.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removal_undone_in_the_file_of_a_member_that_lagged_gets_the_removed_device_nothing() {
    let net = Net::new();
    let mut a = net.found("a").await;
    let mut b = net.enroll(&mut a, "b").await;
    let c = net.enroll(&mut a, "c").await;
    for member in [&mut a, &mut b] {
        member.reconcile();
    }
    let c_id = c.id();
    b.vault.lock();
    let before = b.state();
    let removal =
        control::removal_request(&a.vault, &a.state(), c.vault.device_id().unwrap()).unwrap();
    control::submit(&a.node, removal).await.unwrap();
    until("B applied the removal", || {
        let state = b.state();
        state.epoch == 2 && state.pending.is_none() && state.removed.contains_key(&c_id)
    })
    .await;
    let applied = b.state();
    let c_node = before.enrolled_node(c_id).unwrap().clone();
    let membership = before.membership.clone();
    restart_with(&net, &mut b, "b", move |state| {
        state.membership = membership;
        state.removed.remove(&c_id);
        state.enrolled_nodes.insert(c_id, c_node);
        state.keys_held.remove(&c_id);
    })
    .await;
    b.vault.unlock(PASSWORD).unwrap();
    let state = b.state();
    assert!(state.is_enrolled(c_id), "the file says C is a member again");
    assert!(!b
        .vault
        .revoked_devices()
        .unwrap()
        .contains(&c.vault.device_id().unwrap()));
    assert!(matches!(
        control::reconcile(&mut b.vault, &state),
        Err(Error::UntracedMembership)
    ));
    assert!(matches!(
        control::grant_requests(&b.vault, &state),
        Err(Error::UntracedMembership)
    ));
    // A state that only forgets the removal is refused as well.
    let mut forgotten = applied;
    forgotten.removed.remove(&c_id);
    assert!(matches!(
        control::reconcile(&mut b.vault, &forgotten),
        Err(Error::UntracedMembership)
    ));
}

/// A key check written into the file for an epoch that has not begun is
/// refused, so no key is installed ahead of the removal that would begin
/// that epoch, under which it would then fail to match.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_for_an_epoch_not_begun_written_into_the_file_is_not_installed() {
    let net = Net::new();
    let mut a = net.found("a").await;
    let mut b = net.enroll(&mut a, "b").await;
    a.reconcile();
    b.reconcile();
    let b_id = b.id();
    let vault_id = b.vault.vault_id();
    let chosen = [0x42u8; 32];
    let node = b.state().enrolled_node(b_id).unwrap().clone();
    let envelope = osm_vault_sync::seal_epoch_key(
        osm_vault_sync::VaultId(vault_id),
        2,
        osm_vault_sync::DeviceId(node.public_key),
        osm_vault_sync::HpkePublicKey::from_bytes(node.recipient_key).unwrap(),
        &chosen,
    )
    .unwrap()
    .to_bytes()
    .to_vec();
    restart_with(&net, &mut b, "b", move |state| {
        state
            .epoch_checks
            .insert(2, osm_vault_core::epoch_key_check(&vault_id, 2, &chosen));
        state.envelopes.entry(b_id).or_default().insert(2, envelope);
    })
    .await;
    let state = b.state();
    assert_eq!(state.epoch, 1);
    assert!(matches!(
        control::reconcile(&mut b.vault, &state),
        Err(Error::UntracedMembership)
    ));
    assert_eq!(epochs(&b.vault), vec![1]);
}

/// The grant names the vault as the inviter's state held it at approval.
/// If that state was behind, the proposal is made under a different one,
/// and the joiner would refuse it once enrolled; the inviter sees that
/// before it sends the grant (`ApprovedEnrollment::send`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_inviter_sees_a_grant_named_for_a_state_that_was_behind() {
    let net = Net::new();
    let mut a = net.found("a").await;
    let behind = a.state();
    let _k = net.enroll(&mut a, "k").await;
    for (state, vouched) in [(behind, false), (a.state(), true)] {
        let (joiner, review) = net.review(&mut a, if vouched { "m" } else { "j" });
        let device = joiner.control_device();
        let (proposal, grant) = approve_enrollment(
            &a.vault,
            &mut a.invitations,
            &state,
            review,
            Vec::new(),
            Voting::Votes,
            None,
            NOW + 3,
        )
        .unwrap();
        assert_eq!(grant.vouches_for(&a.state(), device), None);
        control::submit(&a.node, proposal).await.unwrap();
        until("the proposal is applied", || {
            grant.vouches_for(&a.state(), device).is_some()
        })
        .await;
        assert_eq!(grant.vouches_for(&a.state(), device), Some(vouched));
        let cancel = control::cancel_request(&a.vault, grant.request_id()).unwrap();
        control::submit(&a.node, cancel).await.unwrap();
        until("the cancellation completes", || a.state().pending.is_none()).await;
    }
}

/// A log that names a device this vault knows, under a key that is not
/// that device's, gives it nothing: its signatures are checked against the
/// key the vault holds. Here a cluster founded under A's device ID with a
/// stranger's key enrolls a device of the stranger's, and B, given that
/// state, does not seal it a key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_log_naming_a_known_device_under_another_key_gets_no_key_sealed() {
    let net = Net::new();
    let mut a = net.found("a").await;
    let mut b = net.enroll(&mut a, "b").await;
    a.reconcile();
    b.reconcile();
    let (a_id, vault_id) = (a.id(), a.vault.vault_id());
    let stranger = ed25519_dalek::SigningKey::from_bytes(&[0x66; 32]);
    let signer = osm_vault_membership::KeySigner {
        device: a_id,
        key: stranger.clone(),
    };
    let node_of = |key: &ed25519_dalek::SigningKey, pin: u8| DeviceNode {
        public_key: key.verifying_key().to_bytes(),
        transport_pin: [pin; 32],
        recipient_key: osm_vault_sync::HpkeKeyPair::generate()
            .unwrap()
            .public()
            .as_bytes(),
        pq_recipient_key: None,
    };
    let other = Net::new();
    let forger = other.node("f", a_id, vault_id).await;
    forger
        .initialize(BTreeMap::from([(a_id, node_of(&stranger, 0xf0))]))
        .await
        .unwrap();
    let check = a.state().epoch_checks[&1];
    let sign = |id: u8, request| SignedRequest::sign(&vault_id, [id; 16], a_id, request, &signer);
    control::submit(
        &forger,
        sign(
            1,
            ControlRequest::Genesis {
                epoch: 1,
                checks: vec![check],
                authors: Vec::new(),
            },
        ),
    )
    .await
    .unwrap();
    let x: DeviceId = 0x5555;
    let x_key = ed25519_dalek::SigningKey::from_bytes(&[0x55; 32]);
    let _x_node = other.node("x", x, vault_id).await;
    control::submit(
        &forger,
        sign(
            2,
            ControlRequest::ProposeChange(MembershipChange::Enroll {
                device: x,
                node: node_of(&x_key, 0xf1),
                votes: true,
            }),
        ),
    )
    .await
    .unwrap();
    until("the stranger's device is a member there", || {
        forger.state().is_settled_member(x)
    })
    .await;
    let forged = forger.state();
    assert_eq!(forged.missing_epochs(x), vec![1]);
    assert!(matches!(
        control::grant_requests(&b.vault, &forged),
        Err(Error::UntracedMembership)
    ));
}

/// What a pending change carries into the state when it completes is not
/// taken on the file's word either: a removal written in as pending, with a
/// key of the writer's choosing and a signature nobody made, takes effect
/// in that device's state and is refused there. The device it names was
/// removed and revoked already, so only the removal's own signature stands
/// between the key and this device.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removal_written_into_the_file_as_pending_is_refused_once_it_takes_effect() {
    let net = Net::new();
    let mut a = net.found("a").await;
    let mut b = net.enroll(&mut a, "b").await;
    let c = net.enroll(&mut a, "c").await;
    for member in [&mut a, &mut b] {
        member.reconcile();
    }
    let (a_id, b_id, c_id) = (a.id(), b.id(), c.id());
    let vault_id = a.vault.vault_id();
    let removal =
        control::removal_request(&a.vault, &a.state(), c.vault.device_id().unwrap()).unwrap();
    control::submit(&a.node, removal).await.unwrap();
    until("the removal completes", || {
        let state = a.state();
        state.epoch == 2 && state.pending.is_none() && state.removed.contains_key(&c_id)
    })
    .await;
    a.reconcile();
    let chosen = [0x42u8; 32];
    let seal_to = |device: DeviceId| {
        let node = a.state().enrolled_node(device).unwrap().clone();
        osm_vault_sync::seal_epoch_key(
            osm_vault_sync::VaultId(vault_id),
            3,
            osm_vault_sync::DeviceId(node.public_key),
            osm_vault_sync::HpkePublicKey::from_bytes(node.recipient_key).unwrap(),
            &chosen,
        )
        .unwrap()
        .to_bytes()
        .to_vec()
    };
    let rotation = osm_vault_membership::Rotation {
        epoch: 3,
        check: osm_vault_core::epoch_key_check(&vault_id, 3, &chosen),
        envelopes: vec![(a_id, seal_to(a_id)), (b_id, seal_to(b_id))],
    };
    let voters = a.state().voters();
    restart_with(&net, &mut a, "a", move |state| {
        state.pending = Some(osm_vault_membership::PendingChange {
            request_id: [0x99; 16],
            requester: a_id,
            change: MembershipChange::Remove {
                device: c_id,
                rotation,
            },
            target_voters: voters,
            cancelled: false,
            removed_pin: None,
            signature: vec![0; 64],
        });
    })
    .await;
    until("the planted removal takes effect", || {
        let state = a.state();
        state.epoch == 3 && state.pending.is_none()
    })
    .await;
    let state = a.state();
    assert!(matches!(
        control::reconcile(&mut a.vault, &state),
        Err(Error::UntracedMembership)
    ));
    assert_eq!(epochs(&a.vault), vec![1, 2]);
}

/// A request is said to have taken effect only if what was accepted under
/// its ID is the change it asks for. Here the device about to be removed
/// takes the ID its removal will have for a change of its own first, an
/// enrollment it then cancels: the removal is refused, and not reported
/// as done, whether the leader says so or, as a leader of a build from
/// before 2026-11-27 would, answers that it was already accepted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removal_whose_id_was_taken_first_is_not_reported_as_done() {
    let net = Net::new();
    let mut a = net.found("a").await;
    let mut b = net.enroll(&mut a, "b").await;
    let mut c = net.enroll(&mut a, "c").await;
    for member in [&mut a, &mut b, &mut c] {
        member.reconcile();
    }
    let removal =
        control::removal_request(&a.vault, &a.state(), c.vault.device_id().unwrap()).unwrap();

    let (recipient_key, public_key) = strangers_keys();
    let taken = SignedRequest::sign_with(
        &c.vault.vault_id(),
        removal.request_id,
        c.id(),
        ControlRequest::ProposeChange(MembershipChange::Enroll {
            device: 0x0D,
            node: DeviceNode {
                public_key,
                transport_pin: [0x0D; 32],
                recipient_key,
                pq_recipient_key: None,
            },
            votes: false,
        }),
        |message| c.vault.sign_control(message),
    )
    .unwrap();
    control::submit(&c.node, taken).await.unwrap();
    until("the enrollment is pending", || a.state().pending.is_some()).await;
    let cancel = control::cancel_request(&c.vault, removal.request_id).unwrap();
    control::submit(&c.node, cancel).await.unwrap();
    until("the cancellation completes", || a.state().pending.is_none()).await;

    assert!(matches!(
        control::submit(&a.node, removal.clone()).await,
        Err(Error::Rejected(
            osm_vault_membership::Rejection::InvalidChange(_)
        ))
    ));
    assert!(matches!(
        control::accepted(
            &osm_vault_membership::Outcome::AlreadyApplied(Box::new(
                osm_vault_membership::Outcome::Accepted
            )),
            &a.state(),
            &removal,
        ),
        Err(Error::Rejected(_))
    ));
    assert_eq!(a.state().epoch, 1);
    assert!(a.state().is_enrolled(c.id()));
}

/// A newly founded vault and every device paired under wire v3 register
/// signed ML-KEM-768 recipient keys, seal every granted and rotated epoch
/// key as hybrid `OSK2` (never `OSK1`), and support membership-preserving
/// PQ key rotation via `control::rotation_request`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn new_vault_and_pairing_seal_every_epoch_key_as_hybrid_osk2_and_rotate_cleanly() {
    let net = Net::new();
    let mut a = net.found("a").await;
    assert!(a
        .state()
        .enrolled_node(a.id())
        .and_then(|node| node.pq_recipient_key.as_ref())
        .is_some());
    assert!(control::pq_key_registration_request(&a.vault, &a.state())
        .unwrap()
        .is_none());

    let mut b = net.enroll(&mut a, "b").await;
    a.reconcile();
    b.reconcile();

    // B's epoch 1 grant envelope on disk must be hybrid OSK2.
    let env1 =
        osm_vault_sync::EpochKeyEnvelope::from_bytes(&a.state().envelopes[&b.id()][&1]).unwrap();
    assert!(env1.is_hybrid_pq());

    // Membership-preserving rotation to epoch 2 seals OSK2 envelopes for both A and B.
    let rotate = control::rotation_request(&a.vault, &a.state()).unwrap();
    control::submit(&a.node, rotate).await.unwrap();
    until("both devices see epoch 2", || {
        a.state().epoch == 2 && b.state().epoch == 2
    })
    .await;
    for device in [a.id(), b.id()] {
        let env2 = osm_vault_sync::EpochKeyEnvelope::from_bytes(&a.state().envelopes[&device][&2])
            .unwrap();
        assert!(env2.is_hybrid_pq());
    }
    assert_eq!(a.reconcile().activated, Some(2));
    assert_eq!(b.reconcile().activated, Some(2));
    assert_eq!(a.vault.current_epoch(), 2);
    assert_eq!(b.vault.current_epoch(), 2);
}

/// Replacing or stripping any enrolled member's (including the founder's)
/// signed ML-KEM-768 `pq_recipient_key` in the untrusted `control.sqlite3`
/// file is rejected as `UntracedMembership` before any key is sealed or
/// installed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tampering_or_stripping_pq_recipient_key_in_control_db_is_refused() {
    let net = Net::new();
    let mut a = net.found("a").await;
    let mut b = net.enroll(&mut a, "b").await;
    let c = net.enroll(&mut a, "c").await;
    a.reconcile();
    b.reconcile();

    let (a_id, b_id) = (a.id(), b.id());
    let c_device = c.vault.device_id().unwrap();
    let stranger_pq = osm_vault_sync::RecipientKeyPair::from_secret(&[0xEE; 32])
        .pq_public()
        .as_bytes()
        .to_vec();

    // 1. Substituting B's pq_recipient_key in state is refused everywhere.
    let mut swapped_b = a.state();
    swapped_b
        .enrolled_nodes
        .get_mut(&b_id)
        .unwrap()
        .pq_recipient_key = Some(stranger_pq.clone());
    assert!(matches!(
        control::reconcile(&mut a.vault, &swapped_b),
        Err(Error::UntracedMembership)
    ));
    assert!(matches!(
        control::removal_request(&a.vault, &swapped_b, c_device),
        Err(Error::UntracedMembership)
    ));
    assert!(matches!(
        control::rotation_request(&a.vault, &swapped_b),
        Err(Error::UntracedMembership)
    ));

    // 2. Stripping B's pq_recipient_key (downgrade to OSK1) is refused.
    let mut stripped_b = a.state();
    stripped_b
        .enrolled_nodes
        .get_mut(&b_id)
        .unwrap()
        .pq_recipient_key = None;
    assert!(matches!(
        control::reconcile(&mut a.vault, &stripped_b),
        Err(Error::UntracedMembership)
    ));
    assert!(matches!(
        control::rotation_request(&a.vault, &stripped_b),
        Err(Error::UntracedMembership)
    ));

    // 3. Even on another device (B), substituting or stripping the founder's
    // signed pq_recipient_key in control.sqlite3 is refused.
    let stranger_pq_for_restart = stranger_pq.clone();
    restart_with(&net, &mut b, "b", move |state| {
        state
            .enrolled_nodes
            .get_mut(&a_id)
            .unwrap()
            .pq_recipient_key = Some(stranger_pq_for_restart);
    })
    .await;
    let tampered_founder = b.state();
    assert!(matches!(
        control::reconcile(&mut b.vault, &tampered_founder),
        Err(Error::UntracedMembership)
    ));
    assert!(matches!(
        control::rotation_request(&b.vault, &tampered_founder),
        Err(Error::UntracedMembership)
    ));
}
