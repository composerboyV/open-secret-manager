// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::Write as _;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ed25519_dalek::SigningKey;
use openraft::{
    error::{Fatal, InstallSnapshotError, RPCError, RaftError},
    network::RPCOption,
    raft::{
        AppendEntriesRequest, AppendEntriesResponse, InstallSnapshotRequest,
        InstallSnapshotResponse, VoteRequest, VoteResponse,
    },
    CommittedLeaderId, Entry, EntryPayload, LogId, Membership, RaftMetrics, RaftNetwork,
    RaftNetworkFactory, SnapshotMeta, StoredMembership, Vote,
};
use osm_vault_sync::{seal_epoch_key, HpkeKeyPair, VaultId};
use tokio::sync::watch;

use super::*;
use crate::{
    ControlNode, ControlRequest, CrashPlan, KeySigner, MembershipChange, NodeOptions, Rotation,
};

const NET_VAULT: [u8; 32] = [0x44; 32];

fn dev_key(id: DeviceId) -> SigningKey {
    SigningKey::from_bytes(&[id as u8; 32])
}

fn dev_hpke(id: DeviceId) -> HpkeKeyPair {
    HpkeKeyPair::from_secret(&[id as u8 + 60; 32])
}

fn dev_node(id: DeviceId) -> DeviceNode {
    DeviceNode {
        public_key: dev_key(id).verifying_key().to_bytes(),
        transport_pin: [id as u8; 32],
        recipient_key: dev_hpke(id).public().as_bytes(),
        pq_recipient_key: None,
    }
}

fn sign_req(requester: DeviceId, req_id: u8, request: ControlRequest) -> SignedRequest {
    SignedRequest::sign(
        &NET_VAULT,
        [req_id; 16],
        requester,
        request,
        &KeySigner {
            device: requester,
            key: dev_key(requester),
        },
    )
}

fn sealed_env(device: DeviceId, epoch: u64) -> Vec<u8> {
    let node = dev_node(device);
    seal_epoch_key(
        VaultId(NET_VAULT),
        epoch,
        osm_vault_sync::DeviceId(node.public_key),
        dev_hpke(device).public(),
        &[epoch as u8 + 100; 32],
    )
    .unwrap()
    .to_bytes()
    .to_vec()
}

struct MockDialer {
    responses: Arc<Mutex<VecDeque<Result<ControlReply, LinkError>>>>,
}

impl MockDialer {
    fn new(responses: Vec<Result<ControlReply, LinkError>>) -> Self {
        Self {
            responses: Arc::new(Mutex::new(VecDeque::from(responses))),
        }
    }
}

struct MockLink {
    responses: Arc<Mutex<VecDeque<Result<ControlReply, LinkError>>>>,
}

impl Link for MockLink {
    async fn call(&mut self, _rpc: ControlRpc, _ttl: Duration) -> Result<ControlReply, LinkError> {
        self.responses
            .lock()
            .unwrap()
            .pop_front()
            .expect("scripted response")
    }
}

impl Dialer for MockDialer {
    type Link = MockLink;

    fn link(&self, _target: DeviceId, _node: &DeviceNode) -> MockLink {
        MockLink {
            responses: self.responses.clone(),
        }
    }
}

#[test]
fn budget_write_and_flush_enforce_limit() {
    let mut budget = Budget { left: 4 };
    assert_eq!(budget.write(b"abc").unwrap(), 3);
    budget.flush().unwrap();
    assert!(budget.write(b"de").is_err());
    assert_eq!(budget.write(b"d").unwrap(), 1);
}

#[tokio::test]
async fn rpc_connection_and_forward_cover_all_reply_error_and_batch_split_branches() {
    let vote = Vote::new_committed(2, 1);
    let dialer = Arc::new(MockDialer::new(vec![
        // append_entries: Ok, Fatal, Refused, UnexpectedReply, LinkError::Failed
        Ok(ControlReply::AppendEntries(Ok(
            AppendEntriesResponse::Success,
        ))),
        Ok(ControlReply::AppendEntries(Err(Fatal::Stopped))),
        Ok(ControlReply::Refused),
        Ok(ControlReply::Vote(Ok(VoteResponse::new(vote, None, true)))),
        Err(LinkError::Failed("frame rejected".into())),
        // install_snapshot: Ok, RemoteError, Refused, UnexpectedReply, LinkError::Failed
        Ok(ControlReply::InstallSnapshot(Ok(InstallSnapshotResponse {
            vote,
        }))),
        Ok(ControlReply::InstallSnapshot(Err(RaftError::Fatal(
            Fatal::Stopped,
        )))),
        Ok(ControlReply::Refused),
        Ok(ControlReply::AppendEntries(Ok(
            AppendEntriesResponse::Success,
        ))),
        Err(LinkError::Failed("io fail".into())),
        // vote: Ok, Fatal, UnexpectedReply, LinkError::Failed
        Ok(ControlReply::Vote(Ok(VoteResponse::new(vote, None, true)))),
        Ok(ControlReply::Vote(Err(Fatal::Stopped))),
        Ok(ControlReply::AppendEntries(Ok(
            AppendEntriesResponse::Success,
        ))),
        Err(LinkError::Failed("conn reset".into())),
    ]));

    let mut net = RpcNetwork {
        dialer: dialer.clone(),
    };
    let mut conn = net.new_client(2, &dev_node(2)).await;
    let opt = RPCOption::new(Duration::from_secs(1));

    let append_req = || AppendEntriesRequest {
        vote,
        prev_log_id: None,
        entries: Vec::new(),
        leader_commit: None,
    };

    // AppendEntries variants
    assert!(conn.append_entries(append_req(), opt.clone()).await.is_ok());
    assert!(matches!(
        conn.append_entries(append_req(), opt.clone()).await,
        Err(RPCError::RemoteError(_))
    ));
    assert!(matches!(
        conn.append_entries(append_req(), opt.clone()).await,
        Err(RPCError::Network(_))
    ));
    assert!(matches!(
        conn.append_entries(append_req(), opt.clone()).await,
        Err(RPCError::Network(_))
    ));
    assert!(matches!(
        conn.append_entries(append_req(), opt.clone()).await,
        Err(RPCError::Network(_))
    ));

    // AppendEntries batch > MAX_RPC_BYTES returns PayloadTooLarge without calling the link.
    let big_req = sign_req(
        1,
        9,
        ControlRequest::GrantKeys {
            device: 2,
            envelopes: vec![vec![0xAAu8; 400_000]],
        },
    );
    let big_entry = |idx: u64| Entry {
        log_id: LogId::new(CommittedLeaderId::new(1, 1), idx),
        payload: EntryPayload::Normal(ControlEntry::Request(big_req.clone())),
    };
    let huge_batch = AppendEntriesRequest {
        vote,
        prev_log_id: None,
        entries: vec![big_entry(1), big_entry(2)],
        leader_commit: None,
    };
    assert!(matches!(
        conn.append_entries(huge_batch, opt.clone()).await,
        Err(RPCError::PayloadTooLarge(_))
    ));

    // InstallSnapshot variants
    let snap_req = || InstallSnapshotRequest {
        vote,
        meta: SnapshotMeta::default(),
        offset: 0,
        data: Vec::new(),
        done: true,
    };
    assert!(conn.install_snapshot(snap_req(), opt.clone()).await.is_ok());
    let snap_err: Result<
        InstallSnapshotResponse<DeviceId>,
        RPCError<DeviceId, DeviceNode, RaftError<DeviceId, InstallSnapshotError>>,
    > = conn.install_snapshot(snap_req(), opt.clone()).await;
    assert!(matches!(snap_err, Err(RPCError::RemoteError(_))));
    assert!(matches!(
        conn.install_snapshot(snap_req(), opt.clone()).await,
        Err(RPCError::Network(_))
    ));
    assert!(matches!(
        conn.install_snapshot(snap_req(), opt.clone()).await,
        Err(RPCError::Network(_))
    ));
    assert!(matches!(
        conn.install_snapshot(snap_req(), opt.clone()).await,
        Err(RPCError::Network(_))
    ));

    // Vote variants
    let vote_req = || VoteRequest {
        vote,
        last_log_id: None,
    };
    assert!(conn.vote(vote_req(), opt.clone()).await.is_ok());
    assert!(matches!(
        conn.vote(vote_req(), opt.clone()).await,
        Err(RPCError::RemoteError(_))
    ));
    assert!(matches!(
        conn.vote(vote_req(), opt.clone()).await,
        Err(RPCError::Network(_))
    ));
    assert!(matches!(
        conn.vote(vote_req(), opt.clone()).await,
        Err(RPCError::Network(_))
    ));

    // Forward::forward covers every SubmitRefusal, LinkError, and Refused branch.
    let fwd_dialer = MockDialer::new(vec![
        Ok(ControlReply::Submit(Ok(Outcome::Accepted))),
        Ok(ControlReply::Submit(Err(SubmitRefusal::NotLeader(Some(3))))),
        Ok(ControlReply::Submit(Err(SubmitRefusal::Failed(
            "rejected".into(),
        )))),
        Ok(ControlReply::Submit(Err(SubmitRefusal::QuorumUnavailable))),
        Err(LinkError::Unreachable("down".into())),
        Ok(ControlReply::Refused),
    ]);
    let req = sign_req(
        1,
        1,
        ControlRequest::CancelEnrollment {
            request_id: [1; 16],
        },
    );
    let node2 = dev_node(2);
    let ttl = Duration::from_secs(1);

    assert_eq!(
        fwd_dialer
            .forward(2, node2.clone(), req.clone(), ttl)
            .await
            .unwrap(),
        Outcome::Accepted
    );
    assert!(matches!(
        fwd_dialer.forward(2, node2.clone(), req.clone(), ttl).await,
        Err(Error::NotLeader(Some(3)))
    ));
    assert!(matches!(
        fwd_dialer.forward(2, node2.clone(), req.clone(), ttl).await,
        Err(Error::Raft(_))
    ));
    assert!(matches!(
        fwd_dialer.forward(2, node2.clone(), req.clone(), ttl).await,
        Err(Error::QuorumUnavailable)
    ));
    assert!(matches!(
        fwd_dialer.forward(2, node2.clone(), req.clone(), ttl).await,
        Err(Error::QuorumUnavailable)
    ));
    assert!(matches!(
        fwd_dialer.forward(2, node2, req, ttl).await,
        Err(Error::Raft(_))
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn serve_submit_handles_not_leader_timeout_stopped_raft_and_router_frame_cap() {
    let dir = tempfile::tempdir().unwrap();
    let router = Router::default();
    let cfg = crate::timing(50, 300, 600).unwrap();

    let n1 = ControlNode::start(
        dir.path().join("1.sqlite3"),
        1,
        NET_VAULT,
        router.dialer(1),
        NodeOptions {
            config: cfg.clone(),
            write_timeout: Duration::from_secs(3),
            crash: CrashPlan::default(),
        },
    )
    .await
    .unwrap();
    let n2 = ControlNode::start(
        dir.path().join("2.sqlite3"),
        2,
        NET_VAULT,
        router.dialer(2),
        NodeOptions {
            config: cfg,
            write_timeout: Duration::from_secs(3),
            crash: CrashPlan::default(),
        },
    )
    .await
    .unwrap();
    router.register(&n1);
    router.register(&n2);

    let members = BTreeMap::from([(1, dev_node(1)), (2, dev_node(2))]);
    n1.initialize(members).await.unwrap();

    // Wait for a leader to be elected, then commit genesis so requester_key(1) & (2) exist.
    let mut leader_id = None;
    for _ in 0..200 {
        if let Some(l) = n1.current_leader() {
            leader_id = Some(l);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let leader_id = leader_id.expect("leader elected");
    let follower_id = if leader_id == 1 { 2 } else { 1 };
    let (leader, follower) = if leader_id == 1 {
        (&n1, &n2)
    } else {
        (&n2, &n1)
    };

    let genesis = sign_req(
        leader_id,
        0,
        ControlRequest::Genesis {
            epoch: 1,
            checks: vec![[0xC1; 32]],
            authors: Vec::new(),
        },
    );
    assert_eq!(leader.submit(genesis).await.unwrap(), Outcome::Accepted);
    for _ in 0..200 {
        if follower.state().epoch == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(follower.state().epoch, 1);

    // 1. Submitting a valid request directly to the follower hits ForwardToLeader -> NotLeader.
    let valid_req = sign_req(
        leader_id,
        1,
        ControlRequest::CancelEnrollment {
            request_id: [0x99; 16],
        },
    );
    let reply = serve(
        follower.raft(),
        &follower.directory(),
        leader_id,
        ControlRpc::Submit(valid_req.clone()),
        Duration::from_secs(1),
    )
    .await;
    assert!(matches!(
        reply,
        ControlReply::Submit(Err(SubmitRefusal::NotLeader(Some(id)))) if id == leader_id
    ));

    // 2. Submitting with zero timeout while isolated hits timeout -> QuorumUnavailable.
    router.isolate(leader_id);
    let timeout_reply = serve(
        leader.raft(),
        &leader.directory(),
        leader_id,
        ControlRpc::Submit(valid_req.clone()),
        Duration::ZERO,
    )
    .await;
    assert!(matches!(
        timeout_reply,
        ControlReply::Submit(Err(SubmitRefusal::QuorumUnavailable))
    ));
    router.heal(leader_id);

    // 3. RouterLink::call rejects an RPC larger than MAX_RPC_BYTES with LinkError::Failed.
    let huge_rpc = ControlRpc::Submit(sign_req(
        leader_id,
        2,
        ControlRequest::GrantKeys {
            device: follower_id,
            envelopes: vec![vec![0xBBu8; 750_000]],
        },
    ));
    let mut rlink = router
        .dialer(leader_id)
        .link(follower_id, &dev_node(follower_id));
    assert!(matches!(
        rlink.call(huge_rpc, Duration::from_secs(1)).await,
        Err(LinkError::Failed(_))
    ));

    // 4. Submitting to a shut-down Raft hits Ok(Err(error)) -> SubmitRefusal::Failed.
    let dir_clone = leader.directory();
    let raft_clone = leader.raft().clone();
    n1.shutdown().await;
    n2.shutdown().await;
    let stopped_reply = serve(
        &raft_clone,
        &dir_clone,
        leader_id,
        ControlRpc::Submit(valid_req),
        Duration::from_secs(1),
    )
    .await;
    assert!(matches!(
        stopped_reply,
        ControlReply::Submit(Err(SubmitRefusal::Failed(_)))
    ));
}

#[test]
fn directory_state_removal_confirmed_epoch0_pins_and_global_introduced_cap() {
    // 1. Epoch 0: pins() pulls from both effective metrics membership and state.membership,
    //    introduce_from records epoch-0 known nodes, and removal_confirmed returns false.
    let mut state0 = ControlState::new(NET_VAULT);
    let log1 = LogId::new(CommittedLeaderId::new(1, 1), 1);
    state0.apply(
        log1,
        &EntryPayload::Membership(Membership::new(
            vec![BTreeSet::from([1])],
            BTreeMap::from([(1, dev_node(1))]),
        )),
    );
    let mut metrics0 = RaftMetrics::new_initial(1);
    metrics0.membership_config = Arc::new(StoredMembership::new(
        Some(log1),
        Membership::new(
            vec![BTreeSet::from([1, 2])],
            BTreeMap::from([(1, dev_node(1)), (2, dev_node(2))]),
        ),
    ));
    let (_tx0, rx0) = watch::channel(metrics0);
    let dir0 = Directory::new(1, Arc::new(Mutex::new(state0)), rx0);
    assert_eq!(dir0.state().epoch, 0);
    assert!(!dir0.removal_confirmed(&BTreeSet::from([2])));
    let pins0 = dir0.pins();
    assert_eq!(pins0.get(&1), Some(&[1u8; 32]));
    assert_eq!(pins0.get(&2), Some(&[2u8; 32]));
    // Device 1 is already in state.membership at epoch 0 so introduce_from ignores it.
    dir0.introduce_from(Some(2), vec![(1, [0xEE; 32]), (9, [0x09; 32])]);
    assert_eq!(dir0.pins().get(&1), Some(&[1u8; 32]));
    assert_eq!(dir0.pins().get(&9), Some(&[0x09; 32]));

    // 2. Epoch 1 with pending self-removal, pending enrollment, and already-removed self.
    let mut state = ControlState::new(NET_VAULT);
    let mut idx = 0u64;
    let mut apply = |s: &mut ControlState, p: EntryPayload<ControlConfig>| {
        idx += 1;
        s.apply(LogId::new(CommittedLeaderId::new(1, 1), idx), &p)
    };
    apply(
        &mut state,
        EntryPayload::Membership(Membership::new(
            vec![BTreeSet::from([1, 2, 3])],
            BTreeMap::from([(1, dev_node(1)), (2, dev_node(2)), (3, dev_node(3))]),
        )),
    );
    let genesis = sign_req(
        1,
        1,
        ControlRequest::Genesis {
            epoch: 1,
            checks: vec![[0xD1; 32]],
            authors: Vec::new(),
        },
    );
    assert_eq!(
        apply(
            &mut state,
            EntryPayload::Normal(ControlEntry::Request(genesis))
        ),
        Outcome::Accepted
    );

    // Pending enrollment of device 4: introduce_from treats pending enrolling device as known.
    let mut state_pending_enroll = state.clone();
    let enroll4 = sign_req(
        1,
        2,
        ControlRequest::ProposeChange(MembershipChange::Enroll {
            device: 4,
            node: dev_node(4),
            votes: true,
        }),
    );
    assert_eq!(
        apply(
            &mut state_pending_enroll,
            EntryPayload::Normal(ControlEntry::Request(enroll4))
        ),
        Outcome::Accepted
    );
    let (_tx_e, rx_e) = watch::channel(RaftMetrics::new_initial(1));
    let dir_e = Directory::new(1, Arc::new(Mutex::new(state_pending_enroll)), rx_e);
    dir_e.introduce_from(Some(2), vec![(4, [0xEE; 32])]);
    assert_eq!(dir_e.pins().get(&4), Some(&[4u8; 32]));

    // Pending self-removal of device 3: 0 reporters -> false; 1 enrolled voter -> true.
    let remove3 = sign_req(
        1,
        3,
        ControlRequest::ProposeChange(MembershipChange::Remove {
            device: 3,
            rotation: Rotation {
                epoch: 2,
                check: [0xD2; 32],
                envelopes: vec![(1, sealed_env(1, 2)), (2, sealed_env(2, 2))],
            },
        }),
    );
    assert_eq!(
        apply(
            &mut state,
            EntryPayload::Normal(ControlEntry::Request(remove3))
        ),
        Outcome::Accepted
    );
    let (_tx_p, rx_p) = watch::channel(RaftMetrics::new_initial(3));
    let dir_pending = Directory::new(3, Arc::new(Mutex::new(state.clone())), rx_p);
    assert!(!dir_pending.removal_confirmed(&BTreeSet::new()));
    assert!(dir_pending.removal_confirmed(&BTreeSet::from([1])));

    // Once removal of device 3 completes, removal_confirmed returns true immediately even with empty reporters.
    apply(
        &mut state,
        EntryPayload::Membership(Membership::new(
            vec![BTreeSet::from([1, 2])],
            BTreeMap::from([(1, dev_node(1)), (2, dev_node(2))]),
        )),
    );
    assert_eq!(
        apply(
            &mut state,
            EntryPayload::Normal(ControlEntry::Complete {
                request_id: [3; 16],
            })
        ),
        Outcome::Accepted
    );
    let (_tx_r, rx_r) = watch::channel(RaftMetrics::new_initial(3));
    let dir_removed = Directory::new(3, Arc::new(Mutex::new(state.clone())), rx_r);
    assert!(dir_removed.removal_confirmed(&BTreeSet::new()));

    // 3. Global MAX_INTRODUCED = 256 eviction semantics.
    let (_tx_g, rx_g) = watch::channel(RaftMetrics::new_initial(1));
    let dir_global = Directory::new(1, Arc::new(Mutex::new(state.clone())), rx_g);
    let pin_for = |id: DeviceId| {
        let mut p = [0u8; 32];
        p[..16].copy_from_slice(&id.to_be_bytes());
        p[31] = 0xAB;
        p
    };
    // Fill 256 peer entries across 4 distinct sources (64 each).
    for src_idx in 0..4u128 {
        let source = 100 + src_idx;
        let batch: Vec<(DeviceId, [u8; 32])> = (0..MAX_INTRODUCED_PER_SOURCE as u128)
            .map(|j| {
                let id = 1000 + src_idx * 100 + j;
                (id, pin_for(id))
            })
            .collect();
        dir_global.introduce_from(Some(source), batch);
    }
    // A 5th peer source evicts another peer's oldest entry (global cap = 256).
    dir_global.introduce_from(Some(104), vec![(5000, pin_for(5000))]);
    assert!(dir_global.pins().contains_key(&5000));
    assert!(!dir_global.pins().contains_key(&1000));
    // A grant (source = None) evicts a peer's entry when at global cap.
    dir_global.introduce(vec![(5001, pin_for(5001))]);
    assert!(dir_global.pins().contains_key(&5001));
    assert!(!dir_global.pins().contains_key(&1001));

    // Fill another directory with 256 grant-introduced entries (source = None).
    let (_tx_g2, rx_g2) = watch::channel(RaftMetrics::new_initial(1));
    let dir_grants = Directory::new(1, Arc::new(Mutex::new(state)), rx_g2);
    let grant_batch: Vec<(DeviceId, [u8; 32])> = (0..MAX_INTRODUCED as u128)
        .map(|i| {
            let id = 10_000 + i;
            (id, pin_for(id))
        })
        .collect();
    dir_grants.introduce(grant_batch);
    // A peer source cannot evict grant-introduced entries: its introduction is ignored.
    dir_grants.introduce_from(Some(200), vec![(20_000, pin_for(20_000))]);
    assert!(!dir_grants.pins().contains_key(&20_000));
    assert!(dir_grants.pins().contains_key(&10_000));
    // Another grant evicts the oldest grant entry (index 0).
    dir_grants.introduce(vec![(20_001, pin_for(20_001))]);
    assert!(dir_grants.pins().contains_key(&20_001));
    assert!(!dir_grants.pins().contains_key(&10_000));
}
