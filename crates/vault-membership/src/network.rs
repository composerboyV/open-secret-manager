// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Raft RPC delivery.
//!
//! Devices exchange [`ControlRpc`]s: OpenRaft's append, vote, and snapshot
//! requests, and signed requests a follower passes to the leader. A
//! transport implements [`Dialer`] and [`Link`] to carry them and must
//! authenticate both ends; the receiving side hands each RPC to
//! [`crate::ControlNode::handle`] with the identity it authenticated.
//!
//! OpenRaft requests carry the sender's claimed identity (the leader or
//! candidate in `vote`). That field is untrusted: it is checked against the
//! authenticated identity ([`verify_rpc_sender`]) before the RPC reaches
//! Raft, and a forwarded request must be signed by the device forwarding it.
//!
//! [`Router`] is an in-process transport for tests: it knows each
//! connection's true sender and models partitions.

use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex},
    time::Duration,
};

use openraft::{
    error::{
        ClientWriteError, Fatal, InstallSnapshotError, NetworkError, PayloadTooLarge, RPCError,
        RaftError, RemoteError, Unreachable,
    },
    network::RPCOption,
    raft::{
        AppendEntriesRequest, AppendEntriesResponse, InstallSnapshotRequest,
        InstallSnapshotResponse, VoteRequest, VoteResponse,
    },
    Raft, RaftMetrics, RaftNetwork, RaftNetworkFactory, Vote,
};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

use crate::{
    ControlConfig, ControlEntry, ControlState, DeviceId, DeviceNode, Error, Outcome, SignedRequest,
};

/// How many devices a node accepts on another member's word.
const MAX_INTRODUCED: usize = 256;

/// The most one signed request may take as JSON, as it is sent and logged.
/// The largest a device makes is a genesis at the bounds on epochs and
/// authors, about 1.9 MB; a grant of every epoch's key is about 0.7 MB.
/// The log is never compacted, so a request larger than this is never
/// logged: no device could be sent it again.
pub const MAX_REQUEST_BYTES: usize = 2 * 1024 * 1024;

/// The most one RPC may take as JSON: one entry of the largest request,
/// with room for the rest of the RPC. A batch of entries that would take
/// more is sent in smaller ones, since each RPC must reach the other device
/// and be stored there within one heartbeat interval. A transport's frame
/// limit must allow at least this.
pub const MAX_RPC_BYTES: usize = MAX_REQUEST_BYTES + 64 * 1024;

/// Counts what is written to it, and refuses to go past `left`.
struct Budget {
    left: usize,
}

impl std::io::Write for Budget {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.left = self
            .left
            .checked_sub(bytes.len())
            .ok_or_else(|| std::io::Error::other("over the budget"))?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Whether `value` takes at most `limit` bytes as JSON, the way RPCs and
/// the log hold it. It stops writing once past the limit, so a large value
/// is not written out in full to learn that it is too large.
fn json_within(value: &impl Serialize, limit: usize) -> bool {
    serde_json::to_writer(&mut Budget { left: limit }, value).is_ok()
}

/// Whether `request` is within [`MAX_REQUEST_BYTES`].
pub(crate) fn fits(request: &SignedRequest) -> bool {
    json_within(request, MAX_REQUEST_BYTES)
}

/// One control-plane message from one device to another.
#[derive(Debug, Serialize, Deserialize)]
pub enum ControlRpc {
    AppendEntries(AppendEntriesRequest<ControlConfig>),
    Vote(VoteRequest<DeviceId>),
    InstallSnapshot(InstallSnapshotRequest<ControlConfig>),
    /// A signed request passed to the leader by the device that signed it.
    Submit(SignedRequest),
}

/// The answer to a [`ControlRpc`], of the matching kind.
#[derive(Debug, Serialize, Deserialize)]
pub enum ControlReply {
    AppendEntries(Result<AppendEntriesResponse<DeviceId>, Fatal<DeviceId>>),
    Vote(Result<VoteResponse<DeviceId>, Fatal<DeviceId>>),
    InstallSnapshot(
        Result<InstallSnapshotResponse<DeviceId>, RaftError<DeviceId, InstallSnapshotError>>,
    ),
    Submit(Result<Outcome, SubmitRefusal>),
    /// The RPC did not come from the device it claims to come from. It never
    /// reached Raft.
    Refused,
}

/// Why a device did not commit a request passed to it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SubmitRefusal {
    /// It is not the leader; this is the leader it knows of, if any.
    NotLeader(Option<DeviceId>),
    /// No quorum committed the request in time.
    QuorumUnavailable,
    Failed(String),
}

#[derive(Debug, thiserror::Error)]
pub enum LinkError {
    /// The device cannot be reached now; retry later.
    #[error("device is unreachable: {0}")]
    Unreachable(String),
    #[error("control connection failed: {0}")]
    Failed(String),
}

/// A connection to one other device's control-plane node. An RPC that fails
/// or is abandoned must not leave the link unusable for the next one.
pub trait Link: Send + Sync + 'static {
    /// Sends `rpc` and waits up to `ttl` for the reply.
    fn call(
        &mut self,
        rpc: ControlRpc,
        ttl: Duration,
    ) -> impl Future<Output = Result<ControlReply, LinkError>> + Send;
}

/// Reaches other devices' control-plane nodes over an authenticated
/// transport.
pub trait Dialer: Send + Sync + 'static {
    type Link: Link;

    /// A link to `target`, which membership records as `node`; a transport
    /// connects only to the certificate pinned there. Connecting may be
    /// deferred to the first call.
    fn link(&self, target: DeviceId, node: &DeviceNode) -> Self::Link;
}

#[derive(Debug, thiserror::Error)]
#[error(
    "the RPC claims to come from device {claimed:?} but the connection is from {authenticated}"
)]
pub struct SenderMismatch {
    pub claimed: Option<DeviceId>,
    pub authenticated: DeviceId,
}

/// Rejects an RPC whose claimed leader or candidate is not the device the
/// transport authenticated.
pub fn verify_rpc_sender(
    vote: &Vote<DeviceId>,
    authenticated: DeviceId,
) -> Result<(), SenderMismatch> {
    let claimed = vote.leader_id().voted_for();
    if claimed == Some(authenticated) {
        Ok(())
    } else {
        Err(SenderMismatch {
            claimed,
            authenticated,
        })
    }
}

fn fatal(error: RaftError<DeviceId>) -> Fatal<DeviceId> {
    match error {
        RaftError::Fatal(fatal) => fatal,
        RaftError::APIError(never) => match never {},
    }
}

/// Whether `authenticated` may drive Raft replication (`AppendEntries` or
/// `Vote`) against this node.
///
/// While `epoch == 0` (bootstrapping, or joining before genesis is
/// replicated) any peer the directory accepts may, to replicate the initial
/// signed log. Once founded only a device that may lead: an enrolled voter
/// by its signed record, or the device of a pending voting enrollment once
/// the leader has made it a voter. Everything else the directory accepts,
/// such as a member without a vote, the device of an enrollment any member
/// asked for that has not got that far, or a device another member vouched
/// for, cannot.
pub(crate) fn may_replicate(directory: &Directory, authenticated: DeviceId) -> bool {
    let introducer = directory.introducer(authenticated);
    // A membership entry takes effect once it is in the log, before it is
    // applied; only a leader, a voter, writes one.
    let in_log = directory
        .metrics
        .borrow()
        .membership_config
        .membership()
        .voter_ids()
        .any(|voter| voter == authenticated);
    directory
        .with_state(|state| {
            if state.epoch == 0 {
                return true;
            }
            state.votes(authenticated)
                // Once its enrollment has made it a voter, in the log or
                // applied, it may have to lead: a leader lost after it
                // stored an entry the others lack leaves only it able to
                // win.
                || ((in_log || state.voters().contains(&authenticated))
                    && state.pending.as_ref().is_some_and(|pending| {
                        !pending.cancelled
                            && matches!(
                                &pending.change,
                                crate::MembershipChange::Enroll { device, votes: true, .. }
                                    if *device == authenticated
                            )
                    }))
                // A voter enrolled while this node was away, or since the
                // enrollment it joined by, is not in its log yet; until the
                // log names it at all, the signed grant this device joined
                // by, or a voter of this node's own, vouching for it stands
                // in.
                || (!state.names(authenticated)
                    && introducer.is_some_and(|source| source.is_none_or(|member| state.votes(member))))
        })
        .unwrap_or(false)
}

/// Handles an RPC received over a connection authenticated as
/// `authenticated`. A forwarded request waits up to `submit_timeout` for a
/// quorum.
///
/// Remote `InstallSnapshot` RPCs are refused because v1 `ControlState`
/// snapshots carry no quorum signatures; nodes catch up by replaying the
/// signed log from genesis instead.
pub(crate) async fn serve(
    raft: &Raft<ControlConfig>,
    directory: &Directory,
    authenticated: DeviceId,
    rpc: ControlRpc,
    submit_timeout: Duration,
) -> ControlReply {
    match rpc {
        ControlRpc::AppendEntries(rpc) => {
            if verify_rpc_sender(&rpc.vote, authenticated).is_err()
                || !may_replicate(directory, authenticated)
            {
                return ControlReply::Refused;
            }
            ControlReply::AppendEntries(raft.append_entries(rpc).await.map_err(fatal))
        }
        ControlRpc::Vote(rpc) => {
            if verify_rpc_sender(&rpc.vote, authenticated).is_err()
                || !may_replicate(directory, authenticated)
            {
                return ControlReply::Refused;
            }
            ControlReply::Vote(raft.vote(rpc).await.map_err(fatal))
        }
        ControlRpc::InstallSnapshot(_) => ControlReply::Refused,
        ControlRpc::Submit(request) => {
            // Here a device may only pass on what it signed itself.
            if request.requester != authenticated {
                return ControlReply::Refused;
            }
            if !fits(&request) {
                return ControlReply::Submit(Err(SubmitRefusal::Failed(
                    "the request is larger than any this control plane takes".into(),
                )));
            }
            // The state machine decides again once the request is
            // committed; this keeps out of the log what no device the
            // committed state names signed. That state can trail the log,
            // so a request from a device it does not account for yet is to
            // be tried again, not refused for good; one from a member under
            // another key, or from a removed device, is refused for good,
            // as the state machine would.
            let verdict = directory
                .with_state(|state| match state.requester_key(request.requester) {
                    Some(key) if request.verify(&state.vault_id, &key) => None,
                    Some(_) => Some(Ok(Outcome::Rejected(crate::Rejection::BadSignature))),
                    None if state.removed.contains_key(&request.requester) => {
                        Some(Ok(Outcome::Rejected(crate::Rejection::Unauthorized)))
                    }
                    None => Some(Err(SubmitRefusal::QuorumUnavailable)),
                })
                .unwrap_or(Some(Err(SubmitRefusal::QuorumUnavailable)));
            if let Some(verdict) = verdict {
                return ControlReply::Submit(verdict);
            }
            let write = raft.client_write(ControlEntry::Request(request));
            ControlReply::Submit(match tokio::time::timeout(submit_timeout, write).await {
                Ok(Ok(response)) => Ok(response.data),
                Ok(Err(RaftError::APIError(ClientWriteError::ForwardToLeader(forward)))) => {
                    Err(SubmitRefusal::NotLeader(forward.leader_id))
                }
                Ok(Err(error)) => Err(SubmitRefusal::Failed(error.to_string())),
                Err(_) => Err(SubmitRefusal::QuorumUnavailable),
            })
        }
    }
}

type Rpc<T, E = RaftError<DeviceId>> = Result<T, RPCError<DeviceId, DeviceNode, E>>;

#[derive(Debug, thiserror::Error)]
#[error("device {0} sent a reply that does not answer the request")]
struct UnexpectedReply(DeviceId);

#[derive(Debug, thiserror::Error)]
#[error("device {0} refused the request's sender")]
struct RefusedByPeer(DeviceId);

fn link_failure<E: std::error::Error>(error: LinkError) -> RPCError<DeviceId, DeviceNode, E> {
    match &error {
        LinkError::Unreachable(_) => RPCError::Unreachable(Unreachable::new(&error)),
        LinkError::Failed(_) => RPCError::Network(NetworkError::new(&error)),
    }
}

fn wrong_reply<E: std::error::Error>(
    target: DeviceId,
    reply: ControlReply,
) -> RPCError<DeviceId, DeviceNode, E> {
    match reply {
        ControlReply::Refused => RPCError::Network(NetworkError::new(&RefusedByPeer(target))),
        _ => RPCError::Network(NetworkError::new(&UnexpectedReply(target))),
    }
}

/// OpenRaft's network over a [`Dialer`].
pub(crate) struct RpcNetwork<D> {
    pub(crate) dialer: Arc<D>,
}

impl<D: Dialer> RaftNetworkFactory<ControlConfig> for RpcNetwork<D> {
    type Network = RpcConnection<D::Link>;

    async fn new_client(&mut self, target: DeviceId, node: &DeviceNode) -> Self::Network {
        RpcConnection {
            target,
            link: self.dialer.link(target, node),
        }
    }
}

pub(crate) struct RpcConnection<L> {
    target: DeviceId,
    link: L,
}

impl<L: Link> RaftNetwork<ControlConfig> for RpcConnection<L> {
    async fn append_entries(
        &mut self,
        rpc: AppendEntriesRequest<ControlConfig>,
        option: RPCOption,
    ) -> Rpc<AppendEntriesResponse<DeviceId>> {
        // A batch over `MAX_RPC_BYTES`, as sent, is asked for again with the
        // entries that fit, which OpenRaft does at once. One entry always
        // fits.
        let entries = rpc.entries.len();
        let rpc = ControlRpc::AppendEntries(rpc);
        if let ControlRpc::AppendEntries(batch) = &rpc {
            if entries > 1 && !json_within(&rpc, MAX_RPC_BYTES) {
                let mut fitting = 0;
                let mut left = MAX_RPC_BYTES;
                for entry in &batch.entries {
                    let mut budget = Budget { left };
                    if serde_json::to_writer(&mut budget, entry).is_err() {
                        break;
                    }
                    left = budget.left;
                    fitting += 1;
                }
                return Err(
                    PayloadTooLarge::new_entries_hint(fitting.clamp(1, entries - 1) as u64).into(),
                );
            }
        }
        let reply = self
            .link
            .call(rpc, option.hard_ttl())
            .await
            .map_err(link_failure)?;
        match reply {
            ControlReply::AppendEntries(Ok(response)) => Ok(response),
            ControlReply::AppendEntries(Err(fatal)) => Err(RPCError::RemoteError(
                RemoteError::new(self.target, RaftError::Fatal(fatal)),
            )),
            other => Err(wrong_reply(self.target, other)),
        }
    }

    async fn install_snapshot(
        &mut self,
        rpc: InstallSnapshotRequest<ControlConfig>,
        option: RPCOption,
    ) -> Rpc<InstallSnapshotResponse<DeviceId>, RaftError<DeviceId, InstallSnapshotError>> {
        let reply = self
            .link
            .call(ControlRpc::InstallSnapshot(rpc), option.hard_ttl())
            .await
            .map_err(link_failure)?;
        match reply {
            ControlReply::InstallSnapshot(Ok(response)) => Ok(response),
            ControlReply::InstallSnapshot(Err(error)) => {
                Err(RPCError::RemoteError(RemoteError::new(self.target, error)))
            }
            other => Err(wrong_reply(self.target, other)),
        }
    }

    async fn vote(
        &mut self,
        rpc: VoteRequest<DeviceId>,
        option: RPCOption,
    ) -> Rpc<VoteResponse<DeviceId>> {
        let reply = self
            .link
            .call(ControlRpc::Vote(rpc), option.hard_ttl())
            .await
            .map_err(link_failure)?;
        match reply {
            ControlReply::Vote(Ok(response)) => Ok(response),
            ControlReply::Vote(Err(fatal)) => Err(RPCError::RemoteError(RemoteError::new(
                self.target,
                RaftError::Fatal(fatal),
            ))),
            other => Err(wrong_reply(self.target, other)),
        }
    }
}

/// Passes a signed request to the leader and returns its verdict. The
/// request is self-authenticating, so the leader needs nothing else.
pub(crate) trait Forward: Send + Sync {
    fn forward(
        &self,
        leader: DeviceId,
        node: DeviceNode,
        request: SignedRequest,
        ttl: Duration,
    ) -> Pin<Box<dyn Future<Output = crate::Result<Outcome>> + Send + '_>>;
}

impl<D: Dialer> Forward for D {
    fn forward(
        &self,
        leader: DeviceId,
        node: DeviceNode,
        request: SignedRequest,
        ttl: Duration,
    ) -> Pin<Box<dyn Future<Output = crate::Result<Outcome>> + Send + '_>> {
        Box::pin(async move {
            let mut link = self.link(leader, &node);
            match link.call(ControlRpc::Submit(request), ttl).await {
                Ok(ControlReply::Submit(Ok(outcome))) => Ok(outcome),
                Ok(ControlReply::Submit(Err(SubmitRefusal::NotLeader(leader)))) => {
                    Err(Error::NotLeader(leader))
                }
                Ok(ControlReply::Submit(Err(SubmitRefusal::Failed(reason)))) => {
                    Err(Error::Raft(reason))
                }
                // An unreachable leader may have been replaced; the caller
                // retries until its own deadline.
                Ok(ControlReply::Submit(Err(SubmitRefusal::QuorumUnavailable))) | Err(_) => {
                    Err(Error::QuorumUnavailable)
                }
                Ok(_) => Err(Error::Raft("the leader refused the request".into())),
            }
        })
    }
}

/// Per-source cap on peer-introduced entries so a single compromised member
/// cannot evict entries introduced by honest peers or an enrollment grant.
const MAX_INTRODUCED_PER_SOURCE: usize = 64;

#[derive(Default)]
struct Introduced {
    entries: BTreeMap<DeviceId, ([u8; 32], Option<DeviceId>)>,
    order: std::collections::VecDeque<DeviceId>,
}

/// Which devices this node accepts control connections from, by TLS
/// certificate pin.
///
/// A device is accepted if this node's own log names it: the nodes of the
/// committed membership, of the latest membership in the log, and of a
/// pending enrollment. A node whose log does not name the current members
/// yet (a device still being enrolled, or one that was away while others
/// joined) also accepts devices a member introduced; see
/// [`Directory::introduce`]. A removed device is never accepted.
#[derive(Clone)]
pub struct Directory {
    self_device: DeviceId,
    state: Arc<Mutex<ControlState>>,
    metrics: watch::Receiver<RaftMetrics<DeviceId, DeviceNode>>,
    introduced: Arc<Mutex<Introduced>>,
}

impl Directory {
    pub(crate) fn new(
        self_device: DeviceId,
        state: Arc<Mutex<ControlState>>,
        metrics: watch::Receiver<RaftMetrics<DeviceId, DeviceNode>>,
    ) -> Self {
        Self {
            self_device,
            state,
            metrics,
            introduced: Arc::default(),
        }
    }

    fn with_state<T>(&self, read: impl FnOnce(&ControlState) -> T) -> Option<T> {
        self.state.lock().ok().map(|state| read(&state))
    }

    /// Who vouched for `device`, if this node accepts it only on another's
    /// word: `Some(None)` for the signed enrollment grant this device joined
    /// by, `Some(Some(member))` for a member's roster.
    fn introducer(&self, device: DeviceId) -> Option<Option<DeviceId>> {
        self.introduced
            .lock()
            .ok()?
            .entries
            .get(&device)
            .map(|(_, source)| *source)
    }

    /// This node's applied control state as it is now.
    pub fn state(&self) -> ControlState {
        self.with_state(ControlState::clone).unwrap_or_default()
    }

    /// The pins of the vault's enrolled members in this node's committed
    /// state, from their signed enrollment records. This is what a node may
    /// introduce to another.
    pub fn members(&self) -> BTreeMap<DeviceId, [u8; 32]> {
        self.with_state(|state| {
            state
                .members()
                .into_iter()
                .filter_map(|device| Some((device, state.enrolled_node(device)?.transport_pin)))
                .collect()
        })
        .unwrap_or_default()
    }

    /// Whether this node's committed state lists `device` as an enrolled
    /// member that has not been removed and is not being removed. Only such
    /// a device is synced with or believed about other members.
    pub fn is_member(&self, device: DeviceId) -> bool {
        self.with_state(|state| state.is_active_member(device))
            .unwrap_or(false)
    }

    /// Whether this node's committed state lists `device` as an enrolled
    /// voting member.
    pub fn is_voter(&self, device: DeviceId) -> bool {
        self.with_state(|state| state.votes(device))
            .unwrap_or(false)
    }

    /// Whether `reporters` constitute quorum-confirmed proof that this device
    /// was removed from the vault:
    /// - Never confirmed before genesis or when this device is the sole voter.
    /// - Only committed enrolled voters (never non-voters, learners, or
    ///   unregistered peers) are counted.
    /// - If this device already applied a committed `ProposeChange::Remove`
    ///   for itself, one remaining enrolled voter suffices; otherwise a
    ///   strict majority of committed enrolled voters must report removal.
    pub fn removal_confirmed(&self, reporters: &BTreeSet<DeviceId>) -> bool {
        self.with_state(|state| {
            if state.epoch == 0 {
                return false;
            }
            if state.removed.contains_key(&self.self_device) {
                return true;
            }
            let enrolled_voters: BTreeSet<DeviceId> = state
                .voters()
                .into_iter()
                .filter(|device| state.votes(*device))
                .collect();
            if enrolled_voters.is_empty()
                || (enrolled_voters.len() == 1 && enrolled_voters.contains(&self.self_device))
            {
                return false;
            }
            let confirmed = reporters
                .iter()
                .filter(|device| **device != self.self_device && enrolled_voters.contains(device))
                .count();
            let pending_self_removal = state.pending.as_ref().is_some_and(|pending| {
                matches!(
                    &pending.change,
                    crate::MembershipChange::Remove { device, .. } if *device == self.self_device
                )
            });
            if pending_self_removal {
                confirmed >= 1
            } else {
                confirmed > enrolled_voters.len() / 2
            }
        })
        .unwrap_or(false)
    }

    /// The removed device that had the certificate with this pin, if any.
    /// A removed device is never served; a transport may still complete a
    /// handshake with it to tell it that it was removed.
    pub fn removed_device_for_pin(&self, pin: &[u8; 32]) -> Option<DeviceId> {
        self.with_state(|state| {
            state
                .removed_pins
                .iter()
                .find(|(_, known)| *known == pin)
                .map(|(device, _)| *device)
        })
        .flatten()
    }

    /// Every device this node accepts, with its pin.
    pub fn pins(&self) -> BTreeMap<DeviceId, [u8; 32]> {
        let effective = self.metrics.borrow().membership_config.clone();
        let introduced: Vec<(DeviceId, [u8; 32], Option<DeviceId>)> = self
            .introduced
            .lock()
            .map(|introduced| {
                introduced
                    .entries
                    .iter()
                    .map(|(&device, &(pin, source))| (device, pin, source))
                    .collect()
            })
            .unwrap_or_default();
        let mut pins = BTreeMap::new();
        let read = self.with_state(|state| {
            if state.epoch == 0 {
                // Before genesis is applied (initial bootstrap or brand-new
                // joiner), accept nodes from membership alongside pending and
                // introduced peers.
                pins.extend(
                    effective
                        .membership()
                        .nodes()
                        .map(|(device, node)| (*device, node.transport_pin)),
                );
                pins.extend(
                    state
                        .membership
                        .membership()
                        .nodes()
                        .map(|(device, node)| (*device, node.transport_pin)),
                );
            } else {
                // Once founded, transport pins for enrolled members follow
                // signed enrollment records exclusively, never unsigned Raft
                // membership entries.
                pins.extend(
                    state
                        .enrolled_node_map()
                        .iter()
                        .map(|(device, node)| (*device, node.transport_pin)),
                );
            }
            if let Some(pending) = state.pending.as_ref().filter(|pending| !pending.cancelled) {
                if let crate::MembershipChange::Enroll { device, node, .. } = &pending.change {
                    pins.insert(*device, node.transport_pin);
                }
            }
            // What the log records overrides what a member said, for a
            // device and for a certificate alike.
            let recorded: BTreeSet<[u8; 32]> = pins.values().copied().collect();
            for (device, pin, source) in introduced {
                // A removed member's word no longer counts.
                if source.is_some_and(|member| state.removed.contains_key(&member)) {
                    continue;
                }
                if !recorded.contains(&pin) {
                    pins.entry(device).or_insert(pin);
                }
            }
            pins.retain(|device, _| !state.removed.contains_key(device));
        });
        // Without the state, removals cannot be ruled out: accept no one.
        if read.is_none() {
            pins.clear();
        }
        pins
    }

    /// The device that presents the certificate with this pin, if exactly
    /// one accepted device does.
    pub fn device_for_pin(&self, pin: &[u8; 32]) -> Option<DeviceId> {
        let pins = self.pins();
        let mut matching = pins.iter().filter(|(_, known)| *known == pin);
        let (device, _) = matching.next()?;
        matching.next().is_none().then_some(*device)
    }

    /// Accepts `devices` on a member's word, until this node's own log
    /// names them. Call only with pins that came from a member over an
    /// authenticated channel: the signed enrollment grant, or a connection
    /// to a device for which [`Directory::is_member`] holds. What the log
    /// records wins: an introduction neither replaces a recorded device's
    /// pin nor claims a recorded pin for another device.
    pub fn introduce(&self, devices: impl IntoIterator<Item = (DeviceId, [u8; 32])>) {
        self.introduce_from(None, devices);
    }

    /// As [`Directory::introduce`], attributed to `source` (`None` for a
    /// signed enrollment grant, `Some(member)` for a peer's opening roster).
    ///
    /// Stale introductions for devices already recorded or removed in
    /// committed state are pruned first, and each peer `source` is capped at
    /// [`MAX_INTRODUCED_PER_SOURCE`] entries with FIFO eviction within its
    /// own quota so one compromised member cannot evict honest introductions.
    pub fn introduce_from(
        &self,
        source: Option<DeviceId>,
        devices: impl IntoIterator<Item = (DeviceId, [u8; 32])>,
    ) {
        let (known_devices, removed_devices, recorded_pins, voters) = self
            .with_state(|state| {
                let voters: BTreeSet<DeviceId> = state
                    .members()
                    .into_iter()
                    .filter(|member| state.votes(*member))
                    .collect();
                let mut known = BTreeSet::new();
                let mut pins = BTreeSet::new();
                if state.epoch == 0 {
                    for (device, node) in state.membership.membership().nodes() {
                        known.insert(*device);
                        pins.insert(node.transport_pin);
                    }
                } else {
                    for (device, node) in state.enrolled_node_map() {
                        known.insert(*device);
                        pins.insert(node.transport_pin);
                    }
                }
                if let Some(pending) = state.pending.as_ref().filter(|pending| !pending.cancelled) {
                    if let crate::MembershipChange::Enroll { device, node, .. } = &pending.change {
                        known.insert(*device);
                        pins.insert(node.transport_pin);
                    }
                }
                let removed: BTreeSet<DeviceId> = state.removed.keys().copied().collect();
                pins.extend(state.removed_pins.values().copied());
                (known, removed, pins, voters)
            })
            .unwrap_or_default();
        // Whose word on a device is taken over another's: the signed grant's
        // over anyone's, and a voter's over a member's without a vote, whose
        // word lets a device drive no replication (see `may_replicate`).
        let outranks = |said: Option<DeviceId>, before: Option<DeviceId>| {
            said.is_none()
                || said == before
                || (said.is_some_and(|member| voters.contains(&member))
                    && before.is_some_and(|member| !voters.contains(&member)))
        };

        let Ok(mut introduced) = self.introduced.lock() else {
            return;
        };

        let Introduced { entries, order } = &mut *introduced;
        // Prune entries already recorded or removed in committed state.
        let mut pruned = false;
        entries.retain(|device, (pin, source)| {
            let keep = !known_devices.contains(device)
                && !removed_devices.contains(device)
                && !recorded_pins.contains(pin)
                && !source.is_some_and(|member| removed_devices.contains(&member));
            if !keep {
                pruned = true;
            }
            keep
        });
        if pruned {
            order.retain(|device| entries.contains_key(device));
        }

        for (device, pin) in devices {
            if known_devices.contains(&device)
                || removed_devices.contains(&device)
                || recorded_pins.contains(&pin)
            {
                continue;
            }
            if let Some((existing_pin, existing_source)) = entries.get_mut(&device) {
                if outranks(source, *existing_source) {
                    *existing_pin = pin;
                    *existing_source = source;
                }
                continue;
            }
            if source.is_some() {
                let count = entries
                    .values()
                    .filter(|(_, owner)| *owner == source)
                    .count();
                if count >= MAX_INTRODUCED_PER_SOURCE {
                    if let Some(pos) = order
                        .iter()
                        .position(|id| entries.get(id).is_some_and(|(_, owner)| *owner == source))
                    {
                        if let Some(evicted) = order.remove(pos) {
                            entries.remove(&evicted);
                        }
                    }
                }
            }
            if entries.len() >= MAX_INTRODUCED {
                let evict_pos = if source.is_some() {
                    order
                        .iter()
                        .position(|id| entries.get(id).is_some_and(|(_, owner)| *owner == source))
                        .or_else(|| {
                            order.iter().position(|id| {
                                entries.get(id).is_some_and(|(_, owner)| owner.is_some())
                            })
                        })
                } else {
                    order
                        .iter()
                        .position(|id| entries.get(id).is_some_and(|(_, owner)| owner.is_some()))
                        .or(Some(0))
                };
                let Some(pos) = evict_pos else {
                    continue;
                };
                if let Some(evicted) = order.remove(pos) {
                    entries.remove(&evicted);
                }
            }
            entries.insert(device, (pin, source));
            order.push_back(device);
        }
    }
}

#[derive(Default)]
struct RouterState {
    nodes: BTreeMap<DeviceId, (Raft<ControlConfig>, Directory)>,
    isolated: BTreeSet<DeviceId>,
}

/// In-process delivery between nodes, with partitions.
#[derive(Clone, Default)]
pub struct Router {
    state: Arc<Mutex<RouterState>>,
}

impl Router {
    pub fn register(&self, node: &crate::ControlNode) {
        if let Ok(mut state) = self.state.lock() {
            state
                .nodes
                .insert(node.device(), (node.raft().clone(), node.directory()));
        }
    }

    pub fn unregister(&self, device: DeviceId) {
        if let Ok(mut state) = self.state.lock() {
            state.nodes.remove(&device);
        }
    }

    /// Cuts `device` off from every other node, in both directions.
    pub fn isolate(&self, device: DeviceId) {
        if let Ok(mut state) = self.state.lock() {
            state.isolated.insert(device);
        }
    }

    pub fn heal(&self, device: DeviceId) {
        if let Ok(mut state) = self.state.lock() {
            state.isolated.remove(&device);
        }
    }

    /// `device`'s way to reach the others: every RPC it sends is
    /// authenticated as it.
    pub fn dialer(&self, device: DeviceId) -> RouterDialer {
        RouterDialer {
            router: self.clone(),
            from: device,
        }
    }

    fn target(
        &self,
        from: DeviceId,
        to: DeviceId,
    ) -> Result<(Raft<ControlConfig>, Directory), LinkError> {
        let disconnected = || LinkError::Unreachable(format!("device {to} is disconnected"));
        let state = self.state.lock().map_err(|_| disconnected())?;
        if state.isolated.contains(&from) || state.isolated.contains(&to) {
            return Err(disconnected());
        }
        state.nodes.get(&to).cloned().ok_or_else(disconnected)
    }
}

pub struct RouterDialer {
    router: Router,
    from: DeviceId,
}

impl Dialer for RouterDialer {
    type Link = RouterLink;

    fn link(&self, target: DeviceId, _node: &DeviceNode) -> RouterLink {
        RouterLink {
            router: self.router.clone(),
            from: self.from,
            to: target,
        }
    }
}

pub struct RouterLink {
    router: Router,
    from: DeviceId,
    to: DeviceId,
}

impl Link for RouterLink {
    async fn call(&mut self, rpc: ControlRpc, ttl: Duration) -> Result<ControlReply, LinkError> {
        // As a transport whose frames are no larger than this would.
        if !json_within(&rpc, MAX_RPC_BYTES) {
            return Err(LinkError::Failed("the RPC is larger than a frame".into()));
        }
        let (raft, directory) = self.router.target(self.from, self.to)?;
        Ok(serve(&raft, &directory, self.from, rpc, ttl).await)
    }
}

#[cfg(test)]
#[path = "network_tests.rs"]
mod tests;
