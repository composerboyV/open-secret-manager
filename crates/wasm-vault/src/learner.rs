#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only

//! Pure-Rust, zero-SQLite, sans-IO non-voting Raft learner (`OpenRaft 0.9.25`
//! wire-compatible) and control-plane state machine for Track 2 standalone
//! browser vaults.
//!
//! Interoperates byte-for-byte with `osm-vault-membership` (`ControlRpc`,
//! `ControlReply`, `ControlState`, `SignedRequest`) and `osm-vault-peer`
//! (`control::reconcile`, `Joiner::finish_enrollment`).
//!
//! Security properties:
//! - Strictly non-voting learner: never grants Raft votes, never proposes
//!   changes, never accepts remote `InstallSnapshot` RPCs, and rejects any
//!   enrollment that marks the browser as a voter.
//! - Full cryptographic signature tracing (`Traced`) before authorizing
//!   authors, revoking devices, or installing epoch keys.
//! - Mandatory hybrid post-quantum `OSK2` (`ML-KEM-768 + X25519`) epoch-key
//!   unwrapping; classical `OSK1` downgrades are rejected.
//! - Persists inside `StandaloneVault::encrypted_network_state` sealed under
//!   the vault's AEAD `root_key` (unreadable while locked).

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use ed25519_dalek::{Signature, VerifyingKey};
use osm_vault_core::{
    epoch_key_check, EnrollmentMaterial, StandaloneVault, CONTROL_SIGNATURE_DOMAIN,
};
use osm_vault_sync::{
    open_epoch_key_hybrid, EpochKeyEnvelope, HpkePublicKey, PqRecipientPublicKey, RecipientKeyPair,
    VaultId,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::pairing_wire::{ChallengedPairingJoiner, EnrollmentGrant, MemberContact, MAX_CONTACTS};

/// Maximum control-plane RPC JSON payload (matches `osm_vault_membership::MAX_RPC_BYTES`).
pub const MAX_RPC_BYTES: usize = 2 * 1024 * 1024 + 64 * 1024;
/// Maximum persisted log entries kept in the learner (bounds fixed WASM heap).
const MAX_LOG_ENTRIES: usize = 65_536;
const REMEMBERED_REQUESTS: usize = 4096;
const MAX_EPOCH: u64 = 1 << 32;
const MAX_EPOCHS: usize = 1024;
const MAX_AUTHORS: usize = 10_000;
const MAX_INTRODUCED: usize = 256;
const MAX_INTRODUCED_PER_SOURCE: usize = 64;

const REQUEST_DOMAIN: &[u8] = b"osm-control-request-v2\0";
pub const LEARNER_NETWORK_STATE_VERSION: u32 = 1;

pub type DeviceId = u128;

pub fn device_id_from_bytes(bytes: [u8; 16]) -> DeviceId {
    u128::from_be_bytes(bytes)
}

pub fn device_id_to_bytes(device: DeviceId) -> [u8; 16] {
    device.to_be_bytes()
}

// -----------------------------------------------------------------------------
// OpenRaft 0.9.25 exact JSON wire types (default features, no single-term-leader)
// -----------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct LeaderId {
    pub term: u64,
    pub node_id: DeviceId,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Vote {
    pub leader_id: LeaderId,
    pub committed: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct LogId {
    pub leader_id: LeaderId,
    pub index: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceNode {
    pub public_key: [u8; 32],
    pub transport_pin: [u8; 32],
    pub recipient_key: [u8; 32],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_recipient_key: Option<Vec<u8>>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Membership {
    pub configs: Vec<BTreeSet<DeviceId>>,
    pub nodes: BTreeMap<DeviceId, DeviceNode>,
}

impl Membership {
    pub fn voter_ids(&self) -> impl Iterator<Item = DeviceId> + '_ {
        let mut seen = BTreeSet::new();
        for cfg in &self.configs {
            seen.extend(cfg.iter().copied());
        }
        seen.into_iter()
    }

    pub fn get_node(&self, device: &DeviceId) -> Option<&DeviceNode> {
        self.nodes.get(device)
    }

    pub fn is_uniform(&self) -> bool {
        self.configs.len() == 1
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredMembership {
    pub log_id: Option<LogId>,
    pub membership: Membership,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rotation {
    pub epoch: u64,
    pub check: [u8; 32],
    pub envelopes: Vec<(DeviceId, Vec<u8>)>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MembershipChange {
    Enroll {
        device: DeviceId,
        node: DeviceNode,
        #[serde(default = "yes", skip_serializing_if = "is_yes")]
        votes: bool,
    },
    Remove {
        device: DeviceId,
        rotation: Rotation,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ControlRequest {
    Genesis {
        epoch: u64,
        checks: Vec<[u8; 32]>,
        authors: Vec<(DeviceId, [u8; 32])>,
    },
    ProposeChange(MembershipChange),
    CancelEnrollment {
        request_id: [u8; 16],
    },
    GrantKeys {
        device: DeviceId,
        envelopes: Vec<Vec<u8>>,
    },
    RegisterPqKey {
        pq_recipient_key: Vec<u8>,
    },
    RotateKey {
        rotation: Rotation,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedRequest {
    pub request_id: [u8; 16],
    pub requester: DeviceId,
    pub request: ControlRequest,
    pub signature: Vec<u8>,
}

impl SignedRequest {
    pub fn signed_message(&self, vault_id: &[u8; 32]) -> Vec<u8> {
        let mut message = REQUEST_DOMAIN.to_vec();
        message.extend_from_slice(vault_id);
        message.extend_from_slice(&self.request_id);
        message.extend_from_slice(&self.requester.to_be_bytes());
        match &self.request {
            ControlRequest::Genesis {
                epoch,
                checks,
                authors,
            } => {
                message.push(1);
                message.extend_from_slice(&epoch.to_be_bytes());
                push_len(&mut message, checks.len());
                for check in checks {
                    message.extend_from_slice(check);
                }
                push_len(&mut message, authors.len());
                for (device, public_key) in authors {
                    message.extend_from_slice(&device.to_be_bytes());
                    message.extend_from_slice(public_key);
                }
            }
            ControlRequest::ProposeChange(MembershipChange::Enroll {
                device,
                node,
                votes,
            }) => match &node.pq_recipient_key {
                None => {
                    message.push(if *votes { 2 } else { 6 });
                    message.extend_from_slice(&device.to_be_bytes());
                    message.extend_from_slice(&node.public_key);
                    message.extend_from_slice(&node.transport_pin);
                    message.extend_from_slice(&node.recipient_key);
                }
                Some(pq_key) => {
                    message.push(if *votes { 7 } else { 8 });
                    message.extend_from_slice(&device.to_be_bytes());
                    message.extend_from_slice(&node.public_key);
                    message.extend_from_slice(&node.transport_pin);
                    message.extend_from_slice(&node.recipient_key);
                    push_bytes(&mut message, pq_key);
                }
            },
            ControlRequest::ProposeChange(MembershipChange::Remove { device, rotation }) => {
                message.push(3);
                message.extend_from_slice(&device.to_be_bytes());
                message.extend_from_slice(&rotation.epoch.to_be_bytes());
                message.extend_from_slice(&rotation.check);
                push_len(&mut message, rotation.envelopes.len());
                for (recipient, envelope) in &rotation.envelopes {
                    message.extend_from_slice(&recipient.to_be_bytes());
                    push_bytes(&mut message, envelope);
                }
            }
            ControlRequest::CancelEnrollment { request_id } => {
                message.push(4);
                message.extend_from_slice(request_id);
            }
            ControlRequest::GrantKeys { device, envelopes } => {
                message.push(5);
                message.extend_from_slice(&device.to_be_bytes());
                push_len(&mut message, envelopes.len());
                for envelope in envelopes {
                    push_bytes(&mut message, envelope);
                }
            }
            ControlRequest::RegisterPqKey { pq_recipient_key } => {
                message.push(9);
                push_bytes(&mut message, pq_recipient_key);
            }
            ControlRequest::RotateKey { rotation } => {
                message.push(10);
                message.extend_from_slice(&rotation.epoch.to_be_bytes());
                message.extend_from_slice(&rotation.check);
                push_len(&mut message, rotation.envelopes.len());
                for (recipient, envelope) in &rotation.envelopes {
                    message.extend_from_slice(&recipient.to_be_bytes());
                    push_bytes(&mut message, envelope);
                }
            }
        }
        message
    }

    pub fn verify(&self, vault_id: &[u8; 32], public_key: &[u8; 32]) -> bool {
        let Ok(key) = VerifyingKey::from_bytes(public_key) else {
            return false;
        };
        let Ok(signature) = Signature::from_slice(&self.signature) else {
            return false;
        };
        let mut signed = CONTROL_SIGNATURE_DOMAIN.to_vec();
        signed.extend_from_slice(&self.signed_message(vault_id));
        key.verify_strict(&signed, &signature).is_ok()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ControlEntry {
    Request(SignedRequest),
    Complete { request_id: [u8; 16] },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum EntryPayload {
    Blank,
    Normal(ControlEntry),
    Membership(Membership),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub log_id: LogId,
    pub payload: EntryPayload,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AppendEntriesRequest {
    pub vote: Vote,
    pub prev_log_id: Option<LogId>,
    pub entries: Vec<Entry>,
    pub leader_commit: Option<LogId>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AppendEntriesResponse {
    Success,
    PartialSuccess(Option<LogId>),
    Conflict,
    HigherVote(Vote),
}

#[derive(Debug, Serialize, Deserialize)]
pub enum ControlRpc {
    AppendEntries(AppendEntriesRequest),
    Vote(serde_json::Value),
    InstallSnapshot(serde_json::Value),
    Submit(serde_json::Value),
}

#[derive(Debug, Serialize, Deserialize)]
pub enum ControlReply {
    AppendEntries(Result<AppendEntriesResponse, serde_json::Value>),
    Refused,
}

// -----------------------------------------------------------------------------
// Deterministic ControlState (exact mirror of `osm-vault-membership/src/state.rs`)
// -----------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Rejection {
    Unauthorized,
    BadSignature,
    NotInitialized,
    ChangeInProgress,
    NotPending,
    InvalidChange(String),
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Outcome {
    #[default]
    Recorded,
    Accepted,
    AlreadyApplied(Box<Outcome>),
    Rejected(Rejection),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingChange {
    pub request_id: [u8; 16],
    pub requester: DeviceId,
    pub change: MembershipChange,
    pub target_voters: BTreeSet<DeviceId>,
    pub cancelled: bool,
    pub removed_pin: Option<[u8; 32]>,
    pub signature: Vec<u8>,
}

impl PendingChange {
    pub fn subject(&self) -> DeviceId {
        match &self.change {
            MembershipChange::Enroll { device, .. } | MembershipChange::Remove { device, .. } => {
                *device
            }
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct ControlState {
    pub vault_id: [u8; 32],
    pub last_applied: Option<LogId>,
    pub membership: StoredMembership,
    pub pending: Option<PendingChange>,
    pub applied_requests: VecDeque<([u8; 16], Outcome)>,
    pub epoch: u64,
    pub epoch_checks: BTreeMap<u64, [u8; 32]>,
    pub authors: BTreeMap<DeviceId, [u8; 32]>,
    pub removed: BTreeMap<DeviceId, DeviceId>,
    pub removed_pins: BTreeMap<DeviceId, [u8; 32]>,
    pub keys_held: BTreeMap<DeviceId, BTreeSet<u64>>,
    pub envelopes: BTreeMap<DeviceId, BTreeMap<u64, Vec<u8>>>,
    pub without_vote: BTreeSet<DeviceId>,
    pub enrolled_nodes: BTreeMap<DeviceId, DeviceNode>,
    pub cancelled_enrollments: BTreeSet<[u8; 16]>,
    pub genesis_request: Option<SignedRequest>,
    pub enrollment_requests: BTreeMap<DeviceId, SignedRequest>,
    pub removal_requests: BTreeMap<u64, SignedRequest>,
    pub pq_key_requests: BTreeMap<DeviceId, SignedRequest>,
    pub rotation_requests: BTreeMap<u64, SignedRequest>,
    pub enrollment_authority: BTreeMap<DeviceId, [u8; 32]>,
    pub accepted_changes: BTreeMap<[u8; 16], [u8; 32]>,
}

fn change_of(request: &ControlRequest) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(b"osm-request-change-v1\0");
    match request {
        ControlRequest::Genesis { .. } => digest.update([1]),
        ControlRequest::ProposeChange(MembershipChange::Enroll {
            device,
            node,
            votes,
        }) => {
            digest.update([2]);
            digest.update(device.to_be_bytes());
            digest.update(node.public_key);
            digest.update(node.transport_pin);
            digest.update(node.recipient_key);
            digest.update([u8::from(*votes)]);
            if let Some(pq_key) = &node.pq_recipient_key {
                digest.update([1]);
                digest.update((pq_key.len() as u64).to_be_bytes());
                digest.update(pq_key);
            }
        }
        ControlRequest::ProposeChange(MembershipChange::Remove { device, rotation }) => {
            digest.update([3]);
            digest.update(device.to_be_bytes());
            digest.update(rotation.epoch.to_be_bytes());
        }
        ControlRequest::CancelEnrollment { request_id } => {
            digest.update([4]);
            digest.update(request_id);
        }
        ControlRequest::GrantKeys { device, envelopes } => {
            digest.update([5]);
            digest.update(device.to_be_bytes());
            digest.update((envelopes.len() as u64).to_be_bytes());
        }
        ControlRequest::RegisterPqKey { pq_recipient_key } => {
            digest.update([6]);
            digest.update((pq_recipient_key.len() as u64).to_be_bytes());
            digest.update(pq_recipient_key);
        }
        ControlRequest::RotateKey { rotation } => {
            digest.update([7]);
            digest.update(rotation.epoch.to_be_bytes());
        }
    }
    digest.finalize().into()
}

impl ControlState {
    pub fn new(vault_id: [u8; 32]) -> Self {
        Self {
            vault_id,
            ..Self::default()
        }
    }

    pub fn voters(&self) -> BTreeSet<DeviceId> {
        self.membership.membership.voter_ids().collect()
    }

    pub fn is_uniform(&self) -> bool {
        self.membership.membership.is_uniform()
    }

    pub fn node(&self, device: DeviceId) -> Option<&DeviceNode> {
        self.membership.membership.get_node(&device)
    }

    pub fn enrolled_node(&self, device: DeviceId) -> Option<&DeviceNode> {
        self.enrolled_nodes.get(&device)
    }

    pub fn enrollment_authority(&self, device: DeviceId) -> Option<[u8; 32]> {
        self.enrollment_authority.get(&device).copied()
    }

    pub fn authority_digest(&self, joiner: DeviceId) -> [u8; 32] {
        let mut digest = Sha256::new();
        digest.update(b"osm-pairing-authority-v1\0");
        digest.update(self.vault_id);
        digest.update(self.epoch.to_be_bytes());
        digest.update((self.epoch_checks.len() as u64).to_be_bytes());
        for (epoch, check) in &self.epoch_checks {
            digest.update(epoch.to_be_bytes());
            digest.update(check);
        }
        let authors: Vec<_> = self
            .authors
            .iter()
            .filter(|(device, _)| **device != joiner)
            .collect();
        digest.update((authors.len() as u64).to_be_bytes());
        for (device, key) in authors {
            digest.update(device.to_be_bytes());
            digest.update(key);
        }
        let enrolled: Vec<_> = self
            .enrolled_nodes
            .iter()
            .filter(|(device, _)| **device != joiner)
            .collect();
        digest.update((enrolled.len() as u64).to_be_bytes());
        for (device, node) in &enrolled {
            digest.update(device.to_be_bytes());
            digest.update(node.public_key);
            digest.update(node.transport_pin);
            digest.update(node.recipient_key);
        }
        digest.update((self.removed.len() as u64).to_be_bytes());
        for (device, remover) in &self.removed {
            digest.update(device.to_be_bytes());
            digest.update(remover.to_be_bytes());
        }
        let pq_enrolled: Vec<(DeviceId, &[u8])> = enrolled
            .iter()
            .filter_map(|(device, node)| {
                node.pq_recipient_key
                    .as_deref()
                    .map(|pq_key| (**device, pq_key))
            })
            .collect();
        if !pq_enrolled.is_empty() {
            digest.update(b"osm-pairing-authority-pq-v1\0");
            digest.update((pq_enrolled.len() as u64).to_be_bytes());
            for (device, pq_key) in pq_enrolled {
                digest.update(device.to_be_bytes());
                digest.update((pq_key.len() as u64).to_be_bytes());
                digest.update(pq_key);
            }
        }
        digest.finalize().into()
    }

    pub fn is_enrolled(&self, device: DeviceId) -> bool {
        let in_membership = if self.without_vote.contains(&device) {
            self.node(device).is_some()
        } else {
            self.voters().contains(&device)
        };
        in_membership
            && !self.removed.contains_key(&device)
            && self
                .enrolled_node(device)
                .is_some_and(|node| self.authors.get(&device) == Some(&node.public_key))
    }

    pub fn names(&self, device: DeviceId) -> bool {
        self.enrolled_nodes.contains_key(&device)
            || self.node(device).is_some()
            || self.removed.contains_key(&device)
            || self
                .pending
                .as_ref()
                .is_some_and(|pending| pending.subject() == device)
    }

    pub fn votes(&self, device: DeviceId) -> bool {
        self.is_enrolled(device) && self.voters().contains(&device)
    }

    pub fn members(&self) -> BTreeSet<DeviceId> {
        self.membership
            .membership
            .nodes
            .keys()
            .copied()
            .filter(|device| self.is_enrolled(*device))
            .collect()
    }

    pub fn outcome_of(&self, request_id: &[u8; 16]) -> Option<&Outcome> {
        self.applied_requests
            .iter()
            .find(|(id, _)| id == request_id)
            .map(|(_, outcome)| outcome)
    }

    pub fn accepted_as(&self, request: &SignedRequest) -> Option<bool> {
        self.outcome_of(&request.request_id)?;
        Some(self.accepted_changes.get(&request.request_id) == Some(&change_of(&request.request)))
    }

    pub fn missing_epochs(&self, device: DeviceId) -> Vec<u64> {
        if !self.voters().contains(&device) && !self.without_vote.contains(&device) {
            return Vec::new();
        }
        let held = self.keys_held.get(&device);
        (1..=self.epoch)
            .filter(|epoch| !held.is_some_and(|held| held.contains(epoch)))
            .collect()
    }

    pub fn is_active_member(&self, device: DeviceId) -> bool {
        self.is_enrolled(device)
            && !self.removed.contains_key(&device)
            && !self.pending.as_ref().is_some_and(|pending| {
                matches!(
                    &pending.change,
                    MembershipChange::Remove { device: leaving, .. } if *leaving == device
                )
            })
    }

    pub fn is_settled_member(&self, device: DeviceId) -> bool {
        self.is_uniform()
            && self.is_enrolled(device)
            && self
                .pending
                .as_ref()
                .is_none_or(|pending| pending.subject() != device)
    }

    pub fn apply(&mut self, log_id: LogId, payload: &EntryPayload) -> Outcome {
        self.last_applied = Some(log_id);
        match payload {
            EntryPayload::Blank => Outcome::Recorded,
            EntryPayload::Membership(membership) => {
                self.membership = StoredMembership {
                    log_id: Some(log_id),
                    membership: membership.clone(),
                };
                Outcome::Recorded
            }
            EntryPayload::Normal(ControlEntry::Request(request)) => self.apply_request(request),
            EntryPayload::Normal(ControlEntry::Complete { request_id }) => {
                self.complete(request_id)
            }
        }
    }

    fn apply_request(&mut self, signed: &SignedRequest) -> Outcome {
        if matches!(
            signed.request,
            ControlRequest::ProposeChange(MembershipChange::Enroll { .. })
        ) && self.cancelled_enrollments.contains(&signed.request_id)
        {
            return Outcome::Rejected(Rejection::InvalidChange("enrollment was cancelled".into()));
        }
        if let Some(earlier) = self.outcome_of(&signed.request_id) {
            if self.accepted_as(signed) == Some(true) {
                return Outcome::AlreadyApplied(Box::new(earlier.clone()));
            }
            return Outcome::Rejected(Rejection::InvalidChange(
                "another request was accepted under this request's ID".into(),
            ));
        }
        let outcome = self.decide(signed);
        if outcome == Outcome::Accepted {
            if self.applied_requests.len() == REMEMBERED_REQUESTS {
                if let Some((forgotten, _)) = self.applied_requests.pop_front() {
                    self.accepted_changes.remove(&forgotten);
                }
            }
            self.applied_requests
                .push_back((signed.request_id, outcome.clone()));
            self.accepted_changes
                .insert(signed.request_id, change_of(&signed.request));
        }
        outcome
    }

    fn requester_key(&self, requester: DeviceId) -> Option<[u8; 32]> {
        if self.epoch == 0 {
            if !self.voters().contains(&requester) {
                return None;
            }
            self.node(requester).map(|node| node.public_key)
        } else {
            if !self.is_enrolled(requester) {
                return None;
            }
            self.enrolled_node(requester).map(|node| node.public_key)
        }
    }

    fn decide(&mut self, signed: &SignedRequest) -> Outcome {
        let Some(requester_key) = self.requester_key(signed.requester) else {
            return Outcome::Rejected(Rejection::Unauthorized);
        };
        if !signed.verify(&self.vault_id, &requester_key) {
            return Outcome::Rejected(Rejection::BadSignature);
        }
        let result = match &signed.request {
            ControlRequest::Genesis {
                epoch,
                checks,
                authors,
            } => self
                .genesis(signed.requester, *epoch, checks, authors)
                .map(|()| self.genesis_request = Some(signed.clone())),
            _ if self.epoch == 0 => Err(Rejection::NotInitialized),
            ControlRequest::ProposeChange(change) => self.propose(signed, change),
            ControlRequest::CancelEnrollment { request_id } => self.cancel(request_id),
            ControlRequest::GrantKeys { device, envelopes } => self.grant(*device, envelopes),
            ControlRequest::RegisterPqKey { pq_recipient_key } => {
                self.register_pq_key(signed, pq_recipient_key)
            }
            ControlRequest::RotateKey { rotation } => self.rotate_key(signed, rotation),
        };
        match result {
            Ok(()) => Outcome::Accepted,
            Err(rejection) => Outcome::Rejected(rejection),
        }
    }

    fn genesis(
        &mut self,
        founder: DeviceId,
        epoch: u64,
        checks: &[[u8; 32]],
        authors: &[(DeviceId, [u8; 32])],
    ) -> Result<(), Rejection> {
        if self.epoch != 0 {
            return Err(invalid("the control plane is already founded"));
        }
        if epoch == 0 || epoch as usize > MAX_EPOCHS || checks.len() as u64 != epoch {
            return Err(invalid("genesis needs a check for every epoch"));
        }
        if authors.len() > MAX_AUTHORS {
            return Err(invalid("too many authors"));
        }
        let mut author_keys = BTreeMap::new();
        for (device, public_key) in authors {
            if VerifyingKey::from_bytes(public_key).is_err()
                || author_keys.insert(*device, *public_key).is_some()
            {
                return Err(invalid("invalid author list"));
            }
        }
        let mut enrolled = BTreeMap::new();
        for voter in self.voters() {
            let Some(node) = self.node(voter) else {
                return Err(invalid("a voter has no node record"));
            };
            if node.pq_recipient_key.is_some() {
                return Err(invalid(
                    "post-quantum recipient keys must be registered by a signed request",
                ));
            }
            match author_keys.get(&voter) {
                Some(listed) if *listed != node.public_key => {
                    return Err(invalid("an author's key differs from its voter key"));
                }
                Some(_) => {}
                None => {
                    author_keys.insert(voter, node.public_key);
                }
            }
            enrolled.insert(voter, node.clone());
        }
        self.epoch = epoch;
        self.epoch_checks = (1..=epoch).zip(checks.iter().copied()).collect();
        self.authors = author_keys;
        self.enrolled_nodes = enrolled;
        self.keys_held.insert(founder, (1..=epoch).collect());
        Ok(())
    }

    fn propose(
        &mut self,
        signed: &SignedRequest,
        change: &MembershipChange,
    ) -> Result<(), Rejection> {
        if self.pending.is_some() {
            return Err(Rejection::ChangeInProgress);
        }
        let mut target = self.voters();
        match change {
            MembershipChange::Enroll {
                device,
                node,
                votes,
            } => {
                if self.removed.contains_key(device) {
                    return Err(invalid("a removed device cannot rejoin"));
                }
                if target.contains(device) || self.is_enrolled(*device) {
                    return Err(invalid("device is already a member"));
                }
                if *votes {
                    target.insert(*device);
                }
                if self
                    .authors
                    .get(device)
                    .is_some_and(|key| *key != node.public_key)
                {
                    return Err(invalid("device is an author with a different key"));
                }
                if VerifyingKey::from_bytes(&node.public_key).is_err()
                    || HpkePublicKey::from_bytes(node.recipient_key).is_err()
                    || node
                        .pq_recipient_key
                        .as_deref()
                        .is_some_and(|key| PqRecipientPublicKey::from_bytes(key).is_err())
                {
                    return Err(invalid("invalid device keys"));
                }
                if self.enrolled_nodes.iter().any(|(known, recorded)| {
                    known != device && recorded.transport_pin == node.transport_pin
                }) || self
                    .membership
                    .membership
                    .nodes
                    .iter()
                    .any(|(known, recorded)| {
                        known != device && recorded.transport_pin == node.transport_pin
                    })
                {
                    return Err(invalid(
                        "the transport certificate belongs to another device",
                    ));
                }
            }
            MembershipChange::Remove { device, rotation } => {
                if *device == signed.requester {
                    return Err(invalid("a device cannot remove itself"));
                }
                if !target.remove(device) && !self.is_enrolled(*device) {
                    return Err(invalid("device is not a member"));
                }
                if target.is_empty() {
                    return Err(invalid("the only device that votes cannot be removed"));
                }
                let remaining = target
                    .iter()
                    .copied()
                    .chain(self.without_vote.iter().copied())
                    .filter(|member| member != device && self.is_enrolled(*member))
                    .collect();
                self.check_rotation(rotation, &remaining)?;
            }
        }
        let removed_pin = match change {
            MembershipChange::Remove { device, .. } => self
                .enrolled_node(*device)
                .or_else(|| self.node(*device))
                .map(|node| node.transport_pin),
            MembershipChange::Enroll { device, .. } => {
                let authority = self.authority_digest(*device);
                self.enrollment_authority.insert(*device, authority);
                None
            }
        };
        self.pending = Some(PendingChange {
            request_id: signed.request_id,
            requester: signed.requester,
            change: change.clone(),
            target_voters: target,
            cancelled: false,
            removed_pin,
            signature: signed.signature.clone(),
        });
        Ok(())
    }

    fn check_rotation(
        &self,
        rotation: &Rotation,
        remaining: &BTreeSet<DeviceId>,
    ) -> Result<(), Rejection> {
        if rotation.epoch != self.epoch + 1 || rotation.epoch > MAX_EPOCH {
            return Err(invalid("a removal must introduce the next epoch"));
        }
        let recipients: BTreeSet<DeviceId> = rotation
            .envelopes
            .iter()
            .map(|(device, _)| *device)
            .collect();
        if recipients.len() != rotation.envelopes.len() || &recipients != remaining {
            return Err(invalid(
                "the new key must be sealed to each remaining member",
            ));
        }
        for (device, envelope) in &rotation.envelopes {
            self.check_envelope(*device, rotation.epoch, envelope)?;
        }
        Ok(())
    }

    fn check_envelope(
        &self,
        device: DeviceId,
        epoch: u64,
        envelope: &[u8],
    ) -> Result<(), Rejection> {
        let node = self
            .enrolled_node(device)
            .ok_or_else(|| invalid("envelope for an unknown device"))?;
        let envelope =
            EpochKeyEnvelope::from_bytes(envelope).map_err(|_| invalid("malformed envelope"))?;
        if envelope.vault_id().0 != self.vault_id
            || envelope.epoch() != epoch
            || envelope.recipient().0 != node.public_key
            || envelope.recipient_key().as_bytes() != node.recipient_key
        {
            return Err(invalid("envelope is not sealed to that device and epoch"));
        }
        match &node.pq_recipient_key {
            Some(pq_key) => {
                let expected = PqRecipientPublicKey::from_bytes(pq_key)
                    .map_err(|_| invalid("invalid post-quantum recipient key"))?;
                if envelope.pq_recipient_key_digest() != Some(expected.digest()) {
                    return Err(invalid(
                        "envelope must use hybrid post-quantum encryption for this device",
                    ));
                }
            }
            None => {
                if envelope.is_hybrid_pq() {
                    return Err(invalid(
                        "hybrid post-quantum envelope for a device without a post-quantum key",
                    ));
                }
            }
        }
        Ok(())
    }

    fn register_pq_key(
        &mut self,
        signed: &SignedRequest,
        pq_recipient_key: &[u8],
    ) -> Result<(), Rejection> {
        if !self.is_active_member(signed.requester) {
            return Err(invalid("device is being removed"));
        }
        PqRecipientPublicKey::from_bytes(pq_recipient_key)
            .map_err(|_| invalid("invalid post-quantum recipient key"))?;
        let Some(node) = self.enrolled_nodes.get_mut(&signed.requester) else {
            return Err(Rejection::Unauthorized);
        };
        if node.pq_recipient_key.is_some() {
            return Err(invalid("device already has a post-quantum recipient key"));
        }
        node.pq_recipient_key = Some(pq_recipient_key.to_vec());
        self.pq_key_requests
            .insert(signed.requester, signed.clone());
        Ok(())
    }

    fn rotate_key(&mut self, signed: &SignedRequest, rotation: &Rotation) -> Result<(), Rejection> {
        if self.pending.is_some() {
            return Err(Rejection::ChangeInProgress);
        }
        if !self.is_uniform() {
            return Err(invalid("membership change is in progress"));
        }
        let members = self.members();
        self.check_rotation(rotation, &members)?;
        self.epoch = rotation.epoch;
        self.epoch_checks.insert(rotation.epoch, rotation.check);
        for (recipient, envelope) in &rotation.envelopes {
            self.record_key(*recipient, rotation.epoch, envelope.clone());
        }
        self.rotation_requests
            .insert(rotation.epoch, signed.clone());
        Ok(())
    }

    fn cancel(&mut self, request_id: &[u8; 16]) -> Result<(), Rejection> {
        let Some(pending) = self.pending.as_mut() else {
            return Err(Rejection::NotPending);
        };
        let MembershipChange::Enroll { device, .. } = &pending.change else {
            return Err(Rejection::NotPending);
        };
        if pending.request_id != *request_id || pending.cancelled {
            return Err(Rejection::NotPending);
        }
        pending.target_voters.remove(device);
        pending.cancelled = true;
        self.cancelled_enrollments.insert(*request_id);
        Ok(())
    }

    fn grant(&mut self, device: DeviceId, envelopes: &[Vec<u8>]) -> Result<(), Rejection> {
        if !self.is_settled_member(device) {
            return Err(invalid(
                "keys go only to a member whose enrollment is complete",
            ));
        }
        if envelopes.is_empty() || envelopes.len() > MAX_EPOCHS {
            return Err(invalid("invalid number of envelopes"));
        }
        let missing: BTreeSet<u64> = self.missing_epochs(device).into_iter().collect();
        let mut granted = BTreeMap::new();
        for envelope in envelopes {
            let epoch = EpochKeyEnvelope::from_bytes(envelope)
                .map_err(|_| invalid("malformed envelope"))?
                .epoch();
            if !missing.contains(&epoch) || granted.contains_key(&epoch) {
                return Err(invalid("the device already holds that epoch's key"));
            }
            self.check_envelope(device, epoch, envelope)?;
            granted.insert(epoch, envelope.clone());
        }
        for (epoch, envelope) in granted {
            self.record_key(device, epoch, envelope);
        }
        Ok(())
    }

    fn record_key(&mut self, device: DeviceId, epoch: u64, envelope: Vec<u8>) {
        self.keys_held.entry(device).or_default().insert(epoch);
        self.envelopes
            .entry(device)
            .or_default()
            .insert(epoch, envelope);
    }

    fn complete(&mut self, request_id: &[u8; 16]) -> Outcome {
        let effective = self
            .pending
            .as_ref()
            .is_some_and(|pending| pending.request_id == *request_id && self.in_effect(pending));
        if !effective {
            return Outcome::Rejected(Rejection::NotPending);
        }
        let Some(pending) = self.pending.take() else {
            return Outcome::Rejected(Rejection::NotPending);
        };
        match pending.change {
            MembershipChange::Enroll {
                device,
                node,
                votes,
            } => {
                if !pending.cancelled {
                    if !pending.signature.is_empty() {
                        self.enrollment_requests.insert(
                            device,
                            SignedRequest {
                                request_id: pending.request_id,
                                requester: pending.requester,
                                request: ControlRequest::ProposeChange(MembershipChange::Enroll {
                                    device,
                                    node: node.clone(),
                                    votes,
                                }),
                                signature: pending.signature,
                            },
                        );
                    }
                    self.authors.insert(device, node.public_key);
                    self.enrolled_nodes.insert(device, node);
                    if !votes {
                        self.without_vote.insert(device);
                    }
                }
            }
            MembershipChange::Remove { device, rotation } => {
                if !pending.signature.is_empty() {
                    self.removal_requests.insert(
                        rotation.epoch,
                        SignedRequest {
                            request_id: pending.request_id,
                            requester: pending.requester,
                            request: ControlRequest::ProposeChange(MembershipChange::Remove {
                                device,
                                rotation: rotation.clone(),
                            }),
                            signature: pending.signature.clone(),
                        },
                    );
                }
                self.without_vote.remove(&device);
                self.enrolled_nodes.remove(&device);
                self.epoch = rotation.epoch;
                self.epoch_checks.insert(rotation.epoch, rotation.check);
                for (recipient, envelope) in rotation.envelopes {
                    self.record_key(recipient, rotation.epoch, envelope);
                }
                self.keys_held.remove(&device);
                self.envelopes.remove(&device);
                self.removed.entry(device).or_insert(pending.requester);
                if let Some(pin) = pending.removed_pin {
                    self.removed_pins.entry(device).or_insert(pin);
                }
            }
        }
        Outcome::Accepted
    }

    pub fn in_effect(&self, pending: &PendingChange) -> bool {
        if !(self.is_uniform() && self.voters() == pending.target_voters) {
            return false;
        }
        match &pending.change {
            MembershipChange::Enroll { device, node, .. } if !pending.cancelled => {
                self.node(*device) == Some(node)
            }
            MembershipChange::Remove { device, .. } if self.without_vote.contains(device) => {
                self.node(*device).is_none()
            }
            _ => true,
        }
    }
}

// -----------------------------------------------------------------------------
// Pure-Rust sans-IO Raft Learner
// -----------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RaftLearner {
    pub vault_id: [u8; 32],
    pub own_device_id: DeviceId,
    pub vote: Vote,
    pub log: BTreeMap<u64, Entry>,
    pub commit_index: Option<u64>,
    #[serde(default)]
    pub introduced: BTreeMap<DeviceId, ([u8; 32], Option<DeviceId>)>,
    #[serde(default)]
    pub introduced_order: VecDeque<DeviceId>,
    #[serde(default)]
    pub removed_by: BTreeSet<DeviceId>,
    #[serde(skip)]
    accepted: Option<LogId>,
    #[serde(skip)]
    applied_index: Option<u64>,
    #[serde(skip)]
    state: ControlState,
}

impl RaftLearner {
    pub fn new(vault_id: [u8; 32], own_device_id: DeviceId) -> Self {
        Self {
            vault_id,
            own_device_id,
            vote: Vote::default(),
            log: BTreeMap::new(),
            commit_index: None,
            introduced: BTreeMap::new(),
            introduced_order: VecDeque::new(),
            removed_by: BTreeSet::new(),
            accepted: None,
            applied_index: None,
            state: ControlState::new(vault_id),
        }
    }

    /// Rebuilds the in-memory `ControlState` by replaying `0..=commit_index`
    /// from the authenticated persisted Raft log. Call right after deserializing.
    pub fn rebuild_state(&mut self) {
        self.state = ControlState::new(self.vault_id);
        self.applied_index = None;
        self.accepted = self
            .commit_index
            .and_then(|idx| self.log.get(&idx).map(|entry| entry.log_id));
        if let Some(upto) = self.commit_index {
            for (&idx, entry) in self.log.range(..=upto) {
                self.state.apply(entry.log_id, &entry.payload);
                self.applied_index = Some(idx);
            }
        }
    }

    pub fn state(&self) -> &ControlState {
        &self.state
    }

    /// Latest `Membership` entry in the log (committed or uncommitted), or the
    /// committed state's membership if none exists.
    fn effective_membership(&self) -> Option<&Membership> {
        for entry in self.log.values().rev() {
            if let EntryPayload::Membership(ref m) = entry.payload {
                return Some(m);
            }
        }
        self.state
            .membership
            .log_id
            .is_some()
            .then_some(&self.state.membership.membership)
    }

    /// Whether this learner has completed enrollment and received every epoch
    /// key envelope `1..=state.epoch`.
    pub fn enrolled(&self) -> bool {
        let me = self.own_device_id;
        self.state.epoch > 0
            && self.state.is_settled_member(me)
            && self.state.missing_epochs(me).is_empty()
            && self
                .state
                .envelopes
                .get(&me)
                .is_some_and(|sealed| (1..=self.state.epoch).all(|e| sealed.contains_key(&e)))
    }

    /// Accepts `devices` on a member's word until this learner's own log names
    /// them (`source == None` for the signed enrollment grant, `Some(member)`
    /// for a peer's opening roster).
    pub fn introduce_from(
        &mut self,
        source: Option<DeviceId>,
        devices: impl IntoIterator<Item = (DeviceId, [u8; 32])>,
    ) {
        let voters: BTreeSet<DeviceId> = self
            .state
            .members()
            .into_iter()
            .filter(|m| self.state.votes(*m))
            .collect();
        let mut known_devices = BTreeSet::new();
        let mut recorded_pins = BTreeSet::new();
        if self.state.epoch == 0 {
            for (device, node) in &self.state.membership.membership.nodes {
                known_devices.insert(*device);
                recorded_pins.insert(node.transport_pin);
            }
        } else {
            for (device, node) in &self.state.enrolled_nodes {
                known_devices.insert(*device);
                recorded_pins.insert(node.transport_pin);
            }
        }
        if let Some(pending) = self.state.pending.as_ref().filter(|p| !p.cancelled) {
            if let MembershipChange::Enroll { device, node, .. } = &pending.change {
                known_devices.insert(*device);
                recorded_pins.insert(node.transport_pin);
            }
        }
        let removed_devices: BTreeSet<DeviceId> = self.state.removed.keys().copied().collect();
        recorded_pins.extend(self.state.removed_pins.values().copied());

        let outranks = |said: Option<DeviceId>, before: Option<DeviceId>| {
            said.is_none()
                || said == before
                || (said.is_some_and(|m| voters.contains(&m))
                    && before.is_some_and(|m| !voters.contains(&m)))
        };

        self.introduced.retain(|device, (pin, src)| {
            !known_devices.contains(device)
                && !removed_devices.contains(device)
                && !recorded_pins.contains(pin)
                && !src.is_some_and(|m| removed_devices.contains(&m))
        });
        self.introduced_order
            .retain(|device| self.introduced.contains_key(device));

        for (device, pin) in devices {
            if known_devices.contains(&device)
                || removed_devices.contains(&device)
                || recorded_pins.contains(&pin)
            {
                continue;
            }
            if let Some((_, existing_src)) = self.introduced.get(&device) {
                if !outranks(source, *existing_src) {
                    continue;
                }
                self.introduced.insert(device, (pin, source));
                continue;
            }
            let same_source_count = self
                .introduced
                .values()
                .filter(|(_, src)| *src == source)
                .count();
            if same_source_count >= MAX_INTRODUCED_PER_SOURCE {
                if let Some(pos) = self
                    .introduced_order
                    .iter()
                    .position(|id| self.introduced.get(id).is_some_and(|(_, s)| *s == source))
                {
                    if let Some(evicted) = self.introduced_order.remove(pos) {
                        self.introduced.remove(&evicted);
                    }
                }
            }
            while self.introduced.len() >= MAX_INTRODUCED {
                let Some(oldest) = self.introduced_order.pop_front() else {
                    break;
                };
                self.introduced.remove(&oldest);
            }
            self.introduced.insert(device, (pin, source));
            self.introduced_order.push_back(device);
        }
    }

    pub fn accepted_pins(&self) -> BTreeMap<DeviceId, [u8; 32]> {
        let mut pins = BTreeMap::new();
        if self.state.epoch == 0 {
            if let Some(eff) = self.effective_membership() {
                pins.extend(eff.nodes.iter().map(|(d, n)| (*d, n.transport_pin)));
            }
            pins.extend(
                self.state
                    .membership
                    .membership
                    .nodes
                    .iter()
                    .map(|(d, n)| (*d, n.transport_pin)),
            );
        } else {
            pins.extend(
                self.state
                    .enrolled_nodes
                    .iter()
                    .map(|(d, n)| (*d, n.transport_pin)),
            );
        }
        if let Some(pending) = self.state.pending.as_ref().filter(|p| !p.cancelled) {
            if let MembershipChange::Enroll { device, node, .. } = &pending.change {
                pins.insert(*device, node.transport_pin);
            }
        }
        let recorded: BTreeSet<[u8; 32]> = pins.values().copied().collect();
        for (&device, &(pin, source)) in &self.introduced {
            if source.is_some_and(|m| self.state.removed.contains_key(&m)) {
                continue;
            }
            if !recorded.contains(&pin) {
                pins.entry(device).or_insert(pin);
            }
        }
        pins.retain(|device, _| !self.state.removed.contains_key(device));
        pins
    }

    pub fn device_for_pin(&self, pin: &[u8; 32]) -> Option<DeviceId> {
        let pins = self.accepted_pins();
        let mut matching = pins.iter().filter(|(_, known)| *known == pin);
        let (device, _) = matching.next()?;
        matching.next().is_none().then_some(*device)
    }

    pub fn removed_device_for_pin(&self, pin: &[u8; 32]) -> Option<DeviceId> {
        self.state
            .removed_pins
            .iter()
            .find(|(_, known)| *known == pin)
            .map(|(device, _)| *device)
    }

    pub fn is_member(&self, device: DeviceId) -> bool {
        self.state.is_active_member(device)
    }

    pub fn is_voter(&self, device: DeviceId) -> bool {
        self.state.votes(device)
    }

    pub fn record_removed_report(&mut self, reporter: DeviceId) {
        if self.is_voter(reporter) {
            self.removed_by.insert(reporter);
        }
    }

    pub fn clear_removed_report(&mut self, peer: DeviceId) {
        self.removed_by.remove(&peer);
    }

    /// Mirrors `osm_vault_membership::Directory::removal_confirmed`.
    pub fn is_removed_confirmed(&self) -> bool {
        if self.state.epoch == 0 {
            return false;
        }
        if self.state.removed.contains_key(&self.own_device_id) {
            return true;
        }
        let enrolled_voters: BTreeSet<DeviceId> = self
            .state
            .voters()
            .into_iter()
            .filter(|d| self.state.votes(*d))
            .collect();
        if enrolled_voters.is_empty()
            || (enrolled_voters.len() == 1 && enrolled_voters.contains(&self.own_device_id))
        {
            return false;
        }
        let confirmed = self
            .removed_by
            .iter()
            .filter(|d| **d != self.own_device_id && enrolled_voters.contains(d))
            .count();
        let pending_self_removal = self.state.pending.as_ref().is_some_and(|pending| {
            matches!(
                &pending.change,
                MembershipChange::Remove { device, .. } if *device == self.own_device_id
            )
        });
        if pending_self_removal {
            confirmed >= 1
        } else {
            confirmed > enrolled_voters.len() / 2
        }
    }

    /// Other active members (voting or non-voting) eligible for Sync v2.
    pub fn sync_peers(&self, own_pin: &[u8; 32]) -> Vec<(DeviceId, [u8; 32])> {
        self.state
            .members()
            .into_iter()
            .filter(|d| self.state.is_active_member(*d))
            .filter_map(|d| {
                let pin = self.state.enrolled_node(d)?.transport_pin;
                (pin != *own_pin && d != self.own_device_id).then_some((d, pin))
            })
            .collect()
    }

    /// Opening roster sent by the browser learner on member connections.
    pub fn opening_roster(&self, own_pin: [u8; 32]) -> Vec<MemberContact> {
        let mut contacts = Vec::new();
        for device in self.state.members().into_iter().take(MAX_CONTACTS) {
            let Some(node) = self.state.enrolled_node(device) else {
                continue;
            };
            contacts.push(MemberContact {
                device_id: device_id_to_bytes(device),
                transport_pin: node.transport_pin,
                address: None,
            });
        }
        if contacts.is_empty() {
            contacts.push(MemberContact {
                device_id: device_id_to_bytes(self.own_device_id),
                transport_pin: own_pin,
                address: None,
            });
        }
        contacts
    }

    fn may_replicate(&self, authenticated: DeviceId) -> bool {
        if self.state.epoch == 0 {
            return true;
        }
        if self.state.votes(authenticated) {
            return true;
        }
        let in_log = self
            .effective_membership()
            .is_some_and(|m| m.voter_ids().any(|v| v == authenticated));
        if (in_log || self.state.voters().contains(&authenticated))
            && self.state.pending.as_ref().is_some_and(|pending| {
                !pending.cancelled
                    && matches!(
                        &pending.change,
                        MembershipChange::Enroll { device, votes: true, .. } if *device == authenticated
                    )
            })
        {
            return true;
        }
        let introducer = self.introduced.get(&authenticated).map(|(_, src)| *src);
        !self.state.names(authenticated)
            && introducer.is_some_and(|src| src.is_none_or(|m| self.state.votes(m)))
    }

    /// Handles one incoming `ControlRpc` over an authenticated member control
    /// channel. Returns `(reply, state_advanced)`.
    pub fn handle_rpc(&mut self, authenticated: DeviceId, rpc: ControlRpc) -> (ControlReply, bool) {
        match rpc {
            ControlRpc::AppendEntries(req) => {
                if req.vote.leader_id.node_id != authenticated || !self.may_replicate(authenticated)
                {
                    return (ControlReply::Refused, false);
                }
                let (resp, advanced) = self.handle_append_entries(req);
                (ControlReply::AppendEntries(Ok(resp)), advanced)
            }
            // A non-voting learner never votes, never accepts unsigned snapshots,
            // and is never a leader for `Submit`.
            ControlRpc::Vote(_) | ControlRpc::InstallSnapshot(_) | ControlRpc::Submit(_) => {
                (ControlReply::Refused, false)
            }
        }
    }

    fn handle_append_entries(
        &mut self,
        req: AppendEntriesRequest,
    ) -> (AppendEntriesResponse, bool) {
        if req.vote < self.vote {
            return (AppendEntriesResponse::HigherVote(self.vote), false);
        }
        if req.vote > self.vote {
            self.vote = req.vote;
            self.accepted = self
                .commit_index
                .and_then(|idx| self.log.get(&idx).map(|e| e.log_id));
        }

        // Verify `prev_log_id` consistency.
        if let Some(prev) = req.prev_log_id {
            let local_matches = self.log.get(&prev.index).is_some_and(|e| e.log_id == prev);
            if !local_matches {
                // Truncate uncommitted entries at or after `prev.index`.
                let min_truncate = self.commit_index.map_or(0, |c| c.saturating_add(1));
                let from = prev.index.max(min_truncate);
                self.log.split_off(&from);
                return (AppendEntriesResponse::Conflict, false);
            }
        }

        // Verify incoming entries are consecutive starting from `prev_log_id.next_index()`.
        let expected_start = req.prev_log_id.map_or(0, |p| p.index.saturating_add(1));
        for (offset, entry) in req.entries.iter().enumerate() {
            let expected_idx = expected_start.saturating_add(offset as u64);
            if entry.log_id.index != expected_idx {
                return (AppendEntriesResponse::Conflict, false);
            }
        }

        // Enforce fixed-heap bound before inserting.
        if let Some(last) = req.entries.last() {
            if last.log_id.index as usize >= MAX_LOG_ENTRIES {
                return (AppendEntriesResponse::Conflict, false);
            }
        }

        // Find first conflicting entry.
        let mut first_conflict = req.entries.len();
        for (i, entry) in req.entries.iter().enumerate() {
            match self.log.get(&entry.log_id.index) {
                Some(existing) if existing.log_id == entry.log_id => continue,
                _ => {
                    first_conflict = i;
                    break;
                }
            }
        }

        if first_conflict < req.entries.len() {
            let start_idx = req.entries[first_conflict].log_id.index;
            // Never truncate an already committed log entry.
            if self.commit_index.is_some_and(|c| start_idx <= c) {
                return (AppendEntriesResponse::Conflict, false);
            }
            self.log.split_off(&start_idx);
            for entry in req.entries.iter().skip(first_conflict) {
                self.log.insert(entry.log_id.index, entry.clone());
            }
        }

        // Update accepted watermark monotonically.
        let batch_last = req.entries.last().map(|e| e.log_id);
        let newly_accepted = match (req.prev_log_id, batch_last) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        if let Some(acc) = newly_accepted {
            self.accepted = Some(match self.accepted {
                Some(prev) => prev.max(acc),
                None => acc,
            });
        }

        // Advance `commit_index` up to `min(accepted, leader_commit)` and apply.
        let mut advanced = false;
        if let (Some(acc), Some(leader_commit)) = (self.accepted, req.leader_commit) {
            let target = acc.min(leader_commit);
            let next_apply = self.applied_index.map_or(0, |i| i.saturating_add(1));
            if target.index >= next_apply {
                for idx in next_apply..=target.index {
                    let Some(entry) = self.log.get(&idx) else {
                        break;
                    };
                    self.state.apply(entry.log_id, &entry.payload);
                    self.applied_index = Some(idx);
                    self.commit_index = Some(idx);
                    advanced = true;
                }
            }
        }

        (AppendEntriesResponse::Success, advanced)
    }
}

// -----------------------------------------------------------------------------
// Signature tracing (`Traced`) + reconcile + enrollment finalization
// -----------------------------------------------------------------------------

struct Traced {
    keys: BTreeMap<DeviceId, [u8; 32]>,
    nodes: BTreeMap<DeviceId, DeviceNode>,
    founder: Option<DeviceId>,
    genesis_checks: Vec<[u8; 32]>,
    revoked: BTreeSet<DeviceId>,
    signed_removed: BTreeSet<DeviceId>,
}

impl Traced {
    fn of(vault: &StandaloneVault, state: &ControlState) -> Result<Self, String> {
        let vault_id = vault.vault_id();
        let me = device_id_from_bytes(vault.device_id());
        let own_key = vault.device_public_key();
        let recipient_secret = vault
            .recipient_secret()
            .map_err(|_| "vault must be unlocked".to_owned())?;
        let own_recipient = RecipientKeyPair::from_secret(&recipient_secret);
        let own_classical = own_recipient.classical_public().as_bytes();
        let own_pq = own_recipient.pq_public().as_bytes();

        let is_own = |device: DeviceId, node: &DeviceNode| {
            device != me
                || (node.public_key == own_key
                    && node.recipient_key == own_classical
                    && node
                        .pq_recipient_key
                        .as_deref()
                        .is_none_or(|pq| pq == own_pq.as_slice()))
        };
        let apply_signed_pq_key =
            |device: DeviceId, node: &mut DeviceNode, keys: &BTreeMap<DeviceId, [u8; 32]>| {
                if node.pq_recipient_key.is_some() {
                    return;
                }
                let Some(signed_pq) = state.pq_key_requests.get(&device) else {
                    return;
                };
                let ControlRequest::RegisterPqKey { pq_recipient_key } = &signed_pq.request else {
                    return;
                };
                if signed_pq.requester == device
                    && keys
                        .get(&device)
                        .is_some_and(|signer| signed_pq.verify(&vault_id, signer))
                    && PqRecipientPublicKey::from_bytes(pq_recipient_key).is_ok()
                {
                    node.pq_recipient_key = Some(pq_recipient_key.clone());
                }
            };

        let mut keys: BTreeMap<DeviceId, [u8; 32]> = vault
            .authorized_devices()
            .map_err(|e| e.to_string())?
            .into_iter()
            .map(|(d, k)| (device_id_from_bytes(d), k))
            .collect();
        let revoked: BTreeSet<DeviceId> = vault
            .revoked_devices()
            .map_err(|e| e.to_string())?
            .into_iter()
            .map(device_id_from_bytes)
            .collect();

        let mut nodes = BTreeMap::new();
        let mut founder = None;
        let mut genesis_checks = Vec::new();
        if let Some(genesis) = &state.genesis_request {
            let founding = genesis.requester;
            let founder_key = keys.get(&founding).copied();
            if let (
                Some(key),
                ControlRequest::Genesis {
                    authors, checks, ..
                },
            ) = (founder_key, &genesis.request)
            {
                if genesis.verify(&vault_id, &key) {
                    founder = Some(founding);
                    genesis_checks.clone_from(checks);
                    for (device, author_key) in authors {
                        keys.entry(*device).or_insert(*author_key);
                    }
                    if let Some(recorded) = state.enrolled_node(founding) {
                        let mut traced_founder = recorded.clone();
                        traced_founder.pq_recipient_key = None;
                        apply_signed_pq_key(founding, &mut traced_founder, &keys);
                        if traced_founder.public_key == key
                            && is_own(founding, &traced_founder)
                            && !revoked.contains(&founding)
                            && recorded == &traced_founder
                        {
                            nodes.insert(founding, traced_founder);
                        }
                    }
                }
            }
        }

        let mut done = BTreeSet::new();
        loop {
            let mut traced = false;
            for device in state.authors.keys().copied() {
                if done.contains(&device) {
                    continue;
                }
                let Some(signed) = state.enrollment_requests.get(&device) else {
                    continue;
                };
                let ControlRequest::ProposeChange(MembershipChange::Enroll {
                    device: enrolled,
                    node,
                    ..
                }) = &signed.request
                else {
                    continue;
                };
                let vouched = *enrolled == device
                    && is_own(device, node)
                    && keys
                        .get(&device)
                        .is_none_or(|known| *known == node.public_key)
                    && keys
                        .get(&signed.requester)
                        .is_some_and(|signer| signed.verify(&vault_id, signer));
                if vouched {
                    done.insert(device);
                    keys.insert(device, node.public_key);
                    let mut traced_node = node.clone();
                    apply_signed_pq_key(device, &mut traced_node, &keys);
                    if is_own(device, &traced_node)
                        && state.enrolled_node(device) == Some(&traced_node)
                        && !revoked.contains(&device)
                    {
                        nodes.insert(device, traced_node);
                    }
                    traced = true;
                }
            }
            if !traced {
                break;
            }
        }

        let signed_removed: BTreeSet<DeviceId> = state
            .removal_requests
            .iter()
            .filter_map(|(epoch, signed)| match &signed.request {
                ControlRequest::ProposeChange(MembershipChange::Remove { device, rotation })
                    if rotation.epoch == *epoch
                        && keys
                            .get(&signed.requester)
                            .is_some_and(|signer| signed.verify(&vault_id, signer)) =>
                {
                    Some(*device)
                }
                _ => None,
            })
            .collect();
        nodes.retain(|device, _| !signed_removed.contains(device));

        Ok(Self {
            keys,
            nodes,
            founder,
            genesis_checks,
            revoked,
            signed_removed,
        })
    }

    fn node<'a>(
        &'a self,
        state: &ControlState,
        device: DeviceId,
    ) -> Result<&'a DeviceNode, String> {
        self.nodes
            .get(&device)
            .filter(|node| state.enrolled_node(device) == Some(*node))
            .ok_or_else(|| "untraced membership state".to_owned())
    }

    fn signed_check(&self, state: &ControlState, epoch: u64, check: &[u8; 32]) -> bool {
        if let Some(founded) = epoch
            .checked_sub(1)
            .and_then(|idx| self.genesis_checks.get(idx as usize))
        {
            return founded == check;
        }
        if let Some(signed) = state.removal_requests.get(&epoch) {
            if let ControlRequest::ProposeChange(MembershipChange::Remove { rotation, .. }) =
                &signed.request
            {
                if rotation.epoch == epoch
                    && rotation.check == *check
                    && self
                        .keys
                        .get(&signed.requester)
                        .is_some_and(|signer| signed.verify(&state.vault_id, signer))
                {
                    return true;
                }
            }
        }
        if let Some(signed) = state.rotation_requests.get(&epoch) {
            if let ControlRequest::RotateKey { rotation } = &signed.request {
                if rotation.epoch == epoch
                    && rotation.check == *check
                    && self
                        .keys
                        .get(&signed.requester)
                        .is_some_and(|signer| signed.verify(&state.vault_id, signer))
                {
                    return true;
                }
            }
        }
        false
    }

    fn check(&self, state: &ControlState) -> Result<(), String> {
        for (device, key) in &state.authors {
            if self.keys.get(device) != Some(key) {
                return Err("untraced author key in control state".into());
            }
        }
        for member in state.members() {
            self.node(state, member)?;
        }
        if self
            .revoked
            .iter()
            .chain(&self.signed_removed)
            .any(|device| !state.removed.contains_key(device))
        {
            return Err("missing signed removal in control state".into());
        }
        if state
            .removed
            .keys()
            .any(|device| !self.revoked.contains(device) && !self.signed_removed.contains(device))
        {
            return Err("untraced removal in control state".into());
        }
        if state
            .epoch_checks
            .keys()
            .any(|epoch| *epoch == 0 || *epoch > state.epoch)
        {
            return Err("invalid epoch check range".into());
        }
        for epoch in 1..=state.epoch {
            if !state
                .epoch_checks
                .get(&epoch)
                .is_some_and(|check| self.signed_check(state, epoch, check))
            {
                return Err("untraced epoch key check".into());
            }
        }
        if let Some(founder) = self.founder.filter(|f| state.is_enrolled(*f)) {
            if !state.missing_epochs(founder).is_empty() {
                return Err("founder missing epochs in control state".into());
            }
        }
        Ok(())
    }
}

/// Summary of changes applied when reconciling a `StandaloneVault` with
/// committed Raft learner state.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReconcileReport {
    pub authorized: usize,
    pub revoked: usize,
    pub installed: Vec<u64>,
    pub activated: Option<u64>,
    pub released: usize,
    pub awaiting_keys: Vec<u64>,
    pub removed: bool,
}

/// Brings an unlocked `StandaloneVault` in line with committed learner state.
/// Verifies every author, removal, and epoch check via `Traced` and opens
/// epoch keys exclusively via hybrid `OSK2` (`ML-KEM-768 + X25519`).
pub fn reconcile_standalone_vault(
    vault: &mut StandaloneVault,
    learner: &RaftLearner,
) -> Result<ReconcileReport, String> {
    let mut report = ReconcileReport::default();
    let state = learner.state();
    if state.epoch == 0 {
        return Ok(report);
    }
    if state.vault_id != vault.vault_id() {
        return Err("control state vault ID mismatch".into());
    }
    let me = device_id_from_bytes(vault.device_id());
    if learner.is_removed_confirmed() || state.removed.contains_key(&me) {
        report.removed = true;
        return Ok(report);
    }
    if state.epoch > vault.current_epoch() {
        vault
            .raise_write_fence(state.epoch)
            .map_err(|e| e.to_string())?;
    }
    if !vault.is_unlocked() {
        return Ok(report);
    }

    let authorized: BTreeMap<[u8; 16], [u8; 32]> = vault
        .authorized_devices()
        .map_err(|e| e.to_string())?
        .into_iter()
        .collect();
    for (device, key) in &state.authors {
        if authorized
            .get(&device_id_to_bytes(*device))
            .is_some_and(|known| known != key)
        {
            return Err("conflicting author key in control state".into());
        }
    }
    Traced::of(vault, state)?.check(state)?;

    for (device, key) in &state.authors {
        let bytes = device_id_to_bytes(*device);
        if !authorized.contains_key(&bytes) {
            vault
                .authorize_device(bytes, *key)
                .map_err(|e| e.to_string())?;
            report.authorized += 1;
        }
    }
    let revoked: BTreeSet<[u8; 16]> = vault
        .revoked_devices()
        .map_err(|e| e.to_string())?
        .into_iter()
        .collect();
    for device in state.removed.keys() {
        let bytes = device_id_to_bytes(*device);
        if !revoked.contains(&bytes) && vault.revoke_device(bytes).map_err(|e| e.to_string())? {
            report.revoked += 1;
        }
    }

    let vault_id = vault.vault_id();
    let own_pk = vault.device_public_key();
    let recipient_secret = vault.recipient_secret().map_err(|e| e.to_string())?;
    let recipient = RecipientKeyPair::from_secret(&recipient_secret);
    let held: BTreeMap<u64, _> = vault
        .epoch_keys()
        .map_err(|e| e.to_string())?
        .into_iter()
        .collect();
    let sealed = state.envelopes.get(&me);
    for (epoch, check) in &state.epoch_checks {
        if let Some(key) = held.get(epoch) {
            if epoch_key_check(&vault_id, *epoch, key) != *check {
                return Err("epoch key check mismatch".into());
            }
            continue;
        }
        let Some(envelope_bytes) = sealed.and_then(|s| s.get(epoch)) else {
            report.awaiting_keys.push(*epoch);
            continue;
        };
        let envelope = EpochKeyEnvelope::from_bytes(envelope_bytes)
            .map_err(|_| "malformed epoch key envelope".to_owned())?;
        // Browser learner always enrolls with ML-KEM-768; reject classical OSK1 downgrades.
        let key = open_epoch_key_hybrid(
            &envelope,
            VaultId(vault_id),
            *epoch,
            osm_vault_sync::DeviceId(own_pk),
            &recipient,
        )
        .map_err(|e| format!("failed opening hybrid OSK2 epoch key: {e}"))?;
        if epoch_key_check(&vault_id, *epoch, &key) != *check {
            return Err("epoch key check mismatch after unwrap".into());
        }
        vault
            .install_epoch_key(*epoch, &key)
            .map_err(|e| e.to_string())?;
        report.installed.push(*epoch);
    }
    if state.epoch > vault.current_epoch() && !report.awaiting_keys.contains(&state.epoch) {
        vault
            .activate_epoch(state.epoch)
            .map_err(|e| e.to_string())?;
        report.activated = Some(state.epoch);
    }

    report.released = vault.retry_quarantined().map_err(|e| e.to_string())?;
    Ok(report)
}

/// Encrypted network and non-voting Raft learner state sealed inside
/// `StandaloneVault::encrypted_network_state` under the vault's AEAD `root_key`.
#[derive(Clone, Serialize, Deserialize)]
pub struct LearnerNetworkState {
    pub version: u32,
    pub transport_seed: [u8; 32],
    pub relay_ws_url: String,
    pub relay_address: String,
    pub relay_pin: [u8; 32],
    pub relay_token: [u8; 32],
    pub learner: RaftLearner,
    pub last_synced_at: Option<u64>,
}

impl Drop for LearnerNetworkState {
    fn drop(&mut self) {
        self.transport_seed.zeroize();
        self.relay_token.zeroize();
    }
}

impl LearnerNetworkState {
    pub fn seal_into(&self, vault: &mut StandaloneVault) -> Result<(), String> {
        let json = Zeroizing::new(serde_json::to_vec(self).map_err(|e| e.to_string())?);
        vault
            .set_network_state(Some(&json))
            .map_err(|e| e.to_string())
    }

    pub fn open_from(vault: &StandaloneVault) -> Result<Option<Self>, String> {
        let Some(bytes) = vault.get_network_state().map_err(|e| e.to_string())? else {
            return Ok(None);
        };
        let mut state: Self = serde_json::from_slice(&bytes)
            .map_err(|_| "corrupt learner network state".to_owned())?;
        if state.version != LEARNER_NETWORK_STATE_VERSION {
            return Err("unsupported learner network state version".into());
        }
        state.learner.rebuild_state();
        Ok(Some(state))
    }
}

/// Verifies the inviter's signed `EnrollmentGrant`, owner confirmation,
/// committed `ControlState` authority digest, non-voting learner role, and
/// hybrid `OSK2` epoch keys, then creates the unlocked `StandaloneVault` with
/// `LearnerNetworkState` sealed inside `encrypted_network_state`.
#[allow(clippy::too_many_arguments)]
pub fn finish_standalone_enrollment(
    joiner: ChallengedPairingJoiner,
    grant: &EnrollmentGrant,
    owner_confirmed: bool,
    learner: RaftLearner,
    password: &str,
    transport_seed: [u8; 32],
    relay_ws_url: String,
    now_unix: u64,
) -> Result<StandaloneVault, String> {
    if !owner_confirmed {
        return Err("owner must confirm the 6-digit SAS code before completing enrollment".into());
    }
    joiner.verify_grant(grant)?;
    let state = learner.state();
    if state.vault_id != joiner.invitation.vault_id {
        return Err("control state vault ID mismatch".into());
    }
    if !learner.enrolled() {
        return Err("enrollment is still pending".into());
    }
    let me = device_id_from_bytes(joiner.device_id());
    if state.enrollment_authority(me) != Some(grant.authority) {
        return Err("control plane authority digest does not match inviter grant".into());
    }
    let recorded = state
        .enrolled_node(me)
        .ok_or_else(|| "learner not recorded in committed membership".to_owned())?;
    let expected_pk = joiner.pending_device.public_key();
    let expected_hpke = joiner.recipient.classical_public().as_bytes();
    let expected_pq = joiner.recipient.pq_public().as_bytes();
    if recorded.public_key != expected_pk
        || recorded.recipient_key != expected_hpke
        || recorded.pq_recipient_key.as_deref() != Some(expected_pq.as_slice())
        || recorded.transport_pin != joiner.transport_pin
        || state.authors.get(&me) != Some(&expected_pk)
        || state.votes(me)
    {
        return Err("enrolled device record does not match non-voting learner handshake".into());
    }

    let vault_id = joiner.invitation.vault_id;
    let sealed = state
        .envelopes
        .get(&me)
        .ok_or_else(|| "missing epoch key envelopes for learner".to_owned())?;
    let mut epoch_keys = Vec::with_capacity(state.epoch as usize);
    for epoch in 1..=state.epoch {
        let envelope_bytes = sealed
            .get(&epoch)
            .ok_or_else(|| "missing epoch key envelope".to_owned())?;
        let envelope = EpochKeyEnvelope::from_bytes(envelope_bytes)
            .map_err(|_| "malformed epoch key envelope".to_owned())?;
        let key = open_epoch_key_hybrid(
            &envelope,
            VaultId(vault_id),
            epoch,
            osm_vault_sync::DeviceId(expected_pk),
            &joiner.recipient,
        )
        .map_err(|e| format!("failed opening hybrid OSK2 epoch key: {e}"))?;
        if state.epoch_checks.get(&epoch) != Some(&epoch_key_check(&vault_id, epoch, &key)) {
            return Err("epoch key check mismatch".into());
        }
        epoch_keys.push((epoch, key));
    }

    let material = EnrollmentMaterial {
        vault_id,
        current_epoch: state.epoch,
        epoch_keys,
        recovery_check: grant.recovery_check,
        devices: state
            .authors
            .iter()
            .map(|(d, k)| (device_id_to_bytes(*d), *k))
            .collect(),
        revoked: state
            .removed
            .keys()
            .map(|d| device_id_to_bytes(*d))
            .collect(),
    };

    let relay = joiner
        .invitation
        .relay
        .as_ref()
        .ok_or_else(|| "away invitation must carry relay credentials".to_owned())?;
    let mut vault = StandaloneVault::join(joiner.pending_device, material, password)
        .map_err(|e| e.to_string())?;

    let net_state = LearnerNetworkState {
        version: LEARNER_NETWORK_STATE_VERSION,
        transport_seed,
        relay_ws_url,
        relay_address: relay.address.clone(),
        relay_pin: relay.pin,
        relay_token: *relay.token,
        learner,
        last_synced_at: Some(now_unix),
    };
    net_state.seal_into(&mut vault)?;
    Ok(vault)
}

fn yes() -> bool {
    true
}

fn is_yes(value: &bool) -> bool {
    *value
}

fn invalid(reason: &str) -> Rejection {
    Rejection::InvalidChange(reason.into())
}

fn push_len(message: &mut Vec<u8>, len: usize) {
    message.extend_from_slice(&(len as u64).to_be_bytes());
}

fn push_bytes(message: &mut Vec<u8>, bytes: &[u8]) {
    push_len(message, bytes.len());
    message.extend_from_slice(bytes);
}
