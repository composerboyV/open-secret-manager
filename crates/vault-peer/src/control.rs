// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Couples a vault to its membership control plane.
//!
//! Committed control state decides which devices may write, which key
//! epoch is current, and which epoch keys each device has been given;
//! [`reconcile`] brings a vault in line with it. The request builders
//! produce what an unlocked member signs and submits: founding the control
//! plane, enrolling a paired device, removing a device with a new epoch key,
//! cancelling a stalled enrollment, and giving a new voter the existing keys.
//!
//! Request IDs are derived from what a request is about, so retrying after
//! an unknown outcome (`QuorumUnavailable`) is recognized as the same
//! request rather than a second rotation or grant.

use std::collections::{BTreeMap, BTreeSet};

use osm_vault_core::{epoch_key_check, Vault};
use osm_vault_membership::{
    device_id_from_bytes, device_id_to_bytes, ControlNode, ControlRequest, ControlState, DeviceId,
    DeviceNode, MembershipChange, Outcome, Rejection, Rotation, SignedRequest,
};
use osm_vault_sync::{
    open_epoch_key_for, open_epoch_key_hybrid, seal_epoch_key, seal_epoch_key_hybrid,
    EpochKeyEnvelope, HpkeKeyPair, HpkePublicKey, PqRecipientPublicKey, RecipientKeyPair, VaultId,
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{Error, PeerStore, Result};

/// Maximum epoch envelopes placed in a single `GrantKeys` control request so
/// hybrid `OSK2` grants (1,308 bytes raw / ~4.7 KiB JSON per envelope) stay
/// comfortably below `MAX_REQUEST_BYTES` (2 MiB) even at `MAX_EPOCHS` (1,024).
const MAX_GRANT_ENVELOPES_PER_REQUEST: usize = 256;

/// This device as committed membership records it: its revision key, TLS
/// pin, and classical HPKE recipient key. Its post-quantum ML-KEM-768 key is
/// registered through a signed `RegisterPqKey` request right after genesis so
/// it is always backed by a signature. Needs the vault unlocked.
pub fn local_node(vault: &Vault, peers: &mut PeerStore) -> Result<(DeviceId, DeviceNode)> {
    let (device, public_key) = own_identity(vault)?;
    let recipient = HpkeKeyPair::from_secret(&*vault.recipient_secret()?);
    Ok((
        device,
        DeviceNode {
            public_key,
            transport_pin: peers.transport_identity()?.pin(),
            recipient_key: recipient.public().as_bytes(),
            pq_recipient_key: None,
        },
    ))
}

/// Everything needed to found a vault's control plane, taken from the
/// unlocked vault. Committing it does not need the vault.
pub struct Founding {
    device: DeviceId,
    node: DeviceNode,
    genesis: SignedRequest,
    register_pq_key: SignedRequest,
}

impl Founding {
    pub fn prepare(vault: &Vault, peers: &mut PeerStore) -> Result<Self> {
        let (device, node) = local_node(vault, peers)?;
        Ok(Self {
            device,
            node,
            genesis: genesis_request(vault)?,
            register_pq_key: register_pq_key_request(vault)?,
        })
    }

    /// Forms a cluster with this device as its only voter, commits genesis,
    /// and registers this device's signed ML-KEM-768 recipient key. Doing it
    /// again after an interruption finishes what is missing.
    pub async fn commit(self, node: &ControlNode) -> Result<()> {
        let initialized = node
            .raft()
            .is_initialized()
            .await
            .map_err(osm_vault_membership::Error::from)?;
        if !initialized {
            node.initialize(BTreeMap::from([(self.device, self.node)]))
                .await?;
        }
        submit(node, self.genesis).await?;
        submit(node, self.register_pq_key).await
    }

    /// As [`Founding::commit`], stopping before genesis, as a founding
    /// interrupted there does: for tests of what a device makes of such a
    /// control database.
    #[cfg(feature = "test-hooks")]
    pub async fn commit_membership_only(self, node: &ControlNode) -> Result<()> {
        node.initialize(BTreeMap::from([(self.device, self.node)]))
            .await?;
        Ok(())
    }
}

/// Founds the vault's control plane on this device: a cluster with this
/// device as its only voter, and genesis recording the vault's epochs and
/// authors. Every later member joins through enrollment. Calling it again
/// after an interruption finishes what is missing.
pub async fn found(vault: &Vault, peers: &mut PeerStore, node: &ControlNode) -> Result<()> {
    Founding::prepare(vault, peers)?.commit(node).await
}

/// The genesis request: the vault's current epoch, the check of every epoch
/// key this device holds (which must be every epoch so far), and the
/// authorized authors.
pub fn genesis_request(vault: &Vault) -> Result<SignedRequest> {
    let vault_id = vault.vault_id();
    let keys = vault.epoch_keys()?;
    let epoch = vault.current_epoch();
    let checks = (1..=epoch)
        .map(|wanted| {
            keys.iter()
                .find(|(epoch, _)| *epoch == wanted)
                .map(|(epoch, key)| epoch_key_check(&vault_id, *epoch, key))
                .ok_or(osm_vault_core::Error::MissingEpochKey)
        })
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let authors = vault
        .authorized_devices()?
        .into_iter()
        .map(|(device, key)| (device_id_from_bytes(device), key))
        .collect();
    sign(
        vault,
        request_id(&vault_id, b"genesis", &[]),
        ControlRequest::Genesis {
            epoch,
            checks,
            authors,
        },
    )
}

/// Whether a device being enrolled will vote in membership changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Voting {
    /// It counts toward the majority every change needs: for a device that
    /// is usually on.
    Votes,
    /// It is given the keys and syncs like any member, and counts toward no
    /// majority, so being off never holds up a change: for a phone.
    WithoutVote,
}

/// Proposes enrolling a device. Only for a device the owner confirmed by
/// pairing; see `approve_enrollment`.
pub fn enrollment_request(
    vault: &Vault,
    device: [u8; 16],
    node: DeviceNode,
    voting: Voting,
) -> Result<SignedRequest> {
    let vault_id = vault.vault_id();
    sign(
        vault,
        request_id(&vault_id, b"enroll", &device),
        ControlRequest::ProposeChange(MembershipChange::Enroll {
            device: device_id_from_bytes(device),
            node,
            votes: voting == Voting::Votes,
        }),
    )
}

/// Proposes enrolling a device from a specific pairing transcript so an
/// in-place re-pairing after a cancelled enrollment gets a fresh `request_id`
/// instead of colliding with the cancelled proposal.
pub fn enrollment_request_for_pairing(
    vault: &Vault,
    device: [u8; 16],
    node: DeviceNode,
    voting: Voting,
    transcript: &[u8; 32],
) -> Result<SignedRequest> {
    let vault_id = vault.vault_id();
    let mut subject = [0u8; 48];
    subject[..16].copy_from_slice(&device);
    subject[16..].copy_from_slice(transcript);
    sign(
        vault,
        request_id(&vault_id, b"enroll", &subject),
        ControlRequest::ProposeChange(MembershipChange::Enroll {
            device: device_id_from_bytes(device),
            node,
            votes: voting == Voting::Votes,
        }),
    )
}

/// Proposes removing `device`, with a new epoch key sealed to every other
/// enrolled member in `state`. The key is not kept here: this device, like every
/// remaining one, recovers it from its own envelope once the removal
/// completes, so nothing can activate it early. Fails with
/// `UntracedMembership` if a remaining member's node record is not the one
/// its signed enrollment names.
pub fn removal_request(
    vault: &Vault,
    state: &ControlState,
    device: [u8; 16],
) -> Result<SignedRequest> {
    let vault_id = vault.vault_id();
    let traced = Traced::of(vault, state)?;
    let removed = device_id_from_bytes(device);
    let epoch = state.epoch + 1;
    let key = random_key()?;
    let envelopes = state
        .members()
        .into_iter()
        .filter(|member| *member != removed)
        .map(|member| {
            let node = traced.node(state, member)?;
            Ok((member, seal(&vault_id, node, epoch, &key)?))
        })
        .collect::<Result<Vec<_>>>()?;
    sign(
        vault,
        request_id(
            &vault_id,
            b"remove",
            &[&device[..], &epoch.to_be_bytes()].concat(),
        ),
        ControlRequest::ProposeChange(MembershipChange::Remove {
            device: removed,
            rotation: Rotation {
                epoch,
                check: epoch_key_check(&vault_id, epoch, &key),
                envelopes,
            },
        }),
    )
}

/// Abandons the pending enrollment `request_id`, for a device that never
/// came online. It never received keys.
pub fn cancel_request(vault: &Vault, request_id: [u8; 16]) -> Result<SignedRequest> {
    let vault_id = vault.vault_id();
    sign(
        vault,
        self::request_id(&vault_id, b"cancel", &request_id),
        ControlRequest::CancelEnrollment { request_id },
    )
}

/// Signs a `RegisterPqKey` request publishing this device's deterministic
/// ML-KEM-768 encapsulation key (derived from `vault.recipient_secret()`).
pub fn register_pq_key_request(vault: &Vault) -> Result<SignedRequest> {
    let vault_id = vault.vault_id();
    let own_device = vault.device_id().ok_or(osm_vault_core::Error::Locked)?;
    let recipient = RecipientKeyPair::from_secret(&*vault.recipient_secret()?);
    sign(
        vault,
        request_id(&vault_id, b"pq-key", &own_device),
        ControlRequest::RegisterPqKey {
            pq_recipient_key: recipient.pq_public().as_bytes().to_vec(),
        },
    )
}

/// Returns a signed `RegisterPqKey` request if this device is an active member
/// of `state` and has not yet registered its ML-KEM-768 recipient key.
pub fn pq_key_registration_request(
    vault: &Vault,
    state: &ControlState,
) -> Result<Option<SignedRequest>> {
    if state.epoch == 0 || state.vault_id != vault.vault_id() {
        return Ok(None);
    }
    let own_device = vault.device_id().ok_or(osm_vault_core::Error::Locked)?;
    let me = device_id_from_bytes(own_device);
    if !state.is_active_member(me) {
        return Ok(None);
    }
    if state
        .enrolled_node(me)
        .and_then(|node| node.pq_recipient_key.as_ref())
        .is_some()
    {
        return Ok(None);
    }
    Ok(Some(register_pq_key_request(vault)?))
}

/// Proposes rotating the vault to the next epoch key without removing any
/// member, sealing the new key to every enrolled member in `state` (with
/// hybrid `OSK2` envelopes for every PQ-registered member).
pub fn rotation_request(vault: &Vault, state: &ControlState) -> Result<SignedRequest> {
    let vault_id = vault.vault_id();
    let traced = Traced::of(vault, state)?;
    let epoch = state.epoch + 1;
    let key = random_key()?;
    let envelopes = state
        .members()
        .into_iter()
        .map(|member| {
            let node = traced.node(state, member)?;
            Ok((member, seal(&vault_id, node, epoch, &key)?))
        })
        .collect::<Result<Vec<_>>>()?;
    sign(
        vault,
        request_id(&vault_id, b"rotate", &epoch.to_be_bytes()),
        ControlRequest::RotateKey {
            rotation: Rotation {
                epoch,
                check: epoch_key_check(&vault_id, epoch, &key),
                envelopes,
            },
        },
    )
}

/// What of a control state this vault can trace, by signatures, to devices
/// it already holds keys for: each author's signing key, each member's node
/// record, and each epoch's key check.
///
/// The control-plane database is not under the vault's password, so whoever
/// can write that file can make the state say anything. They cannot make a
/// signature. The founding device's genesis names the first authors and the
/// checks of the epochs it found, each enrollment names the node record of
/// the device it enrolled, and each removal the check of the epoch it
/// introduced; a device takes any of these only when it verifies under a
/// key its vault already has, or one traced that way before. Its own node
/// record must also be its own keys, and a device its vault has revoked is
/// given nothing, whatever the state says.
///
/// One record is not covered: the founding device's recipient key, which
/// came from the Raft membership entry the cluster was formed with,
/// unsigned. On the founding device itself it is checked against its own
/// key; elsewhere the founder is never granted keys (it was given every
/// epoch at genesis and in each removal), but a removal still seals the
/// next key to what the state records for it.
struct Traced {
    keys: BTreeMap<DeviceId, [u8; 32]>,
    nodes: BTreeMap<DeviceId, DeviceNode>,
    founder: Option<DeviceId>,
    genesis_checks: Vec<[u8; 32]>,
    revoked: BTreeSet<DeviceId>,
    /// Devices a signed removal names, under a traced key: removed for
    /// good, whether or not this vault has taken the removal in yet.
    signed_removed: BTreeSet<DeviceId>,
}

impl Traced {
    fn of(vault: &Vault, state: &ControlState) -> Result<Self> {
        let vault_id = vault.vault_id();
        let (me, own_key) = own_identity(vault)?;
        let own_recipient = RecipientKeyPair::from_secret(&*vault.recipient_secret()?);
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
                let Some(signed_pq) = state.pq_key_request(device) else {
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
        // A revoked device stays among the authorized ones, so that what it
        // signed before its removal still verifies.
        let mut keys: BTreeMap<DeviceId, [u8; 32]> = vault
            .authorized_devices()?
            .into_iter()
            .map(|(device, key)| (device_id_from_bytes(device), key))
            .collect();
        let revoked: BTreeSet<DeviceId> = vault
            .revoked_devices()?
            .into_iter()
            .map(device_id_from_bytes)
            .collect();
        let mut nodes = BTreeMap::new();
        let mut founder = None;
        let mut genesis_checks = Vec::new();
        if let Some(genesis) = state.genesis_request() {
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
                        // Never accept an unsigned `pq_recipient_key` on the
                        // founder; trace it solely from a signed `RegisterPqKey`.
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
        // Every enrolled device is an author, removed since or not. In the
        // order they can be traced: a device enrolled by one that joined
        // after this vault last took in an author.
        let mut done = BTreeSet::new();
        loop {
            let mut traced = false;
            for device in state.authors.keys().copied() {
                if done.contains(&device) {
                    continue;
                }
                let Some(signed) = state.enrollment_request(device) else {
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
        // A removal the log shows, signed by a traced device, ends an
        // enrollment for good: the epoch it introduced has no other signed
        // check, so the file cannot keep that epoch and drop the removal.
        let signed_removed: BTreeSet<DeviceId> = state
            .removal_requests()
            .filter_map(|(epoch, signed)| match &signed.request {
                ControlRequest::ProposeChange(MembershipChange::Remove { device, rotation })
                    if rotation.epoch == epoch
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

    /// The node record of `device` as its signed enrollment named it, if
    /// that is what the state records for it.
    fn node(&self, state: &ControlState, device: DeviceId) -> Result<&DeviceNode> {
        self.nodes
            .get(&device)
            .filter(|node| state.enrolled_node(device) == Some(*node))
            .ok_or(Error::UntracedMembership)
    }

    /// Whether `check` is the one signed for `epoch`: by genesis, by the
    /// removal that introduced it, or by a membership-preserving key rotation.
    fn signed_check(&self, state: &ControlState, epoch: u64, check: &[u8; 32]) -> bool {
        if let Some(founded) = epoch
            .checked_sub(1)
            .and_then(|index| self.genesis_checks.get(index as usize))
        {
            return founded == check;
        }
        if let Some(signed) = state.removal_request(epoch) {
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
        if let Some(signed) = state.rotation_request(epoch) {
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

    /// Fails unless every author, member, and epoch check the state names is
    /// traced, there is no check for an epoch not begun, every device this
    /// vault revoked or a signed removal names is removed in it and no other
    /// device is, and the founder, which never lacks an epoch key, is said
    /// to hold them all.
    fn check(&self, state: &ControlState) -> Result<()> {
        for (device, key) in &state.authors {
            if self.keys.get(device) != Some(key) {
                return Err(Error::UntracedMembership);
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
            return Err(Error::UntracedMembership);
        }
        // A revocation stands for good, so a device is revoked only on a
        // removal signed by a traced device, never on the state's word.
        if state
            .removed
            .keys()
            .any(|device| !self.revoked.contains(device) && !self.signed_removed.contains(device))
        {
            return Err(Error::UntracedMembership);
        }
        // An epoch's check is recorded only as the epoch begins.
        if state
            .epoch_checks
            .keys()
            .any(|epoch| *epoch == 0 || *epoch > state.epoch)
        {
            return Err(Error::UntracedMembership);
        }
        for epoch in 1..=state.epoch {
            if !state
                .epoch_checks
                .get(&epoch)
                .is_some_and(|check| self.signed_check(state, epoch, check))
            {
                return Err(Error::UntracedMembership);
            }
        }
        if let Some(founder) = self.founder.filter(|founder| state.is_enrolled(*founder)) {
            if !state.missing_epochs(founder).is_empty() {
                return Err(Error::UntracedMembership);
            }
        }
        Ok(())
    }
}

/// Fails unless the state is one this unlocked vault can trace (see
/// [`Traced`]) and its epoch checks match the epoch keys the vault holds:
/// what an inviter checks before it signs a grant naming that state.
pub(crate) fn verify_state(vault: &Vault, state: &ControlState) -> Result<()> {
    if state.vault_id != vault.vault_id() {
        return Err(Error::VaultMismatch);
    }
    if state.epoch == 0 {
        return Ok(());
    }
    Traced::of(vault, state)?.check(state)?;
    let vault_id = vault.vault_id();
    for (epoch, key) in vault.epoch_keys()? {
        if let Some(check) = state.epoch_checks.get(&epoch) {
            if epoch_key_check(&vault_id, epoch, &key) != *check {
                return Err(Error::EpochKeyMismatch);
            }
        }
    }
    Ok(())
}

/// Grants every enrolled member, voting or not, the epoch keys it lacks and
/// this device holds. Any unlocked member may send these; the first to
/// commit wins and a repeat is recognized. Fails with `UntracedMembership`
/// if a member's node record is not the one its signed enrollment names.
pub fn grant_requests(vault: &Vault, state: &ControlState) -> Result<Vec<SignedRequest>> {
    let vault_id = vault.vault_id();
    let traced = Traced::of(vault, state)?;
    let keys: BTreeMap<u64, _> = vault.epoch_keys()?.into_iter().collect();
    let mut requests = Vec::new();
    for member in state.members() {
        if !state.is_settled_member(member) {
            continue;
        }
        let epochs: Vec<u64> = state
            .missing_epochs(member)
            .into_iter()
            .filter(|epoch| keys.contains_key(epoch))
            .collect();
        if epochs.is_empty() {
            continue;
        }
        // The founder was given every epoch at genesis and in each removal
        // since: a state saying it lacks one was not made by the vault's
        // devices, and its recipient key is the one record nothing signed.
        if traced.founder == Some(member) {
            return Err(Error::UntracedMembership);
        }
        let node = traced.node(state, member)?;
        for chunk in epochs.chunks(MAX_GRANT_ENVELOPES_PER_REQUEST) {
            let envelopes = chunk
                .iter()
                .map(|epoch| seal(&vault_id, node, *epoch, &keys[epoch]))
                .collect::<Result<Vec<_>>>()?;
            let subject: Vec<u8> = device_id_to_bytes(member)
                .into_iter()
                .chain(chunk.iter().flat_map(|epoch| epoch.to_be_bytes()))
                .collect();
            requests.push(sign(
                vault,
                request_id(&vault_id, b"grant", &subject),
                ControlRequest::GrantKeys {
                    device: member,
                    envelopes,
                },
            )?);
        }
    }
    Ok(requests)
}

/// Submits a request and requires that it is (or already was) accepted.
pub async fn submit(node: &ControlNode, request: SignedRequest) -> Result<()> {
    let outcome = node.submit(request.clone()).await?;
    accepted(&outcome, &node.state(), &request)
}

/// Whether `outcome` says `request` took effect. An answer that it already
/// had is about the request accepted under its ID, which is this one only
/// if it asked for the same change, as this device's own log tells
/// ([`ControlState::accepted_as`]): a leader of a build from before
/// 2026-11-27 answers so for any request under that ID.
pub(crate) fn accepted(
    outcome: &Outcome,
    state: &ControlState,
    request: &SignedRequest,
) -> Result<()> {
    match outcome {
        Outcome::Accepted => Ok(()),
        Outcome::AlreadyApplied(earlier) if earlier.is_accepted() => {
            if state.accepted_as(request) == Some(false) {
                Err(Error::Rejected(Rejection::InvalidChange(
                    "another request was accepted under this request's ID".into(),
                )))
            } else {
                Ok(())
            }
        }
        Outcome::Rejected(rejection) => Err(Error::Rejected(rejection.clone())),
        Outcome::AlreadyApplied(earlier) => match &**earlier {
            Outcome::Rejected(rejection) => Err(Error::Rejected(rejection.clone())),
            _ => Err(Error::ProtocolViolation),
        },
        Outcome::Recorded => Err(Error::ProtocolViolation),
    }
}

/// What [`reconcile`] changed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Reconciled {
    /// Authors newly authorized.
    pub authorized: usize,
    /// Devices newly revoked.
    pub revoked: usize,
    /// Epoch keys installed from envelopes.
    pub installed: Vec<u64>,
    /// The epoch new writes moved to.
    pub activated: Option<u64>,
    /// Held revisions applied because their author is now authorized.
    pub released: usize,
    /// A removed device's heads endorsed by this device, which removed it.
    pub endorsed: usize,
    /// Epochs whose keys this device has not been given yet. While the
    /// current one is among them, writes stay fenced.
    pub awaiting_keys: Vec<u64>,
    /// Committed membership removed this device.
    pub removed: bool,
}

/// Brings the vault in line with committed control state.
///
/// While locked it only raises the write fence to the committed epoch, so
/// nothing is written under a superseded key. Unlocked, it also authorizes
/// every author, revokes removed devices, installs the epoch keys sealed to
/// this device (each checked against its committed check), activates the
/// current epoch, applies held revisions whose authors are now authorized,
/// and endorses the last heads of devices this device removed. Call it
/// whenever the state changes and right after unlocking, before processing
/// staged revisions or writing. It is idempotent.
pub fn reconcile(vault: &mut Vault, state: &ControlState) -> Result<Reconciled> {
    let mut report = Reconciled::default();
    if state.epoch == 0 {
        return Ok(report);
    }
    if state.vault_id != vault.vault_id() {
        return Err(Error::VaultMismatch);
    }
    let own = vault.device_id().ok_or(osm_vault_core::Error::Locked)?;
    let me = device_id_from_bytes(own);
    if state.removed.contains_key(&me) {
        report.removed = true;
        return Ok(report);
    }
    if state.epoch > vault.current_epoch() {
        vault.raise_write_fence(state.epoch)?;
    }
    if !vault.is_unlocked() {
        return Ok(report);
    }

    let authorized: BTreeMap<[u8; 16], [u8; 32]> =
        vault.authorized_devices()?.into_iter().collect();
    for (device, key) in &state.authors {
        if authorized
            .get(&device_id_to_bytes(*device))
            .is_some_and(|known| known != key)
        {
            return Err(Error::ProtocolViolation);
        }
    }
    // Authors and members are taken from the state only as far as a
    // signature this vault can verify accounts for them (see `Traced`), and
    // a state that names more is refused before anything changes, so that
    // the owner is told.
    Traced::of(vault, state)?.check(state)?;
    for (device, key) in &state.authors {
        let device = device_id_to_bytes(*device);
        if !authorized.contains_key(&device) {
            vault.authorize_device(device, *key)?;
            report.authorized += 1;
        }
    }
    let revoked: BTreeSet<[u8; 16]> = vault.revoked_devices()?.into_iter().collect();
    for device in state.removed.keys() {
        let device = device_id_to_bytes(*device);
        if !revoked.contains(&device) && vault.revoke_device(device)? {
            report.revoked += 1;
        }
    }

    let vault_id = vault.vault_id();
    let recipient = RecipientKeyPair::from_secret(&*vault.recipient_secret()?);
    let held: BTreeMap<u64, _> = vault.epoch_keys()?.into_iter().collect();
    let sealed = state.envelopes.get(&me);
    for (epoch, check) in &state.epoch_checks {
        if let Some(key) = held.get(epoch) {
            if epoch_key_check(&vault_id, *epoch, key) != *check {
                return Err(Error::EpochKeyMismatch);
            }
            continue;
        }
        let Some(envelope) = sealed.and_then(|sealed| sealed.get(epoch)) else {
            report.awaiting_keys.push(*epoch);
            continue;
        };
        let key = open(&vault_id, *epoch, own_key(vault)?, &recipient, envelope)?;
        if epoch_key_check(&vault_id, *epoch, &key) != *check {
            return Err(Error::EpochKeyMismatch);
        }
        vault.install_epoch_key(*epoch, &key)?;
        report.installed.push(*epoch);
    }
    if state.epoch > vault.current_epoch() && !report.awaiting_keys.contains(&state.epoch) {
        vault.activate_epoch(state.epoch)?;
        report.activated = Some(state.epoch);
    }

    report.released = vault.retry_quarantined()?;
    // Endorsing writes under the current epoch, so only once it is active.
    if vault.current_epoch() >= vault.write_fence() {
        for (device, remover) in &state.removed {
            if *remover == me {
                report.endorsed += vault.endorse_heads_of(device_id_to_bytes(*device))?.len();
            }
        }
    }
    Ok(report)
}

/// Seals `key` for `epoch` to a member's node record, as its signed
/// enrollment / PQ key registration named it (see [`Traced::node`]). Uses
/// hybrid post-quantum `OSK2` whenever the member has a registered ML-KEM-768
/// key, and classical `OSK1` otherwise.
fn seal(vault_id: &[u8; 32], node: &DeviceNode, epoch: u64, key: &[u8; 32]) -> Result<Vec<u8>> {
    let classical = HpkePublicKey::from_bytes(node.recipient_key)?;
    let envelope = match &node.pq_recipient_key {
        Some(pq_bytes) => {
            let pq = PqRecipientPublicKey::from_bytes(pq_bytes)?;
            seal_epoch_key_hybrid(
                VaultId(*vault_id),
                epoch,
                osm_vault_sync::DeviceId(node.public_key),
                classical,
                &pq,
                key,
            )?
        }
        None => seal_epoch_key(
            VaultId(*vault_id),
            epoch,
            osm_vault_sync::DeviceId(node.public_key),
            classical,
            key,
        )?,
    };
    Ok(envelope.to_bytes())
}

/// Opens an `OSK1` or `OSK2` envelope sealed to this device for `epoch`.
pub(crate) fn open(
    vault_id: &[u8; 32],
    epoch: u64,
    public_key: [u8; 32],
    recipient: &RecipientKeyPair,
    envelope: &[u8],
) -> Result<Zeroizing<[u8; 32]>> {
    let envelope = EpochKeyEnvelope::from_bytes(envelope)?;
    Ok(open_epoch_key_for(
        &envelope,
        VaultId(*vault_id),
        epoch,
        osm_vault_sync::DeviceId(public_key),
        recipient,
    )?)
}

/// Opens a hybrid post-quantum `OSK2` envelope sealed to this device for
/// `epoch`, refusing any classical `OSK1` downgrade.
pub(crate) fn open_hybrid(
    vault_id: &[u8; 32],
    epoch: u64,
    public_key: [u8; 32],
    recipient: &RecipientKeyPair,
    envelope: &[u8],
) -> Result<Zeroizing<[u8; 32]>> {
    let envelope = EpochKeyEnvelope::from_bytes(envelope)?;
    Ok(open_epoch_key_hybrid(
        &envelope,
        VaultId(*vault_id),
        epoch,
        osm_vault_sync::DeviceId(public_key),
        recipient,
    )?)
}

fn own_identity(vault: &Vault) -> Result<(DeviceId, [u8; 32])> {
    let device = vault.device_id().ok_or(osm_vault_core::Error::Locked)?;
    Ok((device_id_from_bytes(device), own_key(vault)?))
}

fn own_key(vault: &Vault) -> Result<[u8; 32]> {
    Ok(vault
        .device_public_key()
        .ok_or(osm_vault_core::Error::Locked)?)
}

fn sign(vault: &Vault, request_id: [u8; 16], request: ControlRequest) -> Result<SignedRequest> {
    let (requester, _) = own_identity(vault)?;
    Ok(SignedRequest::sign_with(
        &vault.vault_id(),
        request_id,
        requester,
        request,
        |message| vault.sign_control(message),
    )?)
}

/// A stable request ID for `kind` of request about `subject`.
fn request_id(vault_id: &[u8; 32], kind: &[u8], subject: &[u8]) -> [u8; 16] {
    let digest = Sha256::new()
        .chain_update(b"osm-control-request-id-v1\0")
        .chain_update(vault_id)
        .chain_update((kind.len() as u64).to_be_bytes())
        .chain_update(kind)
        .chain_update(subject)
        .finalize();
    let mut id = [0; 16];
    id.copy_from_slice(&digest[..16]);
    id
}

fn random_key() -> Result<Zeroizing<[u8; 32]>> {
    let mut key = Zeroizing::new([0; 32]);
    getrandom::fill(key.as_mut()).map_err(|_| osm_vault_sync::Error::Randomness)?;
    Ok(key)
}

#[cfg(test)]
mod fixtures;
