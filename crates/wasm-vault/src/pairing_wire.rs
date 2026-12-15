#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only

//! Wire-compatible `OSM-PAIR1-` v2 away invitation decoder, Pairing Wire v3
//! (3-flight commit-before-reveal + 6-digit SAS + `EnrollmentGrant`), and
//! member channel opening frames (`Open` / `OpenReply` / `Channel`) for Track 2
//! non-voting Raft learner enrollment.
//!
//! Interoperates byte-for-byte with `crates/vault-peer/src/{pairing,members,transport}.rs`.

use base64ct::{Base64UrlUnpadded, Encoding};
use osm_vault_core::{verify_pairing_signature, PendingDevice};
use osm_vault_sync::RecipientKeyPair;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

pub const INVITATION_PREFIX: &str = "OSM-PAIR1-";
pub const MAX_INVITATION_CODE_LEN: usize = 512;
pub const PAIRING_VERSION_V1: u8 = 1;
pub const PAIRING_VERSION_V2_WITH_RELAY: u8 = 2;
pub const PAIRING_WIRE_VERSION: u8 = 3;
pub const MEMBER_PROTOCOL_VERSION: u16 = 2;
pub const MAX_CONTACTS: usize = 64;
const MAX_ADDRESSES: usize = 4;
const MAX_ADDRESS_LEN: usize = 128;

#[derive(Clone, Serialize, Deserialize)]
struct InvitationBodyV1 {
    version: u8,
    vault_id: [u8; 32],
    inviter_device_id: [u8; 16],
    inviter_public_key: [u8; 32],
    inviter_transport_pin: [u8; 32],
    addresses: Vec<String>,
    token: [u8; 32],
    expires_at: u64,
}

#[derive(Clone, Serialize, Deserialize)]
struct InvitationBodyV2 {
    version: u8,
    vault_id: [u8; 32],
    inviter_device_id: [u8; 16],
    inviter_public_key: [u8; 32],
    inviter_transport_pin: [u8; 32],
    addresses: Vec<String>,
    token: [u8; 32],
    expires_at: u64,
    relay_address: String,
    relay_pin: [u8; 32],
    relay_token: [u8; 32],
}

impl Drop for InvitationBodyV2 {
    fn drop(&mut self) {
        self.token.zeroize();
        self.relay_token.zeroize();
    }
}

/// Relay routing details carried inside an `OSM-PAIR1-` v2 away invitation.
#[derive(Clone)]
pub struct InvitationRelay {
    pub address: String,
    pub pin: [u8; 32],
    pub token: Zeroizing<[u8; 32]>,
}

/// Decoded `OSM-PAIR1-` invitation (zeroizes bearer token on drop).
#[derive(Clone)]
pub struct ParsedInvitation {
    pub vault_id: [u8; 32],
    pub inviter_device_id: [u8; 16],
    pub inviter_public_key: [u8; 32],
    pub inviter_transport_pin: [u8; 32],
    pub addresses: Vec<String>,
    pub token: Zeroizing<[u8; 32]>,
    pub expires_at: u64,
    pub relay: Option<InvitationRelay>,
}

impl ParsedInvitation {
    pub fn decode(code: &str) -> Result<Self, String> {
        let code = code.trim();
        if code.len() > MAX_INVITATION_CODE_LEN {
            return Err("invitation code is too long".into());
        }
        let encoded = code
            .strip_prefix(INVITATION_PREFIX)
            .ok_or_else(|| "invitation code must start with OSM-PAIR1-".to_owned())?;
        let bytes = Zeroizing::new(
            Base64UrlUnpadded::decode_vec(encoded)
                .map_err(|_| "invalid base64url in invitation code".to_owned())?,
        );
        match bytes.first().copied() {
            Some(PAIRING_VERSION_V1) => {
                let (body, rest): (InvitationBodyV1, _) = postcard::take_from_bytes(&bytes)
                    .map_err(|_| "malformed v1 invitation".to_owned())?;
                let canonical = postcard::to_allocvec(&body)
                    .map(Zeroizing::new)
                    .is_ok_and(|again| again.as_slice() == bytes.as_slice());
                if !rest.is_empty() || !canonical || !valid_addresses(&body.addresses) {
                    return Err("non-canonical or invalid v1 invitation".into());
                }
                Ok(Self {
                    vault_id: body.vault_id,
                    inviter_device_id: body.inviter_device_id,
                    inviter_public_key: body.inviter_public_key,
                    inviter_transport_pin: body.inviter_transport_pin,
                    addresses: body.addresses,
                    token: Zeroizing::new(body.token),
                    expires_at: body.expires_at,
                    relay: None,
                })
            }
            Some(PAIRING_VERSION_V2_WITH_RELAY) => {
                let (wide, rest): (InvitationBodyV2, _) = postcard::take_from_bytes(&bytes)
                    .map_err(|_| "malformed v2 invitation".to_owned())?;
                let canonical = postcard::to_allocvec(&wide)
                    .map(Zeroizing::new)
                    .is_ok_and(|again| again.as_slice() == bytes.as_slice());
                if !rest.is_empty()
                    || !canonical
                    || !valid_addresses(&wide.addresses)
                    || wide.relay_address.is_empty()
                    || wide.relay_address.len() > MAX_ADDRESS_LEN
                {
                    return Err("non-canonical or invalid v2 invitation".into());
                }
                Ok(Self {
                    vault_id: wide.vault_id,
                    inviter_device_id: wide.inviter_device_id,
                    inviter_public_key: wide.inviter_public_key,
                    inviter_transport_pin: wide.inviter_transport_pin,
                    addresses: wide.addresses.clone(),
                    token: Zeroizing::new(wide.token),
                    expires_at: wide.expires_at,
                    relay: Some(InvitationRelay {
                        address: wide.relay_address.clone(),
                        pin: wide.relay_pin,
                        token: Zeroizing::new(wide.relay_token),
                    }),
                })
            }
            Some(_) => Err("unsupported invitation version".into()),
            None => Err("empty invitation code".into()),
        }
    }
}

fn valid_addresses(addresses: &[String]) -> bool {
    addresses.len() <= MAX_ADDRESSES
        && addresses
            .iter()
            .all(|a| !a.is_empty() && a.len() <= MAX_ADDRESS_LEN)
}

/// Wire-compatible `MemberContact` (`crates/vault-peer/src/members.rs`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberContact {
    pub device_id: [u8; 16],
    pub transport_pin: [u8; 32],
    pub address: Option<String>,
}

pub fn valid_contacts(contacts: &[MemberContact]) -> bool {
    contacts.len() <= MAX_CONTACTS
        && contacts.iter().all(|c| {
            c.address
                .as_deref()
                .is_none_or(|a| !a.is_empty() && a.len() <= MAX_ADDRESS_LEN)
        })
}

/// Flight 1 of Pairing Wire v3 (`crates/vault-peer/src/pairing.rs`).
#[derive(Serialize, Deserialize)]
pub struct JoinCommit {
    pub version: u8,
    pub vault_id: [u8; 32],
    pub token: [u8; 32],
    pub joiner_device_id: [u8; 16],
    pub joiner_public_key: [u8; 32],
    pub joiner_hpke_key: [u8; 32],
    pub joiner_pq_key: Vec<u8>,
    pub joiner_transport_pin: [u8; 32],
    pub joiner_commit: [u8; 32],
    pub relay_binding: [u8; 32],
    pub signature: Vec<u8>,
}

impl Drop for JoinCommit {
    fn drop(&mut self) {
        self.token.zeroize();
    }
}

/// Flight 2 of Pairing Wire v3.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinChallenge {
    pub version: u8,
    pub inviter_nonce: [u8; 32],
    pub voting: bool,
}

/// Flight 3 of Pairing Wire v3.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinReveal {
    pub version: u8,
    pub joiner_nonce: [u8; 32],
}

/// Signed enrollment grant sent by inviter once enrollment proposal commits.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentGrant {
    pub version: u8,
    pub vault_id: [u8; 32],
    pub request_id: [u8; 16],
    pub recovery_check: Option<[u8; 32]>,
    pub members: Vec<MemberContact>,
    pub inviter_port: Option<u16>,
    pub authority: [u8; 32],
    pub signature: Vec<u8>,
}

impl EnrollmentGrant {
    pub fn signed_message(&self, transcript: &[u8; 32]) -> Vec<u8> {
        let mut message = b"enrollment-grant\0".to_vec();
        message.extend_from_slice(transcript);
        message.push(self.version);
        message.extend_from_slice(&self.vault_id);
        message.extend_from_slice(&self.request_id);
        match &self.recovery_check {
            Some(check) => {
                message.push(1);
                message.extend_from_slice(check);
            }
            None => message.push(0),
        }
        message.extend_from_slice(&(self.members.len() as u64).to_be_bytes());
        for member in &self.members {
            message.extend_from_slice(&member.device_id);
            message.extend_from_slice(&member.transport_pin);
            match &member.address {
                Some(address) => {
                    message.push(1);
                    push_field(&mut message, address.as_bytes());
                }
                None => message.push(0),
            }
        }
        match self.inviter_port {
            Some(port) => {
                message.push(1);
                message.extend_from_slice(&port.to_be_bytes());
            }
            None => message.push(0),
        }
        message.extend_from_slice(&self.authority);
        message
    }
}

/// Flight 4 wrapper (`crates/vault-peer/src/transport.rs`).
#[derive(Serialize, Deserialize)]
pub enum PairingReply {
    Declined,
    Enrollment(EnrollmentGrant),
    Refused,
}

/// Member channel discriminant (`crates/vault-peer/src/members.rs`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Channel {
    Control,
    Sync,
}

/// Member connection opening frame.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Open {
    pub version: u16,
    pub vault_id: [u8; 32],
    pub channel: Channel,
    pub listen_port: Option<u16>,
    pub roster: Vec<MemberContact>,
}

/// Member connection opening reply.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum OpenReply {
    Welcome { roster: Vec<MemberContact> },
    UnsupportedVersion,
    VaultMismatch,
    NotAMember,
    Removed,
}

/// Pure-Rust Pairing Wire v3 joiner state machine (non-voting learner only).
pub struct PendingPairingJoiner {
    pub invitation: ParsedInvitation,
    pub pending_device: PendingDevice,
    pub recipient: RecipientKeyPair,
    pub transport_pin: [u8; 32],
    pre_transcript: [u8; 32],
    joiner_nonce: Zeroizing<[u8; 32]>,
}

pub struct ChallengedPairingJoiner {
    pub invitation: ParsedInvitation,
    pub pending_device: PendingDevice,
    pub recipient: RecipientKeyPair,
    pub transport_pin: [u8; 32],
    pub transcript: [u8; 32],
    pub voting: bool,
}

impl PendingPairingJoiner {
    pub fn start(
        invitation: ParsedInvitation,
        transport_pin: [u8; 32],
        now_unix: u64,
    ) -> Result<(Self, JoinCommit), String> {
        if now_unix >= invitation.expires_at {
            return Err("invitation has expired".into());
        }
        let pending_device = PendingDevice::generate();
        let recipient = RecipientKeyPair::from_secret(&pending_device.recipient_secret());
        let mut joiner_nonce = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *joiner_nonce).map_err(|_| "randomness unavailable".to_owned())?;
        let joiner_commit = commit_nonce(&joiner_nonce);
        let r_binding = relay_binding(invitation.relay.as_ref());

        let mut commit = JoinCommit {
            version: PAIRING_WIRE_VERSION,
            vault_id: invitation.vault_id,
            token: *invitation.token,
            joiner_device_id: pending_device.device_id(),
            joiner_public_key: pending_device.public_key(),
            joiner_hpke_key: recipient.classical_public().as_bytes(),
            joiner_pq_key: recipient.pq_public().as_bytes().to_vec(),
            joiner_transport_pin: transport_pin,
            joiner_commit,
            relay_binding: r_binding,
            signature: Vec::new(),
        };
        let pre_transcript = pre_transcript_v3(&invitation, &commit);
        commit.signature = pending_device
            .sign_pairing(&commit_message_v3(&pre_transcript))
            .to_vec();
        Ok((
            Self {
                invitation,
                pending_device,
                recipient,
                transport_pin,
                pre_transcript,
                joiner_nonce,
            },
            commit,
        ))
    }

    /// Accepts Flight 2 (`JoinChallenge`), enforcing non-voting learner mode
    /// (`challenge.voting == false`), and returns Flight 3 (`JoinReveal`) plus
    /// the challenged joiner holding the derived 6-digit SAS.
    pub fn accept_challenge(
        self,
        challenge: &JoinChallenge,
    ) -> Result<(ChallengedPairingJoiner, JoinReveal), String> {
        if challenge.version != PAIRING_WIRE_VERSION {
            return Err("unsupported pairing wire version".into());
        }
        if challenge.voting {
            return Err(
                "browser standalone vault can only join as a non-voting learner (invite without-vote)"
                    .into(),
            );
        }
        let transcript = transcript_v3(
            &self.pre_transcript,
            &challenge.inviter_nonce,
            &self.joiner_nonce,
            challenge.voting,
        );
        let reveal = JoinReveal {
            version: PAIRING_WIRE_VERSION,
            joiner_nonce: *self.joiner_nonce,
        };
        Ok((
            ChallengedPairingJoiner {
                invitation: self.invitation,
                pending_device: self.pending_device,
                recipient: self.recipient,
                transport_pin: self.transport_pin,
                transcript,
                voting: challenge.voting,
            },
            reveal,
        ))
    }
}

impl ChallengedPairingJoiner {
    pub fn sas(&self) -> String {
        short_code_v3(&self.transcript)
    }

    pub fn device_id(&self) -> [u8; 16] {
        self.pending_device.device_id()
    }

    pub fn verify_grant(&self, grant: &EnrollmentGrant) -> Result<Vec<MemberContact>, String> {
        if grant.version != PAIRING_WIRE_VERSION {
            return Err("unsupported grant version".into());
        }
        if grant.vault_id != self.invitation.vault_id {
            return Err("grant vault ID mismatch".into());
        }
        verify_pairing_signature(
            &self.invitation.inviter_public_key,
            &grant.signed_message(&self.transcript),
            &grant.signature,
        )
        .map_err(|_| "invalid enrollment grant signature".to_owned())?;
        if !valid_contacts(&grant.members) {
            return Err("invalid member contact list in grant".into());
        }
        let inviter = grant
            .members
            .iter()
            .find(|m| m.device_id == self.invitation.inviter_device_id)
            .ok_or_else(|| "grant does not include inviter".to_owned())?;
        if inviter.transport_pin != self.invitation.inviter_transport_pin {
            return Err("grant inviter transport pin mismatch".into());
        }
        Ok(grant.members.clone())
    }
}

fn commit_nonce(joiner_nonce: &[u8; 32]) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"osm-pairing-commit-v2\0")
        .chain_update(joiner_nonce)
        .finalize()
        .into()
}

fn relay_binding(relay: Option<&InvitationRelay>) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"osm-pairing-relay-v2\0");
    match relay {
        None => hasher.update([0]),
        Some(code) => {
            hasher.update([1]);
            let address = code.address.as_bytes();
            hasher.update((address.len() as u64).to_be_bytes());
            hasher.update(address);
            hasher.update(code.pin);
            hasher.update(*code.token);
        }
    }
    hasher.finalize().into()
}

fn pre_transcript_v3(invitation: &ParsedInvitation, commit: &JoinCommit) -> [u8; 32] {
    let token_digest = Sha256::new()
        .chain_update(b"osm-pairing-token-v3\0")
        .chain_update(*invitation.token)
        .finalize();
    Sha256::new()
        .chain_update(b"osm-pairing-pre-transcript-v3\0")
        .chain_update(invitation.vault_id)
        .chain_update(invitation.inviter_device_id)
        .chain_update(invitation.inviter_public_key)
        .chain_update(invitation.inviter_transport_pin)
        .chain_update(token_digest)
        .chain_update(commit.joiner_device_id)
        .chain_update(commit.joiner_public_key)
        .chain_update(commit.joiner_hpke_key)
        .chain_update((commit.joiner_pq_key.len() as u64).to_be_bytes())
        .chain_update(&commit.joiner_pq_key)
        .chain_update(commit.joiner_transport_pin)
        .chain_update(commit.joiner_commit)
        .chain_update(commit.relay_binding)
        .finalize()
        .into()
}

fn transcript_v3(
    pre_transcript: &[u8; 32],
    inviter_nonce: &[u8; 32],
    joiner_nonce: &[u8; 32],
    voting: bool,
) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"osm-pairing-transcript-v3\0")
        .chain_update(pre_transcript)
        .chain_update(inviter_nonce)
        .chain_update(joiner_nonce)
        .chain_update([u8::from(voting)])
        .finalize()
        .into()
}

fn commit_message_v3(pre_transcript: &[u8; 32]) -> Vec<u8> {
    let mut message = b"join-commit-v3\0".to_vec();
    message.extend_from_slice(pre_transcript);
    message
}

fn short_code_v3(transcript: &[u8; 32]) -> String {
    let digest = Sha256::new()
        .chain_update(b"osm-pairing-sas-v3\0")
        .chain_update(transcript)
        .finalize();
    let value = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]) % 1_000_000;
    format!("{:03} {:03}", value / 1000, value % 1000)
}

fn push_field(target: &mut Vec<u8>, value: &[u8]) {
    target.extend_from_slice(&(value.len() as u64).to_be_bytes());
    target.extend_from_slice(value);
}
