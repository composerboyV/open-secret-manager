// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Security-sensitive, transport-independent synchronization primitives.
//!
//! This crate intentionally does not implement discovery, relays, TLS sockets, or a
//! consensus algorithm. The caller owns the direct peer-to-peer transport and must pin
//! the TLS peer to the same [`DeviceId`] passed to envelope verification. Membership
//! changes are only accepted through [`CommittedMembership`], an adapter boundary for
//! entries already committed by a real consensus implementation such as OpenRaft.

mod error;
mod hpke_keys;
#[cfg(feature = "sqlite")]
mod inbox;
#[cfg(feature = "sqlite")]
mod invitation;
#[cfg(feature = "sqlite")]
mod membership;
mod protocol;
#[cfg(feature = "sqlite")]
mod store_version;

pub use ed25519_dalek::{SigningKey, VerifyingKey};
pub use error::{Error, Result};
pub use hpke_keys::{
    open_epoch_key, open_epoch_key_for, open_epoch_key_hybrid, seal_epoch_key,
    seal_epoch_key_hybrid, EpochKeyEnvelope, HpkeKeyPair, HpkePrivateKey, HpkePublicKey,
    PqRecipientKeyPair, PqRecipientPrivateKey, PqRecipientPublicKey, RecipientKeyPair,
    PQ_RECIPIENT_PUBLIC_KEY_LEN,
};
#[cfg(feature = "sqlite")]
pub use inbox::{
    ApplyError, ApplyReport, InboxDisposition, InboxStatus, LockedInbox, ReceiveOutcome,
};
#[cfg(feature = "sqlite")]
pub use invitation::{ApprovedInvitation, InvitationPolicy, InvitationStore, InvitationToken};
#[cfg(feature = "sqlite")]
pub use membership::{
    CommittedMembership, ConsensusPosition, MembershipPhase, MembershipStore, RotationPlan,
    RotationState, StagedRecipientKey,
};
pub use protocol::{
    DeviceId, MessageId, ProtocolLimits, RevisionId, SignedRevision, VaultId, WireRevision,
    MAX_CIPHERTEXT_BYTES,
};
#[cfg(feature = "sqlite")]
pub use store_version::{check_store_version, claim_store_version, set_store_version};

#[cfg(all(test, feature = "sqlite"))]
mod fixture_tests;
#[cfg(all(test, feature = "sqlite"))]
mod properties;
