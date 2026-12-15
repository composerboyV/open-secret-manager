// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
use thiserror::Error;

pub type Result<T> = std::result::Result<T, Error>;

/// Errors omit tokens, keys, and plaintext.
#[derive(Debug, Error)]
pub enum Error {
    #[error("vault: {0}")]
    Vault(#[from] osm_vault_core::Error),
    #[error("sync primitive: {0}")]
    Sync(#[from] osm_vault_sync::Error),
    /// Boxed: OpenRaft's storage errors are large.
    #[error("membership: {0}")]
    Membership(Box<osm_vault_membership::Error>),
    #[error("the vault's devices refused the request: {0:?}")]
    Rejected(osm_vault_membership::Rejection),
    #[error("this device is not yet an enrolled member holding the vault's keys")]
    EnrollmentPending,
    #[error("an epoch key does not match the key committed for that epoch")]
    EpochKeyMismatch,
    /// The control-plane database names an author, or keys for a member,
    /// that no signature this vault can verify accounts for: the file was
    /// changed, or it lost the signed records it was built from.
    #[error(
        "this device's record of the vault's members does not match what they signed · if it stays so once the other devices are reachable, start this device over"
    )]
    UntracedMembership,
    /// What the joiner was given to join differs from the membership the
    /// inviting device signed for in its grant.
    #[error("the vault's members are not the ones the inviting device showed · pair again")]
    UnvouchedMembership,
    #[error("peer store: {0}")]
    Database(#[from] rusqlite::Error),
    #[error("invalid invitation code")]
    InvalidInvitation,
    #[error("invitation has expired")]
    InvitationExpired,
    #[error("pairing was not confirmed by the owner")]
    NotConfirmed,
    #[error("message is for a different vault")]
    VaultMismatch,
    #[error("pairing signature is invalid")]
    InvalidSignature,
    #[error(
        "the other device runs a version of the app that cannot sync with this one · update both"
    )]
    UnsupportedVersion,
    #[error("frame exceeds the size limit")]
    FrameTooLarge,
    #[error("malformed frame")]
    MalformedFrame,
    #[error("peer violated the sync protocol")]
    ProtocolViolation,
    #[error("peer sent a revision that failed validation: {0}")]
    InvalidRevision(osm_vault_core::Error),
    #[error("the vault's devices did not accept this device")]
    EnrollmentRefused,
    #[error("that device is not a member of this vault")]
    NotAMember,
    #[error("this device was removed from the vault")]
    Removed,
    #[error("invalid peer address")]
    InvalidAddress,
    #[error("no address is known for that device")]
    AddressUnknown,
    #[error("the peer's TLS certificate does not match its pin")]
    PinMismatch,
    #[error("TLS handshake failed")]
    Handshake,
    #[error("the connection closed unexpectedly")]
    ConnectionClosed,
    #[error("the peer did not respond in time")]
    Timeout,
    #[error("network: {0}")]
    Io(#[from] std::io::Error),
    #[error("transport: {0}")]
    Transport(&'static str),
    #[error("{0}")]
    Keystore(crate::KeystoreError),
    #[error("invalid relay code")]
    InvalidRelayCode,
    #[error(
        "the relay refused this device: its relay code is not the relay's, or the relay is full"
    )]
    RelayRefused,
    #[error("that device is not connected to the relay")]
    RelayAbsent,
    #[error("the relay cannot be reached")]
    RelayUnavailable,
}

impl From<osm_vault_membership::Error> for Error {
    fn from(error: osm_vault_membership::Error) -> Self {
        Self::Membership(Box::new(error))
    }
}
