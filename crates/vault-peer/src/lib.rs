// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Pairing and revision synchronization between the devices of a vault.
//!
//! Pairing steps and [`SyncSession`] are sans-IO: they consume and produce
//! messages. The TLS transport moves them as [`wire`] frames over TLS 1.3
//! with both certificates pinned. Revisions are self-authenticating (signed
//! by their author and verified by the core), so the channel protects
//! confidentiality of metadata and liveness, not revision integrity.
//!
//! Pairing is owner-confirmed: both devices show a short code, and the owner
//! approves on each. The owner's approval then becomes a proposal to the
//! vault's control plane, and a device is a member only once a quorum has
//! enrolled it; [`control`] couples the vault's authors and key epochs to
//! that committed state. The control plane's own messages and sync between
//! members travel over the same pinned TLS ([`MemberEndpoint`]).

pub mod blobs;
pub mod browser;
pub mod control;
mod error;
mod keystore;
mod local;
mod members;
mod pairing;
mod peers;
mod pq;
mod relay;
#[cfg(feature = "relay-ws")]
mod relay_ws;
mod session;
mod transport;
pub mod wire;

/// Hooks for the fuzz targets (`fuzz/`). Never in a build that ships.
#[cfg(feature = "test-hooks")]
#[doc(hidden)]
pub mod fuzzing;

pub use blobs::{
    BlobMessage, BlobServerConnection, BlobSyncReport, MemberBlobClient, BLOB_SYNC_PROTOCOL,
    MAX_BLOB_REPLY_BYTES, MAX_BLOB_REQUEST_BYTES, MAX_HAVE_IDS,
};
pub use browser::{
    serve_browser_fills, BrowserPairingListener, BrowserPeerStore, BrowserRegistry,
    IncomingBrowserPair, PairedBrowser, MAX_PAIRED_BROWSERS,
};
pub use control::Voting;
pub use error::{Error, Result};
pub use keystore::{Keystore, KeystoreError, MemoryKeystore, NoKeystore};
pub use local::{local_addresses, MAX_INVITATION_ADDRESSES};
pub use members::{
    serve_members, serve_relayed, start_node, AddressBook, ControlConnection, ControlLink,
    Incoming, MemberContact, MemberEndpoint, MemberSync, MAX_CONTACTS, MAX_OWN_ADDRESSES,
    MEMBER_PROTOCOL_VERSION,
};
pub use osm_peer_tls::{BrowserKind, BrowserLinkCode};
pub use pairing::{
    approve_enrollment, invite, invite_through_relay, review_commit, EnrollmentGrant, Invitation,
    JoinChallenge, JoinCommit, JoinCommitV2, JoinRequest, JoinReveal, JoinReview, Joiner,
    PendingJoiner, VerifiedCommit, MAX_INVITATION_TTL_SECS, PAIRING_WIRE_VERSION,
};
pub use peers::{KeyKept, Peer, PeerStore, TransportIdentity};
pub use pq::tls_crypto_provider;
#[cfg(feature = "relay-ws")]
pub use relay::serve_relay_with_ws;
pub use relay::{serve_relay, Relay, RelayCode, RELAY_PROTOCOL_VERSION};
#[cfg(feature = "relay-ws")]
pub use relay_ws::{ProxyIpHeader, RelayWsConfig, OSM_CHROME_EXTENSION_ORIGIN, WS_PATH};
pub use session::{SyncMessage, SyncReport, SyncSession, PROTOCOL_VERSION};
pub use transport::{
    listen, start_pairing, start_pairing_with_vault, ApprovedEnrollment, ChallengedJoin,
    IncomingJoin, PairingConnection, PairingListener, PendingJoin, PreparedJoin, SharedVault,
};

#[cfg(test)]
mod control_tests;
#[cfg(test)]
mod fixture;
#[cfg(test)]
mod member_tests;
#[cfg(test)]
mod properties;
#[cfg(test)]
mod sync_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod transport_tests;
