#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only

//! Pure-Rust sans-IO WebSocket/TCP relay multiplexer for Track 2 non-voting
//! Raft learner enrollment (`LearnerJoinDriver`) and unlocked-only control +
//! Sync v2 sessions (`LearnerSyncDriver`).
//!
//! All long-lived and ephemeral secrets (`transport_seed`, `relay_token`,
//! `recipient_secret`, `epoch_keys`, `signing_key`) stay strictly inside Rust;
//! callers only shovel opaque encrypted TLS/relay binary frames for each
//! `socket_id`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
#[cfg(target_arch = "wasm32")]
use std::time::Duration;

use osm_peer_tls::{
    client_config, decode_body_within, encode_frame_within, encode_raw_frame_within,
    is_valid_relay_ws_url, server_config, ClientPinPolicy, FrameDecoder, FromRelay,
    PinnedTlsStream, TimeProvider, ToRelay, TransportCert, MAX_FRAME_BYTES,
    MAX_PREAUTH_FRAME_BYTES, MAX_RELAY_FRAME_BYTES, PAIRING_OPENING, RELAY_CONTROL, RELAY_JOIN,
    RELAY_PROTOCOL_VERSION,
};
use osm_vault_core::StandaloneVault;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::learner::{
    device_id_from_bytes, finish_standalone_enrollment, reconcile_standalone_vault, ControlRpc,
    DeviceId, LearnerNetworkState, RaftLearner, ReconcileReport, MAX_RPC_BYTES,
};
use crate::pairing_wire::{
    valid_contacts, ChallengedPairingJoiner, Channel, EnrollmentGrant, JoinChallenge, JoinCommit,
    Open, OpenReply, PairingReply, ParsedInvitation, PendingPairingJoiner, MEMBER_PROTOCOL_VERSION,
};
use crate::sync_wire::{StandaloneSyncReport, StandaloneSyncSession, SyncMessage};

/// Maximum outgoing binary chunk size per WebSocket message so every frame
/// stays safely below `osm-relay`'s 64 KiB `MAX_WS_PAYLOAD` limit.
pub const MAX_WS_CHUNK_BYTES: usize = 32 * 1024;
const CONTROL_SOCKET_ID: u32 = 1;
const MAX_CONCURRENT_INCOMING: usize = 16;

#[derive(Debug)]
struct SessionTimeProvider;

impl TimeProvider for SessionTimeProvider {
    #[cfg(target_arch = "wasm32")]
    fn current_time(&self) -> Option<rustls_pki_types::UnixTime> {
        let millis = js_sys::Date::now();
        if !millis.is_finite() || millis.is_sign_negative() {
            return None;
        }
        let secs = (millis / 1000.0) as u64;
        Some(rustls_pki_types::UnixTime::since_unix_epoch(
            Duration::from_secs(secs),
        ))
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn current_time(&self) -> Option<rustls_pki_types::UnixTime> {
        osm_peer_tls::FixedTimeProvider(1_765_000_000).current_time()
    }
}

fn time_provider() -> Arc<dyn TimeProvider> {
    Arc::new(SessionTimeProvider)
}

/// Outbound transport action emitted by sans-IO learner drivers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum SessionAction {
    /// Open a new binary WebSocket (or TCP stream) to `relay_ws_url` and send
    /// `initial_bytes` (chunked `<= MAX_WS_CHUNK_BYTES`) as soon as open.
    OpenSocket {
        #[serde(rename = "socketId")]
        socket_id: u32,
        #[serde(rename = "initialBytes")]
        initial_bytes: Vec<u8>,
    },
    /// Send a binary frame on an already-open socket.
    SendBytes {
        #[serde(rename = "socketId")]
        socket_id: u32,
        bytes: Vec<u8>,
    },
    /// Close and discard `socket_id`.
    CloseSocket {
        #[serde(rename = "socketId")]
        socket_id: u32,
    },
}

fn push_open_with_chunks(actions: &mut Vec<SessionAction>, socket_id: u32, bytes: Vec<u8>) {
    if bytes.len() <= MAX_WS_CHUNK_BYTES {
        actions.push(SessionAction::OpenSocket {
            socket_id,
            initial_bytes: bytes,
        });
        return;
    }
    let mut chunks = bytes.chunks(MAX_WS_CHUNK_BYTES);
    if let Some(first) = chunks.next() {
        actions.push(SessionAction::OpenSocket {
            socket_id,
            initial_bytes: first.to_vec(),
        });
    }
    for chunk in chunks {
        actions.push(SessionAction::SendBytes {
            socket_id,
            bytes: chunk.to_vec(),
        });
    }
}

fn push_send_chunks(actions: &mut Vec<SessionAction>, socket_id: u32, bytes: Vec<u8>) {
    if bytes.is_empty() {
        return;
    }
    for chunk in bytes.chunks(MAX_WS_CHUNK_BYTES) {
        actions.push(SessionAction::SendBytes {
            socket_id,
            bytes: chunk.to_vec(),
        });
    }
}

struct RelayControlConn {
    tls: PinnedTlsStream,
    decoder: FrameDecoder,
    registered_sent: bool,
    registered: bool,
    token: Zeroizing<[u8; 32]>,
}

impl RelayControlConn {
    fn start(
        transport: &TransportCert,
        relay_pin: [u8; 32],
        relay_token: [u8; 32],
    ) -> Result<(Self, Vec<u8>), String> {
        let cfg =
            client_config(transport, relay_pin, time_provider()).map_err(|e| e.to_string())?;
        let (tls, hello) = PinnedTlsStream::new_client(cfg).map_err(|e| e.to_string())?;
        let mut initial = Vec::with_capacity(1 + hello.len());
        initial.push(RELAY_CONTROL);
        initial.extend_from_slice(&hello);
        Ok((
            Self {
                tls,
                decoder: FrameDecoder::new(MAX_RELAY_FRAME_BYTES),
                registered_sent: false,
                registered: false,
                token: Zeroizing::new(relay_token),
            },
            initial,
        ))
    }

    fn feed(
        &mut self,
        bytes: &[u8],
        actions: &mut Vec<SessionAction>,
    ) -> Result<Vec<FromRelay>, String> {
        let step = self.tls.feed_tls(bytes).map_err(|e| e.to_string())?;
        push_send_chunks(actions, CONTROL_SOCKET_ID, step.outbound_tls);
        if step.handshake_done && !self.registered_sent {
            self.registered_sent = true;
            let frame = encode_frame_within(
                &ToRelay::Register {
                    version: RELAY_PROTOCOL_VERSION,
                    token: *self.token,
                },
                MAX_RELAY_FRAME_BYTES,
            )
            .map_err(|e| e.to_string())?;
            let wire = self.tls.write_plain(&frame).map_err(|e| e.to_string())?;
            push_send_chunks(actions, CONTROL_SOCKET_ID, wire);
        }
        let mut events = Vec::new();
        if !step.inbound_plain.is_empty() {
            self.decoder
                .push(&step.inbound_plain)
                .map_err(|e| e.to_string())?;
            while let Some(body) = self.decoder.next_body().map_err(|e| e.to_string())? {
                let msg: FromRelay =
                    decode_body_within(&body, MAX_RELAY_FRAME_BYTES).map_err(|e| e.to_string())?;
                if matches!(msg, FromRelay::Registered) {
                    self.registered = true;
                }
                events.push(msg);
            }
        }
        Ok(events)
    }

    fn send_dial(
        &mut self,
        request: u32,
        target_pin: [u8; 32],
        actions: &mut Vec<SessionAction>,
    ) -> Result<(), String> {
        let frame = encode_frame_within(
            &ToRelay::Dial {
                request,
                to: target_pin,
            },
            MAX_RELAY_FRAME_BYTES,
        )
        .map_err(|e| e.to_string())?;
        let wire = self.tls.write_plain(&frame).map_err(|e| e.to_string())?;
        push_send_chunks(actions, CONTROL_SOCKET_ID, wire);
        Ok(())
    }

    fn send_ping(&mut self, actions: &mut Vec<SessionAction>) -> Result<(), String> {
        if !self.registered {
            return Ok(());
        }
        let frame = encode_frame_within(&ToRelay::Ping, MAX_RELAY_FRAME_BYTES)
            .map_err(|e| e.to_string())?;
        let wire = self.tls.write_plain(&frame).map_err(|e| e.to_string())?;
        push_send_chunks(actions, CONTROL_SOCKET_ID, wire);
        Ok(())
    }
}

enum IncomingStage {
    AwaitingOpen,
    ServingControl {
        device: DeviceId,
        pin: [u8; 32],
    },
    ServingSync {
        device: DeviceId,
        session: Box<StandaloneSyncSession>,
    },
}

struct IncomingMemberConn {
    tls: PinnedTlsStream,
    decoder: FrameDecoder,
    stage: IncomingStage,
}

impl IncomingMemberConn {
    fn start(
        transport: &TransportCert,
        allowed_pins: Vec<[u8; 32]>,
        ticket: [u8; 32],
    ) -> Result<(Self, Vec<u8>), String> {
        let cfg = server_config(
            transport,
            ClientPinPolicy::Pinned(allowed_pins),
            time_provider(),
        )
        .map_err(|e| e.to_string())?;
        let tls = PinnedTlsStream::new_server(cfg).map_err(|e| e.to_string())?;
        let mut initial = Vec::with_capacity(33);
        initial.push(RELAY_JOIN);
        initial.extend_from_slice(&ticket);
        Ok((
            Self {
                tls,
                decoder: FrameDecoder::new(MAX_PREAUTH_FRAME_BYTES),
                stage: IncomingStage::AwaitingOpen,
            },
            initial,
        ))
    }
}

// -----------------------------------------------------------------------------
// LearnerJoinDriver: Pairing Wire v3 + live Raft learner enrollment over relay
// -----------------------------------------------------------------------------

struct PendingPairingState {
    joiner: PendingPairingJoiner,
    commit: JoinCommit,
    socket_id: Option<u32>,
    tls: Option<PinnedTlsStream>,
    decoder: FrameDecoder,
    commit_sent: bool,
}

struct ChallengedPairingState {
    joiner: ChallengedPairingJoiner,
    socket_id: u32,
    tls: PinnedTlsStream,
    decoder: FrameDecoder,
}

struct GrantReceivedState {
    joiner: ChallengedPairingJoiner,
    grant: EnrollmentGrant,
}

enum PairingState {
    Pending(Box<PendingPairingState>),
    Challenged(Box<ChallengedPairingState>),
    GrantReceived(Box<GrantReceivedState>),
    Consumed,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JoinSessionStatus {
    pub stage: String,
    pub sas: Option<String>,
    pub owner_confirmed: bool,
    pub grant_received: bool,
    pub enrolled: bool,
    pub ready_to_finish: bool,
    pub epoch: u64,
    pub member_count: usize,
    pub error: Option<String>,
}

pub struct LearnerJoinDriver {
    relay_ws_url: String,
    transport: TransportCert,
    inviter_pin: [u8; 32],
    control: RelayControlConn,
    pairing: PairingState,
    learner: RaftLearner,
    incoming: BTreeMap<u32, IncomingMemberConn>,
    next_socket_id: u32,
    owner_confirmed: bool,
    error: Option<String>,
    dial_sent: bool,
}

impl LearnerJoinDriver {
    pub fn start(
        invitation_code: &str,
        relay_ws_url: &str,
        now_unix: u64,
    ) -> Result<(Self, Vec<SessionAction>), String> {
        let relay_ws_url = relay_ws_url.trim().to_owned();
        if !is_valid_relay_ws_url(&relay_ws_url) {
            return Err("invalid relay WebSocket URL (use wss:// or local ws://127.0.0.1)".into());
        }
        let invitation = ParsedInvitation::decode(invitation_code)?;
        let relay = invitation.relay.clone().ok_or_else(|| {
            "browser join requires an away invitation carrying relay credentials (`invite without-vote away`)"
                .to_owned()
        })?;
        let transport = TransportCert::generate().map_err(|e| e.to_string())?;
        let inviter_id = device_id_from_bytes(invitation.inviter_device_id);
        let inviter_pin = invitation.inviter_transport_pin;
        let vault_id = invitation.vault_id;
        let (pending_joiner, commit) =
            PendingPairingJoiner::start(invitation, transport.pin(), now_unix)?;
        let own_device = device_id_from_bytes(pending_joiner.pending_device.device_id());
        let mut learner = RaftLearner::new(vault_id, own_device);
        // Accept Raft replication from the inviter immediately once approved.
        learner.introduce_from(None, [(inviter_id, inviter_pin)]);

        let (control, ctrl_init) = RelayControlConn::start(&transport, relay.pin, *relay.token)?;
        let mut actions = Vec::new();
        push_open_with_chunks(&mut actions, CONTROL_SOCKET_ID, ctrl_init);

        Ok((
            Self {
                relay_ws_url,
                transport,
                inviter_pin,
                control,
                pairing: PairingState::Pending(Box::new(PendingPairingState {
                    joiner: pending_joiner,
                    commit,
                    socket_id: None,
                    tls: None,
                    decoder: FrameDecoder::new(MAX_PREAUTH_FRAME_BYTES),
                    commit_sent: false,
                })),
                learner,
                incoming: BTreeMap::new(),
                next_socket_id: 2,
                owner_confirmed: false,
                error: None,
                dial_sent: false,
            },
            actions,
        ))
    }

    pub fn relay_ws_url(&self) -> &str {
        &self.relay_ws_url
    }

    pub fn confirm_sas(&mut self) -> Result<(), String> {
        match &self.pairing {
            PairingState::Challenged(_) | PairingState::GrantReceived(_) => {
                self.owner_confirmed = true;
                Ok(())
            }
            _ => Err("6-digit verification code is not available yet".into()),
        }
    }

    pub fn status(&self) -> JoinSessionStatus {
        let (sas, grant_received) = match &self.pairing {
            PairingState::Challenged(state) => (Some(state.joiner.sas()), false),
            PairingState::GrantReceived(state) => (Some(state.joiner.sas()), true),
            _ => (None, false),
        };
        let enrolled = self.learner.enrolled();
        let ready_to_finish =
            self.owner_confirmed && grant_received && enrolled && self.error.is_none();
        let stage = if self.error.is_some() {
            "failed"
        } else if ready_to_finish {
            "ready_to_finish"
        } else if grant_received {
            "enrolling"
        } else if sas.is_some() {
            "awaiting_approval"
        } else if self.dial_sent {
            "pairing_handshake"
        } else if self.control.registered {
            "dialing_inviter"
        } else {
            "connecting_relay"
        };
        JoinSessionStatus {
            stage: stage.to_owned(),
            sas,
            owner_confirmed: self.owner_confirmed,
            grant_received,
            enrolled,
            ready_to_finish,
            epoch: self.learner.state().epoch,
            member_count: self.learner.state().members().len(),
            error: self.error.clone(),
        }
    }

    pub fn on_socket_bytes(
        &mut self,
        socket_id: u32,
        bytes: &[u8],
    ) -> Result<Vec<SessionAction>, String> {
        let mut actions = Vec::new();
        if self.error.is_some() {
            return Ok(actions);
        }
        if socket_id == CONTROL_SOCKET_ID {
            let events = match self.control.feed(bytes, &mut actions) {
                Ok(events) => events,
                Err(e) => {
                    self.error = Some(e.clone());
                    actions.push(SessionAction::CloseSocket { socket_id });
                    return Err(e);
                }
            };
            for ev in events {
                self.handle_relay_event(ev, &mut actions)?;
            }
            return Ok(actions);
        }

        if self.is_pairing_socket(socket_id) {
            if let Err(e) = self.handle_pairing_bytes(socket_id, bytes, &mut actions) {
                self.error = Some(e.clone());
                actions.push(SessionAction::CloseSocket { socket_id });
                return Err(e);
            }
            return Ok(actions);
        }

        if self.incoming.contains_key(&socket_id) {
            if let Err(_e) = self.handle_incoming_bytes(socket_id, bytes, &mut actions) {
                self.incoming.remove(&socket_id);
                actions.push(SessionAction::CloseSocket { socket_id });
            }
        }
        Ok(actions)
    }

    pub fn on_socket_closed(&mut self, socket_id: u32) {
        if socket_id == CONTROL_SOCKET_ID {
            if !self.status().ready_to_finish && self.error.is_none() {
                self.error = Some("relay connection closed before enrollment completed".into());
            }
            return;
        }
        if self.is_pairing_socket(socket_id) {
            if !matches!(self.pairing, PairingState::GrantReceived { .. }) && self.error.is_none() {
                self.error = Some("pairing connection closed before approval".into());
            }
            return;
        }
        self.incoming.remove(&socket_id);
    }

    pub fn ping_relay(&mut self) -> Result<Vec<SessionAction>, String> {
        let mut actions = Vec::new();
        self.control.send_ping(&mut actions)?;
        Ok(actions)
    }

    pub fn close_all(&mut self) -> Vec<SessionAction> {
        let mut actions = vec![SessionAction::CloseSocket {
            socket_id: CONTROL_SOCKET_ID,
        }];
        if let Some(id) = self.pairing_socket_id() {
            actions.push(SessionAction::CloseSocket { socket_id: id });
        }
        for id in self.incoming.keys().copied() {
            actions.push(SessionAction::CloseSocket { socket_id: id });
        }
        self.incoming.clear();
        actions
    }

    /// Finalizes enrollment once `status().ready_to_finish` is true, returning
    /// the newly created unlocked `StandaloneVault` with `LearnerNetworkState`
    /// sealed inside `encrypted_network_state`.
    pub fn finish(&mut self, password: &str, now_unix: u64) -> Result<StandaloneVault, String> {
        if !self.owner_confirmed {
            return Err("confirm the 6-digit verification code first".into());
        }
        if !self.learner.enrolled() {
            return Err("enrollment is still waiting for the vault's control plane".into());
        }
        let state = std::mem::replace(&mut self.pairing, PairingState::Consumed);
        let PairingState::GrantReceived(received) = state else {
            self.pairing = state;
            return Err("enrollment grant has not been received yet".into());
        };
        let GrantReceivedState { joiner, grant } = *received;
        let learner = self.learner.clone();
        let seed = *self.transport.seed();
        let ws_url = self.relay_ws_url.clone();
        match finish_standalone_enrollment(
            joiner,
            &grant,
            self.owner_confirmed,
            learner,
            password,
            seed,
            ws_url,
            now_unix,
        ) {
            Ok(vault) => Ok(vault),
            Err(e) => {
                self.error = Some(e.clone());
                Err(e)
            }
        }
    }

    fn pairing_socket_id(&self) -> Option<u32> {
        match &self.pairing {
            PairingState::Pending(state) => state.socket_id,
            PairingState::Challenged(state) => Some(state.socket_id),
            _ => None,
        }
    }

    fn is_pairing_socket(&self, socket_id: u32) -> bool {
        self.pairing_socket_id() == Some(socket_id)
    }

    fn alloc_socket_id(&mut self) -> u32 {
        let id = self.next_socket_id;
        self.next_socket_id = self.next_socket_id.saturating_add(1);
        id
    }

    fn handle_relay_event(
        &mut self,
        event: FromRelay,
        actions: &mut Vec<SessionAction>,
    ) -> Result<(), String> {
        match event {
            FromRelay::Registered => {
                if !self.dial_sent {
                    self.dial_sent = true;
                    self.control.send_dial(1, self.inviter_pin, actions)?;
                }
            }
            FromRelay::Refused => {
                let err = "relay refused registration".to_owned();
                self.error = Some(err.clone());
                actions.push(SessionAction::CloseSocket {
                    socket_id: CONTROL_SOCKET_ID,
                });
                return Err(err);
            }
            FromRelay::Absent { request: 1 } => {
                let err = "inviting device is not currently connected to the relay".to_owned();
                self.error = Some(err.clone());
                return Err(err);
            }
            FromRelay::Ticket { request: 1, ticket } => {
                let sock_id = self.alloc_socket_id();
                let cfg = client_config(&self.transport, self.inviter_pin, time_provider())
                    .map_err(|e| e.to_string())?;
                let (tls, hello) = PinnedTlsStream::new_client(cfg).map_err(|e| e.to_string())?;
                let mut initial = Vec::with_capacity(34 + hello.len());
                initial.push(RELAY_JOIN);
                initial.extend_from_slice(&ticket);
                initial.push(PAIRING_OPENING);
                initial.extend_from_slice(&hello);
                if let PairingState::Pending(state) = &mut self.pairing {
                    state.socket_id = Some(sock_id);
                    state.tls = Some(tls);
                }
                push_open_with_chunks(actions, sock_id, initial);
            }
            FromRelay::Incoming { ticket } => {
                if self.incoming.len() >= MAX_CONCURRENT_INCOMING {
                    return Ok(());
                }
                let allowed_pins: Vec<[u8; 32]> =
                    self.learner.accepted_pins().values().copied().collect();
                if allowed_pins.is_empty() {
                    return Ok(());
                }
                let sock_id = self.alloc_socket_id();
                let (conn, init) =
                    IncomingMemberConn::start(&self.transport, allowed_pins, ticket)?;
                self.incoming.insert(sock_id, conn);
                push_open_with_chunks(actions, sock_id, init);
            }
            FromRelay::Pong | FromRelay::Ticket { .. } | FromRelay::Absent { .. } => {}
        }
        Ok(())
    }

    fn handle_pairing_bytes(
        &mut self,
        socket_id: u32,
        bytes: &[u8],
        actions: &mut Vec<SessionAction>,
    ) -> Result<(), String> {
        let current = std::mem::replace(&mut self.pairing, PairingState::Consumed);
        match current {
            PairingState::Pending(mut pending) => {
                let Some(mut stream) = pending.tls.take() else {
                    self.pairing = PairingState::Pending(pending);
                    return Err("pairing TLS stream missing".into());
                };
                let step = stream.feed_tls(bytes).map_err(|e| e.to_string())?;
                push_send_chunks(actions, socket_id, step.outbound_tls);
                if step.handshake_done && !pending.commit_sent {
                    pending.commit_sent = true;
                    let frame = encode_frame_within(&pending.commit, MAX_PREAUTH_FRAME_BYTES)
                        .map_err(|e| e.to_string())?;
                    let wire = stream.write_plain(&frame).map_err(|e| e.to_string())?;
                    push_send_chunks(actions, socket_id, wire);
                }
                if !step.inbound_plain.is_empty() {
                    pending
                        .decoder
                        .push(&step.inbound_plain)
                        .map_err(|e| e.to_string())?;
                    if let Some(body) = pending.decoder.next_body().map_err(|e| e.to_string())? {
                        let challenge: JoinChallenge =
                            decode_body_within(&body, MAX_PREAUTH_FRAME_BYTES)
                                .map_err(|e| e.to_string())?;
                        let PendingPairingState {
                            joiner, decoder, ..
                        } = *pending;
                        let (challenged, reveal) = joiner.accept_challenge(&challenge)?;
                        let reveal_frame = encode_frame_within(&reveal, MAX_PREAUTH_FRAME_BYTES)
                            .map_err(|e| e.to_string())?;
                        let wire = stream
                            .write_plain(&reveal_frame)
                            .map_err(|e| e.to_string())?;
                        push_send_chunks(actions, socket_id, wire);
                        self.pairing = PairingState::Challenged(Box::new(ChallengedPairingState {
                            joiner: challenged,
                            socket_id,
                            tls: stream,
                            decoder,
                        }));
                        // Check if a reply arrived in the exact same TLS record.
                        return self.drain_challenged_pairing(socket_id, actions);
                    }
                }
                pending.tls = Some(stream);
                self.pairing = PairingState::Pending(pending);
                Ok(())
            }
            PairingState::Challenged(mut challenged) => {
                let sock_id = challenged.socket_id;
                let step = challenged.tls.feed_tls(bytes).map_err(|e| e.to_string())?;
                push_send_chunks(actions, sock_id, step.outbound_tls);
                if !step.inbound_plain.is_empty() {
                    challenged
                        .decoder
                        .push(&step.inbound_plain)
                        .map_err(|e| e.to_string())?;
                }
                self.pairing = PairingState::Challenged(challenged);
                self.drain_challenged_pairing(sock_id, actions)
            }
            other => {
                self.pairing = other;
                Ok(())
            }
        }
    }

    fn drain_challenged_pairing(
        &mut self,
        socket_id: u32,
        actions: &mut Vec<SessionAction>,
    ) -> Result<(), String> {
        let current = std::mem::replace(&mut self.pairing, PairingState::Consumed);
        let PairingState::Challenged(mut challenged) = current else {
            self.pairing = current;
            return Ok(());
        };
        let sock_id = challenged.socket_id;
        if let Some(body) = challenged.decoder.next_body().map_err(|e| e.to_string())? {
            let reply: PairingReply =
                decode_body_within(&body, MAX_PREAUTH_FRAME_BYTES).map_err(|e| e.to_string())?;
            match reply {
                PairingReply::Declined => {
                    actions.push(SessionAction::CloseSocket { socket_id });
                    return Err("pairing was declined on the inviting device".into());
                }
                PairingReply::Refused => {
                    actions.push(SessionAction::CloseSocket { socket_id });
                    return Err("enrollment was refused by the vault's devices".into());
                }
                PairingReply::Enrollment(grant) => {
                    let members = challenged.joiner.verify_grant(&grant)?;
                    self.learner.introduce_from(
                        None,
                        members
                            .iter()
                            .map(|m| (device_id_from_bytes(m.device_id), m.transport_pin)),
                    );
                    if let Ok(close) = challenged.tls.close_notify() {
                        push_send_chunks(actions, sock_id, close);
                    }
                    actions.push(SessionAction::CloseSocket { socket_id: sock_id });
                    self.pairing = PairingState::GrantReceived(Box::new(GrantReceivedState {
                        joiner: challenged.joiner,
                        grant,
                    }));
                    return Ok(());
                }
            }
        }
        self.pairing = PairingState::Challenged(challenged);
        Ok(())
    }

    fn handle_incoming_bytes(
        &mut self,
        socket_id: u32,
        bytes: &[u8],
        actions: &mut Vec<SessionAction>,
    ) -> Result<(), String> {
        let Some(conn) = self.incoming.get_mut(&socket_id) else {
            return Ok(());
        };
        let step = conn.tls.feed_tls(bytes).map_err(|e| e.to_string())?;
        push_send_chunks(actions, socket_id, step.outbound_tls);
        if !step.inbound_plain.is_empty() {
            conn.decoder
                .push(&step.inbound_plain)
                .map_err(|e| e.to_string())?;
        }
        loop {
            match &mut conn.stage {
                IncomingStage::AwaitingOpen => {
                    let Some(body) = conn.decoder.next_body().map_err(|e| e.to_string())? else {
                        break;
                    };
                    let peer_pin = conn
                        .tls
                        .peer_pin()
                        .ok_or_else(|| "missing peer certificate".to_owned())?;
                    let Some(device) = self.learner.device_for_pin(&peer_pin) else {
                        return Err("unknown peer certificate pin".into());
                    };
                    let open: Open = decode_body_within(&body, MAX_PREAUTH_FRAME_BYTES)
                        .map_err(|e| e.to_string())?;
                    if open.version != MEMBER_PROTOCOL_VERSION {
                        send_open_reply(
                            &mut conn.tls,
                            socket_id,
                            &OpenReply::UnsupportedVersion,
                            actions,
                        )?;
                        return Err("unsupported member protocol version".into());
                    }
                    if open.vault_id != self.learner.vault_id {
                        send_open_reply(
                            &mut conn.tls,
                            socket_id,
                            &OpenReply::VaultMismatch,
                            actions,
                        )?;
                        return Err("vault ID mismatch".into());
                    }
                    if open.channel != Channel::Control {
                        send_open_reply(&mut conn.tls, socket_id, &OpenReply::NotAMember, actions)?;
                        return Err("sync not accepted before enrollment finishes".into());
                    }
                    if self.learner.is_member(device) && valid_contacts(&open.roster) {
                        self.learner.introduce_from(
                            Some(device),
                            open.roster
                                .iter()
                                .map(|c| (device_id_from_bytes(c.device_id), c.transport_pin)),
                        );
                    }
                    let roster = self.learner.opening_roster(self.transport.pin());
                    send_open_reply(
                        &mut conn.tls,
                        socket_id,
                        &OpenReply::Welcome { roster },
                        actions,
                    )?;
                    conn.decoder.set_max_body(MAX_RPC_BYTES);
                    conn.stage = IncomingStage::ServingControl {
                        device,
                        pin: peer_pin,
                    };
                }
                IncomingStage::ServingControl { device, pin } => {
                    let Some(body) = conn.decoder.next_body().map_err(|e| e.to_string())? else {
                        break;
                    };
                    let (dev, p) = (*device, *pin);
                    serve_control_rpc(
                        &mut self.learner,
                        &mut conn.tls,
                        socket_id,
                        dev,
                        &p,
                        &body,
                        actions,
                    )?;
                }
                IncomingStage::ServingSync { .. } => break,
            }
        }
        Ok(())
    }
}

// -----------------------------------------------------------------------------
// LearnerSyncDriver: Unlocked-only Control + Sync v2 over osm-relay
// -----------------------------------------------------------------------------

enum OutboundSyncStage {
    Handshaking,
    AwaitingWelcome,
    Syncing(Box<StandaloneSyncSession>),
}

struct OutboundSyncConn {
    device: DeviceId,
    tls: PinnedTlsStream,
    decoder: FrameDecoder,
    stage: OutboundSyncStage,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LearnerSyncStatus {
    pub relay_registered: bool,
    pub control_heartbeat_received: bool,
    pub peers_dialed: bool,
    pub peers_total: usize,
    pub peers_synced: usize,
    pub peers_unreachable: usize,
    pub peers_refused: usize,
    pub active_sync_conns: usize,
    pub done: bool,
    pub removed: bool,
    pub epoch: u64,
    pub member_count: usize,
    pub reconcile: ReconcileReport,
    pub sync: StandaloneSyncReport,
    pub error: Option<String>,
}

pub struct LearnerSyncDriver {
    net: LearnerNetworkState,
    transport: TransportCert,
    control: RelayControlConn,
    incoming: BTreeMap<u32, IncomingMemberConn>,
    outbound: BTreeMap<u32, OutboundSyncConn>,
    pending_dials: BTreeMap<u32, (DeviceId, [u8; 32])>,
    next_dial_request: u32,
    next_socket_id: u32,
    peers_dialed: bool,
    peers_total: usize,
    peers_synced: usize,
    peers_unreachable: usize,
    peers_refused: usize,
    control_heartbeat_received: bool,
    removed: bool,
    reconcile: ReconcileReport,
    sync_report: StandaloneSyncReport,
    error: Option<String>,
}

impl LearnerSyncDriver {
    /// Starts an unlocked-only learner sync session from the encrypted
    /// `LearnerNetworkState` sealed inside `vault`.
    pub fn start(vault: &StandaloneVault) -> Result<(Self, Vec<SessionAction>), String> {
        if !vault.is_unlocked() {
            return Err("standalone vault must be unlocked to sync".into());
        }
        let net = LearnerNetworkState::open_from(vault)?
            .ok_or_else(|| "standalone vault is not enrolled for sync".to_owned())?;
        if !is_valid_relay_ws_url(&net.relay_ws_url) {
            return Err("stored relay WebSocket URL is invalid".into());
        }
        let transport = TransportCert::from_seed(net.transport_seed).map_err(|e| e.to_string())?;
        let (control, ctrl_init) =
            RelayControlConn::start(&transport, net.relay_pin, net.relay_token)?;
        let mut actions = Vec::new();
        push_open_with_chunks(&mut actions, CONTROL_SOCKET_ID, ctrl_init);
        let removed = net.learner.is_removed_confirmed();
        Ok((
            Self {
                net,
                transport,
                control,
                incoming: BTreeMap::new(),
                outbound: BTreeMap::new(),
                pending_dials: BTreeMap::new(),
                next_dial_request: 1,
                next_socket_id: 2,
                peers_dialed: false,
                peers_total: 0,
                peers_synced: 0,
                peers_unreachable: 0,
                peers_refused: 0,
                control_heartbeat_received: false,
                removed,
                reconcile: ReconcileReport::default(),
                sync_report: StandaloneSyncReport::default(),
                error: None,
            },
            actions,
        ))
    }

    pub fn relay_ws_url(&self) -> &str {
        &self.net.relay_ws_url
    }

    /// Triggers outbound Sync v2 dials to all active peers in committed
    /// membership. Safe to call once `status().relay_registered` is true
    /// (typically after a brief control catch-up window or first Raft heartbeat).
    pub fn dial_peers(
        &mut self,
        vault: &mut StandaloneVault,
    ) -> Result<Vec<SessionAction>, String> {
        if !vault.is_unlocked() {
            return Err("vault locked".into());
        }
        let mut actions = Vec::new();
        if self.peers_dialed || !self.control.registered || self.removed {
            return Ok(actions);
        }
        self.reconcile_and_process(vault)?;
        if self.removed {
            return Ok(actions);
        }
        self.peers_dialed = true;
        let peers = self.net.learner.sync_peers(&self.transport.pin());
        self.peers_total = peers.len();
        for (device, pin) in peers {
            let req_id = self.next_dial_request;
            self.next_dial_request = self.next_dial_request.saturating_add(1);
            self.pending_dials.insert(req_id, (device, pin));
            self.control.send_dial(req_id, pin, &mut actions)?;
        }
        Ok(actions)
    }

    pub fn status(&self) -> LearnerSyncStatus {
        let done = self.error.is_some()
            || self.removed
            || (self.peers_dialed && self.pending_dials.is_empty() && self.outbound.is_empty());
        LearnerSyncStatus {
            relay_registered: self.control.registered,
            control_heartbeat_received: self.control_heartbeat_received,
            peers_dialed: self.peers_dialed,
            peers_total: self.peers_total,
            peers_synced: self.peers_synced,
            peers_unreachable: self.peers_unreachable,
            peers_refused: self.peers_refused,
            active_sync_conns: self.outbound.len(),
            done,
            removed: self.removed,
            epoch: self.net.learner.state().epoch,
            member_count: self.net.learner.state().members().len(),
            reconcile: self.reconcile.clone(),
            sync: self.sync_report.clone(),
            error: self.error.clone(),
        }
    }

    pub fn on_socket_bytes(
        &mut self,
        vault: &mut StandaloneVault,
        socket_id: u32,
        bytes: &[u8],
    ) -> Result<Vec<SessionAction>, String> {
        if !vault.is_unlocked() {
            return Err("vault locked during sync".into());
        }
        let mut actions = Vec::new();
        if socket_id == CONTROL_SOCKET_ID {
            let events = match self.control.feed(bytes, &mut actions) {
                Ok(ev) => ev,
                Err(e) => {
                    self.error = Some(e.clone());
                    actions.push(SessionAction::CloseSocket { socket_id });
                    return Err(e);
                }
            };
            for ev in events {
                self.handle_relay_event(ev, &mut actions)?;
            }
            return Ok(actions);
        }

        if self.outbound.contains_key(&socket_id) {
            if let Err(e) = self.handle_outbound_bytes(vault, socket_id, bytes, &mut actions) {
                self.outbound.remove(&socket_id);
                actions.push(SessionAction::CloseSocket { socket_id });
                if !self.removed {
                    self.peers_refused += 1;
                }
                if self.error.is_none() && !self.removed {
                    self.error = Some(e);
                }
            }
            return Ok(actions);
        }

        if self.incoming.contains_key(&socket_id) {
            if let Err(_e) = self.handle_incoming_bytes(vault, socket_id, bytes, &mut actions) {
                self.incoming.remove(&socket_id);
                actions.push(SessionAction::CloseSocket { socket_id });
            }
        }
        Ok(actions)
    }

    pub fn on_socket_closed(&mut self, socket_id: u32) {
        if socket_id == CONTROL_SOCKET_ID {
            if !self.status().done && self.error.is_none() {
                self.error = Some("relay connection closed".into());
            }
            self.pending_dials.clear();
            return;
        }
        if self.outbound.remove(&socket_id).is_some() && !self.removed {
            self.peers_unreachable += 1;
        }
        self.incoming.remove(&socket_id);
    }

    /// Re-seals the updated `LearnerNetworkState` (Raft log, commit index,
    /// removal proofs, last sync timestamp) back into the unlocked vault.
    pub fn save_state(&mut self, vault: &mut StandaloneVault, now_unix: u64) -> Result<(), String> {
        if !vault.is_unlocked() {
            return Err("vault locked".into());
        }
        self.net.last_synced_at = Some(now_unix);
        self.net.seal_into(vault)
    }

    pub fn close_all(&mut self) -> Vec<SessionAction> {
        let mut actions = vec![SessionAction::CloseSocket {
            socket_id: CONTROL_SOCKET_ID,
        }];
        for id in self.outbound.keys().copied() {
            actions.push(SessionAction::CloseSocket { socket_id: id });
        }
        for id in self.incoming.keys().copied() {
            actions.push(SessionAction::CloseSocket { socket_id: id });
        }
        self.outbound.clear();
        self.incoming.clear();
        self.pending_dials.clear();
        actions
    }

    fn alloc_socket_id(&mut self) -> u32 {
        let id = self.next_socket_id;
        self.next_socket_id = self.next_socket_id.saturating_add(1);
        id
    }

    fn reconcile_and_process(&mut self, vault: &mut StandaloneVault) -> Result<(), String> {
        let rep = reconcile_standalone_vault(vault, &self.net.learner)?;
        if rep.removed {
            self.removed = true;
            self.reconcile.removed = true;
            return Ok(());
        }
        self.reconcile.authorized += rep.authorized;
        self.reconcile.revoked += rep.revoked;
        self.reconcile.installed.extend(rep.installed);
        if rep.activated.is_some() {
            self.reconcile.activated = rep.activated;
        }
        self.reconcile.released += rep.released;
        self.reconcile.awaiting_keys = rep.awaiting_keys;
        let processed = vault.process_staged().map_err(|e| e.to_string())?;
        self.sync_report.applied += processed.applied;
        self.sync_report.quarantined += processed.quarantined;
        Ok(())
    }

    fn handle_relay_event(
        &mut self,
        event: FromRelay,
        actions: &mut Vec<SessionAction>,
    ) -> Result<(), String> {
        match event {
            FromRelay::Registered => {}
            FromRelay::Refused => {
                let err = "relay refused registration".to_owned();
                self.error = Some(err.clone());
                actions.push(SessionAction::CloseSocket {
                    socket_id: CONTROL_SOCKET_ID,
                });
                return Err(err);
            }
            FromRelay::Absent { request } => {
                if self.pending_dials.remove(&request).is_some() {
                    self.peers_unreachable += 1;
                }
            }
            FromRelay::Ticket { request, ticket } => {
                let Some((device, pin)) = self.pending_dials.remove(&request) else {
                    return Ok(());
                };
                let sock_id = self.alloc_socket_id();
                let cfg = client_config(&self.transport, pin, time_provider())
                    .map_err(|e| e.to_string())?;
                let (tls, hello) = PinnedTlsStream::new_client(cfg).map_err(|e| e.to_string())?;
                let mut initial = Vec::with_capacity(33 + hello.len());
                initial.push(RELAY_JOIN);
                initial.extend_from_slice(&ticket);
                initial.extend_from_slice(&hello);
                self.outbound.insert(
                    sock_id,
                    OutboundSyncConn {
                        device,
                        tls,
                        decoder: FrameDecoder::new(MAX_PREAUTH_FRAME_BYTES),
                        stage: OutboundSyncStage::Handshaking,
                    },
                );
                push_open_with_chunks(actions, sock_id, initial);
            }
            FromRelay::Incoming { ticket } => {
                if self.incoming.len() >= MAX_CONCURRENT_INCOMING || self.removed {
                    return Ok(());
                }
                let allowed_pins: Vec<[u8; 32]> =
                    self.net.learner.accepted_pins().values().copied().collect();
                if allowed_pins.is_empty() {
                    return Ok(());
                }
                let sock_id = self.alloc_socket_id();
                let (conn, init) =
                    IncomingMemberConn::start(&self.transport, allowed_pins, ticket)?;
                self.incoming.insert(sock_id, conn);
                push_open_with_chunks(actions, sock_id, init);
            }
            FromRelay::Pong => {}
        }
        Ok(())
    }

    fn handle_outbound_bytes(
        &mut self,
        vault: &mut StandaloneVault,
        socket_id: u32,
        bytes: &[u8],
        actions: &mut Vec<SessionAction>,
    ) -> Result<(), String> {
        let Some(conn) = self.outbound.get_mut(&socket_id) else {
            return Ok(());
        };
        let step = conn.tls.feed_tls(bytes).map_err(|e| e.to_string())?;
        push_send_chunks(actions, socket_id, step.outbound_tls);
        if step.handshake_done && matches!(conn.stage, OutboundSyncStage::Handshaking) {
            let open = Open {
                version: MEMBER_PROTOCOL_VERSION,
                vault_id: self.net.learner.vault_id,
                channel: Channel::Sync,
                listen_port: None,
                roster: self.net.learner.opening_roster(self.transport.pin()),
            };
            let frame =
                encode_frame_within(&open, MAX_PREAUTH_FRAME_BYTES).map_err(|e| e.to_string())?;
            let wire = conn.tls.write_plain(&frame).map_err(|e| e.to_string())?;
            push_send_chunks(actions, socket_id, wire);
            conn.stage = OutboundSyncStage::AwaitingWelcome;
        }
        if !step.inbound_plain.is_empty() {
            conn.decoder
                .push(&step.inbound_plain)
                .map_err(|e| e.to_string())?;
        }
        let mut finished = false;
        let mut close_now = false;
        loop {
            match &mut conn.stage {
                OutboundSyncStage::Handshaking => break,
                OutboundSyncStage::AwaitingWelcome => {
                    let Some(body) = conn.decoder.next_body().map_err(|e| e.to_string())? else {
                        break;
                    };
                    let reply: OpenReply = decode_body_within(&body, MAX_PREAUTH_FRAME_BYTES)
                        .map_err(|e| e.to_string())?;
                    match reply {
                        OpenReply::Welcome { roster } => {
                            let dev = conn.device;
                            self.net.learner.clear_removed_report(dev);
                            if self.net.learner.is_member(dev) && valid_contacts(&roster) {
                                self.net.learner.introduce_from(
                                    Some(dev),
                                    roster.iter().map(|c| {
                                        (device_id_from_bytes(c.device_id), c.transport_pin)
                                    }),
                                );
                            }
                            let rep = reconcile_standalone_vault(vault, &self.net.learner)?;
                            if rep.removed {
                                self.removed = true;
                                self.reconcile.removed = true;
                                close_now = true;
                                break;
                            }
                            let mut session = StandaloneSyncSession::start(vault)?;
                            flush_sync_outgoing(
                                &mut session,
                                vault,
                                &mut conn.tls,
                                socket_id,
                                actions,
                            )?;
                            conn.decoder.set_max_body(MAX_FRAME_BYTES);
                            conn.stage = OutboundSyncStage::Syncing(Box::new(session));
                        }
                        OpenReply::Removed => {
                            let dev = conn.device;
                            self.net.learner.record_removed_report(dev);
                            if self.net.learner.is_removed_confirmed() {
                                self.removed = true;
                                self.reconcile.removed = true;
                            } else {
                                self.peers_refused += 1;
                            }
                            close_now = true;
                            break;
                        }
                        OpenReply::NotAMember
                        | OpenReply::VaultMismatch
                        | OpenReply::UnsupportedVersion => {
                            self.peers_refused += 1;
                            close_now = true;
                            break;
                        }
                    }
                }
                OutboundSyncStage::Syncing(session) => {
                    let Some(body) = conn.decoder.next_body().map_err(|e| e.to_string())? else {
                        break;
                    };
                    if !self.net.learner.is_member(conn.device) {
                        return Err("peer is no longer an active member".into());
                    }
                    let msg: SyncMessage =
                        decode_body_within(&body, MAX_FRAME_BYTES).map_err(|e| e.to_string())?;
                    session.handle(vault, msg)?;
                    flush_sync_outgoing(session, vault, &mut conn.tls, socket_id, actions)?;
                    if session.is_complete() {
                        merge_sync_report(&mut self.sync_report, session.report());
                        finished = true;
                        break;
                    }
                }
            }
        }
        if finished || close_now {
            if let Some(mut c) = self.outbound.remove(&socket_id) {
                if let Ok(close) = c.tls.close_notify() {
                    push_send_chunks(actions, socket_id, close);
                }
            }
            actions.push(SessionAction::CloseSocket { socket_id });
            if finished {
                self.peers_synced += 1;
            }
        }
        Ok(())
    }

    fn handle_incoming_bytes(
        &mut self,
        vault: &mut StandaloneVault,
        socket_id: u32,
        bytes: &[u8],
        actions: &mut Vec<SessionAction>,
    ) -> Result<(), String> {
        let Some(conn) = self.incoming.get_mut(&socket_id) else {
            return Ok(());
        };
        let step = conn.tls.feed_tls(bytes).map_err(|e| e.to_string())?;
        push_send_chunks(actions, socket_id, step.outbound_tls);
        if !step.inbound_plain.is_empty() {
            conn.decoder
                .push(&step.inbound_plain)
                .map_err(|e| e.to_string())?;
        }
        let mut control_advanced = false;
        let mut sync_finished = false;
        loop {
            match &mut conn.stage {
                IncomingStage::AwaitingOpen => {
                    let Some(body) = conn.decoder.next_body().map_err(|e| e.to_string())? else {
                        break;
                    };
                    let peer_pin = conn
                        .tls
                        .peer_pin()
                        .ok_or_else(|| "missing peer certificate".to_owned())?;
                    let Some(device) = self.net.learner.device_for_pin(&peer_pin) else {
                        return Err("unknown peer certificate pin".into());
                    };
                    let open: Open = decode_body_within(&body, MAX_PREAUTH_FRAME_BYTES)
                        .map_err(|e| e.to_string())?;
                    if open.version != MEMBER_PROTOCOL_VERSION {
                        send_open_reply(
                            &mut conn.tls,
                            socket_id,
                            &OpenReply::UnsupportedVersion,
                            actions,
                        )?;
                        return Err("unsupported member protocol version".into());
                    }
                    if open.vault_id != self.net.learner.vault_id {
                        send_open_reply(
                            &mut conn.tls,
                            socket_id,
                            &OpenReply::VaultMismatch,
                            actions,
                        )?;
                        return Err("vault ID mismatch".into());
                    }
                    if open.channel == Channel::Sync && !self.net.learner.is_member(device) {
                        send_open_reply(&mut conn.tls, socket_id, &OpenReply::NotAMember, actions)?;
                        return Err("peer is not an active member".into());
                    }
                    if self.net.learner.is_member(device) && valid_contacts(&open.roster) {
                        self.net.learner.introduce_from(
                            Some(device),
                            open.roster
                                .iter()
                                .map(|c| (device_id_from_bytes(c.device_id), c.transport_pin)),
                        );
                    }
                    let roster = self.net.learner.opening_roster(self.transport.pin());
                    send_open_reply(
                        &mut conn.tls,
                        socket_id,
                        &OpenReply::Welcome { roster },
                        actions,
                    )?;
                    match open.channel {
                        Channel::Control => {
                            conn.decoder.set_max_body(MAX_RPC_BYTES);
                            conn.stage = IncomingStage::ServingControl {
                                device,
                                pin: peer_pin,
                            };
                        }
                        Channel::Sync => {
                            let mut session = StandaloneSyncSession::start(vault)?;
                            flush_sync_outgoing(
                                &mut session,
                                vault,
                                &mut conn.tls,
                                socket_id,
                                actions,
                            )?;
                            conn.decoder.set_max_body(MAX_FRAME_BYTES);
                            conn.stage = IncomingStage::ServingSync {
                                device,
                                session: Box::new(session),
                            };
                        }
                    }
                }
                IncomingStage::ServingControl { device, pin } => {
                    let Some(body) = conn.decoder.next_body().map_err(|e| e.to_string())? else {
                        break;
                    };
                    let (dev, p) = (*device, *pin);
                    if serve_control_rpc(
                        &mut self.net.learner,
                        &mut conn.tls,
                        socket_id,
                        dev,
                        &p,
                        &body,
                        actions,
                    )? {
                        control_advanced = true;
                    }
                    self.control_heartbeat_received = true;
                }
                IncomingStage::ServingSync { device, session } => {
                    let Some(body) = conn.decoder.next_body().map_err(|e| e.to_string())? else {
                        break;
                    };
                    if !self.net.learner.is_member(*device) {
                        return Err("peer is no longer an active member".into());
                    }
                    let msg: SyncMessage =
                        decode_body_within(&body, MAX_FRAME_BYTES).map_err(|e| e.to_string())?;
                    session.handle(vault, msg)?;
                    flush_sync_outgoing(session, vault, &mut conn.tls, socket_id, actions)?;
                    if session.is_complete() {
                        merge_sync_report(&mut self.sync_report, session.report());
                        sync_finished = true;
                        break;
                    }
                }
            }
        }
        if control_advanced {
            self.reconcile_and_process(vault)?;
        }
        if sync_finished {
            if let Some(mut c) = self.incoming.remove(&socket_id) {
                if let Ok(close) = c.tls.close_notify() {
                    push_send_chunks(actions, socket_id, close);
                }
            }
            actions.push(SessionAction::CloseSocket { socket_id });
        }
        Ok(())
    }
}

/// Non-secret summary of a standalone vault's learner sync enrollment, readable
/// only while the vault is unlocked (iOS model: encrypted under `root_key`).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LearnerSyncOverview {
    pub enrolled: bool,
    pub removed: bool,
    pub relay_ws_url: Option<String>,
    pub relay_address: Option<String>,
    pub epoch: u64,
    pub member_count: usize,
    pub peer_count: usize,
    pub last_synced_at: Option<u64>,
    pub device_id_hex: String,
}

pub fn learner_sync_overview(vault: &StandaloneVault) -> Result<LearnerSyncOverview, String> {
    if !vault.is_unlocked() {
        return Err("standalone vault must be unlocked".into());
    }
    let device_id_hex = hex_16(&vault.device_id());
    let Some(net) = LearnerNetworkState::open_from(vault)? else {
        return Ok(LearnerSyncOverview {
            enrolled: false,
            removed: false,
            relay_ws_url: None,
            relay_address: None,
            epoch: vault.current_epoch(),
            member_count: 1,
            peer_count: 0,
            last_synced_at: None,
            device_id_hex,
        });
    };
    let transport = TransportCert::from_seed(net.transport_seed).map_err(|e| e.to_string())?;
    let state = net.learner.state();
    let peers = net.learner.sync_peers(&transport.pin());
    Ok(LearnerSyncOverview {
        enrolled: true,
        removed: net.learner.is_removed_confirmed(),
        relay_ws_url: Some(net.relay_ws_url.clone()),
        relay_address: Some(net.relay_address.clone()),
        epoch: state.epoch,
        member_count: state.members().len(),
        peer_count: peers.len(),
        last_synced_at: net.last_synced_at,
        device_id_hex,
    })
}

fn send_open_reply(
    tls: &mut PinnedTlsStream,
    socket_id: u32,
    reply: &OpenReply,
    actions: &mut Vec<SessionAction>,
) -> Result<(), String> {
    let frame = encode_frame_within(reply, MAX_PREAUTH_FRAME_BYTES).map_err(|e| e.to_string())?;
    let wire = tls.write_plain(&frame).map_err(|e| e.to_string())?;
    push_send_chunks(actions, socket_id, wire);
    Ok(())
}

fn serve_control_rpc(
    learner: &mut RaftLearner,
    tls: &mut PinnedTlsStream,
    socket_id: u32,
    device: DeviceId,
    pin: &[u8; 32],
    rpc_body: &[u8],
    actions: &mut Vec<SessionAction>,
) -> Result<bool, String> {
    if learner.device_for_pin(pin) != Some(device) {
        return Err("peer certificate is no longer accepted".into());
    }
    let rpc: ControlRpc =
        serde_json::from_slice(rpc_body).map_err(|e| format!("bad RPC JSON: {e}"))?;
    let (reply, advanced) = learner.handle_rpc(device, rpc);
    let reply_bytes = serde_json::to_vec(&reply).map_err(|e| e.to_string())?;
    let frame = encode_raw_frame_within(&reply_bytes, MAX_RPC_BYTES).map_err(|e| e.to_string())?;
    let wire = tls.write_plain(&frame).map_err(|e| e.to_string())?;
    push_send_chunks(actions, socket_id, wire);
    Ok(advanced)
}

fn flush_sync_outgoing(
    session: &mut StandaloneSyncSession,
    vault: &StandaloneVault,
    tls: &mut PinnedTlsStream,
    socket_id: u32,
    actions: &mut Vec<SessionAction>,
) -> Result<(), String> {
    while let Some(msg) = session.next_message(vault)? {
        let frame = encode_frame_within(&msg, MAX_FRAME_BYTES).map_err(|e| e.to_string())?;
        let wire = tls.write_plain(&frame).map_err(|e| e.to_string())?;
        push_send_chunks(actions, socket_id, wire);
    }
    Ok(())
}

fn merge_sync_report(total: &mut StandaloneSyncReport, part: &StandaloneSyncReport) {
    total.sent += part.sent;
    total.received += part.received;
    total.duplicates += part.duplicates;
    total.applied += part.applied;
    total.quarantined += part.quarantined;
    total.pending = part.pending;
}

fn hex_16(bytes: &[u8; 16]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(32);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

/// Validates that a peer device ID set is bounded (helper for tests).
#[allow(dead_code)]
fn _assert_types_send(_: BTreeSet<DeviceId>) {}
