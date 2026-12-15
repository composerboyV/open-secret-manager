#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only

//! Pure-Rust sans-IO Sync v2 state machine over [`osm_vault_core::StandaloneVault`].
//!
//! Interoperates byte-for-byte with `crates/vault-peer/src/session.rs` and
//! `crates/vault-peer/src/session/inventory.rs`. Strictly unlocked-only (iOS
//! model): refuses to start or process while the standalone vault is locked.

use std::collections::{HashSet, VecDeque};

use osm_vault_core::{EncryptedRevision, StageOutcome, StandaloneVault};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const SYNC_PROTOCOL_VERSION: u16 = 2;
const BUCKETS: usize = 256;
const IDS_PER_CHUNK: usize = 8_192;
const MAX_PEER_IDS: usize = 1 << 24;
const BUCKET_LABEL: &[u8] = b"osm-sync-bucket-v2\0";
const MAX_BATCH_REVISIONS: usize = 64;
const MAX_BATCH_BYTES: usize = 8 * 1024 * 1024;
const MAX_NEED_ROUNDS: u32 = 8;
const MAX_NEED: usize = 65_536;

pub type RevisionId = [u8; 32];

/// Sync v2 wire messages (`crates/vault-peer/src/session.rs`).
#[derive(Clone, Serialize, Deserialize)]
pub enum SyncMessage {
    Hello {
        version: u16,
        vault_id: [u8; 32],
        listen_port: Option<u16>,
    },
    Summary {
        buckets: Vec<[u8; 32]>,
    },
    Ids {
        ids: Vec<RevisionId>,
    },
    Revisions {
        revisions: Vec<EncryptedRevision>,
    },
    Need {
        ids: Vec<RevisionId>,
    },
    Done,
    Finished,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StandaloneSyncReport {
    pub sent: usize,
    pub received: usize,
    pub duplicates: usize,
    pub applied: usize,
    pub quarantined: usize,
    pub pending: usize,
}

fn summary(held: &[RevisionId]) -> Vec<[u8; 32]> {
    let mut buckets: Vec<Sha256> = (0..BUCKETS)
        .map(|_| Sha256::new_with_prefix(BUCKET_LABEL))
        .collect();
    for id in held {
        buckets[usize::from(id[0])].update(id);
    }
    buckets
        .into_iter()
        .map(|bucket| bucket.finalize().into())
        .collect()
}

struct Differing([bool; BUCKETS]);

impl Differing {
    fn between(ours: &[[u8; 32]], theirs: &[[u8; 32]]) -> Option<Self> {
        if ours.len() != BUCKETS || theirs.len() != BUCKETS {
            return None;
        }
        let mut diff = [false; BUCKETS];
        for (slot, (a, b)) in diff.iter_mut().zip(ours.iter().zip(theirs)) {
            *slot = a != b;
        }
        Some(Self(diff))
    }

    fn contains(&self, id: &RevisionId) -> bool {
        self.0[usize::from(id[0])]
    }

    fn is_empty(&self) -> bool {
        !self.0.contains(&true)
    }
}

fn chunk(ids: &[RevisionId], from: usize) -> (&[RevisionId], bool) {
    let slice = &ids[from.min(ids.len())..ids.len().min(from + IDS_PER_CHUNK)];
    (slice, slice.len() < IDS_PER_CHUNK)
}

struct Comparison {
    at: usize,
    last: Option<RevisionId>,
    received: usize,
    lacking: Vec<RevisionId>,
    finished: bool,
}

impl Comparison {
    fn new() -> Self {
        Self {
            at: 0,
            last: None,
            received: 0,
            lacking: Vec::new(),
            finished: false,
        }
    }

    fn take(
        &mut self,
        differing: &Differing,
        ours: &[RevisionId],
        ids: &[RevisionId],
    ) -> Result<bool, String> {
        if self.finished || ids.len() > IDS_PER_CHUNK {
            return Err("invalid sync IDs chunk".into());
        }
        self.received += ids.len();
        if self.received > MAX_PEER_IDS {
            return Err("peer sent too many revision IDs".into());
        }
        for id in ids {
            if !differing.contains(id) || self.last.is_some_and(|last| *id <= last) {
                return Err("out-of-order or unexpected revision ID".into());
            }
            self.last = Some(*id);
            while ours.get(self.at).is_some_and(|own| own < id) {
                self.lacking.push(ours[self.at]);
                self.at += 1;
            }
            if ours.get(self.at) == Some(id) {
                self.at += 1;
            }
        }
        if ids.len() == IDS_PER_CHUNK {
            return Ok(false);
        }
        self.lacking
            .extend_from_slice(&ours[self.at.min(ours.len())..]);
        self.at = ours.len();
        self.finished = true;
        Ok(true)
    }
}

enum Outgoing {
    Message(SyncMessage),
    Ids { from: usize },
    Revisions(VecDeque<(RevisionId, usize)>),
}

pub struct StandaloneSyncSession {
    vault_id: [u8; 32],
    held: Vec<RevisionId>,
    summary: Vec<[u8; 32]>,
    processed_staged: bool,
    hello_received: bool,
    differing: Option<Differing>,
    comparison: Comparison,
    need_rounds: u32,
    asked: HashSet<RevisionId>,
    peer_need_rounds: u32,
    dones_received: u32,
    sent_finished: bool,
    peer_finished: bool,
    outbox: VecDeque<Outgoing>,
    report: StandaloneSyncReport,
}

impl StandaloneSyncSession {
    pub fn start(vault: &StandaloneVault) -> Result<Self, String> {
        if !vault.is_unlocked() {
            return Err("standalone vault must be unlocked to sync".into());
        }
        let held = vault.held_revision_ids();
        let sum = summary(&held);
        let vault_id = vault.vault_id();
        let outbox = VecDeque::from([
            Outgoing::Message(SyncMessage::Hello {
                version: SYNC_PROTOCOL_VERSION,
                vault_id,
                listen_port: None,
            }),
            Outgoing::Message(SyncMessage::Summary {
                buckets: sum.clone(),
            }),
        ]);
        Ok(Self {
            vault_id,
            held,
            summary: sum,
            processed_staged: false,
            hello_received: false,
            differing: None,
            comparison: Comparison::new(),
            need_rounds: 0,
            asked: HashSet::new(),
            peer_need_rounds: 0,
            dones_received: 0,
            sent_finished: false,
            peer_finished: false,
            outbox,
            report: StandaloneSyncReport::default(),
        })
    }

    pub fn is_complete(&self) -> bool {
        self.sent_finished && self.peer_finished
    }

    pub fn has_outgoing(&self) -> bool {
        !self.outbox.is_empty()
    }

    pub fn report(&self) -> &StandaloneSyncReport {
        &self.report
    }

    pub fn next_message(&mut self, vault: &StandaloneVault) -> Result<Option<SyncMessage>, String> {
        if !vault.is_unlocked() {
            return Err("vault locked during sync".into());
        }
        loop {
            let Some(next) = self.outbox.front_mut() else {
                return Ok(None);
            };
            match next {
                Outgoing::Message(_) => {
                    let Some(Outgoing::Message(msg)) = self.outbox.pop_front() else {
                        unreachable!()
                    };
                    return Ok(Some(msg));
                }
                Outgoing::Ids { from } => {
                    let (ids_slice, last) = chunk(&self.held, *from);
                    let ids = ids_slice.to_vec();
                    *from += ids.len();
                    if last {
                        self.outbox.pop_front();
                    }
                    return Ok(Some(SyncMessage::Ids { ids }));
                }
                Outgoing::Revisions(queued) => {
                    let mut batch = Vec::new();
                    let mut bytes = 0usize;
                    while let Some((id, size)) = queued.front() {
                        if !batch.is_empty()
                            && (batch.len() == MAX_BATCH_REVISIONS
                                || bytes + size > MAX_BATCH_BYTES)
                        {
                            break;
                        }
                        bytes += size;
                        batch.push(to_hex(id));
                        queued.pop_front();
                    }
                    if queued.is_empty() {
                        self.outbox.pop_front();
                    }
                    let revisions = vault.revisions_by_id(&batch);
                    if revisions.is_empty() {
                        continue;
                    }
                    self.report.sent += revisions.len();
                    return Ok(Some(SyncMessage::Revisions { revisions }));
                }
            }
        }
    }

    pub fn handle(
        &mut self,
        vault: &mut StandaloneVault,
        message: SyncMessage,
    ) -> Result<(), String> {
        if !vault.is_unlocked() {
            return Err("vault locked during sync".into());
        }
        if !self.processed_staged {
            self.processed_staged = true;
            self.process(vault)?;
        }
        match message {
            SyncMessage::Hello {
                version, vault_id, ..
            } => {
                if self.hello_received {
                    return Err("duplicate sync Hello".into());
                }
                if version != SYNC_PROTOCOL_VERSION {
                    return Err("unsupported sync protocol version".into());
                }
                if vault_id != self.vault_id {
                    return Err("sync vault ID mismatch".into());
                }
                self.hello_received = true;
                Ok(())
            }
            _ if !self.hello_received => Err("message before sync Hello".into()),
            SyncMessage::Summary { buckets } => {
                if self.differing.is_some() {
                    return Err("duplicate sync Summary".into());
                }
                let diff = Differing::between(&self.summary, &buckets)
                    .ok_or_else(|| "invalid sync summary length".to_owned())?;
                self.held.retain(|id| diff.contains(id));
                if diff.is_empty() {
                    self.outbox.push_back(Outgoing::Message(SyncMessage::Done));
                } else {
                    self.outbox.push_back(Outgoing::Ids { from: 0 });
                }
                self.differing = Some(diff);
                Ok(())
            }
            _ if self.differing.is_none() => Err("message before sync Summary".into()),
            SyncMessage::Ids { ids } => {
                let diff = self.differing.as_ref().expect("checked above");
                if diff.is_empty() {
                    return Err("unexpected Ids when summaries matched".into());
                }
                let last = self.comparison.take(diff, &self.held, &ids)?;
                if last {
                    let lacking = std::mem::take(&mut self.comparison.lacking);
                    self.answer(vault, &lacking);
                }
                Ok(())
            }
            _ if !self.compared() => Err("message before sync ID comparison finished".into()),
            SyncMessage::Need { ids } => {
                self.peer_need_rounds += 1;
                if self.peer_need_rounds > MAX_NEED_ROUNDS || ids.len() > MAX_NEED {
                    return Err("excessive sync Need rounds or IDs".into());
                }
                self.answer(vault, &ids);
                Ok(())
            }
            SyncMessage::Revisions { revisions } => {
                if revisions.len() > MAX_BATCH_REVISIONS {
                    return Err("peer sent oversized revision batch".into());
                }
                for rev in revisions {
                    match vault.stage_revision(rev) {
                        Ok(StageOutcome::Staged) => self.report.received += 1,
                        Ok(StageOutcome::Duplicate) => self.report.duplicates += 1,
                        Err(e) => return Err(format!("invalid revision from peer: {e}")),
                    }
                }
                self.process(vault)
            }
            SyncMessage::Done => {
                self.dones_received += 1;
                if self.dones_received > self.need_rounds + 1 {
                    return Err("unexpected sync Done".into());
                }
                self.after_done(vault)
            }
            SyncMessage::Finished => {
                if self.peer_finished {
                    return Err("duplicate sync Finished".into());
                }
                self.peer_finished = true;
                Ok(())
            }
        }
    }

    fn compared(&self) -> bool {
        self.differing
            .as_ref()
            .is_some_and(|d| d.is_empty() || self.comparison.finished)
    }

    fn answer(&mut self, vault: &StandaloneVault, ids: &[RevisionId]) {
        let stored = vault.stored_revision_sizes(ids);
        if !stored.is_empty() {
            self.outbox
                .push_back(Outgoing::Revisions(stored.into_iter().collect()));
        }
        self.outbox.push_back(Outgoing::Message(SyncMessage::Done));
    }

    fn process(&mut self, vault: &mut StandaloneVault) -> Result<(), String> {
        let processed = vault
            .process_staged()
            .map_err(|e| format!("failed processing staged revisions: {e}"))?;
        self.report.applied += processed.applied;
        self.report.quarantined += processed.quarantined;
        if processed.rejected > 0 {
            return Err(format!(
                "rejected {} invalid revision(s) from peer",
                processed.rejected
            ));
        }
        Ok(())
    }

    fn after_done(&mut self, vault: &mut StandaloneVault) -> Result<(), String> {
        self.process(vault)?;
        if self.need_rounds < MAX_NEED_ROUNDS {
            let missing: Vec<RevisionId> = vault
                .staged_missing_parents()
                .iter()
                .filter_map(|id| from_hex(id))
                .filter(|id| !self.asked.contains(id))
                .take(MAX_NEED)
                .collect();
            if !missing.is_empty() {
                self.need_rounds += 1;
                self.asked.extend(missing.iter().copied());
                self.outbox
                    .push_back(Outgoing::Message(SyncMessage::Need { ids: missing }));
                return Ok(());
            }
        }
        if !self.sent_finished {
            self.report.pending = vault.staged_count();
            self.sent_finished = true;
            self.outbox
                .push_back(Outgoing::Message(SyncMessage::Finished));
        }
        Ok(())
    }
}

fn to_hex(id: &RevisionId) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(64);
    for &byte in id {
        text.push(char::from(HEX[usize::from(byte >> 4)]));
        text.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    text
}

fn from_hex(text: &str) -> Option<RevisionId> {
    if text.len() != 64 || !text.is_ascii() {
        return None;
    }
    let mut id = [0u8; 32];
    let (pairs, rem) = text.as_bytes().as_chunks::<2>();
    if !rem.is_empty() {
        return None;
    }
    for (byte, pair) in id.iter_mut().zip(pairs) {
        let s = std::str::from_utf8(pair).ok()?;
        *byte = u8::from_str_radix(s, 16).ok()?;
    }
    Some(id)
}
