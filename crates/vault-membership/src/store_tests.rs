// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only

use std::collections::{BTreeMap, BTreeSet};
use std::io::SeekFrom;
use std::ops::Bound;

use ed25519_dalek::SigningKey;
use openraft::{
    storage::{RaftLogStorage, RaftStateMachine},
    CommittedLeaderId, Entry, EntryPayload, LogId, Membership, RaftLogReader, RaftSnapshotBuilder,
    SnapshotMeta, StoredMembership, Vote,
};
use osm_vault_sync::{seal_epoch_key, HpkeKeyPair, VaultId};
use rusqlite::{params, Connection};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

use super::*;
use crate::{KeySigner, MembershipChange, Rotation, SignedRequest};

const TEST_VAULT: [u8; 32] = [0x33; 32];

fn log_id(index: u64) -> LogId<DeviceId> {
    LogId::new(CommittedLeaderId::new(1, 1), index)
}

fn device_key(id: DeviceId) -> SigningKey {
    SigningKey::from_bytes(&[id as u8; 32])
}

fn device_hpke(id: DeviceId) -> HpkeKeyPair {
    HpkeKeyPair::from_secret(&[id as u8 + 40; 32])
}

fn device_node(id: DeviceId) -> DeviceNode {
    DeviceNode {
        public_key: device_key(id).verifying_key().to_bytes(),
        transport_pin: [id as u8; 32],
        recipient_key: device_hpke(id).public().as_bytes(),
        pq_recipient_key: None,
    }
}

fn sign_req(requester: DeviceId, req_id: u8, request: ControlRequest) -> SignedRequest {
    let signer = KeySigner {
        device: requester,
        key: device_key(requester),
    };
    SignedRequest::sign(&TEST_VAULT, [req_id; 16], requester, request, &signer)
}

fn sealed_envelope(device: DeviceId, epoch: u64) -> Vec<u8> {
    let node = device_node(device);
    seal_epoch_key(
        VaultId(TEST_VAULT),
        epoch,
        osm_vault_sync::DeviceId(node.public_key),
        device_hpke(device).public(),
        &[epoch as u8 + 100; 32],
    )
    .unwrap()
    .to_bytes()
    .to_vec()
}

fn entry(index: u64, payload: EntryPayload<ControlConfig>) -> Entry<ControlConfig> {
    Entry {
        log_id: log_id(index),
        payload,
    }
}

fn membership_entry(
    index: u64,
    voter_sets: Vec<BTreeSet<DeviceId>>,
    nodes: &[DeviceId],
) -> Entry<ControlConfig> {
    let map: BTreeMap<DeviceId, DeviceNode> =
        nodes.iter().map(|&id| (id, device_node(id))).collect();
    entry(
        index,
        EntryPayload::Membership(Membership::new(voter_sets, map)),
    )
}

#[tokio::test]
async fn bounded_snapshot_data_supports_read_seek_variants_flush_shutdown_and_rejects_invalid() {
    // from_vec rejects oversized data immediately.
    let err = BoundedSnapshotData::from_vec(vec![0u8; 17], 16).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);

    // Write, flush, shutdown, seek (Start, End, Current), and read back.
    let mut buf = BoundedSnapshotData::new(32);
    buf.write_all(b"abcdef").await.unwrap();
    buf.flush().await.unwrap();
    buf.shutdown().await.unwrap();

    // SeekFrom::End within bounds, negative, and past limit.
    assert_eq!(buf.seek(SeekFrom::End(-2)).await.unwrap(), 4);
    let mut tail = Vec::new();
    buf.read_to_end(&mut tail).await.unwrap();
    assert_eq!(tail, b"ef");

    let neg_end = buf.seek(SeekFrom::End(-100)).await.unwrap_err();
    assert_eq!(neg_end.kind(), std::io::ErrorKind::InvalidInput);
    let over_end = buf.seek(SeekFrom::End(100)).await.unwrap_err();
    assert_eq!(over_end.kind(), std::io::ErrorKind::InvalidData);

    // SeekFrom::Current within bounds, negative, and past limit.
    buf.seek(SeekFrom::Start(2)).await.unwrap();
    assert_eq!(buf.seek(SeekFrom::Current(2)).await.unwrap(), 4);
    let neg_cur = buf.seek(SeekFrom::Current(-10)).await.unwrap_err();
    assert_eq!(neg_cur.kind(), std::io::ErrorKind::InvalidInput);
    let over_cur = buf.seek(SeekFrom::Current(100)).await.unwrap_err();
    assert_eq!(over_cur.kind(), std::io::ErrorKind::InvalidData);

    // Read full contents from start.
    buf.seek(SeekFrom::Start(0)).await.unwrap();
    let mut all = Vec::new();
    buf.read_to_end(&mut all).await.unwrap();
    assert_eq!(all, b"abcdef");
}

#[tokio::test]
async fn log_store_range_bounds_truncate_purge_vote_and_committed_paths() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("log.sqlite3");
    let (mut log, _sm) = open(&path, TEST_VAULT, CrashPlan::default()).unwrap();

    // Empty log state & vote/committed persistence.
    let initial = log.get_log_state().await.unwrap();
    assert_eq!(initial.last_purged_log_id, None);
    assert_eq!(initial.last_log_id, None);
    assert_eq!(log.read_vote().await.unwrap(), None);
    assert_eq!(log.read_committed().await.unwrap(), None);

    let vote = Vote::new(3, 1);
    log.save_vote(&vote).await.unwrap();
    assert_eq!(log.read_vote().await.unwrap(), Some(vote));

    log.save_committed(Some(log_id(2))).await.unwrap();
    assert_eq!(log.read_committed().await.unwrap(), Some(log_id(2)));

    // Seed log rows 1..=4 directly in SQLite to exercise all RangeBounds, truncate, and purge.
    {
        let db = lock(&log.db).unwrap();
        for i in 1..=4u64 {
            let e = entry(i, EntryPayload::Blank);
            db.execute(
                "INSERT INTO raft_log(idx, entry) VALUES (?1, ?2)",
                params![i as i64, to_json(&e).unwrap()],
            )
            .unwrap();
        }
    }

    // Exercise every RangeBounds variant on LogReader: Excluded start, Included end, Unbounded,
    // empty/reversed range, and start > i64::MAX.
    let mut reader = log.get_log_reader().await;
    let excl_incl = reader
        .try_get_log_entries((Bound::Excluded(1), Bound::Included(3)))
        .await
        .unwrap();
    assert_eq!(
        excl_incl.iter().map(|e| e.log_id.index).collect::<Vec<_>>(),
        vec![2, 3]
    );

    let unbounded = reader.try_get_log_entries(..).await.unwrap();
    assert_eq!(unbounded.len(), 4);

    let from_unbounded = reader.try_get_log_entries(..=2).await.unwrap();
    assert_eq!(from_unbounded.len(), 2);

    let to_unbounded = reader.try_get_log_entries(3..).await.unwrap();
    assert_eq!(to_unbounded.len(), 2);

    let reversed = reader
        .try_get_log_entries((Bound::Included(5), Bound::Excluded(2)))
        .await
        .unwrap();
    assert!(reversed.is_empty());

    let past_i64_max = reader
        .try_get_log_entries((Bound::Included(u64::MAX), Bound::Unbounded))
        .await
        .unwrap();
    assert!(past_i64_max.is_empty());

    // Truncate removes entries >= 4.
    log.truncate(log_id(4)).await.unwrap();
    assert_eq!(reader.try_get_log_entries(..).await.unwrap().len(), 3);
    assert!(log.truncate(log_id(u64::MAX)).await.is_err());

    // Purge <= 2 sets purged metadata and deletes rows 1 and 2, leaving row 3.
    log.purge(log_id(2)).await.unwrap();
    let state_after_partial_purge = log.get_log_state().await.unwrap();
    assert_eq!(
        state_after_partial_purge.last_purged_log_id,
        Some(log_id(2))
    );
    assert_eq!(state_after_partial_purge.last_log_id, Some(log_id(3)));
    assert_eq!(
        reader
            .try_get_log_entries(..)
            .await
            .unwrap()
            .iter()
            .map(|e| e.log_id.index)
            .collect::<Vec<_>>(),
        vec![3]
    );

    // Purge <= 3 empties the log so get_log_state falls back to purged.
    log.purge(log_id(3)).await.unwrap();
    let state_after_full_purge = log.get_log_state().await.unwrap();
    assert_eq!(state_after_full_purge.last_purged_log_id, Some(log_id(3)));
    assert_eq!(state_after_full_purge.last_log_id, Some(log_id(3)));
    assert!(log.purge(log_id(u64::MAX)).await.is_err());
}

#[tokio::test]
async fn state_machine_snapshot_build_get_and_install_enforces_every_invariant() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("sm.sqlite3");
    let (_log, mut sm) = open(&path, TEST_VAULT, CrashPlan::default()).unwrap();

    // Before any snapshot exists, get_current_snapshot returns None.
    assert!(sm.get_current_snapshot().await.unwrap().is_none());

    // Building a snapshot of an empty state machine uses snapshot_id = "empty".
    let mut empty_builder = sm.get_snapshot_builder().await;
    let empty_snap = empty_builder.build_snapshot().await.unwrap();
    assert_eq!(empty_snap.meta.snapshot_id, "empty");
    assert_eq!(empty_snap.meta.last_log_id, None);
    let fetched_empty = sm.get_current_snapshot().await.unwrap().unwrap();
    assert_eq!(fetched_empty.meta.snapshot_id, "empty");

    // begin_receiving_snapshot returns an empty bounded buffer.
    let recv = sm.begin_receiving_snapshot().await.unwrap();
    assert!(recv.into_inner().is_empty());

    // Apply a full lifecycle so the state has:
    // - epoch 2 with epoch_checks {1, 2}
    // - removed device 3 (by 1)
    // - authors {1, 2, 3}
    // - cancelled enrollment for request_id [4; 16]
    // - enrolled_nodes {1, 2}
    let genesis = sign_req(
        1,
        1,
        ControlRequest::Genesis {
            epoch: 1,
            checks: vec![[0xA1; 32]],
            authors: Vec::new(),
        },
    );
    let enroll3 = sign_req(
        1,
        2,
        ControlRequest::ProposeChange(MembershipChange::Enroll {
            device: 3,
            node: device_node(3),
            votes: true,
        }),
    );
    let enroll4 = sign_req(
        1,
        4,
        ControlRequest::ProposeChange(MembershipChange::Enroll {
            device: 4,
            node: device_node(4),
            votes: true,
        }),
    );
    let cancel4 = sign_req(
        1,
        5,
        ControlRequest::CancelEnrollment {
            request_id: [4; 16],
        },
    );
    let remove3 = sign_req(
        1,
        6,
        ControlRequest::ProposeChange(MembershipChange::Remove {
            device: 3,
            rotation: Rotation {
                epoch: 2,
                check: [0xA2; 32],
                envelopes: vec![(1, sealed_envelope(1, 2)), (2, sealed_envelope(2, 2))],
            },
        }),
    );

    let entries = vec![
        membership_entry(1, vec![BTreeSet::from([1, 2])], &[1, 2]),
        entry(2, EntryPayload::Normal(ControlEntry::Request(genesis))),
        entry(3, EntryPayload::Normal(ControlEntry::Request(enroll3))),
        membership_entry(4, vec![BTreeSet::from([1, 2, 3])], &[1, 2, 3]),
        entry(
            5,
            EntryPayload::Normal(ControlEntry::Complete {
                request_id: [2; 16],
            }),
        ),
        entry(6, EntryPayload::Normal(ControlEntry::Request(enroll4))),
        entry(7, EntryPayload::Normal(ControlEntry::Request(cancel4))),
        entry(
            8,
            EntryPayload::Normal(ControlEntry::Complete {
                request_id: [4; 16],
            }),
        ),
        entry(9, EntryPayload::Normal(ControlEntry::Request(remove3))),
        membership_entry(10, vec![BTreeSet::from([1, 2])], &[1, 2]),
        entry(
            11,
            EntryPayload::Normal(ControlEntry::Complete {
                request_id: [6; 16],
            }),
        ),
    ];
    let outcomes = sm.apply(entries).await.unwrap();
    assert_eq!(outcomes.len(), 11);

    // Build snapshot of populated state and read it back via get_current_snapshot.
    let mut builder = sm.get_snapshot_builder().await;
    let built = builder.build_snapshot().await.unwrap();
    assert_eq!(built.meta.last_log_id, Some(log_id(11)));
    assert_eq!(built.meta.snapshot_id, log_id(11).to_string());
    let current_snap = sm.get_current_snapshot().await.unwrap().unwrap();
    assert_eq!(current_snap.meta.snapshot_id, built.meta.snapshot_id);

    let base_state: ControlState = serde_json::from_slice(&built.snapshot.into_inner()).unwrap();
    assert_eq!(base_state.epoch, 2);
    assert!(base_state.removed.contains_key(&3));
    assert!(base_state.cancelled_enrollments.contains(&[4; 16]));
    assert!(!base_state.enrolled_nodes.is_empty());

    let make_snap = |state: &ControlState| {
        let bytes = serde_json::to_vec(state).unwrap();
        Box::new(BoundedSnapshotData::from_vec(bytes, MAX_SNAPSHOT_BYTES).unwrap())
    };
    let meta = SnapshotMeta {
        last_log_id: Some(log_id(12)),
        last_membership: StoredMembership::new(
            Some(log_id(10)),
            Membership::new(
                vec![BTreeSet::from([1, 2])],
                BTreeMap::from([(1, device_node(1)), (2, device_node(2))]),
            ),
        ),
        snapshot_id: log_id(12).to_string(),
    };

    // 1. Oversized snapshot data rejected.
    let huge = Box::new(
        BoundedSnapshotData::from_vec(vec![0u8; MAX_SNAPSHOT_BYTES + 1], MAX_SNAPSHOT_BYTES + 1)
            .unwrap(),
    );
    assert!(sm.install_snapshot(&meta, huge).await.is_err());

    // 2. Corrupt JSON rejected.
    let bad_json =
        Box::new(BoundedSnapshotData::from_vec(b"{not-json".to_vec(), MAX_SNAPSHOT_BYTES).unwrap());
    assert!(sm.install_snapshot(&meta, bad_json).await.is_err());

    // 3. Wrong vault_id rejected.
    let mut wrong_v = base_state.clone();
    wrong_v.vault_id = [0x99; 32];
    assert!(sm
        .install_snapshot(&meta, make_snap(&wrong_v))
        .await
        .is_err());

    // 4. Epoch moving backward rejected.
    let mut back_epoch = base_state.clone();
    back_epoch.epoch = 1;
    assert!(sm
        .install_snapshot(&meta, make_snap(&back_epoch))
        .await
        .is_err());

    // 5. Missing epoch check rejected.
    let mut missing_check = base_state.clone();
    missing_check.epoch_checks.remove(&2);
    assert!(sm
        .install_snapshot(&meta, make_snap(&missing_check))
        .await
        .is_err());

    // 6. Altered existing epoch check rejected.
    let mut changed_check = base_state.clone();
    changed_check.epoch_checks.insert(1, [0xFF; 32]);
    assert!(sm
        .install_snapshot(&meta, make_snap(&changed_check))
        .await
        .is_err());

    // 7. Dropped device removal rejected.
    let mut dropped_removed = base_state.clone();
    dropped_removed.removed.remove(&3);
    assert!(sm
        .install_snapshot(&meta, make_snap(&dropped_removed))
        .await
        .is_err());

    // 8. Altered author key rejected.
    let mut changed_author = base_state.clone();
    changed_author.authors.insert(1, [0xEE; 32]);
    assert!(sm
        .install_snapshot(&meta, make_snap(&changed_author))
        .await
        .is_err());

    // 9. Dropped cancelled enrollment rejected.
    let mut dropped_cancel = base_state.clone();
    dropped_cancel.cancelled_enrollments.clear();
    assert!(sm
        .install_snapshot(&meta, make_snap(&dropped_cancel))
        .await
        .is_err());

    // 10. Founded snapshot with empty enrolled_nodes rejected.
    let mut no_nodes = base_state.clone();
    no_nodes.enrolled_nodes.clear();
    assert!(sm
        .install_snapshot(&meta, make_snap(&no_nodes))
        .await
        .is_err());

    // 11. Valid snapshot installs cleanly, persists to SQLite, and notifies applied_handle.
    let mut applied_rx = sm.applied_handle();
    sm.install_snapshot(&meta, make_snap(&base_state))
        .await
        .unwrap();
    assert_eq!(*applied_rx.borrow_and_update(), Some(log_id(12)));
    let (applied_id, _) = sm.applied_state().await.unwrap();
    assert_eq!(applied_id, Some(log_id(12)));
    let installed_snap = sm.get_current_snapshot().await.unwrap().unwrap();
    assert_eq!(installed_snap.meta.snapshot_id, log_id(12).to_string());
}

#[tokio::test]
async fn reopen_restores_missing_pending_signature_from_log_and_respects_last_applied_limit() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("pending_sig.sqlite3");
    let (log, mut sm) = open(&path, TEST_VAULT, CrashPlan::default()).unwrap();

    let genesis = sign_req(
        1,
        1,
        ControlRequest::Genesis {
            epoch: 1,
            checks: vec![[0xB1; 32]],
            authors: Vec::new(),
        },
    );
    let enroll3 = sign_req(
        1,
        2,
        ControlRequest::ProposeChange(MembershipChange::Enroll {
            device: 3,
            node: device_node(3),
            votes: true,
        }),
    );
    let expected_sig = enroll3.signature.clone();

    let entries = vec![
        membership_entry(1, vec![BTreeSet::from([1, 2])], &[1, 2]),
        entry(2, EntryPayload::Normal(ControlEntry::Request(genesis))),
        entry(3, EntryPayload::Normal(ControlEntry::Request(enroll3))),
    ];

    // Write entries 1..=3 plus an unapplied entry 4 into raft_log, and apply only 1..=3.
    {
        let db = lock(&log.db).unwrap();
        for e in &entries {
            db.execute(
                "INSERT INTO raft_log(idx, entry) VALUES (?1, ?2)",
                params![e.log_id.index as i64, to_json(e).unwrap()],
            )
            .unwrap();
        }
        let extra = entry(4, EntryPayload::Blank);
        db.execute(
            "INSERT INTO raft_log(idx, entry) VALUES (?1, ?2)",
            params![4i64, to_json(&extra).unwrap()],
        )
        .unwrap();
    }
    sm.apply(entries).await.unwrap();
    drop(log);
    drop(sm);

    // Strip pending.signature from persisted control_state (simulating an older DB format).
    {
        let conn = Connection::open(&path).unwrap();
        let text: String = conn
            .query_row(
                "SELECT state FROM control_state WHERE singleton = 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let mut persisted: ControlState = serde_json::from_str(&text).unwrap();
        persisted.pending.as_mut().unwrap().signature.clear();
        conn.execute(
            "UPDATE control_state SET state = ?1 WHERE singleton = 1",
            [serde_json::to_string(&persisted).unwrap()],
        )
        .unwrap();
    }

    // Reopening rebuilds the pending signature from raft_log and stops at last_applied (3).
    let (_log2, sm2) = open(&path, TEST_VAULT, CrashPlan::default()).unwrap();
    let restored = sm2.state_handle().lock().unwrap().clone();
    assert_eq!(restored.pending.as_ref().unwrap().signature, expected_sig);
}
