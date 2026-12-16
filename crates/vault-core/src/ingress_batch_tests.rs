// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Deterministic tests proving bounded batched ingress and quarantine
//! processing produce the exact same vault state (heads, conflicts, items,
//! quarantine, rejections, and pending set) as single-pass processing,
//! including across cross-batch dependencies, vouched ancestors, and simulated
//! partial restarts or disk-full interruptions (#63).

use std::{collections::BTreeSet, path::Path};

use tempfile::tempdir;

use crate::{EncryptedRevision, Error, Item, StageOutcome, Vault};

const PASSWORD: &str = "batched ingress test password";

#[derive(Debug, PartialEq, Eq)]
struct VaultSnapshot {
    items: Vec<(String, String, bool, String)>,
    versions_by_item: Vec<(String, Vec<String>)>,
    quarantined: Vec<String>,
    staged: Vec<String>,
    staged_count: usize,
}

fn snapshot_state(vault: &Vault) -> VaultSnapshot {
    let mut items: Vec<(String, String, bool, String)> = vault
        .list()
        .unwrap()
        .into_iter()
        .map(|s| (s.id, s.title, s.conflict, s.revision))
        .collect();
    items.sort();

    let mut versions_by_item: Vec<(String, Vec<String>)> = items
        .iter()
        .map(|(id, _, _, _)| {
            let mut revs: Vec<String> = vault
                .versions(id)
                .unwrap()
                .into_iter()
                .map(|v| v.revision)
                .collect();
            revs.sort();
            (id.clone(), revs)
        })
        .collect();
    versions_by_item.sort();

    let mut quarantined: Vec<String> = vault
        .quarantined()
        .unwrap()
        .into_iter()
        .map(|q| q.revision)
        .collect();
    quarantined.sort();

    let staged = vault.staged_revision_ids().unwrap();
    let staged_count = vault.staged_revision_count().unwrap();
    VaultSnapshot {
        items,
        versions_by_item,
        quarantined,
        staged,
        staged_count,
    }
}

fn clone_via_backup(
    source: &Vault,
    recovery: &crate::RecoveryKey,
    dir: &Path,
    name: &str,
) -> Vault {
    let backup = dir.join(format!("{name}.osmbackup"));
    source.export_backup(&backup).unwrap();
    Vault::restore_backup(
        &backup,
        dir.join(format!("{name}.sqlite3")),
        recovery,
        PASSWORD,
    )
    .unwrap()
}

fn revision_of(vault: &Vault, rev_id: &str) -> EncryptedRevision {
    vault
        .revisions_by_id(&[rev_id.to_owned()])
        .unwrap()
        .remove(0)
}

#[test]
fn batched_ingress_matches_single_pass_across_out_of_order_chains_conflicts_quarantine_and_rejections(
) {
    let dir = tempdir().unwrap();
    let (mut seed, recovery) = Vault::create(dir.path().join("seed.sqlite3"), PASSWORD).unwrap();
    let mut base_item = Item::new("Conflict base");
    base_item.id = "item-conflict".into();
    let conflict_base = seed.put(base_item).unwrap().revision;

    let mut dev_b = clone_via_backup(&seed, &recovery, dir.path(), "dev-b");
    let mut dev_c = clone_via_backup(&seed, &recovery, dir.path(), "dev-c");
    let mut dev_revoked = clone_via_backup(&seed, &recovery, dir.path(), "dev-revoked");
    let mut stranger = clone_via_backup(&seed, &recovery, dir.path(), "stranger");

    // Authorize dev_b, dev_c, and dev_revoked on seed (then revoke dev_revoked).
    // dev_b also knows dev_revoked so it can build a vouched child on top of dev_revoked's edit.
    for (id, pk) in [
        (
            dev_b.device_id().unwrap(),
            dev_b.device_public_key().unwrap(),
        ),
        (
            dev_c.device_id().unwrap(),
            dev_c.device_public_key().unwrap(),
        ),
        (
            dev_revoked.device_id().unwrap(),
            dev_revoked.device_public_key().unwrap(),
        ),
    ] {
        seed.authorize_device(id, pk).unwrap();
    }
    seed.revoke_device(dev_revoked.device_id().unwrap())
        .unwrap();

    dev_b
        .authorize_device(
            dev_revoked.device_id().unwrap(),
            dev_revoked.device_public_key().unwrap(),
        )
        .unwrap();

    // Clone three identical receivers from `seed` (same devices + revocation state).
    let mut ref_vault = clone_via_backup(&seed, &recovery, dir.path(), "recv-ref");
    let mut batch_vault = clone_via_backup(&seed, &recovery, dir.path(), "recv-batch");
    let mut restart_vault = clone_via_backup(&seed, &recovery, dir.path(), "recv-restart");
    // Re-apply authorizations & revocation on the three restored receivers (backups preserve
    // authorized devices and revocations; verify receiver state matches).
    assert_eq!(
        snapshot_state(&ref_vault),
        snapshot_state(&batch_vault),
        "cloned receivers must start identical"
    );

    // 1. Deep 10-revision chain on dev_b (will be staged in exact reverse order).
    let mut chain_revs = Vec::new();
    let mut chain_item = Item::new("Chain 0");
    chain_item.id = "item-chain".into();
    chain_item.notes = "n".repeat(400);
    let mut last_rev = dev_b.put(chain_item).unwrap().revision;
    chain_revs.push(revision_of(&dev_b, &last_rev));
    for step in 1..10 {
        let mut next = dev_b.get("item-chain").unwrap().item;
        next.title = format!("Chain {step}");
        next.notes = format!("step-{step}-{}", "x".repeat(400));
        last_rev = dev_b.update(next, &last_rev).unwrap().revision;
        chain_revs.push(revision_of(&dev_b, &last_rev));
    }

    // 2. Concurrent conflict on item-conflict from dev_b and dev_c.
    let mut b_edit = dev_b.get("item-conflict").unwrap().item;
    b_edit.title = "Conflict B".into();
    let conflict_b_id = dev_b.update(b_edit, &conflict_base).unwrap().revision;
    let conflict_b = revision_of(&dev_b, &conflict_b_id);

    let mut c_edit = dev_c.get("item-conflict").unwrap().item;
    c_edit.title = "Conflict C".into();
    let conflict_c_id = dev_c.update(c_edit, &conflict_base).unwrap().revision;
    let conflict_c = revision_of(&dev_c, &conflict_c_id);

    // 3. Create -> edit -> delete tombstone chain on dev_c (staged in reverse).
    let mut del_item = Item::new("Will be deleted");
    del_item.id = "item-deleted".into();
    let del_r1 = dev_c.put(del_item).unwrap().revision;
    let mut del_edit = dev_c.get("item-deleted").unwrap().item;
    del_edit.title = "Updated before delete".into();
    let del_r2 = dev_c.update(del_edit, &del_r1).unwrap().revision;
    let del_r3 = dev_c.delete("item-deleted", &del_r2).unwrap().revision;
    let del_revs = vec![
        revision_of(&dev_c, &del_r3),
        revision_of(&dev_c, &del_r2),
        revision_of(&dev_c, &del_r1),
    ];

    // 4. Vouched ancestor across batch boundaries:
    //    revoked_dev authors parent `vouched_parent`, authorized dev_b vouches for it with
    //    `vouched_child`. We stage `vouched_child` FIRST (batch 1) and `vouched_parent` LAST!
    let mut vp_item = Item::new("Vouched parent");
    vp_item.id = "item-vouched".into();
    let vp_id = dev_revoked.put(vp_item).unwrap().revision;
    let vouched_parent = revision_of(&dev_revoked, &vp_id);
    dev_b
        .apply_encrypted_revision(vouched_parent.clone())
        .unwrap();
    let mut vc_item = dev_b.get("item-vouched").unwrap().item;
    vc_item.title = "Vouched child".into();
    let vc_id = dev_b.update(vc_item, &vp_id).unwrap().revision;
    let vouched_child = revision_of(&dev_b, &vc_id);

    // 5. Unauthorized stranger revision -> stays quarantined.
    let mut stranger_item = Item::new("Stranger note");
    stranger_item.id = "item-stranger".into();
    let stranger_id = stranger.put(stranger_item).unwrap().revision;
    let stranger_rev = revision_of(&stranger, &stranger_id);

    // 6. Tampered revision -> rejected & deleted from ingress.
    let mut bad_item = Item::new("Will be tampered");
    bad_item.id = "item-tampered".into();
    let bad_id = dev_b.put(bad_item).unwrap().revision;
    let mut tampered_rev = revision_of(&dev_b, &bad_id);
    tampered_rev.ciphertext[0] ^= 0xFF;

    // 7. Orphan child whose parent is withheld initially (stays pending until parent arrives).
    let mut orphan_item = Item::new("Orphan parent");
    orphan_item.id = "item-orphan".into();
    let orphan_parent_id = dev_b.put(orphan_item).unwrap().revision;
    let orphan_parent = revision_of(&dev_b, &orphan_parent_id);
    let mut orphan_edit = dev_b.get("item-orphan").unwrap().item;
    orphan_edit.title = "Orphan child".into();
    let orphan_child_id = dev_b
        .update(orphan_edit, &orphan_parent_id)
        .unwrap()
        .revision;
    let orphan_child = revision_of(&dev_b, &orphan_child_id);

    // Build hostile/out-of-order staging sequence crossing many batch boundaries.
    let mut staged_seq: Vec<EncryptedRevision> = Vec::new();
    staged_seq.push(vouched_child); // Batch 1: blocked until vouched_parent is quarantined in final batch!
    staged_seq.push(orphan_child); // Stays pending until orphan_parent arrives later.
    staged_seq.extend(chain_revs.into_iter().rev()); // 10 revisions in exact reverse order.
    staged_seq.push(tampered_rev);
    staged_seq.push(conflict_b);
    staged_seq.push(stranger_rev);
    staged_seq.extend(del_revs);
    staged_seq.push(conflict_c);
    staged_seq.push(vouched_parent); // Final batch!

    for v in [&mut ref_vault, &mut batch_vault, &mut restart_vault] {
        v.lock();
        for rev in &staged_seq {
            assert_eq!(v.stage_revision(rev.clone()).unwrap(), StageOutcome::Staged);
        }
        assert_eq!(v.staged_revision_count().unwrap(), staged_seq.len());
        v.unlock(PASSWORD).unwrap();
    }

    // Receiver 1: single-pass reference (batch larger than total queue).
    let ref_report = ref_vault
        .process_staged_with_batch_limits(10_000, usize::MAX)
        .unwrap();

    // Receiver 2: tiny bounded batches (2 rows, 512 bytes) forcing multiple passes.
    let batch_report = batch_vault
        .process_staged_with_batch_limits(2, 512)
        .unwrap();

    // Receiver 3: incremental `process_staged_batch(2, 1024)` with full close + reopen + unlock
    // between EVERY single batch to simulate mid-drain restarts.
    let restart_path = dir.path().join("recv-restart.sqlite3");
    drop(restart_vault);
    let mut inc_applied = 0;
    let mut inc_quarantined = 0;
    let mut inc_rejected = 0;
    let mut inc_had_rejection = false;
    let mut batches_executed = 0;
    loop {
        let mut v = Vault::open(&restart_path).unwrap();
        v.unlock(PASSWORD).unwrap();
        let step = v.process_staged_batch(2, 1024).unwrap();
        batches_executed += 1;
        inc_applied += step.applied;
        inc_quarantined += step.quarantined;
        inc_rejected += step.rejected;
        inc_had_rejection |= step.first_rejection.is_some();
        if step.applied == 0 && step.quarantined == 0 && step.rejected == 0 {
            assert_eq!(step.pending, 1);
            break;
        }
        assert!(
            batches_executed < 100,
            "incremental batch drain failed to terminate"
        );
    }
    assert!(
        batches_executed >= 5,
        "expected multiple incremental batches, ran {batches_executed}"
    );
    let mut restart_vault = Vault::open(&restart_path).unwrap();
    restart_vault.unlock(PASSWORD).unwrap();

    // Verify exact report equivalence across all three strategies.
    assert_eq!(ref_report.applied, 16); // 10 chain + 2 conflict + 3 deleted + 1 vouched_child
    assert_eq!(ref_report.quarantined, 2); // stranger + vouched_parent (then vouched into revisions!)
    assert_eq!(ref_report.rejected, 1);
    assert_eq!(ref_report.pending, 1); // orphan_child
    assert!(ref_report.first_rejection.is_some());

    assert_eq!(batch_report.applied, ref_report.applied);
    assert_eq!(batch_report.quarantined, ref_report.quarantined);
    assert_eq!(batch_report.rejected, ref_report.rejected);
    assert_eq!(batch_report.pending, ref_report.pending);
    assert!(batch_report.first_rejection.is_some());

    assert_eq!(inc_applied, ref_report.applied);
    assert_eq!(inc_quarantined, ref_report.quarantined);
    assert_eq!(inc_rejected, ref_report.rejected);
    assert!(inc_had_rejection);

    // Verify exact state equivalence (items, versions, conflicts, quarantine, staged).
    let ref_snap = snapshot_state(&ref_vault);
    assert_eq!(snapshot_state(&batch_vault), ref_snap);
    assert_eq!(snapshot_state(&restart_vault), ref_snap);

    // Sanity check key invariants: conflict preserved, vouched parent promoted out of quarantine,
    // stranger stayed quarantined, deleted item not in live list.
    assert!(ref_vault.get("item-conflict").unwrap().conflict);
    assert_eq!(ref_vault.get("item-chain").unwrap().item.title, "Chain 9");
    assert_eq!(
        ref_vault.get("item-vouched").unwrap().item.title,
        "Vouched child"
    );
    assert_eq!(ref_vault.quarantined().unwrap().len(), 1);
    assert!(ref_vault.get("item-deleted").is_err());

    // Now deliver the withheld orphan parent and drain all three receivers again.
    for v in [&mut ref_vault, &mut batch_vault, &mut restart_vault] {
        assert_eq!(
            v.stage_revision(orphan_parent.clone()).unwrap(),
            StageOutcome::Staged
        );
    }
    assert_eq!(
        ref_vault
            .process_staged_with_batch_limits(10_000, usize::MAX)
            .unwrap()
            .applied,
        2
    );
    assert_eq!(
        batch_vault
            .process_staged_with_batch_limits(1, 256)
            .unwrap()
            .applied,
        2
    );
    while restart_vault.staged_revision_count().unwrap() > 0 {
        let step = restart_vault.process_staged_batch(1, 256).unwrap();
        assert!(step.applied > 0);
    }
    let final_snap = snapshot_state(&ref_vault);
    assert_eq!(final_snap.staged_count, 0);
    assert_eq!(snapshot_state(&batch_vault), final_snap);
    assert_eq!(snapshot_state(&restart_vault), final_snap);
    assert_eq!(
        restart_vault.get("item-orphan").unwrap().item.title,
        "Orphan child"
    );
}

#[test]
fn batched_ingress_recovers_from_mid_drain_disk_full_and_matches_reference() {
    let dir = tempdir().unwrap();
    let (mut seed, recovery) = Vault::create(dir.path().join("seed.sqlite3"), PASSWORD).unwrap();
    let mut second = clone_via_backup(&seed, &recovery, dir.path(), "second");
    seed.authorize_device(
        second.device_id().unwrap(),
        second.device_public_key().unwrap(),
    )
    .unwrap();

    let mut reference = clone_via_backup(&seed, &recovery, dir.path(), "ref");
    let mut faulty = clone_via_backup(&seed, &recovery, dir.path(), "faulty");

    let mut revs = Vec::new();
    for i in 0..8 {
        let mut item = Item::new(format!("Item {i}"));
        item.id = format!("fault-item-{i}");
        item.notes = "z".repeat(4096);
        let r1 = second.put(item).unwrap().revision;
        let mut edited = second.get(&format!("fault-item-{i}")).unwrap().item;
        edited.title = format!("Item {i} v2");
        let r2 = second.update(edited, &r1).unwrap().revision;
        // Stage child before parent so multi-pass batching is required.
        revs.push(revision_of(&second, &r2));
        revs.push(revision_of(&second, &r1));
    }

    for v in [&mut reference, &mut faulty] {
        v.lock();
        for rev in &revs {
            v.stage_revision(rev.clone()).unwrap();
        }
        v.unlock(PASSWORD).unwrap();
    }

    reference.process_staged().unwrap();

    // Force DiskFull during batched drain; verify zero revisions are lost on reopen.
    faulty.limit_growth_for_tests(0);
    let err = faulty.process_staged_with_batch_limits(3, 8192);
    assert!(
        matches!(
            err,
            Err(Error::Database(rusqlite::Error::SqliteFailure(f, _)))
                if f.code == rusqlite::ErrorCode::DiskFull
        ),
        "expected DiskFull, got {err:?}"
    );
    let remaining_after_fault = faulty.staged_revision_count().unwrap();
    assert!(remaining_after_fault > 0);
    drop(faulty);

    // Reopen with space restored and resume incrementally via `process_staged_batch`.
    let mut resumed = Vault::open(dir.path().join("faulty.sqlite3")).unwrap();
    resumed.unlock(PASSWORD).unwrap();
    assert_eq!(
        resumed.staged_revision_count().unwrap(),
        remaining_after_fault
    );
    while resumed.staged_revision_count().unwrap() > 0 {
        let step = resumed.process_staged_batch(3, 8192).unwrap();
        assert!(step.applied > 0);
    }
    assert_eq!(snapshot_state(&resumed), snapshot_state(&reference));
}

#[test]
fn batched_retry_quarantined_handles_reverse_order_chains_across_batch_boundaries() {
    let dir = tempdir().unwrap();
    let (mut primary, recovery) =
        Vault::create(dir.path().join("primary.sqlite3"), PASSWORD).unwrap();
    let mut late = clone_via_backup(&primary, &recovery, dir.path(), "late");

    // `late` is NOT authorized yet, so its 7-revision chain goes into quarantine.
    let mut chain = Vec::new();
    let mut item = Item::new("Held 0");
    item.id = "held-chain".into();
    let mut rev = late.put(item).unwrap().revision;
    chain.push(revision_of(&late, &rev));
    for step in 1..7 {
        let mut next = late.get("held-chain").unwrap().item;
        next.title = format!("Held {step}");
        rev = late.update(next, &rev).unwrap().revision;
        chain.push(revision_of(&late, &rev));
    }

    // Quarantine in reverse order so children have lower rowids than parents.
    for r in chain.into_iter().rev() {
        assert!(matches!(
            primary.apply_encrypted_revision(r),
            Err(Error::Quarantined)
        ));
    }
    assert_eq!(primary.quarantined().unwrap().len(), 7);

    // Authorize `late` and retry quarantine with tiny batch limit (2 rows, 256 bytes).
    primary
        .authorize_device(late.device_id().unwrap(), late.device_public_key().unwrap())
        .unwrap();
    let applied = primary.retry_quarantined_with_batch_limits(2, 256).unwrap();
    assert_eq!(applied, 7);
    assert!(primary.quarantined().unwrap().is_empty());
    assert_eq!(primary.get("held-chain").unwrap().item.title, "Held 6");
}

#[test]
fn single_oversized_revision_above_batch_byte_cap_still_makes_progress() {
    let dir = tempdir().unwrap();
    let (mut primary, recovery) =
        Vault::create(dir.path().join("primary.sqlite3"), PASSWORD).unwrap();
    let mut second = clone_via_backup(&primary, &recovery, dir.path(), "second");
    primary
        .authorize_device(
            second.device_id().unwrap(),
            second.device_public_key().unwrap(),
        )
        .unwrap();

    let mut expected_ids = BTreeSet::new();
    primary.lock();
    for i in 0..3 {
        let mut item = Item::new(format!("Large {i}"));
        item.id = format!("large-{i}");
        item.notes = "A".repeat(8192);
        let rev_id = second.put(item).unwrap().revision;
        expected_ids.insert(format!("large-{i}"));
        primary
            .stage_revision(revision_of(&second, &rev_id))
            .unwrap();
    }
    primary.unlock(PASSWORD).unwrap();

    // Byte cap (128 B) is far smaller than a single ~8 KiB revision; each call must still
    // admit 1 revision and drain completely without stalling.
    let mut calls = 0;
    while primary.staged_revision_count().unwrap() > 0 {
        let step = primary.process_staged_batch(8, 128).unwrap();
        assert_eq!(step.applied, 1);
        calls += 1;
    }
    assert_eq!(calls, 3);
    let actual_ids: BTreeSet<String> = primary.list().unwrap().into_iter().map(|s| s.id).collect();
    assert_eq!(actual_ids, expected_ids);
}
