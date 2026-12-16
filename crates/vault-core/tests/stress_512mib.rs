#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Opt-in 512 MiB edge stress tests for streaming Backup v5 (with ADR-0004
//! encrypted attachments) and bounded batched ingress processing (#63).
//!
//! Kept `#[ignore]` so default `cargo test` stays fast in CI; run explicitly:
//!
//! ```sh
//! cargo test --release --locked -p osm-vault-core --test stress_512mib -- --ignored --nocapture
//! ```

use std::{
    io::{self, Read, Write},
    time::Instant,
};

use osm_vault_core::{
    attachment::{MAX_ATTACHMENTS_PER_ITEM, MAX_ATTACHMENT_BYTES, MAX_VAULT_ATTACHMENT_BYTES},
    Error, Item, StageOutcome, Vault, BACKUP_V5_FORMAT_VERSION,
};
use sha2::{Digest, Sha256};
use tempfile::tempdir;

const PASSWORD: &str = "stress 512mib test password";

/// Zero-allocation deterministic byte stream for generating 10 MiB attachments
/// in O(1) RAM while computing their expected SHA-256 digest on the fly.
struct PatternReader {
    remaining: u64,
    state: u64,
    hasher: Sha256,
}

impl PatternReader {
    fn new(size: u64, seed: u64) -> Self {
        Self {
            remaining: size,
            state: seed ^ 0x9E37_79B9_7F4A_7C15,
            hasher: Sha256::new(),
        }
    }

    fn finish_digest(self) -> [u8; 32] {
        self.hasher.finalize().into()
    }
}

impl Read for PatternReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.remaining == 0 || buf.is_empty() {
            return Ok(0);
        }
        let n = (buf.len() as u64).min(self.remaining) as usize;
        let mut i = 0;
        while i < n {
            // SplitMix64 step for fast, non-trivial incompressible bytes.
            self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            let word = (z ^ (z >> 31)).to_le_bytes();
            let take = (n - i).min(8);
            buf[i..i + take].copy_from_slice(&word[..take]);
            i += take;
        }
        self.hasher.update(&buf[..n]);
        self.remaining -= n as u64;
        Ok(n)
    }
}

/// Sink hashing decrypted attachment bytes in O(1) RAM.
struct HashWriter {
    written: u64,
    hasher: Sha256,
}

impl HashWriter {
    fn new() -> Self {
        Self {
            written: 0,
            hasher: Sha256::new(),
        }
    }

    fn finish(self) -> (u64, [u8; 32]) {
        (self.written, self.hasher.finalize().into())
    }
}

impl Write for HashWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.hasher.update(buf);
        self.written += buf.len() as u64;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn linux_peak_rss_kib() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            return rest.split_whitespace().next()?.parse().ok();
        }
    }
    None
}

#[test]
#[ignore = "512 MiB streaming Backup v5 stress test; run with: cargo test --release --locked -p osm-vault-core --test stress_512mib -- --ignored --nocapture"]
fn stress_512mib_streaming_backup_v5_write_verify_restore() {
    let started = Instant::now();
    let dir = tempdir().unwrap();
    let (mut vault, recovery) = Vault::create(dir.path().join("vault.sqlite3"), PASSWORD).unwrap();

    // Attach 51 x 10 MiB = 510 MiB plaintext (~510.04 MiB encrypted blobs) across 4 items,
    // exercising the near-512 MiB MAX_VAULT_ATTACHMENT_BYTES ceiling in O(1) RAM.
    const TOTAL_BLOBS: usize = 51;
    let mut recorded: Vec<(String, String, [u8; 32])> = Vec::with_capacity(TOTAL_BLOBS);
    let mut item_idx = 0_usize;
    let mut current_item_id = String::new();
    let mut current_rev = String::new();

    for blob_idx in 0..TOTAL_BLOBS {
        if blob_idx % MAX_ATTACHMENTS_PER_ITEM == 0 {
            let mut item = Item::new(format!("Stress item {item_idx}"));
            item.id = format!("stress-item-{item_idx}");
            current_rev = vault.put(item).unwrap().revision;
            current_item_id = format!("stress-item-{item_idx}");
            item_idx += 1;
        }
        let mut reader = PatternReader::new(MAX_ATTACHMENT_BYTES, (blob_idx as u64) + 1);
        let (desc, info) = vault
            .attach_stream(
                &current_item_id,
                &current_rev,
                &format!("blob-{blob_idx:02}.bin"),
                Some("application/octet-stream"),
                MAX_ATTACHMENT_BYTES,
                &mut reader,
            )
            .unwrap();
        let digest = reader.finish_digest();
        current_rev = info.revision;
        recorded.push((current_item_id.clone(), desc.id.clone(), digest));
    }

    let stored_bytes = vault.attachment_storage_bytes().unwrap();
    assert!(
        stored_bytes > 510 * 1024 * 1024 && stored_bytes <= MAX_VAULT_ATTACHMENT_BYTES,
        "expected ~510 MiB stored attachment bytes, got {stored_bytes}"
    );

    // Attempting one more 10 MiB attachment must fail cleanly at the 512 MiB vault cap.
    let mut overflow_reader = PatternReader::new(MAX_ATTACHMENT_BYTES, 999);
    let overflow = vault.attach_stream(
        &current_item_id,
        &current_rev,
        "overflow.bin",
        Some("application/octet-stream"),
        MAX_ATTACHMENT_BYTES,
        &mut overflow_reader,
    );
    assert!(
        overflow.is_err(),
        "expected 52nd 10 MiB attachment to exceed 512 MiB cap"
    );
    assert_eq!(vault.attachment_storage_bytes().unwrap(), stored_bytes);

    // Export streaming Backup v5 (~510+ MiB).
    let backup_path = dir.path().join("stress-512mib.osmbackup");
    let t_export = Instant::now();
    vault.export_backup(&backup_path).unwrap();
    let export_secs = t_export.elapsed().as_secs_f64();
    let backup_len = std::fs::metadata(&backup_path).unwrap().len();
    assert!(
        backup_len > 510 * 1024 * 1024,
        "expected >510 MiB v5 backup archive, got {backup_len}"
    );

    // Pure read-only offline cryptographic verification of the entire >510 MiB v5 archive.
    let t_verify = Instant::now();
    let verified = Vault::verify_backup_file(&backup_path, &recovery).unwrap();
    let verify_secs = t_verify.elapsed().as_secs_f64();
    assert_eq!(verified.format_version, BACKUP_V5_FORMAT_VERSION);
    assert_eq!(verified.check.items, item_idx);
    assert_eq!(verified.check.attachments, TOTAL_BLOBS);

    // Full streaming restore to a clean path.
    let restored_path = dir.path().join("restored.sqlite3");
    let t_restore = Instant::now();
    let restored =
        Vault::restore_backup(&backup_path, &restored_path, &recovery, PASSWORD).unwrap();
    let restore_secs = t_restore.elapsed().as_secs_f64();
    assert_eq!(restored.attachment_storage_bytes().unwrap(), stored_bytes);
    assert_eq!(restored.list().unwrap().len(), item_idx);

    // Stream-decrypt spot-checked attachments (first, middle, last) and verify exact SHA-256.
    for idx in [0, TOTAL_BLOBS / 2, TOTAL_BLOBS - 1] {
        let (ref item_id, ref att_id, expected_digest) = recorded[idx];
        let mut sink = HashWriter::new();
        let bytes = restored
            .export_attachment_to_writer(item_id, att_id, &mut sink)
            .unwrap();
        let (written, actual_digest) = sink.finish();
        assert_eq!(bytes, MAX_ATTACHMENT_BYTES);
        assert_eq!(written, MAX_ATTACHMENT_BYTES);
        assert_eq!(
            actual_digest, expected_digest,
            "digest mismatch at blob {idx}"
        );
    }

    #[cfg(target_os = "linux")]
    if let Some(hwm_kib) = linux_peak_rss_kib() {
        // Streaming backup/verify/restore must stay far below the >510 MiB archive size.
        assert!(
            hwm_kib < 256 * 1024,
            "peak RSS unexpectedly high for streaming v5 backup: {hwm_kib} KiB"
        );
    }

    eprintln!(
        "512 MiB v5 backup stress OK: archive={:.1} MiB export={export_secs:.2}s verify={verify_secs:.2}s restore={restore_secs:.2}s total={:.2}s",
        backup_len as f64 / (1024.0 * 1024.0),
        started.elapsed().as_secs_f64()
    );
}

#[test]
#[ignore = "512 MiB ingress queue stress test; run with: cargo test --release --locked -p osm-vault-core --test stress_512mib -- --ignored --nocapture"]
fn stress_512mib_bounded_ingress_ceiling_and_drain() {
    let started = Instant::now();
    let dir = tempdir().unwrap();
    let (mut primary, recovery) =
        Vault::create(dir.path().join("primary.sqlite3"), PASSWORD).unwrap();

    let seed_backup = dir.path().join("seed.osmbackup");
    primary.export_backup(&seed_backup).unwrap();
    let mut second = Vault::restore_backup(
        &seed_backup,
        dir.path().join("second.sqlite3"),
        &recovery,
        PASSWORD,
    )
    .unwrap();
    primary
        .authorize_device(
            second.device_id().unwrap(),
            second.device_public_key().unwrap(),
        )
        .unwrap();

    // Stage 8 MiB revisions (in out-of-order parent-child pairs) while locked until the
    // 512 MiB MAX_INGRESS_BYTES cap refuses the overflow revision cleanly.
    let payload_body = "S".repeat(8 * 1024 * 1024 - 4096);
    primary.lock();
    let mut staged = 0_usize;
    let mut hit_ceiling = false;
    let mut expected_pairs = 0_usize;

    for pair in 0..40_usize {
        let mut parent_item = Item::new(format!("Ingress pair {pair} v1"));
        parent_item.id = format!("ingress-pair-{pair}");
        parent_item.notes = payload_body.clone();
        let parent_id = second.put(parent_item).unwrap().revision;
        let parent_rev = second
            .revisions_by_id(std::slice::from_ref(&parent_id))
            .unwrap()
            .remove(0);

        let mut child_item = second.get(&format!("ingress-pair-{pair}")).unwrap().item;
        child_item.title = format!("Ingress pair {pair} v2");
        let child_id = second.update(child_item, &parent_id).unwrap().revision;
        let child_rev = second.revisions_by_id(&[child_id]).unwrap().remove(0);

        // Stage child before parent to force cross-batch out-of-order resolution near 512 MiB.
        match primary.stage_revision(child_rev) {
            Ok(StageOutcome::Staged) => staged += 1,
            Err(Error::IngressFull) => {
                hit_ceiling = true;
                break;
            }
            other => panic!("unexpected stage outcome for child: {other:?}"),
        }
        match primary.stage_revision(parent_rev) {
            Ok(StageOutcome::Staged) => {
                staged += 1;
                expected_pairs += 1;
            }
            Err(Error::IngressFull) => {
                hit_ceiling = true;
                break;
            }
            other => panic!("unexpected stage outcome for parent: {other:?}"),
        }
    }

    assert!(hit_ceiling, "expected to hit 512 MiB MAX_INGRESS_BYTES cap");
    assert!(
        staged >= 60,
        "expected >= 60 x ~8 MiB revisions (~480+ MiB) staged before cap, got {staged}"
    );
    assert_eq!(primary.staged_revision_count().unwrap(), staged);

    primary.unlock(PASSWORD).unwrap();
    let t_drain = Instant::now();
    let report = primary.process_staged().unwrap();
    let drain_secs = t_drain.elapsed().as_secs_f64();

    // Every complete pair (parent + child) must apply; if the cap triggered right between
    // a child and its parent, that single orphan child remains pending cleanly.
    let expected_applied = expected_pairs * 2;
    let expected_pending = staged - expected_applied;
    assert_eq!(report.applied, expected_applied);
    assert_eq!(report.pending, expected_pending);
    assert_eq!(report.rejected, 0);
    assert_eq!(report.quarantined, 0);
    assert_eq!(primary.staged_revision_count().unwrap(), expected_pending);
    assert_eq!(primary.list().unwrap().len(), expected_pairs);
    assert_eq!(
        primary.get("ingress-pair-0").unwrap().item.title,
        "Ingress pair 0 v2"
    );
    assert_eq!(
        primary
            .get(&format!("ingress-pair-{}", expected_pairs - 1))
            .unwrap()
            .item
            .title,
        format!("Ingress pair {} v2", expected_pairs - 1)
    );

    eprintln!(
        "512 MiB ingress stress OK: staged={staged} applied={expected_applied} pending={expected_pending} drain={drain_secs:.2}s total={:.2}s",
        started.elapsed().as_secs_f64()
    );
}
