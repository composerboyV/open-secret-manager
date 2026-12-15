// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Emits a valid `OSM-BACKUP` v5 streaming binary backup (with one encrypted
//! ADR-0004 attachment) from the frozen format-8 fixture vault so the `backup`
//! libFuzzer target exercises v5 header, payload chunk, attachment chunk, and
//! manifest footer parsing with the fixture's `OSM-RK1-...` recovery key.

use std::{env, fs, path::PathBuf};

use osm_vault_core::{RecoveryKey, Vault};

const FIXTURE_PASSWORD: &str = "fixture password, not a secret";
const FIXTURE_RECOVERY_KEY: &str = "OSM-RK1-xBmOnCsEI6w-pGLqBzpwL-Z1pVXIdhJjggtL9AoiCjw";

fn main() {
    let out_path = PathBuf::from(
        env::args()
            .nth(1)
            .expect("usage: seed_backup_v5 <output-path>"),
    );
    if let Some(parent) = out_path.parent() {
        fs::create_dir_all(parent).expect("create seed parent dir");
    }
    if out_path.exists() {
        fs::remove_file(&out_path).expect("remove previous seed");
    }

    let tmp = tempfile::tempdir().expect("tempdir");
    let vault_path = tmp.path().join("vault.sqlite3");
    fs::copy(
        "crates/vault-core/fixtures/format-8/vault.sqlite3",
        &vault_path,
    )
    .expect("copy format-8 fixture vault");

    let mut vault = Vault::open(&vault_path).expect("open format-8 vault");
    vault
        .unlock(FIXTURE_PASSWORD)
        .expect("unlock fixture vault");

    let att_path = tmp.path().join("recovery-note.txt");
    fs::write(&att_path, b"streaming backup v5 seed payload").expect("write attachment");
    let bank = vault.get("fixture-bank").expect("get fixture-bank");
    vault
        .attach_file(
            "fixture-bank",
            &bank.revision,
            &att_path,
            Some("recovery-note.txt"),
            Some("text/plain"),
        )
        .expect("attach seed file");

    vault
        .export_backup(&out_path)
        .expect("export v5 backup seed");

    let check = vault
        .check_backup(&out_path)
        .expect("verify v5 backup seed");
    assert_eq!(check.attachments, 1, "expected 1 attachment in v5 seed");
    let recovery = RecoveryKey::parse(FIXTURE_RECOVERY_KEY).expect("parse recovery key");
    let restored = Vault::restore_backup(
        &out_path,
        tmp.path().join("restored.sqlite3"),
        &recovery,
        "a new device password",
    )
    .expect("restore v5 backup seed with fixture recovery key");
    assert!(
        restored
            .attachment_storage_bytes()
            .expect("restored attachment bytes")
            > 0
    );
}
