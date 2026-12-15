// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! A backup file the owner restores: refused, or restored, never a crash.
//! The key is the frozen format 8 vault's, so that its backup, among the
//! seeds, gets past the decryption and its changes reach what follows.
#![no_main]

use libfuzzer_sys::fuzz_target;
use osm_vault_core::{RecoveryKey, Vault};

/// Not a secret: it opens only the frozen fixture's backup.
const FIXTURE_RECOVERY_KEY: &str = "OSM-RK1-xBmOnCsEI6w-pGLqBzpwL-Z1pVXIdhJjggtL9AoiCjw";

fuzz_target!(|data: &[u8]| {
    let dir = tempfile::tempdir().unwrap();
    let backup = dir.path().join("backup.osmbackup");
    std::fs::write(&backup, data).unwrap();
    let recovery = RecoveryKey::parse(FIXTURE_RECOVERY_KEY).unwrap();
    let _ = Vault::restore_backup(
        &backup,
        dir.path().join("vault.sqlite3"),
        &recovery,
        "a new device password",
    );
});
