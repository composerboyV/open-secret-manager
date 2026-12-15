// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! A vault file whatever its bytes, as a writer of the data folder can make
//! it: opening it refuses it or opens it, never a crash.
#![no_main]

use libfuzzer_sys::fuzz_target;
use osm_vault_core::Vault;

fuzz_target!(|data: &[u8]| {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.sqlite3");
    std::fs::write(&path, data).unwrap();
    let _ = Vault::open(&path);
});
