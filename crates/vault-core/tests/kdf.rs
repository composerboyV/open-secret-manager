// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! The cost of guessing a vault's password, as a release build keeps it: a
//! vault file whose header asks for less than 64 MiB or 3 passes of
//! Argon2id is refused before the password is hashed, so whoever can write
//! the file cannot make the next wrap of the key cheaper to guess. Unit
//! tests build with lower bounds, so this is checked here, against the
//! library as it is released.

use osm_vault_core::{Error, Vault};
use rusqlite::Connection;

/// Not a secret: it opens only the vault this test makes.
const PASSWORD: &str = "kdf test password";

#[test]
fn a_vault_file_asking_for_less_than_the_release_cost_is_refused_before_hashing() {
    // Just below each minimum, the other at it.
    for (memory_kib, iterations) in [(64 * 1024 - 1, 3), (64 * 1024, 2)] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.sqlite3");
        drop(Vault::create(&path, PASSWORD).unwrap());
        Connection::open(&path)
            .unwrap()
            .execute(
                "UPDATE vault_meta SET kdf_memory_kib = ?1, kdf_iterations = ?2",
                [memory_kib, iterations],
            )
            .unwrap();
        // Refused as a header this build does not take, not as a password
        // that does not open it: that would mean it was hashed so.
        let refused = Vault::open(&path).unwrap().unlock(PASSWORD);
        assert!(
            matches!(refused, Err(Error::Crypto)),
            "{memory_kib} KiB, {iterations} passes: {refused:?}"
        );
    }
}
