// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! An earlier copy of the vault's file put in its place, found at the next
//! unlock from what this computer kept, outside the file, of what the file
//! held: through the real commands on the mock runtime, with the keystore
//! in memory and outliving each run of the app, as the system's does.

use std::{path::Path, sync::Arc};

use tauri::Manager;

use crate::{
    lock_vault, network,
    network_tests::{put, shell_keeping, titles, until_devices, PASSWORD},
    rows_seen::{self, MemoryRowsSeen},
    unlock_vault, AppState,
};

/// One run of the app on `dir`, keeping its counts in `rows`: `run` is given
/// the app's handle, and the app is stopped after it, locked or not.
async fn run_app<F, T>(dir: &Path, rows: &Arc<MemoryRowsSeen>, run: F) -> T
where
    F: AsyncFnOnce(&tauri::AppHandle<tauri::test::MockRuntime>) -> T,
{
    let app = shell_keeping(dir, rows.clone());
    let handle = app.handle().clone();
    let result = run(&handle).await;
    network::close_all(&handle).await;
    drop(handle);
    drop(app);
    result
}

async fn unlock(app: &tauri::AppHandle<tauri::test::MockRuntime>) {
    unlock_vault(PASSWORD.into(), app.state(), app.clone())
        .await
        .unwrap();
}

async fn lock(app: &tauri::AppHandle<tauri::test::MockRuntime>) {
    lock_vault(app.state(), app.clone()).await.unwrap();
}

async fn told(app: &tauri::AppHandle<tauri::test::MockRuntime>) -> bool {
    crate::rows_changed(app.state()).await.unwrap()
}

async fn sealed_rows(app: &tauri::AppHandle<tauri::test::MockRuntime>) -> u64 {
    let state = app.state::<AppState>();
    let vault = state.active_slot().vault.clone().lock_owned().await;
    vault.as_ref().unwrap().sealed_rows().unwrap()
}

/// The vault and a copy of its file, kept once a first run made a vault
/// with one item and locked it.
async fn a_vault_and_its_copy(dir: &Path, copy: &Path, rows: &Arc<MemoryRowsSeen>) {
    run_app(dir, rows, async |app| {
        crate::create_vault(PASSWORD.into(), app.state(), app.clone())
            .await
            .unwrap();
        put(app, "Kept").await;
        lock(app).await;
    })
    .await;
    std::fs::copy(dir.join("vault.sqlite3"), copy).unwrap();
}

#[test]
fn an_earlier_copy_of_the_file_put_back_is_said_until_the_owner_confirms_it() {
    let (dir, elsewhere) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (dir, copy) = (dir.path(), elsewhere.path().join("earlier.sqlite3"));
    let rows = Arc::new(MemoryRowsSeen::default());
    tauri::async_runtime::block_on(async {
        a_vault_and_its_copy(dir, &copy, &rows).await;

        // Later runs add two items: one kept up with after it was written,
        // as every write of the owner's is, and one at the lock.
        let seen = run_app(dir, &rows, async |app| {
            unlock(app).await;
            assert!(!told(app).await);
            put(app, "Later").await;
            rows_seen::keep_up(app).await;
            put(app, "Later still").await;
            let seen = sealed_rows(app).await;
            lock(app).await;
            seen
        })
        .await;

        // The copy put back: its own seal holds, but it holds less than this
        // computer saw. That is said at each unlock until the owner confirms.
        std::fs::copy(&copy, dir.join("vault.sqlite3")).unwrap();
        run_app(dir, &rows, async |app| {
            unlock(app).await;
            assert!(sealed_rows(app).await < seen);
            assert!(told(app).await);
            assert_eq!(titles(app).await, ["Kept"]);
            lock(app).await;
            unlock(app).await;
            assert!(told(app).await);
            crate::confirm_rows_changed(app.state()).await.unwrap();
            assert!(!told(app).await);
            lock(app).await;
        })
        .await;

        // Confirmed, the file is taken as it is.
        run_app(dir, &rows, async |app| {
            unlock(app).await;
            assert!(!told(app).await);
        })
        .await;
    });
}

#[test]
fn an_app_stopped_before_it_kept_up_with_its_writes_says_nothing() {
    let (dir, elsewhere) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (dir, copy) = (dir.path(), elsewhere.path().join("earlier.sqlite3"));
    let rows = Arc::new(MemoryRowsSeen::default());
    tauri::async_runtime::block_on(async {
        a_vault_and_its_copy(dir, &copy, &rows).await;
        // Written, then stopped while unlocked: what was kept is behind.
        run_app(dir, &rows, async |app| {
            unlock(app).await;
            put(app, "Written last").await;
        })
        .await;
        run_app(dir, &rows, async |app| {
            unlock(app).await;
            assert!(!told(app).await);
            assert_eq!(titles(app).await, ["Kept", "Written last"]);
        })
        .await;
    });
}

#[test]
fn without_a_keystore_nothing_is_kept_and_an_unlock_says_nothing() {
    let (dir, elsewhere) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (dir, copy) = (dir.path(), elsewhere.path().join("earlier.sqlite3"));
    let rows = Arc::new(MemoryRowsSeen::default());
    rows.set_absent();
    tauri::async_runtime::block_on(async {
        a_vault_and_its_copy(dir, &copy, &rows).await;
        run_app(dir, &rows, async |app| {
            unlock(app).await;
            put(app, "Later").await;
            lock(app).await;
        })
        .await;
        std::fs::copy(&copy, dir.join("vault.sqlite3")).unwrap();
        run_app(dir, &rows, async |app| {
            unlock(app).await;
            assert!(!told(app).await);
            assert_eq!(titles(app).await, ["Kept"]);
        })
        .await;
    });
}

/// Starting over takes what the vault's file holds into a new vault: it
/// is refused while an earlier copy put in the file's place has not been
/// confirmed, and goes ahead once it has.
#[test]
fn starting_over_waits_for_the_owner_to_confirm_a_file_set_back() {
    let (dir, elsewhere) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (dir, copy) = (dir.path(), elsewhere.path().join("earlier.sqlite3"));
    let rows = Arc::new(MemoryRowsSeen::default());
    tauri::async_runtime::block_on(async {
        a_vault_and_its_copy(dir, &copy, &rows).await;
        run_app(dir, &rows, async |app| {
            unlock(app).await;
            put(app, "Later").await;
            rows_seen::keep_up(app).await;
            lock(app).await;
        })
        .await;
        std::fs::copy(&copy, dir.join("vault.sqlite3")).unwrap();
        run_app(dir, &rows, async |app| {
            unlock(app).await;
            assert!(told(app).await);
            until_devices(app, "ready", |info| info.setup == "ready").await;
            let refused = network::recover_vault(PASSWORD.into(), app.state(), app.clone())
                .await
                .err()
                .unwrap();
            assert_eq!(refused.code, "rows_changed");
            crate::confirm_rows_changed(app.state()).await.unwrap();
            network::recover_vault(PASSWORD.into(), app.state(), app.clone())
                .await
                .unwrap();
            assert_eq!(titles(app).await, ["Kept"]);
        })
        .await;
    });
}

#[test]
fn a_keystore_that_does_not_answer_is_said_at_every_unlock_and_taken_for_no_set_back() {
    let (dir, elsewhere) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (dir, copy) = (dir.path(), elsewhere.path().join("earlier.sqlite3"));
    let rows = Arc::new(MemoryRowsSeen::default());
    tauri::async_runtime::block_on(async {
        a_vault_and_its_copy(dir, &copy, &rows).await;
        run_app(dir, &rows, async |app| {
            unlock(app).await;
            put(app, "Later").await;
            lock(app).await;
        })
        .await;
        // The earlier copy is put back while the keystore does not answer.
        rows.set_unavailable();
        std::fs::copy(&copy, dir.join("vault.sqlite3")).unwrap();
        run_app(dir, &rows, async |app| {
            for _ in 0..2 {
                unlock(app).await;
                // Said as a check not made, not as rows taken out: the seal
                // is left as it is, and the next unlock says it again.
                assert!(crate::rows_unchecked(app.state()).await.unwrap());
                assert!(!told(app).await);
                lock(app).await;
            }
        })
        .await;
        // Once it answers again, the copy put back meanwhile is found.
        rows.set_answering();
        run_app(dir, &rows, async |app| {
            unlock(app).await;
            assert!(!crate::rows_unchecked(app.state()).await.unwrap());
            assert!(told(app).await);
            assert_eq!(titles(app).await, ["Kept"]);
        })
        .await;
    });
}

/// An entry that is not a number is taken for none and written over: who
/// can write it can lower the count anyway.
#[test]
fn an_entry_that_is_not_a_number_is_taken_for_none() {
    assert_eq!(crate::rows_seen::kept_count(" 12 "), Some(12));
    assert_eq!(crate::rows_seen::kept_count("twelve"), None);
    assert_eq!(crate::rows_seen::kept_count(""), None);
}
