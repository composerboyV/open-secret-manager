// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Importing another app's export through the commands' own code on the
//! mock runtime: what the window is told before the owner confirms,
//! nothing written until then, and nothing kept once the vault locks. The
//! vault is made and unlocked directly, so that no control plane starts
//! and keeps running after the test.

use osm_vault_core::{ImportFormat, Item, Vault};
use tauri::{AppHandle, Manager};

use crate::{
    import, lock_vault,
    network_tests::{shell, titles, PASSWORD},
    AppState,
};

async fn unlock(app: &AppHandle<tauri::test::MockRuntime>) {
    let state = app.state::<AppState>();
    let mut vault = state.active_slot().vault.clone().lock_owned().await;
    vault.as_mut().unwrap().unlock(PASSWORD).unwrap();
}

const BITWARDEN: &str = r#"{
  "items": [
    {"type": 1, "name": "Forum", "notes": "", "favorite": false,
     "login": {"username": "me@forum.example.test", "password": "forum password",
               "uris": [{"uri": "https://forum.example.test"}]}},
    {"type": 2, "name": "Wi-Fi", "notes": "network password"},
    {"type": 3, "name": "Visa", "card": {"cardholderName": "Owner", "number": "4111111111111111"}},
    {"type": 4, "name": "Passport", "identity": {"firstName": "Owner"}},
    {"type": 9, "name": "Something new"}
  ]
}"#;

const CHROME: &str = "name,url,username,password,note\n\
Mail,https://mail.example.test,owner@example.test,mail password,\n\
Shop,https://shop.example.test,buyer,shop password,receipts\n";

const FIREFOX: &str = "url,username,password,httpRealm,formActionOrigin,guid\n\
https://news.example.test,reader,news password,,https://news.example.test,{1}\n";

const PROTON_JSON: &str = r#"{
  "version": "1.24.0",
  "encrypted": false,
  "vaults": {
    "share1": {
      "name": "Personal",
      "items": [
        {
          "state": 1,
          "pinned": true,
          "data": {
            "type": "login",
            "metadata": {"name": "Mail", "note": "synced"},
            "content": {
              "itemEmail": "owner@example.test",
              "itemUsername": "",
              "password": "proton-password",
              "urls": ["https://mail.example.test"]
            }
          }
        },
        {
          "state": 1,
          "data": {
            "type": "note",
            "metadata": {"name": "Recovery", "note": "backup codes"},
            "content": {}
          }
        },
        {
          "state": 1,
          "data": {
            "type": "creditCard",
            "metadata": {"name": "Amex", "note": ""},
            "content": {
              "cardholderName": "Owner",
              "number": "378282246310005",
              "cardType": 4,
              "expirationDate": "2029-11",
              "verificationNumber": "1234"
            }
          }
        },
        {
          "state": 1,
          "data": {
            "type": "identity",
            "metadata": {"name": "Home ID", "note": ""},
            "content": {
              "firstName": "Ada",
              "lastName": "Lovelace",
              "email": "ada@example.test"
            }
          }
        },
        {
          "state": 2,
          "data": {
            "type": "login",
            "metadata": {"name": "Trashed", "note": ""},
            "content": {"itemUsername": "old", "password": "old"}
          }
        }
      ]
    }
  }
}"#;

const PROTON_CSV: &str = "type,name,url,autofillUrls,email,username,password,note,totp,createTime,modifyTime,vault\n\
login,Code,https://code.example.test,,dev@example.test,dev,pw,memo,,1,2,Work\n\
creditCard,Work Card,,,,,\"\",\"{\"\"cardholderName\"\":\"\"Owner\"\",\"\"number\"\":\"\"4111111111111111\"\",\"\"cardType\"\":2,\"\"expirationDate\"\":\"\"2028-04\"\",\"\"verificationNumber\"\":\"\"321\"\",\"\"note\"\":\"\"corp\"\"}\",,1,2,Work\n";

fn code<T>(result: Result<T, crate::CommandError>) -> &'static str {
    match result {
        Ok(_) => panic!("expected a refusal"),
        Err(error) => error.code,
    }
}

#[test]
fn an_export_is_shown_before_it_is_added_and_dropped_when_the_vault_locks() {
    let dir = tempfile::tempdir().unwrap();
    // The vault has Mail already, under the same website and username.
    {
        let (mut vault, _) = Vault::create(dir.path().join("vault.sqlite3"), PASSWORD).unwrap();
        let mut mail = Item::new("Mail");
        mail.url = "https://mail.example.test".into();
        mail.username = "owner@example.test".into();
        vault.put(mail).unwrap();
    }
    let app = shell(dir.path());
    let handle = app.handle().clone();
    let files = tempfile::tempdir().unwrap();
    let write = |name: &str, contents: &str| {
        let path = files.path().join(name);
        std::fs::write(&path, contents).unwrap();
        path
    };
    let bitwarden = write("bitwarden.json", BITWARDEN);
    let chrome = write("chrome.csv", CHROME);
    let firefox = write("firefox.csv", FIREFOX);
    let proton_json = write("data.json", PROTON_JSON);
    let proton_csv = write("proton.csv", PROTON_CSV);
    let proton_enc = write("encrypted.json", r#"{"encrypted":true,"vaults":{}}"#);

    tauri::async_runtime::block_on(async move {
        let state = handle.state::<AppState>();
        unlock(&handle).await;

        // What Bitwarden's export would add, by kind; an entry of a kind
        // this app does not know is skipped and said to be.
        let summary = import::preview_file(&state, &bitwarden, ImportFormat::BitwardenJson)
            .await
            .unwrap();
        assert_eq!(summary.file, "bitwarden.json");
        assert_eq!(
            (
                summary.items,
                summary.logins,
                summary.notes,
                summary.cards,
                summary.identities
            ),
            (4, 1, 1, 1, 1)
        );
        assert_eq!(summary.already, 0);
        assert_eq!(summary.warnings.len(), 1, "{:?}", summary.warnings);
        // Nothing of it is in the vault before the owner confirms.
        assert_eq!(titles(&handle).await, ["Mail"]);

        // Choosing another export replaces the first.
        let summary = import::preview_file(&state, &chrome, ImportFormat::ChromeCsv)
            .await
            .unwrap();
        assert_eq!((summary.items, summary.logins, summary.already), (2, 2, 1));
        assert_eq!(import::confirm(&state).await.unwrap(), 2);
        assert_eq!(titles(&handle).await, ["Mail", "Mail", "Shop"]);
        // A confirmation is used once.
        assert_eq!(code(import::confirm(&state).await), "no_import");

        // Locking drops an import not yet confirmed.
        import::preview_file(&state, &firefox, ImportFormat::FirefoxCsv)
            .await
            .unwrap();
        lock_vault(handle.state(), handle.clone()).await.unwrap();
        assert!(state.active_slot().import.lock().await.is_none());
        assert_eq!(
            code(import::preview_file(&state, &firefox, ImportFormat::FirefoxCsv).await),
            "locked"
        );
        unlock(&handle).await;
        assert_eq!(code(import::confirm(&state).await), "no_import");
        assert_eq!(titles(&handle).await, ["Mail", "Mail", "Shop"]);

        // A file that is not such an export, or none at all.
        assert_eq!(
            code(import::preview_file(&state, &chrome, ImportFormat::BitwardenJson).await),
            "invalid_import"
        );
        assert_eq!(
            code(
                import::preview_file(
                    &state,
                    &files.path().join("gone.csv"),
                    ImportFormat::ChromeCsv
                )
                .await
            ),
            "invalid_import"
        );
        let summary = import::preview_file(&state, &firefox, ImportFormat::FirefoxCsv)
            .await
            .unwrap();
        assert_eq!((summary.items, summary.logins), (1, 1));
        assert_eq!(import::confirm(&state).await.unwrap(), 1);
        assert_eq!(
            titles(&handle).await,
            ["Mail", "Mail", "Shop", "https://news.example.test"]
        );

        // Proton Pass JSON preview & confirm: counts by kind, skips trashed
        // items, detects existing Mail entry, and rejects encrypted exports.
        assert_eq!(
            code(import::preview_file(&state, &proton_enc, ImportFormat::ProtonPassJson).await),
            "invalid_import"
        );
        let summary = import::preview_file(&state, &proton_json, ImportFormat::ProtonPassJson)
            .await
            .unwrap();
        assert_eq!(summary.file, "data.json");
        assert_eq!(
            (
                summary.items,
                summary.logins,
                summary.notes,
                summary.cards,
                summary.identities,
                summary.already,
            ),
            (4, 1, 1, 1, 1, 1)
        );
        assert_eq!(summary.warnings.len(), 1, "{:?}", summary.warnings);
        assert_eq!(import::confirm(&state).await.unwrap(), 4);

        // Proton Pass CSV preview & confirm: login + JSON-embedded creditCard.
        let summary = import::preview_file(&state, &proton_csv, ImportFormat::ProtonPassCsv)
            .await
            .unwrap();
        assert_eq!(summary.file, "proton.csv");
        assert_eq!((summary.items, summary.logins, summary.cards), (2, 1, 1));
        assert_eq!(import::confirm(&state).await.unwrap(), 2);
    });
}

#[test]
fn kdbx_import_stages_retries_drops_on_lock_and_imports_items_with_attachments() {
    let dir = tempfile::tempdir().unwrap();
    {
        let _ = Vault::create(dir.path().join("vault.sqlite3"), PASSWORD).unwrap();
    }
    let app = shell(dir.path());
    let handle = app.handle().clone();
    let fixture_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../crates/vault-core/fixtures/kdbx");
    let v4_db = fixture_dir.join("v4-argon2id-chacha20.kdbx");
    let v4_kf_db = fixture_dir.join("v4-argon2d-keyfile.kdbx");
    let keyx = fixture_dir.join("sample.keyx");

    tauri::async_runtime::block_on(async move {
        let state = handle.state::<AppState>();
        unlock(&handle).await;

        // 1) Non-KDBX file rejected before staging.
        assert_eq!(
            code(import::stage_kdbx_file(&state, &keyx).await),
            "invalid_import"
        );

        // 2) Stage KDBX 4 (Argon2id + ChaCha20 + attachment), retry wrong password, then preview.
        let name = import::stage_kdbx_file(&state, &v4_db).await.unwrap();
        assert_eq!(name, "v4-argon2id-chacha20.kdbx");
        assert_eq!(
            code(import::unlock_kdbx(&state, "wrong-password".into()).await),
            "invalid_import"
        );
        // Staged file stays available for retry after wrong password.
        assert!(state.active_slot().pending_kdbx.lock().await.is_some());

        let summary = import::unlock_kdbx(&state, "kdbx4-chacha-pass".into())
            .await
            .unwrap();
        assert_eq!(summary.file, "v4-argon2id-chacha20.kdbx");
        assert_eq!(summary.items, 3);
        assert_eq!(summary.logins, 2);
        assert_eq!(summary.notes, 1);
        assert_eq!(summary.attachments, 1);
        assert!(summary.encrypted_source);
        // Staged raw KDBX bytes were cleared on preview; vault is untouched before confirm.
        assert!(state.active_slot().pending_kdbx.lock().await.is_none());
        assert!(titles(&handle).await.is_empty());

        // Confirm adds all 3 items and their encrypted attachment atomically.
        assert_eq!(import::confirm(&state).await.unwrap(), 3);
        assert_eq!(titles(&handle).await, ["AWS", "GitHub", "Safe Combination"]);
        {
            let slot = state.active_slot();
            let vault = slot.vault.lock().await;
            let vault = vault.as_ref().unwrap();
            let gh_summary = vault
                .list()
                .unwrap()
                .into_iter()
                .find(|entry| entry.title == "GitHub")
                .unwrap();
            let gh = vault.get(&gh_summary.id).unwrap().item;
            assert_eq!(gh.attachments.len(), 1);
            assert_eq!(gh.attachments[0].filename, "backup-codes.txt");
            let mut out = Vec::new();
            vault
                .export_attachment_to_writer(&gh.id, &gh.attachments[0].id, &mut out)
                .unwrap();
            assert_eq!(out, b"github-backup-code-987654");
        }

        // 3) Keyfile + password flow + verify locking wipes staged pending_kdbx.
        import::stage_kdbx_file(&state, &v4_kf_db).await.unwrap();
        let kf_name = import::stage_kdbx_keyfile(&state, &keyx).await.unwrap();
        assert_eq!(kf_name, "sample.keyx");
        lock_vault(handle.state(), handle.clone()).await.unwrap();
        assert!(state.active_slot().pending_kdbx.lock().await.is_none());

        unlock(&handle).await;
        import::stage_kdbx_file(&state, &v4_kf_db).await.unwrap();
        import::stage_kdbx_keyfile(&state, &keyx).await.unwrap();
        let kf_summary = import::unlock_kdbx(&state, "kdbx4-argon2d-pass".into())
            .await
            .unwrap();
        assert_eq!(kf_summary.items, 1);
        assert_eq!(import::confirm(&state).await.unwrap(), 1);
        assert!(titles(&handle).await.contains(&"Hardware Vault".to_owned()));
    });
}
