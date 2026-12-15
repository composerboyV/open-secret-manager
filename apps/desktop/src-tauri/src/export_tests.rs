// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Exporting the unlocked vault as FIDO CXF 1.0 JSON through the desktop
//! backend's own command code on the mock runtime: password verification,
//! write-only UI summary, passkey toggle, refusal to overwrite existing files,
//! locked refusal, and lossless round-trip back through the desktop importer.

use osm_vault_core::{ImportFormat, Item, ItemKind, Vault};
use tauri::{AppHandle, Manager};
use zeroize::Zeroizing;

use crate::{
    export, import, lock_vault,
    network_tests::{shell, PASSWORD},
    AppState,
};

async fn unlock(app: &AppHandle<tauri::test::MockRuntime>) {
    let state = app.state::<AppState>();
    let mut vault = state.active_slot().vault.clone().lock_owned().await;
    vault.as_mut().unwrap().unlock(PASSWORD).unwrap();
}

fn code<T>(result: Result<T, crate::CommandError>) -> &'static str {
    match result {
        Ok(_) => panic!("expected a refusal"),
        Err(error) => error.code,
    }
}

#[test]
fn fido_cxf_export_requires_password_refuses_overwrite_and_round_trips_through_import() {
    let dir = tempfile::tempdir().unwrap();
    {
        let (mut vault, _) = Vault::create(dir.path().join("vault.sqlite3"), PASSWORD).unwrap();

        let mut login = Item::new("GitHub");
        login.username = "octocat".into();
        login.password = "export-secret-password".into();
        login.url = "https://github.com/login".into();
        login.totp_secret = Some("JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP".into());
        login.tags = vec!["work".into()];
        let reg = osm_vault_core::passkey::Registering::from_parts(
            "github.com".into(),
            b"user-handle-desktop".to_vec(),
            "octocat",
            &[],
            Vec::new(),
            osm_vault_core::passkey::UserVerification::Preferred,
        )
        .unwrap();
        let created = reg.create(true, 1_750_000_000).unwrap();
        login.passkeys.push(created.passkey);
        vault.put(login).unwrap();

        let mut card = Item::new("Everyday card");
        card.kind = ItemKind::Card;
        card.custom_fields.insert(
            osm_vault_core::card::NUMBER.into(),
            "4111111111114242".into(),
        );
        card.custom_fields
            .insert(osm_vault_core::card::EXPIRY_MONTH.into(), "08".into());
        card.custom_fields
            .insert(osm_vault_core::card::EXPIRY_YEAR.into(), "2029".into());
        vault.put(card).unwrap();

        let mut note = Item::new("Recovery codes");
        note.kind = ItemKind::SecureNote;
        note.notes = "alpha-beta-gamma".into();
        vault.put(note).unwrap();
    }

    let app = shell(dir.path());
    let handle = app.handle().clone();
    let out_dir = tempfile::tempdir().unwrap();
    let with_passkeys = out_dir.path().join("with-passkeys.cxf.json");
    let without_passkeys = out_dir.path().join("without-passkeys.cxf.json");

    tauri::async_runtime::block_on(async move {
        let state = handle.state::<AppState>();

        // Locked vault refuses without creating a file.
        assert_eq!(
            code(
                export::write(
                    &state,
                    Zeroizing::new(PASSWORD.into()),
                    &with_passkeys,
                    true,
                )
                .await
            ),
            "locked"
        );
        assert!(!with_passkeys.exists());

        unlock(&handle).await;

        // Wrong password refuses without creating a file.
        assert_eq!(
            code(
                export::write(
                    &state,
                    Zeroizing::new("wrong password".into()),
                    &with_passkeys,
                    true,
                )
                .await
            ),
            "invalid_credentials"
        );
        assert!(!with_passkeys.exists());

        // Export with passkeys succeeds and returns only non-secret counts.
        let exported = export::write(
            &state,
            Zeroizing::new(PASSWORD.into()),
            &with_passkeys,
            true,
        )
        .await
        .unwrap();
        assert_eq!(
            (
                exported.items,
                exported.logins,
                exported.notes,
                exported.cards,
                exported.identities,
                exported.passkeys,
                exported.skipped_passkeys,
            ),
            (3, 1, 1, 1, 0, 1, 0)
        );
        assert!(!format!("{exported:?}").contains("export-secret-password"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&with_passkeys)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Existing file is never overwritten.
        let original = std::fs::read(&with_passkeys).unwrap();
        assert_eq!(
            code(
                export::write(
                    &state,
                    Zeroizing::new(PASSWORD.into()),
                    &with_passkeys,
                    true,
                )
                .await
            ),
            "exists"
        );
        assert_eq!(std::fs::read(&with_passkeys).unwrap(), original);

        // Export without passkeys omits passkey private keys and counts skipped_passkeys.
        let no_pk = export::write(
            &state,
            Zeroizing::new(PASSWORD.into()),
            &without_passkeys,
            false,
        )
        .await
        .unwrap();
        assert_eq!(
            (no_pk.items, no_pk.passkeys, no_pk.skipped_passkeys),
            (3, 0, 1)
        );

        // Round-trip directly back through the desktop CXF importer.
        let preview = import::preview_file(&state, &with_passkeys, ImportFormat::FidoCxfJson)
            .await
            .unwrap();
        assert_eq!(
            (
                preview.items,
                preview.logins,
                preview.notes,
                preview.cards,
                preview.identities,
            ),
            (3, 1, 1, 1, 0)
        );
        assert!(preview.warnings.is_empty(), "{:?}", preview.warnings);

        lock_vault(handle.state(), handle.clone()).await.unwrap();
        assert_eq!(
            code(
                export::write(
                    &state,
                    Zeroizing::new(PASSWORD.into()),
                    &out_dir.path().join("after-lock.cxf.json"),
                    true,
                )
                .await
            ),
            "locked"
        );
    });
}
