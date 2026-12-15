// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
use base64ct::{Base64UrlUnpadded, Encoding};
use sha2::{Digest, Sha256};

use crate::{
    card, identity, passkey, preview_import, CxfExportOptions, Error, ImportFormat, Item, ItemKind,
    Origin, StandaloneVault,
};

#[test]
fn standalone_lifecycle_snapshot_prf_and_zero_plaintext_leakage() {
    let (mut vault, recovery) = StandaloneVault::create("master-pass-12345").unwrap();
    assert!(vault.is_unlocked());
    assert_eq!(
        vault
            .unconfirmed_recovery_key()
            .unwrap()
            .unwrap()
            .to_string(),
        recovery.to_string()
    );
    vault.confirm_recovery_key_stored().unwrap();
    assert!(vault.unconfirmed_recovery_key().unwrap().is_none());

    // Store login, card, identity (including secret SSN), and iOS-model encrypted network blob.
    let mut login = Item::new("Bank Login");
    login.username = "alice@example.test".into();
    login.password = "SUPER-SECRET-BANK-PW-991".into();
    login.url = "https://bank.example.test/login".into();
    login.totp_secret = Some("JBSWY3DPEHPK3PXP".into());
    login.tags = vec!["finance".into()];
    let login_rev = vault.put(login.clone(), 1_765_000_100).unwrap();

    let mut card_item = Item::new("Travel Card");
    card_item.kind = ItemKind::Card;
    card::CardChange {
        cardholder: Some("Alice Example".into()),
        number: Some("4242 4242 4242 4242".into()),
        expiry_month: Some("09".into()),
        expiry_year: Some("2029".into()),
        security_code: Some("987".into()),
        brand: None,
    }
    .apply_to(&mut card_item);
    let card_rev = vault.put(card_item, 1_765_000_101).unwrap();

    let mut id_item = Item::new("Personal Identity");
    id_item.kind = ItemKind::Identity;
    let mut id_change = identity::IdentityChange::default();
    id_change.first_name = Some("Alice".into());
    id_change.last_name = Some("Example".into());
    id_change.email = Some("alice@example.test".into());
    id_change.city = Some("Seoul".into());
    id_change.ssn = Some("999-00-1234-SECRET-SSN".into());
    id_change.passport_number = Some("M12345678-SECRET-PASS".into());
    id_change.apply_to(&mut id_item);
    let id_rev = vault.put(id_item, 1_765_000_102).unwrap();

    // iOS-model network blob (transport seed + relay token) encrypted under root_key.
    let net_secret =
        br#"{"seed":"TRANSPORT-SEED-SECRET-HEX","relayToken":"RELAY-TOKEN-SECRET-HEX"}"#;
    vault.set_network_state(Some(net_secret)).unwrap();
    assert_eq!(
        vault.get_network_state().unwrap().unwrap().as_slice(),
        net_secret
    );

    // Enable WebAuthn PRF fast-unlock wrapper.
    let cred_id = Base64UrlUnpadded::encode_string(b"webauthn-prf-cred-id-01");
    let prf_salt = [0x42_u8; 32];
    let prf_output = [0x99_u8; 32];
    vault.enable_prf(&cred_id, prf_salt, &prf_output).unwrap();
    assert!(vault.has_prf());

    // Lock (Zero Standing Key) and serialize encrypted snapshot.
    vault.lock();
    assert!(!vault.is_unlocked());
    assert!(matches!(vault.list(), Err(Error::Locked)));
    assert!(matches!(vault.get_network_state(), Err(Error::Locked)));

    // Descriptor stays readable while locked so browser can evaluate PRF.
    let desc = vault.prf_descriptor().unwrap();
    assert_eq!(desc.credential_id, cred_id);
    assert_eq!(desc.salt, Base64UrlUnpadded::encode_string(&prf_salt));

    let snapshot = vault.to_snapshot_bytes().unwrap();
    let snap_text = String::from_utf8_lossy(&snapshot);
    for forbidden in [
        "master-pass-12345",
        "Bank Login",
        "Travel Card",
        "Personal Identity",
        "SUPER-SECRET-BANK-PW-991",
        "JBSWY3DPEHPK3PXP",
        "4242424242424242",
        "Security code",
        "\"987\"",
        "999-00-1234-SECRET-SSN",
        "M12345678-SECRET-PASS",
        "TRANSPORT-SEED-SECRET-HEX",
        "RELAY-TOKEN-SECRET-HEX",
    ] {
        assert!(
            !snap_text.contains(forbidden),
            "locked snapshot leaked secret marker: {forbidden}"
        );
    }

    // Reload from snapshot bytes, verify PRF wrong-secret rejection and fast unlock.
    let mut reopened = StandaloneVault::from_snapshot_bytes(&snapshot).unwrap();
    assert!(!reopened.is_unlocked());
    assert!(matches!(
        reopened.unlock("wrong-password"),
        Err(Error::InvalidCredentials)
    ));
    assert!(matches!(
        reopened.unlock_with_prf(&[0x11_u8; 32]),
        Err(Error::InvalidCredentials)
    ));
    assert!(matches!(
        reopened.unlock_with_prf(&[0x99_u8; 16]),
        Err(Error::InvalidCredentials)
    ));
    reopened.unlock_with_prf(&prf_output).unwrap();
    assert!(reopened.is_unlocked());
    assert_eq!(
        reopened.get_network_state().unwrap().unwrap().as_slice(),
        net_secret
    );

    // Exact-origin login fill check.
    let exact = Origin::parse("https://bank.example.test").unwrap();
    let other_port = Origin::parse("https://bank.example.test:8443").unwrap();
    let sub = Origin::parse("https://evil.bank.example.test").unwrap();
    assert_eq!(reopened.logins_for_origin(&exact).unwrap().len(), 1);
    assert!(reopened.logins_for_origin(&other_port).unwrap().is_empty());
    assert!(reopened.logins_for_origin(&sub).unwrap().is_empty());
    let creds = reopened
        .credentials_for_origin(&login_rev.item_id, &exact)
        .unwrap();
    assert_eq!(creds.username, "alice@example.test");
    assert_eq!(creds.password, "SUPER-SECRET-BANK-PW-991");
    assert!(matches!(
        reopened.credentials_for_origin(&login_rev.item_id, &other_port),
        Err(Error::OriginMismatch)
    ));
    assert!(format!("{creds:?}").contains("REDACTED"));

    // Card fill & non-secret identity fill (government IDs excluded by type).
    let card_fill = reopened.fill_card(&card_rev.item_id).unwrap();
    assert_eq!(card_fill.number, "4242424242424242");
    assert_eq!(card_fill.security_code, "987");
    assert!(format!("{card_fill:?}").contains("REDACTED"));

    let id_fill = reopened.fill_identity(&id_rev.item_id).unwrap();
    assert_eq!(id_fill.full_name, "Alice Example");
    assert_eq!(id_fill.city, "Seoul");
    assert!(format!("{id_fill:?}").contains("REDACTED"));

    // Live TOTP generation.
    let totp = reopened
        .item_totp_with_ttl(&login_rev.item_id, 1_765_000_110)
        .unwrap();
    assert_eq!(totp.code.len(), 6);
    assert_eq!(totp.period, 30);

    // Password change preserves PRF fast-unlock; disabling PRF removes it.
    reopened
        .change_password("master-pass-12345", "new-strong-password-9876")
        .unwrap();
    reopened.lock();
    assert!(matches!(
        reopened.unlock("master-pass-12345"),
        Err(Error::InvalidCredentials)
    ));
    reopened.unlock_with_prf(&prf_output).unwrap();
    reopened.disable_prf().unwrap();
    reopened.lock();
    assert!(!reopened.has_prf());
    assert!(matches!(
        reopened.unlock_with_prf(&prf_output),
        Err(Error::InvalidCredentials)
    ));

    // Reset password via recovery key.
    reopened
        .reset_password(&recovery, "recovered-password-55555")
        .unwrap();
    assert!(reopened.is_unlocked());
    reopened.lock();
    reopened.unlock("recovered-password-55555").unwrap();

    // Trash lifecycle: delete -> restore -> delete -> dismiss_deleted.
    let del_rev = reopened
        .delete(&login_rev.item_id, &login_rev.revision, 1_765_000_200)
        .unwrap();
    assert_eq!(reopened.deleted_items().unwrap().len(), 1);
    let restored = reopened
        .restore(
            &login_rev.item_id,
            &login_rev.revision,
            &[del_rev.revision],
            1_765_000_210,
        )
        .unwrap();
    assert!(reopened.deleted_items().unwrap().is_empty());
    let del2 = reopened
        .delete(&login_rev.item_id, &restored.revision, 1_765_000_220)
        .unwrap();
    reopened
        .dismiss_deleted(&login_rev.item_id, &[del2.revision], 1_765_000_230)
        .unwrap();
    assert!(reopened.deleted_items().unwrap().is_empty());

    // FIDO CXF 1.0 portable export + re-import round-trip.
    let (cxf_bytes, summary) = reopened
        .export_fido_cxf_bytes(
            "recovered-password-55555",
            1_765_000_300,
            CxfExportOptions {
                include_passkeys: true,
            },
        )
        .unwrap();
    assert_eq!(summary.cards, 1);
    assert_eq!(summary.identities, 1);
    let preview = preview_import(ImportFormat::FidoCxfJson, &cxf_bytes).unwrap();
    assert_eq!(preview.items.len(), 2);
}

#[test]
fn standalone_passkey_create_and_sign_in_enforces_user_verification() {
    let (mut vault, _) = StandaloneVault::create("passkey-vault-pass").unwrap();
    let origin = Origin::parse("https://login.example.test").unwrap();
    let create_opts = r#"{
        "challenge": "dGVzdC1jaGFsbGVuZ2UtMTIzNA",
        "rp": { "id": "example.test", "name": "Example" },
        "user": { "id": "dXNlci0x", "name": "alice@example.test", "displayName": "Alice" },
        "pubKeyCredParams": [{ "type": "public-key", "alg": -7 }],
        "authenticatorSelection": { "userVerification": "required" }
    }"#;
    let reg = passkey::Registering::from_options(create_opts, Some(&origin)).unwrap();
    assert!(matches!(
        reg.create(false, 1_765_000_400),
        Err(Error::UserVerificationRequired)
    ));
    let created = reg.create(true, 1_765_000_400).unwrap();
    let saved = vault
        .save_passkey_as_login(created.passkey.clone(), "Example", 1_765_000_400)
        .unwrap();

    let found = vault.passkeys_for("example.test", &[]).unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].item_id, saved.item_id);

    let client_hash: [u8; 32] = Sha256::digest(b"client-data-json").into();
    assert!(matches!(
        vault.sign_with_passkey(
            &saved.item_id,
            &created.passkey.credential_id,
            "example.test",
            &client_hash,
            passkey::UserVerification::Required,
            false,
            1_765_000_410,
        ),
        Err(Error::UserVerificationRequired)
    ));
    let assertion = vault
        .sign_with_passkey(
            &saved.item_id,
            &created.passkey.credential_id,
            "example.test",
            &client_hash,
            passkey::UserVerification::Required,
            true,
            1_765_000_410,
        )
        .unwrap();
    assert!(!assertion.signature.is_empty());
    // UV bit (0x04) must be set in authenticatorData flags byte (offset 32).
    assert_ne!(assertion.authenticator_data[32] & 0x04, 0);
}

#[cfg(feature = "sqlite")]
#[test]
fn standalone_and_sqlite_vault_interoperate_on_backups_and_signed_revisions() {
    use crate::{PendingDevice, RecoveryKey};
    let dir = tempfile::tempdir().unwrap();
    let desktop_path = dir.path().join("desktop.sqlite3");
    let backup_from_desktop = dir.path().join("from-desktop.osmbackup");
    let backup_from_standalone = dir.path().join("from-standalone.osmbackup");
    let restored_desktop_path = dir.path().join("restored-desktop.sqlite3");

    // 1. Create native SQLite desktop vault with a login + edit history + passkey.
    let (mut desktop, recovery) = crate::Vault::create(&desktop_path, "desktop-pass-1234").unwrap();
    let mut item = Item::new("GitHub");
    item.username = "dev@example.test".into();
    item.password = "initial-desktop-pw".into();
    item.url = "https://github.com".into();
    item.totp_secret = Some("JBSWY3DPEHPK3PXP".into());
    let r1 = desktop.put(item.clone()).unwrap();
    item.password = "updated-desktop-pw".into();
    let _r2 = desktop.update(item, &r1.revision).unwrap();

    let origin = Origin::parse("https://github.com").unwrap();
    let reg = passkey::Registering::from_parts(
        "github.com".into(),
        b"u1".to_vec(),
        "dev@example.test",
        &[passkey::ES256],
        vec![],
        passkey::UserVerification::Preferred,
    )
    .unwrap();
    let created_pk = reg.create(true, 1_765_000_500).unwrap();
    desktop
        .save_passkey_as_login(created_pk.passkey.clone(), "GitHub Passkey")
        .unwrap();
    desktop.export_backup(&backup_from_desktop).unwrap();

    // 2. Restore desktop's `.osmbackup` v4 into pure-Rust StandaloneVault.
    let desktop_backup_bytes = std::fs::read(&backup_from_desktop).unwrap();
    let mut standalone = StandaloneVault::restore_backup_bytes(
        &desktop_backup_bytes,
        &recovery,
        "browser-pass-5678",
    )
    .unwrap();
    let gh = standalone.get(&r1.item_id).unwrap();
    assert_eq!(gh.item.password, "updated-desktop-pw");
    assert_eq!(standalone.history(&r1.item_id).unwrap().len(), 2);
    assert_eq!(standalone.passkeys_for("github.com", &[]).unwrap().len(), 1);

    // 3. Add a new login inside StandaloneVault and export `.osmbackup` v4 back to SQLite Desktop!
    let mut browser_item = Item::new("Browser Added");
    browser_item.username = "browser@example.test".into();
    browser_item.password = "from-wasm-standalone-pw".into();
    browser_item.url = "https://wasm.example.test".into();
    let browser_rev = standalone.put(browser_item, 1_765_000_600).unwrap();

    let standalone_backup_bytes = standalone.export_backup_bytes().unwrap();
    std::fs::write(&backup_from_standalone, &*standalone_backup_bytes).unwrap();

    let restored_desktop = crate::Vault::restore_backup(
        &backup_from_standalone,
        &restored_desktop_path,
        &recovery,
        "restored-desktop-pw",
    )
    .unwrap();
    assert_eq!(
        restored_desktop.get(&r1.item_id).unwrap().item.password,
        "updated-desktop-pw"
    );
    assert_eq!(
        restored_desktop
            .get(&browser_rev.item_id)
            .unwrap()
            .item
            .password,
        "from-wasm-standalone-pw"
    );

    // 4. Live signed revision sync between SQLite Vault and StandaloneVault.
    let pending = PendingDevice::generate();
    desktop
        .authorize_device(pending.device_id(), pending.public_key())
        .unwrap();
    let material = desktop.enrollment_material().unwrap();
    let mut joined = StandaloneVault::join(pending, material, "joined-browser-pw").unwrap();

    // Sync desktop -> joined StandaloneVault via stage + process_staged.
    for rev in desktop.encrypted_revisions().unwrap() {
        joined.stage_revision(rev).unwrap();
    }
    let report = joined.process_staged().unwrap();
    assert_eq!(report.applied, 3);
    assert_eq!(report.rejected, 0);
    assert_eq!(
        joined.get(&r1.item_id).unwrap().item.password,
        "updated-desktop-pw"
    );

    // Edit in joined StandaloneVault and sync signed revision back to SQLite desktop!
    let (new_info, _) = joined
        .save_new_login(
            "Synced From Browser",
            "sync@example.test",
            "synced-pw-777",
            &Origin::parse("https://sync.example.test").unwrap(),
            1_765_000_700,
        )
        .unwrap();
    let to_desktop = joined.revisions_by_id(std::slice::from_ref(&new_info.revision));
    assert_eq!(to_desktop.len(), 1);
    desktop
        .apply_encrypted_revision(to_desktop[0].clone())
        .unwrap();
    assert_eq!(
        desktop.get(&new_info.item_id).unwrap().item.password,
        "synced-pw-777"
    );

    // Revoking joined device causes subsequent edits from it to be quarantined on desktop.
    desktop.revoke_device(joined.device_id()).unwrap();
    let (post_revoke, _) = joined
        .save_new_login(
            "After Revoke",
            "revoked@example.test",
            "revoked-pw",
            &origin,
            1_765_000_800,
        )
        .unwrap();
    let post_rev = joined.revisions_by_id(&[post_revoke.revision]);
    assert!(matches!(
        desktop.apply_encrypted_revision(post_rev[0].clone()),
        Err(Error::Quarantined)
    ));

    // Verify recovery key still parses cleanly.
    let _parsed = RecoveryKey::parse(&recovery.to_string()).unwrap();
}
