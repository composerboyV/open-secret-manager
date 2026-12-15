// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Multi-vault registry, simultaneous unlock, unified autofill lookup, and
//! zero-plaintext cross-vault Copy/Move with ADR-0004 attachments in `osm-mobile`
//! (ADR-0005 M1/M2/M4).

use std::{path::PathBuf, sync::Arc};

use osm_mobile::{
    copy_or_move_item_between_devices, create_vault_slot, list_vault_slots, remove_vault_slot,
    rename_vault_slot, vault_badge_colors, Asks, Device, DeviceState, ItemDraft, ItemKind,
    MobileError, Requester,
};

fn seed_vault(folder: &std::path::Path, password: &str) {
    let vault_path = folder.join("vault.sqlite3");
    let _ = osm_vault_core::Vault::create(&vault_path, password).unwrap();
}

#[test]
fn registry_zero_migration_lifecycle_and_slot_cap() {
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().to_string_lossy().into_owned();

    // Zero-migration: reading slots when vaults.json is absent does not write to disk.
    let initial = list_vault_slots(data_dir.clone()).unwrap();
    assert_eq!(initial.len(), 1);
    assert_eq!(initial[0].slot_id, "default");
    assert_eq!(initial[0].name, "Personal");
    assert_eq!(PathBuf::from(&initial[0].folder_path), dir.path());
    assert!(!dir.path().join("vaults.json").exists());

    assert_eq!(vault_badge_colors().len(), 8);

    // Refuses removing the last remaining slot.
    assert!(matches!(
        remove_vault_slot(data_dir.clone(), "default".into()),
        Err(MobileError::InvalidItem { .. })
    ));

    // Create a second slot ("Work") and rename/recolor it.
    let work = create_vault_slot(data_dir.clone(), "Work".into(), Some("emerald".into())).unwrap();
    assert_ne!(work.slot_id, "default");
    assert_eq!(work.name, "Work");
    assert_eq!(work.badge_color, "emerald");
    assert!(PathBuf::from(&work.folder_path).is_dir());

    let renamed = rename_vault_slot(
        data_dir.clone(),
        work.slot_id.clone(),
        "Acme Corp".into(),
        Some("amber".into()),
    )
    .unwrap();
    assert_eq!(renamed.name, "Acme Corp");
    assert_eq!(renamed.badge_color, "amber");

    // Seed a vault file inside the extra slot, then remove the slot and verify cleanup.
    seed_vault(&PathBuf::from(&work.folder_path), "work-device-pass-1234");
    assert!(PathBuf::from(&work.folder_path)
        .join("vault.sqlite3")
        .exists());

    let remaining = remove_vault_slot(data_dir.clone(), work.slot_id.clone()).unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].slot_id, "default");
    assert!(!PathBuf::from(&work.folder_path).exists());

    // Fill up to the 8-slot cap; 9th slot is rejected.
    for i in 2..=8 {
        create_vault_slot(data_dir.clone(), format!("Vault {i}"), None).unwrap();
    }
    assert!(matches!(
        create_vault_slot(data_dir, "Vault 9".into(), None),
        Err(MobileError::InvalidItem { .. })
    ));
}

#[test]
fn simultaneous_unlock_unified_offer_and_zero_plaintext_copy_move_with_attachments() {
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().to_string_lossy().into_owned();

    let personal_slot = &list_vault_slots(data_dir.clone()).unwrap()[0];
    let work_slot =
        create_vault_slot(data_dir.clone(), "Work".into(), Some("emerald".into())).unwrap();

    seed_vault(
        &PathBuf::from(&personal_slot.folder_path),
        "personal-password-1234",
    );
    seed_vault(&PathBuf::from(&work_slot.folder_path), "work-password-5678");

    let personal =
        Arc::new(Device::open_listening_on(PathBuf::from(&personal_slot.folder_path), 0).unwrap());
    let work =
        Arc::new(Device::open_listening_on(PathBuf::from(&work_slot.folder_path), 0).unwrap());

    assert_eq!(personal.state(), DeviceState::Locked);
    assert_eq!(work.state(), DeviceState::Locked);

    // Unlock both vaults independently and simultaneously.
    personal.unlock("personal-password-1234".into()).unwrap();
    work.unlock("work-password-5678".into()).unwrap();
    assert_eq!(personal.state(), DeviceState::Unlocked);
    assert_eq!(work.state(), DeviceState::Unlocked);

    // Create logins for the same origin in both vaults.
    let p_id = personal
        .create_item(ItemDraft {
            title: "Personal GitHub".into(),
            kind: ItemKind::Login,
            username: "alice@personal.example".into(),
            url: "https://github.com".into(),
            notes: "personal note".into(),
            favorite: true,
            tags: vec!["dev".into()],
            password: Some("personal-secret-pw".into()),
            one_time_code_secret: Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into()),
            card: None,
            identity: None,
            custom_fields: None,
        })
        .unwrap();
    let w_id = work
        .create_item(ItemDraft {
            title: "Work GitHub".into(),
            kind: ItemKind::Login,
            username: "alice@corp.example".into(),
            url: "https://github.com".into(),
            notes: "corp note".into(),
            favorite: false,
            tags: vec!["corp".into()],
            password: Some("work-secret-pw".into()),
            one_time_code_secret: None,
            card: None,
            identity: None,
            custom_fields: None,
        })
        .unwrap();

    // Attach an encrypted file to the Personal login.
    let detail_before = personal.item(p_id.clone()).unwrap();
    let sample_file = dir.path().join("recovery-codes.txt");
    std::fs::write(&sample_file, b"code-1111\ncode-2222\n").unwrap();
    let attached = personal
        .attach_file(
            p_id.clone(),
            detail_before.revision.clone(),
            sample_file.to_string_lossy().into_owned(),
            Some("recovery-codes.txt".into()),
            Some("text/plain".into()),
        )
        .unwrap();
    assert_eq!(attached.filename, "recovery-codes.txt");

    // Unified autofill query across both simultaneously unlocked devices returns both logins.
    let req = Requester::Page {
        origins: vec!["https://github.com".into()],
    };
    let p_offer = personal.offer(req.clone(), Asks::Login).unwrap();
    let w_offer = work.offer(req, Asks::Login).unwrap();
    assert_eq!(p_offer.logins.len(), 1);
    assert_eq!(p_offer.logins[0].id, p_id);
    assert_eq!(w_offer.logins.len(), 1);
    assert_eq!(w_offer.logins[0].id, w_id);

    // Same-device transfer is rejected.
    let detail_after_attach = personal.item(p_id.clone()).unwrap();
    assert!(matches!(
        copy_or_move_item_between_devices(
            personal.clone(),
            personal.clone(),
            p_id.clone(),
            detail_after_attach.revision.clone(),
            false,
        ),
        Err(MobileError::InvalidItem { .. })
    ));

    // Zero-plaintext Copy from Personal -> Work re-encrypts secrets + attachment.
    let copied = copy_or_move_item_between_devices(
        personal.clone(),
        work.clone(),
        p_id.clone(),
        detail_after_attach.revision.clone(),
        false,
    )
    .unwrap();
    assert!(!copied.moved);
    assert_ne!(copied.dest_item_id, p_id);
    assert_eq!(
        work.password(copied.dest_item_id.clone()).unwrap(),
        "personal-secret-pw"
    );
    let copied_detail = work.item(copied.dest_item_id.clone()).unwrap();
    assert_eq!(copied_detail.attachments.len(), 1);
    let copied_att_text = work
        .read_attachment_text(
            copied.dest_item_id.clone(),
            copied_detail.attachments[0].id.clone(),
        )
        .unwrap();
    assert_eq!(copied_att_text, "code-1111\ncode-2222\n");
    // Source item stays live after Copy.
    assert!(personal.item(p_id.clone()).is_ok());

    // Zero-plaintext Move from Work -> Personal removes source from live items into trash.
    let work_detail = work.item(w_id.clone()).unwrap();
    let moved = copy_or_move_item_between_devices(
        work.clone(),
        personal.clone(),
        w_id.clone(),
        work_detail.revision,
        true,
    )
    .unwrap();
    assert!(moved.moved);
    assert_eq!(
        personal.password(moved.dest_item_id).unwrap(),
        "work-secret-pw"
    );
    assert!(work.items().unwrap().iter().all(|item| item.id != w_id));
    assert!(work
        .deleted_items()
        .unwrap()
        .iter()
        .any(|deleted| deleted.id == w_id));

    // Independent lock: locking Work leaves Personal unlocked, and cross-vault transfer fails with Locked.
    work.lock();
    assert_eq!(work.state(), DeviceState::Locked);
    assert_eq!(personal.state(), DeviceState::Unlocked);
    assert!(matches!(
        copy_or_move_item_between_devices(
            personal.clone(),
            work.clone(),
            p_id.clone(),
            detail_after_attach.revision,
            false,
        ),
        Err(MobileError::Locked)
    ));
}
