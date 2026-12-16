// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
use std::fs;

use rusqlite::Connection;
use tempfile::tempdir;

use base64ct::Encoding;

use crate::{
    crypto::{
        derive_password_key, encrypt, key_wrap_aad, legacy_record_aad, legacy_revision_id,
        random_array, KdfConfig,
    },
    generate_password, preview_import, totp_code, Error, ImportFormat, Item, PasswordPolicy,
    RecoveryKey, Vault, PASSWORD_DIGITS, PASSWORD_LOOK_ALIKES, PASSWORD_LOWERCASE,
    PASSWORD_SYMBOLS, PASSWORD_UPPERCASE,
};

fn login(title: &str) -> Item {
    let mut item = Item::new(title);
    item.username = "alice@example.test".into();
    item.password = "correct horse battery staple".into();
    item.url = "https://example.test/private".into();
    item.notes = "private note value".into();
    item
}

#[test]
fn locked_lifecycle_and_revision_conflicts() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let (mut vault, recovery) = Vault::create(&path, "initial password").unwrap();
    assert!(vault.is_unlocked());
    assert_eq!(format!("{recovery:?}"), "RecoveryKey([REDACTED])");

    let item = login("Primary login");
    let item_id = item.id.clone();
    let first = vault.put(item.clone()).unwrap();
    let first_wire = vault.encrypted_revisions().unwrap().remove(0);
    let replay = vault.apply_encrypted_revision(first_wire).unwrap();
    assert_eq!(replay.revision, first.revision);
    assert!(matches!(vault.put(item.clone()), Err(Error::AlreadyExists)));
    assert_eq!(vault.get(&item_id).unwrap().item.password, item.password);
    assert_eq!(vault.search("ALICE").unwrap().len(), 1);

    let mut changed = item;
    changed.password = "updated password".into();
    let second = vault.update(changed.clone(), &first.revision).unwrap();
    assert_eq!(second.parents, vec![first.revision.clone()]);
    assert!(matches!(
        vault.update(changed, &first.revision),
        Err(Error::Conflict { .. })
    ));

    vault.lock();
    assert!(!vault.is_unlocked());
    assert!(matches!(vault.list(), Err(Error::Locked)));
    assert!(matches!(
        vault.unlock("wrong password"),
        Err(Error::InvalidCredentials)
    ));
    vault.unlock("initial password").unwrap();
    assert_eq!(vault.get(&item_id).unwrap().revision, second.revision);
    vault.delete(&item_id, &second.revision).unwrap();
    assert!(matches!(vault.get(&item_id), Err(Error::NotFound)));
}

/// An item as a later build would write it: this build's fields, and two
/// it does not know, one holding a secret.
const LATER_ITEM: &str = r#"{"id":"later","title":"Mail","kind":"login","username":"me","password":"old","url":"https://mail.example.test","notes":"","totp_secret":null,"custom_fields":{},"tags":[],"favorite":false,"passkey":{"credential":"secret key","counter":3},"colour":"blue"}"#;

#[test]
fn fields_of_a_later_build_stay_through_an_edit_a_reopen_and_a_backup() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let (mut vault, recovery) = Vault::create(&path, "initial password").unwrap();
    let item: Item = serde_json::from_str(LATER_ITEM).unwrap();
    assert_eq!(item.unknown_fields.len(), 2);
    let first = vault.put(item).unwrap();

    // An edit as the apps make one: from the stored item, changing a field
    // this build shows.
    let mut edited = vault.get("later").unwrap().item;
    edited.password = "new".into();
    vault.update(edited, &first.revision).unwrap();
    let later = |item: &Item| {
        (
            item.unknown_fields["colour"].clone(),
            item.unknown_fields["passkey"]["credential"].clone(),
        )
    };
    let expected = (serde_json::json!("blue"), serde_json::json!("secret key"));
    let now = vault.get("later").unwrap().item;
    assert_eq!(now.password, "new");
    assert_eq!(later(&now), expected);
    assert_eq!(vault.history("later").unwrap()[0].changed, ["password"]);

    // Written into the revision, so another reading of the file has them.
    drop(vault);
    let mut vault = Vault::open(&path).unwrap();
    vault.unlock("initial password").unwrap();
    assert_eq!(later(&vault.get("later").unwrap().item), expected);

    // And a backup carries them.
    let backup = dir.path().join("vault.osmbackup");
    vault.export_backup(&backup).unwrap();
    let restored = dir.path().join("restored.db");
    let restored =
        Vault::restore_backup(&backup, &restored, &recovery, "new device password").unwrap();
    assert_eq!(later(&restored.get("later").unwrap().item), expected);
}

#[test]
fn an_items_fields_come_once_each_and_an_unknown_one_never_takes_a_known_name() {
    let twice = |field: &str| {
        let with = LATER_ITEM.replacen("\"title\"", &format!("{field},\"title\""), 1);
        serde_json::from_str::<Item>(&with).is_err()
    };
    assert!(twice(r#""username":"again""#));
    assert!(twice(r#""colour":"red""#));

    // This build's own items gain nothing when written.
    let mut mine = login("Mine");
    mine.id = "mine".into();
    let written = serde_json::to_value(&mine).unwrap();
    assert_eq!(written.as_object().unwrap().len(), 11);
    assert_eq!(serde_json::from_value::<Item>(written).unwrap(), mine);

    let dir = tempdir().unwrap();
    let (mut vault, _) = Vault::create(dir.path().join("vault.db"), "initial password").unwrap();
    let mut item = login("Taken");
    item.unknown_fields
        .insert("password".into(), serde_json::json!("other"));
    assert!(matches!(vault.put(item), Err(Error::InvalidItem(_))));
}

#[test]
fn an_items_history_lists_every_version_and_an_earlier_version_or_a_deleted_item_comes_back() {
    let dir = tempdir().unwrap();
    let (mut vault, _) = Vault::create(dir.path().join("vault.db"), "initial password").unwrap();
    let device = vault.device_id().unwrap();
    let mut item = login("Mail");
    let id = item.id.clone();
    item.password = "first password".into();
    let first = vault.put(item.clone()).unwrap();
    item.password = "second password".into();
    item.username = "someone else".into();
    let second = vault.update(item.clone(), &first.revision).unwrap();
    vault.put(login("Another")).unwrap();

    // Newest first, each with what it followed and who wrote it.
    let history = vault.history(&id).unwrap();
    let seen: Vec<(&str, bool, &[String])> = history
        .iter()
        .map(|version| {
            (
                version.revision.as_str(),
                version.current,
                version.parents.as_slice(),
            )
        })
        .collect();
    assert_eq!(
        seen,
        [
            (
                second.revision.as_str(),
                true,
                std::slice::from_ref(&first.revision)
            ),
            (first.revision.as_str(), false, &[][..]),
        ]
    );
    assert!(history
        .iter()
        .all(|version| version.author_device_id == device));
    assert_eq!(history[1].item.as_ref().unwrap().password, "first password");
    // What each changed, by name, from the version it followed.
    assert_eq!(history[0].changed, ["username", "password"]);
    assert!(history[1].changed.is_empty());
    assert!(!format!("{history:?}").contains("first password"));

    // An earlier version comes back as the newest, after the current one.
    let restored = vault
        .restore(&id, &first.revision, std::slice::from_ref(&second.revision))
        .unwrap();
    assert_eq!(restored.parents, std::slice::from_ref(&second.revision));
    let now = vault.get(&id).unwrap();
    assert_eq!(
        (now.item.password.as_str(), now.item.username.as_str()),
        ("first password", "alice@example.test")
    );
    assert_eq!(vault.history(&id).unwrap().len(), 3);
    // Not from an older reading.
    assert!(matches!(
        vault.restore(&id, &first.revision, std::slice::from_ref(&second.revision)),
        Err(Error::Conflict { .. })
    ));

    // A deleted item is listed with the version before its deletion.
    let gone = vault.delete(&id, &restored.revision).unwrap();
    assert!(matches!(vault.get(&id), Err(Error::NotFound)));
    let deleted = vault.deleted_items().unwrap();
    assert_eq!(deleted.len(), 1);
    assert_eq!(deleted[0].item_id, id);
    assert_eq!(deleted[0].last.revision, restored.revision);
    assert_eq!(
        deleted[0].last.item.as_ref().unwrap().password,
        "first password"
    );
    assert_eq!(deleted[0].heads, std::slice::from_ref(&gone.revision));
    assert_eq!(deleted[0].deleted_by, device);
    let history = vault.history(&id).unwrap();
    assert!(history[0].item.is_none() && history[0].current);
    // A deletion is no version to bring back; another item's version is
    // not this item's; an unknown one is not found.
    assert!(matches!(
        vault.restore(&id, &gone.revision, std::slice::from_ref(&gone.revision)),
        Err(Error::InvalidItem(_))
    ));
    let other = vault.list().unwrap().remove(0);
    assert!(matches!(
        vault.restore(&id, &other.revision, std::slice::from_ref(&gone.revision)),
        Err(Error::InvalidItem(_))
    ));
    assert!(matches!(
        vault.restore(&id, &"0".repeat(64), std::slice::from_ref(&gone.revision)),
        Err(Error::NotFound)
    ));

    // Brought back, it is an item again and no longer deleted.
    vault
        .restore(&id, &deleted[0].last.revision, &deleted[0].heads)
        .unwrap();
    assert_eq!(vault.get(&id).unwrap().item.password, "first password");
    assert!(vault.deleted_items().unwrap().is_empty());
    assert!(matches!(
        vault.history("no such item"),
        Err(Error::NotFound)
    ));
    vault.lock();
    assert!(matches!(vault.history(&id), Err(Error::Locked)));
    assert!(matches!(vault.deleted_items(), Err(Error::Locked)));
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[test]
fn each_version_says_when_it_was_saved_and_one_from_a_build_that_did_not_says_nothing() {
    let dir = tempdir().unwrap();
    let (mut vault, _) = Vault::create(dir.path().join("vault.db"), "initial password").unwrap();
    let start = now();
    let mut item = login("Mail");
    let id = item.id.clone();
    let first = vault.put(item.clone()).unwrap();
    item.password = "second password".into();
    let second = vault.update(item.clone(), &first.revision).unwrap();
    let deleted = vault.delete(&id, &second.revision).unwrap();
    let end = now();

    // Each version, the deletion too, by this device's clock.
    let history = vault.history(&id).unwrap();
    assert_eq!(history.len(), 3);
    for version in &history {
        let saved = version.saved_at.expect("a version saved here has a time");
        assert!(
            (start..=end).contains(&saved),
            "{saved} not in {start}..={end}"
        );
    }
    let gone = vault.deleted_items().unwrap();
    assert_eq!(gone[0].deleted_at, history[0].saved_at);

    // The time is not one of the item's fields: an item read has the
    // fields it was saved with and nothing more, and an edit writes its own
    // time, not the one it read.
    let restored = vault
        .restore(
            &id,
            &first.revision,
            std::slice::from_ref(&deleted.revision),
        )
        .unwrap();
    let back = vault.get(&id).unwrap().item;
    assert!(back.unknown_fields.is_empty());
    let mut expected = login("Mail");
    expected.id = id.clone();
    assert_eq!(back, expected);

    // What a build before this wrote: an item without a time, then a
    // deletion with nothing in it. Neither says when.
    let older = vault
        .seal_plaintext_for_test(
            &id,
            vec![restored.revision.clone()],
            false,
            &serde_json::to_vec(&back).unwrap(),
        )
        .unwrap();
    let older_id = older.revision_id();
    vault.apply_encrypted_revision(older).unwrap();
    let empty_deletion = vault
        .seal_plaintext_for_test(&id, vec![older_id.clone()], true, &[])
        .unwrap();
    let empty_id = empty_deletion.revision_id();
    vault.apply_encrypted_revision(empty_deletion).unwrap();
    let history = vault.history(&id).unwrap();
    assert_eq!(history[0].revision, empty_id);
    assert_eq!(history[0].saved_at, None);
    assert_eq!(history[1].revision, older_id);
    assert_eq!(history[1].saved_at, None);
    assert_eq!(vault.deleted_items().unwrap()[0].deleted_at, None);

    // A build before this, on another device, that edits keeps the time it
    // found, as a field it does not know: that version has no time of its
    // own, and the one it followed keeps its time.
    let other = tempdir().unwrap();
    let (mut a, b, shared, base) = two_copies(other.path());
    let base_time = a.history(&shared.id).unwrap()[0].saved_at.unwrap();
    let mut carried = serde_json::to_value(&shared).unwrap();
    carried["password"] = "from an older build".into();
    carried["saved_at"] = base_time.into();
    let carried = b
        .seal_plaintext_for_test(
            &shared.id,
            vec![base],
            false,
            &serde_json::to_vec(&carried).unwrap(),
        )
        .unwrap();
    a.apply_encrypted_revision(carried).unwrap();
    let history = a.history(&shared.id).unwrap();
    assert_eq!(history[0].saved_at, None);
    assert_eq!(history[0].changed, ["password"]);
    assert_eq!(history[1].saved_at, Some(base_time));
    assert!(a.get(&shared.id).unwrap().item.unknown_fields.is_empty());

    // A time in any other form is no time, and the item still reads.
    let undeleted = vault
        .restore(&id, &older_id, &head_set(&vault, &id))
        .unwrap();
    let mut odd = serde_json::to_value(&back).unwrap();
    odd["saved_at"] = "yesterday".into();
    let odd = vault
        .seal_plaintext_for_test(
            &id,
            vec![undeleted.revision],
            false,
            &serde_json::to_vec(&odd).unwrap(),
        )
        .unwrap();
    vault.apply_encrypted_revision(odd).unwrap();
    assert_eq!(vault.history(&id).unwrap()[0].saved_at, None);
    assert_eq!(vault.get(&id).unwrap().item.password, back.password);
}

#[test]
fn a_backup_noted_on_one_device_is_learned_by_the_others_and_is_no_item() {
    let dir = tempdir().unwrap();
    let (mut a, mut b, _, _) = two_copies(dir.path());
    assert_eq!(a.last_backup().unwrap(), None);

    // A notes a backup; B learns of it when the note reaches it.
    let start = now();
    a.export_backup(dir.path().join("from-a.osmbak")).unwrap();
    let noted = a.note_backup().unwrap();
    let (at, by) = a.last_backup().unwrap().unwrap();
    assert!((start..=now()).contains(&at));
    assert_eq!(Some(by), a.device_id());
    b.apply_encrypted_revision(wire(&a, &noted.revision))
        .unwrap();
    assert_eq!(b.last_backup().unwrap(), Some((at, by)));

    // B's later backup is the latest on both.
    let from_b = b.note_backup().unwrap();
    a.apply_encrypted_revision(wire(&b, &from_b.revision))
        .unwrap();
    let latest = (b.last_backup().unwrap().unwrap().0, b.device_id().unwrap());
    assert_eq!(b.last_backup().unwrap(), Some(latest));
    assert_eq!(a.last_backup().unwrap(), Some(latest));

    // Two noted at once, each on its own device, are both kept, and the
    // next note follows both.
    let on_a = a.note_backup().unwrap();
    let on_b = b.note_backup().unwrap();
    a.apply_encrypted_revision(wire(&b, &on_b.revision))
        .unwrap();
    b.apply_encrypted_revision(wire(&a, &on_a.revision))
        .unwrap();
    assert_eq!(head_set(&a, crate::BACKUPS_ID).len(), 2);
    a.note_backup().unwrap();
    assert_eq!(head_set(&a, crate::BACKUPS_ID).len(), 1);

    // It is no item: not listed, not deleted, not counted in a backup, and
    // no item takes its ID, here or from another device.
    assert!(a
        .list()
        .unwrap()
        .iter()
        .all(|item| item.id != crate::BACKUPS_ID));
    assert!(a
        .deleted_items()
        .unwrap()
        .iter()
        .all(|item| item.item_id != crate::BACKUPS_ID));
    let path = dir.path().join("check.osmbak");
    a.export_backup(&path).unwrap();
    assert_eq!(
        a.check_backup(&path).unwrap().items,
        a.list().unwrap().len()
    );
    let mut taken = login("Taken");
    taken.id = crate::BACKUPS_ID.into();
    assert!(matches!(a.put(taken.clone()), Err(Error::InvalidItem(_))));
    let forged = b.seal_for_test(&taken, Vec::new(), false).unwrap();
    assert!(a.apply_encrypted_revision(forged).is_err());
}

#[test]
fn the_relay_set_on_one_device_is_the_vaults_on_every_device_and_is_no_item() {
    let dir = tempfile::tempdir().unwrap();
    let (mut a, mut b, _, _) = two_copies(dir.path());
    assert_eq!(a.relay().unwrap(), None);

    // Set on A, it reaches B as any change does.
    let set = a.set_relay(Some("OSM-RELAY1-first")).unwrap();
    assert_eq!(
        a.relay().unwrap().as_deref().map(String::as_str),
        Some("OSM-RELAY1-first")
    );
    b.apply_encrypted_revision(wire(&a, &set.revision)).unwrap();
    assert_eq!(
        b.relay().unwrap().as_deref().map(String::as_str),
        Some("OSM-RELAY1-first")
    );

    // Set again on B, and then taken away there: the latest counts on both.
    let again = b.set_relay(Some("OSM-RELAY1-second")).unwrap();
    a.apply_encrypted_revision(wire(&b, &again.revision))
        .unwrap();
    assert_eq!(
        a.relay().unwrap().as_deref().map(String::as_str),
        Some("OSM-RELAY1-second")
    );
    let away = b.set_relay(None).unwrap();
    a.apply_encrypted_revision(wire(&b, &away.revision))
        .unwrap();
    assert_eq!(a.relay().unwrap(), None);
    assert_eq!(b.relay().unwrap(), None);

    // A note in another form is passed over, not taken for none.
    a.set_relay(Some("OSM-RELAY1-third")).unwrap();
    let head = head_set(&a, crate::RELAY_ID);
    let odd = b
        .seal_plaintext_for_test(crate::RELAY_ID, head, true, br#"{"relay":7}"#)
        .unwrap();
    a.apply_encrypted_revision(odd).unwrap();
    assert_eq!(
        a.relay().unwrap().as_deref().map(String::as_str),
        Some("OSM-RELAY1-third")
    );

    // Nothing else is a code, and it is no item.
    assert!(a.set_relay(Some("")).is_err());
    assert!(a.set_relay(Some(&"x".repeat(1025))).is_err());
    assert!(a
        .list()
        .unwrap()
        .iter()
        .all(|item| item.id != crate::RELAY_ID));
    assert!(a
        .deleted_items()
        .unwrap()
        .iter()
        .all(|item| item.item_id != crate::RELAY_ID));
    let path = dir.path().join("relay-check.osmbak");
    a.export_backup(&path).unwrap();
    assert_eq!(
        a.check_backup(&path).unwrap().items,
        a.list().unwrap().len()
    );
    let mut taken = login("Taken");
    taken.id = crate::RELAY_ID.into();
    assert!(matches!(a.put(taken), Err(Error::InvalidItem(_))));
}

#[test]
fn relay_ws_url_syncs_and_validates_bounds() {
    let dir = tempfile::tempdir().unwrap();
    let (mut a, mut b, _, _) = two_copies(dir.path());
    assert_eq!(a.relay_ws_url().unwrap(), None);

    let with_ws = a
        .set_relay_with_ws(
            Some("OSM-RELAY1-with-ws"),
            Some("wss://relay.example/osm-relay"),
        )
        .unwrap();
    assert_eq!(
        a.relay_ws_url().unwrap().as_deref(),
        Some("wss://relay.example/osm-relay")
    );
    b.apply_encrypted_revision(wire(&a, &with_ws.revision))
        .unwrap();
    assert_eq!(
        b.relay().unwrap().as_deref().map(String::as_str),
        Some("OSM-RELAY1-with-ws")
    );
    assert_eq!(
        b.relay_ws_url().unwrap().as_deref(),
        Some("wss://relay.example/osm-relay")
    );

    // Rejects non-wss URLs, wrong paths, query strings, or ws_url without a relay code.
    assert!(a
        .set_relay_with_ws(None, Some("wss://relay.example/osm-relay"))
        .is_err());
    assert!(a
        .set_relay_with_ws(Some("OSM-RELAY1-x"), Some("ws://relay.example/osm-relay"))
        .is_err());
    assert!(a
        .set_relay_with_ws(Some("OSM-RELAY1-x"), Some("wss://relay.example/other"))
        .is_err());
    assert!(a
        .set_relay_with_ws(
            Some("OSM-RELAY1-x"),
            Some("wss://relay.example/osm-relay?q=1")
        )
        .is_err());
    assert!(a
        .set_relay_with_ws(Some("OSM-RELAY1-x"), Some("ws://127.0.0.1:47831/osm-relay"))
        .is_ok());

    let cleared = a.set_relay(None).unwrap();
    assert_eq!(a.relay_ws_url().unwrap(), None);
    let _ = cleared;
}

#[test]
fn concurrent_connections_cannot_overwrite_one_head() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let (mut first, _) = Vault::create(&path, "password").unwrap();
    let mut item = login("shared");
    let item_id = item.id.clone();
    let revision = first.put(item.clone()).unwrap();
    let mut second = Vault::open(&path).unwrap();
    second.unlock("password").unwrap();

    item.password = "first writer".into();
    first.update(item.clone(), &revision.revision).unwrap();
    item.password = "stale writer".into();
    assert!(matches!(
        second.update(item, &revision.revision),
        Err(Error::Conflict { .. })
    ));
    assert_eq!(first.get(&item_id).unwrap().item.password, "first writer");
}

#[test]
fn sqlite_contains_no_item_plaintext_and_tampering_is_detected() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let (mut vault, _) = Vault::create(&path, "password").unwrap();
    let item = login("Secret service title");
    let item_id = item.id.clone();
    vault.put(item).unwrap();
    drop(vault);

    let bytes = fs::read(&path).unwrap();
    for plaintext in [
        b"Secret service title".as_slice(),
        b"alice@example.test".as_slice(),
        b"correct horse battery staple".as_slice(),
        b"https://example.test/private".as_slice(),
        b"private note value".as_slice(),
    ] {
        assert!(!bytes
            .windows(plaintext.len())
            .any(|window| window == plaintext));
    }

    let connection = Connection::open(&path).unwrap();
    assert!(connection
        .execute(
            "UPDATE revisions SET ciphertext=zeroblob(length(ciphertext))",
            []
        )
        .is_err());
    connection
        .execute("DROP TRIGGER revisions_no_update", [])
        .unwrap();
    connection
        .execute(
            "UPDATE revisions SET ciphertext=zeroblob(length(ciphertext))",
            [],
        )
        .unwrap();
    drop(connection);
    let mut vault = Vault::open(&path).unwrap();
    vault.unlock("password").unwrap();
    // The author signature covers the ciphertext, so tampering is caught
    // before decryption is attempted.
    assert!(matches!(vault.get(&item_id), Err(Error::InvalidSignature)));
}

#[test]
fn password_change_rewraps_master_key() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let (mut vault, _) = Vault::create(&path, "old password").unwrap();
    let item = login("Kept login");
    let item_id = item.id.clone();
    vault.put(item).unwrap();
    assert!(matches!(
        vault.change_password("incorrect", "new password"),
        Err(Error::InvalidCredentials)
    ));
    vault
        .change_password("old password", "new password")
        .unwrap();
    drop(vault);

    let mut reopened = Vault::open(&path).unwrap();
    assert!(matches!(
        reopened.unlock("old password"),
        Err(Error::InvalidCredentials)
    ));
    reopened.unlock("new password").unwrap();
    assert_eq!(reopened.get(&item_id).unwrap().item.title, "Kept login");

    // The password is checked without unlocking again, and a lock stays.
    let session = reopened.unlock_session();
    reopened.check_password("new password").unwrap();
    assert!(matches!(
        reopened.check_password("old password"),
        Err(Error::InvalidCredentials)
    ));
    assert_eq!(reopened.unlock_session(), session);
    reopened.lock();
    reopened.check_password("new password").unwrap();
    assert!(!reopened.is_unlocked());
}

#[test]
fn recovery_unlock_and_backup_restore_preserve_identity() {
    let dir = tempdir().unwrap();
    let original_path = dir.path().join("original.db");
    let backup_path = dir.path().join("vault.osmbak");
    let restored_path = dir.path().join("restored.db");
    let (mut vault, recovery) = Vault::create(&original_path, "old device password").unwrap();
    let item = login("Backed up login");
    let item_id = item.id.clone();
    vault.put(item).unwrap();
    let identity = vault.vault_id();
    vault.export_backup(&backup_path).unwrap();
    let rendered_recovery = recovery.to_string();
    drop(vault);

    let parsed = RecoveryKey::parse(&rendered_recovery).unwrap();
    let mut recovered_original = Vault::open(&original_path).unwrap();
    recovered_original.unlock_with_recovery(&parsed).unwrap();
    assert_eq!(
        recovered_original.get(&item_id).unwrap().item.title,
        "Backed up login"
    );
    drop(recovered_original);

    let restored =
        Vault::restore_backup(&backup_path, &restored_path, &parsed, "new device password")
            .unwrap();
    assert_eq!(restored.vault_id(), identity);
    assert_eq!(
        restored.get(&item_id).unwrap().item.password,
        "correct horse battery staple"
    );
    drop(restored);
    let mut reopened = Vault::open(&restored_path).unwrap();
    reopened.unlock("new device password").unwrap();
    assert_eq!(reopened.vault_id(), identity);
}

#[test]
fn a_forgotten_password_is_replaced_with_the_recovery_key() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let (mut vault, recovery) = Vault::create(&path, "forgotten password").unwrap();
    let item = login("Kept");
    let item_id = item.id.clone();
    vault.put(item).unwrap();
    vault.lock();

    // Another vault's recovery key changes nothing.
    let (_, other) = Vault::create(dir.path().join("other.db"), "x").unwrap();
    assert!(matches!(
        vault.reset_password(&other, "new password"),
        Err(Error::InvalidCredentials)
    ));
    assert!(!vault.is_unlocked());
    drop(vault);
    let mut vault = Vault::open(&path).unwrap();
    vault.unlock("forgotten password").unwrap();
    vault.lock();

    // The right one unlocks it, and the new password replaces the old.
    vault.reset_password(&recovery, "new password").unwrap();
    assert_eq!(vault.get(&item_id).unwrap().item.title, "Kept");
    drop(vault);
    let mut reopened = Vault::open(&path).unwrap();
    assert!(matches!(
        reopened.unlock("forgotten password"),
        Err(Error::InvalidCredentials)
    ));
    reopened.unlock("new password").unwrap();
    reopened.lock();
    reopened.unlock_with_recovery(&recovery).unwrap();

    // A device without recovery cannot.
    let (a, _) = Vault::create(dir.path().join("a.db"), "password").unwrap();
    let mut joined = Vault::join(
        dir.path().join("b.db"),
        "joined password",
        crate::PendingDevice::generate(),
        a.enrollment_material().unwrap(),
    )
    .unwrap();
    joined.lock();
    assert!(matches!(
        joined.reset_password(&recovery, "new password"),
        Err(Error::RecoveryNotEnabled)
    ));
}

#[test]
fn a_backup_is_read_back_whole_by_the_device_that_wrote_it() {
    let dir = tempdir().unwrap();
    let backup = dir.path().join("vault.osmbak");
    let (mut vault, _) = Vault::create(dir.path().join("vault.db"), "password").unwrap();
    let mut edited = login("Edited");
    let first = vault.put(edited.clone()).unwrap();
    edited.notes = "second version".into();
    vault.update(edited, &first.revision).unwrap();
    let gone = vault.put(login("Deleted")).unwrap();
    vault.delete(&gone.item_id, &gone.revision).unwrap();
    vault.export_backup(&backup).unwrap();
    assert_eq!(
        vault.check_backup(&backup).unwrap(),
        crate::BackupCheck {
            items: 2,
            revisions: 4,
            held: 0,
            attachments: 0,
        }
    );

    // A changed byte, a cut file, and another vault's backup are refused.
    let bytes = fs::read(&backup).unwrap();
    let mut envelope: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let ciphertext = envelope["ciphertext"].as_str().unwrap().to_owned();
    let middle = ciphertext.len() / 2;
    let swapped = if &ciphertext[middle..=middle] == "A" {
        "B"
    } else {
        "A"
    };
    envelope["ciphertext"] = format!(
        "{}{}{}",
        &ciphertext[..middle],
        swapped,
        &ciphertext[middle + 1..]
    )
    .into();
    let changed = dir.path().join("changed.osmbak");
    fs::write(&changed, serde_json::to_vec(&envelope).unwrap()).unwrap();
    assert!(matches!(
        vault.check_backup(&changed),
        Err(Error::InvalidBackup(_))
    ));
    let cut = dir.path().join("cut.osmbak");
    fs::write(&cut, &bytes[..bytes.len() / 2]).unwrap();
    assert!(matches!(
        vault.check_backup(&cut),
        Err(Error::InvalidBackup(_))
    ));
    let (other, _) = Vault::create(dir.path().join("other.db"), "password").unwrap();
    let theirs = dir.path().join("theirs.osmbak");
    other.export_backup(&theirs).unwrap();
    assert!(matches!(
        vault.check_backup(&theirs),
        Err(Error::InvalidBackup(_))
    ));
    // It needs the vault's key.
    vault.lock();
    assert!(matches!(vault.check_backup(&backup), Err(Error::Locked)));
}

#[test]
fn backup_tampering_is_detected() {
    let dir = tempdir().unwrap();
    let vault_path = dir.path().join("vault.db");
    let backup_path = dir.path().join("vault.osmbak");
    let restored_path = dir.path().join("restored.db");
    let (vault, recovery) = Vault::create(&vault_path, "password").unwrap();
    vault.export_backup(&backup_path).unwrap();
    drop(vault);
    let mut envelope: serde_json::Value =
        serde_json::from_slice(&fs::read(&backup_path).unwrap()).unwrap();
    let ciphertext = envelope["ciphertext"].as_str().unwrap();
    let mut replacement = ciphertext.as_bytes().to_vec();
    replacement[0] = if replacement[0] == b'A' { b'B' } else { b'A' };
    envelope["ciphertext"] = String::from_utf8(replacement).unwrap().into();
    fs::write(&backup_path, serde_json::to_vec(&envelope).unwrap()).unwrap();
    assert!(matches!(
        Vault::restore_backup(&backup_path, &restored_path, &recovery, "new password"),
        Err(Error::InvalidBackup(_))
    ));
    assert!(!restored_path.exists());
}

#[test]
fn totp_matches_rfc_6238_sha1_sha256_and_sha512_vectors() {
    let sha1_uri = "otpauth://totp/Test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&period=30&algorithm=SHA1";
    let sha256_uri = "otpauth://totp/Test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA&digits=8&period=30&algorithm=SHA256";
    let sha512_uri = "otpauth://totp/Test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA&digits=8&period=30&algorithm=SHA512";

    let vectors = [
        (59_u64, "94287082", "46119246", "90693936"),
        (1_111_111_109, "07081804", "68084774", "25091201"),
        (1_111_111_111, "14050471", "67062674", "99943326"),
        (1_234_567_890, "89005924", "91819424", "93441116"),
        (2_000_000_000, "69279037", "90698825", "38618901"),
        (20_000_000_000, "65353130", "77737706", "47863826"),
    ];
    for (time, expected_sha1, expected_sha256, expected_sha512) in vectors {
        assert_eq!(totp_code(sha1_uri, time).unwrap(), expected_sha1);
        assert_eq!(totp_code(sha256_uri, time).unwrap(), expected_sha256);
        assert_eq!(totp_code(sha512_uri, time).unwrap(), expected_sha512);
    }
    assert_eq!(
        totp_code("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 59).unwrap(),
        "287082"
    );
    // Hyphenated aliases work; unknown algorithms are rejected.
    let hyphen_sha256 = sha256_uri.replace("SHA256", "sha-256");
    assert_eq!(totp_code(&hyphen_sha256, 59).unwrap(), "46119246");
    let bad_alg = sha1_uri.replace("SHA1", "MD5");
    assert!(matches!(
        totp_code(&bad_alg, 59),
        Err(Error::InvalidItem(_))
    ));

    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let (mut vault, _) = Vault::create(&path, "password").unwrap();
    let mut item = login("TOTP login");
    item.totp_secret = Some(sha256_uri.into());
    let item_id = item.id.clone();
    vault.put(item).unwrap();
    assert_eq!(vault.item_totp_code(&item_id, 59).unwrap(), "46119246");
    vault.lock();
    assert!(matches!(
        vault.item_totp_code(&item_id, 59),
        Err(Error::Locked)
    ));
}

#[test]
fn generator_honors_required_character_sets() {
    let policy = PasswordPolicy {
        length: 64,
        ..PasswordPolicy::default()
    };
    let generated = generate_password(&policy).unwrap();
    assert_eq!(generated.len(), 64);
    assert!(generated.bytes().any(|byte| byte.is_ascii_lowercase()));
    assert!(generated.bytes().any(|byte| byte.is_ascii_uppercase()));
    assert!(generated.bytes().any(|byte| byte.is_ascii_digit()));
    assert!(generated
        .bytes()
        .any(|byte| b"!@#$%^&*()-_=+[]{}:,.?".contains(&byte)));
}

/// The distinct characters of four passwords of 1024 characters made with
/// `policy`: enough that every character it may take shows up.
fn characters_made_with(policy: PasswordPolicy) -> std::collections::BTreeSet<u8> {
    let policy = PasswordPolicy {
        length: 1024,
        ..policy
    };
    (0..4)
        .flat_map(|_| generate_password(&policy).unwrap().into_bytes())
        .collect()
}

fn set_of(characters: &str) -> std::collections::BTreeSet<u8> {
    characters.bytes().collect()
}

#[test]
fn the_generator_takes_the_kinds_chosen_and_leaves_out_look_alikes() {
    let all =
        format!("{PASSWORD_LOWERCASE}{PASSWORD_UPPERCASE}{PASSWORD_DIGITS}{PASSWORD_SYMBOLS}");
    let without_look_alikes: String = all
        .chars()
        .filter(|character| !PASSWORD_LOOK_ALIKES.contains(*character))
        .collect();
    assert_eq!(
        characters_made_with(PasswordPolicy::default()),
        set_of(&without_look_alikes)
    );
    assert_eq!(
        characters_made_with(PasswordPolicy {
            avoid_look_alike: false,
            ..PasswordPolicy::default()
        }),
        set_of(&all)
    );
    // Each kind left out, the others kept.
    let without = |kind: &str| -> String {
        without_look_alikes
            .chars()
            .filter(|character| !kind.contains(*character))
            .collect()
    };
    for (policy, kind) in [
        (
            PasswordPolicy {
                lowercase: false,
                ..PasswordPolicy::default()
            },
            PASSWORD_LOWERCASE,
        ),
        (
            PasswordPolicy {
                uppercase: false,
                ..PasswordPolicy::default()
            },
            PASSWORD_UPPERCASE,
        ),
        (
            PasswordPolicy {
                digits: false,
                ..PasswordPolicy::default()
            },
            PASSWORD_DIGITS,
        ),
        (
            PasswordPolicy {
                symbols: false,
                ..PasswordPolicy::default()
            },
            PASSWORD_SYMBOLS,
        ),
    ] {
        assert_eq!(characters_made_with(policy), set_of(&without(kind)));
    }
    let only = |lowercase, uppercase, digits, symbols| PasswordPolicy {
        lowercase,
        uppercase,
        digits,
        symbols,
        ..PasswordPolicy::default()
    };
    assert_eq!(
        characters_made_with(only(true, false, false, false)),
        set_of("abcdefghijkmnopqrstuvwxyz")
    );
    assert_eq!(
        characters_made_with(only(false, false, false, true)),
        set_of(PASSWORD_SYMBOLS)
    );
    // Digits alone, as for a PIN, are all ten; with letters, not 0 or 1.
    assert_eq!(
        characters_made_with(only(false, false, true, false)),
        set_of(PASSWORD_DIGITS)
    );
    assert_eq!(
        characters_made_with(only(false, true, true, false)),
        set_of("ABCDEFGHJKLMNPQRSTUVWXYZ23456789")
    );
}

#[test]
fn the_generator_refuses_what_it_cannot_make() {
    let refused =
        |policy: PasswordPolicy| matches!(generate_password(&policy), Err(Error::InvalidItem(_)));
    assert!(refused(PasswordPolicy {
        lowercase: false,
        uppercase: false,
        digits: false,
        symbols: false,
        ..PasswordPolicy::default()
    }));
    // Shorter than one character of each kind chosen.
    assert!(refused(PasswordPolicy {
        length: 3,
        ..PasswordPolicy::default()
    }));
    assert_eq!(
        generate_password(&PasswordPolicy {
            length: 4,
            ..PasswordPolicy::default()
        })
        .unwrap()
        .len(),
        4
    );
    assert!(refused(PasswordPolicy {
        length: 1025,
        ..PasswordPolicy::default()
    }));
    assert_eq!(
        generate_password(&PasswordPolicy {
            length: 1024,
            ..PasswordPolicy::default()
        })
        .unwrap()
        .len(),
        1024
    );
}

#[test]
fn import_requires_preview_then_consuming_confirmation() {
    let bitwarden = br#"{
      "items": [
        {"type":1,"name":"Bitwarden login","notes":"n","favorite":true,
         "login":{"username":"bw-user","password":"bw-pass","totp":"JBSWY3DPEHPK3PXP","uris":[{"uri":"https://bw.example"}]},
         "fields":[{"name":"account","value":"personal"}]},
        {"type":99,"name":"unsupported"}
      ]
    }"#;
    let preview = preview_import(ImportFormat::BitwardenJson, bitwarden).unwrap();
    assert_eq!(preview.valid_count(), 1);
    assert_eq!(preview.warnings().len(), 1);
    assert_eq!(preview.items()[0].password, "bw-pass");

    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let (mut vault, _) = Vault::create(&path, "password").unwrap();
    let imported = vault.confirm_import(preview).unwrap();
    assert_eq!(imported.len(), 1);
    assert_eq!(
        vault.get(&imported[0].item_id).unwrap().item.username,
        "bw-user"
    );

    let chrome =
        b"name,url,username,password,note\nChrome,https://chrome.example,ch-user, ch-pass ,memo\n";
    let chrome_preview = preview_import(ImportFormat::ChromeCsv, chrome).unwrap();
    assert_eq!(chrome_preview.items()[0].password, " ch-pass ");
    vault.confirm_import(chrome_preview).unwrap();

    let firefox = b"url,username,password,httpRealm,formActionOrigin,guid\nhttps://firefox.example,ff-user,ff-pass,realm,https://action.example,id\n";
    let firefox_preview = preview_import(ImportFormat::FirefoxCsv, firefox).unwrap();
    assert!(firefox_preview.items()[0].notes.contains("HTTP realm"));
    vault.confirm_import(firefox_preview).unwrap();
    assert_eq!(vault.list().unwrap().len(), 3);
}

#[test]
fn keepassxc_and_onepassword_csv_imports_preserve_totp_tags_and_notes() {
    let keepassxc = b"Group,Title,Username,Password,URL,Notes,TOTP\n\
        Root/Banking,My Bank,alice, p@ss ,https://bank.example,Branch 42,\"otpauth://totp/Bank?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA&algorithm=SHA256&digits=8\"\n\
        Root,Plain,bob,pw2,https://plain.example,,\n";
    let kp = preview_import(ImportFormat::KeePassXcCsv, keepassxc).unwrap();
    assert_eq!(kp.valid_count(), 2);
    assert_eq!(kp.items()[0].title, "My Bank");
    assert_eq!(kp.items()[0].password, " p@ss ");
    assert_eq!(kp.items()[0].tags, ["Banking"]);
    assert_eq!(
        totp_code(kp.items()[0].totp_secret.as_deref().unwrap(), 59).unwrap(),
        "46119246"
    );
    assert!(kp.items()[1].tags.is_empty());

    // 1Password 8 CSV (Url, OTPAuth, Favorite, Tags)
    let op8 = b"Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes\n\
        GitHub,https://github.com,octo,sec!1,otpauth://totp/GH?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ,true,false,\"work; dev, work\",SSH key note\n";
    let p8 = preview_import(ImportFormat::OnePasswordCsv, op8).unwrap();
    assert_eq!(p8.valid_count(), 1);
    assert_eq!(p8.items()[0].title, "GitHub");
    assert_eq!(p8.items()[0].url, "https://github.com");
    assert!(p8.items()[0].favorite);
    assert_eq!(p8.items()[0].tags, ["work", "dev"]);
    assert_eq!(
        totp_code(p8.items()[0].totp_secret.as_deref().unwrap(), 59).unwrap(),
        "287082"
    );

    // 1Password 7 CSV (Website, Type: Login / Secure Note / unsupported)
    let op7 = b"Title,Website,Username,Password,Notes,Type\n\
        Mail,https://mail.example,u,p,n,Login\n\
        Recovery,https://ignored.example,u2,p2,secret note body,Secure Note\n\
        License,,,,key,Software License\n";
    let p7 = preview_import(ImportFormat::OnePasswordCsv, op7).unwrap();
    assert_eq!(p7.valid_count(), 2);
    assert_eq!(p7.items()[0].kind, crate::ItemKind::Login);
    assert_eq!(p7.items()[1].kind, crate::ItemKind::SecureNote);
    assert!(p7.items()[1].password.is_empty());
    assert_eq!(p7.items()[1].notes, "secret note body");
    assert_eq!(p7.warnings().len(), 1);
    assert!(!p7.warnings()[0].message.contains("Software License"));
}

#[test]
fn proton_pass_json_import_maps_all_item_types_and_preserves_vault_tags() {
    use crate::{card, identity, ItemKind};

    let json_export = br#"{
      "version": "1.24.0",
      "userId": "u1",
      "encrypted": false,
      "vaults": {
        "share-personal": {
          "name": "Personal",
          "items": [
            {
              "state": 1,
              "pinned": true,
              "data": {
                "type": "login",
                "metadata": {"name": "GitHub", "note": "main account"},
                "content": {
                  "itemEmail": "ada@example.test",
                  "itemUsername": "octocat",
                  "password": "  sp@ced pass  ",
                  "urls": ["https://github.com", "https://gist.github.com"],
                  "autofillUrls": [
                    {"url": "https://github.com", "mode": 1},
                    {"url": "https://api.github.com", "mode": 0}
                  ],
                  "totpUri": "",
                  "passkeys": [{"keyId": "k1", "content": "cHJvcHJpZXRhcnk="}]
                },
                "extraFields": [
                  {"fieldName": "2FA", "type": "totp", "data": {"totpUri": "otpauth://totp/GH?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"}},
                  {"fieldName": "Recovery PIN", "type": "hidden", "data": {"content": "9876"}},
                  {"fieldName": "Created", "type": "timestamp", "data": {"timestamp": 1700000000}}
                ]
              }
            },
            {
              "state": 1,
              "pinned": 1,
              "data": {
                "type": "login",
                "metadata": {"name": "Legacy Login", "note": ""},
                "content": {
                  "username": "legacy@example.test",
                  "password": "pw",
                  "totpUri": "otpauth://totp/L?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA&algorithm=SHA256&digits=8",
                  "urls": ["example.test"]
                }
              }
            },
            {
              "state": 1,
              "aliasEmail": "shop.xyz@passmail.net",
              "data": {
                "type": "alias",
                "metadata": {"name": "Shopping Alias", "note": "for newsletters"},
                "content": {}
              }
            },
            {
              "state": 1,
              "data": {
                "type": "note",
                "metadata": {"name": "Safe Combo", "note": "12-34-56"},
                "content": {},
                "extraFields": [
                  {"fieldName": "Location", "type": "text", "data": {"content": "Basement"}}
                ]
              }
            },
            {
              "state": 1,
              "data": {
                "type": "creditCard",
                "metadata": {"name": "Corporate Amex", "note": "expense card"},
                "content": {
                  "cardholderName": "Ada Lovelace",
                  "number": "378282246310005",
                  "cardType": 4,
                  "expirationDate": "2029-05",
                  "verificationNumber": "1234",
                  "pin": "4321"
                }
              }
            },
            {
              "state": 1,
              "data": {
                "type": "creditCard",
                "metadata": {"name": "Discover Card", "note": ""},
                "content": {
                  "cardholderName": "Ada",
                  "number": "6011111111111117",
                  "cardType": 0,
                  "expirationDate": "08/30",
                  "verificationNumber": "999"
                }
              }
            },
            {
              "state": 1,
              "data": {
                "type": "identity",
                "metadata": {"name": "Passport Profile", "note": "EU"},
                "content": {
                  "fullName": "Ada Augusta Lovelace",
                  "email": "ada@example.test",
                  "phoneNumber": "+44 1234",
                  "company": "Analytical Engines",
                  "organization": "Royal Society",
                  "streetAddress": "12 St James Sq",
                  "floor": "2F",
                  "county": "Westminster",
                  "city": "London",
                  "stateOrProvince": "London",
                  "zipOrPostalCode": "SW1Y",
                  "countryOrRegion": "UK",
                  "socialSecurityNumber": "111-22-3333",
                  "passportNumber": "P998877",
                  "licenseNumber": "DL-42",
                  "jobTitle": "Mathematician",
                  "extraPersonalDetails": [
                    {"fieldName": "Nationality", "type": "text", "data": {"content": "British"}}
                  ],
                  "extraSections": [
                    {
                      "sectionName": "Emergency",
                      "sectionFields": [
                        {"fieldName": "Contact", "type": "text", "data": {"content": "Charles"}}
                      ]
                    }
                  ]
                }
              }
            },
            {
              "state": 2,
              "data": {
                "type": "login",
                "metadata": {"name": "Deleted Site", "note": ""},
                "content": {"itemUsername": "x", "password": "y"}
              }
            },
            {
              "state": 1,
              "data": {
                "type": "secret-future-kind-do-not-echo",
                "metadata": {"name": "Unknown", "note": ""},
                "content": {}
              }
            },
            {
              "state": 1,
              "data": {
                "type": "note",
                "metadata": {"name": "   ", "note": "blank title"},
                "content": {}
              }
            }
          ]
        },
        "share-work": {
          "name": "Work",
          "items": [
            {
              "state": 1,
              "data": {
                "type": "sshKey",
                "metadata": {"name": "Prod SSH", "note": "bastion"},
                "content": {
                  "publicKey": "ssh-ed25519 AAAA",
                  "privateKey": "PRIVATE-KEY-BODY",
                  "fingerprint": "SHA256:abc",
                  "sections": [
                    {"sectionName": "Host", "sectionFields": [{"fieldName": "Addr", "type": "text", "data": {"content": "10.0.0.1"}}]}
                  ]
                }
              }
            },
            {
              "state": 1,
              "data": {
                "type": "wifi",
                "metadata": {"name": "Office Wi-Fi", "note": "5GHz"},
                "content": {
                  "ssid": "OfficeNet",
                  "password": "wifi-secret-password",
                  "security": 3
                }
              }
            },
            {
              "state": 1,
              "data": {
                "type": "custom",
                "metadata": {"name": "License", "note": "annual"},
                "content": {
                  "sections": [
                    {"sectionName": "Key", "sectionFields": [{"fieldName": "Serial", "type": "hidden", "data": {"content": "ABCD-1234"}}]}
                  ]
                }
              }
            }
          ]
        }
      }
    }"#;

    let preview = preview_import(ImportFormat::ProtonPassJson, json_export).unwrap();
    assert_eq!(preview.valid_count(), 10);
    // Warnings: 1 passkey notice (GitHub), 1 non-absolute URL (Legacy Login),
    // 1 trashed item, 1 unsupported type, 1 empty title = 5 warnings.
    assert_eq!(preview.warnings().len(), 5, "{:?}", preview.warnings());
    assert!(preview
        .warnings()
        .iter()
        .any(|w| w.message.contains("passkey") && w.message.contains("FIDO CXF")));
    assert!(preview
        .warnings()
        .iter()
        .all(|w| !w.message.contains("secret-future-kind-do-not-echo")));

    // 0: GitHub login
    let gh = &preview.items()[0];
    assert_eq!(gh.kind, ItemKind::Login);
    assert_eq!(gh.title, "GitHub");
    assert_eq!(gh.username, "octocat");
    assert_eq!(gh.password, "  sp@ced pass  ");
    assert_eq!(gh.url, "https://github.com");
    assert!(gh.favorite);
    assert_eq!(gh.tags, ["Personal"]);
    assert_eq!(
        gh.custom_fields.get("Email").map(String::as_str),
        Some("ada@example.test")
    );
    assert_eq!(
        gh.custom_fields.get("URL 2").map(String::as_str),
        Some("https://gist.github.com")
    );
    assert_eq!(
        gh.custom_fields.get("URL 3").map(String::as_str),
        Some("https://api.github.com")
    );
    assert_eq!(
        gh.custom_fields.get("Recovery PIN").map(String::as_str),
        Some("9876")
    );
    assert_eq!(
        gh.custom_fields.get("Created").map(String::as_str),
        Some("1700000000")
    );
    assert_eq!(
        totp_code(gh.totp_secret.as_deref().unwrap(), 59).unwrap(),
        "287082"
    );

    // 1: Legacy login (pinned=1, SHA-256 8-digit TOTP)
    let legacy = &preview.items()[1];
    assert!(legacy.favorite);
    assert_eq!(legacy.username, "legacy@example.test");
    assert_eq!(
        totp_code(legacy.totp_secret.as_deref().unwrap(), 59).unwrap(),
        "46119246"
    );

    // 2: Alias
    let alias = &preview.items()[2];
    assert_eq!(alias.kind, ItemKind::Login);
    assert_eq!(alias.username, "shop.xyz@passmail.net");
    assert_eq!(alias.tags, ["Personal", "alias"]);

    // 3: Note
    let note = &preview.items()[3];
    assert_eq!(note.kind, ItemKind::SecureNote);
    assert_eq!(note.notes, "12-34-56");
    assert_eq!(
        note.custom_fields.get("Location").map(String::as_str),
        Some("Basement")
    );

    // 4: Amex card
    let amex = &preview.items()[4];
    assert_eq!(amex.kind, ItemKind::Card);
    assert_eq!(amex.custom_fields[card::CARDHOLDER], "Ada Lovelace");
    assert_eq!(amex.custom_fields[card::NUMBER], "378282246310005");
    assert_eq!(amex.custom_fields[card::BRAND], "Amex");
    assert_eq!(amex.custom_fields[card::EXPIRY_MONTH], "05");
    assert_eq!(amex.custom_fields[card::EXPIRY_YEAR], "2029");
    assert_eq!(amex.custom_fields[card::SECURITY_CODE], "1234");
    assert_eq!(amex.custom_fields["PIN"], "4321");

    // 5: Discover card (cardType 0 auto-detected from number, MM/YY expiry)
    let discover = &preview.items()[5];
    assert_eq!(discover.kind, ItemKind::Card);
    assert_eq!(discover.custom_fields[card::BRAND], "Discover");
    assert_eq!(discover.custom_fields[card::EXPIRY_MONTH], "08");
    assert_eq!(discover.custom_fields[card::EXPIRY_YEAR], "2030");

    // 6: Identity (fullName fallback split + structured + extraSections)
    let id = &preview.items()[6];
    assert_eq!(id.kind, ItemKind::Identity);
    assert_eq!(id.custom_fields[identity::FIRST_NAME], "Ada");
    assert_eq!(id.custom_fields[identity::MIDDLE_NAME], "Augusta");
    assert_eq!(id.custom_fields[identity::LAST_NAME], "Lovelace");
    assert_eq!(id.custom_fields[identity::EMAIL], "ada@example.test");
    assert_eq!(id.custom_fields[identity::COMPANY], "Analytical Engines");
    assert_eq!(id.custom_fields["Organization"], "Royal Society");
    assert_eq!(id.custom_fields[identity::ADDRESS_1], "12 St James Sq");
    assert_eq!(id.custom_fields[identity::ADDRESS_2], "2F");
    assert_eq!(id.custom_fields[identity::ADDRESS_3], "Westminster");
    assert_eq!(id.custom_fields[identity::CITY], "London");
    assert_eq!(id.custom_fields[identity::POSTAL_CODE], "SW1Y");
    assert_eq!(id.custom_fields[identity::COUNTRY], "UK");
    assert_eq!(id.custom_fields[identity::SSN], "111-22-3333");
    assert_eq!(id.custom_fields[identity::PASSPORT_NUMBER], "P998877");
    assert_eq!(id.custom_fields[identity::LICENSE_NUMBER], "DL-42");
    assert_eq!(id.custom_fields["Job title"], "Mathematician");
    assert_eq!(id.custom_fields["Nationality"], "British");
    assert_eq!(id.custom_fields["Emergency: Contact"], "Charles");

    // 7..=9: sshKey, wifi, custom (all in Work vault)
    let ssh = &preview.items()[7];
    assert_eq!(ssh.kind, ItemKind::SecureNote);
    assert_eq!(ssh.tags, ["Work"]);
    assert_eq!(ssh.custom_fields["Public key"], "ssh-ed25519 AAAA");
    assert_eq!(ssh.custom_fields["Private key"], "PRIVATE-KEY-BODY");
    assert_eq!(ssh.custom_fields["Fingerprint"], "SHA256:abc");
    assert_eq!(ssh.custom_fields["Host: Addr"], "10.0.0.1");

    let wifi = &preview.items()[8];
    assert_eq!(wifi.kind, ItemKind::SecureNote);
    assert_eq!(wifi.custom_fields["SSID"], "OfficeNet");
    assert_eq!(wifi.custom_fields["Password"], "wifi-secret-password");
    assert_eq!(wifi.custom_fields["Security"], "WPA3");

    let custom = &preview.items()[9];
    assert_eq!(custom.kind, ItemKind::SecureNote);
    assert_eq!(custom.custom_fields["Key: Serial"], "ABCD-1234");

    // Vaults-as-array tolerance
    let array_vaults = br#"{"vaults":[{"name":"Team","items":[{"state":1,"data":{"type":"note","metadata":{"name":"Runbook","note":"ok"},"content":{}}}]}]}"#;
    let array_preview = preview_import(ImportFormat::ProtonPassJson, array_vaults).unwrap();
    assert_eq!(array_preview.valid_count(), 1);
    assert_eq!(array_preview.items()[0].tags, ["Team"]);

    // Encrypted, PGP-armored, ZIP archive, and non-Proton Bitwarden JSON refusals
    for (input, needle) in [
        (
            &b"{\"encrypted\":true,\"payload\":\"pgp\"}"[..],
            "encrypted",
        ),
        (&b"{\"encrypted\":true,\"vaults\":{}}"[..], "encrypted"),
        (&b"-----BEGIN PGP MESSAGE-----\nabc\n"[..], "encrypted"),
        (&b"PK\x03\x04zip-bytes"[..], "data.json"),
        (
            &b"{\"items\":[{\"type\":1,\"name\":\"BW\"}]}"[..],
            "not a Proton Pass JSON export",
        ),
    ] {
        let err = preview_import(ImportFormat::ProtonPassJson, input).unwrap_err();
        assert!(
            err.to_string().contains(needle),
            "expected `{needle}` in `{err}`"
        );
    }

    // End-to-end vault confirmation
    let dir = tempdir().unwrap();
    let (mut vault, _) = Vault::create(dir.path().join("vault.db"), "password").unwrap();
    let imported = vault.confirm_import(preview).unwrap();
    assert_eq!(imported.len(), 10);
}

#[test]
fn proton_pass_csv_import_maps_logins_embedded_cards_identities_and_notes() {
    use crate::{card, identity, ItemKind};

    let csv_export = "\u{feff}type,name,url,autofillUrls,email,username,password,note,totp,createTime,modifyTime,vault\n\
login,GitHub,\"https://github.com, https://gist.github.com\",\"[{\"\"url\"\":\"\"https://github.com\"\"},{\"\"url\"\":\"\"https://api.github.com\"\"}]\",ada@example.test,octocat, p@ss ,main,otpauth://totp/GH?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ,1,2,Personal\n\
alias,Shop Alias,,,shop@passmail.net,,,alias note,,1,2,Personal\n\
note,Secret Note,,,,,ignored,plain body,ignored,1,2,Work\n\
creditCard,Visa Card,,,,,ignored,\"{\"\"cardholderName\"\":\"\"Ada\"\",\"\"number\"\":\"\"4111111111111111\"\",\"\"cardType\"\":2,\"\"expirationDate\"\":\"\"2028-12\"\",\"\"verificationNumber\"\":\"\"321\"\",\"\"pin\"\":\"\"0000\"\",\"\"note\"\":\"\"card memo\"\"}\",,1,2,Personal\n\
identity,Home ID,,,,,ignored,\"{\"\"firstName\"\":\"\"Ada\"\",\"\"lastName\"\":\"\"Lovelace\"\",\"\"email\"\":\"\"ada@example.test\"\",\"\"streetAddress\"\":\"\"12 St James\"\",\"\"city\"\":\"\"London\"\",\"\"passportNumber\"\":\"\"P123\"\",\"\"note\"\":\"\"id memo\"\"}\",,1,2,Personal\n\
wifi,Home Wi-Fi,,,,,ignored,\"{\"\"ssid\"\":\"\"HomeNet\"\",\"\"password\"\":\"\"wpass\"\",\"\"security\"\":2,\"\"note\"\":\"\"router\"\"}\",,1,2,Home\n\
creditCard,Broken Card,,,,,ignored,{not-json,,1,2,Personal\n\
future-secret-type,Skipped,,,,,pw,note,,1,2,Personal\n";

    let preview = preview_import(ImportFormat::ProtonPassCsv, csv_export.as_bytes()).unwrap();
    assert_eq!(preview.valid_count(), 7);
    // 1 malformed embedded JSON warning + 1 unsupported type warning
    assert_eq!(preview.warnings().len(), 2, "{:?}", preview.warnings());
    assert!(preview
        .warnings()
        .iter()
        .all(|w| !w.message.contains("future-secret-type")));

    let gh = &preview.items()[0];
    assert_eq!(gh.kind, ItemKind::Login);
    assert_eq!(gh.username, "octocat");
    assert_eq!(gh.password, " p@ss ");
    assert_eq!(gh.url, "https://github.com");
    assert_eq!(gh.custom_fields["Email"], "ada@example.test");
    assert_eq!(gh.custom_fields["URL 2"], "https://gist.github.com");
    assert_eq!(gh.custom_fields["URL 3"], "https://api.github.com");
    assert_eq!(gh.tags, ["Personal"]);
    assert_eq!(
        totp_code(gh.totp_secret.as_deref().unwrap(), 59).unwrap(),
        "287082"
    );

    let alias = &preview.items()[1];
    assert_eq!(alias.kind, ItemKind::Login);
    assert_eq!(alias.username, "shop@passmail.net");
    assert_eq!(alias.tags, ["Personal", "alias"]);

    let note = &preview.items()[2];
    assert_eq!(note.kind, ItemKind::SecureNote);
    assert!(note.password.is_empty());
    assert!(note.totp_secret.is_none());
    assert_eq!(note.notes, "plain body");
    assert_eq!(note.tags, ["Work"]);

    let card_item = &preview.items()[3];
    assert_eq!(card_item.kind, ItemKind::Card);
    assert_eq!(card_item.notes, "card memo");
    assert_eq!(card_item.custom_fields[card::CARDHOLDER], "Ada");
    assert_eq!(card_item.custom_fields[card::NUMBER], "4111111111111111");
    assert_eq!(card_item.custom_fields[card::BRAND], "Visa");
    assert_eq!(card_item.custom_fields[card::EXPIRY_MONTH], "12");
    assert_eq!(card_item.custom_fields[card::EXPIRY_YEAR], "2028");
    assert_eq!(card_item.custom_fields[card::SECURITY_CODE], "321");
    assert_eq!(card_item.custom_fields["PIN"], "0000");

    let id_item = &preview.items()[4];
    assert_eq!(id_item.kind, ItemKind::Identity);
    assert_eq!(id_item.notes, "id memo");
    assert_eq!(id_item.custom_fields[identity::FIRST_NAME], "Ada");
    assert_eq!(id_item.custom_fields[identity::LAST_NAME], "Lovelace");
    assert_eq!(id_item.custom_fields[identity::ADDRESS_1], "12 St James");
    assert_eq!(id_item.custom_fields[identity::PASSPORT_NUMBER], "P123");

    let wifi = &preview.items()[5];
    assert_eq!(wifi.kind, ItemKind::SecureNote);
    assert_eq!(wifi.notes, "router");
    assert_eq!(wifi.custom_fields["SSID"], "HomeNet");
    assert_eq!(wifi.custom_fields["Password"], "wpass");
    assert_eq!(wifi.custom_fields["Security"], "WPA2");
    assert_eq!(wifi.tags, ["Home"]);

    let broken = &preview.items()[6];
    assert_eq!(broken.kind, ItemKind::Card);
    assert_eq!(broken.notes, "{not-json");

    let dir = tempdir().unwrap();
    let (mut vault, _) = Vault::create(dir.path().join("vault.db"), "password").unwrap();
    let imported = vault.confirm_import(preview).unwrap();
    assert_eq!(imported.len(), 7);
}

#[test]
fn a_bitwarden_card_or_identity_comes_in_with_fields_named_for_people() {
    let bitwarden = br#"{"items": [
        {"type":3,"name":"Visa","card":{"cardholderName":"Owner","brand":"Visa","number":"4111111111111111","expMonth":"12","expYear":"2030","code":"123","added":"kept"}},
        {"type":4,"name":"Passport","identity":{"firstName":"Owner","passportNumber":"X1","postalCode":"12345"}}
    ]}"#;
    let preview = preview_import(ImportFormat::BitwardenJson, bitwarden).unwrap();
    let names = |index: usize| -> Vec<String> {
        preview.items()[index]
            .custom_fields
            .keys()
            .cloned()
            .collect()
    };
    assert_eq!(
        names(0),
        [
            "Brand",
            "Cardholder name",
            "Expiry month",
            "Expiry year",
            "Number",
            "Security code",
            "added"
        ]
    );
    assert_eq!(names(1), ["First name", "Passport number", "Postal code"]);
    assert_eq!(
        preview.items()[0].custom_fields["Number"],
        "4111111111111111"
    );
}

#[test]
fn a_card_is_changed_by_its_fields_and_listed_by_its_ending_and_brand() {
    use crate::card::{self, CardChange};

    let dir = tempdir().unwrap();
    let (mut vault, _) = Vault::create(dir.path().join("vault.db"), "initial password").unwrap();
    let mut item = Item::new("Everyday card");
    item.kind = crate::ItemKind::Card;
    item.custom_fields.insert("PIN hint".into(), "kept".into());
    CardChange {
        cardholder: Some("  Owner Name ".into()),
        number: Some("4111 1111-1111 1111".into()),
        expiry_month: Some("3".into()),
        expiry_year: Some("29".into()),
        security_code: Some("123".into()),
        brand: None,
    }
    .apply_to(&mut item);
    let fields = |item: &Item| -> Vec<(String, String)> {
        item.custom_fields
            .iter()
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect()
    };
    // Stored as the names the owner reads, the number without its spaces
    // and dashes, the month in two digits and the year in four, and the
    // brand its digits name; the field that is not the card's is kept.
    assert_eq!(
        fields(&item),
        [
            ("Brand", "Visa"),
            ("Cardholder name", "Owner Name"),
            ("Expiry month", "03"),
            ("Expiry year", "2029"),
            ("Number", "4111111111111111"),
            ("PIN hint", "kept"),
            ("Security code", "123"),
        ]
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
    );
    let id = item.id.clone();
    let first = vault.put(item).unwrap();
    let listed = vault.list().unwrap().remove(0);
    assert_eq!(
        (listed.card_ending.as_deref(), listed.brand.as_deref()),
        (Some("1111"), Some("Visa"))
    );
    assert!(!format!("{listed:?}").contains("1111"));

    // Nothing given keeps a field; an empty one removes it; a brand given
    // is the owner's, whatever the number says.
    let mut item = vault.get(&id).unwrap().item;
    CardChange {
        cardholder: None,
        number: Some("5555555555554444".into()),
        expiry_month: None,
        expiry_year: None,
        security_code: Some(String::new()),
        brand: Some("My bank's card".into()),
    }
    .apply_to(&mut item);
    assert_eq!(item.custom_fields[card::NUMBER], "5555555555554444");
    assert_eq!(item.custom_fields[card::BRAND], "My bank's card");
    assert_eq!(item.custom_fields[card::CARDHOLDER], "Owner Name");
    assert!(!item.custom_fields.contains_key(card::SECURITY_CODE));
    vault.update(item, &first.revision).unwrap();
    let listed = vault.list().unwrap().remove(0);
    assert_eq!(
        (listed.card_ending.as_deref(), listed.brand.as_deref()),
        (Some("4444"), Some("My bank's card"))
    );

    // A login's fields of the same names are not a card's.
    let mut login = login("Not a card");
    login
        .custom_fields
        .insert(card::NUMBER.into(), "4111111111111111".into());
    vault.put(login).unwrap();
    let listed = vault.search("Not a card").unwrap().remove(0);
    assert_eq!((listed.card_ending, listed.brand), (None, None));
}

#[test]
fn a_card_number_names_its_brand_and_its_check_digit_catches_a_slip() {
    use crate::card::{brand_of, ending, passes_check};

    for (number, brand) in [
        ("4111111111111111", Some("Visa")),
        ("378282246310005", Some("Amex")),
        ("5555555555554444", Some("Mastercard")),
        ("2223003122003222", Some("Mastercard")),
        ("6011111111111117", Some("Discover")),
        ("3530111333300000", Some("JCB")),
        ("36227206271667", Some("Diners Club")),
        ("6200000000000005", Some("UnionPay")),
        ("9999999999999995", None),
        ("4111", None),
        ("4111-1111-1111-111x", None),
    ] {
        assert_eq!(brand_of(number), brand, "{number}");
    }
    assert!(passes_check("4111 1111 1111 1111"));
    assert!(passes_check("378282246310005"));
    assert!(!passes_check("4111111111111112"));
    assert!(!passes_check("12345"));
    assert_eq!(ending("4111-1111-1111-1234").as_deref(), Some("1234"));
    // Too short for four digits to leave most of it unsaid.
    assert_eq!(ending("12345678"), None);
}

#[test]
fn oversized_import_rolls_back_every_item() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let (mut vault, _) = Vault::create(&path, "password").unwrap();
    let first = login("first");
    let mut oversized = login("oversized");
    oversized.notes = "x".repeat(16 * 1024 * 1024);
    assert!(matches!(
        vault.put_items_atomic(vec![first, oversized], Vec::new()),
        Err(Error::InvalidItem(_))
    ));
    assert!(vault.list().unwrap().is_empty());
}

#[test]
fn revisions_are_signed_by_the_local_device_and_forgeries_rejected() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let (mut vault, _) = Vault::create(&path, "password").unwrap();
    let device_id = vault.device_id().unwrap();
    vault.put(login("Signed")).unwrap();
    let wire = vault.encrypted_revisions().unwrap().remove(0);
    assert_eq!(wire.author_device_id, device_id);
    assert_eq!(wire.signature.len(), 64);

    let mut forged = wire.clone();
    forged.signature[0] ^= 1;
    assert!(matches!(
        vault.apply_encrypted_revision(forged),
        Err(Error::InvalidSignature)
    ));
    // The author is bound into the AEAD, so relabeling it cannot even
    // produce a revision that qualifies for quarantine.
    let mut unknown = wire.clone();
    unknown.author_device_id = [0xAA; 16];
    assert!(matches!(
        vault.apply_encrypted_revision(unknown),
        Err(Error::Crypto)
    ));
    assert!(vault.quarantined().unwrap().is_empty());
    let mut truncated = wire.clone();
    truncated.signature.pop();
    assert!(matches!(
        vault.apply_encrypted_revision(truncated),
        Err(Error::Crypto)
    ));
    // The untouched revision still replays idempotently.
    vault.apply_encrypted_revision(wire).unwrap();

    // The signing identity survives lock and reopen.
    vault.lock();
    drop(vault);
    let mut reopened = Vault::open(&path).unwrap();
    assert_eq!(reopened.device_id(), Some(device_id));
    reopened.unlock("password").unwrap();
    assert_eq!(reopened.list().unwrap().len(), 1);
}

#[test]
fn restored_vault_signs_as_a_new_device_and_unknown_authors_are_quarantined() {
    let dir = tempdir().unwrap();
    let original_path = dir.path().join("original.db");
    let backup_path = dir.path().join("vault.osmbak");
    let restored_path = dir.path().join("restored.db");
    let (mut original, recovery) = Vault::create(&original_path, "password").unwrap();
    let item = login("Shared");
    let item_id = item.id.clone();
    let first = original.put(item).unwrap();
    original.export_backup(&backup_path).unwrap();

    let mut restored =
        Vault::restore_backup(&backup_path, &restored_path, &recovery, "new password").unwrap();
    assert_ne!(restored.device_id(), original.device_id());
    // Revisions written by the source device still verify after restore.
    let mut changed = restored.get(&item_id).unwrap().item;
    changed.password = "edited on restored device".into();
    let second = restored.update(changed, &first.revision).unwrap();
    let edit = restored
        .encrypted_revisions()
        .unwrap()
        .into_iter()
        .find(|revision| revision.revision_id() == second.revision)
        .unwrap();
    assert_eq!(Some(edit.author_device_id), restored.device_id());

    // The original vault has never authorized the restored device, so the
    // edit is held, not merged.
    assert!(matches!(
        original.apply_encrypted_revision(edit.clone()),
        Err(Error::Quarantined)
    ));
    assert_eq!(original.quarantined().unwrap().len(), 1);
    original
        .authorize_device(
            restored.device_id().unwrap(),
            restored.device_public_key().unwrap(),
        )
        .unwrap();
    original.apply_encrypted_revision(edit).unwrap();
    // Once its author is authorized the exact signed revision applies and
    // the held copy is released.
    assert!(original.quarantined().unwrap().is_empty());
    assert_eq!(
        original.get(&item_id).unwrap().item.password,
        "edited on restored device"
    );
}

#[test]
fn tampered_device_authorization_fails_closed() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let (vault, _) = Vault::create(&path, "password").unwrap();
    drop(vault);
    let connection = Connection::open(&path).unwrap();
    connection
        .execute(
            "INSERT INTO devices(device_id,public_key,authorization) VALUES(?,?,?)",
            rusqlite::params![
                [7_u8; 16].as_slice(),
                [9_u8; 32].as_slice(),
                [0_u8; 32].as_slice()
            ],
        )
        .unwrap();
    drop(connection);
    let mut vault = Vault::open(&path).unwrap();
    assert!(matches!(vault.unlock("password"), Err(Error::Crypto)));
    assert!(!vault.is_unlocked());
}

const LEGACY_SCHEMA: &str = r#"
CREATE TABLE vault_meta (
    singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
    format_version INTEGER NOT NULL,
    vault_id BLOB NOT NULL, kdf_memory_kib INTEGER NOT NULL, kdf_iterations INTEGER NOT NULL,
    kdf_parallelism INTEGER NOT NULL, password_salt BLOB NOT NULL, password_nonce BLOB NOT NULL,
    password_wrapped_key BLOB NOT NULL, recovery_nonce BLOB NOT NULL, recovery_wrapped_key BLOB NOT NULL
) STRICT;
CREATE TABLE revisions (
    revision TEXT PRIMARY KEY, format_version INTEGER NOT NULL, vault_id BLOB NOT NULL,
    item_id TEXT NOT NULL, parent_revision TEXT, key_epoch INTEGER NOT NULL, nonce BLOB NOT NULL,
    ciphertext BLOB NOT NULL, tombstone INTEGER NOT NULL
) STRICT;
CREATE INDEX revisions_item_id ON revisions(item_id);
CREATE TRIGGER revisions_no_update BEFORE UPDATE ON revisions
BEGIN SELECT RAISE(ABORT, 'revisions are immutable'); END;
CREATE TRIGGER revisions_no_delete BEFORE DELETE ON revisions
BEGIN SELECT RAISE(ABORT, 'revisions are immutable'); END;
CREATE TABLE heads (
    item_id TEXT PRIMARY KEY, revision TEXT NOT NULL REFERENCES revisions(revision),
    tombstone INTEGER NOT NULL
) STRICT;
"#;

/// Writes a format 1 vault exactly as the pre-signing core did.
fn write_legacy_vault(path: &std::path::Path, password: &str, revisions: &[(&Item, bool)]) {
    let connection = Connection::open(path).unwrap();
    connection.execute_batch(LEGACY_SCHEMA).unwrap();
    let vault_id = random_array::<32>();
    let master = random_array::<32>();
    let salt = random_array::<16>();
    let nonce = random_array::<24>();
    let kdf = KdfConfig::default();
    let wrapped = encrypt(
        &derive_password_key(password, &salt, kdf).unwrap(),
        &nonce,
        &key_wrap_aad(&vault_id, b"password"),
        &master,
    )
    .unwrap();
    let recovery_nonce = random_array::<24>();
    let recovery_wrapped = encrypt(
        &random_array::<32>(),
        &recovery_nonce,
        &key_wrap_aad(&vault_id, b"recovery"),
        &master,
    )
    .unwrap();
    connection
        .execute(
            "INSERT INTO vault_meta VALUES (1,1,?,?,?,?,?,?,?,?,?)",
            rusqlite::params![
                vault_id.as_slice(),
                kdf.memory_kib,
                kdf.iterations,
                kdf.parallelism,
                salt.as_slice(),
                nonce.as_slice(),
                wrapped,
                recovery_nonce.as_slice(),
                recovery_wrapped
            ],
        )
        .unwrap();
    let mut heads = std::collections::BTreeMap::<String, String>::new();
    for (item, tombstone) in revisions {
        let parent = heads.get(&item.id).cloned();
        let aad = legacy_record_aad(&vault_id, &item.id, parent.as_deref(), 1, *tombstone);
        let plaintext = if *tombstone {
            Vec::new()
        } else {
            serde_json::to_vec(item).unwrap()
        };
        let nonce = random_array::<24>();
        let ciphertext = encrypt(&master, &nonce, &aad, &plaintext).unwrap();
        let id = legacy_revision_id(&aad, &nonce, &ciphertext);
        connection
            .execute(
                "INSERT INTO revisions VALUES (?,1,?,?,?,1,?,?,?)",
                rusqlite::params![
                    id,
                    vault_id.as_slice(),
                    item.id,
                    parent,
                    nonce.as_slice(),
                    ciphertext,
                    tombstone
                ],
            )
            .unwrap();
        connection
            .execute(
                "INSERT INTO heads VALUES (?,?,?) ON CONFLICT(item_id) DO UPDATE SET revision=excluded.revision,tombstone=excluded.tombstone",
                rusqlite::params![item.id, id, tombstone],
            )
            .unwrap();
        heads.insert(item.id.clone(), id);
    }
}

#[test]
fn legacy_vault_migrates_to_signed_revisions_on_first_unlock() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("legacy.db");
    let kept = login("Kept");
    let mut edited = kept.clone();
    edited.password = "second password".into();
    let removed = login("Removed");
    write_legacy_vault(
        &path,
        "password",
        &[
            (&kept, false),
            (&edited, false),
            (&removed, false),
            (&removed, true),
        ],
    );

    let mut vault = Vault::open(&path).unwrap();
    assert_eq!(vault.device_id(), None);
    assert!(matches!(vault.list(), Err(Error::Locked)));
    assert!(matches!(
        vault.unlock("wrong"),
        Err(Error::InvalidCredentials)
    ));
    vault.unlock("password").unwrap();
    let device_id = vault.device_id().unwrap();

    let current = vault.get(&kept.id).unwrap();
    assert_eq!(current.item.password, "second password");
    assert!(matches!(vault.get(&removed.id), Err(Error::NotFound)));
    let revisions = vault.encrypted_revisions().unwrap();
    assert_eq!(revisions.len(), 4);
    assert!(revisions
        .iter()
        .all(|revision| revision.format_version == 2 && revision.author_device_id == device_id));
    // History and ancestry survive: the edit still points at the original.
    let head = revisions
        .iter()
        .find(|revision| revision.revision_id() == current.revision)
        .unwrap();
    let parent = head.parents[0].as_str();
    assert!(revisions
        .iter()
        .any(|revision| revision.revision_id() == parent && revision.parents.is_empty()));

    // Writing continues from the migrated head, and the result persists.
    let mut next = current.item;
    next.title = "Kept after migration".into();
    vault.update(next, &current.revision).unwrap();
    drop(vault);
    let mut reopened = Vault::open(&path).unwrap();
    assert_eq!(reopened.device_id(), Some(device_id));
    reopened.unlock("password").unwrap();
    assert_eq!(
        reopened.get(&kept.id).unwrap().item.title,
        "Kept after migration"
    );
}

/// Two copies of one vault that each trust the other's device, sharing one
/// item at `base` revision. Returns (original, copy, item, base revision).
fn two_copies(dir: &std::path::Path) -> (Vault, Vault, Item, String) {
    let (mut first, second, item, base, _) = untrusted_copy(dir);
    first
        .authorize_device(
            second.device_id().unwrap(),
            second.device_public_key().unwrap(),
        )
        .unwrap();
    (first, second, item, base)
}

/// Like `two_copies`, but the original has not authorized the copy's device,
/// so the copy's revisions are unknown-author revisions to it. Also returns
/// the vault's recovery key.
fn untrusted_copy(dir: &std::path::Path) -> (Vault, Vault, Item, String, RecoveryKey) {
    let (mut first, recovery) = Vault::create(dir.join("a.db"), "password").unwrap();
    let item = login("Shared");
    let base = first.put(item.clone()).unwrap().revision;
    first.export_backup(dir.join("a.osmbak")).unwrap();
    let second = Vault::restore_backup(
        dir.join("a.osmbak"),
        dir.join("b.db"),
        &recovery,
        "password",
    )
    .unwrap();
    (first, second, item, base, recovery)
}

fn edit(vault: &mut Vault, item: &Item, base: &str, password: &str) -> crate::EncryptedRevision {
    let mut changed = item.clone();
    changed.password = password.into();
    let info = vault.update(changed, base).unwrap();
    wire(vault, &info.revision)
}

fn wire(vault: &Vault, revision: &str) -> crate::EncryptedRevision {
    vault
        .encrypted_revisions()
        .unwrap()
        .into_iter()
        .find(|candidate| candidate.revision_id() == revision)
        .unwrap()
}

fn head_set(vault: &Vault, item_id: &str) -> Vec<String> {
    vault
        .versions(item_id)
        .unwrap()
        .into_iter()
        .map(|version| version.revision)
        .collect()
}

#[test]
fn concurrent_edits_keep_both_heads_in_either_order_until_resolved() {
    let dir = tempdir().unwrap();
    let (mut a, mut b, item, base) = two_copies(dir.path());
    let from_a = edit(&mut a, &item, &base, "from A");
    let from_b = edit(&mut b, &item, &base, "from B");
    // Each copy receives the other's edit after its own: both orders.
    a.apply_encrypted_revision(from_b.clone()).unwrap();
    b.apply_encrypted_revision(from_a.clone()).unwrap();

    for vault in [&a, &b] {
        let shown = vault.get(&item.id).unwrap();
        assert!(shown.conflict);
        assert!(vault.list().unwrap()[0].conflict);
        let versions = vault.versions(&item.id).unwrap();
        assert_eq!(versions.len(), 2);
        let mut passwords: Vec<_> = versions
            .iter()
            .map(|version| version.item.as_ref().unwrap().password.clone())
            .collect();
        passwords.sort();
        assert_eq!(passwords, ["from A", "from B"]);
    }
    assert_eq!(head_set(&a, &item.id), head_set(&b, &item.id));
    // Both copies show the same version while conflicted.
    assert_eq!(
        a.get(&item.id).unwrap().revision,
        b.get(&item.id).unwrap().revision
    );

    let shown = a.get(&item.id).unwrap();
    assert!(matches!(
        a.update(shown.item.clone(), &shown.revision),
        Err(Error::Unresolved)
    ));
    assert!(matches!(
        a.delete(&item.id, &shown.revision),
        Err(Error::Unresolved)
    ));

    // The conflict survives a restart.
    drop(a);
    let mut a = Vault::open(dir.path().join("a.db")).unwrap();
    a.unlock("password").unwrap();
    assert!(a.get(&item.id).unwrap().conflict);

    let heads = head_set(&a, &item.id);
    let mut kept = item.clone();
    kept.password = "merged".into();
    let resolution = a.resolve(&item.id, Some(kept), &heads).unwrap();
    assert_eq!(resolution.parents, heads);
    let resolved = a.get(&item.id).unwrap();
    assert!(!resolved.conflict);
    assert_eq!(resolved.item.password, "merged");

    b.apply_encrypted_revision(wire(&a, &resolution.revision))
        .unwrap();
    assert_eq!(
        head_set(&b, &item.id),
        std::slice::from_ref(&resolution.revision)
    );
    // Replaying an already superseded revision is a no-op, not a new head.
    b.apply_encrypted_revision(from_a).unwrap();
    assert_eq!(head_set(&b, &item.id), [resolution.revision]);
    // Ordinary editing resumes after resolution.
    let current = b.get(&item.id).unwrap();
    b.update(current.item, &current.revision).unwrap();
}

#[test]
fn resolution_supersedes_only_the_named_heads() {
    let dir = tempdir().unwrap();
    let (mut a, mut b, item, base) = two_copies(dir.path());
    let from_a = edit(&mut a, &item, &base, "from A");
    let from_b = edit(&mut b, &item, &base, "from B");
    a.apply_encrypted_revision(from_b).unwrap();
    let reviewed = head_set(&a, &item.id);
    assert_eq!(reviewed.len(), 2);

    // A third concurrent edit arrives after the owner reviewed the conflict.
    let mut late_item = item.clone();
    late_item.password = "late".into();
    let late = b
        .seal_for_test(&late_item, vec![base.clone()], false)
        .unwrap();
    let late_id = late.revision_id();
    a.apply_encrypted_revision(late).unwrap();
    assert_eq!(head_set(&a, &item.id).len(), 3);

    let resolution = a.resolve(&item.id, Some(item.clone()), &reviewed).unwrap();
    let mut remaining = vec![resolution.revision.clone(), late_id];
    remaining.sort();
    assert_eq!(head_set(&a, &item.id), remaining);
    assert!(a.get(&item.id).unwrap().conflict);

    // A resolution naming a head that is no longer current is stale.
    assert!(matches!(
        a.resolve(&item.id, None, &[from_a.revision_id()]),
        Err(Error::Conflict { .. })
    ));
    assert!(matches!(
        a.resolve(&item.id, None, &[]),
        Err(Error::InvalidItem(_))
    ));
}

#[test]
fn delete_edit_race_keeps_the_edit_visible_until_resolved() {
    let dir = tempdir().unwrap();
    let (mut a, mut b, item, base) = two_copies(dir.path());
    let deleted = a.delete(&item.id, &base).unwrap();
    let deletion = wire(&a, &deleted.revision);
    let edited = edit(&mut b, &item, &base, "edited while deleted");
    a.apply_encrypted_revision(edited).unwrap();
    b.apply_encrypted_revision(deletion).unwrap();

    for vault in [&a, &b] {
        let shown = vault.get(&item.id).unwrap();
        assert!(shown.conflict);
        assert_eq!(shown.item.password, "edited while deleted");
        assert_eq!(vault.list().unwrap().len(), 1);
        assert_eq!(
            vault
                .versions(&item.id)
                .unwrap()
                .iter()
                .filter(|version| version.item.is_none())
                .count(),
            1
        );
    }

    let heads = head_set(&a, &item.id);
    let resolution = a.resolve(&item.id, None, &heads).unwrap();
    assert!(matches!(a.get(&item.id), Err(Error::NotFound)));
    assert!(a.list().unwrap().is_empty());
    b.apply_encrypted_revision(wire(&a, &resolution.revision))
        .unwrap();
    assert!(matches!(b.get(&item.id), Err(Error::NotFound)));
}

#[test]
fn invalid_ancestry_is_rejected_and_missing_parents_can_be_retried() {
    let dir = tempdir().unwrap();
    let (mut a, mut b, item, base) = two_copies(dir.path());
    let other = login("Other");
    let other_head = a.put(other.clone()).unwrap().revision;

    let cross = a.seal_for_test(&item, vec![other_head], false).unwrap();
    assert!(matches!(
        a.apply_encrypted_revision(cross),
        Err(Error::InvalidParent)
    ));
    let unknown = a.seal_for_test(&item, vec!["a".repeat(64)], false).unwrap();
    assert!(matches!(
        a.apply_encrypted_revision(unknown),
        Err(Error::MissingParent)
    ));
    for parents in [
        vec!["b".repeat(64), "a".repeat(64)],
        vec!["a".repeat(64), "a".repeat(64)],
        vec!["A".repeat(64)],
    ] {
        let malformed = a.seal_for_test(&item, parents, false).unwrap();
        assert!(matches!(
            a.apply_encrypted_revision(malformed),
            Err(Error::Crypto)
        ));
    }
    assert_eq!(head_set(&a, &item.id), std::slice::from_ref(&base));

    // A child that arrives before its parent is refused without side
    // effects and accepted once the parent has been applied.
    let first = edit(&mut a, &item, &base, "first");
    let second = edit(&mut a, &item, &first.revision_id(), "second");
    assert!(matches!(
        b.apply_encrypted_revision(second.clone()),
        Err(Error::MissingParent)
    ));
    assert_eq!(head_set(&b, &item.id), [base]);
    b.apply_encrypted_revision(first).unwrap();
    b.apply_encrypted_revision(second.clone()).unwrap();
    assert_eq!(head_set(&b, &item.id), [second.revision_id()]);
    assert_eq!(b.get(&item.id).unwrap().item.password, "second");
}

#[test]
fn single_head_vault_migrates_without_changing_signed_revisions() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("v2.db");
    let item = login("Before migration");
    let mut changed = item.clone();
    changed.password = "changed".into();
    Vault::create_format5(&path, "password", &[item.clone(), changed]).unwrap();
    // Revision IDs and ciphertext are readable without unlocking.
    let before = {
        let vault = Vault::open(&path).unwrap();
        vault
            .revisions_by_id(&vault.revision_ids().unwrap())
            .unwrap()
    };
    let second = before[1].revision_id();

    // Rebuild the format 2 layout: single parent column, one head per item.
    let connection = Connection::open(&path).unwrap();
    connection
        .execute_batch(
            "DROP TRIGGER epoch_keys_no_update; DROP TRIGGER epoch_keys_no_delete;
             DROP TABLE epoch_keys;
             DROP TRIGGER quarantine_no_update; DROP TABLE quarantine;
             DROP TRIGGER ingress_no_update; DROP TABLE ingress;
             DROP TRIGGER revisions_no_update; DROP TRIGGER revisions_no_delete;
             DROP INDEX revisions_item_id; DROP INDEX heads_item_id;
             ALTER TABLE heads RENAME TO multi_heads;
             ALTER TABLE revisions RENAME TO multi_revisions;
             CREATE TABLE revisions (
                 revision TEXT PRIMARY KEY, format_version INTEGER NOT NULL, vault_id BLOB NOT NULL,
                 item_id TEXT NOT NULL, parent_revision TEXT, key_epoch INTEGER NOT NULL,
                 author_device_id BLOB NOT NULL REFERENCES devices(device_id), nonce BLOB NOT NULL,
                 ciphertext BLOB NOT NULL, tombstone INTEGER NOT NULL, signature BLOB NOT NULL
             ) STRICT;
             CREATE INDEX revisions_item_id ON revisions(item_id);
             CREATE TRIGGER revisions_no_update BEFORE UPDATE ON revisions
             BEGIN SELECT RAISE(ABORT, 'revisions are immutable'); END;
             CREATE TRIGGER revisions_no_delete BEFORE DELETE ON revisions
             BEGIN SELECT RAISE(ABORT, 'revisions are immutable'); END;
             INSERT INTO revisions SELECT revision,format_version,vault_id,item_id,NULLIF(parents,''),
                 key_epoch,author_device_id,nonce,ciphertext,tombstone,signature
                 FROM multi_revisions ORDER BY rowid;
             CREATE TABLE heads (
                 item_id TEXT PRIMARY KEY, revision TEXT NOT NULL REFERENCES revisions(revision),
                 tombstone INTEGER NOT NULL
             ) STRICT;
             INSERT INTO heads SELECT item_id,revision,tombstone FROM multi_heads;
             DROP TABLE multi_heads; DROP TABLE multi_revisions;
             UPDATE vault_meta SET format_version=2;",
        )
        .unwrap();
    drop(connection);

    let mut migrated = Vault::open(&path).unwrap();
    assert!(migrated.device_id().is_some());
    migrated.unlock("password").unwrap();
    // Signed bytes, and therefore revision IDs, are unchanged.
    assert_eq!(migrated.encrypted_revisions().unwrap(), before);
    let current = migrated.get(&item.id).unwrap();
    assert_eq!(current.revision, second);
    assert!(!current.conflict);
    migrated.update(current.item, &current.revision).unwrap();
    // The chained 2 -> 3 -> 4 -> 5 -> 7 migration created the quarantine.
    assert!(migrated.quarantined().unwrap().is_empty());
    drop(migrated);
    let version: u32 = Connection::open(&path)
        .unwrap()
        .query_row("SELECT format_version FROM vault_meta", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(version, 8);
}

#[test]
fn unknown_author_revisions_are_held_not_merged() {
    let dir = tempdir().unwrap();
    let (mut a, mut b, item, base, _) = untrusted_copy(dir.path());
    let foreign = edit(&mut b, &item, &base, "from unknown device");
    let foreign_id = foreign.revision_id();

    assert!(matches!(
        a.apply_encrypted_revision(foreign.clone()),
        Err(Error::Quarantined)
    ));
    // Nothing is materialized: heads, content, and history are untouched.
    assert_eq!(head_set(&a, &item.id), std::slice::from_ref(&base));
    assert_eq!(a.get(&item.id).unwrap().item.password, item.password);
    assert!(a
        .encrypted_revisions()
        .unwrap()
        .iter()
        .all(|revision| revision.revision_id() != foreign_id));

    let held = a.quarantined().unwrap();
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].revision, foreign_id);
    assert_eq!(Some(held[0].author_device_id), b.device_id());
    assert_eq!(held[0].parents, std::slice::from_ref(&base));
    assert_eq!(
        held[0].item.as_ref().unwrap().password,
        "from unknown device"
    );

    // Replays are deduplicated and the hold survives a restart.
    assert!(matches!(
        a.apply_encrypted_revision(foreign),
        Err(Error::Quarantined)
    ));
    drop(a);
    let mut a = Vault::open(dir.path().join("a.db")).unwrap();
    a.unlock("password").unwrap();
    assert_eq!(a.quarantined().unwrap().len(), 1);

    // Ciphertext the vault key did not produce is rejected, not held.
    let head = b.get(&item.id).unwrap().revision;
    let mut forged = edit(&mut b, &item, &head, "x");
    forged.ciphertext[0] ^= 1;
    assert!(matches!(
        a.apply_encrypted_revision(forged),
        Err(Error::Crypto)
    ));
    assert_eq!(a.quarantined().unwrap().len(), 1);
}

#[test]
fn accepting_reauthors_content_and_never_overrides_local_edits() {
    let dir = tempdir().unwrap();
    let (mut a, mut b, item, base, _) = untrusted_copy(dir.path());
    let foreign = edit(&mut b, &item, &base, "from unknown device");
    let foreign_id = foreign.revision_id();
    assert!(matches!(
        a.apply_encrypted_revision(foreign),
        Err(Error::Quarantined)
    ));
    // A local edit made while the foreign one is held.
    edit(&mut a, &item, &base, "local edit");

    let accepted = a.accept_quarantined(&foreign_id).unwrap();
    assert_eq!(accepted.parents, [base]);
    assert_ne!(accepted.revision, foreign_id);
    let reauthored = wire(&a, &accepted.revision);
    assert_eq!(Some(reauthored.author_device_id), a.device_id());
    assert!(a.quarantined().unwrap().is_empty());
    assert!(a
        .encrypted_revisions()
        .unwrap()
        .iter()
        .all(|revision| Some(revision.author_device_id) != b.device_id()));

    // Accepted content joins as a concurrent head; the owner still decides.
    assert!(a.get(&item.id).unwrap().conflict);
    let mut passwords: Vec<_> = a
        .versions(&item.id)
        .unwrap()
        .into_iter()
        .map(|version| version.item.unwrap().password.clone())
        .collect();
    passwords.sort();
    assert_eq!(passwords, ["from unknown device", "local edit"]);
    assert!(matches!(
        a.accept_quarantined(&foreign_id),
        Err(Error::NotFound)
    ));
}

#[test]
fn discard_and_missing_parents_leave_the_vault_unchanged() {
    let dir = tempdir().unwrap();
    let (mut a, mut b, item, base, _) = untrusted_copy(dir.path());
    let first = edit(&mut b, &item, &base, "first");
    let second = edit(&mut b, &item, &first.revision_id(), "second");

    // A held child whose parent never arrived cannot be accepted yet.
    assert!(matches!(
        a.apply_encrypted_revision(second.clone()),
        Err(Error::Quarantined)
    ));
    assert!(matches!(
        a.accept_quarantined(&second.revision_id()),
        Err(Error::MissingParent)
    ));
    assert_eq!(a.quarantined().unwrap().len(), 1);
    assert_eq!(head_set(&a, &item.id), [base]);

    a.discard_quarantined(&second.revision_id()).unwrap();
    assert!(a.quarantined().unwrap().is_empty());
    assert!(matches!(
        a.discard_quarantined(&second.revision_id()),
        Err(Error::NotFound)
    ));
    // A discarded revision received again is held again, not dropped.
    assert!(matches!(
        a.apply_encrypted_revision(second),
        Err(Error::Quarantined)
    ));
    assert_eq!(a.quarantined().unwrap().len(), 1);
}

#[test]
fn held_revisions_survive_backup_and_restore() {
    let dir = tempdir().unwrap();
    let (mut a, mut b, item, base, recovery) = untrusted_copy(dir.path());
    let foreign = edit(&mut b, &item, &base, "held through backup");
    let foreign_id = foreign.revision_id();
    assert!(matches!(
        a.apply_encrypted_revision(foreign),
        Err(Error::Quarantined)
    ));
    let backup_path = dir.path().join("with-quarantine.osmbak");
    a.export_backup(&backup_path).unwrap();

    let restored = Vault::restore_backup(
        &backup_path,
        dir.path().join("restored.db"),
        &recovery,
        "password",
    )
    .unwrap();
    // The hold is carried over, still unmerged, and still reviewable.
    let held = restored.quarantined().unwrap();
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].revision, foreign_id);
    assert_eq!(head_set(&restored, &item.id), [base]);
}

/// A held revision whose known author's signature does not verify, as
/// one held from a device this vault did not know yet and kept once it
/// did, is no part of the vault: the backup still restores, without it,
/// and its check counts only what a restore holds.
#[test]
fn a_held_revision_that_fails_its_signature_does_not_stop_a_restore() {
    let dir = tempdir().unwrap();
    let (mut a, mut b, item, base, recovery) = untrusted_copy(dir.path());
    let mut forged = edit(&mut b, &item, &base, "held, then known to be forged");
    forged.signature[0] ^= 1;
    assert!(matches!(
        a.apply_encrypted_revision(forged),
        Err(Error::Quarantined)
    ));
    authorize(&mut a, &b);
    a.retry_quarantined().unwrap();
    assert_eq!(a.quarantined().unwrap().len(), 1);
    let backup_path = dir.path().join("with-forged.osmbak");
    a.export_backup(&backup_path).unwrap();
    assert_eq!(a.check_backup(&backup_path).unwrap().held, 0);

    let restored = Vault::restore_backup(
        &backup_path,
        dir.path().join("restored.db"),
        &recovery,
        "password",
    )
    .unwrap();
    assert!(restored.quarantined().unwrap().is_empty());
    assert_eq!(head_set(&restored, &item.id), [base]);
}

/// Copies the vault's first revision into `table` of its file `rows`
/// times under made-up IDs from `first` on, with `vault_id` and
/// `signature` as given in SQL.
fn plant(
    path: &std::path::Path,
    table: &str,
    (first, rows): (usize, usize),
    vault_id: &str,
    signature: &str,
) {
    Connection::open(path)
        .unwrap()
        .execute(
            &format!(
                "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < {rows})
                 INSERT INTO {table}(revision, format_version, vault_id, item_id, parents, key_epoch,
                                     author_device_id, nonce, ciphertext, tombstone, signature)
                 SELECT printf('%064x', {first} + i), r.format_version, {vault_id}, r.item_id, r.parents,
                        r.key_epoch, r.author_device_id, r.nonce, r.ciphertext, r.tombstone, {signature}
                 FROM n, (SELECT * FROM revisions ORDER BY rowid LIMIT 1) r"
            ),
            [],
        )
        .unwrap();
}

/// A held row of another vault, or more held rows than a vault holds, as
/// a writer of the file can leave in its unsealed `quarantine` table: the
/// backup restores, without them.
#[test]
fn held_rows_a_vault_cannot_hold_do_not_stop_a_restore() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("a.db");
    let (mut a, recovery) = Vault::create(&path, "password").unwrap();
    let kept = a.put(login("Kept")).unwrap();
    drop(a);
    plant(&path, "quarantine", (0, 1), "zeroblob(32)", "r.signature");
    // Past the bound on what is held (10,000 revisions), each signed by no one.
    plant(
        &path,
        "quarantine",
        (1, 10_001),
        "r.vault_id",
        "zeroblob(64)",
    );
    let a = reopened(&path, "password");
    let backup_path = dir.path().join("planted.osmbak");
    a.export_backup(&backup_path).unwrap();
    assert_eq!(a.check_backup(&backup_path).unwrap().held, 0);

    let restored = Vault::restore_backup(
        &backup_path,
        dir.path().join("restored.db"),
        &recovery,
        "password",
    )
    .unwrap();
    assert!(restored.quarantined().unwrap().is_empty());
    assert_eq!(restored.get(&kept.item_id).unwrap().revision, kept.revision);
}

/// A revision in the file whose signature does not verify, as a writer of
/// the file can add, is said at the next unlock; a backup made once the
/// owner confirmed it would not restore, and its check says so.
#[test]
fn the_check_of_a_backup_refuses_a_revision_a_restore_would_refuse() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("a.db");
    let (mut a, _) = Vault::create(&path, "password").unwrap();
    a.put(login("Kept")).unwrap();
    let mut forged = a.encrypted_revisions().unwrap().remove(0);
    let original = forged.revision_id();
    forged.signature[0] ^= 1;
    drop(a);
    Connection::open(&path)
        .unwrap()
        .execute(
            "INSERT INTO revisions(revision, format_version, vault_id, item_id, parents, key_epoch,
                                   author_device_id, nonce, ciphertext, tombstone, signature)
             SELECT ?1, format_version, vault_id, item_id, parents, key_epoch, author_device_id,
                    nonce, ciphertext, tombstone, ?2 FROM revisions WHERE revision = ?3",
            rusqlite::params![forged.revision_id(), forged.signature.to_vec(), original],
        )
        .unwrap();
    let mut a = reopened(&path, "password");
    assert!(a.rows_changed());
    a.confirm_rows_changed().unwrap();
    let backup_path = dir.path().join("forged.osmbak");
    a.export_backup(&backup_path).unwrap();
    assert!(matches!(
        a.check_backup(&backup_path),
        Err(Error::InvalidBackup(_))
    ));
}

/// A version taken out of the file and not brought back: a backup made
/// then holds a revision whose parent it lacks, which no restore takes,
/// and its check says so.
#[test]
fn the_check_of_a_backup_refuses_one_missing_a_version_its_revisions_build_on() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("a.db");
    let (mut a, _) = Vault::create(&path, "password").unwrap();
    let first = a.put(login("Edited")).unwrap();
    let mut item = a.get(&first.item_id).unwrap().item;
    item.notes = "second".into();
    a.update(item, &first.revision).unwrap();
    drop(a);
    crate::fixture_tests::take_out(
        &path,
        &format!("DELETE FROM revisions WHERE revision='{}'", first.revision),
    );
    let mut a = reopened(&path, "password");
    a.confirm_rows_changed().unwrap();
    let backup_path = dir.path().join("missing.osmbak");
    a.export_backup(&backup_path).unwrap();
    assert!(matches!(
        a.check_backup(&backup_path),
        Err(Error::InvalidBackup(_))
    ));
}

/// What a healthy vault holds beside its items passes the check of each
/// backup it makes and restores: its notes of backups made and of its
/// relay, and what a device removed since wrote before its removal, with
/// what it wrote after held.
#[test]
fn every_backup_of_a_vault_with_notes_and_a_removed_device_checks_and_restores() {
    let dir = tempdir().unwrap();
    let (mut a, recovery) = Vault::create(dir.path().join("a.db"), "password").unwrap();
    let item = login("Shared");
    let base = a.put(item.clone()).unwrap().revision;
    let mut r = join(dir.path(), "r.db", &a);
    authorize(&mut a, &r);
    deliver(&mut r, &a);
    let r1 = edit(&mut r, &item, &base, "r1");
    a.apply_encrypted_revision(r1.clone()).unwrap();
    a.set_relay(Some("OSM-RELAY1-not-read-by-the-vault"))
        .unwrap();
    a.revoke_device(r.device_id().unwrap()).unwrap();
    let r2 = edit(&mut r, &item, &r1.revision_id(), "r2");
    assert!(matches!(
        a.apply_encrypted_revision(r2),
        Err(Error::Quarantined)
    ));

    for round in 0..2 {
        let backup_path = dir.path().join(format!("round-{round}.osmbak"));
        a.export_backup(&backup_path).unwrap();
        let check = a.check_backup(&backup_path).unwrap();
        assert_eq!((check.items, check.held), (1, 1));
        // As the desktop does after each backup it saves.
        a.note_backup().unwrap();

        let restored = Vault::restore_backup(
            &backup_path,
            dir.path().join(format!("restored-{round}.db")),
            &recovery,
            "password",
        )
        .unwrap();
        assert_eq!(restored.get(&item.id).unwrap().item.password, "r1");
        assert_eq!(restored.quarantined().unwrap().len(), 1);
        assert_eq!(restored.last_backup().unwrap().is_some(), round > 0);
    }
}

/// A vault notes once that its devices keep a control plane: the note is
/// none of its items, deleted or not, and a vault started over from it
/// does not say so until it has one of its own.
#[test]
fn a_vault_notes_once_that_its_devices_keep_a_control_plane() {
    let dir = tempdir().unwrap();
    let (mut a, _) = Vault::create(dir.path().join("a.db"), "password").unwrap();
    a.put(login("Kept")).unwrap();
    assert!(!a.is_managed().unwrap());
    assert!(a.note_managed().unwrap());
    assert!(!a.note_managed().unwrap());
    assert!(a.is_managed().unwrap());
    // A note that says nothing, after it, does not take it back.
    a.note(crate::CONTROL_ID, b"").unwrap();
    assert!(a.is_managed().unwrap());
    assert_eq!(a.list().unwrap().len(), 1);
    assert!(a.deleted_items().unwrap().is_empty());
    assert!(matches!(
        a.delete(crate::CONTROL_ID, "0".repeat(64).as_str()),
        Err(Error::InvalidItem(_))
    ));
    let (fork, _, _) = a.fork(dir.path().join("fork.db"), "password").unwrap();
    assert!(!fork.is_managed().unwrap());
    assert_eq!(fork.list().unwrap().len(), 1);
}

#[test]
fn locked_vault_stages_revisions_and_applies_them_on_unlock() {
    let dir = tempdir().unwrap();
    let (mut a, mut b, item, base) = two_copies(dir.path());
    let incoming = edit(&mut b, &item, &base, "sent while A was locked");
    let incoming_id = incoming.revision_id();
    drop(a);

    // Opened without a password: no key is available.
    let mut locked = Vault::open(dir.path().join("a.db")).unwrap();
    assert!(!locked.is_unlocked());
    assert_eq!(
        locked.stage_revision(incoming.clone()).unwrap(),
        crate::StageOutcome::Staged
    );
    assert_eq!(
        locked.stage_revision(incoming.clone()).unwrap(),
        crate::StageOutcome::Duplicate
    );
    assert_eq!(
        locked.staged_revision_ids().unwrap(),
        std::slice::from_ref(&incoming_id)
    );
    assert!(matches!(locked.get(&item.id), Err(Error::Locked)));
    assert!(matches!(locked.process_staged(), Err(Error::Locked)));
    // Staged, not accepted: the head set is unchanged.
    assert!(!locked.revision_ids().unwrap().contains(&incoming_id));
    drop(locked);

    // The staged revision survives a restart and is applied on unlock.
    a = Vault::open(dir.path().join("a.db")).unwrap();
    assert_eq!(a.staged_revision_ids().unwrap().len(), 1);
    a.unlock("password").unwrap();
    let report = a.process_staged().unwrap();
    assert_eq!((report.applied, report.pending, report.rejected), (1, 0, 0));
    assert_eq!(
        a.get(&item.id).unwrap().item.password,
        "sent while A was locked"
    );
    assert!(a.staged_revision_ids().unwrap().is_empty());
    // Once accepted it is a duplicate, not staged again.
    assert_eq!(
        a.stage_revision(incoming).unwrap(),
        crate::StageOutcome::Duplicate
    );
}

#[test]
fn a_staged_child_waits_for_its_parent_across_restarts() {
    let dir = tempdir().unwrap();
    let (mut a, mut b, item, base) = two_copies(dir.path());
    let first = edit(&mut b, &item, &base, "first");
    let second = edit(&mut b, &item, &first.revision_id(), "second");

    a.stage_revision(second.clone()).unwrap();
    assert_eq!(a.staged_missing_parents().unwrap(), [first.revision_id()]);
    let report = a.process_staged().unwrap();
    assert_eq!((report.applied, report.pending), (0, 1));
    drop(a);

    let mut a = Vault::open(dir.path().join("a.db")).unwrap();
    a.stage_revision(first).unwrap();
    assert!(a.staged_missing_parents().unwrap().is_empty());
    a.unlock("password").unwrap();
    // Arrival order was child first; processing repeats until both apply.
    let report = a.process_staged().unwrap();
    assert_eq!((report.applied, report.pending), (2, 0));
    assert_eq!(a.get(&item.id).unwrap().item.password, "second");
}

#[test]
fn staged_forgeries_are_discarded_and_valid_revisions_kept() {
    let dir = tempdir().unwrap();
    let (mut a, mut b, item, base) = two_copies(dir.path());
    let valid = edit(&mut b, &item, &base, "valid");
    let other = login("Other");
    let mut forged = b.seal_for_test(&other, Vec::new(), false).unwrap();
    forged.signature[0] ^= 1;

    // Staging checks shape only, so a bad signature is not noticed yet...
    a.lock();
    a.stage_revision(forged.clone()).unwrap();
    a.stage_revision(valid).unwrap();
    // ...but a malformed envelope is refused outright.
    let mut malformed = forged.clone();
    malformed.signature.pop();
    assert!(matches!(a.stage_revision(malformed), Err(Error::Crypto)));
    assert_eq!(a.staged_revision_ids().unwrap().len(), 2);

    a.unlock("password").unwrap();
    let report = a.process_staged().unwrap();
    assert_eq!((report.applied, report.rejected, report.pending), (1, 1, 0));
    assert!(matches!(
        report.first_rejection,
        Some(Error::InvalidSignature)
    ));
    assert!(a.staged_revision_ids().unwrap().is_empty());
    assert!(matches!(a.get(&other.id), Err(Error::NotFound)));
    assert_eq!(a.get(&item.id).unwrap().item.password, "valid");
}

#[test]
fn staged_revisions_from_unknown_devices_go_to_quarantine() {
    let dir = tempdir().unwrap();
    let (mut a, mut b, item, base, _) = untrusted_copy(dir.path());
    let foreign = edit(&mut b, &item, &base, "from unknown device");
    a.lock();
    a.stage_revision(foreign).unwrap();
    a.unlock("password").unwrap();
    let report = a.process_staged().unwrap();
    assert_eq!(
        (report.quarantined, report.applied, report.pending),
        (1, 0, 0)
    );
    assert_eq!(a.quarantined().unwrap().len(), 1);
    assert!(a.staged_revision_ids().unwrap().is_empty());
}

#[test]
fn a_format_4_vault_gains_the_ingress_queue_when_opened_locked() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("v4.db");
    let item = login("Before upgrade");
    Vault::create_format5(&path, "password", std::slice::from_ref(&item)).unwrap();
    let connection = Connection::open(&path).unwrap();
    connection
        .execute_batch(
            "DROP TRIGGER ingress_no_update; DROP TABLE ingress;
             UPDATE vault_meta SET format_version=4;",
        )
        .unwrap();
    drop(connection);
    let version = |path: &std::path::Path| -> u32 {
        Connection::open(path)
            .unwrap()
            .query_row("SELECT format_version FROM vault_meta", [], |row| {
                row.get(0)
            })
            .unwrap()
    };

    // Opening without a key adds the queue, so staging works while locked.
    let mut vault = Vault::open(&path).unwrap();
    assert_eq!(version(&path), 5);
    let stored = vault
        .revisions_by_id(&vault.revision_ids().unwrap())
        .unwrap()
        .remove(0);
    assert_eq!(
        vault.stage_revision(stored).unwrap(),
        crate::StageOutcome::Duplicate
    );
    // Re-rooting waits for a password unlock.
    vault.unlock("password").unwrap();
    assert_eq!(version(&path), 8);
    assert_eq!(vault.get(&item.id).unwrap().item.title, "Before upgrade");
}

#[test]
fn epochs_rotate_without_losing_history() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let (mut vault, _) = Vault::create(&path, "password").unwrap();
    let item = login("Rotated");
    let first = vault.put(item.clone()).unwrap();
    assert_eq!(vault.current_epoch(), 1);

    // A generated key is held but not used until activated.
    let (epoch, _) = vault.generate_epoch_key().unwrap();
    assert_eq!(epoch, 2);
    let mut changed = item.clone();
    changed.password = "still epoch 1".into();
    let second = vault.update(changed.clone(), &first.revision).unwrap();
    assert_eq!(wire(&vault, &second.revision).key_epoch, 1);

    vault.activate_epoch(2).unwrap();
    changed.password = "epoch 2".into();
    let third = vault.update(changed, &second.revision).unwrap();
    assert_eq!(wire(&vault, &third.revision).key_epoch, 2);
    assert!(matches!(
        vault.activate_epoch(1),
        Err(Error::Conflict { .. })
    ));
    assert!(matches!(
        vault.activate_epoch(3),
        Err(Error::MissingEpochKey)
    ));

    // Both epochs persist and stay readable.
    vault.lock();
    drop(vault);
    let mut vault = Vault::open(&path).unwrap();
    vault.unlock("password").unwrap();
    assert_eq!(vault.current_epoch(), 2);
    assert_eq!(vault.get(&item.id).unwrap().item.password, "epoch 2");
    assert_eq!(vault.encrypted_revisions().unwrap().len(), 3);
}

#[test]
fn revisions_under_an_epoch_this_device_lacks_wait_for_its_key() {
    let dir = tempdir().unwrap();
    let (mut a, mut b, item, base) = two_copies(dir.path());
    let (epoch, key) = a.generate_epoch_key().unwrap();
    a.activate_epoch(epoch).unwrap();
    let newer = edit(&mut a, &item, &base, "written under epoch 2");

    b.stage_revision(newer).unwrap();
    let report = b.process_staged().unwrap();
    assert_eq!((report.applied, report.pending, report.rejected), (0, 1, 0));

    // A different key for a known epoch is refused; the real one unblocks it.
    b.install_epoch_key(epoch, &key).unwrap();
    assert!(matches!(
        b.install_epoch_key(epoch, &[7; 32]),
        Err(Error::Crypto)
    ));
    let report = b.process_staged().unwrap();
    assert_eq!((report.applied, report.pending), (1, 0));
    assert_eq!(
        b.get(&item.id).unwrap().item.password,
        "written under epoch 2"
    );
}

/// Every key a joined device holds: its own root and its epoch keys.
fn keys_held(vault: &Vault) -> Vec<[u8; 32]> {
    let mut keys = vec![*vault.root_key_for_tests()];
    keys.extend(vault.epoch_keys().unwrap().into_iter().map(|(_, key)| *key));
    keys
}

#[test]
fn a_removed_device_cannot_read_later_epochs_from_a_leaked_file_or_backup() {
    let dir = tempdir().unwrap();
    let (mut a, recovery) = Vault::create(dir.path().join("a.db"), "password").unwrap();
    a.put(login("Before removal")).unwrap();
    let joined = Vault::join(
        dir.path().join("b.db"),
        "joined password",
        crate::PendingDevice::generate(),
        a.enrollment_material().unwrap(),
    )
    .unwrap();
    // The joined device got the epoch keys, not A's root key.
    assert!(!keys_held(&joined).contains(&*a.root_key_for_tests()));

    // A rotates without the joined device, then writes and backs up.
    let (epoch, _) = a.generate_epoch_key().unwrap();
    a.activate_epoch(epoch).unwrap();
    a.put(login("After removal")).unwrap();
    let backup = dir.path().join("after.osmbak");
    a.export_backup(&backup).unwrap();
    drop(a);

    // A's file wraps the new epoch key under A's root: nothing the joined
    // device holds opens it.
    let connection = Connection::open(dir.path().join("a.db")).unwrap();
    let (vault_id, nonce, wrapped): (Vec<u8>, Vec<u8>, Vec<u8>) = connection
        .query_row(
            "SELECT (SELECT vault_id FROM vault_meta), nonce, wrapped_key FROM epoch_keys WHERE epoch=2",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    let aad = crate::crypto::epoch_key_aad(&vault_id.try_into().unwrap(), 2);
    for key in keys_held(&joined) {
        assert!(
            crate::crypto::decrypt(&key, &nonce.clone().try_into().unwrap(), &aad, &wrapped)
                .is_err()
        );
    }
    // Neither do they open the newer backup; only the recovery key does.
    let envelope: serde_json::Value = serde_json::from_slice(&fs::read(&backup).unwrap()).unwrap();
    let wrapped_root =
        base64ct::Base64UrlUnpadded::decode_vec(envelope["recovery_wrapped_key"].as_str().unwrap())
            .unwrap();
    let root_nonce: [u8; 24] =
        base64ct::Base64UrlUnpadded::decode_vec(envelope["recovery_nonce"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
    let wrap_aad = key_wrap_aad(&joined.vault_id(), b"recovery");
    for key in keys_held(&joined) {
        assert!(crate::crypto::decrypt(&key, &root_nonce, &wrap_aad, &wrapped_root).is_err());
    }
    let restored = Vault::restore_backup(
        &backup,
        dir.path().join("restored.db"),
        &recovery,
        "restored password",
    )
    .unwrap();
    assert_eq!(restored.list().unwrap().len(), 2);
    assert_eq!(restored.current_epoch(), 2);
}

#[test]
fn a_joined_device_enables_recovery_only_with_the_right_key() {
    let dir = tempdir().unwrap();
    let (a, recovery) = Vault::create(dir.path().join("a.db"), "password").unwrap();
    let path = dir.path().join("b.db");
    let mut joined = Vault::join(
        &path,
        "joined password",
        crate::PendingDevice::generate(),
        a.enrollment_material().unwrap(),
    )
    .unwrap();
    assert!(!joined.recovery_enabled());
    assert!(matches!(
        joined.export_backup(dir.path().join("b.osmbak")),
        Err(Error::RecoveryNotEnabled)
    ));
    joined.lock();
    assert!(matches!(
        joined.unlock_with_recovery(&recovery),
        Err(Error::RecoveryNotEnabled)
    ));

    joined.unlock("joined password").unwrap();
    let (_, other_vaults_key) = Vault::create(dir.path().join("other.db"), "x").unwrap();
    assert!(matches!(
        joined.enable_recovery(&other_vaults_key),
        Err(Error::InvalidRecoveryKey)
    ));
    joined.enable_recovery(&recovery).unwrap();
    drop(joined);
    let mut reopened = Vault::open(&path).unwrap();
    reopened.unlock_with_recovery(&recovery).unwrap();
    reopened.export_backup(dir.path().join("b.osmbak")).unwrap();
}

#[test]
fn a_shared_key_vault_is_re_rooted_at_its_next_password_unlock() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("v5.db");
    let item = login("Kept through re-rooting");
    let recovery = Vault::create_format5(&path, "password", std::slice::from_ref(&item)).unwrap();
    let before = {
        let vault = Vault::open(&path).unwrap();
        vault
            .revisions_by_id(&vault.revision_ids().unwrap())
            .unwrap()
    };

    // Re-rooting needs the password, so recovery cannot do it.
    let mut vault = Vault::open(&path).unwrap();
    assert!(matches!(
        vault.unlock_with_recovery(&recovery),
        Err(Error::UpgradeRequiresPassword)
    ));
    assert!(!vault.is_unlocked());

    vault.unlock("password").unwrap();
    assert_eq!(
        vault.get(&item.id).unwrap().item.title,
        "Kept through re-rooting"
    );
    assert_eq!(vault.encrypted_revisions().unwrap(), before);
    // The old shared key is now epoch 1, distinct from the new root.
    let epochs = vault.epoch_keys().unwrap();
    assert_eq!(epochs.len(), 1);
    assert_ne!(*epochs[0].1, *vault.root_key_for_tests());
    // Recovery is re-enabled by entering the key, checked against the old
    // wrapper.
    assert!(!vault.recovery_enabled());
    let (_, wrong) = Vault::create(dir.path().join("other.db"), "x").unwrap();
    assert!(matches!(
        vault.enable_recovery(&wrong),
        Err(Error::InvalidRecoveryKey)
    ));
    vault.enable_recovery(&recovery).unwrap();
    vault.put(login("After re-rooting")).unwrap();
    drop(vault);

    let mut reopened = Vault::open(&path).unwrap();
    reopened.unlock_with_recovery(&recovery).unwrap();
    assert_eq!(reopened.list().unwrap().len(), 2);
    reopened.lock();
    reopened.unlock("password").unwrap();
}

/// A device joined from `from`'s current enrollment material.
fn join(dir: &std::path::Path, name: &str, from: &Vault) -> Vault {
    Vault::join(
        dir.join(name),
        "password",
        crate::PendingDevice::generate(),
        from.enrollment_material().unwrap(),
    )
    .unwrap()
}

/// Applies every revision `from` has accepted, parents first. Returns how
/// many were quarantined.
fn deliver(to: &mut Vault, from: &Vault) -> usize {
    let mut held = 0;
    for revision in from.encrypted_revisions().unwrap() {
        match to.apply_encrypted_revision(revision) {
            Ok(_) => {}
            Err(Error::Quarantined) => held += 1,
            Err(error) => panic!("{error}"),
        }
    }
    held
}

fn authorize(vault: &mut Vault, other: &Vault) {
    vault
        .authorize_device(
            other.device_id().unwrap(),
            other.device_public_key().unwrap(),
        )
        .unwrap();
}

#[test]
fn a_removed_devices_later_revisions_are_held_unless_a_member_builds_on_them() {
    let dir = tempdir().unwrap();
    let (mut a, _) = Vault::create(dir.path().join("a.db"), "password").unwrap();
    let item = login("Shared");
    let base = a.put(item.clone()).unwrap().revision;
    let mut r = join(dir.path(), "r.db", &a);
    authorize(&mut a, &r);
    let mut b = join(dir.path(), "b.db", &a);
    authorize(&mut a, &b);
    authorize(&mut r, &b);
    deliver(&mut r, &a);
    deliver(&mut b, &a);

    // Before removal R's edit is accepted everywhere.
    let r1 = edit(&mut r, &item, &base, "r1");
    a.apply_encrypted_revision(r1.clone()).unwrap();
    b.apply_encrypted_revision(r1.clone()).unwrap();

    // A learns of the removal first. B accepts R's next edit before it does.
    let r_id = r.device_id().unwrap();
    assert!(a.revoke_device(r_id).unwrap());
    assert!(!a.revoke_device(r_id).unwrap());
    let r2 = edit(&mut r, &item, &r1.revision_id(), "r2");
    assert!(matches!(
        a.apply_encrypted_revision(r2.clone()),
        Err(Error::Quarantined)
    ));
    b.apply_encrypted_revision(r2.clone()).unwrap();
    b.revoke_device(r_id).unwrap();
    // A still reads what R wrote before removal.
    assert_eq!(a.get(&item.id).unwrap().item.password, "r1");

    // B builds on r2, which vouches for it: A accepts both, as-is.
    let b1 = edit(&mut b, &item, &r2.revision_id(), "b1");
    a.apply_encrypted_revision(b1.clone()).unwrap();
    assert_eq!(head_set(&a, &item.id), vec![b1.revision_id()]);
    assert!(a.quarantined().unwrap().is_empty());
    assert!(a.encrypted_revisions().unwrap().contains(&r2));

    // Nobody builds on R's later edit, so it stays held, also after a
    // restart.
    let r3 = edit(&mut r, &item, &r2.revision_id(), "r3");
    drop(a);
    let mut a = Vault::open(dir.path().join("a.db")).unwrap();
    a.unlock("password").unwrap();
    assert_eq!(a.revoked_devices().unwrap(), vec![r_id]);
    assert!(matches!(
        a.apply_encrypted_revision(r3),
        Err(Error::Quarantined)
    ));
    assert_eq!(a.quarantined().unwrap().len(), 1);
    assert_eq!(a.get(&item.id).unwrap().item.password, "b1");

    assert!(matches!(
        a.revoke_device(a.device_id().unwrap()),
        Err(Error::InvalidDevice(_))
    ));
    assert!(matches!(
        a.revoke_device([9; 16]),
        Err(Error::InvalidDevice(_))
    ));
}

#[test]
fn endorsing_a_removed_devices_heads_keeps_them_for_devices_that_join_later() {
    let dir = tempdir().unwrap();
    let (mut a, _) = Vault::create(dir.path().join("a.db"), "password").unwrap();
    let item = login("Shared");
    let base = a.put(item.clone()).unwrap().revision;
    let mut r = join(dir.path(), "r.db", &a);
    authorize(&mut a, &r);
    deliver(&mut r, &a);
    let r1 = edit(&mut r, &item, &base, "r1");
    a.apply_encrypted_revision(r1.clone()).unwrap();
    let deleted = a.put(login("Deleted by R")).unwrap();
    deliver(&mut r, &a);
    let tombstone = r.delete(&deleted.item_id, &deleted.revision).unwrap();
    a.apply_encrypted_revision(wire(&r, &tombstone.revision))
        .unwrap();

    a.revoke_device(r.device_id().unwrap()).unwrap();
    let endorsed = a.endorse_heads_of(r.device_id().unwrap()).unwrap();
    assert_eq!(endorsed.len(), 2);
    assert_eq!(endorsed[0].parents, vec![r1.revision_id()]);
    // Endorsed heads are no longer R's, so a second call does nothing.
    assert!(a
        .endorse_heads_of(r.device_id().unwrap())
        .unwrap()
        .is_empty());
    assert_eq!(a.get(&item.id).unwrap().item.password, "r1");
    assert!(matches!(a.get(&deleted.item_id), Err(Error::NotFound)));

    // A device joining now treats R as removed, yet ends up with A's view:
    // each held revision of R's is released by A's endorsement.
    let mut joined = join(dir.path(), "j.db", &a);
    assert_eq!(
        joined.revoked_devices().unwrap(),
        vec![r.device_id().unwrap()]
    );
    assert_eq!(deliver(&mut joined, &a), 2);
    assert!(joined.quarantined().unwrap().is_empty());
    for id in [&item.id, &deleted.item_id] {
        assert_eq!(head_set(&joined, id), head_set(&a, id));
    }
    assert_eq!(joined.get(&item.id).unwrap().item.password, "r1");
}

#[test]
fn the_owners_decision_on_a_removed_devices_revision_settles_it_on_every_device() {
    let dir = tempdir().unwrap();
    let (mut a, _) = Vault::create(dir.path().join("a.db"), "password").unwrap();
    let item = login("Shared");
    let base = a.put(item.clone()).unwrap().revision;
    let mut r = join(dir.path(), "r.db", &a);
    authorize(&mut a, &r);
    // `late` hears of the removal last and takes R's edits in until then;
    // `held` knows of it from the start, as A does.
    let mut late = join(dir.path(), "late.db", &a);
    authorize(&mut a, &late);
    let mut held = join(dir.path(), "held.db", &a);
    authorize(&mut a, &held);
    for vault in [&mut r, &mut late, &mut held] {
        deliver(vault, &a);
    }
    let r_id = r.device_id().unwrap();
    a.revoke_device(r_id).unwrap();
    held.revoke_device(r_id).unwrap();
    let hold = |vault: &mut Vault, revision: &crate::EncryptedRevision| {
        assert!(matches!(
            vault.apply_encrypted_revision(revision.clone()),
            Err(Error::Quarantined)
        ));
    };

    // Kept: A writes a revision on top of R's, which then joins the history
    // as R signed it.
    let r1 = edit(&mut r, &item, &base, "r1");
    hold(&mut a, &r1);
    hold(&mut held, &r1);
    late.apply_encrypted_revision(r1.clone()).unwrap();
    assert!(a.quarantined().unwrap()[0].known_author);
    let kept = a.accept_quarantined(&r1.revision_id()).unwrap();
    assert_eq!(kept.parents, [r1.revision_id()]);
    assert_eq!(
        Some(wire(&a, &kept.revision).author_device_id),
        a.device_id()
    );
    assert!(a.quarantined().unwrap().is_empty());
    assert!(a.encrypted_revisions().unwrap().contains(&r1));
    assert_eq!(a.get(&item.id).unwrap().item.password, "r1");
    // The device that had taken it in sees no conflict, the one holding it
    // lets it go, and receiving it again holds nothing.
    for vault in [&mut late, &mut held] {
        deliver(vault, &a);
        assert!(vault.quarantined().unwrap().is_empty());
        assert_eq!(
            head_set(vault, &item.id),
            std::slice::from_ref(&kept.revision)
        );
    }
    a.apply_encrypted_revision(r1.clone()).unwrap();
    assert!(a.quarantined().unwrap().is_empty());

    // Rejected: A keeps what it has and supersedes R's revision, also where
    // it had been taken in and had become a second version.
    let r2 = edit(&mut r, &item, &r1.revision_id(), "r2");
    hold(&mut a, &r2);
    hold(&mut held, &r2);
    late.apply_encrypted_revision(r2.clone()).unwrap();
    assert!(late.get(&item.id).unwrap().conflict);
    let rejected = a.discard_quarantined(&r2.revision_id()).unwrap().unwrap();
    let mut both = vec![kept.revision.clone(), r2.revision_id()];
    both.sort();
    assert_eq!(rejected.parents, both);
    for vault in [&mut late, &mut held] {
        deliver(vault, &a);
    }
    for vault in [&a, &late, &held] {
        assert!(vault.quarantined().unwrap().is_empty());
        assert_eq!(
            head_set(vault, &item.id),
            std::slice::from_ref(&rejected.revision)
        );
        assert_eq!(vault.get(&item.id).unwrap().item.password, "r1");
    }

    // An item R created after its removal is deleted by rejecting it.
    let created = r.put(login("Made after removal")).unwrap();
    let new_item = wire(&r, &created.revision);
    hold(&mut a, &new_item);
    late.apply_encrypted_revision(new_item).unwrap();
    assert!(late.get(&created.item_id).is_ok());
    let deletion = a.discard_quarantined(&created.revision).unwrap().unwrap();
    assert_eq!(deletion.parents, std::slice::from_ref(&created.revision));
    deliver(&mut late, &a);
    for vault in [&a, &late] {
        assert!(matches!(vault.get(&created.item_id), Err(Error::NotFound)));
    }

    // While the item has conflicting versions here there is no one version
    // to keep: the revision stays held until they are resolved.
    let head = a.get(&item.id).unwrap().revision;
    let r3 = edit(&mut r, &item, &r2.revision_id(), "r3");
    hold(&mut a, &r3);
    edit(&mut a, &item, &head, "from A");
    let concurrent = edit(&mut late, &item, &head, "from late");
    a.apply_encrypted_revision(concurrent).unwrap();
    assert!(matches!(
        a.discard_quarantined(&r3.revision_id()),
        Err(Error::Unresolved)
    ));
    assert_eq!(a.quarantined().unwrap().len(), 1);
    // Keeping it adds a version to that conflict without replacing any.
    a.accept_quarantined(&r3.revision_id()).unwrap();
    assert_eq!(a.versions(&item.id).unwrap().len(), 3);
    assert!(a.quarantined().unwrap().is_empty());
}

#[test]
fn a_new_recovery_key_is_kept_until_the_owner_confirms_storing_it() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("a.db");
    let (mut vault, recovery) = Vault::create(&path, "password").unwrap();
    assert!(vault.unconfirmed_recovery_key().unwrap().is_none());
    vault.confirm_recovery_key_stored().unwrap();

    // Only this vault's own recovery key is kept.
    let (_, other) = Vault::create(dir.path().join("b.db"), "password").unwrap();
    assert!(matches!(
        vault.keep_recovery_key_until_confirmed(&other),
        Err(Error::InvalidRecoveryKey)
    ));
    assert!(vault.unconfirmed_recovery_key().unwrap().is_none());
    vault.keep_recovery_key_until_confirmed(&recovery).unwrap();

    // It survives a restart, is readable only while unlocked, and is not
    // in the file as it is.
    drop(vault);
    let stored: Vec<u8> = ["a.db", "a.db-wal"]
        .iter()
        .flat_map(|file| std::fs::read(dir.path().join(file)).unwrap_or_default())
        .collect();
    assert!(!stored
        .windows(recovery.expose().len())
        .any(|window| window == recovery.expose()));
    let mut vault = Vault::open(&path).unwrap();
    assert!(matches!(
        vault.unconfirmed_recovery_key(),
        Err(Error::Locked)
    ));
    vault.unlock("password").unwrap();
    let kept = vault.unconfirmed_recovery_key().unwrap().unwrap();
    assert_eq!(kept.to_string(), recovery.to_string());
    vault.lock();
    vault.unlock_with_recovery(&kept).unwrap();

    // Confirmed, it is gone for good.
    vault.confirm_recovery_key_stored().unwrap();
    assert!(vault.unconfirmed_recovery_key().unwrap().is_none());
    drop(vault);
    let mut vault = Vault::open(&path).unwrap();
    vault.unlock("password").unwrap();
    assert!(vault.unconfirmed_recovery_key().unwrap().is_none());

    // A fork has its own recovery key, kept in the fork.
    let (mut fork, fork_recovery, _) = vault.fork(dir.path().join("f.db"), "password").unwrap();
    assert!(matches!(
        fork.keep_recovery_key_until_confirmed(&recovery),
        Err(Error::InvalidRecoveryKey)
    ));
    fork.keep_recovery_key_until_confirmed(&fork_recovery)
        .unwrap();
    assert_eq!(
        fork.unconfirmed_recovery_key()
            .unwrap()
            .unwrap()
            .to_string(),
        fork_recovery.to_string()
    );
    assert!(vault.unconfirmed_recovery_key().unwrap().is_none());
}

#[test]
fn held_revisions_apply_once_their_author_is_authorized() {
    let dir = tempdir().unwrap();
    let (mut a, mut b, item, base, _) = untrusted_copy(dir.path());
    let foreign = edit(&mut b, &item, &base, "from B");
    assert!(matches!(
        a.apply_encrypted_revision(foreign.clone()),
        Err(Error::Quarantined)
    ));
    assert_eq!(a.retry_quarantined().unwrap(), 0);
    authorize(&mut a, &b);
    assert_eq!(a.retry_quarantined().unwrap(), 1);
    assert!(a.quarantined().unwrap().is_empty());
    assert_eq!(head_set(&a, &item.id), vec![foreign.revision_id()]);
}

#[test]
fn a_write_fence_stops_writes_until_the_committed_epoch_is_active() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("a.db");
    let (mut vault, _) = Vault::create(&path, "password").unwrap();
    let item = login("Fenced");
    let first = vault.put(item.clone()).unwrap();
    vault.lock();
    drop(vault);

    // Committed membership moved on while this device was locked.
    let mut vault = Vault::open(&path).unwrap();
    vault.raise_write_fence(2).unwrap();
    vault.unlock("password").unwrap();
    assert_eq!(vault.write_fence(), 2);
    assert!(matches!(
        vault.put(login("Blocked")),
        Err(Error::EpochPending)
    ));
    assert!(matches!(
        vault.update(item.clone(), &first.revision),
        Err(Error::EpochPending)
    ));
    // Reading is unaffected.
    assert_eq!(vault.list().unwrap().len(), 1);

    let (epoch, _) = vault.generate_epoch_key().unwrap();
    vault.activate_epoch(epoch).unwrap();
    vault.put(login("Allowed")).unwrap();
    // The fence never moves back.
    vault.raise_write_fence(1).unwrap();
    assert_eq!(vault.write_fence(), 2);
    assert!(matches!(vault.raise_write_fence(0), Err(Error::Crypto)));
}

/// A device that accepted a revision under a later epoch than its own does
/// not write under the older one, which a removed device may still hold:
/// it waits until it uses the later epoch itself.
#[test]
fn a_device_that_accepted_a_later_epoch_does_not_write_under_its_older_one() {
    let dir = tempdir().unwrap();
    let (mut a, mut b, item, base) = two_copies(dir.path());
    let (epoch, key) = b.generate_epoch_key().unwrap();
    b.activate_epoch(epoch).unwrap();
    a.install_epoch_key(epoch, &key).unwrap();
    let later = edit(&mut b, &item, &base, "under the later epoch");
    assert_eq!(later.key_epoch, epoch);
    a.apply_encrypted_revision(later).unwrap();
    assert!(a.write_fence() < epoch);
    assert!(matches!(a.put(login("Older")), Err(Error::EpochPending)));
    a.activate_epoch(epoch).unwrap();
    a.put(login("Later")).unwrap();
}

/// A write that finds the file's seal broken while the vault is open, as
/// one taken off it outside the app, says so at once in the session that
/// made it, not only at the next unlock.
#[test]
fn a_write_that_finds_the_seal_broken_says_so_at_once() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("a.db");
    let (mut a, _) = Vault::create(&path, "password").unwrap();
    a.put(login("Kept")).unwrap();
    Connection::open(&path)
        .unwrap()
        .execute("UPDATE vault_meta SET row_seal = NULL", [])
        .unwrap();
    assert!(!a.rows_changed());
    a.put(login("Later")).unwrap();
    assert!(a.rows_changed());
}

#[test]
fn a_format_6_vault_gains_membership_fields_when_opened_locked() {
    // The frozen format 6 file: a newer vault set back to format 6 by hand
    // no longer unlocks, which is what format 8's signing key label is for.
    let (_dir, path) = crate::fixture_tests::copy_of(6);
    let password = "fixture password, not a secret";
    let version = |path: &std::path::Path| -> u32 {
        Connection::open(path)
            .unwrap()
            .query_row("SELECT format_version FROM vault_meta", [], |row| {
                row.get(0)
            })
            .unwrap()
    };

    // Without the key: the fence works at once.
    let mut vault = Vault::open(&path).unwrap();
    assert_eq!(version(&path), 7);
    vault.raise_write_fence(1).unwrap();
    // The recipient secret needs the root key, so it appears at unlock and
    // stays the same afterwards; the unlock also seals the vault (format 8).
    vault.unlock(password).unwrap();
    assert_eq!(version(&path), 8);
    assert!(!vault.rows_changed());
    let secret = vault.recipient_secret().unwrap();
    assert_eq!(vault.get("fixture-mail").unwrap().item.title, "Mail");
    vault.lock();
    assert!(matches!(vault.recipient_secret(), Err(Error::Locked)));
    vault.unlock(password).unwrap();
    assert_eq!(*vault.recipient_secret().unwrap(), *secret);
    drop(vault);
    let mut reopened = Vault::open(&path).unwrap();
    reopened.unlock(password).unwrap();
    assert_eq!(*reopened.recipient_secret().unwrap(), *secret);
    assert!(!reopened.rows_changed());
}

#[test]
fn joining_keeps_the_pending_recipient_secret_and_backups_keep_revocations() {
    let dir = tempdir().unwrap();
    let (mut a, recovery) = Vault::create(dir.path().join("a.db"), "password").unwrap();
    let item = login("Shared");
    let base = a.put(item.clone()).unwrap().revision;
    let pending = crate::PendingDevice::generate();
    let secret = pending.recipient_secret();
    let mut r = Vault::join(
        dir.path().join("r.db"),
        "password",
        pending,
        a.enrollment_material().unwrap(),
    )
    .unwrap();
    assert_eq!(*r.recipient_secret().unwrap(), *secret);
    assert_ne!(*a.recipient_secret().unwrap(), *secret);
    authorize(&mut a, &r);
    deliver(&mut r, &a);
    let r1 = edit(&mut r, &item, &base, "r1");
    a.apply_encrypted_revision(r1.clone()).unwrap();
    a.revoke_device(r.device_id().unwrap()).unwrap();

    let backup = dir.path().join("a.osmbak");
    a.export_backup(&backup).unwrap();
    let mut restored = Vault::restore_backup(
        &backup,
        dir.path().join("restored.db"),
        &recovery,
        "password",
    )
    .unwrap();
    // R's accepted edit is restored as accepted; its later ones are held.
    assert_eq!(
        restored.revoked_devices().unwrap(),
        vec![r.device_id().unwrap()]
    );
    assert_eq!(restored.get(&item.id).unwrap().item.password, "r1");
    let r2 = edit(&mut r, &item, &r1.revision_id(), "r2");
    assert!(matches!(
        restored.apply_encrypted_revision(r2),
        Err(Error::Quarantined)
    ));
    // A restored vault is a new device with its own recipient secret.
    assert_ne!(
        *restored.recipient_secret().unwrap(),
        *a.recipient_secret().unwrap()
    );
}

#[test]
fn a_fork_starts_a_new_trust_domain_from_the_current_versions() {
    let dir = tempdir().unwrap();
    let (mut a, mut b, item, base, old_recovery) = untrusted_copy(dir.path());

    // The source has history, a deletion, a held revision, and a conflict.
    let kept = login("Kept");
    let first = a.put(kept.clone()).unwrap().revision;
    edit(&mut a, &kept, &first, "second version");
    let gone = login("Gone");
    let created = a.put(gone.clone()).unwrap().revision;
    a.delete(&gone.id, &created).unwrap();
    let unknown = b.put(login("From an unknown device")).unwrap().revision;
    assert!(matches!(
        a.apply_encrypted_revision(wire(&b, &unknown)),
        Err(Error::Quarantined)
    ));
    assert_eq!(a.quarantined().unwrap().len(), 1);
    a.authorize_device(b.device_id().unwrap(), b.device_public_key().unwrap())
        .unwrap();
    edit(&mut a, &item, &base, "from A");
    let from_b = edit(&mut b, &item, &base, "from B");
    a.apply_encrypted_revision(from_b).unwrap();
    assert!(a.get(&item.id).unwrap().conflict);
    let before = a.encrypted_revisions().unwrap();

    let path = dir.path().join("fork.db");
    let (mut fork, recovery, report) = a.fork(&path, "new password").unwrap();
    assert_eq!(
        report,
        crate::ForkReport {
            items: 2,
            conflicts: 1,
            held_left_behind: 1,
            staged_left_behind: 0,
        }
    );

    // Nothing of the old domain's identity or keys is reused.
    assert_ne!(fork.vault_id(), a.vault_id());
    assert_ne!(fork.device_id(), a.device_id());
    assert_ne!(fork.device_public_key(), a.device_public_key());
    assert_eq!(fork.current_epoch(), 1);
    assert_eq!(fork.epoch_keys().unwrap().len(), 1);
    assert!(keys_held(&a)
        .iter()
        .all(|key| !keys_held(&fork).contains(key)));
    assert_eq!(
        fork.authorized_devices().unwrap(),
        vec![(fork.device_id().unwrap(), fork.device_public_key().unwrap())]
    );

    // The current versions are there; history, the deletion, and the held
    // revision are not. The conflict is still a conflict.
    assert_eq!(fork.list().unwrap().len(), 2);
    assert_eq!(fork.get(&kept.id).unwrap().item.password, "second version");
    // Each keeps the time it was saved, not the fork's.
    let saved = a.history(&kept.id).unwrap()[0].saved_at;
    assert!(saved.is_some());
    assert_eq!(fork.history(&kept.id).unwrap()[0].saved_at, saved);
    assert!(matches!(fork.get(&gone.id), Err(Error::NotFound)));
    assert!(fork.quarantined().unwrap().is_empty());
    assert!(fork.get(&item.id).unwrap().conflict);
    let mut versions: Vec<String> = fork
        .versions(&item.id)
        .unwrap()
        .into_iter()
        .map(|version| version.item.unwrap().password.clone())
        .collect();
    versions.sort();
    assert_eq!(versions, ["from A", "from B"]);
    let revisions = fork.encrypted_revisions().unwrap();
    assert_eq!(revisions.len(), 3);
    for revision in &revisions {
        assert!(revision.parents.is_empty());
        assert_eq!(revision.vault_id, fork.vault_id());
        assert_eq!(Some(revision.author_device_id), fork.device_id());
    }
    // The owner resolves it in the new vault as in any other.
    let heads = head_set(&fork, &item.id);
    let keep = fork.versions(&item.id).unwrap().remove(0).item;
    fork.resolve(&item.id, keep, &heads).unwrap();
    assert!(!fork.get(&item.id).unwrap().conflict);

    // The two domains accept nothing from each other, verified or staged.
    assert!(a.apply_encrypted_revision(revisions[0].clone()).is_err());
    assert!(a.stage_revision(revisions[0].clone()).is_err());
    assert!(fork.apply_encrypted_revision(before[0].clone()).is_err());
    assert!(fork.stage_revision(before[0].clone()).is_err());

    // The source is untouched, and an existing file is never overwritten.
    assert_eq!(a.encrypted_revisions().unwrap(), before);
    assert_eq!(a.quarantined().unwrap().len(), 1);
    assert!(a.fork(&path, "new password").is_err());

    // The new vault has its own password and its own recovery key.
    drop(fork);
    let mut reopened = Vault::open(&path).unwrap();
    assert!(reopened.unlock("password").is_err());
    assert!(reopened.unlock_with_recovery(&old_recovery).is_err());
    reopened.unlock_with_recovery(&recovery).unwrap();
    reopened.lock();
    reopened.unlock("new password").unwrap();
    assert_eq!(reopened.list().unwrap().len(), 2);

    // A locked vault cannot be forked.
    a.lock();
    assert!(matches!(
        a.fork(dir.path().join("other.db"), "p"),
        Err(Error::Locked)
    ));
}

fn login_at(title: &str, address: &str) -> Item {
    let mut item = Item::new(title);
    item.username = format!("{title}@example.test");
    item.password = format!("{title} password");
    item.url = address.into();
    item.totp_secret = Some("JBSWY3DPEHPK3PXP".into());
    item
}

#[test]
fn a_login_is_released_only_for_the_exact_origin_of_its_address() {
    let dir = tempdir().unwrap();
    let (mut vault, _) = Vault::create(dir.path().join("vault.db"), "password").unwrap();
    let exact = login_at("exact", "https://example.com/login?next=home");
    let default_port = login_at("default-port", "https://EXAMPLE.com:443/");
    let others = [
        login_at("http", "http://example.com/login"),
        login_at("subdomain", "https://login.example.com/"),
        login_at("parent", "https://com/"),
        login_at("port", "https://example.com:8443/login"),
        login_at("lookalike", "https://example.com.evil.test/"),
        login_at("userinfo", "https://example.com@evil.test/"),
        login_at("no-scheme", "example.com/login"),
        login_at("no-address", ""),
    ];
    let mut note = login_at("note", "https://example.com/");
    note.kind = crate::ItemKind::SecureNote;
    for item in [&exact, &default_port, &note].into_iter().chain(&others) {
        vault.put(item.clone()).unwrap();
    }

    let origin = crate::Origin::parse("https://example.com").unwrap();
    let mut listed: Vec<String> = vault
        .logins_for_origin(&origin)
        .unwrap()
        .into_iter()
        .map(|item| item.title)
        .collect();
    listed.sort();
    assert_eq!(listed, ["default-port", "exact"]);

    let released = vault.credentials_for_origin(&exact.id, &origin).unwrap();
    assert_eq!(released.username, "exact@example.test");
    assert_eq!(released.password, "exact password");
    assert_eq!(format!("{released:?}"), "FillCredentials([REDACTED])");
    assert!(vault
        .credentials_for_origin(&default_port.id, &origin)
        .is_ok());

    // Asking for another item by its ID does not get around the origin.
    for item in others.iter().chain([&note]) {
        assert!(
            matches!(
                vault.credentials_for_origin(&item.id, &origin),
                Err(Error::OriginMismatch)
            ),
            "{}",
            item.title
        );
    }
    // Each of the other addresses is its own origin, or none.
    let port = crate::Origin::parse("https://example.com:8443").unwrap();
    assert_eq!(vault.logins_for_origin(&port).unwrap().len(), 1);
    assert!(matches!(
        vault.credentials_for_origin(&exact.id, &port),
        Err(Error::OriginMismatch)
    ));
    let subdomain = crate::Origin::parse("https://login.example.com").unwrap();
    assert_eq!(vault.logins_for_origin(&subdomain).unwrap().len(), 1);
    let elsewhere = crate::Origin::parse("https://evil.test").unwrap();
    // The address with a user name in front of another host has no origin.
    assert!(vault.logins_for_origin(&elsewhere).unwrap().is_empty());

    assert!(matches!(
        vault.credentials_for_origin("missing", &origin),
        Err(Error::NotFound)
    ));
    // A deleted login is released to no page.
    let revision = vault.get(&exact.id).unwrap().revision;
    vault.delete(&exact.id, &revision).unwrap();
    assert!(matches!(
        vault.credentials_for_origin(&exact.id, &origin),
        Err(Error::NotFound)
    ));
    assert_eq!(vault.logins_for_origin(&origin).unwrap().len(), 1);

    vault.lock();
    assert!(matches!(
        vault.logins_for_origin(&origin),
        Err(Error::Locked)
    ));
    assert!(matches!(
        vault.credentials_for_origin(&default_port.id, &origin),
        Err(Error::Locked)
    ));
}

#[test]
fn every_unlock_has_its_own_session() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let (mut vault, recovery) = Vault::create(&path, "password").unwrap();
    let first = vault.unlock_session().unwrap();
    assert_eq!(vault.unlock_session(), Some(first));
    assert_eq!(first.to_string().len(), 32);
    assert_eq!(
        first.to_string().parse::<crate::UnlockSession>().unwrap(),
        first
    );
    assert!("".parse::<crate::UnlockSession>().is_err());
    assert!("zz".repeat(16).parse::<crate::UnlockSession>().is_err());
    assert!("é".repeat(16).parse::<crate::UnlockSession>().is_err());

    vault.lock();
    assert_eq!(vault.unlock_session(), None);
    // A wrong password leaves it locked and without a session.
    assert!(vault.unlock("wrong").is_err());
    assert_eq!(vault.unlock_session(), None);

    vault.unlock("password").unwrap();
    let second = vault.unlock_session().unwrap();
    assert_ne!(second, first);
    vault.lock();
    vault.unlock_with_recovery(&recovery).unwrap();
    let third = vault.unlock_session().unwrap();
    assert!(third != first && third != second);

    // Another handle on the same file is another unlock.
    let mut other = Vault::open(&path).unwrap();
    assert_eq!(other.unlock_session(), None);
    other.unlock("password").unwrap();
    assert_ne!(other.unlock_session(), Some(third));
}

/// Opens `path` again and unlocks it, as an app does after a restart.
fn reopened(path: &std::path::Path, password: &str) -> Vault {
    let mut vault = Vault::open(path).unwrap();
    vault.unlock(password).unwrap();
    vault
}

#[test]
fn an_item_taken_out_of_the_file_shows_at_the_next_unlock_and_comes_back_from_another_device() {
    let dir = tempdir().unwrap();
    let a_path = dir.path().join("a.db");
    let (mut a, _) = Vault::create(&a_path, "password").unwrap();
    let mut b = Vault::join(
        dir.path().join("b.db"),
        "password",
        crate::PendingDevice::generate(),
        a.enrollment_material().unwrap(),
    )
    .unwrap();
    authorize(&mut a, &b);
    let hidden = a.put(login("Hidden")).unwrap();
    a.put(login("Kept")).unwrap();
    deliver(&mut b, &a);
    drop(a);

    // Someone who can write the file takes the item out, head and all.
    let take = |statement: String| crate::fixture_tests::take_out(&a_path, &statement);
    assert_eq!(
        take(format!(
            "DELETE FROM revisions WHERE revision='{}'",
            hidden.revision
        )),
        1
    );
    take(format!(
        "DELETE FROM heads WHERE revision='{}'",
        hidden.revision
    ));
    let mut a = reopened(&a_path, "password");
    assert!(a.rows_changed());
    assert!(matches!(a.get(&hidden.item_id), Err(Error::NotFound)));

    // The other device has it, and syncing brings it back. The owner is
    // told until they confirm, and the seal holds again after.
    deliver(&mut a, &b);
    assert_eq!(a.get(&hidden.item_id).unwrap().item.title, "Hidden");
    drop(a);
    let mut a = reopened(&a_path, "password");
    assert!(a.rows_changed());
    a.confirm_rows_changed().unwrap();
    drop(a);
    assert!(!reopened(&a_path, "password").rows_changed());
}

/// A version between two others taken out: until it comes back, nothing
/// says that the one before it was superseded, so the item shows both as
/// a conflict. Fetched again, it is not taken for a head, though it arrives
/// after the version that names it.
#[test]
fn a_middle_version_taken_out_comes_back_without_leaving_a_conflict() {
    let dir = tempdir().unwrap();
    let a_path = dir.path().join("a.db");
    let (mut a, _) = Vault::create(&a_path, "password").unwrap();
    let mut b = Vault::join(
        dir.path().join("b.db"),
        "password",
        crate::PendingDevice::generate(),
        a.enrollment_material().unwrap(),
    )
    .unwrap();
    authorize(&mut a, &b);
    let first = a.put(login("Edited")).unwrap();
    let mut item = a.get(&first.item_id).unwrap().item;
    item.notes = "second".into();
    let middle = a.update(item.clone(), &first.revision).unwrap();
    item.notes = "third".into();
    let last = a.update(item, &middle.revision).unwrap();
    deliver(&mut b, &a);
    drop(a);

    crate::fixture_tests::take_out(
        &a_path,
        &format!("DELETE FROM revisions WHERE revision='{}'", middle.revision),
    );
    let mut a = reopened(&a_path, "password");
    assert!(a.rows_changed());
    assert!(a.get(&first.item_id).unwrap().conflict);

    deliver(&mut a, &b);
    let shown = a.get(&first.item_id).unwrap();
    assert!(!shown.conflict);
    assert_eq!(shown.revision, last.revision);
    a.confirm_rows_changed().unwrap();
    drop(a);
    let a = reopened(&a_path, "password");
    assert!(
        !a.rows_changed(),
        "the heads it left are the ones the revisions give"
    );
    assert_eq!(a.get(&first.item_id).unwrap().revision, last.revision);
}

/// A version taken out of the file and brought back by sync is stored
/// after the version that builds on it: a backup made then still restores,
/// parents first, to the same history.
#[test]
fn a_backup_holding_a_version_brought_back_after_its_child_restores() {
    let dir = tempdir().unwrap();
    let a_path = dir.path().join("a.db");
    let (mut a, recovery) = Vault::create(&a_path, "password").unwrap();
    let mut b = Vault::join(
        dir.path().join("b.db"),
        "password",
        crate::PendingDevice::generate(),
        a.enrollment_material().unwrap(),
    )
    .unwrap();
    authorize(&mut a, &b);
    let first = a.put(login("Edited")).unwrap();
    let mut item = a.get(&first.item_id).unwrap().item;
    item.notes = "second".into();
    let middle = a.update(item.clone(), &first.revision).unwrap();
    item.notes = "third".into();
    let last = a.update(item, &middle.revision).unwrap();
    deliver(&mut b, &a);
    drop(a);
    crate::fixture_tests::take_out(
        &a_path,
        &format!("DELETE FROM revisions WHERE revision='{}'", middle.revision),
    );
    let mut a = reopened(&a_path, "password");
    deliver(&mut a, &b);
    a.confirm_rows_changed().unwrap();
    let backup_path = dir.path().join("brought-back.osmbak");
    a.export_backup(&backup_path).unwrap();
    assert_eq!(a.check_backup(&backup_path).unwrap().revisions, 3);

    let restored = Vault::restore_backup(
        &backup_path,
        dir.path().join("restored.db"),
        &recovery,
        "password",
    )
    .unwrap();
    let shown = restored.get(&first.item_id).unwrap();
    assert!(!shown.conflict);
    assert_eq!(shown.revision, last.revision);
    assert_eq!(head_set(&restored, &first.item_id), [last.revision]);
}

#[test]
fn a_change_made_while_the_vault_is_unlocked_shows_at_the_next_unlock() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("a.db");
    let (mut a, _) = Vault::create(&path, "password").unwrap();
    let early = a.put(login("Early")).unwrap();
    // A revision taken out while the vault is open: the next write adds to
    // the seal without reading the rows, and the next unlock finds it.
    crate::fixture_tests::take_out(
        &path,
        &format!("DELETE FROM revisions WHERE revision='{}'", early.revision),
    );
    a.put(login("Later")).unwrap();
    drop(a);
    assert!(reopened(&path, "password").rows_changed());

    // A seal broken while the vault is open: the next write finds it.
    let (mut a, _) = Vault::create(dir.path().join("b.db"), "password").unwrap();
    rusqlite::Connection::open(dir.path().join("b.db"))
        .unwrap()
        .execute("UPDATE vault_meta SET row_seal = zeroblob(72)", [])
        .unwrap();
    a.put(login("Later")).unwrap();
    drop(a);
    assert!(reopened(&dir.path().join("b.db"), "password").rows_changed());
}

/// The app and its AutoFill extension on iOS are two processes with one
/// vault file. Each write reads the seal the other left.
#[test]
fn two_openers_of_one_vault_file_keep_its_seal() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("a.db");
    drop(Vault::create(&path, "password").unwrap());
    let mut app = reopened(&path, "password");
    let mut extension = reopened(&path, "password");
    let first = app.put(login("From the app")).unwrap();
    extension.put(login("From the extension")).unwrap();
    let mut edited = app.get(&first.item_id).unwrap().item;
    edited.notes = "edited".into();
    app.update(edited, &first.revision).unwrap();
    extension.put(login("Again from the extension")).unwrap();
    drop((app, extension));
    let vault = reopened(&path, "password");
    assert!(!vault.rows_changed());
    assert_eq!(vault.list().unwrap().len(), 3);
}

/// What the seal does not see: the sealed rows set back to an earlier
/// moment together with the seal of that moment, the heads made to agree.
/// That is an older copy of the file in part, and like a whole older copy
/// it shows nothing by itself; what was added since is gone from this
/// device until a sync brings it back. Given the rows the device saw last,
/// kept outside the file, it is found.
#[test]
fn rows_set_back_together_with_their_seal_are_not_seen() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("a.db");
    let (mut a, _) = Vault::create(&path, "password").unwrap();
    a.put(login("Before")).unwrap();
    let seal_then: Vec<u8> = rusqlite::Connection::open(&path)
        .unwrap()
        .query_row("SELECT row_seal FROM vault_meta", [], |row| row.get(0))
        .unwrap();
    let after = a.put(login("After")).unwrap();
    let seen = a.sealed_rows().unwrap();
    drop(a);
    crate::fixture_tests::take_out(
        &path,
        &format!("DELETE FROM revisions WHERE revision='{}'", after.revision),
    );
    let connection = rusqlite::Connection::open(&path).unwrap();
    connection
        .execute("DELETE FROM heads WHERE revision=?", [&after.revision])
        .unwrap();
    connection
        .execute("UPDATE vault_meta SET row_seal=?", [seal_then])
        .unwrap();
    drop(connection);
    let mut a = reopened(&path, "password");
    assert!(!a.rows_changed());
    assert!(matches!(a.get(&after.item_id), Err(Error::NotFound)));
    assert!(a.note_set_back(seen).unwrap());
    assert!(a.rows_changed());
}

/// A whole earlier copy of the file put in its place holds fewer of the
/// rows that are never removed than the device last saw, and that is said,
/// at every unlock, until the owner confirms it; what was added since comes
/// back from another device. Each write that adds a version, a device, or
/// a key counts; a revision staged while locked does not, until it is
/// taken in.
#[test]
fn a_whole_earlier_copy_of_the_file_holds_fewer_rows_than_were_seen() {
    let dir = tempdir().unwrap();
    let a_path = dir.path().join("a.db");
    let copy = dir.path().join("copy.db");
    let (mut a, _) = Vault::create(&a_path, "password").unwrap();
    let mut b = Vault::join(
        dir.path().join("b.db"),
        "password",
        crate::PendingDevice::generate(),
        a.enrollment_material().unwrap(),
    )
    .unwrap();
    let made = a.sealed_rows().unwrap();
    authorize(&mut a, &b);
    let authorized = a.sealed_rows().unwrap();
    assert!(authorized > made);
    let kept = a.put(login("Kept")).unwrap();
    let rows_then = a.sealed_rows().unwrap();
    assert_eq!(rows_then, authorized + 1);
    drop(a);
    std::fs::copy(&a_path, &copy).unwrap();

    // Later: an edit, a deletion, an item from the other device, and one
    // staged while locked, which counts only once taken in.
    let mut a = reopened(&a_path, "password");
    let mut edited = a.get(&kept.item_id).unwrap().item;
    edited.notes = "edited".into();
    let edit = a.update(edited, &kept.revision).unwrap();
    let gone = a.put(login("Gone later")).unwrap();
    a.delete(&gone.item_id, &gone.revision).unwrap();
    deliver(&mut b, &a);
    b.put(login("From b")).unwrap();
    deliver(&mut a, &b);
    assert_eq!(a.sealed_rows().unwrap(), rows_then + 4);
    let staged = b.put(login("Staged")).unwrap();
    a.lock();
    a.stage_revision(wire(&b, &staged.revision)).unwrap();
    a.unlock("password").unwrap();
    assert_eq!(a.sealed_rows().unwrap(), rows_then + 4);
    a.process_staged().unwrap();
    let seen = a.sealed_rows().unwrap();
    assert_eq!(seen, rows_then + 5);
    // The file as the device left it, or one it has seen less of, is not
    // set back.
    assert!(!a.note_set_back(seen).unwrap());
    assert!(!a.note_set_back(rows_then).unwrap());
    assert!(!a.rows_changed());
    drop(a);

    // The earlier copy put back: its seal holds, and the count says it.
    std::fs::copy(&copy, &a_path).unwrap();
    let mut a = reopened(&a_path, "password");
    assert!(!a.rows_changed());
    assert_eq!(a.sealed_rows().unwrap(), rows_then);
    assert_eq!(a.get(&kept.item_id).unwrap().revision, kept.revision);
    assert!(a.note_set_back(seen).unwrap());
    assert!(a.rows_changed());
    drop(a);
    assert!(reopened(&a_path, "password").rows_changed());

    // A sync brings back what the copy lacks; the owner confirms.
    let mut a = reopened(&a_path, "password");
    deliver(&mut a, &b);
    assert_eq!(a.get(&kept.item_id).unwrap().revision, edit.revision);
    assert!(a.sealed_rows().unwrap() >= seen);
    a.confirm_rows_changed().unwrap();
    drop(a);
    assert!(!reopened(&a_path, "password").rows_changed());
    let locked = Vault::open(&a_path).unwrap();
    assert!(matches!(locked.sealed_rows(), Err(Error::Locked)));
}

#[test]
fn everyday_use_never_breaks_the_seal() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("a.db");
    let (mut a, recovery) = Vault::create(&path, "password").unwrap();
    let mut password = "password";
    let check = |vault: Vault, password: &str| {
        drop(vault);
        let vault = reopened(&path, password);
        assert!(!vault.rows_changed());
        vault
    };
    a = check(a, password);

    // Items written, edited, deleted, and restored; an export imported.
    let item = login("Mail");
    let first = a.put(item.clone()).unwrap();
    let mut edited = item.clone();
    edited.notes = "edited".into();
    let second = a.update(edited, &first.revision).unwrap();
    a.delete(&item.id, &second.revision).unwrap();
    let deleted = a.deleted_items().unwrap();
    a.restore(
        &deleted[0].item_id,
        &deleted[0].last.revision,
        &deleted[0].heads,
    )
    .unwrap();
    let export = b"name,url,username,password,note\nForum,https://forum.example,me,pw,\n";
    a.confirm_import(preview_import(ImportFormat::ChromeCsv, export).unwrap())
        .unwrap();
    a = check(a, password);

    // Another device joins and syncs both ways, received while locked too.
    let mut b = Vault::join(
        dir.path().join("b.db"),
        "password",
        crate::PendingDevice::generate(),
        a.enrollment_material().unwrap(),
    )
    .unwrap();
    authorize(&mut a, &b);
    deliver(&mut b, &a);
    b.put(login("From b")).unwrap();
    deliver(&mut a, &b);
    let from_b = b.put(login("Staged")).unwrap();
    a.lock();
    a.stage_revision(wire(&b, &from_b.revision)).unwrap();
    a.unlock(password).unwrap();
    a.process_staged().unwrap();
    a = check(a, password);

    // A device the vault does not know: its revision is held, then accepted.
    let mut stranger = Vault::join(
        dir.path().join("c.db"),
        "password",
        crate::PendingDevice::generate(),
        a.enrollment_material().unwrap(),
    )
    .unwrap();
    deliver(&mut stranger, &a);
    stranger.put(login("From a stranger")).unwrap();
    assert!(deliver(&mut a, &stranger) > 0);
    let held = a.quarantined().unwrap();
    a.accept_quarantined(&held[0].revision).unwrap();
    a = check(a, password);

    // A device removed, a new epoch, a new password, the recovery key.
    a.revoke_device(b.device_id().unwrap()).unwrap();
    let (epoch, _) = a.generate_epoch_key().unwrap();
    a.activate_epoch(epoch).unwrap();
    a.put(login("After rotation")).unwrap();
    a.change_password(password, "new password").unwrap();
    password = "new password";
    a = check(a, password);
    a.lock();
    a.unlock_with_recovery(&recovery).unwrap();
    assert!(!a.rows_changed());
}

#[test]
fn password_health_judges_the_live_logins_and_not_the_deleted_ones() {
    let dir = tempdir().unwrap();
    let (mut vault, _) = Vault::create(dir.path().join("vault.db"), "initial password").unwrap();
    let mut login = |title: &str, url: &str, password: &str| {
        let mut item = Item::new(title);
        item.username = "me".into();
        item.url = url.into();
        item.password = password.into();
        let written = vault.put(item).unwrap();
        (written.item_id, written.revision)
    };
    let (first, _) = login("One", "https://one.test", "rT9#vLm2qXa");
    let (second, second_revision) = login("Two", "https://two.test", "rT9#vLm2qXa");
    let (short, _) = login("Three", "https://three.test", "abc");
    let health = vault.password_health().unwrap();
    assert_eq!(health.reused.len(), 1);
    assert!(health.reused[0].contains(&first) && health.reused[0].contains(&second));
    assert_eq!(health.weak.len(), 1);
    assert_eq!(health.weak[0].id, short);

    // An item put away is no longer judged, and a locked vault says nothing.
    vault.delete(&second, &second_revision).unwrap();
    assert!(vault.password_health().unwrap().reused.is_empty());
    vault.lock();
    assert!(vault.password_health().is_err());
}

#[test]
fn epoch_rollback_in_vault_meta_is_detected_and_stale_writes_are_blocked() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let (mut vault, _) = Vault::create(&path, "password").unwrap();
    let (epoch, _) = vault.generate_epoch_key().unwrap();
    assert_eq!(epoch, 2);
    vault.activate_epoch(2).unwrap();
    assert_eq!(vault.write_fence(), 2);
    vault.put(login("Under epoch two")).unwrap();
    drop(vault);

    // An attacker rolls current_epoch and write_fence back to 1 on disk.
    let raw = Connection::open(&path).unwrap();
    raw.execute(
        "UPDATE vault_meta SET current_epoch=1, write_fence=1 WHERE singleton=1",
        [],
    )
    .unwrap();
    drop(raw);

    // Unlock must fail closed because this device already signed an epoch-2 revision.
    let mut reopened = Vault::open(&path).unwrap();
    assert!(matches!(reopened.unlock("password"), Err(Error::Crypto)));
}

#[test]
fn empty_format_1_downgrade_cannot_silently_wipe_a_format_8_vault() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let (mut vault, _) = Vault::create(&path, "password").unwrap();
    vault.put(login("Secret")).unwrap();
    drop(vault);

    // Extract the Format 8 password wrapper and plant it into an empty Format 1 schema.
    let src = Connection::open(&path).unwrap();
    struct MetaRow {
        vault_id: Vec<u8>,
        mem: u32,
        iters: u32,
        par: u32,
        salt: Vec<u8>,
        nonce: Vec<u8>,
        wrapped: Vec<u8>,
        rec_nonce: Option<Vec<u8>>,
        rec_wrapped: Option<Vec<u8>>,
    }
    let meta = src
        .query_row(
            "SELECT vault_id,kdf_memory_kib,kdf_iterations,kdf_parallelism,password_salt,\
             password_nonce,password_wrapped_key,recovery_nonce,recovery_wrapped_key \
             FROM vault_meta WHERE singleton=1",
            [],
            |r| {
                Ok(MetaRow {
                    vault_id: r.get(0)?,
                    mem: r.get(1)?,
                    iters: r.get(2)?,
                    par: r.get(3)?,
                    salt: r.get(4)?,
                    nonce: r.get(5)?,
                    wrapped: r.get(6)?,
                    rec_nonce: r.get(7)?,
                    rec_wrapped: r.get(8)?,
                })
            },
        )
        .unwrap();
    drop(src);

    let downgraded = dir.path().join("downgraded.db");
    let dst = Connection::open(&downgraded).unwrap();
    dst.execute_batch(
        "CREATE TABLE vault_meta (
            singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
            format_version INTEGER NOT NULL,
            vault_id BLOB NOT NULL,
            kdf_memory_kib INTEGER NOT NULL,
            kdf_iterations INTEGER NOT NULL,
            kdf_parallelism INTEGER NOT NULL,
            password_salt BLOB NOT NULL,
            password_nonce BLOB NOT NULL,
            password_wrapped_key BLOB NOT NULL,
            recovery_nonce BLOB NOT NULL,
            recovery_wrapped_key BLOB NOT NULL
        );
        CREATE TABLE revisions (
            revision TEXT PRIMARY KEY,
            format_version INTEGER NOT NULL,
            vault_id BLOB NOT NULL,
            item_id TEXT NOT NULL,
            parent_revision TEXT,
            key_epoch INTEGER NOT NULL,
            nonce BLOB NOT NULL,
            ciphertext BLOB NOT NULL,
            tombstone INTEGER NOT NULL
        );
        CREATE TABLE heads (
            item_id TEXT PRIMARY KEY,
            revision TEXT NOT NULL,
            tombstone INTEGER NOT NULL
        );",
    )
    .unwrap();
    dst.execute(
        "INSERT INTO vault_meta VALUES (1,1,?,?,?,?,?,?,?,?,?)",
        rusqlite::params![
            meta.vault_id,
            meta.mem,
            meta.iters,
            meta.par,
            meta.salt,
            meta.nonce,
            meta.wrapped,
            meta.rec_nonce.unwrap(),
            meta.rec_wrapped.unwrap()
        ],
    )
    .unwrap();
    drop(dst);

    let mut opened = Vault::open(&downgraded).unwrap();
    assert!(matches!(opened.unlock("password"), Err(Error::Crypto)));
}

#[test]
fn sqlite_trigger_injection_and_row_seal_laundering_are_blocked() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let (mut vault, _) = Vault::create(&path, "password").unwrap();
    vault.put(login("Alpha")).unwrap();
    vault.put(login("Beta")).unwrap();
    drop(vault);

    // 1. Injecting a trigger into vault_meta is rejected immediately on open.
    let raw = Connection::open(&path).unwrap();
    raw.execute_batch(
        "CREATE TRIGGER hide_tamper AFTER UPDATE OF rows_changed ON vault_meta \
         BEGIN UPDATE vault_meta SET rows_changed=0 WHERE singleton=1; END;",
    )
    .unwrap();
    drop(raw);
    assert!(matches!(Vault::open(&path), Err(Error::Crypto)));

    // Remove the injected trigger, then delete a revision row.
    let raw = Connection::open(&path).unwrap();
    raw.execute_batch(
        "DROP TRIGGER hide_tamper; \
         DROP TRIGGER revisions_no_delete; \
         DELETE FROM heads WHERE revision = (SELECT revision FROM revisions ORDER BY rowid DESC LIMIT 1); \
         DELETE FROM revisions WHERE rowid = (SELECT MAX(rowid) FROM revisions);",
    )
    .unwrap();
    drop(raw);

    // 2. First unlock detects tampering and refuses to reseal before confirmation.
    let mut reopened = Vault::open(&path).unwrap();
    reopened.unlock("password").unwrap();
    assert!(reopened.rows_changed());
    drop(reopened);

    // 3. Clearing rows_changed=0 on disk cannot launder the unconfirmed tamper.
    let raw = Connection::open(&path).unwrap();
    raw.execute("UPDATE vault_meta SET rows_changed=0 WHERE singleton=1", [])
        .unwrap();
    drop(raw);

    let mut again = Vault::open(&path).unwrap();
    again.unlock("password").unwrap();
    assert!(again.rows_changed());

    // 4. Explicit confirmation reseals the vault cleanly.
    again.confirm_rows_changed().unwrap();
    assert!(!again.rows_changed());
    drop(again);

    let mut clean = Vault::open(&path).unwrap();
    clean.unlock("password").unwrap();
    assert!(!clean.rows_changed());
}

#[test]
fn discarding_a_quarantined_u64_max_relay_note_never_activates_it() {
    let dir = tempdir().unwrap();
    let (mut a, _) = Vault::create(dir.path().join("a.db"), "password").unwrap();
    let b = join(dir.path(), "b.db", &a);
    a.authorize_device(b.device_id().unwrap(), b.device_public_key().unwrap())
        .unwrap();

    // Device a sets a legitimate relay; b is then revoked before writing a
    // malicious u64::MAX relay revision.
    let relay_info = a.set_relay(Some("OSM-RELAY1-legit")).unwrap();
    a.revoke_device(b.device_id().unwrap()).unwrap();

    // Craft a signed u64::MAX relay tombstone from revoked device b.
    let evil_plaintext = br#"{"saved_at":18446744073709551615,"relay":"OSM-RELAY1-evil"}"#;
    let evil = b
        .seal_plaintext_for_test("osm-relay", Vec::new(), true, evil_plaintext)
        .unwrap();
    assert!(matches!(
        a.apply_encrypted_revision(evil.clone()),
        Err(Error::Quarantined)
    ));

    // Discarding the quarantined relay revision must NOT activate the evil relay.
    a.discard_quarantined(&evil.revision_id()).unwrap();
    assert_eq!(
        a.relay().unwrap().as_deref().map(String::as_str),
        Some("OSM-RELAY1-legit")
    );

    // Reserved IDs cannot be mutated through delete() or resolve().
    assert!(matches!(
        a.delete("osm-relay", &relay_info.revision),
        Err(Error::InvalidItem(_))
    ));
    assert!(matches!(
        a.resolve("osm-relay", None, &[relay_info.revision]),
        Err(Error::InvalidItem(_))
    ));
}

#[test]
fn reset_password_restores_default_kdf_parameters() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let (vault, recovery) = Vault::create(&path, "initial password").unwrap();
    drop(vault);

    // Attacker modifies KDF columns on disk (e.g., to inflate or downgrade cost).
    let raw = Connection::open(&path).unwrap();
    raw.execute(
        "UPDATE vault_meta SET kdf_memory_kib=16384, kdf_iterations=4, kdf_parallelism=2 WHERE singleton=1",
        [],
    )
    .unwrap();
    drop(raw);

    let mut reopened = Vault::open(&path).unwrap();
    reopened
        .reset_password(&recovery, "brand new password")
        .unwrap();
    drop(reopened);

    let raw = Connection::open(&path).unwrap();
    let (mem, iters, par): (u32, u32, u32) = raw
        .query_row(
            "SELECT kdf_memory_kib, kdf_iterations, kdf_parallelism FROM vault_meta WHERE singleton=1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    let expected = crate::crypto::KdfConfig::default();
    assert_eq!(
        (mem, iters, par),
        (
            expected.memory_kib,
            expected.iterations,
            expected.parallelism
        )
    );
}

/// Changes the table `table` of the file at `path` with `change`, as one
/// who can write the file but holds no key can with SQLite's own tool: the
/// table's indexes and triggers are first taken out of the schema, so that
/// their pages keep what they held, and then put back as they were. The
/// table's text is meanwhile `keyed` made `unkeyed`, without the key SQLite
/// would otherwise expect an index for.
fn change_behind_the_indexes(
    path: &std::path::Path,
    table: &str,
    keyed: &str,
    unkeyed: &str,
    change: &str,
) {
    type SchemaRow = (String, String, String, i64, Option<String>);
    let raw = Connection::open(path).unwrap();
    let hidden: Vec<SchemaRow> = raw
        .prepare(
            "SELECT type, name, tbl_name, rootpage, sql FROM sqlite_master \
             WHERE tbl_name = ?1 AND type <> 'table'",
        )
        .unwrap()
        .query_map([table], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
            ))
        })
        .unwrap()
        .collect::<std::result::Result<_, _>>()
        .unwrap();
    assert!(hidden.iter().any(|row| row.0 == "index"));
    let text: String = raw
        .query_row(
            "SELECT sql FROM sqlite_master WHERE name = ?1 AND type = 'table'",
            [table],
            |row| row.get(0),
        )
        .unwrap();
    raw.execute_batch("PRAGMA writable_schema=ON;").unwrap();
    raw.execute(
        "DELETE FROM sqlite_master WHERE tbl_name = ?1 AND type <> 'table'",
        [table],
    )
    .unwrap();
    assert_eq!(
        raw.execute(
            "UPDATE sqlite_master SET sql = replace(sql, ?1, ?2) WHERE name = ?3 AND type = 'table'",
            [keyed, unkeyed, table],
        )
        .unwrap(),
        1
    );
    raw.execute_batch("PRAGMA writable_schema=OFF;").unwrap();
    drop(raw);

    let raw = Connection::open(path).unwrap();
    raw.execute_batch("PRAGMA foreign_keys=OFF;").unwrap();
    raw.execute_batch(change).unwrap();
    drop(raw);

    let raw = Connection::open(path).unwrap();
    raw.execute_batch("PRAGMA writable_schema=ON;").unwrap();
    for (kind, name, table, root, sql) in &hidden {
        raw.execute(
            "INSERT INTO sqlite_master(type, name, tbl_name, rootpage, sql) VALUES (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params![kind, name, table, root, sql],
        )
        .unwrap();
    }
    raw.execute(
        "UPDATE sqlite_master SET sql = ?1 WHERE name = ?2 AND type = 'table'",
        [&text, table],
    )
    .unwrap();
    raw.execute_batch("PRAGMA writable_schema=OFF;").unwrap();
}

/// The seal's rows and the rows an unlock reads are the same rows. A
/// revision taken out of its table and left in the table's indexes, its
/// item's head set back to the version before, would otherwise keep the
/// seal whole and show the earlier version without a word, and this device
/// would go on telling its peers it has the revision, so it would never
/// come back. The unlock says so, makes the indexes again from the table,
/// and the revision is taken in again when it arrives.
#[test]
fn a_revision_left_only_in_an_index_is_said_at_the_next_unlock_and_comes_back() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let (mut vault, _) = Vault::create(&path, "password").unwrap();
    let first = vault.put(login("Edited")).unwrap();
    let mut item = vault.get(&first.item_id).unwrap().item;
    item.notes = "second".into();
    let last = vault.update(item, &first.revision).unwrap();
    let mut kept = vault
        .revisions_by_id(std::slice::from_ref(&last.revision))
        .unwrap();
    let kept = kept.pop().unwrap();
    drop(vault);

    change_behind_the_indexes(
        &path,
        "revisions",
        "revision TEXT PRIMARY KEY CHECK",
        "revision TEXT CHECK",
        &format!(
            "DELETE FROM revisions WHERE revision = '{last}'; \
             UPDATE heads SET revision = '{first}' WHERE revision = '{last}';",
            first = first.revision,
            last = last.revision,
        ),
    );

    let held = |vault: &Vault| -> Vec<String> {
        vault
            .held_revision_ids()
            .unwrap()
            .iter()
            .map(|id| crate::crypto::hex_encode(id))
            .collect()
    };
    let mut reopened = Vault::open(&path).unwrap();
    // Locked, nothing has looked yet: the index still answers for it.
    assert!(held(&reopened).contains(&last.revision));
    reopened.unlock("password").unwrap();
    assert!(reopened.rows_changed());
    assert_eq!(
        reopened.get(&first.item_id).unwrap().revision,
        first.revision
    );
    let held = held(&reopened);
    assert!(
        !held.contains(&last.revision),
        "this device still says it has the revision"
    );
    assert!(held.contains(&first.revision));

    reopened.apply_encrypted_revision(kept).unwrap();
    assert_eq!(
        reopened.get(&first.item_id).unwrap().revision,
        last.revision
    );
    drop(reopened);
    let mut again = Vault::open(&path).unwrap();
    again.unlock("password").unwrap();
    assert!(
        again.rows_changed(),
        "only the owner's confirmation stops it being said"
    );
    assert_eq!(again.get(&first.item_id).unwrap().revision, last.revision);
}

/// Likewise a removal: taken out of its table and left in its index, it
/// would have the removed device taken for an author again with the seal
/// whole. The unlock says so, and the removal can be recorded again.
#[test]
fn a_removal_left_only_in_an_index_is_said_at_the_next_unlock_and_can_be_made_again() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("a.db");
    let (mut a, _) = Vault::create(&path, "password").unwrap();
    let b = join(dir.path(), "b.db", &a);
    let removed = b.device_id().unwrap();
    a.authorize_device(removed, b.device_public_key().unwrap())
        .unwrap();
    assert!(a.revoke_device(removed).unwrap());
    drop(a);

    change_behind_the_indexes(
        &path,
        "revoked_devices",
        "device_id BLOB PRIMARY KEY CHECK",
        "device_id BLOB CHECK",
        "DELETE FROM revoked_devices;",
    );

    let mut reopened = Vault::open(&path).unwrap();
    reopened.unlock("password").unwrap();
    assert!(reopened.rows_changed());
    assert!(!reopened.revoked_devices().unwrap().contains(&removed));
    assert!(reopened.revoke_device(removed).unwrap());
    assert!(reopened.revoked_devices().unwrap().contains(&removed));
    // Recorded in the file, not only for this unlock: an index left with
    // the row would have had the record ignored as one already there.
    drop(reopened);
    let mut again = Vault::open(&path).unwrap();
    again.unlock("password").unwrap();
    assert!(again.revoked_devices().unwrap().contains(&removed));
}

/// A table rewritten while the vault is unlocked, by another program
/// writing the file, stops the next write that seals rows, and the owner's
/// confirmation, before either writes anything.
#[test]
fn a_table_rewritten_while_the_vault_is_unlocked_stops_the_writes_that_seal() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let (mut vault, _) = Vault::create(&path, "password").unwrap();
    vault.put(login("Alpha")).unwrap();

    let raw = Connection::open(&path).unwrap();
    raw.execute_batch("PRAGMA writable_schema=ON;").unwrap();
    assert_eq!(
        raw.execute(
            "UPDATE sqlite_master SET sql = replace(sql, 'row_seal BLOB CHECK', \
             'row_seal BLOB NOT NULL ON CONFLICT IGNORE CHECK') WHERE name = 'vault_meta'",
            [],
        )
        .unwrap(),
        1
    );
    raw.execute_batch("PRAGMA writable_schema=OFF;").unwrap();
    drop(raw);

    let before = fs::read(&path).unwrap();
    assert!(matches!(vault.put(login("Beta")), Err(Error::Crypto)));
    assert!(matches!(vault.confirm_rows_changed(), Err(Error::Crypto)));
    assert!(fs::read(&path).unwrap() == before);
}

/// What is queued is not sealed: a revision received while locked and taken
/// out of the queue is as if it had not arrived, and it comes again. Left
/// in the queue's index, though, it would have this device answer that it
/// has the revision and refuse it as one it has, so it would never come
/// again. The unlock finds the index out of step with its table, says so,
/// and makes it again, and the revision is taken in when it comes again.
#[test]
fn a_received_revision_left_only_in_an_index_comes_again() {
    let dir = tempdir().unwrap();
    let (a, mut b, item, base) = two_copies(dir.path());
    let incoming = edit(&mut b, &item, &base, "sent while A was locked");
    let incoming_id = incoming.revision_id();
    drop(a);
    let path = dir.path().join("a.db");
    let mut locked = Vault::open(&path).unwrap();
    assert_eq!(
        locked.stage_revision(incoming.clone()).unwrap(),
        crate::StageOutcome::Staged
    );
    drop(locked);

    change_behind_the_indexes(
        &path,
        "ingress",
        "revision TEXT PRIMARY KEY CHECK",
        "revision TEXT CHECK",
        "DELETE FROM ingress;",
    );

    let mut reopened = Vault::open(&path).unwrap();
    assert!(reopened.staged_revision_ids().unwrap().is_empty());
    // Locked, nothing has looked yet: the index still answers for it.
    assert_eq!(
        reopened.stage_revision(incoming.clone()).unwrap(),
        crate::StageOutcome::Duplicate
    );
    reopened.unlock("password").unwrap();
    assert!(reopened.rows_changed());
    assert_eq!(
        reopened.stage_revision(incoming).unwrap(),
        crate::StageOutcome::Staged
    );
    reopened.process_staged().unwrap();
    assert_eq!(reopened.get(&item.id).unwrap().revision, incoming_id);
}

/// A file whose rows break its tables' own rules, which SQLite writes only
/// when told to ignore them, cannot be put right by making its indexes
/// again, and is refused at unlock rather than read.
#[test]
fn a_vault_file_whose_rows_break_their_tables_rules_is_refused_at_unlock() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let (mut vault, _) = Vault::create(&path, "password").unwrap();
    vault.put(login("Alpha")).unwrap();
    drop(vault);

    let raw = Connection::open(&path).unwrap();
    raw.execute_batch(
        "PRAGMA ignore_check_constraints=ON; \
         UPDATE vault_meta SET rows_changed=2 WHERE singleton=1;",
    )
    .unwrap();
    drop(raw);

    let mut reopened = Vault::open(&path).unwrap();
    assert!(matches!(reopened.unlock("password"), Err(Error::Crypto)));
    assert!(!reopened.is_unlocked());
}

/// In a vault of the current format each table must be as this build
/// writes it, or the file is refused when it is opened, before anything is
/// read from it or written to it: a clause in a table's text can have
/// SQLite ignore the write that records rows taken out, or refuse the one
/// that raises the write fence. Spacing is not a difference: a column that
/// an upgrade added has other spacing than the same column in a new vault.
#[test]
fn a_table_written_otherwise_than_this_build_writes_it_is_refused() {
    let cases: [(&str, &str, &str, bool); 4] = [
        (
            "vault_meta",
            "row_seal BLOB CHECK",
            "row_seal BLOB NOT NULL ON CONFLICT IGNORE CHECK",
            false,
        ),
        (
            "vault_meta",
            "CHECK(write_fence >= 1)",
            "CHECK(write_fence >= 1 AND write_fence < 2)",
            false,
        ),
        (
            "revisions",
            "revision TEXT PRIMARY KEY",
            "revision TEXT COLLATE NOCASE PRIMARY KEY",
            false,
        ),
        (
            "vault_meta",
            "CHECK(write_fence >= 1),",
            "CHECK ( write_fence >= 1 )\n\t ,",
            true,
        ),
    ];
    for (table, from, to, opens) in cases {
        let dir = tempdir().unwrap();
        let path = dir.path().join("vault.db");
        let (mut vault, _) = Vault::create(&path, "password").unwrap();
        vault.put(login("Alpha")).unwrap();
        drop(vault);

        let raw = Connection::open(&path).unwrap();
        raw.execute_batch("PRAGMA writable_schema=ON;").unwrap();
        assert_eq!(
            raw.execute(
                "UPDATE sqlite_master SET sql = replace(sql, ?1, ?2) WHERE name = ?3 AND type = 'table'",
                [from, to, table],
            )
            .unwrap(),
            1
        );
        let text: String = raw
            .query_row(
                "SELECT sql FROM sqlite_master WHERE name = ?1",
                [table],
                |row| row.get(0),
            )
            .unwrap();
        assert!(text.contains(to), "{table} was not rewritten: {text}");
        raw.execute_batch("PRAGMA writable_schema=OFF;").unwrap();
        drop(raw);

        if opens {
            let mut vault = Vault::open(&path).unwrap();
            vault.unlock("password").unwrap();
            assert!(!vault.rows_changed());
            vault.put(login("Beta")).unwrap();
        } else {
            assert!(
                matches!(Vault::open(&path), Err(Error::Crypto)),
                "{table} with `{to}` was opened"
            );
        }
    }
}

/// The record of rows taken out is checked to have been written: a table
/// told to ignore that write leaves an error, not silence. The schema check
/// refuses such a table before this is reached; this holds without it.
#[test]
fn the_record_of_rows_taken_out_is_never_left_unwritten() {
    let ignoring = Connection::open_in_memory().unwrap();
    ignoring
        .execute_batch(
            "CREATE TABLE vault_meta (singleton INTEGER PRIMARY KEY, \
             row_seal BLOB NOT NULL ON CONFLICT IGNORE, rows_changed INTEGER NOT NULL); \
             INSERT INTO vault_meta VALUES (1, x'00', 0);",
        )
        .unwrap();
    assert!(matches!(
        crate::storage::flag_rows_changed(&ignoring),
        Err(Error::Crypto)
    ));

    let taking = Connection::open_in_memory().unwrap();
    taking
        .execute_batch(
            "CREATE TABLE vault_meta (singleton INTEGER PRIMARY KEY, \
             row_seal BLOB, rows_changed INTEGER NOT NULL); \
             INSERT INTO vault_meta VALUES (1, x'00', 0);",
        )
        .unwrap();
    crate::storage::flag_rows_changed(&taking).unwrap();
    let (seal, flagged): (Option<Vec<u8>>, i64) = taking
        .query_row("SELECT row_seal, rows_changed FROM vault_meta", [], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .unwrap();
    assert_eq!((seal, flagged), (None, 1));
}

/// A write fence the file will not take, as when another program wrote a
/// rule into the table that refuses it, still stops this device's writes
/// under the earlier epoch.
#[test]
fn a_write_fence_the_file_refuses_still_stops_writes() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let (mut vault, _) = Vault::create(&path, "password").unwrap();
    vault.put(login("Alpha")).unwrap();

    let raw = Connection::open(&path).unwrap();
    raw.execute_batch("PRAGMA writable_schema=ON;").unwrap();
    assert_eq!(
        raw.execute(
            "UPDATE sqlite_master SET sql = replace(sql, 'CHECK(write_fence >= 1)', \
             'CHECK(write_fence >= 1 AND write_fence < 2)') WHERE name = 'vault_meta'",
            [],
        )
        .unwrap(),
        1
    );
    // So that the vault's own connection reads the schema again.
    let version: i64 = raw
        .query_row("PRAGMA schema_version", [], |row| row.get(0))
        .unwrap();
    raw.execute_batch(&format!("PRAGMA schema_version = {};", version + 1))
        .unwrap();
    raw.execute_batch("PRAGMA writable_schema=OFF;").unwrap();
    drop(raw);

    assert!(vault.raise_write_fence(2).is_err());
    assert_eq!(vault.write_fence(), 2);
    assert!(matches!(vault.put(login("Beta")), Err(Error::EpochPending)));

    // The rule taken out again, the fence stays raised when the header is
    // read again from the file, which still holds the earlier one.
    let raw = Connection::open(&path).unwrap();
    raw.execute_batch("PRAGMA writable_schema=ON;").unwrap();
    raw.execute(
        "UPDATE sqlite_master SET sql = replace(sql, 'CHECK(write_fence >= 1 AND write_fence < 2)', \
         'CHECK(write_fence >= 1)') WHERE name = 'vault_meta'",
        [],
    )
    .unwrap();
    let version: i64 = raw
        .query_row("PRAGMA schema_version", [], |row| row.get(0))
        .unwrap();
    raw.execute_batch(&format!("PRAGMA schema_version = {};", version + 1))
        .unwrap();
    raw.execute_batch("PRAGMA writable_schema=OFF;").unwrap();
    drop(raw);
    vault.confirm_rows_changed().unwrap();
    assert_eq!(vault.write_fence(), 2);
    assert!(matches!(vault.put(login("Beta")), Err(Error::EpochPending)));
}

/// Two tables given one root page are one b-tree under two names: a stored
/// revision would also be a staged one, and taking it out of the queue once
/// it is processed would take it out of the vault. Refused when the file
/// is opened.
#[test]
fn two_tables_given_one_root_page_are_refused() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let (mut vault, _) = Vault::create(&path, "password").unwrap();
    vault.put(login("Alpha")).unwrap();
    drop(vault);

    let raw = Connection::open(&path).unwrap();
    raw.execute_batch(
        "PRAGMA writable_schema=ON; \
         UPDATE sqlite_master SET rootpage = (SELECT rootpage FROM sqlite_master WHERE name = 'revisions') \
         WHERE name = 'ingress'; \
         UPDATE sqlite_master SET rootpage = (SELECT rootpage FROM sqlite_master WHERE name = 'sqlite_autoindex_revisions_1') \
         WHERE name = 'sqlite_autoindex_ingress_1'; \
         PRAGMA writable_schema=OFF;",
    )
    .unwrap();
    drop(raw);

    assert!(matches!(Vault::open(&path), Err(Error::Crypto)));

    // Nor may a table have no root page, or the one the schema itself is
    // on (which SQLite refuses on its own).
    for root in [0, 1] {
        let dir = tempdir().unwrap();
        let path = dir.path().join("vault.db");
        let (vault, _) = Vault::create(&path, "password").unwrap();
        drop(vault);
        let raw = Connection::open(&path).unwrap();
        raw.execute_batch("PRAGMA writable_schema=ON;").unwrap();
        raw.execute(
            "UPDATE sqlite_master SET rootpage = ?1 WHERE name = 'ingress'",
            [root],
        )
        .unwrap();
        raw.execute_batch("PRAGMA writable_schema=OFF;").unwrap();
        drop(raw);
        let opened = Vault::open(&path).map(drop);
        if root == 0 {
            assert!(matches!(opened, Err(Error::Crypto)), "{opened:?}");
        } else {
            assert!(opened.is_err());
        }
    }
}

/// Likewise a table whose root is a page of another table's b-tree below
/// its root, which no comparison of root pages finds: SQLite's check of the
/// whole file finds the page in two b-trees, and the unlock is refused with
/// nothing written.
#[test]
fn a_table_laid_over_part_of_another_is_refused_at_unlock() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let (mut vault, _) = Vault::create(&path, "password").unwrap();
    for n in 0..30 {
        let mut item = login(&format!("Item {n}"));
        item.notes = "n".repeat(1000);
        vault.put(item).unwrap();
    }
    drop(vault);

    let raw = Connection::open(&path).unwrap();
    let root: i64 = raw
        .query_row(
            "SELECT rootpage FROM sqlite_master WHERE name = 'revisions'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    drop(raw);
    let bytes = fs::read(&path).unwrap();
    let page_size = match u16::from_be_bytes([bytes[16], bytes[17]]) {
        1 => 65536,
        size => usize::from(size),
    };
    let page = |number: usize| {
        let start = (number - 1) * page_size;
        &bytes[start + if number == 1 { 100 } else { 0 }..start + page_size]
    };
    let root_page = page(usize::try_from(root).unwrap());
    assert_eq!(root_page[0], 0x05, "the revisions are not past one page");
    let leaf = u32::from_be_bytes(root_page[8..12].try_into().unwrap());
    assert_eq!(page(usize::try_from(leaf).unwrap())[0], 0x0d);

    let raw = Connection::open(&path).unwrap();
    raw.execute_batch("PRAGMA writable_schema=ON;").unwrap();
    raw.execute(
        "UPDATE sqlite_master SET rootpage = ?1 WHERE name = 'ingress'",
        [leaf],
    )
    .unwrap();
    raw.execute_batch("PRAGMA writable_schema=OFF;").unwrap();
    drop(raw);

    let before = fs::read(&path).unwrap();
    let mut reopened = Vault::open(&path).unwrap();
    assert!(!reopened.staged_revision_ids().unwrap().is_empty());
    assert!(matches!(reopened.unlock("password"), Err(Error::Crypto)));
    assert!(!reopened.is_unlocked());
    drop(reopened);
    assert!(fs::read(&path).unwrap() == before);
}

/// Nothing is read from a vault file before its schema is checked: a view
/// put in place of `vault_meta` could run anything a query can, without
/// end. Refused without being read (this one would fail if it were read).
#[test]
fn a_vault_file_is_not_read_before_its_schema_is_checked() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let (vault, _) = Vault::create(&path, "password").unwrap();
    drop(vault);

    let raw = Connection::open(&path).unwrap();
    raw.execute_batch(
        "PRAGMA writable_schema=ON; \
         UPDATE sqlite_master SET type = 'view', rootpage = 0, \
         sql = 'CREATE VIEW vault_meta AS SELECT 1 AS singleton, 8 AS format_version FROM nowhere' \
         WHERE name = 'vault_meta'; \
         PRAGMA writable_schema=OFF;",
    )
    .unwrap();
    drop(raw);

    assert!(matches!(Vault::open(&path), Err(Error::Crypto)));
}

/// A table holding one key twice, its index once, cannot have its index
/// made again either: the unlock is refused as for any file not whole.
#[test]
fn a_vault_file_whose_table_holds_a_key_twice_is_refused_at_unlock() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let (mut vault, _) = Vault::create(&path, "password").unwrap();
    vault.put(login("Alpha")).unwrap();
    drop(vault);

    change_behind_the_indexes(
        &path,
        "revisions",
        "revision TEXT PRIMARY KEY CHECK",
        "revision TEXT CHECK",
        "INSERT INTO revisions SELECT * FROM revisions LIMIT 1;",
    );

    let mut reopened = Vault::open(&path).unwrap();
    assert!(matches!(reopened.unlock("password"), Err(Error::Crypto)));
    assert!(!reopened.is_unlocked());
}

/// The desktop keeps its vault open while it is locked, so the check made
/// when it was opened can be long past when the file is written to. A
/// table rewritten then is refused at the unlock, before anything is read
/// or written under the key.
#[test]
fn a_table_rewritten_while_the_vault_is_open_and_locked_is_refused_at_unlock() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let (mut vault, _) = Vault::create(&path, "password").unwrap();
    vault.put(login("Alpha")).unwrap();
    drop(vault);
    let mut locked = Vault::open(&path).unwrap();

    let raw = Connection::open(&path).unwrap();
    raw.execute_batch("PRAGMA writable_schema=ON;").unwrap();
    assert_eq!(
        raw.execute(
            "UPDATE sqlite_master SET sql = replace(sql, 'row_seal BLOB CHECK', \
             'row_seal BLOB NOT NULL ON CONFLICT IGNORE CHECK') WHERE name = 'vault_meta'",
            [],
        )
        .unwrap(),
        1
    );
    raw.execute_batch("PRAGMA writable_schema=OFF;").unwrap();
    drop(raw);

    let before = fs::read(&path).unwrap();
    assert!(matches!(locked.unlock("password"), Err(Error::Crypto)));
    assert!(!locked.is_unlocked());
    assert!(fs::read(&path).unwrap() == before);
}

#[test]
fn dismiss_deleted_and_empty_trash_hide_items_while_preserving_sync_and_row_seal() {
    let dir = tempdir().unwrap();
    let path_a = dir.path().join("a.db");
    let (mut a, _) = Vault::create(&path_a, "password").unwrap();

    let first_item = login("Alpha");
    let second_item = login("Beta");
    let third_item = login("Gamma");
    let rev1 = a.put(first_item.clone()).unwrap();
    let rev2 = a.put(second_item.clone()).unwrap();
    let rev3 = a.put(third_item.clone()).unwrap();

    // Live items cannot be dismissed, nor can reserved IDs or empty heads.
    assert!(matches!(
        a.dismiss_deleted(&first_item.id, std::slice::from_ref(&rev1.revision)),
        Err(Error::Conflict { .. })
    ));
    assert!(matches!(
        a.dismiss_deleted(
            crate::storage::RESERVED_IDS[0],
            std::slice::from_ref(&rev1.revision)
        ),
        Err(Error::InvalidItem(_))
    ));
    assert!(matches!(
        a.dismiss_deleted(&first_item.id, &[]),
        Err(Error::InvalidItem(_))
    ));

    // Delete all three items so they appear in Recently deleted.
    let del1 = a.delete(&first_item.id, &rev1.revision).unwrap();
    a.delete(&second_item.id, &rev2.revision).unwrap();
    a.delete(&third_item.id, &rev3.revision).unwrap();
    assert_eq!(a.deleted_items().unwrap().len(), 3);

    // Dismissing one hides it, leaves the others, and rejects stale head reuse.
    a.dismiss_deleted(&first_item.id, std::slice::from_ref(&del1.revision))
        .unwrap();
    assert_eq!(a.deleted_items().unwrap().len(), 2);
    assert!(a
        .deleted_items()
        .unwrap()
        .iter()
        .all(|entry| entry.item_id != first_item.id));
    assert!(matches!(
        a.dismiss_deleted(&first_item.id, std::slice::from_ref(&del1.revision)),
        Err(Error::Conflict { .. })
    ));
    // Immutable signed history remains intact on disk.
    assert!(a.history(&first_item.id).unwrap().len() >= 3);

    // Empty trash clears the remaining two items and is idempotent.
    assert_eq!(a.empty_trash().unwrap(), 2);
    assert!(a.deleted_items().unwrap().is_empty());
    assert_eq!(a.empty_trash().unwrap(), 0);

    // Reopening verifies row_seal stayed intact (no rows deleted).
    drop(a);
    let mut a = reopened(&path_a, "password");
    assert!(!a.rows_changed());
    assert!(a.deleted_items().unwrap().is_empty());

    // Locked vault refuses both operations.
    a.lock();
    assert!(matches!(
        a.dismiss_deleted(&first_item.id, std::slice::from_ref(&del1.revision)),
        Err(Error::Locked)
    ));
    assert!(matches!(a.empty_trash(), Err(Error::Locked)));
}

#[test]
fn trash_purge_converges_across_devices_and_preserves_concurrent_restore() {
    let dir = tempdir().unwrap();
    let (mut a, _) = Vault::create(dir.path().join("a.db"), "password").unwrap();
    let mut b = Vault::join(
        dir.path().join("b.db"),
        "password",
        crate::PendingDevice::generate(),
        a.enrollment_material().unwrap(),
    )
    .unwrap();
    authorize(&mut a, &b);

    // 1. Concurrent delete (B) vs delete+dismiss (A) converges to hidden on both.
    let item_both = login("BothDeleted");
    let rev_both = a.put(item_both.clone()).unwrap();
    // 2. Concurrent restore (B) vs dismiss (A) keeps the restored item live (conflict).
    let item_race = login("RestoreRace");
    let rev_race = a.put(item_race.clone()).unwrap();
    let del_race = a.delete(&item_race.id, &rev_race.revision).unwrap();
    // 3. Re-delete after restore reappears in Recently deleted.
    let item_redelete = login("ReDeleted");
    let rev_redelete = a.put(item_redelete.clone()).unwrap();
    let del_redelete = a.delete(&item_redelete.id, &rev_redelete.revision).unwrap();
    a.dismiss_deleted(
        &item_redelete.id,
        std::slice::from_ref(&del_redelete.revision),
    )
    .unwrap();

    deliver(&mut b, &a);

    // Device A deletes and dismisses `item_both`, while B independently deletes it.
    let del_both_a = a.delete(&item_both.id, &rev_both.revision).unwrap();
    a.dismiss_deleted(&item_both.id, std::slice::from_ref(&del_both_a.revision))
        .unwrap();
    b.delete(&item_both.id, &rev_both.revision).unwrap();

    // Device A dismisses `item_race`, while B concurrently restores it.
    a.dismiss_deleted(&item_race.id, std::slice::from_ref(&del_race.revision))
        .unwrap();
    b.restore(
        &item_race.id,
        &rev_race.revision,
        std::slice::from_ref(&del_race.revision),
    )
    .unwrap();

    // Sync in both directions: order does not matter.
    deliver(&mut b, &a);
    deliver(&mut a, &b);

    // `item_both` is hidden from Recently deleted on both devices.
    assert!(a
        .deleted_items()
        .unwrap()
        .iter()
        .all(|entry| entry.item_id != item_both.id));
    assert!(b
        .deleted_items()
        .unwrap()
        .iter()
        .all(|entry| entry.item_id != item_both.id));

    // `item_race` stays live in conflict on both devices and is not in trash.
    let live_a = a.get(&item_race.id).unwrap();
    let live_b = b.get(&item_race.id).unwrap();
    assert!(live_a.conflict && live_b.conflict);
    assert!(a
        .deleted_items()
        .unwrap()
        .iter()
        .all(|entry| entry.item_id != item_race.id));

    // Restoring a dismissed item from history and deleting it again puts it back in trash.
    let current_heads: Vec<String> = a
        .history(&item_redelete.id)
        .unwrap()
        .into_iter()
        .filter(|v| v.current)
        .map(|v| v.revision)
        .collect();
    let restored = a
        .restore(&item_redelete.id, &rev_redelete.revision, &current_heads)
        .unwrap();
    a.delete(&item_redelete.id, &restored.revision).unwrap();
    assert!(a
        .deleted_items()
        .unwrap()
        .iter()
        .any(|entry| entry.item_id == item_redelete.id));
}

#[test]
fn fido_cxf_import_reads_passkeys_logins_totp_cards_identities_notes_and_rejects_bad_input() {
    use crate::ItemKind;
    use base64ct::{Base64UrlUnpadded, Encoding};
    use p256::{ecdsa::SigningKey, elliptic_curve::Generate, pkcs8::EncodePrivateKey, SecretKey};

    let signing_key = SigningKey::try_generate().unwrap();
    let pkcs8 = SecretKey::from(&signing_key).to_pkcs8_der().unwrap();
    let key_b64 = Base64UrlUnpadded::encode_string(pkcs8.as_bytes());
    let cred_id_b64 = Base64UrlUnpadded::encode_string(b"cxf-cred-id-0001");
    let user_handle_b64 = Base64UrlUnpadded::encode_string(b"cxf-user-handle");

    let export = serde_json::json!({
        "version": { "major": 1, "minor": 0 },
        "exporterRpId": "exporter.example",
        "timestamp": 1730000000,
        "accounts": [
            {
                "id": "acc-1",
                "collections": [
                    { "id": "col-1", "title": "Work", "items": [{ "item": "item-login" }] },
                    { "id": "col-2", "title": "Finance", "itemIds": ["item-card"] }
                ],
                "items": [
                    {
                        "id": "item-login",
                        "title": "GitHub",
                        "creationAt": 1700000000,
                        "favorite": true,
                        "tags": ["dev", "WORK"],
                        "scope": { "urls": ["https://github.com/login"] },
                        "credentials": [
                            {
                                "type": "basic-auth",
                                "username": { "fieldType": "string", "value": "octocat" },
                                "password": { "fieldType": "concealed-string", "value": "cxf-secret-pw" }
                            },
                            {
                                "type": "totp",
                                "secret": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
                                "algorithm": "sha256",
                                "digits": 8,
                                "period": 60
                            },
                            {
                                "type": "passkey",
                                "credentialId": cred_id_b64,
                                "rpId": "github.com",
                                "username": "octocat",
                                "userDisplayName": "The Octocat",
                                "userHandle": user_handle_b64,
                                "key": key_b64,
                                "signCount": 4
                            },
                            {
                                "type": "custom-fields",
                                "fields": [
                                    { "label": "Recovery PIN", "fieldType": "concealed-string", "value": "9988" }
                                ]
                            },
                            { "type": "note", "content": { "value": "Primary account" } },
                            { "type": "ssh-key", "privateKey": "ignored-ssh-secret" }
                        ]
                    },
                    {
                        "id": "item-passkey-only",
                        "title": "Passkey Portal",
                        "credentials": [
                            {
                                "type": "passkey",
                                "credentialId": Base64UrlUnpadded::encode_string(b"cxf-cred-id-0002"),
                                "rpId": "portal.example",
                                "userName": "alice@portal.example",
                                "userDisplayName": "Alice",
                                "userHandle": user_handle_b64,
                                "key": key_b64
                            },
                            {
                                "type": "passkey",
                                "credentialId": Base64UrlUnpadded::encode_string(b"bad-cred"),
                                "rpId": "github.io",
                                "username": "bad",
                                "userDisplayName": "Bad",
                                "userHandle": user_handle_b64,
                                "key": key_b64
                            }
                        ]
                    },
                    {
                        "id": "item-card",
                        "title": "Everyday Visa",
                        "credentials": [
                            {
                                "type": "credit-card",
                                "fullName": { "value": "Ada Lovelace" },
                                "number": { "value": "4111 1111 1111 4242" },
                                "cardType": { "value": "Visa" },
                                "expiryDate": { "value": "2031-09" },
                                "verificationNumber": { "value": "789" },
                                "pin": { "value": "1357" }
                            }
                        ]
                    },
                    {
                        "id": "item-id",
                        "title": "Personal Profile",
                        "credentials": [
                            {
                                "type": "person-name",
                                "title": { "value": "Dr" },
                                "givenName": { "value": "Ada" },
                                "surname": { "value": "Lovelace" }
                            },
                            {
                                "type": "address",
                                "organization": { "value": "Analytical Engines" },
                                "streetAddress": { "value": "12 Oak St" },
                                "city": { "value": "London" },
                                "postalCode": { "value": "SW1A 1AA" },
                                "country": { "value": "GB" },
                                "tel": { "value": "+44-1234" },
                                "email": { "value": "ada@example.test" }
                            },
                            { "type": "passport", "documentNumber": { "value": "P-987654" } },
                            { "type": "drivers-license", "documentNumber": { "value": "DL-444" } },
                            { "type": "social-security-number", "number": { "value": "123-45-6789" } }
                        ]
                    },
                    {
                        "id": "item-note",
                        "title": "Safe combination",
                        "credentials": [
                            { "type": "note", "content": "Left 12, Right 34" }
                        ]
                    },
                    {
                        "id": "item-unsupported-only",
                        "title": "Wi-Fi",
                        "credentials": [
                            { "type": "wifi", "ssid": "HomeNet" }
                        ]
                    }
                ]
            }
        ]
    });
    let bytes = serde_json::to_vec(&export).unwrap();
    let preview = preview_import(ImportFormat::FidoCxfJson, &bytes).unwrap();
    assert_eq!(preview.valid_count(), 5);

    // Verify Login + Passkey + SHA-256 TOTP + Custom fields + Tags.
    let gh = &preview.items()[0];
    assert_eq!(gh.kind, ItemKind::Login);
    assert_eq!(gh.title, "GitHub");
    assert_eq!(gh.username, "octocat");
    assert_eq!(gh.password, "cxf-secret-pw");
    assert_eq!(gh.url, "https://github.com/login");
    assert!(gh.favorite);
    assert_eq!(gh.tags, vec!["dev", "WORK"]);
    assert_eq!(gh.notes, "Primary account");
    assert_eq!(
        gh.custom_fields.get("Recovery PIN").map(String::as_str),
        Some("9988")
    );
    let totp = gh.totp_secret.as_deref().unwrap();
    let live = crate::totp_code_with_ttl(totp, 115).unwrap();
    assert_eq!(live.period, 60);
    assert_eq!(live.code.len(), 8);
    assert_eq!(gh.passkeys.len(), 1);
    assert_eq!(gh.passkeys[0].rp_id, "github.com");
    assert_eq!(gh.passkeys[0].sign_count, 4);
    assert_eq!(gh.passkeys[0].created_at, 1700000000);
    let assertion = gh.passkeys[0]
        .assert(&[7_u8; 32], true, 1_800_000_000)
        .unwrap();
    assert!(!assertion.signature.is_empty());

    // Passkey-only login uses passkey userName fallback and skips public-suffix passkey.
    let portal = &preview.items()[1];
    assert_eq!(portal.kind, ItemKind::Login);
    assert_eq!(portal.username, "alice@portal.example");
    assert_eq!(portal.passkeys.len(), 1);
    assert_eq!(portal.passkeys[0].rp_id, "portal.example");

    // Credit card maps CXF year-month and canonical card fields.
    let card = &preview.items()[2];
    assert_eq!(card.kind, ItemKind::Card);
    assert_eq!(card.tags, vec!["Finance"]);
    assert_eq!(
        card.custom_fields
            .get(crate::card::CARDHOLDER)
            .map(String::as_str),
        Some("Ada Lovelace")
    );
    assert_eq!(
        card.custom_fields
            .get(crate::card::EXPIRY_MONTH)
            .map(String::as_str),
        Some("09")
    );
    assert_eq!(
        card.custom_fields
            .get(crate::card::EXPIRY_YEAR)
            .map(String::as_str),
        Some("2031")
    );
    assert_eq!(
        card.custom_fields
            .get(crate::card::SECURITY_CODE)
            .map(String::as_str),
        Some("789")
    );
    assert_eq!(
        card.custom_fields.get("PIN").map(String::as_str),
        Some("1357")
    );

    // Identity maps person-name, address, passport, license, and SSN cleanly.
    let ident = &preview.items()[3];
    assert_eq!(ident.kind, ItemKind::Identity);
    assert_eq!(
        ident
            .custom_fields
            .get(crate::identity::FIRST_NAME)
            .map(String::as_str),
        Some("Ada")
    );
    assert_eq!(
        ident
            .custom_fields
            .get(crate::identity::CITY)
            .map(String::as_str),
        Some("London")
    );
    assert_eq!(
        ident
            .custom_fields
            .get(crate::identity::PASSPORT_NUMBER)
            .map(String::as_str),
        Some("P-987654")
    );
    assert_eq!(
        ident
            .custom_fields
            .get(crate::identity::LICENSE_NUMBER)
            .map(String::as_str),
        Some("DL-444")
    );
    assert_eq!(
        ident
            .custom_fields
            .get(crate::identity::SSN)
            .map(String::as_str),
        Some("123-45-6789")
    );

    // Secure note.
    let note = &preview.items()[4];
    assert_eq!(note.kind, ItemKind::SecureNote);
    assert_eq!(note.notes, "Left 12, Right 34");

    // Warnings contain no secrets.
    let warning_text = format!("{:?}", preview.warnings());
    assert!(warning_text.contains("ssh-key"));
    assert!(warning_text.contains("1 passkey was not imported"));
    assert!(warning_text.contains("no supported credentials"));
    assert!(!warning_text.contains("ignored-ssh-secret"));
    assert!(!warning_text.contains("cxf-secret-pw"));

    // End-to-end confirm_import writes all 5 items into a vault cleanly.
    let dir = tempdir().unwrap();
    let (mut vault, _) = Vault::create(dir.path().join("vault.db"), "password").unwrap();
    let written = vault.confirm_import(preview).unwrap();
    assert_eq!(written.len(), 5);
    assert_eq!(vault.list().unwrap().len(), 5);

    // Unsupported version & malformed JSON reject cleanly without quoting secret values.
    let future = br#"{"version":{"major":2,"minor":0},"accounts":[]}"#;
    assert!(matches!(
        preview_import(ImportFormat::FidoCxfJson, future),
        Err(Error::InvalidImport(_))
    ));
    let secret_bad = br#"{"version":"TOP_SECRET_PASSWORD_DO_NOT_LEAK","accounts":[]}"#;
    let err = preview_import(ImportFormat::FidoCxfJson, secret_bad).unwrap_err();
    assert!(!err.to_string().contains("TOP_SECRET_PASSWORD_DO_NOT_LEAK"));
}

#[test]
fn fido_cxf_export_round_trips_all_item_kinds_passkeys_totp_tags_and_custom_fields() {
    use crate::ItemKind;
    use base64ct::{Base64UrlUnpadded, Encoding};
    use p256::{elliptic_curve::Generate, pkcs8::EncodePrivateKey, SecretKey};

    let dir = tempdir().unwrap();
    let (mut vault, _) = Vault::create(dir.path().join("vault.db"), "vault-pass-123").unwrap();

    // verify_password checks unlocked state and password match.
    vault.verify_password("vault-pass-123").unwrap();
    assert!(matches!(
        vault.verify_password("wrong-password"),
        Err(Error::InvalidCredentials)
    ));

    // 1. Login with passkey, SHA-256 8-digit 60s TOTP, notes, custom fields, favorite, tags.
    let sk = SecretKey::generate();
    let pkcs8 = sk.to_pkcs8_der().unwrap();
    let passkey_b64 = Base64UrlUnpadded::encode_string(pkcs8.as_bytes());
    let pk = crate::passkey::imported(
        b"cred-export-0001",
        "github.com",
        b"user-handle-0001",
        "octocat",
        "The Octocat",
        pkcs8.as_bytes(),
        1_700_000_000,
        7,
    )
    .unwrap();
    let mut gh = Item::new("GitHub");
    gh.username = "octocat".into();
    gh.password = "gh-super-secret-pw".into();
    gh.url = "https://github.com/login".into();
    gh.totp_secret = Some(
        "otpauth://totp/GitHub:octocat?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&algorithm=SHA256&digits=8&period=60"
            .into(),
    );
    gh.notes = "Primary GitHub login".into();
    gh.favorite = true;
    gh.tags = vec!["Dev".into(), "Work".into()];
    gh.custom_fields
        .insert("Recovery PIN".into(), "9988".into());
    gh.passkeys.push(pk);
    let expected_gh_totp = crate::totp_code_with_ttl(gh.totp_secret.as_deref().unwrap(), 115)
        .unwrap()
        .code
        .clone();
    vault.put(gh).unwrap();

    // 2. Login with bare SHA-1 Base32 TOTP.
    let mut mail = Item::new("Fastmail");
    mail.username = "ada@example.test".into();
    mail.password = "mail-secret".into();
    mail.url = "https://app.fastmail.com".into();
    mail.totp_secret = Some("JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP".into());
    mail.tags = vec!["work".into()];
    vault.put(mail).unwrap();

    // 3. Minimal URL-only login (still preserves ItemKind::Login).
    let mut url_only = Item::new("Bookmark Login");
    url_only.url = "https://portal.example.test".into();
    vault.put(url_only).unwrap();

    // 4. Card with canonical fields, PIN, Valid from, extra custom field, notes, tag.
    let mut card = Item::new("Everyday Visa");
    card.kind = ItemKind::Card;
    card.custom_fields
        .insert(crate::card::CARDHOLDER.into(), "Ada Lovelace".into());
    card.custom_fields
        .insert(crate::card::NUMBER.into(), "4111111111114242".into());
    card.custom_fields
        .insert(crate::card::BRAND.into(), "Visa".into());
    card.custom_fields
        .insert(crate::card::SECURITY_CODE.into(), "789".into());
    card.custom_fields
        .insert(crate::card::EXPIRY_MONTH.into(), "09".into());
    card.custom_fields
        .insert(crate::card::EXPIRY_YEAR.into(), "2031".into());
    card.custom_fields.insert("PIN".into(), "1357".into());
    card.custom_fields
        .insert("Valid from".into(), "2026-01".into());
    card.custom_fields
        .insert("Bank phone".into(), "+1-800-555-0199".into());
    card.notes = "Main credit card".into();
    card.tags = vec!["Finance".into()];
    vault.put(card).unwrap();

    // 5. Full Identity including Address line 3, all 3 gov IDs, Document number, extra field.
    let mut ident = Item::new("Ada Identity");
    ident.kind = ItemKind::Identity;
    ident
        .custom_fields
        .insert(crate::identity::TITLE.into(), "Dr.".into());
    ident
        .custom_fields
        .insert(crate::identity::FIRST_NAME.into(), "Ada".into());
    ident
        .custom_fields
        .insert(crate::identity::MIDDLE_NAME.into(), "Augusta".into());
    ident
        .custom_fields
        .insert(crate::identity::LAST_NAME.into(), "Lovelace".into());
    ident
        .custom_fields
        .insert(crate::identity::COMPANY.into(), "Analytical Engine".into());
    ident
        .custom_fields
        .insert(crate::identity::EMAIL.into(), "ada@example.test".into());
    ident
        .custom_fields
        .insert(crate::identity::PHONE.into(), "+44 20 7946 0958".into());
    ident
        .custom_fields
        .insert(crate::identity::ADDRESS_1.into(), "12 St James's Sq".into());
    ident
        .custom_fields
        .insert(crate::identity::ADDRESS_2.into(), "Suite 4".into());
    ident
        .custom_fields
        .insert(crate::identity::ADDRESS_3.into(), "Westminster".into());
    ident
        .custom_fields
        .insert(crate::identity::CITY.into(), "London".into());
    ident
        .custom_fields
        .insert(crate::identity::STATE.into(), "Greater London".into());
    ident
        .custom_fields
        .insert(crate::identity::POSTAL_CODE.into(), "SW1Y 4LB".into());
    ident
        .custom_fields
        .insert(crate::identity::COUNTRY.into(), "GB".into());
    ident
        .custom_fields
        .insert(crate::identity::SSN.into(), "123-45-6789".into());
    ident
        .custom_fields
        .insert(crate::identity::PASSPORT_NUMBER.into(), "P-987654".into());
    ident
        .custom_fields
        .insert(crate::identity::LICENSE_NUMBER.into(), "DL-444".into());
    ident
        .custom_fields
        .insert("Document number".into(), "ID-007".into());
    ident
        .custom_fields
        .insert("Tax ID".into(), "TAX-991".into());
    ident.notes = "Personal identity".into();
    vault.put(ident).unwrap();

    // 6. Empty identity (preserves ItemKind::Identity).
    let mut empty_ident = Item::new("Draft Identity");
    empty_ident.kind = ItemKind::Identity;
    vault.put(empty_ident).unwrap();

    // 7. Secure note with body + custom field.
    let mut note = Item::new("Safe Combo");
    note.kind = ItemKind::SecureNote;
    note.notes = "Left 12, Right 34".into();
    note.custom_fields
        .insert("Location".into(), "Hall closet".into());
    vault.put(note).unwrap();

    // 8. Empty secure note.
    let mut empty_note = Item::new("Blank Note");
    empty_note.kind = ItemKind::SecureNote;
    vault.put(empty_note).unwrap();

    // 9. Deleted item — must NOT appear in live CXF export.
    let mut deleted = Item::new("Deleted Secret");
    deleted.password = "deleted-never-export".into();
    let del_rev = vault.put(deleted).unwrap();
    vault.delete(&del_rev.item_id, &del_rev.revision).unwrap();

    // Wrong password refuses without creating a file.
    let wrong_path = dir.path().join("wrong.cxf.json");
    assert!(matches!(
        vault.export_fido_cxf("wrong", &wrong_path, crate::CxfExportOptions::default()),
        Err(Error::InvalidCredentials)
    ));
    assert!(!wrong_path.exists());

    // Export with passkeys included.
    let out_path = dir.path().join("export.cxf.json");
    let summary = vault
        .export_fido_cxf(
            "vault-pass-123",
            &out_path,
            crate::CxfExportOptions::default(),
        )
        .unwrap();
    assert_eq!(
        summary,
        crate::CxfExportSummary {
            items: 8,
            logins: 3,
            notes: 2,
            cards: 1,
            identities: 2,
            passkeys: 1,
            skipped_passkeys: 0,
        }
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&out_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    let bytes = std::fs::read(&out_path).unwrap();
    let text = String::from_utf8(bytes.clone()).unwrap();
    assert!(!text.contains("deleted-never-export"));
    assert!(text.contains(&passkey_b64));

    // Validate top-level CXF 1.0 structure.
    let raw: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(raw["version"]["major"], 1);
    assert_eq!(raw["version"]["minor"], 0);
    assert_eq!(raw["exporter"], "Open Secret Manager");
    assert_eq!(raw["accounts"].as_array().unwrap().len(), 1);
    assert!(raw["accounts"][0]["collections"].as_array().unwrap().len() >= 3);

    // Lossless round-trip back through preview_import(FidoCxfJson).
    let preview = preview_import(ImportFormat::FidoCxfJson, &bytes).unwrap();
    assert_eq!(preview.warnings().len(), 0);
    assert_eq!(preview.valid_count(), 8);

    let by_title = |title: &str| {
        preview
            .items()
            .iter()
            .find(|item| item.title == title)
            .unwrap_or_else(|| panic!("missing round-tripped item {title}"))
    };

    let gh_rt = by_title("GitHub");
    assert_eq!(gh_rt.kind, ItemKind::Login);
    assert_eq!(gh_rt.username, "octocat");
    assert_eq!(gh_rt.password, "gh-super-secret-pw");
    assert_eq!(gh_rt.url, "https://github.com/login");
    assert!(gh_rt.favorite);
    assert_eq!(gh_rt.tags, vec!["Dev", "Work"]);
    assert_eq!(gh_rt.notes, "Primary GitHub login");
    assert_eq!(
        gh_rt.custom_fields.get("Recovery PIN").map(String::as_str),
        Some("9988")
    );
    let gh_totp_rt = crate::totp_code_with_ttl(gh_rt.totp_secret.as_deref().unwrap(), 115).unwrap();
    assert_eq!(gh_totp_rt.code, expected_gh_totp);
    assert_eq!(gh_totp_rt.period, 60);
    assert_eq!(gh_rt.passkeys.len(), 1);
    assert_eq!(gh_rt.passkeys[0].rp_id, "github.com");
    assert_eq!(gh_rt.passkeys[0].user_name, "octocat");
    assert_eq!(gh_rt.passkeys[0].user_display_name, "The Octocat");
    assert_eq!(gh_rt.passkeys[0].created_at, 1_700_000_000);
    assert_eq!(gh_rt.passkeys[0].sign_count, 7);
    assert!(!gh_rt.passkeys[0]
        .assert(&[9_u8; 32], true, 1_800_000_000)
        .unwrap()
        .signature
        .is_empty());

    let mail_rt = by_title("Fastmail");
    assert_eq!(mail_rt.kind, ItemKind::Login);
    assert_eq!(
        mail_rt.totp_secret.as_deref(),
        Some("JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP")
    );
    assert_eq!(mail_rt.tags, vec!["work"]);

    let url_rt = by_title("Bookmark Login");
    assert_eq!(url_rt.kind, ItemKind::Login);
    assert_eq!(url_rt.url, "https://portal.example.test");

    let card_rt = by_title("Everyday Visa");
    assert_eq!(card_rt.kind, ItemKind::Card);
    assert_eq!(
        card_rt
            .custom_fields
            .get(crate::card::NUMBER)
            .map(String::as_str),
        Some("4111111111114242")
    );
    assert_eq!(
        card_rt
            .custom_fields
            .get(crate::card::CARDHOLDER)
            .map(String::as_str),
        Some("Ada Lovelace")
    );
    assert_eq!(
        card_rt
            .custom_fields
            .get(crate::card::BRAND)
            .map(String::as_str),
        Some("Visa")
    );
    assert_eq!(
        card_rt
            .custom_fields
            .get(crate::card::SECURITY_CODE)
            .map(String::as_str),
        Some("789")
    );
    assert_eq!(
        card_rt
            .custom_fields
            .get(crate::card::EXPIRY_MONTH)
            .map(String::as_str),
        Some("09")
    );
    assert_eq!(
        card_rt
            .custom_fields
            .get(crate::card::EXPIRY_YEAR)
            .map(String::as_str),
        Some("2031")
    );
    assert_eq!(
        card_rt.custom_fields.get("PIN").map(String::as_str),
        Some("1357")
    );
    assert_eq!(
        card_rt.custom_fields.get("Valid from").map(String::as_str),
        Some("2026-01")
    );
    assert_eq!(
        card_rt.custom_fields.get("Bank phone").map(String::as_str),
        Some("+1-800-555-0199")
    );
    assert_eq!(card_rt.notes, "Main credit card");
    assert_eq!(card_rt.tags, vec!["Finance"]);

    let ident_rt = by_title("Ada Identity");
    assert_eq!(ident_rt.kind, ItemKind::Identity);
    assert_eq!(
        ident_rt
            .custom_fields
            .get(crate::identity::ADDRESS_3)
            .map(String::as_str),
        Some("Westminster")
    );
    assert_eq!(
        ident_rt
            .custom_fields
            .get(crate::identity::SSN)
            .map(String::as_str),
        Some("123-45-6789")
    );
    assert_eq!(
        ident_rt
            .custom_fields
            .get(crate::identity::PASSPORT_NUMBER)
            .map(String::as_str),
        Some("P-987654")
    );
    assert_eq!(
        ident_rt
            .custom_fields
            .get(crate::identity::LICENSE_NUMBER)
            .map(String::as_str),
        Some("DL-444")
    );
    assert_eq!(
        ident_rt
            .custom_fields
            .get("Document number")
            .map(String::as_str),
        Some("ID-007")
    );
    assert_eq!(
        ident_rt.custom_fields.get("Tax ID").map(String::as_str),
        Some("TAX-991")
    );
    assert_eq!(ident_rt.notes, "Personal identity");

    assert_eq!(by_title("Draft Identity").kind, ItemKind::Identity);

    let note_rt = by_title("Safe Combo");
    assert_eq!(note_rt.kind, ItemKind::SecureNote);
    assert_eq!(note_rt.notes, "Left 12, Right 34");
    assert_eq!(
        note_rt.custom_fields.get("Location").map(String::as_str),
        Some("Hall closet")
    );
    assert_eq!(by_title("Blank Note").kind, ItemKind::SecureNote);

    // Export with passkeys excluded omits private key bytes and counts skipped_passkeys.
    let no_pk_path = dir.path().join("no-passkeys.cxf.json");
    let no_pk_summary = vault
        .export_fido_cxf(
            "vault-pass-123",
            &no_pk_path,
            crate::CxfExportOptions {
                include_passkeys: false,
            },
        )
        .unwrap();
    assert_eq!(no_pk_summary.passkeys, 0);
    assert_eq!(no_pk_summary.skipped_passkeys, 1);
    let no_pk_bytes = std::fs::read(&no_pk_path).unwrap();
    let no_pk_text = String::from_utf8(no_pk_bytes.clone()).unwrap();
    assert!(!no_pk_text.contains(&passkey_b64));
    let no_pk_preview = preview_import(ImportFormat::FidoCxfJson, &no_pk_bytes).unwrap();
    let gh_no_pk = no_pk_preview
        .items()
        .iter()
        .find(|item| item.title == "GitHub")
        .unwrap();
    assert!(gh_no_pk.passkeys.is_empty());
    assert_eq!(gh_no_pk.password, "gh-super-secret-pw");

    // Existing file is never overwritten.
    let err = vault
        .export_fido_cxf(
            "vault-pass-123",
            &out_path,
            crate::CxfExportOptions::default(),
        )
        .unwrap_err();
    assert!(matches!(
        err,
        Error::Io(ref io) if io.kind() == std::io::ErrorKind::AlreadyExists
    ));
    assert_eq!(std::fs::read(&out_path).unwrap(), bytes);

    // Locked vault refuses both verify_password and export_fido_cxf.
    vault.lock();
    assert!(matches!(
        vault.verify_password("vault-pass-123"),
        Err(Error::Locked)
    ));
    let locked_path = dir.path().join("locked.cxf.json");
    assert!(matches!(
        vault.export_fido_cxf(
            "vault-pass-123",
            &locked_path,
            crate::CxfExportOptions::default()
        ),
        Err(Error::Locked)
    ));
    assert!(!locked_path.exists());

    // Empty vault exports valid CXF 1.0 JSON with 0 items.
    let (empty_vault, _) = Vault::create(dir.path().join("empty.db"), "empty-pass-123").unwrap();
    let empty_path = dir.path().join("empty.cxf.json");
    let empty_summary = empty_vault
        .export_fido_cxf(
            "empty-pass-123",
            &empty_path,
            crate::CxfExportOptions::default(),
        )
        .unwrap();
    assert_eq!(empty_summary.items, 0);
    let empty_json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&empty_path).unwrap()).unwrap();
    assert_eq!(empty_json["version"]["major"], 1);
    assert_eq!(
        empty_json["accounts"][0]["items"].as_array().unwrap().len(),
        0
    );
}
