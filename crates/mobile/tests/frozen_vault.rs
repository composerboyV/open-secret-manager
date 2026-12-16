// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! The interface on a copy of the frozen format 7 vault, whose password and
//! contents are written down (`crates/vault-core/fixtures`). The Swift and
//! Kotlin tests on the simulator and the emulator check the same things
//! through the generated bindings (`scripts/test-mobile.sh`).

use std::path::PathBuf;

use osm_mobile::{
    Asks, CardDraft, CustomFieldDraft, Device, DeviceState, IdentityDraft, ItemDraft, ItemKind,
    MobileError, Requester, SyncState, Weakness,
};

const PASSWORD: &str = "fixture password, not a secret";
/// The test vector of RFC 6238 as a base32 secret.
const TOTP: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

fn draft(title: &str, kind: ItemKind) -> ItemDraft {
    ItemDraft {
        title: title.into(),
        kind,
        username: "me@example.test".into(),
        url: " https://forum.example.test ".into(),
        notes: String::new(),
        favorite: false,
        tags: Vec::new(),
        password: Some("first password".into()),
        one_time_code_secret: None,
        card: None,
        identity: None,
        custom_fields: None,
    }
}

fn empty_identity() -> IdentityDraft {
    IdentityDraft {
        title_prefix: String::new(),
        first_name: String::new(),
        middle_name: String::new(),
        last_name: String::new(),
        company: String::new(),
        email: String::new(),
        phone: String::new(),
        address1: String::new(),
        address2: String::new(),
        address3: String::new(),
        city: String::new(),
        state: String::new(),
        postal_code: String::new(),
        country: String::new(),
        ssn: None,
        passport_number: None,
        license_number: None,
    }
}

fn copy_of_the_frozen_vault() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let folder = dir.path().join("device");
    std::fs::create_dir_all(&folder).unwrap();
    let frozen = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../vault-core/fixtures/format-7/vault.sqlite3");
    std::fs::copy(frozen, folder.join("vault.sqlite3")).unwrap();
    (dir, folder)
}

#[test]
fn the_frozen_vault_reads_through_the_interface() {
    let (_dir, folder) = copy_of_the_frozen_vault();
    let device = Device::open_listening_on(folder, 0).unwrap();
    assert_eq!(device.state(), DeviceState::Locked);
    assert!(matches!(device.items(), Err(MobileError::Locked)));
    assert!(matches!(
        device.unlock("not the password".into()),
        Err(MobileError::InvalidCredentials)
    ));
    device.unlock(PASSWORD.into()).unwrap();
    assert_eq!(device.state(), DeviceState::Unlocked);

    let items = device.items().unwrap();
    let titles: Vec<&str> = items.iter().map(|item| item.title.as_str()).collect();
    assert!(
        titles.contains(&"Bank") && titles.contains(&"Mail"),
        "{titles:?}"
    );
    assert!(items.iter().any(|item| item.conflict), "{titles:?}");

    let bank = device.item("fixture-bank".into()).unwrap();
    assert_eq!(
        (bank.title.as_str(), bank.kind, bank.username.as_str()),
        ("Bank", ItemKind::Login, "account 42")
    );
    assert!(bank.has_password && bank.has_one_time_code && bank.favorite);
    assert_eq!(bank.notes, "line one\nline two");
    assert_eq!(
        device.password("fixture-bank".into()).unwrap(),
        "p@ss \"quoted\" \\ and 🔑"
    );
    let code = device.one_time_code("fixture-bank".into()).unwrap();
    assert!(code.len() == 6 && code.bytes().all(|byte| byte.is_ascii_digit()));
    assert_eq!(
        device.password("fixture-mail".into()).unwrap(),
        "third password, with ünïcödé"
    );
    assert!(matches!(
        device.one_time_code("fixture-mail".into()),
        Err(MobileError::NoOneTimeCode)
    ));
    assert!(matches!(
        device.item("no such item".into()),
        Err(MobileError::NotFound)
    ));

    // A copy of a vault is not a device of its vault's devices.
    assert!(matches!(
        device.go_online(),
        Err(MobileError::Network { .. })
    ));
    assert_eq!(device.sync_status().state, SyncState::Offline);
    device.lock();
    assert!(matches!(
        device.password("fixture-bank".into()),
        Err(MobileError::Locked)
    ));
}

#[test]
fn a_folder_without_a_vault_and_one_with_a_damaged_vault_are_told_apart() {
    let dir = tempfile::tempdir().unwrap();
    let empty = Device::open_listening_on(dir.path().join("empty"), 0).unwrap();
    assert_eq!(empty.state(), DeviceState::NoVault);
    assert!(matches!(empty.go_online(), Err(MobileError::NoVault)));
    assert!(matches!(
        empty.join_finish("long enough password".into()),
        Err(MobileError::NotJoining)
    ));

    let damaged = dir.path().join("damaged");
    std::fs::create_dir_all(&damaged).unwrap();
    std::fs::write(damaged.join("vault.sqlite3"), b"not a vault").unwrap();
    assert!(matches!(
        Device::open_listening_on(damaged, 0),
        Err(MobileError::UnreadableVault { .. })
    ));
}

#[test]
fn an_items_history_shows_its_versions_and_a_login_or_a_note_comes_back() {
    let (_dir, folder) = copy_of_the_frozen_vault();
    let device = Device::open_listening_on(folder, 0).unwrap();
    device.unlock(PASSWORD.into()).unwrap();

    // Mail was edited twice: three versions, newest first, each saying
    // what it changed.
    let history = device.history("fixture-mail".into()).unwrap();
    let seen: Vec<(bool, bool, Vec<String>)> = history
        .iter()
        .map(|version| (version.current, version.first, version.changed.clone()))
        .collect();
    assert_eq!(
        seen,
        [
            (true, false, vec!["password".to_owned(), "notes".to_owned()]),
            (false, false, vec!["password".to_owned()]),
            (false, true, vec![]),
        ]
    );
    assert!(history
        .iter()
        .all(|version| version.title == "Mail" && version.this_device));
    // Which fields changed, never what they held.
    assert!(!format!("{history:?}").contains("first password"));
    // Saved before versions said when.
    assert!(history.iter().all(|version| version.saved_at.is_none()));

    // The first version comes back, its password with it.
    let heads = vec![history[0].revision.clone()];
    device
        .restore(
            "fixture-mail".into(),
            history[2].revision.clone(),
            heads.clone(),
        )
        .unwrap();
    assert_eq!(
        device.password("fixture-mail".into()).unwrap(),
        "first password"
    );
    let after = device.history("fixture-mail".into()).unwrap();
    assert_eq!(after.len(), 4);
    // The restore was saved here, and says when.
    assert!(
        after[0].saved_at.is_some() && after[1..].iter().all(|version| version.saved_at.is_none())
    );
    assert!(matches!(
        device.restore("fixture-mail".into(), history[2].revision.clone(), heads),
        Err(MobileError::ChangedElsewhere)
    ));

    // The frozen vault's deleted note is listed, and comes back.
    let deleted = device.deleted_items().unwrap();
    let note = deleted
        .iter()
        .find(|item| item.title == "A note that was deleted")
        .unwrap();
    assert_eq!(note.kind, ItemKind::SecureNote);
    assert_eq!(note.deleted_at, None);
    let note_history = device.history(note.id.clone()).unwrap();
    assert!(note_history[0].deleted && note_history[0].title == "A note that was deleted");
    assert!(matches!(
        device.restore(
            note.id.clone(),
            note_history[0].revision.clone(),
            note.heads.clone()
        ),
        Err(MobileError::InvalidItem { .. })
    ));
    device
        .restore(note.id.clone(), note.last.clone(), note.heads.clone())
        .unwrap();
    assert_eq!(device.item(note.id.clone()).unwrap().notes, "gone");
    assert!(device
        .deleted_items()
        .unwrap()
        .iter()
        .all(|item| item.id != note.id));

    // An item in conflict is left to a computer.
    let conflicted = device
        .items()
        .unwrap()
        .into_iter()
        .find(|item| item.conflict)
        .unwrap();
    let versions = device.history(conflicted.id.clone()).unwrap();
    let oldest = versions.last().unwrap().revision.clone();
    let current: Vec<String> = versions
        .iter()
        .filter(|version| version.current)
        .map(|version| version.revision.clone())
        .collect();
    assert!(matches!(
        device.restore(conflicted.id, oldest, current),
        Err(MobileError::InConflict)
    ));
    device.lock();
    assert!(matches!(
        device.history("fixture-mail".into()),
        Err(MobileError::Locked)
    ));
}

#[test]
fn logins_notes_and_cards_are_created_edited_and_deleted_and_the_rest_is_left_to_a_computer() {
    let (_dir, folder) = copy_of_the_frozen_vault();
    let device = Device::open_listening_on(folder, 0).unwrap();
    assert!(matches!(
        device.create_item(draft("Forum", ItemKind::Login)),
        Err(MobileError::Locked)
    ));
    device.unlock(PASSWORD.into()).unwrap();

    let id = device
        .create_item(draft("  Forum  ", ItemKind::Login))
        .unwrap();
    let forum = device.item(id.clone()).unwrap();
    assert_eq!(
        (forum.title.as_str(), forum.url.as_str(), forum.kind),
        ("Forum", "https://forum.example.test", ItemKind::Login)
    );
    assert_eq!(device.password(id.clone()).unwrap(), "first password");
    let forum_page = Requester::Page {
        origins: vec!["https://forum.example.test".into()],
    };
    assert_eq!(
        device.offer(forum_page, Asks::Login).unwrap().logins.len(),
        1
    );

    // An edit keeps the password unless it names one; a one-time code
    // secret is added, and an empty one removes it.
    let mut edit = draft("Forum", ItemKind::Login);
    edit.username = "someone else".into();
    edit.password = None;
    edit.one_time_code_secret = Some(TOTP.into());
    device
        .update_item(id.clone(), forum.revision.clone(), edit)
        .unwrap();
    let edited = device.item(id.clone()).unwrap();
    assert_eq!(edited.username, "someone else");
    assert!(edited.has_one_time_code);
    assert_eq!(device.password(id.clone()).unwrap(), "first password");
    // An edit of what was read before the last one is refused.
    assert!(matches!(
        device.update_item(
            id.clone(),
            forum.revision.clone(),
            draft("Forum", ItemKind::Login)
        ),
        Err(MobileError::ChangedElsewhere)
    ));
    let mut without_code = draft("Forum", ItemKind::Login);
    without_code.password = None;
    without_code.one_time_code_secret = Some(" ".into());
    device
        .update_item(id.clone(), edited.revision.clone(), without_code)
        .unwrap();
    assert!(!device.item(id.clone()).unwrap().has_one_time_code);

    // A secure note; a title is needed.
    let mut note = draft("Recovery codes", ItemKind::SecureNote);
    note.notes = "one\ntwo".into();
    let note = device.create_item(note).unwrap();
    assert_eq!(device.item(note).unwrap().kind, ItemKind::SecureNote);
    assert!(matches!(
        device.create_item(draft("  ", ItemKind::Login)),
        Err(MobileError::InvalidItem { .. })
    ));

    // A card is made here too, its fields from its own draft.
    let mut card = draft("Everyday card", ItemKind::Card);
    card.card = Some(CardDraft {
        cardholder: "Owner".into(),
        expiry_month: "12".into(),
        expiry_year: "2030".into(),
        brand: None,
        number: Some("5555 5555 5555 4444".into()),
        security_code: Some("321".into()),
    });
    let card = device.create_item(card).unwrap();
    let fields = device.item(card.clone()).unwrap().card.unwrap();
    assert_eq!(
        (fields.brand.as_str(), fields.number_ending.as_deref()),
        ("Mastercard", Some("4444"))
    );
    assert_eq!(
        device.field(card, "Number".into()).unwrap(),
        "5555555555554444"
    );

    // Identities are made and edited here too, with government ID numbers write-only.
    let mut passport = draft("Passport", ItemKind::Identity);
    passport.username = String::new();
    passport.url = String::new();
    passport.password = None;
    passport.identity = Some(IdentityDraft {
        first_name: "Ada".into(),
        last_name: "Lovelace".into(),
        email: "ada@example.test".into(),
        passport_number: Some("P-987654".into()),
        ..empty_identity()
    });
    let passport_id = device.create_item(passport).unwrap();
    let passport_shown = device.item(passport_id.clone()).unwrap();
    let id_fields = passport_shown.identity.unwrap();
    assert_eq!(
        (
            id_fields.first_name.as_str(),
            id_fields.last_name.as_str(),
            id_fields.email.as_str(),
            id_fields.has_passport_number,
            id_fields.has_ssn,
        ),
        ("Ada", "Lovelace", "ada@example.test", true, false)
    );
    assert!(!format!("{id_fields:?}").contains("P-987654"));
    assert_eq!(
        device.field(passport_id, "Passport number".into()).unwrap(),
        "P-987654"
    );

    // Conflicts are still settled on a computer.
    let conflicted = device
        .items()
        .unwrap()
        .into_iter()
        .find(|item| item.conflict)
        .unwrap();
    let conflicted = device.item(conflicted.id).unwrap();
    assert!(matches!(
        device.update_item(
            conflicted.id.clone(),
            conflicted.revision.clone(),
            draft("Mine", ItemKind::Login)
        ),
        Err(MobileError::InConflict)
    ));
    assert!(matches!(
        device.delete_item(conflicted.id.clone(), conflicted.revision.clone()),
        Err(MobileError::InConflict)
    ));

    // Deleted at its current revision, and not at an old one, it is gone.
    let current = device.item(id.clone()).unwrap();
    assert!(matches!(
        device.delete_item(id.clone(), forum.revision),
        Err(MobileError::ChangedElsewhere)
    ));
    device.delete_item(id.clone(), current.revision).unwrap();
    assert!(matches!(device.item(id), Err(MobileError::NotFound)));

    // New passwords come from the shared generator, as the owner chose.
    let options = osm_mobile::default_password_options();
    assert_eq!(options.length, 20);
    let generated = osm_mobile::generate_password(osm_mobile::PasswordOptions {
        length: 24,
        ..options.clone()
    })
    .unwrap();
    assert_eq!(generated.chars().count(), 24);
    let digits = osm_mobile::generate_password(osm_mobile::PasswordOptions {
        length: 64,
        lowercase: false,
        uppercase: false,
        symbols: false,
        ..options.clone()
    })
    .unwrap();
    assert!(digits.bytes().all(|byte| byte.is_ascii_digit()), "{digits}");
    assert!(matches!(
        osm_mobile::generate_password(osm_mobile::PasswordOptions {
            length: 2,
            ..options.clone()
        }),
        Err(MobileError::InvalidItem { .. })
    ));
    assert!(matches!(
        osm_mobile::generate_password(osm_mobile::PasswordOptions {
            lowercase: false,
            uppercase: false,
            digits: false,
            symbols: false,
            ..options
        }),
        Err(MobileError::InvalidItem { .. })
    ));

    // Passphrase generation from the built-in 1,024-word list.
    let phrase_defaults = osm_mobile::default_passphrase_options();
    assert_eq!(phrase_defaults.words, 5);
    assert_eq!(phrase_defaults.separator, "-");
    let phrase = osm_mobile::generate_passphrase(osm_mobile::PassphraseOptions {
        words: 6,
        separator: ".".into(),
        capitalize: true,
        include_number: true,
    })
    .unwrap();
    let parts: Vec<&str> = phrase.split('.').collect();
    assert_eq!(parts.len(), 6, "{phrase}");
    assert!(parts
        .iter()
        .all(|w| w.chars().next().unwrap().is_uppercase()));
    assert_eq!(phrase.chars().filter(|c| c.is_ascii_digit()).count(), 1);
    assert!(matches!(
        osm_mobile::generate_passphrase(osm_mobile::PassphraseOptions {
            words: 2,
            ..phrase_defaults
        }),
        Err(MobileError::InvalidItem { .. })
    ));
    // A draft prints none of what it holds.
    assert_eq!(
        format!("{:?}", draft("Forum", ItemKind::Login)),
        "ItemDraft { kind: Login, .. }"
    );
}

#[test]
fn an_edit_that_met_a_change_made_elsewhere_is_put_on_top_of_it_keeping_what_was_typed() {
    let (_dir, folder) = copy_of_the_frozen_vault();
    let device = Device::open_listening_on(folder, 0).unwrap();
    device.unlock(PASSWORD.into()).unwrap();
    let id = device.create_item(draft("Forum", ItemKind::Login)).unwrap();
    // The phone reads the login to edit it.
    let read = device.item(id.clone()).unwrap();
    let as_read = ItemDraft {
        title: read.title.clone(),
        kind: read.kind,
        username: read.username.clone(),
        url: read.url.clone(),
        notes: read.notes.clone(),
        favorite: read.favorite,
        tags: read.tags.clone(),
        password: None,
        one_time_code_secret: None,
        card: None,
        identity: None,
        custom_fields: None,
    };
    // Meanwhile another device changes its notes and its password.
    device
        .update_item(
            id.clone(),
            read.revision.clone(),
            ItemDraft {
                notes: "changed elsewhere".into(),
                password: Some("password from elsewhere".into()),
                ..as_read.clone()
            },
        )
        .unwrap();
    // The phone's edit, from what it read, renames the account.
    let mine = ItemDraft {
        username: "renamed here".into(),
        ..as_read
    };
    assert!(matches!(
        device.update_item(id.clone(), read.revision.clone(), mine.clone()),
        Err(MobileError::ChangedElsewhere)
    ));
    let rebased = device
        .rebase_edit(id.clone(), read.revision.clone(), mine)
        .unwrap();
    // What changed elsewhere is named; the owner's change is kept, and the
    // rest is as it is now, with no secret put into the draft.
    assert_eq!(rebased.changed_elsewhere, ["password", "notes"]);
    assert_eq!(rebased.draft.username, "renamed here");
    assert_eq!(rebased.draft.notes, "changed elsewhere");
    assert_eq!(rebased.draft.password, None);
    // Nothing was written: saving it at the revision given does.
    assert_eq!(device.item(id.clone()).unwrap().username, "me@example.test");
    device
        .update_item(id.clone(), rebased.revision, rebased.draft)
        .unwrap();
    let saved = device.item(id.clone()).unwrap();
    assert_eq!(
        (saved.username.as_str(), saved.notes.as_str()),
        ("renamed here", "changed elsewhere")
    );
    assert_eq!(
        device.password(id.clone()).unwrap(),
        "password from elsewhere"
    );
    // A revision the item never had is refused.
    assert!(matches!(
        device.rebase_edit(
            id,
            "no such revision".into(),
            draft("Forum", ItemKind::Login)
        ),
        Err(MobileError::NotFound)
    ));
}

#[test]
fn a_card_edit_that_met_a_change_made_elsewhere_keeps_both_changes() {
    let (_dir, folder) = copy_of_the_frozen_vault();
    let device = Device::open_listening_on(folder, 0).unwrap();
    device.unlock(PASSWORD.into()).unwrap();
    let fields = |cardholder: &str, month: &str, number: Option<&str>| CardDraft {
        cardholder: cardholder.into(),
        expiry_month: month.into(),
        expiry_year: "2030".into(),
        brand: None,
        number: number.map(Into::into),
        security_code: None,
    };
    let mut card = draft("Card", ItemKind::Card);
    card.password = None;
    card.card = Some(fields("Owner", "01", Some("4111111111111111")));
    let id = device.create_item(card.clone()).unwrap();
    let read = device.item(id.clone()).unwrap();
    // Another device renames the cardholder; this one, from what it read,
    // changes the month and the number.
    card.card = Some(fields("Owner Renamed", "01", None));
    device
        .update_item(id.clone(), read.revision.clone(), card.clone())
        .unwrap();
    card.card = Some(fields("Owner", "06", Some("5555555555554444")));
    let rebased = device.rebase_edit(id.clone(), read.revision, card).unwrap();
    device
        .update_item(id.clone(), rebased.revision, rebased.draft)
        .unwrap();
    let saved = device.item(id.clone()).unwrap().card.unwrap();
    assert_eq!(
        (
            saved.cardholder.as_str(),
            saved.expiry_month.as_str(),
            saved.number_ending.as_deref()
        ),
        ("Owner Renamed", "06", Some("4444"))
    );
}

#[test]
fn an_edit_or_a_saved_password_keeps_the_fields_of_a_later_build() {
    let (_dir, folder) = copy_of_the_frozen_vault();
    // A login a later build wrote, with a field this one does not know.
    {
        let mut vault = osm_vault_core::Vault::open(folder.join("vault.sqlite3")).unwrap();
        vault.unlock(PASSWORD).unwrap();
        let item: osm_vault_core::Item = serde_json::from_str(
            r#"{"id":"later","title":"Later","kind":"login","username":"me","password":"old","url":"https://later.example.test","notes":"","totp_secret":null,"custom_fields":{},"tags":[],"favorite":false,"passkey":{"credential":"secret key"}}"#,
        )
        .unwrap();
        vault.put(item).unwrap();
    }
    let kept = |folder: &std::path::Path| {
        let mut vault = osm_vault_core::Vault::open(folder.join("vault.sqlite3")).unwrap();
        vault.unlock(PASSWORD).unwrap();
        let item = vault.get("later").unwrap().item;
        (
            item.username.clone(),
            item.password.clone(),
            item.unknown_fields["passkey"]["credential"].clone(),
        )
    };

    let device = Device::open_listening_on(folder.clone(), 0).unwrap();
    device.unlock(PASSWORD.into()).unwrap();
    let later = device.item("later".into()).unwrap();
    let mut edit = draft("Later", ItemKind::Login);
    edit.username = "someone else".into();
    edit.password = None;
    device
        .update_item("later".into(), later.revision, edit)
        .unwrap();
    let later = device.item("later".into()).unwrap();
    // A save of a form on its page (the edit gave it the draft's), which
    // leaves the field alone too.
    device
        .update_saved(
            Requester::Page {
                origins: vec!["https://forum.example.test".into()],
            },
            "later".into(),
            later.revision,
            "someone else".into(),
            "saved password".into(),
        )
        .unwrap();
    drop(device);

    assert_eq!(
        kept(&folder),
        (
            "someone else".to_owned(),
            "saved password".to_owned(),
            serde_json::json!("secret key")
        )
    );
}

#[test]
fn a_peer_store_of_a_later_version_makes_the_device_unreadable_and_is_left_as_it_is() {
    let (_dir, folder) = copy_of_the_frozen_vault();
    drop(Device::open_listening_on(folder.clone(), 0).unwrap());
    let store = folder.join("peers.sqlite3");
    rusqlite::Connection::open(&store)
        .unwrap()
        .pragma_update(None, "user_version", 99)
        .unwrap();
    let before = std::fs::read(&store).unwrap();

    let Err(MobileError::UnreadableVault { reason }) = Device::open_listening_on(folder, 0) else {
        panic!("a peer store of a later version was opened");
    };
    assert_eq!(
        reason,
        "peers.sqlite3 was written by a later version of Open Secret Manager"
    );
    assert_eq!(std::fs::read(&store).unwrap(), before);
}

#[test]
fn records_taken_out_of_the_file_are_said_after_unlocking_until_confirmed() {
    let (_dir, folder) = copy_of_the_frozen_vault();
    // Sealed at its first unlock (format 8), then the first version of Mail
    // taken out past the trigger the app keeps.
    let device = Device::open_listening_on(folder.clone(), 0).unwrap();
    device.unlock(PASSWORD.into()).unwrap();
    assert!(!device.rows_changed());
    drop(device);
    let connection = rusqlite::Connection::open(folder.join("vault.sqlite3")).unwrap();
    connection
        .execute_batch("DROP TRIGGER revisions_no_delete;")
        .unwrap();
    let taken = connection
        .execute(
            "DELETE FROM revisions WHERE item_id='fixture-mail' AND parents=''",
            [],
        )
        .unwrap();
    assert_eq!(taken, 1);
    drop(connection);

    let device = Device::open_listening_on(folder.clone(), 0).unwrap();
    assert!(!device.rows_changed(), "nothing is said while locked");
    device.unlock(PASSWORD.into()).unwrap();
    assert!(device.rows_changed());
    device.lock();
    device.unlock(PASSWORD.into()).unwrap();
    assert!(device.rows_changed(), "said again until confirmed");
    device.confirm_rows_changed().unwrap();
    assert!(!device.rows_changed());
    drop(device);
    let device = Device::open_listening_on(folder, 0).unwrap();
    device.unlock(PASSWORD.into()).unwrap();
    assert!(!device.rows_changed());
}

/// A card's, an identity's, and a login's other fields are named, in the
/// vault's order, and their values given one at a time to copy; a card's
/// own are shown as a card's, its number by its last four digits only. A
/// phone edits a card, keeping the number and code it leaves alone, and
/// does not edit an identity; its edit of a login keeps the login's other
/// fields.
#[test]
fn an_items_other_fields_are_named_and_given_one_at_a_time() {
    let (_dir, folder) = copy_of_the_frozen_vault();
    // A card and an identity, as a computer or an import makes them.
    let (card, identity) = {
        let mut vault = osm_vault_core::Vault::open(folder.join("vault.sqlite3")).unwrap();
        vault.unlock(PASSWORD).unwrap();
        let mut card = osm_vault_core::Item::new("Visa");
        card.kind = osm_vault_core::ItemKind::Card;
        card.custom_fields
            .insert("Number".into(), "4111111111111111".into());
        card.custom_fields
            .insert("Security code".into(), "123".into());
        card.custom_fields
            .insert("Cardholder name".into(), "Owner".into());
        let card = vault.put(card).unwrap().item_id;
        let mut identity = osm_vault_core::Item::new("Passport");
        identity.kind = osm_vault_core::ItemKind::Identity;
        identity
            .custom_fields
            .insert("Passport number".into(), "X1234567".into());
        (card, vault.put(identity).unwrap().item_id)
    };

    let device = Device::open_listening_on(folder, 0).unwrap();
    assert!(matches!(
        device.field("fixture-bank".into(), "PIN".into()),
        Err(MobileError::Locked)
    ));
    device.unlock(PASSWORD.into()).unwrap();

    let shown = device.item(card.clone()).unwrap();
    assert_eq!(shown.kind, ItemKind::Card);
    assert!(shown.fields.is_empty());
    let fields = shown.card.unwrap();
    assert_eq!(
        (
            fields.cardholder.as_str(),
            fields.number_ending.as_deref(),
            fields.has_number,
            fields.has_security_code
        ),
        ("Owner", Some("1111"), true, true)
    );
    assert!(!format!("{fields:?}").contains("4111111111111111"));
    assert!(!shown.has_password);
    assert_eq!(
        device.field(card.clone(), "Security code".into()).unwrap(),
        "123"
    );
    assert!(matches!(
        device.field(card.clone(), "security code".into()),
        Err(MobileError::NoSuchField)
    ));
    let shown = device.item(identity.clone()).unwrap();
    assert_eq!(shown.kind, ItemKind::Identity);
    assert!(shown.fields.is_empty());
    let shown_id = shown.identity.unwrap();
    assert!(shown_id.has_passport_number);
    assert!(!format!("{shown_id:?}").contains("X1234567"));
    assert_eq!(
        device
            .field(identity.clone(), "Passport number".into())
            .unwrap(),
        "X1234567"
    );
    assert!(matches!(
        device.field("no such item".into(), "Number".into()),
        Err(MobileError::NotFound)
    ));

    // A login's own: kept by an edit made here.
    let bank = device.item("fixture-bank".into()).unwrap();
    assert_eq!(bank.fields, ["Branch", "PIN"]);
    assert!(device
        .item("fixture-mail".into())
        .unwrap()
        .fields
        .is_empty());
    device
        .update_item(
            "fixture-bank".into(),
            bank.revision,
            ItemDraft {
                title: "Bank".into(),
                kind: ItemKind::Login,
                username: bank.username,
                url: bank.url,
                notes: "edited on a phone".into(),
                favorite: bank.favorite,
                tags: bank.tags,
                password: None,
                one_time_code_secret: None,
                card: None,
                identity: None,
                custom_fields: None,
            },
        )
        .unwrap();
    assert_eq!(
        device.item("fixture-bank".into()).unwrap().fields,
        ["Branch", "PIN"]
    );
    assert_eq!(
        device.field("fixture-bank".into(), "PIN".into()).unwrap(),
        "0000"
    );
    // A card is edited here: what the draft leaves alone stays.
    let card_now = device.item(card.clone()).unwrap();
    let draft = |title: &str, kind: ItemKind, card: Option<CardDraft>| ItemDraft {
        title: title.into(),
        kind,
        username: String::new(),
        url: String::new(),
        notes: String::new(),
        favorite: false,
        tags: Vec::new(),
        password: None,
        one_time_code_secret: None,
        card,
        identity: None,
        custom_fields: None,
    };
    device
        .update_item(
            card.clone(),
            card_now.revision,
            draft(
                "Visa",
                ItemKind::Card,
                Some(CardDraft {
                    cardholder: "Owner Renamed".into(),
                    expiry_month: "9".into(),
                    expiry_year: "2031".into(),
                    brand: None,
                    number: None,
                    security_code: None,
                }),
            ),
        )
        .unwrap();
    let fields = device.item(card.clone()).unwrap().card.unwrap();
    assert_eq!(
        (
            fields.cardholder.as_str(),
            fields.expiry_month.as_str(),
            fields.expiry_year.as_str()
        ),
        ("Owner Renamed", "09", "2031")
    );
    assert_eq!(
        device.field(card.clone(), "Number".into()).unwrap(),
        "4111111111111111"
    );
    assert_eq!(
        device.field(card.clone(), "Security code".into()).unwrap(),
        "123"
    );
    let listed = device
        .items()
        .unwrap()
        .into_iter()
        .find(|item| item.id == card)
        .unwrap();
    assert_eq!(
        (listed.card_ending.as_deref(), listed.brand.as_deref()),
        (Some("1111"), Some("Visa"))
    );
    // Filled whole, as it is kept, only for a card.
    let filled = device.fill_card(card.clone()).unwrap();
    assert_eq!(
        (
            filled.cardholder.as_str(),
            filled.number.as_str(),
            filled.expiry_month.as_str(),
            filled.expiry_year.as_str(),
            filled.security_code.as_str()
        ),
        ("Owner Renamed", "4111111111111111", "09", "2031", "123")
    );
    assert_eq!(format!("{filled:?}"), "CardFill { .. }");
    assert!(matches!(
        device.fill_card("fixture-bank".into()),
        Err(MobileError::NotACard)
    ));
    // An identity is edited here too: blank secret keeps the stored passport number,
    // concurrent edits rebase cleanly, and delete + restore work as for other items.
    let identity_now = device.item(identity.clone()).unwrap();
    let mut edited_identity = draft("Passport", ItemKind::Identity, None);
    edited_identity.identity = Some(IdentityDraft {
        first_name: "Ada".into(),
        city: "London".into(),
        passport_number: None,
        license_number: Some("DL-42".into()),
        ..empty_identity()
    });
    device
        .update_item(
            identity.clone(),
            identity_now.revision.clone(),
            edited_identity.clone(),
        )
        .unwrap();
    let updated_id = device.item(identity.clone()).unwrap();
    let updated_fields = updated_id.identity.unwrap();
    assert_eq!(
        (
            updated_fields.first_name.as_str(),
            updated_fields.city.as_str(),
            updated_fields.has_passport_number,
            updated_fields.has_license_number,
        ),
        ("Ada", "London", true, true)
    );
    assert_eq!(
        device
            .field(identity.clone(), "Passport number".into())
            .unwrap(),
        "X1234567"
    );
    assert_eq!(
        device
            .field(identity.clone(), "License number".into())
            .unwrap(),
        "DL-42"
    );
    // Rebase keeps my phone edit on top of another device's city change without copying secrets.
    let mut stale_edit = draft("Passport", ItemKind::Identity, None);
    stale_edit.identity = Some(IdentityDraft {
        phone: "+44-1234".into(),
        ..empty_identity()
    });
    let rebased = device
        .rebase_edit(identity.clone(), identity_now.revision, stale_edit)
        .unwrap();
    let rebased_id = rebased.draft.identity.clone().unwrap();
    assert_eq!(
        (
            rebased_id.first_name.as_str(),
            rebased_id.city.as_str(),
            rebased_id.phone.as_str(),
            rebased_id.passport_number.as_deref(),
        ),
        ("Ada", "London", "+44-1234", None)
    );
    device
        .update_item(identity.clone(), rebased.revision, rebased.draft)
        .unwrap();
    let after_rebase = device.item(identity.clone()).unwrap();
    assert_eq!(after_rebase.identity.as_ref().unwrap().phone, "+44-1234");
    device
        .delete_item(identity.clone(), after_rebase.revision)
        .unwrap();
    let deleted = device
        .deleted_items()
        .unwrap()
        .into_iter()
        .find(|entry| entry.id == identity)
        .unwrap();
    device
        .restore(identity.clone(), deleted.last, deleted.heads)
        .unwrap();
    assert_eq!(
        device.item(identity).unwrap().identity.unwrap().city,
        "London"
    );
    device.lock();
    assert!(matches!(
        device.field("fixture-bank".into(), "PIN".into()),
        Err(MobileError::Locked)
    ));
}

#[test]
fn a_logins_passkeys_are_named_kept_through_an_edit_here_and_removed() {
    let (_dir, folder) = copy_of_the_frozen_vault();
    // A passkey, as a computer or an import makes one.
    let (login, credential) = {
        let mut vault = osm_vault_core::Vault::open(folder.join("vault.sqlite3")).unwrap();
        vault.unlock(PASSWORD).unwrap();
        let made = osm_vault_core::passkey::Registering {
            rp_id: "passkeys.example".into(),
            rp_name: "Passkeys".into(),
            user_handle: vec![7; 16],
            user_name: "owner".into(),
            user_display_name: "Owner".into(),
            challenge: vec![1; 32],
            exclude: Vec::new(),
            user_verification: osm_vault_core::passkey::UserVerification::Preferred,
        }
        .create(true, 1_767_225_600)
        .unwrap();
        let credential = made.passkey.credential_id.clone();
        let saved = vault
            .save_passkey_as_login(made.passkey, "Passkey site")
            .unwrap();
        (saved.item_id, credential)
    };
    let device = Device::open_listening_on(folder, 0).unwrap();
    device.unlock(PASSWORD.into()).unwrap();
    let listed = |device: &Device| {
        device
            .items()
            .unwrap()
            .into_iter()
            .find(|item| item.id == login)
            .unwrap()
            .passkeys
    };
    assert_eq!(listed(&device), 1);
    let shown = device.item(login.clone()).unwrap();
    assert_eq!(
        shown.passkeys,
        [osm_mobile::PasskeyDetail {
            credential_id: credential.clone(),
            rp_id: "passkeys.example".into(),
            user_name: "owner".into(),
            user_display_name: "Owner".into(),
            created_at: 1_767_225_600,
        }]
    );
    assert_eq!(
        (shown.username.as_str(), shown.url.as_str()),
        ("owner", "https://passkeys.example")
    );

    // An edit here keeps it; a login with one stays a login.
    let mut edit = draft("Passkey site, renamed", ItemKind::Login);
    edit.password = None;
    device
        .update_item(login.clone(), shown.revision.clone(), edit.clone())
        .unwrap();
    let shown = device.item(login.clone()).unwrap();
    assert_eq!(shown.passkeys.len(), 1);
    edit.kind = ItemKind::Card;
    assert!(device
        .update_item(login.clone(), shown.revision.clone(), edit)
        .is_err());

    device
        .remove_passkey(login.clone(), shown.revision, credential.clone())
        .unwrap();
    let shown = device.item(login.clone()).unwrap();
    assert!(shown.passkeys.is_empty());
    assert_eq!(listed(&device), 0);
    assert!(matches!(
        device.remove_passkey(login.clone(), shown.revision, credential),
        Err(MobileError::NotFound)
    ));
    assert_eq!(device.history(login).unwrap()[0].changed, ["passkeys"]);
}

/// A site's request to make a passkey for example.test, as an app or a
/// browser hands it on.
fn creation(rp_id: &str, exclude: &[&str]) -> String {
    serde_json::json!({
        "rp": { "id": rp_id, "name": "Example" },
        "user": { "id": "AQIDBA", "name": "owner", "displayName": "Owner" },
        "challenge": "Y2hhbGxlbmdlLWNoYWxsZW5nZQ",
        "pubKeyCredParams": [{ "type": "public-key", "alg": -7 }],
        "excludeCredentials": exclude.iter().map(|id| serde_json::json!({ "type": "public-key", "id": id })).collect::<Vec<_>>(),
        "authenticatorSelection": { "residentKey": "required", "userVerification": "required" },
    })
    .to_string()
}

fn sign_in(rp_id: &str, allowed: &[&str]) -> String {
    serde_json::json!({
        "challenge": "c2lnbi1pbi1jaGFsbGVuZ2U",
        "rpId": rp_id,
        "allowCredentials": allowed.iter().map(|id| serde_json::json!({ "type": "public-key", "id": id })).collect::<Vec<_>>(),
        "userVerification": "preferred",
    })
    .to_string()
}

fn unbase64(text: &serde_json::Value) -> Vec<u8> {
    use base64ct::{Base64UrlUnpadded, Encoding};
    Base64UrlUnpadded::decode_vec(text.as_str().unwrap()).unwrap()
}

/// Whether a sign-in's signature is over its authenticator data and
/// `hash`, by the key the registration gave.
fn signed(registration: &serde_json::Value, assertion: &serde_json::Value, hash: &[u8]) -> bool {
    use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
    use p256::pkcs8::DecodePublicKey;
    let key = VerifyingKey::from_public_key_der(&unbase64(&registration["response"]["publicKey"]))
        .unwrap();
    let mut message = unbase64(&assertion["response"]["authenticatorData"]);
    message.extend_from_slice(hash);
    key.verify(
        &message,
        &Signature::from_der(&unbase64(&assertion["response"]["signature"])).unwrap(),
    )
    .is_ok()
}

#[test]
fn a_passkey_is_made_and_signed_with_for_an_app_and_for_a_page_of_a_trusted_browser() {
    use osm_mobile::{PasskeyCaller, PasskeyRefusal, PasskeyVerification};
    use osm_vault_core::passkey::client_data_hash;
    let (_dir, folder) = copy_of_the_frozen_vault();
    let device = Device::open_listening_on(folder, 0).unwrap();
    let app = PasskeyCaller::App {
        certificate_sha256: vec![0xab; 32],
    };
    assert!(matches!(
        device.passkey_creation(creation("example.test", &[]), app.clone()),
        Err(MobileError::Locked)
    ));
    // Checked without the vault, for offering this app while it is locked.
    osm_mobile::check_passkey_request(creation("example.test", &[]), app.clone(), true).unwrap();
    osm_mobile::check_passkey_request(sign_in("example.test", &[]), app.clone(), false).unwrap();
    assert!(matches!(
        osm_mobile::check_passkey_request(creation("github.io", &[]), app.clone(), true),
        Err(MobileError::PasskeyRefused {
            refusal: PasskeyRefusal::Site,
            ..
        })
    ));
    assert!(
        osm_mobile::check_passkey_request(creation("example.test", &[]), app.clone(), false)
            .is_err()
    );
    device.unlock(PASSWORD.into()).unwrap();
    let mut login = draft("Example", ItemKind::Login);
    login.url = "https://login.example.test/sign-in".into();
    let existing = device.create_item(login).unwrap();

    // What the owner is asked, with the site's logins to add it to.
    let asked = device
        .passkey_creation(creation("example.test", &[]), app.clone())
        .unwrap();
    assert_eq!(
        (
            asked.rp_id.as_str(),
            asked.user_name.as_str(),
            asked.verification
        ),
        ("example.test", "owner", PasskeyVerification::Required)
    );
    // The fixture's bank and mail are on the site too.
    let mut logins = asked
        .logins
        .iter()
        .map(|login| login.id.as_str())
        .collect::<Vec<_>>();
    logins.sort();
    let mut expected = vec![existing.as_str(), "fixture-bank", "fixture-mail"];
    expected.sort();
    assert_eq!(logins, expected);
    // Verification the site requires, or a site no passkey may be for, is
    // refused.
    assert!(matches!(
        device.create_passkey(creation("example.test", &[]), app.clone(), false, None),
        Err(MobileError::NotVerified)
    ));
    assert!(matches!(
        device.passkey_creation(creation("com", &[]), app.clone()),
        Err(MobileError::PasskeyRefused {
            refusal: PasskeyRefusal::Site,
            ..
        })
    ));

    // For an app: its client data is made here, with its own origin,
    // whatever it sent.
    let made: serde_json::Value = serde_json::from_str(
        &device
            .create_passkey(creation("example.test", &[]), app.clone(), true, None)
            .unwrap(),
    )
    .unwrap();
    let client_data = unbase64(&made["response"]["clientDataJSON"]);
    let client_data: serde_json::Value = serde_json::from_slice(&client_data).unwrap();
    assert_eq!(client_data["type"], "webauthn.create");
    assert_eq!(
        client_data["origin"],
        "android:apk-key-hash:q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s"
    );
    let credential = made["id"].as_str().unwrap().to_owned();
    // A new login, named for the site.
    let saved = device
        .items()
        .unwrap()
        .into_iter()
        .find(|item| item.passkeys == 1)
        .unwrap();
    assert_eq!(
        (saved.title.as_str(), saved.username.as_str()),
        ("example.test", "owner")
    );
    // Asked again with the passkey excluded: refused once the owner chose
    // to save.
    assert!(matches!(
        device.create_passkey(
            creation("example.test", &[&credential]),
            app.clone(),
            true,
            None
        ),
        Err(MobileError::PasskeyExists)
    ));

    // And signed in with.
    let offered = device
        .passkey_sign_in(sign_in("example.test", &[]), app.clone())
        .unwrap();
    assert_eq!(offered.passkeys.len(), 1);
    assert_eq!(
        (
            offered.passkeys[0].credential_id.as_str(),
            offered.passkeys[0].user_name.as_str(),
            offered.verification
        ),
        (credential.as_str(), "owner", PasskeyVerification::Preferred)
    );
    let assertion: serde_json::Value = serde_json::from_str(
        &device
            .sign_in_with_passkey(
                sign_in("example.test", &[]),
                app.clone(),
                saved.id.clone(),
                credential.clone(),
                false,
            )
            .unwrap(),
    )
    .unwrap();
    let client_data = unbase64(&assertion["response"]["clientDataJSON"]);
    assert!(signed(&made, &assertion, &client_data_hash(&client_data)));
    assert_eq!(unbase64(&assertion["response"]["userHandle"]), [1, 2, 3, 4]);
    // Not one the site takes.
    assert!(matches!(
        device.sign_in_with_passkey(
            sign_in("example.test", &["AQID"]),
            app.clone(),
            saved.id.clone(),
            credential.clone(),
            false
        ),
        Err(MobileError::NotFound)
    ));
    assert!(device
        .passkey_sign_in(sign_in("other.test", &[]), app.clone())
        .unwrap()
        .passkeys
        .is_empty());

    // For a page of a trusted browser, which made the client data: its hash
    // is signed, and the response holds a placeholder.
    let page = |hash: Option<Vec<u8>>| PasskeyCaller::Page {
        origin: "https://www.example.test/".into(),
        client_data_hash: hash,
    };
    let hash = vec![0x5a; 32];
    let made_there: serde_json::Value = serde_json::from_str(
        &device
            .create_passkey(
                creation("example.test", &[]),
                page(Some(hash.clone())),
                true,
                Some(existing.clone()),
            )
            .unwrap(),
    )
    .unwrap();
    assert_eq!(made_there["response"]["clientDataJSON"], "e30");
    assert_eq!(device.item(existing.clone()).unwrap().passkeys.len(), 1);
    let assertion: serde_json::Value = serde_json::from_str(
        &device
            .sign_in_with_passkey(
                sign_in("example.test", &[made_there["id"].as_str().unwrap()]),
                page(Some(hash.clone())),
                existing.clone(),
                made_there["id"].as_str().unwrap().into(),
                true,
            )
            .unwrap(),
    )
    .unwrap();
    assert_eq!(assertion["response"]["clientDataJSON"], "e30");
    assert!(signed(&made_there, &assertion, &hash));
    // Without its own client data, a browser's is made here for the page.
    let assertion: serde_json::Value = serde_json::from_str(
        &device
            .sign_in_with_passkey(
                sign_in("example.test", &[]),
                page(None),
                existing.clone(),
                made_there["id"].as_str().unwrap().into(),
                true,
            )
            .unwrap(),
    )
    .unwrap();
    let client_data = unbase64(&assertion["response"]["clientDataJSON"]);
    let read: serde_json::Value = serde_json::from_slice(&client_data).unwrap();
    assert_eq!(read["origin"], "https://www.example.test");
    assert!(signed(
        &made_there,
        &assertion,
        &client_data_hash(&client_data)
    ));
    // A page may not use another site's passkeys, nor an app speak as a
    // page of an origin that is not https, nor give a hash of another
    // length.
    assert!(matches!(
        device.passkey_sign_in(sign_in("other.test", &[]), page(None)),
        Err(MobileError::PasskeyRefused {
            refusal: PasskeyRefusal::Site,
            ..
        })
    ));
    assert!(matches!(
        device.passkey_sign_in(
            sign_in("example.test", &[]),
            PasskeyCaller::Page {
                origin: "http://www.example.test".into(),
                client_data_hash: None
            }
        ),
        Err(MobileError::InvalidOrigin)
    ));
    assert!(matches!(
        device.passkey_sign_in(sign_in("example.test", &[]), page(Some(vec![1; 31]))),
        Err(MobileError::PasskeyRefused {
            refusal: PasskeyRefusal::Malformed,
            ..
        })
    ));
    // Saving a passkey into an existing login for another RP is refused before creation.
    let other_site = device
        .create_item(ItemDraft {
            title: "Other".into(),
            kind: ItemKind::Login,
            username: "someone".into(),
            url: "https://other.test".into(),
            notes: String::new(),
            favorite: false,
            tags: Vec::new(),
            password: Some("pw".into()),
            one_time_code_secret: None,
            card: None,
            identity: None,
            custom_fields: None,
        })
        .unwrap();
    assert!(matches!(
        device.create_passkey(
            creation("example.test", &[]),
            page(None),
            true,
            Some(other_site),
        ),
        Err(MobileError::NotForThisPage)
    ));

    // `members.linode.com` is a public suffix, so a login on a host under
    // it is another site than `linode.com`: it is not offered for a passkey
    // of `linode.com`, and one may not go on it, though it may on one of
    // `linode.com`'s own.
    let login = |title: &str, url: &str| {
        device
            .create_item(ItemDraft {
                title: title.into(),
                kind: ItemKind::Login,
                username: "someone".into(),
                url: url.into(),
                notes: String::new(),
                favorite: false,
                tags: Vec::new(),
                password: Some("pw".into()),
                one_time_code_secret: None,
                card: None,
                identity: None,
                custom_fields: None,
            })
            .unwrap()
    };
    let tenant = login("Tenant", "https://li1-2.members.linode.com/login");
    let own = login("Own", "https://linode.com/login");
    let cloud = PasskeyCaller::Page {
        origin: "https://cloud.linode.com/".into(),
        client_data_hash: None,
    };
    let offered = device
        .passkey_creation(creation("linode.com", &[]), cloud.clone())
        .unwrap()
        .logins
        .into_iter()
        .map(|login| login.id)
        .collect::<Vec<_>>();
    assert_eq!(offered, std::slice::from_ref(&own));
    assert!(matches!(
        device.create_passkey(
            creation("linode.com", &[]),
            cloud.clone(),
            true,
            Some(tenant.clone()),
        ),
        Err(MobileError::NotForThisPage)
    ));
    assert!(device.item(tenant).unwrap().passkeys.is_empty());
    device
        .create_passkey(creation("linode.com", &[]), cloud, true, Some(own.clone()))
        .unwrap();
    assert_eq!(device.item(own).unwrap().passkeys.len(), 1);
}

#[test]
fn ios_passkey_creation_and_assertion_verify_end_to_end() {
    use osm_mobile::{
        IosPasskeyAssertionRequest, IosPasskeyRegistrationRequest, PasskeyRefusal,
        PasskeyVerification,
    };
    use p256::ecdsa::{signature::Verifier, DerSignature, VerifyingKey};

    let (_dir, folder) = copy_of_the_frozen_vault();
    let device = Device::open_listening_on(folder, 0).unwrap();
    let hash = vec![0x3c_u8; 32];
    let reg_req =
        |rp_id: &str, algs: Vec<i64>, exclude: Vec<Vec<u8>>, verification: PasskeyVerification| {
            IosPasskeyRegistrationRequest {
                rp_id: rp_id.into(),
                user_handle: vec![1, 2, 3, 4],
                user_name: "alice@example.test".into(),
                client_data_hash: hash.clone(),
                algorithms: algs,
                exclude_credential_ids: exclude,
                verification,
            }
        };

    // Locked vault is refused.
    assert!(matches!(
        device.ios_passkey_creation(reg_req(
            "example.test",
            vec![-7],
            vec![],
            PasskeyVerification::Preferred
        )),
        Err(MobileError::Locked)
    ));
    device.unlock(PASSWORD.into()).unwrap();

    // Bad clientDataHash length, public suffixes, and unsupported algorithms are refused.
    let mut bad_hash = reg_req(
        "example.test",
        vec![-7],
        vec![],
        PasskeyVerification::Preferred,
    );
    bad_hash.client_data_hash = vec![0x3c; 31];
    assert!(matches!(
        device.ios_passkey_creation(bad_hash),
        Err(MobileError::PasskeyRefused {
            refusal: PasskeyRefusal::Malformed,
            ..
        })
    ));
    assert!(matches!(
        device.ios_passkey_creation(reg_req(
            "github.io",
            vec![-7],
            vec![],
            PasskeyVerification::Preferred
        )),
        Err(MobileError::PasskeyRefused {
            refusal: PasskeyRefusal::Site,
            ..
        })
    ));
    assert!(matches!(
        device.ios_passkey_creation(reg_req(
            "example.test",
            vec![-257],
            vec![],
            PasskeyVerification::Preferred
        )),
        Err(MobileError::PasskeyRefused {
            refusal: PasskeyRefusal::Algorithm,
            ..
        })
    ));

    // User verification Required without verified=true is refused.
    assert!(matches!(
        device.ios_create_passkey(
            reg_req(
                "example.test",
                vec![-7],
                vec![],
                PasskeyVerification::Required
            ),
            false,
            None,
        ),
        Err(MobileError::NotVerified)
    ));

    // Create a new passkey as a new login for example.test.
    let info = device
        .ios_passkey_creation(reg_req(
            "example.test",
            vec![-7],
            vec![],
            PasskeyVerification::Required,
        ))
        .unwrap();
    assert_eq!(info.rp_id, "example.test");
    assert_eq!(info.user_name, "alice@example.test");
    assert!(info.logins.iter().any(|login| login.id == "fixture-bank"));

    let created = device
        .ios_create_passkey(
            reg_req(
                "example.test",
                vec![-7],
                vec![],
                PasskeyVerification::Required,
            ),
            true,
            None,
        )
        .unwrap();
    assert_eq!(created.rp_id, "example.test");
    assert_eq!(created.credential_id.len(), 16);
    assert!(!created.attestation_object.is_empty());

    // Extract authData & COSE EC2 P-256 public key (x, y) from canonical CBOR attestationObject:
    // {"fmt": "none", "attStmt": {}, "authData": <bytes>}
    let marker = b"authData";
    let pos = created
        .attestation_object
        .windows(marker.len())
        .position(|w| w == marker)
        .expect("authData in attestationObject")
        + marker.len();
    let (auth_data_len, hdr) = match created.attestation_object[pos] {
        0x58 => (created.attestation_object[pos + 1] as usize, 2),
        0x59 => (
            u16::from_be_bytes([
                created.attestation_object[pos + 1],
                created.attestation_object[pos + 2],
            ]) as usize,
            3,
        ),
        other => panic!("unexpected CBOR byte string head {other:#x}"),
    };
    let auth_data = &created.attestation_object[pos + hdr..pos + hdr + auth_data_len];
    // UP | UV | BE | BS | AT = 0x01 | 0x04 | 0x08 | 0x10 | 0x40 = 0x5d
    assert_eq!(auth_data[32], 0x5d);
    let cred_len = u16::from_be_bytes([auth_data[53], auth_data[54]]) as usize;
    assert_eq!(
        &auth_data[55..55 + cred_len],
        created.credential_id.as_slice()
    );
    let cose = &auth_data[55 + cred_len..];
    // Canonical COSE key ends with: 0x21 (-2), 0x58 0x20 <32-byte x>, 0x22 (-3), 0x58 0x20 <32-byte y>
    let x_pos = cose
        .windows(3)
        .position(|w| w == [0x21, 0x58, 0x20])
        .unwrap()
        + 3;
    let y_pos = cose
        .windows(3)
        .position(|w| w == [0x22, 0x58, 0x20])
        .unwrap()
        + 3;
    let mut sec1 = [0_u8; 65];
    sec1[0] = 0x04;
    sec1[1..33].copy_from_slice(&cose[x_pos..x_pos + 32]);
    sec1[33..65].copy_from_slice(&cose[y_pos..y_pos + 32]);
    let verifying_key = VerifyingKey::from_sec1_bytes(&sec1).unwrap();

    // Excluding the existing credential is refused with PasskeyExists.
    assert!(matches!(
        device.ios_create_passkey(
            reg_req(
                "example.test",
                vec![-7],
                vec![created.credential_id.clone()],
                PasskeyVerification::Preferred,
            ),
            true,
            None,
        ),
        Err(MobileError::PasskeyExists)
    ));

    // Attaching a passkey to an existing off-site login is refused, while on-site succeeds.
    let other_login = device
        .create_item(ItemDraft {
            title: "Other".into(),
            kind: ItemKind::Login,
            username: "u".into(),
            url: "https://other.test".into(),
            notes: String::new(),
            favorite: false,
            tags: Vec::new(),
            password: Some("pw".into()),
            one_time_code_secret: None,
            card: None,
            identity: None,
            custom_fields: None,
        })
        .unwrap();
    assert!(matches!(
        device.ios_create_passkey(
            reg_req(
                "example.test",
                vec![],
                vec![],
                PasskeyVerification::Preferred
            ),
            true,
            Some(other_login),
        ),
        Err(MobileError::NotForThisPage)
    ));

    // Sign-in lists the created passkey, filters by allowed_credential_ids, and verifies ECDSA signature.
    let sign_req = IosPasskeyAssertionRequest {
        rp_id: "example.test".into(),
        client_data_hash: hash.clone(),
        allowed_credential_ids: vec![],
        verification: PasskeyVerification::Required,
    };
    let offered = device.ios_passkey_sign_in(sign_req.clone()).unwrap();
    assert_eq!(offered.passkeys.len(), 1);
    let choice = &offered.passkeys[0];
    assert_eq!(choice.user_name, "alice@example.test");

    // Unverified assertion refused when Required.
    assert!(matches!(
        device.ios_sign_in_with_passkey(
            sign_req.clone(),
            choice.item_id.clone(),
            choice.credential_id.clone(),
            false,
        ),
        Err(MobileError::NotVerified)
    ));

    // Unlisted credential ID refused when allowed_credential_ids excludes it.
    let restricted = IosPasskeyAssertionRequest {
        rp_id: "example.test".into(),
        client_data_hash: hash.clone(),
        allowed_credential_ids: vec![vec![0xaa; 16]],
        verification: PasskeyVerification::Preferred,
    };
    assert!(device
        .ios_passkey_sign_in(restricted.clone())
        .unwrap()
        .passkeys
        .is_empty());
    assert!(matches!(
        device.ios_sign_in_with_passkey(
            restricted,
            choice.item_id.clone(),
            choice.credential_id.clone(),
            true,
        ),
        Err(MobileError::NotFound)
    ));

    // Valid assertion with UV=1 verifies cryptographically against the registered public key.
    let assertion = device
        .ios_sign_in_with_passkey(
            sign_req,
            choice.item_id.clone(),
            choice.credential_id.clone(),
            true,
        )
        .unwrap();
    assert_eq!(assertion.rp_id, "example.test");
    assert_eq!(assertion.credential_id, created.credential_id);
    assert_eq!(assertion.user_handle, vec![1, 2, 3, 4]);
    // UP | UV | BE | BS = 0x1d
    assert_eq!(assertion.authenticator_data[32], 0x1d);
    let mut signed_bytes = assertion.authenticator_data.clone();
    signed_bytes.extend_from_slice(&hash);
    let sig = DerSignature::from_bytes(&assertion.signature).unwrap();
    verifying_key.verify(&signed_bytes, &sig).unwrap();

    // Assertion with Discouraged and verified=false clears UV bit (0x19) and still verifies.
    let unverified_req = IosPasskeyAssertionRequest {
        rp_id: "example.test".into(),
        client_data_hash: hash.clone(),
        allowed_credential_ids: vec![created.credential_id.clone()],
        verification: PasskeyVerification::Discouraged,
    };
    let assertion_no_uv = device
        .ios_sign_in_with_passkey(
            unverified_req,
            choice.item_id.clone(),
            choice.credential_id.clone(),
            false,
        )
        .unwrap();
    assert_eq!(assertion_no_uv.authenticator_data[32], 0x19);
    let mut signed_bytes_no_uv = assertion_no_uv.authenticator_data.clone();
    signed_bytes_no_uv.extend_from_slice(&hash);
    let sig_no_uv = DerSignature::from_bytes(&assertion_no_uv.signature).unwrap();
    verifying_key
        .verify(&signed_bytes_no_uv, &sig_no_uv)
        .unwrap();
}

#[test]
fn the_password_changes_given_the_current_one_and_a_long_enough_new_one() {
    let (_dir, folder) = copy_of_the_frozen_vault();
    let device = Device::open_listening_on(folder.clone(), 0).unwrap();
    let new = "a new password for this phone";
    // Only while unlocked.
    assert!(matches!(
        device.change_password(PASSWORD.into(), new.into()),
        Err(MobileError::Locked)
    ));
    device.unlock(PASSWORD.into()).unwrap();
    // Re-calling unlock while already unlocked verifies the password.
    assert!(matches!(
        device.unlock("not the password".into()),
        Err(MobileError::InvalidCredentials)
    ));
    device.unlock(PASSWORD.into()).unwrap();
    assert!(matches!(
        device.change_password("not the password".into(), new.into()),
        Err(MobileError::InvalidCredentials)
    ));
    assert!(matches!(
        device.change_password(PASSWORD.into(), "eleven char".into()),
        Err(MobileError::PasswordTooShort { minimum: 12 })
    ));
    device.change_password(PASSWORD.into(), new.into()).unwrap();
    // Still unlocked; from the next unlock on, only the new one opens it.
    assert_eq!(device.state(), DeviceState::Unlocked);
    device.lock();
    assert!(matches!(
        device.unlock(PASSWORD.into()),
        Err(MobileError::InvalidCredentials)
    ));
    device.unlock(new.into()).unwrap();
    assert!(device
        .items()
        .unwrap()
        .iter()
        .any(|item| item.title == "Bank"));
    // And so when the folder is opened again.
    drop(device);
    let again = Device::open_listening_on(folder, 0).unwrap();
    again.unlock(new.into()).unwrap();
}

#[test]
fn password_health_names_the_weak_and_the_shared_without_a_password() {
    let (_dir, folder) = copy_of_the_frozen_vault();
    let device = Device::open_listening_on(folder, 0).unwrap();
    assert!(matches!(device.password_health(), Err(MobileError::Locked)));
    device.unlock(PASSWORD.into()).unwrap();

    let make = |title: &str, url: &str, password: &str| {
        let mut one = draft(title, ItemKind::Login);
        one.url = url.into();
        one.password = Some(password.into());
        device.create_item(one).unwrap()
    };
    let first = make("Shared one", "https://one.test", "Zq7!rT9#vLm2qXa");
    let second = make("Shared two", "https://two.test", "Zq7!rT9#vLm2qXa");
    let weak = make("Weak", "https://weak.test", "kjhdsfpq");

    let health = device.password_health().unwrap();
    assert!(health
        .weak
        .iter()
        .any(|found| found.id == weak && found.reasons == [Weakness::OneKind]));
    let mut together = vec![first.clone(), second.clone()];
    together.sort();
    assert!(health.reused.iter().any(|set| set.ids == together));

    // It names ids and reasons: the passwords are in nothing it prints.
    let printed = format!("{health:?}");
    assert!(!printed.contains("kjhdsfpq") && !printed.contains(&first));

    // A password edited alone changes the answer, though the list of items
    // reads the same.
    let before = device.items().unwrap();
    let mut changed = draft("Shared two", ItemKind::Login);
    changed.url = "https://two.test".into();
    changed.password = Some("another-Strong#4-x".into());
    let revision = device.item(second.clone()).unwrap().revision;
    device.update_item(second, revision, changed).unwrap();
    assert_eq!(
        device.items().unwrap().len(),
        before.len(),
        "no item came or went"
    );
    let after = device.password_health().unwrap();
    assert!(!after.reused.iter().any(|set| set.ids == together));
}

#[test]
fn mobile_tags_round_trip_and_rebase_across_concurrent_edits() {
    let (_dir, folder) = copy_of_the_frozen_vault();
    let device = Device::open_listening_on(folder, 0).unwrap();
    device.unlock(PASSWORD.into()).unwrap();

    let mut created_draft = draft("Tagged Login", ItemKind::Login);
    created_draft.tags = vec![" Work ".into(), "dev".into(), "work".into(), "".into()];
    let id = device.create_item(created_draft.clone()).unwrap();

    let detail = device.item(id.clone()).unwrap();
    assert_eq!(detail.tags, vec!["Work", "dev"]);
    let summary = device
        .items()
        .unwrap()
        .into_iter()
        .find(|entry| entry.id == id)
        .unwrap();
    assert_eq!(summary.tags, vec!["Work", "dev"]);

    // Another device edits tags concurrently; local edit that did not touch tags rebases cleanly.
    let mut remote = created_draft.clone();
    remote.password = None;
    remote.tags = vec!["Work".into(), "ops".into()];
    device
        .update_item(id.clone(), detail.revision.clone(), remote)
        .unwrap();

    let mut local = created_draft;
    local.password = None;
    local.username = "updated@example.test".into();
    let rebased = device
        .rebase_edit(id.clone(), detail.revision, local)
        .unwrap();
    assert_eq!(rebased.changed_elsewhere, vec!["tags"]);
    assert_eq!(rebased.draft.username, "updated@example.test");
    assert_eq!(rebased.draft.tags, vec!["Work", "ops"]);

    device
        .update_item(id.clone(), rebased.revision, rebased.draft)
        .unwrap();
    let final_detail = device.item(id).unwrap();
    assert_eq!(final_detail.username, "updated@example.test");
    assert_eq!(final_detail.tags, vec!["Work", "ops"]);
}

#[test]
fn mobile_one_time_code_with_ttl_and_totp_uri_validation() {
    let (_dir, folder) = copy_of_the_frozen_vault();
    let device = Device::open_listening_on(folder, 0).unwrap();
    assert!(matches!(
        device.one_time_code_with_ttl("fixture-bank".into()),
        Err(MobileError::Locked)
    ));
    device.unlock(PASSWORD.into()).unwrap();

    let live = device
        .one_time_code_with_ttl("fixture-bank".into())
        .unwrap();
    assert_eq!(live.code.len(), 6);
    assert!(live.code.bytes().all(|b| b.is_ascii_digit()));
    assert_eq!(live.period, 30);
    assert!((1..=30).contains(&live.remaining_seconds));
    assert!(!format!("{live:?}").contains(&live.code));

    assert!(matches!(
        device.one_time_code_with_ttl("fixture-mail".into()),
        Err(MobileError::NoOneTimeCode)
    ));

    assert!(osm_mobile::is_valid_totp_uri(format!(
        "otpauth://totp/Example:me?secret={TOTP}&algorithm=SHA256&digits=6&period=30"
    )));
    assert!(!osm_mobile::is_valid_totp_uri(TOTP.into()));
    assert!(!osm_mobile::is_valid_totp_uri(format!(
        "otpauth://hotp/Example:me?secret={TOTP}"
    )));
    assert!(!osm_mobile::is_valid_totp_uri("OSM-PAIR1-something".into()));
}

#[test]
fn mobile_custom_fields_edit_rebase_and_trash_purge() {
    let (_dir, folder) = copy_of_the_frozen_vault();
    let device = Device::open_listening_on(folder, 0).unwrap();
    device.unlock(PASSWORD.into()).unwrap();

    // Redacted Debug never prints custom field names or secret values.
    let redacted = CustomFieldDraft {
        name: "PIN".into(),
        value: Some("987654".into()),
    };
    let shown = format!("{redacted:?}");
    assert!(!shown.contains("PIN") && !shown.contains("987654"));

    // Create item with custom fields, keep untouched via None, add/replace/remove.
    let mut created_draft = draft("Broker", ItemKind::Login);
    created_draft.custom_fields = Some(vec![
        CustomFieldDraft {
            name: "PIN".into(),
            value: Some("1234".into()),
        },
        CustomFieldDraft {
            name: "Support".into(),
            value: Some("1588-0000".into()),
        },
    ]);
    let id = device.create_item(created_draft.clone()).unwrap();
    let read = device.item(id.clone()).unwrap();
    assert_eq!(read.fields, vec!["PIN", "Support"]);
    assert_eq!(device.field(id.clone(), "PIN".into()).unwrap(), "1234");

    // Another device adds "Branch" and deletes "Support" concurrently.
    let mut elsewhere = created_draft.clone();
    elsewhere.password = None;
    elsewhere.custom_fields = Some(vec![
        CustomFieldDraft {
            name: "PIN".into(),
            value: None,
        },
        CustomFieldDraft {
            name: "Branch".into(),
            value: Some("Seoul".into()),
        },
    ]);
    device
        .update_item(id.clone(), read.revision.clone(), elsewhere)
        .unwrap();

    // Local edit kept PIN & Support (value: None) and added "Account".
    let mut local = created_draft.clone();
    local.password = None;
    local.custom_fields = Some(vec![
        CustomFieldDraft {
            name: "PIN".into(),
            value: None,
        },
        CustomFieldDraft {
            name: "Support".into(),
            value: None,
        },
        CustomFieldDraft {
            name: "Account".into(),
            value: Some("A-100".into()),
        },
    ]);
    let rebased = device
        .rebase_edit(id.clone(), read.revision, local)
        .unwrap();
    // Rebased draft keeps PIN, drops Support (removed elsewhere), keeps Account, and carries Branch.
    let names: Vec<&str> = rebased
        .draft
        .custom_fields
        .as_ref()
        .unwrap()
        .iter()
        .map(|f| f.name.as_str())
        .collect();
    assert_eq!(names, vec!["PIN", "Account", "Branch"]);
    device
        .update_item(id.clone(), rebased.revision, rebased.draft)
        .unwrap();
    assert_eq!(
        device.item(id.clone()).unwrap().fields,
        vec!["Account", "Branch", "PIN"]
    );
    assert_eq!(device.field(id.clone(), "PIN".into()).unwrap(), "1234");
    assert_eq!(device.field(id.clone(), "Branch".into()).unwrap(), "Seoul");
    assert_eq!(device.field(id.clone(), "Account".into()).unwrap(), "A-100");

    // Brand-new custom field with None value is rejected.
    let mut bad = created_draft.clone();
    bad.custom_fields = Some(vec![CustomFieldDraft {
        name: "Missing".into(),
        value: None,
    }]);
    assert!(matches!(
        device.create_item(bad),
        Err(MobileError::InvalidItem { .. })
    ));

    // Delete item, then dismiss it and empty the remaining trash.
    let latest_rev = device.item(id.clone()).unwrap().revision;
    device.delete_item(id.clone(), latest_rev).unwrap();
    let trashed = device.deleted_items().unwrap();
    let broker_deleted = trashed.iter().find(|entry| entry.id == id).unwrap();
    device
        .dismiss_deleted(broker_deleted.id.clone(), broker_deleted.heads.clone())
        .unwrap();
    assert!(device
        .deleted_items()
        .unwrap()
        .iter()
        .all(|entry| entry.id != id));

    let remaining = device.deleted_items().unwrap().len() as u32;
    assert_eq!(device.empty_trash().unwrap(), remaining);
    assert!(device.deleted_items().unwrap().is_empty());
    assert_eq!(device.empty_trash().unwrap(), 0);
}

#[test]
fn mobile_fido_cxf_export_and_import_round_trip_with_password_and_lock_boundaries() {
    let (_dir, folder) = copy_of_the_frozen_vault();
    let device = Device::open_listening_on(folder, 0).unwrap();
    let out_dir = tempfile::tempdir().unwrap();
    let with_passkeys = out_dir.path().join("mobile-export.cxf.json");
    let without_passkeys = out_dir.path().join("mobile-no-pk.cxf.json");

    // Locked vault refuses export and preview.
    assert!(matches!(
        device.export_fido_cxf_to_file(
            PASSWORD.into(),
            with_passkeys.to_string_lossy().into_owned(),
            true,
        ),
        Err(MobileError::Locked)
    ));
    assert!(!with_passkeys.exists());

    device.unlock(PASSWORD.into()).unwrap();

    // Add a login with a passkey so we test both passkey inclusion and exclusion.
    let created_pk = device
        .ios_create_passkey(
            osm_mobile::IosPasskeyRegistrationRequest {
                rp_id: "example.test".into(),
                user_handle: b"mobile-cxf-user".to_vec(),
                user_name: "alice@example.test".into(),
                client_data_hash: vec![3_u8; 32],
                algorithms: vec![-7],
                exclude_credential_ids: Vec::new(),
                verification: osm_mobile::PasskeyVerification::Preferred,
            },
            true,
            None,
        )
        .unwrap();
    assert!(!created_pk.credential_id.is_empty());

    // Wrong password refuses without creating a file.
    assert!(matches!(
        device.export_fido_cxf_to_file(
            "wrong password".into(),
            with_passkeys.to_string_lossy().into_owned(),
            true,
        ),
        Err(MobileError::InvalidCredentials)
    ));
    assert!(!with_passkeys.exists());

    // Export with passkeys succeeds and never overwrites an existing file.
    let exported = device
        .export_fido_cxf_to_file(
            PASSWORD.into(),
            with_passkeys.to_string_lossy().into_owned(),
            true,
        )
        .unwrap();
    assert!(exported.items >= 3);
    assert_eq!(exported.passkeys, 1);
    assert_eq!(exported.skipped_passkeys, 0);
    assert!(matches!(
        device.export_fido_cxf_to_file(
            PASSWORD.into(),
            with_passkeys.to_string_lossy().into_owned(),
            true,
        ),
        Err(MobileError::FileExists)
    ));

    // Export without passkeys omits passkey private keys.
    let no_pk = device
        .export_fido_cxf_to_file(
            PASSWORD.into(),
            without_passkeys.to_string_lossy().into_owned(),
            false,
        )
        .unwrap();
    assert_eq!(no_pk.items, exported.items);
    assert_eq!(no_pk.passkeys, 0);
    assert_eq!(no_pk.skipped_passkeys, 1);

    // Preview reports counts, passkeys, and duplicates without writing yet.
    let before_count = device.items().unwrap().len();
    let preview = device
        .preview_fido_cxf_file(
            with_passkeys.to_string_lossy().into_owned(),
            "mobile-export.cxf.json".into(),
        )
        .unwrap();
    assert_eq!(preview.file, "mobile-export.cxf.json");
    assert_eq!(preview.items, exported.items);
    assert_eq!(preview.passkeys, 1);
    assert!(preview.already >= 2);
    assert!(preview.warnings.is_empty(), "{:?}", preview.warnings);
    assert_eq!(device.items().unwrap().len(), before_count);

    // Locking drops the pending import preview.
    device.lock();
    device.unlock(PASSWORD.into()).unwrap();
    assert!(matches!(
        device.confirm_import(),
        Err(MobileError::NoImport)
    ));

    // Preview + cancel drops the preview without writing.
    device
        .preview_fido_cxf_file(
            without_passkeys.to_string_lossy().into_owned(),
            "mobile-no-pk.cxf.json".into(),
        )
        .unwrap();
    device.cancel_import();
    assert!(matches!(
        device.confirm_import(),
        Err(MobileError::NoImport)
    ));

    // Preview + confirm imports all items into the vault cleanly.
    device
        .preview_fido_cxf_file(
            with_passkeys.to_string_lossy().into_owned(),
            "mobile-export.cxf.json".into(),
        )
        .unwrap();
    let added = device.confirm_import().unwrap();
    assert_eq!(added, exported.items);
    assert_eq!(device.items().unwrap().len(), before_count + added as usize);
    // Confirmation is single-use.
    assert!(matches!(
        device.confirm_import(),
        Err(MobileError::NoImport)
    ));

    // Malformed file returns InvalidImport without panicking.
    let bad_path = out_dir.path().join("bad.json");
    std::fs::write(&bad_path, b"not json at all").unwrap();
    assert!(matches!(
        device.preview_fido_cxf_file(bad_path.to_string_lossy().into_owned(), "bad.json".into(),),
        Err(MobileError::InvalidImport { .. })
    ));
}

#[test]
fn mobile_biometric_wrapping_key_round_trip_and_invalidation_on_password_change() {
    let dir = tempfile::tempdir().unwrap();
    let dst = dir.path().join("vault.sqlite3");
    std::fs::copy(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../vault-core/fixtures/format-8/vault.sqlite3"),
        &dst,
    )
    .unwrap();
    let device = Device::open_listening_on(dir.path().to_path_buf(), 0).unwrap();

    // Wrong password fails closed without returning a key.
    assert!(matches!(
        device.unlock_for_biometric("wrong password".into()),
        Err(MobileError::InvalidCredentials)
    ));

    // Unlocking with password returns the 32-byte wrapping key.
    let key = device.unlock_for_biometric(PASSWORD.into()).unwrap();
    assert_eq!(key.len(), 32);
    assert_eq!(device.state(), DeviceState::Unlocked);
    let expected_count = device.items().unwrap().len();
    assert!(expected_count > 0);

    // Lock and unlock using the 32-byte wrapping key (skips Argon2id).
    device.lock();
    assert_eq!(device.state(), DeviceState::Locked);
    assert!(matches!(
        device.unlock_with_key(vec![0u8; 31]),
        Err(MobileError::InvalidCredentials)
    ));
    let mut wrong_key = key.clone();
    wrong_key[0] ^= 0xFF;
    assert!(matches!(
        device.unlock_with_key(wrong_key),
        Err(MobileError::InvalidCredentials)
    ));
    device.unlock_with_key(key.clone()).unwrap();
    assert_eq!(device.state(), DeviceState::Unlocked);
    assert_eq!(device.items().unwrap().len(), expected_count);

    // Changing the device password rotates salt + wrapper, invalidating the old key.
    let new_password = "brand new mobile password 2026";
    device
        .change_password(PASSWORD.into(), new_password.into())
        .unwrap();
    device.lock();
    assert!(matches!(
        device.unlock_with_key(key),
        Err(MobileError::InvalidCredentials)
    ));
    let new_key = device.unlock_for_biometric(new_password.into()).unwrap();
    assert_eq!(new_key.len(), 32);
    device.lock();
    device.unlock_with_key(new_key).unwrap();
    assert_eq!(device.state(), DeviceState::Unlocked);
}

#[test]
fn mobile_attachment_lifecycle_and_lock_boundaries() {
    let (_dir, folder) = copy_of_the_frozen_vault();
    let device = Device::open_listening_on(folder, 0).unwrap();
    let work = tempfile::tempdir().unwrap();
    let src_txt = work.path().join("recovery-codes.txt");
    std::fs::write(&src_txt, b"CODE-1111\nCODE-2222\n").unwrap();
    let dest_txt = work.path().join("saved-copy.txt");

    device.unlock(PASSWORD.into()).unwrap();
    let first = device.items().unwrap().remove(0);
    let detail0 = device.item(first.id.clone()).unwrap();
    assert!(detail0.attachments.is_empty());

    // Attach local file via streaming UniFFI path.
    let att = device
        .attach_file(
            first.id.clone(),
            detail0.revision.clone(),
            src_txt.to_string_lossy().into_owned(),
            Some("recovery-codes.txt".into()),
            Some("text/plain".into()),
        )
        .unwrap();
    assert_eq!(att.filename, "recovery-codes.txt");
    assert_eq!(att.plaintext_size, 20);
    assert!(att.available_locally);
    assert!(att.copyable_text);
    assert!(device.attachment_storage_bytes().unwrap() > 0);
    assert_eq!(device.missing_attachment_count().unwrap(), 0);

    // ItemSummary & ItemDetail reflect the attachment without exposing any secret key or bytes.
    let listed = device
        .items()
        .unwrap()
        .into_iter()
        .find(|i| i.id == first.id)
        .unwrap();
    assert_eq!(listed.attachments, 1);
    let detail1 = device.item(first.id.clone()).unwrap();
    assert_eq!(detail1.attachments.len(), 1);
    assert_eq!(detail1.attachments[0].id, att.id);

    // Export decrypted copy to a brand-new private file and verify overwrite refusal.
    let written = device
        .export_attachment_to_file(
            first.id.clone(),
            att.id.clone(),
            dest_txt.to_string_lossy().into_owned(),
        )
        .unwrap();
    assert_eq!(written, 20);
    assert_eq!(std::fs::read(&dest_txt).unwrap(), b"CODE-1111\nCODE-2222\n");
    assert!(matches!(
        device.export_attachment_to_file(
            first.id.clone(),
            att.id.clone(),
            dest_txt.to_string_lossy().into_owned(),
        ),
        Err(MobileError::FileExists)
    ));

    // Read <= 64 KiB UTF-8 text for concealed clipboard copy.
    assert_eq!(
        device
            .read_attachment_text(first.id.clone(), att.id.clone())
            .unwrap(),
        "CODE-1111\nCODE-2222\n"
    );

    // Locked vault refuses export, text read, attach, and remove.
    device.lock();
    assert!(matches!(
        device.read_attachment_text(first.id.clone(), att.id.clone()),
        Err(MobileError::Locked)
    ));
    assert!(matches!(
        device.remove_attachment(first.id.clone(), detail1.revision.clone(), att.id.clone()),
        Err(MobileError::Locked)
    ));

    // Unlock and remove attachment -> GC reclaims blob storage immediately!
    device.unlock(PASSWORD.into()).unwrap();
    let next_rev = device
        .remove_attachment(first.id.clone(), detail1.revision, att.id)
        .unwrap();
    assert!(!next_rev.is_empty());
    assert!(device.item(first.id).unwrap().attachments.is_empty());
    assert_eq!(device.attachment_storage_bytes().unwrap(), 0);
}

#[test]
fn mobile_breach_check_round_trip_and_lock_invalidation() {
    let (_dir, folder) = copy_of_the_frozen_vault();
    let device = Device::open_listening_on(folder, 0).unwrap();
    assert!(matches!(
        device.start_breach_check(),
        Err(MobileError::Locked)
    ));

    device.unlock(PASSWORD.into()).unwrap();
    let mut weak_draft = draft("Breached Site", ItemKind::Login);
    weak_draft.password = Some("password".into());
    let breached_id = device.create_item(weak_draft).unwrap();

    let plan = device.start_breach_check().unwrap();
    assert!(plan.prefixes.contains(&"5BAA6".to_owned()));
    assert!(plan.checked_logins >= 1);

    // Build mock HIBP padded responses where only "password" (5BAA6...) hits.
    let mut ranges = std::collections::HashMap::new();
    for prefix in &plan.prefixes {
        if prefix == "5BAA6" {
            ranges.insert(
                prefix.clone(),
                "1E4C9B93F3F0682250B6CF8331B7EE68FD8:777\r\n00000000000000000000000000000000000:0\r\n"
                    .to_owned(),
            );
        } else {
            ranges.insert(
                prefix.clone(),
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:0\r\n".to_owned(),
            );
        }
    }
    let report = device.finish_breach_check(ranges.clone()).unwrap();
    assert_eq!(report.checked_logins, plan.checked_logins);
    assert!(report
        .breached
        .iter()
        .any(|hit| hit.id == breached_id && hit.count == 777));

    // Plan is consumed after finish_breach_check.
    assert!(device.finish_breach_check(ranges.clone()).is_err());

    // Locking mid-check clears the pending plan fail-closed.
    let _plan2 = device.start_breach_check().unwrap();
    device.lock();
    assert!(matches!(
        device.finish_breach_check(ranges.clone()),
        Err(MobileError::Locked)
    ));
    device.unlock(PASSWORD.into()).unwrap();
    assert!(device.finish_breach_check(ranges).is_err());

    // cancel_breach_check also clears pending plan cleanly.
    let _plan3 = device.start_breach_check().unwrap();
    device.cancel_breach_check();
    assert!(device
        .finish_breach_check(std::collections::HashMap::new())
        .is_err());
}

#[test]
fn mobile_ssh_key_summary_is_exposed_and_preserved_across_edits() {
    let (_dir, folder) = copy_of_the_frozen_vault();
    let vault_path = std::path::Path::new(&folder).join("vault.sqlite3");
    let key = osm_vault_core::SshKey::generate(
        osm_vault_core::SshKeyAlgorithm::Ed25519,
        "mobile@test",
        1_765_000_000,
    )
    .unwrap();
    let expected_fp = key.fingerprint.clone();
    let item_id = {
        let mut vault = osm_vault_core::Vault::open(&vault_path).unwrap();
        vault.unlock(PASSWORD).unwrap();
        let mut item = osm_vault_core::Item::new("Server SSH");
        item.kind = osm_vault_core::ItemKind::SecureNote;
        item.ssh_key = Some(key);
        vault.put(item).unwrap().item_id
    };

    let device = Device::open_listening_on(folder, 0).unwrap();
    device.unlock(PASSWORD.into()).unwrap();

    let listed = device.items().unwrap();
    let summary = listed.iter().find(|it| it.id == item_id).unwrap();
    assert!(summary.has_ssh_key);

    let detail = device.item(item_id.clone()).unwrap();
    let ssh = detail.ssh_key.as_ref().unwrap();
    assert_eq!(ssh.key_type, "ssh-ed25519");
    assert_eq!(ssh.fingerprint, expected_fp);
    assert!(ssh.public_key.starts_with("ssh-ed25519 "));
    assert_eq!(ssh.comment, "mobile@test");

    // Editing notes on mobile preserves the SSH key intact (private key stays sealed in Rust).
    let mut updated = draft("Server SSH", ItemKind::SecureNote);
    updated.notes = "Updated note".into();
    device
        .update_item(item_id.clone(), detail.revision, updated)
        .unwrap();
    let after = device.item(item_id).unwrap();
    assert_eq!(after.notes, "Updated note");
    assert_eq!(after.ssh_key.as_ref().unwrap().fingerprint, expected_fp);
}

#[test]
fn mobile_backup_export_v4_v5_and_offline_verify_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    let folder = dir.path().join("device");
    std::fs::create_dir_all(&folder).unwrap();
    let vault_path = folder.join("vault.sqlite3");

    let recovery_text = {
        let (mut vault, recovery) = osm_vault_core::Vault::create(&vault_path, PASSWORD).unwrap();
        let mut login = osm_vault_core::Item::new("Mobile Backup Test");
        login.username = "alice@example.test".into();
        login.password = "correct-horse-battery".into();
        vault.put(login).unwrap();
        recovery.to_string()
    };

    let device = Device::open_listening_on(folder.clone(), 0).unwrap();

    // Locked vault refuses active-vault backup export and active-vault verify.
    let locked_out = dir.path().join("locked.osmbackup");
    assert!(matches!(
        device.recovery_enabled(),
        Err(MobileError::Locked)
    ));
    assert!(matches!(
        device.export_backup_to_file(locked_out.to_string_lossy().into_owned()),
        Err(MobileError::Locked)
    ));

    device.unlock(PASSWORD.into()).unwrap();
    assert!(device.recovery_enabled().unwrap());

    // 1. Export without attachments -> v4 archive, verified immediately, notes osm-backups.
    let v4_path = dir.path().join("mobile-v4.osmbackup");
    let v4 = device
        .export_backup_to_file(v4_path.to_string_lossy().into_owned())
        .unwrap();
    assert_eq!(v4.format_version, 4);
    assert_eq!(v4.items, 1);
    assert!(v4.revisions >= 1);
    assert_eq!(v4.attachments, 0);

    // Overwrite refusal on existing destination.
    assert!(matches!(
        device.export_backup_to_file(v4_path.to_string_lossy().into_owned()),
        Err(MobileError::FileExists)
    ));

    // Confirm `osm-backups` cross-device timestamp was persisted in the vault.
    {
        let mut raw = osm_vault_core::Vault::open(&vault_path).unwrap();
        raw.unlock(PASSWORD).unwrap();
        assert!(raw.last_backup().unwrap().is_some());
    }

    // 2. Attach a file and export again -> streaming v5 archive with 1 verified attachment.
    let items = device.items().unwrap();
    let item_id = items[0].id.clone();
    let detail = device.item(item_id.clone()).unwrap();
    let sample = dir.path().join("note.txt");
    std::fs::write(&sample, b"encrypted mobile attachment payload").unwrap();
    device
        .attach_file(
            item_id,
            detail.revision,
            sample.to_string_lossy().into_owned(),
            Some("note.txt".into()),
            Some("text/plain".into()),
        )
        .unwrap();

    let v5_path = dir.path().join("mobile-v5.osmbackup");
    let v5 = device
        .export_backup_to_file(v5_path.to_string_lossy().into_owned())
        .unwrap();
    assert_eq!(v5.format_version, 5);
    assert_eq!(v5.items, 1);
    assert_eq!(v5.attachments, 1);

    // 3. Verify v5 read-only against active vault (no recovery key typed).
    let active_verify = device
        .verify_backup_file(
            v5_path.to_string_lossy().into_owned(),
            "mobile-v5.osmbackup".into(),
            None,
        )
        .unwrap();
    assert_eq!(active_verify.file_name, "mobile-v5.osmbackup");
    assert_eq!(active_verify.format_version, 5);
    assert_eq!(active_verify.items, 1);
    assert_eq!(active_verify.attachments, 1);
    assert!(active_verify.matches_active_vault);

    // 4. Verify v5 with offline recovery key while unlocked (matches active vault)
    //    and while locked (read-only offline check still succeeds!).
    let offline_unlocked = device
        .verify_backup_file(
            v5_path.to_string_lossy().into_owned(),
            "mobile-v5.osmbackup".into(),
            Some(recovery_text.to_string()),
        )
        .unwrap();
    assert!(offline_unlocked.matches_active_vault);
    assert_eq!(offline_unlocked.attachments, 1);

    device.lock();
    assert!(matches!(
        device.verify_backup_file(
            v5_path.to_string_lossy().into_owned(),
            "mobile-v5.osmbackup".into(),
            None,
        ),
        Err(MobileError::Locked)
    ));
    let offline_locked = device
        .verify_backup_file(
            v5_path.to_string_lossy().into_owned(),
            "mobile-v5.osmbackup".into(),
            Some(recovery_text.to_string()),
        )
        .unwrap();
    assert_eq!(offline_locked.format_version, 5);
    assert_eq!(offline_locked.attachments, 1);
    assert!(!offline_locked.matches_active_vault);

    // 5. Reject malformed recovery key, wrong recovery key, and tampered v5 archive.
    assert!(matches!(
        device.verify_backup_file(
            v5_path.to_string_lossy().into_owned(),
            "mobile-v5.osmbackup".into(),
            Some("not-a-valid-key".into()),
        ),
        Err(MobileError::InvalidCredentials)
    ));
    let other_key = "OSM-RK1-wMHCw8TFxsfIycrLzM3Oz9DR0tPU1dbX2Nna29zd3t8";
    assert!(matches!(
        device.verify_backup_file(
            v5_path.to_string_lossy().into_owned(),
            "mobile-v5.osmbackup".into(),
            Some(other_key.to_owned()),
        ),
        Err(MobileError::InvalidCredentials)
    ));
    let tampered = dir.path().join("tampered.osmbackup");
    let mut bytes = std::fs::read(&v5_path).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0xff;
    std::fs::write(&tampered, &bytes).unwrap();
    assert!(matches!(
        device.verify_backup_file(
            tampered.to_string_lossy().into_owned(),
            "tampered.osmbackup".into(),
            Some(recovery_text.to_string()),
        ),
        Err(MobileError::InvalidBackup { .. })
    ));

    // 6. Simulate a joined phone without recovery enabled yet -> RecoveryNotEnabled,
    //    then enable_recovery unlocks mobile export cleanly.
    drop(device);
    let conn = rusqlite::Connection::open(&vault_path).unwrap();
    conn.execute(
        "UPDATE vault_meta SET recovery_nonce=NULL, recovery_wrapped_key=NULL WHERE singleton=1",
        [],
    )
    .unwrap();
    drop(conn);

    let joined_like = Device::open_listening_on(folder, 0).unwrap();
    joined_like.unlock(PASSWORD.into()).unwrap();
    assert!(!joined_like.recovery_enabled().unwrap());
    let blocked_out = dir.path().join("blocked.osmbackup");
    assert!(matches!(
        joined_like.export_backup_to_file(blocked_out.to_string_lossy().into_owned()),
        Err(MobileError::RecoveryNotEnabled)
    ));
    assert!(matches!(
        joined_like.enable_recovery(other_key.to_owned()),
        Err(MobileError::InvalidCredentials)
    ));
    joined_like
        .enable_recovery(recovery_text.to_string())
        .unwrap();
    assert!(joined_like.recovery_enabled().unwrap());
    let enabled_out = dir.path().join("after-enable.osmbackup");
    let after_enable = joined_like
        .export_backup_to_file(enabled_out.to_string_lossy().into_owned())
        .unwrap();
    assert_eq!(after_enable.format_version, 5);
    assert_eq!(after_enable.attachments, 1);
}
