// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
use std::{collections::BTreeMap, fs, io::Cursor};

use tempfile::tempdir;

use crate::{
    attachment::{
        chunk_aad, decrypt_blob_to_writer, decrypt_chunk, derive_chunk_key, derive_chunk_nonce,
        encrypt_blob_with_len, encrypt_chunk, expected_blob_file_len, expected_chunk_count,
        is_likely_copyable_text, parse_attachment_id, sanitize_filename, validate_filename,
        validate_mime_type, AttachmentDescriptor, BlobHeader, ATTACHMENT_CHUNK_SIZE,
        ATTACHMENT_TAG_LEN, BLOB_HEADER_LEN, MAX_ATTACHMENTS_PER_ITEM, MAX_ATTACHMENT_BYTES,
        MAX_TEXT_CLIPBOARD_ATTACHMENT_BYTES,
    },
    BlobStore, Error, Item, PendingDevice, Vault,
};

const PASSWORD: &str = "attachment-test-password-1234";

fn make_vault() -> (tempfile::TempDir, Vault) {
    let dir = tempdir().unwrap();
    let (vault, _) = Vault::create(dir.path().join("vault.sqlite3"), PASSWORD).unwrap();
    (dir, vault)
}

#[test]
fn streaming_chunk_round_trip_covers_zero_boundary_and_max_10mib() {
    let (_dir, mut vault) = make_vault();
    let created = vault.put(Item::new("Docs")).unwrap();

    // 1. 0-byte file -> 1 authenticated final chunk (16B tag)
    let (desc0, rev1) = vault
        .attach_bytes(
            &created.item_id,
            &created.revision,
            "empty.txt",
            Some("text/plain"),
            b"",
        )
        .unwrap();
    assert_eq!(desc0.plaintext_size, 0);
    assert_eq!(desc0.chunk_count, 1);
    assert_eq!(desc0.chunk_size, ATTACHMENT_CHUNK_SIZE as u32);
    let mut out0 = Vec::new();
    let n0 = vault
        .export_attachment_to_writer(&created.item_id, &desc0.id, &mut out0)
        .unwrap();
    assert_eq!(n0, 0);
    assert!(out0.is_empty());

    // 2. Exact 256 KiB boundary -> 1 chunk
    let exact_one = vec![0x42_u8; ATTACHMENT_CHUNK_SIZE];
    let (desc1, rev2) = vault
        .attach_bytes(
            &created.item_id,
            &rev1.revision,
            "exact-256k.bin",
            None,
            &exact_one,
        )
        .unwrap();
    assert_eq!(desc1.chunk_count, 1);
    let mut out1 = Vec::new();
    vault
        .export_attachment_to_writer(&created.item_id, &desc1.id, &mut out1)
        .unwrap();
    assert_eq!(out1, exact_one);

    // 3. 256 KiB + 1 byte -> 2 chunks
    let mut plus_one = vec![0x7a_u8; ATTACHMENT_CHUNK_SIZE + 1];
    plus_one[ATTACHMENT_CHUNK_SIZE] = 0xfe;
    let (desc2, rev3) = vault
        .attach_bytes(
            &created.item_id,
            &rev2.revision,
            "256k-plus-1.bin",
            None,
            &plus_one,
        )
        .unwrap();
    assert_eq!(desc2.chunk_count, 2);
    let mut out2 = Vec::new();
    vault
        .export_attachment_to_writer(&created.item_id, &desc2.id, &mut out2)
        .unwrap();
    assert_eq!(out2, plus_one);

    // 4. Exact 10 MiB boundary -> 40 chunks
    let ten_mib: Vec<u8> = (0..MAX_ATTACHMENT_BYTES as usize)
        .map(|i| ((i * 31) ^ (i >> 8)) as u8)
        .collect();
    let (desc3, rev4) = vault
        .attach_bytes(
            &created.item_id,
            &rev3.revision,
            "passport-scan.pdf",
            Some("application/pdf"),
            &ten_mib,
        )
        .unwrap();
    assert_eq!(desc3.plaintext_size, MAX_ATTACHMENT_BYTES);
    assert_eq!(desc3.chunk_count, 40);
    assert_eq!(
        fs::metadata(vault.blob_store().blob_path(&desc3.id).unwrap())
            .unwrap()
            .len(),
        expected_blob_file_len(MAX_ATTACHMENT_BYTES).unwrap()
    );
    let export_dir = tempdir().unwrap();
    let dest = export_dir.path().join("passport-scan.pdf");
    let written = vault
        .export_attachment_to_file(&created.item_id, &desc3.id, &dest)
        .unwrap();
    assert_eq!(written, MAX_ATTACHMENT_BYTES);
    assert_eq!(fs::read(&dest).unwrap(), ten_mib);

    // Refuses overwrite on existing destination file.
    assert!(matches!(
        vault.export_attachment_to_file(&created.item_id, &desc3.id, &dest),
        Err(Error::Io(ref e)) if e.kind() == std::io::ErrorKind::AlreadyExists
    ));

    // 5. 10 MiB + 1 byte is rejected fail-closed.
    let err = vault
        .attach_stream(
            &created.item_id,
            &rev4.revision,
            "too-big.bin",
            None,
            MAX_ATTACHMENT_BYTES + 1,
            Cursor::new(Vec::<u8>::new()),
        )
        .unwrap_err();
    assert!(matches!(err, Error::InvalidItem(_)));

    // 6. Growing stream (more bytes than declared) and shrinking stream both fail closed.
    let err = vault
        .attach_stream(
            &created.item_id,
            &rev4.revision,
            "grew.bin",
            None,
            4,
            Cursor::new(b"12345"),
        )
        .unwrap_err();
    assert!(matches!(err, Error::InvalidItem(_)));
    let err = vault
        .attach_stream(
            &created.item_id,
            &rev4.revision,
            "shrank.bin",
            None,
            10,
            Cursor::new(b"1234"),
        )
        .unwrap_err();
    assert!(matches!(err, Error::Io(_)));
}

#[test]
fn tamper_reorder_truncate_and_cross_vault_replay_fail_closed() {
    let (_dir, mut vault) = make_vault();
    let created = vault.put(Item::new("SSH")).unwrap();
    let payload: Vec<u8> = (0..(ATTACHMENT_CHUNK_SIZE * 2 + 77))
        .map(|i| (i % 251) as u8)
        .collect();
    let (desc, _) = vault
        .attach_bytes(
            &created.item_id,
            &created.revision,
            "archive.bin",
            None,
            &payload,
        )
        .unwrap();

    let blob_path = vault.blob_store().blob_path(&desc.id).unwrap();
    let original = fs::read(&blob_path).unwrap();

    // 1. Flip a byte in the middle ciphertext -> export fails and leaves no destination file.
    let mut tampered = original.clone();
    tampered[BLOB_HEADER_LEN + 100] ^= 0x01;
    fs::write(&blob_path, &tampered).unwrap();
    let out_dir = tempdir().unwrap();
    let dest = out_dir.path().join("tampered.bin");
    assert!(matches!(
        vault.export_attachment_to_file(&created.item_id, &desc.id, &dest),
        Err(Error::Crypto)
    ));
    assert!(
        !dest.exists(),
        "partial plaintext must never appear at destination"
    );

    let mut sink = Vec::new();
    assert!(matches!(
        vault.export_attachment_to_writer(&created.item_id, &desc.id, &mut sink),
        Err(Error::Crypto)
    ));
    assert!(
        sink.is_empty(),
        "pre-verified writer must emit zero bytes on tamper"
    );

    // 2. Swap chunk 0 and chunk 1 -> fails AEAD.
    let mut swapped = original.clone();
    let c_len = ATTACHMENT_CHUNK_SIZE + ATTACHMENT_TAG_LEN;
    let c0 = swapped[BLOB_HEADER_LEN..BLOB_HEADER_LEN + c_len].to_vec();
    let c1 = swapped[BLOB_HEADER_LEN + c_len..BLOB_HEADER_LEN + 2 * c_len].to_vec();
    swapped[BLOB_HEADER_LEN..BLOB_HEADER_LEN + c_len].copy_from_slice(&c1);
    swapped[BLOB_HEADER_LEN + c_len..BLOB_HEADER_LEN + 2 * c_len].copy_from_slice(&c0);
    assert!(matches!(
        decrypt_blob_to_writer(
            &vault.vault_id(),
            &desc,
            Cursor::new(&swapped),
            std::io::sink()
        ),
        Err(Error::Crypto)
    ));

    // 3. Truncate final chunk -> fails.
    let truncated = &original[..original.len() - 1];
    assert!(matches!(
        decrypt_blob_to_writer(
            &vault.vault_id(),
            &desc,
            Cursor::new(truncated),
            std::io::sink()
        ),
        Err(Error::Crypto)
    ));

    // 4. Trailing garbage byte -> fails.
    let mut extended = original.clone();
    extended.push(0x00);
    assert!(matches!(
        decrypt_blob_to_writer(
            &vault.vault_id(),
            &desc,
            Cursor::new(&extended),
            std::io::sink()
        ),
        Err(Error::Crypto)
    ));

    // 5. Cross-vault replay (different vault_id) -> fails.
    let mut other_vault = vault.vault_id();
    other_vault[0] ^= 0xff;
    assert!(matches!(
        decrypt_blob_to_writer(&other_vault, &desc, Cursor::new(&original), std::io::sink()),
        Err(Error::Crypto)
    ));

    // 6. Cross-attachment splice (chunk encrypted for attachment A used under attachment B) -> fails.
    let id_a = parse_attachment_id(&desc.id).unwrap();
    let mut id_b = id_a;
    id_b[0] ^= 0x55;
    let key = desc.decode_key().unwrap();
    let ct0 = encrypt_chunk(
        &key,
        &vault.vault_id(),
        &id_a,
        0,
        2,
        &vec![1u8; ATTACHMENT_CHUNK_SIZE],
    )
    .unwrap();
    assert!(matches!(
        decrypt_chunk(&key, &vault.vault_id(), &id_b, 0, 2, &ct0),
        Err(Error::Crypto)
    ));
    assert!(matches!(
        decrypt_chunk(&key, &vault.vault_id(), &id_a, 1, 2, &ct0),
        Err(Error::Crypto)
    ));
    assert!(matches!(
        decrypt_chunk(&key, &vault.vault_id(), &id_a, 0, 1, &ct0),
        Err(Error::Crypto)
    ));

    // 7. Restore original and confirm clean decrypt still works.
    fs::write(&blob_path, &original).unwrap();
    let mut clean = Vec::new();
    vault
        .export_attachment_to_writer(&created.item_id, &desc.id, &mut clean)
        .unwrap();
    assert_eq!(clean, payload);
}

#[test]
fn filename_and_mime_validation_and_sanitization_fail_closed() {
    assert_eq!(sanitize_filename("../../etc/passwd").unwrap(), "passwd");
    assert_eq!(
        sanitize_filename(r"C:\Users\me\secret.pem").unwrap(),
        "secret.pem"
    );
    assert_eq!(
        sanitize_filename("photo\u{202E}fdp.exe").unwrap(),
        "photofdp.exe"
    );
    assert!(sanitize_filename(".").is_err());
    assert!(sanitize_filename("..").is_err());
    assert!(sanitize_filename("   ").is_err());
    assert!(sanitize_filename("///").is_err());

    assert!(validate_filename("id_ed25519").is_ok());
    assert!(validate_filename("여권 스캔.pdf").is_ok());
    assert!(validate_filename("a/b").is_err());
    assert!(validate_filename(r"a\b").is_err());
    assert!(validate_filename("bad\0name").is_err());
    assert!(validate_filename("bad\nname").is_err());
    assert!(validate_filename("bad\u{202E}name.pdf").is_err());
    assert!(validate_filename(".").is_err());
    assert!(validate_filename("..").is_err());
    assert!(validate_filename(&"a".repeat(256)).is_err());

    let long_utf8 = format!("{}.pdf", "한".repeat(120));
    let shortened = sanitize_filename(&long_utf8).unwrap();
    assert!(shortened.len() <= 255);
    assert!(shortened.ends_with(".pdf"));

    assert!(validate_mime_type("application/pdf").is_ok());
    assert!(validate_mime_type("application/vnd.ms-excel").is_ok());
    assert!(validate_mime_type("text/plain").is_ok());
    assert!(validate_mime_type("text/plain; charset=utf-8").is_err());
    assert!(validate_mime_type("not-a-mime").is_err());
    assert!(validate_mime_type("a/b/c").is_err());
    assert!(validate_mime_type(&format!("text/{}", "a".repeat(130))).is_err());

    assert!(is_likely_copyable_text("id_ed25519", None, 400));
    assert!(is_likely_copyable_text(
        "recovery.txt",
        Some("text/plain"),
        1024
    ));
    assert!(!is_likely_copyable_text(
        "recovery.txt",
        Some("text/plain"),
        0
    ));
    assert!(!is_likely_copyable_text(
        "huge.txt",
        Some("text/plain"),
        MAX_TEXT_CLIPBOARD_ATTACHMENT_BYTES + 1
    ));
    assert!(!is_likely_copyable_text(
        "passport.pdf",
        Some("application/pdf"),
        1024
    ));
    assert!(!is_likely_copyable_text(
        "scan.jpg",
        Some("image/jpeg"),
        1024
    ));
}

#[test]
fn item_limit_16_and_vault_quota_and_text_clipboard_bounds_enforced() {
    let (dir, mut vault) = make_vault();
    let mut rev = vault.put(Item::new("Keys")).unwrap();

    // Attach 16 small files -> all succeed.
    for i in 0..MAX_ATTACHMENTS_PER_ITEM {
        let (_, next) = vault
            .attach_bytes(
                &rev.item_id,
                &rev.revision,
                &format!("key-{i}.pem"),
                Some("application/x-pem-file"),
                format!("SECRET-KEY-{i}\n").as_bytes(),
            )
            .unwrap();
        rev = next;
    }
    // 17th attachment refused.
    assert!(matches!(
        vault.attach_bytes(&rev.item_id, &rev.revision, "key-17.pem", None, b"extra"),
        Err(Error::InvalidItem(_))
    ));

    // Verify small UTF-8 text copy works, binary/NUL fails, > 64 KiB fails.
    let first_id = vault.get(&rev.item_id).unwrap().item.attachments[0]
        .id
        .clone();
    let text = vault.read_attachment_text(&rev.item_id, &first_id).unwrap();
    assert_eq!(&*text, "SECRET-KEY-0\n");

    let item2 = vault.put(Item::new("TextBounds")).unwrap();
    let (bin_desc, r1) = vault
        .attach_bytes(
            &item2.item_id,
            &item2.revision,
            "nul.txt",
            Some("text/plain"),
            b"abc\0def",
        )
        .unwrap();
    assert!(matches!(
        vault.read_attachment_text(&item2.item_id, &bin_desc.id),
        Err(Error::InvalidItem(_))
    ));
    let (invalid_utf8, r2) = vault
        .attach_bytes(
            &item2.item_id,
            &r1.revision,
            "bad.txt",
            Some("text/plain"),
            &[0xff, 0xfe],
        )
        .unwrap();
    assert!(matches!(
        vault.read_attachment_text(&item2.item_id, &invalid_utf8.id),
        Err(Error::InvalidItem(_))
    ));
    let big_text = vec![b'a'; MAX_TEXT_CLIPBOARD_ATTACHMENT_BYTES as usize + 1];
    let (big_desc, _) = vault
        .attach_bytes(
            &item2.item_id,
            &r2.revision,
            "big.txt",
            Some("text/plain"),
            &big_text,
        )
        .unwrap();
    assert!(matches!(
        vault.read_attachment_text(&item2.item_id, &big_desc.id),
        Err(Error::InvalidItem(_))
    ));

    // BlobStore vault quota enforcement (via fast unit quota cap).
    let tight = BlobStore::for_vault(&dir.path().join("quota.sqlite3")).with_max_bytes(200);
    let vid = [0x11_u8; 32];
    let d1 = tight
        .write_encrypted_from_reader(&vid, "a.bin", None, 100, 1, Cursor::new(vec![1_u8; 100]))
        .unwrap();
    assert!(tight.has(&d1.id));
    // 100 + 40 header/tag = 140 bytes used; second 100B file (140B) would exceed 200B cap.
    assert!(matches!(
        tight.write_encrypted_from_reader(
            &vid,
            "b.bin",
            None,
            100,
            2,
            Cursor::new(vec![2_u8; 100])
        ),
        Err(Error::InvalidItem(_))
    ));
}

#[test]
fn gc_trash_history_pruned_conflict_and_locked_serving_lifecycle() {
    let (_dir, mut vault) = make_vault();
    let created = vault.put(Item::new("Passport")).unwrap();
    let (att, rev_with_att) = vault
        .attach_bytes(
            &created.item_id,
            &created.revision,
            "passport.pdf",
            Some("application/pdf"),
            b"%PDF-1.7-secret-scan",
        )
        .unwrap();

    // Editing item notes does NOT duplicate blob or report "attachments" changed.
    let mut edited = vault.get(&created.item_id).unwrap().item;
    let before_edit = edited.clone();
    edited.notes = "Renew in 2031".into();
    assert_eq!(edited.changed_from(&before_edit), vec!["notes"]);
    assert!(edited.attachment_diff_from(&before_edit).is_empty());
    let rev_edited = vault.update(edited, &rev_with_att.revision).unwrap();
    assert_eq!(vault.blob_store().list_ids().unwrap().len(), 1);

    // Deleting item into Recently deleted RETAINS its blob.
    let rev_deleted = vault
        .delete(&created.item_id, &rev_edited.revision)
        .unwrap();
    assert!(vault.blob_store().has(&att.id));
    assert_eq!(vault.gc_attachments().unwrap().removed_blobs, 0);

    // Restoring from Trash keeps the blob intact and readable.
    let deleted_list = vault.deleted_items().unwrap();
    assert_eq!(deleted_list.len(), 1);
    let rev_restored = vault
        .restore(
            &created.item_id,
            &deleted_list[0].last.revision,
            &deleted_list[0].heads,
        )
        .unwrap();
    assert!(vault.blob_store().has(&att.id));

    // Delete again and dismiss from Trash -> GC reclaims blob immediately!
    let rev_deleted_2 = vault
        .delete(&created.item_id, &rev_restored.revision)
        .unwrap();
    assert!(vault.blob_store().has(&att.id));
    let _rev_purged = vault
        .dismiss_deleted(
            &created.item_id,
            std::slice::from_ref(&rev_deleted_2.revision),
        )
        .unwrap();
    assert!(!vault.blob_store().has(&att.id));
    assert_eq!(vault.attachment_storage_bytes().unwrap(), 0);

    // Historical version still shows attachment metadata marked `pruned: true`.
    let hist = vault.history(&created.item_id).unwrap();
    let with_att_hist = hist
        .iter()
        .find(|v| v.revision == rev_with_att.revision)
        .unwrap();
    let hist_summaries = vault
        .history_attachment_summaries(with_att_hist.item.as_ref().unwrap())
        .unwrap();
    assert_eq!(hist_summaries.len(), 1);
    assert!(!hist_summaries[0].available_locally);
    assert!(hist_summaries[0].pruned);
    assert_eq!(hist_summaries[0].filename, "passport.pdf");

    // Re-attach on a fresh item, lock vault, verify locked read-only chunk serving works
    // and locked chunk writing is refused.
    let item2 = vault.put(Item::new("Cert")).unwrap();
    let cert_bytes = vec![0xab_u8; ATTACHMENT_CHUNK_SIZE + 55];
    let (cert_att, _) = vault
        .attach_bytes(
            &item2.item_id,
            &item2.revision,
            "tls.crt",
            Some("application/x-pem-file"),
            &cert_bytes,
        )
        .unwrap();
    vault.lock();

    let chunk0 = vault
        .read_encrypted_attachment_chunk(&cert_att.id, 0)
        .unwrap();
    let chunk1 = vault
        .read_encrypted_attachment_chunk(&cert_att.id, 1)
        .unwrap();
    assert_eq!(chunk0.chunk_count, 2);
    assert_eq!(
        chunk0.ciphertext.len(),
        ATTACHMENT_CHUNK_SIZE + ATTACHMENT_TAG_LEN
    );
    assert_eq!(chunk1.ciphertext.len(), 55 + ATTACHMENT_TAG_LEN);
    assert!(matches!(
        vault.read_encrypted_attachment_chunk(&cert_att.id, 2),
        Err(Error::NotFound)
    ));
    // Locked vault MUST refuse storing any blob chunks.
    assert!(matches!(
        vault.store_verified_attachment_chunks::<_, Error>(
            &cert_att.id,
            vec![Ok(chunk0.ciphertext.clone()), Ok(chunk1.ciphertext.clone())]
        ),
        Err(Error::Locked)
    ));

    // Unlock and verify storing unreferenced attachment ID is refused.
    vault.unlock(PASSWORD).unwrap();
    assert!(matches!(
        vault.store_verified_attachment_chunks::<_, Error>(
            "00000000000000000000000000000000",
            vec![Ok(chunk0.ciphertext.clone())]
        ),
        Err(Error::NotFound)
    ));

    // Delete local blob and re-ingest via pull-only verified path.
    vault.blob_store().remove_blob(&cert_att.id).unwrap();
    assert_eq!(vault.missing_attachments().unwrap().len(), 1);
    let stored_bytes = vault
        .store_verified_attachment_chunks::<_, Error>(
            &cert_att.id,
            vec![Ok(chunk0.ciphertext), Ok(chunk1.ciphertext)],
        )
        .unwrap();
    assert_eq!(
        stored_bytes,
        expected_blob_file_len(cert_bytes.len() as u64).unwrap()
    );
    assert!(vault.missing_attachments().unwrap().is_empty());
    let mut roundtrip = Vec::new();
    vault
        .export_attachment_to_writer(&item2.item_id, &cert_att.id, &mut roundtrip)
        .unwrap();
    assert_eq!(roundtrip, cert_bytes);
    let _ = rev_deleted;
}

#[test]
fn concurrent_conflict_retains_both_blobs_and_reports_attachment_diff() {
    let dir_a = tempdir().unwrap();
    let dir_b = tempdir().unwrap();
    let (mut vault_a, _) = Vault::create(dir_a.path().join("vault.sqlite3"), PASSWORD).unwrap();
    let base = vault_a.put(Item::new("Shared")).unwrap();

    // Enroll device B by joining from A's material.
    let pending_b = PendingDevice::generate();
    vault_a
        .authorize_device(pending_b.device_id(), pending_b.public_key())
        .unwrap();
    let material = vault_a.enrollment_material().unwrap();
    let mut vault_b = Vault::join(
        dir_b.path().join("vault.sqlite3"),
        PASSWORD,
        pending_b,
        material,
    )
    .unwrap();
    for rev in vault_a.encrypted_revisions().unwrap() {
        let _ = vault_b.apply_encrypted_revision(rev);
    }

    // Device A attaches alpha.txt; concurrently Device B attaches beta.txt.
    let (att_a, _) = vault_a
        .attach_bytes(
            &base.item_id,
            &base.revision,
            "alpha.txt",
            Some("text/plain"),
            b"alpha",
        )
        .unwrap();
    let (att_b, _) = vault_b
        .attach_bytes(
            &base.item_id,
            &base.revision,
            "beta.txt",
            Some("text/plain"),
            b"beta-data",
        )
        .unwrap();

    // Sync B's revision into A -> item is now in conflict with 2 concurrent heads.
    for rev in vault_b.encrypted_revisions().unwrap() {
        let _ = vault_a.apply_encrypted_revision(rev);
    }
    let found = vault_a.get(&base.item_id).unwrap();
    assert!(found.conflict);

    // Pull beta.txt into A's verified blob store -> BOTH alpha and beta are retained by GC!
    let b_chunk = vault_b
        .read_encrypted_attachment_chunk(&att_b.id, 0)
        .unwrap();
    vault_a
        .store_verified_attachment_chunks::<_, Error>(&att_b.id, vec![Ok(b_chunk.ciphertext)])
        .unwrap();
    assert_eq!(vault_a.gc_attachments().unwrap().removed_blobs, 0);
    assert!(vault_a.blob_store().has(&att_a.id));
    assert!(vault_a.blob_store().has(&att_b.id));

    // Conflict diff between versions shows exact added/removed filenames and sizes.
    let versions = vault_a.versions(&base.item_id).unwrap();
    assert_eq!(versions.len(), 2);
    let item_0 = versions[0].item.as_ref().unwrap();
    let item_1 = versions[1].item.as_ref().unwrap();
    assert!(item_0.changed_from(item_1).contains(&"attachments"));
    let diff = item_0.attachment_diff_from(item_1);
    assert_eq!(diff.added.len(), 1);
    assert_eq!(diff.removed.len(), 1);
}

#[test]
fn fork_reencrypts_attachments_under_new_vault_id_and_keys() {
    let dir = tempdir().unwrap();
    let (mut src, _) = Vault::create(dir.path().join("vault.sqlite3"), PASSWORD).unwrap();
    let created = src.put(Item::new("License")).unwrap();
    let payload = b"LICENSE-KEY-XXXX-YYYY-ZZZZ";
    let (src_att, _) = src
        .attach_bytes(
            &created.item_id,
            &created.revision,
            "license.lic",
            Some("text/plain"),
            payload,
        )
        .unwrap();

    let (forked, _, _) = src
        .fork(dir.path().join("forked.sqlite3"), PASSWORD)
        .unwrap();
    assert_ne!(forked.vault_id(), src.vault_id());
    let forked_item = forked.get(&created.item_id).unwrap().item;
    assert_eq!(forked_item.attachments.len(), 1);
    let forked_att = &forked_item.attachments[0];
    assert_ne!(forked_att.id, src_att.id);
    assert_ne!(forked_att.key, src_att.key);
    assert_eq!(forked_att.filename, "license.lic");

    let text = forked
        .read_attachment_text(&created.item_id, &forked_att.id)
        .unwrap();
    assert_eq!(&*text, "LICENSE-KEY-XXXX-YYYY-ZZZZ");
}

#[test]
fn unknown_fields_on_attachment_descriptor_preserved_and_empty_item_unchanged() {
    // Empty attachments field is omitted from JSON serialization.
    let plain = Item::new("NoAttachments");
    let json = serde_json::to_string(&plain).unwrap();
    assert!(!json.contains("\"attachments\""));

    // Future build fields inside an AttachmentDescriptor survive round-trip.
    let (_dir, mut vault) = make_vault();
    let created = vault.put(Item::new("Future")).unwrap();
    let (mut desc, _) = vault
        .attach_bytes(
            &created.item_id,
            &created.revision,
            "doc.txt",
            Some("text/plain"),
            b"hi",
        )
        .unwrap();
    desc.unknown_fields
        .insert("future_compression".into(), serde_json::json!("zstd-v2"));
    let encoded = serde_json::to_string(&desc).unwrap();
    let decoded: AttachmentDescriptor = serde_json::from_str(&encoded).unwrap();
    assert_eq!(
        decoded.unknown_fields.get("future_compression"),
        Some(&serde_json::json!("zstd-v2"))
    );

    // Unknown field colliding with a known field name is rejected.
    let mut bad = desc.clone();
    bad.unknown_fields = BTreeMap::from([("key".into(), serde_json::json!("evil"))]);
    assert!(bad.validate().is_err());
}

#[cfg(unix)]
#[test]
fn unix_permissions_symlink_refusal_and_part_sweep_enforced() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let dir = tempdir().unwrap();
    let vault_path = dir.path().join("vault.sqlite3");
    let (mut vault, _) = Vault::create(&vault_path, PASSWORD).unwrap();
    // Vault without attachments does not create an empty attachments/ directory.
    assert!(!vault.attachments_dir().exists());

    let created = vault.put(Item::new("Private")).unwrap();
    let (att, _) = vault
        .attach_bytes(
            &created.item_id,
            &created.revision,
            "key.pem",
            None,
            b"secret",
        )
        .unwrap();

    let dir_mode = fs::metadata(vault.attachments_dir())
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(dir_mode, 0o700);
    let part_mode = fs::metadata(vault.attachments_dir().join(".part"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(part_mode, 0o700);
    let blob_path = vault.blob_store().blob_path(&att.id).unwrap();
    let blob_mode = fs::metadata(&blob_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(blob_mode, 0o600);

    // Stale .part file is swept on lock() and on open().
    let stale = vault.attachments_dir().join(".part").join("stale.tmp");
    fs::write(&stale, b"junk").unwrap();
    vault.lock();
    assert!(!stale.exists());

    fs::write(&stale, b"junk2").unwrap();
    let reopened = Vault::open(&vault_path).unwrap();
    assert!(!stale.exists());
    drop(reopened);

    // Symlinked blob path is refused.
    let target = dir.path().join("outside.txt");
    fs::write(&target, b"outside").unwrap();
    fs::remove_file(&blob_path).unwrap();
    symlink(&target, &blob_path).unwrap();
    assert!(!vault.blob_store().has(&att.id));
    assert!(vault.read_encrypted_attachment_chunk(&att.id, 0).is_err());

    // Symlinked source file is refused on attach_file.
    vault.unlock(PASSWORD).unwrap();
    let sym_src = dir.path().join("sym.txt");
    symlink(&target, &sym_src).unwrap();
    let latest = vault.get(&created.item_id).unwrap();
    assert!(vault
        .attach_file(&created.item_id, &latest.revision, &sym_src, None, None)
        .is_err());

    // Exported plaintext file gets 0600 permissions.
    let (_d2, mut v2) = make_vault();
    let c2 = v2.put(Item::new("ExportPerm")).unwrap();
    let (a2, _) = v2
        .attach_bytes(
            &c2.item_id,
            &c2.revision,
            "note.txt",
            Some("text/plain"),
            b"hello",
        )
        .unwrap();
    let out_path = dir.path().join("exported.txt");
    v2.export_attachment_to_file(&c2.item_id, &a2.id, &out_path)
        .unwrap();
    let out_mode = fs::metadata(&out_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(out_mode, 0o600);
}

#[test]
fn deterministic_crypto_primitives_and_header_decode_bounds() {
    let vault_id = [0x10_u8; 32];
    let att_id = [0x22_u8; 16];
    let k_att = [0x33_u8; 32];

    let ck = derive_chunk_key(&k_att, &vault_id, &att_id).unwrap();
    let n0 = derive_chunk_nonce(&k_att, &vault_id, &att_id, 0).unwrap();
    let n1 = derive_chunk_nonce(&k_att, &vault_id, &att_id, 1).unwrap();
    assert_ne!(n0, n1);
    assert_ne!(&*ck, &k_att);
    let aad0 = chunk_aad(&vault_id, &att_id, 0, 2, false);
    let aad1 = chunk_aad(&vault_id, &att_id, 1, 2, true);
    assert_ne!(aad0, aad1);

    let mut blob = Vec::new();
    let stats =
        encrypt_blob_with_len(&vault_id, &att_id, &k_att, 0, Cursor::new(b""), &mut blob).unwrap();
    assert_eq!(stats.chunk_count, 1);
    assert_eq!(
        stats.total_blob_bytes,
        (BLOB_HEADER_LEN + ATTACHMENT_TAG_LEN) as u64
    );
    let header = BlobHeader::decode(&blob[..BLOB_HEADER_LEN]).unwrap();
    assert_eq!(header.chunk_count, 1);
    assert_eq!(header.chunk_size, ATTACHMENT_CHUNK_SIZE as u32);

    // Invalid headers fail closed.
    assert!(BlobHeader::decode(&[0u8; 24]).is_err());
    let mut bad_flags = header.encode();
    bad_flags[23] = 1;
    assert!(BlobHeader::decode(&bad_flags).is_err());
    let mut zero_chunks = header.encode();
    zero_chunks[12..20].copy_from_slice(&0_u64.to_be_bytes());
    assert!(BlobHeader::decode(&zero_chunks).is_err());
    let mut too_many_chunks = header.encode();
    too_many_chunks[12..20].copy_from_slice(&41_u64.to_be_bytes());
    assert!(BlobHeader::decode(&too_many_chunks).is_err());
    assert_eq!(expected_chunk_count(0), 1);
    assert_eq!(expected_chunk_count(1), 1);
    assert_eq!(expected_chunk_count(ATTACHMENT_CHUNK_SIZE as u64), 1);
    assert_eq!(expected_chunk_count(ATTACHMENT_CHUNK_SIZE as u64 + 1), 2);
}

#[test]
fn the_attachment_encodings_are_the_frozen_ones() {
    use crate::{
        fixture_tests::hex,
        vector_tests::{counting, frozen, unhex},
    };
    use serde_json::json;

    let vault_id: [u8; 32] = counting(0x10);
    let att_id: [u8; 16] = counting(0x40);
    let k_att: [u8; 32] = counting(0x70);
    let plaintext = b"Open Secret Manager ADR-0004 frozen attachment vector!\n";

    let chunk_key = derive_chunk_key(&k_att, &vault_id, &att_id).unwrap();
    let nonce_0 = derive_chunk_nonce(&k_att, &vault_id, &att_id, 0).unwrap();
    let nonce_1 = derive_chunk_nonce(&k_att, &vault_id, &att_id, 1).unwrap();
    let aad_0_of_1 = chunk_aad(&vault_id, &att_id, 0, 1, true);
    let aad_0_of_2 = chunk_aad(&vault_id, &att_id, 0, 2, false);
    let aad_1_of_2 = chunk_aad(&vault_id, &att_id, 1, 2, true);

    let mut empty_blob = Vec::new();
    let empty_stats = encrypt_blob_with_len(
        &vault_id,
        &att_id,
        &k_att,
        0,
        Cursor::new(b""),
        &mut empty_blob,
    )
    .unwrap();

    let mut sample_blob = Vec::new();
    let sample_stats = encrypt_blob_with_len(
        &vault_id,
        &att_id,
        &k_att,
        plaintext.len() as u64,
        Cursor::new(plaintext),
        &mut sample_blob,
    )
    .unwrap();

    let descriptor = AttachmentDescriptor {
        id: hex(&att_id),
        filename: "recovery-codes.txt".into(),
        mime_type: Some("text/plain".into()),
        plaintext_size: plaintext.len() as u64,
        chunk_size: ATTACHMENT_CHUNK_SIZE as u32,
        chunk_count: sample_stats.chunk_count,
        ciphertext_sha256: hex(&sample_stats.ciphertext_sha256),
        key: AttachmentDescriptor::encode_key(&k_att),
        created_at: 1_767_225_600,
        unknown_fields: BTreeMap::new(),
    };
    descriptor.validate().unwrap();

    let made = json!({
        "about": "Frozen ADR-0004 attachment cryptographic encodings and .osmblob framing. Bytes are lowercase hexadecimal; every key is a counting pattern and protects nothing.",
        "inputs": {
            "vault_id": hex(&vault_id),
            "attachment_id": hex(&att_id),
            "k_att": hex(&k_att),
            "k_att_base64url": AttachmentDescriptor::encode_key(&k_att),
            "plaintext_utf8": std::str::from_utf8(plaintext).unwrap(),
            "plaintext_hex": hex(plaintext),
        },
        "derived": {
            "chunk_key": hex(&*chunk_key),
            "chunk_nonce_0": hex(&nonce_0),
            "chunk_nonce_1": hex(&nonce_1),
            "chunk_aad_0_of_1_final": hex(&aad_0_of_1),
            "chunk_aad_0_of_2_nonfinal": hex(&aad_0_of_2),
            "chunk_aad_1_of_2_final": hex(&aad_1_of_2),
        },
        "empty_blob": {
            "chunk_count": empty_stats.chunk_count,
            "ciphertext_sha256": hex(&empty_stats.ciphertext_sha256),
            "osmblob_hex": hex(&empty_blob),
        },
        "sample_blob": {
            "chunk_count": sample_stats.chunk_count,
            "ciphertext_sha256": hex(&sample_stats.ciphertext_sha256),
            "osmblob_hex": hex(&sample_blob),
            "descriptor": descriptor,
        }
    });

    let frozen_val = frozen("vectors-attachments.json", &made);
    let decoded_desc: AttachmentDescriptor =
        serde_json::from_value(frozen_val["sample_blob"]["descriptor"].clone()).unwrap();
    let frozen_blob = unhex(frozen_val["sample_blob"]["osmblob_hex"].as_str().unwrap());
    let mut recovered = Vec::new();
    decrypt_blob_to_writer(
        &vault_id,
        &decoded_desc,
        Cursor::new(&frozen_blob),
        &mut recovered,
    )
    .unwrap();
    assert_eq!(recovered, plaintext);
}

#[test]
fn backup_v5_streams_live_and_trash_attachments_and_preserves_v4_compat() {
    let dir = tempdir().unwrap();
    let (mut vault, recovery) = Vault::create(dir.path().join("vault.sqlite3"), PASSWORD).unwrap();
    let live = vault.put(Item::new("LiveItem")).unwrap();

    // 0 attachments -> export_backup writes v4 JSON; explicit export_backup_v5 writes v5 binary.
    let b_v4 = dir.path().join("zero-v4.osmbackup");
    vault.export_backup(&b_v4).unwrap();
    assert!(!fs::read(&b_v4).unwrap().starts_with(crate::BACKUP_V5_MAGIC));
    let check_v4 = vault.check_backup(&b_v4).unwrap();
    assert_eq!(check_v4.attachments, 0);

    let b_v5_empty = dir.path().join("zero-v5.osmbackup");
    vault.export_backup_v5(&b_v5_empty).unwrap();
    assert!(fs::read(&b_v5_empty)
        .unwrap()
        .starts_with(crate::BACKUP_V5_MAGIC));
    let check_v5_empty = vault.check_backup(&b_v5_empty).unwrap();
    assert_eq!(check_v5_empty.attachments, 0);
    assert_eq!(check_v5_empty.items, 1);

    // Attach 0-byte file + multi-chunk binary (600 KiB = 3 chunks) on live item.
    let (empty_att, r1) = vault
        .attach_bytes(
            &live.item_id,
            &live.revision,
            "empty.txt",
            Some("text/plain"),
            b"",
        )
        .unwrap();
    let big_payload: Vec<u8> = (0..(ATTACHMENT_CHUNK_SIZE * 2 + 90_000))
        .map(|i| ((i * 17) ^ (i >> 6)) as u8)
        .collect();
    let (big_att, _r2) = vault
        .attach_bytes(
            &live.item_id,
            &r1.revision,
            "multi-chunk.pdf",
            Some("application/pdf"),
            &big_payload,
        )
        .unwrap();

    // Create a Trash item with an attachment (MUST be included in v5 backup).
    let trashed = vault.put(Item::new("TrashItem")).unwrap();
    let (trash_att, tr1) = vault
        .attach_bytes(
            &trashed.item_id,
            &trashed.revision,
            "trash.txt",
            Some("text/plain"),
            b"in-trash",
        )
        .unwrap();
    vault.delete(&trashed.item_id, &tr1.revision).unwrap();

    // Create a dismissed-from-Trash item with an attachment (MUST NOT be in v5 backup).
    let purged = vault.put(Item::new("PurgedItem")).unwrap();
    let (_purged_att, pr1) = vault
        .attach_bytes(
            &purged.item_id,
            &purged.revision,
            "gone.txt",
            Some("text/plain"),
            b"gone",
        )
        .unwrap();
    let pr2 = vault.delete(&purged.item_id, &pr1.revision).unwrap();
    vault
        .dismiss_deleted(&purged.item_id, std::slice::from_ref(&pr2.revision))
        .unwrap();

    // Auto-selects v5 because vault has 3 retained attachments (2 live + 1 trash).
    let b_v5 = dir.path().join("full-v5.osmbackup");
    vault.export_backup(&b_v5).unwrap();
    let raw_v5 = fs::read(&b_v5).unwrap();
    assert!(raw_v5.starts_with(crate::BACKUP_V5_MAGIC));
    let checked = vault.check_backup(&b_v5).unwrap();
    assert_eq!(checked.items, 3);
    assert_eq!(checked.attachments, 3);

    // Restore v5 into a brand-new directory with a new password.
    let restore_dir = tempdir().unwrap();
    let restored_path = restore_dir.path().join("vault.sqlite3");
    let mut restored = Vault::restore_backup(
        &b_v5,
        &restored_path,
        &recovery,
        "restored-new-password-999",
    )
    .unwrap();
    assert_eq!(restored.vault_id(), vault.vault_id());

    // Live 0-byte and multi-chunk attachments decrypt identically!
    let mut out_empty = Vec::new();
    restored
        .export_attachment_to_writer(&live.item_id, &empty_att.id, &mut out_empty)
        .unwrap();
    assert!(out_empty.is_empty());

    let mut out_big = Vec::new();
    restored
        .export_attachment_to_writer(&live.item_id, &big_att.id, &mut out_big)
        .unwrap();
    assert_eq!(out_big, big_payload);

    // Restoring TrashItem from Recently deleted brings back trash.txt intact!
    let trash_list = restored.deleted_items().unwrap();
    assert_eq!(trash_list.len(), 1);
    assert_eq!(trash_list[0].item_id, trashed.item_id);
    restored
        .restore(
            &trashed.item_id,
            &trash_list[0].last.revision,
            &trash_list[0].heads,
        )
        .unwrap();
    let trash_text = restored
        .read_attachment_text(&trashed.item_id, &trash_att.id)
        .unwrap();
    assert_eq!(&*trash_text, "in-trash");

    // Checking an older v5 backup still succeeds even AFTER live vault removes an attachment.
    let latest_live = vault.get(&live.item_id).unwrap();
    vault
        .remove_attachment(&live.item_id, &latest_live.revision, &big_att.id)
        .unwrap();
    assert!(!vault.blob_store().has(&big_att.id));
    assert_eq!(vault.check_backup(&b_v5).unwrap().attachments, 3);
}

#[test]
fn backup_v5_tamper_truncation_trailing_bytes_and_wrong_keys_fail_closed() {
    let dir = tempdir().unwrap();
    let (mut vault, recovery) = Vault::create(dir.path().join("vault.sqlite3"), PASSWORD).unwrap();
    let created = vault.put(Item::new("Secret")).unwrap();
    let payload = vec![0x5a_u8; ATTACHMENT_CHUNK_SIZE + 1234];
    vault
        .attach_bytes(
            &created.item_id,
            &created.revision,
            "key.bin",
            None,
            &payload,
        )
        .unwrap();

    let backup_path = dir.path().join("orig.osmbackup");
    vault.export_backup(&backup_path).unwrap();
    let orig = fs::read(&backup_path).unwrap();

    // 1. Unsupported v5 header version -> UnsupportedVersion(6)
    let mut bad_ver = orig.clone();
    bad_ver[12..16].copy_from_slice(&6_u32.to_be_bytes());
    let p_ver = dir.path().join("bad-ver.osmbackup");
    fs::write(&p_ver, &bad_ver).unwrap();
    assert!(matches!(
        vault.check_backup(&p_ver),
        Err(Error::UnsupportedVersion(6))
    ));
    let out_ver = dir.path().join("out-ver.sqlite3");
    assert!(matches!(
        Vault::restore_backup(&p_ver, &out_ver, &recovery, "new-password-123"),
        Err(Error::UnsupportedVersion(6))
    ));
    assert!(!out_ver.exists());

    // 2. Wrong recovery key -> InvalidCredentials
    let other_dir = tempdir().unwrap();
    let (other_vault, other_recovery) =
        Vault::create(other_dir.path().join("vault.sqlite3"), PASSWORD).unwrap();
    let out_wrong_key = dir.path().join("out-key.sqlite3");
    assert!(matches!(
        Vault::restore_backup(
            &backup_path,
            &out_wrong_key,
            &other_recovery,
            "new-password-123"
        ),
        Err(Error::InvalidCredentials)
    ));
    assert!(!out_wrong_key.exists());
    // Wrong vault checking backup -> InvalidBackup
    assert!(matches!(
        other_vault.check_backup(&backup_path),
        Err(Error::InvalidBackup(_))
    ));

    // 3. Single-bit flips across header, Phase 1 payload, Phase 2 attachment chunk, and Phase 3 footer.
    let probe_offsets = [
        20,                               // vault_id in header
        60,                               // recovery_nonce in header
        130,                              // backup_salt in header
        crate::BACKUP_V5_HEADER_LEN + 10, // Phase 1 payload ciphertext
        orig.len() / 2,                   // Phase 2 attachment chunk ciphertext
        orig.len() - 10,                  // Phase 3 footer ciphertext
    ];
    for (idx, offset) in probe_offsets.into_iter().enumerate() {
        let mut flipped = orig.clone();
        flipped[offset] ^= 0x80;
        let bad_path = dir.path().join(format!("flip-{idx}.osmbackup"));
        fs::write(&bad_path, &flipped).unwrap();
        assert!(
            vault.check_backup(&bad_path).is_err(),
            "check_backup accepted flip at offset {offset}"
        );
        let out_dir = tempdir().unwrap();
        let out_vault = out_dir.path().join("vault.sqlite3");
        assert!(
            Vault::restore_backup(&bad_path, &out_vault, &recovery, "new-password-123").is_err(),
            "restore_backup accepted flip at offset {offset}"
        );
        assert!(!out_vault.exists());
        assert!(
            !crate::attachments_dir_for(&out_vault)
                .read_dir()
                .ok()
                .is_some_and(|mut d| d.any(|e| e
                    .ok()
                    .is_some_and(|e| e.file_name().to_string_lossy().ends_with(".osmblob")))),
            "tampered restore must leave zero placed .osmblob files"
        );
    }

    // 4. Truncation at header, mid-stream, and missing footer.
    for (idx, cut) in [50, crate::BACKUP_V5_HEADER_LEN + 20, orig.len() - 1]
        .into_iter()
        .enumerate()
    {
        let trunc_path = dir.path().join(format!("trunc-{idx}.osmbackup"));
        fs::write(&trunc_path, &orig[..cut]).unwrap();
        assert!(vault.check_backup(&trunc_path).is_err());
        let out_dir = tempdir().unwrap();
        let out_vault = out_dir.path().join("vault.sqlite3");
        assert!(
            Vault::restore_backup(&trunc_path, &out_vault, &recovery, "new-password-123").is_err()
        );
        assert!(!out_vault.exists());
    }

    // 5. Trailing garbage byte after footer -> refused.
    let mut trailing = orig.clone();
    trailing.push(0x00);
    let trail_path = dir.path().join("trailing.osmbackup");
    fs::write(&trail_path, &trailing).unwrap();
    assert!(matches!(
        vault.check_backup(&trail_path),
        Err(Error::InvalidBackup(_))
    ));
    let out_dir = tempdir().unwrap();
    let out_vault = out_dir.path().join("vault.sqlite3");
    assert!(matches!(
        Vault::restore_backup(&trail_path, &out_vault, &recovery, "new-password-123"),
        Err(Error::InvalidBackup(_))
    ));
    assert!(!out_vault.exists());
}

#[test]
fn put_and_update_with_attachments_are_atomic_and_single_revision() {
    let (_dir, mut vault) = make_vault();
    let files_dir = tempdir().unwrap();
    let file_a = files_dir.path().join("recovery.txt");
    let file_b = files_dir.path().join("cert.pem");
    let file_c = files_dir.path().join("replacement.txt");
    let too_big = files_dir.path().join("oversized.bin");
    fs::write(&file_a, b"code-1111\n").unwrap();
    fs::write(&file_b, b"-----BEGIN CERT-----\n").unwrap();
    fs::write(&file_c, b"fresh-code-2222\n").unwrap();
    fs::write(&too_big, vec![0xAB; (MAX_ATTACHMENT_BYTES + 1) as usize]).unwrap();

    // Rollback on put_with_attachments when the second file exceeds 10 MiB:
    // leaves zero blobs on disk and does not create the item.
    let bad_item = Item::new("ShouldNotExist");
    let bad_id = bad_item.id.clone();
    assert!(vault
        .put_with_attachments(
            bad_item,
            &[
                crate::PendingFileAttachment {
                    path: &file_a,
                    filename: None,
                    mime_type: Some("text/plain"),
                },
                crate::PendingFileAttachment {
                    path: &too_big,
                    filename: None,
                    mime_type: None,
                },
            ],
        )
        .is_err());
    assert!(vault.get(&bad_id).is_err());
    assert_eq!(vault.attachment_storage_bytes().unwrap(), 0);

    // Atomic create with 2 attachments produces a single revision.
    let mut item = Item::new("Server Keys");
    item.kind = crate::ItemKind::SecureNote;
    let item_id = item.id.clone();
    let r1 = vault
        .put_with_attachments(
            item,
            &[
                crate::PendingFileAttachment {
                    path: &file_a,
                    filename: None,
                    mime_type: Some("text/plain"),
                },
                crate::PendingFileAttachment {
                    path: &file_b,
                    filename: None,
                    mime_type: Some("application/x-pem-file"),
                },
            ],
        )
        .unwrap();
    assert_eq!(vault.history(&item_id).unwrap().len(), 1);
    let stored = vault.get(&item_id).unwrap().item;
    assert_eq!(stored.attachments.len(), 2);
    let att_a_id = stored.attachments[0].id.clone();
    let att_b_id = stored.attachments[1].id.clone();
    assert_eq!(
        &*vault.read_attachment_text(&item_id, &att_a_id).unwrap(),
        "code-1111\n"
    );
    assert_eq!(
        &*vault.read_attachment_text(&item_id, &att_b_id).unwrap(),
        "-----BEGIN CERT-----\n"
    );

    // Conflict rollback on update_with_attachments leaves zero extra blobs.
    let before_bytes = vault.attachment_storage_bytes().unwrap();
    let mut stale_edit = stored.clone();
    stale_edit.title = "Stale".into();
    assert!(matches!(
        vault.update_with_attachments(
            stale_edit,
            "wrong-revision",
            &[crate::PendingFileAttachment {
                path: &file_c,
                filename: None,
                mime_type: Some("text/plain"),
            }],
        ),
        Err(Error::Conflict { .. })
    ));
    assert_eq!(vault.attachment_storage_bytes().unwrap(), before_bytes);

    // Atomic edit removing att_a + adding file_c + changing title -> 1 new revision and GC of att_a.
    let mut edited = stored;
    edited.title = "Server Keys (Updated)".into();
    edited.attachments.retain(|d| d.id != att_a_id);
    let _r2 = vault
        .update_with_attachments(
            edited,
            &r1.revision,
            &[crate::PendingFileAttachment {
                path: &file_c,
                filename: None,
                mime_type: Some("text/plain"),
            }],
        )
        .unwrap();
    assert_eq!(vault.history(&item_id).unwrap().len(), 2);
    let after = vault.get(&item_id).unwrap().item;
    assert_eq!(after.title, "Server Keys (Updated)");
    assert_eq!(after.attachments.len(), 2);
    assert_eq!(after.attachments[0].id, att_b_id);
    assert_eq!(after.attachments[1].filename, "replacement.txt");
    assert!(!vault.blob_store().has(&att_a_id));
    assert!(vault.blob_store().has(&att_b_id));
    assert!(vault.blob_store().has(&after.attachments[1].id));
}

#[test]
fn cross_vault_copy_and_move_reencrypt_attachments_and_preserve_secrets() {
    let (_dir_a, mut vault_a) = make_vault();
    let (_dir_b, mut vault_b) = make_vault();

    let mut login = Item::new("Work GitHub");
    login.username = "alice@work.example".into();
    login.password = "super-secret-work-pass-123!".into();
    login.url = "https://github.com".into();
    login.totp_secret = Some("JBSWY3DPEHPK3PXP".into());
    login.tags = vec!["work".into(), "dev".into()];
    let created = vault_a.put(login).unwrap();
    let (att_a, r1) = vault_a
        .attach_bytes(
            &created.item_id,
            &created.revision,
            "ssh-recovery.txt",
            Some("text/plain"),
            b"recovery-line-1\n",
        )
        .unwrap();

    // Locked destination is refused.
    vault_b.lock();
    assert!(matches!(
        vault_a.copy_item_to(&created.item_id, &mut vault_b),
        Err(Error::Locked)
    ));
    vault_b.unlock(PASSWORD).unwrap();

    // Copy to vault_b re-authors fresh ID + fresh attachment ID & key.
    let copied = vault_a
        .copy_item_to(&created.item_id, &mut vault_b)
        .unwrap();
    assert_ne!(copied.item_id, created.item_id);
    let copied_item = vault_b.get(&copied.item_id).unwrap().item;
    assert_eq!(copied_item.title, "Work GitHub");
    assert_eq!(copied_item.password, "super-secret-work-pass-123!");
    assert_eq!(copied_item.totp_secret.as_deref(), Some("JBSWY3DPEHPK3PXP"));
    assert_eq!(copied_item.attachments.len(), 1);
    assert_ne!(copied_item.attachments[0].id, att_a.id);
    assert_ne!(copied_item.attachments[0].key, att_a.key);
    assert_eq!(
        &*vault_b
            .read_attachment_text(&copied.item_id, &copied_item.attachments[0].id)
            .unwrap(),
        "recovery-line-1\n"
    );
    // Source still has the original item intact after copy.
    assert!(vault_a.get(&created.item_id).is_ok());

    // Move checks expected_revision before writing anything to dest.
    assert!(matches!(
        vault_a.move_item_to(&created.item_id, "stale-rev", &mut vault_b),
        Err(Error::Conflict { .. })
    ));
    assert_eq!(vault_b.list().unwrap().len(), 1);

    // Move with matching revision creates in dest and soft-deletes in source.
    let moved = vault_a
        .move_item_to(&created.item_id, &r1.revision, &mut vault_b)
        .unwrap();
    assert_eq!(vault_b.list().unwrap().len(), 2);
    assert!(vault_a.get(&created.item_id).is_err());
    assert_eq!(vault_a.deleted_items().unwrap().len(), 1);
    let moved_item = vault_b.get(&moved.item_id).unwrap().item;
    assert_eq!(
        &*vault_b
            .read_attachment_text(&moved.item_id, &moved_item.attachments[0].id)
            .unwrap(),
        "recovery-line-1\n"
    );

    // Missing local attachment fails closed on copy/move.
    let mut missing_item = Item::new("Unsynced File");
    let m_rev = vault_b.put(missing_item.clone()).unwrap();
    let (m_att, m_r2) = vault_b
        .attach_bytes(
            &m_rev.item_id,
            &m_rev.revision,
            "missing.bin",
            None,
            b"bytes",
        )
        .unwrap();
    vault_b.blob_store().remove_blob(&m_att.id).unwrap();
    assert!(vault_b.copy_item_to(&m_rev.item_id, &mut vault_a).is_err());
    assert!(vault_b
        .move_item_to(&m_rev.item_id, &m_r2.revision, &mut vault_a)
        .is_err());
    missing_item.title.clear(); // silence unused mut warning if any
}

#[test]
fn backup_v5_rejects_truncation_trailing_garbage_header_and_frame_tamper() {
    let dir = tempdir().unwrap();
    let vault_path = dir.path().join("vault.sqlite3");
    let (mut vault, recovery) = Vault::create(&vault_path, "backup-v5-test-password").unwrap();

    let item = Item::new("Backup V5 Item");
    let created = vault.put(item).unwrap();
    vault
        .attach_bytes(
            &created.item_id,
            &created.revision,
            "doc.txt",
            Some("text/plain"),
            b"backup v5 tamper test bytes",
        )
        .unwrap();

    let backup_path = dir.path().join("valid.osmbackup");
    vault.export_backup(&backup_path).unwrap();
    let valid_bytes = std::fs::read(&backup_path).unwrap();
    assert!(valid_bytes.starts_with(b"OSM-BACKUP5\0"));
    assert_eq!(vault.check_backup(&backup_path).unwrap().attachments, 1);

    // Wrong recovery key is refused.
    let other_dir = tempdir().unwrap();
    let (_, other_recovery) = Vault::create(
        other_dir.path().join("other.sqlite3"),
        "other-password-1234",
    )
    .unwrap();
    assert!(Vault::restore_backup(
        &backup_path,
        dir.path().join("wrong-key.sqlite3"),
        &other_recovery,
        "new-password-1234",
    )
    .is_err());

    // Header magic, version, truncated header, truncated frame, trailing garbage, and frame tamper all fail closed.
    let mut bad_magic = valid_bytes.clone();
    bad_magic[0] ^= 0xFF;
    let mut bad_version = valid_bytes.clone();
    bad_version[15] = 99;
    let mut header_tamper = valid_bytes.clone();
    header_tamper[30] ^= 0x01;
    let mut frame_tamper = valid_bytes.clone();
    let mid = 152 + 20;
    frame_tamper[mid] ^= 0x01;
    let mut footer_tamper = valid_bytes.clone();
    let last = footer_tamper.len() - 2;
    footer_tamper[last] ^= 0x01;
    let mut trailing = valid_bytes.clone();
    trailing.push(0x00);

    for (idx, mutated) in [
        bad_magic,
        bad_version,
        header_tamper,
        frame_tamper,
        footer_tamper,
        trailing,
        valid_bytes[..100].to_vec(),
        valid_bytes[..154].to_vec(),
        valid_bytes[..valid_bytes.len() - 10].to_vec(),
    ]
    .into_iter()
    .enumerate()
    {
        let p = dir.path().join(format!("bad-{idx}.osmbackup"));
        std::fs::write(&p, mutated).unwrap();
        assert!(
            vault.check_backup(&p).is_err(),
            "check_backup unexpectedly accepted case {idx}"
        );
        let dest = dir.path().join(format!("restored-{idx}.sqlite3"));
        assert!(
            Vault::restore_backup(&p, &dest, &recovery, "new-password-1234").is_err(),
            "restore_backup unexpectedly accepted case {idx}"
        );
        assert!(
            !dest.exists(),
            "failed restore {idx} left vault file behind"
        );
    }
}
