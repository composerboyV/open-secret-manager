// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Fuzz target for ADR-0004 encrypted file attachment parsers and streaming
//! chunk verification:
//! - mode 0: `AttachmentDescriptor` JSON deserialization + `validate()` + canonical round-trip
//! - mode 1: `sanitize_filename` and `validate_filename` invariants
//! - mode 2: `validate_mime_type` and `normalize_mime_type` invariants
//! - mode 3: `BlobHeader::decode` and `hash_blob_stream` on arbitrary bytes
//! - mode 4: `decrypt_blob_to_writer` against a fixed descriptor with untrusted blob bytes
#![no_main]

use std::{collections::BTreeMap, io::Cursor};

use libfuzzer_sys::fuzz_target;
use osm_vault_core::attachment::{
    decrypt_blob_to_writer, hash_blob_stream, normalize_mime_type, sanitize_filename,
    validate_filename, validate_mime_type, AttachmentDescriptor, BlobHeader, ATTACHMENT_CHUNK_SIZE,
    BLOB_HEADER_LEN, MAX_ATTACHMENT_FILENAME_BYTES, MAX_ATTACHMENT_MIME_BYTES,
};

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    match mode % 5 {
        0 => {
            if let Ok(desc) = serde_json::from_slice::<AttachmentDescriptor>(rest) {
                if desc.validate().is_ok() {
                    assert!(desc.filename.len() <= MAX_ATTACHMENT_FILENAME_BYTES);
                    assert!(validate_filename(&desc.filename).is_ok());
                    if let Some(mime) = desc.mime_type.as_deref() {
                        assert!(mime.len() <= MAX_ATTACHMENT_MIME_BYTES);
                        assert!(validate_mime_type(mime).is_ok());
                    }
                    assert_eq!(desc.chunk_size, ATTACHMENT_CHUNK_SIZE as u32);
                    let encoded = serde_json::to_vec(&desc).unwrap();
                    let roundtrip: AttachmentDescriptor = serde_json::from_slice(&encoded).unwrap();
                    assert_eq!(roundtrip, desc);
                }
            }
        }
        1 => {
            if let Ok(text) = std::str::from_utf8(rest) {
                if let Ok(clean) = sanitize_filename(text) {
                    assert!(validate_filename(&clean).is_ok());
                    assert!(!clean.contains('/'));
                    assert!(!clean.contains('\\'));
                    assert!(!clean.contains('\0'));
                    assert!(clean != "." && clean != "..");
                    assert!(!clean.is_empty() && clean.len() <= MAX_ATTACHMENT_FILENAME_BYTES);
                }
                let _ = validate_filename(text);
            }
        }
        2 => {
            if let Ok(text) = std::str::from_utf8(rest) {
                if let Ok(Some(norm)) = normalize_mime_type(Some(text)) {
                    assert!(validate_mime_type(&norm).is_ok());
                    assert!(norm.len() <= MAX_ATTACHMENT_MIME_BYTES);
                }
                let _ = validate_mime_type(text);
            }
        }
        3 => {
            if rest.len() >= BLOB_HEADER_LEN {
                let _ = BlobHeader::decode(&rest[..BLOB_HEADER_LEN]);
            } else {
                assert!(BlobHeader::decode(rest).is_err());
            }
            let _ = hash_blob_stream(Cursor::new(rest));
        }
        _ => {
            let vault_id = [0x10_u8; 32];
            let descriptor = AttachmentDescriptor {
                id: "00112233445566778899aabbccddeeff".into(),
                filename: "fuzz.bin".into(),
                mime_type: Some("application/octet-stream".into()),
                plaintext_size: 16,
                chunk_size: ATTACHMENT_CHUNK_SIZE as u32,
                chunk_count: 1,
                ciphertext_sha256:
                    "0000000000000000000000000000000000000000000000000000000000000000".into(),
                key: AttachmentDescriptor::encode_key(&[0x33_u8; 32]),
                created_at: 1_700_000_000,
                unknown_fields: BTreeMap::new(),
            };
            let _ =
                decrypt_blob_to_writer(&vault_id, &descriptor, Cursor::new(rest), std::io::sink());
        }
    }
});
