// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Fuzz target for ADR-0005 multi-vault registry (`vaults.json`) and slot
//! metadata validators:
//! - mode 0: `VaultRegistry::open` against untrusted `vaults.json` bytes
//! - mode 1: `sanitize_vault_name` invariants and idempotency
//! - mode 2: `validate_slot_id` invariants (no path traversal)
//! - mode 3: `validate_badge_color` strict allowlist enforcement
#![no_main]

use std::collections::HashSet;

use libfuzzer_sys::fuzz_target;
use osm_vault_core::{
    sanitize_vault_name, validate_badge_color, validate_slot_id, VaultRegistry, DEFAULT_SLOT_ID,
    MAX_VAULT_NAME_CHARS, MAX_VAULT_SLOTS, REGISTRY_FILE_NAME, VAULT_BADGE_COLORS,
};

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    match mode % 4 {
        0 => {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join(REGISTRY_FILE_NAME);
            std::fs::write(&path, rest).unwrap();
            if let Ok(registry) = VaultRegistry::load(dir.path()) {
                let slots = registry.slots();
                assert!(!slots.is_empty());
                assert!(slots.len() <= MAX_VAULT_SLOTS);
                let mut seen = HashSet::new();
                for slot in slots {
                    assert!(validate_slot_id(&slot.slot_id).is_ok());
                    assert!(seen.insert(slot.slot_id.as_str()));
                    assert_eq!(sanitize_vault_name(&slot.name).unwrap(), slot.name);
                    assert!(validate_badge_color(&slot.badge_color).is_ok());
                    let slot_dir = registry.slot_dir(&slot.slot_id).unwrap();
                    assert!(slot_dir.starts_with(dir.path()));
                }
            }
        }
        1 => {
            if let Ok(text) = std::str::from_utf8(rest) {
                if let Ok(clean) = sanitize_vault_name(text) {
                    assert!(!clean.is_empty());
                    assert!(clean.chars().count() <= MAX_VAULT_NAME_CHARS);
                    assert!(!clean.chars().any(char::is_control));
                    assert_eq!(sanitize_vault_name(&clean).unwrap(), clean);
                }
            }
        }
        2 => {
            if let Ok(text) = std::str::from_utf8(rest) {
                if validate_slot_id(text).is_ok() {
                    assert!(!text.contains('/'));
                    assert!(!text.contains('\\'));
                    assert!(!text.contains(".."));
                    assert!(
                        text == DEFAULT_SLOT_ID
                            || (text.len() == 16
                                && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
                    );
                }
            }
        }
        _ => {
            if let Ok(text) = std::str::from_utf8(rest) {
                if let Ok(color) = validate_badge_color(text) {
                    assert!(VAULT_BADGE_COLORS.contains(&color));
                    assert_eq!(color, text);
                }
            }
        }
    }
});
