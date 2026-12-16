// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
#![no_main]

use libfuzzer_sys::fuzz_target;
use osm_vault_core::ssh::{classify_sign_request, decode_agent_message, SshKey};

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    match mode % 4 {
        0 => {
            let _ = decode_agent_message(rest);
        }
        1 => {
            let _ = classify_sign_request(rest);
        }
        2 => {
            if let Ok(text) = std::str::from_utf8(rest) {
                let _ = SshKey::private_key_pem_needs_passphrase(text);
                let _ = SshKey::import_private_key_pem(text, None, 0);
                let _ = SshKey::import_private_key_pem_with_passphrase(
                    text,
                    Some("fuzz-passphrase"),
                    None,
                    0,
                );
            }
        }
        _ => {
            if let Ok(key) = serde_json::from_slice::<SshKey>(rest) {
                let _ = key.summary();
                let _ = key.public_key_wire_blob();
                let _ = key.verify_ssh_wire(b"probe", rest);
            }
        }
    }
});
