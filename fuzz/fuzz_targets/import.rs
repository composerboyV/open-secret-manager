// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! A file from another password manager, as the owner imports it, plus TOTP
//! `otpauth://` / Base32 inputs: read in each of the formats, it is a preview
//! or refused, never a crash. The first byte picks the format.
#![no_main]

use libfuzzer_sys::fuzz_target;
use osm_vault_core::{
    export_fido_cxf_bytes, preview_import, preview_kdbx_import_with_limits, totp_code,
    CxfExportOptions, ImportFormat, KdbxLimits,
};

fuzz_target!(|data: &[u8]| {
    let Some((&which, bytes)) = data.split_first() else {
        return;
    };
    match which % 10 {
        0 => {
            let _ = preview_import(ImportFormat::BitwardenJson, bytes);
        }
        1 => {
            let _ = preview_import(ImportFormat::ChromeCsv, bytes);
        }
        2 => {
            let _ = preview_import(ImportFormat::FirefoxCsv, bytes);
        }
        3 => {
            let _ = preview_import(ImportFormat::KeePassXcCsv, bytes);
        }
        4 => {
            let _ = preview_import(ImportFormat::OnePasswordCsv, bytes);
        }
        5 => {
            if let Ok(preview) = preview_import(ImportFormat::FidoCxfJson, bytes) {
                let _ = export_fido_cxf_bytes(
                    preview.items(),
                    "fuzz",
                    1_700_000_000,
                    CxfExportOptions::default(),
                );
            }
        }
        6 => {
            if let Ok(text) = std::str::from_utf8(bytes) {
                let _ = totp_code(text, 1_700_000_000);
            }
        }
        7 => {
            let _ = preview_import(ImportFormat::ProtonPassJson, bytes);
        }
        8 => {
            let _ = preview_import(ImportFormat::ProtonPassCsv, bytes);
        }
        _ => {
            // Keep per-input KDF work tightly bounded for high-throughput fuzzing.
            let limits = KdbxLimits {
                max_aes_rounds: 64,
                max_argon2_memory_bytes: 128 * 1024,
                max_argon2_iterations: 2,
                max_argon2_parallelism: 2,
                max_decompressed_bytes: 512 * 1024,
            };
            let _ = preview_kdbx_import_with_limits(bytes, "kdbx4-chacha-pass", None, limits);
            let _ = preview_kdbx_import_with_limits(bytes, "kdbx3-master-pass", None, limits);
            if let Some(split) = bytes.iter().position(|&b| b == 0) {
                let (db, kf) = bytes.split_at(split);
                if kf.len() > 1 {
                    let _ = preview_kdbx_import_with_limits(
                        db,
                        "kdbx4-argon2d-pass",
                        Some(&kf[1..]),
                        limits,
                    );
                }
            }
        }
    }
});
