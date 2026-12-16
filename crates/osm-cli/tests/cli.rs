#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! End-to-end integration tests for the read-only `osm-cli` binary (Issue #59).

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::process::{Command, Output, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use osm_vault_core::{
    totp_code, Item, ItemKind, PendingFileAttachment, SshKey, SshKeyAlgorithm, Vault,
};
use serde_json::Value;
use tempfile::tempdir;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_osm-cli")
}

fn run_cli(args: &[&str], stdin_data: Option<&str>) -> Output {
    let mut cmd = Command::new(bin());
    cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd.spawn().expect("spawn osm-cli");
    if let Some(input) = stdin_data {
        let mut handle = child.stdin.take().expect("stdin pipe");
        handle.write_all(input.as_bytes()).expect("write stdin");
    }
    child.wait_with_output().expect("wait osm-cli")
}

fn test_vault_pw() -> String {
    ["test", "vault", "unlock", "fixture", "01"].join("-")
}

#[test]
fn verify_backup_v4_and_v5_valid_tampered_wrong_key_and_vault_mode() {
    let dir = tempdir().unwrap();
    let vault_path = dir.path().join("vault.sqlite3");
    let vault_pw = test_vault_pw();
    let (mut vault, recovery) = Vault::create(&vault_path, &vault_pw).unwrap();

    let mut login = Item::new("Example Login");
    login.username = "alice@example.test".into();
    login.password = ["fixture", "entry", "value"].join("-");
    login.url = "https://example.test".into();
    vault.put(login).unwrap();

    // 1. Export and verify Backup v4 (no attachments).
    let backup_v4 = dir.path().join("backup-v4.osmbackup");
    vault.export_backup(&backup_v4).unwrap();

    let out = run_cli(
        &[
            "verify-backup",
            backup_v4.to_str().unwrap(),
            "--recovery-key-stdin",
        ],
        Some(&format!("{recovery}\n")),
    );
    assert!(
        out.status.success(),
        "v4 verify failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("OK"), "{stdout}");
    assert!(stdout.contains("format=v4"), "{stdout}");
    assert!(stdout.contains("items=1"), "{stdout}");
    assert!(stdout.contains("attachments=0"), "{stdout}");

    // JSON output for v4.
    let out_json = run_cli(
        &[
            "verify-backup",
            backup_v4.to_str().unwrap(),
            "--recovery-key-stdin",
            "--json",
        ],
        Some(&format!("{recovery}\n")),
    );
    assert!(out_json.status.success());
    let parsed: Value = serde_json::from_slice(&out_json.stdout).unwrap();
    assert_eq!(parsed["verified"], true);
    assert_eq!(parsed["formatVersion"], 4);
    assert_eq!(parsed["items"], 1);
    assert_eq!(parsed["attachments"], 0);

    // 2. Tamper v4 backup and verify fail-closed exit 1.
    let tampered_v4 = dir.path().join("tampered-v4.osmbackup");
    let mut bytes = fs::read(&backup_v4).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0x01;
    fs::write(&tampered_v4, &bytes).unwrap();
    let bad = run_cli(
        &[
            "verify-backup",
            tampered_v4.to_str().unwrap(),
            "--recovery-key-stdin",
        ],
        Some(&format!("{recovery}\n")),
    );
    assert_eq!(bad.status.code(), Some(1));

    // 3. Add encrypted attachment -> Backup v5.
    let sample_file = dir.path().join("recovery.txt");
    fs::write(&sample_file, b"sample-attachment-contents").unwrap();
    let mut note = Item::new("Encrypted File Note");
    note.kind = ItemKind::SecureNote;
    vault
        .put_with_attachments(
            note,
            &[PendingFileAttachment {
                path: &sample_file,
                filename: Some("recovery.txt"),
                mime_type: Some("text/plain"),
            }],
        )
        .unwrap();

    let backup_v5 = dir.path().join("backup-v5.osmbackup");
    vault.export_backup(&backup_v5).unwrap();
    vault.lock();
    drop(vault);

    let out_v5 = run_cli(
        &[
            "verify-backup",
            backup_v5.to_str().unwrap(),
            "--recovery-key-stdin",
            "--json",
        ],
        Some(&format!("{recovery}\n")),
    );
    assert!(
        out_v5.status.success(),
        "v5 verify failed: {}",
        String::from_utf8_lossy(&out_v5.stderr)
    );
    let parsed_v5: Value = serde_json::from_slice(&out_v5.stdout).unwrap();
    assert_eq!(parsed_v5["verified"], true);
    assert_eq!(parsed_v5["formatVersion"], 5);
    assert_eq!(parsed_v5["items"], 2);
    assert_eq!(parsed_v5["attachments"], 1);

    // 4. Tamper v5 backup -> fail closed.
    let tampered_v5 = dir.path().join("tampered-v5.osmbackup");
    let mut v5_bytes = fs::read(&backup_v5).unwrap();
    let last = v5_bytes.len() - 10;
    v5_bytes[last] ^= 0xff;
    fs::write(&tampered_v5, &v5_bytes).unwrap();
    let bad_v5 = run_cli(
        &[
            "verify-backup",
            tampered_v5.to_str().unwrap(),
            "--recovery-key-stdin",
        ],
        Some(&format!("{recovery}\n")),
    );
    assert_eq!(bad_v5.status.code(), Some(1));

    // 5. Wrong recovery key (from a different vault) -> fail closed.
    let other_vault_path = dir.path().join("other.sqlite3");
    let (_other, wrong_recovery) = Vault::create(&other_vault_path, &vault_pw).unwrap();
    let wrong = run_cli(
        &[
            "verify-backup",
            backup_v5.to_str().unwrap(),
            "--recovery-key-stdin",
        ],
        Some(&format!("{wrong_recovery}\n")),
    );
    assert_eq!(wrong.status.code(), Some(1));

    // 6. Verify backup using `--vault` + `--password-stdin`.
    let via_vault = run_cli(
        &[
            "verify-backup",
            backup_v5.to_str().unwrap(),
            "--vault",
            vault_path.to_str().unwrap(),
            "--password-stdin",
        ],
        Some(&format!("{vault_pw}\n")),
    );
    assert!(
        via_vault.status.success(),
        "verify via vault failed: {}",
        String::from_utf8_lossy(&via_vault.stderr)
    );
    assert!(String::from_utf8(via_vault.stdout)
        .unwrap()
        .contains("format=v5"));
}

#[test]
fn list_totp_ssh_pubkey_and_secret_redaction_invariants() {
    let dir = tempdir().unwrap();
    let vault_path = dir.path().join("vault.sqlite3");
    let vault_pw = test_vault_pw();
    let (mut vault, _recovery) = Vault::create(&vault_path, &vault_pw).unwrap();

    let hidden_login_value = ["never", "print", "this", "value", "99"].join("-");
    let hidden_note_body = "TOP-SECRET-NOTE-BODY-NEVER-PRINT";
    let hidden_custom_value = "TOP-SECRET-CUSTOM-FIELD-VALUE";
    // Standard RFC 6238 test base32 seed ("12345678901234567890").
    let totp_seed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    let ed_key = SshKey::generate(SshKeyAlgorithm::Ed25519, "dev@workstation", 1_797_000_000)
        .expect("generate ed25519");
    let ed_pubkey = ed_key.summary().public_key;

    let mut github = Item::new("GitHub");
    github.username = "octocat".into();
    github.password = hidden_login_value.clone();
    github.url = "https://github.com".into();
    github.notes = hidden_note_body.into();
    github.favorite = true;
    github.tags = vec!["Work".into(), "Dev".into()];
    github.totp_secret = Some(totp_seed.into());
    github.ssh_key = Some(ed_key);
    github.custom_fields = BTreeMap::from([("API Token".into(), hidden_custom_value.into())]);
    let github_id = github.id.clone();
    vault.put(github).unwrap();

    let p256_key = SshKey::generate(SshKeyAlgorithm::EcdsaP256, "ops@prod", 1_797_000_001)
        .expect("generate p256");
    let p256_pubkey = p256_key.summary().public_key;

    let mut ops_note = Item::new("Prod SSH Key");
    ops_note.kind = ItemKind::SecureNote;
    ops_note.notes = "private-note-never-shown".into();
    ops_note.tags = vec!["Ops".into()];
    ops_note.ssh_key = Some(p256_key);
    let ops_id = ops_note.id.clone();
    vault.put(ops_note).unwrap();

    // Two items sharing a title to verify ambiguity handling in `totp`.
    let mut dup1 = Item::new("Duplicate Entry");
    dup1.totp_secret = Some(totp_seed.into());
    let dup1_id = dup1.id.clone();
    vault.put(dup1).unwrap();

    let mut dup2 = Item::new("Duplicate Entry");
    dup2.totp_secret = Some(totp_seed.into());
    let dup2_id = dup2.id.clone();
    vault.put(dup2).unwrap();

    vault.lock();
    drop(vault);

    // 1. `list` prints metadata only and never leaks secrets.
    let list_out = run_cli(
        &[
            "list",
            "--vault",
            vault_path.to_str().unwrap(),
            "--password-stdin",
        ],
        Some(&format!("{vault_pw}\n")),
    );
    assert!(
        list_out.status.success(),
        "list failed: {}",
        String::from_utf8_lossy(&list_out.stderr)
    );
    let list_stdout = String::from_utf8(list_out.stdout).unwrap();
    let list_stderr = String::from_utf8(list_out.stderr).unwrap();
    assert!(list_stdout.contains("GitHub"));
    assert!(list_stdout.contains("octocat"));
    assert!(list_stdout.contains("Prod SSH Key"));
    for forbidden in [
        hidden_login_value.as_str(),
        hidden_note_body,
        hidden_custom_value,
        totp_seed,
        "OPENSSH PRIVATE KEY",
        "private-note-never-shown",
    ] {
        assert!(
            !list_stdout.contains(forbidden),
            "leaked `{forbidden}` in stdout"
        );
        assert!(
            !list_stderr.contains(forbidden),
            "leaked `{forbidden}` in stderr"
        );
    }

    // 2. `list --tag work --kind login --json` filters accurately and still leaks no secrets.
    let filtered = run_cli(
        &[
            "list",
            "--vault",
            vault_path.to_str().unwrap(),
            "--password-stdin",
            "--tag",
            "work",
            "--kind",
            "login",
            "--json",
        ],
        Some(&format!("{vault_pw}\n")),
    );
    assert!(filtered.status.success());
    let filtered_text = String::from_utf8(filtered.stdout).unwrap();
    assert!(!filtered_text.contains(&hidden_login_value));
    assert!(!filtered_text.contains(totp_seed));
    let filtered_json: Value = serde_json::from_str(&filtered_text).unwrap();
    let arr = filtered_json.as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["id"], github_id);
    assert_eq!(arr[0]["hasTotp"], true);
    assert_eq!(arr[0]["hasSshKey"], true);

    // 3. `totp` by title (case-insensitive) and by exact ID.
    let before_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let totp_out = run_cli(
        &[
            "totp",
            "github",
            "--vault",
            vault_path.to_str().unwrap(),
            "--password-stdin",
            "--json",
        ],
        Some(&format!("{vault_pw}\n")),
    );
    let after_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!(
        totp_out.status.success(),
        "totp failed: {}",
        String::from_utf8_lossy(&totp_out.stderr)
    );
    let totp_json: Value = serde_json::from_slice(&totp_out.stdout).unwrap();
    let code = totp_json["code"].as_str().unwrap();
    let expected_before = totp_code(totp_seed, before_ts).unwrap();
    let expected_after = totp_code(totp_seed, after_ts).unwrap();
    assert!(
        code == expected_before || code == expected_after,
        "unexpected TOTP code {code}"
    );
    assert_eq!(totp_json["period"], 30);
    assert!(totp_json["remainingSeconds"].as_u64().unwrap() >= 1);

    // Ambiguous title fails closed listing both IDs.
    let ambig = run_cli(
        &[
            "totp",
            "Duplicate Entry",
            "--vault",
            vault_path.to_str().unwrap(),
            "--password-stdin",
        ],
        Some(&format!("{vault_pw}\n")),
    );
    assert_eq!(ambig.status.code(), Some(1));
    let ambig_err = String::from_utf8(ambig.stderr).unwrap();
    assert!(ambig_err.contains(&dup1_id));
    assert!(ambig_err.contains(&dup2_id));

    // Disambiguated by exact ID succeeds.
    let by_id = run_cli(
        &[
            "totp",
            &dup1_id,
            "--vault",
            vault_path.to_str().unwrap(),
            "--password-stdin",
        ],
        Some(&format!("{vault_pw}\n")),
    );
    assert!(by_id.status.success());

    // Item without TOTP fails closed.
    let no_totp = run_cli(
        &[
            "totp",
            &ops_id,
            "--vault",
            vault_path.to_str().unwrap(),
            "--password-stdin",
        ],
        Some(&format!("{vault_pw}\n")),
    );
    assert_eq!(no_totp.status.code(), Some(1));

    // 4. `ssh-pubkey` lists all keys and filters by item, never leaking private keys.
    let all_ssh = run_cli(
        &[
            "ssh-pubkey",
            "--vault",
            vault_path.to_str().unwrap(),
            "--password-stdin",
        ],
        Some(&format!("{vault_pw}\n")),
    );
    assert!(all_ssh.status.success());
    let ssh_stdout = String::from_utf8(all_ssh.stdout).unwrap();
    assert!(ssh_stdout.contains(&ed_pubkey));
    assert!(ssh_stdout.contains(&p256_pubkey));
    assert!(!ssh_stdout.contains("PRIVATE KEY"));

    let one_ssh = run_cli(
        &[
            "ssh-pubkey",
            "prod ssh key",
            "--vault",
            vault_path.to_str().unwrap(),
            "--password-stdin",
            "--json",
        ],
        Some(&format!("{vault_pw}\n")),
    );
    assert!(one_ssh.status.success());
    let ssh_json: Value = serde_json::from_slice(&one_ssh.stdout).unwrap();
    let ssh_arr = ssh_json.as_array().unwrap();
    assert_eq!(ssh_arr.len(), 1);
    assert_eq!(ssh_arr[0]["itemId"], ops_id);
    assert_eq!(ssh_arr[0]["publicKey"], p256_pubkey);
    assert!(ssh_arr[0]["fingerprint"]
        .as_str()
        .unwrap()
        .starts_with("SHA256:"));

    // 5. Security checks: wrong password -> exit 1; non-TTY without --password-stdin -> exit 2;
    //    secret on argv -> exit 2 without echoing secret.
    let wrong_pw = run_cli(
        &[
            "list",
            "--vault",
            vault_path.to_str().unwrap(),
            "--password-stdin",
        ],
        Some("wrong-input-value\n"),
    );
    assert_eq!(wrong_pw.status.code(), Some(1));

    let no_tty = run_cli(&["list", "--vault", vault_path.to_str().unwrap()], None);
    assert_eq!(no_tty.status.code(), Some(2));

    let argv_marker = "DO-NOT-ECHO-ARGV-TOKEN";
    let bad_argv = run_cli(&["list", "--password", argv_marker], None);
    assert_eq!(bad_argv.status.code(), Some(2));
    let bad_err = String::from_utf8(bad_argv.stderr).unwrap();
    assert!(!bad_err.contains(argv_marker));
}
