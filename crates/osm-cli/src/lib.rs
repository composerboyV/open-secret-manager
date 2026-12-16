#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Read-only CLI implementation for Open Secret Manager (`osm-cli`).
//!
//! Security invariants:
//! - Never accepts vault passwords or recovery keys via command-line arguments.
//! - Reads secrets strictly from a hidden TTY prompt or `--password-stdin` /
//!   `--recovery-key-stdin` into `Zeroizing<String>` with bounded input size.
//! - Locks every unlocked vault immediately on scope exit via an RAII guard.
//! - Never prints vault passwords, TOTP seeds, notes, card numbers, custom
//!   fields, or SSH private keys in stdout, stderr, or error messages.

use std::env;
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use osm_vault_core::{
    BackupVerification, Error as VaultError, ItemKind, ItemSummary, RecoveryKey, Vault,
    VaultSshKey, VAULT_FILE_NAME,
};
use serde::Serialize;
use zeroize::Zeroizing;

/// Upper bound on bytes read for a single password or recovery key line.
const MAX_SECRET_LINE_BYTES: u64 = 4096;

/// Environment variable overriding the default vault path when `--vault` is omitted.
pub const VAULT_PATH_ENV: &str = "OSM_VAULT_PATH";

/// Process exit codes returned by `osm-cli`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExitCode {
    Ok = 0,
    Failure = 1,
    Usage = 2,
}

#[derive(Debug)]
pub struct CliError {
    pub code: ExitCode,
    pub message: String,
}

impl CliError {
    fn usage(message: impl Into<String>) -> Self {
        Self {
            code: ExitCode::Usage,
            message: message.into(),
        }
    }

    fn failure(message: impl Into<String>) -> Self {
        Self {
            code: ExitCode::Failure,
            message: message.into(),
        }
    }
}

fn format_vault_error(err: &VaultError) -> String {
    match err {
        VaultError::InvalidCredentials => "invalid vault password or recovery key".into(),
        VaultError::InvalidRecoveryKey => "invalid recovery key format".into(),
        VaultError::Locked => "vault is locked".into(),
        VaultError::NotFound => "item not found".into(),
        VaultError::Unresolved => {
            "item has an unresolved conflict; resolve it in the Desktop app first".into()
        }
        VaultError::InvalidBackup(msg) => format!("backup verification failed: {msg}"),
        VaultError::InvalidItem(msg) => format!("invalid item: {msg}"),
        VaultError::InvalidSignature => "cryptographic signature verification failed".into(),
        VaultError::UnsupportedVersion(v) => format!("unsupported vault format version {v}"),
        VaultError::RecoveryNotEnabled => "recovery is not enabled on this vault".into(),
        VaultError::Crypto => "cryptographic verification failed".into(),
        VaultError::Io(io_err) => format!("I/O error: {}", io_err.kind()),
        _ => "vault operation failed".into(),
    }
}

/// Ensures an opened `Vault` is always locked when dropped.
struct LockedOnDrop(Vault);

impl Drop for LockedOnDrop {
    fn drop(&mut self) {
        self.0.lock();
    }
}

/// Restores terminal echo on drop when prompting interactively on Unix.
#[cfg(unix)]
struct EchoGuard {
    stty_path: &'static Path,
    active: bool,
}

#[cfg(unix)]
impl EchoGuard {
    fn find_stty() -> Result<&'static Path, CliError> {
        for candidate in ["/bin/stty", "/usr/bin/stty"] {
            let path = Path::new(candidate);
            if path.is_file() {
                return Ok(path);
            }
        }
        Err(CliError::failure(
            "could not find /bin/stty or /usr/bin/stty to disable terminal echo; pass --password-stdin or --recovery-key-stdin instead",
        ))
    }

    fn disable() -> Result<Self, CliError> {
        let stty_path = Self::find_stty()?;
        let status = std::process::Command::new(stty_path)
            .arg("-echo")
            .stdin(std::process::Stdio::inherit())
            .status()
            .map_err(|_| {
                CliError::failure(
                    "failed to disable terminal echo; pass --password-stdin or --recovery-key-stdin instead",
                )
            })?;
        if !status.success() {
            return Err(CliError::failure(
                "could not disable terminal echo; pass --password-stdin or --recovery-key-stdin instead",
            ));
        }
        Ok(Self {
            stty_path,
            active: true,
        })
    }
}

#[cfg(unix)]
impl Drop for EchoGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = std::process::Command::new(self.stty_path)
                .arg("echo")
                .stdin(std::process::Stdio::inherit())
                .status();
        }
    }
}

fn read_bounded_line(reader: &mut dyn Read) -> Result<Zeroizing<String>, CliError> {
    let mut limited = reader.take(MAX_SECRET_LINE_BYTES + 1);
    let mut buf = Zeroizing::new(Vec::new());
    let mut byte = [0u8; 1];
    loop {
        match limited.read(&mut byte) {
            Ok(0) => break,
            Ok(_) => {
                if buf.len() as u64 >= MAX_SECRET_LINE_BYTES {
                    return Err(CliError::usage(
                        "secret input exceeds maximum allowed length",
                    ));
                }
                if byte[0] == b'\n' {
                    break;
                }
                buf.push(byte[0]);
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => {
                return Err(CliError::failure(format!(
                    "failed to read input: {}",
                    err.kind()
                )))
            }
        }
    }
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    let text = String::from_utf8(std::mem::take(&mut *buf))
        .map_err(|_| CliError::usage("secret input must be valid UTF-8"))?;
    let secret = Zeroizing::new(text);
    if secret.trim().is_empty() {
        return Err(CliError::usage("secret input cannot be empty"));
    }
    Ok(secret)
}

fn read_secret(
    prompt: &str,
    from_stdin: bool,
    stdin_flag: &str,
) -> Result<Zeroizing<String>, CliError> {
    if from_stdin {
        let mut stdin = io::stdin().lock();
        return read_bounded_line(&mut stdin);
    }

    if !io::stdin().is_terminal() {
        return Err(CliError::usage(format!(
            "stdin is not an interactive terminal; pass {stdin_flag} to read from stdin"
        )));
    }

    #[cfg(unix)]
    {
        let mut stderr = io::stderr().lock();
        let _ = write!(stderr, "{prompt}");
        let _ = stderr.flush();
        let _guard = EchoGuard::disable()?;
        let mut stdin = io::stdin().lock();
        let result = read_bounded_line(&mut stdin);
        drop(_guard);
        let _ = writeln!(stderr);
        result
    }

    #[cfg(not(unix))]
    {
        let _ = prompt;
        Err(CliError::usage(format!(
            "hidden TTY prompts are unavailable on this platform; pass {stdin_flag} instead"
        )))
    }
}

fn check_no_secret_in_argv(args: &[String]) -> Result<(), CliError> {
    for arg in args {
        let flag = arg.split('=').next().unwrap_or(arg.as_str());
        let attached_short_secret =
            (flag.starts_with("-p") || flag.starts_with("-k")) && !flag.starts_with("--");
        if attached_short_secret
            || matches!(
                flag,
                "--password" | "--passphrase" | "--recovery-key" | "--secret"
            )
        {
            return Err(CliError::usage(
                "passwords and recovery keys are never accepted as command-line arguments (visible in process listings and shell history); use an interactive TTY prompt or --password-stdin / --recovery-key-stdin",
            ));
        }
    }
    Ok(())
}

fn require_flag_value<'a>(
    args: &'a [String],
    idx: &mut usize,
    flag: &str,
) -> Result<&'a str, CliError> {
    let next = args
        .get(*idx + 1)
        .ok_or_else(|| CliError::usage(format!("{flag} requires a value")))?;
    if next.is_empty() || next.starts_with('-') {
        return Err(CliError::usage(format!("{flag} requires a non-flag value")));
    }
    *idx += 1;
    Ok(next.as_str())
}

fn resolve_vault_path(explicit: Option<PathBuf>) -> Result<PathBuf, CliError> {
    let candidate = if let Some(path) = explicit {
        path
    } else if let Ok(from_env) = env::var(VAULT_PATH_ENV) {
        if from_env.trim().is_empty() {
            return Err(CliError::usage(format!("{VAULT_PATH_ENV} is empty")));
        }
        PathBuf::from(from_env)
    } else {
        default_desktop_vault_path().ok_or_else(|| {
            CliError::usage(format!(
                "could not determine default vault path; pass --vault <path> or set {VAULT_PATH_ENV}"
            ))
        })?
    };

    if candidate.is_dir() {
        Ok(candidate.join(VAULT_FILE_NAME))
    } else {
        Ok(candidate)
    }
}

fn default_desktop_vault_path() -> Option<PathBuf> {
    const APP_DIR: &str = "OpenSecretManager";
    #[cfg(target_os = "macos")]
    {
        let home = env::var_os("HOME")?;
        Some(
            PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join(APP_DIR)
                .join(VAULT_FILE_NAME),
        )
    }
    #[cfg(target_os = "linux")]
    {
        if let Some(xdg) = env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
            return Some(PathBuf::from(xdg).join(APP_DIR).join(VAULT_FILE_NAME));
        }
        let home = env::var_os("HOME")?;
        Some(
            PathBuf::from(home)
                .join(".local")
                .join("share")
                .join(APP_DIR)
                .join(VAULT_FILE_NAME),
        )
    }
    #[cfg(target_os = "windows")]
    {
        let appdata = env::var_os("APPDATA")?;
        Some(PathBuf::from(appdata).join(APP_DIR).join(VAULT_FILE_NAME))
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        None
    }
}

fn open_and_unlock_vault(
    vault_path: &Path,
    password_stdin: bool,
) -> Result<LockedOnDrop, CliError> {
    if !vault_path.exists() {
        return Err(CliError::failure(format!(
            "vault file not found: {}",
            vault_path.display()
        )));
    }
    let mut vault =
        Vault::open(vault_path).map_err(|e| CliError::failure(format_vault_error(&e)))?;
    let password = read_secret("Vault password: ", password_stdin, "--password-stdin")?;
    vault
        .unlock(password.as_str())
        .map_err(|e| CliError::failure(format_vault_error(&e)))?;
    drop(password);
    Ok(LockedOnDrop(vault))
}

fn hex_prefix(bytes: &[u8], count: usize) -> String {
    bytes
        .iter()
        .take(count)
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn kind_name(kind: ItemKind) -> &'static str {
    match kind {
        ItemKind::Login => "login",
        ItemKind::SecureNote => "secure_note",
        ItemKind::Card => "card",
        ItemKind::Identity => "identity",
    }
}

fn parse_kind(raw: &str) -> Result<ItemKind, CliError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "login" => Ok(ItemKind::Login),
        "secure_note" | "note" => Ok(ItemKind::SecureNote),
        "card" => Ok(ItemKind::Card),
        "identity" => Ok(ItemKind::Identity),
        _ => Err(CliError::usage(format!(
            "unknown item kind `{raw}` (expected login, card, identity, or secure_note)"
        ))),
    }
}

fn unix_now() -> Result<u64, CliError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| CliError::failure("system clock is before UNIX epoch"))
}

fn print_root_usage(out: &mut dyn Write) {
    let _ = writeln!(
        out,
        "osm-cli — read-only command-line utility for Open Secret Manager\n\n\
         Usage:\n  \
           osm-cli verify-backup <file.osmbackup> [--recovery-key-stdin | --vault <path> [--password-stdin]] [--json]\n  \
           osm-cli list [--vault <path>] [--password-stdin] [--tag <tag>] [--kind <login|card|identity|secure_note>] [--json]\n  \
           osm-cli totp <item-id-or-title> [--vault <path>] [--password-stdin] [--json]\n  \
           osm-cli ssh-pubkey [item-id-or-title] [--vault <path>] [--password-stdin] [--json]\n\n\
         Security:\n  \
           Vault passwords and recovery keys are never accepted on the command line.\n  \
           Provide them at the hidden TTY prompt or via --password-stdin / --recovery-key-stdin.\n\n\
         Environment:\n  \
           {VAULT_PATH_ENV}    Default vault file or directory path when --vault is omitted."
    );
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct VerifyBackupOutput {
    verified: bool,
    format_version: u32,
    vault_id_prefix: String,
    items: usize,
    revisions: usize,
    held: usize,
    attachments: usize,
}

fn cmd_verify_backup(args: &[String], out: &mut dyn Write) -> Result<(), CliError> {
    check_no_secret_in_argv(args)?;
    let mut backup_path: Option<PathBuf> = None;
    let mut recovery_key_stdin = false;
    let mut vault_path: Option<PathBuf> = None;
    let mut password_stdin = false;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                let _ = writeln!(
                    out,
                    "Usage: osm-cli verify-backup <file.osmbackup> [--recovery-key-stdin | --vault <path> [--password-stdin]] [--json]"
                );
                return Ok(());
            }
            "--recovery-key-stdin" => recovery_key_stdin = true,
            "--password-stdin" => password_stdin = true,
            "--vault" => {
                if vault_path.is_some() {
                    return Err(CliError::usage("--vault may only be specified once"));
                }
                vault_path = Some(PathBuf::from(require_flag_value(args, &mut i, "--vault")?));
            }
            "--json" => as_json = true,
            flag if flag.starts_with('-') => {
                return Err(CliError::usage(format!("unknown flag: {flag}")));
            }
            positional => {
                if backup_path.is_some() {
                    return Err(CliError::usage("expected a single backup file path"));
                }
                backup_path = Some(PathBuf::from(positional));
            }
        }
        i += 1;
    }

    let backup_path = backup_path
        .ok_or_else(|| CliError::usage("verify-backup requires a <file.osmbackup> path"))?;
    if !backup_path.is_file() {
        return Err(CliError::failure(format!(
            "backup file not found: {}",
            backup_path.display()
        )));
    }
    if recovery_key_stdin && (vault_path.is_some() || password_stdin) {
        return Err(CliError::usage(
            "cannot combine --recovery-key-stdin with --vault or --password-stdin",
        ));
    }

    let verified: BackupVerification = if vault_path.is_some() || password_stdin {
        let resolved = resolve_vault_path(vault_path)?;
        let unlocked = open_and_unlock_vault(&resolved, password_stdin)?;
        unlocked
            .0
            .verify_backup_with_vault(&backup_path)
            .map_err(|e| CliError::failure(format_vault_error(&e)))?
    } else {
        let raw_key = read_secret(
            "Recovery key (OSM-RK1-...): ",
            recovery_key_stdin,
            "--recovery-key-stdin",
        )?;
        let recovery = RecoveryKey::parse(raw_key.trim())
            .map_err(|e| CliError::failure(format_vault_error(&e)))?;
        drop(raw_key);
        Vault::verify_backup_file(&backup_path, &recovery)
            .map_err(|e| CliError::failure(format_vault_error(&e)))?
    };

    let summary = VerifyBackupOutput {
        verified: true,
        format_version: verified.format_version,
        vault_id_prefix: hex_prefix(&verified.vault_id, 8),
        items: verified.check.items,
        revisions: verified.check.revisions,
        held: verified.check.held,
        attachments: verified.check.attachments,
    };

    if as_json {
        let rendered = serde_json::to_string_pretty(&summary)
            .map_err(|_| CliError::failure("failed to serialize JSON output"))?;
        let _ = writeln!(out, "{rendered}");
    } else {
        let _ = writeln!(
            out,
            "OK  format=v{}  vault={}  items={}  revisions={}  held={}  attachments={}",
            summary.format_version,
            summary.vault_id_prefix,
            summary.items,
            summary.revisions,
            summary.held,
            summary.attachments
        );
    }
    Ok(())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ListItemOutput {
    id: String,
    kind: &'static str,
    title: String,
    username: String,
    url: String,
    favorite: bool,
    tags: Vec<String>,
    has_totp: bool,
    has_ssh_key: bool,
    passkeys: usize,
    attachments: usize,
    conflict: bool,
}

impl From<&ItemSummary> for ListItemOutput {
    fn from(item: &ItemSummary) -> Self {
        Self {
            id: item.id.clone(),
            kind: kind_name(item.kind),
            title: item.title.clone(),
            username: item.username.clone(),
            url: item.url.clone(),
            favorite: item.favorite,
            tags: item.tags.clone(),
            has_totp: item.has_totp,
            has_ssh_key: item.has_ssh_key,
            passkeys: item.passkeys,
            attachments: item.attachments,
            conflict: item.conflict,
        }
    }
}

fn cmd_list(args: &[String], out: &mut dyn Write) -> Result<(), CliError> {
    check_no_secret_in_argv(args)?;
    let mut vault_path: Option<PathBuf> = None;
    let mut password_stdin = false;
    let mut tag_filters: Vec<String> = Vec::new();
    let mut kind_filter: Option<ItemKind> = None;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                let _ = writeln!(
                    out,
                    "Usage: osm-cli list [--vault <path>] [--password-stdin] [--tag <tag>] [--kind <login|card|identity|secure_note>] [--json]"
                );
                return Ok(());
            }
            "--vault" => {
                if vault_path.is_some() {
                    return Err(CliError::usage("--vault may only be specified once"));
                }
                vault_path = Some(PathBuf::from(require_flag_value(args, &mut i, "--vault")?));
            }
            "--password-stdin" => password_stdin = true,
            "--tag" => tag_filters.push(require_flag_value(args, &mut i, "--tag")?.to_lowercase()),
            "--kind" => {
                if kind_filter.is_some() {
                    return Err(CliError::usage("--kind may only be specified once"));
                }
                kind_filter = Some(parse_kind(require_flag_value(args, &mut i, "--kind")?)?);
            }
            "--json" => as_json = true,
            other => return Err(CliError::usage(format!("unexpected argument: {other}"))),
        }
        i += 1;
    }

    let resolved = resolve_vault_path(vault_path)?;
    let unlocked = open_and_unlock_vault(&resolved, password_stdin)?;
    let mut entries = unlocked
        .0
        .list()
        .map_err(|e| CliError::failure(format_vault_error(&e)))?;
    drop(unlocked);

    entries.retain(|entry| {
        if let Some(kind) = kind_filter {
            if entry.kind != kind {
                return false;
            }
        }
        for wanted in &tag_filters {
            if !entry.tags.iter().any(|t| t.to_lowercase() == *wanted) {
                return false;
            }
        }
        true
    });

    if as_json {
        let payload: Vec<ListItemOutput> = entries.iter().map(ListItemOutput::from).collect();
        let rendered = serde_json::to_string_pretty(&payload)
            .map_err(|_| CliError::failure("failed to serialize JSON output"))?;
        let _ = writeln!(out, "{rendered}");
    } else {
        for entry in &entries {
            let mut flags = Vec::new();
            if entry.favorite {
                flags.push("fav");
            }
            if entry.has_totp {
                flags.push("totp");
            }
            if entry.has_ssh_key {
                flags.push("ssh");
            }
            if entry.passkeys > 0 {
                flags.push("passkey");
            }
            if entry.attachments > 0 {
                flags.push("files");
            }
            let tags_col = if entry.tags.is_empty() {
                "-".to_owned()
            } else {
                entry.tags.join(",")
            };
            let user_col = if entry.username.is_empty() {
                "-"
            } else {
                entry.username.as_str()
            };
            let url_col = if entry.url.is_empty() {
                "-"
            } else {
                entry.url.as_str()
            };
            let flags_col = if flags.is_empty() {
                "-".to_owned()
            } else {
                flags.join(",")
            };
            let _ = writeln!(
                out,
                "{}\t{}\t{}\t{}\t{}\t{}\t{}",
                entry.id,
                kind_name(entry.kind),
                entry.title,
                user_col,
                url_col,
                tags_col,
                flags_col
            );
        }
    }
    Ok(())
}

fn resolve_item_summary<'a>(
    entries: &'a [ItemSummary],
    selector: &str,
) -> Result<&'a ItemSummary, CliError> {
    if let Some(exact_id) = entries.iter().find(|e| e.id == selector) {
        return Ok(exact_id);
    }
    let needle = selector.trim().to_lowercase();
    let matches: Vec<&ItemSummary> = entries
        .iter()
        .filter(|e| e.title.trim().to_lowercase() == needle)
        .collect();
    match matches.as_slice() {
        [] => Err(CliError::failure(format!("no item matching `{selector}`"))),
        [single] => Ok(single),
        many => {
            let list = many
                .iter()
                .map(|e| format!("  {}  {}", e.id, e.title))
                .collect::<Vec<_>>()
                .join("\n");
            Err(CliError::failure(format!(
                "multiple items match `{selector}`; specify an exact item ID:\n{list}"
            )))
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TotpOutput {
    item_id: String,
    title: String,
    code: String,
    remaining_seconds: u64,
    period: u64,
}

fn cmd_totp(args: &[String], out: &mut dyn Write) -> Result<(), CliError> {
    check_no_secret_in_argv(args)?;
    let mut selector: Option<String> = None;
    let mut vault_path: Option<PathBuf> = None;
    let mut password_stdin = false;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                let _ = writeln!(
                    out,
                    "Usage: osm-cli totp <item-id-or-title> [--vault <path>] [--password-stdin] [--json]"
                );
                return Ok(());
            }
            "--vault" => {
                if vault_path.is_some() {
                    return Err(CliError::usage("--vault may only be specified once"));
                }
                vault_path = Some(PathBuf::from(require_flag_value(args, &mut i, "--vault")?));
            }
            "--password-stdin" => password_stdin = true,
            "--json" => as_json = true,
            flag if flag.starts_with('-') => {
                return Err(CliError::usage(format!("unknown flag: {flag}")));
            }
            positional => {
                if selector.is_some() {
                    return Err(CliError::usage("expected a single item ID or title"));
                }
                selector = Some(positional.to_owned());
            }
        }
        i += 1;
    }

    let selector =
        selector.ok_or_else(|| CliError::usage("totp requires an <item-id-or-title> argument"))?;
    let resolved = resolve_vault_path(vault_path)?;
    let unlocked = open_and_unlock_vault(&resolved, password_stdin)?;
    let entries = unlocked
        .0
        .list()
        .map_err(|e| CliError::failure(format_vault_error(&e)))?;
    let matched = resolve_item_summary(&entries, &selector)?;
    let item_id = matched.id.clone();
    let title = matched.title.clone();
    let now = unix_now()?;
    let totp = unlocked
        .0
        .item_totp_with_ttl(&item_id, now)
        .map_err(|e| CliError::failure(format_vault_error(&e)))?;
    drop(unlocked);

    if as_json {
        let payload = TotpOutput {
            item_id,
            title,
            code: totp.code.clone(),
            remaining_seconds: totp.remaining_seconds,
            period: totp.period,
        };
        let rendered = serde_json::to_string_pretty(&payload)
            .map_err(|_| CliError::failure("failed to serialize JSON output"))?;
        let _ = writeln!(out, "{rendered}");
    } else {
        let _ = writeln!(
            out,
            "{}  ({}s remaining / {}s period)",
            totp.code, totp.remaining_seconds, totp.period
        );
    }
    Ok(())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SshPubkeyOutput {
    item_id: String,
    title: String,
    key_type: String,
    fingerprint: String,
    comment: String,
    public_key: String,
}

impl From<&VaultSshKey> for SshPubkeyOutput {
    fn from(k: &VaultSshKey) -> Self {
        Self {
            item_id: k.item_id.clone(),
            title: k.title.clone(),
            key_type: k.summary.key_type.clone(),
            fingerprint: k.summary.fingerprint.clone(),
            comment: k.summary.comment.clone(),
            public_key: k.summary.public_key.clone(),
        }
    }
}

fn cmd_ssh_pubkey(args: &[String], out: &mut dyn Write) -> Result<(), CliError> {
    check_no_secret_in_argv(args)?;
    let mut selector: Option<String> = None;
    let mut vault_path: Option<PathBuf> = None;
    let mut password_stdin = false;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                let _ = writeln!(
                    out,
                    "Usage: osm-cli ssh-pubkey [item-id-or-title] [--vault <path>] [--password-stdin] [--json]"
                );
                return Ok(());
            }
            "--vault" => {
                if vault_path.is_some() {
                    return Err(CliError::usage("--vault may only be specified once"));
                }
                vault_path = Some(PathBuf::from(require_flag_value(args, &mut i, "--vault")?));
            }
            "--password-stdin" => password_stdin = true,
            "--json" => as_json = true,
            flag if flag.starts_with('-') => {
                return Err(CliError::usage(format!("unknown flag: {flag}")));
            }
            positional => {
                if selector.is_some() {
                    return Err(CliError::usage("expected at most one item ID or title"));
                }
                selector = Some(positional.to_owned());
            }
        }
        i += 1;
    }

    let resolved = resolve_vault_path(vault_path)?;
    let unlocked = open_and_unlock_vault(&resolved, password_stdin)?;
    let keys = unlocked
        .0
        .list_ssh_keys()
        .map_err(|e| CliError::failure(format_vault_error(&e)))?;
    drop(unlocked);

    let selected: Vec<&VaultSshKey> = if let Some(ref query) = selector {
        if let Some(exact_id) = keys.iter().find(|k| k.item_id == *query) {
            vec![exact_id]
        } else {
            let needle = query.trim().to_lowercase();
            let matches: Vec<&VaultSshKey> = keys
                .iter()
                .filter(|k| k.title.trim().to_lowercase() == needle)
                .collect();
            match matches.as_slice() {
                [] => {
                    return Err(CliError::failure(format!("no SSH key matching `{query}`")));
                }
                [single] => vec![*single],
                many => {
                    let list = many
                        .iter()
                        .map(|k| {
                            format!("  {}  {}  ({})", k.item_id, k.title, k.summary.fingerprint)
                        })
                        .collect::<Vec<_>>()
                        .join("\n");
                    return Err(CliError::failure(format!(
                        "multiple SSH keys match `{query}`; specify an exact item ID:\n{list}"
                    )));
                }
            }
        }
    } else {
        keys.iter().collect()
    };

    if as_json {
        let payload: Vec<SshPubkeyOutput> =
            selected.iter().map(|k| SshPubkeyOutput::from(*k)).collect();
        let rendered = serde_json::to_string_pretty(&payload)
            .map_err(|_| CliError::failure("failed to serialize JSON output"))?;
        let _ = writeln!(out, "{rendered}");
    } else {
        for key in selected {
            let _ = writeln!(out, "{}", key.summary.public_key);
        }
    }
    Ok(())
}

/// Dispatches CLI arguments (excluding argv[0]) and returns an exit code.
pub fn run(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> ExitCode {
    if let Err(cli_err) = check_no_secret_in_argv(args) {
        let _ = writeln!(err, "error: {}", cli_err.message);
        return cli_err.code;
    }

    let Some(command) = args.first().map(String::as_str) else {
        print_root_usage(err);
        return ExitCode::Usage;
    };

    let result = match command {
        "-h" | "--help" | "help" => {
            print_root_usage(out);
            return ExitCode::Ok;
        }
        "-V" | "--version" => {
            let _ = writeln!(out, "osm-cli {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::Ok;
        }
        "verify-backup" => cmd_verify_backup(&args[1..], out),
        "list" => cmd_list(&args[1..], out),
        "totp" => cmd_totp(&args[1..], out),
        "ssh-pubkey" => cmd_ssh_pubkey(&args[1..], out),
        other => Err(CliError::usage(format!(
            "unknown subcommand `{other}` (run `osm-cli --help` for usage)"
        ))),
    };

    match result {
        Ok(()) => ExitCode::Ok,
        Err(cli_err) => {
            let _ = writeln!(err, "error: {}", cli_err.message);
            cli_err.code
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_secret_flags_in_argv() {
        for forbidden in [
            vec!["list", "--password", "hunter2"],
            vec!["list", "--password=hunter2"],
            vec!["list", "-p", "hunter2"],
            vec!["list", "-phunter2"],
            vec![
                "verify-backup",
                "a.osmbackup",
                "--recovery-key",
                "OSM-RK1-TEST",
            ],
            vec!["verify-backup", "a.osmbackup", "-k", "OSM-RK1-TEST"],
            vec!["verify-backup", "a.osmbackup", "-kOSM-RK1-TEST"],
        ] {
            let args: Vec<String> = forbidden.into_iter().map(String::from).collect();
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = run(&args, &mut out, &mut err);
            assert_eq!(code, ExitCode::Usage);
            let err_str = String::from_utf8(err).unwrap();
            assert!(!err_str.contains("hunter2"));
            assert!(!err_str.contains("OSM-RK1-TEST"));
        }
    }

    #[test]
    fn rejects_duplicate_vault_and_kind_flags() {
        for dup in [
            vec!["list", "--vault", "a.sqlite3", "--vault", "b.sqlite3"],
            vec!["list", "--kind", "login", "--kind", "card"],
            vec![
                "totp",
                "GitHub",
                "--vault",
                "a.sqlite3",
                "--vault",
                "b.sqlite3",
            ],
            vec!["ssh-pubkey", "--vault", "a.sqlite3", "--vault", "b.sqlite3"],
            vec![
                "verify-backup",
                "a.osmbackup",
                "--vault",
                "a.sqlite3",
                "--vault",
                "b.sqlite3",
            ],
        ] {
            let args: Vec<String> = dup.into_iter().map(String::from).collect();
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = run(&args, &mut out, &mut err);
            assert_eq!(code, ExitCode::Usage);
            let err_str = String::from_utf8(err).unwrap();
            assert!(
                err_str.contains("may only be specified once"),
                "unexpected error: {err_str}"
            );
        }
    }

    #[test]
    fn formats_unresolved_conflict_actionably() {
        let msg = format_vault_error(&VaultError::Unresolved);
        assert!(msg.contains("unresolved conflict"), "{msg}");
        assert!(msg.contains("Desktop app"), "{msg}");
    }

    #[test]
    fn default_desktop_vault_path_matches_desktop_app_directory() {
        if let Some(path) = default_desktop_vault_path() {
            assert_eq!(
                path.file_name().and_then(|s| s.to_str()),
                Some(VAULT_FILE_NAME)
            );
            assert_eq!(
                path.parent()
                    .and_then(|p| p.file_name())
                    .and_then(|s| s.to_str()),
                Some("OpenSecretManager")
            );
        }
    }

    #[test]
    fn read_bounded_line_trims_crlf_and_enforces_max_len() {
        let mut input: &[u8] = b"my-strong-password\r\nsecond-line\n";
        let secret = read_bounded_line(&mut input).unwrap();
        assert_eq!(secret.as_str(), "my-strong-password");

        let huge = vec![b'a'; (MAX_SECRET_LINE_BYTES + 10) as usize];
        let mut slice = huge.as_slice();
        let err = read_bounded_line(&mut slice).unwrap_err();
        assert_eq!(err.code, ExitCode::Usage);
    }
}
