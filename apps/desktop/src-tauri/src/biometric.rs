// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Opt-in biometric / Windows Hello vault unlock on desktop.
//!
//! Keeps this device's vault password encrypted beside the vault in
//! `biometric-unlock.json` using XChaCha20-Poly1305 under a random 256-bit
//! wrapping key stored in the OS keystore (macOS Keychain or Windows
//! Credential Manager / DPAPI).
//!
//! Security boundaries:
//! - Never caches the vault password in memory or sends it to the WebView;
//!   enabling verifies the typed password against the unlocked vault via
//!   Argon2id (`Vault::check_password`) and requires a fresh OS biometric check.
//! - Binds `(version, vault_id, device_id, account)` and, on macOS,
//!   `LAContext::evaluatedPolicyDomainState` into the AEAD AAD so adding or
//!   removing enrolled Touch ID fingerprints invalidates the sealed record.
//! - Changing or resetting the device password, or replacing/archiving the
//!   vault, immediately removes `biometric-unlock.json` and deletes the OS
//!   keystore entry.
//! - On ad-hoc signed macOS builds and unpackaged Windows builds, the OS
//!   biometric prompt is enforced by this process while the wrapping key is
//!   protected at rest by the OS user's keystore (protection against offline
//!   disk theft and other accounts, not against software already running inside
//!   the owner's unlocked OS session).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use osm_desktop_session::{BiometricKind, BiometricOutcome};
use osm_vault_core::Vault;
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Runtime};
use zeroize::Zeroizing;

use crate::{network, AppState, CommandError};

const FILE_NAME: &str = "biometric-unlock.json";
const SERVICE: &str = "org.opensecretmanager.biometric-unlock";
const VERSION: u8 = 1;
const ACCOUNT_BYTES: usize = 16;
const NONCE_BYTES: usize = 24;
const KEY_BYTES: usize = 32;
const MAX_RECORD_BYTES: usize = 16 * 1024;

/// Status of biometric / Windows Hello vault unlock on this computer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BiometricUnlockStatus {
    /// Whether Touch ID / Face ID / Windows Hello is available on this device.
    pub available: bool,
    /// Whether biometric unlock is currently enabled for this vault.
    pub enabled: bool,
    /// Platform-specific display label ("Touch ID", "Face ID", "Windows Hello").
    pub label: Option<&'static str>,
}

/// Failure reading or writing the OS keystore entry holding the wrapping key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BiometricStoreError {
    /// Keystore entry is missing or corrupted.
    Lost,
    /// Keystore refused access or failed temporarily.
    Unavailable,
}

/// Storage for the 32-byte wrapping key sealing the biometric unlock record.
pub trait BiometricStore: Send + Sync {
    fn get(&self, account: &str) -> Result<Zeroizing<Vec<u8>>, BiometricStoreError>;
    fn set(&self, account: &str, secret: &[u8]) -> Result<(), BiometricStoreError>;
    fn delete(&self, account: &str);
}

/// Platform biometric / Windows Hello verifier.
pub trait BiometricAuth: Send + Sync {
    fn kind(&self) -> Option<BiometricKind>;
    fn verify(&self, reason: &str) -> BiometricOutcome;
}

/// OS keystore backend backed by macOS Keychain / Windows Credential Manager.
#[derive(Clone, Copy, Debug, Default)]
pub struct KeychainBiometricStore;

impl BiometricStore for KeychainBiometricStore {
    fn get(&self, account: &str) -> Result<Zeroizing<Vec<u8>>, BiometricStoreError> {
        let entry =
            keyring::Entry::new(SERVICE, account).map_err(|_| BiometricStoreError::Unavailable)?;
        match entry.get_secret() {
            Ok(bytes) => Ok(Zeroizing::new(bytes)),
            Err(keyring::Error::NoEntry) => Err(BiometricStoreError::Lost),
            Err(_) => Err(BiometricStoreError::Unavailable),
        }
    }

    fn set(&self, account: &str, secret: &[u8]) -> Result<(), BiometricStoreError> {
        let entry =
            keyring::Entry::new(SERVICE, account).map_err(|_| BiometricStoreError::Unavailable)?;
        entry
            .set_secret(secret)
            .map_err(|_| BiometricStoreError::Unavailable)
    }

    fn delete(&self, account: &str) {
        if let Ok(entry) = keyring::Entry::new(SERVICE, account) {
            let _ = entry.delete_credential();
        }
    }
}

/// Production verifier delegating to `osm-desktop-session`.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemBiometricAuth;

impl BiometricAuth for SystemBiometricAuth {
    fn kind(&self) -> Option<BiometricKind> {
        osm_desktop_session::biometric_unlock_kind()
    }

    fn verify(&self, reason: &str) -> BiometricOutcome {
        osm_desktop_session::verify_biometric(reason)
    }
}

/// Coordinates biometric verification and sealed password storage for the app.
#[derive(Clone)]
pub struct BiometricUnlock {
    store: Arc<dyn BiometricStore>,
    auth: Arc<dyn BiometricAuth>,
}

impl BiometricUnlock {
    pub fn system() -> Self {
        Self {
            store: Arc::new(KeychainBiometricStore),
            auth: Arc::new(SystemBiometricAuth),
        }
    }

    #[cfg(test)]
    pub fn with_backends(store: Arc<dyn BiometricStore>, auth: Arc<dyn BiometricAuth>) -> Self {
        Self { store, auth }
    }

    #[cfg(test)]
    pub fn disabled_for_tests() -> Self {
        Self::with_backends(
            Arc::new(tests::MemoryBiometricStore::default()),
            Arc::new(tests::FakeBiometricAuth::unavailable()),
        )
    }

    /// Reports availability and whether a matching sealed record exists for the
    /// vault currently configured at `vault_path`, without touching the OS
    /// keystore or prompting the user.
    pub fn status(
        &self,
        vault_path: &Path,
        vault_ids: Option<([u8; 32], Option<[u8; 16]>)>,
    ) -> BiometricUnlockStatus {
        let kind = self.auth.kind();
        let enabled = match (kind, vault_ids) {
            (Some(_), Some((vault_id, device_id))) => {
                read_matching_record(vault_path, &vault_id, device_id.as_ref()).is_some()
            }
            _ => false,
        };
        BiometricUnlockStatus {
            available: kind.is_some(),
            enabled,
            label: kind.map(BiometricKind::label),
        }
    }

    /// Removes `biometric-unlock.json` and deletes its keystore wrapping key,
    /// if present. Safe to call repeatedly even when disabled.
    pub fn disable(&self, vault_path: &Path) {
        if let Some(record) = read_record(vault_path) {
            self.store.delete(&record.account);
        }
        let _ = std::fs::remove_file(record_path(vault_path));
    }

    fn seal_password(
        &self,
        vault_path: &Path,
        vault_id: &[u8; 32],
        device_id: Option<&[u8; 16]>,
        password: &str,
        domain_state: Option<&[u8]>,
    ) -> Result<(), CommandError> {
        let previous = read_record(vault_path);

        let mut account_bytes = [0_u8; ACCOUNT_BYTES];
        let mut nonce = [0_u8; NONCE_BYTES];
        let mut wrapping_key = Zeroizing::new([0_u8; KEY_BYTES]);
        getrandom::fill(&mut account_bytes)
            .and_then(|()| getrandom::fill(&mut nonce))
            .and_then(|()| getrandom::fill(wrapping_key.as_mut()))
            .map_err(|_| CommandError {
                code: "biometric_failed",
                message: "operating-system randomness is unavailable".into(),
            })?;

        let account = hex_encode(&account_bytes);
        let vault_id_hex = hex_encode(vault_id);
        let device_id_hex = device_id.map(|id| hex_encode(id));
        let binds_domain_state = domain_state.is_some_and(|bytes| !bytes.is_empty());
        let aad = build_aad(
            VERSION,
            &vault_id_hex,
            device_id_hex.as_deref(),
            &account,
            binds_domain_state,
            domain_state,
        );

        let ciphertext = XChaCha20Poly1305::new((&*wrapping_key).into())
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: password.as_bytes(),
                    aad: &aad,
                },
            )
            .map_err(|_| CommandError {
                code: "biometric_failed",
                message: "could not seal biometric unlock data".into(),
            })?;

        self.store
            .set(&account, wrapping_key.as_ref())
            .map_err(|_| CommandError {
                code: "biometric_keystore_unavailable",
                message: "could not store the unlock key in this computer's keystore".into(),
            })?;

        let record = SealedRecord {
            version: VERSION,
            vault_id: vault_id_hex,
            device_id: device_id_hex,
            account: account.clone(),
            binds_domain_state,
            nonce: hex_encode(&nonce),
            ciphertext: hex_encode(&ciphertext),
        };
        let encoded = serde_json::to_vec_pretty(&record).map_err(|error| CommandError {
            code: "storage",
            message: format!("could not encode biometric unlock record: {error}"),
        })?;
        if let Err(error) = crate::atomic_write(&record_path(vault_path), &encoded) {
            self.store.delete(&account);
            return Err(CommandError {
                code: "storage",
                message: format!("could not save biometric unlock record: {error}"),
            });
        }
        if let Some(old) = previous {
            if old.account != account {
                self.store.delete(&old.account);
            }
        }
        Ok(())
    }

    fn unseal_password(
        &self,
        vault_path: &Path,
        record: &SealedRecord,
        label: &str,
        domain_state: Option<&[u8]>,
    ) -> Result<Zeroizing<String>, CommandError> {
        if record.binds_domain_state && domain_state.is_none_or(<[u8]>::is_empty) {
            self.disable(vault_path);
            return Err(CommandError {
                code: "biometric_invalidated",
                message: format!(
                    "enrolled biometrics changed · unlock with your vault password to turn {label} back on"
                ),
            });
        }

        let wrapping_key = match self.store.get(&record.account) {
            Ok(bytes) => bytes,
            Err(BiometricStoreError::Lost) => {
                self.disable(vault_path);
                return Err(CommandError {
                    code: "biometric_invalidated",
                    message: format!(
                        "saved {label} unlock is no longer valid · unlock with your vault password"
                    ),
                });
            }
            Err(BiometricStoreError::Unavailable) => {
                return Err(CommandError {
                    code: "biometric_keystore_unavailable",
                    message:
                        "this computer's keystore did not answer · unlock with your vault password"
                            .into(),
                });
            }
        };
        if wrapping_key.len() != KEY_BYTES {
            self.disable(vault_path);
            return Err(CommandError {
                code: "biometric_invalidated",
                message: format!(
                    "saved {label} unlock is no longer valid · unlock with your vault password"
                ),
            });
        }

        let Some(nonce): Option<[u8; NONCE_BYTES]> =
            hex_decode(&record.nonce).and_then(|bytes| bytes.try_into().ok())
        else {
            self.disable(vault_path);
            return Err(CommandError {
                code: "biometric_invalidated",
                message: format!(
                    "saved {label} unlock is no longer valid · unlock with your vault password"
                ),
            });
        };
        let Some(ciphertext) = hex_decode(&record.ciphertext) else {
            self.disable(vault_path);
            return Err(CommandError {
                code: "biometric_invalidated",
                message: format!(
                    "saved {label} unlock is no longer valid · unlock with your vault password"
                ),
            });
        };

        let aad = build_aad(
            record.version,
            &record.vault_id,
            record.device_id.as_deref(),
            &record.account,
            record.binds_domain_state,
            domain_state,
        );
        let Ok(cipher) = XChaCha20Poly1305::new_from_slice(wrapping_key.as_slice()) else {
            self.disable(vault_path);
            return Err(CommandError {
                code: "biometric_invalidated",
                message: format!(
                    "saved {label} unlock is no longer valid · unlock with your vault password"
                ),
            });
        };
        let Ok(plaintext) = cipher.decrypt(
            &XNonce::from(nonce),
            Payload {
                msg: &ciphertext,
                aad: &aad,
            },
        ) else {
            self.disable(vault_path);
            let message = if record.binds_domain_state {
                format!(
                    "enrolled biometrics changed · unlock with your vault password to turn {label} back on"
                )
            } else {
                format!("saved {label} unlock is no longer valid · unlock with your vault password")
            };
            return Err(CommandError {
                code: "biometric_invalidated",
                message,
            });
        };
        let plaintext = Zeroizing::new(plaintext);
        match String::from_utf8(plaintext.to_vec()) {
            Ok(password) => Ok(Zeroizing::new(password)),
            Err(_) => {
                self.disable(vault_path);
                Err(CommandError {
                    code: "biometric_invalidated",
                    message: format!(
                        "saved {label} unlock is no longer valid · unlock with your vault password"
                    ),
                })
            }
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SealedRecord {
    version: u8,
    vault_id: String,
    #[serde(default)]
    device_id: Option<String>,
    account: String,
    #[serde(default)]
    binds_domain_state: bool,
    nonce: String,
    ciphertext: String,
}

fn record_path(vault_path: &Path) -> PathBuf {
    vault_path.with_file_name(FILE_NAME)
}

fn read_record(vault_path: &Path) -> Option<SealedRecord> {
    let bytes = std::fs::read(record_path(vault_path)).ok()?;
    if bytes.len() > MAX_RECORD_BYTES {
        return None;
    }
    let record: SealedRecord = serde_json::from_slice(&bytes).ok()?;
    if record.version != VERSION || record.account.is_empty() || record.vault_id.is_empty() {
        return None;
    }
    Some(record)
}

fn read_matching_record(
    vault_path: &Path,
    vault_id: &[u8; 32],
    device_id: Option<&[u8; 16]>,
) -> Option<SealedRecord> {
    let record = read_record(vault_path)?;
    if record.vault_id != hex_encode(vault_id) {
        return None;
    }
    if record.device_id != device_id.map(|id| hex_encode(id)) {
        return None;
    }
    Some(record)
}

fn build_aad(
    version: u8,
    vault_id: &str,
    device_id: Option<&str>,
    account: &str,
    binds_domain_state: bool,
    domain_state: Option<&[u8]>,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(128);
    aad.extend_from_slice(b"osm-desktop-biometric-v1\0");
    aad.push(version);
    aad.extend_from_slice(vault_id.as_bytes());
    aad.push(0);
    aad.extend_from_slice(device_id.unwrap_or("").as_bytes());
    aad.push(0);
    aad.extend_from_slice(account.as_bytes());
    aad.push(0);
    aad.push(u8::from(binds_domain_state));
    if binds_domain_state {
        let state = domain_state.unwrap_or(&[]);
        aad.extend_from_slice(&(state.len() as u64).to_be_bytes());
        aad.extend_from_slice(state);
    }
    aad
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn hex_decode(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    let (chunks, remainder) = bytes.as_chunks::<2>();
    if !remainder.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(chunks.len());
    for chunk in chunks {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn vault_ids(vault: &Option<Vault>) -> Option<([u8; 32], Option<[u8; 16]>)> {
    vault
        .as_ref()
        .map(|vault| (vault.vault_id(), vault.device_id()))
}

fn map_outcome_error(outcome: BiometricOutcome, label: &str) -> CommandError {
    match outcome {
        BiometricOutcome::Cancelled => CommandError {
            code: "biometric_cancelled",
            message: format!("{label} was cancelled"),
        },
        BiometricOutcome::LockedOut => CommandError {
            code: "biometric_locked_out",
            message: format!(
                "{label} is locked after too many tries · unlock with your vault password"
            ),
        },
        BiometricOutcome::Unavailable => CommandError {
            code: "biometric_unavailable",
            message: format!("{label} is not available on this computer"),
        },
        BiometricOutcome::Failed | BiometricOutcome::Verified { .. } => CommandError {
            code: "biometric_failed",
            message: format!("{label} did not verify your identity"),
        },
    }
}

#[tauri::command]
pub async fn biometric_unlock_status(
    state: tauri::State<'_, AppState>,
) -> Result<BiometricUnlockStatus, CommandError> {
    let slot = state.active_slot();
    let ids = vault_ids(&*slot.vault.lock().await);
    Ok(slot.biometric.status(&slot.path, ids))
}

/// Enables biometric / Windows Hello vault unlock for the currently unlocked
/// vault after verifying `password` via Argon2id and completing a fresh OS
/// biometric check.
#[tauri::command]
pub async fn enable_biometric_unlock(
    password: String,
    state: tauri::State<'_, AppState>,
) -> Result<BiometricUnlockStatus, CommandError> {
    let slot = state.active_slot();
    let password = Zeroizing::new(password);
    let Some(kind) = slot.biometric.auth.kind() else {
        return Err(CommandError {
            code: "biometric_unavailable",
            message: "biometric unlock is not available on this computer".into(),
        });
    };
    let label = kind.label();

    // Verify the vault is unlocked and `password` matches before prompting OS biometrics.
    let (vault_id, device_id) = {
        let vault = slot.vault.clone().lock_owned().await;
        let check_pw = password.clone();
        tokio::task::spawn_blocking(
            move || -> Result<([u8; 32], Option<[u8; 16]>), CommandError> {
                let inner = vault
                    .as_ref()
                    .filter(|vault| vault.is_unlocked())
                    .ok_or_else(|| CommandError {
                        code: "locked",
                        message: "vault is locked".into(),
                    })?;
                inner.check_password(&check_pw)?;
                Ok((inner.vault_id(), inner.device_id()))
            },
        )
        .await
        .map_err(|error| CommandError {
            code: "storage",
            message: error.to_string(),
        })??
    };

    // Prompt OS biometrics without holding `slot.vault`.
    let auth = slot.biometric.auth.clone();
    let reason = format!("enable {label} unlock for Open Secret Manager");
    let outcome = tokio::task::spawn_blocking(move || auth.verify(&reason))
        .await
        .map_err(|error| CommandError {
            code: "biometric_failed",
            message: error.to_string(),
        })?;
    let domain_state = match outcome {
        BiometricOutcome::Verified { domain_state } => domain_state,
        other => return Err(map_outcome_error(other, label)),
    };

    // Re-check that the same vault is still unlocked before writing anything.
    let vault = slot.vault.lock().await;
    let Some(inner) = vault.as_ref().filter(|vault| vault.is_unlocked()) else {
        return Err(CommandError {
            code: "locked",
            message: "vault locked before biometric unlock could be enabled".into(),
        });
    };
    if inner.vault_id() != vault_id || inner.device_id() != device_id {
        return Err(CommandError {
            code: "vault_error",
            message: "the vault changed before biometric unlock could be enabled".into(),
        });
    }
    slot.biometric.seal_password(
        &slot.path,
        &vault_id,
        device_id.as_ref(),
        &password,
        domain_state.as_deref(),
    )?;
    Ok(slot
        .biometric
        .status(&slot.path, Some((vault_id, device_id))))
}

/// Disables biometric / Windows Hello vault unlock for this device and removes
/// the stored keystore wrapping key. Requires the vault to be unlocked.
#[tauri::command]
pub async fn disable_biometric_unlock(
    state: tauri::State<'_, AppState>,
) -> Result<BiometricUnlockStatus, CommandError> {
    let slot = state.active_slot();
    let vault = slot.vault.lock().await;
    let Some(inner) = vault.as_ref().filter(|vault| vault.is_unlocked()) else {
        return Err(CommandError {
            code: "locked",
            message: "vault is locked".into(),
        });
    };
    let ids = Some((inner.vault_id(), inner.device_id()));
    slot.biometric.disable(&slot.path);
    Ok(slot.biometric.status(&slot.path, ids))
}

/// Unlocks the vault using the OS biometric / Windows Hello verifier and the
/// sealed password record.
#[tauri::command]
pub async fn unlock_with_biometrics<R: Runtime>(
    state: tauri::State<'_, AppState>,
    app: AppHandle<R>,
) -> Result<(), CommandError> {
    let slot = state.active_slot();
    let Some(kind) = slot.biometric.auth.kind() else {
        return Err(CommandError {
            code: "biometric_unavailable",
            message: "biometric unlock is not available on this computer".into(),
        });
    };
    let label = kind.label();

    let (vault_id, device_id, record) = {
        let vault = slot.vault.lock().await;
        let inner = vault.as_ref().ok_or_else(|| CommandError {
            code: "vault_missing",
            message: "vault has not been configured".into(),
        })?;
        if inner.is_unlocked() {
            return Ok(());
        }
        let vault_id = inner.vault_id();
        let device_id = inner.device_id();
        let Some(record) = read_matching_record(&slot.path, &vault_id, device_id.as_ref()) else {
            return Err(CommandError {
                code: "biometric_disabled",
                message: format!("{label} unlock is not enabled for this vault"),
            });
        };
        (vault_id, device_id, record)
    };

    // Prompt OS biometrics without holding `slot.vault`.
    let auth = slot.biometric.auth.clone();
    let reason = "unlock Open Secret Manager".to_owned();
    let outcome = tokio::task::spawn_blocking(move || auth.verify(&reason))
        .await
        .map_err(|error| CommandError {
            code: "biometric_failed",
            message: error.to_string(),
        })?;
    let domain_state = match outcome {
        BiometricOutcome::Verified { domain_state } => domain_state,
        other => return Err(map_outcome_error(other, label)),
    };

    let password =
        slot.biometric
            .unseal_password(&slot.path, &record, label, domain_state.as_deref())?;

    {
        let mut vault = slot.vault.clone().lock_owned().await;
        let current = vault.as_ref().ok_or_else(|| CommandError {
            code: "vault_missing",
            message: "vault has not been configured".into(),
        })?;
        if current.is_unlocked() {
            return Ok(());
        }
        if current.vault_id() != vault_id || current.device_id() != device_id {
            slot.biometric.disable(&slot.path);
            return Err(CommandError {
                code: "biometric_invalidated",
                message: format!(
                    "saved {label} unlock is no longer valid · unlock with your vault password"
                ),
            });
        }

        let unlock_result = tokio::task::spawn_blocking(move || {
            let outcome = match vault.as_mut() {
                Some(inner) => inner.unlock(&password),
                None => Err(osm_vault_core::Error::Locked),
            };
            (vault, outcome)
        })
        .await
        .map_err(|error| CommandError {
            code: "storage",
            message: error.to_string(),
        })?;
        vault = unlock_result.0;
        match unlock_result.1 {
            Ok(()) | Err(osm_vault_core::Error::AlreadyUnlocked) => {}
            Err(osm_vault_core::Error::InvalidCredentials) => {
                slot.biometric.disable(&slot.path);
                return Err(CommandError {
                    code: "biometric_invalidated",
                    message: format!(
                        "vault password changed · unlock with your vault password to turn {label} back on"
                    ),
                });
            }
            Err(error) => return Err(error.into()),
        }

        if let Some(vault) = vault.as_mut().filter(|vault| vault.is_unlocked()) {
            slot.rows_seen.check(vault);
        }
    }
    crate::idle::arm_backstop(&app);
    network::after_unlock_slot(&app, &slot).await;
    crate::workspaces::emit_workspaces_changed(&app);
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::HashMap;
    use std::sync::Mutex;

    use super::*;

    #[derive(Default)]
    pub struct MemoryBiometricStore {
        entries: Mutex<HashMap<String, Vec<u8>>>,
        unavailable: Mutex<bool>,
    }

    impl MemoryBiometricStore {
        pub fn set_unavailable(&self, unavailable: bool) {
            *self.unavailable.lock().unwrap() = unavailable;
        }

        pub fn len(&self) -> usize {
            self.entries.lock().unwrap().len()
        }

        pub fn clear(&self) {
            self.entries.lock().unwrap().clear();
        }
    }

    impl BiometricStore for MemoryBiometricStore {
        fn get(&self, account: &str) -> Result<Zeroizing<Vec<u8>>, BiometricStoreError> {
            if *self.unavailable.lock().unwrap() {
                return Err(BiometricStoreError::Unavailable);
            }
            self.entries
                .lock()
                .unwrap()
                .get(account)
                .cloned()
                .map(Zeroizing::new)
                .ok_or(BiometricStoreError::Lost)
        }

        fn set(&self, account: &str, secret: &[u8]) -> Result<(), BiometricStoreError> {
            if *self.unavailable.lock().unwrap() {
                return Err(BiometricStoreError::Unavailable);
            }
            self.entries
                .lock()
                .unwrap()
                .insert(account.to_owned(), secret.to_vec());
            Ok(())
        }

        fn delete(&self, account: &str) {
            self.entries.lock().unwrap().remove(account);
        }
    }

    pub struct FakeBiometricAuth {
        kind: Mutex<Option<BiometricKind>>,
        outcome: Mutex<BiometricOutcome>,
    }

    impl FakeBiometricAuth {
        pub fn unavailable() -> Self {
            Self {
                kind: Mutex::new(None),
                outcome: Mutex::new(BiometricOutcome::Unavailable),
            }
        }

        pub fn new(kind: BiometricKind, outcome: BiometricOutcome) -> Self {
            Self {
                kind: Mutex::new(Some(kind)),
                outcome: Mutex::new(outcome),
            }
        }

        pub fn set_outcome(&self, outcome: BiometricOutcome) {
            *self.outcome.lock().unwrap() = outcome;
        }
    }

    impl BiometricAuth for FakeBiometricAuth {
        fn kind(&self) -> Option<BiometricKind> {
            *self.kind.lock().unwrap()
        }

        fn verify(&self, _reason: &str) -> BiometricOutcome {
            self.outcome.lock().unwrap().clone()
        }
    }

    #[test]
    fn biometric_seal_round_trip_domain_state_binding_and_tamper_rejection() {
        let dir = tempfile::tempdir().unwrap();
        let vault_path = dir.path().join("vault.sqlite3");
        let vault_id = [0x11; 32];
        let device_id = [0x22; 16];
        let store = Arc::new(MemoryBiometricStore::default());
        let auth = Arc::new(FakeBiometricAuth::new(
            BiometricKind::TouchId,
            BiometricOutcome::Verified {
                domain_state: Some(b"fingerprints-v1".to_vec()),
            },
        ));
        let biometric = BiometricUnlock::with_backends(store.clone(), auth);

        assert_eq!(
            biometric.status(&vault_path, Some((vault_id, Some(device_id)))),
            BiometricUnlockStatus {
                available: true,
                enabled: false,
                label: Some("Touch ID"),
            }
        );

        let password = "correct-horse-battery-staple";
        biometric
            .seal_password(
                &vault_path,
                &vault_id,
                Some(&device_id),
                password,
                Some(b"fingerprints-v1"),
            )
            .unwrap();
        assert_eq!(store.len(), 1);
        assert!(
            biometric
                .status(&vault_path, Some((vault_id, Some(device_id))))
                .enabled
        );
        // Stored file must never hold the plaintext password.
        let on_disk = std::fs::read_to_string(record_path(&vault_path)).unwrap();
        assert!(!on_disk.contains(password));
        // Another vault or another device does not see this record as enabled.
        assert!(
            !biometric
                .status(&vault_path, Some(([0x99; 32], Some(device_id))))
                .enabled
        );
        assert!(
            !biometric
                .status(&vault_path, Some((vault_id, Some([0x88; 16]))))
                .enabled
        );

        // Unseals cleanly with the matching domain state.
        let record = read_matching_record(&vault_path, &vault_id, Some(&device_id)).unwrap();
        let unsealed = biometric
            .unseal_password(&vault_path, &record, "Touch ID", Some(b"fingerprints-v1"))
            .unwrap();
        assert_eq!(unsealed.as_str(), password);

        // A changed biometric enrollment digest invalidates and auto-disables.
        let err = biometric
            .unseal_password(&vault_path, &record, "Touch ID", Some(b"fingerprints-v2"))
            .unwrap_err();
        assert_eq!(err.code, "biometric_invalidated");
        assert_eq!(store.len(), 0);
        assert!(!record_path(&vault_path).exists());

        // Re-seal without domain state (Windows Hello path) and verify keystore outage vs tamper.
        biometric
            .seal_password(&vault_path, &vault_id, Some(&device_id), password, None)
            .unwrap();
        let record = read_matching_record(&vault_path, &vault_id, Some(&device_id)).unwrap();
        store.set_unavailable(true);
        let err = biometric
            .unseal_password(&vault_path, &record, "Windows Hello", None)
            .unwrap_err();
        assert_eq!(err.code, "biometric_keystore_unavailable");
        // Temporary keystore failure keeps the record intact.
        assert!(record_path(&vault_path).exists());
        store.set_unavailable(false);
        assert_eq!(
            biometric
                .unseal_password(&vault_path, &record, "Windows Hello", None)
                .unwrap()
                .as_str(),
            password
        );

        // Tampering with ciphertext invalidates and removes the record and keystore entry.
        let mut tampered = record.clone();
        let mut raw_ct = hex_decode(&tampered.ciphertext).unwrap();
        raw_ct[0] ^= 0xff;
        tampered.ciphertext = hex_encode(&raw_ct);
        let err = biometric
            .unseal_password(&vault_path, &tampered, "Windows Hello", None)
            .unwrap_err();
        assert_eq!(err.code, "biometric_invalidated");
        assert_eq!(store.len(), 0);
        assert!(!record_path(&vault_path).exists());
    }

    #[test]
    fn re_enabling_replaces_previous_keystore_entry_and_missing_key_disables() {
        let dir = tempfile::tempdir().unwrap();
        let vault_path = dir.path().join("vault.sqlite3");
        let vault_id = [0x33; 32];
        let device_id = [0x44; 16];
        let store = Arc::new(MemoryBiometricStore::default());
        let auth = Arc::new(FakeBiometricAuth::new(
            BiometricKind::WindowsHello,
            BiometricOutcome::Verified { domain_state: None },
        ));
        let biometric = BiometricUnlock::with_backends(store.clone(), auth);

        biometric
            .seal_password(
                &vault_path,
                &vault_id,
                Some(&device_id),
                "first-pass-1234",
                None,
            )
            .unwrap();
        assert_eq!(store.len(), 1);
        biometric
            .seal_password(
                &vault_path,
                &vault_id,
                Some(&device_id),
                "second-pass-567",
                None,
            )
            .unwrap();
        // Old keystore entry was deleted when replaced.
        assert_eq!(store.len(), 1);

        let record = read_matching_record(&vault_path, &vault_id, Some(&device_id)).unwrap();
        store.clear();
        let err = biometric
            .unseal_password(&vault_path, &record, "Windows Hello", None)
            .unwrap_err();
        assert_eq!(err.code, "biometric_invalidated");
        assert!(!record_path(&vault_path).exists());
    }

    #[tokio::test]
    async fn desktop_biometric_commands_enable_unlock_and_invalidate_on_password_or_fingerprint_change(
    ) {
        use tauri::Manager as _;

        let dir = tempfile::tempdir().unwrap();
        let vault_path = dir.path().join("vault.sqlite3");
        let password = "biometric-test-password-1";
        let new_password = "biometric-test-password-2";

        let store = Arc::new(MemoryBiometricStore::default());
        let auth = Arc::new(FakeBiometricAuth::new(
            BiometricKind::TouchId,
            BiometricOutcome::Verified {
                domain_state: Some(b"enrolled-set-A".to_vec()),
            },
        ));
        let biometric = BiometricUnlock::with_backends(store.clone(), auth.clone());

        let (vault, _recovery) = Vault::create(&vault_path, password).unwrap();
        let rows_seen = crate::rows_seen::Checkpoint::new(Arc::new(
            crate::rows_seen::MemoryRowsSeen::default(),
        ));
        rows_seen.keep_up(&vault);
        let network =
            crate::network::Network::open(&vault_path, Arc::new(osm_vault_peer::NoKeystore))
                .unwrap();
        let browser = crate::browser::Browser::open(&vault_path);
        let app = tauri::test::mock_builder()
            .manage(crate::idle::IdleLock::default())
            .manage(AppState::for_single_slot_test(
                Some(vault),
                vault_path.clone(),
                network,
                browser,
                rows_seen,
                biometric,
            ))
            .build(tauri::test::mock_context(tauri::test::noop_assets()))
            .unwrap();

        let state = app.state::<AppState>();

        // Wrong password cannot enable biometric unlock.
        let err = enable_biometric_unlock("wrong-password-123".into(), state.clone())
            .await
            .unwrap_err();
        assert_eq!(err.code, "invalid_credentials");
        assert!(
            !biometric_unlock_status(state.clone())
                .await
                .unwrap()
                .enabled
        );

        // Cancelled OS prompt writes nothing.
        auth.set_outcome(BiometricOutcome::Cancelled);
        let err = enable_biometric_unlock(password.into(), state.clone())
            .await
            .unwrap_err();
        assert_eq!(err.code, "biometric_cancelled");
        assert!(
            !biometric_unlock_status(state.clone())
                .await
                .unwrap()
                .enabled
        );

        // Verified enable persists sealed record.
        auth.set_outcome(BiometricOutcome::Verified {
            domain_state: Some(b"enrolled-set-A".to_vec()),
        });
        let status = enable_biometric_unlock(password.into(), state.clone())
            .await
            .unwrap();
        assert!(status.available && status.enabled);
        assert_eq!(status.label, Some("Touch ID"));

        // Lock vault, then unlock with biometrics.
        crate::lock_everything(&state).await;
        assert!(!state
            .active_slot()
            .vault
            .lock()
            .await
            .as_ref()
            .unwrap()
            .is_unlocked());
        unlock_with_biometrics(state.clone(), app.handle().clone())
            .await
            .unwrap();
        assert!(state
            .active_slot()
            .vault
            .lock()
            .await
            .as_ref()
            .unwrap()
            .is_unlocked());

        // Lock again and simulate a new fingerprint enrolled: unlock fails and disables.
        crate::lock_everything(&state).await;
        auth.set_outcome(BiometricOutcome::Verified {
            domain_state: Some(b"enrolled-set-B".to_vec()),
        });
        let err = unlock_with_biometrics(state.clone(), app.handle().clone())
            .await
            .unwrap_err();
        assert_eq!(err.code, "biometric_invalidated");
        assert!(!state
            .active_slot()
            .vault
            .lock()
            .await
            .as_ref()
            .unwrap()
            .is_unlocked());
        assert!(
            !biometric_unlock_status(state.clone())
                .await
                .unwrap()
                .enabled
        );

        // Unlock with password, re-enable with new fingerprint set, then change password -> auto-disables.
        crate::unlock_vault(password.into(), state.clone(), app.handle().clone())
            .await
            .unwrap();
        enable_biometric_unlock(password.into(), state.clone())
            .await
            .unwrap();
        assert!(
            biometric_unlock_status(state.clone())
                .await
                .unwrap()
                .enabled
        );

        crate::change_password(password.into(), new_password.into(), state.clone())
            .await
            .unwrap();
        assert!(
            !biometric_unlock_status(state.clone())
                .await
                .unwrap()
                .enabled
        );
        assert_eq!(store.len(), 0);

        // Re-enable with new password, then explicit disable works.
        enable_biometric_unlock(new_password.into(), state.clone())
            .await
            .unwrap();
        assert!(
            biometric_unlock_status(state.clone())
                .await
                .unwrap()
                .enabled
        );
        let status = disable_biometric_unlock(state.clone()).await.unwrap();
        assert!(!status.enabled);
        assert_eq!(store.len(), 0);
    }
}
