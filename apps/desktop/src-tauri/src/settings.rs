// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! What the owner sets on this device, kept beside the vault in
//! `settings.json`: how many minutes the window waits without activity
//! before it locks the vault, and the password generator's choice. Each
//! device keeps its own; nothing here is synced, and a reset of the device
//! leaves it.

use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};

use osm_vault_core::{PassphrasePolicy, PasswordPolicy, PASSPHRASE_SEPARATORS};
use serde::{Deserialize, Serialize};

use crate::{AppState, CommandError};

/// The waits the owner can choose, in minutes.
pub const AUTO_LOCK_CHOICES: [u32; 5] = [1, 5, 15, 60, 240];
const DEFAULT_AUTO_LOCK: u32 = 5;

/// The lengths the generator offers.
pub const GENERATOR_LENGTHS: RangeInclusive<u32> = 8..=64;
/// The word counts the passphrase generator offers.
pub const PASSPHRASE_WORD_COUNTS: RangeInclusive<u32> = 3..=12;
const DEFAULT_PASSPHRASE_WORDS: u32 = 5;
const DEFAULT_PASSPHRASE_SEPARATOR: &str = "-";

fn is_true(value: &bool) -> bool {
    *value
}

fn is_false(value: &bool) -> bool {
    !*value
}

fn default_words() -> u32 {
    DEFAULT_PASSPHRASE_WORDS
}

fn is_default_words(value: &u32) -> bool {
    *value == DEFAULT_PASSPHRASE_WORDS
}

fn default_separator() -> String {
    DEFAULT_PASSPHRASE_SEPARATOR.into()
}

fn is_default_separator(value: &str) -> bool {
    value == DEFAULT_PASSPHRASE_SEPARATOR
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Settings {
    pub auto_lock_minutes: u32,
    /// Written only once it is not the default, so that the file of a
    /// device that never changed it is as an earlier build wrote it.
    #[serde(skip_serializing_if = "GeneratorChoice::is_default")]
    pub generator: GeneratorChoice,
    /// Copy a login's current one-time (TOTP) code to the clipboard for 30s
    /// right after filling that login in a browser. Default `true`; written
    /// only when turned off so existing frozen settings files stay unchanged.
    #[serde(skip_serializing_if = "is_true")]
    pub copy_totp_on_fill: bool,
    /// Opt-in periodic update check (ADR-0003). Default `false` so unsolicited
    /// outbound requests stay off unless the owner explicitly turns this on;
    /// written only when turned on so frozen settings files stay unchanged.
    #[serde(skip_serializing_if = "is_false")]
    pub check_updates_periodically: bool,
    /// Opt-in local SSH Agent listener (ADR-0006). Default `false` so no local
    /// agent socket/pipe is opened unless the owner explicitly turns it on;
    /// written only when turned on so frozen settings files stay unchanged.
    #[serde(skip_serializing_if = "is_false")]
    pub ssh_agent_enabled: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            auto_lock_minutes: DEFAULT_AUTO_LOCK,
            generator: GeneratorChoice::default(),
            copy_totp_on_fill: true,
            check_updates_periodically: false,
            ssh_agent_enabled: false,
        }
    }
}

/// What the generator makes: either a random-character password of
/// [`GENERATOR_LENGTHS`] with at least one kind of character, or a multi-word
/// passphrase of [`PASSPHRASE_WORD_COUNTS`] words.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GeneratorChoice {
    pub length: u32,
    pub lowercase: bool,
    pub uppercase: bool,
    pub digits: bool,
    pub symbols: bool,
    pub avoid_look_alike: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub passphrase: bool,
    #[serde(default = "default_words", skip_serializing_if = "is_default_words")]
    pub words: u32,
    #[serde(
        default = "default_separator",
        skip_serializing_if = "is_default_separator"
    )]
    pub separator: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub capitalize: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub include_number: bool,
}

impl Default for GeneratorChoice {
    fn default() -> Self {
        let policy = PasswordPolicy::default();
        Self {
            length: policy.length as u32,
            lowercase: policy.lowercase,
            uppercase: policy.uppercase,
            digits: policy.digits,
            symbols: policy.symbols,
            avoid_look_alike: policy.avoid_look_alike,
            passphrase: false,
            words: DEFAULT_PASSPHRASE_WORDS,
            separator: DEFAULT_PASSPHRASE_SEPARATOR.into(),
            capitalize: false,
            include_number: false,
        }
    }
}

impl GeneratorChoice {
    fn is_default(&self) -> bool {
        *self == Self::default()
    }

    fn allowed(&self) -> bool {
        GENERATOR_LENGTHS.contains(&self.length)
            && (self.lowercase || self.uppercase || self.digits || self.symbols)
            && PASSPHRASE_WORD_COUNTS.contains(&self.words)
            && PASSPHRASE_SEPARATORS.contains(&self.separator.as_str())
    }

    pub fn policy(&self) -> PasswordPolicy {
        PasswordPolicy {
            length: self.length as usize,
            lowercase: self.lowercase,
            uppercase: self.uppercase,
            digits: self.digits,
            symbols: self.symbols,
            avoid_look_alike: self.avoid_look_alike,
        }
    }

    pub fn passphrase_policy(&self) -> PassphrasePolicy {
        PassphrasePolicy {
            words: self.words as usize,
            separator: self.separator.clone(),
            capitalize: self.capitalize,
            include_number: self.include_number,
        }
    }

    pub fn generate(&self) -> osm_vault_core::Result<String> {
        if self.passphrase {
            osm_vault_core::generate_passphrase(&self.passphrase_policy())
        } else {
            osm_vault_core::generate_password(&self.policy())
        }
    }
}

fn file(vault: &Path) -> PathBuf {
    vault.with_file_name("settings.json")
}

/// The settings kept beside the vault at `vault`. Each is read on its own:
/// one missing, or not as this app writes it, is the default, and leaves
/// the other as it is.
pub fn read(vault: &Path) -> Settings {
    let kept = std::fs::read(file(vault))
        .ok()
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok());
    let part = |name: &str| kept.as_ref().and_then(|kept| kept.get(name)).cloned();
    Settings {
        auto_lock_minutes: part("autoLockMinutes")
            .and_then(|minutes| serde_json::from_value::<u32>(minutes).ok())
            .filter(|minutes| AUTO_LOCK_CHOICES.contains(minutes))
            .unwrap_or(DEFAULT_AUTO_LOCK),
        generator: part("generator")
            .and_then(|choice| serde_json::from_value::<GeneratorChoice>(choice).ok())
            .filter(GeneratorChoice::allowed)
            .unwrap_or_default(),
        copy_totp_on_fill: part("copyTotpOnFill")
            .and_then(|enabled| serde_json::from_value::<bool>(enabled).ok())
            .unwrap_or(true),
        check_updates_periodically: part("checkUpdatesPeriodically")
            .and_then(|enabled| serde_json::from_value::<bool>(enabled).ok())
            .unwrap_or(false),
        ssh_agent_enabled: part("sshAgentEnabled")
            .and_then(|enabled| serde_json::from_value::<bool>(enabled).ok())
            .unwrap_or(false),
    }
}

fn write(vault: &Path, settings: &Settings) -> Result<(), CommandError> {
    let path = file(vault);
    serde_json::to_vec_pretty(settings)
        .map_err(std::io::Error::from)
        .and_then(|bytes| crate::atomic_write(&path, &bytes))
        .map_err(|error| CommandError {
            code: "storage",
            message: format!("the settings could not be saved: {error}"),
        })
}

#[tauri::command]
pub fn settings(state: tauri::State<'_, AppState>) -> Settings {
    read(&state.settings_anchor())
}

pub(crate) async fn require_unlocked(state: &AppState) -> Result<(), CommandError> {
    for (_, slot) in state.all_slots() {
        if slot
            .vault
            .lock()
            .await
            .as_ref()
            .is_some_and(osm_vault_core::Vault::is_unlocked)
        {
            return Ok(());
        }
    }
    Err(CommandError {
        code: "locked",
        message: "vault is locked".into(),
    })
}

/// Sets how many minutes without activity lock the vault: one of
/// [`AUTO_LOCK_CHOICES`]. Requires at least one vault to be unlocked.
#[tauri::command]
pub async fn set_auto_lock<R: tauri::Runtime>(
    minutes: u32,
    state: tauri::State<'_, AppState>,
    app: tauri::AppHandle<R>,
) -> Result<Settings, CommandError> {
    require_unlocked(&state).await?;
    let updated = set_auto_lock_at(&state.settings_anchor(), minutes)?;
    crate::idle::arm_backstop(&app);
    Ok(updated)
}

pub(crate) fn set_auto_lock_at(vault: &Path, minutes: u32) -> Result<Settings, CommandError> {
    if !AUTO_LOCK_CHOICES.contains(&minutes) {
        return Err(CommandError {
            code: "invalid_setting",
            message: format!("lock after 1, 5, 15, 60, or 240 minutes, not {minutes}"),
        });
    }
    let settings = Settings {
        auto_lock_minutes: minutes,
        ..read(vault)
    };
    write(vault, &settings)?;
    Ok(settings)
}

/// Sets what the generator makes, from now on in this window. Requires at
/// least one vault to be unlocked.
#[tauri::command]
pub async fn set_generator(
    choice: GeneratorChoice,
    state: tauri::State<'_, AppState>,
) -> Result<Settings, CommandError> {
    require_unlocked(&state).await?;
    set_generator_at(&state.settings_anchor(), choice)
}

pub(crate) fn set_generator_at(
    vault: &Path,
    choice: GeneratorChoice,
) -> Result<Settings, CommandError> {
    if !choice.allowed() {
        return Err(CommandError {
            code: "invalid_setting",
            message: format!(
                "a password of {} to {} characters, of at least one kind",
                GENERATOR_LENGTHS.start(),
                GENERATOR_LENGTHS.end()
            ),
        });
    }
    let settings = Settings {
        generator: choice,
        ..read(vault)
    };
    write(vault, &settings)?;
    Ok(settings)
}

/// Sets whether a login's current one-time (TOTP) code is automatically copied
/// to the clipboard for 30 seconds after filling that login in a browser.
/// Requires at least one vault to be unlocked.
#[tauri::command]
pub async fn set_copy_totp_on_fill(
    enabled: bool,
    state: tauri::State<'_, AppState>,
) -> Result<Settings, CommandError> {
    require_unlocked(&state).await?;
    set_copy_totp_on_fill_at(&state.settings_anchor(), enabled)
}

pub(crate) fn set_copy_totp_on_fill_at(
    vault: &Path,
    enabled: bool,
) -> Result<Settings, CommandError> {
    let settings = Settings {
        copy_totp_on_fill: enabled,
        ..read(vault)
    };
    write(vault, &settings)?;
    Ok(settings)
}

/// Sets whether this computer may check GitHub Releases once every 24 hours for
/// a newer desktop release (ADR-0003). Default `false`; never downloads or
/// installs anything automatically. Requires at least one vault to be unlocked.
#[tauri::command]
pub async fn set_check_updates_periodically(
    enabled: bool,
    state: tauri::State<'_, AppState>,
) -> Result<Settings, CommandError> {
    require_unlocked(&state).await?;
    set_check_updates_periodically_at(&state.settings_anchor(), enabled)
}

pub(crate) fn set_check_updates_periodically_at(
    vault: &Path,
    enabled: bool,
) -> Result<Settings, CommandError> {
    let settings = Settings {
        check_updates_periodically: enabled,
        ..read(vault)
    };
    write(vault, &settings)?;
    Ok(settings)
}

pub(crate) fn set_ssh_agent_enabled_at(
    vault: &Path,
    enabled: bool,
) -> Result<Settings, CommandError> {
    let settings = Settings {
        ssh_agent_enabled: enabled,
        ..read(vault)
    };
    write(vault, &settings)?;
    Ok(settings)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_auto_lock_time_is_one_of_five_and_kept_beside_the_vault() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().join("vault.sqlite3");
        assert_eq!(read(&vault).auto_lock_minutes, 5);
        assert_eq!(
            set_auto_lock_at(&vault, 240).unwrap().auto_lock_minutes,
            240
        );
        assert_eq!(read(&vault).auto_lock_minutes, 240);
        assert_eq!(set_auto_lock_at(&vault, 15).unwrap().auto_lock_minutes, 15);
        assert_eq!(read(&vault).auto_lock_minutes, 15);
        assert_eq!(
            set_auto_lock_at(&vault, 7).unwrap_err().code,
            "invalid_setting"
        );
        assert_eq!(read(&vault).auto_lock_minutes, 15);
        // What another program left there is not taken for a setting.
        std::fs::write(
            dir.path().join("settings.json"),
            br#"{"autoLockMinutes": 0}"#,
        )
        .unwrap();
        assert_eq!(read(&vault).auto_lock_minutes, 5);
        std::fs::write(dir.path().join("settings.json"), b"not json").unwrap();
        assert_eq!(read(&vault).auto_lock_minutes, 5);
    }

    #[test]
    fn the_generator_choice_is_kept_beside_the_vault_with_the_wait() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().join("vault.sqlite3");
        assert_eq!(read(&vault).generator, GeneratorChoice::default());
        assert_eq!(read(&vault).generator.policy(), PasswordPolicy::default());
        set_auto_lock_at(&vault, 15).unwrap();
        let digits = GeneratorChoice {
            length: 8,
            lowercase: false,
            uppercase: false,
            symbols: false,
            ..GeneratorChoice::default()
        };
        assert_eq!(
            set_generator_at(&vault, digits.clone()).unwrap(),
            Settings {
                auto_lock_minutes: 15,
                generator: digits.clone(),
                copy_totp_on_fill: true,
                check_updates_periodically: false,
                ssh_agent_enabled: false,
            }
        );
        // Each setter keeps what the other set.
        set_auto_lock_at(&vault, 60).unwrap();
        assert_eq!(read(&vault).generator, digits);
        assert_eq!(read(&vault).auto_lock_minutes, 60);
        set_copy_totp_on_fill_at(&vault, false).unwrap();
        assert!(!read(&vault).copy_totp_on_fill);
        assert_eq!(read(&vault).generator, digits);
        assert_eq!(read(&vault).auto_lock_minutes, 60);
        set_check_updates_periodically_at(&vault, true).unwrap();
        assert!(read(&vault).check_updates_periodically);
        set_check_updates_periodically_at(&vault, false).unwrap();
        assert!(!read(&vault).check_updates_periodically);

        // Passphrase settings persist and reject invalid bounds.
        let phrase = GeneratorChoice {
            passphrase: true,
            words: 6,
            separator: ".".into(),
            capitalize: true,
            include_number: true,
            ..GeneratorChoice::default()
        };
        assert_eq!(
            set_generator_at(&vault, phrase.clone()).unwrap().generator,
            phrase
        );
        assert_eq!(read(&vault).generator, phrase);
        assert!(read(&vault).generator.generate().unwrap().contains('.'));
        set_generator_at(&vault, digits.clone()).unwrap();
        set_copy_totp_on_fill_at(&vault, true).unwrap();

        // Neither a length out of range nor no kind at all is kept.
        for refused in [
            GeneratorChoice {
                length: 7,
                ..GeneratorChoice::default()
            },
            GeneratorChoice {
                length: 65,
                ..GeneratorChoice::default()
            },
            GeneratorChoice {
                digits: false,
                ..digits.clone()
            },
            GeneratorChoice {
                passphrase: true,
                words: 2,
                ..GeneratorChoice::default()
            },
            GeneratorChoice {
                passphrase: true,
                words: 13,
                ..GeneratorChoice::default()
            },
            GeneratorChoice {
                passphrase: true,
                separator: "/".into(),
                ..GeneratorChoice::default()
            },
        ] {
            assert_eq!(
                set_generator_at(&vault, refused).unwrap_err().code,
                "invalid_setting"
            );
        }
        assert_eq!(read(&vault).generator, digits);

        // A generator choice not as this app writes it is the default, and
        // leaves the wait as it is.
        std::fs::write(
            dir.path().join("settings.json"),
            br#"{"autoLockMinutes": 15, "generator": {"length": 2}}"#,
        )
        .unwrap();
        assert_eq!(
            read(&vault),
            Settings {
                auto_lock_minutes: 15,
                generator: GeneratorChoice::default(),
                copy_totp_on_fill: true,
                check_updates_periodically: false,
                ssh_agent_enabled: false,
            }
        );
    }
}
