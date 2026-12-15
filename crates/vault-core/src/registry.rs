// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Cryptographically isolated multi-vault workspace registry (ADR-0005).
//!
//! Layout inside `<data_dir>`:
//! - `<data_dir>/vaults.json`: non-secret slot metadata (`0600` atomic write).
//!   When absent, `<data_dir>/vault.sqlite3` is exposed as the single built-in
//!   `"default"` slot without writing anything to disk (zero-migration upgrade).
//! - Built-in slot `"default"`: `<data_dir>/vault.sqlite3` (and its siblings).
//! - Additional slots (`[0-9a-f]{16}`): `<data_dir>/vaults/<slot_id>/vault.sqlite3`
//!   inside a private `0700` directory.

use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::{Error, Result};

pub const DEFAULT_SLOT_ID: &str = "default";
pub const DEFAULT_VAULT_NAME: &str = "Personal";
pub const DEFAULT_BADGE_COLOR: &str = "cobalt";
pub const MAX_VAULT_SLOTS: usize = 8;
pub const MAX_VAULT_NAME_CHARS: usize = 64;
pub const REGISTRY_FILE_NAME: &str = "vaults.json";
pub const VAULTS_SUBDIR: &str = "vaults";
pub const VAULT_FILE_NAME: &str = "vault.sqlite3";

/// Semantic badge color keys permitted in `vaults.json` (strict allowlist; no arbitrary CSS).
pub const VAULT_BADGE_COLORS: &[&str] = &[
    "cobalt", "amber", "emerald", "rose", "violet", "teal", "coral", "slate",
];

const SCHEMA_VERSION: u32 = 1;
const MAX_REGISTRY_BYTES: u64 = 64 * 1024;

/// Non-secret display metadata for one independent vault slot on this device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultSlotMeta {
    pub slot_id: String,
    pub name: String,
    pub badge_color: String,
    pub created_at: u64,
    pub order: u32,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct VaultRegistryFile {
    schema_version: u32,
    slots: Vec<VaultSlotMeta>,
}

/// Validates a vault `slot_id`: either `"default"` or exactly 16 lowercase hex chars.
pub fn validate_slot_id(slot_id: &str) -> Result<()> {
    if slot_id == DEFAULT_SLOT_ID {
        return Ok(());
    }
    if slot_id.len() == 16
        && slot_id
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Ok(());
    }
    Err(Error::InvalidItem("invalid vault slot id".into()))
}

fn is_forbidden_name_char(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
        )
}

/// Trims and validates a human-chosen vault display name (`1..=64` chars, no control/BiDi chars).
pub fn sanitize_vault_name(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(Error::InvalidItem("vault name must not be empty".into()));
    }
    if trimmed.chars().count() > MAX_VAULT_NAME_CHARS {
        return Err(Error::InvalidItem(format!(
            "vault name must be at most {MAX_VAULT_NAME_CHARS} characters"
        )));
    }
    if trimmed.chars().any(is_forbidden_name_char) {
        return Err(Error::InvalidItem(
            "vault name contains unsupported control characters".into(),
        ));
    }
    Ok(trimmed.to_owned())
}

/// Validates a semantic badge color against [`VAULT_BADGE_COLORS`].
pub fn validate_badge_color(color: &str) -> Result<&'static str> {
    VAULT_BADGE_COLORS
        .iter()
        .copied()
        .find(|allowed| *allowed == color)
        .ok_or_else(|| Error::InvalidItem("unsupported vault badge color".into()))
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn random_slot_id() -> Result<String> {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes).map_err(|_| Error::Crypto)?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

fn ensure_private_dir(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(Error::InvalidItem(
                    "vault directory path must be a real directory".into(),
                ));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(path)?;
        }
        Err(err) => return Err(err.into()),
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn atomic_write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| Error::InvalidItem("invalid registry path".into()))?;
    ensure_private_dir(parent)?;
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(Error::InvalidItem(
                "refusing to write vault registry through a symbolic link".into(),
            ));
        }
    }
    let mut suffix = [0u8; 8];
    getrandom::fill(&mut suffix).map_err(|_| Error::Crypto)?;
    let suffix_hex: String = suffix.iter().map(|b| format!("{b:02x}")).collect();
    let tmp = parent.join(format!(".{REGISTRY_FILE_NAME}.{suffix_hex}.tmp"));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let write_res = (|| -> std::io::Result<()> {
        let mut file = opts.open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        #[cfg(windows)]
        {
            if path.exists() {
                let _ = fs::remove_file(path);
            }
        }
        fs::rename(&tmp, path)?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err.into());
    }
    Ok(())
}

/// Manages up to [`MAX_VAULT_SLOTS`] isolated vault slots inside `data_dir`.
#[derive(Clone, Debug)]
pub struct VaultRegistry {
    data_dir: PathBuf,
    slots: Vec<VaultSlotMeta>,
}

impl VaultRegistry {
    /// Loads `<data_dir>/vaults.json`, or synthesizes the built-in `"default"`
    /// slot in memory without touching disk if `vaults.json` does not exist yet.
    pub fn load(data_dir: impl AsRef<Path>) -> Result<Self> {
        let data_dir = data_dir.as_ref().to_path_buf();
        let path = data_dir.join(REGISTRY_FILE_NAME);
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self {
                    data_dir,
                    slots: vec![VaultSlotMeta {
                        slot_id: DEFAULT_SLOT_ID.to_owned(),
                        name: DEFAULT_VAULT_NAME.to_owned(),
                        badge_color: DEFAULT_BADGE_COLOR.to_owned(),
                        created_at: 0,
                        order: 0,
                    }],
                });
            }
            Err(err) => return Err(err.into()),
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(Error::InvalidItem(
                "vault registry must be a regular file".into(),
            ));
        }
        if meta.len() > MAX_REGISTRY_BYTES {
            return Err(Error::InvalidItem(
                "vault registry file is too large".into(),
            ));
        }
        let raw = fs::read(&path)?;
        let parsed: VaultRegistryFile = serde_json::from_slice(&raw)
            .map_err(|_| Error::InvalidItem("vault registry is unreadable".into()))?;
        if parsed.schema_version != SCHEMA_VERSION {
            return Err(Error::InvalidItem(format!(
                "unsupported vault registry version {}",
                parsed.schema_version
            )));
        }
        if parsed.slots.is_empty() || parsed.slots.len() > MAX_VAULT_SLOTS {
            return Err(Error::InvalidItem(
                "vault registry has an invalid slot count".into(),
            ));
        }
        let mut seen = HashSet::with_capacity(parsed.slots.len());
        let mut slots = Vec::with_capacity(parsed.slots.len());
        for slot in parsed.slots {
            validate_slot_id(&slot.slot_id)?;
            if !seen.insert(slot.slot_id.clone()) {
                return Err(Error::InvalidItem(
                    "vault registry contains duplicate slot ids".into(),
                ));
            }
            let name = sanitize_vault_name(&slot.name)?;
            let badge_color = validate_badge_color(&slot.badge_color)?.to_owned();
            slots.push(VaultSlotMeta {
                slot_id: slot.slot_id,
                name,
                badge_color,
                created_at: slot.created_at,
                order: slot.order,
            });
        }
        slots.sort_by(|a, b| (a.order, &a.slot_id).cmp(&(b.order, &b.slot_id)));
        Ok(Self { data_dir, slots })
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn registry_path(&self) -> PathBuf {
        self.data_dir.join(REGISTRY_FILE_NAME)
    }

    pub fn slots(&self) -> &[VaultSlotMeta] {
        &self.slots
    }

    pub fn get(&self, slot_id: &str) -> Option<&VaultSlotMeta> {
        self.slots.iter().find(|s| s.slot_id == slot_id)
    }

    pub fn default_or_first_slot_id(&self) -> &str {
        if self.get(DEFAULT_SLOT_ID).is_some() {
            DEFAULT_SLOT_ID
        } else {
            self.slots
                .first()
                .map(|s| s.slot_id.as_str())
                .unwrap_or(DEFAULT_SLOT_ID)
        }
    }

    /// Returns the directory holding `slot_id`'s vault and sibling state files.
    pub fn slot_dir(&self, slot_id: &str) -> Result<PathBuf> {
        validate_slot_id(slot_id)?;
        if self.get(slot_id).is_none() {
            return Err(Error::NotFound);
        }
        if slot_id == DEFAULT_SLOT_ID {
            Ok(self.data_dir.clone())
        } else {
            Ok(self.data_dir.join(VAULTS_SUBDIR).join(slot_id))
        }
    }

    /// Returns the `vault.sqlite3` file path for `slot_id`.
    pub fn vault_path(&self, slot_id: &str) -> Result<PathBuf> {
        Ok(self.slot_dir(slot_id)?.join(VAULT_FILE_NAME))
    }

    fn next_badge_color(&self) -> &'static str {
        let used: HashSet<&str> = self.slots.iter().map(|s| s.badge_color.as_str()).collect();
        VAULT_BADGE_COLORS
            .iter()
            .copied()
            .find(|c| !used.contains(*c))
            .unwrap_or(VAULT_BADGE_COLORS[self.slots.len() % VAULT_BADGE_COLORS.len()])
    }

    fn save(&self) -> Result<()> {
        let doc = VaultRegistryFile {
            schema_version: SCHEMA_VERSION,
            slots: self.slots.clone(),
        };
        let encoded = serde_json::to_vec_pretty(&doc)
            .map_err(|_| Error::InvalidItem("failed to encode vault registry".into()))?;
        atomic_write_private(&self.registry_path(), &encoded)
    }

    /// Registers a brand-new isolated slot directory (`0700`) and persists `vaults.json`.
    pub fn create_slot(&mut self, name: &str, badge_color: Option<&str>) -> Result<VaultSlotMeta> {
        if self.slots.len() >= MAX_VAULT_SLOTS {
            return Err(Error::InvalidItem(format!(
                "at most {MAX_VAULT_SLOTS} vaults are supported on one device"
            )));
        }
        let name = sanitize_vault_name(name)?;
        let badge_color = match badge_color {
            Some(color) => validate_badge_color(color)?,
            None => self.next_badge_color(),
        }
        .to_owned();

        let mut slot_id = random_slot_id()?;
        while self.get(&slot_id).is_some() {
            slot_id = random_slot_id()?;
        }

        let vaults_root = self.data_dir.join(VAULTS_SUBDIR);
        ensure_private_dir(&self.data_dir)?;
        ensure_private_dir(&vaults_root)?;
        let slot_dir = vaults_root.join(&slot_id);
        ensure_private_dir(&slot_dir)?;

        let order = self
            .slots
            .iter()
            .map(|s| s.order)
            .max()
            .map_or(0, |m| m.saturating_add(1));
        let meta = VaultSlotMeta {
            slot_id,
            name,
            badge_color,
            created_at: unix_now(),
            order,
        };
        self.slots.push(meta.clone());
        if let Err(err) = self.save() {
            self.slots.pop();
            let _ = fs::remove_dir(&slot_dir);
            return Err(err);
        }
        Ok(meta)
    }

    /// Updates a slot's display name and optionally its badge color, then persists `vaults.json`.
    pub fn update_slot(
        &mut self,
        slot_id: &str,
        name: &str,
        badge_color: Option<&str>,
    ) -> Result<VaultSlotMeta> {
        validate_slot_id(slot_id)?;
        let name = sanitize_vault_name(name)?;
        let validated_color = match badge_color {
            Some(color) => Some(validate_badge_color(color)?.to_owned()),
            None => None,
        };
        let index = self
            .slots
            .iter()
            .position(|s| s.slot_id == slot_id)
            .ok_or(Error::NotFound)?;
        let previous = self.slots[index].clone();
        self.slots[index].name = name;
        if let Some(color) = validated_color {
            self.slots[index].badge_color = color;
        }
        if let Err(err) = self.save() {
            self.slots[index] = previous;
            return Err(err);
        }
        Ok(self.slots[index].clone())
    }

    /// Reorders all registered slots to match `ordered_ids`.
    pub fn reorder_slots(&mut self, ordered_ids: &[String]) -> Result<Vec<VaultSlotMeta>> {
        if ordered_ids.len() != self.slots.len() {
            return Err(Error::InvalidItem(
                "reorder list must include every vault slot".into(),
            ));
        }
        let mut seen = HashSet::with_capacity(ordered_ids.len());
        let mut reordered = Vec::with_capacity(ordered_ids.len());
        for (idx, id) in ordered_ids.iter().enumerate() {
            if !seen.insert(id.as_str()) {
                return Err(Error::InvalidItem(
                    "duplicate slot id in reorder list".into(),
                ));
            }
            let mut slot = self.get(id).cloned().ok_or(Error::NotFound)?;
            slot.order = idx as u32;
            reordered.push(slot);
        }
        let previous = std::mem::replace(&mut self.slots, reordered);
        if let Err(err) = self.save() {
            self.slots = previous;
            return Err(err);
        }
        Ok(self.slots.clone())
    }

    /// Removes `slot_id` from the registry (refusing to remove the last remaining slot).
    /// Callers are responsible for archiving or deleting the slot's on-disk files cleanly.
    pub fn remove_slot(&mut self, slot_id: &str) -> Result<VaultSlotMeta> {
        validate_slot_id(slot_id)?;
        if self.slots.len() <= 1 {
            return Err(Error::InvalidItem(
                "cannot remove the last remaining vault slot".into(),
            ));
        }
        let index = self
            .slots
            .iter()
            .position(|s| s.slot_id == slot_id)
            .ok_or(Error::NotFound)?;
        let previous = self.slots.clone();
        let removed = self.slots.remove(index);
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            slot.order = idx as u32;
        }
        if let Err(err) = self.save() {
            self.slots = previous;
            return Err(err);
        }
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn zero_migration_load_synthesizes_default_without_writing_disk() {
        let dir = tempdir().unwrap();
        let reg = VaultRegistry::load(dir.path()).unwrap();
        assert!(!dir.path().join(REGISTRY_FILE_NAME).exists());
        assert_eq!(reg.slots().len(), 1);
        assert_eq!(reg.slots()[0].slot_id, DEFAULT_SLOT_ID);
        assert_eq!(reg.slots()[0].name, DEFAULT_VAULT_NAME);
        assert_eq!(
            reg.vault_path(DEFAULT_SLOT_ID).unwrap(),
            dir.path().join(VAULT_FILE_NAME)
        );
    }

    #[test]
    fn create_update_reorder_remove_and_enforce_cap_of_8() {
        let dir = tempdir().unwrap();
        let mut reg = VaultRegistry::load(dir.path()).unwrap();

        let work = reg.create_slot("  Work  ", Some("amber")).unwrap();
        assert_eq!(work.name, "Work");
        assert_eq!(work.badge_color, "amber");
        assert_eq!(work.slot_id.len(), 16);
        assert!(dir.path().join(REGISTRY_FILE_NAME).exists());
        assert_eq!(
            reg.vault_path(&work.slot_id).unwrap(),
            dir.path()
                .join(VAULTS_SUBDIR)
                .join(&work.slot_id)
                .join(VAULT_FILE_NAME)
        );

        let renamed = reg
            .update_slot(&work.slot_id, "Acme Corp", Some("emerald"))
            .unwrap();
        assert_eq!(renamed.name, "Acme Corp");
        assert_eq!(renamed.badge_color, "emerald");

        let reordered = reg
            .reorder_slots(&[work.slot_id.clone(), DEFAULT_SLOT_ID.to_owned()])
            .unwrap();
        assert_eq!(reordered[0].slot_id, work.slot_id);
        assert_eq!(reordered[0].order, 0);
        assert_eq!(reordered[1].slot_id, DEFAULT_SLOT_ID);
        assert_eq!(reordered[1].order, 1);

        // Reload from disk preserves exact metadata and order.
        let reloaded = VaultRegistry::load(dir.path()).unwrap();
        assert_eq!(reloaded.slots(), reg.slots());

        // Fill up to 8 total slots; 9th is refused.
        for i in 2..MAX_VAULT_SLOTS {
            reg.create_slot(&format!("Vault {i}"), None).unwrap();
        }
        assert_eq!(reg.slots().len(), MAX_VAULT_SLOTS);
        assert!(reg.create_slot("Overflow", None).is_err());

        // Removing works until 1 slot remains; last remaining slot cannot be removed.
        let ids_to_remove: Vec<String> = reg
            .slots()
            .iter()
            .filter(|s| s.slot_id != DEFAULT_SLOT_ID)
            .map(|s| s.slot_id.clone())
            .collect();
        for id in ids_to_remove {
            reg.remove_slot(&id).unwrap();
        }
        assert_eq!(reg.slots().len(), 1);
        assert!(reg.remove_slot(DEFAULT_SLOT_ID).is_err());
    }

    #[test]
    fn validation_rejects_traversal_bidi_bad_colors_and_oversized_names() {
        assert!(validate_slot_id("default").is_ok());
        assert!(validate_slot_id("0123456789abcdef").is_ok());
        for bad in [
            "",
            "../etc",
            "0123456789ABCDEF",
            "0123456789abcde",
            "0123456789abcdef0",
            "work/sub",
            "default\0",
        ] {
            assert!(validate_slot_id(bad).is_err(), "expected error for {bad:?}");
        }

        assert!(sanitize_vault_name("").is_err());
        assert!(sanitize_vault_name("   ").is_err());
        assert!(sanitize_vault_name(&"a".repeat(MAX_VAULT_NAME_CHARS + 1)).is_err());
        assert!(sanitize_vault_name("Work\u{202E}txt").is_err());
        assert!(sanitize_vault_name("Work\nEvil").is_err());
        assert_eq!(sanitize_vault_name("가족 공유").unwrap(), "가족 공유");

        assert!(validate_badge_color("cobalt").is_ok());
        assert!(validate_badge_color("#ff0000").is_err());
        assert!(validate_badge_color("red; background:url(x)").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn unix_permissions_and_symlink_refusal_enforced() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let dir = tempdir().unwrap();
        let mut reg = VaultRegistry::load(dir.path()).unwrap();
        let work = reg.create_slot("Work", None).unwrap();

        let vaults_mode = fs::metadata(dir.path().join(VAULTS_SUBDIR))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(vaults_mode, 0o700);
        let slot_mode = fs::metadata(reg.slot_dir(&work.slot_id).unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(slot_mode, 0o700);
        let file_mode = fs::metadata(reg.registry_path())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(file_mode, 0o600);

        // Symlinked vaults.json is refused on load.
        let sym_dir = tempdir().unwrap();
        let outside = sym_dir.path().join("outside.json");
        fs::write(&outside, fs::read(reg.registry_path()).unwrap()).unwrap();
        symlink(&outside, sym_dir.path().join(REGISTRY_FILE_NAME)).unwrap();
        assert!(VaultRegistry::load(sym_dir.path()).is_err());
    }

    #[test]
    fn load_and_mutations_refuse_corrupt_oversized_duplicate_and_missing_slots() {
        let dir = tempdir().unwrap();
        let path = dir.path().join(REGISTRY_FILE_NAME);

        // Oversized vaults.json rejected.
        fs::write(&path, vec![b' '; (MAX_REGISTRY_BYTES as usize) + 1]).unwrap();
        assert!(VaultRegistry::load(dir.path()).is_err());

        // Unsupported schemaVersion rejected.
        fs::write(&path, r#"{"schemaVersion":99,"slots":[]}"#).unwrap();
        assert!(VaultRegistry::load(dir.path()).is_err());

        // Empty slots array rejected.
        fs::write(&path, r#"{"schemaVersion":1,"slots":[]}"#).unwrap();
        assert!(VaultRegistry::load(dir.path()).is_err());

        // Duplicate slotId rejected.
        fs::write(
            &path,
            r#"{"schemaVersion":1,"slots":[
                {"slotId":"default","name":"Personal","badgeColor":"cobalt","createdAt":1,"order":0},
                {"slotId":"default","name":"Dup","badgeColor":"amber","createdAt":2,"order":1}
            ]}"#,
        )
        .unwrap();
        assert!(VaultRegistry::load(dir.path()).is_err());

        // More than MAX_VAULT_SLOTS rejected.
        let too_many: Vec<VaultSlotMeta> = (0..=MAX_VAULT_SLOTS)
            .map(|i| VaultSlotMeta {
                slot_id: format!("{i:016x}"),
                name: format!("V{i}"),
                badge_color: "cobalt".into(),
                created_at: 1,
                order: i as u32,
            })
            .collect();
        fs::write(
            &path,
            serde_json::to_vec(&VaultRegistryFile {
                schema_version: 1,
                slots: too_many,
            })
            .unwrap(),
        )
        .unwrap();
        assert!(VaultRegistry::load(dir.path()).is_err());

        // Reorder/update/remove error branches on valid 2-slot registry.
        fs::remove_file(&path).unwrap();
        let mut reg = VaultRegistry::load(dir.path()).unwrap();
        let work = reg.create_slot("Work", None).unwrap();
        assert!(reg.reorder_slots(&[DEFAULT_SLOT_ID.to_owned()]).is_err());
        assert!(reg
            .reorder_slots(&[DEFAULT_SLOT_ID.to_owned(), DEFAULT_SLOT_ID.to_owned()])
            .is_err());
        assert!(reg
            .reorder_slots(&[DEFAULT_SLOT_ID.to_owned(), "0000000000000000".to_owned()])
            .is_err());
        assert!(reg.update_slot("0000000000000000", "Nope", None).is_err());
        assert!(reg.remove_slot("0000000000000000").is_err());
        assert!(reg.slot_dir("../bad").is_err());
        assert_eq!(reg.get(&work.slot_id).unwrap().name, "Work");
    }
}
