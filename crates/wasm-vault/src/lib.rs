// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Lazy-loaded `wasm-bindgen` exports over [`osm_vault_core::StandaloneVault`]
//! for Track 2 (opt-in hardened standalone browser extension, ADR 0002).
//!
//! Separated from `osm-wasm-bridge` so Tier 1 (Desktop / Track 1 phone-backed)
//! users never load Argon2id or standalone vault code.
//!
//! This crate's own code contains no `unsafe`; `wasm-bindgen` macro expansions
//! generate the FFI glue around exported items.

#![deny(unsafe_code)]

pub mod learner;
pub mod pairing_wire;
pub mod session;
pub mod sync_wire;

use std::collections::BTreeMap;

use osm_peer_tls::is_valid_relay_ws_url;
use osm_vault_core::{
    card,
    health::{PasswordHealth, Weakness},
    identity, normalize_tags, passkey, preview_import, CxfExportOptions, ImportFormat,
    ImportPreview, Item, ItemKind, Origin, PassphrasePolicy, PasswordPolicy, RecoveryKey,
    StandaloneVault,
};
use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::*;
use zeroize::{Zeroize, Zeroizing};

use crate::learner::LearnerNetworkState;
use crate::session::{learner_sync_overview, LearnerJoinDriver, LearnerSyncDriver, SessionAction};

fn now_unix() -> u64 {
    #[cfg(target_arch = "wasm32")]
    {
        let millis = js_sys::Date::now();
        if millis.is_finite() && millis >= 0.0 {
            (millis / 1000.0) as u64
        } else {
            0
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    }
}

fn to_js_err(err: impl std::fmt::Display) -> JsError {
    JsError::new(&err.to_string())
}

fn to_json<T: Serialize>(value: &T) -> Result<String, JsError> {
    serde_json::to_string(value).map_err(to_js_err)
}

fn parse_origin(origin: &str) -> Result<Origin, JsError> {
    Origin::parse(origin).ok_or_else(|| JsError::new("invalid https origin"))
}

fn parse_import_format(name: &str) -> Result<ImportFormat, JsError> {
    match name {
        "bitwarden" | "bitwarden_json" => Ok(ImportFormat::BitwardenJson),
        "cxf" | "fido_cxf" | "fido_cxf_json" => Ok(ImportFormat::FidoCxfJson),
        "proton_json" | "proton_pass_json" => Ok(ImportFormat::ProtonPassJson),
        "proton_csv" | "proton_pass_csv" => Ok(ImportFormat::ProtonPassCsv),
        "onepassword_csv" | "1password_csv" => Ok(ImportFormat::OnePasswordCsv),
        "keepassxc_csv" => Ok(ImportFormat::KeePassXcCsv),
        "chrome_csv" => Ok(ImportFormat::ChromeCsv),
        "firefox_csv" => Ok(ImportFormat::FirefoxCsv),
        _ => Err(JsError::new("unsupported import format")),
    }
}

/// Non-secret item detail sent across the WASM boundary to the extension UI.
/// Passwords, TOTP secrets, card numbers/CVVs, government IDs, and custom field
/// values stay write-only until explicitly revealed or filled.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ItemDetailDto {
    id: String,
    revision: String,
    conflict: bool,
    title: String,
    kind: ItemKind,
    username: String,
    url: String,
    notes: String,
    favorite: bool,
    tags: Vec<String>,
    has_password: bool,
    has_totp: bool,
    card: Option<CardDetailDto>,
    identity: Option<IdentityDetailDto>,
    custom_field_names: Vec<String>,
    passkeys: Vec<PasskeySummaryDto>,
    /// Track 2 standalone browser vaults display attachment metadata only
    /// (filenames and sizes, never keys or file bytes; ADR-0004).
    attachments: Vec<AttachmentMetadataDto>,
    /// Non-secret SSH key metadata only (private key stays inside Rust; ADR-0006).
    ssh_key: Option<osm_vault_core::SshKeySummary>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AttachmentMetadataDto {
    id: String,
    filename: String,
    mime_type: Option<String>,
    plaintext_size: u64,
    created_at: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CardDetailDto {
    cardholder: String,
    expiry_month: String,
    expiry_year: String,
    brand: Option<String>,
    number_ending: Option<String>,
    has_number: bool,
    has_security_code: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct IdentityDetailDto {
    title_prefix: String,
    first_name: String,
    middle_name: String,
    last_name: String,
    company: String,
    email: String,
    phone: String,
    address1: String,
    address2: String,
    address3: String,
    city: String,
    state: String,
    postal_code: String,
    country: String,
    has_ssn: bool,
    has_passport_number: bool,
    has_license_number: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PasskeySummaryDto {
    credential_id: String,
    rp_id: String,
    user_name: String,
    user_display_name: String,
    created_at: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ItemDraftDto {
    id: Option<String>,
    expected_revision: Option<String>,
    title: String,
    kind: ItemKind,
    #[serde(default)]
    username: String,
    /// `None` keeps existing password on edit; `Some("")` clears it.
    password: Option<String>,
    #[serde(default)]
    url: String,
    #[serde(default)]
    notes: String,
    /// `None` keeps existing TOTP secret on edit; `Some("")` removes it.
    totp_secret: Option<String>,
    #[serde(default)]
    favorite: bool,
    #[serde(default)]
    tags: Vec<String>,
    card: Option<CardDraftDto>,
    identity: Option<IdentityDraftDto>,
    /// Optional custom field updates: `None` value keeps existing stored value.
    custom_fields: Option<Vec<CustomFieldDraftDto>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CardDraftDto {
    cardholder: Option<String>,
    number: Option<String>,
    expiry_month: Option<String>,
    expiry_year: Option<String>,
    security_code: Option<String>,
    brand: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct IdentityDraftDto {
    title_prefix: Option<String>,
    first_name: Option<String>,
    middle_name: Option<String>,
    last_name: Option<String>,
    company: Option<String>,
    email: Option<String>,
    phone: Option<String>,
    address1: Option<String>,
    address2: Option<String>,
    address3: Option<String>,
    city: Option<String>,
    state: Option<String>,
    postal_code: Option<String>,
    country: Option<String>,
    ssn: Option<String>,
    passport_number: Option<String>,
    license_number: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CustomFieldDraftDto {
    name: String,
    value: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct FillCredentialsDto {
    username: String,
    password: String,
}

impl Drop for FillCredentialsDto {
    fn drop(&mut self) {
        self.username.zeroize();
        self.password.zeroize();
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct HistoryEntryDto {
    revision: String,
    parents: Vec<String>,
    current: bool,
    deleted: bool,
    title: String,
    username: String,
    url: String,
    changed: Vec<&'static str>,
    saved_at: Option<u64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DeletedEntryDto {
    item_id: String,
    title: String,
    kind: ItemKind,
    username: String,
    url: String,
    restore_revision: String,
    heads: Vec<String>,
    deleted_at: Option<u64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct HealthReportDto {
    weak: Vec<WeakItemDto>,
    reused: Vec<Vec<String>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct WeakItemDto {
    id: String,
    reasons: Vec<&'static str>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ImportPreviewDto {
    item_count: usize,
    warnings: Vec<ImportWarningDto>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ImportWarningDto {
    row: usize,
    message: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PasskeyCreateChoicesDto {
    rp_id: String,
    rp_name: String,
    user_name: String,
    user_display_name: String,
    user_verification_required: bool,
    already_exists: bool,
    logins: Vec<osm_vault_core::ItemSummary>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PasskeyGetChoicesDto {
    rp_id: String,
    user_verification_required: bool,
    passkeys: Vec<PasskeyOptionDto>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PasskeyOptionDto {
    item_id: String,
    title: String,
    credential_id: String,
    user_name: String,
    user_display_name: String,
}

fn item_to_detail(v: osm_vault_core::VaultItem) -> ItemDetailDto {
    let item = &v.item;
    let cf = &item.custom_fields;
    let card_dto = (item.kind == ItemKind::Card).then(|| {
        let number = cf.get(card::NUMBER);
        CardDetailDto {
            cardholder: cf.get(card::CARDHOLDER).cloned().unwrap_or_default(),
            expiry_month: cf.get(card::EXPIRY_MONTH).cloned().unwrap_or_default(),
            expiry_year: cf.get(card::EXPIRY_YEAR).cloned().unwrap_or_default(),
            brand: cf
                .get(card::BRAND)
                .filter(|b| !b.trim().is_empty())
                .cloned()
                .or_else(|| number.and_then(|n| card::brand_of(n)).map(str::to_owned)),
            number_ending: number.and_then(|n| card::ending(n)),
            has_number: number.is_some_and(|n| !n.trim().is_empty()),
            has_security_code: cf
                .get(card::SECURITY_CODE)
                .is_some_and(|c| !c.trim().is_empty()),
        }
    });
    let identity_dto = (item.kind == ItemKind::Identity).then(|| IdentityDetailDto {
        title_prefix: cf.get(identity::TITLE).cloned().unwrap_or_default(),
        first_name: cf.get(identity::FIRST_NAME).cloned().unwrap_or_default(),
        middle_name: cf.get(identity::MIDDLE_NAME).cloned().unwrap_or_default(),
        last_name: cf.get(identity::LAST_NAME).cloned().unwrap_or_default(),
        company: cf.get(identity::COMPANY).cloned().unwrap_or_default(),
        email: cf.get(identity::EMAIL).cloned().unwrap_or_default(),
        phone: cf.get(identity::PHONE).cloned().unwrap_or_default(),
        address1: cf.get(identity::ADDRESS_1).cloned().unwrap_or_default(),
        address2: cf.get(identity::ADDRESS_2).cloned().unwrap_or_default(),
        address3: cf.get(identity::ADDRESS_3).cloned().unwrap_or_default(),
        city: cf.get(identity::CITY).cloned().unwrap_or_default(),
        state: cf.get(identity::STATE).cloned().unwrap_or_default(),
        postal_code: cf.get(identity::POSTAL_CODE).cloned().unwrap_or_default(),
        country: cf.get(identity::COUNTRY).cloned().unwrap_or_default(),
        has_ssn: cf.get(identity::SSN).is_some_and(|s| !s.trim().is_empty()),
        has_passport_number: cf
            .get(identity::PASSPORT_NUMBER)
            .is_some_and(|s| !s.trim().is_empty()),
        has_license_number: cf
            .get(identity::LICENSE_NUMBER)
            .is_some_and(|s| !s.trim().is_empty()),
    });
    let custom_field_names: Vec<String> = cf
        .keys()
        .filter(|name| {
            let s = name.as_str();
            let is_card = item.kind == ItemKind::Card && card::CARD_FIELDS.contains(&s);
            let is_identity =
                item.kind == ItemKind::Identity && identity::IDENTITY_FIELDS.contains(&s);
            !(is_card || is_identity)
        })
        .cloned()
        .collect();
    let passkeys = item
        .passkeys
        .iter()
        .map(|pk| PasskeySummaryDto {
            credential_id: pk.credential_id.clone(),
            rp_id: pk.rp_id.clone(),
            user_name: pk.user_name.clone(),
            user_display_name: pk.user_display_name.clone(),
            created_at: pk.created_at,
        })
        .collect();
    let attachments = item
        .attachments
        .iter()
        .map(|att| AttachmentMetadataDto {
            id: att.id.clone(),
            filename: att.filename.clone(),
            mime_type: att.mime_type.clone(),
            plaintext_size: att.plaintext_size,
            created_at: att.created_at,
        })
        .collect();
    ItemDetailDto {
        id: item.id.clone(),
        revision: v.revision,
        conflict: v.conflict,
        title: item.title.clone(),
        kind: item.kind,
        username: item.username.clone(),
        url: item.url.clone(),
        notes: item.notes.clone(),
        favorite: item.favorite,
        tags: item.tags.clone(),
        has_password: !item.password.is_empty(),
        has_totp: item
            .totp_secret
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty()),
        card: card_dto,
        identity: identity_dto,
        custom_field_names,
        passkeys,
        attachments,
        ssh_key: item.ssh_key.as_ref().map(osm_vault_core::SshKey::summary),
    }
}

fn health_to_dto(health: PasswordHealth) -> HealthReportDto {
    HealthReportDto {
        weak: health
            .weak
            .into_iter()
            .map(|w| WeakItemDto {
                id: w.id,
                reasons: w
                    .reasons
                    .into_iter()
                    .map(|r| match r {
                        Weakness::TooShort => "too_short",
                        Weakness::OneKind => "one_kind",
                        Weakness::Common => "common",
                        Weakness::HoldsOwnName => "holds_own_name",
                    })
                    .collect(),
            })
            .collect(),
        reused: health.reused,
    }
}

/// Result returned when creating a brand-new standalone vault.
#[wasm_bindgen]
pub struct WasmVaultCreated {
    vault: Option<WasmStandaloneVault>,
    recovery_key: Zeroizing<String>,
    snapshot: Vec<u8>,
}

#[wasm_bindgen]
impl WasmVaultCreated {
    /// Takes ownership of the newly created unlocked vault handle (callable once).
    pub fn take_vault(&mut self) -> Result<WasmStandaloneVault, JsError> {
        self.vault
            .take()
            .ok_or_else(|| JsError::new("vault handle was already taken"))
    }

    /// The `OSM-RK1-...` recovery key to display once for backup confirmation.
    pub fn recovery_key(&self) -> String {
        (*self.recovery_key).clone()
    }

    /// Initial encrypted `OSM-SV1` snapshot bytes to persist in `chrome.storage.local`.
    pub fn snapshot(&self) -> Vec<u8> {
        self.snapshot.clone()
    }
}

/// Zero-Standing-Key standalone vault handle for Track 2 extension popups and
/// vault windows. Always call `lock()` + `free()` immediately when done.
#[wasm_bindgen]
pub struct WasmStandaloneVault {
    inner: StandaloneVault,
    pending_import: Option<ImportPreview>,
}

#[wasm_bindgen]
impl WasmStandaloneVault {
    /// Creates a new standalone vault encrypted under `password` (Argon2id 64 MiB / 3 iter).
    pub fn create(password: &str) -> Result<WasmVaultCreated, JsError> {
        let (vault, recovery) = StandaloneVault::create(password).map_err(to_js_err)?;
        let snapshot = vault.to_snapshot_bytes().map_err(to_js_err)?;
        let recovery_key = Zeroizing::new(recovery.to_string());
        Ok(WasmVaultCreated {
            vault: Some(Self {
                inner: vault,
                pending_import: None,
            }),
            recovery_key,
            snapshot,
        })
    }

    /// Loads a locked standalone vault from persisted `OSM-SV1` snapshot bytes.
    pub fn from_snapshot(bytes: &[u8]) -> Result<WasmStandaloneVault, JsError> {
        let inner = StandaloneVault::from_snapshot_bytes(bytes).map_err(to_js_err)?;
        Ok(Self {
            inner,
            pending_import: None,
        })
    }

    /// Restores ANY `.osmbackup` v4 (from Desktop or Standalone) into an unlocked
    /// standalone vault with a fresh device identity and `new_password`.
    pub fn restore_backup(
        backup_bytes: &[u8],
        recovery_key: &str,
        new_password: &str,
    ) -> Result<WasmStandaloneVault, JsError> {
        let recovery = RecoveryKey::parse(recovery_key.trim()).map_err(to_js_err)?;
        let inner = StandaloneVault::restore_backup_bytes(backup_bytes, &recovery, new_password)
            .map_err(to_js_err)?;
        Ok(Self {
            inner,
            pending_import: None,
        })
    }

    pub fn is_unlocked(&self) -> bool {
        self.inner.is_unlocked()
    }

    pub fn has_prf(&self) -> bool {
        self.inner.has_prf()
    }

    /// Non-secret WebAuthn PRF descriptor (`{ credentialId, salt }`), readable while locked.
    pub fn prf_descriptor_json(&self) -> Result<Option<String>, JsError> {
        match self.inner.prf_descriptor() {
            Some(desc) => Ok(Some(to_json(&desc)?)),
            None => Ok(None),
        }
    }

    pub fn unlock_with_password(&mut self, password: &str) -> Result<(), JsError> {
        self.inner.unlock(password).map_err(to_js_err)
    }

    pub fn unlock_with_recovery(&mut self, recovery_key: &str) -> Result<(), JsError> {
        let recovery = RecoveryKey::parse(recovery_key.trim()).map_err(to_js_err)?;
        self.inner
            .unlock_with_recovery(&recovery)
            .map_err(to_js_err)
    }

    pub fn unlock_with_prf(&mut self, prf_output: &[u8]) -> Result<(), JsError> {
        self.inner.unlock_with_prf(prf_output).map_err(to_js_err)
    }

    /// Wipes all in-memory secret keys and any pending import preview immediately.
    pub fn lock(&mut self) {
        self.pending_import = None;
        self.inner.lock();
    }

    pub fn enable_prf(
        &mut self,
        credential_id: &str,
        salt: &[u8],
        prf_output: &[u8],
    ) -> Result<(), JsError> {
        let salt_arr: [u8; 32] = salt
            .try_into()
            .map_err(|_| JsError::new("PRF salt must be 32 bytes"))?;
        self.inner
            .enable_prf(credential_id, salt_arr, prf_output)
            .map_err(to_js_err)
    }

    pub fn disable_prf(&mut self) -> Result<(), JsError> {
        self.inner.disable_prf().map_err(to_js_err)
    }

    pub fn change_password(
        &mut self,
        current_password: &str,
        new_password: &str,
    ) -> Result<(), JsError> {
        self.inner
            .change_password(current_password, new_password)
            .map_err(to_js_err)
    }

    pub fn reset_password(
        &mut self,
        recovery_key: &str,
        new_password: &str,
    ) -> Result<(), JsError> {
        let recovery = RecoveryKey::parse(recovery_key.trim()).map_err(to_js_err)?;
        self.inner
            .reset_password(&recovery, new_password)
            .map_err(to_js_err)
    }

    pub fn unconfirmed_recovery_key(&self) -> Result<Option<String>, JsError> {
        let key = self.inner.unconfirmed_recovery_key().map_err(to_js_err)?;
        Ok(key.map(|k| k.to_string()))
    }

    pub fn confirm_recovery_key_stored(&mut self) -> Result<(), JsError> {
        self.inner.confirm_recovery_key_stored().map_err(to_js_err)
    }

    /// Exports the encrypted `OSM-SV1` snapshot bytes for `chrome.storage.local`.
    pub fn export_snapshot(&self) -> Result<Vec<u8>, JsError> {
        self.inner.to_snapshot_bytes().map_err(to_js_err)
    }

    pub fn list_items_json(&self) -> Result<String, JsError> {
        let items = self.inner.list().map_err(to_js_err)?;
        to_json(&items)
    }

    pub fn search_items_json(&self, query: &str) -> Result<String, JsError> {
        let items = self.inner.search(query).map_err(to_js_err)?;
        to_json(&items)
    }

    pub fn get_item_detail_json(&self, item_id: &str) -> Result<String, JsError> {
        let v = self.inner.get(item_id).map_err(to_js_err)?;
        to_json(&item_to_detail(v))
    }

    /// Reveals a single secret field on explicit owner click (`"password"`,
    /// `"totp_secret"`, or a named custom field).
    pub fn reveal_secret(&self, item_id: &str, field: &str) -> Result<String, JsError> {
        let item = self.inner.get(item_id).map_err(to_js_err)?.item;
        match field {
            "password" => Ok(item.password.clone()),
            "totp_secret" => item
                .totp_secret
                .clone()
                .ok_or_else(|| JsError::new("item has no TOTP secret")),
            other => item
                .custom_fields
                .get(other)
                .cloned()
                .ok_or_else(|| JsError::new("no such field")),
        }
    }

    /// Creates or updates an item from JSON draft with write-only keep-if-omitted semantics.
    pub fn put_item_json(&mut self, draft_json: &str) -> Result<String, JsError> {
        let draft: ItemDraftDto = serde_json::from_str(draft_json).map_err(to_js_err)?;
        let ts = now_unix();
        let (mut item, expected_rev) = match (&draft.id, &draft.expected_revision) {
            (Some(id), Some(expected)) => {
                let existing = self.inner.get(id).map_err(to_js_err)?;
                if existing.conflict {
                    return Err(JsError::new("item is in conflict; resolve it first"));
                }
                (existing.item, Some(expected.clone()))
            }
            (None, None) => (Item::new(&draft.title), None),
            _ => {
                return Err(JsError::new(
                    "both id and expectedRevision must be provided when updating",
                ))
            }
        };

        item.title = draft.title;
        item.kind = draft.kind;
        item.username = draft.username;
        if let Some(pw) = draft.password {
            item.password = pw;
        }
        item.url = draft.url;
        item.notes = draft.notes;
        if let Some(totp) = draft.totp_secret {
            let trimmed = totp.trim();
            item.totp_secret = if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_owned())
            };
        }
        item.favorite = draft.favorite;
        item.tags = normalize_tags(draft.tags);

        if let Some(c) = draft.card {
            card::CardChange {
                cardholder: c.cardholder,
                number: c.number,
                expiry_month: c.expiry_month,
                expiry_year: c.expiry_year,
                security_code: c.security_code,
                brand: c.brand,
            }
            .apply_to(&mut item);
        }
        if let Some(id_d) = draft.identity {
            let mut change = identity::IdentityChange::default();
            change.title_prefix = id_d.title_prefix;
            change.first_name = id_d.first_name;
            change.middle_name = id_d.middle_name;
            change.last_name = id_d.last_name;
            change.company = id_d.company;
            change.email = id_d.email;
            change.phone = id_d.phone;
            change.address1 = id_d.address1;
            change.address2 = id_d.address2;
            change.address3 = id_d.address3;
            change.city = id_d.city;
            change.state = id_d.state;
            change.postal_code = id_d.postal_code;
            change.country = id_d.country;
            change.ssn = id_d.ssn;
            change.passport_number = id_d.passport_number;
            change.license_number = id_d.license_number;
            change.apply_to(&mut item);
        }
        if let Some(fields) = draft.custom_fields {
            if fields.len() > 64 {
                return Err(JsError::new("at most 64 custom fields are allowed"));
            }
            let mut preserved: BTreeMap<String, String> = BTreeMap::new();
            for (k, v) in &item.custom_fields {
                let s = k.as_str();
                if (item.kind == ItemKind::Card && card::CARD_FIELDS.contains(&s))
                    || (item.kind == ItemKind::Identity && identity::IDENTITY_FIELDS.contains(&s))
                {
                    preserved.insert(k.clone(), v.clone());
                }
            }
            for entry in fields {
                let name = entry.name.trim();
                if name.is_empty() || name.len() > 128 {
                    return Err(JsError::new("invalid custom field name"));
                }
                if (item.kind == ItemKind::Card && card::CARD_FIELDS.contains(&name))
                    || (item.kind == ItemKind::Identity
                        && identity::IDENTITY_FIELDS.contains(&name))
                {
                    return Err(JsError::new(
                        "custom field name collides with a built-in field",
                    ));
                }
                let val = match entry.value {
                    Some(v) => {
                        if v.len() > 8192 {
                            return Err(JsError::new("custom field value is too long"));
                        }
                        v
                    }
                    None => item
                        .custom_fields
                        .get(name)
                        .cloned()
                        .ok_or_else(|| JsError::new("missing value for new custom field"))?,
                };
                if preserved.insert(name.to_owned(), val).is_some() {
                    return Err(JsError::new("duplicate custom field name"));
                }
            }
            item.custom_fields = preserved;
        }

        let info = match expected_rev {
            Some(expected) => self.inner.update(item, &expected, ts).map_err(to_js_err)?,
            None => self.inner.put(item, ts).map_err(to_js_err)?,
        };
        to_json(&info)
    }

    pub fn delete_item(
        &mut self,
        item_id: &str,
        expected_revision: &str,
    ) -> Result<String, JsError> {
        let info = self
            .inner
            .delete(item_id, expected_revision, now_unix())
            .map_err(to_js_err)?;
        to_json(&info)
    }

    pub fn history_json(&self, item_id: &str) -> Result<String, JsError> {
        let entries: Vec<HistoryEntryDto> = self
            .inner
            .history(item_id)
            .map_err(to_js_err)?
            .into_iter()
            .map(|h| HistoryEntryDto {
                revision: h.revision,
                parents: h.parents,
                current: h.current,
                deleted: h.item.is_none(),
                title: h.item.as_ref().map(|i| i.title.clone()).unwrap_or_default(),
                username: h
                    .item
                    .as_ref()
                    .map(|i| i.username.clone())
                    .unwrap_or_default(),
                url: h.item.as_ref().map(|i| i.url.clone()).unwrap_or_default(),
                changed: h.changed,
                saved_at: h.saved_at,
            })
            .collect();
        to_json(&entries)
    }

    pub fn deleted_items_json(&self) -> Result<String, JsError> {
        let entries: Vec<DeletedEntryDto> = self
            .inner
            .deleted_items()
            .map_err(to_js_err)?
            .into_iter()
            .filter_map(|d| {
                let item = d.last.item?;
                Some(DeletedEntryDto {
                    item_id: d.item_id,
                    title: item.title.clone(),
                    kind: item.kind,
                    username: item.username.clone(),
                    url: item.url.clone(),
                    restore_revision: d.last.revision,
                    heads: d.heads,
                    deleted_at: d.deleted_at,
                })
            })
            .collect();
        to_json(&entries)
    }

    pub fn restore_version(
        &mut self,
        item_id: &str,
        revision_id: &str,
        expected_heads_json: &str,
    ) -> Result<String, JsError> {
        let heads: Vec<String> = serde_json::from_str(expected_heads_json).map_err(to_js_err)?;
        let info = self
            .inner
            .restore(item_id, revision_id, &heads, now_unix())
            .map_err(to_js_err)?;
        to_json(&info)
    }

    pub fn dismiss_deleted(&mut self, item_id: &str, heads_json: &str) -> Result<String, JsError> {
        let heads: Vec<String> = serde_json::from_str(heads_json).map_err(to_js_err)?;
        let info = self
            .inner
            .dismiss_deleted(item_id, &heads, now_unix())
            .map_err(to_js_err)?;
        to_json(&info)
    }

    pub fn empty_trash(&mut self) -> Result<usize, JsError> {
        self.inner.empty_trash(now_unix()).map_err(to_js_err)
    }

    pub fn totp_with_ttl_json(&self, item_id: &str) -> Result<String, JsError> {
        let code = self
            .inner
            .item_totp_with_ttl(item_id, now_unix())
            .map_err(to_js_err)?;
        to_json(&code)
    }

    pub fn password_health_json(&self) -> Result<String, JsError> {
        let health = self.inner.password_health().map_err(to_js_err)?;
        to_json(&health_to_dto(health))
    }

    // -------------------------------------------------------------------------
    // Browser fill & passkey operations
    // -------------------------------------------------------------------------

    pub fn logins_for_origin_json(&self, origin: &str) -> Result<String, JsError> {
        let parsed = parse_origin(origin)?;
        let logins = self.inner.logins_for_origin(&parsed).map_err(to_js_err)?;
        to_json(&logins)
    }

    pub fn fill_login_json(
        &self,
        item_id: &str,
        origin: &str,
        allow_mismatch: bool,
    ) -> Result<String, JsError> {
        let creds = if allow_mismatch {
            self.inner
                .credentials_for_item_override(item_id)
                .map_err(to_js_err)?
        } else {
            let parsed = parse_origin(origin)?;
            self.inner
                .credentials_for_origin(item_id, &parsed)
                .map_err(to_js_err)?
        };
        let dto = FillCredentialsDto {
            username: creds.username.clone(),
            password: creds.password.clone(),
        };
        to_json(&dto)
    }

    pub fn save_and_fill_login_json(
        &mut self,
        title: &str,
        username: &str,
        password: &str,
        origin: &str,
    ) -> Result<String, JsError> {
        let parsed = parse_origin(origin)?;
        let (_, creds) = self
            .inner
            .save_new_login(title, username, password, &parsed, now_unix())
            .map_err(to_js_err)?;
        let dto = FillCredentialsDto {
            username: creds.username.clone(),
            password: creds.password.clone(),
        };
        to_json(&dto)
    }

    pub fn update_and_fill_password_json(
        &mut self,
        item_id: &str,
        new_password: &str,
        origin: &str,
    ) -> Result<String, JsError> {
        let parsed = parse_origin(origin)?;
        let (_, creds) = self
            .inner
            .update_login_password(item_id, new_password, &parsed, now_unix())
            .map_err(to_js_err)?;
        let dto = FillCredentialsDto {
            username: creds.username.clone(),
            password: creds.password.clone(),
        };
        to_json(&dto)
    }

    pub fn cards_json(&self) -> Result<String, JsError> {
        let cards = self.inner.cards().map_err(to_js_err)?;
        to_json(&cards)
    }

    pub fn fill_card_json(&self, item_id: &str) -> Result<String, JsError> {
        let fill = self.inner.fill_card(item_id).map_err(to_js_err)?;
        to_json(&fill)
    }

    pub fn identities_json(&self) -> Result<String, JsError> {
        let ids = self.inner.identities().map_err(to_js_err)?;
        to_json(&ids)
    }

    pub fn fill_identity_json(&self, item_id: &str) -> Result<String, JsError> {
        let fill = self.inner.fill_identity(item_id).map_err(to_js_err)?;
        to_json(&fill)
    }

    pub fn inspect_passkey_create_json(
        &self,
        origin: &str,
        options_json: &str,
    ) -> Result<String, JsError> {
        let parsed = parse_origin(origin)?;
        let reg = passkey::Registering::from_options(options_json, Some(&parsed))
            .map_err(|r| JsError::new(&format!("passkey refused: {r:?}")))?;
        let already_exists = self
            .inner
            .holds_passkey(&reg.rp_id, &reg.exclude)
            .map_err(to_js_err)?;
        let logins = self.inner.logins_for_site(&reg.rp_id).map_err(to_js_err)?;
        to_json(&PasskeyCreateChoicesDto {
            rp_id: reg.rp_id,
            rp_name: reg.rp_name,
            user_name: reg.user_name,
            user_display_name: reg.user_display_name,
            user_verification_required: reg.user_verification
                == passkey::UserVerification::Required,
            already_exists,
            logins,
        })
    }

    pub fn approve_passkey_create_json(
        &mut self,
        origin: &str,
        options_json: &str,
        into_item_id: Option<String>,
        verified: bool,
    ) -> Result<String, JsError> {
        let parsed = parse_origin(origin)?;
        let reg = passkey::Registering::from_options(options_json, Some(&parsed))
            .map_err(|r| JsError::new(&format!("passkey refused: {r:?}")))?;
        if self
            .inner
            .holds_passkey(&reg.rp_id, &reg.exclude)
            .map_err(to_js_err)?
        {
            return Err(JsError::new("passkey_exists"));
        }
        let ts = now_unix();
        let created = reg.create(verified, ts).map_err(to_js_err)?;
        let title = if reg.rp_name.trim().is_empty() {
            reg.rp_id.as_str()
        } else {
            reg.rp_name.as_str()
        };
        if let Some(target_id) = into_item_id {
            let current = self.inner.get(&target_id).map_err(to_js_err)?;
            self.inner
                .add_passkey(&target_id, &current.revision, created.passkey, ts)
                .map_err(to_js_err)?;
        } else {
            self.inner
                .save_passkey_as_login(created.passkey, title, ts)
                .map_err(to_js_err)?;
        }
        let client_data = passkey::client_data(
            passkey::Ceremony::Create,
            &reg.challenge,
            &parsed.to_string(),
        );
        Ok(created.registration.response_json(&client_data))
    }

    pub fn inspect_passkey_get_json(
        &self,
        origin: &str,
        options_json: &str,
    ) -> Result<String, JsError> {
        let parsed = parse_origin(origin)?;
        let sign = passkey::Signing::from_options(options_json, Some(&parsed))
            .map_err(|r| JsError::new(&format!("passkey refused: {r:?}")))?;
        let found = self
            .inner
            .passkeys_for(&sign.rp_id, &sign.allowed)
            .map_err(to_js_err)?;
        to_json(&PasskeyGetChoicesDto {
            rp_id: sign.rp_id,
            user_verification_required: sign.user_verification
                == passkey::UserVerification::Required,
            passkeys: found
                .into_iter()
                .map(|f| PasskeyOptionDto {
                    item_id: f.item_id,
                    title: f.title,
                    credential_id: f.passkey.credential_id,
                    user_name: f.passkey.user_name,
                    user_display_name: f.passkey.user_display_name,
                })
                .collect(),
        })
    }

    pub fn approve_passkey_get_json(
        &mut self,
        origin: &str,
        options_json: &str,
        item_id: &str,
        credential_id: &str,
        verified: bool,
    ) -> Result<String, JsError> {
        let parsed = parse_origin(origin)?;
        let sign = passkey::Signing::from_options(options_json, Some(&parsed))
            .map_err(|r| JsError::new(&format!("passkey refused: {r:?}")))?;
        let client_data =
            passkey::client_data(passkey::Ceremony::Get, &sign.challenge, &parsed.to_string());
        let hash = passkey::client_data_hash(&client_data);
        let assertion = self
            .inner
            .sign_with_passkey(
                item_id,
                credential_id,
                &sign.rp_id,
                &hash,
                sign.user_verification,
                verified,
                now_unix(),
            )
            .map_err(to_js_err)?;
        Ok(assertion.response_json(&client_data))
    }

    // -------------------------------------------------------------------------
    // Backup, import, export, and encrypted network state
    // -------------------------------------------------------------------------

    /// Exports an encrypted `.osmbackup` v4 byte payload interoperable with Desktop.
    pub fn export_backup(&self) -> Result<Vec<u8>, JsError> {
        let bytes = self.inner.export_backup_bytes().map_err(to_js_err)?;
        Ok(bytes.to_vec())
    }

    /// Verifies `password` and exports FIDO CXF 1.0 JSON together with counts.
    pub fn export_fido_cxf(
        &self,
        password: &str,
        include_passkeys: bool,
    ) -> Result<String, JsError> {
        let (bytes, summary) = self
            .inner
            .export_fido_cxf_bytes(password, now_unix(), CxfExportOptions { include_passkeys })
            .map_err(to_js_err)?;
        let json = String::from_utf8(bytes.to_vec()).map_err(to_js_err)?;
        #[derive(Serialize)]
        struct Out {
            json: String,
            summary: osm_vault_core::CxfExportSummary,
        }
        to_json(&Out { json, summary })
    }

    pub fn preview_import_json(&mut self, format: &str, bytes: &[u8]) -> Result<String, JsError> {
        if !self.inner.is_unlocked() {
            return Err(JsError::new("vault is locked"));
        }
        let fmt = parse_import_format(format)?;
        let preview = preview_import(fmt, bytes).map_err(to_js_err)?;
        let dto = ImportPreviewDto {
            item_count: preview.items().len(),
            warnings: preview
                .warnings()
                .iter()
                .map(|w| ImportWarningDto {
                    row: w.row,
                    message: w.message.clone(),
                })
                .collect(),
        };
        self.pending_import = Some(preview);
        to_json(&dto)
    }

    pub fn confirm_import(&mut self) -> Result<usize, JsError> {
        let preview = self
            .pending_import
            .take()
            .ok_or_else(|| JsError::new("no pending import preview"))?;
        let added = self
            .inner
            .confirm_import(preview, now_unix())
            .map_err(to_js_err)?;
        Ok(added.len())
    }

    pub fn cancel_import(&mut self) {
        self.pending_import = None;
    }

    /// Non-secret summary of non-voting Raft learner enrollment (unlocked-only).
    pub fn learner_sync_overview_json(&self) -> Result<String, JsError> {
        let overview = learner_sync_overview(&self.inner).map_err(to_js_err)?;
        to_json(&overview)
    }

    /// Updates the stored relay WebSocket URL inside `encrypted_network_state`
    /// while unlocked (e.g., if a self-hosted relay changes domain).
    pub fn set_learner_relay_ws_url(&mut self, relay_ws_url: &str) -> Result<(), JsError> {
        let url = relay_ws_url.trim();
        if !is_valid_relay_ws_url(url) {
            return Err(JsError::new(
                "invalid relay WebSocket URL (use wss:// or local ws://127.0.0.1)",
            ));
        }
        let mut net = LearnerNetworkState::open_from(&self.inner)
            .map_err(to_js_err)?
            .ok_or_else(|| JsError::new("standalone vault is not enrolled for sync"))?;
        net.relay_ws_url = url.to_owned();
        net.seal_into(&mut self.inner).map_err(to_js_err)
    }
}

/// Batch of outbound opaque WebSocket actions emitted by sans-IO learner
/// drivers. Carries only encrypted TLS/relay ciphertext frames — no secrets.
#[wasm_bindgen]
pub struct WasmActionBatch {
    actions: Vec<SessionAction>,
}

#[wasm_bindgen]
impl WasmActionBatch {
    pub fn len(&self) -> usize {
        self.actions.len()
    }

    pub fn is_empty(&self) -> bool {
        self.actions.is_empty()
    }

    pub fn kind(&self, idx: usize) -> String {
        match self.actions.get(idx) {
            Some(SessionAction::OpenSocket { .. }) => "open".to_owned(),
            Some(SessionAction::SendBytes { .. }) => "send".to_owned(),
            Some(SessionAction::CloseSocket { .. }) => "close".to_owned(),
            None => String::new(),
        }
    }

    pub fn socket_id(&self, idx: usize) -> u32 {
        match self.actions.get(idx) {
            Some(
                SessionAction::OpenSocket { socket_id, .. }
                | SessionAction::SendBytes { socket_id, .. }
                | SessionAction::CloseSocket { socket_id },
            ) => *socket_id,
            None => 0,
        }
    }

    pub fn bytes(&self, idx: usize) -> Vec<u8> {
        match self.actions.get(idx) {
            Some(SessionAction::OpenSocket { initial_bytes, .. }) => initial_bytes.clone(),
            Some(SessionAction::SendBytes { bytes, .. }) => bytes.clone(),
            Some(SessionAction::CloseSocket { .. }) | None => Vec::new(),
        }
    }
}

/// Sans-IO Pairing Wire v3 + non-voting Raft learner join session over
/// `osm-relay --ws-listen`. All cryptographic secrets stay inside WASM.
#[wasm_bindgen]
pub struct WasmLearnerJoinSession {
    driver: LearnerJoinDriver,
    initial_actions: Vec<SessionAction>,
}

#[wasm_bindgen]
impl WasmLearnerJoinSession {
    /// Starts a non-voting learner join from an `OSM-PAIR1-` v2 away
    /// invitation and the relay's WebSocket URL (`wss://.../osm-relay`).
    pub fn start(
        invitation_code: &str,
        relay_ws_url: &str,
    ) -> Result<WasmLearnerJoinSession, JsError> {
        let (driver, initial_actions) =
            LearnerJoinDriver::start(invitation_code, relay_ws_url, now_unix())
                .map_err(to_js_err)?;
        Ok(Self {
            driver,
            initial_actions,
        })
    }

    pub fn relay_ws_url(&self) -> String {
        self.driver.relay_ws_url().to_owned()
    }

    pub fn take_initial_actions(&mut self) -> WasmActionBatch {
        WasmActionBatch {
            actions: std::mem::take(&mut self.initial_actions),
        }
    }

    pub fn on_socket_bytes(
        &mut self,
        socket_id: u32,
        bytes: &[u8],
    ) -> Result<WasmActionBatch, JsError> {
        let actions = self
            .driver
            .on_socket_bytes(socket_id, bytes)
            .map_err(to_js_err)?;
        Ok(WasmActionBatch { actions })
    }

    pub fn on_socket_closed(&mut self, socket_id: u32) {
        self.driver.on_socket_closed(socket_id);
    }

    pub fn ping_relay(&mut self) -> Result<WasmActionBatch, JsError> {
        let actions = self.driver.ping_relay().map_err(to_js_err)?;
        Ok(WasmActionBatch { actions })
    }

    pub fn confirm_sas(&mut self) -> Result<(), JsError> {
        self.driver.confirm_sas().map_err(to_js_err)
    }

    pub fn status_json(&self) -> Result<String, JsError> {
        to_json(&self.driver.status())
    }

    /// Finalizes enrollment once `status_json().readyToFinish` is true, creating
    /// the unlocked `WasmStandaloneVault` with encrypted learner state sealed
    /// inside `OSM-SV1`.
    pub fn finish(&mut self, password: &str) -> Result<WasmStandaloneVault, JsError> {
        let inner = self
            .driver
            .finish(password, now_unix())
            .map_err(to_js_err)?;
        Ok(WasmStandaloneVault {
            inner,
            pending_import: None,
        })
    }

    pub fn close_all(&mut self) -> WasmActionBatch {
        WasmActionBatch {
            actions: self.driver.close_all(),
        }
    }
}

/// Sans-IO unlocked-only Raft learner control + Sync v2 session over
/// `osm-relay --ws-listen`. Immediately close all sockets and `.free()` on
/// lock, idle timeout, or tab close.
#[wasm_bindgen]
pub struct WasmLearnerSyncSession {
    driver: LearnerSyncDriver,
    initial_actions: Vec<SessionAction>,
}

#[wasm_bindgen]
impl WasmLearnerSyncSession {
    pub fn start(vault: &WasmStandaloneVault) -> Result<WasmLearnerSyncSession, JsError> {
        let (driver, initial_actions) =
            LearnerSyncDriver::start(&vault.inner).map_err(to_js_err)?;
        Ok(Self {
            driver,
            initial_actions,
        })
    }

    pub fn relay_ws_url(&self) -> String {
        self.driver.relay_ws_url().to_owned()
    }

    pub fn take_initial_actions(&mut self) -> WasmActionBatch {
        WasmActionBatch {
            actions: std::mem::take(&mut self.initial_actions),
        }
    }

    pub fn dial_peers(
        &mut self,
        vault: &mut WasmStandaloneVault,
    ) -> Result<WasmActionBatch, JsError> {
        let actions = self
            .driver
            .dial_peers(&mut vault.inner)
            .map_err(to_js_err)?;
        Ok(WasmActionBatch { actions })
    }

    pub fn on_socket_bytes(
        &mut self,
        vault: &mut WasmStandaloneVault,
        socket_id: u32,
        bytes: &[u8],
    ) -> Result<WasmActionBatch, JsError> {
        let actions = self
            .driver
            .on_socket_bytes(&mut vault.inner, socket_id, bytes)
            .map_err(to_js_err)?;
        Ok(WasmActionBatch { actions })
    }

    pub fn on_socket_closed(&mut self, socket_id: u32) {
        self.driver.on_socket_closed(socket_id);
    }

    pub fn status_json(&self) -> Result<String, JsError> {
        to_json(&self.driver.status())
    }

    pub fn save_state(&mut self, vault: &mut WasmStandaloneVault) -> Result<(), JsError> {
        self.driver
            .save_state(&mut vault.inner, now_unix())
            .map_err(to_js_err)
    }

    pub fn close_all(&mut self) -> WasmActionBatch {
        WasmActionBatch {
            actions: self.driver.close_all(),
        }
    }
}

#[derive(Deserialize)]
struct PasswordPolicyDto {
    length: usize,
    lowercase: bool,
    uppercase: bool,
    digits: bool,
    symbols: bool,
    #[serde(default, alias = "avoidLookAlike")]
    avoid_look_alike: bool,
}

#[derive(Deserialize)]
struct PassphrasePolicyDto {
    words: usize,
    separator: String,
    capitalize: bool,
    #[serde(default, alias = "includeNumber")]
    include_number: bool,
}

/// Generates a random password from a JSON password policy.
#[wasm_bindgen]
pub fn generate_password_json(policy_json: &str) -> Result<String, JsError> {
    let dto: PasswordPolicyDto = serde_json::from_str(policy_json).map_err(to_js_err)?;
    let policy = PasswordPolicy {
        length: dto.length,
        lowercase: dto.lowercase,
        uppercase: dto.uppercase,
        digits: dto.digits,
        symbols: dto.symbols,
        avoid_look_alike: dto.avoid_look_alike,
    };
    osm_vault_core::generate_password(&policy).map_err(to_js_err)
}

/// Generates a random multi-word passphrase from a JSON passphrase policy.
#[wasm_bindgen]
pub fn generate_passphrase_json(policy_json: &str) -> Result<String, JsError> {
    let dto: PassphrasePolicyDto = serde_json::from_str(policy_json).map_err(to_js_err)?;
    let policy = PassphrasePolicy {
        words: dto.words,
        separator: dto.separator,
        capitalize: dto.capitalize,
        include_number: dto.include_number,
    };
    osm_vault_core::generate_passphrase(&policy).map_err(to_js_err)
}

/// Generates `len` cryptographically secure random bytes (1..=1024).
#[wasm_bindgen]
pub fn random_bytes(len: usize) -> Result<Vec<u8>, JsError> {
    if len == 0 || len > 1024 {
        return Err(JsError::new("length must be between 1 and 1024"));
    }
    let mut out = vec![0_u8; len];
    getrandom::fill(&mut out).map_err(to_js_err)?;
    Ok(out)
}

/// Current WebAssembly linear memory size in bytes (`0` on native targets).
/// Used to verify zero `memory.grow()` during secret operations.
#[wasm_bindgen]
pub fn wasm_linear_memory_bytes() -> u64 {
    #[cfg(target_arch = "wasm32")]
    {
        (core::arch::wasm32::memory_size(0) as u64) * 65_536
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        0
    }
}
