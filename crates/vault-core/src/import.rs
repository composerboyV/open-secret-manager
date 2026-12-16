// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
use std::collections::{BTreeMap, HashMap};

use base64ct::{Base64UrlUnpadded, Encoding};
use serde::Deserialize;
use serde_json::Value;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    card, crypto::random_array, passkey, Error, ImportFormat, ImportPreview, ImportWarning, Item,
    ItemKind, Passkey, Result,
};

const MAX_IMPORT_BYTES: usize = 128 * 1024 * 1024;
/// More entries than any export of a person's logins has; a file with more
/// is some other file.
const MAX_IMPORT_ITEMS: usize = 100_000;

pub fn preview_import(format: ImportFormat, bytes: &[u8]) -> Result<ImportPreview> {
    if bytes.len() > MAX_IMPORT_BYTES {
        return Err(Error::InvalidImport("input is too large".into()));
    }
    let (items, warnings) = match format {
        ImportFormat::BitwardenJson => parse_bitwarden(bytes)?,
        ImportFormat::FidoCxfJson => parse_fido_cxf(bytes)?,
        ImportFormat::ProtonPassJson => parse_proton_pass_json(bytes)?,
        ImportFormat::ProtonPassCsv => parse_proton_pass_csv(bytes)?,
        ImportFormat::ChromeCsv => parse_csv(bytes, CsvFlavor::Chrome)?,
        ImportFormat::FirefoxCsv => parse_csv(bytes, CsvFlavor::Firefox)?,
        ImportFormat::KeePassXcCsv => parse_csv(bytes, CsvFlavor::KeePassXc)?,
        ImportFormat::OnePasswordCsv => parse_csv(bytes, CsvFlavor::OnePassword)?,
    };
    if items.is_empty() {
        return Err(Error::InvalidImport("no valid entries found".into()));
    }
    if items.len() > MAX_IMPORT_ITEMS {
        return Err(too_many());
    }
    Ok(ImportPreview {
        items,
        warnings,
        confirmation_id: random_array(),
        attachments: Vec::new(),
    })
}

struct BitwardenExport {
    items: Vec<BitwardenItem>,
}

struct BoundedItemsSeed<'a> {
    too_many: &'a mut bool,
}

impl<'de> serde::de::DeserializeSeed<'de> for BoundedItemsSeed<'_> {
    type Value = Vec<BitwardenItem>;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<Self::Value, D::Error> {
        struct ItemsVisitor<'a> {
            too_many: &'a mut bool,
        }

        impl<'de> serde::de::Visitor<'de> for ItemsVisitor<'_> {
            type Value = Vec<BitwardenItem>;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a sequence of Bitwarden items")
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut items =
                    Vec::with_capacity(seq.size_hint().unwrap_or(0).min(MAX_IMPORT_ITEMS));
                while let Some(item) = seq.next_element::<BitwardenItem>()? {
                    if items.len() >= MAX_IMPORT_ITEMS {
                        *self.too_many = true;
                        return Err(serde::de::Error::custom("too many items"));
                    }
                    items.push(item);
                }
                Ok(items)
            }
        }

        deserializer.deserialize_seq(ItemsVisitor {
            too_many: self.too_many,
        })
    }
}

struct BoundedExportSeed<'a> {
    too_many: &'a mut bool,
}

impl<'de> serde::de::DeserializeSeed<'de> for BoundedExportSeed<'_> {
    type Value = BitwardenExport;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<Self::Value, D::Error> {
        struct ExportVisitor<'a> {
            too_many: &'a mut bool,
        }

        impl<'de> serde::de::Visitor<'de> for ExportVisitor<'_> {
            type Value = BitwardenExport;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a Bitwarden JSON export object")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut items: Option<Vec<BitwardenItem>> = None;
                while let Some(key) = map.next_key::<String>()? {
                    if key == "items" {
                        if items.is_some() {
                            return Err(serde::de::Error::duplicate_field("items"));
                        }
                        items = Some(map.next_value_seed(BoundedItemsSeed {
                            too_many: self.too_many,
                        })?);
                    } else {
                        let _ = map.next_value::<serde::de::IgnoredAny>()?;
                    }
                }
                Ok(BitwardenExport {
                    items: items.unwrap_or_default(),
                })
            }
        }

        deserializer.deserialize_map(ExportVisitor {
            too_many: self.too_many,
        })
    }
}

#[derive(Deserialize)]
struct BitwardenItem {
    #[serde(rename = "type")]
    item_type: u8,
    #[serde(default)]
    name: String,
    #[serde(default)]
    notes: String,
    #[serde(default)]
    favorite: bool,
    login: Option<BitwardenLogin>,
    #[serde(default)]
    fields: Vec<BitwardenField>,
    card: Option<BTreeMap<String, Value>>,
    identity: Option<BTreeMap<String, Value>>,
}

#[derive(Deserialize)]
struct BitwardenLogin {
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
    totp: Option<String>,
    #[serde(default)]
    uris: Vec<BitwardenUri>,
    #[serde(default, rename = "fido2Credentials")]
    passkeys: Option<Vec<BitwardenPasskey>>,
}

/// A passkey as Bitwarden exports one: every value text.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BitwardenPasskey {
    /// A GUID, for its 16 bytes, or `b64.` and the bytes in base64url.
    credential_id: Option<String>,
    key_type: Option<String>,
    key_algorithm: Option<String>,
    key_curve: Option<String>,
    /// PKCS #8, in base64url.
    key_value: Option<String>,
    rp_id: Option<String>,
    user_handle: Option<String>,
    user_name: Option<String>,
    user_display_name: Option<String>,
    counter: Option<String>,
    creation_date: Option<String>,
}

impl BitwardenPasskey {
    /// The passkey, if it is one this app can use and keep.
    fn passkey(&self) -> Option<Passkey> {
        if self.key_type.as_deref().unwrap_or("public-key") != "public-key"
            || self.key_algorithm.as_deref() != Some("ECDSA")
            || self.key_curve.as_deref() != Some("P-256")
        {
            return None;
        }
        let id = self.credential_id.as_deref()?;
        let credential_id = match id.strip_prefix("b64.") {
            Some(encoded) => decoded(encoded)?,
            None => guid_bytes(id)?,
        };
        let key = Zeroizing::new(decoded(self.key_value.as_deref()?)?);
        passkey::imported(
            &credential_id,
            self.rp_id.as_deref()?,
            &decoded(self.user_handle.as_deref()?)?,
            self.user_name.as_deref().unwrap_or_default(),
            self.user_display_name.as_deref().unwrap_or_default(),
            &key,
            self.creation_date
                .as_deref()
                .and_then(seconds_of)
                .unwrap_or_default(),
            self.counter
                .as_deref()
                .and_then(|counter| counter.trim().parse().ok())
                .unwrap_or_default(),
        )
    }
}

impl Drop for BitwardenPasskey {
    fn drop(&mut self) {
        self.credential_id.zeroize();
        self.key_value.zeroize();
        self.rp_id.zeroize();
        self.user_handle.zeroize();
        self.user_name.zeroize();
        self.user_display_name.zeroize();
    }
}

/// Bytes in base64url, or in base64, padded or not.
fn decoded(text: &str) -> Option<Vec<u8>> {
    let text: Zeroizing<String> = Zeroizing::new(
        text.trim_end_matches('=')
            .chars()
            .map(|char| match char {
                '+' => '-',
                '/' => '_',
                other => other,
            })
            .collect(),
    );
    Base64UrlUnpadded::decode_vec(&text).ok()
}

/// The 16 bytes of a GUID, in the order it is written.
fn guid_bytes(guid: &str) -> Option<Vec<u8>> {
    let hyphens = [8, 13, 18, 23];
    if guid.len() != 36
        || !guid.char_indices().all(|(at, char)| {
            if hyphens.contains(&at) {
                char == '-'
            } else {
                char.is_ascii_hexdigit()
            }
        })
    {
        return None;
    }
    let digits = guid.replace('-', "");
    (0..32)
        .step_by(2)
        .map(|at| u8::from_str_radix(&digits[at..at + 2], 16).ok())
        .collect()
}

/// Seconds since 1970 of a time as an export writes it,
/// `2024-01-31T10:05:33.123Z`; `None` for any other form.
fn seconds_of(time: &str) -> Option<u64> {
    let (date, clock) = time.strip_suffix('Z')?.split_once('T')?;
    let numbers = |text: &str, separator| {
        let parts = text
            .split(separator)
            .map(|part| {
                (!part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
                    .then(|| part.parse::<i64>().ok())
                    .flatten()
            })
            .collect::<Option<Vec<_>>>()?;
        <[i64; 3]>::try_from(parts).ok()
    };
    let [year, month, day] = numbers(date, '-')?;
    let [hour, minute, second] = numbers(clock.split('.').next()?, ':')?;
    if !(1970..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=60).contains(&second)
    {
        return None;
    }
    // Days since 1970 of a date in the Gregorian calendar.
    let year = if month <= 2 {
        year.checked_sub(1)?
    } else {
        year
    };
    let era = year.div_euclid(400);
    let of_era = year.checked_sub(era.checked_mul(400)?)?;
    let of_year = (153_i64.checked_mul((month + 9) % 12)? + 2) / 5 + day - 1;
    let days = era
        .checked_mul(146_097)?
        .checked_add(of_era.checked_mul(365)?)?
        .checked_add(of_era / 4)?
        .checked_sub(of_era / 100)?
        .checked_add(of_year)?
        .checked_sub(719_468)?;
    let seconds = days
        .checked_mul(86_400)?
        .checked_add(hour.checked_mul(3_600)?)?
        .checked_add(minute.checked_mul(60)?)?
        .checked_add(second)?;
    u64::try_from(seconds).ok()
}

#[derive(Deserialize)]
struct BitwardenUri {
    #[serde(default)]
    uri: String,
}

#[derive(Deserialize)]
struct BitwardenField {
    name: Option<String>,
    value: Option<String>,
}

// What an export holds is wiped once it has been read: values moved into
// items leave empty strings behind, and anything skipped is not left in
// freed memory. The file's own bytes belong to the caller.
impl Drop for BitwardenItem {
    fn drop(&mut self) {
        self.name.zeroize();
        self.notes.zeroize();
        for values in [&mut self.card, &mut self.identity].into_iter().flatten() {
            values.values_mut().for_each(wipe);
        }
    }
}

impl Drop for BitwardenLogin {
    fn drop(&mut self) {
        self.username.zeroize();
        self.password.zeroize();
        self.totp.zeroize();
        for uri in &mut self.uris {
            uri.uri.zeroize();
        }
    }
}

impl Drop for BitwardenField {
    fn drop(&mut self) {
        self.name.zeroize();
        self.value.zeroize();
    }
}

/// Wipes the strings inside a JSON value.
fn wipe(value: &mut Value) {
    match value {
        Value::String(text) => text.zeroize(),
        Value::Array(values) => values.iter_mut().for_each(wipe),
        Value::Object(fields) => fields.values_mut().for_each(wipe),
        _ => {}
    }
}

fn too_many() -> Error {
    Error::InvalidImport(format!("more than {MAX_IMPORT_ITEMS} entries"))
}

fn parse_bitwarden(bytes: &[u8]) -> Result<(Vec<Item>, Vec<ImportWarning>)> {
    // Where the file stops being a Bitwarden export, and nothing of what it
    // says there: the parser's own message quotes the value it met, which
    // can be a password.
    let mut too_many_flag = false;
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let parsed = serde::de::DeserializeSeed::deserialize(
        BoundedExportSeed {
            too_many: &mut too_many_flag,
        },
        &mut deserializer,
    )
    .and_then(|value| {
        deserializer.end()?;
        Ok(value)
    });
    let mut export = match parsed {
        Ok(export) => export,
        Err(_) if too_many_flag => return Err(too_many()),
        Err(error) => {
            return Err(Error::InvalidImport(format!(
                "not a Bitwarden JSON export (line {}, column {})",
                error.line(),
                error.column()
            )));
        }
    };
    if export.items.len() > MAX_IMPORT_ITEMS {
        return Err(too_many());
    }
    let mut items = Vec::with_capacity(export.items.len());
    let mut warnings = Vec::new();
    for (index, mut source) in std::mem::take(&mut export.items).into_iter().enumerate() {
        let row = index + 1;
        let kind = match source.item_type {
            1 => ItemKind::Login,
            2 => ItemKind::SecureNote,
            3 => ItemKind::Card,
            4 => ItemKind::Identity,
            other => {
                warnings.push(ImportWarning {
                    row,
                    message: format!("unsupported Bitwarden item type {other}; skipped"),
                });
                continue;
            }
        };
        if source.name.trim().is_empty() {
            warnings.push(ImportWarning {
                row,
                message: "empty title; skipped".into(),
            });
            continue;
        }
        // Values are taken out, not copied, so that what is wiped when the
        // parsed export is dropped is what was not used.
        let mut custom_fields = BTreeMap::new();
        for field in &mut source.fields {
            if let (Some(name), Some(value)) = (field.name.take(), field.value.take()) {
                if !name.is_empty() {
                    custom_fields.insert(name, value);
                }
            }
        }
        flatten_values(&mut custom_fields, source.card.as_mut());
        flatten_values(&mut custom_fields, source.identity.as_mut());
        let (username, password, url, totp_secret) = source
            .login
            .as_mut()
            .map(|login| {
                (
                    std::mem::take(&mut login.username),
                    std::mem::take(&mut login.password),
                    login
                        .uris
                        .iter_mut()
                        .find(|uri| !uri.uri.is_empty())
                        .map(|uri| std::mem::take(&mut uri.uri))
                        .unwrap_or_default(),
                    login.totp.take().filter(|value| !value.trim().is_empty()),
                )
            })
            .unwrap_or_default();
        if !url.is_empty() && url::Url::parse(&url).is_err() {
            warnings.push(ImportWarning {
                row,
                message: "URL is not absolute; imported unchanged".into(),
            });
        }
        let mut passkeys = Vec::new();
        let mut left = 0;
        let exported = source
            .login
            .as_ref()
            .and_then(|login| login.passkeys.as_ref());
        for exported in exported.into_iter().flatten() {
            match exported.passkey() {
                Some(passkey)
                    if kind == ItemKind::Login
                        && passkeys.len() < passkey::MAX_PASSKEYS
                        && !passkeys.iter().any(|kept: &Passkey| {
                            kept.rp_id == passkey.rp_id
                                && kept.credential_id == passkey.credential_id
                        }) =>
                {
                    passkeys.push(passkey)
                }
                _ => left += 1,
            }
        }
        if left > 0 {
            warnings.push(ImportWarning {
                row,
                message: format!(
                    "{left} passkey{} not imported: this app takes P-256 keys for a site's domain, \
                     at most {} on a login",
                    if left == 1 { " was" } else { "s were" },
                    passkey::MAX_PASSKEYS
                ),
            });
        }
        items.push(Item {
            id: crate::crypto::new_uuid_v4(),
            title: std::mem::take(&mut source.name),
            kind,
            username,
            password,
            url,
            notes: std::mem::take(&mut source.notes),
            totp_secret,
            custom_fields,
            tags: Vec::new(),
            favorite: source.favorite,
            passkeys,
            attachments: Vec::new(),
            ssh_key: None,
            unknown_fields: BTreeMap::new(),
        });
    }
    Ok((items, warnings))
}

/// A Bitwarden card or identity field's name as the owner reads it; one
/// this build does not know keeps the export's own.
fn readable(name: &str) -> String {
    match name {
        "cardholderName" => card::CARDHOLDER,
        "brand" => card::BRAND,
        "number" => card::NUMBER,
        "expMonth" => card::EXPIRY_MONTH,
        "expYear" => card::EXPIRY_YEAR,
        "code" => card::SECURITY_CODE,
        "title" => crate::identity::TITLE,
        "firstName" => crate::identity::FIRST_NAME,
        "middleName" => crate::identity::MIDDLE_NAME,
        "lastName" => crate::identity::LAST_NAME,
        "address1" => crate::identity::ADDRESS_1,
        "address2" => crate::identity::ADDRESS_2,
        "address3" => crate::identity::ADDRESS_3,
        "city" => crate::identity::CITY,
        "state" => crate::identity::STATE,
        "postalCode" => crate::identity::POSTAL_CODE,
        "country" => crate::identity::COUNTRY,
        "company" => crate::identity::COMPANY,
        "email" => crate::identity::EMAIL,
        "phone" => crate::identity::PHONE,
        "ssn" => crate::identity::SSN,
        "username" => "Username",
        "passportNumber" => crate::identity::PASSPORT_NUMBER,
        "licenseNumber" => crate::identity::LICENSE_NUMBER,
        other => other,
    }
    .to_owned()
}

fn flatten_values(
    target: &mut BTreeMap<String, String>,
    values: Option<&mut BTreeMap<String, Value>>,
) {
    for (name, value) in values.into_iter().flatten() {
        let string = match value {
            Value::String(value) => std::mem::take(value),
            Value::Number(value) => value.to_string(),
            Value::Bool(value) => value.to_string(),
            _ => continue,
        };
        match target.entry(readable(name)) {
            std::collections::btree_map::Entry::Vacant(slot) if !string.is_empty() => {
                slot.insert(string);
            }
            // Not used: a field of that name is there already.
            _ => {
                let mut string = string;
                string.zeroize();
            }
        }
    }
}

#[derive(Clone, Copy)]
enum CsvFlavor {
    Chrome,
    Firefox,
    KeePassXc,
    OnePassword,
}

fn parse_csv(bytes: &[u8], flavor: CsvFlavor) -> Result<(Vec<Item>, Vec<ImportWarning>)> {
    // Header names are normalized below; field values, especially passwords,
    // must retain leading/trailing whitespace exactly as exported.
    let mut reader = csv::ReaderBuilder::new()
        .flexible(true)
        .trim(csv::Trim::None)
        .from_reader(bytes);
    let headers = reader.headers()?.clone();
    let indices: HashMap<String, usize> = headers
        .iter()
        .enumerate()
        .map(|(index, name)| {
            (
                name.trim_start_matches('\u{feff}')
                    .trim()
                    .to_ascii_lowercase(),
                index,
            )
        })
        .collect();
    let url_key = match flavor {
        CsvFlavor::OnePassword
            if !indices.contains_key("url") && indices.contains_key("website") =>
        {
            "website"
        }
        _ => "url",
    };
    require_header(&indices, url_key)?;
    require_header(&indices, "username")?;
    require_header(&indices, "password")?;
    let mut items = Vec::new();
    let mut warnings = Vec::new();
    for (offset, record) in reader.records().enumerate() {
        let row = offset + 2;
        let record = record?;
        if record.iter().all(|cell| cell.trim().is_empty()) {
            continue;
        }
        if items.len() >= MAX_IMPORT_ITEMS {
            return Err(too_many());
        }
        let kind = match flavor {
            CsvFlavor::OnePassword => {
                let raw_type = field(&record, &indices, "type");
                let normalized = raw_type.trim();
                if normalized.is_empty() || normalized.eq_ignore_ascii_case("login") {
                    ItemKind::Login
                } else if normalized.eq_ignore_ascii_case("secure note") {
                    ItemKind::SecureNote
                } else {
                    warnings.push(ImportWarning {
                        row,
                        message: "unsupported 1Password entry type; skipped".into(),
                    });
                    continue;
                }
            }
            _ => ItemKind::Login,
        };
        let url = field(&record, &indices, url_key);
        let username = field(&record, &indices, "username");
        let password = field(&record, &indices, "password");
        let title_key = match flavor {
            CsvFlavor::KeePassXc | CsvFlavor::OnePassword => "title",
            CsvFlavor::Chrome | CsvFlavor::Firefox => "name",
        };
        let mut title = field(&record, &indices, title_key);
        // An item needs a title that is more than blanks.
        if title.trim().is_empty() {
            title = if !url.trim().is_empty() {
                url.clone()
            } else if !username.trim().is_empty() {
                username.clone()
            } else {
                format!("Imported login {row}")
            };
            warnings.push(ImportWarning {
                row,
                message: "missing title; generated one".into(),
            });
        }
        if !url.is_empty() && url::Url::parse(&url).is_err() {
            warnings.push(ImportWarning {
                row,
                message: "URL is not absolute; imported unchanged".into(),
            });
        }
        let notes = match flavor {
            CsvFlavor::Chrome => field(&record, &indices, "note"),
            CsvFlavor::Firefox => {
                let realm = field(&record, &indices, "httprealm");
                let origin = field(&record, &indices, "formactionorigin");
                [
                    (!realm.is_empty()).then(|| format!("HTTP realm: {realm}")),
                    (!origin.is_empty()).then(|| format!("Form action: {origin}")),
                ]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
                .join("\n")
            }
            CsvFlavor::KeePassXc | CsvFlavor::OnePassword => field(&record, &indices, "notes"),
        };
        let totp_secret = if kind == ItemKind::Login {
            let raw = match flavor {
                CsvFlavor::KeePassXc => field(&record, &indices, "totp"),
                CsvFlavor::OnePassword => {
                    let otpauth = field(&record, &indices, "otpauth");
                    if !otpauth.trim().is_empty() {
                        otpauth
                    } else {
                        field(&record, &indices, "one-time password")
                    }
                }
                CsvFlavor::Chrome | CsvFlavor::Firefox => String::new(),
            };
            let trimmed = raw.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_owned())
        } else {
            None
        };
        let favorite = match flavor {
            CsvFlavor::OnePassword => {
                let raw = field(&record, &indices, "favorite");
                matches!(
                    raw.trim().to_ascii_lowercase().as_str(),
                    "true" | "1" | "yes"
                )
            }
            _ => false,
        };
        let mut raw_tags = Vec::new();
        match flavor {
            CsvFlavor::KeePassXc => {
                let raw_group = field(&record, &indices, "group");
                let trimmed = raw_group.trim();
                let stripped = trimmed
                    .strip_prefix("Root/")
                    .or_else(|| trimmed.strip_prefix("root/"))
                    .unwrap_or(trimmed);
                if !stripped.is_empty() && !stripped.eq_ignore_ascii_case("root") {
                    raw_tags.push(stripped.to_owned());
                }
            }
            CsvFlavor::OnePassword => {
                let tags_cell = field(&record, &indices, "tags");
                for part in tags_cell.split([';', ',']) {
                    raw_tags.push(part.to_owned());
                }
            }
            CsvFlavor::Chrome | CsvFlavor::Firefox => {}
        }
        let tags = crate::normalize_tags(raw_tags);
        items.push(Item {
            id: crate::crypto::new_uuid_v4(),
            title,
            kind,
            username: if kind == ItemKind::Login {
                username
            } else {
                String::new()
            },
            password: if kind == ItemKind::Login {
                password
            } else {
                String::new()
            },
            url: if kind == ItemKind::Login {
                url
            } else {
                String::new()
            },
            notes,
            totp_secret,
            custom_fields: BTreeMap::new(),
            tags,
            favorite,
            passkeys: Vec::new(),
            attachments: Vec::new(),
            ssh_key: None,
            unknown_fields: BTreeMap::new(),
        });
    }
    Ok((items, warnings))
}

fn require_header(indices: &HashMap<String, usize>, name: &str) -> Result<()> {
    if indices.contains_key(name) {
        Ok(())
    } else {
        Err(Error::InvalidImport(format!(
            "missing required column {name}"
        )))
    }
}

fn field(record: &csv::StringRecord, indices: &HashMap<String, usize>, name: &str) -> String {
    indices
        .get(name)
        .and_then(|index| record.get(*index))
        .unwrap_or_default()
        .to_owned()
}

const MAX_CXF_ACCOUNTS: usize = 1024;
const MAX_CXF_COLLECTIONS: usize = 10_000;
const MAX_CXF_CREDENTIALS_PER_ITEM: usize = 256;

struct CxfExport {
    version_major: u32,
    accounts: Vec<CxfAccount>,
}

struct CxfAccount {
    collections: Vec<CxfCollection>,
    items: Vec<CxfItem>,
}

struct CxfCollection {
    title: String,
    item_ids: Vec<String>,
}

impl Drop for CxfCollection {
    fn drop(&mut self) {
        self.title.zeroize();
        for id in &mut self.item_ids {
            id.zeroize();
        }
    }
}

struct CxfItem {
    id: Option<String>,
    title: String,
    creation_at: Option<u64>,
    favorite: bool,
    tags: Vec<String>,
    scope_urls: Vec<String>,
    credentials: Vec<CxfCredential>,
}

impl Drop for CxfItem {
    fn drop(&mut self) {
        self.id.zeroize();
        self.title.zeroize();
        for tag in &mut self.tags {
            tag.zeroize();
        }
        for url in &mut self.scope_urls {
            url.zeroize();
        }
    }
}

#[derive(Default)]
struct CxfFieldValue {
    label: Option<String>,
    value: String,
}

impl Drop for CxfFieldValue {
    fn drop(&mut self) {
        self.label.zeroize();
        self.value.zeroize();
    }
}

impl<'de> Deserialize<'de> for CxfFieldValue {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        struct FieldVisitor;

        impl<'de> serde::de::Visitor<'de> for FieldVisitor {
            type Value = CxfFieldValue;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a CXF EditableField object or scalar value")
            }

            fn visit_str<E: serde::de::Error>(
                self,
                v: &str,
            ) -> std::result::Result<Self::Value, E> {
                Ok(CxfFieldValue {
                    label: None,
                    value: v.to_owned(),
                })
            }

            fn visit_string<E: serde::de::Error>(
                self,
                v: String,
            ) -> std::result::Result<Self::Value, E> {
                Ok(CxfFieldValue {
                    label: None,
                    value: v,
                })
            }

            fn visit_i64<E: serde::de::Error>(self, v: i64) -> std::result::Result<Self::Value, E> {
                Ok(CxfFieldValue {
                    label: None,
                    value: v.to_string(),
                })
            }

            fn visit_u64<E: serde::de::Error>(self, v: u64) -> std::result::Result<Self::Value, E> {
                Ok(CxfFieldValue {
                    label: None,
                    value: v.to_string(),
                })
            }

            fn visit_bool<E: serde::de::Error>(
                self,
                v: bool,
            ) -> std::result::Result<Self::Value, E> {
                Ok(CxfFieldValue {
                    label: None,
                    value: v.to_string(),
                })
            }

            fn visit_unit<E: serde::de::Error>(self) -> std::result::Result<Self::Value, E> {
                Ok(CxfFieldValue::default())
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut label: Option<String> = None;
                let mut value = String::new();
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "label" => {
                            label = map.next_value::<Option<String>>()?;
                        }
                        "value" => {
                            let scalar = map.next_value::<Option<CxfScalar>>()?;
                            if let Some(mut scalar) = scalar {
                                value = std::mem::take(&mut scalar.0);
                            }
                        }
                        _ => {
                            let _ = map.next_value::<serde::de::IgnoredAny>()?;
                        }
                    }
                }
                Ok(CxfFieldValue { label, value })
            }
        }

        deserializer.deserialize_any(FieldVisitor)
    }
}

struct CxfScalar(String);

impl Drop for CxfScalar {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl<'de> Deserialize<'de> for CxfScalar {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        struct ScalarVisitor;

        impl<'de> serde::de::Visitor<'de> for ScalarVisitor {
            type Value = CxfScalar;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a scalar value")
            }

            fn visit_str<E: serde::de::Error>(
                self,
                v: &str,
            ) -> std::result::Result<Self::Value, E> {
                Ok(CxfScalar(v.to_owned()))
            }

            fn visit_string<E: serde::de::Error>(
                self,
                v: String,
            ) -> std::result::Result<Self::Value, E> {
                Ok(CxfScalar(v))
            }

            fn visit_i64<E: serde::de::Error>(self, v: i64) -> std::result::Result<Self::Value, E> {
                Ok(CxfScalar(v.to_string()))
            }

            fn visit_u64<E: serde::de::Error>(self, v: u64) -> std::result::Result<Self::Value, E> {
                Ok(CxfScalar(v.to_string()))
            }

            fn visit_f64<E: serde::de::Error>(self, v: f64) -> std::result::Result<Self::Value, E> {
                Ok(CxfScalar(v.to_string()))
            }

            fn visit_bool<E: serde::de::Error>(
                self,
                v: bool,
            ) -> std::result::Result<Self::Value, E> {
                Ok(CxfScalar(v.to_string()))
            }

            fn visit_unit<E: serde::de::Error>(self) -> std::result::Result<Self::Value, E> {
                Ok(CxfScalar(String::new()))
            }
        }

        deserializer.deserialize_any(ScalarVisitor)
    }
}

struct CxfUint(Option<u64>);

impl<'de> Deserialize<'de> for CxfUint {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        struct UintVisitor;

        impl<'de> serde::de::Visitor<'de> for UintVisitor {
            type Value = CxfUint;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("an unsigned integer or numeric string")
            }

            fn visit_u64<E: serde::de::Error>(self, v: u64) -> std::result::Result<Self::Value, E> {
                Ok(CxfUint(Some(v)))
            }

            fn visit_i64<E: serde::de::Error>(self, v: i64) -> std::result::Result<Self::Value, E> {
                Ok(CxfUint(u64::try_from(v).ok()))
            }

            fn visit_str<E: serde::de::Error>(
                self,
                v: &str,
            ) -> std::result::Result<Self::Value, E> {
                Ok(CxfUint(v.trim().parse::<u64>().ok()))
            }

            fn visit_unit<E: serde::de::Error>(self) -> std::result::Result<Self::Value, E> {
                Ok(CxfUint(None))
            }
        }

        deserializer.deserialize_any(UintVisitor)
    }
}

struct CxfVersionMajor(u32);

impl<'de> Deserialize<'de> for CxfVersionMajor {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        struct VersionVisitor;

        impl<'de> serde::de::Visitor<'de> for VersionVisitor {
            type Value = CxfVersionMajor;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a CXF version object or major version integer")
            }

            fn visit_u64<E: serde::de::Error>(self, v: u64) -> std::result::Result<Self::Value, E> {
                u32::try_from(v)
                    .map(CxfVersionMajor)
                    .map_err(|_| E::custom("invalid CXF version"))
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut major: Option<u32> = None;
                while let Some(key) = map.next_key::<String>()? {
                    if key == "major" {
                        major = Some(map.next_value::<u32>()?);
                    } else {
                        let _ = map.next_value::<serde::de::IgnoredAny>()?;
                    }
                }
                major
                    .map(CxfVersionMajor)
                    .ok_or_else(|| serde::de::Error::missing_field("major"))
            }
        }

        deserializer.deserialize_any(VersionVisitor)
    }
}

struct CxfLinkedItem(Option<String>);

impl<'de> Deserialize<'de> for CxfLinkedItem {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        struct LinkedVisitor;

        impl<'de> serde::de::Visitor<'de> for LinkedVisitor {
            type Value = CxfLinkedItem;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("an item ID or linked item object")
            }

            fn visit_str<E: serde::de::Error>(
                self,
                v: &str,
            ) -> std::result::Result<Self::Value, E> {
                Ok(CxfLinkedItem((!v.is_empty()).then(|| v.to_owned())))
            }

            fn visit_string<E: serde::de::Error>(
                self,
                v: String,
            ) -> std::result::Result<Self::Value, E> {
                Ok(CxfLinkedItem((!v.is_empty()).then_some(v)))
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut item: Option<String> = None;
                while let Some(key) = map.next_key::<String>()? {
                    if key == "item" {
                        item = map.next_value::<Option<String>>()?;
                    } else {
                        let _ = map.next_value::<serde::de::IgnoredAny>()?;
                    }
                }
                Ok(CxfLinkedItem(item.filter(|id| !id.is_empty())))
            }
        }

        deserializer.deserialize_any(LinkedVisitor)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CxfCredential {
    #[serde(rename = "type", default)]
    kind: String,
    #[serde(default)]
    username: Option<CxfFieldValue>,
    #[serde(default)]
    user_name: Option<String>,
    #[serde(default)]
    password: Option<CxfFieldValue>,
    #[serde(default)]
    urls: Vec<String>,
    // Passkey fields
    #[serde(default)]
    credential_id: Option<String>,
    #[serde(default)]
    rp_id: Option<String>,
    #[serde(default)]
    user_display_name: Option<String>,
    #[serde(default)]
    user_handle: Option<String>,
    #[serde(default)]
    key: Option<String>,
    #[serde(default)]
    creation_date: Option<String>,
    #[serde(default)]
    creation_at: Option<CxfUint>,
    #[serde(default)]
    counter: Option<CxfUint>,
    #[serde(default)]
    sign_count: Option<CxfUint>,
    // TOTP fields
    #[serde(default)]
    secret: Option<CxfFieldValue>,
    #[serde(default)]
    period: Option<CxfUint>,
    #[serde(default)]
    digits: Option<CxfUint>,
    #[serde(default)]
    algorithm: Option<String>,
    // Note fields
    #[serde(default)]
    content: Option<CxfFieldValue>,
    // Credit card & document fields
    #[serde(default)]
    number: Option<CxfFieldValue>,
    #[serde(default)]
    full_name: Option<CxfFieldValue>,
    #[serde(default)]
    card_type: Option<CxfFieldValue>,
    #[serde(default)]
    verification_number: Option<CxfFieldValue>,
    #[serde(default)]
    expiry_date: Option<CxfFieldValue>,
    #[serde(default)]
    valid_from: Option<CxfFieldValue>,
    #[serde(default)]
    pin: Option<CxfFieldValue>,
    #[serde(default)]
    document_number: Option<CxfFieldValue>,
    // Person name & address fields
    #[serde(default)]
    title: Option<CxfFieldValue>,
    #[serde(default)]
    given_name: Option<CxfFieldValue>,
    #[serde(default)]
    middle_name: Option<CxfFieldValue>,
    #[serde(default)]
    surname: Option<CxfFieldValue>,
    #[serde(default)]
    organization: Option<CxfFieldValue>,
    #[serde(default)]
    street_address: Option<CxfFieldValue>,
    #[serde(default)]
    dependent_locality: Option<CxfFieldValue>,
    #[serde(default)]
    city: Option<CxfFieldValue>,
    #[serde(default)]
    territory: Option<CxfFieldValue>,
    #[serde(default)]
    postal_code: Option<CxfFieldValue>,
    #[serde(default)]
    country: Option<CxfFieldValue>,
    #[serde(default)]
    tel: Option<CxfFieldValue>,
    #[serde(default)]
    email: Option<CxfFieldValue>,
    // Custom fields
    #[serde(default)]
    fields: Vec<CxfFieldValue>,
}

impl Drop for CxfCredential {
    fn drop(&mut self) {
        self.kind.zeroize();
        self.user_name.zeroize();
        for url in &mut self.urls {
            url.zeroize();
        }
        self.credential_id.zeroize();
        self.rp_id.zeroize();
        self.user_display_name.zeroize();
        self.user_handle.zeroize();
        self.key.zeroize();
        self.creation_date.zeroize();
        self.algorithm.zeroize();
    }
}

impl CxfCredential {
    fn passkey(&self, item_created_at: Option<u64>) -> Option<Passkey> {
        let credential_id = decoded(self.credential_id.as_deref()?)?;
        let rp_id = self.rp_id.as_deref()?;
        let user_handle = decoded(self.user_handle.as_deref()?)?;
        let key = Zeroizing::new(decoded(self.key.as_deref()?)?);
        let user_name = self
            .username
            .as_ref()
            .map(|field| field.value.as_str())
            .filter(|name| !name.is_empty())
            .or(self.user_name.as_deref())
            .unwrap_or_default();
        let created_at = self
            .creation_at
            .as_ref()
            .and_then(|v| v.0)
            .or_else(|| self.creation_date.as_deref().and_then(seconds_of))
            .or(item_created_at)
            .unwrap_or_default();
        let sign_count = self
            .sign_count
            .as_ref()
            .and_then(|v| v.0)
            .or_else(|| self.counter.as_ref().and_then(|v| v.0))
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or_default();
        passkey::imported(
            &credential_id,
            rp_id,
            &user_handle,
            user_name,
            self.user_display_name.as_deref().unwrap_or_default(),
            &key,
            created_at,
            sign_count,
        )
    }
}

struct BoundedCxfExportSeed<'a> {
    remaining_items: &'a mut usize,
    too_many: &'a mut bool,
}

impl<'de> serde::de::DeserializeSeed<'de> for BoundedCxfExportSeed<'_> {
    type Value = CxfExport;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<Self::Value, D::Error> {
        struct ExportVisitor<'a> {
            remaining_items: &'a mut usize,
            too_many: &'a mut bool,
        }

        impl<'de> serde::de::Visitor<'de> for ExportVisitor<'_> {
            type Value = CxfExport;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a FIDO CXF JSON export object")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut version_major: Option<u32> = None;
                let mut accounts: Option<Vec<CxfAccount>> = None;
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "version" => {
                            if version_major.is_some() {
                                return Err(serde::de::Error::duplicate_field("version"));
                            }
                            version_major = Some(map.next_value::<CxfVersionMajor>()?.0);
                        }
                        "accounts" => {
                            if accounts.is_some() {
                                return Err(serde::de::Error::duplicate_field("accounts"));
                            }
                            accounts = Some(map.next_value_seed(BoundedCxfAccountsSeed {
                                remaining_items: self.remaining_items,
                                too_many: self.too_many,
                            })?);
                        }
                        _ => {
                            let _ = map.next_value::<serde::de::IgnoredAny>()?;
                        }
                    }
                }
                let version_major =
                    version_major.ok_or_else(|| serde::de::Error::missing_field("version"))?;
                let accounts =
                    accounts.ok_or_else(|| serde::de::Error::missing_field("accounts"))?;
                Ok(CxfExport {
                    version_major,
                    accounts,
                })
            }
        }

        deserializer.deserialize_map(ExportVisitor {
            remaining_items: self.remaining_items,
            too_many: self.too_many,
        })
    }
}

struct BoundedCxfAccountsSeed<'a> {
    remaining_items: &'a mut usize,
    too_many: &'a mut bool,
}

impl<'de> serde::de::DeserializeSeed<'de> for BoundedCxfAccountsSeed<'_> {
    type Value = Vec<CxfAccount>;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<Self::Value, D::Error> {
        struct AccountsVisitor<'a> {
            remaining_items: &'a mut usize,
            too_many: &'a mut bool,
        }

        impl<'de> serde::de::Visitor<'de> for AccountsVisitor<'_> {
            type Value = Vec<CxfAccount>;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a sequence of CXF accounts")
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut accounts =
                    Vec::with_capacity(seq.size_hint().unwrap_or(0).min(MAX_CXF_ACCOUNTS));
                while let Some(account) = seq.next_element_seed(BoundedCxfAccountSeed {
                    remaining_items: self.remaining_items,
                    too_many: self.too_many,
                })? {
                    if accounts.len() >= MAX_CXF_ACCOUNTS {
                        *self.too_many = true;
                        return Err(serde::de::Error::custom("too many accounts"));
                    }
                    accounts.push(account);
                }
                Ok(accounts)
            }
        }

        deserializer.deserialize_seq(AccountsVisitor {
            remaining_items: self.remaining_items,
            too_many: self.too_many,
        })
    }
}

struct BoundedCxfAccountSeed<'a> {
    remaining_items: &'a mut usize,
    too_many: &'a mut bool,
}

impl<'de> serde::de::DeserializeSeed<'de> for BoundedCxfAccountSeed<'_> {
    type Value = CxfAccount;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<Self::Value, D::Error> {
        struct AccountVisitor<'a> {
            remaining_items: &'a mut usize,
            too_many: &'a mut bool,
        }

        impl<'de> serde::de::Visitor<'de> for AccountVisitor<'_> {
            type Value = CxfAccount;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a CXF account object")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut collections = Vec::new();
                let mut items = Vec::new();
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "collections" => {
                            collections = map.next_value_seed(BoundedCxfCollectionsSeed {
                                too_many: self.too_many,
                            })?;
                        }
                        "items" => {
                            items = map.next_value_seed(BoundedCxfItemsSeed {
                                remaining_items: self.remaining_items,
                                too_many: self.too_many,
                            })?;
                        }
                        _ => {
                            let _ = map.next_value::<serde::de::IgnoredAny>()?;
                        }
                    }
                }
                Ok(CxfAccount { collections, items })
            }
        }

        deserializer.deserialize_map(AccountVisitor {
            remaining_items: self.remaining_items,
            too_many: self.too_many,
        })
    }
}

struct BoundedCxfCollectionsSeed<'a> {
    too_many: &'a mut bool,
}

impl<'de> serde::de::DeserializeSeed<'de> for BoundedCxfCollectionsSeed<'_> {
    type Value = Vec<CxfCollection>;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<Self::Value, D::Error> {
        struct CollectionsVisitor<'a> {
            too_many: &'a mut bool,
        }

        impl<'de> serde::de::Visitor<'de> for CollectionsVisitor<'_> {
            type Value = Vec<CxfCollection>;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a sequence of CXF collections")
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                #[derive(Deserialize)]
                #[serde(rename_all = "camelCase")]
                struct RawCollection {
                    #[serde(default)]
                    title: String,
                    #[serde(default, alias = "itemIds")]
                    items: Vec<CxfLinkedItem>,
                }

                let mut collections =
                    Vec::with_capacity(seq.size_hint().unwrap_or(0).min(MAX_CXF_COLLECTIONS));
                while let Some(raw) = seq.next_element::<RawCollection>()? {
                    if collections.len() >= MAX_CXF_COLLECTIONS {
                        *self.too_many = true;
                        return Err(serde::de::Error::custom("too many collections"));
                    }
                    collections.push(CxfCollection {
                        title: raw.title,
                        item_ids: raw.items.into_iter().filter_map(|link| link.0).collect(),
                    });
                }
                Ok(collections)
            }
        }

        deserializer.deserialize_seq(CollectionsVisitor {
            too_many: self.too_many,
        })
    }
}

struct BoundedCxfItemsSeed<'a> {
    remaining_items: &'a mut usize,
    too_many: &'a mut bool,
}

impl<'de> serde::de::DeserializeSeed<'de> for BoundedCxfItemsSeed<'_> {
    type Value = Vec<CxfItem>;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<Self::Value, D::Error> {
        struct ItemsVisitor<'a> {
            remaining_items: &'a mut usize,
            too_many: &'a mut bool,
        }

        impl<'de> serde::de::Visitor<'de> for ItemsVisitor<'_> {
            type Value = Vec<CxfItem>;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a sequence of CXF items")
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut items =
                    Vec::with_capacity(seq.size_hint().unwrap_or(0).min(*self.remaining_items));
                while let Some(item) = seq.next_element_seed(BoundedCxfItemSeed {
                    too_many: self.too_many,
                })? {
                    if *self.remaining_items == 0 {
                        *self.too_many = true;
                        return Err(serde::de::Error::custom("too many items"));
                    }
                    *self.remaining_items -= 1;
                    items.push(item);
                }
                Ok(items)
            }
        }

        deserializer.deserialize_seq(ItemsVisitor {
            remaining_items: self.remaining_items,
            too_many: self.too_many,
        })
    }
}

struct BoundedCxfItemSeed<'a> {
    too_many: &'a mut bool,
}

impl<'de> serde::de::DeserializeSeed<'de> for BoundedCxfItemSeed<'_> {
    type Value = CxfItem;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<Self::Value, D::Error> {
        struct ItemVisitor<'a> {
            too_many: &'a mut bool,
        }

        impl<'de> serde::de::Visitor<'de> for ItemVisitor<'_> {
            type Value = CxfItem;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a CXF item object")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                #[derive(Deserialize)]
                struct RawScope {
                    #[serde(default)]
                    urls: Vec<String>,
                }

                let mut id = None;
                let mut title = String::new();
                let mut creation_at = None;
                let mut favorite = false;
                let mut tags = Vec::new();
                let mut scope_urls = Vec::new();
                let mut credentials = Vec::new();
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "id" => id = map.next_value::<Option<String>>()?,
                        "title" => title = map.next_value::<Option<String>>()?.unwrap_or_default(),
                        "creationAt" => {
                            creation_at = map.next_value::<Option<CxfUint>>()?.and_then(|v| v.0)
                        }
                        "favorite" => favorite = map.next_value::<Option<bool>>()?.unwrap_or(false),
                        "tags" => {
                            tags = map.next_value::<Option<Vec<String>>>()?.unwrap_or_default()
                        }
                        "scope" => {
                            if let Some(scope) = map.next_value::<Option<RawScope>>()? {
                                scope_urls = scope.urls;
                            }
                        }
                        "credentials" => {
                            credentials = map.next_value_seed(BoundedCxfCredentialsSeed {
                                too_many: self.too_many,
                            })?;
                        }
                        _ => {
                            let _ = map.next_value::<serde::de::IgnoredAny>()?;
                        }
                    }
                }
                Ok(CxfItem {
                    id,
                    title,
                    creation_at,
                    favorite,
                    tags,
                    scope_urls,
                    credentials,
                })
            }
        }

        deserializer.deserialize_map(ItemVisitor {
            too_many: self.too_many,
        })
    }
}

struct BoundedCxfCredentialsSeed<'a> {
    too_many: &'a mut bool,
}

impl<'de> serde::de::DeserializeSeed<'de> for BoundedCxfCredentialsSeed<'_> {
    type Value = Vec<CxfCredential>;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<Self::Value, D::Error> {
        struct CredsVisitor<'a> {
            too_many: &'a mut bool,
        }

        impl<'de> serde::de::Visitor<'de> for CredsVisitor<'_> {
            type Value = Vec<CxfCredential>;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a sequence of CXF credentials")
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut creds = Vec::with_capacity(
                    seq.size_hint()
                        .unwrap_or(0)
                        .min(MAX_CXF_CREDENTIALS_PER_ITEM),
                );
                while let Some(cred) = seq.next_element::<CxfCredential>()? {
                    if creds.len() >= MAX_CXF_CREDENTIALS_PER_ITEM {
                        *self.too_many = true;
                        return Err(serde::de::Error::custom("too many credentials"));
                    }
                    creds.push(cred);
                }
                Ok(creds)
            }
        }

        deserializer.deserialize_seq(CredsVisitor {
            too_many: self.too_many,
        })
    }
}

/// Inserts a non-empty field value into `target` if the slot is vacant,
/// zeroizing unused text.
fn insert_cxf_field(
    target: &mut BTreeMap<String, String>,
    key: &str,
    value: Option<CxfFieldValue>,
) {
    let Some(mut field) = value else {
        return;
    };
    let text = std::mem::take(&mut field.value);
    if text.is_empty() {
        return;
    }
    match target.entry(key.to_owned()) {
        std::collections::btree_map::Entry::Vacant(slot) => {
            slot.insert(text);
        }
        std::collections::btree_map::Entry::Occupied(_) => {
            let mut text = text;
            text.zeroize();
        }
    }
}

/// Parses a CXF `year-month` expiry date (`YYYY-MM`, `YYYY/MM`, `MM/YYYY`, or
/// `MM/YY`) into `(month_2digit, year_4digit)`.
fn parse_cxf_expiry(raw: &str) -> Option<(String, String)> {
    let trimmed = raw.trim();
    let (left, right) = trimmed
        .split_once('-')
        .or_else(|| trimmed.split_once('/'))?;
    let left = left.trim();
    let right = right.trim();
    if left.len() == 4
        && left.bytes().all(|b| b.is_ascii_digit())
        && (1..=2).contains(&right.len())
        && right.bytes().all(|b| b.is_ascii_digit())
    {
        let month: u32 = right.parse().ok()?;
        if (1..=12).contains(&month) {
            return Some((format!("{month:02}"), left.to_owned()));
        }
    } else if (1..=2).contains(&left.len())
        && left.bytes().all(|b| b.is_ascii_digit())
        && (right.len() == 4 || right.len() == 2)
        && right.bytes().all(|b| b.is_ascii_digit())
    {
        let month: u32 = left.parse().ok()?;
        if (1..=12).contains(&month) {
            let year = if right.len() == 2 {
                format!("20{right}")
            } else {
                right.to_owned()
            };
            return Some((format!("{month:02}"), year));
        }
    }
    None
}

fn cxf_totp_secret(cred: &mut CxfCredential) -> std::result::Result<Option<String>, &'static str> {
    let Some(mut raw_field) = cred.secret.take() else {
        return Ok(None);
    };
    let raw = Zeroizing::new(std::mem::take(&mut raw_field.value));
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.starts_with("otpauth://") {
        return Ok(Some(trimmed.to_owned()));
    }
    let period = cred.period.as_ref().and_then(|v| v.0).unwrap_or(30);
    let digits = cred.digits.as_ref().and_then(|v| v.0).unwrap_or(6);
    if period == 0 {
        return Err("TOTP period must be positive; skipped");
    }
    if digits != 6 && digits != 8 {
        return Err("TOTP digits must be 6 or 8; skipped");
    }
    let alg = match cred
        .algorithm
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        None => "SHA1",
        Some(value)
            if value.eq_ignore_ascii_case("sha1") || value.eq_ignore_ascii_case("sha-1") =>
        {
            "SHA1"
        }
        Some(value)
            if value.eq_ignore_ascii_case("sha256") || value.eq_ignore_ascii_case("sha-256") =>
        {
            "SHA256"
        }
        Some(value)
            if value.eq_ignore_ascii_case("sha512") || value.eq_ignore_ascii_case("sha-512") =>
        {
            "SHA512"
        }
        Some(_) => return Err("unsupported TOTP algorithm; skipped"),
    };
    if alg == "SHA1" && digits == 6 && period == 30 {
        return Ok(Some(trimmed.to_owned()));
    }
    let cleaned: Zeroizing<String> = Zeroizing::new(
        trimmed
            .chars()
            .filter(|ch| !ch.is_ascii_whitespace() && *ch != '-')
            .collect(),
    );
    if cleaned.is_empty()
        || !cleaned
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'=')
    {
        return Err("invalid TOTP secret characters; skipped");
    }
    Ok(Some(format!(
        "otpauth://totp/?secret={}&algorithm={alg}&digits={digits}&period={period}",
        cleaned.as_str()
    )))
}

fn parse_fido_cxf(bytes: &[u8]) -> Result<(Vec<Item>, Vec<ImportWarning>)> {
    let mut remaining_items = MAX_IMPORT_ITEMS;
    let mut too_many_flag = false;
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let parsed = serde::de::DeserializeSeed::deserialize(
        BoundedCxfExportSeed {
            remaining_items: &mut remaining_items,
            too_many: &mut too_many_flag,
        },
        &mut deserializer,
    )
    .and_then(|value| {
        deserializer.end()?;
        Ok(value)
    });
    let mut export = match parsed {
        Ok(export) => export,
        Err(_) if too_many_flag => return Err(too_many()),
        Err(error) => {
            return Err(Error::InvalidImport(format!(
                "not a FIDO CXF JSON export (line {}, column {})",
                error.line(),
                error.column()
            )));
        }
    };
    if export.version_major > 1 {
        return Err(Error::InvalidImport("unsupported FIDO CXF version".into()));
    }

    let mut items = Vec::new();
    let mut warnings = Vec::new();
    let mut row = 0_usize;

    for mut account in std::mem::take(&mut export.accounts) {
        let mut collection_tags: HashMap<String, Vec<String>> = HashMap::new();
        for collection in &account.collections {
            let tag = collection.title.trim();
            if tag.is_empty() {
                continue;
            }
            for item_id in &collection.item_ids {
                collection_tags
                    .entry(item_id.clone())
                    .or_default()
                    .push(tag.to_owned());
            }
        }

        for mut source in std::mem::take(&mut account.items) {
            row += 1;
            if source.title.trim().is_empty() {
                warnings.push(ImportWarning {
                    row,
                    message: "empty title; skipped".into(),
                });
                continue;
            }

            let mut has_login = false;
            let mut has_card = false;
            let mut has_identity = false;
            let mut has_note = false;
            let mut has_custom = false;

            let mut username = String::new();
            let mut password = String::new();
            let mut url = source
                .scope_urls
                .iter_mut()
                .find(|candidate| !candidate.trim().is_empty())
                .map(std::mem::take)
                .unwrap_or_default();
            let mut notes = String::new();
            let mut totp_secret: Option<String> = None;
            let mut custom_fields = BTreeMap::new();
            let mut passkeys: Vec<Passkey> = Vec::new();
            let mut skipped_passkeys = 0_usize;

            for mut cred in std::mem::take(&mut source.credentials) {
                match cred.kind.as_str() {
                    "basic-auth" => {
                        has_login = true;
                        if username.is_empty() {
                            if let Some(mut field) = cred.username.take() {
                                username = std::mem::take(&mut field.value);
                            }
                        }
                        if password.is_empty() {
                            if let Some(mut field) = cred.password.take() {
                                password = std::mem::take(&mut field.value);
                            }
                        }
                        if url.is_empty() {
                            if let Some(found) = cred
                                .urls
                                .iter_mut()
                                .find(|candidate| !candidate.trim().is_empty())
                            {
                                url = std::mem::take(found);
                            }
                        }
                    }
                    "passkey" => match cred.passkey(source.creation_at) {
                        Some(passkey)
                            if passkeys.len() < passkey::MAX_PASSKEYS
                                && !passkeys.iter().any(|kept| {
                                    kept.rp_id == passkey.rp_id
                                        && kept.credential_id == passkey.credential_id
                                }) =>
                        {
                            has_login = true;
                            passkeys.push(passkey);
                        }
                        _ => skipped_passkeys += 1,
                    },
                    "totp" => {
                        if totp_secret.is_none() {
                            match cxf_totp_secret(&mut cred) {
                                Ok(Some(secret)) => {
                                    has_login = true;
                                    totp_secret = Some(secret);
                                }
                                Ok(None) => {}
                                Err(reason) => warnings.push(ImportWarning {
                                    row,
                                    message: reason.into(),
                                }),
                            }
                        }
                    }
                    "note" => {
                        has_note = true;
                        if let Some(mut content) = cred.content.take() {
                            let text = std::mem::take(&mut content.value);
                            if !text.is_empty() {
                                if !notes.is_empty() {
                                    notes.push_str("\n\n");
                                }
                                notes.push_str(&text);
                                let mut text = text;
                                text.zeroize();
                            }
                        }
                    }
                    "credit-card" => {
                        has_card = true;
                        insert_cxf_field(&mut custom_fields, card::NUMBER, cred.number.take());
                        insert_cxf_field(
                            &mut custom_fields,
                            card::CARDHOLDER,
                            cred.full_name.take(),
                        );
                        insert_cxf_field(&mut custom_fields, card::BRAND, cred.card_type.take());
                        insert_cxf_field(
                            &mut custom_fields,
                            card::SECURITY_CODE,
                            cred.verification_number.take(),
                        );
                        if let Some(mut expiry) = cred.expiry_date.take() {
                            let raw = Zeroizing::new(std::mem::take(&mut expiry.value));
                            if let Some((month, year)) = parse_cxf_expiry(&raw) {
                                custom_fields
                                    .entry(card::EXPIRY_MONTH.to_owned())
                                    .or_insert(month);
                                custom_fields
                                    .entry(card::EXPIRY_YEAR.to_owned())
                                    .or_insert(year);
                            }
                        }
                        insert_cxf_field(&mut custom_fields, "PIN", cred.pin.take());
                        insert_cxf_field(&mut custom_fields, "Valid from", cred.valid_from.take());
                    }
                    "person-name" => {
                        has_identity = true;
                        insert_cxf_field(
                            &mut custom_fields,
                            crate::identity::TITLE,
                            cred.title.take(),
                        );
                        insert_cxf_field(
                            &mut custom_fields,
                            crate::identity::FIRST_NAME,
                            cred.given_name.take(),
                        );
                        insert_cxf_field(
                            &mut custom_fields,
                            crate::identity::MIDDLE_NAME,
                            cred.middle_name.take(),
                        );
                        insert_cxf_field(
                            &mut custom_fields,
                            crate::identity::LAST_NAME,
                            cred.surname.take(),
                        );
                    }
                    "address" => {
                        has_identity = true;
                        insert_cxf_field(
                            &mut custom_fields,
                            crate::identity::COMPANY,
                            cred.organization.take(),
                        );
                        insert_cxf_field(
                            &mut custom_fields,
                            crate::identity::ADDRESS_1,
                            cred.street_address.take(),
                        );
                        insert_cxf_field(
                            &mut custom_fields,
                            crate::identity::ADDRESS_2,
                            cred.dependent_locality.take(),
                        );
                        insert_cxf_field(
                            &mut custom_fields,
                            crate::identity::CITY,
                            cred.city.take(),
                        );
                        insert_cxf_field(
                            &mut custom_fields,
                            crate::identity::STATE,
                            cred.territory.take(),
                        );
                        insert_cxf_field(
                            &mut custom_fields,
                            crate::identity::POSTAL_CODE,
                            cred.postal_code.take(),
                        );
                        insert_cxf_field(
                            &mut custom_fields,
                            crate::identity::COUNTRY,
                            cred.country.take(),
                        );
                        insert_cxf_field(
                            &mut custom_fields,
                            crate::identity::PHONE,
                            cred.tel.take(),
                        );
                        insert_cxf_field(
                            &mut custom_fields,
                            crate::identity::EMAIL,
                            cred.email.take(),
                        );
                    }
                    "passport" => {
                        has_identity = true;
                        let number = cred.document_number.take().or_else(|| cred.number.take());
                        insert_cxf_field(
                            &mut custom_fields,
                            crate::identity::PASSPORT_NUMBER,
                            number,
                        );
                    }
                    "drivers-license" => {
                        has_identity = true;
                        let number = cred.document_number.take().or_else(|| cred.number.take());
                        insert_cxf_field(
                            &mut custom_fields,
                            crate::identity::LICENSE_NUMBER,
                            number,
                        );
                    }
                    "social-security-number" => {
                        has_identity = true;
                        let number = cred.number.take().or_else(|| cred.document_number.take());
                        insert_cxf_field(&mut custom_fields, crate::identity::SSN, number);
                    }
                    "identity-document" => {
                        has_identity = true;
                        let number = cred.document_number.take().or_else(|| cred.number.take());
                        insert_cxf_field(&mut custom_fields, "Document number", number);
                    }
                    "custom-fields" => {
                        has_custom = true;
                        for mut field in std::mem::take(&mut cred.fields) {
                            let label = field
                                .label
                                .take()
                                .map(|text| text.trim().to_owned())
                                .unwrap_or_default();
                            let value = std::mem::take(&mut field.value);
                            if !label.is_empty() && !value.is_empty() {
                                match custom_fields.entry(label) {
                                    std::collections::btree_map::Entry::Vacant(slot) => {
                                        slot.insert(value);
                                    }
                                    std::collections::btree_map::Entry::Occupied(_) => {
                                        let mut value = value;
                                        value.zeroize();
                                    }
                                }
                            } else {
                                let mut value = value;
                                value.zeroize();
                            }
                        }
                    }
                    other => {
                        let safe_name = (!other.is_empty()
                            && other.len() <= 32
                            && other.bytes().all(|b| {
                                b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'
                            }))
                        .then_some(other);
                        warnings.push(ImportWarning {
                            row,
                            message: match safe_name {
                                Some(name) => {
                                    format!("unsupported CXF credential type {name}; skipped")
                                }
                                None => "unsupported CXF credential type; skipped".into(),
                            },
                        });
                    }
                }
            }

            if skipped_passkeys > 0 {
                warnings.push(ImportWarning {
                    row,
                    message: format!(
                        "{skipped_passkeys} passkey{} not imported: this app takes P-256 keys for a site's domain, \
                         at most {} on a login",
                        if skipped_passkeys == 1 { " was" } else { "s were" },
                        passkey::MAX_PASSKEYS
                    ),
                });
            }

            let kind = if has_login {
                ItemKind::Login
            } else if has_card {
                ItemKind::Card
            } else if has_identity {
                ItemKind::Identity
            } else if has_note || has_custom {
                ItemKind::SecureNote
            } else {
                warnings.push(ImportWarning {
                    row,
                    message: "no supported credentials; skipped".into(),
                });
                continue;
            };

            if kind == ItemKind::Login && username.is_empty() {
                if let Some(first_name) = passkeys
                    .iter()
                    .find(|pk| !pk.user_name.is_empty())
                    .map(|pk| pk.user_name.clone())
                {
                    username = first_name;
                }
            }

            if !url.is_empty() && url::Url::parse(&url).is_err() {
                warnings.push(ImportWarning {
                    row,
                    message: "URL is not absolute; imported unchanged".into(),
                });
            }

            let mut raw_tags = std::mem::take(&mut source.tags);
            if let Some(item_id) = source.id.as_deref() {
                if let Some(extra) = collection_tags.get(item_id) {
                    raw_tags.extend(extra.iter().cloned());
                }
            }
            let tags = crate::normalize_tags(raw_tags);

            items.push(Item {
                id: crate::crypto::new_uuid_v4(),
                title: std::mem::take(&mut source.title),
                kind,
                username: if kind == ItemKind::Login {
                    username
                } else {
                    username.zeroize();
                    String::new()
                },
                password: if kind == ItemKind::Login {
                    password
                } else {
                    password.zeroize();
                    String::new()
                },
                url: if kind == ItemKind::Login {
                    url
                } else {
                    url.zeroize();
                    String::new()
                },
                notes,
                totp_secret: if kind == ItemKind::Login {
                    totp_secret
                } else {
                    totp_secret.zeroize();
                    None
                },
                custom_fields,
                tags,
                favorite: source.favorite,
                passkeys: if kind == ItemKind::Login {
                    passkeys
                } else {
                    Vec::new()
                },
                attachments: Vec::new(),
                ssh_key: None,
                unknown_fields: BTreeMap::new(),
            });
        }
    }

    Ok((items, warnings))
}

const MAX_PROTON_VAULTS: usize = 10_000;
const MAX_PROTON_EXTRA_FIELDS: usize = 1_024;
const MAX_PROTON_FIELD_COLLISIONS: usize = 64;

struct ProtonPassExport {
    encrypted: bool,
    vaults: Vec<ProtonVault>,
}

struct ProtonVault {
    name: String,
    items: Vec<ProtonItem>,
}

impl Drop for ProtonVault {
    fn drop(&mut self) {
        self.name.zeroize();
    }
}

struct ProtonBool(bool);

impl<'de> Deserialize<'de> for ProtonBool {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        struct BoolVisitor;

        impl<'de> serde::de::Visitor<'de> for BoolVisitor {
            type Value = ProtonBool;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a boolean or integer flag")
            }

            fn visit_bool<E: serde::de::Error>(
                self,
                v: bool,
            ) -> std::result::Result<Self::Value, E> {
                Ok(ProtonBool(v))
            }

            fn visit_u64<E: serde::de::Error>(self, v: u64) -> std::result::Result<Self::Value, E> {
                Ok(ProtonBool(v != 0))
            }

            fn visit_i64<E: serde::de::Error>(self, v: i64) -> std::result::Result<Self::Value, E> {
                Ok(ProtonBool(v != 0))
            }

            fn visit_unit<E: serde::de::Error>(self) -> std::result::Result<Self::Value, E> {
                Ok(ProtonBool(false))
            }
        }

        deserializer.deserialize_any(BoolVisitor)
    }
}

#[derive(Default)]
struct ProtonContent(BTreeMap<String, Value>);

impl Drop for ProtonContent {
    fn drop(&mut self) {
        self.0.values_mut().for_each(wipe);
    }
}

#[derive(Default)]
struct ProtonMetadata {
    name: String,
    note: String,
}

impl Drop for ProtonMetadata {
    fn drop(&mut self) {
        self.name.zeroize();
        self.note.zeroize();
    }
}

impl<'de> Deserialize<'de> for ProtonMetadata {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        struct MetaVisitor;

        impl<'de> serde::de::Visitor<'de> for MetaVisitor {
            type Value = ProtonMetadata;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a Proton Pass item metadata object")
            }

            fn visit_unit<E: serde::de::Error>(self) -> std::result::Result<Self::Value, E> {
                Ok(ProtonMetadata::default())
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut name = String::new();
                let mut note = String::new();
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "name" => name = map.next_value::<Option<String>>()?.unwrap_or_default(),
                        "note" => note = map.next_value::<Option<String>>()?.unwrap_or_default(),
                        _ => {
                            let _ = map.next_value::<serde::de::IgnoredAny>()?;
                        }
                    }
                }
                Ok(ProtonMetadata { name, note })
            }
        }

        deserializer.deserialize_any(MetaVisitor)
    }
}

#[derive(Default)]
struct ProtonExtraFieldData {
    content: Option<String>,
    totp_uri: Option<String>,
    timestamp: Option<String>,
}

impl Drop for ProtonExtraFieldData {
    fn drop(&mut self) {
        self.content.zeroize();
        self.totp_uri.zeroize();
        self.timestamp.zeroize();
    }
}

impl<'de> Deserialize<'de> for ProtonExtraFieldData {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        struct ExtraDataVisitor;

        impl<'de> serde::de::Visitor<'de> for ExtraDataVisitor {
            type Value = ProtonExtraFieldData;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a Proton Pass extra field data object")
            }

            fn visit_unit<E: serde::de::Error>(self) -> std::result::Result<Self::Value, E> {
                Ok(ProtonExtraFieldData::default())
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut content: Option<String> = None;
                let mut totp_uri: Option<String> = None;
                let mut timestamp: Option<String> = None;
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "content" => {
                            if let Some(mut scalar) = map.next_value::<Option<CxfScalar>>()? {
                                content = Some(std::mem::take(&mut scalar.0));
                            }
                        }
                        "totpUri" => {
                            if let Some(mut scalar) = map.next_value::<Option<CxfScalar>>()? {
                                totp_uri = Some(std::mem::take(&mut scalar.0));
                            }
                        }
                        "timestamp" => {
                            if let Some(mut scalar) = map.next_value::<Option<CxfScalar>>()? {
                                timestamp = Some(std::mem::take(&mut scalar.0));
                            }
                        }
                        _ => {
                            let _ = map.next_value::<serde::de::IgnoredAny>()?;
                        }
                    }
                }
                Ok(ProtonExtraFieldData {
                    content,
                    totp_uri,
                    timestamp,
                })
            }
        }

        deserializer.deserialize_any(ExtraDataVisitor)
    }
}

#[derive(Default)]
struct ProtonExtraField {
    field_name: String,
    kind: String,
    data: ProtonExtraFieldData,
}

impl Drop for ProtonExtraField {
    fn drop(&mut self) {
        self.field_name.zeroize();
        self.kind.zeroize();
    }
}

impl<'de> Deserialize<'de> for ProtonExtraField {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        struct ExtraVisitor;

        impl<'de> serde::de::Visitor<'de> for ExtraVisitor {
            type Value = ProtonExtraField;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a Proton Pass extra field object")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut field_name = String::new();
                let mut kind = String::new();
                let mut data = ProtonExtraFieldData::default();
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "fieldName" => {
                            field_name = map.next_value::<Option<String>>()?.unwrap_or_default();
                        }
                        "type" => {
                            kind = map.next_value::<Option<String>>()?.unwrap_or_default();
                        }
                        "data" => {
                            data = map
                                .next_value::<Option<ProtonExtraFieldData>>()?
                                .unwrap_or_default();
                        }
                        _ => {
                            let _ = map.next_value::<serde::de::IgnoredAny>()?;
                        }
                    }
                }
                Ok(ProtonExtraField {
                    field_name,
                    kind,
                    data,
                })
            }
        }

        deserializer.deserialize_map(ExtraVisitor)
    }
}

struct ProtonItemData {
    kind: String,
    metadata: ProtonMetadata,
    content: ProtonContent,
    extra_fields: Vec<ProtonExtraField>,
}

impl Drop for ProtonItemData {
    fn drop(&mut self) {
        self.kind.zeroize();
    }
}

struct ProtonItem {
    state: Option<u64>,
    pinned: bool,
    alias_email: Option<String>,
    data: ProtonItemData,
}

impl Drop for ProtonItem {
    fn drop(&mut self) {
        self.alias_email.zeroize();
    }
}

struct BoundedProtonExportSeed<'a> {
    remaining_items: &'a mut usize,
    too_many: &'a mut bool,
}

impl<'de> serde::de::DeserializeSeed<'de> for BoundedProtonExportSeed<'_> {
    type Value = ProtonPassExport;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<Self::Value, D::Error> {
        struct ExportVisitor<'a> {
            remaining_items: &'a mut usize,
            too_many: &'a mut bool,
        }

        impl<'de> serde::de::Visitor<'de> for ExportVisitor<'_> {
            type Value = ProtonPassExport;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a Proton Pass JSON export object")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut encrypted = false;
                let mut vaults: Option<Vec<ProtonVault>> = None;
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "encrypted" => {
                            encrypted = map
                                .next_value::<Option<ProtonBool>>()?
                                .is_some_and(|flag| flag.0);
                        }
                        "vaults" => {
                            if vaults.is_some() {
                                return Err(serde::de::Error::duplicate_field("vaults"));
                            }
                            if encrypted {
                                let _ = map.next_value::<serde::de::IgnoredAny>()?;
                                vaults = Some(Vec::new());
                            } else {
                                vaults = Some(map.next_value_seed(BoundedProtonVaultsSeed {
                                    remaining_items: self.remaining_items,
                                    too_many: self.too_many,
                                })?);
                            }
                        }
                        _ => {
                            let _ = map.next_value::<serde::de::IgnoredAny>()?;
                        }
                    }
                }
                if encrypted {
                    return Ok(ProtonPassExport {
                        encrypted: true,
                        vaults: Vec::new(),
                    });
                }
                let vaults = vaults.ok_or_else(|| serde::de::Error::missing_field("vaults"))?;
                Ok(ProtonPassExport {
                    encrypted: false,
                    vaults,
                })
            }
        }

        deserializer.deserialize_map(ExportVisitor {
            remaining_items: self.remaining_items,
            too_many: self.too_many,
        })
    }
}

struct BoundedProtonVaultsSeed<'a> {
    remaining_items: &'a mut usize,
    too_many: &'a mut bool,
}

impl<'de> serde::de::DeserializeSeed<'de> for BoundedProtonVaultsSeed<'_> {
    type Value = Vec<ProtonVault>;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<Self::Value, D::Error> {
        struct VaultsVisitor<'a> {
            remaining_items: &'a mut usize,
            too_many: &'a mut bool,
        }

        impl<'de> serde::de::Visitor<'de> for VaultsVisitor<'_> {
            type Value = Vec<ProtonVault>;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a map or sequence of Proton Pass vaults")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut vaults =
                    Vec::with_capacity(map.size_hint().unwrap_or(0).min(MAX_PROTON_VAULTS));
                while let Some(mut key) = map.next_key::<String>()? {
                    key.zeroize();
                    if vaults.len() >= MAX_PROTON_VAULTS {
                        *self.too_many = true;
                        return Err(serde::de::Error::custom("too many vaults"));
                    }
                    let vault = map.next_value_seed(BoundedProtonVaultSeed {
                        remaining_items: self.remaining_items,
                        too_many: self.too_many,
                    })?;
                    vaults.push(vault);
                }
                Ok(vaults)
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut vaults =
                    Vec::with_capacity(seq.size_hint().unwrap_or(0).min(MAX_PROTON_VAULTS));
                while let Some(vault) = seq.next_element_seed(BoundedProtonVaultSeed {
                    remaining_items: self.remaining_items,
                    too_many: self.too_many,
                })? {
                    if vaults.len() >= MAX_PROTON_VAULTS {
                        *self.too_many = true;
                        return Err(serde::de::Error::custom("too many vaults"));
                    }
                    vaults.push(vault);
                }
                Ok(vaults)
            }
        }

        deserializer.deserialize_any(VaultsVisitor {
            remaining_items: self.remaining_items,
            too_many: self.too_many,
        })
    }
}

struct BoundedProtonVaultSeed<'a> {
    remaining_items: &'a mut usize,
    too_many: &'a mut bool,
}

impl<'de> serde::de::DeserializeSeed<'de> for BoundedProtonVaultSeed<'_> {
    type Value = ProtonVault;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<Self::Value, D::Error> {
        struct VaultVisitor<'a> {
            remaining_items: &'a mut usize,
            too_many: &'a mut bool,
        }

        impl<'de> serde::de::Visitor<'de> for VaultVisitor<'_> {
            type Value = ProtonVault;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a Proton Pass vault object")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut name = String::new();
                let mut items = Vec::new();
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "name" => name = map.next_value::<Option<String>>()?.unwrap_or_default(),
                        "items" => {
                            items = map.next_value_seed(BoundedProtonItemsSeed {
                                remaining_items: self.remaining_items,
                                too_many: self.too_many,
                            })?;
                        }
                        _ => {
                            let _ = map.next_value::<serde::de::IgnoredAny>()?;
                        }
                    }
                }
                Ok(ProtonVault { name, items })
            }
        }

        deserializer.deserialize_map(VaultVisitor {
            remaining_items: self.remaining_items,
            too_many: self.too_many,
        })
    }
}

struct BoundedProtonItemsSeed<'a> {
    remaining_items: &'a mut usize,
    too_many: &'a mut bool,
}

impl<'de> serde::de::DeserializeSeed<'de> for BoundedProtonItemsSeed<'_> {
    type Value = Vec<ProtonItem>;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<Self::Value, D::Error> {
        struct ItemsVisitor<'a> {
            remaining_items: &'a mut usize,
            too_many: &'a mut bool,
        }

        impl<'de> serde::de::Visitor<'de> for ItemsVisitor<'_> {
            type Value = Vec<ProtonItem>;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a sequence of Proton Pass items")
            }

            fn visit_unit<E: serde::de::Error>(self) -> std::result::Result<Self::Value, E> {
                Ok(Vec::new())
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut items =
                    Vec::with_capacity(seq.size_hint().unwrap_or(0).min(*self.remaining_items));
                while let Some(item) = seq.next_element_seed(BoundedProtonItemSeed {
                    too_many: self.too_many,
                })? {
                    if *self.remaining_items == 0 {
                        *self.too_many = true;
                        return Err(serde::de::Error::custom("too many items"));
                    }
                    *self.remaining_items -= 1;
                    items.push(item);
                }
                Ok(items)
            }
        }

        deserializer.deserialize_any(ItemsVisitor {
            remaining_items: self.remaining_items,
            too_many: self.too_many,
        })
    }
}

struct BoundedProtonItemSeed<'a> {
    too_many: &'a mut bool,
}

impl<'de> serde::de::DeserializeSeed<'de> for BoundedProtonItemSeed<'_> {
    type Value = ProtonItem;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<Self::Value, D::Error> {
        struct ItemVisitor<'a> {
            too_many: &'a mut bool,
        }

        impl<'de> serde::de::Visitor<'de> for ItemVisitor<'_> {
            type Value = ProtonItem;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a Proton Pass item object")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut state: Option<u64> = None;
                let mut pinned = false;
                let mut alias_email: Option<String> = None;
                let mut data: Option<ProtonItemData> = None;
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "state" => {
                            state = map.next_value::<Option<CxfUint>>()?.and_then(|v| v.0);
                        }
                        "pinned" => {
                            pinned = map
                                .next_value::<Option<ProtonBool>>()?
                                .is_some_and(|flag| flag.0);
                        }
                        "aliasEmail" => {
                            alias_email = map.next_value::<Option<String>>()?;
                        }
                        "data" => {
                            data = Some(map.next_value_seed(BoundedProtonItemDataSeed {
                                too_many: self.too_many,
                            })?);
                        }
                        _ => {
                            let _ = map.next_value::<serde::de::IgnoredAny>()?;
                        }
                    }
                }
                let data = data.ok_or_else(|| serde::de::Error::missing_field("data"))?;
                Ok(ProtonItem {
                    state,
                    pinned,
                    alias_email,
                    data,
                })
            }
        }

        deserializer.deserialize_map(ItemVisitor {
            too_many: self.too_many,
        })
    }
}

struct BoundedProtonItemDataSeed<'a> {
    too_many: &'a mut bool,
}

impl<'de> serde::de::DeserializeSeed<'de> for BoundedProtonItemDataSeed<'_> {
    type Value = ProtonItemData;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<Self::Value, D::Error> {
        struct DataVisitor<'a> {
            too_many: &'a mut bool,
        }

        impl<'de> serde::de::Visitor<'de> for DataVisitor<'_> {
            type Value = ProtonItemData;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a Proton Pass item data object")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut kind = String::new();
                let mut metadata = ProtonMetadata::default();
                let mut content = ProtonContent::default();
                let mut extra_fields = Vec::new();
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "type" => kind = map.next_value::<Option<String>>()?.unwrap_or_default(),
                        "metadata" => {
                            metadata = map
                                .next_value::<Option<ProtonMetadata>>()?
                                .unwrap_or_default();
                        }
                        "content" => {
                            content = ProtonContent(
                                map.next_value::<Option<BTreeMap<String, Value>>>()?
                                    .unwrap_or_default(),
                            );
                        }
                        "extraFields" => {
                            extra_fields = map.next_value_seed(BoundedProtonExtraFieldsSeed {
                                too_many: self.too_many,
                            })?;
                        }
                        _ => {
                            let _ = map.next_value::<serde::de::IgnoredAny>()?;
                        }
                    }
                }
                Ok(ProtonItemData {
                    kind,
                    metadata,
                    content,
                    extra_fields,
                })
            }
        }

        deserializer.deserialize_map(DataVisitor {
            too_many: self.too_many,
        })
    }
}

struct BoundedProtonExtraFieldsSeed<'a> {
    too_many: &'a mut bool,
}

impl<'de> serde::de::DeserializeSeed<'de> for BoundedProtonExtraFieldsSeed<'_> {
    type Value = Vec<ProtonExtraField>;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<Self::Value, D::Error> {
        struct ExtraFieldsVisitor<'a> {
            too_many: &'a mut bool,
        }

        impl<'de> serde::de::Visitor<'de> for ExtraFieldsVisitor<'_> {
            type Value = Vec<ProtonExtraField>;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a sequence of Proton Pass extra fields")
            }

            fn visit_unit<E: serde::de::Error>(self) -> std::result::Result<Self::Value, E> {
                Ok(Vec::new())
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut fields =
                    Vec::with_capacity(seq.size_hint().unwrap_or(0).min(MAX_PROTON_EXTRA_FIELDS));
                while let Some(field) = seq.next_element::<ProtonExtraField>()? {
                    if fields.len() >= MAX_PROTON_EXTRA_FIELDS {
                        *self.too_many = true;
                        return Err(serde::de::Error::custom("too many extra fields"));
                    }
                    fields.push(field);
                }
                Ok(fields)
            }
        }

        deserializer.deserialize_any(ExtraFieldsVisitor {
            too_many: self.too_many,
        })
    }
}

/// Inserts a non-empty custom field value, deduplicating exact repeats and
/// numbering colliding labels (`Name 2`, `Name 3`, ...) up to a small bound.
/// Any discarded string is zeroized.
fn insert_proton_field(target: &mut BTreeMap<String, String>, name: &str, mut value: String) {
    let trimmed_name = name.trim();
    if trimmed_name.is_empty() || value.is_empty() {
        value.zeroize();
        return;
    }
    if let Some(existing) = target.get(trimmed_name) {
        if existing == &value {
            value.zeroize();
            return;
        }
    } else {
        target.insert(trimmed_name.to_owned(), value);
        return;
    }
    for suffix in 2..=MAX_PROTON_FIELD_COLLISIONS + 1 {
        let candidate = format!("{trimmed_name} {suffix}");
        if let Some(existing) = target.get(&candidate) {
            if existing == &value {
                value.zeroize();
                return;
            }
        } else {
            target.insert(candidate, value);
            return;
        }
    }
    value.zeroize();
}

fn take_btree_string(map: &mut BTreeMap<String, Value>, key: &str) -> String {
    match map.get_mut(key) {
        Some(Value::String(text)) => std::mem::take(text),
        _ => String::new(),
    }
}

fn take_btree_scalar(map: &mut BTreeMap<String, Value>, key: &str) -> String {
    match map.get_mut(key) {
        Some(Value::String(text)) => std::mem::take(text),
        Some(Value::Number(num)) => num.to_string(),
        Some(Value::Bool(flag)) => flag.to_string(),
        _ => String::new(),
    }
}

fn take_json_obj_string(map: &mut serde_json::Map<String, Value>, key: &str) -> String {
    match map.get_mut(key) {
        Some(Value::String(text)) => std::mem::take(text),
        _ => String::new(),
    }
}

fn take_json_obj_scalar(map: &mut serde_json::Map<String, Value>, key: &str) -> String {
    match map.get_mut(key) {
        Some(Value::String(text)) => std::mem::take(text),
        Some(Value::Number(num)) => num.to_string(),
        Some(Value::Bool(flag)) => flag.to_string(),
        _ => String::new(),
    }
}

fn parse_proton_expiry(raw: &str) -> Option<(String, String)> {
    let trimmed = raw.trim();
    if let Some(parsed) = parse_cxf_expiry(trimmed) {
        return Some(parsed);
    }
    // Tolerate YYYY-MM-DD by dropping the day segment.
    let mut parts = trimmed.split('-');
    let year = parts.next()?;
    let month = parts.next()?;
    let day = parts.next()?;
    if parts.next().is_none()
        && year.len() == 4
        && day.len() <= 2
        && day.bytes().all(|b| b.is_ascii_digit())
    {
        return parse_cxf_expiry(&format!("{year}-{month}"));
    }
    None
}

fn take_proton_extra_fields_from_value(
    value: &mut Value,
    section_prefix: Option<&str>,
    target: &mut BTreeMap<String, String>,
) {
    let Value::Array(entries) = value else {
        return;
    };
    for entry in entries.iter_mut().take(MAX_PROTON_EXTRA_FIELDS) {
        let Value::Object(map) = entry else {
            continue;
        };
        let mut field_name = take_json_obj_string(map, "fieldName");
        let mut field_type = take_json_obj_string(map, "type");
        let val = match map.get_mut("data") {
            Some(Value::Object(data)) => match field_type.as_str() {
                "totp" => {
                    let uri = take_json_obj_scalar(data, "totpUri");
                    if !uri.is_empty() {
                        uri
                    } else {
                        take_json_obj_scalar(data, "content")
                    }
                }
                "timestamp" => {
                    let ts = take_json_obj_scalar(data, "timestamp");
                    if !ts.is_empty() {
                        ts
                    } else {
                        take_json_obj_scalar(data, "content")
                    }
                }
                _ => {
                    let content = take_json_obj_scalar(data, "content");
                    if !content.is_empty() {
                        content
                    } else {
                        let uri = take_json_obj_scalar(data, "totpUri");
                        if !uri.is_empty() {
                            uri
                        } else {
                            take_json_obj_scalar(data, "timestamp")
                        }
                    }
                }
            },
            _ => String::new(),
        };
        let trimmed_name = field_name.trim();
        let label = match (section_prefix, trimmed_name.is_empty()) {
            (Some(sec), false) if !sec.is_empty() => format!("{sec}: {trimmed_name}"),
            (Some(sec), true) if !sec.is_empty() => sec.to_owned(),
            (_, false) => trimmed_name.to_owned(),
            _ => String::new(),
        };
        insert_proton_field(target, &label, val);
        field_name.zeroize();
        field_type.zeroize();
    }
}

fn take_proton_sections_from_map(
    content: &mut BTreeMap<String, Value>,
    key: &str,
    target: &mut BTreeMap<String, String>,
) {
    let Some(Value::Array(sections)) = content.get_mut(key) else {
        return;
    };
    for section in sections.iter_mut().take(MAX_PROTON_EXTRA_FIELDS) {
        let Value::Object(map) = section else {
            continue;
        };
        let mut section_name = take_json_obj_string(map, "sectionName");
        let prefix = section_name.trim().to_owned();
        if let Some(fields) = map.get_mut("sectionFields") {
            take_proton_extra_fields_from_value(
                fields,
                (!prefix.is_empty()).then_some(prefix.as_str()),
                target,
            );
        }
        section_name.zeroize();
    }
}

fn apply_proton_extra_fields(
    extra_fields: Vec<ProtonExtraField>,
    kind: ItemKind,
    totp_secret: &mut Option<String>,
    custom_fields: &mut BTreeMap<String, String>,
) {
    for mut field in extra_fields {
        let mut value = match field.kind.as_str() {
            "totp" => field
                .data
                .totp_uri
                .take()
                .filter(|v| !v.is_empty())
                .or_else(|| field.data.content.take())
                .unwrap_or_default(),
            "timestamp" => field
                .data
                .timestamp
                .take()
                .filter(|v| !v.is_empty())
                .or_else(|| field.data.content.take())
                .unwrap_or_default(),
            _ => field
                .data
                .content
                .take()
                .filter(|v| !v.is_empty())
                .or_else(|| field.data.totp_uri.take().filter(|v| !v.is_empty()))
                .or_else(|| field.data.timestamp.take())
                .unwrap_or_default(),
        };
        if kind == ItemKind::Login && field.kind == "totp" && totp_secret.is_none() {
            let trimmed = value.trim();
            if !trimmed.is_empty() {
                *totp_secret = Some(trimmed.to_owned());
                value.zeroize();
                continue;
            }
        }
        let label = if field.field_name.trim().is_empty() && field.kind == "totp" {
            "TOTP"
        } else {
            field.field_name.trim()
        };
        insert_proton_field(custom_fields, label, value);
    }
}

fn push_unique_url(urls: &mut Vec<String>, mut candidate: String) {
    let trimmed = candidate.trim();
    if trimmed.is_empty() || urls.iter().any(|existing| existing == trimmed) {
        candidate.zeroize();
        return;
    }
    let normalized = trimmed.to_owned();
    candidate.zeroize();
    urls.push(normalized);
}

fn collect_proton_urls_from_content(content: &mut BTreeMap<String, Value>) -> Vec<String> {
    let mut urls = Vec::new();
    if let Some(Value::Array(list)) = content.get_mut("urls") {
        for entry in list.iter_mut().take(MAX_PROTON_EXTRA_FIELDS) {
            if let Value::String(text) = entry {
                push_unique_url(&mut urls, std::mem::take(text));
            }
        }
    }
    if let Some(Value::Array(list)) = content.get_mut("autofillUrls") {
        for entry in list.iter_mut().take(MAX_PROTON_EXTRA_FIELDS) {
            match entry {
                Value::String(text) => push_unique_url(&mut urls, std::mem::take(text)),
                Value::Object(obj) => {
                    push_unique_url(&mut urls, take_json_obj_string(obj, "url"));
                }
                _ => {}
            }
        }
    }
    urls
}

fn assign_proton_urls(urls: Vec<String>, custom_fields: &mut BTreeMap<String, String>) -> String {
    let mut iter = urls.into_iter();
    let primary = iter.next().unwrap_or_default();
    for (idx, extra) in iter.enumerate() {
        insert_proton_field(custom_fields, &format!("URL {}", idx + 2), extra);
    }
    primary
}

fn apply_proton_card_content(
    content: &mut BTreeMap<String, Value>,
    custom_fields: &mut BTreeMap<String, String>,
) {
    let cardholder = take_btree_string(content, "cardholderName");
    insert_proton_field(custom_fields, card::CARDHOLDER, cardholder);

    let number = take_btree_string(content, "number");
    let detected_brand = card::brand_of(&number).map(str::to_owned);
    insert_proton_field(custom_fields, card::NUMBER, number);

    let brand = match content.get_mut("cardType") {
        Some(Value::Number(num)) => match num.as_u64() {
            Some(2) => Some("Visa".to_owned()),
            Some(3) => Some("Mastercard".to_owned()),
            Some(4) => Some("Amex".to_owned()),
            Some(1) => detected_brand.or_else(|| Some("Other".to_owned())),
            _ => detected_brand,
        },
        Some(Value::String(text)) => {
            let raw = Zeroizing::new(std::mem::take(text));
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("unspecified") {
                detected_brand
            } else if trimmed.eq_ignore_ascii_case("other") {
                detected_brand.or_else(|| Some("Other".to_owned()))
            } else if trimmed.eq_ignore_ascii_case("american express")
                || trimmed.eq_ignore_ascii_case("americanexpress")
            {
                Some("Amex".to_owned())
            } else {
                Some(trimmed.to_owned())
            }
        }
        _ => detected_brand,
    };
    if let Some(brand) = brand {
        insert_proton_field(custom_fields, card::BRAND, brand);
    }

    let expiry = Zeroizing::new(take_btree_string(content, "expirationDate"));
    if let Some((month, year)) = parse_proton_expiry(&expiry) {
        insert_proton_field(custom_fields, card::EXPIRY_MONTH, month);
        insert_proton_field(custom_fields, card::EXPIRY_YEAR, year);
    }

    let code = take_btree_string(content, "verificationNumber");
    insert_proton_field(custom_fields, card::SECURITY_CODE, code);

    let pin = take_btree_scalar(content, "pin");
    insert_proton_field(custom_fields, "PIN", pin);
}

fn apply_proton_identity_content(
    content: &mut BTreeMap<String, Value>,
    custom_fields: &mut BTreeMap<String, String>,
) {
    let first = take_btree_string(content, "firstName");
    let middle = take_btree_string(content, "middleName");
    let last = take_btree_string(content, "lastName");
    let full = Zeroizing::new(take_btree_string(content, "fullName"));

    let has_split_name =
        !first.trim().is_empty() || !middle.trim().is_empty() || !last.trim().is_empty();
    if has_split_name {
        insert_proton_field(custom_fields, crate::identity::FIRST_NAME, first);
        insert_proton_field(custom_fields, crate::identity::MIDDLE_NAME, middle);
        insert_proton_field(custom_fields, crate::identity::LAST_NAME, last);
        let full_trimmed = full.trim();
        if !full_trimmed.is_empty() {
            let joined: Vec<&str> = [
                crate::identity::FIRST_NAME,
                crate::identity::MIDDLE_NAME,
                crate::identity::LAST_NAME,
            ]
            .into_iter()
            .filter_map(|k| custom_fields.get(k).map(|v| v.trim()))
            .filter(|v| !v.is_empty())
            .collect();
            if joined.join(" ") != full_trimmed {
                insert_proton_field(custom_fields, "Full name", full_trimmed.to_owned());
            }
        }
    } else if !full.trim().is_empty() {
        let parts: Vec<&str> = full.split_whitespace().collect();
        match parts.as_slice() {
            [only] => {
                insert_proton_field(
                    custom_fields,
                    crate::identity::FIRST_NAME,
                    (*only).to_owned(),
                );
            }
            [first_part, last_part] => {
                insert_proton_field(
                    custom_fields,
                    crate::identity::FIRST_NAME,
                    (*first_part).to_owned(),
                );
                insert_proton_field(
                    custom_fields,
                    crate::identity::LAST_NAME,
                    (*last_part).to_owned(),
                );
            }
            [first_part, middle_parts @ .., last_part] => {
                insert_proton_field(
                    custom_fields,
                    crate::identity::FIRST_NAME,
                    (*first_part).to_owned(),
                );
                insert_proton_field(
                    custom_fields,
                    crate::identity::MIDDLE_NAME,
                    middle_parts.join(" "),
                );
                insert_proton_field(
                    custom_fields,
                    crate::identity::LAST_NAME,
                    (*last_part).to_owned(),
                );
            }
            [] => {}
        }
    }

    let company = take_btree_string(content, "company");
    let organization = take_btree_string(content, "organization");
    if !company.trim().is_empty() {
        let differs = !organization.trim().is_empty() && organization.trim() != company.trim();
        insert_proton_field(custom_fields, crate::identity::COMPANY, company);
        if differs {
            insert_proton_field(custom_fields, "Organization", organization);
        } else {
            let mut organization = organization;
            organization.zeroize();
        }
    } else {
        let mut company = company;
        company.zeroize();
        insert_proton_field(custom_fields, crate::identity::COMPANY, organization);
    }

    const DIRECT_FIELDS: [(&str, &str); 25] = [
        ("email", crate::identity::EMAIL),
        ("phoneNumber", crate::identity::PHONE),
        ("streetAddress", crate::identity::ADDRESS_1),
        ("floor", crate::identity::ADDRESS_2),
        ("county", crate::identity::ADDRESS_3),
        ("city", crate::identity::CITY),
        ("stateOrProvince", crate::identity::STATE),
        ("zipOrPostalCode", crate::identity::POSTAL_CODE),
        ("countryOrRegion", crate::identity::COUNTRY),
        ("socialSecurityNumber", crate::identity::SSN),
        ("passportNumber", crate::identity::PASSPORT_NUMBER),
        ("licenseNumber", crate::identity::LICENSE_NUMBER),
        ("birthdate", "Birthdate"),
        ("gender", "Gender"),
        ("jobTitle", "Job title"),
        ("workPhoneNumber", "Work phone"),
        ("workEmail", "Work email"),
        ("secondPhoneNumber", "Second phone"),
        ("website", "Website"),
        ("xHandle", "X handle"),
        ("linkedin", "LinkedIn"),
        ("reddit", "Reddit"),
        ("facebook", "Facebook"),
        ("yahoo", "Yahoo"),
        ("instagram", "Instagram"),
    ];
    for (src, dst) in DIRECT_FIELDS {
        let val = take_btree_string(content, src);
        insert_proton_field(custom_fields, dst, val);
    }

    for extra_key in [
        "extraPersonalDetails",
        "extraAddressDetails",
        "extraContactDetails",
        "extraWorkDetails",
    ] {
        if let Some(val) = content.get_mut(extra_key) {
            take_proton_extra_fields_from_value(val, None, custom_fields);
        }
    }
    take_proton_sections_from_map(content, "extraSections", custom_fields);
}

fn apply_proton_ssh_key_content(
    content: &mut BTreeMap<String, Value>,
    custom_fields: &mut BTreeMap<String, String>,
) {
    insert_proton_field(
        custom_fields,
        "Public key",
        take_btree_string(content, "publicKey"),
    );
    insert_proton_field(
        custom_fields,
        "Private key",
        take_btree_string(content, "privateKey"),
    );
    insert_proton_field(
        custom_fields,
        "Fingerprint",
        take_btree_string(content, "fingerprint"),
    );
    take_proton_sections_from_map(content, "sections", custom_fields);
}

fn apply_proton_wifi_content(
    content: &mut BTreeMap<String, Value>,
    custom_fields: &mut BTreeMap<String, String>,
) {
    insert_proton_field(custom_fields, "SSID", take_btree_string(content, "ssid"));
    insert_proton_field(
        custom_fields,
        "Password",
        take_btree_string(content, "password"),
    );
    let security = match content.get_mut("security") {
        Some(Value::Number(num)) => match num.as_u64() {
            Some(1) => Some("WPA".to_owned()),
            Some(2) => Some("WPA2".to_owned()),
            Some(3) => Some("WPA3".to_owned()),
            Some(4) => Some("WEP".to_owned()),
            _ => None,
        },
        Some(Value::String(text)) => {
            let raw = Zeroizing::new(std::mem::take(text));
            let trimmed = raw.trim();
            (!trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("unspecified"))
                .then(|| trimmed.to_owned())
        }
        _ => None,
    };
    if let Some(security) = security {
        insert_proton_field(custom_fields, "Security", security);
    }
    take_proton_sections_from_map(content, "sections", custom_fields);
}

fn apply_proton_custom_content(
    content: &mut BTreeMap<String, Value>,
    custom_fields: &mut BTreeMap<String, String>,
) {
    take_proton_sections_from_map(content, "sections", custom_fields);
}

fn parse_proton_pass_json(bytes: &[u8]) -> Result<(Vec<Item>, Vec<ImportWarning>)> {
    if bytes.starts_with(b"PK\x03\x04") {
        return Err(Error::InvalidImport(
            "extract data.json from the Proton Pass ZIP archive first".into(),
        ));
    }
    let trimmed_start = bytes
        .iter()
        .position(|byte| !byte.is_ascii_whitespace())
        .map(|pos| &bytes[pos..])
        .unwrap_or_default();
    if trimmed_start.starts_with(b"-----BEGIN PGP MESSAGE-----") {
        return Err(Error::InvalidImport(
            "Proton Pass export is encrypted; export as unencrypted JSON or CSV".into(),
        ));
    }

    let mut remaining_items = MAX_IMPORT_ITEMS;
    let mut too_many_flag = false;
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let parsed = serde::de::DeserializeSeed::deserialize(
        BoundedProtonExportSeed {
            remaining_items: &mut remaining_items,
            too_many: &mut too_many_flag,
        },
        &mut deserializer,
    )
    .and_then(|value| {
        deserializer.end()?;
        Ok(value)
    });
    let mut export = match parsed {
        Ok(export) => export,
        Err(_) if too_many_flag => return Err(too_many()),
        Err(error) => {
            return Err(Error::InvalidImport(format!(
                "not a Proton Pass JSON export (line {}, column {})",
                error.line(),
                error.column()
            )));
        }
    };
    if export.encrypted {
        return Err(Error::InvalidImport(
            "Proton Pass export is encrypted; export as unencrypted JSON or CSV".into(),
        ));
    }

    let mut items = Vec::new();
    let mut warnings = Vec::new();
    let mut row = 0_usize;

    for mut vault in std::mem::take(&mut export.vaults) {
        let vault_tag = vault.name.trim().to_owned();
        for mut source in std::mem::take(&mut vault.items) {
            row += 1;
            if source.state == Some(2) {
                warnings.push(ImportWarning {
                    row,
                    message: "trashed item; skipped".into(),
                });
                continue;
            }
            let item_type = source.data.kind.trim().to_owned();
            let kind = match item_type.as_str() {
                "login" | "alias" => ItemKind::Login,
                "note" | "sshKey" | "wifi" | "custom" => ItemKind::SecureNote,
                "creditCard" => ItemKind::Card,
                "identity" => ItemKind::Identity,
                _ => {
                    warnings.push(ImportWarning {
                        row,
                        message: "unsupported Proton Pass item type; skipped".into(),
                    });
                    continue;
                }
            };
            if source.data.metadata.name.trim().is_empty() {
                warnings.push(ImportWarning {
                    row,
                    message: "empty title; skipped".into(),
                });
                continue;
            }

            let mut username = String::new();
            let mut password = String::new();
            let mut url = String::new();
            let mut totp_secret: Option<String> = None;
            let mut custom_fields = BTreeMap::new();
            let content = &mut source.data.content.0;

            match item_type.as_str() {
                "login" => {
                    let mut item_username = take_btree_string(content, "itemUsername");
                    if item_username.is_empty() {
                        item_username = take_btree_string(content, "username");
                    }
                    let mut item_email = take_btree_string(content, "itemEmail");
                    if !item_username.is_empty() {
                        username = item_username;
                        if !item_email.is_empty() && item_email != username {
                            insert_proton_field(&mut custom_fields, "Email", item_email);
                        } else {
                            item_email.zeroize();
                        }
                    } else if !item_email.is_empty() {
                        username = item_email;
                    } else if let Some(alias) = source.alias_email.take() {
                        if !alias.trim().is_empty() {
                            username = alias;
                        }
                    }

                    password = take_btree_string(content, "password");

                    let raw_totp = Zeroizing::new(take_btree_string(content, "totpUri"));
                    let trimmed_totp = raw_totp.trim();
                    if !trimmed_totp.is_empty() {
                        totp_secret = Some(trimmed_totp.to_owned());
                    }

                    let urls = collect_proton_urls_from_content(content);
                    url = assign_proton_urls(urls, &mut custom_fields);

                    if let Some(Value::Array(passkeys)) = content.get("passkeys") {
                        let count = passkeys.len();
                        if count > 0 {
                            warnings.push(ImportWarning {
                                row,
                                message: format!(
                                    "{count} passkey{} not imported: Proton Pass exports passkeys in a \
                                     proprietary format; export via FIDO CXF to move passkeys",
                                    if count == 1 { " was" } else { "s were" }
                                ),
                            });
                        }
                    }
                }
                "alias" => {
                    if let Some(alias) = source.alias_email.take() {
                        if !alias.trim().is_empty() {
                            username = alias;
                        }
                    }
                    if username.is_empty() {
                        username = take_btree_string(content, "aliasEmail");
                    }
                }
                "note" => {}
                "creditCard" => apply_proton_card_content(content, &mut custom_fields),
                "identity" => apply_proton_identity_content(content, &mut custom_fields),
                "sshKey" => apply_proton_ssh_key_content(content, &mut custom_fields),
                "wifi" => apply_proton_wifi_content(content, &mut custom_fields),
                "custom" => apply_proton_custom_content(content, &mut custom_fields),
                _ => unreachable!(),
            }

            apply_proton_extra_fields(
                std::mem::take(&mut source.data.extra_fields),
                kind,
                &mut totp_secret,
                &mut custom_fields,
            );

            if !url.is_empty() && url::Url::parse(&url).is_err() {
                warnings.push(ImportWarning {
                    row,
                    message: "URL is not absolute; imported unchanged".into(),
                });
            }

            let mut raw_tags = Vec::new();
            if !vault_tag.is_empty() {
                raw_tags.push(vault_tag.clone());
            }
            if item_type == "alias" {
                raw_tags.push("alias".to_owned());
            }
            let tags = crate::normalize_tags(raw_tags);

            items.push(Item {
                id: crate::crypto::new_uuid_v4(),
                title: std::mem::take(&mut source.data.metadata.name),
                kind,
                username,
                password,
                url,
                notes: std::mem::take(&mut source.data.metadata.note),
                totp_secret,
                custom_fields,
                tags,
                favorite: source.pinned,
                passkeys: Vec::new(),
                attachments: Vec::new(),
                ssh_key: None,
                unknown_fields: BTreeMap::new(),
            });
        }
    }

    Ok((items, warnings))
}

fn parse_proton_csv_urls(raw_url: &str, raw_autofill: &str) -> Vec<String> {
    let mut urls = Vec::new();
    for part in raw_url.split(',') {
        push_unique_url(&mut urls, part.to_owned());
    }
    let trimmed_auto = raw_autofill.trim();
    if !trimmed_auto.is_empty() {
        if trimmed_auto.starts_with('[') {
            if let Ok(mut parsed) = serde_json::from_str::<Value>(trimmed_auto) {
                if let Value::Array(entries) = &mut parsed {
                    for entry in entries.iter_mut().take(MAX_PROTON_EXTRA_FIELDS) {
                        match entry {
                            Value::String(text) => push_unique_url(&mut urls, std::mem::take(text)),
                            Value::Object(obj) => {
                                push_unique_url(&mut urls, take_json_obj_string(obj, "url"));
                            }
                            _ => {}
                        }
                    }
                }
                wipe(&mut parsed);
            }
        } else {
            for part in trimmed_auto.split(',') {
                push_unique_url(&mut urls, part.to_owned());
            }
        }
    }
    urls
}

fn parse_proton_pass_csv(bytes: &[u8]) -> Result<(Vec<Item>, Vec<ImportWarning>)> {
    let mut reader = csv::ReaderBuilder::new()
        .flexible(true)
        .trim(csv::Trim::None)
        .from_reader(bytes);
    let headers = reader.headers()?.clone();
    let indices: HashMap<String, usize> = headers
        .iter()
        .enumerate()
        .map(|(index, name)| {
            (
                name.trim_start_matches('\u{feff}')
                    .trim()
                    .to_ascii_lowercase(),
                index,
            )
        })
        .collect();
    require_header(&indices, "name")?;
    require_header(&indices, "url")?;
    require_header(&indices, "username")?;
    require_header(&indices, "password")?;

    let mut items = Vec::new();
    let mut warnings = Vec::new();

    for (offset, record) in reader.records().enumerate() {
        let row = offset + 2;
        let record = record?;
        if record.iter().all(|cell| cell.trim().is_empty()) {
            continue;
        }
        if items.len() >= MAX_IMPORT_ITEMS {
            return Err(too_many());
        }

        let raw_type = field(&record, &indices, "type");
        let item_type = raw_type.trim().to_ascii_lowercase();
        let kind = match item_type.as_str() {
            "" | "login" | "alias" => ItemKind::Login,
            "note" | "sshkey" | "wifi" | "custom" => ItemKind::SecureNote,
            "creditcard" => ItemKind::Card,
            "identity" => ItemKind::Identity,
            _ => {
                warnings.push(ImportWarning {
                    row,
                    message: "unsupported Proton Pass entry type; skipped".into(),
                });
                continue;
            }
        };

        let mut raw_url = field(&record, &indices, "url");
        let mut raw_autofill = field(&record, &indices, "autofillurls");
        let mut raw_username = field(&record, &indices, "username");
        let mut raw_email = field(&record, &indices, "email");
        let mut raw_password = field(&record, &indices, "password");
        let mut raw_note = field(&record, &indices, "note");
        let mut raw_totp = field(&record, &indices, "totp");
        let mut raw_vault = field(&record, &indices, "vault");
        let mut title = field(&record, &indices, "name");

        let mut custom_fields = BTreeMap::new();
        let mut username = String::new();
        let mut password = String::new();
        let mut url = String::new();
        let notes;
        let mut totp_secret: Option<String> = None;

        match item_type.as_str() {
            "" | "login" => {
                if !raw_username.is_empty() {
                    username = std::mem::take(&mut raw_username);
                    if !raw_email.is_empty() && raw_email != username {
                        insert_proton_field(
                            &mut custom_fields,
                            "Email",
                            std::mem::take(&mut raw_email),
                        );
                    }
                } else if !raw_email.is_empty() {
                    username = std::mem::take(&mut raw_email);
                }
                password = std::mem::take(&mut raw_password);
                let urls = parse_proton_csv_urls(&raw_url, &raw_autofill);
                url = assign_proton_urls(urls, &mut custom_fields);
                notes = std::mem::take(&mut raw_note);
                let trimmed_totp = raw_totp.trim();
                if !trimmed_totp.is_empty() {
                    totp_secret = Some(trimmed_totp.to_owned());
                }
            }
            "alias" => {
                if !raw_username.is_empty() {
                    username = std::mem::take(&mut raw_username);
                } else if !raw_email.is_empty() {
                    username = std::mem::take(&mut raw_email);
                }
                notes = std::mem::take(&mut raw_note);
            }
            "note" => {
                notes = std::mem::take(&mut raw_note);
            }
            "creditcard" | "identity" | "sshkey" | "wifi" | "custom" => {
                let trimmed_note = raw_note.trim();
                if trimmed_note.starts_with('{') {
                    match serde_json::from_str::<BTreeMap<String, Value>>(trimmed_note) {
                        Ok(map) => {
                            let mut content = ProtonContent(map);
                            notes = take_btree_string(&mut content.0, "note");
                            match item_type.as_str() {
                                "creditcard" => {
                                    apply_proton_card_content(&mut content.0, &mut custom_fields);
                                }
                                "identity" => {
                                    apply_proton_identity_content(
                                        &mut content.0,
                                        &mut custom_fields,
                                    );
                                }
                                "sshkey" => {
                                    apply_proton_ssh_key_content(
                                        &mut content.0,
                                        &mut custom_fields,
                                    );
                                }
                                "wifi" => {
                                    apply_proton_wifi_content(&mut content.0, &mut custom_fields);
                                }
                                "custom" => {
                                    apply_proton_custom_content(&mut content.0, &mut custom_fields);
                                }
                                _ => unreachable!(),
                            }
                        }
                        Err(_) => {
                            notes = std::mem::take(&mut raw_note);
                            warnings.push(ImportWarning {
                                row,
                                message: "could not parse embedded item details; kept in notes"
                                    .into(),
                            });
                        }
                    }
                } else {
                    notes = std::mem::take(&mut raw_note);
                }
            }
            _ => unreachable!(),
        }

        raw_url.zeroize();
        raw_autofill.zeroize();
        raw_username.zeroize();
        raw_email.zeroize();
        raw_password.zeroize();
        raw_note.zeroize();
        raw_totp.zeroize();

        if title.trim().is_empty() {
            title = if !url.trim().is_empty() {
                url.clone()
            } else if !username.trim().is_empty() {
                username.clone()
            } else {
                format!("Imported entry {row}")
            };
            warnings.push(ImportWarning {
                row,
                message: "missing title; generated one".into(),
            });
        }
        if !url.is_empty() && url::Url::parse(&url).is_err() {
            warnings.push(ImportWarning {
                row,
                message: "URL is not absolute; imported unchanged".into(),
            });
        }

        let mut raw_tags = Vec::new();
        let trimmed_vault = raw_vault.trim();
        if !trimmed_vault.is_empty() {
            raw_tags.push(trimmed_vault.to_owned());
        }
        raw_vault.zeroize();
        if item_type == "alias" {
            raw_tags.push("alias".to_owned());
        }
        let tags = crate::normalize_tags(raw_tags);

        items.push(Item {
            id: crate::crypto::new_uuid_v4(),
            title,
            kind,
            username,
            password,
            url,
            notes,
            totp_secret,
            custom_fields,
            tags,
            favorite: false,
            passkeys: Vec::new(),
            attachments: Vec::new(),
            ssh_key: None,
            unknown_fields: BTreeMap::new(),
        });
    }

    Ok((items, warnings))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_p256_pkcs8_b64url() -> String {
        let mut der = vec![
            0x30, 0x41, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d,
            0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x04, 0x27,
            0x30, 0x25, 0x02, 0x01, 0x01, 0x04, 0x20,
        ];
        der.extend_from_slice(&[0x33u8; 32]);
        Base64UrlUnpadded::encode_string(&der)
    }

    #[test]
    fn bitwarden_edge_cases_passkey_dedup_flatten_values_and_errors() {
        // decoded() handles standard base64 '+' and '/', and seconds_of() handles month >= 3.
        assert_eq!(decoded("+/8="), Some(vec![0xfb, 0xff]));
        assert!(seconds_of("2024-06-15T12:30:45.123Z").unwrap() > 1_700_000_000);
        assert!(seconds_of("2024-13-01T00:00:00Z").is_none());

        // Malformed items field (triggers ItemsVisitor::expecting) & duplicate items key.
        assert!(preview_import(ImportFormat::BitwardenJson, br#"{"items": 123}"#).is_err());
        assert!(preview_import(
            ImportFormat::BitwardenJson,
            br#"{"items": [], "items": []}"#
        )
        .is_err());

        let pk_key = sample_p256_pkcs8_b64url();
        let bw_json = format!(
            r#"{{
                "items": [
                    {{
                        "type": 1,
                        "name": "Login With Dup Passkey And Relative URL",
                        "login": {{
                            "username": "u",
                            "password": "p",
                            "uris": [{{"uri": "not-an-absolute-url"}}],
                            "fido2Credentials": [
                                {{
                                    "credentialId": "b64.AQIDBA",
                                    "keyType": "public-key",
                                    "keyAlgorithm": "ECDSA",
                                    "keyCurve": "P-256",
                                    "keyValue": "{pk_key}",
                                    "rpId": "example.test",
                                    "userHandle": "AQID",
                                    "userName": "alice",
                                    "userDisplayName": "Alice",
                                    "counter": "2",
                                    "creationDate": "2024-07-01T00:00:00Z"
                                }},
                                {{
                                    "credentialId": "b64.AQIDBA",
                                    "keyType": "public-key",
                                    "keyAlgorithm": "ECDSA",
                                    "keyCurve": "P-256",
                                    "keyValue": "{pk_key}",
                                    "rpId": "example.test",
                                    "userHandle": "AQID",
                                    "userName": "alice"
                                }}
                            ]
                        }}
                    }},
                    {{
                        "type": 3,
                        "name": "Mixed Card Fields",
                        "fields": [{{"name": "Cardholder name", "value": "Existing Holder"}}],
                        "card": {{
                            "cardholderName": "Should Not Overwrite",
                            "expYear": 2029,
                            "active": true,
                            "ignoredNull": null,
                            "ignoredArr": [1, 2],
                            "brand": ""
                        }}
                    }}
                ]
            }}"#
        );
        let preview = preview_import(ImportFormat::BitwardenJson, bw_json.as_bytes()).unwrap();
        assert_eq!(preview.items.len(), 2);
        assert_eq!(preview.items[0].passkeys.len(), 1);
        assert!(preview
            .warnings
            .iter()
            .any(|w| w.message.contains("URL is not absolute")));
        assert!(preview
            .warnings
            .iter()
            .any(|w| w.message.contains("1 passkey was not imported")));
        assert_eq!(
            preview.items[1]
                .custom_fields
                .get(card::CARDHOLDER)
                .map(String::as_str),
            Some("Existing Holder")
        );
        assert_eq!(
            preview.items[1]
                .custom_fields
                .get(card::EXPIRY_YEAR)
                .map(String::as_str),
            Some("2029")
        );
        assert_eq!(
            preview.items[1]
                .custom_fields
                .get("active")
                .map(String::as_str),
            Some("true")
        );
    }

    #[test]
    fn fido_cxf_visitors_totp_expiry_bounds_and_edge_cases() {
        // parse_cxf_expiry edge cases.
        assert_eq!(
            parse_cxf_expiry("2028-05"),
            Some(("05".into(), "2028".into()))
        );
        assert_eq!(
            parse_cxf_expiry("05/2028"),
            Some(("05".into(), "2028".into()))
        );
        assert_eq!(parse_cxf_expiry("5/28"), Some(("05".into(), "2028".into())));
        assert_eq!(parse_cxf_expiry("13/2028"), None);
        assert_eq!(parse_cxf_expiry("bad"), None);

        // Visitor expecting() & duplicate fields & structural error checks.
        for bad in [
            br#"{"version": 1, "version": 1, "accounts": []}"#.as_slice(),
            br#"{"version": 1, "accounts": [], "accounts": []}"#.as_slice(),
            br#"{"version": 1, "accounts": 123}"#.as_slice(),
            br#"{"version": 1, "accounts": [123]}"#.as_slice(),
            br#"{"version": 1, "accounts": [{"collections": 123}]}"#.as_slice(),
            br#"{"version": 1, "accounts": [{"collections": [{"title": "x", "items": [123]}]}]}"#.as_slice(),
            br#"{"version": 1, "accounts": [{"items": 123}]}"#.as_slice(),
            br#"{"version": 1, "accounts": [{"items": [123]}]}"#.as_slice(),
            br#"{"version": 1, "accounts": [{"items": [{"title": "x", "credentials": 123}]}]}"#.as_slice(),
            br#"{"version": 1, "accounts": [{"items": [{"title": "x", "credentials": [{"type": "basic-auth", "username": []}]}]}]}"#.as_slice(),
            br#"{"version": 1, "accounts": [{"items": [{"title": "x", "credentials": [{"type": "basic-auth", "username": {"value": []}}]}]}]}"#.as_slice(),
        ] {
            assert!(preview_import(ImportFormat::FidoCxfJson, bad).is_err());
        }

        // Bounded limit checks in CXF: > MAX_CXF_CREDENTIALS_PER_ITEM, > MAX_CXF_ACCOUNTS, > MAX_CXF_COLLECTIONS.
        let many_creds = format!(
            r#"{{"version":1,"accounts":[{{"items":[{{"title":"x","credentials":[{}]}}]}}]}}"#,
            vec!["{}"; MAX_CXF_CREDENTIALS_PER_ITEM + 1].join(",")
        );
        assert!(matches!(
            preview_import(ImportFormat::FidoCxfJson, many_creds.as_bytes()),
            Err(Error::InvalidImport(msg)) if msg.contains("more than")
        ));
        let many_accounts = format!(
            r#"{{"version":1,"accounts":[{}]}}"#,
            vec!["{}"; MAX_CXF_ACCOUNTS + 1].join(",")
        );
        assert!(matches!(
            preview_import(ImportFormat::FidoCxfJson, many_accounts.as_bytes()),
            Err(Error::InvalidImport(msg)) if msg.contains("more than")
        ));
        let many_colls = format!(
            r#"{{"version":1,"accounts":[{{"collections":[{}]}}]}}"#,
            vec!["{}"; MAX_CXF_COLLECTIONS + 1].join(",")
        );
        assert!(matches!(
            preview_import(ImportFormat::FidoCxfJson, many_colls.as_bytes()),
            Err(Error::InvalidImport(msg)) if msg.contains("more than")
        ));

        // Comprehensive valid CXF exercising: integer version, all CxfFieldValue/CxfScalar/CxfUint/CxfLinkedItem visitors,
        // empty title skip, blank collection title, basic-auth urls fallback, duplicate passkeys, TOTP variants & warnings,
        // multi-note joining, custom-fields dedup/empty, unsafe unknown cred type, relative URL warning.
        let pk_key = sample_p256_pkcs8_b64url();
        let cxf = format!(
            r#"{{
                "version": 1,
                "accounts": [{{
                    "collections": [
                        {{"title": "   ", "items": ["id-1"]}},
                        {{"title": "Team", "items": ["id\"1", {{"item": "id-2", "extra": true}}]}}
                    ],
                    "items": [
                        {{"title": "   ", "credentials": []}},
                        {{
                            "id": "id\"1",
                            "title": "Scalar Login",
                            "tags": ["tag-a"],
                            "creationAt": -5,
                            "ignoredKey": 1,
                            "credentials": [
                                {{
                                    "type": "basic-auth",
                                    "username": "esc\"user",
                                    "password": {{"value": "esc\"pw"}},
                                    "urls": ["not-absolute"]
                                }},
                                {{
                                    "type": "passkey",
                                    "credentialId": "AQIDBA",
                                    "rpId": "example.test",
                                    "userHandle": "AQID",
                                    "key": "{pk_key}",
                                    "counter": null
                                }},
                                {{
                                    "type": "passkey",
                                    "credentialId": "AQIDBA",
                                    "rpId": "example.test",
                                    "userHandle": "AQID",
                                    "key": "{pk_key}"
                                }},
                                {{"type": "totp"}},
                                {{"type": "totp", "secret": "   "}},
                                {{"type": "totp", "secret": "JBSWY3DPEHPK3PXP", "period": 0}},
                                {{"type": "totp", "secret": "JBSWY3DPEHPK3PXP", "digits": 7}},
                                {{"type": "totp", "secret": "JBSWY3DPEHPK3PXP", "algorithm": "MD5"}},
                                {{"type": "totp", "secret": "BAD!SECRET", "digits": 8}},
                                {{"type": "totp", "secret": "JBSWY3DPEHPK3PXP", "algorithm": "SHA-512", "digits": 8}},
                                {{"type": "note", "content": "First note"}},
                                {{"type": "note", "content": "Second note"}},
                                {{
                                    "type": "custom-fields",
                                    "fields": [
                                        {{"label": "Dup", "value": -42}},
                                        {{"label": "Dup", "value": 3.5}},
                                        {{"label": "Flag", "value": true}},
                                        {{"label": "NullVal", "value": null}},
                                        {{"label": "", "value": "dropped"}}
                                    ]
                                }},
                                {{"type": "UNSAFE TYPE!"}}
                            ]
                        }},
                        {{
                            "id": "id-2",
                            "title": "OTP URI & Card Scalars",
                            "credentials": [
                                {{"type": "basic-auth", "username": -7, "password": 99}},
                                {{"type": "totp", "secret": "otpauth://totp/Ex?secret=JBSWY3DPEHPK3PXP"}},
                                {{"type": "credit-card", "number": true, "fullName": null, "pin": ""}},
                                {{"type": "credit-card", "number": "duplicate-ignored"}}
                            ]
                        }},
                        {{
                            "title": "Default Alg 8-digit TOTP",
                            "credentials": [
                                {{"type": "totp", "secret": "JBSWY3DPEHPK3PXP", "digits": 8}}
                            ]
                        }}
                    ]
                }}]
            }}"#
        );
        let preview = preview_import(ImportFormat::FidoCxfJson, cxf.as_bytes()).unwrap();
        assert_eq!(preview.items.len(), 3);
        let first = &preview.items[0];
        assert_eq!(first.username, "esc\"user");
        assert_eq!(first.password, "esc\"pw");
        assert_eq!(first.url, "not-absolute");
        assert_eq!(first.notes, "First note\n\nSecond note");
        assert!(first
            .totp_secret
            .as_deref()
            .unwrap()
            .contains("algorithm=SHA512"));
        assert_eq!(
            first.custom_fields.get("Dup").map(String::as_str),
            Some("-42")
        );
        assert_eq!(
            first.custom_fields.get("Flag").map(String::as_str),
            Some("true")
        );
        assert!(preview
            .warnings
            .iter()
            .any(|w| w.message.contains("empty title")));
        assert!(preview
            .warnings
            .iter()
            .any(|w| w.message.contains("TOTP period")));
        assert!(preview
            .warnings
            .iter()
            .any(|w| w.message.contains("TOTP digits")));
        assert!(preview
            .warnings
            .iter()
            .any(|w| w.message.contains("unsupported TOTP algorithm")));
        assert!(preview
            .warnings
            .iter()
            .any(|w| w.message.contains("invalid TOTP secret")));
        assert!(preview
            .warnings
            .iter()
            .any(|w| w.message == "unsupported CXF credential type; skipped"));
        assert!(preview
            .warnings
            .iter()
            .any(|w| w.message.contains("URL is not absolute")));
        assert_eq!(
            preview.items[1].totp_secret.as_deref(),
            Some("otpauth://totp/Ex?secret=JBSWY3DPEHPK3PXP")
        );
        assert!(preview.items[2]
            .totp_secret
            .as_deref()
            .unwrap()
            .contains("algorithm=SHA1"));
    }

    #[test]
    fn proton_pass_json_and_csv_edge_cases_visitors_and_bounds() {
        // parse_proton_expiry YYYY-MM-DD and invalid.
        assert_eq!(
            parse_proton_expiry("2028-09-30"),
            Some(("09".into(), "2028".into()))
        );
        assert_eq!(parse_proton_expiry("not-a-date"), None);

        // insert_proton_field dedup, numbered collisions, and collision cap.
        let mut fields = BTreeMap::new();
        insert_proton_field(&mut fields, "Note", "val-1".into());
        insert_proton_field(&mut fields, "Note", "val-1".into()); // exact dup ignored
        insert_proton_field(&mut fields, "Note", "val-2".into()); // becomes "Note 2"
        insert_proton_field(&mut fields, "Note", "val-2".into()); // exact dup of "Note 2" ignored
        assert_eq!(fields.get("Note 2").map(String::as_str), Some("val-2"));
        for idx in 3..=(MAX_PROTON_FIELD_COLLISIONS + 4) {
            insert_proton_field(&mut fields, "Note", format!("val-{idx}"));
        }
        assert_eq!(fields.len(), MAX_PROTON_FIELD_COLLISIONS + 1);

        // Proton Pass JSON structural/expecting/duplicate/bounds errors.
        for bad in [
            br#"{"vaults": {}, "vaults": {}}"#.as_slice(),
            br#"{"vaults": 123}"#.as_slice(),
            br#"{"vaults": [123]}"#.as_slice(),
            br#"{"vaults": [{"items": 123}]}"#.as_slice(),
            br#"{"vaults": [{"items": [123]}]}"#.as_slice(),
            br#"{"vaults": [{"items": [{"data": 123}]}]}"#.as_slice(),
            br#"{"vaults": [{"items": [{"data": {"metadata": 123}}]}]}"#.as_slice(),
            br#"{"vaults": [{"items": [{"data": {"extraFields": [{"data": 123}]}}]}]}"#.as_slice(),
        ] {
            assert!(preview_import(ImportFormat::ProtonPassJson, bad).is_err());
        }

        // Bounded limits: > MAX_PROTON_EXTRA_FIELDS, > MAX_PROTON_VAULTS (array and map).
        let many_ef = format!(
            r#"{{"vaults":[{{"items":[{{"data":{{"type":"note","metadata":{{"name":"x"}},"extraFields":[{}]}}}}]}}]}}"#,
            vec!["{}"; MAX_PROTON_EXTRA_FIELDS + 1].join(",")
        );
        assert!(matches!(
            preview_import(ImportFormat::ProtonPassJson, many_ef.as_bytes()),
            Err(Error::InvalidImport(msg)) if msg.contains("more than")
        ));
        let many_vaults_arr = format!(
            r#"{{"vaults":[{}]}}"#,
            vec!["{}"; MAX_PROTON_VAULTS + 1].join(",")
        );
        assert!(matches!(
            preview_import(ImportFormat::ProtonPassJson, many_vaults_arr.as_bytes()),
            Err(Error::InvalidImport(msg)) if msg.contains("more than")
        ));
        let many_vaults_map = format!(
            r#"{{"vaults":{{{}}}}}"#,
            (0..=MAX_PROTON_VAULTS)
                .map(|i| format!(r#""v{i}":{{}}"#))
                .collect::<Vec<_>>()
                .join(",")
        );
        assert!(matches!(
            preview_import(ImportFormat::ProtonPassJson, many_vaults_map.as_bytes()),
            Err(Error::InvalidImport(msg)) if msg.contains("more than")
        ));

        // Comprehensive Proton Pass JSON exercising visitors, null/ignored keys, card types,
        // identity name splits & sections, wifi security variants, login/alias fallbacks, extra fields.
        let proton_json = r#"{
            "encrypted": null,
            "vaults": [
                {"name": "Empty", "items": null, "extraVaultKey": 1},
                {
                    "name": "Personal",
                    "items": [
                        {
                            "state": 1,
                            "pinned": -1,
                            "extraItemKey": true,
                            "data": {
                                "type": "login",
                                "extraDataKey": 42,
                                "metadata": {"name": "Email Only Login", "extraMeta": 1},
                                "content": {
                                    "itemEmail": "only@example.test",
                                    "autofillUrls": ["https://auto.test", 123]
                                },
                                "extraFields": [
                                    {"fieldName": "", "type": "totp", "data": {"totpUri": "JBSWY3DPEHPK3PXP"}, "extraFieldKey": 1},
                                    {"fieldName": "", "type": "totp", "data": {"totpUri": "SECONDSECRET"}},
                                    {"fieldName": "NullData", "type": "text", "data": null},
                                    {"fieldName": "IgnoredDataKey", "type": "text", "data": {"content": "ok", "other": 9}}
                                ]
                            }
                        },
                        {
                            "pinned": null,
                            "aliasEmail": "alias-login@passmail.test",
                            "data": {
                                "type": "login",
                                "metadata": {"name": "Alias Fallback Login"},
                                "content": {}
                            }
                        },
                        {
                            "data": {
                                "type": "alias",
                                "metadata": {"name": "Content Alias"},
                                "content": {"aliasEmail": "inner-alias@passmail.test"}
                            }
                        },
                        {
                            "data": {
                                "type": "creditCard",
                                "metadata": {"name": "Card MC"},
                                "content": {"cardType": 3, "pin": 1234, "expirationDate": "2028-11-30"}
                            }
                        },
                        {
                            "data": {
                                "type": "creditCard",
                                "metadata": {"name": "Card Other Num"},
                                "content": {"cardType": 1, "pin": true}
                            }
                        },
                        {
                            "data": {
                                "type": "creditCard",
                                "metadata": {"name": "Card Str Variants 1"},
                                "content": {"cardType": "American Express"}
                            }
                        },
                        {
                            "data": {
                                "type": "creditCard",
                                "metadata": {"name": "Card Str Variants 2"},
                                "content": {"cardType": "other"}
                            }
                        },
                        {
                            "data": {
                                "type": "creditCard",
                                "metadata": {"name": "Card Str Variants 3"},
                                "content": {"cardType": "Discover"}
                            }
                        },
                        {
                            "data": {
                                "type": "creditCard",
                                "metadata": {"name": "Card Unspecified"},
                                "content": {"cardType": "unspecified"}
                            }
                        },
                        {
                            "data": {
                                "type": "creditCard",
                                "metadata": {"name": "Card Null Type"},
                                "content": {"cardType": null}
                            }
                        },
                        {
                            "data": {
                                "type": "identity",
                                "metadata": {"name": "Split Plus Full"},
                                "content": {
                                    "firstName": "Jane",
                                    "lastName": "Doe",
                                    "fullName": "Dr. Jane Q. Doe",
                                    "company": "Acme",
                                    "organization": "Acme",
                                    "extraPersonalDetails": "not-an-array",
                                    "extraAddressDetails": [
                                        "not-an-object",
                                        {"fieldName": "T1", "type": "totp", "data": {"totpUri": "OTP1"}},
                                        {"fieldName": "T2", "type": "totp", "data": {"content": "OTP2"}},
                                        {"fieldName": "D1", "type": "timestamp", "data": {"timestamp": 1700000000}},
                                        {"fieldName": "D2", "type": "timestamp", "data": {"content": true}},
                                        {"fieldName": "X1", "type": "other", "data": {"totpUri": "FALLBACK_URI"}},
                                        {"fieldName": "X2", "type": "other", "data": {"timestamp": 999}},
                                        {"fieldName": "X3", "type": "other", "data": {"content": null}},
                                        {"fieldName": "X4", "type": "other", "data": "not-obj"},
                                        {"fieldName": "", "type": "text", "data": {"content": "dropped"}}
                                    ],
                                    "extraSections": [
                                        "not-a-section",
                                        {
                                            "sectionName": "NotesSec",
                                            "sectionFields": [
                                                {"fieldName": "", "type": "text", "data": {"content": "unnamed-in-sec"}}
                                            ]
                                        }
                                    ]
                                }
                            }
                        },
                        {
                            "data": {
                                "type": "identity",
                                "metadata": {"name": "Single Word Name"},
                                "content": {"fullName": "Cher"}
                            }
                        },
                        {
                            "data": {
                                "type": "identity",
                                "metadata": {"name": "Two Word Name"},
                                "content": {"fullName": "Ada Lovelace"}
                            }
                        },
                        {
                            "data": {
                                "type": "wifi",
                                "metadata": {"name": "Wifi WPA"},
                                "content": {"ssid": "Net1", "security": 1}
                            }
                        },
                        {
                            "data": {
                                "type": "wifi",
                                "metadata": {"name": "Wifi WEP"},
                                "content": {"ssid": "Net2", "security": 4}
                            }
                        },
                        {
                            "data": {
                                "type": "wifi",
                                "metadata": {"name": "Wifi Unknown Num"},
                                "content": {"ssid": "Net3", "security": 99}
                            }
                        },
                        {
                            "data": {
                                "type": "wifi",
                                "metadata": {"name": "Wifi String"},
                                "content": {"ssid": "Net4", "security": "WPA3-Enterprise"}
                            }
                        },
                        {
                            "data": {
                                "type": "wifi",
                                "metadata": {"name": "Wifi Null"},
                                "content": {"ssid": "Net5", "security": null}
                            }
                        },
                        {
                            "data": {
                                "type": "note",
                                "metadata": null,
                                "content": {}
                            }
                        }
                    ]
                }
            ]
        }"#;
        let preview = preview_import(ImportFormat::ProtonPassJson, proton_json.as_bytes()).unwrap();
        assert_eq!(preview.items.len(), 18);
        assert_eq!(preview.items[0].username, "only@example.test");
        assert_eq!(preview.items[0].url, "https://auto.test");
        assert_eq!(
            preview.items[0].totp_secret.as_deref(),
            Some("JBSWY3DPEHPK3PXP")
        );
        assert_eq!(
            preview.items[0]
                .custom_fields
                .get("TOTP")
                .map(String::as_str),
            Some("SECONDSECRET")
        );
        assert_eq!(preview.items[1].username, "alias-login@passmail.test");
        assert_eq!(preview.items[2].username, "inner-alias@passmail.test");
        assert_eq!(
            preview.items[3]
                .custom_fields
                .get(card::BRAND)
                .map(String::as_str),
            Some("Mastercard")
        );
        assert_eq!(
            preview.items[3]
                .custom_fields
                .get("PIN")
                .map(String::as_str),
            Some("1234")
        );
        assert_eq!(
            preview.items[4]
                .custom_fields
                .get(card::BRAND)
                .map(String::as_str),
            Some("Other")
        );
        assert_eq!(
            preview.items[5]
                .custom_fields
                .get(card::BRAND)
                .map(String::as_str),
            Some("Amex")
        );
        assert_eq!(
            preview.items[6]
                .custom_fields
                .get(card::BRAND)
                .map(String::as_str),
            Some("Other")
        );
        assert_eq!(
            preview.items[7]
                .custom_fields
                .get(card::BRAND)
                .map(String::as_str),
            Some("Discover")
        );
        assert_eq!(
            preview.items[10]
                .custom_fields
                .get("Full name")
                .map(String::as_str),
            Some("Dr. Jane Q. Doe")
        );
        assert_eq!(
            preview.items[10]
                .custom_fields
                .get("NotesSec")
                .map(String::as_str),
            Some("unnamed-in-sec")
        );
        assert_eq!(
            preview.items[11]
                .custom_fields
                .get(crate::identity::FIRST_NAME)
                .map(String::as_str),
            Some("Cher")
        );
        assert_eq!(
            preview.items[12]
                .custom_fields
                .get(crate::identity::LAST_NAME)
                .map(String::as_str),
            Some("Lovelace")
        );
        assert_eq!(
            preview.items[13]
                .custom_fields
                .get("Security")
                .map(String::as_str),
            Some("WPA")
        );
        assert_eq!(
            preview.items[14]
                .custom_fields
                .get("Security")
                .map(String::as_str),
            Some("WEP")
        );
        assert_eq!(
            preview.items[16]
                .custom_fields
                .get("Security")
                .map(String::as_str),
            Some("WPA3-Enterprise")
        );

        // Proton Pass CSV edge cases: JSON string autofillUrls, alias with username, sshKey & custom embedded JSON.
        let proton_csv = concat!(
            "name,url,autofillUrls,username,email,password,note,totp,type,vault\n",
            "Login Auto,https://a.test,\"[\"\"https://b.test\"\", 123]\",u,,pw,,,login,Work\n",
            "Alias User,,,alias-user,alias-email@test.tld,,,,alias,Work\n",
            "SSH Row,,,,,,\"{\"\"publicKey\"\":\"\"ssh-ed25519 AAAA\"\",\"\"note\"\":\"\"k\"\"}\",,sshKey,Work\n",
            "Custom Row,,,,,,\"{\"\"sections\"\":[{\"\"sectionName\"\":\"\"S\"\",\"\"sectionFields\"\":[{\"\"fieldName\"\":\"\"F\"\",\"\"type\"\":\"\"text\"\",\"\"data\"\":{\"\"content\"\":\"\"V\"\"}}]}]}\",,custom,Work\n"
        );
        let csv_prev = preview_import(ImportFormat::ProtonPassCsv, proton_csv.as_bytes()).unwrap();
        assert_eq!(csv_prev.items.len(), 4);
        assert_eq!(
            csv_prev.items[0]
                .custom_fields
                .get("URL 2")
                .map(String::as_str),
            Some("https://b.test")
        );
        assert_eq!(csv_prev.items[1].username, "alias-user");
        assert_eq!(
            csv_prev.items[2]
                .custom_fields
                .get("Public key")
                .map(String::as_str),
            Some("ssh-ed25519 AAAA")
        );
        assert_eq!(
            csv_prev.items[3]
                .custom_fields
                .get("S: F")
                .map(String::as_str),
            Some("V")
        );
    }
}
