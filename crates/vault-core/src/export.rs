// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Portable FIDO Credential Exchange Format (CXF 1.0) JSON exporter.
//!
//! Exports live (non-deleted) vault items into canonical unencrypted FIDO CXF
//! 1.0 JSON so owners can migrate passwords, TOTP secrets, passkeys, cards,
//! identities, secure notes, custom fields, and tags to other CXF-compatible
//! password managers, or round-trip back through [`crate::preview_import`] with
//! [`crate::ImportFormat::FidoCxfJson`].
//!
//! Because CXF JSON is plaintext, callers must explicitly confirm the device's
//! vault password via [`crate::Vault::export_fido_cxf`] and keep serialized
//! bytes inside native code (writing directly to a private `0600` file rather
//! than sending plaintext across a UI bridge).

use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    io::Write,
};

use base64ct::{Base64UrlUnpadded, Encoding};
use serde::Serialize;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::{card, identity, passkey, util, Item, ItemKind, Result};

/// Default exporter label written into the FIDO CXF 1.0 header.
const EXPORTER_NAME: &str = "Open Secret Manager";

/// Options controlling a FIDO CXF 1.0 portable export.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CxfExportOptions {
    /// Whether to include P-256 passkey private keys in the exported JSON.
    pub include_passkeys: bool,
}

impl Default for CxfExportOptions {
    fn default() -> Self {
        Self {
            include_passkeys: true,
        }
    }
}

/// Non-secret counts describing a completed FIDO CXF 1.0 export.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CxfExportSummary {
    pub items: usize,
    pub logins: usize,
    pub notes: usize,
    pub cards: usize,
    pub identities: usize,
    /// Passkey credentials written to the export.
    pub passkeys: usize,
    /// Passkeys omitted either because `include_passkeys` was false or because
    /// the stored key could not be exported in CXF ES256/PKCS #8 form.
    pub skipped_passkeys: usize,
}

struct CountingWriter(usize);

impl Write for CountingWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 += buf.len();
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Serializes `value` as pretty JSON into a pre-sized `Zeroizing<Vec<u8>>`
/// using two passes so `Vec` never reallocates and leaves unzeroized plaintext
/// fragments on the heap.
fn to_zeroizing_json_pretty_vec<T: Serialize>(value: &T) -> Result<Zeroizing<Vec<u8>>> {
    let mut counter = CountingWriter(0);
    serde_json::to_writer_pretty(&mut counter, value)?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(counter.0 + 1));
    serde_json::to_writer_pretty(&mut *bytes, value)?;
    bytes.push(b'\n');
    Ok(bytes)
}

/// A borrowed or owned string whose owned buffer is zeroized on drop.
enum SecretCow<'a> {
    Borrowed(&'a str),
    Owned(String),
}

impl Drop for SecretCow<'_> {
    fn drop(&mut self) {
        if let Self::Owned(text) = self {
            text.zeroize();
        }
    }
}

impl Serialize for SecretCow<'_> {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        match self {
            Self::Borrowed(text) => serializer.serialize_str(text),
            Self::Owned(text) => serializer.serialize_str(text),
        }
    }
}

#[derive(Serialize)]
struct CxfVersion {
    major: u32,
    minor: u32,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CxfDocument<'a> {
    version: CxfVersion,
    exporter: &'static str,
    timestamp: u64,
    accounts: [CxfAccount<'a>; 1],
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CxfAccount<'a> {
    id: &'a str,
    user_name: &'static str,
    email: &'static str,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    collections: Vec<CxfCollection>,
    items: Vec<CxfItem<'a>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CxfCollection {
    id: String,
    title: String,
    items: Vec<CxfLinkedItem>,
}

#[derive(Serialize)]
struct CxfLinkedItem {
    item: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CxfScope<'a> {
    urls: [&'a str; 1],
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CxfItem<'a> {
    id: Cow<'a, str>,
    title: &'a str,
    favorite: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    tags: Vec<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    scope: Option<CxfScope<'a>>,
    credentials: Vec<CxfCredential<'a>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CxfEditableField<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    label: Option<&'a str>,
    field_type: &'static str,
    value: SecretCow<'a>,
}

impl<'a> CxfEditableField<'a> {
    fn text(value: &'a str) -> Self {
        Self {
            label: None,
            field_type: "string",
            value: SecretCow::Borrowed(value),
        }
    }

    fn concealed(value: &'a str) -> Self {
        Self {
            label: None,
            field_type: "concealed-string",
            value: SecretCow::Borrowed(value),
        }
    }

    fn typed(field_type: &'static str, value: &'a str) -> Self {
        Self {
            label: None,
            field_type,
            value: SecretCow::Borrowed(value),
        }
    }

    fn labeled(label: &'a str, field_type: &'static str, value: &'a str) -> Self {
        Self {
            label: Some(label),
            field_type,
            value: SecretCow::Borrowed(value),
        }
    }

    fn owned(field_type: &'static str, value: String) -> Self {
        Self {
            label: None,
            field_type,
            value: SecretCow::Owned(value),
        }
    }
}

#[derive(Serialize)]
#[serde(tag = "type")]
enum CxfCredential<'a> {
    #[serde(rename = "basic-auth", rename_all = "camelCase")]
    BasicAuth {
        #[serde(skip_serializing_if = "Option::is_none")]
        username: Option<CxfEditableField<'a>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        password: Option<CxfEditableField<'a>>,
    },
    #[serde(rename = "passkey", rename_all = "camelCase")]
    Passkey {
        credential_id: &'a str,
        rp_id: &'a str,
        user_handle: &'a str,
        user_name: &'a str,
        user_display_name: &'a str,
        key: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        creation_at: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        sign_count: Option<u32>,
    },
    #[serde(rename = "totp", rename_all = "camelCase")]
    Totp {
        secret: SecretCow<'a>,
        #[serde(skip_serializing_if = "Option::is_none")]
        period: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        digits: Option<u32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        algorithm: Option<&'static str>,
    },
    #[serde(rename = "note", rename_all = "camelCase")]
    Note { content: CxfEditableField<'a> },
    #[serde(rename = "credit-card", rename_all = "camelCase")]
    CreditCard {
        #[serde(skip_serializing_if = "Option::is_none")]
        number: Option<CxfEditableField<'a>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        full_name: Option<CxfEditableField<'a>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        card_type: Option<CxfEditableField<'a>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        verification_number: Option<CxfEditableField<'a>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        expiry_date: Option<CxfEditableField<'a>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        valid_from: Option<CxfEditableField<'a>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        pin: Option<CxfEditableField<'a>>,
    },
    #[serde(rename = "person-name", rename_all = "camelCase")]
    PersonName {
        #[serde(skip_serializing_if = "Option::is_none")]
        title: Option<CxfEditableField<'a>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        given_name: Option<CxfEditableField<'a>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        middle_name: Option<CxfEditableField<'a>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        surname: Option<CxfEditableField<'a>>,
    },
    #[serde(rename = "address", rename_all = "camelCase")]
    Address {
        #[serde(skip_serializing_if = "Option::is_none")]
        organization: Option<CxfEditableField<'a>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        street_address: Option<CxfEditableField<'a>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        dependent_locality: Option<CxfEditableField<'a>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        city: Option<CxfEditableField<'a>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        territory: Option<CxfEditableField<'a>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        postal_code: Option<CxfEditableField<'a>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        country: Option<CxfEditableField<'a>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        tel: Option<CxfEditableField<'a>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        email: Option<CxfEditableField<'a>>,
    },
    #[serde(rename = "passport", rename_all = "camelCase")]
    Passport {
        document_number: CxfEditableField<'a>,
    },
    #[serde(rename = "drivers-license", rename_all = "camelCase")]
    DriversLicense {
        document_number: CxfEditableField<'a>,
    },
    #[serde(rename = "social-security-number", rename_all = "camelCase")]
    SocialSecurityNumber { number: CxfEditableField<'a> },
    #[serde(rename = "identity-document", rename_all = "camelCase")]
    IdentityDocument {
        document_number: CxfEditableField<'a>,
    },
    #[serde(rename = "custom-fields", rename_all = "camelCase")]
    CustomFields { fields: Vec<CxfEditableField<'a>> },
}

fn non_empty<'a>(fields: &'a BTreeMap<String, String>, key: &str) -> Option<&'a str> {
    fields
        .get(key)
        .map(String::as_str)
        .filter(|value| !value.is_empty())
}

fn format_card_expiry(month: Option<&str>, year: Option<&str>) -> Option<String> {
    let month = month?.trim();
    let year = year?.trim();
    if year.len() != 4 || !year.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if !(1..=2).contains(&month.len()) || !month.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let parsed_month: u32 = month.parse().ok()?;
    if !(1..=12).contains(&parsed_month) {
        return None;
    }
    Some(format!("{year}-{parsed_month:02}"))
}

fn collection_id(lower_tag: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"osm-cxf-collection-v1\0");
    hasher.update(lower_tag.as_bytes());
    let digest = hasher.finalize();
    Base64UrlUnpadded::encode_string(&digest[..16])
}

/// Serializes `items` into canonical FIDO CXF 1.0 JSON inside a zeroizing
/// buffer and returns non-secret export counts.
pub fn export_fido_cxf_bytes(
    items: &[Item],
    account_id: &str,
    exported_at: u64,
    options: CxfExportOptions,
) -> Result<(Zeroizing<Vec<u8>>, CxfExportSummary)> {
    let mut summary = CxfExportSummary::default();
    let mut cxf_items = Vec::with_capacity(items.len());
    // Maps lowercase tag -> (first-seen display title, linked item IDs).
    let mut tag_collections: BTreeMap<String, (String, Vec<String>)> = BTreeMap::new();

    for (index, item) in items.iter().enumerate() {
        let item_id: Cow<'_, str> = if item.id.trim().is_empty() {
            Cow::Owned(format!("item-{}", index + 1))
        } else {
            Cow::Borrowed(item.id.as_str())
        };

        let mut credentials: Vec<CxfCredential<'_>> = Vec::new();
        let mut consumed: BTreeSet<&str> = BTreeSet::new();

        match item.kind {
            ItemKind::Login => {
                summary.logins += 1;
                let mut emitted_passkeys = 0_usize;
                if options.include_passkeys {
                    for pk in &item.passkeys {
                        if pk.algorithm == passkey::ES256
                            && !pk.credential_id.is_empty()
                            && !pk.rp_id.is_empty()
                            && !pk.user_handle.is_empty()
                            && !pk.key.is_empty()
                        {
                            credentials.push(CxfCredential::Passkey {
                                credential_id: &pk.credential_id,
                                rp_id: &pk.rp_id,
                                user_handle: &pk.user_handle,
                                user_name: &pk.user_name,
                                user_display_name: &pk.user_display_name,
                                key: &pk.key,
                                creation_at: (pk.created_at > 0).then_some(pk.created_at),
                                sign_count: (pk.sign_count > 0).then_some(pk.sign_count),
                            });
                            emitted_passkeys += 1;
                            summary.passkeys += 1;
                        } else {
                            summary.skipped_passkeys += 1;
                        }
                    }
                } else {
                    summary.skipped_passkeys += item.passkeys.len();
                }

                let totp_cred = item
                    .totp_secret
                    .as_deref()
                    .map(str::trim)
                    .filter(|raw| !raw.is_empty())
                    .map(|raw| match util::parse_totp(raw) {
                        Ok(cfg)
                            if !cfg.secret.trim().is_empty()
                                && (cfg.digits == 6 || cfg.digits == 8)
                                && cfg.period > 0 =>
                        {
                            CxfCredential::Totp {
                                secret: SecretCow::Owned(cfg.secret.trim().to_owned()),
                                period: Some(cfg.period),
                                digits: Some(cfg.digits),
                                algorithm: Some(cfg.algorithm.cxf_name()),
                            }
                        }
                        _ => CxfCredential::Totp {
                            secret: SecretCow::Borrowed(raw),
                            period: None,
                            digits: None,
                            algorithm: None,
                        },
                    });

                let has_totp = totp_cred.is_some();
                if !item.username.is_empty()
                    || !item.password.is_empty()
                    || (emitted_passkeys == 0 && !has_totp)
                {
                    credentials.insert(
                        0,
                        CxfCredential::BasicAuth {
                            username: (!item.username.is_empty())
                                .then(|| CxfEditableField::text(&item.username)),
                            password: (!item.password.is_empty())
                                .then(|| CxfEditableField::concealed(&item.password)),
                        },
                    );
                }
                if let Some(totp) = totp_cred {
                    credentials.push(totp);
                }
            }
            ItemKind::Card => {
                summary.cards += 1;
                let number = non_empty(&item.custom_fields, card::NUMBER);
                let full_name = non_empty(&item.custom_fields, card::CARDHOLDER);
                let card_type = non_empty(&item.custom_fields, card::BRAND);
                let verification_number = non_empty(&item.custom_fields, card::SECURITY_CODE);
                let expiry_date = format_card_expiry(
                    non_empty(&item.custom_fields, card::EXPIRY_MONTH),
                    non_empty(&item.custom_fields, card::EXPIRY_YEAR),
                );
                let valid_from = non_empty(&item.custom_fields, "Valid from");
                let pin = non_empty(&item.custom_fields, "PIN");

                if number.is_some() {
                    consumed.insert(card::NUMBER);
                }
                if full_name.is_some() {
                    consumed.insert(card::CARDHOLDER);
                }
                if card_type.is_some() {
                    consumed.insert(card::BRAND);
                }
                if verification_number.is_some() {
                    consumed.insert(card::SECURITY_CODE);
                }
                if expiry_date.is_some() {
                    consumed.insert(card::EXPIRY_MONTH);
                    consumed.insert(card::EXPIRY_YEAR);
                }
                if valid_from.is_some() {
                    consumed.insert("Valid from");
                }
                if pin.is_some() {
                    consumed.insert("PIN");
                }

                credentials.push(CxfCredential::CreditCard {
                    number: number.map(CxfEditableField::concealed),
                    full_name: full_name.map(CxfEditableField::text),
                    card_type: card_type.map(CxfEditableField::text),
                    verification_number: verification_number.map(CxfEditableField::concealed),
                    expiry_date: expiry_date.map(|v| CxfEditableField::owned("year-month", v)),
                    valid_from: valid_from.map(|v| CxfEditableField::typed("year-month", v)),
                    pin: pin.map(CxfEditableField::concealed),
                });
            }
            ItemKind::Identity => {
                summary.identities += 1;
                let title = non_empty(&item.custom_fields, identity::TITLE);
                let given_name = non_empty(&item.custom_fields, identity::FIRST_NAME);
                let middle_name = non_empty(&item.custom_fields, identity::MIDDLE_NAME);
                let surname = non_empty(&item.custom_fields, identity::LAST_NAME);

                if title.is_some()
                    || given_name.is_some()
                    || middle_name.is_some()
                    || surname.is_some()
                {
                    if title.is_some() {
                        consumed.insert(identity::TITLE);
                    }
                    if given_name.is_some() {
                        consumed.insert(identity::FIRST_NAME);
                    }
                    if middle_name.is_some() {
                        consumed.insert(identity::MIDDLE_NAME);
                    }
                    if surname.is_some() {
                        consumed.insert(identity::LAST_NAME);
                    }
                    credentials.push(CxfCredential::PersonName {
                        title: title.map(CxfEditableField::text),
                        given_name: given_name.map(CxfEditableField::text),
                        middle_name: middle_name.map(CxfEditableField::text),
                        surname: surname.map(CxfEditableField::text),
                    });
                }

                let organization = non_empty(&item.custom_fields, identity::COMPANY);
                let street_address = non_empty(&item.custom_fields, identity::ADDRESS_1);
                let dependent_locality = non_empty(&item.custom_fields, identity::ADDRESS_2);
                let city = non_empty(&item.custom_fields, identity::CITY);
                let territory = non_empty(&item.custom_fields, identity::STATE);
                let postal_code = non_empty(&item.custom_fields, identity::POSTAL_CODE);
                let country = non_empty(&item.custom_fields, identity::COUNTRY);
                let tel = non_empty(&item.custom_fields, identity::PHONE);
                let email = non_empty(&item.custom_fields, identity::EMAIL);

                if organization.is_some()
                    || street_address.is_some()
                    || dependent_locality.is_some()
                    || city.is_some()
                    || territory.is_some()
                    || postal_code.is_some()
                    || country.is_some()
                    || tel.is_some()
                    || email.is_some()
                {
                    for (present, key) in [
                        (organization.is_some(), identity::COMPANY),
                        (street_address.is_some(), identity::ADDRESS_1),
                        (dependent_locality.is_some(), identity::ADDRESS_2),
                        (city.is_some(), identity::CITY),
                        (territory.is_some(), identity::STATE),
                        (postal_code.is_some(), identity::POSTAL_CODE),
                        (country.is_some(), identity::COUNTRY),
                        (tel.is_some(), identity::PHONE),
                        (email.is_some(), identity::EMAIL),
                    ] {
                        if present {
                            consumed.insert(key);
                        }
                    }
                    credentials.push(CxfCredential::Address {
                        organization: organization.map(CxfEditableField::text),
                        street_address: street_address.map(CxfEditableField::text),
                        dependent_locality: dependent_locality.map(CxfEditableField::text),
                        city: city.map(CxfEditableField::text),
                        territory: territory.map(CxfEditableField::text),
                        postal_code: postal_code.map(CxfEditableField::text),
                        country: country.map(CxfEditableField::text),
                        tel: tel.map(|v| CxfEditableField::typed("tel", v)),
                        email: email.map(|v| CxfEditableField::typed("email", v)),
                    });
                }

                if let Some(passport) = non_empty(&item.custom_fields, identity::PASSPORT_NUMBER) {
                    consumed.insert(identity::PASSPORT_NUMBER);
                    credentials.push(CxfCredential::Passport {
                        document_number: CxfEditableField::concealed(passport),
                    });
                }
                if let Some(license) = non_empty(&item.custom_fields, identity::LICENSE_NUMBER) {
                    consumed.insert(identity::LICENSE_NUMBER);
                    credentials.push(CxfCredential::DriversLicense {
                        document_number: CxfEditableField::concealed(license),
                    });
                }
                if let Some(ssn) = non_empty(&item.custom_fields, identity::SSN) {
                    consumed.insert(identity::SSN);
                    credentials.push(CxfCredential::SocialSecurityNumber {
                        number: CxfEditableField::concealed(ssn),
                    });
                }
                if let Some(doc) = non_empty(&item.custom_fields, "Document number") {
                    consumed.insert("Document number");
                    credentials.push(CxfCredential::IdentityDocument {
                        document_number: CxfEditableField::concealed(doc),
                    });
                }

                // Preserve item kind as Identity even if no structured field was filled yet.
                if credentials.is_empty() {
                    credentials.push(CxfCredential::PersonName {
                        title: None,
                        given_name: None,
                        middle_name: None,
                        surname: None,
                    });
                }
            }
            ItemKind::SecureNote => {
                summary.notes += 1;
            }
        }

        let extra_fields: Vec<CxfEditableField<'_>> = item
            .custom_fields
            .iter()
            .filter(|(name, value)| {
                !name.trim().is_empty() && !value.is_empty() && !consumed.contains(name.as_str())
            })
            .map(|(name, value)| {
                let field_type = if item.kind == ItemKind::Identity && name == identity::ADDRESS_3 {
                    "string"
                } else {
                    "concealed-string"
                };
                CxfEditableField::labeled(name.as_str(), field_type, value.as_str())
            })
            .collect();

        if !item.notes.is_empty() || (item.kind == ItemKind::SecureNote && extra_fields.is_empty())
        {
            credentials.push(CxfCredential::Note {
                content: CxfEditableField::text(&item.notes),
            });
        }

        if !extra_fields.is_empty() {
            credentials.push(CxfCredential::CustomFields {
                fields: extra_fields,
            });
        }

        let scope =
            (item.kind == ItemKind::Login && !item.url.trim().is_empty()).then_some(CxfScope {
                urls: [item.url.as_str()],
            });

        let mut item_tags: Vec<&str> = Vec::new();
        let mut seen_item_tags: BTreeSet<String> = BTreeSet::new();
        for raw_tag in &item.tags {
            let trimmed = raw_tag.trim();
            if trimmed.is_empty() {
                continue;
            }
            let lower = trimmed.to_lowercase();
            if !seen_item_tags.insert(lower.clone()) {
                continue;
            }
            item_tags.push(trimmed);
            tag_collections
                .entry(lower)
                .or_insert_with(|| (trimmed.to_owned(), Vec::new()))
                .1
                .push(item_id.as_ref().to_owned());
        }

        cxf_items.push(CxfItem {
            id: item_id,
            title: &item.title,
            favorite: item.favorite,
            tags: item_tags,
            scope,
            credentials,
        });
        summary.items += 1;
    }

    let collections: Vec<CxfCollection> = tag_collections
        .into_iter()
        .map(|(lower, (title, ids))| CxfCollection {
            id: collection_id(&lower),
            title,
            items: ids.into_iter().map(|item| CxfLinkedItem { item }).collect(),
        })
        .collect();

    let account_id = if account_id.trim().is_empty() {
        "b3NtLXZhdWx0"
    } else {
        account_id
    };

    let doc = CxfDocument {
        version: CxfVersion { major: 1, minor: 0 },
        exporter: EXPORTER_NAME,
        timestamp: exported_at,
        accounts: [CxfAccount {
            id: account_id,
            user_name: "",
            email: "",
            collections,
            items: cxf_items,
        }],
    };

    let bytes = to_zeroizing_json_pretty_vec(&doc)?;
    Ok((bytes, summary))
}
