// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! An identity's fields. They are kept among an item's other fields
//! (`custom_fields`), under the names the owner reads there, which are also
//! the names a Bitwarden import gives them. Every device reads and writes an
//! identity by these names, so they are part of the format.

use std::fmt;

use zeroize::Zeroize;

use crate::model::Item;

pub const TITLE: &str = "Title";
pub const FIRST_NAME: &str = "First name";
pub const MIDDLE_NAME: &str = "Middle name";
pub const LAST_NAME: &str = "Last name";
pub const COMPANY: &str = "Company";
pub const EMAIL: &str = "Email";
pub const PHONE: &str = "Phone";
pub const ADDRESS_1: &str = "Address line 1";
pub const ADDRESS_2: &str = "Address line 2";
pub const ADDRESS_3: &str = "Address line 3";
pub const CITY: &str = "City";
pub const STATE: &str = "State or province";
pub const POSTAL_CODE: &str = "Postal code";
pub const COUNTRY: &str = "Country";
pub const SSN: &str = "Social security number";
pub const PASSPORT_NUMBER: &str = "Passport number";
pub const LICENSE_NUMBER: &str = "License number";

/// An identity's structured fields, in the order they are shown.
pub const IDENTITY_FIELDS: [&str; 17] = [
    TITLE,
    FIRST_NAME,
    MIDDLE_NAME,
    LAST_NAME,
    COMPANY,
    EMAIL,
    PHONE,
    ADDRESS_1,
    ADDRESS_2,
    ADDRESS_3,
    CITY,
    STATE,
    POSTAL_CODE,
    COUNTRY,
    SSN,
    PASSPORT_NUMBER,
    LICENSE_NUMBER,
];

/// Sensitive government-issued identifiers: kept write-only across UI
/// boundaries and copied on demand, never shown inline.
pub const SECRET_FIELDS: [&str; 3] = [SSN, PASSPORT_NUMBER, LICENSE_NUMBER];

/// A change to an identity's fields: `None` keeps a field as it is stored,
/// and an empty (or whitespace-only) value removes it. Any other custom
/// fields on the item are left untouched.
#[derive(Default)]
pub struct IdentityChange {
    pub title_prefix: Option<String>,
    pub first_name: Option<String>,
    pub middle_name: Option<String>,
    pub last_name: Option<String>,
    pub company: Option<String>,
    pub email: Option<String>,
    pub phone: Option<String>,
    pub address1: Option<String>,
    pub address2: Option<String>,
    pub address3: Option<String>,
    pub city: Option<String>,
    pub state: Option<String>,
    pub postal_code: Option<String>,
    pub country: Option<String>,
    pub ssn: Option<String>,
    pub passport_number: Option<String>,
    pub license_number: Option<String>,
}

impl IdentityChange {
    pub fn apply_to(mut self, item: &mut Item) {
        let changes = [
            (TITLE, trimmed(self.title_prefix.take())),
            (FIRST_NAME, trimmed(self.first_name.take())),
            (MIDDLE_NAME, trimmed(self.middle_name.take())),
            (LAST_NAME, trimmed(self.last_name.take())),
            (COMPANY, trimmed(self.company.take())),
            (EMAIL, trimmed(self.email.take())),
            (PHONE, trimmed(self.phone.take())),
            (ADDRESS_1, trimmed(self.address1.take())),
            (ADDRESS_2, trimmed(self.address2.take())),
            (ADDRESS_3, trimmed(self.address3.take())),
            (CITY, trimmed(self.city.take())),
            (STATE, trimmed(self.state.take())),
            (POSTAL_CODE, trimmed(self.postal_code.take())),
            (COUNTRY, trimmed(self.country.take())),
            (SSN, trimmed(self.ssn.take())),
            (PASSPORT_NUMBER, trimmed(self.passport_number.take())),
            (LICENSE_NUMBER, trimmed(self.license_number.take())),
        ];
        for (name, value) in changes {
            match value {
                None => {}
                Some(mut value) if value.is_empty() => {
                    value.zeroize();
                    if let Some(mut removed) = item.custom_fields.remove(name) {
                        removed.zeroize();
                    }
                }
                Some(value) => {
                    if let Some(mut replaced) = item.custom_fields.insert(name.to_owned(), value) {
                        replaced.zeroize();
                    }
                }
            }
        }
    }
}

impl Drop for IdentityChange {
    fn drop(&mut self) {
        self.title_prefix.zeroize();
        self.first_name.zeroize();
        self.middle_name.zeroize();
        self.last_name.zeroize();
        self.company.zeroize();
        self.email.zeroize();
        self.phone.zeroize();
        self.address1.zeroize();
        self.address2.zeroize();
        self.address3.zeroize();
        self.city.zeroize();
        self.state.zeroize();
        self.postal_code.zeroize();
        self.country.zeroize();
        self.ssn.zeroize();
        self.passport_number.zeroize();
        self.license_number.zeroize();
    }
}

impl fmt::Debug for IdentityChange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IdentityChange([REDACTED])")
    }
}

/// Joins an identity's non-empty name parts for list display.
pub fn full_name(item: &Item) -> Option<String> {
    let parts: Vec<&str> = [TITLE, FIRST_NAME, MIDDLE_NAME, LAST_NAME]
        .into_iter()
        .filter_map(|name| item.custom_fields.get(name))
        .map(|value| value.trim())
        .filter(|value| !value.is_empty())
        .collect();
    (!parts.is_empty()).then(|| parts.join(" "))
}

fn trimmed(value: Option<String>) -> Option<String> {
    value.map(|mut value| {
        let tidy = value.trim().to_owned();
        value.zeroize();
        tidy
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ItemKind;

    #[test]
    fn identity_change_sets_keeps_removes_and_preserves_extra_fields() {
        let mut item = Item::new("Passport");
        item.kind = ItemKind::Identity;
        item.custom_fields.insert("Extra".into(), "kept".into());

        let mut change = IdentityChange::default();
        change.title_prefix = Some("Dr".into());
        change.first_name = Some(" Ada ".into());
        change.last_name = Some("Lovelace".into());
        change.email = Some("ada@example.test".into());
        change.ssn = Some("123-45-6789".into());
        change.passport_number = Some("X1234567".into());
        change.apply_to(&mut item);

        assert_eq!(full_name(&item).as_deref(), Some("Dr Ada Lovelace"));
        assert_eq!(
            item.custom_fields.get(FIRST_NAME).map(String::as_str),
            Some("Ada")
        );
        assert_eq!(
            item.custom_fields.get(PASSPORT_NUMBER).map(String::as_str),
            Some("X1234567")
        );
        assert_eq!(
            item.custom_fields.get("Extra").map(String::as_str),
            Some("kept")
        );

        // None keeps stored secrets; empty removes them.
        let mut update = IdentityChange::default();
        update.first_name = Some("Augusta".into());
        update.ssn = Some("  ".into());
        update.passport_number = None;
        update.license_number = Some("DL-99".into());
        update.apply_to(&mut item);

        assert_eq!(
            item.custom_fields.get(FIRST_NAME).map(String::as_str),
            Some("Augusta")
        );
        assert!(!item.custom_fields.contains_key(SSN));
        assert_eq!(
            item.custom_fields.get(PASSPORT_NUMBER).map(String::as_str),
            Some("X1234567")
        );
        assert_eq!(
            item.custom_fields.get(LICENSE_NUMBER).map(String::as_str),
            Some("DL-99")
        );
        assert_eq!(
            item.custom_fields.get("Extra").map(String::as_str),
            Some("kept")
        );
    }

    #[test]
    fn identity_change_debug_is_redacted() {
        let mut change = IdentityChange::default();
        change.ssn = Some("999-99-9999".into());
        change.passport_number = Some("SECRET-PASS".into());
        let printed = format!("{change:?}");
        assert!(!printed.contains("999-99-9999"));
        assert!(!printed.contains("SECRET-PASS"));
        assert_eq!(printed, "IdentityChange([REDACTED])");
    }
}
