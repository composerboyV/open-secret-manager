// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
use std::fmt;

use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use url::Url;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    crypto::random_index, wordlist::PASSPHRASE_WORDS, Error, PassphrasePolicy, PasswordPolicy,
    Result,
};

/// Allowed word separators for [`generate_passphrase`].
pub const PASSPHRASE_SEPARATORS: [&str; 5] = ["-", ".", "_", " ", ""];

/// The characters of each kind a generated password takes, before the
/// look-alikes are left out. The desktop window's preview mirrors them
/// (`apps/desktop/src/bridge.ts`), which a test of the desktop app checks.
pub const PASSWORD_LOWERCASE: &str = "abcdefghijklmnopqrstuvwxyz";
pub const PASSWORD_UPPERCASE: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
pub const PASSWORD_DIGITS: &str = "0123456789";
pub const PASSWORD_SYMBOLS: &str = "!@#$%^&*()-_=+[]{}:,.?";
/// What [`PasswordPolicy::avoid_look_alike`] leaves out: `l`, `I`, and `1`,
/// taken for one another, and `O` and `0`.
pub const PASSWORD_LOOK_ALIKES: &str = "lIO01";

/// The characters of each kind `policy` chose, in the order above.
fn character_sets(policy: &PasswordPolicy) -> Vec<Vec<u8>> {
    let letters = policy.lowercase || policy.uppercase;
    [
        (policy.lowercase, PASSWORD_LOWERCASE, true),
        (policy.uppercase, PASSWORD_UPPERCASE, true),
        // Digits alone, as for a PIN, have no letter to be taken for.
        (policy.digits, PASSWORD_DIGITS, letters),
        (policy.symbols, PASSWORD_SYMBOLS, true),
    ]
    .into_iter()
    .filter(|(chosen, _, _)| *chosen)
    .map(|(_, set, look_alikes_matter)| {
        set.bytes()
            .filter(|byte| {
                !(policy.avoid_look_alike
                    && look_alikes_matter
                    && PASSWORD_LOOK_ALIKES.as_bytes().contains(byte))
            })
            .collect()
    })
    .collect()
}

/// A new password as `policy` asks, from the system's random source.
/// Refused when no kind of character is chosen, or the length is below the
/// number of kinds chosen or above 1024.
pub fn generate_password(policy: &PasswordPolicy) -> Result<String> {
    let groups = character_sets(policy);
    if groups.is_empty() {
        return Err(Error::InvalidItem(
            "password policy has no character sets".into(),
        ));
    }
    if !(groups.len()..=1024).contains(&policy.length) {
        return Err(Error::InvalidItem(
            "password length is outside the allowed range".into(),
        ));
    }
    let alphabet = groups
        .iter()
        .flat_map(|group| group.iter().copied())
        .collect::<Vec<_>>();
    let mut bytes = Zeroizing::new(Vec::with_capacity(policy.length));
    loop {
        bytes.clear();
        for _ in 0..policy.length {
            let idx = random_index(alphabet.len());
            bytes.push(alphabet[idx]);
        }
        if groups
            .iter()
            .all(|group| bytes.iter().any(|byte| group.contains(byte)))
        {
            break;
        }
    }
    String::from_utf8(std::mem::take(&mut *bytes)).map_err(|_| Error::Crypto)
}

/// Generates a random multi-word passphrase from [`PASSPHRASE_WORDS`] (1,024
/// words = 10 bits of entropy per word) using `OsRng`.
/// Refused when `words` is outside `3..=12` or `separator` is not one of
/// [`PASSPHRASE_SEPARATORS`].
pub fn generate_passphrase(policy: &PassphrasePolicy) -> Result<String> {
    if !(3..=12).contains(&policy.words) {
        return Err(Error::InvalidItem(
            "passphrase word count must be between 3 and 12".into(),
        ));
    }
    if !PASSPHRASE_SEPARATORS.contains(&policy.separator.as_str()) {
        return Err(Error::InvalidItem(
            "passphrase separator is not allowed".into(),
        ));
    }
    let digit_slot = policy.include_number.then(|| random_index(policy.words));
    let digit = policy.include_number.then(|| random_index(10) as u8);
    let mut out = Zeroizing::new(String::new());
    for index in 0..policy.words {
        if index > 0 {
            out.push_str(&policy.separator);
        }
        let word = PASSPHRASE_WORDS[random_index(PASSPHRASE_WORDS.len())];
        if policy.capitalize {
            let mut chars = word.chars();
            if let Some(first) = chars.next() {
                for upper in first.to_uppercase() {
                    out.push(upper);
                }
                out.push_str(chars.as_str());
            }
        } else {
            out.push_str(word);
        }
        if digit_slot == Some(index) {
            if let Some(d) = digit {
                out.push(char::from(b'0' + d));
            }
        }
    }
    Ok(std::mem::take(&mut *out))
}

/// A short-lived TOTP code together with its time step and remaining lifetime.
/// Never carries the underlying Base32 secret.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TotpCode {
    pub code: String,
    pub period: u64,
    pub remaining_seconds: u64,
}

impl Drop for TotpCode {
    fn drop(&mut self) {
        self.code.zeroize();
    }
}

impl fmt::Debug for TotpCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpCode")
            .field("code", &"[REDACTED]")
            .field("period", &self.period)
            .field("remaining_seconds", &self.remaining_seconds)
            .finish()
    }
}

pub fn totp_code(secret_or_uri: &str, unix_time: u64) -> Result<String> {
    let mut generated = totp_code_with_ttl(secret_or_uri, unix_time)?;
    Ok(std::mem::take(&mut generated.code))
}

pub fn totp_code_with_ttl(secret_or_uri: &str, unix_time: u64) -> Result<TotpCode> {
    let config = parse_totp(secret_or_uri)?;
    if config.digits != 6 && config.digits != 8 {
        return Err(Error::InvalidItem("TOTP digits must be 6 or 8".into()));
    }
    if config.period == 0 {
        return Err(Error::InvalidItem("TOTP period must be positive".into()));
    }
    let secret = decode_base32(&config.secret)?;
    if secret.len() < 10 {
        return Err(Error::InvalidItem("TOTP secret is too short".into()));
    }
    let counter = (unix_time / config.period).to_be_bytes();
    let code = match config.algorithm {
        TotpAlgorithm::Sha1 => {
            let mut mac = Hmac::<Sha1>::new_from_slice(&secret).map_err(|_| Error::Crypto)?;
            mac.update(&counter);
            truncate_hotp(&mac.finalize().into_bytes(), config.digits)
        }
        TotpAlgorithm::Sha256 => {
            let mut mac = Hmac::<Sha256>::new_from_slice(&secret).map_err(|_| Error::Crypto)?;
            mac.update(&counter);
            truncate_hotp(&mac.finalize().into_bytes(), config.digits)
        }
        TotpAlgorithm::Sha512 => {
            let mut mac = Hmac::<Sha512>::new_from_slice(&secret).map_err(|_| Error::Crypto)?;
            mac.update(&counter);
            truncate_hotp(&mac.finalize().into_bytes(), config.digits)
        }
    };
    let remaining_seconds = config.period - (unix_time % config.period);
    Ok(TotpCode {
        code,
        period: config.period,
        remaining_seconds,
    })
}

/// Validates that `secret_or_uri` is a supported Base32 secret or `otpauth://totp/...` URI.
pub fn validate_totp_input(secret_or_uri: &str) -> Result<()> {
    let _ = totp_code_with_ttl(secret_or_uri, 0)?;
    Ok(())
}

fn truncate_hotp(digest: &[u8], digits: u32) -> String {
    let offset = (digest[digest.len() - 1] & 0x0f) as usize;
    let binary = (u32::from(digest[offset] & 0x7f) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);
    let modulus = 10_u32.pow(digits);
    format!("{:0width$}", binary % modulus, width = digits as usize)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TotpAlgorithm {
    Sha1,
    Sha256,
    Sha512,
}

impl TotpAlgorithm {
    pub(crate) const fn cxf_name(self) -> &'static str {
        match self {
            Self::Sha1 => "sha1",
            Self::Sha256 => "sha256",
            Self::Sha512 => "sha512",
        }
    }
}

pub(crate) struct TotpConfig {
    pub(crate) secret: String,
    pub(crate) digits: u32,
    pub(crate) period: u64,
    pub(crate) algorithm: TotpAlgorithm,
}

impl Drop for TotpConfig {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

pub(crate) fn parse_totp(value: &str) -> Result<TotpConfig> {
    if !value.starts_with("otpauth://") {
        return Ok(TotpConfig {
            secret: value.to_owned(),
            digits: 6,
            period: 30,
            algorithm: TotpAlgorithm::Sha1,
        });
    }
    let url = Url::parse(value).map_err(|_| Error::InvalidItem("invalid otpauth URI".into()))?;
    if url.scheme() != "otpauth" || url.host_str() != Some("totp") {
        return Err(Error::InvalidItem(
            "only TOTP otpauth URIs are supported".into(),
        ));
    }
    let mut secret: Option<Zeroizing<String>> = None;
    let mut digits = 6;
    let mut period = 30;
    let mut algorithm = TotpAlgorithm::Sha1;
    for (name, value) in url.query_pairs() {
        match name.as_ref() {
            "secret" => secret = Some(Zeroizing::new(value.into_owned())),
            "digits" => {
                digits = value
                    .parse()
                    .map_err(|_| Error::InvalidItem("invalid TOTP digits".into()))?
            }
            "period" => {
                period = value
                    .parse()
                    .map_err(|_| Error::InvalidItem("invalid TOTP period".into()))?
            }
            "algorithm" => {
                algorithm =
                    if value.eq_ignore_ascii_case("SHA1") || value.eq_ignore_ascii_case("SHA-1") {
                        TotpAlgorithm::Sha1
                    } else if value.eq_ignore_ascii_case("SHA256")
                        || value.eq_ignore_ascii_case("SHA-256")
                    {
                        TotpAlgorithm::Sha256
                    } else if value.eq_ignore_ascii_case("SHA512")
                        || value.eq_ignore_ascii_case("SHA-512")
                    {
                        TotpAlgorithm::Sha512
                    } else {
                        return Err(Error::InvalidItem(
                            "only SHA1, SHA256, and SHA512 TOTP are supported".into(),
                        ));
                    };
            }
            _ => {}
        }
    }
    let mut secret = secret.ok_or_else(|| Error::InvalidItem("missing TOTP secret".into()))?;
    Ok(TotpConfig {
        secret: std::mem::take(&mut *secret),
        digits,
        period,
        algorithm,
    })
}

fn decode_base32(value: &str) -> Result<Zeroizing<Vec<u8>>> {
    let mut bits = 0_u32;
    let mut bit_count = 0_u8;
    let mut output = Zeroizing::new(Vec::with_capacity(value.len() * 5 / 8));
    for byte in value
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace() && *byte != b'-' && *byte != b'=')
    {
        let value = match byte.to_ascii_uppercase() {
            b'A'..=b'Z' => byte.to_ascii_uppercase() - b'A',
            b'2'..=b'7' => byte - b'2' + 26,
            _ => return Err(Error::InvalidItem("invalid base32 TOTP secret".into())),
        };
        bits = (bits << 5) | u32::from(value);
        bit_count += 5;
        if bit_count >= 8 {
            bit_count -= 8;
            output.push((bits >> bit_count) as u8);
            bits &= (1_u32 << bit_count) - 1;
        }
    }
    if output.is_empty() {
        return Err(Error::InvalidItem("empty TOTP secret".into()));
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn totp_with_ttl_reports_period_remaining_redacts_debug_and_validates_uris() {
        let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        let at_start = totp_code_with_ttl(secret, 30).unwrap();
        assert_eq!(at_start.period, 30);
        assert_eq!(at_start.remaining_seconds, 30);
        assert_eq!(at_start.code.len(), 6);
        assert!(!format!("{at_start:?}").contains(&at_start.code));

        let at_end = totp_code_with_ttl(secret, 59).unwrap();
        assert_eq!(at_end.remaining_seconds, 1);
        assert_eq!(at_end.code, at_start.code);

        let custom = format!(
            "otpauth://totp/Example:alice?secret={secret}&algorithm=SHA256&digits=8&period=60"
        );
        let custom_code = totp_code_with_ttl(&custom, 115).unwrap();
        assert_eq!(custom_code.period, 60);
        assert_eq!(custom_code.remaining_seconds, 5);
        assert_eq!(custom_code.code.len(), 8);
        assert!(validate_totp_input(&custom).is_ok());

        assert!(validate_totp_input("otpauth://hotp/Example?secret=GEZDGNBVGY3TQOJQ").is_err());
        assert!(validate_totp_input("otpauth://totp/Example?secret=SHORT").is_err());
        assert!(validate_totp_input("not-valid-base32!!!").is_err());
    }
}
