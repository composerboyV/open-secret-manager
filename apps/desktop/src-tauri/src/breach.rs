// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Opt-in, manual HIBP k-Anonymity breached password check.
//!
//! Never runs automatically or in the background:
//! - Runs only when the owner explicitly starts a check after seeing the
//!   privacy disclosure.
//! - Computes SHA-1 prefixes inside Rust, sends only the first 5 uppercase hex
//!   characters to `https://api.pwnedpasswords.com/range/{prefix}` with
//!   `Add-Padding: true` and redirects disabled, in randomized deduplicated
//!   order.
//! - Plaintext passwords, full hashes, usernames, and websites never leave this
//!   process. Results stay in memory only and are dropped immediately if the
//!   vault locks before the check finishes.

use std::collections::BTreeMap;
use std::time::Duration;

use osm_vault_core::health::{
    is_valid_sha1_prefix, BreachParseError, BreachPlan, MAX_HIBP_RANGE_BYTES,
};
use serde::Serialize;

use crate::{AppState, CommandError};

const HIBP_RANGE_BASE: &str = "https://api.pwnedpasswords.com/range/";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CONCURRENCY: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BreachedLogin {
    pub id: String,
    pub count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BreachCheckResult {
    pub breached: Vec<BreachedLogin>,
    pub checked_logins: usize,
    pub truncated: bool,
}

fn breach_error(message: impl Into<String>) -> CommandError {
    CommandError {
        code: "breach_check_failed",
        message: message.into(),
    }
}

fn locked_error() -> CommandError {
    CommandError {
        code: "locked",
        message: "vault is locked".into(),
    }
}

fn range_url(prefix: &str) -> Result<String, CommandError> {
    if !is_valid_sha1_prefix(prefix) {
        return Err(breach_error("invalid SHA-1 prefix"));
    }
    Ok(format!("{HIBP_RANGE_BASE}{prefix}"))
}

fn build_client() -> Result<reqwest::Client, CommandError> {
    let _ = osm_vault_peer::tls_crypto_provider().install_default();
    reqwest::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(REQUEST_TIMEOUT)
        .user_agent("open-secret-manager")
        .build()
        .map_err(|_| breach_error("could not start an HTTPS connection"))
}

async fn fetch_range(client: &reqwest::Client, prefix: &str) -> Result<String, CommandError> {
    let url = range_url(prefix)?;
    let mut response = client
        .get(&url)
        .header("Add-Padding", "true")
        .send()
        .await
        .map_err(|_| breach_error("could not reach api.pwnedpasswords.com"))?;
    if !response.status().is_success() {
        return Err(breach_error(format!(
            "HIBP answered HTTP {}",
            response.status().as_u16()
        )));
    }
    if response
        .content_length()
        .is_some_and(|len| len > MAX_HIBP_RANGE_BYTES as u64)
    {
        return Err(breach_error("HIBP returned more data than expected"));
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| breach_error("the connection to api.pwnedpasswords.com ended early"))?
    {
        if bytes.len().saturating_add(chunk.len()) > MAX_HIBP_RANGE_BYTES {
            return Err(breach_error("HIBP returned more data than expected"));
        }
        bytes.extend_from_slice(&chunk);
    }
    String::from_utf8(bytes).map_err(|_| breach_error("HIBP returned an invalid UTF-8 response"))
}

async fn fetch_plan_ranges(
    client: &reqwest::Client,
    plan: &BreachPlan,
) -> Result<BTreeMap<String, String>, CommandError> {
    let mut ranges = BTreeMap::new();
    for chunk in plan.prefixes().chunks(MAX_CONCURRENCY) {
        let mut futures = Vec::with_capacity(chunk.len());
        for prefix in chunk {
            let client = client.clone();
            let prefix = prefix.clone();
            futures.push(async move {
                let body = fetch_range(&client, &prefix).await?;
                Ok::<(String, String), CommandError>((prefix, body))
            });
        }
        // Up to 4 concurrent prefix fetches per batch using only tokio primitives.
        let mut iter = futures.into_iter();
        let f0 = iter.next();
        let f1 = iter.next();
        let f2 = iter.next();
        let f3 = iter.next();
        let results = match (f0, f1, f2, f3) {
            (Some(a), Some(b), Some(c), Some(d)) => {
                let (r0, r1, r2, r3) = tokio::join!(a, b, c, d);
                vec![r0, r1, r2, r3]
            }
            (Some(a), Some(b), Some(c), None) => {
                let (r0, r1, r2) = tokio::join!(a, b, c);
                vec![r0, r1, r2]
            }
            (Some(a), Some(b), None, None) => {
                let (r0, r1) = tokio::join!(a, b);
                vec![r0, r1]
            }
            (Some(a), None, None, None) => vec![a.await],
            _ => Vec::new(),
        };
        for item in results {
            let (prefix, body) = item?;
            ranges.insert(prefix, body);
        }
    }
    Ok(ranges)
}

fn finish_plan(
    plan: &BreachPlan,
    ranges: &BTreeMap<String, String>,
) -> Result<BreachCheckResult, CommandError> {
    let report = plan.match_all(ranges).map_err(|err| match err {
        BreachParseError::ResponseTooLarge => breach_error("HIBP returned more data than expected"),
        BreachParseError::MalformedLine => {
            breach_error("HIBP returned an unexpected response format")
        }
        BreachParseError::InvalidPrefix | BreachParseError::MissingPrefix => {
            breach_error("HIBP breach check did not complete")
        }
    })?;
    Ok(BreachCheckResult {
        breached: report
            .breached
            .into_iter()
            .map(|hit| BreachedLogin {
                id: hit.id,
                count: hit.count,
            })
            .collect(),
        checked_logins: report.checked_logins,
        truncated: report.truncated,
    })
}

/// Explicitly triggered by the owner to check the active unlocked vault's login
/// passwords against HIBP k-Anonymity (`Add-Padding: true`).
#[tauri::command]
pub async fn check_breached_passwords(
    state: tauri::State<'_, AppState>,
) -> Result<BreachCheckResult, CommandError> {
    let slot = state.active_slot();
    let (session, plan) = {
        let vault = slot.vault.lock().await;
        let vault = vault.as_ref().ok_or_else(locked_error)?;
        let session = vault.unlock_session().ok_or_else(locked_error)?;
        let plan = vault.breach_check_plan()?;
        (session, plan)
    };

    if plan.prefixes().is_empty() {
        return Ok(BreachCheckResult {
            breached: Vec::new(),
            checked_logins: 0,
            truncated: false,
        });
    }

    let client = build_client()?;
    let ranges = fetch_plan_ranges(&client, &plan).await?;

    // Drop results fail-closed if the vault was locked or relocked mid-check.
    {
        let vault = slot.vault.lock().await;
        let still_same_session = vault
            .as_ref()
            .and_then(|v| v.unlock_session())
            .is_some_and(|current| current == session);
        if !still_same_session {
            return Err(locked_error());
        }
    }

    finish_plan(&plan, &ranges)
}

#[cfg(test)]
mod tests {
    use super::*;
    use osm_vault_core::{health::breach_check_plan, Item};

    #[test]
    fn range_url_accepts_only_valid_uppercase_sha1_prefixes() {
        assert_eq!(
            range_url("5BAA6").unwrap(),
            "https://api.pwnedpasswords.com/range/5BAA6"
        );
        assert!(range_url("5baa6").is_err());
        assert!(range_url("5BAA61").is_err());
        assert!(range_url("../5B").is_err());
        assert!(range_url("").is_err());
    }

    #[test]
    fn finish_plan_maps_hits_and_rejects_malformed_body() {
        let mut item = Item::new("Test");
        item.id = "login-1".into();
        item.password = "password".into();
        let plan = breach_check_plan([&item]);
        let mut ranges = BTreeMap::new();
        ranges.insert(
            "5BAA6".to_owned(),
            "1E4C9B93F3F0682250B6CF8331B7EE68FD8:42\r\n00000000000000000000000000000000000:0\r\n"
                .to_owned(),
        );
        let result = finish_plan(&plan, &ranges).unwrap();
        assert_eq!(result.checked_logins, 1);
        assert!(!result.truncated);
        assert_eq!(
            result.breached,
            vec![BreachedLogin {
                id: "login-1".into(),
                count: 42
            }]
        );

        ranges.insert("5BAA6".to_owned(), "bad-line".to_owned());
        assert!(finish_plan(&plan, &ranges).is_err());
    }
}
