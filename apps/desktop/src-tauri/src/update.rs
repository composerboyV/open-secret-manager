// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Opt-in 2-of-2 verified update check, download, and installer handoff
//! (ADR-0003).
//!
//! Never downloads or installs silently:
//! - Checking runs only when the owner clicks "Check for updates" (or when the
//!   owner has explicitly opted into 24-hour checks in Settings).
//! - Release API calls use HTTPS with redirects disabled and construct
//!   canonical release/download URLs from parsed versions rather than trusting
//!   arbitrary URLs returned by the API.
//! - Downloading an installer requires both independent trust factors via
//!   `osm-update-verify` (offline maintainer Ed25519 signature over
//!   `release-manifest.json` AND GitHub Actions Sigstore SLSA v1/Rekor bundle)
//!   and deletes the partial/downloaded file immediately on any failure.
//! - Opening a verified installer re-hashes the staged file on disk (defeating
//!   TOCTOU replacement) and locks the vault before handing off to the OS.

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use osm_update_verify::manifest::{MAX_MANIFEST_BYTES, MAX_SIGNATURE_BYTES};
use osm_update_verify::sigstore::MAX_SIGSTORE_BUNDLE_BYTES;
use osm_update_verify::trust_root::TrustPolicy;
use osm_update_verify::version::{DesktopTarget, Version};
use osm_update_verify::{verify_desktop_update, VerifiedDesktopUpdate, VerifyError};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;

use crate::{AppState, CommandError};

const RELEASES_API_URL: &str =
    "https://api.github.com/repos/tksuns12/open-secret-manager/releases?per_page=20";
const RELEASE_URL_PREFIX: &str =
    "https://github.com/tksuns12/open-secret-manager/releases/tag/desktop-v";
const DOWNLOAD_URL_PREFIX: &str =
    "https://github.com/tksuns12/open-secret-manager/releases/download/desktop-v";
const TAG_PREFIX: &str = "desktop-v";
const MANIFEST_ASSET_NAME: &str = "release-manifest.json";
const MANIFEST_SIG_ASSET_NAME: &str = "release-manifest.json.sig";
const CHECK_TIMEOUT: Duration = Duration::from_secs(10);
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_RESPONSE_BYTES: usize = 512 * 1024;
const MAX_ASSET_REDIRECTS: usize = 2;

/// Rust-owned record of a 2-of-2 verified installer staged on disk. WebView
/// JavaScript never supplies a path to execute.
#[derive(Debug, Clone)]
pub struct StagedUpdate {
    pub version: String,
    pub artifact_name: String,
    pub path: PathBuf,
    pub sha256: [u8; 32],
    pub target: DesktopTarget,
}

/// Managed Tauri state holding at most one verified staged installer.
#[derive(Default)]
pub struct StagedUpdateState(pub Mutex<Option<StagedUpdate>>);

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateCheck {
    pub current: String,
    pub latest: String,
    pub available: bool,
    pub release_url: String,
    pub published_at: Option<String>,
    pub verified_2of2: bool,
    pub artifact_name: Option<String>,
    pub artifact_sha256: Option<String>,
    pub artifact_size: Option<u64>,
    pub manifest_key_id: Option<String>,
    pub rekor_log_index: Option<u64>,
    pub verification_note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DownloadedUpdate {
    pub version: String,
    pub artifact_name: String,
    pub artifact_sha256: String,
    pub artifact_size: u64,
    pub file_path: String,
    pub manifest_key_id: String,
    pub rekor_log_index: u64,
    pub handoff_kind: &'static str,
    pub install_command: Option<String>,
}

#[derive(Deserialize)]
struct GithubRelease {
    tag_name: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    published_at: Option<String>,
    #[serde(default)]
    assets: Vec<GithubAsset>,
}

#[derive(Deserialize)]
struct GithubAsset {
    name: String,
}

#[derive(Debug, Clone)]
struct EvaluatedRelease {
    current: Version,
    latest: Version,
    published_at: Option<String>,
    asset_names: Vec<String>,
}

fn parse_desktop_tag(tag: &str) -> Option<Version> {
    Version::parse(tag.strip_prefix(TAG_PREFIX)?)
}

fn release_url(version: Version) -> String {
    format!("{RELEASE_URL_PREFIX}{version}")
}

fn download_url(version: Version, asset_name: &str) -> String {
    format!("{DOWNLOAD_URL_PREFIX}{version}/{asset_name}")
}

fn parse_date(iso: &str) -> Option<String> {
    let bytes = iso.as_bytes();
    if bytes.len() < 10 {
        return None;
    }
    let date = &bytes[..10];
    let valid_digits = date[0..4].iter().all(u8::is_ascii_digit)
        && date[4] == b'-'
        && date[5..7].iter().all(u8::is_ascii_digit)
        && date[7] == b'-'
        && date[8..10].iter().all(u8::is_ascii_digit);
    if !valid_digits {
        return None;
    }
    let month: u8 = std::str::from_utf8(&date[5..7]).ok()?.parse().ok()?;
    let day: u8 = std::str::from_utf8(&date[8..10]).ok()?.parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    std::str::from_utf8(date).ok().map(str::to_owned)
}

fn is_release_url(url: &str) -> bool {
    url.strip_prefix(RELEASE_URL_PREFIX)
        .and_then(Version::parse)
        .is_some()
}

fn update_error(message: impl Into<String>) -> CommandError {
    CommandError {
        code: "update_check_failed",
        message: message.into(),
    }
}

fn desktop_target_for_platform(
    os: &str,
    arch: &str,
    appimage_env: Option<&std::ffi::OsStr>,
) -> Option<DesktopTarget> {
    match (os, arch) {
        ("macos", "aarch64") => Some(DesktopTarget::MacosArm64),
        ("linux", "x86_64") => {
            if appimage_env.is_some_and(|v| !v.is_empty()) {
                Some(DesktopTarget::LinuxAmd64AppImage)
            } else {
                Some(DesktopTarget::LinuxAmd64)
            }
        }
        ("windows", "x86_64") => Some(DesktopTarget::WindowsX64),
        _ => None,
    }
}

fn current_desktop_target() -> Option<DesktopTarget> {
    desktop_target_for_platform(
        std::env::consts::OS,
        std::env::consts::ARCH,
        std::env::var_os("APPIMAGE").as_deref(),
    )
}

fn is_allowed_asset_redirect_host(host: &str) -> bool {
    matches!(
        host,
        "github.com" | "objects.githubusercontent.com" | "release-assets.githubusercontent.com"
    )
}

fn is_allowed_asset_redirect(scheme: &str, host: Option<&str>, previous_hops: usize) -> bool {
    previous_hops < MAX_ASSET_REDIRECTS
        && scheme == "https"
        && host.is_some_and(is_allowed_asset_redirect_host)
}

fn build_api_client() -> Result<reqwest::Client, CommandError> {
    let _ = osm_vault_peer::tls_crypto_provider().install_default();
    reqwest::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(CHECK_TIMEOUT)
        .user_agent(format!("open-secret-manager/{}", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|_| update_error("could not start an HTTPS connection"))
}

fn build_asset_client(timeout: Duration) -> Result<reqwest::Client, CommandError> {
    let _ = osm_vault_peer::tls_crypto_provider().install_default();
    let policy = reqwest::redirect::Policy::custom(|attempt| {
        let url = attempt.url();
        if is_allowed_asset_redirect(url.scheme(), url.host_str(), attempt.previous().len()) {
            attempt.follow()
        } else {
            attempt.error("refused redirect outside GitHub release hosts")
        }
    });
    reqwest::Client::builder()
        .https_only(true)
        .redirect(policy)
        .timeout(timeout)
        .user_agent(format!("open-secret-manager/{}", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|_| update_error("could not start an HTTPS connection"))
}

async fn fetch_bounded(
    client: &reqwest::Client,
    url: &str,
    max_bytes: usize,
    github_api: bool,
) -> Result<Vec<u8>, CommandError> {
    let mut req = client.get(url);
    if github_api {
        req = req
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28");
    }
    let mut response = req
        .send()
        .await
        .map_err(|_| update_error("could not reach GitHub"))?;
    if !response.status().is_success() {
        return Err(update_error(format!(
            "GitHub answered HTTP {}",
            response.status().as_u16()
        )));
    }
    if response
        .content_length()
        .is_some_and(|length| length > max_bytes as u64)
    {
        return Err(update_error("GitHub returned more data than expected"));
    }
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| update_error("the connection to GitHub ended early"))?
    {
        if body.len().saturating_add(chunk.len()) > max_bytes {
            return Err(update_error("GitHub returned more data than expected"));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn evaluate_release_list(
    current_version: &str,
    body: &[u8],
) -> Result<EvaluatedRelease, CommandError> {
    if body.len() > MAX_RESPONSE_BYTES {
        return Err(update_error("GitHub returned more data than expected"));
    }
    let current = Version::parse(current_version)
        .ok_or_else(|| update_error("this build's version could not be read"))?;
    let releases: Vec<GithubRelease> = serde_json::from_slice(body)
        .map_err(|_| update_error("GitHub's release list could not be read"))?;

    let mut best: Option<(Version, Option<String>, Vec<String>)> = None;
    for release in releases {
        if release.draft || release.prerelease {
            continue;
        }
        let Some(version) = parse_desktop_tag(&release.tag_name) else {
            continue;
        };
        if best.as_ref().is_none_or(|(best_v, _, _)| version > *best_v) {
            let published = release.published_at.as_deref().and_then(parse_date);
            let assets = release.assets.into_iter().map(|a| a.name).collect();
            best = Some((version, published, assets));
        }
    }

    let (latest, published_at, asset_names) =
        best.ok_or_else(|| update_error("no desktop release was listed on GitHub"))?;
    Ok(EvaluatedRelease {
        current,
        latest,
        published_at,
        asset_names,
    })
}

#[cfg(test)]
fn evaluate_releases(current_version: &str, body: &[u8]) -> Result<UpdateCheck, CommandError> {
    let eval = evaluate_release_list(current_version, body)?;
    Ok(base_update_check(&eval))
}

fn base_update_check(eval: &EvaluatedRelease) -> UpdateCheck {
    UpdateCheck {
        current: eval.current.to_string(),
        latest: eval.latest.to_string(),
        available: eval.latest > eval.current,
        release_url: release_url(eval.latest),
        published_at: eval.published_at.clone(),
        verified_2of2: false,
        artifact_name: None,
        artifact_sha256: None,
        artifact_size: None,
        manifest_key_id: None,
        rekor_log_index: None,
        verification_note: None,
    }
}

struct VerifiedMetadataBundle {
    verified: VerifiedDesktopUpdate,
    manifest_bytes: Vec<u8>,
    sig_bytes: Vec<u8>,
    sigstore_bytes: Vec<u8>,
    target: DesktopTarget,
}

fn required_sigstore_asset(
    eval: &EvaluatedRelease,
    target: DesktopTarget,
) -> Result<String, String> {
    let has_manifest = eval.asset_names.iter().any(|n| n == MANIFEST_ASSET_NAME)
        && eval
            .asset_names
            .iter()
            .any(|n| n == MANIFEST_SIG_ASSET_NAME);
    if !has_manifest {
        return Err(
            "This release does not include a 2-of-2 signed manifest yet; verify and download from the GitHub release page."
                .to_owned(),
        );
    }

    let artifact_name = target.expected_artifact_name(eval.latest);
    let sigstore_name = target.expected_sigstore_bundle_name(eval.latest);
    let has_target_assets = eval.asset_names.iter().any(|n| n == &artifact_name)
        && eval.asset_names.iter().any(|n| n == &sigstore_name);
    if !has_target_assets {
        if target == DesktopTarget::LinuxAmd64AppImage {
            return Err(
                "This release does not include a 2-of-2 verified Linux AppImage; download from the GitHub release page instead of mixing package formats."
                    .to_owned(),
            );
        }
        return Err(
            "This release does not include a 2-of-2 verified installer for this platform; verify and download from the GitHub release page."
                .to_owned(),
        );
    }

    Ok(sigstore_name)
}

fn format_verify_error(target: DesktopTarget, err: VerifyError) -> String {
    match err {
        VerifyError::NoPinnedManifestKeys => {
            "Offline release-manifest signing keys are not pinned in this build yet; verify and download manually from GitHub."
                .to_owned()
        }
        VerifyError::ArtifactMissing if target == DesktopTarget::LinuxAmd64AppImage => {
            "This release's signed manifest does not include a Linux AppImage (linux-amd64-appimage); verify and download from the GitHub release page."
                .to_owned()
        }
        other => format!(
            "2-of-2 update verification failed ({other}); download manually and verify checksums."
        ),
    }
}

async fn fetch_and_verify_metadata(
    eval: &EvaluatedRelease,
    policy: &TrustPolicy,
) -> Result<VerifiedMetadataBundle, String> {
    let target = current_desktop_target()
        .ok_or_else(|| "Verified in-app download is not built for this CPU architecture; download from the release page.".to_owned())?;
    let sigstore_name = required_sigstore_asset(eval, target)?;

    let client = build_asset_client(CHECK_TIMEOUT).map_err(|e| e.message)?;
    let manifest_bytes = fetch_bounded(
        &client,
        &download_url(eval.latest, MANIFEST_ASSET_NAME),
        MAX_MANIFEST_BYTES,
        false,
    )
    .await
    .map_err(|e| e.message)?;
    let sig_bytes = fetch_bounded(
        &client,
        &download_url(eval.latest, MANIFEST_SIG_ASSET_NAME),
        MAX_SIGNATURE_BYTES,
        false,
    )
    .await
    .map_err(|e| e.message)?;
    let sigstore_bytes = fetch_bounded(
        &client,
        &download_url(eval.latest, &sigstore_name),
        MAX_SIGSTORE_BUNDLE_BYTES,
        false,
    )
    .await
    .map_err(|e| e.message)?;

    let verified = verify_desktop_update(
        &eval.current.to_string(),
        target,
        &manifest_bytes,
        &sig_bytes,
        &sigstore_bytes,
        None,
        policy,
    )
    .map_err(|err| format_verify_error(target, err))?;

    Ok(VerifiedMetadataBundle {
        verified,
        manifest_bytes,
        sig_bytes,
        sigstore_bytes,
        target,
    })
}

fn create_private_staging_dir(vault_path: &Path) -> Result<PathBuf, CommandError> {
    let parent = vault_path
        .parent()
        .ok_or_else(|| update_error("could not locate app data folder"))?;
    let dir = parent.join("verified-updates");
    fs::create_dir_all(&dir).map_err(|_| update_error("could not create update staging folder"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    }
    Ok(dir)
}

fn sha256_file_on_disk(path: &Path) -> Result<[u8; 32], CommandError> {
    let mut file =
        fs::File::open(path).map_err(|_| update_error("staged installer file is missing"))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|_| update_error("could not read staged installer"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().into())
}

fn stage_and_verify_installer(
    staging_dir: &Path,
    current_version: &str,
    meta: &VerifiedMetadataBundle,
    part_path: &Path,
    actual_sha256: [u8; 32],
    policy: &TrustPolicy,
) -> Result<StagedUpdate, CommandError> {
    let verified = match verify_desktop_update(
        current_version,
        meta.target,
        &meta.manifest_bytes,
        &meta.sig_bytes,
        &meta.sigstore_bytes,
        Some(&actual_sha256),
        policy,
    ) {
        Ok(v) => v,
        Err(err) => {
            let _ = fs::remove_file(part_path);
            return Err(update_error(format!(
                "downloaded installer failed 2-of-2 verification and was deleted ({err})"
            )));
        }
    };

    let final_path = staging_dir.join(&verified.artifact_name);
    if fs::rename(part_path, &final_path).is_err() {
        let _ = fs::remove_file(part_path);
        return Err(update_error("could not finalize verified installer"));
    }

    Ok(StagedUpdate {
        version: verified.version,
        artifact_name: verified.artifact_name,
        path: final_path,
        sha256: actual_sha256,
        target: meta.target,
    })
}

fn handoff_details(target: DesktopTarget, file_path: &Path) -> (&'static str, Option<String>) {
    match target {
        DesktopTarget::MacosArm64 => ("open_dmg", None),
        DesktopTarget::WindowsX64 => ("run_installer", None),
        DesktopTarget::LinuxAmd64 => (
            "reveal_deb",
            Some(format!("sudo apt install '{}'", file_path.display())),
        ),
        DesktopTarget::LinuxAmd64AppImage => (
            "reveal_appimage",
            Some(format!(
                "chmod +x '{}' && '{}'",
                file_path.display(),
                file_path.display()
            )),
        ),
    }
}

fn mark_appimage_executable(path: &Path) -> Result<(), CommandError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))
            .map_err(|_| update_error("could not mark verified AppImage executable"))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// This build's own desktop version (`X.Y.Z`), without touching the network.
#[tauri::command]
pub fn app_version() -> String {
    env!("CARGO_PKG_VERSION").to_owned()
}

/// Contacts GitHub's releases API once to compare the latest published
/// `desktop-vX.Y.Z` tag against this build's version, and attempts offline
/// 2-of-2 verification when a newer release carries a signed manifest and
/// Sigstore SLSA v1 bundle.
#[tauri::command]
pub async fn check_for_updates() -> Result<UpdateCheck, CommandError> {
    let client = build_api_client()?;
    let body = fetch_bounded(&client, RELEASES_API_URL, MAX_RESPONSE_BYTES, true).await?;
    let eval = evaluate_release_list(env!("CARGO_PKG_VERSION"), &body)?;
    let mut check = base_update_check(&eval);

    if check.available {
        let policy = TrustPolicy::production();
        match fetch_and_verify_metadata(&eval, &policy).await {
            Ok(meta) => {
                check.verified_2of2 = true;
                check.artifact_name = Some(meta.verified.artifact_name);
                check.artifact_sha256 = Some(meta.verified.artifact_sha256);
                check.artifact_size = Some(meta.verified.artifact_size);
                check.manifest_key_id = Some(meta.verified.manifest_key_id);
                check.rekor_log_index = Some(meta.verified.rekor_log_index);
            }
            Err(note) => {
                check.verification_note = Some(note);
            }
        }
    }

    Ok(check)
}

/// Downloads the platform installer for the latest 2-of-2 verified Desktop
/// release, verifies its SHA-256 against both the offline-signed manifest and
/// the Sigstore SLSA v1 provenance bundle, and deletes the file immediately on
/// any failure. Never executes or unlocks anything.
#[tauri::command]
pub async fn download_and_verify_update(
    state: tauri::State<'_, AppState>,
    staged_state: tauri::State<'_, StagedUpdateState>,
) -> Result<DownloadedUpdate, CommandError> {
    let api_client = build_api_client()?;
    let body = fetch_bounded(&api_client, RELEASES_API_URL, MAX_RESPONSE_BYTES, true).await?;
    let eval = evaluate_release_list(env!("CARGO_PKG_VERSION"), &body)?;
    if eval.latest <= eval.current {
        return Err(update_error("already running the latest desktop release"));
    }

    let policy = TrustPolicy::production();
    let meta = fetch_and_verify_metadata(&eval, &policy)
        .await
        .map_err(update_error)?;

    let staging_dir = create_private_staging_dir(&state.settings_anchor())?;
    let part_path = staging_dir.join(format!("{}.part", meta.verified.artifact_name));
    let _ = fs::remove_file(&part_path);

    let asset_client = build_asset_client(DOWNLOAD_TIMEOUT)?;
    let url = download_url(eval.latest, &meta.verified.artifact_name);
    let mut response = asset_client
        .get(&url)
        .send()
        .await
        .map_err(|_| update_error("could not download the installer from GitHub"))?;
    if !response.status().is_success() {
        return Err(update_error(format!(
            "GitHub answered HTTP {} while downloading installer",
            response.status().as_u16()
        )));
    }
    if response
        .content_length()
        .is_some_and(|len| len > meta.verified.artifact_size)
    {
        return Err(update_error(
            "downloaded installer exceeded verified manifest size",
        ));
    }

    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&part_path)
        .map_err(|_| update_error("could not create staging file for installer"))?;

    let mut hasher = Sha256::new();
    let mut written = 0u64;
    while let Some(chunk) = match response.chunk().await {
        Ok(c) => c,
        Err(_) => {
            drop(file);
            let _ = fs::remove_file(&part_path);
            return Err(update_error("installer download was interrupted"));
        }
    } {
        written = written.saturating_add(chunk.len() as u64);
        if written > meta.verified.artifact_size {
            drop(file);
            let _ = fs::remove_file(&part_path);
            return Err(update_error(
                "downloaded installer exceeded verified manifest size and was deleted",
            ));
        }
        if file.write_all(&chunk).is_err() {
            drop(file);
            let _ = fs::remove_file(&part_path);
            return Err(update_error("could not write downloaded installer to disk"));
        }
        hasher.update(&chunk);
    }
    if file.flush().is_err() || written != meta.verified.artifact_size {
        drop(file);
        let _ = fs::remove_file(&part_path);
        return Err(update_error(
            "downloaded installer size did not match verified manifest and was deleted",
        ));
    }
    drop(file);

    let actual_sha256: [u8; 32] = hasher.finalize().into();
    let staged = stage_and_verify_installer(
        &staging_dir,
        env!("CARGO_PKG_VERSION"),
        &meta,
        &part_path,
        actual_sha256,
        &policy,
    )?;

    let (handoff_kind, install_command) = handoff_details(staged.target, &staged.path);
    let response_dto = DownloadedUpdate {
        version: staged.version.clone(),
        artifact_name: staged.artifact_name.clone(),
        artifact_sha256: meta.verified.artifact_sha256.clone(),
        artifact_size: meta.verified.artifact_size,
        file_path: staged.path.display().to_string(),
        manifest_key_id: meta.verified.manifest_key_id.clone(),
        rekor_log_index: meta.verified.rekor_log_index,
        handoff_kind,
        install_command,
    };

    *staged_state.0.lock().await = Some(staged);
    Ok(response_dto)
}

/// Re-verifies the staged installer's SHA-256 on disk, locks the vault and
/// wipes in-memory secrets, and hands the verified installer off to the OS.
#[tauri::command]
pub async fn lock_and_open_verified_update<R: tauri::Runtime>(
    state: tauri::State<'_, AppState>,
    staged_state: tauri::State<'_, StagedUpdateState>,
    app: tauri::AppHandle<R>,
) -> Result<(), CommandError> {
    let staged = staged_state
        .0
        .lock()
        .await
        .clone()
        .ok_or_else(|| update_error("no verified installer has been downloaded yet"))?;

    // Re-hash on disk right before handoff to defeat TOCTOU file replacement.
    let current_sha256 = sha256_file_on_disk(&staged.path)?;
    if current_sha256 != staged.sha256 {
        let _ = fs::remove_file(&staged.path);
        *staged_state.0.lock().await = None;
        return Err(update_error(
            "staged installer changed on disk and was deleted; download again",
        ));
    }

    // Lock the vault and clear sensitive state before handing off to any external installer.
    crate::lock_everything(&state).await;

    match staged.target {
        DesktopTarget::MacosArm64 => {
            Command::new("open")
                .arg(&staged.path)
                .spawn()
                .map_err(|_| update_error("could not open verified disk image"))?;
        }
        DesktopTarget::WindowsX64 => {
            Command::new(&staged.path)
                .spawn()
                .map_err(|_| update_error("could not launch verified Windows installer"))?;
            app.exit(0);
        }
        DesktopTarget::LinuxAmd64 => {
            if let Some(parent) = staged.path.parent() {
                let _ = Command::new("xdg-open").arg(parent).spawn();
            }
        }
        DesktopTarget::LinuxAmd64AppImage => {
            mark_appimage_executable(&staged.path)?;
            if let Some(parent) = staged.path.parent() {
                let _ = Command::new("xdg-open").arg(parent).spawn();
            }
        }
    }
    Ok(())
}

/// Copies a validated desktop release URL to the clipboard. Refuses any
/// string that is not a canonical `desktop-vX.Y.Z` release page of this
/// repository.
#[tauri::command]
pub fn copy_release_url(url: String) -> Result<(), CommandError> {
    if !is_release_url(&url) {
        return Err(CommandError {
            code: "invalid_item",
            message: "not a release link for this app".into(),
        });
    }
    let mut clipboard = arboard::Clipboard::new().map_err(|_| CommandError {
        code: "clipboard_unavailable",
        message: "clipboard is unavailable".into(),
    })?;
    clipboard.set_text(url).map_err(|_| CommandError {
        code: "clipboard_unavailable",
        message: "clipboard is unavailable".into(),
    })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn picks_highest_published_desktop_release_and_ignores_android_drafts_and_prereleases() {
        let json = br#"[
            {"tag_name": "android-v0.9.0", "draft": false, "prerelease": false, "published_at": "2026-12-01T00:00:00Z"},
            {"tag_name": "desktop-v0.2.0", "draft": true, "prerelease": false, "published_at": "2026-12-01T00:00:00Z"},
            {"tag_name": "desktop-v0.1.6", "draft": false, "prerelease": true, "published_at": "2026-12-01T00:00:00Z"},
            {"tag_name": "desktop-v0.1.4", "draft": false, "prerelease": false, "published_at": "2026-11-30T03:50:00Z"},
            {"tag_name": "desktop-v0.1.5", "draft": false, "prerelease": false, "published_at": "2026-12-05T10:20:00Z", "html_url": "https://evil.example/phish"},
            {"tag_name": "desktop-v0.1.3", "draft": false, "prerelease": false, "published_at": "2026-11-18T00:00:00Z"}
        ]"#;
        let result = evaluate_releases("0.1.4", json).unwrap();
        assert_eq!(
            result,
            UpdateCheck {
                current: "0.1.4".into(),
                latest: "0.1.5".into(),
                available: true,
                release_url:
                    "https://github.com/tksuns12/open-secret-manager/releases/tag/desktop-v0.1.5"
                        .into(),
                published_at: Some("2026-12-05".into()),
                verified_2of2: false,
                artifact_name: None,
                artifact_sha256: None,
                artifact_size: None,
                manifest_key_id: None,
                rekor_log_index: None,
                verification_note: None,
            }
        );
    }

    #[test]
    fn reports_up_to_date_when_current_matches_or_exceeds_latest() {
        let json = br#"[
            {"tag_name": "desktop-v0.1.4", "draft": false, "prerelease": false, "published_at": "2026-11-30T03:50:00Z"}
        ]"#;
        let same = evaluate_releases("0.1.4", json).unwrap();
        assert!(!same.available);
        assert_eq!(same.latest, "0.1.4");

        let ahead = evaluate_releases("0.1.5", json).unwrap();
        assert!(!ahead.available);
        assert_eq!(ahead.current, "0.1.5");
        assert_eq!(ahead.latest, "0.1.4");
    }

    #[test]
    fn numeric_semver_comparison_handles_multi_digit_components() {
        let json = br#"[
            {"tag_name": "desktop-v0.1.9", "draft": false, "prerelease": false},
            {"tag_name": "desktop-v0.1.10", "draft": false, "prerelease": false}
        ]"#;
        let result = evaluate_releases("0.1.9", json).unwrap();
        assert!(result.available);
        assert_eq!(result.latest, "0.1.10");
    }

    #[test]
    fn refuses_malformed_empty_or_oversized_responses() {
        assert_eq!(
            evaluate_releases("0.1.4", b"[]").unwrap_err().code,
            "update_check_failed"
        );
        assert_eq!(
            evaluate_releases("0.1.4", b"not json").unwrap_err().code,
            "update_check_failed"
        );
        let huge = vec![b' '; MAX_RESPONSE_BYTES + 1];
        assert_eq!(
            evaluate_releases("0.1.4", &huge).unwrap_err().code,
            "update_check_failed"
        );
    }

    #[test]
    fn version_and_release_url_validators_reject_non_canonical_inputs() {
        assert_eq!(parse_desktop_tag("desktop-v0.1.4"), Some(Version(0, 1, 4)));
        assert_eq!(parse_desktop_tag("desktop-v0.01.4"), None);
        assert_eq!(parse_desktop_tag("desktop-v0.1.4-beta"), None);
        assert_eq!(parse_desktop_tag("android-v0.1.4"), None);
        assert_eq!(parse_desktop_tag("desktop-v0.1"), None);

        assert!(is_release_url(
            "https://github.com/tksuns12/open-secret-manager/releases/tag/desktop-v0.1.4"
        ));
        assert!(!is_release_url(
            "https://github.com/tksuns12/open-secret-manager/releases/tag/desktop-v0.1.4?foo=bar"
        ));
        assert!(!is_release_url(
            "https://evil.example/tksuns12/open-secret-manager/releases/tag/desktop-v0.1.4"
        ));
        assert_eq!(
            copy_release_url("https://evil.example".into())
                .unwrap_err()
                .code,
            "invalid_item"
        );
    }

    #[test]
    fn asset_redirect_allowlist_permits_only_bounded_https_github_hosts() {
        assert!(is_allowed_asset_redirect(
            "https",
            Some("objects.githubusercontent.com"),
            0
        ));
        assert!(is_allowed_asset_redirect(
            "https",
            Some("release-assets.githubusercontent.com"),
            1
        ));
        assert!(!is_allowed_asset_redirect(
            "https",
            Some("objects.githubusercontent.com"),
            2
        ));
        assert!(!is_allowed_asset_redirect(
            "http",
            Some("objects.githubusercontent.com"),
            0
        ));
        assert!(!is_allowed_asset_redirect("https", Some("evil.example"), 0));
        assert!(!is_allowed_asset_redirect("https", None, 0));
    }

    #[test]
    fn staging_deletes_unverified_file_fail_closed() {
        let dir = tempfile::tempdir().unwrap();
        let part = dir
            .path()
            .join("Open-Secret-Manager-0.4.0-macos-arm64.dmg.part");
        fs::write(&part, b"tampered-installer").unwrap();
        assert!(part.exists());

        let meta = VerifiedMetadataBundle {
            verified: VerifiedDesktopUpdate {
                version: "0.4.0".into(),
                tag: "desktop-v0.4.0".into(),
                commit: "b486b9ce917e7b35f5a433a0a9fdbb19877fd10b".into(),
                released_at: "2026-12-12T03:00:00Z".into(),
                release_url: release_url(Version(0, 4, 0)),
                artifact_name: "Open-Secret-Manager-0.4.0-macos-arm64.dmg".into(),
                artifact_sha256: "27729bcac86ddb4f2b07b44a188024038e2ec34282f4facdd3b57fb1cb9f6bc4"
                    .into(),
                artifact_size: 18,
                manifest_key_id: "0000000000000000".into(),
                rekor_log_index: 1,
                rekor_integrated_time: 1_797_043_812,
            },
            manifest_bytes: b"{}".to_vec(),
            sig_bytes: b"{}".to_vec(),
            sigstore_bytes: b"{}".to_vec(),
            target: DesktopTarget::MacosArm64,
        };

        let policy = TrustPolicy::production();
        let err =
            stage_and_verify_installer(dir.path(), "0.3.1", &meta, &part, [0xAA; 32], &policy)
                .unwrap_err();
        assert_eq!(err.code, "update_check_failed");
        assert!(
            !part.exists(),
            "failed verification must delete the partial download immediately"
        );
    }

    #[test]
    fn desktop_target_detection_selects_appimage_only_on_linux_with_non_empty_env() {
        use std::ffi::OsStr;

        assert_eq!(
            desktop_target_for_platform("linux", "x86_64", None),
            Some(DesktopTarget::LinuxAmd64)
        );
        assert_eq!(
            desktop_target_for_platform("linux", "x86_64", Some(OsStr::new(""))),
            Some(DesktopTarget::LinuxAmd64)
        );
        assert_eq!(
            desktop_target_for_platform(
                "linux",
                "x86_64",
                Some(OsStr::new(
                    "/home/owner/Open-Secret-Manager-0.4.1-linux-amd64.AppImage"
                )),
            ),
            Some(DesktopTarget::LinuxAmd64AppImage)
        );
        assert_eq!(
            desktop_target_for_platform("macos", "aarch64", Some(OsStr::new("/tmp/x.AppImage"))),
            Some(DesktopTarget::MacosArm64)
        );
        assert_eq!(
            desktop_target_for_platform("windows", "x86_64", Some(OsStr::new("/tmp/x.AppImage"))),
            Some(DesktopTarget::WindowsX64)
        );
        assert_eq!(desktop_target_for_platform("linux", "aarch64", None), None);
    }

    #[test]
    fn appimage_asset_and_manifest_checks_do_not_fall_back_to_deb() {
        let legacy_eval = EvaluatedRelease {
            current: Version(0, 4, 0),
            latest: Version(0, 4, 1),
            published_at: Some("2026-12-13".into()),
            asset_names: vec![
                MANIFEST_ASSET_NAME.into(),
                MANIFEST_SIG_ASSET_NAME.into(),
                "Open-Secret-Manager-0.4.1-linux-amd64.deb".into(),
                "Open-Secret-Manager-0.4.1-linux-amd64.deb.sigstore.json".into(),
            ],
        };
        assert_eq!(
            required_sigstore_asset(&legacy_eval, DesktopTarget::LinuxAmd64).unwrap(),
            "Open-Secret-Manager-0.4.1-linux-amd64.deb.sigstore.json"
        );
        let note =
            required_sigstore_asset(&legacy_eval, DesktopTarget::LinuxAmd64AppImage).unwrap_err();
        assert!(
            note.contains("AppImage"),
            "expected AppImage-specific note when release lacks AppImage, got: {note}"
        );

        let appimage_eval = EvaluatedRelease {
            current: Version(0, 4, 1),
            latest: Version(0, 4, 2),
            published_at: Some("2026-12-14".into()),
            asset_names: vec![
                MANIFEST_ASSET_NAME.into(),
                MANIFEST_SIG_ASSET_NAME.into(),
                "Open-Secret-Manager-0.4.2-linux-amd64.deb".into(),
                "Open-Secret-Manager-0.4.2-linux-amd64.deb.sigstore.json".into(),
                "Open-Secret-Manager-0.4.2-linux-amd64.AppImage".into(),
                "Open-Secret-Manager-0.4.2-linux-amd64.AppImage.sigstore.json".into(),
            ],
        };
        assert_eq!(
            required_sigstore_asset(&appimage_eval, DesktopTarget::LinuxAmd64AppImage).unwrap(),
            "Open-Secret-Manager-0.4.2-linux-amd64.AppImage.sigstore.json"
        );

        let unsigned_eval = EvaluatedRelease {
            current: Version(0, 4, 0),
            latest: Version(0, 4, 1),
            published_at: None,
            asset_names: vec!["Open-Secret-Manager-0.4.1-linux-amd64.AppImage".into()],
        };
        assert!(
            required_sigstore_asset(&unsigned_eval, DesktopTarget::LinuxAmd64AppImage)
                .unwrap_err()
                .contains("signed manifest")
        );

        let manifest_note = format_verify_error(
            DesktopTarget::LinuxAmd64AppImage,
            VerifyError::ArtifactMissing,
        );
        assert!(
            manifest_note.contains("linux-amd64-appimage"),
            "unexpected missing-manifest-entry note: {manifest_note}"
        );
    }

    #[test]
    fn handoff_details_and_appimage_permissions_follow_non_auto_executing_pattern() {
        let deb_path = Path::new("/tmp/verified-updates/Open-Secret-Manager-0.4.2-linux-amd64.deb");
        assert_eq!(
            handoff_details(DesktopTarget::LinuxAmd64, deb_path),
            (
                "reveal_deb",
                Some(
                    "sudo apt install '/tmp/verified-updates/Open-Secret-Manager-0.4.2-linux-amd64.deb'"
                        .into()
                )
            )
        );

        let appimage_path =
            Path::new("/tmp/verified-updates/Open-Secret-Manager-0.4.2-linux-amd64.AppImage");
        let (kind, cmd) = handoff_details(DesktopTarget::LinuxAmd64AppImage, appimage_path);
        assert_eq!(kind, "reveal_appimage");
        let cmd = cmd.expect("AppImage handoff should include terminal command");
        assert!(cmd.contains("chmod +x"));
        assert!(cmd.contains("Open-Secret-Manager-0.4.2-linux-amd64.AppImage"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            let dir = tempfile::tempdir().unwrap();
            let staged = dir
                .path()
                .join("Open-Secret-Manager-0.4.2-linux-amd64.AppImage");
            fs::write(&staged, b"fake-appimage").unwrap();
            fs::set_permissions(&staged, fs::Permissions::from_mode(0o600)).unwrap();

            mark_appimage_executable(&staged).unwrap();
            let mode = fs::metadata(&staged).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o755);
        }
    }

    #[test]
    fn app_version_parses_as_canonical_semver() {
        assert!(Version::parse(&app_version()).is_some());
    }

    #[tokio::test]
    #[ignore = "connects to external cloudflare.com over the internet to verify RFC 10024 X25519MLKEM768 interop"]
    async fn live_cloudflare_negotiates_x25519mlkem768_with_libcrux_provider() {
        let _ = osm_vault_peer::tls_crypto_provider().install_default();
        let client = reqwest::Client::builder()
            .https_only(true)
            .min_tls_version(reqwest::tls::Version::TLS_1_3)
            .timeout(CHECK_TIMEOUT)
            .build()
            .expect("reqwest client");
        let body = client
            .get("https://cloudflare.com/cdn-cgi/trace")
            .send()
            .await
            .expect("cloudflare request")
            .error_for_status()
            .expect("cloudflare 200")
            .text()
            .await
            .expect("trace text");
        assert!(
            body.lines().any(|line| line == "tls=TLSv1.3"),
            "expected TLSv1.3 in trace:\n{body}"
        );
        assert!(
            body.lines().any(|line| line == "kex=X25519MLKEM768"),
            "expected kex=X25519MLKEM768 in trace:\n{body}"
        );
    }

    proptest! {
        #[test]
        fn arbitrary_bytes_never_panic_and_always_produce_canonical_release_url(data in proptest::collection::vec(any::<u8>(), 0..2048)) {
            if let Ok(check) = evaluate_releases("0.1.4", &data) {
                prop_assert!(is_release_url(&check.release_url));
                prop_assert!(Version::parse(&check.latest).is_some());
                if let Some(date) = check.published_at {
                    prop_assert_eq!(date.len(), 10);
                }
            }
        }
    }
}
