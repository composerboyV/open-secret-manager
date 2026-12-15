// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Offline hybrid post-quantum (`Ed25519 + ML-DSA-65`, FIPS 204)
//! release-manifest key generator, signer, and 2-of-2 verifier CLI for Open
//! Secret Manager (ADR-0003).
//!
//! Private key passphrases are read exclusively from `OSM_RELEASE_KEY_PASSWORD`
//! (never CLI arguments, where process listings expose them) and wiped with
//! `Zeroizing` on drop.

use std::env;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use argon2::{Algorithm, Argon2, Params, Version as Argon2Version};
use base64ct::{Base64, Encoding};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use osm_update_verify::manifest::{
    sign_manifest_bytes, HybridSigningKey, ManifestArtifact, ReleaseManifest, SIGNATURE_ALGORITHM,
};
use osm_update_verify::trust_root::{
    PinnedManifestKey, TrustPolicy, PINNED_ANDROID_SIGNING_CERT_SHA256,
};
use osm_update_verify::version::{
    expected_android_apk_name, DesktopTarget, Platform, Version, ANDROID_APK_TARGET,
    ANDROID_CONTENTS_FILENAME, ANDROID_CONTENTS_TARGET,
};
use osm_update_verify::{verify_android_update, verify_desktop_update};

const KEY_FILE_SCHEMA_VERSION: u32 = 1;
const KEY_WRAP_AAD: &[u8] = b"osm-release-hybrid-key-v1\0";
const ARGON2_M_KIB: u32 = 64 * 1024;
const ARGON2_T_COST: u32 = 3;
const ARGON2_P_COST: u32 = 1;
const PASS_ENV: &str = "OSM_RELEASE_KEY_PASSWORD";

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct EncryptedKeyFile {
    schema_version: u32,
    algorithm: String,
    key_id: String,
    ed25519_public_key_hex: String,
    ml_dsa_65_public_key_base64: String,
    ml_dsa_65_public_key_sha256: String,
    argon2_m_kib: u32,
    argon2_t: u32,
    argon2_p: u32,
    salt: String,
    nonce: String,
    ciphertext: String,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PublicKeyFile {
    schema_version: u32,
    algorithm: String,
    key_id: String,
    ed25519_public_key_hex: String,
    ml_dsa_65_public_key_base64: String,
    ml_dsa_65_public_key_sha256: String,
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        print_usage();
        return Err("missing subcommand".into());
    };
    let rest = &args[1..];
    match cmd {
        "keygen" => cmd_keygen(rest),
        "sign-desktop" => cmd_sign_desktop(rest),
        "sign-android" => cmd_sign_android(rest),
        "verify-desktop" => cmd_verify_desktop(rest),
        "verify-android" => cmd_verify_android(rest),
        "-h" | "--help" | "help" => {
            print_usage();
            Ok(())
        }
        other => {
            print_usage();
            Err(format!("unknown subcommand: {other}"))
        }
    }
}

fn print_usage() {
    eprintln!(
        "Usage:\n  \
         osm-release-sign keygen --out <key-file> [--pub-out <pub-json>]\n  \
         osm-release-sign sign-desktop --version <X.Y.Z> --commit <40-hex> --released-at <RFC3339-UTC> --dir <release-dir> --key <key-file> [--out-dir <dir>]\n  \
         osm-release-sign sign-android --version <X.Y.Z> --commit <40-hex> --released-at <RFC3339-UTC> --dir <android-dir> --key <key-file> [--sigstore <bundle>] [--out-dir <dir>]\n  \
         osm-release-sign verify-desktop --current <X.Y.Z> --target <macos-arm64|linux-amd64|linux-amd64-appimage|windows-x64> --dir <release-dir> [--pub-file <pub-json>]\n  \
         osm-release-sign verify-android --current <X.Y.Z> --dir <android-dir> --sigstore <bundle> [--pub-file <pub-json>]\n\n\
         Passphrase is read exclusively from environment variable {PASS_ENV}."
    );
}

fn read_passphrase() -> Result<Zeroizing<String>, String> {
    let pass =
        env::var(PASS_ENV).map_err(|_| format!("environment variable {PASS_ENV} must be set"))?;
    let pass = Zeroizing::new(pass);
    if pass.len() < 12 {
        return Err(format!("{PASS_ENV} must be at least 12 characters"));
    }
    Ok(pass)
}

fn derive_wrap_key(
    passphrase: &[u8],
    salt: &[u8],
    m_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<Zeroizing<[u8; 32]>, String> {
    let params =
        Params::new(m_kib, t_cost, p_cost, Some(32)).map_err(|e| format!("argon2 params: {e}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Argon2Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase, salt, out.as_mut())
        .map_err(|e| format!("argon2 kdf failed: {e}"))?;
    Ok(out)
}

fn default_pub_out_path(key_path: &Path) -> PathBuf {
    let mut os = key_path.as_os_str().to_os_string();
    os.push(".pub.json");
    PathBuf::from(os)
}

fn cmd_keygen(args: &[String]) -> Result<(), String> {
    let out_path = PathBuf::from(require_flag(args, "--out")?);
    let pub_out_path = optional_flag(args, "--pub-out")
        .map(PathBuf::from)
        .unwrap_or_else(|| default_pub_out_path(&out_path));
    if out_path.exists() {
        return Err(format!(
            "refusing to overwrite existing key file: {}",
            out_path.display()
        ));
    }
    if pub_out_path.exists() {
        return Err(format!(
            "refusing to overwrite existing public key file: {}",
            pub_out_path.display()
        ));
    }
    let pass = read_passphrase()?;

    // 64 bytes total secret seed: ed25519_seed (32 B) || ml_dsa_65_seed (32 B).
    let mut combined_seeds = Zeroizing::new([0u8; 64]);
    let mut salt = [0u8; 16];
    let mut nonce_bytes = [0u8; 24];
    getrandom::fill(combined_seeds.as_mut()).map_err(|e| format!("rng failed: {e}"))?;
    getrandom::fill(&mut salt).map_err(|e| format!("rng failed: {e}"))?;
    getrandom::fill(&mut nonce_bytes).map_err(|e| format!("rng failed: {e}"))?;

    let ed_seed: &[u8; 32] = combined_seeds[..32].try_into().expect("32-byte slice");
    let pq_seed: &[u8; 32] = combined_seeds[32..].try_into().expect("32-byte slice");
    let signing_key = HybridSigningKey::from_seeds(ed_seed, pq_seed);
    let pubkey = signing_key.public_key();

    let key_id = pubkey.key_id();
    let ed_hex = pubkey.ed25519_hex();
    let pq_b64 = pubkey.ml_dsa_65_b64();
    let pq_sha256 = pubkey.ml_dsa_65_sha256();

    let wrap_key = derive_wrap_key(
        pass.as_bytes(),
        &salt,
        ARGON2_M_KIB,
        ARGON2_T_COST,
        ARGON2_P_COST,
    )?;
    let cipher = XChaCha20Poly1305::new(wrap_key.as_ref().into());
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce_bytes),
            Payload {
                msg: combined_seeds.as_ref(),
                aad: KEY_WRAP_AAD,
            },
        )
        .map_err(|_| "key encryption failed".to_owned())?;

    let enc_file = EncryptedKeyFile {
        schema_version: KEY_FILE_SCHEMA_VERSION,
        algorithm: SIGNATURE_ALGORITHM.to_owned(),
        key_id: key_id.clone(),
        ed25519_public_key_hex: ed_hex.clone(),
        ml_dsa_65_public_key_base64: pq_b64.clone(),
        ml_dsa_65_public_key_sha256: pq_sha256.clone(),
        argon2_m_kib: ARGON2_M_KIB,
        argon2_t: ARGON2_T_COST,
        argon2_p: ARGON2_P_COST,
        salt: Base64::encode_string(&salt),
        nonce: Base64::encode_string(&nonce_bytes),
        ciphertext: Base64::encode_string(&ciphertext),
    };
    let enc_json = serde_json::to_vec_pretty(&enc_file).map_err(|e| e.to_string())?;
    write_private_file(&out_path, &enc_json)?;

    let pub_file = PublicKeyFile {
        schema_version: KEY_FILE_SCHEMA_VERSION,
        algorithm: SIGNATURE_ALGORITHM.to_owned(),
        key_id: key_id.clone(),
        ed25519_public_key_hex: ed_hex.clone(),
        ml_dsa_65_public_key_base64: pq_b64,
        ml_dsa_65_public_key_sha256: pq_sha256.clone(),
    };
    let pub_json = serde_json::to_vec_pretty(&pub_file).map_err(|e| e.to_string())?;
    write_public_file(&pub_out_path, &pub_json)?;

    println!("algorithm:                {SIGNATURE_ALGORITHM}");
    println!("key_id:                   {key_id}");
    println!("ed25519_public_key_hex:   {ed_hex}");
    println!("ml_dsa_65_pubkey_sha256:  {pq_sha256}");
    println!("saved_private_key:        {}", out_path.display());
    println!("saved_public_key:         {}", pub_out_path.display());
    Ok(())
}

fn load_signing_key(path: &Path) -> Result<HybridSigningKey, String> {
    let pass = read_passphrase()?;
    let bytes = fs::read(path).map_err(|e| format!("cannot read key file: {e}"))?;
    let key_file: EncryptedKeyFile =
        serde_json::from_slice(&bytes).map_err(|e| format!("invalid key file JSON: {e}"))?;
    if key_file.schema_version != KEY_FILE_SCHEMA_VERSION {
        return Err("unsupported key file schemaVersion".into());
    }
    if key_file.algorithm != SIGNATURE_ALGORITHM {
        return Err(format!(
            "unsupported key file algorithm (expected {SIGNATURE_ALGORITHM})"
        ));
    }
    if key_file.argon2_m_kib < 16 * 1024 || key_file.argon2_t < 1 || key_file.argon2_p < 1 {
        return Err("key file Argon2id parameters below minimum floor".into());
    }
    let salt = Base64::decode_vec(&key_file.salt).map_err(|_| "invalid salt base64")?;
    let nonce_vec = Base64::decode_vec(&key_file.nonce).map_err(|_| "invalid nonce base64")?;
    let nonce: [u8; 24] = nonce_vec
        .try_into()
        .map_err(|_| "key file nonce must be 24 bytes")?;
    let ct = Base64::decode_vec(&key_file.ciphertext).map_err(|_| "invalid ciphertext base64")?;

    let wrap_key = derive_wrap_key(
        pass.as_bytes(),
        &salt,
        key_file.argon2_m_kib,
        key_file.argon2_t,
        key_file.argon2_p,
    )?;
    let cipher = XChaCha20Poly1305::new(wrap_key.as_ref().into());
    let plain = Zeroizing::new(
        cipher
            .decrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &ct,
                    aad: KEY_WRAP_AAD,
                },
            )
            .map_err(|_| "wrong key passphrase or corrupted key file".to_owned())?,
    );
    let combined: [u8; 64] = plain
        .as_slice()
        .try_into()
        .map_err(|_| "decrypted hybrid key seed must be 64 bytes")?;
    let combined = Zeroizing::new(combined);
    let ed_seed: &[u8; 32] = combined[..32].try_into().expect("32-byte slice");
    let pq_seed: &[u8; 32] = combined[32..].try_into().expect("32-byte slice");
    let key = HybridSigningKey::from_seeds(ed_seed, pq_seed);
    let actual = key.public_key();
    if actual.ed25519_hex() != key_file.ed25519_public_key_hex
        || actual.ml_dsa_65_b64() != key_file.ml_dsa_65_public_key_base64
        || actual.ml_dsa_65_sha256() != key_file.ml_dsa_65_public_key_sha256
        || actual.key_id() != key_file.key_id
    {
        return Err("decrypted key does not match public key fields in key file".into());
    }
    Ok(key)
}

fn load_public_key_file(path: &Path) -> Result<PinnedManifestKey, String> {
    let bytes = fs::read(path).map_err(|e| format!("cannot read public key file: {e}"))?;
    let pub_file: PublicKeyFile =
        serde_json::from_slice(&bytes).map_err(|e| format!("invalid public key JSON: {e}"))?;
    if pub_file.schema_version != KEY_FILE_SCHEMA_VERSION
        || pub_file.algorithm != SIGNATURE_ALGORITHM
    {
        return Err("unsupported public key file schema or algorithm".into());
    }
    let key = PinnedManifestKey::from_encoded(
        &pub_file.ed25519_public_key_hex,
        &pub_file.ml_dsa_65_public_key_base64,
    )
    .ok_or("invalid Ed25519 hex or ML-DSA-65 base64 in public key file")?;
    if key.key_id() != pub_file.key_id
        || key.ml_dsa_65_sha256() != pub_file.ml_dsa_65_public_key_sha256
    {
        return Err("public key file keyId or mlDsa65PublicKeySha256 mismatch".into());
    }
    Ok(key)
}

fn select_desktop_targets(dir: &Path, version: Version) -> Result<Vec<DesktopTarget>, String> {
    let mut targets = vec![DesktopTarget::MacosArm64, DesktopTarget::LinuxAmd64];

    let appimage_name = DesktopTarget::LinuxAmd64AppImage.expected_artifact_name(version);
    let appimage_bundle = DesktopTarget::LinuxAmd64AppImage.expected_sigstore_bundle_name(version);
    let has_appimage = dir.join(&appimage_name).exists();
    let has_appimage_bundle = dir.join(&appimage_bundle).exists();
    match (has_appimage, has_appimage_bundle) {
        (true, true) => targets.push(DesktopTarget::LinuxAmd64AppImage),
        (false, false) => {}
        (true, false) => {
            return Err(format!(
                "found {appimage_name} in {} without matching Sigstore bundle {appimage_bundle}",
                dir.display()
            ));
        }
        (false, true) => {
            return Err(format!(
                "found {appimage_bundle} in {} without matching installer {appimage_name}",
                dir.display()
            ));
        }
    }

    targets.push(DesktopTarget::WindowsX64);
    Ok(targets)
}

fn cmd_sign_desktop(args: &[String]) -> Result<(), String> {
    let version_str = require_flag(args, "--version")?;
    let version = Version::parse(version_str).ok_or("invalid --version (expected X.Y.Z)")?;
    let commit = require_flag(args, "--commit")?.to_owned();
    let released_at = require_flag(args, "--released-at")?.to_owned();
    let dir = PathBuf::from(require_flag(args, "--dir")?);
    let key_path = PathBuf::from(require_flag(args, "--key")?);
    let out_dir = optional_flag(args, "--out-dir")
        .map(PathBuf::from)
        .unwrap_or_else(|| dir.clone());

    let targets = select_desktop_targets(&dir, version)?;
    let mut artifacts = Vec::with_capacity(targets.len());
    let mut hashes = Vec::with_capacity(targets.len());
    for target in targets {
        let name = target.expected_artifact_name(version);
        let path = dir.join(&name);
        let (digest, size) = sha256_file(&path)?;
        artifacts.push(ManifestArtifact {
            name,
            target: target.id().to_owned(),
            sha256: hex_encode(&digest),
            size,
        });
        hashes.push((target, digest));
    }

    let manifest = ReleaseManifest {
        schema_version: 1,
        platform: Platform::Desktop,
        version: version.to_string(),
        tag: Platform::Desktop.expected_tag(version),
        commit,
        released_at,
        android_signing_cert_sha256: None,
        artifacts,
    };
    let manifest_bytes = serde_json::to_vec_pretty(&manifest).map_err(|e| e.to_string())?;
    let signing_key = load_signing_key(&key_path)?;
    let mut sign_rng = Zeroizing::new([0u8; 32]);
    getrandom::fill(sign_rng.as_mut()).map_err(|e| format!("rng failed: {e}"))?;
    let sig =
        sign_manifest_bytes(&manifest_bytes, &signing_key, *sign_rng).map_err(|e| e.to_string())?;
    let sig_bytes = serde_json::to_vec_pretty(&sig).map_err(|e| e.to_string())?;

    // Self-verify all included platform Sigstore bundles before writing outputs.
    let policy = TrustPolicy::with_manifest_pubkeys(vec![signing_key.public_key()]);
    for (target, digest) in hashes {
        let bundle_path = dir.join(target.expected_sigstore_bundle_name(version));
        let bundle_bytes = fs::read(&bundle_path)
            .map_err(|e| format!("missing Sigstore bundle {}: {e}", bundle_path.display()))?;
        let verified = verify_desktop_update(
            "0.0.0",
            target,
            &manifest_bytes,
            &sig_bytes,
            &bundle_bytes,
            Some(&digest),
            &policy,
        )
        .map_err(|e| format!("self-verification failed for {}: {e}", target.id()))?;
        println!(
            "verified {}: rekor_index={} key_id={}",
            target.id(),
            verified.rekor_log_index,
            verified.manifest_key_id
        );
    }

    fs::create_dir_all(&out_dir).map_err(|e| e.to_string())?;
    fs::write(out_dir.join("release-manifest.json"), &manifest_bytes).map_err(|e| e.to_string())?;
    fs::write(out_dir.join("release-manifest.json.sig"), &sig_bytes).map_err(|e| e.to_string())?;
    println!(
        "wrote release-manifest.json and release-manifest.json.sig to {}",
        out_dir.display()
    );
    Ok(())
}

fn cmd_sign_android(args: &[String]) -> Result<(), String> {
    let version_str = require_flag(args, "--version")?;
    let version = Version::parse(version_str).ok_or("invalid --version (expected X.Y.Z)")?;
    let commit = require_flag(args, "--commit")?.to_owned();
    let released_at = require_flag(args, "--released-at")?.to_owned();
    let dir = PathBuf::from(require_flag(args, "--dir")?);
    let key_path = PathBuf::from(require_flag(args, "--key")?);
    let sigstore_path = optional_flag(args, "--sigstore").map(PathBuf::from);
    let out_dir = optional_flag(args, "--out-dir")
        .map(PathBuf::from)
        .unwrap_or_else(|| dir.clone());

    let apk_name = expected_android_apk_name(version);
    let (apk_digest, apk_size) = sha256_file(&dir.join(&apk_name))?;
    let (contents_digest, contents_size) = sha256_file(&dir.join(ANDROID_CONTENTS_FILENAME))?;

    let manifest = ReleaseManifest {
        schema_version: 1,
        platform: Platform::Android,
        version: version.to_string(),
        tag: Platform::Android.expected_tag(version),
        commit,
        released_at,
        android_signing_cert_sha256: Some(PINNED_ANDROID_SIGNING_CERT_SHA256.to_owned()),
        artifacts: vec![
            ManifestArtifact {
                name: apk_name,
                target: ANDROID_APK_TARGET.to_owned(),
                sha256: hex_encode(&apk_digest),
                size: apk_size,
            },
            ManifestArtifact {
                name: ANDROID_CONTENTS_FILENAME.to_owned(),
                target: ANDROID_CONTENTS_TARGET.to_owned(),
                sha256: hex_encode(&contents_digest),
                size: contents_size,
            },
        ],
    };
    let manifest_bytes = serde_json::to_vec_pretty(&manifest).map_err(|e| e.to_string())?;
    let signing_key = load_signing_key(&key_path)?;
    let mut sign_rng = Zeroizing::new([0u8; 32]);
    getrandom::fill(sign_rng.as_mut()).map_err(|e| format!("rng failed: {e}"))?;
    let sig =
        sign_manifest_bytes(&manifest_bytes, &signing_key, *sign_rng).map_err(|e| e.to_string())?;
    let sig_bytes = serde_json::to_vec_pretty(&sig).map_err(|e| e.to_string())?;

    if let Some(bundle_path) = sigstore_path {
        let bundle_bytes = fs::read(&bundle_path)
            .map_err(|e| format!("cannot read Sigstore bundle {}: {e}", bundle_path.display()))?;
        let policy = TrustPolicy::with_manifest_pubkeys(vec![signing_key.public_key()]);
        let verified =
            verify_android_update("0.0.0", &manifest_bytes, &sig_bytes, &bundle_bytes, &policy)
                .map_err(|e| format!("Android 2-of-2 self-verification failed: {e}"))?;
        println!(
            "verified android {}: rekor_index={} key_id={}",
            verified.version, verified.rekor_log_index, verified.manifest_key_id
        );
    }

    fs::create_dir_all(&out_dir).map_err(|e| e.to_string())?;
    fs::write(out_dir.join("release-manifest.json"), &manifest_bytes).map_err(|e| e.to_string())?;
    fs::write(out_dir.join("release-manifest.json.sig"), &sig_bytes).map_err(|e| e.to_string())?;
    println!(
        "wrote release-manifest.json and release-manifest.json.sig to {}",
        out_dir.display()
    );
    Ok(())
}

fn cmd_verify_desktop(args: &[String]) -> Result<(), String> {
    let current = require_flag(args, "--current")?;
    let target_str = require_flag(args, "--target")?;
    let target = DesktopTarget::from_id(target_str)
        .ok_or_else(|| format!("unknown desktop target: {target_str}"))?;
    let dir = PathBuf::from(require_flag(args, "--dir")?);
    let policy = policy_from_args(args)?;

    let manifest_bytes = fs::read(dir.join("release-manifest.json"))
        .map_err(|e| format!("cannot read release-manifest.json: {e}"))?;
    let sig_bytes = fs::read(dir.join("release-manifest.json.sig"))
        .map_err(|e| format!("cannot read release-manifest.json.sig: {e}"))?;
    let (_, version) =
        osm_update_verify::manifest::parse_manifest(&manifest_bytes).map_err(|e| e.to_string())?;
    let bundle_bytes = fs::read(dir.join(target.expected_sigstore_bundle_name(version)))
        .map_err(|e| format!("cannot read Sigstore bundle: {e}"))?;
    let installer_path = dir.join(target.expected_artifact_name(version));
    let actual_digest = if installer_path.exists() {
        Some(sha256_file(&installer_path)?.0)
    } else {
        None
    };

    let verified = verify_desktop_update(
        current,
        target,
        &manifest_bytes,
        &sig_bytes,
        &bundle_bytes,
        actual_digest.as_ref(),
        &policy,
    )
    .map_err(|e| e.to_string())?;
    println!(
        "{}",
        serde_json::to_string_pretty(&verified).map_err(|e| e.to_string())?
    );
    Ok(())
}

fn cmd_verify_android(args: &[String]) -> Result<(), String> {
    let current = require_flag(args, "--current")?;
    let dir = PathBuf::from(require_flag(args, "--dir")?);
    let bundle_path = PathBuf::from(require_flag(args, "--sigstore")?);
    let policy = policy_from_args(args)?;

    let manifest_bytes = fs::read(dir.join("release-manifest.json"))
        .map_err(|e| format!("cannot read release-manifest.json: {e}"))?;
    let sig_bytes = fs::read(dir.join("release-manifest.json.sig"))
        .map_err(|e| format!("cannot read release-manifest.json.sig: {e}"))?;
    let bundle_bytes =
        fs::read(&bundle_path).map_err(|e| format!("cannot read Sigstore bundle: {e}"))?;

    let verified =
        verify_android_update(current, &manifest_bytes, &sig_bytes, &bundle_bytes, &policy)
            .map_err(|e| e.to_string())?;
    println!(
        "{}",
        serde_json::to_string_pretty(&verified).map_err(|e| e.to_string())?
    );
    Ok(())
}

fn policy_from_args(args: &[String]) -> Result<TrustPolicy, String> {
    if let Some(pub_file) = optional_flag(args, "--pub-file") {
        let key = load_public_key_file(Path::new(pub_file))?;
        Ok(TrustPolicy::with_manifest_pubkeys(vec![key]))
    } else {
        Ok(TrustPolicy::production())
    }
}

fn require_flag<'a>(args: &'a [String], name: &str) -> Result<&'a str, String> {
    optional_flag(args, name).ok_or_else(|| format!("missing required flag {name}"))
}

fn optional_flag<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|pair| pair[0] == name)
        .map(|pair| pair[1].as_str())
}

fn sha256_file(path: &Path) -> Result<([u8; 32], u64), String> {
    let mut file =
        fs::File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("read error on {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((hasher.finalize().into(), total))
}

fn write_private_file(path: &Path, data: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
    }
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| format!("cannot create {}: {e}", path.display()))?;
        f.write_all(data).map_err(|e| e.to_string())?;
    }
    #[cfg(not(unix))]
    {
        fs::write(path, data).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    }
    Ok(())
}

fn write_public_file(path: &Path, data: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
    }
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| format!("cannot create {}: {e}", path.display()))?;
    use std::io::Write;
    f.write_all(data).map_err(|e| e.to_string())?;
    Ok(())
}

fn hex_encode(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(LUT[(b >> 4) as usize] as char);
        out.push(LUT[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(label: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = env::temp_dir().join(format!(
                "osm-release-sign-test-{label}-{}-{n}",
                std::process::id()
            ));
            fs::create_dir_all(&path).expect("create test temp dir");
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn select_desktop_targets_keeps_three_targets_when_appimage_absent() {
        let dir = TempDirGuard::new("three");
        let v = Version(0, 4, 1);
        let targets = select_desktop_targets(dir.path(), v).expect("3-artifact selection");
        assert_eq!(
            targets,
            vec![
                DesktopTarget::MacosArm64,
                DesktopTarget::LinuxAmd64,
                DesktopTarget::WindowsX64,
            ]
        );
    }

    #[test]
    fn select_desktop_targets_includes_appimage_when_artifact_and_bundle_present() {
        let dir = TempDirGuard::new("four");
        let v = Version(0, 4, 2);
        fs::write(
            dir.path()
                .join(DesktopTarget::LinuxAmd64AppImage.expected_artifact_name(v)),
            b"appimage",
        )
        .unwrap();
        fs::write(
            dir.path()
                .join(DesktopTarget::LinuxAmd64AppImage.expected_sigstore_bundle_name(v)),
            b"{}",
        )
        .unwrap();

        let targets = select_desktop_targets(dir.path(), v).expect("4-artifact selection");
        assert_eq!(
            targets,
            vec![
                DesktopTarget::MacosArm64,
                DesktopTarget::LinuxAmd64,
                DesktopTarget::LinuxAmd64AppImage,
                DesktopTarget::WindowsX64,
            ]
        );
    }

    #[test]
    fn select_desktop_targets_rejects_half_present_appimage_or_bundle() {
        let v = Version(0, 4, 2);

        let only_appimage = TempDirGuard::new("only-appimage");
        fs::write(
            only_appimage
                .path()
                .join(DesktopTarget::LinuxAmd64AppImage.expected_artifact_name(v)),
            b"appimage",
        )
        .unwrap();
        let err = select_desktop_targets(only_appimage.path(), v).unwrap_err();
        assert!(
            err.contains(".sigstore.json"),
            "unexpected error for missing bundle: {err}"
        );

        let only_bundle = TempDirGuard::new("only-bundle");
        fs::write(
            only_bundle
                .path()
                .join(DesktopTarget::LinuxAmd64AppImage.expected_sigstore_bundle_name(v)),
            b"{}",
        )
        .unwrap();
        let err = select_desktop_targets(only_bundle.path(), v).unwrap_err();
        assert!(
            err.contains(".AppImage"),
            "unexpected error for missing AppImage: {err}"
        );
    }
}
