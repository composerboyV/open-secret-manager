// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Canonical release versions, platforms, tags, and artifact target rules.

use std::fmt;

use serde::{Deserialize, Serialize};

/// Canonical `major.minor.patch` semantic version without leading zeros or
/// pre-release suffixes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Version(pub u64, pub u64, pub u64);

impl Version {
    pub fn parse(text: &str) -> Option<Self> {
        let mut parts = text.split('.');
        let major = parse_segment(parts.next()?)?;
        let minor = parse_segment(parts.next()?)?;
        let patch = parse_segment(parts.next()?)?;
        if parts.next().is_some() {
            return None;
        }
        Some(Self(major, minor, patch))
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.0, self.1, self.2)
    }
}

fn parse_segment(segment: &str) -> Option<u64> {
    if segment.is_empty() || !segment.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    if segment.len() > 1 && segment.starts_with('0') {
        return None;
    }
    segment.parse::<u64>().ok()
}

/// Supported release platforms covered by ADR-0003.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Platform {
    Desktop,
    Android,
}

impl Platform {
    pub const fn tag_prefix(self) -> &'static str {
        match self {
            Self::Desktop => "desktop-v",
            Self::Android => "android-v",
        }
    }

    pub const fn workflow_path(self) -> &'static str {
        match self {
            Self::Desktop => ".github/workflows/release-desktop.yml",
            Self::Android => ".github/workflows/attest-android.yml",
        }
    }

    pub fn expected_tag(self, version: Version) -> String {
        format!("{}{version}", self.tag_prefix())
    }

    pub fn release_url(self, owner: &str, repo: &str, version: Version) -> String {
        format!(
            "https://github.com/{owner}/{repo}/releases/tag/{}",
            self.expected_tag(version)
        )
    }
}

/// Target installer platform for Desktop releases.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DesktopTarget {
    MacosArm64,
    LinuxAmd64,
    LinuxAmd64AppImage,
    WindowsX64,
}

impl DesktopTarget {
    pub const fn id(self) -> &'static str {
        match self {
            Self::MacosArm64 => "macos-arm64",
            Self::LinuxAmd64 => "linux-amd64",
            Self::LinuxAmd64AppImage => "linux-amd64-appimage",
            Self::WindowsX64 => "windows-x64",
        }
    }

    pub fn from_id(id: &str) -> Option<Self> {
        match id {
            "macos-arm64" => Some(Self::MacosArm64),
            "linux-amd64" => Some(Self::LinuxAmd64),
            "linux-amd64-appimage" => Some(Self::LinuxAmd64AppImage),
            "windows-x64" => Some(Self::WindowsX64),
            _ => None,
        }
    }

    pub fn expected_artifact_name(self, version: Version) -> String {
        match self {
            Self::MacosArm64 => format!("Open-Secret-Manager-{version}-macos-arm64.dmg"),
            Self::LinuxAmd64 => format!("Open-Secret-Manager-{version}-linux-amd64.deb"),
            Self::LinuxAmd64AppImage => {
                format!("Open-Secret-Manager-{version}-linux-amd64.AppImage")
            }
            Self::WindowsX64 => format!("Open-Secret-Manager-{version}-windows-x64-setup.exe"),
        }
    }

    pub fn expected_sigstore_bundle_name(self, version: Version) -> String {
        format!("{}.sigstore.json", self.expected_artifact_name(version))
    }
}

/// Artifact target identifiers inside an Android `release-manifest.json`.
pub const ANDROID_APK_TARGET: &str = "android-arm64-apk";
pub const ANDROID_CONTENTS_TARGET: &str = "android-apk-contents";
pub const ANDROID_CONTENTS_FILENAME: &str = "apk-contents.sha256";
pub const ANDROID_CONTENTS_SIGSTORE_FILENAME: &str = "apk-contents.sha256.sigstore.json";

pub fn expected_android_apk_name(version: Version) -> String {
    format!("Open-Secret-Manager-{version}-android-arm64.apk")
}
