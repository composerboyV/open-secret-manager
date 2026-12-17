#!/bin/sh
# SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
# SPDX-License-Identifier: GPL-3.0-only
# Updates the Homebrew Cask and generates the WinGet manifests for a desktop
# release from its version and SHA-256 checksums.
#
#   scripts/update-package-manifests.sh <version> <macos-arm64-sha256> <windows-x64-sha256>
set -eu
cd "$(dirname "$0")/.."

if [ "$#" -ne 3 ]; then
    echo "usage: $0 <version> <macos-arm64-sha256> <windows-x64-sha256>" >&2
    exit 2
fi

version=$1
macos_sha=$(printf '%s' "$2" | tr '[:upper:]' '[:lower:]')
win_sha=$(printf '%s' "$3" | tr '[:lower:]' '[:upper:]')

case "$version" in
    *[!0-9.]*|""|.*|*.) echo "invalid version: $version" >&2; exit 2 ;;
esac
case "$macos_sha" in
    *[!0-9a-f]*) echo "invalid macOS SHA-256: $2" >&2; exit 2 ;;
esac
case "$win_sha" in
    *[!0-9A-F]*) echo "invalid Windows SHA-256: $3" >&2; exit 2 ;;
esac
[ "${#macos_sha}" -eq 64 ] || { echo "macOS SHA-256 must be 64 hex chars" >&2; exit 2; }
[ "${#win_sha}" -eq 64 ] || { echo "Windows SHA-256 must be 64 hex chars" >&2; exit 2; }

cat > packaging/homebrew/open-secret-manager.rb <<EOF
cask "open-secret-manager" do
  arch arm: "arm64"

  version "$version"
  sha256 "$macos_sha"

  url "https://github.com/tksuns12/open-secret-manager/releases/download/desktop-v#{version}/Open-Secret-Manager-#{version}-macos-#{arch}.dmg"
  name "Open Secret Manager"
  desc "Owner-controlled, peer-to-peer password manager with no account or server"
  homepage "https://github.com/tksuns12/open-secret-manager"

  livecheck do
    url :url
    regex(/^desktop-v(\d+(?:\.\d+)+)$/i)
    strategy :github_releases
  end

  depends_on arch: :arm64
  depends_on macos: :sonoma

  # \`auto_updates\` is intentionally omitted: per ADR-0003 the app never
  # self-updates silently, and Homebrew-installed copies direct owners to
  # \`brew upgrade --cask open-secret-manager\` so Caskroom stays in sync.
  app "Open Secret Manager.app"

  caveats <<~EOS
    Open Secret Manager is signed ad hoc and not notarized.
    On first launch macOS may refuse to open it; choose "Open Anyway" in
    System Settings -> Privacy & Security.
  EOS

  # \`~/Library/Application Support/OpenSecretManager\` stores the local encrypted
  # vault, settings, and staged updates (preserved across normal \`brew uninstall\`
  # and \`brew upgrade\`; deleted only when explicitly running \`--zap\`).
  zap trash: [
    "~/Library/Application Support/OpenSecretManager",
    "~/Library/Application Support/org.opensecretmanager.desktop",
    "~/Library/Caches/org.opensecretmanager.desktop",
    "~/Library/WebKit/org.opensecretmanager.desktop",
  ]
end
EOF

winget_dir="packaging/winget/manifests/t/tksuns12/OpenSecretManager/$version"
mkdir -p "$winget_dir"
release_date=$(date -u +%Y-%m-%d)

cat > "$winget_dir/tksuns12.OpenSecretManager.yaml" <<EOF
# yaml-language-server: \$schema=https://aka.ms/winget-manifest.version.1.28.0.schema.json

PackageIdentifier: tksuns12.OpenSecretManager
PackageVersion: $version
DefaultLocale: en-US
ManifestType: version
ManifestVersion: 1.28.0
EOF

cat > "$winget_dir/tksuns12.OpenSecretManager.installer.yaml" <<EOF
# yaml-language-server: \$schema=https://aka.ms/winget-manifest.installer.1.28.0.schema.json

PackageIdentifier: tksuns12.OpenSecretManager
PackageVersion: $version
InstallerType: nullsoft
Scope: user
InstallModes:
- interactive
- silent
InstallerSwitches:
  Silent: /S
UpgradeBehavior: install
ReleaseDate: $release_date
Installers:
- Architecture: x64
  InstallerUrl: https://github.com/tksuns12/open-secret-manager/releases/download/desktop-v$version/Open-Secret-Manager-$version-windows-x64-setup.exe
  InstallerSha256: $win_sha
ManifestType: installer
ManifestVersion: 1.28.0
EOF

cat > "$winget_dir/tksuns12.OpenSecretManager.locale.en-US.yaml" <<EOF
# yaml-language-server: \$schema=https://aka.ms/winget-manifest.defaultLocale.1.28.0.schema.json

PackageIdentifier: tksuns12.OpenSecretManager
PackageVersion: $version
PackageLocale: en-US
Publisher: Open Secret Manager contributors
PublisherUrl: https://github.com/tksuns12/open-secret-manager
PublisherSupportUrl: https://github.com/tksuns12/open-secret-manager/issues
PackageName: Open Secret Manager
PackageUrl: https://github.com/tksuns12/open-secret-manager
License: GPL-3.0-only
LicenseUrl: https://github.com/tksuns12/open-secret-manager/blob/main/LICENSE
Copyright: Copyright (c) 2026 Open Secret Manager contributors
ShortDescription: Owner-controlled, peer-to-peer password manager with no account or server
Description: >-
  Open Secret Manager is an owner-controlled, peer-to-peer password manager for
  computers and phones. Every device keeps its own encrypted vault and syncs
  directly with the others over pinned TLS 1.3 or through an owner-run relay.
Tags:
- password-manager
- passwords
- security
- privacy
- passkeys
- totp
- p2p
- offline
ReleaseNotesUrl: https://github.com/tksuns12/open-secret-manager/releases/tag/desktop-v$version
InstallationNotes: >-
  Open Secret Manager uses the Microsoft WebView2 Runtime. The installer is
  unsigned; Windows SmartScreen may show a warning on first run.
ManifestType: defaultLocale
ManifestVersion: 1.28.0
EOF

echo "Updated Homebrew Cask and WinGet manifests for desktop $version."
