# Opt-in 2-of-2 verified update delivery without silent self-patching

Status: accepted and implemented (M1–M4; production offline hybrid Ed25519 + ML-DSA-65 release keys pinned in `crates/update-verify/src/trust_root.rs` and used since Desktop 0.6.0 / Android 0.7.0), 2026-12-16.

## Context

Today `ROADMAP.md` excludes an in-app silent automatic updater, and `PRIVACY.md` commits to zero unsolicited outbound network calls. On desktop, **Check for updates** (`apps/desktop/src-tauri/src/update.rs`) runs only when the owner clicks it, queries GitHub's releases API once with redirects disabled, and copies a canonical `desktop-vX.Y.Z` release page URL—nothing is downloaded, verified, or executed. Android has no in-app update check and ships one byte-for-byte reproducible APK across GitHub Releases and F-Droid (`fdroiddata!57672`).

The original ban protects against a real hazard: in a password manager, a silent automatic updater turns a single compromised account, CI workflow, or signing key into an instant fleet-wide vault compromise on the next unlock, before the maintainer or users can react.

However, relying solely on manual browser downloads for owners who do not use Homebrew, WinGet, or F-Droid carries two costs of its own:

- Owners remain on older builds indefinitely after security fixes unless they remember to check GitHub Releases manually.
- Almost no owner runs `shasum -a 256`, `apksigner verify --print-certs`, and `gh attestation verify` by hand before opening a downloaded installer—so manual updates often provide *weaker* practical verification than an app that checks cryptographic proofs automatically.

Re-examining the threat model shows that the unacceptable properties are **silent execution**, **unsolicited network pings**, **single-point-of-failure supply-chain trust**, and **self-patching attack surface inside the vault process**—not owner-initiated cryptographic verification and installer handoff.

## Options

- **Silent background auto-updater (e.g., standard Tauri updater).** Minimizes patching lag, but breaks `ROADMAP.md`'s non-goal against silent updates, breaks `PRIVACY.md`'s zero-unsolicited-traffic promise, conflicts with F-Droid's opt-in inclusion policy, adds archive-extraction and self-replacement code to the privileged vault process, and lets a single signing-key compromise push malicious code silently.
- **Single-factor verification (offline Ed25519 key alone, or Sigstore SLSA alone).** An offline Ed25519 key alone has no public third-party transparency log to detect covert or targeted split-view releases if the key leaks; GitHub Actions Sigstore SLSA alone lets a compromised repository or workflow issue valid attestations without any offline maintainer approval.
- **In-app atomic self-replacement (`.app.tar.gz` bundle swap, NSIS `/S`, AppImage, Android `REQUEST_INSTALL_PACKAGES`).** Gives one-click replacement on macOS and Windows, but widens the vault process's attack surface, requires maintaining additional CI bundle formats (macOS `.app.tar.gz` and Linux AppImage, since unprivileged apps cannot overwrite root-owned `.deb` installs), and on Android either adds the sensitive `REQUEST_INSTALL_PACKAGES` permission to a password manager or splits `github`/`fdroid` flavors and breaks single-APK reproducible parity.
- **Opt-in 2-of-2 verified update delivery without silent self-patching.** The one chosen.

## Decision

Keep silent automatic updates out of the product, preserve default-off network privacy and single-APK F-Droid parity, and add an opt-in, 2-of-2 cryptographically verified update workflow shared across Desktop and Android:

1. **Discovery and network privacy (default OFF, opt-in notifications).**
   - Unsolicited external update checks remain **off by default** on both Desktop and Android, preserving `PRIVACY.md` and F-Droid's Inclusion Policy.
   - Keep the manual **Check for updates** button in Settings, and add an explicit opt-in toggle (*Check periodically for new releases*, default OFF) that clearly states it contacts GitHub Releases over HTTPS with no account or telemetry identifiers. On Android, turning it on explicitly discloses that direct GitHub checks operate independently of F-Droid's checks.
   - When opted in, the app checks at most once every 24 hours (with local jitter) and displays a non-intrusive availability banner only. It never downloads installers or modifies the installation automatically.

2. **2-of-2 cryptographic trust model (offline maintainer key + public transparency log).**
   - Every Desktop (`desktop-vX.Y.Z`) and Android (`android-vX.Y.Z`) release includes a canonical `release-manifest.json` (`platform`, `version`, `tag`, `commit`, `released_at`, and bounded artifact metadata `{ name, sha256, size }`). An update is accepted only when **both** independent factors verify and `new_version > current_version` (strict monotonic anti-rollback):
     - **Factor 1 — Offline maintainer hybrid post-quantum signature (`release-manifest.json.sig`, `algorithm: "ed25519+ml-dsa-65"`):** Signed locally on an owner-controlled machine with an offline hybrid **Ed25519 + FIPS 204 ML-DSA-65** release-manifest keypair (both 32-byte seeds encrypted together under Argon2id 64 MiB + XChaCha20-Poly1305; never placed in GitHub Actions). Apps compile in **two** pinned hybrid public keys—a **Primary** key (`keyId: f237ce5adafd7d75`, Ed25519 `b9ec871a…051cce`, ML-DSA-65 SHA-256 `9147ab3e…6343930`) and an offline **Cold Backup** standby key (`keyId: 176042f7acde6541`, Ed25519 `b713080f…81c294b`, ML-DSA-65 SHA-256 `27769807…949c463`)—with no delegation chain or remote revocation parser. Both Ed25519 and ML-DSA-65 (`ctx = "osm-release-manifest-v1"`) must verify (strict logical AND, rejecting classical-only downgrades), so even if a future quantum attacker breaks classical Sigstore (P-256/Ed25519) and Ed25519, ML-DSA-65 still blocks forged updates. If the Primary key is lost, the Cold Backup signs the next release to transition to fresh pinned keys; if the Primary key leaks alone, Factor 2 still blocks forged releases.
     - **Factor 2 — GitHub Actions Sigstore SLSA v1 + Rekor transparency log (`.sigstore.json`, bundle v0.3):**
       - **Desktop:** Verifies the existing `.sigstore.json` bundles produced by `.github/workflows/release-desktop.yml@refs/tags/desktop-vX.Y.Z` for the platform installer (`.dmg`, `.deb`, or `-setup.exe`).
       - **Android:** Adds a `.github/workflows/attest-android.yml` workflow on `android-vX.Y.Z` that independently rebuilds the unsigned APK inside `packaging/android/Dockerfile`, computes `apk-contents.sha256`, and emits a GitHub OIDC SLSA v1 provenance bundle (`apk-contents.sha256.sigstore.json`) into Rekor—simultaneously supplying Factor 2 and verifying byte-for-byte reproducibility against the locally signed release APK on every Android release.
   - Every Sigstore verification enforces: pinned Fulcio root/intermediate chain valid at the Rekor `integratedTime`, exact OIDC issuer (`https://token.actions.githubusercontent.com`), exact SAN URI (`https://github.com/tksuns12/open-secret-manager/.github/workflows/<workflow>@refs/tags/<tag>`), valid Rekor Merkle inclusion proof against a signed checkpoint from the pinned Rekor log key, SLSA v1 `predicateType`, and exact subject SHA-256 match.
   - The Sigstore Public Good Instance trust root (`trusted_root`) is pinned at compile time rather than fetched from a remote TUF server. If a future Sigstore root rotation makes an older build unable to verify new bundles, verification fails closed and directs the owner to verify and download manually.

3. **Shared pure-Rust sans-IO verifier (`crates/update-verify`).**
   - Build a small `#![forbid(unsafe_code)]`, sans-IO Rust crate (`osm-update-verify`) shared by Desktop and Android (`osm-mobile` UniFFI).
   - Reuse cryptographic and parsing primitives already pinned in `Cargo.lock` (`ed25519-dalek`, `ring`, `rustls-webpki`, `sha2`, `serde_json`, `base64ct`) plus Cryspen's formally verified pure-Rust `libcrux-ml-dsa 0.0.12` (`mldsa65` feature only, matching `libcrux-ml-kem 0.0.12`), rather than importing a heavy third-party `sigstore` SDK and its transitive TUF/OCI/OpenID dependencies.
   - Enforce strict size caps, duplicate-key JSON rejection, zero panics, real frozen bundle fixtures, and a dedicated `cargo-fuzz` target (`fuzz/fuzz_targets/update_verify.rs`).
   - Keep networking outside `crates/update-verify`: Desktop fetches over its existing `reqwest` + `X25519MLKEM768` TLS 1.3 client with redirects disabled; Android fetches in Kotlin via platform `HttpsURLConnection` (HTTPS-only, redirects disabled, strict timeout and byte bounds) and passes raw bytes into Rust via UniFFI, adding zero Gradle dependencies and no `reqwest` bloat to `osm-mobile`.

4. **Platform delivery without silent self-patching.**
   - **Desktop — Verified download, vault lock, and installer handoff:** When the owner chooses **Download & verify update**, the app downloads the existing platform installer (`.dmg`, `-setup.exe`, or `.deb`) plus `release-manifest.json`, `.sig`, and `.sigstore.json` to a private temporary location with strict byte limits. If any 2-of-2 check or SHA-256 fails, the downloaded file is deleted immediately and refused. Only on full verification does the UI show the verified provenance summary and offer **Lock vault & open installer** (alongside copyable `brew upgrade` / `winget upgrade` / `apt` commands):
     - Locks the vault and wipes in-memory secrets before handing off.
     - **macOS:** opens/reveals the verified `.dmg` (no `.app.tar.gz` unpacking or self-mutating `/Applications`).
     - **Windows:** launches the verified user-scope NSIS `-setup.exe` and exits cleanly so the installer upgrades in place.
     - **Linux:** reveals the verified `.deb` with the exact `sudo apt install ./…` command, respecting root-owned package boundaries.
   - **Android — Single reproducible APK parity (no `REQUEST_INSTALL_PACKAGES`):** Do not add `REQUEST_INSTALL_PACKAGES` to `AndroidManifest.xml` and do not split `github`/`fdroid` flavors. The Android app runs the exact same 2-of-2 verification over `release-manifest.json`, `.sig`, and `apk-contents.sha256.sigstore.json`, displays the verified version alongside the expected APK SHA-256 and pinned signing certificate fingerprint (`17:26:C7:48:…:0F:B9:E2`), and hands installation off to **F-Droid**, **Obtainium** (tracking `android-v*`), or the canonical GitHub release page.

## What it does not give

- **Protection against simultaneous compromise of both factors.** An attacker who compromises *both* the GitHub repository/Actions workflow *and* an offline maintainer hybrid signing key (Primary or Cold Backup) at the same time can produce a valid 2-of-2 release. Public Rekor logging still prevents covert targeted attacks and exposes the rogue artifact publicly, and explicit owner confirmation prevents silent instant installation, but no mandatory bake-time delay is enforced.
- **Zero-click automatic patching.** Owners who leave periodic checks off—or dismiss update banners—remain on their installed version until they update explicitly (or rely on Homebrew, WinGet, F-Droid, or Obtainium).
- **macOS Keychain ACL continuity across ad-hoc upgrades.** Because macOS builds remain ad-hoc signed without a paid Developer ID, replacing the `.app` changes its CDHash and macOS Login Keychain may prompt once after upgrading for sealed TLS or biometric entries, whether the `.dmg` was downloaded in a browser or verified by the app.
- **Automatic trust-root updates for long-unupdated builds.** Without a remote TUF client or key-delegation chain, a build that stays un-updated across a future Sigstore Public Good Instance root rotation fails closed on in-app verification and requires a manual upgrade.
- **Immediate remote revocation of a leaked Primary key in already-shipped builds.** Existing builds continue to accept both pinned hybrid keys until upgraded; exposure is bounded by Factor 2 (a leaked Primary key alone cannot forge a GitHub Actions Sigstore attestation).
- **Control over browser extension store updates.** Chrome Web Store and Firefox Add-ons continue to manage browser extension updates as documented in [ADR 0002](0002-browser-extension-without-desktop.md).

## Milestones and verification

Implemented across M1–M4 on 2026-12-12/13 (see [docs/implementation-status.md](../implementation-status.md) item 35):

- **M1 — `crates/update-verify` + fuzz target:** Pure-Rust `#![forbid(unsafe_code)]` 2-of-2 verifier (hybrid `Ed25519 + ML-DSA-65` + Sigstore SLSA v1/Rekor) tested against frozen real `desktop-v0.4.0` `.sigstore.json` bundles (valid release, Cold Backup key, ML-DSA-65 / Ed25519 single-factor tamper, classical downgrade rejection, wrong workflow/tag SAN, tampered Rekor Merkle proof/checkpoint/SET, mismatched subject SHA-256, duplicate JSON keys, and downgrade attempts), plus `fuzz/fuzz_targets/update_verify.rs` and `node scripts/dependencies.mjs --offline`.
- **M2 — Offline release signing + `attest-android.yml`:** Local offline hybrid `release-manifest.json` signing CLI (`osm-release-sign` + `scripts/sign-release-manifest.sh`), Primary (`f237ce5adafd7d75`) + Cold Backup (`176042f7acde6541`) keys generated offline and pinned in `PRODUCTION_MANIFEST_PUBKEYS`, and `.github/workflows/attest-android.yml` producing `apk-contents.sha256.sigstore.json` on `android-v*` tags.
- **M3 — Desktop verified download & handoff:** Opt-in 24-hour check toggle (default OFF), verified download with fail-closed deletion, TOCTOU disk re-hash + vault-lock-before-handoff across macOS/Windows/Linux, unit and Playwright WebKit window tests, and `PRIVACY.md` / `docs/threat-model.md` / `docs/release.md` updates.
- **M4 — Android 2-of-2 verified check & handoff:** `osm-mobile` UniFFI bridge to `osm-update-verify`, opt-in 24-hour check with explicit F-Droid consent copy using `HttpsURLConnection` (zero new Gradle dependencies, zero `REQUEST_INSTALL_PACKAGES`), F-Droid / Obtainium / verified GitHub release handoff UI, and `scripts/check-i18n.test.mjs` coverage.
