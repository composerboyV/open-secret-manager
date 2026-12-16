# No Silent Auto-Updates: A 2-of-2 Post-Quantum + Sigstore Verifier in Rust

Automatic updaters are one of the highest-privilege supply-chain attack surfaces in desktop software. When an application silently downloads and executes new code in the background, a single compromised CI job, repository account, or release signing key becomes an instant fleet-wide compromise. In a password manager, that means every secret is exposed on the next unlock.

When building [Open Secret Manager](../../README.md) (a GPL-3.0, server-free P2P password and SSH key manager in Rust), we initially made "no silent automatic updater" an explicit non-goal in [`ROADMAP.md`](../../ROADMAP.md). For months, the Desktop **Check for updates** button only queried the GitHub Releases API once when clicked and copied a release URL to the clipboard.

In practice, that created a different security failure.

Almost nobody runs `shasum -a 256`, `gh attestation verify`, and `apksigner verify --print-certs` by hand every time they update an app. Telling users to download installers manually and verify signatures themselves sounds principled on paper, but in reality leaves people with *weaker* verification than an app that checks cryptographic proofs for them, and leaves users stuck on unpatched builds.

Going back to the threat model ([ADR-0003](../adr/0003-verified-update-delivery.md)), the dangerous parts of a typical updater are four specific behaviors:

1. **Unsolicited outbound network pings** (breaks zero-telemetry, offline-by-default privacy).
2. **Single-point-of-failure signing trust** (one stolen key or one compromised CI pipeline can ship malware).
3. **In-process self-patching and archive extraction** (unpacking archives or replacing binaries inside an unlocked process).
4. **Silent execution** (running new code without explicit user confirmation).

None of those require giving up in-app cryptographic verification.

Instead, we built an opt-in **2-of-2 verified update delivery** pipeline shared across Desktop (macOS, Linux, Windows) and Android, powered by a small sans-IO Rust crate ([`crates/update-verify`](../../crates/update-verify)) that forbids `unsafe` via workspace lints (`[workspace.lints.rust] unsafe_code = "forbid"`), adds **2 crates** beyond our existing workspace (`libcrux-ml-dsa` and `libcrux-macros`), and completes full hybrid post-quantum + Sigstore verification in **1.64 ms**.

---

## Why 1-of-1 Trust Fails in Both Directions

Most updaters rely on a single trust factor:

- **Offline maintainer key alone** (like standard Tauri or Sparkle Ed25519 signatures): if the maintainer's signing key leaks, there is no public third-party transparency log to expose covert or targeted split-view releases.
- **CI provenance alone** (like GitHub Actions Sigstore SLSA v1 attestations): if the GitHub repository, maintainer account, or workflow is compromised, an attacker can push a malicious commit and have GitHub Actions mint a completely valid Sigstore bundle logged in Rekor, with zero offline maintainer involvement.

Requiring **both** independent factors, plus a strict monotonic version check (`major.minor.patch`, `new_version > current_version`), forces an attacker to compromise two separate domains:

```text
  GitHub Releases (untrusted mirror)
    ├── installer (.dmg / .deb / .AppImage / -setup.exe) or Android APK
    ├── release-manifest.json
    ├── release-manifest.json.sig         [Factor 1: offline Ed25519 + ML-DSA-65]
    └── <artifact>.sigstore.json          [Factor 2: GitHub Actions SLSA v1 + Rekor]
                     │
                     ▼
        osm-update-verify (sans-IO, unsafe_code = "forbid")
          1. Strict JSON parser (rejects duplicate keys everywhere & nesting > 32)
          2. Verify BOTH Ed25519 AND FIPS 204 ML-DSA-65 against compile-time pinned keys
          3. Enforce strict monotonic major.minor.patch (new > current) & canonical names
          4. Verify Sigstore v0.3 bundle offline (Rekor v1 checkpoint, RFC 6962 Merkle proof,
             SET, Fulcio X.509 chain, zero-dep DER OIDC/SAN checks, DSSE, SLSA v1 digest)
                     │
                     ▼  (fail-closed: delete staged Desktop file on any mismatch)
        Desktop: re-hash staged file in 0700 dir -> lock_everything() -> OS installer handoff
        Android: verify release metadata & cert pin -> F-Droid / Obtainium / browser handoff
```

- If an offline signing key leaks alone, Factor 2 blocks forged releases because the attacker cannot mint a valid GitHub Actions workflow attestation from `https://github.com/tksuns12/open-secret-manager/.github/workflows/release-desktop.yml@refs/tags/desktop-vX.Y.Z`.
- If the GitHub account or CI workflow is compromised alone, Factor 1 blocks forged releases because the offline signing key never touches GitHub Actions.

---

## Measured Cost: Latency, Payload Size, and Dependency Footprint

A common objection to adding both post-quantum signatures and offline Sigstore verification to a client app is that it will bloat the binary, drag in a huge dependency graph, or make checks sluggish. We measured the actual cost against our real shipped `desktop-v0.4.0` macOS Sigstore bundle (`11,184 B`) and a signed hybrid `Ed25519 + ML-DSA-65` manifest (`4,643 B` detached `.sig`) on an Apple M1 Pro (`rustc 1.99.0`, `--release`, 1,000 iterations after warmup):

| Stage | Median | p95 | Mean |
| --- | ---: | ---: | ---: |
| Factor 1: strict JSON + `Ed25519` + `ML-DSA-65` + manifest validation | **111.9 µs** | 154.5 µs | 117.3 µs |
| Factor 2: 8-step offline Sigstore v0.3 + Rekor + Fulcio X.509 + SLSA v1 | **1,528.7 µs** | 2,427.6 µs | 1,668.3 µs |
| Full 2-of-2 Desktop verification (`verify_desktop_update` + SHA-256) | **1,635.7 µs** | 1,953.0 µs | 1,706.6 µs |

You can reproduce these numbers locally from the repository root:

```sh
cargo test --release -p osm-update-verify bench_2of2_verification -- --ignored --nocapture
```

Two results stood out:

- **Post-quantum verification is not the bottleneck.** Verifying *both* Ed25519 and FIPS 204 ML-DSA-65 together takes **0.11 ms** (~13.7x faster than verifying the classical ECDSA Sigstore bundle at **1.53 ms**). Almost all of the CPU time sits in classical ECDSA P-384/P-256 certificate chain, SET, checkpoint, and DSSE signature checks.
- **Minimal transitive graph.** `osm-update-verify` has **45 unique normal dependency crates** total (`cargo tree -p osm-update-verify --edges normal`), reusing `ed25519-dalek`, `ring`, `rustls-webpki`, `sha2`, `serde_json`, `base64ct`, and `zeroize` already pinned in our `Cargo.lock`. Compared to the rest of the core Rust workspace, adding the entire 2-of-2 verifier introduced **2 new crates**: `libcrux-ml-dsa 0.0.12` (with only its `mldsa65` feature enabled) and `libcrux-macros 0.0.4`. No TUF client, OCI/registry stack, OpenID library, general X.509 parser, or extra HTTP client enters the build.

---

## Factor 1: Offline Hybrid Ed25519 + FIPS 204 ML-DSA-65

Because Open Secret Manager already uses hybrid post-quantum cryptography for P2P transport (`X25519MLKEM768` TLS 1.3) and epoch key envelopes (`OSK2`: `X25519 + ML-KEM-768` via Cryspen's formally verified pure-Rust `libcrux-ml-kem`), we wanted Factor 1 to remain sound even if a future quantum attacker breaks classical Ed25519 and Sigstore's classical ECDSA P-256 / Ed25519 signatures.

Every release carries a canonical `release-manifest.json` signed offline with [`osm-release-sign`](../../crates/update-verify/src/bin/osm-release-sign.rs). The offline key file stores two independent 32-byte seeds encrypted under Argon2id (64 MiB) + XChaCha20-Poly1305, and `HybridSigningKey` in [`crates/update-verify/src/manifest.rs`](../../crates/update-verify/src/manifest.rs) wraps the 4,032-byte ML-DSA-65 signing key in a `Drop` guard for best-effort zeroization of the key buffer on drop:

```rust
struct ZeroizingMlDsa65SigningKey(MLDSA65SigningKey);

impl Drop for ZeroizingMlDsa65SigningKey {
    fn drop(&mut self) {
        self.0.as_mut_slice().zeroize();
    }
}
```

Verification in [`crates/update-verify/src/manifest.rs`](../../crates/update-verify/src/manifest.rs) checks both signatures over the raw `manifest_bytes` *before* parsing the manifest JSON, enforcing a strict logical AND (rejecting any classical-only downgrade) using `ed25519_dalek::VerifyingKey::verify_strict` over a domain-separated prefix and FIPS 204's native context string for `libcrux-ml-dsa`:

```rust
pub const SIGNATURE_ALGORITHM: &str = "ed25519+ml-dsa-65";
pub const SIGNATURE_DOMAIN: &[u8] = b"osm-release-manifest-v1\0";
pub const ML_DSA_65_CONTEXT: &[u8] = b"osm-release-manifest-v1";

// Both signatures must pass against the same compile-time pinned keyId.
ed_verifying_key
    .verify_strict(&ed_message, &ed_signature)
    .map_err(|_| VerifyError::InvalidManifestSignature("Ed25519 signature check failed"))?;

let pq_verifying_key = MLDSA65VerificationKey::new(matched_pubkey.ml_dsa_65);
ml_dsa_65::verify(
    &pq_verifying_key,
    manifest_bytes,
    ML_DSA_65_CONTEXT,
    &pq_signature,
)
.map_err(|_| VerifyError::InvalidManifestSignature("ML-DSA-65 signature check failed"))?;
```

A detached `release-manifest.json.sig` envelope is ~4.6 KiB (a 64-byte Ed25519 signature plus a 3,309-byte ML-DSA-65 signature, base64-encoded).

Rather than shipping a remote TUF client or key-delegation parser, apps compile in **two** pinned hybrid public keys: a Primary key (`keyId: f237ce5adafd7d75`) and an offline Cold Backup standby key (`keyId: 176042f7acde6541`). If the Primary key is ever lost, the Cold Backup signs the next release to rotate into fresh pinned keys.

---

## Factor 2: Offline Sigstore v0.3 Verification Without an SDK

Our verifier crate performs zero networking and zero filesystem I/O: callers fetch bounded bytes (Desktop over `reqwest` offering `X25519MLKEM768` with classical fallback, redirects disabled on GitHub API calls, and a GitHub-only HTTPS redirect allowlist on release asset downloads; Android in Kotlin via platform `HttpsURLConnection` with zero new Gradle dependencies) and hand raw `&[u8]` slices to Rust.

In 740 lines of safe Rust (delegating low-level elliptic-curve math to `ring` and `rustls-webpki`), [`crates/update-verify/src/sigstore.rs`](../../crates/update-verify/src/sigstore.rs) verifies all eight steps of a GitHub Actions Sigstore v0.3 bundle (`application/vnd.dev.sigstore.bundle.v0.3+json`, Rekor v1 `dsse` `0.0.1` format emitted by `actions/attest-build-provenance`) offline against the compile-time pinned Sigstore Public Good trust root:

1. **Rekor checkpoint signature** under the pinned Rekor log key (supporting ECDSA P-256 and Ed25519 keys in the trust root; GitHub currently logs to Rekor v1 P-256).
2. **RFC 6962 Merkle inclusion proof** from `canonicalizedBody` up to the signed checkpoint root hash.
3. **Signed Entry Timestamp (SET)** cryptographically binding `integratedTime` (required for Rekor v1 entries).
4. **`canonicalizedBody` (`dsse` 0.0.1)** binding the DSSE payload SHA-256, DSSE signature, and leaf certificate.
5. **Fulcio X.509 chain** (`root -> intermediate -> leaf`), extended key usage `id-kp-codeSigning` (`1.3.6.1.5.5.7.3.3`), and certificate validity at Rekor's `integratedTime` via `rustls-webpki`.
6. **Fulcio V2 OIDC extensions & SAN URI** matching exact repository, owner, workflow path, tag, commit SHA, and `github-hosted` runner environment.
7. **DSSE PAE ECDSA P-256 signature** under the verified Fulcio leaf certificate (requiring `dsseEnvelope.signatures.len() == 1`).
8. **in-toto v1 / SLSA v1 statement** matching the expected canonical artifact filename, SHA-256 digest, and workflow parameters.

---

## Five Implementation Traps We Ran Into

### 1. Rekor v1 has *two* different `logIndex` numbers

If you write a Sigstore verifier from scratch against synthetic single-shard unit tests, it is easy to assume `tlogEntry.logIndex` and `tlogEntry.inclusionProof.logIndex` are the same number. Against a real GitHub Actions attestation bundle, that assumption breaks immediately.

In our real shipped `desktop-v0.4.0` macOS bundle (`crates/update-verify/fixtures/Open-Secret-Manager-0.4.0-macos-arm64.dmg.sigstore.json`):

```text
tlogEntries[0].logIndex                = 4359820615   (global Rekor log index -> used in SET)
tlogEntries[0].inclusionProof.logIndex = 12755829     (shard-local leaf index -> used in Merkle proof)
```

Because Rekor v1 shards its Merkle tree over time, `tlogEntries[0].logIndex` is the global index (including offsets from retired shards) signed inside the RFC 8785 SET payload, whereas `inclusionProof.logIndex` is the 0-based leaf index inside the active shard's Merkle tree. Passing the global index into RFC 6962 inclusion proof verification (or requiring both fields to be equal) rejects every real production bundle. [`verify_tlog_entries`](../../crates/update-verify/src/sigstore.rs) parses and binds each index to its own proof domain: `entry.log_index` into `verify_rekor_set`, and `proof.log_index` (checked `< tree_size`) into `compute_merkle_root`.

### 2. Duplicate-key JSON smuggling & SET canonical-JSON injection (`strict_json.rs`)

While `serde`'s derived struct deserializers reject duplicate *known* struct fields, `serde_json::Value` and maps silently take the last key, and struct deserializers without `deny_unknown_fields` (which we cannot enable on extensible `SigstoreBundle` or `InTotoStatement` payloads) do not track duplicates inside unmodeled or ignored fields. Server-side parsers such as Go's `encoding/json` also accept duplicate keys. When verifying signed manifests or Sigstore bundles, that creates a parser-differential surface (for example, `{"sha256": "<good>", "sha256": "<evil>"}`).

[`crates/update-verify/src/strict_json.rs`](../../crates/update-verify/src/strict_json.rs) (~135 lines of parser code, 188 lines with unit tests) parses every manifest, signature envelope, Sigstore bundle, and in-toto payload through a custom `serde::de::Visitor` first, rejecting duplicate keys in every JSON object at every nesting depth (including unmodeled fields), capping recursion at `MAX_JSON_DEPTH = 32` (tighter than `serde_json`'s default 128), and checking `de.end()` for trailing bytes:

```rust
fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
    let next_depth = self.depth + 1;
    if next_depth > MAX_JSON_DEPTH {
        return Err(serde::de::Error::custom("JSON nesting depth exceeded"));
    }
    let mut seen = HashSet::new();
    let mut out = Map::new();
    while let Some(key) = map.next_key::<String>()? {
        if !seen.insert(key.clone()) {
            return Err(serde::de::Error::custom("duplicate JSON key"));
        }
        let val = map.next_value_seed(StrictVisitor { depth: next_depth })?;
        out.insert(key, val.value);
    }
    Ok(Value::Object(out))
}
```

A second subtle edge case sits in Rekor SET verification (`verify_rekor_set`): Rekor signs an RFC 8785 canonical JSON object containing `"body":"<canonicalizedBody>"`. Before interpolating `canonicalizedBody` into that canonical string, `verify_tlog_entries` explicitly rejects any character outside the strict ASCII base64 alphabet (`A-Za-z0-9+/=`), preventing quote/escape injection into the signed canonical JSON. We also require `dsseEnvelope.signatures.len() == 1` so unverified trailing signatures cannot ride inside an accepted envelope.

### 3. Zero-dependency strict ASN.1 DER extraction (`x509.rs`)

`rustls-webpki` validates the Fulcio X.509 signature chain, EKU, and validity window at `integratedTime`, but does not expose custom Fulcio V2 OIDC extensions (`1.3.6.1.4.1.57264.1.*`) or return the raw SAN URI string.

Rather than pulling in a general X.509 crate, [`crates/update-verify/src/x509.rs`](../../crates/update-verify/src/x509.rs) implements a 266-line strict DER reader that runs *only after* `rustls-webpki` validates the chain. It rejects indefinite lengths, non-minimal DER length encodings (leading zero bytes or `< 128` encoded in long form), duplicate SAN or tracked Fulcio OIDC extensions, and certificates containing more than one SAN entry or any non-URI SAN type.

### 4. Desktop lock-before-handoff & honest local-UID boundaries

On Desktop ([`apps/desktop/src-tauri/src/update.rs`](../../apps/desktop/src-tauri/src/update.rs)), the downloaded installer is hashed while streaming into a private `0700` `verified-updates` directory inside the app-data folder, verified directly against both Factor 1 and Factor 2, and tracked exclusively in Rust-owned state (`StagedUpdate`) so the WebView never supplies a file path to open.

When the owner confirms installation, `lock_and_open_verified_update` re-hashes the staged file on disk (narrowing the idle window between download and confirmation, though a same-UID attacker able to modify `0700` files is already inside the local OS trust boundary), calls `lock_everything(&state).await` to wipe in-memory vault keys, and hands off to the OS (opening the `.dmg` with `open` on macOS, launching the user-scope NSIS installer and exiting on Windows, or opening the staging folder via `xdg-open` with exact terminal commands for `.deb` / `.AppImage` on Linux). There is no in-process tarball extraction or self-overwriting binary.

### 5. Android reproducible single-APK parity without `REQUEST_INSTALL_PACKAGES`

On Android, adding `REQUEST_INSTALL_PACKAGES` to a password manager is a major privilege escalation and conflicts with clean single-APK F-Droid inclusion. Instead, [`.github/workflows/attest-android.yml`](../../.github/workflows/attest-android.yml) (`workflow_dispatch` run against each `android-v*` release tag) independently rebuilds the unsigned APK inside our pinned Docker build environment, hashes every entry inside the zip (`apk-contents.sha256`), and emits a Sigstore SLSA v1 bundle into Rekor.

On our `android-v0.7.0` release, all **542/542 APK entries** matched the locally signed release APK byte-for-byte. Because the Android app never downloads or installs APKs itself, `verify_android_update` (called over UniFFI) verifies the release *metadata* (Factor 1 offline hybrid signature over both `apk.sha256` and `apk-contents.sha256`, Factor 2 Sigstore attestation over CI's `apk-contents.sha256`, and the pinned signing certificate fingerprint), displays the verified APK SHA-256 and certificate pin, and hands installation off to F-Droid, Obtainium, or the browser, where Android's OS package-upgrade check enforces matching signing certificates and F-Droid independently verifies build reproducibility.

---

## Testing, Fuzzing, and Coverage

`osm-update-verify` is tested against frozen real `.sigstore.json` bundles from shipped releases (`desktop-v0.4.0`), covering valid Primary and Cold Backup keys, single-factor Ed25519 or ML-DSA-65 bit flips, classical-only downgrade attempts, wrong workflow/tag SANs, tampered Rekor Merkle proofs/checkpoints/SETs, mismatched subject digests, duplicate JSON keys, multiple DSSE signatures, and version rollback attempts.

Current automated verification on `crates/update-verify`:

- **LLVM line coverage (`scripts/coverage.sh`):** `100.00%` on `sigstore.rs`, `100.00%` on `lib.rs`, `95.10%` on `manifest.rs`, `90.40%` on `strict_json.rs` (part of `94.34%` total line coverage across the 7 core security crates).
- **Coverage-guided fuzzing (`fuzz/fuzz_targets/update_verify.rs`):** 567,115+ executions with 0 crashes and 1,019 minimized corpus inputs (seeded with real Sigstore bundles and extracted X.509 DER certificates), replayed under AddressSanitizer on every push/PR touching core or fuzz code via [`.github/workflows/fuzz.yml`](../../.github/workflows/fuzz.yml).

---

## What This Design Does *Not* Solve

This design raises the bar against single-point compromises, not every threat:

- **Simultaneous compromise of both factors:** An attacker who compromises *both* the GitHub repository/workflow *and* an offline maintainer hybrid signing key at the same time can produce a valid 2-of-2 release. Public Rekor logging exposes the rogue build and explicit user confirmation prevents silent install, but there is no enforced bake-time delay.
- **No automatic trust-root rotation or Rekor v2 TSA migration yet:** Because we compile in the Sigstore Public Good trust root without a remote TUF client and currently require Rekor v1 `dsse` `0.0.1` entries with a Signed Entry Timestamp (`inclusionPromise`), an installation that stays un-updated across a future Sigstore root rotation (or once GitHub migrates `actions/attest-build-provenance` to SET-less Rekor v2 entries backed by RFC 3161 timestamps and `dsse` `0.0.2`) will fail closed on in-app verification and direct the owner to verify and upgrade manually.
- **No immediate remote key revocation:** Existing builds accept both the Primary and Cold Backup pinned keys until upgraded; exposure of a leaked Primary key alone is bounded by Factor 2.
- **No external third-party audit yet:** Open Secret Manager is still a young project and has not undergone an independent third-party security audit. If you like breaking ASN.1 parsers, Sigstore verifiers, or hybrid signature envelopes, [`docs/review-packet.md`](../review-packet.md) lists `crates/update-verify` explicitly (question #14), and skeptical critique or PRs are very welcome.
