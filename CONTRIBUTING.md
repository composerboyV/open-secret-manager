# Contributing to Open Secret Manager

Thank you for your interest in Open Secret Manager. Contributions—especially
security reviews, bug reports, tests, and fixes—are welcome.

All participants are expected to follow our
[Code of Conduct](CODE_OF_CONDUCT.md). For how decisions are made and who holds
project roles, see [GOVERNANCE.md](GOVERNANCE.md); for planned work and
explicit non-goals, see [ROADMAP.md](ROADMAP.md).

## Reporting bugs and security issues

- **Security vulnerabilities:** do **not** open a public issue. Use GitHub's
  private vulnerability reporting form as described in [SECURITY.md](SECURITY.md).
- **Bugs and enhancements:** open an issue on
  [GitHub Issues](https://github.com/tksuns12/open-secret-manager/issues)
  with reproduction steps, platform/version details, and expected vs. actual
  behavior.
- **Finding small tasks:** issues suited for new or casual contributors are
  labeled [`good first issue`](https://github.com/tksuns12/open-secret-manager/issues?q=is%3Aopen+label%3A%22good+first+issue%22)
  or `ready-for-human` (see [`docs/agents/triage-labels.md`](docs/agents/triage-labels.md)).

## Coding standards

Contributions must follow the official style guides for each language in this
repository, enforced automatically in CI where tooling exists:

- **Rust** (`crates/`, `apps/native-host`, `apps/desktop/src-tauri`, `fuzz/`):
  follow the official [Rust Style Guide](https://doc.rust-lang.org/style-guide/),
  formatted with `rustfmt` (`cargo fmt --all -- --check`) and clean under
  `cargo clippy --workspace --all-targets --locked -- -D warnings`.
  `#![forbid(unsafe_code)]` applies workspace-wide except in the isolated OS
  integration crates (`apps/desktop/src-tauri/session`, `crates/unix-peer-cred`,
  `crates/win-pipe-acl`).
- **TypeScript / React** (`apps/desktop`, `apps/browser-extension`): strict
  TypeScript (`npm run typecheck` / `tsc --noEmit`), ES modules, and strict CSP
  compliance (no inline scripts/styles, no stored secrets in WebView state).
- **Kotlin** (`apps/mobile/android`): follow the official
  [Kotlin Coding Conventions](https://kotlinlang.org/docs/coding-conventions.html)
  and Jetpack Compose best practices; never log or expose write-only secrets.
- **Swift** (`apps/mobile/ios`): follow the official
  [Swift API Design Guidelines](https://www.swift.org/documentation/api-design-guidelines/)
  and SwiftUI conventions; zero plaintext secrets in logs or
  `ASCredentialIdentityStore` pre-registration.
- **Shell scripts** (`scripts/`): portable POSIX `sh` where applicable, checked
  with `sh -n` in CI.

## Pull request process and code review requirements

1. Fork the repository and create a topic branch from `main`.
2. Keep changes focused and respect the repository's security boundaries
   ([docs/threat-model.md](docs/threat-model.md), [docs/formats.md](docs/formats.md),
   and [docs/review-packet.md](docs/review-packet.md)).
   - Do not expose write-only secrets (stored passwords, TOTP secrets, card
     numbers/CVVs, identity government IDs, custom field values, or plaintext
     export payloads) to UI state.
   - Follow frozen vault/backup/wire format compatibility rules in
     [docs/formats.md](docs/formats.md).
3. Run formatting, lints, and tests locally before opening a pull request:
   - Rust: `cargo fmt --all -- --check` and
     `cargo clippy --workspace --all-targets --locked -- -D warnings` (across
     root, `apps/desktop/src-tauri`, and `fuzz` workspaces).
   - TypeScript: `npm run typecheck` in `apps/desktop` and
     `apps/browser-extension`.
   - Full local verification script: `scripts/check.sh`.
4. Sign off commits with the **Developer Certificate of Origin (DCO)** using
   `git commit -s` (`Signed-off-by: Name <email>`), asserting that you have the
   legal right to submit the contribution under `GPL-3.0-only` as defined at
   [developercertificate.org](https://developercertificate.org/) (enforced
   automatically on pull requests by CI).
5. Pull requests targeting `main` must pass all required GitHub Actions checks
   (DCO, Linux CI, macOS CI, Windows CI, and CodeQL across Actions,
   JavaScript/TypeScript, and Rust).
6. **Code review checklist:** every change is reviewed for adherence to
   [`docs/threat-model.md`](docs/threat-model.md) invariants, bounded input
   handling, zeroized secret buffers, frozen format compatibility, dependency
   policy compliance (`scripts/dependencies.mjs`), and accompanying automated
   tests.

## Testing policy

Major new functionality and bug fixes **must** include automated tests:

- **Unit and integration tests** covering the new behavior and error/boundary
  paths (`cargo test`, Playwright window/E2E tests, mobile FFI/UI tests).
- **Regression tests** for every bug fix and security fix so resolved defects
  cannot silently return.
- **Property tests and fuzzing:** any new or modified parser handling untrusted
  input (imports, network/IPC frames, vault/backup formats, passkey options)
  must add property tests and extend the relevant `libFuzzer` target and corpus
  in `fuzz/`.

## License

All contributions are licensed under **GPL-3.0-only** ([LICENSE](LICENSE)).
