## Summary

<!-- Briefly describe what changed and why. Link any related issue, e.g. Closes #123. -->

## Testing performed

<!-- List the local checks you ran, e.g. `cargo test`, `npm test`, `node scripts/check-spdx.mjs`, or `scripts/check.sh`. -->

- [ ] `scripts/check.sh` (or targeted test/lint commands listed above)

## Contributor checklist

- [ ] Every commit includes a DCO sign-off trailer (`git commit -s`; see [`CONTRIBUTING.md`](https://github.com/tksuns12/open-secret-manager/blob/main/CONTRIBUTING.md))
- [ ] New or modified source files include `SPDX-FileCopyrightText` and `SPDX-License-Identifier: GPL-3.0-only` (`node scripts/check-spdx.mjs`)
- [ ] No unapproved new dependencies (or discussed in an issue and verified with `node scripts/dependencies.mjs --offline`)
- [ ] Zero-plaintext UI, frozen format compatibility, and `#![forbid(unsafe_code)]` boundaries are preserved (if touching core/UI/FFI)
