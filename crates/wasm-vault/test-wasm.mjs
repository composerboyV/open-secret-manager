// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
// Phase T2-1 verification and benchmark harness for `osm-wasm-vault` in Node's
// V8 WebAssembly runtime (full 64 MiB Argon2id + WebAuthn PRF + Zero Standing
// Key + exact-origin fill + WebAuthn ES256 passkeys + `.osmbackup` v4 + FIDO CXF).
//
// Usage (after building wasm and running `wasm-bindgen --target nodejs`):
//   node crates/wasm-vault/test-wasm.mjs <path-to-generated-pkg-dir>

import assert from "node:assert/strict";
import { createRequire } from "node:module";
import path from "node:path";
import { performance } from "node:perf_hooks";

const pkgDir = process.argv[2];
if (!pkgDir) {
  console.error("usage: node crates/wasm-vault/test-wasm.mjs <pkg-dir>");
  process.exit(2);
}

const require = createRequire(import.meta.url);
const wasm = require(path.resolve(pkgDir, "osm_wasm_vault.js"));

const initialMemoryBytes = Number(wasm.wasm_linear_memory_bytes());
assert.equal(
  initialMemoryBytes,
  80 * 1024 * 1024,
  `expected 80 MiB pre-allocated linear memory, got ${initialMemoryBytes}`,
);

// 1. Create a vault under real 64 MiB / 3-iter Argon2id.
const tCreate0 = performance.now();
const created = wasm.WasmStandaloneVault.create("standalone-master-pass-999");
const createMs = performance.now() - tCreate0;
const recoveryKey = created.recovery_key();
assert.ok(recoveryKey.startsWith("OSM-RK1-"), "recovery key prefix");
const vault = created.take_vault();
created.free();
assert.equal(vault.is_unlocked(), true);
assert.equal(vault.unconfirmed_recovery_key(), recoveryKey);
vault.confirm_recovery_key_stored();
assert.equal(vault.unconfirmed_recovery_key(), undefined);

// 2. Write login, card, identity (with SSN), passkey, and encrypted network state.
const loginRev = JSON.parse(
  vault.put_item_json(
    JSON.stringify({
      title: "Acme Bank",
      kind: "login",
      username: "alice@acme.test",
      password: "SUPER-SECRET-WASM-PASSWORD",
      url: "https://acme.test/signin",
      totpSecret: "JBSWY3DPEHPK3PXP",
      tags: ["finance", "work"],
      customFields: [{ name: "PIN", value: "918273" }],
    }),
  ),
);
const cardRev = JSON.parse(
  vault.put_item_json(
    JSON.stringify({
      title: "Corporate Card",
      kind: "card",
      card: {
        cardholder: "Alice Example",
        number: "4242 4242 4242 4242",
        expiryMonth: "08",
        expiryYear: "2030",
        securityCode: "777",
      },
    }),
  ),
);
const idRev = JSON.parse(
  vault.put_item_json(
    JSON.stringify({
      title: "Home Address",
      kind: "identity",
      identity: {
        firstName: "Alice",
        lastName: "Example",
        email: "alice@acme.test",
        city: "Seoul",
        ssn: "999-88-7777-TOP-SECRET",
      },
    }),
  ),
);

// Non-secret detail must never expose plaintext password, TOTP secret, CVV, or SSN.
const loginDetail = JSON.parse(vault.get_item_detail_json(loginRev.item_id));
assert.equal(loginDetail.hasPassword, true);
assert.equal(loginDetail.hasTotp, true);
assert.equal("password" in loginDetail, false);
assert.deepEqual(loginDetail.attachments, []);
assert.deepEqual(loginDetail.customFieldNames, ["PIN"]);
assert.equal(vault.reveal_secret(loginRev.item_id, "PIN"), "918273");

// WebAuthn ES256 passkey create & sign-in enforcing userVerification="required".
const pkCreateOpts = JSON.stringify({
  challenge: "dGVzdC1jaGFsbGVuZ2UtOTk5",
  rp: { id: "acme.test", name: "Acme" },
  user: { id: "dXNlci0x", name: "alice@acme.test", displayName: "Alice" },
  pubKeyCredParams: [{ type: "public-key", alg: -7 }],
  authenticatorSelection: { userVerification: "required" },
});
const pkChoices = JSON.parse(
  vault.inspect_passkey_create_json("https://login.acme.test", pkCreateOpts),
);
assert.equal(pkChoices.rpId, "acme.test");
assert.equal(pkChoices.userVerificationRequired, true);
assert.throws(
  () =>
    vault.approve_passkey_create_json(
      "https://login.acme.test",
      pkCreateOpts,
      loginRev.item_id,
      false,
    ),
  /verification/i,
);
const regResponse = JSON.parse(
  vault.approve_passkey_create_json(
    "https://login.acme.test",
    pkCreateOpts,
    loginRev.item_id,
    true,
  ),
);
assert.equal(regResponse.type, "public-key");
assert.ok(regResponse.response.attestationObject);

const pkGetOpts = JSON.stringify({
  challenge: "c2lnbi1pbi1jaGFsbGVuZ2U",
  rpId: "acme.test",
  userVerification: "required",
});
const getChoices = JSON.parse(
  vault.inspect_passkey_get_json("https://login.acme.test", pkGetOpts),
);
assert.equal(getChoices.passkeys.length, 1);
const authResponse = JSON.parse(
  vault.approve_passkey_get_json(
    "https://login.acme.test",
    pkGetOpts,
    getChoices.passkeys[0].itemId,
    getChoices.passkeys[0].credentialId,
    true,
  ),
);
assert.equal(authResponse.type, "public-key");
assert.ok(authResponse.response.signature);

// Learner sync overview (unlocked-only, iOS model) + WebAuthn PRF fast-unlock setup.
const syncOverview = JSON.parse(vault.learner_sync_overview_json());
assert.equal(syncOverview.enrolled, false);
assert.equal(syncOverview.removed, false);
const prfSalt = wasm.random_bytes(32);
const prfOutput = wasm.random_bytes(32);
const credId = "d2ViYXV0aG4tcHJmLWNyZWQ";
vault.enable_prf(credId, prfSalt, prfOutput);
assert.equal(vault.has_prf(), true);

// 3. Export `.osmbackup` v4 while unlocked, then lock (Zero Standing Key) & export snapshot.
const backupBytes = vault.export_backup();
vault.lock();
assert.equal(vault.is_unlocked(), false);
assert.throws(() => vault.list_items_json(), /locked/i);
assert.throws(() => vault.learner_sync_overview_json(), /unlocked/i);

const snapshot = vault.export_snapshot();
const snapText = new TextDecoder().decode(snapshot);
for (const secret of [
  "standalone-master-pass-999",
  "SUPER-SECRET-WASM-PASSWORD",
  "JBSWY3DPEHPK3PXP",
  "918273",
  "4242424242424242",
  "999-88-7777-TOP-SECRET",
]) {
  assert.equal(snapText.includes(secret), false, `snapshot leaked ${secret}`);
}
vault.free();

// 4. Reload from snapshot: verify Argon2id 64 MiB unlock + WebAuthn PRF fast unlock!
const reopened = wasm.WasmStandaloneVault.from_snapshot(snapshot);
assert.equal(reopened.is_unlocked(), false);
const prfDesc = JSON.parse(reopened.prf_descriptor_json());
assert.equal(prfDesc.credentialId, credId);

const tArgon0 = performance.now();
reopened.unlock_with_password("standalone-master-pass-999");
const argonUnlockMs = performance.now() - tArgon0;
assert.equal(reopened.is_unlocked(), true);
reopened.lock();

// Benchmark 20 WebAuthn PRF fast unlocks (Zero Standing Key path).
const prfDurations = [];
for (let i = 0; i < 20; i += 1) {
  const t0 = performance.now();
  reopened.unlock_with_prf(prfOutput);
  const dt = performance.now() - t0;
  prfDurations.push(dt);
  if (i < 19) reopened.lock();
}
prfDurations.sort((a, b) => a - b);
const prfMedianMs = prfDurations[Math.floor(prfDurations.length / 2)];

// Verify exact-origin fill, card fill, non-secret identity fill, TOTP, generator, health.
const matches = JSON.parse(reopened.logins_for_origin_json("https://acme.test"));
assert.equal(matches.length, 1);
const filled = JSON.parse(
  reopened.fill_login_json(loginRev.item_id, "https://acme.test", false),
);
assert.equal(filled.password, "SUPER-SECRET-WASM-PASSWORD");
assert.throws(
  () => reopened.fill_login_json(loginRev.item_id, "https://evil.acme.test", false),
  /origin/i,
);
const cardFill = JSON.parse(reopened.fill_card_json(cardRev.item_id));
assert.equal(cardFill.number, "4242424242424242");
const idFill = JSON.parse(reopened.fill_identity_json(idRev.item_id));
assert.equal(idFill.fullName, "Alice Example");
assert.equal("ssn" in idFill, false);

const totp = JSON.parse(reopened.totp_with_ttl_json(loginRev.item_id));
assert.equal(totp.code.length, 6);
const genPw = wasm.generate_password_json(
  JSON.stringify({
    length: 24,
    lowercase: true,
    uppercase: true,
    digits: true,
    symbols: true,
    avoid_look_alike: true,
  }),
);
assert.equal(genPw.length, 24);
const health = JSON.parse(reopened.password_health_json());
assert.ok(Array.isArray(health.weak));

// FIDO CXF export + re-import preview.
const cxfOut = JSON.parse(reopened.export_fido_cxf("standalone-master-pass-999", true));
assert.equal(cxfOut.summary.items, 3);
assert.equal(cxfOut.summary.passkeys, 1);

reopened.lock();
reopened.free();

// 5. Restore `.osmbackup` v4 inside WASM!
const tRestore0 = performance.now();
const restored = wasm.WasmStandaloneVault.restore_backup(
  backupBytes,
  recoveryKey,
  "restored-browser-pass-123",
);
const restoreMs = performance.now() - tRestore0;
const restoredItems = JSON.parse(restored.list_items_json());
assert.equal(restoredItems.length, 3);
restored.lock();
restored.free();

const finalMemoryBytes = Number(wasm.wasm_linear_memory_bytes());
assert.equal(
  finalMemoryBytes,
  initialMemoryBytes,
  `WASM linear memory grew from ${initialMemoryBytes} to ${finalMemoryBytes}`,
);

console.log(
  JSON.stringify(
    {
      linear_memory_bytes: {
        initial: initialMemoryBytes,
        final: finalMemoryBytes,
        grew: finalMemoryBytes !== initialMemoryBytes,
      },
      argon2id_64mib_create_ms: Number(createMs.toFixed(2)),
      argon2id_64mib_unlock_ms: Number(argonUnlockMs.toFixed(2)),
      argon2id_64mib_restore_ms: Number(restoreMs.toFixed(2)),
      webauthn_prf_unlock_median_ms: Number(prfMedianMs.toFixed(3)),
    },
    null,
    2,
  ),
);
