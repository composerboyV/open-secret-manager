// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

import {
  clampIdleLockMinutes,
  decodeBytesBase64,
  defaultStandaloneConfig,
  encodeBytesBase64,
  loadStandaloneConfig,
  loadStandaloneSnapshotBytes,
  loadStandaloneSnapshotMeta,
  parseStandaloneConfig,
  saveStandaloneConfig,
  saveStandaloneSnapshotBytes,
  STANDALONE_CONFIG_KEY,
  STANDALONE_VAULT_KEY,
  toStandaloneStatusSnapshot,
  wipeStandaloneVault,
  type LocalStorageArea,
} from "./standalone-storage.ts";
import {
  decodeBase64Url,
  encodeBase64Url,
  enrollWebAuthnPrf,
  evaluateWebAuthnPrf,
  WebAuthnPrfError,
  type CredentialsApi,
} from "./webauthn-prf.ts";

const here = path.dirname(fileURLToPath(import.meta.url));
const wasmVaultPkgDir = path.resolve(here, "../../../target/wasm-vault-pkg-web");

function makeMemoryLocalStorage(): { area: LocalStorageArea; bag: Record<string, unknown> } {
  const bag: Record<string, unknown> = {};
  const area: LocalStorageArea = {
    async get(keys: string | string[]) {
      const list = Array.isArray(keys) ? keys : [keys];
      const out: Record<string, unknown> = {};
      for (const k of list) {
        if (k in bag) out[k] = bag[k];
      }
      return out;
    },
    async set(items: Record<string, unknown>) {
      Object.assign(bag, items);
    },
    async remove(keys: string | string[]) {
      const list = Array.isArray(keys) ? keys : [keys];
      for (const k of list) delete bag[k];
    },
  };
  return { area, bag };
}

test("parseStandaloneConfig enforces Tier 2 opt-in consent and safe defaults", () => {
  assert.deepEqual(parseStandaloneConfig(null), defaultStandaloneConfig());
  // Cannot be active without explicit consent (`enabled: true`).
  const unconsented = parseStandaloneConfig({ version: 1, enabled: false, active: true, consentedAtMs: 123, idleLockMinutes: 99 });
  assert.equal(unconsented.enabled, false);
  assert.equal(unconsented.active, false);
  assert.equal(unconsented.consentedAtMs, null);
  assert.equal(unconsented.idleLockMinutes, 5);

  const valid = parseStandaloneConfig({ version: 1, enabled: true, active: true, consentedAtMs: 1_765_000_000_000, idleLockMinutes: 15 });
  assert.equal(valid.enabled, true);
  assert.equal(valid.active, true);
  assert.equal(valid.idleLockMinutes, 15);
  assert.equal(clampIdleLockMinutes(1), 1);
  assert.equal(clampIdleLockMinutes(5), 5);
  assert.equal(clampIdleLockMinutes(15), 15);
  assert.equal(clampIdleLockMinutes(60), 5);
});

test("standalone-storage handles multi-chunk Base64 snapshots and local-only persistence", async () => {
  const { area, bag } = makeMemoryLocalStorage();
  // Larger than 0x8000 chunk size to exercise multi-chunk encoding cleanly.
  const large = new Uint8Array(100_000);
  for (let i = 0; i < large.length; i += 1) large[i] = (i * 31) & 0xff;
  const b64 = encodeBytesBase64(large);
  const decoded = decodeBytesBase64(b64);
  assert.deepEqual(decoded, large);

  await saveStandaloneConfig({ version: 1, enabled: true, active: true, consentedAtMs: 1_765_000_000_000, idleLockMinutes: 1 }, area);
  assert.ok(STANDALONE_CONFIG_KEY in bag);
  const cfg = await loadStandaloneConfig(area);
  assert.equal(cfg.enabled, true);
  assert.equal(cfg.idleLockMinutes, 1);

  assert.equal((await loadStandaloneSnapshotMeta(area)).hasVault, false);
  await saveStandaloneSnapshotBytes(large, area, () => 1_765_000_123_000);
  assert.ok(STANDALONE_VAULT_KEY in bag);
  const meta = await loadStandaloneSnapshotMeta(area);
  assert.equal(meta.hasVault, true);
  assert.equal(meta.updatedAtMs, 1_765_000_123_000);
  assert.deepEqual(await loadStandaloneSnapshotBytes(area), large);

  const status = toStandaloneStatusSnapshot(cfg, meta, true);
  assert.equal(status.hasVault, true);
  assert.equal(status.active, true);

  await wipeStandaloneVault(area);
  assert.equal((await loadStandaloneSnapshotMeta(area)).hasVault, false);
  assert.equal(await loadStandaloneSnapshotBytes(area), null);
});

test("webauthn-prf handles 1-step enrollment, 2-step enrollment, evaluation, and graceful errors", async () => {
  const salt = new Uint8Array(32).fill(0x21);
  const prfSecret = new Uint8Array(32).fill(0x5a);
  const rawCredId = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]);

  assert.deepEqual(decodeBase64Url(encodeBase64Url(rawCredId)), rawCredId);

  // 1-step enrollment: create directly returns prf.results.first
  {
    let getCalled = 0;
    const creds: CredentialsApi = {
      async create(opts) {
        assert.equal(opts.publicKey?.authenticatorSelection?.userVerification, "required");
        return {
          rawId: rawCredId.buffer,
          getClientExtensionResults: () => ({ prf: { enabled: true, results: { first: prfSecret.buffer } } }),
        } as unknown as Credential;
      },
      async get() {
        getCalled += 1;
        return null;
      },
    };
    const res = await enrollWebAuthnPrf({ salt, credentials: creds, randomBytes: (n) => new Uint8Array(n).fill(7) });
    assert.equal(getCalled, 0);
    assert.equal(res.credentialId, encodeBase64Url(rawCredId));
    assert.deepEqual(res.prfOutput, prfSecret);
  }

  // 2-step enrollment: create returns prf.enabled=true without output -> falls through to get
  {
    let getCalled = 0;
    const creds: CredentialsApi = {
      async create() {
        return {
          rawId: rawCredId.buffer,
          getClientExtensionResults: () => ({ prf: { enabled: true } }),
        } as unknown as Credential;
      },
      async get(opts) {
        getCalled += 1;
        assert.equal(opts.publicKey?.userVerification, "required");
        return {
          rawId: rawCredId.buffer,
          getClientExtensionResults: () => ({ prf: { results: { first: prfSecret.buffer } } }),
        } as unknown as Credential;
      },
    };
    const res = await enrollWebAuthnPrf({ salt, credentials: creds, randomBytes: (n) => new Uint8Array(n).fill(9) });
    assert.equal(getCalled, 1);
    assert.deepEqual(res.prfOutput, prfSecret);

    const evalOut = await evaluateWebAuthnPrf({
      descriptor: { credentialId: res.credentialId, salt: encodeBase64Url(salt) },
      credentials: creds,
      randomBytes: (n) => new Uint8Array(n).fill(9),
    });
    assert.deepEqual(evalOut, prfSecret);
  }

  // SecurityError maps honestly to origin_unsupported (extension-origin limitation)
  {
    const creds: CredentialsApi = {
      async create() {
        const err = new Error("not a registrable domain");
        err.name = "SecurityError";
        throw err;
      },
      async get() { return null; },
    };
    await assert.rejects(
      enrollWebAuthnPrf({ salt, credentials: creds, randomBytes: (n) => new Uint8Array(n).fill(1) }),
      (err: unknown) => err instanceof WebAuthnPrfError && err.code === "origin_unsupported",
    );
  }

  // NotAllowedError maps to cancelled
  {
    const creds: CredentialsApi = {
      async create() { return null; },
      async get() {
        const err = new Error("user cancelled");
        err.name = "NotAllowedError";
        throw err;
      },
    };
    await assert.rejects(
      evaluateWebAuthnPrf({
        descriptor: { credentialId: encodeBase64Url(rawCredId), salt: encodeBase64Url(salt) },
        credentials: creds,
        randomBytes: (n) => new Uint8Array(n).fill(1),
      }),
      (err: unknown) => err instanceof WebAuthnPrfError && err.code === "cancelled",
    );
  }
});

const hasRealWasmVault = existsSync(path.join(wasmVaultPkgDir, "osm_wasm_vault.js"))
  && existsSync(path.join(wasmVaultPkgDir, "osm_wasm_vault_bg.wasm"));

test("real osm-wasm-vault Zero Standing Key + PRF + storage persistence has zero plaintext leak and zero memory growth", { skip: !hasRealWasmVault }, async () => {
  const mod = await import(pathToFileURL(path.join(wasmVaultPkgDir, "osm_wasm_vault.js")).href);
  const wasmBytes = readFileSync(path.join(wasmVaultPkgDir, "osm_wasm_vault_bg.wasm"));
  await mod.default({ module_or_path: wasmBytes });

  const memBefore = Number(mod.wasm_linear_memory_bytes());
  assert.equal(memBefore, 80 * 1024 * 1024);

  const { area, bag } = makeMemoryLocalStorage();
  const created = mod.WasmStandaloneVault.create("ext-master-password-2026");
  const rk = created.recovery_key();
  assert.ok(rk.startsWith("OSM-RK1-"));
  const v = created.take_vault();
  created.free();

  v.put_item_json(JSON.stringify({
    title: "Bank Test",
    kind: "login",
    username: "alice@bank.test",
    password: "BANK-ULTRA-SECRET-PASS",
    url: "https://bank.test/login",
  }));
  v.put_item_json(JSON.stringify({
    title: "My ID",
    kind: "identity",
    identity: { firstName: "Alice", lastName: "Kim", email: "alice@bank.test", ssn: "123-45-6789-SECRET" },
  }));

  const salt = mod.random_bytes(32);
  const prfOut = mod.random_bytes(32);
  const credId = encodeBase64Url(new Uint8Array([10, 20, 30, 40, 50, 60, 70, 80]));
  v.enable_prf(credId, salt, prfOut);
  const snapshot = v.export_snapshot();
  v.lock();
  v.free();

  await saveStandaloneSnapshotBytes(snapshot, area);
  const storedRaw = JSON.stringify(bag);
  assert.equal(storedRaw.includes("BANK-ULTRA-SECRET-PASS"), false);
  assert.equal(storedRaw.includes("123-45-6789-SECRET"), false);
  assert.equal(storedRaw.includes("ext-master-password-2026"), false);

  // Reopen locked, fast-unlock with PRF, verify exact-origin fill & non-secret identity fill, then wipe.
  const loadedBytes = await loadStandaloneSnapshotBytes(area);
  assert.ok(loadedBytes);
  const reopened = mod.WasmStandaloneVault.from_snapshot(loadedBytes);
  assert.equal(reopened.is_unlocked(), false);
  reopened.unlock_with_prf(prfOut);
  const matches = JSON.parse(reopened.logins_for_origin_json("https://bank.test")) as Array<{ id: string }>;
  assert.equal(matches.length, 1);
  assert.equal(JSON.parse(reopened.logins_for_origin_json("https://evil.bank.test")).length, 0);
  const creds = JSON.parse(reopened.fill_login_json(matches[0].id, "https://bank.test", false)) as { password: string };
  assert.equal(creds.password, "BANK-ULTRA-SECRET-PASS");
  const ids = JSON.parse(reopened.identities_json()) as Array<{ id: string }>;
  const idFill = JSON.parse(reopened.fill_identity_json(ids[0].id)) as Record<string, string>;
  assert.equal(idFill.fullName, "Alice Kim");
  assert.equal("ssn" in idFill, false);
  reopened.lock();
  reopened.free();

  assert.equal(Number(mod.wasm_linear_memory_bytes()), memBefore, "WASM linear memory grew unexpectedly");
});

test("background.ts never imports osm-wasm-vault or chrome.storage.sync (Tier 1 stays zero-cost)", () => {
  const stripComments = (src: string) => src.replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/.*$/gm, "");
  const bgSrc = stripComments(readFileSync(path.resolve(here, "./background.ts"), "utf8"));
  assert.doesNotMatch(bgSrc, /from\s+["']\.\/wasm-vault(?:-impl)?(?:\.ts)?["']/);
  assert.doesNotMatch(bgSrc, /chrome\.storage\.sync/);
  for (const file of ["./standalone-storage.ts", "./popup.ts", "./vault.ts", "./options.ts", "./theme.ts"]) {
    const src = stripComments(readFileSync(path.resolve(here, file), "utf8"));
    assert.doesNotMatch(src, /chrome\.storage\.sync/, `${file} must never touch chrome.storage.sync`);
  }
  const builtBg = path.resolve(here, "../dist/chromium/background.js");
  if (existsSync(builtBg)) {
    const bundle = readFileSync(builtBg, "utf8");
    assert.equal(bundle.includes("osm_wasm_vault_bg.wasm"), false, "background.js must never bundle osm-wasm-vault");
    assert.equal(bundle.includes("WasmStandaloneVault"), false, "background.js must never bundle WasmStandaloneVault");
  }
});
