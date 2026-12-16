// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
// Zero-dependency unit and CLI tests for scripts/dependencies.mjs using
// synthetic temporary fixtures (never modifying tracked repository files).
//   node --test scripts/dependencies.test.mjs
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { after, describe, test } from "node:test";
import { fileURLToPath } from "node:url";
import { acceptable, checkLicense, checkNpmWorkspace, checkRustMetadata, runDependenciesCheck } from "./dependencies.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, "..");
const SCRIPT = path.join(HERE, "dependencies.mjs");
const REAL_POLICY = JSON.parse(readFileSync(path.join(ROOT, "dependency-policy.json"), "utf8"));
const REAL_ALLOWED = new Set(REAL_POLICY.licenses);

const scratch = [];
after(() => {
  for (const dir of scratch) rmSync(dir, { recursive: true, force: true });
});

function tempDir(prefix = "osm-deps-test-") {
  const dir = mkdtempSync(path.join(tmpdir(), prefix));
  scratch.push(dir);
  return dir;
}

function basePolicy(overrides = {}) {
  return {
    own_license: "GPL-3.0-only",
    licenses: ["MIT", "Apache-2.0", "Apache-2.0 WITH LLVM-exception", "BSD-3-Clause", "ISC"],
    cargo_sources: ["registry+https://github.com/rust-lang/crates.io-index"],
    npm_registry: "https://registry.npmjs.org/",
    exceptions: {
      "caniuse-lite@1.0.30001810": {
        license: "CC-BY-4.0",
        workspaces: ["desktop app (JavaScript)"],
        reason: "Build-time browser table",
      },
      "libfuzzer-sys@0.4.13": {
        license: "(MIT OR Apache-2.0) AND NCSA",
        workspaces: ["fuzz targets"],
        reason: "Fuzz targets only",
      },
    },
    offline_npm_licenses: {},
    ...overrides,
  };
}

function npmEntry(name, version, extra = {}) {
  return {
    version,
    resolved: `https://registry.npmjs.org/${name}/-/${name}-${version}.tgz`,
    integrity: "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==",
    license: "MIT",
    ...extra,
  };
}

function createSyntheticRepo({
  policy = basePolicy(),
  desktopPackages = { "node_modules/good-pkg": npmEntry("good-pkg", "1.0.0") },
  extensionPackages = { "node_modules/ext-pkg": npmEntry("ext-pkg", "1.0.0", { license: "Apache-2.0" }) },
  rustPackagesByManifest = {},
} = {}) {
  const dir = tempDir();
  writeFileSync(path.join(dir, "dependency-policy.json"), JSON.stringify(policy, null, 2));
  mkdirSync(path.join(dir, "apps/desktop"), { recursive: true });
  mkdirSync(path.join(dir, "apps/browser-extension"), { recursive: true });
  writeFileSync(
    path.join(dir, "apps/desktop/package-lock.json"),
    JSON.stringify({ name: "desktop", lockfileVersion: 3, packages: { "": { name: "desktop" }, ...desktopPackages } }, null, 2),
  );
  writeFileSync(
    path.join(dir, "apps/browser-extension/package-lock.json"),
    JSON.stringify({ name: "extension", lockfileVersion: 3, packages: { "": { name: "extension" }, ...extensionPackages } }, null, 2),
  );

  const defaultMetadata = (manifest) => {
    const crates = rustPackagesByManifest[manifest] ?? [
      {
        id: "own-crate 0.1.0",
        name: "own-crate",
        version: "0.1.0",
        source: null,
        manifest_path: path.join(dir, "crates/own/Cargo.toml"),
        license: "GPL-3.0-only",
      },
      {
        id: "serde 1.0.0",
        name: "serde",
        version: "1.0.0",
        source: "registry+https://github.com/rust-lang/crates.io-index",
        manifest_path: "/cargo/registry/serde/Cargo.toml",
        license: "MIT OR Apache-2.0",
      },
    ];
    return {
      packages: crates,
      resolve: { nodes: crates.map((crate) => ({ id: crate.id })) },
    };
  };

  return { dir, defaultMetadata };
}

function runCliWithFakeCargo(repoDir, metadataByManifest) {
  const binDir = tempDir("osm-fake-cargo-");
  const dataPath = path.join(binDir, "metadata.json");
  writeFileSync(dataPath, JSON.stringify(metadataByManifest));
  const cargoJs = path.join(binDir, "cargo-shim.mjs");
  writeFileSync(
    cargoJs,
    `import { readFileSync } from "node:fs";
const idx = process.argv.indexOf("--manifest-path");
const manifest = idx !== -1 ? process.argv[idx + 1] : "";
const table = JSON.parse(readFileSync(${JSON.stringify(dataPath)}, "utf8"));
process.stdout.write(JSON.stringify(table[manifest] ?? table["*"]));
`,
  );
  const cargoSh = path.join(binDir, "cargo");
  writeFileSync(cargoSh, `#!/bin/sh\nexec "${process.execPath}" "${cargoJs}" "$@"\n`);
  chmodSync(cargoSh, 0o755);
  return spawnSync(process.execPath, [SCRIPT, "--offline", "--root", repoDir], {
    encoding: "utf8",
    env: { ...process.env, PATH: `${binDir}${path.delimiter}${process.env.PATH ?? ""}` },
  });
}

const SKIP_POSIX_SHIM_ON_WIN32 = process.platform === "win32"
  ? "Node 24 on Windows rejects .cmd shims under execFileSync without shell:true"
  : false;

describe("SPDX license expression parser (acceptable)", () => {
  const allowed = new Set(basePolicy().licenses);

  test("accepts simple, WITH-exception, OR, slash, AND, and nested expressions", () => {
    assert.equal(acceptable("MIT", allowed), true);
    assert.equal(acceptable("Apache-2.0 WITH LLVM-exception", allowed), true);
    assert.equal(acceptable("MIT OR BUSL-1.1", allowed), true);
    assert.equal(acceptable("AGPL-3.0-only OR Apache-2.0", allowed), true);
    assert.equal(acceptable("MIT/Apache-2.0", allowed), true);
    assert.equal(acceptable("MIT AND Apache-2.0", allowed), true);
    assert.equal(acceptable("(MIT OR AGPL-3.0-only) AND (BSD-3-Clause OR BUSL-1.1)", allowed), true);
  });

  test("rejects disallowed licenses, failing AND branches, and malformed expressions", () => {
    assert.equal(acceptable("BUSL-1.1", allowed), false);
    assert.equal(acceptable("AGPL-3.0-only", allowed), false);
    assert.equal(acceptable("CC-BY-4.0", allowed), false);
    assert.equal(acceptable("Unknown-License-99", allowed), false);
    assert.equal(acceptable("MIT AND BUSL-1.1", allowed), false);
    assert.equal(acceptable("(MIT OR Apache-2.0) AND AGPL-3.0-only", allowed), false);
    assert.equal(acceptable("Apache-2.0 WITH Unknown-exception", allowed), false);
    assert.equal(acceptable("", allowed), false);
    assert.equal(acceptable("(MIT", allowed), false);
    assert.equal(acceptable("MIT)", allowed), false);
    assert.equal(acceptable("MIT OR", allowed), false);
  });
});

describe("named package exceptions", () => {
  const policy = basePolicy();
  const allowed = new Set(policy.licenses);

  test("allows caniuse-lite CC-BY-4.0 only in its named workspace and version", () => {
    const okProblems = [];
    const lic = checkLicense(policy, allowed, "desktop app (JavaScript)", "caniuse-lite", "1.0.30001810", "CC-BY-4.0", okProblems);
    assert.equal(lic, "CC-BY-4.0");
    assert.deepEqual(okProblems, []);

    const wrongWorkspace = [];
    checkLicense(policy, allowed, "browser extension (JavaScript)", "caniuse-lite", "1.0.30001810", "CC-BY-4.0", wrongWorkspace);
    assert.equal(wrongWorkspace.length, 1);
    assert.match(wrongWorkspace[0], /caniuse-lite.*outside its allowed exception workspaces/);

    const otherPkg = [];
    checkLicense(policy, allowed, "desktop app (JavaScript)", "other-pkg", "1.0.0", "CC-BY-4.0", otherPkg);
    assert.equal(otherPkg.length, 1);
    assert.match(otherPkg[0], /other-pkg 1\.0\.0 is under CC-BY-4\.0/);

    const otherVersion = [];
    checkLicense(policy, allowed, "desktop app (JavaScript)", "caniuse-lite", "1.0.30009999", "CC-BY-4.0", otherVersion);
    assert.equal(otherVersion.length, 1);
    assert.match(otherVersion[0], /caniuse-lite 1\.0\.30009999 is under CC-BY-4\.0/);
  });
});

describe("npm lockfile and Cargo provenance / checksum checks", () => {
  test("passes when all packages have allowed licenses, official registries, and checksums", () => {
    const { dir, defaultMetadata } = createSyntheticRepo({
      desktopPackages: {
        "node_modules/good-pkg": npmEntry("good-pkg", "1.0.0", { license: "MIT OR Apache-2.0" }),
        "node_modules/caniuse-lite": npmEntry("caniuse-lite", "1.0.30001810", { license: "CC-BY-4.0" }),
      },
    });
    const res = runDependenciesCheck({
      rootDir: dir,
      offline: true,
      runCargoMetadata: (manifest) => defaultMetadata(manifest),
      log: () => {},
    });
    assert.equal(res.ok, true);
    assert.deepEqual(res.problems, []);
  });

  test("fails closed on missing checksum, non-official registry, and git sources in package-lock.json", () => {
    const { dir, defaultMetadata } = createSyntheticRepo({
      desktopPackages: {
        "node_modules/no-hash": npmEntry("no-hash", "1.0.0", { integrity: "" }),
        "node_modules/evil-mirror": npmEntry("evil-mirror", "2.0.0", {
          resolved: "https://mirror.invalid/evil-mirror-2.0.0.tgz",
        }),
        "node_modules/git-dep": npmEntry("git-dep", "3.0.0", {
          resolved: "git+ssh://git@github.com/example/git-dep.git#deadbeef",
        }),
      },
    });
    const res = runDependenciesCheck({
      rootDir: dir,
      offline: true,
      runCargoMetadata: (manifest) => defaultMetadata(manifest),
      log: () => {},
    });
    assert.equal(res.ok, false);
    assert.ok(res.problems.some((p) => p.includes("no-hash 1.0.0") && p.includes("without a checksum")));
    assert.ok(res.problems.some((p) => p.includes("evil-mirror 2.0.0") && p.includes("mirror.invalid")));
    assert.ok(res.problems.some((p) => p.includes("git-dep 3.0.0") && p.includes("git+ssh://")));
  });

  test("fails closed on offline_npm_licenses integrity mismatch and missing offline license", () => {
    const policy = basePolicy({
      offline_npm_licenses: {
        "pinned-pkg@1.0.0": { integrity: "sha512-expected", license: "MIT" },
      },
    });
    const { dir, defaultMetadata } = createSyntheticRepo({
      policy,
      desktopPackages: {
        "node_modules/pinned-pkg": npmEntry("pinned-pkg", "1.0.0", { license: undefined, integrity: "sha512-tampered" }),
        "node_modules/unlisted-pkg": npmEntry("unlisted-pkg", "1.2.3", { license: undefined }),
      },
    });
    const res = runDependenciesCheck({
      rootDir: dir,
      offline: true,
      runCargoMetadata: (manifest) => defaultMetadata(manifest),
      log: () => {},
    });
    assert.equal(res.ok, false);
    assert.ok(res.problems.some((p) => p.includes("pinned-pkg 1.0.0") && p.includes("integrity does not match")));
    assert.ok(res.problems.some((p) => p.includes("unlisted-pkg 1.2.3") && p.includes("no verified offline license entry")));
  });

  test("fails closed on Rust crates from non-official sources, outside paths, or wrong own_license", () => {
    const policy = basePolicy();
    const allowed = new Set(policy.licenses);
    const repoRoot = tempDir();
    const problems = [];
    checkRustMetadata(
      policy,
      allowed,
      "Rust workspace",
      {
        packages: [
          {
            id: "escaped 0.1.0",
            name: "escaped",
            version: "0.1.0",
            source: null,
            manifest_path: path.join(path.dirname(repoRoot), "outside/Cargo.toml"),
            license: "GPL-3.0-only",
          },
          {
            id: "own-bad-lic 0.1.0",
            name: "own-bad-lic",
            version: "0.1.0",
            source: null,
            manifest_path: path.join(repoRoot, "crates/bad/Cargo.toml"),
            license: "MIT",
          },
          {
            id: "git-crate 0.5.0",
            name: "git-crate",
            version: "0.5.0",
            source: "git+https://github.com/example/git-crate#1234",
            manifest_path: "/cargo/git/Cargo.toml",
            license: "MIT",
          },
        ],
        resolve: {
          nodes: [{ id: "escaped 0.1.0" }, { id: "own-bad-lic 0.1.0" }, { id: "git-crate 0.5.0" }],
        },
      },
      { rootDir: repoRoot, problems },
    );
    assert.ok(problems.some((p) => p.includes("escaped") && p.includes("outside the repository")));
    assert.ok(problems.some((p) => p.includes("own-bad-lic") && p.includes("is under MIT")));
    assert.ok(problems.some((p) => p.includes("git-crate 0.5.0") && p.includes("git+https://")));
  });
});

describe("CLI end-to-end exit codes on synthetic temporary fixtures", () => {
  test("fails closed with exit 1 when --root is missing a value, starts with '-', is repeated, or an unknown flag is passed", () => {
    for (const badArgs of [["--root"], ["--root", "--offline"], ["--root", "a", "--root", "b"], ["--unknown-flag"]]) {
      const proc = spawnSync(process.execPath, [SCRIPT, ...badArgs], { encoding: "utf8" });
      assert.equal(proc.status, 1, `expected exit 1 for args ${JSON.stringify(badArgs)}, got ${proc.status}`);
      assert.match(proc.stderr, /dependencies\.mjs:/);
    }
  });

  test("exits 0 when all synthetic workspaces comply", { skip: SKIP_POSIX_SHIM_ON_WIN32 }, () => {
    const { dir, defaultMetadata } = createSyntheticRepo();
    const proc = runCliWithFakeCargo(dir, { "*": defaultMetadata("Cargo.toml") });
    assert.equal(proc.status, 0, `expected exit 0, got ${proc.status}\nstdout:\n${proc.stdout}\nstderr:\n${proc.stderr}`);
    assert.match(proc.stdout, /Every dependency is within the policy\./);
  });

  test("exits 1 and names offending packages for BUSL-1.1, AGPL-3.0-only, and unknown licenses", { skip: SKIP_POSIX_SHIM_ON_WIN32 }, () => {
    const { dir, defaultMetadata } = createSyntheticRepo({
      desktopPackages: {
        "node_modules/busl-pkg": npmEntry("busl-pkg", "1.0.0", { license: "BUSL-1.1" }),
        "node_modules/agpl-pkg": npmEntry("agpl-pkg", "2.0.0", { license: "AGPL-3.0-only" }),
        "node_modules/mystery-pkg": npmEntry("mystery-pkg", "3.0.0", { license: "Proprietary-Custom" }),
      },
    });
    const proc = runCliWithFakeCargo(dir, { "*": defaultMetadata("Cargo.toml") });
    assert.equal(proc.status, 1, `expected exit 1, got ${proc.status}\nstdout:\n${proc.stdout}`);
    assert.match(proc.stdout, /busl-pkg 1\.0\.0 is under BUSL-1\.1/);
    assert.match(proc.stdout, /agpl-pkg 2\.0\.0 is under AGPL-3\.0-only/);
    assert.match(proc.stdout, /mystery-pkg 3\.0\.0 is under Proprietary-Custom/);
  });

  test("real repository npm lockfiles pass offline policy check", () => {
    const problems = [];
    const unchecked = [];
    checkNpmWorkspace(REAL_POLICY, REAL_ALLOWED, "desktop app (JavaScript)", "apps/desktop", {
      rootDir: ROOT,
      offline: true,
      problems,
      unchecked,
    });
    checkNpmWorkspace(REAL_POLICY, REAL_ALLOWED, "browser extension (JavaScript)", "apps/browser-extension", {
      rootDir: ROOT,
      offline: true,
      problems,
      unchecked,
    });
    assert.deepEqual(unchecked, []);
    assert.deepEqual(problems, []);
  });
});
