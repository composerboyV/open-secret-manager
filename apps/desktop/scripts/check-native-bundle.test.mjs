// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
// Verifies that `vite build --mode native` (`npm run build:native`) strips
// browser-preview mock code, fixtures, and `?query` switches from shipped
// production desktop WebView bundles (CWE-489), while keeping `src/bridge.ts`
// free of duplicate Tauri IPC command mappings (single source of truth in
// `src/bridge.native.ts`) and preserving the preview build used by `test:window`.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const desktopDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const viteBin = path.join(desktopDir, "node_modules", "vite", "bin", "vite.js");

function runViteBuild(extraArgs = []) {
  execFileSync(process.execPath, [viteBin, "build", ...extraArgs], {
    cwd: desktopDir,
    stdio: "pipe",
  });
}

function readBuiltJs(outDir) {
  const assetsDir = path.join(outDir, "assets");
  const jsFiles = readdirSync(assetsDir).filter((file) => file.endsWith(".js"));
  assert.ok(jsFiles.length > 0, `expected built JS assets in ${assetsDir}`);
  return jsFiles.map((file) => readFileSync(path.join(assetsDir, file), "utf8")).join("\n");
}

test("src/bridge.ts delegates native Tauri IPC to src/bridge.native.ts without duplicate invoke calls", () => {
  const previewSource = readFileSync(path.join(desktopDir, "src", "bridge.ts"), "utf8");
  assert.equal(previewSource.includes("@tauri-apps/api"), false, "bridge.ts must not import @tauri-apps/api directly");
  assert.equal(/\binvoke\s*\(/.test(previewSource), false, "bridge.ts must not duplicate Tauri invoke() calls");
  assert.ok(previewSource.includes("./bridge.native"), "bridge.ts must delegate native calls to ./bridge.native");
});

test("build:native omits browser preview fixtures and URL query switches from built assets", () => {
  const tempRoot = mkdtempSync(path.join(os.tmpdir(), "osm-native-bundle-"));
  const nativeOutDir = path.join(tempRoot, "native");
  const previewOutDir = path.join(tempRoot, "preview");

  try {
    runViteBuild(["--mode", "native", "--outDir", nativeOutDir]);
    const nativeJs = readBuiltJs(nativeOutDir);

    const forbiddenPreviewMarkers = [
      "preview-conflict-here",
      "northstar-labs",
      "OSM-RK1-PREVIEW-SAMPLE-NOT-A-REAL-KEY",
      "OSM-PAIR1-PREVIEW-SAMPLE-NOT-AN-INVITATION",
      "preview-ssh-sign-1",
      "Sample login ",
      "biometric-invalidated",
      "update-verified",
      "update-homebrew",
      "update-flatpak",
      "id_ed25519_encrypted",
    ];
    for (const marker of forbiddenPreviewMarkers) {
      assert.equal(nativeJs.includes(marker), false, `native production bundle must not contain preview marker: ${marker}`);
    }

    runViteBuild(["--outDir", previewOutDir]);
    const previewJs = readBuiltJs(previewOutDir);
    assert.ok(previewJs.includes("preview-conflict-here"), "standard preview build should still include browser preview fixtures");
    assert.ok(nativeJs.length < previewJs.length, `expected native bundle (${nativeJs.length}) to be smaller than preview bundle (${previewJs.length})`);
  } finally {
    rmSync(tempRoot, { recursive: true, force: true });
  }
});
