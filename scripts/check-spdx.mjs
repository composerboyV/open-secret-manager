#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
// Verifies that every first-party source file carries both the project's
// per-file copyright notice (`SPDX-FileCopyrightText`) and license header
// (`SPDX-License-Identifier: GPL-3.0-only`) (OpenSSF Gold criteria
// `copyright_per_file` and `license_per_file`).
// Run `node scripts/check-spdx.mjs --fix` to insert missing headers.

import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const fix = process.argv.includes("--fix");

const EXPECTED_COPYRIGHT = "SPDX-FileCopyrightText: 2026 Open Secret Manager contributors";
const EXPECTED_LICENSE = "SPDX-License-Identifier: GPL-3.0-only";
const EXT_COMMENT = new Map([
  [".rs", "//"],
  [".ts", "//"],
  [".tsx", "//"],
  [".mjs", "//"],
  [".kt", "//"],
  [".swift", "//"],
  [".sh", "#"],
]);

const SKIP_DIRS = new Set([
  ".git",
  ".gradle",
  "DerivedData",
  "Generated",
  "artifacts",
  "build",
  "corpus",
  "dist",
  "gen",
  "node_modules",
  "pkg",
  "seeds",
  "target",
]);

const SKIP_FILES = new Set([
  "osm_mobile.kt",
  "OSMVault.swift",
]);

function walk(dir, out = []) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      if (SKIP_DIRS.has(entry.name)) continue;
      walk(path.join(dir, entry.name), out);
    } else if (entry.isFile()) {
      if (SKIP_FILES.has(entry.name)) continue;
      const ext = path.extname(entry.name);
      if (EXT_COMMENT.has(ext)) {
        out.push(path.join(dir, entry.name));
      }
    }
  }
  return out;
}

const files = walk(root).sort();
const missingCopyright = [];
const missingLicense = [];
let fixed = 0;

for (const file of files) {
  const ext = path.extname(file);
  const prefix = EXT_COMMENT.get(ext);
  const raw = readFileSync(file, "utf8");
  const lines = raw.split(/\r?\n/);
  const head = lines.slice(0, 6);
  const hasCopyright = head.some((line) => line.includes("SPDX-FileCopyrightText:"));
  const hasLicense = head.some((line) => line.includes(EXPECTED_LICENSE));
  if (hasCopyright && hasLicense) {
    continue;
  }
  const rel = path.relative(root, file);
  if (!fix) {
    if (!hasCopyright) missingCopyright.push(rel);
    if (!hasLicense) missingLicense.push(rel);
    continue;
  }
  const eol = raw.includes("\r\n") ? "\r\n" : "\n";
  const toInsert = [];
  if (!hasCopyright) toInsert.push(`${prefix} ${EXPECTED_COPYRIGHT}`);
  if (!hasLicense) toInsert.push(`${prefix} ${EXPECTED_LICENSE}`);
  const headerBlock = toInsert.join(eol);
  let updated;
  if (lines[0].startsWith("#!")) {
    const rest = raw.slice(lines[0].length);
    const afterEol = rest.startsWith("\r\n") ? rest.slice(2) : rest.startsWith("\n") ? rest.slice(1) : rest;
    updated = `${lines[0]}${eol}${headerBlock}${eol}${afterEol}`;
  } else {
    updated = `${headerBlock}${eol}${raw}`;
  }
  writeFileSync(file, updated, "utf8");
  fixed += 1;
}

if (fix) {
  console.log(`Added missing SPDX headers to ${fixed} files (${files.length} checked).`);
} else if (missingCopyright.length > 0 || missingLicense.length > 0) {
  if (missingCopyright.length > 0) {
    console.error(`Missing 'SPDX-FileCopyrightText:' in ${missingCopyright.length} file(s):`);
    for (const rel of missingCopyright) {
      console.error(`  ${rel}`);
    }
  }
  if (missingLicense.length > 0) {
    console.error(`Missing '${EXPECTED_LICENSE}' in ${missingLicense.length} file(s):`);
    for (const rel of missingLicense) {
      console.error(`  ${rel}`);
    }
  }
  console.error("Run 'node scripts/check-spdx.mjs --fix' to add them.");
  process.exit(1);
} else {
  console.log(`SPDX copyright and license headers verified across ${files.length} source files.`);
}
