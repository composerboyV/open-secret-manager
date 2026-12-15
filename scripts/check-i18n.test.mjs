// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

function readUtf8(relPath) {
  return readFileSync(path.join(root, relPath), "utf8");
}

function listFiles(relDir, ext) {
  const results = [];
  const walk = (dir) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (entry.name === "Generated" || entry.name === "build" || entry.name === "node_modules") continue;
        walk(full);
      } else if (entry.name.endsWith(ext)) {
        results.push(full);
      }
    }
  };
  walk(path.join(root, relDir));
  return results;
}

function bracePlaceholders(str) {
  return [...str.matchAll(/\{([a-zA-Z0-9_]+)\}/g)].map((m) => m[1]).sort();
}

function printfSpecifiers(str) {
  return [...str.matchAll(/%(?:\d+\$)?(?:ll|l|h|hh)?[@duifs]/g)]
    .map((m) => m[0].replace(/^\d+\$/, "").replace(/^%\d+\$/, "%"))
    .sort();
}

function parseStringsFile(relPath) {
  const raw = readUtf8(relPath);
  // Strip /* ... */ block comments
  const cleaned = raw.replace(/\/\*[\s\S]*?\*\//g, "");
  const entries = new Map();
  const duplicates = [];
  const pattern = /"((?:\\.|[^"\\])*)"\s*=\s*"((?:\\.|[^"\\])*)"\s*;/g;
  const unescape = (s) =>
    s
      .replaceAll('\\"', '"')
      .replaceAll("\\n", "\n")
      .replaceAll("\\t", "\t")
      .replaceAll("\\\\", "\\");

  let match;
  while ((match = pattern.exec(cleaned)) !== null) {
    const key = unescape(match[1]);
    const val = unescape(match[2]);
    if (entries.has(key)) duplicates.push(key);
    entries.set(key, val);
  }
  return { entries, duplicates };
}

function parseAndroidStringsXml(relPath) {
  const raw = readUtf8(relPath);
  const entries = new Map();
  for (const match of raw.matchAll(/<string\s+name="([^"]+)"[^>]*>([\s\S]*?)<\/string>/g)) {
    entries.set(match[1], match[2].trim());
  }
  return entries;
}

function parseKotlinKoMap(relPath) {
  const raw = readUtf8(relPath);
  const start = raw.indexOf("internal val KO: Map<String, String> = mapOf(");
  assert.ok(start !== -1, "KO map not found in I18n.kt");
  const body = raw.slice(start);
  const entries = new Map();
  const duplicates = [];
  const unescape = (s) => s.replaceAll('\\"', '"').replaceAll("\\n", "\n").replaceAll("\\\\", "\\");
  for (const match of body.matchAll(/"((?:\\.|[^"\\])*)"\s+to\s+"((?:\\.|[^"\\])*)"/g)) {
    const key = unescape(match[1]);
    const val = unescape(match[2]);
    if (entries.has(key)) duplicates.push(key);
    entries.set(key, val);
  }
  return { entries, duplicates };
}

test("browser extension en and ko message catalogs match", () => {
  const en = JSON.parse(readUtf8("apps/browser-extension/_locales/en/messages.json"));
  const ko = JSON.parse(readUtf8("apps/browser-extension/_locales/ko/messages.json"));
  const enKeys = Object.keys(en).sort();
  const koKeys = Object.keys(ko).sort();
  assert.deepEqual(koKeys, enKeys, "extension locale keys diverged");
  for (const key of enKeys) {
    assert.ok(typeof en[key].message === "string" && en[key].message.trim().length > 0, `empty en key: ${key}`);
    assert.ok(typeof ko[key].message === "string" && ko[key].message.trim().length > 0, `empty ko key: ${key}`);
    const enRefs = [...en[key].message.matchAll(/\$[A-Za-z0-9_]+\$/g)].map((m) => m[0]).sort();
    const koRefs = [...ko[key].message.matchAll(/\$[A-Za-z0-9_]+\$/g)].map((m) => m[0]).sort();
    assert.deepEqual(koRefs, enRefs, `placeholder mismatch for extension key ${key}`);
  }
});

test("desktop Korean catalog has non-empty values and matching placeholders", () => {
  const raw = readUtf8("apps/desktop/src/locales/ko.ts");
  const start = raw.indexOf("export const KO_MESSAGES");
  assert.ok(start !== -1, "KO_MESSAGES not found");
  const body = raw.slice(start);
  let count = 0;
  for (const match of body.matchAll(/"((?:\\.|[^"\\])*)"\s*:\s*"((?:\\.|[^"\\])*)"/g)) {
    count += 1;
    const key = match[1].replaceAll('\\"', '"');
    const val = match[2].replaceAll('\\"', '"');
    assert.ok(val.trim().length > 0, `empty desktop ko value for "${key}"`);
    assert.deepEqual(bracePlaceholders(val), bracePlaceholders(key), `placeholder mismatch in desktop ko for "${key}"`);
  }
  assert.ok(count >= 300, `expected >= 300 desktop translations, got ${count}`);
});

test("Android strings.xml, locales_config.xml, and I18n.kt catalogs are consistent", () => {
  const localesCfg = readUtf8("apps/mobile/android/app/src/main/res/xml/locales_config.xml");
  assert.ok(localesCfg.includes('android:name="en"'), "locales_config.xml missing en");
  assert.ok(localesCfg.includes('android:name="ko"'), "locales_config.xml missing ko");

  const enXml = parseAndroidStringsXml("apps/mobile/android/app/src/main/res/values/strings.xml");
  const koXml = parseAndroidStringsXml("apps/mobile/android/app/src/main/res/values-ko/strings.xml");
  assert.deepEqual([...koXml.keys()].sort(), [...enXml.keys()].sort(), "Android strings.xml keys diverged");
  for (const [k, v] of koXml) {
    assert.ok(v.length > 0, `empty Android values-ko string: ${k}`);
  }

  const { entries: koMap, duplicates } = parseKotlinKoMap(
    "apps/mobile/android/app/src/main/kotlin/org/opensecretmanager/app/I18n.kt",
  );
  assert.deepEqual(duplicates, [], `duplicate keys in Android I18n.kt: ${duplicates.join(", ")}`);
  assert.ok(koMap.size >= 200, `expected >= 200 Android KO entries, got ${koMap.size}`);
  for (const [enText, koText] of koMap) {
    assert.ok(koText.trim().length > 0, `empty Android KO translation for "${enText}"`);
    assert.deepEqual(bracePlaceholders(koText), bracePlaceholders(enText), `placeholder mismatch in Android KO for "${enText}"`);
  }

  // Verify every static tr("...") / trText("...") literal has a Korean entry
  const missing = [];
  const ktFiles = listFiles("apps/mobile/android/app/src/main/kotlin", ".kt");
  for (const file of ktFiles) {
    const src = readFileSync(file, "utf8");
    const callPattern = /\b(?:tr|trText)\(\s*("((?:\\.|[^"\\])*)"(?:\s*\+\s*"((?:\\.|[^"\\])*)")*)/g;
    for (const match of src.matchAll(callPattern)) {
      const parts = [...match[1].matchAll(/"((?:\\.|[^"\\])*)"/g)].map((m) =>
        m[1].replaceAll('\\"', '"').replaceAll("\\n", "\n").replaceAll("\\\\", "\\"),
      );
      const literal = parts.join("");
      if (literal.includes("$")) continue;
      if (!koMap.has(literal)) {
        missing.push(`${path.relative(root, file)}: "${literal}"`);
      }
    }
  }
  assert.deepEqual(missing, [], `missing Android I18n.KO keys:\n${missing.join("\n")}`);
});

test("iOS en.lproj and ko.lproj catalogs match and cover all L(...) calls", () => {
  const pbx = readUtf8("apps/mobile/ios/OpenSecretManager.xcodeproj/project.pbxproj");
  const regionsMatch = pbx.match(/knownRegions\s*=\s*\(([\s\S]*?)\);/);
  assert.ok(regionsMatch, "knownRegions not found in project.pbxproj");
  assert.ok(/\ben\b/.test(regionsMatch[1]), "knownRegions missing en");
  assert.ok(/\bko\b/.test(regionsMatch[1]), "knownRegions missing ko");

  for (const table of ["Localizable.strings", "InfoPlist.strings"]) {
    const en = parseStringsFile(`apps/mobile/ios/Shared/en.lproj/${table}`);
    const ko = parseStringsFile(`apps/mobile/ios/Shared/ko.lproj/${table}`);
    assert.deepEqual(en.duplicates, [], `duplicate keys in en.lproj/${table}: ${en.duplicates.join(", ")}`);
    assert.deepEqual(ko.duplicates, [], `duplicate keys in ko.lproj/${table}: ${ko.duplicates.join(", ")}`);
    assert.deepEqual([...ko.entries.keys()].sort(), [...en.entries.keys()].sort(), `iOS ${table} keys diverged`);
    for (const [key, enVal] of en.entries) {
      const koVal = ko.entries.get(key);
      assert.ok(enVal.trim().length > 0, `empty iOS en ${table} value for "${key}"`);
      assert.ok(koVal && koVal.trim().length > 0, `empty iOS ko ${table} value for "${key}"`);
      assert.deepEqual(
        printfSpecifiers(koVal),
        printfSpecifiers(enVal),
        `format specifier mismatch in iOS ${table} for "${key}"`,
      );
    }
  }

  const enLoc = parseStringsFile("apps/mobile/ios/Shared/en.lproj/Localizable.strings").entries;
  const missing = [];
  for (const dir of ["apps/mobile/ios/App", "apps/mobile/ios/AutoFill", "apps/mobile/ios/Shared"]) {
    for (const file of listFiles(dir, ".swift")) {
      const src = readFileSync(file, "utf8");
      for (const match of src.matchAll(/\bL\(\s*"((?:\\.|[^"\\])*)"/g)) {
        const key = match[1].replaceAll('\\"', '"').replaceAll("\\n", "\n").replaceAll("\\\\", "\\");
        if (!enLoc.has(key)) {
          missing.push(`${path.relative(root, file)}: "${key}"`);
        }
      }
    }
  }
  assert.deepEqual(missing, [], `missing iOS Localizable.strings keys:\n${missing.join("\n")}`);
});
