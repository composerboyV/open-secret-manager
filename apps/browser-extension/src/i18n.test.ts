// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { msg } from "./i18n.ts";

const here = path.dirname(fileURLToPath(import.meta.url));
type Catalog = Record<string, { message: string }>;

function loadCatalog(locale: string): Catalog {
  return JSON.parse(readFileSync(path.resolve(here, `../_locales/${locale}/messages.json`), "utf8")) as Catalog;
}

test("extension en and ko locale catalogs have identical keys and matching placeholders", () => {
  const en = loadCatalog("en");
  const ko = loadCatalog("ko");
  assert.deepEqual(Object.keys(ko).sort(), Object.keys(en).sort());
  for (const [key, entry] of Object.entries(en)) {
    assert.ok(entry.message.trim().length > 0, `empty en message: ${key}`);
    assert.ok(ko[key].message.trim().length > 0, `empty ko message: ${key}`);
    const enSlots = (entry.message.match(/\$\d+/g) ?? []).sort();
    const koSlots = (ko[key].message.match(/\$\d+/g) ?? []).sort();
    assert.deepEqual(koSlots, enSlots, `placeholder mismatch for ${key}`);
  }
});

test("msg falls back cleanly with substitutions outside browser runtime", () => {
  assert.equal(msg("statusFilledLogin", "Filled the $1. The form was not submitted.", "user name and password"), "Filled the user name and password. The form was not submitted.");
});
