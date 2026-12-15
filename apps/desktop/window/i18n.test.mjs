// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
import assert from "node:assert/strict";
import { after, before, test } from "node:test";
import { KO_MESSAGES } from "../src/locales/ko.ts";
import { edges, scrollsSideways, SMALLEST_SIZE, start } from "./harness.mjs";

test("desktop Korean catalog has non-empty translations and matching placeholders for every key", () => {
  const entries = Object.entries(KO_MESSAGES);
  assert.ok(entries.length >= 250, `expected comprehensive catalog, found ${entries.length} keys`);
  for (const [en, ko] of entries) {
    assert.ok(ko.trim().length > 0, `empty Korean translation for: ${en}`);
    const enVars = [...en.matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort();
    const koVars = [...ko.matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort();
    assert.deepEqual(koVars, enVars, `placeholder mismatch for "${en}" -> "${ko}"`);
  }
});

let window;
before(async () => {
  window = await start();
});
after(async () => {
  await window?.stop();
});

test("Settings switches between English and Korean, persists across reload, and fits at smallest size", async () => {
  const { page, errors } = await window.open("", SMALLEST_SIZE);
  assert.equal(await page.evaluate(() => document.documentElement.lang), "en");
  await page.getByRole("button", { name: /Settings/ }).click();
  const settings = page.locator(".workspace-view[data-view='settings']");
  await settings.waitFor();
  await settings.getByLabel("Language").selectOption("ko");

  assert.equal(await page.evaluate(() => document.documentElement.lang), "ko");
  await settings.getByRole("heading", { name: "이 컴퓨터 설정" }).waitFor();
  const drawnSettings = await edges(settings);
  assert.ok(drawnSettings.left >= 0 && drawnSettings.top >= 0 && drawnSettings.right <= SMALLEST_SIZE.width && drawnSettings.bottom <= SMALLEST_SIZE.height, "Korean Settings view outside window");
  assert.equal(await scrollsSideways(page), false, "Korean Settings scrolls sideways");
  await settings.getByRole("button", { name: "닫기" }).click();
  await settings.waitFor({ state: "detached" });

  await page.getByRole("button", { name: /모든 항목/ }).waitFor();
  await page.getByRole("button", { name: /새 항목/ }).click();
  const inlineEditor = page.locator(".inline-editor");
  await inlineEditor.getByRole("heading", { name: "새 항목 만들기" }).waitFor();
  assert.equal(await scrollsSideways(page), false, "Korean New item inline editor scrolls sideways");
  await inlineEditor.getByRole("button", { name: "닫기" }).click();
  await inlineEditor.waitFor({ state: "detached" });

  const dialog = page.locator(".generator-modal");
  await page.getByRole("button", { name: /생성기/ }).click();
  await dialog.getByRole("heading", { name: "비밀번호 생성기" }).waitFor();
  assert.equal(await scrollsSideways(page), false, "Korean Generator dialog scrolls sideways");
  await dialog.getByRole("button", { name: "닫기" }).click();
  await dialog.waitFor({ state: "detached" });

  // Preference persists across reload.
  await page.reload();
  await page.locator(".entry-row").first().waitFor();
  assert.equal(await page.evaluate(() => document.documentElement.lang), "ko");
  await page.getByRole("button", { name: /설정/ }).click();
  await settings.waitFor();
  await settings.getByLabel("언어").selectOption("en");
  assert.equal(await page.evaluate(() => document.documentElement.lang), "en");
  await settings.getByRole("heading", { name: "On this computer" }).waitFor();
  assert.deepEqual(errors, []);
  await page.close();
});

test("?lang=ko query parameter renders Korean immediately without prior preference", async () => {
  const { page, errors } = await window.open("?lang=ko", SMALLEST_SIZE);
  assert.equal(await page.evaluate(() => document.documentElement.lang), "ko");
  await page.getByRole("button", { name: /모든 항목/ }).waitFor();
  await page.getByLabel("볼트 검색").waitFor();
  assert.equal(await scrollsSideways(page), false);
  assert.deepEqual(errors, []);
  await page.close();
});
