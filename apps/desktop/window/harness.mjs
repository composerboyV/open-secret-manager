// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
// What the window tests share: the window as `npm run build` made it, served
// from `dist` by a small server of the test's own, and opened in headless
// WebKit, the engine that draws the window on macOS and Linux. Without the
// native shell the window runs as its browser preview (src/bridge.ts), on
// sample data, and its address asks for the states the preview otherwise
// never has: `?rows-changed`, `?rows-unchecked`, `?keystore-refused`, `?control-missing`, `?recovery-key`, `?held`, `?conflict`, `?devices`,
// `?many`, `?backup-due`, `?no-backup`, `?login-fill`, `?card-fill`,
// `?passkey-create`, `?passkey-get`, and, with `?devices`, `?cut-off`.

import { existsSync } from "node:fs";
import { mkdir, readFile } from "node:fs/promises";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { webkit } from "playwright";

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.resolve(here, "../dist");

/** The window's first size and its smallest, as `src-tauri/tauri.conf.json` sets them. */
export const FIRST_SIZE = { width: 1200, height: 760 };
export const SMALLEST_SIZE = { width: 960, height: 680 };

const TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript",
  ".css": "text/css",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
  ".woff2": "font/woff2",
};

async function serve() {
  if (!existsSync(path.join(dist, "index.html"))) throw new Error("build the window first: npm run build");
  const server = http.createServer(async (request, response) => {
    const { pathname } = new URL(request.url, "http://localhost");
    const file = path.join(dist, pathname === "/" ? "index.html" : decodeURIComponent(pathname));
    if (!file.startsWith(dist + path.sep)) {
      response.writeHead(403).end();
      return;
    }
    try {
      const body = await readFile(file);
      response.writeHead(200, { "content-type": TYPES[path.extname(file)] ?? "application/octet-stream" }).end(body);
    } catch {
      response.writeHead(404).end();
    }
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  return {
    origin: `http://127.0.0.1:${server.address().port}`,
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

/** Serves the window and starts WebKit, for one test file. */
export async function start() {
  const served = await serve();
  const browser = await webkit.launch();
  return {
    /**
     * Opens the window at `size`, its address ending in `query`, once its
     * items show. `errors` collects what the page threw.
     */
    async open(query = "", size = FIRST_SIZE) {
      const page = await browser.newPage({ viewport: size });
      const errors = [];
      page.on("pageerror", (error) => errors.push(error.message));
      await page.goto(`${served.origin}/${query}`);
      await page.locator(".entry-row").first().waitFor();
      return { page, errors };
    },
    async stop() {
      await browser.close();
      await served.close();
    },
  };
}

/** The titles of the items the list shows, in its order. */
export async function titles(page) {
  return page.locator(".entry-row strong").allTextContents();
}

/** Where `locator` is drawn: its left, top, right, and bottom edges. */
export async function edges(locator) {
  const box = await locator.boundingBox();
  if (!box) throw new Error("not drawn");
  return { left: box.x, top: box.y, right: box.x + box.width, bottom: box.y + box.height };
}

/** Whether the page can be scrolled sideways, which the window never should be. */
export async function scrollsSideways(page) {
  return page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth);
}

/**
 * Checks each visible container matching `selectors` for unexpected horizontal
 * overflow (`scrollWidth > clientWidth + 1`). Returns an empty array when clean.
 */
export async function containerHorizontalOverflows(page, selectors) {
  return page.evaluate((list) => {
    const violations = [];
    for (const selector of list) {
      for (const el of document.querySelectorAll(selector)) {
        const rect = el.getBoundingClientRect();
        if (rect.width === 0 || rect.height === 0) continue;
        if (el.scrollWidth > el.clientWidth + 1) {
          violations.push({
            selector,
            scrollWidth: Math.round(el.scrollWidth),
            clientWidth: Math.round(el.clientWidth),
          });
        }
      }
    }
    return violations;
  }, selectors);
}

/**
 * Checks every visible control matching `controlSelector` inside `containerSelector`
 * for clipping outside its container or overlapping another sibling control.
 */
export async function controlLayoutIssues(page, containerSelector, controlSelector = "button, a, input, select") {
  return page.evaluate(([containerSel, ctrlSel]) => {
    const issues = [];
    const containers = document.querySelectorAll(containerSel);
    for (const container of containers) {
      const box = container.getBoundingClientRect();
      if (box.width === 0 || box.height === 0) continue;
      const boxes = [];
      for (const el of container.querySelectorAll(ctrlSel)) {
        const style = window.getComputedStyle(el);
        if (style.display === "none" || style.visibility === "hidden") continue;
        const rect = el.getBoundingClientRect();
        if (rect.width === 0 || rect.height === 0) continue;
        const label = (el.getAttribute("aria-label") || el.getAttribute("title") || el.textContent || el.tagName).trim().slice(0, 40);
        if (rect.left < box.left - 1 || rect.right > box.right + 1 || rect.top < box.top - 1 || rect.bottom > box.bottom + 1) {
          issues.push(`${containerSel}: "${label}" clips outside container (${Math.round(rect.left)},${Math.round(rect.top)}..${Math.round(rect.right)},${Math.round(rect.bottom)} vs ${Math.round(box.left)},${Math.round(box.top)}..${Math.round(box.right)},${Math.round(box.bottom)})`);
        }
        boxes.push({ label, rect });
      }
      for (let i = 0; i < boxes.length; i += 1) {
        for (let j = i + 1; j < boxes.length; j += 1) {
          const a = boxes[i].rect;
          const b = boxes[j].rect;
          const overlapW = Math.min(a.right, b.right) - Math.max(a.left, b.left);
          const overlapH = Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top);
          if (overlapW > 1 && overlapH > 1) {
            issues.push(`${containerSel}: "${boxes[i].label}" overlaps "${boxes[j].label}" by ${Math.round(overlapW)}×${Math.round(overlapH)}px`);
          }
        }
      }
    }
    return issues;
  }, [containerSelector, controlSelector]);
}

/**
 * Optionally saves a PNG screenshot when `OSM_FAILURE_SCREENSHOT_DIR` is set
 * (e.g., in CI on test failure) to speed up debugging without adding dependencies.
 */
export async function captureFailureScreenshot(page, name) {
  const dir = process.env.OSM_FAILURE_SCREENSHOT_DIR;
  if (!dir) return;
  try {
    await mkdir(dir, { recursive: true });
    const safe = name.replace(/[^a-zA-Z0-9._-]+/g, "-").slice(0, 120);
    await page.screenshot({ path: path.join(dir, `${safe}.png`), fullPage: false });
  } catch {
    // Best-effort diagnostics only.
  }
}
