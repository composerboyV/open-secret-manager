// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
// Draws the app's Icon D mark (sculpted matte terracotta ceramic tray +
// 45-degree glossy-satin porcelain-white key) in every size and shape the
// apps and stores take, and writes each where its build takes it:
//
//   packaging/icon/                    the drawings, as SVG
//   apps/desktop/src-tauri/icons/      the desktop app: macOS .icns, Windows .ico, Linux PNGs
//   apps/desktop/src/BrandMark.tsx     the mark in the desktop window
//   apps/browser-extension/icons/      the extension, 16 to 128 px
//   apps/browser-extension/store/      the Chrome Web Store's icon and tile
//   apps/mobile/android/.../res/       Android: the adaptive icon (vector
//                                      drawables), and PNGs where it is not used
//   apps/mobile/ios/.../AppIcon.appiconset/icon-1024.png
//   fastlane/metadata/android/en-US/images/icon.png  F-Droid's listing
//
//   node scripts/icons.mjs
//
// Needs Playwright (Chromium from apps/browser-extension or WebKit from
// apps/desktop) to draw the PNGs, and macOS's iconutil for the .icns.
import { execFileSync } from "node:child_process";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { crc32, deflateSync } from "node:zlib";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const at = (relative) => path.join(root, relative);

// Icon D palette — Kiln-Fired Matte Terracotta Clay & Glazed White Porcelain.
const TERRACOTTA = "#C36849";
const TERRACOTTA_LIGHT = "#D57D5E";
const TERRACOTTA_DEEP = "#A54E32";
const TERRACOTTA_SHADOW = "#7C331C";
const PORCELAIN_TOP = "#FFFFFF";
const PORCELAIN_MID = "#F7F5F0";
const PORCELAIN_SHADE = "#E5E0D7";
const OBSIDIAN = "#141417";
const GALLERY_INK = "#F4F2EE";

// Minimalist geometric key on a 2048x2048 canvas before -45deg rotation,
// optically centered inside the recessed terracotta ceramic dish.
// Coordinates lie along the horizontal X axis: circular bow on left, smooth
// cylindrical shaft, two rounded minimalist teeth on the lower-right side.
function keyGeometry(level = "full") {
  const isTiny = level === "tiny";
  const isSmall = level === "small";
  // Generous bold silhouette matching Icon D (~70% of tray diagonal).
  const scale = isTiny ? 1.32 : isSmall ? 1.24 : 1.18;
  const cx = 1024;
  const cy = 1024;
  const transform = `translate(${cx + 28} ${cy - 8}) rotate(-45) scale(${scale}) translate(${-cx - 10} ${-cy - 28})`;
  const keyHole = "M690 906 A118 118 0 1 0 690 1142 A118 118 0 1 0 690 906 Z";
  const bowOuter = "M690 778 A246 246 0 1 1 690 1270 A246 246 0 1 1 690 778 Z";
  return { transform, keyHole, bowOuter };
}

function keyDefs(prefix, level) {
  const blur = level === "tiny" ? 26 : 38;
  return `<defs>`
    + `<linearGradient id="${prefix}rim" x1="12%" y1="6%" x2="88%" y2="94%">`
    + `<stop offset="0%" stop-color="${TERRACOTTA_LIGHT}"/>`
    + `<stop offset="52%" stop-color="${TERRACOTTA}"/>`
    + `<stop offset="100%" stop-color="${TERRACOTTA_DEEP}"/>`
    + `</linearGradient>`
    + `<linearGradient id="${prefix}dish" x1="16%" y1="12%" x2="86%" y2="90%">`
    + `<stop offset="0%" stop-color="#AF573A"/>`
    + `<stop offset="48%" stop-color="${TERRACOTTA}"/>`
    + `<stop offset="100%" stop-color="#D17758"/>`
    + `</linearGradient>`
    + `<linearGradient id="${prefix}rimlit" x1="10%" y1="8%" x2="90%" y2="92%">`
    + `<stop offset="0%" stop-color="#F2AC92" stop-opacity="0.62"/>`
    + `<stop offset="48%" stop-color="#C36849" stop-opacity="0"/>`
    + `<stop offset="100%" stop-color="${TERRACOTTA_SHADOW}" stop-opacity="0.52"/>`
    + `</linearGradient>`
    + `<linearGradient id="${prefix}porc" gradientUnits="userSpaceOnUse" x1="560" y1="820" x2="1480" y2="1280">`
    + `<stop offset="0%" stop-color="${PORCELAIN_TOP}"/>`
    + `<stop offset="56%" stop-color="${PORCELAIN_MID}"/>`
    + `<stop offset="100%" stop-color="${PORCELAIN_SHADE}"/>`
    + `</linearGradient>`
    + `<linearGradient id="${prefix}spec" x1="0%" y1="0%" x2="0%" y2="100%">`
    + `<stop offset="0%" stop-color="#FFFFFF" stop-opacity="0.88"/>`
    + `<stop offset="100%" stop-color="#FFFFFF" stop-opacity="0"/>`
    + `</linearGradient>`
    + `<filter id="${prefix}keysh" x="-25%" y="-25%" width="150%" height="150%">`
    + `<feDropShadow dx="18" dy="36" stdDeviation="${blur}" flood-color="#5B1F0D" flood-opacity="0.34"/>`
    + `<feDropShadow dx="4" dy="10" stdDeviation="10" flood-color="#4A1708" flood-opacity="0.22"/>`
    + `</filter>`
    + `<mask id="${prefix}hole">`
    + `<rect width="2048" height="2048" fill="#FFFFFF"/>`
    + `<circle cx="690" cy="1024" r="118" fill="#000000"/>`
    + `</mask>`
    + `</defs>`;
}

/** Draws the recessed terracotta dish interior + glossy-satin 45deg porcelain key. */
function trayAndKey(prefix, level = "full", { fullBleed = false } = {}) {
  const { transform } = keyGeometry(level);
  const dishInset = fullBleed ? 128 : 112;
  const dishSize = 2048 - dishInset * 2;
  const dishRx = fullBleed ? 330 : 356;

  // Sculpted concave tray inner rim & dish surface
  const trayBody = level === "tiny"
    ? `<rect x="0" y="0" width="2048" height="2048" ${fullBleed ? "" : 'rx="460" '}fill="url(#${prefix}rim)"/>`
    : `<rect x="0" y="0" width="2048" height="2048" ${fullBleed ? "" : 'rx="460" '}fill="url(#${prefix}rim)"/>`
      + `<rect x="${dishInset}" y="${dishInset}" width="${dishSize}" height="${dishSize}" rx="${dishRx}" fill="url(#${prefix}dish)"/>`
      + `<rect x="${dishInset}" y="${dishInset}" width="${dishSize}" height="${dishSize}" rx="${dishRx}" fill="none" stroke="url(#${prefix}rimlit)" stroke-width="26"/>`
      + `<rect x="${dishInset + 16}" y="${dishInset + 16}" width="${dishSize - 32}" height="${dishSize - 32}" rx="${dishRx - 14}" fill="none" stroke="${TERRACOTTA_SHADOW}" stroke-opacity="0.24" stroke-width="14"/>`;

  // Sculpted porcelain key (with bow hole punched cleanly via mask so the terracotta dish shows through)
  const keyLayer = `<g transform="${transform}" filter="url(#${prefix}keysh)">`
    + `<g mask="url(#${prefix}hole)">`
    + `<circle cx="690" cy="1024" r="246" fill="url(#${prefix}porc)"/>`
    + `<rect x="854" y="952" width="698" height="144" rx="72" fill="url(#${prefix}porc)"/>`
    + `<rect x="1372" y="1028" width="128" height="222" rx="40" fill="url(#${prefix}porc)"/>`
    + `<rect x="1194" y="1028" width="118" height="168" rx="38" fill="url(#${prefix}porc)"/>`
    + (level === "tiny" ? "" : (
      `<rect x="884" y="968" width="632" height="44" rx="22" fill="url(#${prefix}spec)"/>`
      + `<path d="M510 924 A204 204 0 0 1 834 868" fill="none" stroke="#FFFFFF" stroke-opacity="0.72" stroke-width="26" stroke-linecap="round"/>`
    ))
    + `</g>`
    + (level === "tiny" ? "" : `<circle cx="690" cy="1024" r="118" fill="none" stroke="#C5BEB2" stroke-opacity="0.55" stroke-width="10"/>`)
    + `</g>`;

  return keyDefs(prefix, level) + trayBody + keyLayer;
}

const svg = (viewBox, body) => `<svg xmlns="http://www.w3.org/2000/svg" viewBox="${viewBox}">${body}</svg>\n`;
/** Full bleed, for systems that round the corners themselves (iOS). */
const square = (level) => svg("0 0 2048 2048", trayAndKey("osmsq_", level, { fullBleed: true }));
/** A rounded squircle filling the canvas: the extension, Linux, F-Droid, the window. */
const rounded = (level, prefix = "osm_") => svg("0 0 2048 2048", trayAndKey(prefix, level, { fullBleed: false }));
/** macOS's shape: a rounded square of 824 in 1024, with its studio shadow; macOS does not round icons. */
const macos = (level) => svg("0 0 1024 1024",
  `<defs><filter id="osmmac_sh" x="-20%" y="-20%" width="140%" height="140%"><feDropShadow dx="0" dy="14" stdDeviation="16" flood-color="#3A160A" flood-opacity="0.28"/><feDropShadow dx="0" dy="4" stdDeviation="5" flood-color="#000000" flood-opacity="0.16"/></filter></defs>`
  + `<g filter="url(#osmmac_sh)" transform="translate(100 100) scale(${824 / 2048})">${trayAndKey("osmmac_", level, { fullBleed: false })}</g>`);
/** The level of detail for an icon of `pixels` across. */
const detail = (pixels) => (pixels <= 16 ? "tiny" : pixels <= 40 ? "small" : "full");

/** A PNG of RGBA pixels, with or without its alpha channel. */
function png(width, height, rgba, alpha = true) {
  const channels = alpha ? 4 : 3;
  const line = width * channels + 1;
  const raw = Buffer.alloc(line * height);
  for (let y = 0; y < height; y++) {
    for (let x = 0; x < width; x++) {
      const from = (y * width + x) * 4;
      const to = y * line + 1 + x * channels;
      for (let c = 0; c < channels; c++) raw[to + c] = rgba[from + c];
    }
  }
  const chunk = (type, data) => {
    const body = Buffer.concat([Buffer.from(type, "latin1"), data]);
    const length = Buffer.alloc(4);
    length.writeUInt32BE(data.length);
    const crc = Buffer.alloc(4);
    crc.writeUInt32BE(crc32(body) >>> 0);
    return Buffer.concat([length, body, crc]);
  };
  const header = Buffer.alloc(13);
  header.writeUInt32BE(width, 0);
  header.writeUInt32BE(height, 4);
  header[8] = 8;
  header[9] = alpha ? 6 : 2;
  return Buffer.concat([
    Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]),
    chunk("IHDR", header),
    chunk("IDAT", deflateSync(raw, { level: 9 })),
    chunk("IEND", Buffer.alloc(0)),
  ]);
}

async function launchBrowser() {
  try {
    const { chromium } = await import(path.join(root, "apps/browser-extension/node_modules/playwright/index.mjs"));
    return await chromium.launch();
  } catch {
    const { webkit } = await import(path.join(root, "apps/desktop/node_modules/playwright/index.mjs"));
    return await webkit.launch();
  }
}

const browser = await launchBrowser();
const page = await browser.newPage();
/** Draws an SVG at width x height (centered at `inset` from each edge, if given) and writes it as a PNG. */
async function draw(file, drawing, width, height = width, { alpha = true, inset = 0 } = {}) {
  const pixels = await page.evaluate(async ({ drawing, width, height, inset }) => {
    const image = new Image();
    image.src = `data:image/svg+xml;base64,${btoa(drawing)}`;
    await image.decode();
    const canvas = document.createElement("canvas");
    canvas.width = width;
    canvas.height = height;
    const context = canvas.getContext("2d");
    context.drawImage(image, inset, inset, width - 2 * inset, height - 2 * inset);
    return Array.from(context.getImageData(0, 0, width, height).data);
  }, { drawing, width, height, inset });
  await mkdir(path.dirname(file), { recursive: true });
  await writeFile(file, png(width, height, pixels, alpha));
}

try {
  // The drawings.
  await mkdir(at("packaging/icon"), { recursive: true });
  for (const [name, text] of [["icon.svg", rounded("full")], ["icon-small.svg", rounded("small")], ["icon-tiny.svg", rounded("tiny")], ["icon-square.svg", square("full")], ["icon-macos.svg", macos("full")]]) {
    await writeFile(at(`packaging/icon/${name}`), text);
  }

  // The desktop app: macOS takes the .icns, a Linux package the PNGs.
  const iconset = await mkdtemp(path.join(tmpdir(), "osm-icon-"));
  const set = path.join(iconset, "icon.iconset");
  for (const size of [16, 32, 128, 256, 512]) {
    await draw(path.join(set, `icon_${size}x${size}.png`), macos(detail(size)), size);
    await draw(path.join(set, `icon_${size}x${size}@2x.png`), macos(detail(size * 2)), size * 2);
  }
  execFileSync("iconutil", ["-c", "icns", set, "-o", at("apps/desktop/src-tauri/icons/icon.icns")]);
  await rm(iconset, { recursive: true, force: true });
  await draw(at("apps/desktop/src-tauri/icons/32x32.png"), rounded(detail(32)), 32);
  await draw(at("apps/desktop/src-tauri/icons/128x128.png"), rounded("full"), 128);
  await draw(at("apps/desktop/src-tauri/icons/128x128@2x.png"), rounded("full"), 256);
  await draw(at("apps/desktop/src-tauri/icons/icon.png"), rounded("full"), 512);

  // Windows takes one .ico with the sizes in it, each as a PNG.
  // 32 first: Tauri takes the first as the window's own icon on Windows.
  const sizes = [32, 16, 48, 64, 128, 256];
  const images = [];
  for (const size of sizes) {
    const file = path.join(tmpdir(), `osm-ico-${process.pid}-${size}.png`);
    await draw(file, rounded(detail(size)), size);
    images.push(await readFile(file));
    await rm(file, { force: true });
  }
  const header = Buffer.alloc(6 + 16 * sizes.length);
  header.writeUInt16LE(1, 2);
  header.writeUInt16LE(sizes.length, 4);
  let offset = header.length;
  sizes.forEach((size, i) => {
    const entry = 6 + 16 * i;
    header[entry] = size === 256 ? 0 : size;
    header[entry + 1] = size === 256 ? 0 : size;
    header.writeUInt16LE(1, entry + 4);
    header.writeUInt16LE(32, entry + 6);
    header.writeUInt32LE(images[i].length, entry + 8);
    header.writeUInt32LE(offset, entry + 12);
    offset += images[i].length;
  });
  await writeFile(at("apps/desktop/src-tauri/icons/icon.ico"), Buffer.concat([header, ...images]));

  // The mark in the desktop window's sidebar, as inline JSX markup: the window's
  // strict CSP loads no image from a data: address.
  const jsx = rounded("small", "osmbm_").trim()
    .replace(/<svg xmlns="[^"]+" /, "<svg ")
    .replace(/ (stroke-width|stroke-linejoin|stroke-linecap|stroke-opacity|stop-color|stop-opacity|flood-color|flood-opacity|fill-rule)=/g, (_, name) => ` ${name.replace(/-(\w)/g, (__, c) => c.toUpperCase())}=`);
  await writeFile(at("apps/desktop/src/BrandMark.tsx"),
    `// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors\n`
    + `// SPDX-License-Identifier: GPL-3.0-only\n`
    + `// The app's mark, drawn by scripts/icons.mjs: change it there.\n`
    + `export function BrandMark({ size }: { size: number }) {\n`
    + `  return (\n    ${jsx.replace("<svg ", `<svg aria-hidden="true" width={size} height={size} `)}\n  );\n}\n`);

  // The browser extension, and the Chrome Web Store's icon (96 px in 128,
  // as the store asks) and promotional tile.
  for (const size of [16, 32, 48, 128]) {
    await draw(at(`apps/browser-extension/icons/icon-${size}.png`), rounded(detail(size)), size);
  }
  await draw(at("apps/browser-extension/store/icon-store-128.png"), rounded("full"), 128, 128, { inset: 16 });
  const tile = await browser.newPage({ viewport: { width: 440, height: 280 }, deviceScaleFactor: 1 });
  await tile.setContent(`<style>
    html,body{margin:0;width:440px;height:280px;background:${OBSIDIAN};font-family:-apple-system,"SF Pro Display","Helvetica Neue",Helvetica,Arial,sans-serif;color:${GALLERY_INK}}
    .wrap{display:flex;align-items:center;gap:24px;padding:0 34px;height:280px;box-sizing:border-box}
    svg{width:112px;height:112px;flex:none;filter:drop-shadow(0 10px 20px rgba(0,0,0,0.45))}
    h1{margin:0 0 10px;font-size:26px;line-height:1.12;font-weight:700;letter-spacing:-0.4px;text-wrap:balance}
    p{margin:0;font-size:14.5px;line-height:1.48;color:#E69B80;text-wrap:balance}
  </style><div class="wrap">${rounded("full", "osmtile_")}<div><h1>Open Secret Manager</h1><p>Fill logins, cards, and passkeys from your own devices. No account, no server.</p></div></div>`);
  await tile.screenshot({ path: at("apps/browser-extension/store/promo-tile-440x280.jpg"), type: "jpeg", quality: 92 });
  await tile.close();

  // Android's adaptive icon: the porcelain key as a vector over the matte
  // terracotta background, inside the 66 dp safe circle of the 108 dp layer;
  // plus a single-color monochrome silhouette for Android 13+ themed icons.
  const res = "apps/mobile/android/app/src/main/res";
  const androidKeyPath = [
    // Bow outer ring (evenOdd cutout with inner hole)
    "M690,778 A246,246 0 1,1 690,1270 A246,246 0 1,1 690,778 Z",
    "M690,906 A118,118 0 1,0 690,1142 A118,118 0 1,0 690,906 Z",
  ].join(" ");
  const androidShaftPath = [
    // Rounded shaft x=854..1552, y=952..1096 (r=72)
    "M926,952 L1480,952 A72,72 0 0,1 1480,1096 L926,1096 A72,72 0 0,1 926,952 Z",
    // Outer bit x=1372..1500, y=1028..1250 (r=38)
    "M1410,1028 L1462,1028 A38,38 0 0,1 1500,1066 L1500,1212 A38,38 0 0,1 1462,1250 L1410,1250 A38,38 0 0,1 1372,1212 L1372,1066 A38,38 0 0,1 1410,1028 Z",
    // Inner bit x=1194..1312, y=1028..1196 (r=36)
    "M1230,1028 L1276,1028 A36,36 0 0,1 1312,1064 L1312,1160 A36,36 0 0,1 1276,1196 L1230,1196 A36,36 0 0,1 1194,1160 L1194,1064 A36,36 0 0,1 1230,1028 Z",
  ].join(" ");
  const scale = 0.036;
  const androidVector = (body) => `<?xml version="1.0" encoding="utf-8"?>
<!-- Drawn by scripts/icons.mjs: change it there. -->
<vector xmlns:android="http://schemas.android.com/apk/res/android"
    android:width="108dp"
    android:height="108dp"
    android:viewportWidth="108"
    android:viewportHeight="108">
    <group android:translateX="54.5" android:translateY="53.4" android:rotation="-45" android:scaleX="${scale}" android:scaleY="${scale}">
        <group android:translateX="-1062" android:translateY="-1050">
${body}
        </group>
    </group>
</vector>
`;
  await mkdir(at(`${res}/drawable`), { recursive: true });
  await mkdir(at(`${res}/mipmap-anydpi-v26`), { recursive: true });
  await writeFile(at(`${res}/drawable/ic_launcher_foreground.xml`), androidVector([
    `            <path android:fillColor="${PORCELAIN_MID}" android:fillType="evenOdd" android:pathData="${androidKeyPath}" />`,
    `            <path android:fillColor="${PORCELAIN_MID}" android:pathData="${androidShaftPath}" />`,
  ].join("\n")));
  await writeFile(at(`${res}/drawable/ic_launcher_monochrome.xml`), androidVector([
    `            <path android:fillColor="#FFFFFFFF" android:fillType="evenOdd" android:pathData="${androidKeyPath}" />`,
    `            <path android:fillColor="#FFFFFFFF" android:pathData="${androidShaftPath}" />`,
  ].join("\n")));
  await writeFile(at(`${res}/values/ic_launcher_background.xml`), `<?xml version="1.0" encoding="utf-8"?>
<!-- The adaptive icon's background, from scripts/icons.mjs. -->
<resources>
    <color name="ic_launcher_background">${TERRACOTTA}</color>
</resources>
`);
  await writeFile(at(`${res}/mipmap-anydpi-v26/ic_launcher.xml`), `<?xml version="1.0" encoding="utf-8"?>
<!-- From scripts/icons.mjs. -->
<adaptive-icon xmlns:android="http://schemas.android.com/apk/res/android">
    <background android:drawable="@color/ic_launcher_background" />
    <foreground android:drawable="@drawable/ic_launcher_foreground" />
    <monochrome android:drawable="@drawable/ic_launcher_monochrome" />
</adaptive-icon>
`);

  // Android: where its adaptive icon is not used, the PNGs.
  for (const [density, size] of [["mdpi", 48], ["hdpi", 72], ["xhdpi", 96], ["xxhdpi", 144], ["xxxhdpi", 192]]) {
    await draw(at(`apps/mobile/android/app/src/main/res/mipmap-${density}/ic_launcher.png`), rounded("full"), size);
  }
  // iOS rounds the corners itself, and takes no alpha channel.
  await draw(at("apps/mobile/ios/App/Assets.xcassets/AppIcon.appiconset/icon-1024.png"), square("full"), 1024, 1024, { alpha: false });
  // F-Droid's listing.
  await draw(at("fastlane/metadata/android/en-US/images/icon.png"), rounded("full"), 512);
} finally {
  await browser.close();
}
console.log("icons drawn");
