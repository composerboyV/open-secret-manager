// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
// Zero-dependency static site builder for GitHub Pages (`docs/articles/*.md`).
// Generates pure HTML + CSS (zero external fonts, zero JS, zero tracking)
// styled with Open Secret Manager's Warm Paper / Warm Obsidian palettes.

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const REPO_URL = "https://github.com/tksuns12/open-secret-manager";
const SITE_ORIGIN = "https://tksuns12.github.io/open-secret-manager";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const ARTICLES_DIR = path.join(ROOT, "docs", "articles");
const OUT_DIR = path.join(ROOT, "dist-pages");

function escapeHtml(text) {
  return text
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function resolveLink(href, sourceFile) {
  if (/^https?:\/\//.test(href) || href.startsWith("#") || href.startsWith("mailto:")) {
    return href;
  }
  const [relPath, hash] = href.split("#");
  const abs = path.resolve(path.dirname(sourceFile), relPath);
  const repoRel = path.relative(ROOT, abs).split(path.sep).join("/");
  if (repoRel.startsWith("..")) {
    return href;
  }
  const isDir = fs.existsSync(abs) && fs.statSync(abs).isDirectory();
  const kind = isDir ? "tree" : "blob";
  return `${REPO_URL}/${kind}/main/${repoRel}${hash ? `#${hash}` : ""}`;
}

function renderInline(text, sourceFile) {
  let out = "";
  let i = 0;
  let plainStart = 0;

  const flushPlain = (end) => {
    if (end > plainStart) {
      out += formatEmphasis(text.slice(plainStart, end));
    }
  };

  while (i < text.length) {
    if (text[i] === "`") {
      const close = text.indexOf("`", i + 1);
      if (close !== -1) {
        flushPlain(i);
        out += `<code>${escapeHtml(text.slice(i + 1, close))}</code>`;
        i = close + 1;
        plainStart = i;
        continue;
      }
    }
    if (text[i] === "[") {
      const closeBracket = text.indexOf("]", i + 1);
      if (closeBracket !== -1 && text[closeBracket + 1] === "(") {
        const closeParen = text.indexOf(")", closeBracket + 2);
        if (closeParen !== -1) {
          flushPlain(i);
          const label = renderInline(text.slice(i + 1, closeBracket), sourceFile);
          const target = escapeHtml(resolveLink(text.slice(closeBracket + 2, closeParen), sourceFile));
          out += `<a href="${target}">${label}</a>`;
          i = closeParen + 1;
          plainStart = i;
          continue;
        }
      }
    }
    i += 1;
  }
  flushPlain(text.length);
  return out;
}

function formatEmphasis(raw) {
  let html = escapeHtml(raw);
  html = html.replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
  html = html.replace(/\*([^*]+)\*/g, "<em>$1</em>");
  return html;
}

function parseTableRow(line) {
  const trimmed = line.trim().replace(/^\|/, "").replace(/\|$/, "");
  return trimmed.split("|").map((cell) => cell.trim());
}

function isTableSeparator(line) {
  return /^\s*\|?(\s*:?-{3,}:?\s*\|)+\s*:?-{3,}:?\s*\|?\s*$/.test(line);
}

function renderMarkdown(md, sourceFile) {
  const lines = md.replace(/\r\n/g, "\n").split("\n");
  const blocks = [];
  let title = "";
  let firstParagraph = "";
  let i = 0;

  while (i < lines.length) {
    const line = lines[i];
    if (line.trim() === "") {
      i += 1;
      continue;
    }

    // Fenced code block.
    const fence = line.match(/^```([a-zA-Z0-9_-]*)\s*$/);
    if (fence) {
      const lang = fence[1];
      const codeLines = [];
      i += 1;
      while (i < lines.length && !/^```\s*$/.test(lines[i])) {
        codeLines.push(lines[i]);
        i += 1;
      }
      i += 1;
      const cls = lang ? ` class="language-${escapeHtml(lang)}"` : "";
      blocks.push(`<pre><code${cls}>${escapeHtml(codeLines.join("\n"))}</code></pre>`);
      continue;
    }

    // Horizontal rule.
    if (/^---+\s*$/.test(line)) {
      blocks.push("<hr>");
      i += 1;
      continue;
    }

    // Headings.
    const heading = line.match(/^(#{1,4})\s+(.+)$/);
    if (heading) {
      const level = heading[1].length;
      const rawText = heading[2].trim();
      if (level === 1 && !title) {
        title = rawText;
      }
      const slug = rawText
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, "-")
        .replace(/^-|-$/g, "");
      blocks.push(`<h${level} id="${escapeHtml(slug)}">${renderInline(rawText, sourceFile)}</h${level}>`);
      i += 1;
      continue;
    }

    // Markdown table.
    if (line.includes("|") && i + 1 < lines.length && isTableSeparator(lines[i + 1])) {
      const headers = parseTableRow(line);
      const alignments = parseTableRow(lines[i + 1]).map((cell) => {
        if (cell.startsWith(":") && cell.endsWith(":")) return "center";
        if (cell.endsWith(":")) return "right";
        return "left";
      });
      i += 2;
      const rows = [];
      while (i < lines.length && lines[i].includes("|") && lines[i].trim() !== "") {
        rows.push(parseTableRow(lines[i]));
        i += 1;
      }
      const thead = headers
        .map(
          (h, idx) =>
            `<th style="text-align:${alignments[idx] || "left"}">${renderInline(h, sourceFile)}</th>`,
        )
        .join("");
      const tbody = rows
        .map(
          (row) =>
            `<tr>${row
              .map(
                (cell, idx) =>
                  `<td style="text-align:${alignments[idx] || "left"}">${renderInline(cell, sourceFile)}</td>`,
              )
              .join("")}</tr>`,
        )
        .join("\n");
      blocks.push(
        `<div class="table-wrap"><table><thead><tr>${thead}</tr></thead><tbody>${tbody}</tbody></table></div>`,
      );
      continue;
    }

    // Unordered or ordered list.
    const ulMatch = line.match(/^- (.+)$/);
    const olMatch = line.match(/^\d+\.\s+(.+)$/);
    if (ulMatch || olMatch) {
      const tag = ulMatch ? "ul" : "ol";
      const itemRe = ulMatch ? /^- (.+)$/ : /^\d+\.\s+(.+)$/;
      const items = [];
      while (i < lines.length) {
        const m = lines[i].match(itemRe);
        if (!m) break;
        items.push(`<li>${renderInline(m[1], sourceFile)}</li>`);
        i += 1;
      }
      blocks.push(`<${tag}>${items.join("\n")}</${tag}>`);
      continue;
    }

    // Paragraph (join consecutive plain lines).
    const paraLines = [];
    while (
      i < lines.length &&
      lines[i].trim() !== "" &&
      !/^(#{1,4}\s|```|---+\s*$|- |\d+\.\s)/.test(lines[i])
    ) {
      paraLines.push(lines[i].trim());
      i += 1;
    }
    const paraText = paraLines.join(" ");
    if (!firstParagraph) {
      firstParagraph = paraText.replace(/\[([^\]]+)\]\([^)]+\)/g, "$1").replace(/[*`]/g, "");
    }
    blocks.push(`<p>${renderInline(paraText, sourceFile)}</p>`);
  }

  return {
    title: title || path.basename(sourceFile, ".md"),
    description: firstParagraph.slice(0, 200),
    html: blocks.join("\n\n"),
  };
}

const CSS = `
:root {
  --bg: #FAF8F5;
  --surface: #F2EFE9;
  --border: #DFD9CE;
  --text: #1F1C18;
  --muted: #625B51;
  --accent: #1E5A4C;
  --code-bg: #EFECE5;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #151412;
    --surface: #1E1C19;
    --border: #322E29;
    --text: #ECE7DF;
    --muted: #A9A093;
    --accent: #6BC4AD;
    --code-bg: #22201D;
  }
}
* { box-sizing: border-box; }
html { color-scheme: light dark; }
body {
  margin: 0;
  padding: 0 1.25rem 4rem;
  background: var(--bg);
  color: var(--text);
  font: 17px/1.68 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  -webkit-font-smoothing: antialiased;
}
header, main, footer {
  max-width: 72ch;
  margin: 0 auto;
}
header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 1rem;
  padding: 1.5rem 0 1.25rem;
  border-bottom: 1px solid var(--border);
  margin-bottom: 2rem;
  font-size: 0.92rem;
}
header .brand {
  display: inline-flex;
  align-items: center;
  gap: 0.6rem;
  font-weight: 600;
  color: var(--text);
  text-decoration: none;
}
header nav {
  display: flex;
  gap: 1.1rem;
  flex-wrap: wrap;
}
header nav a {
  color: var(--muted);
  text-decoration: none;
}
header nav a:hover { color: var(--accent); text-decoration: underline; }
h1 {
  font-size: clamp(1.7rem, 3.2vw, 2.2rem);
  line-height: 1.22;
  letter-spacing: -0.02em;
  margin: 0 0 1.25rem;
}
h2 {
  font-size: 1.38rem;
  line-height: 1.3;
  margin: 2.4rem 0 0.85rem;
  padding-top: 0.25rem;
}
h3 {
  font-size: 1.12rem;
  line-height: 1.35;
  margin: 1.8rem 0 0.6rem;
}
p, ul, ol { margin: 0 0 1.15rem; }
ul, ol { padding-left: 1.45rem; }
li { margin-bottom: 0.45rem; }
a { color: var(--accent); text-underline-offset: 0.16em; }
hr {
  border: 0;
  border-top: 1px solid var(--border);
  margin: 2.25rem 0;
}
code {
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
  font-size: 0.87em;
  background: var(--code-bg);
  padding: 0.12em 0.36em;
  border-radius: 4px;
}
pre {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 1rem 1.15rem;
  overflow-x: auto;
  margin: 1.2rem 0 1.4rem;
  line-height: 1.5;
}
pre code {
  background: transparent;
  padding: 0;
  font-size: 0.84rem;
}
.table-wrap {
  overflow-x: auto;
  margin: 1.25rem 0 1.4rem;
}
table {
  width: 100%;
  border-collapse: collapse;
  font-size: 0.94rem;
}
th, td {
  border-bottom: 1px solid var(--border);
  padding: 0.6rem 0.75rem;
}
th {
  background: var(--surface);
  font-weight: 600;
}
.article-card {
  display: block;
  padding: 1.15rem 1.25rem;
  border: 1px solid var(--border);
  border-radius: 10px;
  background: var(--surface);
  text-decoration: none;
  color: inherit;
  margin-bottom: 1rem;
}
.article-card:hover { border-color: var(--accent); }
.article-card h2 {
  margin: 0 0 0.4rem;
  font-size: 1.18rem;
  color: var(--accent);
}
.article-card p {
  margin: 0;
  color: var(--muted);
  font-size: 0.95rem;
}
footer {
  margin-top: 3.5rem;
  padding-top: 1.25rem;
  border-top: 1px solid var(--border);
  font-size: 0.88rem;
  color: var(--muted);
}
`;

function pageShell({ title, description, canonical, basePrefix, bodyHtml }) {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${escapeHtml(title)}</title>
  <meta name="description" content="${escapeHtml(description)}">
  <link rel="canonical" href="${escapeHtml(canonical)}">
  <meta property="og:type" content="article">
  <meta property="og:title" content="${escapeHtml(title)}">
  <meta property="og:description" content="${escapeHtml(description)}">
  <meta property="og:url" content="${escapeHtml(canonical)}">
  <link rel="icon" type="image/svg+xml" href="${basePrefix}icon.svg">
  <style>${CSS}</style>
</head>
<body>
  <header>
    <a class="brand" href="${basePrefix}">
      <img src="${basePrefix}icon.svg" width="24" height="24" alt="">
      <span>Open Secret Manager</span>
    </a>
    <nav>
      <a href="${basePrefix}">Articles</a>
      <a href="${REPO_URL}">GitHub</a>
      <a href="${REPO_URL}/blob/main/docs/review-packet.md">Security Review Packet</a>
    </nav>
  </header>
  <main>
${bodyHtml}
  </main>
  <footer>
    Open Secret Manager is GPL-3.0-only, server-free, and zero-telemetry. This page loads zero external scripts, fonts, or trackers.
  </footer>
</body>
</html>
`;
}

function build() {
  fs.rmSync(OUT_DIR, { recursive: true, force: true });
  fs.mkdirSync(OUT_DIR, { recursive: true });
  fs.writeFileSync(path.join(OUT_DIR, ".nojekyll"), "");
  fs.copyFileSync(path.join(ROOT, "packaging", "icon", "icon.svg"), path.join(OUT_DIR, "icon.svg"));

  const files = fs
    .readdirSync(ARTICLES_DIR)
    .filter((f) => f.endsWith(".md"))
    .sort();

  const articles = [];
  for (const filename of files) {
    const slug = filename.replace(/\.md$/, "");
    const sourceFile = path.join(ARTICLES_DIR, filename);
    const md = fs.readFileSync(sourceFile, "utf8");
    const rendered = renderMarkdown(md, sourceFile);

    const articleOutDir = path.join(OUT_DIR, "articles", slug);
    fs.mkdirSync(articleOutDir, { recursive: true });
    const canonical = `${SITE_ORIGIN}/articles/${slug}/`;
    const html = pageShell({
      title: rendered.title,
      description: rendered.description,
      canonical,
      basePrefix: "../../",
      bodyHtml: rendered.html,
    });
    fs.writeFileSync(path.join(articleOutDir, "index.html"), html);
    articles.push({ slug, title: rendered.title, description: rendered.description });
  }

  const cards = articles
    .map(
      (a) => `<a class="article-card" href="articles/${escapeHtml(a.slug)}/">
  <h2>${escapeHtml(a.title)}</h2>
  <p>${escapeHtml(a.description)}</p>
</a>`,
    )
    .join("\n");

  const indexHtml = pageShell({
    title: "Open Secret Manager: Engineering Notes",
    description:
      "Architecture and security engineering notes from Open Secret Manager, a server-free P2P password and SSH key manager in Rust.",
    canonical: `${SITE_ORIGIN}/`,
    basePrefix: "./",
    bodyHtml: `<h1>Engineering Notes</h1>
<p>Architecture, cryptography, and security engineering write-ups from <a href="${REPO_URL}">Open Secret Manager</a>, a GPL-3.0 server-free P2P password and SSH key manager written in Rust.</p>
${cards}`,
  });
  fs.writeFileSync(path.join(OUT_DIR, "index.html"), indexHtml);
  console.log(`Built ${articles.length} article(s) into ${path.relative(ROOT, OUT_DIR)}/`);
}

build();
