// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
// Checks every dependency of the project against `dependency-policy.json`:
// its license must be one a GPL-3.0 program may include, and it must come
// from the official registry (or be one of this repository's own crates).
// Reads Cargo's metadata for the three Rust workspaces (the fuzz targets'
// included, though nothing in it ships) and the npm lockfiles
// of the two JavaScript packages. Prints what it found and exits with 1 if
// anything breaks the policy.
//
//   node scripts/dependencies.mjs             asks the npm registry where needed
//   node scripts/dependencies.mjs --offline   does not, and lists what it
//                                             could not check
import { execFileSync } from "node:child_process";
import { readFileSync, realpathSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const defaultRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

/** Whether an SPDX expression can be satisfied with allowed licenses. */
export function acceptable(expression, allowed) {
  if (typeof expression !== "string" || !expression.trim()) return false;
  const tokens = expression.replaceAll("/", " OR ").replaceAll("(", " ( ").replaceAll(")", " ) ").split(/\s+/).filter(Boolean);
  let at = 0;
  let valid = true;
  // or := and ("OR" and)* ; and := atom ("AND" atom)* ; atom := "(" or ")" | id ["WITH" id]
  const or = () => {
    let value = and();
    while (tokens[at] === "OR") { at += 1; const right = and(); value = value || right; }
    return value;
  };
  const and = () => {
    let value = atom();
    while (tokens[at] === "AND") { at += 1; const right = atom(); value = value && right; }
    return value;
  };
  const atom = () => {
    if (at >= tokens.length) { valid = false; return false; }
    if (tokens[at] === "(") {
      at += 1;
      const value = or();
      if (tokens[at] !== ")") { valid = false; return false; }
      at += 1;
      return value;
    }
    let id = tokens[at++];
    if (id === "OR" || id === "AND" || id === "WITH" || id === ")") { valid = false; return false; }
    if (tokens[at] === "WITH") {
      if (at + 1 >= tokens.length) { valid = false; return false; }
      id = `${id} WITH ${tokens[at + 1]}`;
      at += 2;
    }
    return allowed.has(id);
  };
  const value = or();
  return valid && at === tokens.length && value;
}

export function checkLicense(policy, allowed, where, name, version, license, problems) {
  const exception = policy.exceptions?.[`${name}@${version}`];
  if (exception) {
    if (!Array.isArray(exception.workspaces) || !exception.workspaces.includes(where)) {
      problems.push(`${where}: ${name} ${version} is outside its allowed exception workspaces`);
      return "(disallowed exception)";
    }
    return exception.license;
  }
  if (!license) {
    problems.push(`${where}: ${name} ${version} names no license`);
    return "(none)";
  }
  if (!acceptable(license, allowed)) problems.push(`${where}: ${name} ${version} is under ${license}`);
  return license;
}

export function checkRustMetadata(policy, allowed, workspace, metadata, { rootDir = defaultRoot, problems = [] } = {}) {
  const resolvedRoot = path.resolve(rootDir);
  const used = new Set(metadata.resolve.nodes.map((node) => node.id));
  const licenses = new Map();
  const versions = new Map();
  let count = 0;
  for (const crate of metadata.packages.filter((crate) => used.has(crate.id))) {
    count += 1;
    if (crate.source === null) {
      // Must be one of this repository's own crates, never a path outside the repo.
      const manifestPath = path.resolve(crate.manifest_path);
      if (!manifestPath.startsWith(resolvedRoot + path.sep)) {
        problems.push(`${workspace}: local crate ${crate.name} lies outside the repository (${crate.manifest_path})`);
        continue;
      }
      if (crate.license !== policy.own_license) problems.push(`${workspace}: own crate ${crate.name} is under ${crate.license}`);
      continue;
    }
    if (!policy.cargo_sources.includes(crate.source)) problems.push(`${workspace}: ${crate.name} ${crate.version} comes from ${crate.source}`);
    const license = checkLicense(policy, allowed, workspace, crate.name, crate.version, crate.license, problems);
    licenses.set(license, (licenses.get(license) ?? 0) + 1);
    versions.set(crate.name, [...(versions.get(crate.name) ?? []), crate.version]);
  }
  const twice = [...versions].filter(([, found]) => found.length > 1).map(([name, found]) => `${name} (${found.join(", ")})`);
  return { workspace, count, licenses, twice };
}

/** What a package says its license is: in the lockfile, or in its own
 * package.json where it is installed, or in the integrity-pinned offline map
 * in dependency-policy.json, or else in the registry when online. */
export function npmLicense(policy, workspace, folder, where, name, entry, {
  rootDir = defaultRoot,
  offline = false,
  problems = [],
  runNpmView = defaultNpmView,
} = {}) {
  if (entry.license) return entry.license;
  try {
    const own = JSON.parse(readFileSync(path.join(rootDir, folder, where, "package.json"), "utf8"));
    if (typeof own.license === "string") return own.license;
  } catch { /* not installed here */ }
  const pinned = policy.offline_npm_licenses?.[`${name}@${entry.version}`];
  if (pinned) {
    if (pinned.integrity !== entry.integrity) {
      problems.push(`${workspace}: ${name} ${entry.version} integrity does not match offline_npm_licenses`);
      return "(integrity mismatch)";
    }
    return pinned.license;
  }
  if (offline) return undefined;
  return runNpmView(name, entry.version);
}

function defaultCargoMetadata(manifest, rootDir) {
  return JSON.parse(execFileSync("cargo", ["metadata", "--format-version", "1", "--locked", "--manifest-path", manifest], { cwd: rootDir, maxBuffer: 256 * 1024 * 1024, encoding: "utf8" }));
}

function defaultNpmView(name, version) {
  try {
    return JSON.parse(execFileSync("npm", ["view", `${name}@${version}`, "license", "--json"], { encoding: "utf8" }));
  } catch {
    return null;
  }
}

export function checkNpmWorkspace(policy, allowed, workspace, folder, {
  rootDir = defaultRoot,
  offline = false,
  problems = [],
  unchecked = [],
  runNpmView = defaultNpmView,
} = {}) {
  const lock = JSON.parse(readFileSync(path.join(rootDir, folder, "package-lock.json"), "utf8"));
  const licenses = new Map();
  let count = 0;
  for (const [where, entry] of Object.entries(lock.packages)) {
    if (where === "") continue;
    count += 1;
    const name = where.split("node_modules/").pop();
    if (!entry.resolved?.startsWith(policy.npm_registry) || !entry.integrity) {
      problems.push(`${workspace}: ${name} ${entry.version} comes from ${entry.resolved ?? "nowhere recorded"} ${entry.integrity ? "" : "without a checksum"}`);
    }
    const found = npmLicense(policy, workspace, folder, where, name, entry, { rootDir, offline, problems, runNpmView });
    if (found === undefined) {
      unchecked.push(`${workspace}: ${name} ${entry.version}`);
      continue;
    }
    const license = checkLicense(policy, allowed, workspace, name, entry.version, found, problems);
    licenses.set(license, (licenses.get(license) ?? 0) + 1);
  }
  return { workspace, count, licenses, twice: [] };
}

export function runDependenciesCheck({
  rootDir = defaultRoot,
  offline = false,
  runCargoMetadata = defaultCargoMetadata,
  runNpmView = defaultNpmView,
  log = console.log,
} = {}) {
  const policy = JSON.parse(readFileSync(path.join(rootDir, "dependency-policy.json"), "utf8"));
  const allowed = new Set(policy.licenses);
  const problems = [];
  const unchecked = [];

  const rust = (workspace, manifest) =>
    checkRustMetadata(policy, allowed, workspace, runCargoMetadata(manifest, rootDir), { rootDir, problems });
  const npm = (workspace, folder) =>
    checkNpmWorkspace(policy, allowed, workspace, folder, { rootDir, offline, problems, unchecked, runNpmView });

  const reports = [
    rust("Rust workspace", "Cargo.toml"),
    rust("desktop app", "apps/desktop/src-tauri/Cargo.toml"),
    rust("fuzz targets", "fuzz/Cargo.toml"),
    npm("desktop app (JavaScript)", "apps/desktop"),
    npm("browser extension (JavaScript)", "apps/browser-extension"),
  ];
  for (const report of reports) {
    log(`${report.workspace}: ${report.count} dependencies`);
    for (const [license, count] of [...report.licenses].sort((a, b) => b[1] - a[1])) log(`  ${String(count).padStart(4)}  ${license}`);
    if (report.twice.length > 0) log(`  in more than one version: ${report.twice.join("; ")}`);
  }
  if (unchecked.length > 0) {
    for (const item of unchecked) {
      problems.push(`${item} has no verified offline license entry in dependency-policy.json`);
    }
  }
  if (problems.length > 0) {
    log(`\n${problems.length} against the policy:`);
    for (const problem of problems) log(`  ${problem}`);
    return { ok: false, reports, problems };
  }
  log("\nEvery dependency is within the policy.");
  return { ok: true, reports, problems };
}

export function parseArgs(argv = []) {
  let offline = false;
  let rootDir = defaultRoot;
  let rootSeen = false;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--offline") {
      offline = true;
    } else if (arg === "--root") {
      if (rootSeen) return { error: "--root may only be specified once" };
      const value = argv[i + 1];
      if (!value || value.startsWith("-")) {
        return { error: "--root requires a non-flag directory path argument" };
      }
      rootDir = path.resolve(value);
      rootSeen = true;
      i += 1;
    } else {
      return { error: `unknown argument: ${arg}` };
    }
  }
  return { offline, rootDir };
}

export function main(argv = process.argv.slice(2), options = {}) {
  const parsed = parseArgs(argv);
  if (parsed.error) {
    (options.errorLog ?? console.error)(`dependencies.mjs: ${parsed.error}`);
    return 1;
  }
  const result = runDependenciesCheck({ ...options, rootDir: parsed.rootDir, offline: parsed.offline });
  return result.ok ? 0 : 1;
}

if (process.argv[1] && import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href) {
  process.exit(main(process.argv.slice(2)));
}
