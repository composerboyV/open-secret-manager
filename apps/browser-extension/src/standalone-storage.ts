// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
// Strictly local (`chrome.storage.local`) storage helpers for Track 2
// opt-in standalone vault mode (ADR 0002).
//
// Invariants:
// - NEVER touches `chrome.storage.sync`.
// - `osmStandaloneConfig` stores only non-secret Tier 2 consent, mode, and
//   auto-lock settings.
// - `osmStandaloneVault` stores ONLY the encrypted `OSM-SV1` snapshot bytes
//   (ChaCha20-Poly1305 authenticated, zero plaintext fields, encrypted network
//   state sealed inside under `root_key`).

export const STANDALONE_CONFIG_KEY = "osmStandaloneConfig";
export const STANDALONE_VAULT_KEY = "osmStandaloneVault";

export const DEFAULT_IDLE_LOCK_MINUTES = 5;
export const ALLOWED_IDLE_LOCK_MINUTES = [1, 5, 15] as const;

export type StandaloneConfig = {
  version: 1;
  /** Explicit Tier 2 opt-in consent acknowledged by the owner in Options. */
  enabled: boolean;
  /** Whether Tier 2 standalone vault is currently the active browser mode. */
  active: boolean;
  consentedAtMs: number | null;
  idleLockMinutes: number;
};

export type StoredStandaloneSnapshot = {
  version: 1;
  snapshotB64: string;
  updatedAtMs: number;
};

export type StandaloneStatusSnapshot = {
  wasmVaultAvailable: boolean;
  enabled: boolean;
  active: boolean;
  hasVault: boolean;
  consentedAtMs: number | null;
  updatedAtMs: number | null;
  idleLockMinutes: number;
};

export interface LocalStorageArea {
  get(keys: string | string[]): Promise<Record<string, unknown>>;
  set(items: Record<string, unknown>): Promise<void>;
  remove(keys: string | string[]): Promise<void>;
}

export function defaultStandaloneConfig(): StandaloneConfig {
  return {
    version: 1,
    enabled: false,
    active: false,
    consentedAtMs: null,
    idleLockMinutes: DEFAULT_IDLE_LOCK_MINUTES,
  };
}

export function clampIdleLockMinutes(raw: unknown): number {
  if (typeof raw === "number" && (ALLOWED_IDLE_LOCK_MINUTES as readonly number[]).includes(raw)) {
    return raw;
  }
  return DEFAULT_IDLE_LOCK_MINUTES;
}

export function parseStandaloneConfig(raw: unknown): StandaloneConfig {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    return defaultStandaloneConfig();
  }
  const rec = raw as Record<string, unknown>;
  if (rec.version !== 1) return defaultStandaloneConfig();
  const enabled = rec.enabled === true;
  const active = enabled && rec.active === true;
  const consentedAtMs = enabled && typeof rec.consentedAtMs === "number" && Number.isFinite(rec.consentedAtMs)
    ? rec.consentedAtMs
    : null;
  return {
    version: 1,
    enabled,
    active,
    consentedAtMs,
    idleLockMinutes: clampIdleLockMinutes(rec.idleLockMinutes),
  };
}

/** Chunk-safe Uint8Array -> standard Base64 encoding (handles multi-MB snapshots). */
export function encodeBytesBase64(bytes: Uint8Array): string {
  const CHUNK = 0x8000;
  let binary = "";
  for (let i = 0; i < bytes.length; i += CHUNK) {
    const slice = bytes.subarray(i, Math.min(i + CHUNK, bytes.length));
    binary += String.fromCharCode(...slice);
  }
  return btoa(binary);
}

/** Standard Base64 -> Uint8Array decoding; returns null on malformed input. */
export function decodeBytesBase64(b64: string): Uint8Array | null {
  if (typeof b64 !== "string" || b64.length === 0) return null;
  try {
    const binary = atob(b64);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      out[i] = binary.charCodeAt(i);
    }
    return out;
  } catch {
    return null;
  }
}

export function parseStoredSnapshotMeta(raw: unknown): { hasVault: boolean; updatedAtMs: number | null } {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    return { hasVault: false, updatedAtMs: null };
  }
  const rec = raw as Record<string, unknown>;
  if (rec.version !== 1 || typeof rec.snapshotB64 !== "string" || rec.snapshotB64.length === 0) {
    return { hasVault: false, updatedAtMs: null };
  }
  const updatedAtMs = typeof rec.updatedAtMs === "number" && Number.isFinite(rec.updatedAtMs)
    ? rec.updatedAtMs
    : null;
  return { hasVault: true, updatedAtMs };
}

export function toStandaloneStatusSnapshot(
  config: StandaloneConfig,
  meta: { hasVault: boolean; updatedAtMs: number | null },
  wasmVaultAvailable: boolean,
): StandaloneStatusSnapshot {
  return {
    wasmVaultAvailable,
    enabled: config.enabled,
    active: config.enabled && config.active,
    hasVault: meta.hasVault,
    consentedAtMs: config.consentedAtMs,
    updatedAtMs: meta.updatedAtMs,
    idleLockMinutes: config.idleLockMinutes,
  };
}

function defaultLocalArea(): LocalStorageArea {
  return chrome.storage.local as unknown as LocalStorageArea;
}

export async function loadStandaloneConfig(
  storage: LocalStorageArea = defaultLocalArea(),
): Promise<StandaloneConfig> {
  try {
    const stored = await storage.get(STANDALONE_CONFIG_KEY);
    return parseStandaloneConfig(stored?.[STANDALONE_CONFIG_KEY]);
  } catch {
    return defaultStandaloneConfig();
  }
}

export async function saveStandaloneConfig(
  config: StandaloneConfig,
  storage: LocalStorageArea = defaultLocalArea(),
): Promise<void> {
  await storage.set({ [STANDALONE_CONFIG_KEY]: parseStandaloneConfig(config) });
}

export async function loadStandaloneSnapshotMeta(
  storage: LocalStorageArea = defaultLocalArea(),
): Promise<{ hasVault: boolean; updatedAtMs: number | null }> {
  try {
    const stored = await storage.get(STANDALONE_VAULT_KEY);
    return parseStoredSnapshotMeta(stored?.[STANDALONE_VAULT_KEY]);
  } catch {
    return { hasVault: false, updatedAtMs: null };
  }
}

export async function loadStandaloneSnapshotBytes(
  storage: LocalStorageArea = defaultLocalArea(),
): Promise<Uint8Array | null> {
  try {
    const stored = await storage.get(STANDALONE_VAULT_KEY);
    const rec = stored?.[STANDALONE_VAULT_KEY] as StoredStandaloneSnapshot | undefined;
    if (!rec || rec.version !== 1 || typeof rec.snapshotB64 !== "string") return null;
    return decodeBytesBase64(rec.snapshotB64);
  } catch {
    return null;
  }
}

export async function saveStandaloneSnapshotBytes(
  bytes: Uint8Array,
  storage: LocalStorageArea = defaultLocalArea(),
  nowMs: () => number = () => Date.now(),
): Promise<void> {
  const payload: StoredStandaloneSnapshot = {
    version: 1,
    snapshotB64: encodeBytesBase64(bytes),
    updatedAtMs: nowMs(),
  };
  await storage.set({ [STANDALONE_VAULT_KEY]: payload });
}

export async function wipeStandaloneVault(
  storage: LocalStorageArea = defaultLocalArea(),
): Promise<void> {
  await storage.remove(STANDALONE_VAULT_KEY);
}
