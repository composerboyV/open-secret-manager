// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
// WebAuthn Level 3 PRF fast-unlock helper for Track 2 standalone vault mode.
//
// Design:
// - Always requests `userVerification: "required"` so PRF unlock is gated by
//   platform biometrics / security key PIN.
// - Enrollment handles both 1-step authenticators (PRF output returned directly
//   from `create`) and 2-step authenticators (`create` reports `prf.enabled: true`,
//   followed by an immediate `get` to derive the 32-byte `results.first`).
// - Extension origins (`chrome-extension://` / `moz-extension://`) are rejected
//   by some browser builds for WebAuthn; errors are mapped to honest,
//   user-facing explanations so Master Password fallback always remains smooth.

import { msg } from "./i18n.ts";
import type { WebAuthnPrfDescriptorDto } from "./wasm-vault-types.ts";

export interface PrfEnrollmentResult {
  credentialId: string;
  salt: Uint8Array;
  prfOutput: Uint8Array;
}

export type PrfErrorCode =
  | "unsupported_environment"
  | "origin_unsupported"
  | "prf_unsupported"
  | "cancelled"
  | "failed";

export class WebAuthnPrfError extends Error {
  readonly code: PrfErrorCode;
  constructor(code: PrfErrorCode, message: string) {
    super(message);
    this.name = "WebAuthnPrfError";
    this.code = code;
  }
}

export interface CredentialsApi {
  create(options: CredentialCreationOptions): Promise<Credential | null>;
  get(options: CredentialRequestOptions): Promise<Credential | null>;
}

interface PrfExtensionOutput {
  enabled?: boolean;
  results?: {
    first?: ArrayBuffer | ArrayBufferView;
    second?: ArrayBuffer | ArrayBufferView;
  };
}

interface PublicKeyCredentialLike {
  rawId: ArrayBuffer;
  getClientExtensionResults?: () => { prf?: PrfExtensionOutput };
}

export function encodeBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function decodeBase64Url(input: string): Uint8Array | null {
  if (typeof input !== "string" || input.length === 0) return null;
  const normalized = input.replace(/-/g, "+").replace(/_/g, "/");
  const pad = normalized.length % 4 === 0 ? "" : "=".repeat(4 - (normalized.length % 4));
  try {
    const binary = atob(normalized + pad);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      out[i] = binary.charCodeAt(i);
    }
    return out;
  } catch {
    return null;
  }
}

function toUint8Array(value: ArrayBuffer | ArrayBufferView | undefined): Uint8Array | null {
  if (!value) return null;
  if (value instanceof ArrayBuffer) return new Uint8Array(value);
  if (ArrayBuffer.isView(value)) {
    return new Uint8Array(value.buffer, value.byteOffset, value.byteLength).slice();
  }
  return null;
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

export function isWebAuthnPrfEnvironmentSupported(): boolean {
  return typeof PublicKeyCredential !== "undefined"
    && typeof navigator !== "undefined"
    && typeof navigator.credentials?.create === "function"
    && typeof navigator.credentials?.get === "function";
}

function classifyWebAuthnError(err: unknown): WebAuthnPrfError {
  if (err instanceof WebAuthnPrfError) return err;
  const name = (err as { name?: string } | null)?.name ?? "";
  if (name === "NotAllowedError" || name === "AbortError") {
    return new WebAuthnPrfError(
      "cancelled",
      msg("errPrfCancelled", "Passkey / biometric verification was cancelled or timed out."),
    );
  }
  if (name === "SecurityError") {
    return new WebAuthnPrfError(
      "origin_unsupported",
      msg("errPrfOriginUnsupported", "This browser does not allow WebAuthn PRF on extension pages. Unlock with your master password instead."),
    );
  }
  if (name === "NotSupportedError") {
    return new WebAuthnPrfError(
      "prf_unsupported",
      msg("errPrfUnsupported", "This authenticator or browser does not support WebAuthn PRF. Unlock with your master password instead."),
    );
  }
  return new WebAuthnPrfError(
    "failed",
    msg("errPrfFailed", "Could not complete WebAuthn PRF verification. Unlock with your master password instead."),
  );
}

/** Enrolls a hardware/platform passkey with WebAuthn PRF (`userVerification: "required"`). */
export async function enrollWebAuthnPrf(params: {
  salt: Uint8Array;
  credentials?: CredentialsApi;
  randomBytes?: (len: number) => Uint8Array;
  rpName?: string;
} ): Promise<PrfEnrollmentResult> {
  const credentials = params.credentials ?? (typeof navigator !== "undefined" ? navigator.credentials : undefined);
  if (!credentials?.create || !credentials?.get) {
    throw new WebAuthnPrfError(
      "unsupported_environment",
      msg("errPrfUnsupported", "This authenticator or browser does not support WebAuthn PRF. Unlock with your master password instead."),
    );
  }
  if (params.salt.length !== 32) {
    throw new WebAuthnPrfError("failed", "PRF salt must be 32 bytes.");
  }
  const randomBytes = params.randomBytes ?? ((n) => crypto.getRandomValues(new Uint8Array(n)));
  const challenge = toArrayBuffer(randomBytes(32));
  const userId = toArrayBuffer(randomBytes(16));
  const saltBuf = toArrayBuffer(params.salt);

  let created: PublicKeyCredentialLike | null;
  try {
    created = (await credentials.create({
      publicKey: {
        challenge,
        rp: { name: params.rpName ?? "Open Secret Manager" },
        user: {
          id: userId,
          name: "osm-standalone-unlock",
          displayName: "Open Secret Manager Unlock",
        },
        pubKeyCredParams: [
          { type: "public-key", alg: -7 },
          { type: "public-key", alg: -257 },
        ],
        authenticatorSelection: {
          residentKey: "preferred",
          userVerification: "required",
        },
        timeout: 60_000,
        extensions: {
          prf: {
            eval: { first: saltBuf },
          },
        } as AuthenticationExtensionsClientInputs,
      },
    })) as unknown as PublicKeyCredentialLike | null;
  } catch (err) {
    throw classifyWebAuthnError(err);
  }

  if (!created?.rawId) {
    throw classifyWebAuthnError(new Error("no credential returned"));
  }

  const rawIdBytes = new Uint8Array(created.rawId);
  const credentialId = encodeBase64Url(rawIdBytes);
  const prfExt = created.getClientExtensionResults?.()?.prf;
  const directOutput = toUint8Array(prfExt?.results?.first);
  if (directOutput && directOutput.length >= 32) {
    return { credentialId, salt: params.salt.slice(), prfOutput: directOutput };
  }

  if (prfExt?.enabled === false) {
    throw new WebAuthnPrfError(
      "prf_unsupported",
      msg("errPrfUnsupported", "This authenticator or browser does not support WebAuthn PRF. Unlock with your master password instead."),
    );
  }

  // Many authenticators return `prf.enabled: true` on create and require an
  // assertion (`get`) to evaluate `eval.first`.
  const evaluated = await evaluateWebAuthnPrf({
    descriptor: {
      credentialId,
      salt: encodeBase64Url(params.salt),
    },
    credentials,
    randomBytes,
  });
  return {
    credentialId,
    salt: params.salt.slice(),
    prfOutput: evaluated,
  };
}

/** Evaluates a previously enrolled WebAuthn PRF credential while the vault is locked. */
export async function evaluateWebAuthnPrf(params: {
  descriptor: WebAuthnPrfDescriptorDto;
  credentials?: CredentialsApi;
  randomBytes?: (len: number) => Uint8Array;
}): Promise<Uint8Array> {
  const credentials = params.credentials ?? (typeof navigator !== "undefined" ? navigator.credentials : undefined);
  if (!credentials?.get) {
    throw new WebAuthnPrfError(
      "unsupported_environment",
      msg("errPrfUnsupported", "This authenticator or browser does not support WebAuthn PRF. Unlock with your master password instead."),
    );
  }
  const credIdBytes = decodeBase64Url(params.descriptor.credentialId);
  const saltBytes = decodeBase64Url(params.descriptor.salt);
  if (!credIdBytes || !saltBytes || saltBytes.length !== 32) {
    throw new WebAuthnPrfError("failed", "Stored PRF descriptor is malformed.");
  }
  const randomBytes = params.randomBytes ?? ((n) => crypto.getRandomValues(new Uint8Array(n)));

  let assertion: PublicKeyCredentialLike | null;
  try {
    assertion = (await credentials.get({
      publicKey: {
        challenge: toArrayBuffer(randomBytes(32)),
        allowCredentials: [
          {
            type: "public-key",
            id: toArrayBuffer(credIdBytes),
          },
        ],
        userVerification: "required",
        timeout: 60_000,
        extensions: {
          prf: {
            eval: { first: toArrayBuffer(saltBytes) },
          },
        } as AuthenticationExtensionsClientInputs,
      },
    })) as unknown as PublicKeyCredentialLike | null;
  } catch (err) {
    throw classifyWebAuthnError(err);
  }

  const output = toUint8Array(assertion?.getClientExtensionResults?.()?.prf?.results?.first);
  if (!output || output.length < 32) {
    throw new WebAuthnPrfError(
      "prf_unsupported",
      msg("errPrfUnsupported", "This authenticator or browser does not support WebAuthn PRF. Unlock with your master password instead."),
    );
  }
  return output;
}
