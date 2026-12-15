// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
// What the extension and the native messaging host say to each other, and
// the checks the extension makes on what comes back. Nothing here touches a
// browser API, so it can be tested on its own.

import { msg } from "./i18n.ts";

/** The protocol version of a login's request and a withdrawal. */
export const VERSION = 1;

/** The protocol version of a card's request, which came later: an older app refuses it. */
export const CARD_VERSION = 2;

/** The protocol version of a passkey's request, the same as a card's. */
export const PASSKEY_VERSION = 2;

/** The protocol version of a sign-up / new-password request (v2; falls back to v1 fill_request on older apps). */
export const SIGNUP_VERSION = 2;

/** The protocol version of an identity autofill request (v2). */
export const IDENTITY_VERSION = 2;

/** The protocol version of a save-login request (v3; older apps refuse it with unsupported_message). */
export const SAVE_VERSION = 3;

/** Upper bound on a new-password field's reported maxlength hint. */
export const MAX_PASSWORD_LENGTH_HINT = 1024;

/** Upper bound on a save-login request's username (in UTF-8 bytes / chars). */
export const MAX_SAVE_USERNAME = 256;

/** Upper bound on a save-login request's password (in UTF-8 bytes / chars). */
export const MAX_SAVE_PASSWORD = 1024;

/** The largest site's options a passkey's request carries, in bytes of JSON. */
export const MAX_PASSKEY_OPTIONS = 32 * 1024;

/** What a field of a card form asks for. */
export type CardField = "number" | "cardholder" | "expiry" | "expiry_month" | "expiry_year" | "security_code";

export const CARD_FIELDS: readonly CardField[] = ["number", "cardholder", "expiry", "expiry_month", "expiry_year", "security_code"];

/** What a non-secret field of an identity form asks for. Government IDs are never autofilled. */
export type IdentityField =
  | "full_name"
  | "title_prefix"
  | "first_name"
  | "middle_name"
  | "last_name"
  | "company"
  | "email"
  | "phone"
  | "address1"
  | "address2"
  | "address3"
  | "city"
  | "state"
  | "postal_code"
  | "country";

export const IDENTITY_FIELDS: readonly IdentityField[] = [
  "full_name",
  "title_prefix",
  "first_name",
  "middle_name",
  "last_name",
  "company",
  "email",
  "phone",
  "address1",
  "address2",
  "address3",
  "city",
  "state",
  "postal_code",
  "country",
];

/** The most documents of a tab one card request names. */
export const MAX_CARD_FRAMES = 8;

/** The name the browser knows the native messaging host by. */
export const NATIVE_HOST = "org.opensecretmanager.native";

/** The largest message either side sends. */
export const MAX_MESSAGE_BYTES = 64 * 1024;

/** How long the extension waits before it withdraws a request itself. The
 * app gives the owner two minutes; this is only for an app that went quiet. */
export const GIVE_UP_AFTER_MS = 150_000;

/** Asks for a login to be filled into one document of one tab. */
export type FillRequest = {
  type: "fill_request";
  version: number;
  requestId: string;
  tabId: number;
  /** Always 0, the page itself: frames inside a page are not filled. */
  frameId: number;
  /** Names the document the request was made in; a navigation makes another. */
  documentId: string;
  /** The page's origin, as the browser reports it for the tab. */
  origin: string;
};

/** Asks for a login or freshly generated strong password for a sign-up or change-password form. */
export type SignupRequest = {
  type: "signup_request";
  version: number;
  requestId: string;
  tabId: number;
  frameId: number;
  documentId: string;
  origin: string;
  maxLength: number;
  hasCurrentPassword: boolean;
};

/** Asks the owner to save a login captured on a top-level HTTPS page for that exact origin. */
export type SaveRequest = {
  type: "save_request";
  version: number;
  requestId: string;
  tabId: number;
  origin: string;
  username: string;
  password: string;
};

export type Cancel = { type: "cancel"; version: number; requestId: string };

/** A document of the tab with a card's fields: the page itself (frame 0) or a frame in it. */
export type CardFrame = { frameId: number; documentId: string; origin: string; fields: CardField[] };

/** Asks for a card to be filled into the documents of one tab that have a card's fields. */
export type CardRequest = { type: "card_request"; version: number; requestId: string; tabId: number; topOrigin: string; frames: CardFrame[] };

/** A card's fields: only those some document asked for, the others empty. */
export type CardValues = { cardholder: string; number: string; expiryMonth: string; expiryYear: string; securityCode: string };

/** The card the owner chose, for the one request it answers. */
export type CardReply = { type: "card_reply"; requestId: string; tabId: number; topOrigin: string; frames: CardFrame[]; card: CardValues };

/** Asks for an identity's non-secret contact and address fields to be filled into the top-level document of one tab. */
export type IdentityRequest = {
  type: "identity_request";
  version: number;
  requestId: string;
  tabId: number;
  frameId: number;
  documentId: string;
  origin: string;
  fields: IdentityField[];
};

/** Non-secret contact and address fields of an identity: only those asked for, the others empty. */
export type IdentityValues = {
  fullName: string;
  titlePrefix: string;
  firstName: string;
  middleName: string;
  lastName: string;
  company: string;
  email: string;
  phone: string;
  address1: string;
  address2: string;
  address3: string;
  city: string;
  state: string;
  postalCode: string;
  country: string;
};

/** The identity the owner chose, for the one request it answers. */
export type IdentityReply = {
  type: "identity_reply";
  requestId: string;
  tabId: number;
  frameId: number;
  documentId: string;
  origin: string;
  fields: IdentityField[];
  identity: IdentityValues;
};

/** Asks for a passkey for the page itself of one tab: to make one, or to sign in. */
export type PasskeyRequest = { type: "passkey_create" | "passkey_get"; version: number; requestId: string; tabId: number; origin: string; options: string };

/** What the owner's passkey sends the page: the credential, as WebAuthn's JSON writes it. */
export type PasskeyReply = { type: "passkey_reply"; requestId: string; tabId: number; origin: string; credential: string };

/** The owner has not decided yet. */
export type Waiting = { type: "waiting"; requestId: string };

/** The login the owner chose, for the one request it answers. */
export type FillReply = {
  type: "fill_reply";
  requestId: string;
  tabId: number;
  frameId: number;
  documentId: string;
  origin: string;
  username: string;
  password: string;
};

/** A newly created or updated password for a sign-up or change-password form. */
export type SignupReply = {
  type: "signup_reply";
  requestId: string;
  tabId: number;
  frameId: number;
  documentId: string;
  origin: string;
  username: string;
  password: string;
};

/** Confirms that the owner saved (or updated) the login in the vault. */
export type SaveReply = {
  type: "save_reply";
  requestId: string;
  tabId: number;
  origin: string;
  updated: boolean;
};

/** The request ended without a login. */
export type Failure = { type: "error"; requestId: string | null; code: string };

export type Response = Waiting | FillReply | SignupReply | SaveReply | Failure | CardReply | IdentityReply | PasskeyReply;

/** The origin of a tab's address, if that address is an https page. Any
 * other page, and a tab whose address the browser does not tell, has none. */
export function pageOrigin(address: string | undefined): string | null {
  if (!address) return null;
  try {
    const url = new URL(address);
    if (url.protocol !== "https:" || url.username || url.password) return null;
    return url.origin;
  } catch {
    return null;
  }
}

export function fillRequest(requestId: string, tabId: number, documentId: string, origin: string): FillRequest {
  return { type: "fill_request", version: VERSION, requestId, tabId, frameId: 0, documentId, origin };
}

export function signupRequest(
  requestId: string,
  tabId: number,
  documentId: string,
  origin: string,
  maxLength: number,
  hasCurrentPassword: boolean,
): SignupRequest {
  return {
    type: "signup_request",
    version: SIGNUP_VERSION,
    requestId,
    tabId,
    frameId: 0,
    documentId,
    origin,
    maxLength,
    hasCurrentPassword,
  };
}

export function saveRequest(
  requestId: string,
  tabId: number,
  origin: string,
  username: string,
  password: string,
): SaveRequest {
  return {
    type: "save_request",
    version: SAVE_VERSION,
    requestId,
    tabId,
    origin,
    username,
    password,
  };
}

export function cardRequest(requestId: string, tabId: number, topOrigin: string, frames: CardFrame[]): CardRequest {
  return { type: "card_request", version: CARD_VERSION, requestId, tabId, topOrigin, frames };
}

export function identityRequest(requestId: string, tabId: number, documentId: string, origin: string, fields: IdentityField[]): IdentityRequest {
  return { type: "identity_request", version: IDENTITY_VERSION, requestId, tabId, frameId: 0, documentId, origin, fields };
}

/** A page's call of `navigator.credentials.create` (`create`) or `get`, for the app. */
export function passkeyRequest(kind: "create" | "get", requestId: string, tabId: number, origin: string, options: string): PasskeyRequest {
  return { type: kind === "create" ? "passkey_create" : "passkey_get", version: PASSKEY_VERSION, requestId, tabId, origin, options };
}

/** Withdraws a request whose page went away. */
export function cancel(requestId: string): Cancel {
  return { type: "cancel", version: VERSION, requestId };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Whether `value` has exactly the fields named, each a string or a number as said. */
function hasExactly(value: Record<string, unknown>, fields: Record<string, "string" | "number">): boolean {
  const names = Object.keys(fields);
  return Object.keys(value).length === names.length + 1 && names.every((name) => typeof value[name] === fields[name]);
}

/** Whether `fields` names fields of a card form, each at most once, and at least one. */
export function areCardFields(fields: unknown): fields is CardField[] {
  return Array.isArray(fields) && fields.length > 0 && fields.every((field) => CARD_FIELDS.includes(field)) && new Set(fields).size === fields.length;
}

function isCardFrame(value: unknown): value is CardFrame {
  return isRecord(value) && Object.keys(value).length === 4 && typeof value.frameId === "number" && typeof value.documentId === "string"
    && typeof value.origin === "string" && areCardFields(value.fields);
}

function isCardValues(value: unknown): value is CardValues {
  return isRecord(value) && Object.keys(value).length === 5
    && ["cardholder", "number", "expiryMonth", "expiryYear", "securityCode"].every((name) => typeof value[name] === "string");
}

/** Whether `fields` names fields of an identity form, each at most once, and at least one. */
export function areIdentityFields(fields: unknown): fields is IdentityField[] {
  return Array.isArray(fields) && fields.length > 0 && fields.every((field) => IDENTITY_FIELDS.includes(field)) && new Set(fields).size === fields.length;
}

const IDENTITY_VALUE_KEYS = [
  "fullName",
  "titlePrefix",
  "firstName",
  "middleName",
  "lastName",
  "company",
  "email",
  "phone",
  "address1",
  "address2",
  "address3",
  "city",
  "state",
  "postalCode",
  "country",
] as const;

function isIdentityValues(value: unknown): value is IdentityValues {
  return isRecord(value) && Object.keys(value).length === IDENTITY_VALUE_KEYS.length
    && IDENTITY_VALUE_KEYS.every((name) => typeof value[name] === "string");
}

/** Reads a message from the host. Anything that is not exactly one of the
 * responses, or is larger than a message may be, is not one. */
export function readResponse(message: unknown): Response | null {
  if (!isRecord(message)) return null;
  let size: number;
  try { size = JSON.stringify(message).length; } catch { return null; }
  if (size > MAX_MESSAGE_BYTES) return null;
  switch (message.type) {
    case "waiting":
      return hasExactly(message, { requestId: "string" }) ? (message as Waiting) : null;
    case "fill_reply":
      return hasExactly(message, { requestId: "string", tabId: "number", frameId: "number", documentId: "string", origin: "string", username: "string", password: "string" }) ? (message as FillReply) : null;
    case "signup_reply":
      return hasExactly(message, { requestId: "string", tabId: "number", frameId: "number", documentId: "string", origin: "string", username: "string", password: "string" }) ? (message as SignupReply) : null;
    case "save_reply":
      return Object.keys(message).length === 5
        && typeof message.requestId === "string"
        && typeof message.tabId === "number"
        && typeof message.origin === "string"
        && typeof message.updated === "boolean"
        ? (message as SaveReply)
        : null;
    case "error":
      return Object.keys(message).length === 3 && typeof message.code === "string" && (message.requestId === null || typeof message.requestId === "string") ? (message as Failure) : null;
    case "passkey_reply":
      return hasExactly(message, { requestId: "string", tabId: "number", origin: "string", credential: "string" }) ? (message as PasskeyReply) : null;
    case "card_reply":
      return Object.keys(message).length === 6 && typeof message.requestId === "string" && typeof message.tabId === "number" && typeof message.topOrigin === "string"
        && Array.isArray(message.frames) && message.frames.every(isCardFrame) && isCardValues(message.card) ? (message as CardReply) : null;
    case "identity_reply":
      return Object.keys(message).length === 8 && typeof message.requestId === "string" && typeof message.tabId === "number"
        && typeof message.frameId === "number" && typeof message.documentId === "string" && typeof message.origin === "string"
        && areIdentityFields(message.fields) && isIdentityValues(message.identity) ? (message as IdentityReply) : null;
    default:
      return null;
  }
}

/** Whether a reply answers exactly this request: the same request, tab,
 * frame, document, and origin. Only such a reply is filled. */
export function answers(reply: FillReply, request: FillRequest): boolean {
  return reply.requestId === request.requestId
    && reply.tabId === request.tabId
    && reply.frameId === request.frameId
    && reply.documentId === request.documentId
    && reply.origin === request.origin;
}

/** Whether a reply (new password or existing login) answers exactly this sign-up request. */
export function answersSignup(reply: SignupReply | FillReply, request: SignupRequest): boolean {
  return reply.requestId === request.requestId
    && reply.tabId === request.tabId
    && reply.frameId === request.frameId
    && reply.documentId === request.documentId
    && reply.origin === request.origin;
}

/** Whether a save reply answers exactly this save request. */
export function answersSave(reply: SaveReply, request: SaveRequest): boolean {
  return reply.requestId === request.requestId
    && reply.tabId === request.tabId
    && reply.origin === request.origin;
}

/** Whether a card's reply answers exactly this request: the same request, tab, page, and documents, each with the same fields. */
export function answersCard(reply: CardReply, request: CardRequest): boolean {
  return reply.requestId === request.requestId
    && reply.tabId === request.tabId
    && reply.topOrigin === request.topOrigin
    && reply.frames.length === request.frames.length
    && reply.frames.every((frame, index) => {
      const asked = request.frames[index];
      return frame.frameId === asked.frameId && frame.documentId === asked.documentId && frame.origin === asked.origin
        && frame.fields.length === asked.fields.length && frame.fields.every((field, at) => field === asked.fields[at]);
    });
}

/** Whether an identity's reply answers exactly this request: the same request, tab, frame, document, origin, and fields. */
export function answersIdentity(reply: IdentityReply, request: IdentityRequest): boolean {
  return reply.requestId === request.requestId
    && reply.tabId === request.tabId
    && reply.frameId === request.frameId
    && reply.documentId === request.documentId
    && reply.origin === request.origin
    && reply.fields.length === request.fields.length
    && reply.fields.every((field, index) => field === request.fields[index]);
}

/** Whether a passkey's reply answers exactly this request: the same request, tab, and origin. */
export function answersPasskey(reply: PasskeyReply, request: PasskeyRequest): boolean {
  return reply.requestId === request.requestId && reply.tabId === request.tabId && reply.origin === request.origin;
}

/** What to tell the owner when a request ended without a login. */
export function explain(code: string): string {
  switch (code) {
    case "denied": return msg("errDenied", "You denied this request in Open Secret Manager. Nothing was filled.");
    case "expired": return msg("errExpired", "The request ran out of time in Open Secret Manager. Nothing was filled.");
    case "cancelled": return msg("errCancelled", "The request was withdrawn. Nothing was filled.");
    case "busy": return msg("errBusy", "Another request is waiting in Open Secret Manager. Decide that one first.");
    case "desktop_session_unavailable": return msg("errAppNotRunning", "Open Secret Manager is not running. Open the app and try again.");
    case "extension_not_allowed": return msg("errExtensionNotAllowed", "Open Secret Manager does not accept this extension.");
    case "origin_rejected":
    case "frame_rejected": return msg("errCannotFill", "This page cannot be filled.");
    case "unsupported_message":
    case "unsupported_version": return msg("errUnsupported", "Open Secret Manager on this computer does not fill cards yet. Update the app.");
    default: return msg("errRefused", "Open Secret Manager refused the request. Nothing was filled.");
  }
}
