// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
// What the extension's background and the script it puts into a page say
// to each other, over a connection that lasts as long as the page's
// document does: the page itself, or, for a card, a frame in it.

import { CARD_FIELDS, IDENTITY_FIELDS, MAX_PASSWORD_LENGTH_HINT, MAX_SAVE_PASSWORD, MAX_SAVE_USERNAME, type CardField, type CardValues, type IdentityField, type IdentityValues } from "./protocol.ts";

/** Asks the page's script to find the login form, card form, and identity form, and name its document. */
export type Prepare = { type: "prepare" };

/** Asks the page's script to read the currently typed username & password on demand (only on owner save click). */
export type ReadTyped = { type: "read_typed"; documentId: string; origin: string };

/** Hands the owner's choice to the page's script. */
export type Fill = {
  type: "fill";
  documentId: string;
  origin: string;
  username: string;
  password: string;
  /** `"new_password"` fills the form's new-password fields (and confirmation) rather than current-password. */
  target?: "login" | "new_password";
};

/** Hands the owner's card to the script of one document: only the values of the fields it found, the others empty. */
export type FillCard = { type: "fill_card"; documentId: string; origin: string; card: CardValues };

/** Hands the owner's non-secret identity fields to the script of the top-level document. */
export type FillIdentity = { type: "fill_identity"; documentId: string; origin: string; identity: IdentityValues };

export type ToPage = Prepare | ReadTyped | Fill | FillCard | FillIdentity;

export type Field = "username" | "password";

/** Describes a sign-up or change-password form's new-password fields. */
export type NewPasswordInfo = { count: number; maxLength: number; hasCurrent: boolean };

/**
 * What the page's script found: the fields of a login form (in the page
 * itself only), a card form, and an identity form (in the page itself only).
 * None means there is nothing to fill. `origin` is the document's own.
 */
export type Prepared = {
  type: "prepared";
  documentId: string;
  origin: string;
  fields: Field[];
  card: CardField[];
  identity: IdentityField[];
  newPassword: NewPasswordInfo | null;
  /** Non-secret username/email already typed into the form (trimmed, empty if none). */
  typedUsername: string;
  /** Whether the form currently has a non-empty typed password (value is only read on explicit `read_typed`). */
  hasTypedPassword: boolean;
};

/** The username and password currently typed into the form, returned only on explicit `read_typed`. */
export type TypedLogin = { type: "typed_login"; username: string; password: string };

/** Which fields were filled; none if the fill was not for this document. */
export type Filled = { type: "filled"; fields: Field[] };

/** Which of a card's fields were filled; none if the fill was not for this document. */
export type FilledCard = { type: "filled_card"; fields: CardField[] };

/** Which of an identity's non-secret fields were filled; none if the fill was not for this document. */
export type FilledIdentity = { type: "filled_identity"; fields: IdentityField[] };

export type FromPage = Prepared | TypedLogin | Filled | FilledCard | FilledIdentity;

const FIELDS: readonly unknown[] = ["username", "password"] satisfies Field[];

/** Whether `fields` names fields of a login form, each at most once. */
function areFields(fields: unknown): fields is Field[] {
  return Array.isArray(fields) && fields.every((field) => FIELDS.includes(field)) && new Set(fields).size === fields.length;
}

/** Whether `fields` names fields of a card form, each at most once; none is allowed. */
function areSomeCardFields(fields: unknown): fields is CardField[] {
  return Array.isArray(fields) && fields.every((field) => CARD_FIELDS.includes(field)) && new Set(fields).size === fields.length;
}

/** Whether `fields` names non-secret fields of an identity form, each at most once; none is allowed. */
function areSomeIdentityFields(fields: unknown): fields is IdentityField[] {
  return Array.isArray(fields) && fields.every((field) => IDENTITY_FIELDS.includes(field)) && new Set(fields).size === fields.length;
}

function isNewPasswordInfo(value: unknown): value is NewPasswordInfo | null {
  if (value === null) return true;
  if (typeof value !== "object" || Array.isArray(value)) return false;
  const info = value as Record<string, unknown>;
  return Object.keys(info).length === 3
    && typeof info.count === "number" && Number.isInteger(info.count) && info.count >= 1 && info.count <= 8
    && typeof info.maxLength === "number" && Number.isInteger(info.maxLength) && info.maxLength >= 0 && info.maxLength <= MAX_PASSWORD_LENGTH_HINT
    && typeof info.hasCurrent === "boolean";
}

/** Whether `message` is the page's script saying what it found. */
export function isPrepared(message: unknown): message is Prepared {
  const value = message as Partial<Prepared> | null;
  return typeof value === "object" && value !== null && value.type === "prepared" && Object.keys(value).length === 9
    && typeof value.documentId === "string" && /^[A-Za-z0-9-]{1,64}$/.test(value.documentId)
    && typeof value.origin === "string"
    && areFields(value.fields)
    && areSomeCardFields(value.card)
    && areSomeIdentityFields(value.identity)
    && isNewPasswordInfo(value.newPassword)
    && typeof value.typedUsername === "string" && value.typedUsername.length <= MAX_SAVE_USERNAME && !value.typedUsername.includes("\0")
    && typeof value.hasTypedPassword === "boolean";
}

/** Whether `message` is the page's script answering an on-demand `read_typed` request. */
export function isTypedLogin(message: unknown): message is TypedLogin {
  const value = message as Partial<TypedLogin> | null;
  return typeof value === "object" && value !== null && value.type === "typed_login" && Object.keys(value).length === 3
    && typeof value.username === "string" && value.username.length <= MAX_SAVE_USERNAME && !value.username.includes("\0")
    && typeof value.password === "string" && value.password.length <= MAX_SAVE_PASSWORD && !value.password.includes("\0");
}

/** Whether `message` is the page's script saying which of a card's fields it filled. */
export function isFilledCard(message: unknown): message is FilledCard {
  const value = message as Partial<FilledCard> | null;
  return typeof value === "object" && value !== null && value.type === "filled_card" && areSomeCardFields(value.fields);
}

/** Whether `message` is the page's script saying which of an identity's fields it filled. */
export function isFilledIdentity(message: unknown): message is FilledIdentity {
  const value = message as Partial<FilledIdentity> | null;
  return typeof value === "object" && value !== null && value.type === "filled_identity" && areSomeIdentityFields(value.fields);
}

/** Whether `message` is the page's script saying which fields it filled. */
export function isFilled(message: unknown): message is Filled {
  const value = message as Partial<Filled> | null;
  return typeof value === "object" && value !== null && value.type === "filled" && areFields(value.fields);
}

declare global {
  /** In a document the page's script was put into: that document's name. */
  // eslint-disable-next-line no-var
  var osmFillDocument: string | undefined;
}
