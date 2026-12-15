// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
// Put into a page's documents, the page itself and the frames in it the
// extension may reach, when the owner asks for a fill there. It finds the
// login form (in the page itself only) and a card form's fields, and later
// puts a user name and password, or a card, into them. It never submits a
// form and shows nothing in the page. It runs apart from the page's
// scripts, which cannot read it.

import { looksLikeSinglePasswordSignup } from "./form-detect";
import type { ToPage, FromPage } from "./page";
import { CARD_FIELDS, IDENTITY_FIELDS, MAX_PASSWORD_LENGTH_HINT, MAX_SAVE_PASSWORD, MAX_SAVE_USERNAME, type CardField, type CardValues, type IdentityField, type IdentityValues } from "./protocol";

type Target = {
  username: HTMLInputElement | null;
  password: HTMLInputElement | null;
  currentPassword: HTMLInputElement | null;
  newPasswords: HTMLInputElement[];
  newPasswordMaxLength: number;
};

/** Names this document. A navigation loads another, with another name. */
const documentId = crypto.randomUUID();

// Cache un-clobberable DOM prototype descriptors so page elements with
// `id`/`name` matching `activeElement`, `querySelectorAll`, `elements`, or
// `form` cannot spoof form discovery.
const getActiveElement = Object.getOwnPropertyDescriptor(Document.prototype, "activeElement")?.get;
const docQuerySelectorAll = Document.prototype.querySelectorAll;
const getFormElements = Object.getOwnPropertyDescriptor(HTMLFormElement.prototype, "elements")?.get;
const getInputForm = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "form")?.get;

/** An input or select the owner can see and type into now. */
function isVisibleControl(element: CardElement): boolean {
  if (element.disabled || (element instanceof HTMLInputElement && element.readOnly)) return false;
  if (window.innerWidth < 4 || window.innerHeight < 4) return false;
  if (element.getClientRects().length === 0) return false;
  const box = element.getBoundingClientRect();
  if (box.width < 4 || box.height < 4) return false;
  const check = (element as { checkVisibility?: (options: object) => boolean }).checkVisibility;
  if (check && !check.call(element, { opacityProperty: true, visibilityProperty: true, checkOpacity: true, checkVisibilityCSS: true })) {
    return false;
  }
  let visLeft = box.left;
  let visTop = box.top;
  let visRight = box.right;
  let visBottom = box.bottom;
  let opacity = 1;
  let current: Element | null = element;
  while (current) {
    const style = getComputedStyle(current);
    if (style.display === "none" || style.visibility !== "visible") return false;
    const value = Number(style.opacity);
    if (Number.isFinite(value)) opacity *= value;
    if (opacity < 0.1) return false;
    const clipPath = style.clipPath;
    if (
      clipPath
      && clipPath !== "none"
      && (
        /^inset\(\s*(?:[5-9]\d|100)%/.test(clipPath)
        || /^circle\(\s*0(?:px|%)?\b/.test(clipPath)
        || /^polygon\(\s*0(?:px)?\s+0(?:px)?\s*\)/.test(clipPath)
      )
    ) {
      return false;
    }
    if (style.clip === "rect(0px, 0px, 0px, 0px)") return false;
    if (
      current !== element
      && (style.overflowX === "hidden" || style.overflowX === "clip" || style.overflowY === "hidden" || style.overflowY === "clip")
    ) {
      const parentBox = current.getBoundingClientRect();
      if (style.overflowX === "hidden" || style.overflowX === "clip") {
        visLeft = Math.max(visLeft, parentBox.left);
        visRight = Math.min(visRight, parentBox.right);
      }
      if (style.overflowY === "hidden" || style.overflowY === "clip") {
        visTop = Math.max(visTop, parentBox.top);
        visBottom = Math.min(visBottom, parentBox.bottom);
      }
      if (visRight - visLeft < 4 || visBottom - visTop < 4) return false;
    }
    const root: Node | null = current.parentElement
      ?? (current.getRootNode() instanceof ShadowRoot ? (current.getRootNode() as ShadowRoot).host : null);
    current = root instanceof Element ? root : null;
  }
  if (visRight < 4 || visBottom < 4) return false;
  if (window.top !== window) {
    const frameVisLeft = Math.max(visLeft, 0);
    const frameVisTop = Math.max(visTop, 0);
    const frameVisRight = Math.min(visRight, window.innerWidth);
    const frameVisBottom = Math.min(visBottom, window.innerHeight);
    if (frameVisRight - frameVisLeft < 4 || frameVisBottom - frameVisTop < 4) return false;
    try {
      const frame = window.frameElement;
      if (frame instanceof Element) {
        const frameBox = frame.getBoundingClientRect();
        const frameStyle = getComputedStyle(frame);
        if (
          frameBox.width < 4
          || frameBox.height < 4
          || frameStyle.display === "none"
          || frameStyle.visibility !== "visible"
          || Number(frameStyle.opacity) < 0.1
        ) {
          return false;
        }
      }
    } catch { /* cross-origin iframe */ }
  }
  return true;
}

/** An input the owner could type into now. */
function usable(element: Element | null): element is HTMLInputElement {
  return element instanceof HTMLInputElement && isVisibleControl(element);
}

function isPassword(input: HTMLInputElement): boolean {
  return input.type === "password";
}

function isName(input: HTMLInputElement): boolean {
  return input.type === "text" || input.type === "email" || input.type === "tel";
}

function looksLikeName(input: HTMLInputElement): boolean {
  return /username|email/i.test(input.autocomplete) || /user|email|login/i.test(`${input.name} ${input.id}`);
}

const CURRENT_PASSWORD_PARTS = ["현재", "기존"];
const CURRENT_PASSWORD_WORDS = new Set(["current", "old"]);

function autocompleteTokens(element: Element): string[] {
  return (element.getAttribute("autocomplete") ?? "").toLowerCase().split(/\s+/).filter(Boolean);
}

function isCurrentPasswordHint(input: HTMLInputElement): boolean {
  if (autocompleteTokens(input).includes("current-password")) return true;
  const names = [
    input.name,
    input.id,
    input.getAttribute("placeholder") ?? "",
    input.getAttribute("aria-label") ?? "",
    ...Array.from(input.labels ?? [], (label) => label.textContent ?? ""),
  ].filter(Boolean);
  if (names.some((name) => CURRENT_PASSWORD_PARTS.some((part) => name.toLowerCase().includes(part)))) return true;
  return names.flatMap(wordsOf).some((word) => CURRENT_PASSWORD_WORDS.has(word));
}

function collectSinglePasswordContext(passwordInput: HTMLInputElement, allInputs: HTMLInputElement[]): boolean {
  if (isCurrentPasswordHint(passwordInput)) return false;
  const form = (getInputForm ? getInputForm.call(passwordInput) : passwordInput.form) as HTMLFormElement | null;
  const scope: ParentNode = form ?? document;
  const submitTexts: string[] = [];
  const submitNodes = form
    ? Array.from(form.querySelectorAll("button, input[type='submit'], input[type='button']"))
    : Array.from(docQuerySelectorAll.call(document, "button[type='submit'], input[type='submit']"));
  for (const node of submitNodes) {
    if (node instanceof HTMLInputElement) {
      if (node.value.trim()) submitTexts.push(node.value.trim());
    } else if (node instanceof HTMLButtonElement) {
      const btnType = (node.getAttribute("type") ?? "submit").toLowerCase();
      if (btnType === "button" || btnType === "reset") continue;
      if (node.textContent?.trim()) submitTexts.push(node.textContent.trim());
    }
  }
  const headingTexts: string[] = [];
  const headingNodes = Array.from(scope.querySelectorAll("h1, h2, h3, legend")).slice(0, 6);
  for (const h of headingNodes) {
    const text = h.textContent?.trim();
    if (text) headingTexts.push(text);
  }
  if (headingTexts.length === 0 && document.title.trim()) {
    headingTexts.push(document.title.trim());
  }
  const passwordAttrText = [
    passwordInput.name,
    passwordInput.id,
    passwordInput.getAttribute("placeholder") ?? "",
    passwordInput.getAttribute("aria-label") ?? "",
    ...Array.from(passwordInput.labels ?? [], (label) => label.textContent ?? ""),
  ].filter(Boolean).join(" ");
  const extraSignupFieldCount = allInputs.filter((input) => {
    if (input === passwordInput || !usable(input)) return false;
    if (input.type === "checkbox") {
      const text = [input.name, input.id, ...Array.from(input.labels ?? [], (l) => l.textContent ?? "")].join(" ");
      return /terms|privacy|agree|consent|약관|동의/i.test(text);
    }
    if (input.type === "text" || input.type === "tel") {
      const text = [input.name, input.id, input.autocomplete, input.getAttribute("placeholder") ?? ""].join(" ");
      return /first|last|full.?name|given|family|display|nick|phone|mobile|invite|이름|성명|닉네임|전화|휴대폰/i.test(text);
    }
    return false;
  }).length;
  return looksLikeSinglePasswordSignup({
    urlPathAndHash: `${window.location.pathname} ${window.location.hash}`,
    formAction: form?.getAttribute("action") ?? "",
    formAttrText: form ? [form.id, form.name, form.getAttribute("aria-label") ?? ""].filter(Boolean).join(" ") : "",
    submitTexts,
    headingTexts,
    passwordAttrText,
    extraSignupFieldCount,
  });
}

/**
 * Finds the password inputs that take a new password (and its confirmation),
 * following the same rules as Android's `Form.newPasswords`, plus conservative
 * single-password sign-up page detection when `autocomplete="new-password"` is
 * omitted:
 * - Excludes numeric PIN fields (`inputmode="numeric"`).
 * - Uses inputs marked `autocomplete="new-password"` (plus any trailing
 *   non-current confirmation password input in the same form).
 * - When 2+ visible password inputs are present, takes all except any
 *   hinted/named as current/old password (or drops the first of 3+).
 * - When 1 visible password input is present without a current-password hint,
 *   recognizes explicit English/Korean sign-up forms conservatively.
 */
function findNewPasswords(passwords: HTMLInputElement[], allInputs: HTMLInputElement[]): HTMLInputElement[] {
  const candidates = passwords.filter((input) => input.inputMode.toLowerCase() !== "numeric");
  const said = candidates.filter((input) => autocompleteTokens(input).includes("new-password"));
  if (said.length > 0) {
    const firstNewIndex = candidates.indexOf(said[0]);
    const matched = candidates.filter(
      (input, index) => said.includes(input) || (index > firstNewIndex && !isCurrentPasswordHint(input)),
    );
    return matched.slice(0, 8);
  }
  if (candidates.length === 1) {
    return collectSinglePasswordContext(candidates[0], allInputs) ? [candidates[0]] : [];
  }
  if (candidates.length < 2) return [];
  const current = candidates.filter(isCurrentPasswordHint);
  if (current.length > 0) {
    return candidates.filter((input) => !current.includes(input)).slice(0, 8);
  }
  return (candidates.length >= 3 ? candidates.slice(1) : candidates).slice(0, 8);
}

/** Smallest positive `maxlength` declared by `inputs` (clamped to MAX_PASSWORD_LENGTH_HINT), or 0 if none. */
function newPasswordMaxLengthOf(inputs: HTMLInputElement[]): number {
  let smallest = 0;
  for (const input of inputs) {
    const limit = input.maxLength;
    if (limit > 0) {
      const clamped = Math.min(limit, MAX_PASSWORD_LENGTH_HINT);
      smallest = smallest === 0 ? clamped : Math.min(smallest, clamped);
    }
  }
  return smallest;
}

/** The fields of a login, sign-up, or change-password form among `inputs`, in document order. */
function among(inputs: HTMLInputElement[], focused: Element | null): Target | null {
  const fields = inputs.filter(usable);
  const passwords = fields.filter(isPassword);
  if (passwords.length > 0) {
    const newPasswords = findNewPasswords(passwords, fields);
    const currentPassword = newPasswords.length > 0
      ? passwords.find((input) => !newPasswords.includes(input)) ?? null
      : null;
    const password = (usable(focused) && isPassword(focused) ? focused : null) ?? currentPassword ?? passwords[0];
    const anchor = passwords[0];
    // The user name is asked for just before the first password field.
    const before = fields.filter((input) => isName(input) && (input.compareDocumentPosition(anchor) & Node.DOCUMENT_POSITION_FOLLOWING) !== 0);
    return {
      username: before[before.length - 1] ?? null,
      password,
      currentPassword,
      newPasswords,
      newPasswordMaxLength: newPasswordMaxLengthOf(newPasswords),
    };
  }
  // A form that asks for the user name first and the password on a later page.
  const username = (usable(focused) && isName(focused) ? focused : null) ?? fields.find((input) => isName(input) && looksLikeName(input)) ?? null;
  return username
    ? { username, password: null, currentPassword: null, newPasswords: [], newPasswordMaxLength: 0 }
    : null;
}

/** The login form the owner means: the one being typed into, else the first one in the page. */
function findTarget(): Target | null {
  const focused = (getActiveElement ? getActiveElement.call(document) : document.activeElement) as Element | null;
  const form = focused instanceof HTMLInputElement
    ? ((getInputForm ? getInputForm.call(focused) : focused.form) as HTMLFormElement | null)
    : null;
  const formControls = form instanceof HTMLFormElement
    ? Array.from((getFormElements ? getFormElements.call(form) : form.elements) as HTMLFormControlsCollection)
    : null;
  const inForm = formControls
    ? among(formControls.filter((element): element is HTMLInputElement => element instanceof HTMLInputElement), focused)
    : null;
  return inForm ?? among(Array.from(docQuerySelectorAll.call(document, "input") as NodeListOf<HTMLInputElement>), focused);
}

/** Puts `value` into `input` the way typing would, so that the page notices. */
function put(input: HTMLInputElement, value: string) {
  const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set;
  if (setter) setter.call(input, value);
  else input.value = value;
  input.dispatchEvent(new Event("input", { bubbles: true }));
  input.dispatchEvent(new Event("change", { bubbles: true }));
}

/** A card form's fields in this document, by what each asks for, in document order. */
type CardTarget = Map<CardField, CardElement[]>;
type CardElement = HTMLInputElement | HTMLSelectElement;

/** What a page's `autocomplete` says of a card's field. */
const CC_AUTOCOMPLETE: Record<string, CardField> = {
  "cc-number": "number", "cc-name": "cardholder", "cc-exp": "expiry", "cc-exp-month": "expiry_month", "cc-exp-year": "expiry_year", "cc-csc": "security_code",
};
/** What else an `autocomplete` may say without saying the field is something else. */
const SAYS_NOTHING = /^(on|off|shipping|billing|section-.*)$/;
/** The kinds of input a card's field can be. */
const CARD_INPUTS = new Set(["", "text", "tel", "number", "password"]);
// In a name, anywhere; Korean words take particles after them.
const CODE_PARTS = ["cvc", "cvv", "csc", "securitycode", "security_code", "security-code", "cardcode", "card_code", "보안코드", "보안 코드"];
const NUMBER_PARTS = ["cardnumber", "card_number", "card-number", "cardno", "card_no", "ccnumber", "cc_number", "ccnum", "카드번호", "카드 번호"];
const EXPIRY_PARTS = ["expir", "유효기간", "만료"];
const HOLDER_PARTS = ["cardholder", "card_holder", "card-holder", "nameoncard", "name_on_card", "holdername", "holder_name", "카드소유자", "소유자", "명의"];

/** The words of a name, `cardNumber` and `card_number` alike giving `card` and `number`. */
function wordsOf(name: string): string[] {
  return name.replace(/(\p{Ll})(\p{Lu})/gu, "$1 $2").toLowerCase().split(/[^\p{L}\p{N}]+/u).filter(Boolean);
}

/** What a field of a card form asks for, by its `autocomplete`, or else by its names, as the Android app reads a field. */
function cardFieldOf(element: CardElement): CardField | null {
  const tokens = (element.getAttribute("autocomplete") ?? "").toLowerCase().split(/\s+/).filter(Boolean);
  const said = tokens.map((token) => CC_AUTOCOMPLETE[token]).find(Boolean);
  if (said) return said;
  // A field that says it is something else, as an email address, is not a card's.
  if (tokens.some((token) => !SAYS_NOTHING.test(token))) return null;
  const names = [element.name, element.id, element.getAttribute("placeholder") ?? "", element.getAttribute("aria-label") ?? "",
    ...Array.from(element.labels ?? [], (label) => label.textContent ?? "")].filter(Boolean);
  const words = new Set(names.flatMap(wordsOf));
  const has = (parts: string[]) => names.some((name) => parts.some((part) => name.toLowerCase().includes(part)));
  const card = words.has("card") || words.has("cc");
  if (has(CODE_PARTS) || (card && words.has("cid"))) return "security_code";
  if (has(NUMBER_PARTS) || (card && ["number", "num", "no"].some((word) => words.has(word)))) return "number";
  if (
    has(EXPIRY_PARTS)
    || (words.has("exp") && (card || has(["month", "year", "월", "년", "valid", "thru"]) || words.has("mm") || words.has("yy") || words.has("yyyy")))
  ) {
    if (has(["month", "월"]) || words.has("mm")) return "expiry_month";
    if (has(["year", "년"]) || words.has("yy") || words.has("yyyy")) return "expiry_year";
    return "expiry";
  }
  if (has(HOLDER_PARTS) || (card && words.has("name"))) return "cardholder";
  return null;
}

/**
 * A card's field the owner can see and change now: enabled, drawn with a
 * size, and not hidden by its style or an ancestor's. A page cannot hide a
 * second field to have the security code beside the number.
 */
function shown(element: CardElement): boolean {
  return isVisibleControl(element);
}

/** The card form's fields in this document, if it has any. */
function findCard(): CardTarget {
  const found: CardTarget = new Map();
  for (const element of Array.from(docQuerySelectorAll.call(document, "input, select"))) {
    if (!(element instanceof HTMLSelectElement) && !(element instanceof HTMLInputElement && CARD_INPUTS.has(element.type))) continue;
    if (!shown(element)) continue;
    const field = cardFieldOf(element);
    if (field) found.set(field, [...(found.get(field) ?? []), element]);
  }
  return found;
}

/** Chooses the option of `select` whose text or value is `value`, or whose first number is one of `numbers`, the way choosing it would, so that the page notices. */
function choose(select: HTMLSelectElement, value: string, numbers: number[] = []): boolean {
  const options = Array.from(select.options);
  const first = (text: string) => Number(/\d+/.exec(text)?.[0] ?? NaN);
  const option = options.find((candidate) => candidate.value === value || candidate.text.trim() === value)
    ?? options.find((candidate) => numbers.includes(first(candidate.text)) || numbers.includes(first(candidate.value)));
  if (!option) return false;
  const setter = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value")?.set;
  if (setter) setter.call(select, option.value);
  else select.value = option.value;
  select.dispatchEvent(new Event("input", { bubbles: true }));
  select.dispatchEvent(new Event("change", { bubbles: true }));
  return true;
}

/** Puts `value` into a card's field. Nothing for an empty value. */
function putCard(element: CardElement, value: string, numbers: number[] = []): boolean {
  if (!value) return false;
  if (element instanceof HTMLSelectElement) return choose(element, value, numbers);
  put(element, value);
  return true;
}

/** Fills the card form's fields with `card`, as each takes it. Says which were filled. */
function fillCard(target: CardTarget, card: CardValues): CardField[] {
  const month = Number(card.expiryMonth);
  const fullYear = Number(card.expiryYear) < 100 ? 2000 + Number(card.expiryYear) : Number(card.expiryYear);
  const mm = card.expiryMonth ? String(month).padStart(2, "0") : "";
  const yy = card.expiryYear ? String(fullYear % 100).padStart(2, "0") : "";
  const yyyy = card.expiryYear ? String(fullYear) : "";
  const filled: CardField[] = [];
  for (const field of CARD_FIELDS) {
    const elements = (target.get(field) ?? []).filter((element) => element.isConnected && shown(element));
    const [element] = elements;
    if (!element) continue;
    let done = false;
    switch (field) {
      case "number": {
        // Whole in one field, or in turn over a split-PAN group in the same
        // container and form (at most 4 short inputs, maxLength <= 6).
        const splitPan = elements.length > 1 && elements.length <= 4
          && elements.every((part) => part instanceof HTMLInputElement && part.maxLength > 0 && part.maxLength <= 6 && part.form === element.form && part.parentElement === element.parentElement);
        const targets = splitPan ? elements : [element];
        let at = 0;
        targets.forEach((part, index) => {
          const length = index === targets.length - 1 ? card.number.length - at : part instanceof HTMLInputElement && part.maxLength > 0 ? part.maxLength : 4;
          if (putCard(part, card.number.slice(at, at + length))) done = true;
          at += length;
        });
        break;
      }
      case "cardholder": done = putCard(element, card.cardholder); break;
      case "security_code": done = putCard(element, card.securityCode); break;
      case "expiry_month": done = putCard(element, mm, [month]); break;
      case "expiry_year": done = putCard(element, element instanceof HTMLInputElement && element.maxLength === 2 ? yy : yyyy, [fullYear, fullYear % 100]); break;
      case "expiry": {
        if (!mm || !yy) break;
        const length = element instanceof HTMLInputElement ? element.maxLength : -1;
        const long = /yyyy/i.test(element.getAttribute("placeholder") ?? "");
        const text = length === 4 ? `${mm}${yy}` : length === 6 ? `${mm}${yyyy}` : length === 7 || (long && length !== 5) ? `${mm}/${yyyy}` : `${mm}/${yy}`;
        done = putCard(element, text);
        break;
      }
    }
    if (done) filled.push(field);
  }
  return filled;
}

/** An identity form's non-secret contact and address fields in this document. */
type IdentityTarget = Map<IdentityField, CardElement>;

const IDENTITY_AUTOCOMPLETE: Record<string, IdentityField> = {
  name: "full_name",
  "honorific-prefix": "title_prefix",
  "given-name": "first_name",
  "additional-name": "middle_name",
  "family-name": "last_name",
  organization: "company",
  email: "email",
  tel: "phone",
  "tel-national": "phone",
  "street-address": "address1",
  "address-line1": "address1",
  "address-line2": "address2",
  "address-line3": "address3",
  "address-level2": "city",
  "address-level1": "state",
  "postal-code": "postal_code",
  country: "country",
  "country-name": "country",
};

const IDENTITY_INPUTS = new Set(["", "text", "email", "tel"]);
const ADDRESS_FIELDS = new Set<IdentityField>(["address1", "address2", "city", "state", "postal_code", "country"]);
const IDENTITY_EXCLUDED_WORDS = new Set(["ssn", "passport", "license", "licence", "password", "passcode", "username", "login", "otp", "totp", "pin", "cvv", "cvc", "csc", "card"]);

/** What a non-secret identity field asks for, by `autocomplete` or conservative field naming. */
function identityFieldOf(element: CardElement): IdentityField | null {
  if (cardFieldOf(element) !== null) return null;
  const tokens = autocompleteTokens(element);
  const said = tokens.map((token) => IDENTITY_AUTOCOMPLETE[token]).find(Boolean);
  if (said) return said;
  if (tokens.some((token) => !SAYS_NOTHING.test(token))) return null;
  const names = [
    element.name,
    element.id,
    element.getAttribute("placeholder") ?? "",
    element.getAttribute("aria-label") ?? "",
    ...Array.from(element.labels ?? [], (label) => label.textContent ?? ""),
  ].filter(Boolean);
  const words = new Set(names.flatMap(wordsOf));
  if ([...words].some((word) => IDENTITY_EXCLUDED_WORDS.has(word))) return null;
  const joined = names.join(" ").toLowerCase();
  if (joined.includes("social security") || joined.includes("주민등록") || joined.includes("여권") || joined.includes("면허")) return null;
  if (element instanceof HTMLInputElement && element.type === "email") return "email";
  if (element instanceof HTMLInputElement && element.type === "tel") return "phone";
  if (joined.includes("first name") || joined.includes("given name") || words.has("fname") || (words.has("first") && words.has("name"))) return "first_name";
  if (joined.includes("middle name") || words.has("mname") || (words.has("middle") && words.has("name"))) return "middle_name";
  if (joined.includes("last name") || joined.includes("family name") || words.has("lname") || words.has("surname") || (words.has("last") && words.has("name"))) return "last_name";
  if (joined.includes("full name") || joined.includes("성명") || joined.includes("이름") || words.has("fullname")) return "full_name";
  if (words.has("company") || words.has("organization") || words.has("organisation") || joined.includes("회사")) return "company";
  if (words.has("email") || joined.includes("e-mail") || joined.includes("이메일")) return "email";
  if (words.has("phone") || words.has("telephone") || words.has("mobile") || joined.includes("전화") || joined.includes("휴대폰")) return "phone";
  if (joined.includes("address 2") || joined.includes("address line 2") || joined.includes("address2") || joined.includes("addr2") || joined.includes("상세주소")) return "address2";
  if (joined.includes("address 3") || joined.includes("address line 3") || joined.includes("address3") || joined.includes("addr3")) return "address3";
  if (joined.includes("street") || joined.includes("address 1") || joined.includes("address line 1") || joined.includes("address1") || joined.includes("addr1") || words.has("address") || joined.includes("주소")) return "address1";
  if (words.has("city") || words.has("locality") || joined.includes("도시")) return "city";
  if (words.has("state") || words.has("province") || words.has("region")) return "state";
  if (words.has("zip") || words.has("zipcode") || words.has("postcode") || joined.includes("postal") || joined.includes("우편번호")) return "postal_code";
  if (words.has("country") || joined.includes("국가")) return "country";
  return null;
}

/** Finds a contact/address identity form in the top-level document (requires >=2 fields or an address field). */
function findIdentity(): IdentityTarget {
  const found: IdentityTarget = new Map();
  for (const element of Array.from(docQuerySelectorAll.call(document, "input, select"))) {
    if (!(element instanceof HTMLSelectElement) && !(element instanceof HTMLInputElement && IDENTITY_INPUTS.has(element.type))) continue;
    if (!shown(element)) continue;
    const field = identityFieldOf(element);
    if (field && !found.has(field)) found.set(field, element);
  }
  const hasAddress = [...found.keys()].some((field) => ADDRESS_FIELDS.has(field));
  if (found.size < 2 && !hasAddress) return new Map();
  return found;
}

/** Chooses a select option matching `value` (exact or case-insensitive by value or text). */
function chooseOption(select: HTMLSelectElement, value: string): boolean {
  const lower = value.trim().toLowerCase();
  const option = Array.from(select.options).find((candidate) =>
    candidate.value.trim().toLowerCase() === lower || candidate.text.trim().toLowerCase() === lower);
  if (!option) return false;
  const setter = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value")?.set;
  if (setter) setter.call(select, option.value);
  else select.value = option.value;
  select.dispatchEvent(new Event("input", { bubbles: true }));
  select.dispatchEvent(new Event("change", { bubbles: true }));
  return true;
}

/** Fills the visible identity form fields with `identity`. Says which were filled. */
function fillIdentity(target: IdentityTarget, identity: IdentityValues): IdentityField[] {
  const values: Record<IdentityField, string> = {
    full_name: identity.fullName,
    title_prefix: identity.titlePrefix,
    first_name: identity.firstName,
    middle_name: identity.middleName,
    last_name: identity.lastName,
    company: identity.company,
    email: identity.email,
    phone: identity.phone,
    address1: identity.address1,
    address2: identity.address2,
    address3: identity.address3,
    city: identity.city,
    state: identity.state,
    postal_code: identity.postalCode,
    country: identity.country,
  };
  const filled: IdentityField[] = [];
  for (const field of IDENTITY_FIELDS) {
    const element = target.get(field);
    const value = values[field];
    if (!element || !value || !element.isConnected || !shown(element)) continue;
    const done = element instanceof HTMLSelectElement ? chooseOption(element, value) : (put(element, value), true);
    if (done) filled.push(field);
  }
  return filled;
}

/** Whether this document, the page itself or a frame in it, was opened over https and has the origin of its address. */
function isHttpsDocument(): boolean {
  return window.location.protocol === "https:" && self.origin === window.location.origin;
}

/**
 * Whether this is the page itself, opened over https, with the origin of its
 * address, and not a frame in another page. A page its site serves
 * sandboxed (`Content-Security-Policy: sandbox`) has the site's address but
 * an origin of its own, which no login is for.
 */
function isTopHttpsDocument(): boolean {
  return window.top === window && window.location.protocol === "https:" && self.origin === window.location.origin;
}

function readTypedUsername(target: Target | null): string {
  if (!target?.username || !target.username.isConnected || !usable(target.username)) return "";
  const raw = target.username.value.trim();
  if (!raw || raw.includes("\0") || raw.length > MAX_SAVE_USERNAME) return "";
  return raw;
}

function readTypedPassword(target: Target | null): string {
  if (!target) return "";
  const candidates = [...target.newPasswords, target.password, target.currentPassword].filter(
    (input): input is HTMLInputElement => input !== null && input.isConnected && usable(input),
  );
  for (const input of candidates) {
    const raw = input.value;
    if (raw.length > 0 && raw.length <= MAX_SAVE_PASSWORD && !raw.includes("\0")) {
      return raw;
    }
  }
  return "";
}

function attachPort(port: chrome.runtime.Port) {
  let target: Target | null = null;
  let card: CardTarget | null = null;
  let identity: IdentityTarget | null = null;
  let used = false;
  const say = (message: FromPage) => port.postMessage(message);
  // A browser may keep a document it has left, for the Back button, and
  // with it this connection. Leaving ends the request all the same: the
  // connection is closed here, and nothing is filled into this document
  // afterwards even if it is shown again.
  window.addEventListener("pagehide", () => {
    used = true;
    target = null;
    card = null;
    identity = null;
    port.disconnect();
  }, { once: true, capture: true });
  port.onMessage.addListener((message: ToPage) => {
    if (message.type === "prepare") {
      target = isTopHttpsDocument() ? findTarget() : null;
      card = isHttpsDocument() ? findCard() : null;
      identity = isTopHttpsDocument() ? findIdentity() : null;
      const found = card;
      const foundIdentity = identity;
      say({
        type: "prepared",
        documentId,
        origin: self.origin,
        fields: target ? [...(target.username ? ["username" as const] : []), ...(target.password ? ["password" as const] : [])] : [],
        card: found ? CARD_FIELDS.filter((field) => found.has(field)) : [],
        identity: foundIdentity ? IDENTITY_FIELDS.filter((field) => foundIdentity.has(field)) : [],
        newPassword: target && target.newPasswords.length > 0
          ? {
            count: target.newPasswords.length,
            maxLength: target.newPasswordMaxLength,
            hasCurrent: target.currentPassword !== null,
          }
          : null,
        typedUsername: readTypedUsername(target),
        hasTypedPassword: readTypedPassword(target).length > 0,
      });
      return;
    }
    if (message.type === "read_typed") {
      const allowed = !used && target !== null && isTopHttpsDocument()
        && message.documentId === documentId && message.origin === self.origin;
      say({
        type: "typed_login",
        username: allowed ? readTypedUsername(target) : "",
        password: allowed ? readTypedPassword(target) : "",
      });
      return;
    }
    if (message.type === "fill_card") {
      // One fill for one request, into the document it was asked for.
      const allowed = !used && card !== null && isHttpsDocument()
        && message.documentId === documentId && message.origin === self.origin;
      used = true;
      const filled = allowed && card ? fillCard(card, message.card) : [];
      card = null;
      identity = null;
      say({ type: "filled_card", fields: filled });
      return;
    }
    if (message.type === "fill_identity") {
      // One fill for one request, into the top-level document it was asked for.
      const allowed = !used && identity !== null && isTopHttpsDocument()
        && message.documentId === documentId && message.origin === self.origin;
      used = true;
      const filled = allowed && identity ? fillIdentity(identity, message.identity) : [];
      identity = null;
      card = null;
      say({ type: "filled_identity", fields: filled });
      return;
    }
    if (message.type !== "fill") return;
    // One fill for one request, into the document it was asked for.
    const allowed = !used && target !== null && isTopHttpsDocument()
      && message.documentId === documentId && message.origin === self.origin;
    used = true;
    const filled: ("username" | "password")[] = [];
    if (allowed && target) {
      const fillNew = message.target === "new_password"
        || (target.newPasswords.length > 0 && target.currentPassword === null);
      if (fillNew && target.newPasswords.length > 0) {
        // On a sign-up or change-password form, preserve a username already
        // typed in the page when the desktop app sent an empty username.
        if (target.username?.isConnected && usable(target.username) && message.username.length > 0) {
          put(target.username, message.username);
          filled.push("username");
        }
        let filledAny = false;
        for (const field of target.newPasswords) {
          if (field.isConnected && usable(field)) {
            put(field, message.password);
            filledAny = true;
          }
        }
        if (filledAny) filled.push("password");
      } else {
        if (target.username?.isConnected && usable(target.username)) { put(target.username, message.username); filled.push("username"); }
        const pwd = target.currentPassword ?? target.password;
        if (pwd?.isConnected && usable(pwd)) { put(pwd, message.password); filled.push("password"); }
      }
    }
    target = null;
    say({ type: "filled", fields: filled });
  });
}

// Done once per document: putting the script in again does nothing. The
// name stays where the extension can ask the browser for it later, to see
// that the tab still shows this document.
if (globalThis.osmFillDocument === undefined) {
  globalThis.osmFillDocument = documentId;
  // The background asks this document to open its own connection back so
  // that the browser process attests `port.sender` (tab, frame, origin, url).
  chrome.runtime.onMessage.addListener((message: unknown, sender, sendResponse) => {
    if (sender.id !== chrome.runtime.id) return;
    if (
      typeof message === "object"
      && message !== null
      && (message as { type?: unknown }).type === "connect"
      && typeof (message as { name?: unknown }).name === "string"
      && (message as { name: string }).name.startsWith("fill:")
    ) {
      const port = chrome.runtime.connect({ name: (message as { name: string }).name });
      attachPort(port);
      sendResponse({ ok: true });
    }
  });
}
