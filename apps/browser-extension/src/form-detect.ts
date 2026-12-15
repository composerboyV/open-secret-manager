// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
// Pure form-context heuristics shared by `content.ts` and `passkey-bridge.ts`
// (isolated from browser APIs so they can be unit-tested exhaustively).

export interface SinglePasswordContext {
  /** `location.pathname + " " + location.hash` (lowercased or raw). */
  urlPathAndHash: string;
  /** Form `action` attribute or pathname, if inside a `<form>`. */
  formAction: string;
  /** Form `id`, `name`, `aria-label`. */
  formAttrText: string;
  /** Visible text/value of submit buttons in the same form. */
  submitTexts: string[];
  /** Headings (`h1`/`h2`/`h3`/`legend`) scoped to the form, or page title/h1 if none. */
  headingTexts: string[];
  /** Password field's `name`, `id`, `placeholder`, `aria-label`, and `<label>` texts. */
  passwordAttrText: string;
  /** Count of additional non-username/non-password signup fields (e.g. name, phone, terms checkbox). */
  extraSignupFieldCount: number;
}

const LOGIN_PHRASE = /\b(sign[\s_-]*in|log[\s_-]*in|login|signin)\b|로그인/i;
const SIGNUP_SUBMIT_PHRASE = /\b(sign[\s_-]*up|create\s+(?:an?\s+|your\s+|my\s+)?account|register|join\s+now|get\s+started|new\s+account)\b|회원\s*가입|가입\s*하기|계정\s*(?:만들기|생성)/i;
const SIGNUP_URL_OR_FORM = /(?:^|[^a-z])(sign[-_]?up|register|registration|create[-_]?account|new[-_]?account|join|enroll|onboarding)(?:$|[^a-z])|회원\s*가입|가입/i;
const SIGNUP_PASSWORD_HINT = /\b(create|choose|set|new)\s+(?:a\s+|your\s+)?password\b|새\s*비밀번호|비밀번호\s*(?:설정|생성)|사용할\s*비밀번호/i;
const SIGNUP_HEADING_PHRASE = /\b(sign[\s_-]*up|create\s+(?:an?\s+|your\s+|my\s+)?account|register|new\s+account|set\s+(?:a\s+|your\s+)?password)\b|회원\s*가입|계정\s*(?:만들기|생성)|새\s*비밀번호/i;

/**
 * Conservatively determines whether a form with a single visible password
 * input (and no `autocomplete="new-password"` or `current-password` hint) is
 * actually a sign-up / account-creation form rather than a sign-in form.
 */
export function looksLikeSinglePasswordSignup(ctx: SinglePasswordContext): boolean {
  const joinedSubmit = ctx.submitTexts.join(" ").trim();
  const submitSaysLogin = joinedSubmit.length > 0 && LOGIN_PHRASE.test(joinedSubmit);
  const submitSaysSignup = joinedSubmit.length > 0 && SIGNUP_SUBMIT_PHRASE.test(joinedSubmit);

  // Explicit login submit button vetoes signup detection so login pages with
  // nearby "Create account" links are never misclassified.
  if (submitSaysLogin && !submitSaysSignup) return false;

  if (SIGNUP_PASSWORD_HINT.test(ctx.passwordAttrText)) return true;
  if (submitSaysSignup) return true;

  const joinedHeadings = ctx.headingTexts.join(" ").trim();
  const headingsSayLogin = joinedHeadings.length > 0 && LOGIN_PHRASE.test(joinedHeadings);
  const headingsSaySignup = joinedHeadings.length > 0 && SIGNUP_HEADING_PHRASE.test(joinedHeadings);
  if (headingsSayLogin && !headingsSaySignup) return false;
  if (headingsSaySignup) return true;

  if (SIGNUP_URL_OR_FORM.test(`${ctx.urlPathAndHash} ${ctx.formAction} ${ctx.formAttrText}`)) {
    return true;
  }

  if (ctx.extraSignupFieldCount >= 2) return true;

  return false;
}
