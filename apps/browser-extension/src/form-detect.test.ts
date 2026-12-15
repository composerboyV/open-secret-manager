// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
import assert from "node:assert/strict";
import test from "node:test";
import { looksLikeSinglePasswordSignup, type SinglePasswordContext } from "./form-detect.ts";

function ctx(overrides: Partial<SinglePasswordContext> = {}): SinglePasswordContext {
  return {
    urlPathAndHash: "/",
    formAction: "",
    formAttrText: "",
    submitTexts: [],
    headingTexts: [],
    passwordAttrText: "",
    extraSignupFieldCount: 0,
    ...overrides,
  };
}

test("detects single-password English and Korean sign-up forms without autocomplete=new-password", () => {
  assert.equal(
    looksLikeSinglePasswordSignup(ctx({ urlPathAndHash: "/signup", submitTexts: ["Create account"] })),
    true,
  );
  assert.equal(
    looksLikeSinglePasswordSignup(ctx({ urlPathAndHash: "/auth/register", submitTexts: ["Continue"] })),
    true,
  );
  assert.equal(
    looksLikeSinglePasswordSignup(ctx({ headingTexts: ["회원가입"], submitTexts: ["다음"] })),
    true,
  );
  assert.equal(
    looksLikeSinglePasswordSignup(ctx({ submitTexts: ["가입하기"] })),
    true,
  );
  assert.equal(
    looksLikeSinglePasswordSignup(ctx({ passwordAttrText: "Create a password" })),
    true,
  );
  assert.equal(
    looksLikeSinglePasswordSignup(ctx({ passwordAttrText: "사용할 비밀번호" })),
    true,
  );
  assert.equal(
    looksLikeSinglePasswordSignup(ctx({ submitTexts: ["Next"], extraSignupFieldCount: 2 })),
    true,
  );
});

test("does not misclassify sign-in forms as sign-up even when URL or page contains signup cues", () => {
  assert.equal(
    looksLikeSinglePasswordSignup(ctx({ urlPathAndHash: "/login", submitTexts: ["Sign in"] })),
    false,
  );
  assert.equal(
    looksLikeSinglePasswordSignup(ctx({ urlPathAndHash: "/signup", submitTexts: ["Log in"] })),
    false,
  );
  assert.equal(
    looksLikeSinglePasswordSignup(ctx({ urlPathAndHash: "/auth", submitTexts: ["로그인"], headingTexts: ["회원가입 안내"] })),
    false,
  );
  assert.equal(
    looksLikeSinglePasswordSignup(ctx({ urlPathAndHash: "/auth/signin", headingTexts: ["Sign in to Acme"], submitTexts: ["Continue"] })),
    false,
  );
  assert.equal(
    looksLikeSinglePasswordSignup(ctx({ urlPathAndHash: "/", submitTexts: ["Continue"] })),
    false,
  );
});
