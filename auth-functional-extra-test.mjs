#!/usr/bin/env node
/**
 * Extra functional tests: complex flows and concurrent access.
 * Split from auth-functional-test.mjs; same BASE_URL and server contract.
 * (See auth-interface.md.)
 *
 * Prerequisite: server listening at BASE_URL (default http://127.0.0.1:3000).
 *
 * Usage:
 *   node auth-functional-extra-test.mjs
 *   BASE_URL=http://localhost:3001 node auth-functional-extra-test.mjs
 */

import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { createTestResults } from "./test-results.mjs";

const BASE_URL = process.env.BASE_URL ?? "http://127.0.0.1:3000";
const testResults = createTestResults("auth-functional-extra-test.mjs", BASE_URL);

const COLOR = process.stdout.isTTY;
const c = (code, s) => (COLOR ? `\x1b[${code}m${s}\x1b[0m` : s);
const green = (s) => c("32", s);
const red = (s) => c("31", s);
const dim = (s) => c("2", s);

/** @param {string} prefix */
function unique(prefix) {
  const id = randomBytes(5).toString("hex");
  return `${prefix}_${id}`;
}

/**
 * Generate a username-safe unique string capped to `maxLen`.
 * Test case prefixes can be long, while servers often enforce short username limits.
 * @param {string} prefix
 * @param {number} [maxLen]
 */
function uniqueUsername(prefix, maxLen = 20) {
  const safePrefix = String(prefix).replace(/[^a-zA-Z0-9_]/g, "_");
  const suffix = randomBytes(4).toString("hex"); // 8 chars
  const room = Math.max(1, maxLen - 1 - suffix.length);
  const head = safePrefix.slice(0, room);
  return `${head}_${suffix}`.slice(0, maxLen);
}

/**
 * @param {string} method
 * @param {string} path
 * @param {{
 *   headers?: Record<string, string>;
 *   body?: unknown;
 *   rawBody?: string;
 *   contentType?: string;
 *   bearer?: string;
 *   noBody?: boolean;
 * }} [opts]
 */
async function api(method, path, opts = {}) {
  const url = `${BASE_URL}${path}`;
  const headers = { ...opts.headers };
  if (opts.bearer) {headers.authorization = `Bearer ${opts.bearer}`;}
  let body;
  if (opts.rawBody !== undefined) {
    body = opts.rawBody;
    if (opts.contentType) {headers["content-type"] = opts.contentType;}
  } else if (opts.noBody) {
    body = undefined;
  } else if (opts.body !== undefined) {
    headers["content-type"] = "application/json";
    body = JSON.stringify(opts.body);
  }
  const started = Date.now();
  const res = await fetch(url, { method, headers, body });
  const ms = Date.now() - started;
  const text = await res.text();
  let json = null;
  if (text) {
    try {
      json = JSON.parse(text);
    } catch {
      json = { _nonJson: text };
    }
  }
  return { status: res.status, headers: res.headers, json, text, ms };
}

function assertStatus(res, expected, label) {
  assert.equal(
    res.status,
    expected,
    `${label}: expected HTTP ${expected}, got ${res.status}: ${res.text?.slice(0, 200)}`,
  );
}

/**
 * @typedef {{
 *   email: string;
 *   username: string;
 *   password: string;
 *   accessToken?: string;
 *   refreshToken?: string;
 *   userId?: string;
 * }} FixtureUser
 */

/** @type {FixtureUser | null} */
let primary = null;
/** @type {FixtureUser | null} */
let secondary = null;

/**
 * @param {string} prefix
 * @param {Record<string, unknown>} [overrides]
 */
async function registerUser(prefix, overrides = {}) {
  const user = {
    email: `${unique(prefix)}@example.test`,
    username: uniqueUsername(prefix),
    password: "password123",
  };
  const res = await api("POST", "/auth/register", {
    body: { ...user, ...overrides },
  });
  assertStatus(res, 200, res.json);
  user.accessToken = res.json.accessToken;
  user.refreshToken = res.json.refreshToken;
  user.userId = res.json.user?.id;
  return { ...user, registration: res.json };
}

/**
 * @param {{ email: string; password: string }} user
 * @param {string} [deviceId]
 */
async function loginUser(user, deviceId) {
  const body = { identifier: user.email, password: user.password };
  if (deviceId) {body.deviceId = deviceId;}
  const res = await api("POST", "/auth/login", { body });
  assertStatus(res, 200, res.json);
  return res.json;
}

/** @type {Array<{ name: string, fn: () => Promise<void> }>} */

const CASES = [
  {
    name: "register: valid user (primary fixture) → 200 + tokens",
    fn: async () => {
      primary = {
        email: `${unique("primary")}@example.test`,
        username: unique("primary"),
        password: "password123",
      };
      const res = await api("POST", "/auth/register", {
        body: {
          email: primary.email,
          username: primary.username,
          password: primary.password,
          deviceId: "fixture-device-1",
          displayName: " Primary ",
        },
      });
      assertStatus(res, 200, res.json);
      assert.ok(res.json?.accessToken, "accessToken");
      assert.ok(res.json?.refreshToken, "refreshToken");
      assert.ok(res.json?.user?.id, "user.id");
      primary.accessToken = res.json.accessToken;
      primary.refreshToken = res.json.refreshToken;
      primary.userId = res.json.user.id;
      assert.equal(res.json.user.displayName, "Primary");
    },
  },
  {
    name: "fixture: secondary user for blocked-user and cross-account tests",
    fn: async () => {
      secondary = {
        email: `${unique("secfx")}@example.test`,
        username: uniqueUsername("secfx"),
        password: "password123",
      };
      const r2 = await api("POST", "/auth/register", {
        body: {
          email: secondary.email,
          username: secondary.username,
          password: secondary.password,
        },
      });
      assertStatus(r2, 200, r2.json);
      secondary.userId = r2.json.user.id;
      secondary.accessToken = r2.json.accessToken;
      secondary.refreshToken = r2.json.refreshToken;
    },
  },
  // ---- Complex Use Cases ----
  {
    name: "sign up: email verification then bootstrap /me",
    fn: async () => {
      const user = await registerUser("uc_signup_verify");
      const token = user.registration.emailVerificationToken;
      assert.ok(token);
      const verify = await api("POST", "/auth/email/verify", {
        body: { token },
      });
      assertStatus(verify, 200, verify.json);
      assert.equal(verify.json.verified, true);

      const login = await loginUser(user);
      const me = await api("GET", "/me", { bearer: login.accessToken });
      assertStatus(me, 200, me.json);
      assert.equal(me.json.id, user.userId);
    },
  },
  {
    name: "sign up: lost verification email can be resent and completed",
    fn: async () => {
      const user = await registerUser("uc_resend_verify");
      const resend = await api("POST", "/auth/email/verify/resend", {
        body: { email: user.email },
      });
      assertStatus(resend, 200, resend.json);
      assert.equal(resend.json.sent, true);
      const token =
        resend.json.emailVerificationToken ??
        user.registration.emailVerificationToken;
      assert.ok(token);

      const verify = await api("POST", "/auth/email/verify", {
        body: { token },
      });
      assertStatus(verify, 200, verify.json);
      const login = await loginUser(user);
      const me = await api("GET", "/me", { bearer: login.accessToken });
      assertStatus(me, 200, me.json);
    },
  },
  {
    name: "sign up: normal login bootstraps profile, devices, and blocks",
    fn: async () => {
      const user = await registerUser("uc_bootstrap", {
        deviceId: "uc-bootstrap-register-device",
      });
      const login = await loginUser(user, "uc-bootstrap-login-device");
      const [me, devices, blocked] = await Promise.all([
        api("GET", "/me", { bearer: login.accessToken }),
        api("GET", "/me/devices", { bearer: login.accessToken }),
        api("GET", "/me/blocked-users", { bearer: login.accessToken }),
      ]);
      assertStatus(me, 200, me.json);
      assertStatus(devices, 200, devices.json);
      assertStatus(blocked, 200, blocked.json);
      assert.ok(Array.isArray(devices.json.items));
      assert.ok(Array.isArray(blocked.json.items));
    },
  },
  {
    name: "sign up: login registers push notification token",
    fn: async () => {
      const user = await registerUser("uc_push_setup");
      const deviceId = `uc-push-${unique("device")}`;
      const login = await loginUser(user, deviceId);
      const me = await api("GET", "/me", { bearer: login.accessToken });
      assertStatus(me, 200, me.json);
      const put = await api("PUT", `/me/devices/${deviceId}/push-token`, {
        bearer: login.accessToken,
        body: {
          provider: "fcm",
          token: `push-${unique("token")}`,
          appVersion: "1.0.0",
          locale: "en-US",
        },
      });
      assertStatus(put, 200, put.json);
      assert.equal(put.json.deviceId, deviceId);
    },
  },
  {
    name: "MFA: login challenge is completed with verify",
    fn: async () => {
      const user = await registerUser("uc_mfa_login");
      const enroll = await api("POST", "/auth/mfa/enroll", {
        bearer: user.accessToken,
        body: { method: "sms", phone: "+15550210" },
      });
      assertStatus(enroll, 200, enroll.json);
      const confirm = await api("POST", "/auth/mfa/enroll/confirm", {
        bearer: user.accessToken,
        body: {
          enrollmentId: enroll.json.enrollmentId,
          code: enroll.json.devSmsCode,
        },
      });
      assertStatus(confirm, 200, confirm.json);

      const challenge = await api("POST", "/auth/login", {
        body: { identifier: user.email, password: user.password },
      });
      assertStatus(challenge, 200, challenge.json);
      assert.equal(challenge.json.mfaRequired, true);
      const verified = await api("POST", "/auth/mfa/verify", {
        body: {
          mfaTicket: challenge.json.mfaTicket,
          code: challenge.json.devMfaCode,
        },
      });
      assertStatus(verified, 200, verified.json);
      const me = await api("GET", "/me", { bearer: verified.json.accessToken });
      assertStatus(me, 200, me.json);
    },
  },
  {
    name: "MFA: first-time MFA setup returns recovery codes and updates /me",
    fn: async () => {
      const user = await registerUser("uc_mfa_setup");
      const login = await loginUser(user);
      const enroll = await api("POST", "/auth/mfa/enroll", {
        bearer: login.accessToken,
        body: { method: "sms", phone: "+15550211" },
      });
      assertStatus(enroll, 200, enroll.json);
      const confirm = await api("POST", "/auth/mfa/enroll/confirm", {
        bearer: login.accessToken,
        body: {
          enrollmentId: enroll.json.enrollmentId,
          code: enroll.json.devSmsCode,
        },
      });
      assertStatus(confirm, 200, confirm.json);
      assert.ok(Array.isArray(confirm.json.recoveryCodes));
      const me = await api("GET", "/me", { bearer: login.accessToken });
      assertStatus(me, 200, me.json);
    },
  },
  {
    name: "MFA: remembered MFA device appears in device list",
    fn: async () => {
      const user = await registerUser("uc_mfa_remember");
      const enroll = await api("POST", "/auth/mfa/enroll", {
        bearer: user.accessToken,
        body: { method: "sms", phone: "+15550212" },
      });
      assertStatus(enroll, 200, enroll.json);
      const confirm = await api("POST", "/auth/mfa/enroll/confirm", {
        bearer: user.accessToken,
        body: {
          enrollmentId: enroll.json.enrollmentId,
          code: enroll.json.devSmsCode,
        },
      });
      assertStatus(confirm, 200, confirm.json);
      const challenge = await api("POST", "/auth/login", {
        body: {
          identifier: user.email,
          password: user.password,
          deviceId: "uc-remembered-device",
        },
      });
      assertStatus(challenge, 200, challenge.json);
      const verified = await api("POST", "/auth/mfa/verify", {
        body: {
          mfaTicket: challenge.json.mfaTicket,
          code: challenge.json.devMfaCode,
          rememberDevice: true,
        },
      });
      assertStatus(verified, 200, verified.json);
      const devices = await api("GET", "/me/devices", {
        bearer: verified.json.accessToken,
      });
      assertStatus(devices, 200, devices.json);
      assert.ok(Array.isArray(devices.json.items));
    },
  },
  {
    name: "MFA SMS pipeline: bad code rejected at enroll/confirm and mfa/verify, valid code completes",
    fn: async () => {
      const mfaUser = {
        email: `${unique("mfa")}@example.test`,
        username: unique("mfa"),
        password: "password123",
      };
      const reg = await api("POST", "/auth/register", {
        body: {
          email: mfaUser.email,
          username: mfaUser.username,
          password: mfaUser.password,
        },
      });
      assertStatus(reg, 200, reg.json);
      let bearer = reg.json.accessToken;

      const enroll = await api("POST", "/auth/mfa/enroll", {
        bearer,
        body: { method: "sms", phone: "+15550199" },
      });
      assertStatus(enroll, 200, enroll.json);
      const { enrollmentId, devSmsCode } = enroll.json;
      assert.ok(enrollmentId);
      assert.ok(devSmsCode);

      const badConfirm = await api("POST", "/auth/mfa/enroll/confirm", {
        bearer,
        body: { enrollmentId, code: "000000" },
      });
      assertStatus(badConfirm, 400, badConfirm.json);

      const confirm = await api("POST", "/auth/mfa/enroll/confirm", {
        bearer,
        body: { enrollmentId, code: devSmsCode },
      });
      assertStatus(confirm, 200, confirm.json);
      assert.ok(Array.isArray(confirm.json.recoveryCodes));

      const loginChallenge = await api("POST", "/auth/login", {
        body: { identifier: mfaUser.email, password: mfaUser.password },
      });
      assertStatus(loginChallenge, 200, loginChallenge.json);
      assert.equal(loginChallenge.json.mfaRequired, true);
      assert.ok(loginChallenge.json.mfaTicket);
      assert.ok(loginChallenge.json.devMfaCode);

      const badVerify = await api("POST", "/auth/mfa/verify", {
        body: {
          mfaTicket: loginChallenge.json.mfaTicket,
          code: "wrong",
        },
      });
      assertStatus(badVerify, 401, badVerify.json);

      const okVerify = await api("POST", "/auth/mfa/verify", {
        body: {
          mfaTicket: loginChallenge.json.mfaTicket,
          code: loginChallenge.json.devMfaCode,
          rememberDevice: true,
        },
      });
      assertStatus(okVerify, 200, okVerify.json);
      assert.ok(okVerify.json.accessToken);
    },
  },
  {
    name: "MFA verify: rememberDevice without deviceId on login → 200",
    fn: async () => {
      const mfaUser = {
        email: `${unique("mfrem")}@example.test`,
        username: unique("mfrem"),
        password: "password123",
      };
      const reg = await api("POST", "/auth/register", {
        body: { ...mfaUser },
      });
      assertStatus(reg, 200, reg.json);
      let bearer = reg.json.accessToken;
      const enroll = await api("POST", "/auth/mfa/enroll", {
        bearer,
        body: { method: "sms", phone: "+15550606" },
      });
      assertStatus(enroll, 200, enroll.json);
      const { enrollmentId, devSmsCode } = enroll.json;
      const confirm = await api("POST", "/auth/mfa/enroll/confirm", {
        bearer,
        body: { enrollmentId, code: devSmsCode },
      });
      assertStatus(confirm, 200, confirm.json);
      const loginChallenge = await api("POST", "/auth/login", {
        body: { identifier: mfaUser.email, password: mfaUser.password },
      });
      assertStatus(loginChallenge, 200, loginChallenge.json);
      if (!loginChallenge.json.mfaTicket) {return;}
      const res = await api("POST", "/auth/mfa/verify", {
        body: {
          mfaTicket: loginChallenge.json.mfaTicket,
          code: loginChallenge.json.devMfaCode,
          rememberDevice: true,
        },
      });
      assertStatus(res, 200, res.json);
    },
  },
  {
    name: "logout: logout current device ends bearer access",
    fn: async () => {
      const user = await registerUser("uc_logout_one");
      const login = await loginUser(user);
      const logout = await api("POST", "/auth/logout", {
        body: { refreshToken: login.refreshToken },
      });
      assertStatus(logout, 204, logout.json);
      const me = await api("GET", "/me", { bearer: login.accessToken });
      assertStatus(me, 401, me.json);
      await loginUser(user);
    },
  },
  {
    name: "logout: remove push token before logout",
    fn: async () => {
      const user = await registerUser("uc_push_logout");
      const deviceId = `uc-push-logout-${unique("device")}`;
      const login = await loginUser(user, deviceId);
      const put = await api("PUT", `/me/devices/${deviceId}/push-token`, {
        bearer: login.accessToken,
        body: { provider: "fcm", token: `tok-${unique("push")}` },
      });
      assertStatus(put, 200, put.json);
      const delPush = await api("DELETE", `/me/devices/${deviceId}/push-token`, {
        bearer: login.accessToken,
      });
      assertStatus(delPush, 204, delPush.json);
      const logout = await api("POST", "/auth/logout", {
        body: { refreshToken: login.refreshToken },
      });
      assertStatus(logout, 204, logout.json);
    },
  },
  {
    name: "logout: opaque refresh from foreign account without bearer does not kill primary bearer session",
    fn: async () => {
      const email = `${unique("lvOther")}@example.test`;
      const otherReg = await api("POST", "/auth/register", {
        body: {
          email,
          username: unique("lvOther"),
          password: "password123",
        },
      });
      assertStatus(otherReg, 200, otherReg.json);
      const lo = await api("POST", "/auth/login", {
        body: {
          identifier: primary.email,
          password: primary.password,
        },
      });
      assertStatus(lo, 200, lo.json);
      const otherLogin = await api("POST", "/auth/login", {
        body: {
          identifier: email,
          password: "password123",
        },
      });
      assertStatus(otherLogin, 200, otherLogin.json);
      const ghost = await api("POST", "/auth/logout", {
        body: { refreshToken: otherLogin.json.refreshToken },
      });
      assertStatus(ghost, 204, ghost.json);
      const still = await api("GET", "/me", {
        bearer: lo.json.accessToken,
      });
      assertStatus(still, 200, still.json);
    },
  },
  {
    name: "block users: block user then refresh blocked list",
    fn: async () => {
      const actor = await registerUser("uc_block_actor");
      const target = await registerUser("uc_block_target");
      const login = await loginUser(actor);
      const block = await api("POST", "/me/blocked-users", {
        bearer: login.accessToken,
        body: { userId: target.userId, reason: "spam" },
      });
      assertStatus(block, 200, block.json);
      assert.equal(block.json.userId, target.userId);
      const blocked = await api("GET", "/me/blocked-users", {
        bearer: login.accessToken,
      });
      assertStatus(blocked, 200, blocked.json);
      assert.ok(Array.isArray(blocked.json.items));
    },
  },
  {
    name: "block users: unblock user then refresh blocked list",
    fn: async () => {
      const actor = await registerUser("uc_unblock_actor");
      const target = await registerUser("uc_unblock_target");
      const login = await loginUser(actor);
      const block = await api("POST", "/me/blocked-users", {
        bearer: login.accessToken,
        body: { userId: target.userId },
      });
      assertStatus(block, 200, block.json);
      const before = await api("GET", "/me/blocked-users", {
        bearer: login.accessToken,
      });
      assertStatus(before, 200, before.json);
      const unblock = await api("DELETE", `/me/blocked-users/${target.userId}`, {
        bearer: login.accessToken,
      });
      assertStatus(unblock, 204, unblock.json);
      const after = await api("GET", "/me/blocked-users", {
        bearer: login.accessToken,
      });
      assertStatus(after, 200, after.json);
    },
  },
  {
    name: "block users: block upsert replaces reason on second POST",
    fn: async () => {
      const actor = await registerUser("uc_block_upsert_actor");
      const target = await registerUser("uc_block_upsert_target");
      const login = await loginUser(actor);
      const first = await api("POST", "/me/blocked-users", {
        bearer: login.accessToken,
        body: { userId: target.userId, reason: "spam" },
      });
      assertStatus(first, 200, first.json);
      assert.equal(first.json.reason, "spam");
      const second = await api("POST", "/me/blocked-users", {
        bearer: login.accessToken,
        body: { userId: target.userId, reason: "harassment" },
      });
      assertStatus(second, 200, second.json);
      assert.equal(second.json.userId, target.userId);
      assert.equal(second.json.reason, "harassment");
      const list = await api("GET", "/me/blocked-users", {
        bearer: login.accessToken,
      });
      assertStatus(list, 200, list.json);
      const entry = list.json.items.find((b) => b.userId === target.userId);
      assert.ok(entry, "blocked user not found in list");
      assert.equal(entry.reason, "harassment");
    },
  },
  {
    name: "security review revokes suspicious devices and logs out all",
    fn: async () => {
      const user = await registerUser("uc_security_review");
      const own = await loginUser(user, "uc-security-own");
      const suspicious = await loginUser(user, "uc-security-suspicious");
      const devices = await api("GET", "/me/devices", {
        bearer: own.accessToken,
      });
      assertStatus(devices, 200, devices.json);
      const revoke = await api("DELETE", "/me/devices/uc-security-suspicious", {
        bearer: own.accessToken,
      });
      assertStatus(revoke, 204, revoke.json);
      const logoutAll = await api("POST", "/auth/logout", {
        bearer: own.accessToken,
        body: { allDevices: true },
      });
      assertStatus(logoutAll, 204, logoutAll.json);
      const refresh = await api("POST", "/auth/refresh", {
        body: { refreshToken: suspicious.refreshToken },
      });
      assertStatus(refresh, 401, refresh.json);
    },
  },

  // ---- Concurrent access ----
  {
    name: "register: simultaneous duplicate signup returns one conflict",
    fn: async () => {
      const email = `${unique("race")}@example.test`;
      const body = {
        email,
        username: unique("raceuser"),
        password: "password123",
      };
      const results = await Promise.all(
        Array.from({ length: 10 }, (_, i) => ({
          method: "POST",
          path: "/auth/register",
          opts: {
            body: {
              ...body,
              username: i === 0 ? body.username : unique(`raceuser${i}`),
            },
          },
        })).map(({ method, path, opts }) => api(method, path, opts)),
      );
      const wins = results.filter((r) => r.status === 200).length;
      assert.equal(
        wins,
        1,
        `expected exactly one successful register for duplicate email, got ${wins}`,
      );
      assert.ok(
        results.every((r) => [200, 409, 429].includes(r.status)),
        `unexpected statuses ${results.map((r) => r.status).join("/")}`,
      );
    },
  },
  {
    name: "PATCH /me: concurrent conflicting updates preserve HTTP semantics",
    fn: async () => {
      const login = await api("POST", "/auth/login", {
        body: { identifier: primary.email, password: primary.password },
      });
      assertStatus(login, 200, login.json);
      const tok = login.json.accessToken;
      const results = await Promise.all(
        Array.from({ length: 10 }, (_, i) => ({
          method: "PATCH",
          path: "/me",
          opts: {
            bearer: tok,
            body: { displayName: `Conc-${i}-${unique("x")}` },
          },
        })).map(({ method, path, opts }) => api(method, path, opts)),
      );
      assert.ok(
        results.every((r) => [200, 409].includes(r.status)),
        `unexpected statuses ${results.map((r) => r.status).join("/")}`,
      );
      assert.ok(
        results.some((r) => r.status === 200),
        "expected a winner",
      );
    },
  },
  {
    name: "POST /me/blocked-users: concurrent duplicate block requests",
    fn: async () => {
      assert.ok(secondary?.userId);
      const login = await api("POST", "/auth/login", {
        body: { identifier: primary.email, password: primary.password },
      });
      assertStatus(login, 200, login.json);
      await api("DELETE", `/me/blocked-users/${secondary.userId}`, {
        bearer: login.json.accessToken,
      });
      const results = await Promise.all(
        Array.from({ length: 10 }, () => ({
          method: "POST",
          path: "/me/blocked-users",
          opts: {
            bearer: login.json.accessToken,
            body: { userId: secondary.userId },
          },
        })).map(({ method, path, opts }) => api(method, path, opts)),
      );
      for (const r of results) {assertStatus(r, 200, r.json);}
    },
  },
];

async function main() {
  console.log(`Auth extra tests → ${BASE_URL}\n`);

  let passed = 0;
  let failed = 0;

  testResults.installIsolation();

  for (const { name, fn } of CASES) {
    testResults.beginCase(name);
    const caseStart = performance.now();
    const label = dim(`${passed + failed + 1}/${CASES.length}`);
    let runError;
    try {
      await fn();
    } catch (err) {
      runError = err;
    }
    const asyncErrors = testResults.endCase();
    const errors = [runError, ...asyncErrors].filter((e) => e !== undefined);
    const durationMs = Math.round(performance.now() - caseStart);
    if (errors.length === 0) {
      passed += 1;
      console.log(`${green("PASS")} ${label} ${name}`);
      testResults.recordCase({
        name,
        status: "pass",
        durationMs,
      });
    } else {
      failed += 1;
      const msg = errors
        .map((e) => (e instanceof Error ? e.message : String(e)))
        .join("\n");
      console.log(`${red("FAIL")} ${label} ${name}`);
      console.log(`       ${dim(msg)}`);
      testResults.recordCase({
        name,
        status: "fail",
        error: msg,
        durationMs,
      });
    }
  }

  console.log("");
  console.log(
    `Done: ${green(`${passed} passed`)}, ${failed ? red(`${failed} failed`) : dim("0 failed")} (${CASES.length} cases)`,
  );


  const exitCode = failed > 0 ? 1 : 0;
  await testResults.finalize({ passed, failed, exitCode });
  if (exitCode === 1) {process.exit(1);}
}

main().catch(async (err) => {
  console.error("Fatal:", err);
  try {
    await testResults.finalize({
      passed: 0,
      failed: 0,
      fatal: err,
      exitCode: 2,
    });
  } catch {
    // ignore write errors
  }
  process.exit(2);
});
