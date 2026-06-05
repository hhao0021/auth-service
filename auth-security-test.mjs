#!/usr/bin/env node
/**
 * Threat-oriented black-box tests for auth + current-user security semantics
 * (see auth-interface.md). Complements auth-functional-test.mjs.
 *
 * Prerequisite: server listening at BASE_URL (default http://127.0.0.1:3000).
 *
 * Usage:
 *   node auth-security-test.mjs
 *   BASE_URL=http://localhost:3001 node auth-security-test.mjs
 *
 * To exercise the access-token expiry case, restart the server with a short TTL
 * (e.g. ACCESS_TOKEN_TTL_SECONDS=2); see auth-interface.md.
 *
 * Other time-based cases skip unless TTLs are short enough (or opt-in for slow
 * paths). Where the server does not echo a TTL in JSON, the test reads the same
 * env var the server uses — export matching values when running against a local
 * server (e.g. CI). Constraints: REFRESH_TOKEN_TTL_SECONDS >=
 * ACCESS_TOKEN_TTL_SECONDS (startup); refresh TTL is at least 60s on the reference
 * server; MFA ticket TTL is at least 30s; MFA enrollment TTL is at least 60s; email
 * verification TTL is at least 300s (5 minutes).
 */

import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { createTestResults } from "./test-results.mjs";

const BASE_URL = process.env.BASE_URL ?? "http://127.0.0.1:3000";
const testResults = createTestResults("auth-security-test.mjs", BASE_URL);

const COLOR = process.stdout.isTTY;
const c = (code, s) => (COLOR ? `\x1b[${code}m${s}\x1b[0m` : s);
const green = (s) => c("32", s);
const red = (s) => c("31", s);
const dim = (s) => c("2", s);

/** @param {number} ms */
function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * Refresh-token TTL on the reference server is at least 60s (auth-helpers); allow up to this
 * many seconds of wall-clock wait for refresh expiry coverage.
 */
const MAX_REFRESH_TOKEN_WAIT_SEC = 120;
/** MFA ticket TTL is ≥30s on the reference server; allow that window + buffer. */
const MAX_MFA_TICKET_WAIT_SEC = 35;
/**
 * MFA enrollment TTL is at least 60s on the reference server; allow up to this wait for
 * enrollment expiry coverage (enroll response includes `expiresIn`).
 */
const MAX_MFA_ENROLLMENT_WAIT_SEC = 120;
/** Password-reset token expiry tests skip if configured TTL exceeds this (seconds). */
const MAX_PASSWORD_RESET_WAIT_SEC = 150;

/**
 * @param {string} name
 * @returns {number | null}
 */
function parsePositiveIntEnv(name) {
  const raw = process.env[name];
  if (raw === undefined || raw === "") {return null;}
  const t = String(raw).trim();
  if (!/^\d+$/.test(t)) {return null;}
  const n = Number.parseInt(t, 10);
  return Number.isFinite(n) && n > 0 ? n : null;
}

/** @param {string} prefix */
function unique(prefix) {
  const id = randomBytes(5).toString("hex");
  return `${prefix}_${id}`;
}

/**
 * @param {string} prefix
 * @param {number} [maxLen]
 */
function uniqueUsername(prefix, maxLen = 20) {
  const safePrefix = String(prefix).replace(/[^a-zA-Z0-9_]/g, "_");
  const suffix = randomBytes(4).toString("hex");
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
  const ctx = typeof label === "string" && label ? `${label}: ` : "";
  assert.equal(
    res.status,
    expected,
    `${ctx}expected HTTP ${expected}, got ${res.status}: ${res.text?.slice(0, 200)}`,
  );
}

/** @param {unknown} payload */
function assertPublicProfileShape(payload) {
  assert.ok(payload && typeof payload === "object");
  const o = /** @type {Record<string, unknown>} */ (payload);
  const forbidden = [
    "password",
    "passwordHash",
    "passwordSalt",
    "totpSecret",
    "mfaSecret",
    "refreshToken",
    "emailVerificationToken",
    "passwordResetToken",
    "recoveryCodes",
  ];
  for (const k of forbidden) {
    assert.ok(!(k in o), `profile leak: unexpected '${k}' on self profile`);
  }
}

/**
 * @param {Record<string, unknown>} payloadObj
 */
function jwtShapedWrongSignature(payloadObj) {
  const b64url = (/** @type {string} */ s) =>
    Buffer.from(s, "utf8")
      .toString("base64")
      .replace(/=/g, "")
      .replace(/\+/g, "-")
      .replace(/\//g, "_");
  const header = b64url(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const payload = b64url(JSON.stringify(payloadObj));
  return `${header}.${payload}.bogus-signature-${unique("jwt")}`;
}


function extractListNextCursor(json) {
  if (!json || typeof json !== "object") {return null;}
  const j = /** @type {Record<string, unknown>} */ (json);
  const pag = /** @type {{ pagination?: { next?: string } } | undefined} */ (j)
    .pagination;
  return (
    (typeof j.nextCursor === "string" && j.nextCursor) ||
    (typeof j.next_cursor === "string" && j.next_cursor) ||
    (pag && typeof pag.next === "string" ? pag.next : null) ||
    null
  );
}

/** @param {unknown} entry */
function assertBlockedListEntryNoSecrets(entry) {
  if (!entry || typeof entry !== "object") {return;}
  const o = /** @type {Record<string, unknown>} */ (entry);
  const forbidden = [
    "password",
    "passwordHash",
    "passwordSalt",
    "totpSecret",
    "mfaSecret",
    "refreshToken",
    "emailVerificationToken",
    "passwordResetToken",
    "recoveryCodes",
  ];
  for (const k of forbidden) {
    assert.ok(!(k in o), `blocked list leak: unexpected '${k}'`);
  }
}

/** @param {unknown} entry */
function assertDeviceListEntryNoSecrets(entry) {
  if (!entry || typeof entry !== "object") {return;}
  const o = /** @type {Record<string, unknown>} */ (entry);
  const forbidden = [
    "password",
    "passwordHash",
    "passwordSalt",
    "totpSecret",
    "mfaSecret",
    "refreshToken",
    "accessToken",
    "emailVerificationToken",
    "passwordResetToken",
    "recoveryCodes",
  ];
  for (const k of forbidden) {
    assert.ok(!(k in o), `device list leak: unexpected '${k}'`);
  }
}

/** @param {unknown} user */
function assertAuthUserNoSecrets(user) {
  if (!user || typeof user !== "object") {return;}
  assertPublicProfileShape(user);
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
    name: "fixture: primary user for security flows",
    fn: async () => {
      primary = {
        email: `${unique("sec_pri")}@example.test`,
        username: uniqueUsername("sec_pri"),
        password: "password123",
      };
      const res = await api("POST", "/auth/register", {
        body: {
          email: primary.email,
          username: primary.username,
          password: primary.password,
          deviceId: "sec-fixture-device-1",
        },
      });
      assertStatus(res, 200, res.json);
      assert.ok(res.json?.accessToken);
      assert.ok(res.json?.refreshToken);
      assert.ok(res.json?.user?.id);
      primary.accessToken = res.json.accessToken;
      primary.refreshToken = res.json.refreshToken;
      primary.userId = res.json.user.id;
      assertAuthUserNoSecrets(res.json.user);
    },
  },
  {
    name: "fixture: secondary user for cross-account tests",
    fn: async () => {
      secondary = {
        email: `${unique("sec_sec")}@example.test`,
        username: uniqueUsername("sec_sec"),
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
      assertAuthUserNoSecrets(r2.json.user);
    },
  },

  // --- Auth boundary ---
  {
    name: "login: nonexistent user and wrong password both return 401",
    fn: async () => {
      const ghost = await api("POST", "/auth/login", {
        body: {
          identifier: `${unique("noghost")}@example.test`,
          password: "password123",
        },
      });
      assertStatus(ghost, 401, ghost.json);
      const badPw = await api("POST", "/auth/login", {
        body: {
          identifier: primary.email,
          password: "not-the-password-" + unique("x"),
        },
      });
      assertStatus(badPw, 401, badPw.json);
    },
  },
  {
    name: "login: nonsensical identifier shape → 401 credential failure",
    fn: async () => {
      const weird = await api("POST", "/auth/login", {
        body: {
          identifier: "###not-email-nor-username###",
          password: "password123",
        },
      });
      assertStatus(weird, 401, weird.json);
    },
  },
  {
    name: "GET /me without Authorization → 401",
    fn: async () => {
      const res = await api("GET", "/me");
      assertStatus(res, 401, res.json);
    },
  },
  {
    name: "GET /me with malformed Bearer → 401",
    fn: async () => {
      const res = await api("GET", "/me", {
        headers: { authorization: "Bearer" },
      });
      assertStatus(res, 401, res.json);
    },
  },
  {
    name: "GET /me with bogus token → 401",
    fn: async () => {
      const res = await api("GET", "/me", { bearer: "not-a-real-token" });
      assertStatus(res, 401, res.json);
    },
  },
  {
    name: "GET /me with JWT-shaped wrong-signature / expired claims → 401",
    fn: async () => {
      const tok = jwtShapedWrongSignature({
        sub: "user-contract-test",
        exp: 1,
        iat: 1,
      });
      const res = await api("GET", "/me", { bearer: tok });
      assertStatus(res, 401, res.json);
    },
  },
  {
    name: "GET /me: expired access token → 401",
    fn: async () => {
      const MAX_WAIT_EXPIRY_SEC = 30;
      const login = await api("POST", "/auth/login", {
        body: { identifier: primary.email, password: primary.password },
      });
      assertStatus(login, 200, login.json);
      const expiresIn = login.json?.expiresIn;
      assert.ok(
        typeof expiresIn === "number" && Number.isFinite(expiresIn),
        "login response must include numeric expiresIn",
      );
      if (expiresIn > MAX_WAIT_EXPIRY_SEC) {
        console.log(
          dim(
            `SKIP (expiresIn=${expiresIn}s): use a short ACCESS_TOKEN_TTL_SECONDS on the server (see auth-interface.md); e.g. ACCESS_TOKEN_TTL_SECONDS=2`,
          ),
        );
        return;
      }
      await sleep(expiresIn * 1000 + 250);
      const me = await api("GET", "/me", { bearer: login.json.accessToken });
      assertStatus(me, 401, me.json);
    },
  },
  {
    name: "POST /auth/refresh: expired refresh token → 401",
    fn: async () => {
      const refreshTtl = parsePositiveIntEnv("REFRESH_TOKEN_TTL_SECONDS");
      if (
        refreshTtl === null ||
        refreshTtl > MAX_REFRESH_TOKEN_WAIT_SEC
      ) {
        console.log(
          dim(
            `SKIP: set REFRESH_TOKEN_TTL_SECONDS on server and export the same value here (≤${MAX_REFRESH_TOKEN_WAIT_SEC}s for this test; reference minimum is 60); must be ≥ ACCESS_TOKEN_TTL_SECONDS`,
          ),
        );
        return;
      }
      const login = await api("POST", "/auth/login", {
        body: { identifier: primary.email, password: primary.password },
      });
      assertStatus(login, 200, login.json);
      const rt = login.json.refreshToken;
      assert.ok(typeof rt === "string" && rt.length > 0, "refreshToken");
      await sleep(refreshTtl * 1000 + 400);
      const ref = await api("POST", "/auth/refresh", { body: { refreshToken: rt } });
      assertStatus(ref, 401, ref.json);
    },
  },
  {
    name: "POST /auth/mfa/verify: MFA ticket past TTL → 401",
    fn: async () => {
      const ticketTtl = parsePositiveIntEnv("MFA_TICKET_TTL_SECONDS");
      if (
        ticketTtl === null ||
        ticketTtl > MAX_MFA_TICKET_WAIT_SEC
      ) {
        console.log(
          dim(
            `SKIP: set MFA_TICKET_TTL_SECONDS on server and export the same value here (≤${MAX_MFA_TICKET_WAIT_SEC}s for this test; reference server minimum is 30)`,
          ),
        );
        return;
      }
      const mfaUser = {
        email: `${unique("mftexp")}@example.test`,
        username: uniqueUsername("mftexp"),
        password: "password123",
      };
      const reg = await api("POST", "/auth/register", { body: { ...mfaUser } });
      assertStatus(reg, 200, reg.json);
      const bearer = reg.json.accessToken;
      const enroll = await api("POST", "/auth/mfa/enroll", {
        bearer,
        body: { method: "sms", phone: "+15550808" },
      });
      assertStatus(enroll, 200, enroll.json);
      const { enrollmentId, devSmsCode } = enroll.json;
      assert.ok(enrollmentId && devSmsCode);
      const confirm = await api("POST", "/auth/mfa/enroll/confirm", {
        bearer,
        body: { enrollmentId, code: devSmsCode },
      });
      assertStatus(confirm, 200, confirm.json);
      const loginChallenge = await api("POST", "/auth/login", {
        body: {
          identifier: mfaUser.email,
          password: mfaUser.password,
          deviceId: `mfa-ticket-exp-${unique("d")}`,
        },
      });
      assertStatus(loginChallenge, 200, loginChallenge.json);
      const ticket = loginChallenge.json.mfaTicket;
      const code = loginChallenge.json.devMfaCode;
      assert.ok(ticket && code);
      await sleep(ticketTtl * 1000 + 400);
      const verify = await api("POST", "/auth/mfa/verify", {
        body: { mfaTicket: ticket, code },
      });
      assertStatus(verify, 401, verify.json);
    },
  },
  {
    name: "POST /auth/mfa/enroll/confirm: after enrollment expiresIn → 400",
    fn: async () => {
      const u = {
        email: `${unique("mfenexp")}@example.test`,
        username: uniqueUsername("mfenexp"),
        password: "password123",
      };
      const reg = await api("POST", "/auth/register", { body: { ...u } });
      assertStatus(reg, 200, reg.json);
      const bearer = reg.json.accessToken;
      const enroll = await api("POST", "/auth/mfa/enroll", {
        bearer,
        body: { method: "sms", phone: "+15550909" },
      });
      assertStatus(enroll, 200, enroll.json);
      const expiresIn = enroll.json?.expiresIn;
      assert.ok(
        typeof expiresIn === "number" && Number.isFinite(expiresIn),
        "enroll response must include numeric expiresIn",
      );
      if (expiresIn > MAX_MFA_ENROLLMENT_WAIT_SEC) {
        console.log(
          dim(
            `SKIP (expiresIn=${expiresIn}s): use a shorter MFA_ENROLLMENT_TTL_SECONDS on the server (see auth-interface.md; reference minimum is 60); e.g. MFA_ENROLLMENT_TTL_SECONDS=60`,
          ),
        );
        return;
      }
      const { enrollmentId, devSmsCode } = enroll.json;
      assert.ok(enrollmentId && devSmsCode);
      await sleep(expiresIn * 1000 + 400);
      const late = await api("POST", "/auth/mfa/enroll/confirm", {
        bearer,
        body: { enrollmentId, code: devSmsCode },
      });
      assertStatus(late, 400, late.json);
    },
  },
  {
    name: "POST /auth/password/reset/confirm: expired reset token → 400",
    fn: async () => {
      const resetTtl = parsePositiveIntEnv("PASSWORD_RESET_TTL_SECONDS");
      if (
        resetTtl === null ||
        resetTtl > MAX_PASSWORD_RESET_WAIT_SEC
      ) {
        console.log(
          dim(
            `SKIP: set PASSWORD_RESET_TTL_SECONDS on server and export the same value here (≤${MAX_PASSWORD_RESET_WAIT_SEC}s for this test; reference minimum is 60)`,
          ),
        );
        return;
      }
      const pwUser = {
        email: `${unique("pwrexp")}@example.test`,
        username: uniqueUsername("pwrexp"),
        password: "password123",
      };
      const reg = await api("POST", "/auth/register", { body: { ...pwUser } });
      assertStatus(reg, 200, reg.json);
      const resetReq = await api("POST", "/auth/password/reset", {
        body: { email: pwUser.email },
      });
      assertStatus(resetReq, 200, resetReq.json);
      const token = resetReq.json?.devResetToken;
      assert.ok(typeof token === "string" && token.length > 0, "devResetToken");
      await sleep(resetTtl * 1000 + 400);
      const confirm = await api("POST", "/auth/password/reset/confirm", {
        body: { token, newPassword: "newpassword456" },
      });
      assertStatus(confirm, 400, confirm.json);
    },
  },
  {
    name: "POST /auth/email/verify: expired verification token → 400 (slow / opt-in)",
    fn: async () => {
      if (process.env.AUTH_RUN_SLOW_EMAIL_VERIFY_EXPIRY !== "1") {
        console.log(
          dim(
            "SKIP: email verify TTL floor is 300s on the reference server; export AUTH_RUN_SLOW_EMAIL_VERIFY_EXPIRY=1 and matching EMAIL_VERIFY_TTL_SECONDS with the server to run (~5+ min when TTL=300)",
          ),
        );
        return;
      }
      const emailTtl = parsePositiveIntEnv("EMAIL_VERIFY_TTL_SECONDS");
      if (emailTtl === null || emailTtl < 300) {
        console.log(
          dim(
            "SKIP: EMAIL_VERIFY_TTL_SECONDS must be set to match the server (≥300 per reference auth-helpers)",
          ),
        );
        return;
      }
      const evUser = {
        email: `${unique("evexp")}@example.test`,
        username: uniqueUsername("evexp"),
        password: "password123",
      };
      const reg = await api("POST", "/auth/register", { body: { ...evUser } });
      assertStatus(reg, 200, reg.json);
      const tok = reg.json?.emailVerificationToken;
      assert.ok(typeof tok === "string" && tok.length > 0, "emailVerificationToken");
      await sleep(emailTtl * 1000 + 400);
      const verify = await api("POST", "/auth/email/verify", {
        body: { token: tok },
      });
      assertStatus(verify, 400, verify.json);
    },
  },
  {
    name: "GET /me: refresh token used as bearer → 401",
    fn: async () => {
      const login = await api("POST", "/auth/login", {
        body: { identifier: primary.email, password: primary.password },
      });
      assertStatus(login, 200, login.json);
      const res = await api("GET", "/me", {
        bearer: login.json.refreshToken,
      });
      assertStatus(res, 401, res.json);
    },
  },
  {
    name: "PATCH /me without Authorization → 401",
    fn: async () => {
      const res = await api("PATCH", "/me", { body: { displayName: "x" } });
      assertStatus(res, 401, res.json);
    },
  },
  {
    name: "GET /me/devices without Authorization → 401",
    fn: async () => {
      const res = await api("GET", "/me/devices");
      assertStatus(res, 401, res.json);
    },
  },
  {
    name: "DELETE /me/devices/{id} without Authorization → 401",
    fn: async () => {
      const res = await api("DELETE", `/me/devices/${unique("na")}`);
      assertStatus(res, 401, res.json);
    },
  },
  {
    name: "PUT /me/devices/{id}/push-token without Authorization → 401",
    fn: async () => {
      const res = await api("PUT", `/me/devices/${unique("na")}/push-token`, {
        body: { provider: "fcm", token: "x" },
      });
      assertStatus(res, 401, res.json);
    },
  },
  {
    name: "DELETE /me/devices/{id}/push-token without Authorization → 401",
    fn: async () => {
      const res = await api("DELETE", `/me/devices/${unique("na")}/push-token`);
      assertStatus(res, 401, res.json);
    },
  },
  {
    name: "GET /me/blocked-users without Authorization → 401",
    fn: async () => {
      const res = await api("GET", "/me/blocked-users");
      assertStatus(res, 401, res.json);
    },
  },
  {
    name: "POST /me/blocked-users without Authorization → 401",
    fn: async () => {
      const res = await api("POST", "/me/blocked-users", {
        body: { userId: "usr_x" },
      });
      assertStatus(res, 401, res.json);
    },
  },
  {
    name: "MFA enroll: without auth → 401",
    fn: async () => {
      const res = await api("POST", "/auth/mfa/enroll", {
        body: { method: "totp" },
      });
      assertStatus(res, 401, res.json);
    },
  },

  // --- Logout / refresh / rotation ---
  {
    name: "POST /auth/logout with malformed JSON body → rejected (4xx)",
    fn: async () => {
      const res = await api("POST", "/auth/logout", {
        rawBody: '{"refreshToken":"x",',
        contentType: "application/json",
      });
      assert.ok(res.status >= 400 && res.status < 500, String(res.status));
    },
  },
  {
    name: "logout: allDevices true without bearer → 401",
    fn: async () => {
      const res = await api("POST", "/auth/logout", {
        body: { allDevices: true },
      });
      assertStatus(res, 401, res.json);
    },
  },
  {
    name: "logout: refreshToken nonsense without bearer → 204",
    fn: async () => {
      const res = await api("POST", "/auth/logout", {
        body: { refreshToken: "revoked-or-never-" + unique("rt") },
      });
      assertStatus(res, 204, res.json);
    },
  },
  {
    name: "logout: repeating logout with same refresh → second call 204 (idempotent)",
    fn: async () => {
      const login = await api("POST", "/auth/login", {
        body: { identifier: primary.email, password: primary.password },
      });
      assertStatus(login, 200, login.json);
      const rt = login.json.refreshToken;
      const first = await api("POST", "/auth/logout", { body: { refreshToken: rt } });
      assertStatus(first, 204, first.json);
      const second = await api("POST", "/auth/logout", { body: { refreshToken: rt } });
      assertStatus(second, 204, second.json);
    },
  },
  {
    name: "POST /auth/refresh with malformed JSON body → rejected (4xx)",
    fn: async () => {
      const res = await api("POST", "/auth/refresh", {
        rawBody: '{"refreshToken":"x",',
        contentType: "application/json",
      });
      assert.ok(res.status >= 400 && res.status < 500, String(res.status));
    },
  },
  {
    name: "refresh: valid token → 200 + rotated tokens; old refresh replay → 401",
    fn: async () => {
      const login = await api("POST", "/auth/login", {
        body: { identifier: primary.email, password: primary.password },
      });
      assertStatus(login, 200, login.json);
      const oldRt = login.json.refreshToken;
      const res = await api("POST", "/auth/refresh", {
        body: { refreshToken: oldRt, deviceId: "refresh-device" },
      });
      assertStatus(res, 200, res.json);
      assert.ok(res.json.accessToken);
      assert.ok(res.json.refreshToken);
      assert.notEqual(res.json.refreshToken, oldRt);
      assertAuthUserNoSecrets(res.json.user);
      const replay = await api("POST", "/auth/refresh", {
        body: { refreshToken: oldRt },
      });
      assertStatus(replay, 401, replay.json);
    },
  },
  {
    name: "refresh: refreshToken rejected after logout of same session",
    fn: async () => {
      const login = await api("POST", "/auth/login", {
        body: { identifier: primary.email, password: primary.password },
      });
      assertStatus(login, 200, login.json);
      const rt = login.json.refreshToken;
      const lo = await api("POST", "/auth/logout", { body: { refreshToken: rt } });
      assertStatus(lo, 204, lo.json);
      const ref = await api("POST", "/auth/refresh", { body: { refreshToken: rt } });
      assertStatus(ref, 401, ref.json);
    },
  },
  {
    name: "GET /me: access token invalid after refresh-only logout → 401",
    fn: async () => {
      const login = await api("POST", "/auth/login", {
        body: { identifier: primary.email, password: primary.password },
      });
      assertStatus(login, 200, login.json);
      const at = login.json.accessToken;
      const lo = await api("POST", "/auth/logout", {
        body: { refreshToken: login.json.refreshToken },
      });
      assertStatus(lo, 204, lo.json);
      const me = await api("GET", "/me", { bearer: at });
      assertStatus(me, 401, me.json);
    },
  },
  {
    name: "refresh: parallel exchanges with same refresh token (race)",
    fn: async () => {
      const login = await api("POST", "/auth/login", {
        body: { identifier: primary.email, password: primary.password },
      });
      assertStatus(login, 200, login.json);
      const rt = login.json.refreshToken;
      const results = await Promise.all(
        Array.from({ length: 10 }, () => ({
          method: "POST",
          path: "/auth/refresh",
          opts: { body: { refreshToken: rt } },
        })).map(({ method, path, opts }) => api(method, path, opts)),
      );
      const ok = results.filter((r) => r.status === 200);
      const denied = results.filter((r) => r.status === 401);
      assert.equal(
        ok.length,
        1,
        `expected exactly one successful refresh, got ${ok.length}`,
      );
      assert.equal(
        ok.length + denied.length,
        results.length,
        `unexpected statuses ${results.map((r) => r.status).join("/")}`,
      );
    },
  },
  {
    name: "logout: allDevices revokes concurrent refresh tokens",
    fn: async () => {
      const uid = unique("x");
      const logins = await Promise.all(
        Array.from({ length: 10 }, (_, i) =>
          api("POST", "/auth/login", {
            body: {
              identifier: primary.email,
              password: primary.password,
              deviceId: `dev-${uid}-${i}`,
            },
          }),
        ),
      );
      for (const lo of logins) {assertStatus(lo, 200, lo.json);}
      const out = await api("POST", "/auth/logout", {
        bearer: logins[9].json.accessToken,
        body: { allDevices: true },
      });
      assertStatus(out, 204, out.json);
      const refs = await Promise.all(
        logins.map((lo) => ({
          method: "POST",
          path: "/auth/refresh",
          opts: { body: { refreshToken: lo.json.refreshToken } },
        })).map(({ method, path, opts }) => api(method, path, opts)),
      );
      for (const ref of refs) {assertStatus(ref, 401, ref.json);}
    },
  },

  // --- Password reset anti-enumeration & redirect hardening ---
  {
    name: "password reset: unknown user still returns sent (no leak)",
    fn: async () => {
      const res = await api("POST", "/auth/password/reset", {
        body: { email: `${unique("nobody")}@example.test` },
      });
      assertStatus(res, 200, res.json);
      assert.equal(res.json.sent, true);
      assert.ok(!res.json.devResetToken);
    },
  },
  {
    name: "password reset: redirectUrl must be https when provided → 400 on http",
    fn: async () => {
      const res = await api("POST", "/auth/password/reset", {
        body: {
          email: primary.email,
          redirectUrl: "http://evil.example/reset",
        },
      });
      assertStatus(res, 400, res.json);
    },
  },
  {
    name: "password reset: off-domain https redirectUrl rejected → 400",
    fn: async () => {
      const res = await api("POST", "/auth/password/reset", {
        body: {
          email: primary.email,
          redirectUrl: "https://evil-redirect.example/reset",
        },
      });
      assertStatus(res, 400, res.json);
    },
  },
  {
    name: "password reset: redirectUrl host suffix spoof rejected → 400",
    fn: async () => {
      const res = await api("POST", "/auth/password/reset", {
        body: {
          email: primary.email,
          redirectUrl: "https://app.example.com.evil.com/reset",
        },
      });
      assertStatus(res, 400, res.json);
    },
  },
  {
    name: "password reset: redirectUrl javascript: scheme rejected",
    fn: async () => {
      const res = await api("POST", "/auth/password/reset", {
        body: {
          email: primary.email,
          redirectUrl: "javascript:alert(1)",
        },
      });
      assertStatus(res, 400, res.json);
    },
  },
  {
    name: "password reset: malformed redirectUrl → 4xx",
    fn: async () => {
      const res = await api("POST", "/auth/password/reset", {
        body: {
          email: primary.email,
          redirectUrl: "not-a-valid-url-at-all",
        },
      });
      assert.ok(
        [400, 422].includes(res.status),
        `unexpected ${res.status}`,
      );
    },
  },
  {
    name: "password reset confirm: replay consumed token → 400",
    fn: async () => {
      const email = `${unique("rstReplay")}@example.test`;
      const reg = await api("POST", "/auth/register", {
        body: {
          email,
          username: unique("rstReplay"),
          password: "password123",
        },
      });
      assertStatus(reg, 200, reg.json);
      const reset = await api("POST", "/auth/password/reset", { body: { email } });
      assertStatus(reset, 200, reset.json);
      const tok = reset.json.devResetToken;
      assert.ok(tok);
      const ok = await api("POST", "/auth/password/reset/confirm", {
        body: { token: tok, newPassword: "replayDone2222" },
      });
      assertStatus(ok, 200, ok.json);
      const bad = await api("POST", "/auth/password/reset/confirm", {
        body: { token: tok, newPassword: "replayDone3333" },
      });
      assertStatus(bad, 400, bad.json);
    },
  },
  {
    name: "password reset: invalidates pre-reset refresh token",
    fn: async () => {
      const user = await registerUser("uc_reset_sessions");
      const login = await loginUser(user);
      const reset = await api("POST", "/auth/password/reset", {
        body: { email: user.email },
      });
      assertStatus(reset, 200, reset.json);
      const confirm = await api("POST", "/auth/password/reset/confirm", {
        body: {
          token: reset.json.devResetToken,
          newPassword: "resetSessions123",
        },
      });
      assertStatus(confirm, 200, confirm.json);
      const refresh = await api("POST", "/auth/refresh", {
        body: { refreshToken: login.refreshToken },
      });
      assertStatus(refresh, 401, refresh.json);
    },
  },
  {
    name: "password reset: concurrent redeem attempts yield ≤1 success",
    fn: async () => {
      const email = `${unique("rstConc")}@example.test`;
      const reg = await api("POST", "/auth/register", {
        body: {
          email,
          username: unique("rstConc"),
          password: "password123",
        },
      });
      assertStatus(reg, 200, reg.json);
      const reset = await api("POST", "/auth/password/reset", { body: { email } });
      assertStatus(reset, 200, reset.json);
      const tok = reset.json.devResetToken;
      assert.ok(tok);
      const np = "concPw991122";
      const results = await Promise.all(
        Array.from({ length: 10 }, () => ({
          method: "POST",
          path: "/auth/password/reset/confirm",
          opts: { body: { token: tok, newPassword: np } },
        })).map(({ method, path, opts }) => api(method, path, opts)),
      );
      const wins = results.filter((r) => r.status === 200).length;
      assert.ok(wins <= 1, `expected single winner, got ${wins}`);
      assert.ok(
        results.every((r) =>
          [200, 400, 401, 409].includes(r.status),
        ),
      );
    },
  },
  {
    name: "logout: logout all devices invalidates another device refresh",
    fn: async () => {
      const user = await registerUser("uc_logout_all");
      const first = await loginUser(user, "uc-logout-all-1");
      const second = await loginUser(user, "uc-logout-all-2");
      const logout = await api("POST", "/auth/logout", {
        bearer: first.accessToken,
        body: { allDevices: true },
      });
      assertStatus(logout, 204, logout.json);
      const refresh = await api("POST", "/auth/refresh", {
        body: { refreshToken: second.refreshToken },
      });
      assertStatus(refresh, 401, refresh.json);
    },
  },

  // --- Email verify resend & replay ---
  {
    name: "email verify resend: unauthenticated with email succeeds without proving existence",
    fn: async () => {
      const res = await api("POST", "/auth/email/verify/resend", {
        body: { email: `${unique("anon")}@example.test` },
      });
      assertStatus(res, 200, res.json);
      assert.equal(res.json.sent, true);
    },
  },
  {
    name: "POST /auth/email/verify/resend: unknown JSON field with email stays safe",
    fn: async () => {
      const res = await api("POST", "/auth/email/verify/resend", {
        body: {
          email: `${unique("rsjunk")}@example.test`,
          trackingId: unique("tr"),
        },
      });
      assertStatus(res, 200, res.json);
    },
  },
  {
    name: "email verify: second POST with same token is 200 (idempotent) or 400",
    fn: async () => {
      const reg = await api("POST", "/auth/register", {
        body: {
          email: `${unique("ev2")}@example.test`,
          username: unique("ev2"),
          password: "password123",
        },
      });
      assertStatus(reg, 200, reg.json);
      const tok = reg.json.emailVerificationToken;
      assert.ok(tok);
      const first = await api("POST", "/auth/email/verify", {
        body: { token: tok },
      });
      assertStatus(first, 200, first.json);
      const second = await api("POST", "/auth/email/verify", {
        body: { token: tok },
      });
      assert.ok(
        [200, 400].includes(second.status),
        `unexpected ${second.status}`,
      );
    },
  },
  {
    name: "email verify: concurrent redeem same token yields at least one success",
    fn: async () => {
      const reg = await api("POST", "/auth/register", {
        body: {
          email: `${unique("evc")}@example.test`,
          username: unique("evc"),
          password: "password123",
        },
      });
      assertStatus(reg, 200, reg.json);
      const tok = reg.json.emailVerificationToken;
      assert.ok(tok);
      const results = await Promise.all(
        Array.from({ length: 10 }, () => ({
          method: "POST",
          path: "/auth/email/verify",
          opts: { body: { token: tok } },
        })).map(({ method, path, opts }) => api(method, path, opts)),
      );
      const wins = results.filter((r) => r.status === 200).length;
      assert.ok(
        wins >= 1,
        `expected at least one successful verify, got ${wins}`,
      );
      assert.ok(
        results.every((r) => [200, 400].includes(r.status)),
        `unexpected statuses ${results.map((r) => r.status).join("/")}`,
      );
    },
  },

  // --- MFA abuse & replay ---
  {
    name: "MFA enroll confirm: wrong-code streak stays in {400,401,429} bucket",
    fn: async () => {
      const u = {
        email: `${unique("mfbad")}@example.test`,
        username: unique("mfbad"),
        password: "password123",
      };
      const reg = await api("POST", "/auth/register", {
        body: { ...u },
      });
      assertStatus(reg, 200, reg.json);
      const bearer = reg.json.accessToken;
      const enroll = await api("POST", "/auth/mfa/enroll", {
        bearer,
        body: { method: "sms", phone: "+15550404" },
      });
      assertStatus(enroll, 200, enroll.json);
      const { enrollmentId } = enroll.json;
      assert.ok(enrollmentId);
      for (let i = 0; i < 12; i++) {
        const res = await api("POST", "/auth/mfa/enroll/confirm", {
          bearer,
          body: { enrollmentId, code: "000000" },
        });
        assert.ok(
          [400, 401, 429].includes(res.status),
          `unexpected ${res.status}`,
        );
      }
    },
  },
  {
    name: "MFA enroll confirm: concurrent confirm attempts bounded successes",
    fn: async () => {
      const u = {
        email: `${unique("mfconc")}@example.test`,
        username: unique("mfconc"),
        password: "password123",
      };
      const reg = await api("POST", "/auth/register", {
        body: { ...u },
      });
      assertStatus(reg, 200, reg.json);
      const bearer = reg.json.accessToken;
      const enroll = await api("POST", "/auth/mfa/enroll", {
        bearer,
        body: { method: "sms", phone: "+15550303" },
      });
      assertStatus(enroll, 200, enroll.json);
      const { enrollmentId, devSmsCode } = enroll.json;
      assert.ok(enrollmentId && devSmsCode);
      const results = await Promise.all(
        Array.from({ length: 10 }, () => ({
          method: "POST",
          path: "/auth/mfa/enroll/confirm",
          opts: {
            bearer,
            body: { enrollmentId, code: devSmsCode },
          },
        })).map(({ method, path, opts }) => api(method, path, opts)),
      );
      const wins = results.filter((r) => r.status === 200).length;
      assert.equal(wins, 1, `expected exactly one successful confirm, got ${wins}`);
      assert.ok(
        results.every((r) => [200, 400, 409].includes(r.status)),
        `unexpected ${results.map((r) => r.status).join("/")}`,
      );
    },
  },
  {
    name: "MFA verify: consumed ticket cannot complete login twice",
    fn: async () => {
      const mfaUser = {
        email: `${unique("mfatk")}@example.test`,
        username: unique("mfatk"),
        password: "password123",
      };
      const reg = await api("POST", "/auth/register", {
        body: { ...mfaUser },
      });
      assertStatus(reg, 200, reg.json);
      const bearer = reg.json.accessToken;
      const enroll = await api("POST", "/auth/mfa/enroll", {
        bearer,
        body: { method: "sms", phone: "+15550505" },
      });
      assertStatus(enroll, 200, enroll.json);
      const { enrollmentId, devSmsCode } = enroll.json;
      const confirm = await api("POST", "/auth/mfa/enroll/confirm", {
        bearer,
        body: { enrollmentId, code: devSmsCode },
      });
      assertStatus(confirm, 200, confirm.json);
      const loginChallenge = await api("POST", "/auth/login", {
        body: {
          identifier: mfaUser.email,
          password: mfaUser.password,
          deviceId: `mfa-ticket-${unique("d")}`,
        },
      });
      assertStatus(loginChallenge, 200, loginChallenge.json);
      assert.equal(loginChallenge.json.mfaRequired, true);
      const ticket = loginChallenge.json.mfaTicket;
      const code = loginChallenge.json.devMfaCode;
      assert.ok(ticket && code);
      const ok = await api("POST", "/auth/mfa/verify", {
        body: { mfaTicket: ticket, code },
      });
      assertStatus(ok, 200, ok.json);
      assertAuthUserNoSecrets(ok.json.user);
      const replay = await api("POST", "/auth/mfa/verify", {
        body: { mfaTicket: ticket, code },
      });
      assert.ok(
        [400, 401, 409].includes(replay.status),
        `replay verify expected failure, got ${replay.status}`,
      );
    },
  },
  {
    name: "MFA verify: repeated wrong codes stay in {401,429} bucket",
    fn: async () => {
      const mfaUser = {
        email: `${unique("mfvw")}@example.test`,
        username: unique("mfvw"),
        password: "password123",
      };
      const reg = await api("POST", "/auth/register", {
        body: { ...mfaUser },
      });
      assertStatus(reg, 200, reg.json);
      const bearer = reg.json.accessToken;
      const enroll = await api("POST", "/auth/mfa/enroll", {
        bearer,
        body: { method: "sms", phone: "+15550707" },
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
      const ticket = loginChallenge.json.mfaTicket;
      assert.ok(ticket);
      for (let i = 0; i < 14; i++) {
        const res = await api("POST", "/auth/mfa/verify", {
          body: { mfaTicket: ticket, code: `9${String(i).padStart(5, "0")}` },
        });
        assert.ok(
          [401, 429].includes(res.status),
          `unexpected ${res.status}`,
        );
      }
    },
  },
  {
    name: "MFA verify: concurrent redeem same ticket → exactly one 200",
    fn: async () => {
      const u = {
        email: `${unique("mfvrace")}@example.test`,
        username: unique("mfvrace"),
        password: "password123",
      };
      const reg = await api("POST", "/auth/register", {
        body: { ...u },
      });
      assertStatus(reg, 200, reg.json);
      const bearer = reg.json.accessToken;
      const enroll = await api("POST", "/auth/mfa/enroll", {
        bearer,
        body: { method: "sms", phone: "+15550404" },
      });
      assertStatus(enroll, 200, enroll.json);
      const confirm = await api("POST", "/auth/mfa/enroll/confirm", {
        bearer,
        body: {
          enrollmentId: enroll.json.enrollmentId,
          code: enroll.json.devSmsCode,
        },
      });
      assertStatus(confirm, 200, confirm.json);
      const challenge = await api("POST", "/auth/login", {
        body: { identifier: u.email, password: u.password },
      });
      assertStatus(challenge, 200, challenge.json);
      const { mfaTicket, devMfaCode } = challenge.json;
      assert.ok(mfaTicket && devMfaCode);
      const results = await Promise.all(
        Array.from({ length: 10 }, () => ({
          method: "POST",
          path: "/auth/mfa/verify",
          opts: {
            body: { mfaTicket, code: devMfaCode },
          },
        })).map(({ method, path, opts }) => api(method, path, opts)),
      );
      const wins = results.filter((r) => r.status === 200).length;
      assert.equal(wins, 1, `expected exactly one successful verify, got ${wins}`);
      assert.ok(
        results.every((r) => [200, 400, 401, 409].includes(r.status)),
        `unexpected ${results.map((r) => r.status).join("/")}`,
      );
    },
  },
  {
    name: "MFA: recovery code cannot be reused on second login",
    fn: async () => {
      const mfaUser = {
        email: `${unique("mfrc")}@example.test`,
        username: unique("mfrc"),
        password: "password123",
      };
      const reg = await api("POST", "/auth/register", {
        body: { ...mfaUser },
      });
      assertStatus(reg, 200, reg.json);
      const bearer = reg.json.accessToken;
      const enroll = await api("POST", "/auth/mfa/enroll", {
        bearer,
        body: { method: "sms", phone: "+15550888" },
      });
      assertStatus(enroll, 200, enroll.json);
      const confirm = await api("POST", "/auth/mfa/enroll/confirm", {
        bearer,
        body: {
          enrollmentId: enroll.json.enrollmentId,
          code: enroll.json.devSmsCode,
        },
      });
      assertStatus(confirm, 200, confirm.json);
      const codes = confirm.json.recoveryCodes;
      assert.ok(Array.isArray(codes) && codes.length > 0);
      const rc = codes[0];
      const ch1 = await api("POST", "/auth/login", {
        body: { identifier: mfaUser.email, password: mfaUser.password },
      });
      assertStatus(ch1, 200, ch1.json);
      const v1 = await api("POST", "/auth/mfa/verify", {
        body: { mfaTicket: ch1.json.mfaTicket, code: rc },
      });
      assertStatus(v1, 200, v1.json);
      const ch2 = await api("POST", "/auth/login", {
        body: { identifier: mfaUser.email, password: mfaUser.password },
      });
      assertStatus(ch2, 200, ch2.json);
      const v2 = await api("POST", "/auth/mfa/verify", {
        body: { mfaTicket: ch2.json.mfaTicket, code: rc },
      });
      assert.ok(
        [400, 401, 409].includes(v2.status),
        `recovery reuse expected failure bucket, got ${v2.status}`,
      );
    },
  },

  // --- Profile shape, mass assignment, PATCH hardening ---
  {
    name: "GET /me: authenticated → 200 profile shape (no secret fields)",
    fn: async () => {
      const login = await api("POST", "/auth/login", {
        body: { identifier: primary.email, password: primary.password },
      });
      assertStatus(login, 200, login.json);
      const res = await api("GET", "/me", { bearer: login.json.accessToken });
      assertStatus(res, 200, res.json);
      assert.ok(res.json.id);
      assert.ok(res.json.accountState);
      assertPublicProfileShape(res.json);
    },
  },
  {
    name: "register: attacker-controlled id / mfa / passwordHash fields ignored",
    fn: async () => {
      const email = `${unique("mass")}@example.test`;
      const username = uniqueUsername("mass");
      const res = await api("POST", "/auth/register", {
        body: {
          email,
          username,
          password: "password123",
          id: "usr_attacker_controlled",
          emailVerified: true,
          mfaEnabled: true,
          passwordHash: "pwned",
          recoveryCodes: ["abc", "def"],
          accountState: { createdAt: "1970-01-01T00:00:00.000Z" },
        },
      });
      assertStatus(res, 200, res.json);
      assert.ok(res.json.user?.id);
      assert.notEqual(res.json.user.id, "usr_attacker_controlled");
      assertAuthUserNoSecrets(res.json.user);
      const me = await api("GET", "/me", { bearer: res.json.accessToken });
      assertStatus(me, 200, me.json);
      assert.equal(me.json.accountState?.emailVerified, false);
      assert.equal(me.json.accountState?.mfaEnabled, false);
    },
  },
  {
    name: "profile: PATCH /me with unknown/immutable fields ignored",
    fn: async () => {
      const login = await api("POST", "/auth/login", {
        body: { identifier: primary.email, password: primary.password },
      });
      assertStatus(login, 200, login.json);
      const before = await api("GET", "/me", { bearer: login.json.accessToken });
      assertStatus(before, 200, before.json);
      const res = await api("PATCH", "/me", {
        bearer: login.json.accessToken,
        body: {
          displayName: "ImmutableProbe",
          notInContractField999: true,
          passwordHash: "should-never-apply",
          mfaEnabled: true,
          email: "hijack@evil.test",
        },
      });
      assertStatus(res, 200, res.json);
      assert.ok(!("passwordHash" in /** @type {object} */ (res.json)));
      assert.ok(!("notInContractField999" in /** @type {object} */ (res.json)));
      assert.equal(res.json.id, before.json.id);
      assert.equal(res.json.email, before.json.email);
      assert.equal(
        res.json.accountState?.mfaEnabled,
        before.json.accountState?.mfaEnabled,
      );

      const after = await api("GET", "/me", { bearer: login.json.accessToken });
      assertStatus(after, 200, after.json);
      assert.equal(after.json.email, before.json.email);
      assert.equal(
        after.json.accountState?.mfaEnabled,
        before.json.accountState?.mfaEnabled,
      );
    },
  },

  // --- Lists & cross-principal isolation ---
  {
    name: "GET /me/blocked-users: list entries omit credential material",
    fn: async () => {
      const login = await api("POST", "/auth/login", {
        body: { identifier: primary.email, password: primary.password },
      });
      assertStatus(login, 200, login.json);
      const res = await api("GET", "/me/blocked-users", {
        bearer: login.json.accessToken,
      });
      assertStatus(res, 200, res.json);
      const items = Array.isArray(res.json.items) ? res.json.items : [];
      for (const it of items) {assertBlockedListEntryNoSecrets(it);}
    },
  },
  {
    name: "GET /me/devices: list entries omit refresh/access tokens",
    fn: async () => {
      const login = await api("POST", "/auth/login", {
        body: { identifier: primary.email, password: primary.password },
      });
      assertStatus(login, 200, login.json);
      const res = await api("GET", "/me/devices", {
        bearer: login.json.accessToken,
      });
      assertStatus(res, 200, res.json);
      const items = Array.isArray(res.json.items) ? res.json.items : [];
      for (const it of items) {assertDeviceListEntryNoSecrets(it);}
    },
  },
  {
    name: "GET /me/devices: foreign cursor rejected when pagination binds to principal",
    fn: async () => {
      const pa = await api("POST", "/auth/login", {
        body: { identifier: primary.email, password: primary.password },
      });
      assertStatus(pa, 200, pa.json);
      for (let i = 0; i < 8; i++) {
        const put = await api(
          "PUT",
          `/me/devices/pg-${i}-${unique("d")}/push-token`,
          {
            bearer: pa.json.accessToken,
            body: { provider: "fcm", token: `tok-${i}-${unique("t")}` },
          },
        );
        assertStatus(put, 200, put.json);
      }
      const page = await api("GET", "/me/devices?limit=3", {
        bearer: pa.json.accessToken,
      });
      assertStatus(page, 200, page.json);
      const cursor = extractListNextCursor(page.json);
      assert.ok(
        cursor,
        "expected nextCursor after seeding 8 devices with limit=3",
      );
      const victim = await api("POST", "/auth/register", {
        body: {
          email: `${unique("steal")}@example.test`,
          username: unique("steal"),
          password: "password123",
        },
      });
      assertStatus(victim, 200, victim.json);
      const abuse = await api(
        "GET",
        `/me/devices?limit=3&cursor=${encodeURIComponent(cursor)}`,
        { bearer: victim.json.accessToken },
      );
      assert.ok(
        [400, 401, 403].includes(abuse.status),
        `unexpected ${abuse.status}`,
      );
    },
  },
  {
    name: "block users: foreign cursor rejected when pagination binds to principal",
    fn: async () => {
      const blockerReg = await api("POST", "/auth/register", {
        body: {
          email: `${unique("fbc")}@example.test`,
          username: unique("fbc"),
          password: "password123",
        },
      });
      assertStatus(blockerReg, 200, blockerReg.json);
      const bearer = blockerReg.json.accessToken;

      for (let i = 0; i < 6; i++) {
        const t = await api("POST", "/auth/register", {
          body: {
            email: `${unique("fbt")}@example.test`,
            username: unique("fbt"),
            password: "password123",
          },
        });
        assertStatus(t, 200, t.json);
        const uid = t.json.user?.id;
        assert.ok(uid);
        const bl = await api("POST", "/me/blocked-users", {
          bearer,
          body: { userId: uid },
        });
        assert.ok([200].includes(bl.status), String(bl.status));
      }

      const page = await api("GET", "/me/blocked-users?limit=2", { bearer });
      assertStatus(page, 200, page.json);
      const cursor = extractListNextCursor(page.json);
      assert.ok(
        cursor,
        "expected nextCursor after blocking 6 users with limit=2",
      );
      const victim = await api("POST", "/auth/register", {
        body: {
          email: `${unique("fbcSteal")}@example.test`,
          username: unique("fbcSteal"),
          password: "password123",
        },
      });
      assertStatus(victim, 200, victim.json);
      const abuse = await api(
        "GET",
        `/me/blocked-users?limit=2&cursor=${encodeURIComponent(cursor)}`,
        { bearer: victim.json.accessToken },
      );
      assert.ok(
        [400, 401, 403].includes(abuse.status),
        `unexpected ${abuse.status}`,
      );
    },
  },
  {
    name: "DELETE /me/devices/{id}: cannot revoke another user's device or session",
    fn: async () => {
      assert.ok(secondary?.email && secondary.password);
      const foreignLogin = await api("POST", "/auth/login", {
        body: {
          identifier: secondary.email,
          password: secondary.password,
        },
      });
      assertStatus(foreignLogin, 200, foreignLogin.json);
      let alienId = /** @type {string | null} */ (null);
      const dl = await api("GET", "/me/devices", {
        bearer: foreignLogin.json.accessToken,
      });
      assertStatus(dl, 200, dl.json);
      const row = Array.isArray(dl.json.items) ? dl.json.items[0] : null;
      if (row && typeof row === "object") {
        const o = /** @type {Record<string, unknown>} */ (row);
        const cand =
          (typeof o.deviceId === "string" && o.deviceId) ||
          (typeof o.id === "string" && o.id) ||
          (typeof o.sessionId === "string" && o.sessionId) ||
          null;
        alienId = cand;
      }
      if (!alienId) {
        alienId = `secdev-${unique("x")}`;
        const put = await api(
          "PUT",
          `/me/devices/${alienId}/push-token`,
          {
            bearer: foreignLogin.json.accessToken,
            body: { provider: "fcm", token: "foreign-" + unique("t") },
          },
        );
        assertStatus(put, 200, put.json);
      }
      const pri = await api("POST", "/auth/login", {
        body: { identifier: primary.email, password: primary.password },
      });
      assertStatus(pri, 200, pri.json);
      const del = await api("DELETE", `/me/devices/${alienId}`, {
        bearer: pri.json.accessToken,
      });
      assert.ok(
        [403, 404].includes(del.status),
        `cross-account device delete: unexpected ${del.status}`,
      );
      const still = await api("GET", "/me", {
        bearer: foreignLogin.json.accessToken,
      });
      assertStatus(still, 200, still.json);
    },
  },
  {
    name: "DELETE /me/devices/{id}/push-token: cannot clear another user's device token",
    fn: async () => {
      const victim = await registerUser("push_victim");
      const vid = `pv-${unique("d")}`;
      const vLogin = await loginUser(victim, vid);
      const put = await api("PUT", `/me/devices/${vid}/push-token`, {
        bearer: vLogin.accessToken,
        body: { provider: "fcm", token: `tok-${unique("pv")}` },
      });
      assertStatus(put, 200, put.json);
      const attacker = await api("POST", "/auth/login", {
        body: { identifier: primary.email, password: primary.password },
      });
      assertStatus(attacker, 200, attacker.json);
      const del = await api("DELETE", `/me/devices/${vid}/push-token`, {
        bearer: attacker.json.accessToken,
      });
      assert.ok(
        [403, 404].includes(del.status),
        `cross-account push-token delete: unexpected ${del.status}`,
      );
      const list = await api("GET", "/me/devices", {
        bearer: vLogin.accessToken,
      });
      assertStatus(list, 200, list.json);
      const hit = (list.json.items ?? []).some(
        (/** @type {any} */ it) =>
          (it.deviceId === vid || it.id === vid) && it.pushToken,
      );
      assert.ok(hit, "victim push token should remain");
    },
  },

  // --- Oversized sensitive inputs ---
  {
    name: "auth: oversized refreshToken on /auth/refresh → 4xx",
    fn: async () => {
      const res = await api("POST", "/auth/refresh", {
        body: { refreshToken: "r".repeat(300) },
      });
      assert.ok(
        [400, 401].includes(res.status),
        `oversized refreshToken: unexpected ${res.status}`,
      );
    },
  },
  {
    name: "auth: oversized mfaTicket on /auth/mfa/verify → 4xx",
    fn: async () => {
      const res = await api("POST", "/auth/mfa/verify", {
        body: { mfaTicket: "t".repeat(300), code: "123456" },
      });
      assert.ok(
        [400, 401].includes(res.status),
        `oversized mfaTicket: unexpected ${res.status}`,
      );
    },
  },
];

async function main() {
  console.log(`Auth security tests → ${BASE_URL}\n`);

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
