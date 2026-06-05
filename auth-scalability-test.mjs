#!/usr/bin/env node
/**
 * Observational concurrency ramps for auth endpoints (parallel fetch on main thread).
 * Ramps stop when p95 latency exceeds 200ms (configurable via maxP95LatencyMs),
 * or when transport failures, 429s, and 5xx responses together exceed 1% of requests
 * in a wave (setup failures in buildCalls still stop immediately), max concurrency, or max waves.
 * Complements auth-test.mjs; safe to run alone when you only want ramp metrics.
 *
 * Prerequisite: server listening at BASE_URL (default http://127.0.0.1:3000).
 *
 * Usage:
 *   node auth-scalability-test.mjs
 *   BASE_URL=http://localhost:3001 node auth-scalability-test.mjs
 */

import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { createTestResults } from "./test-results.mjs";

const BASE_URL = process.env.BASE_URL ?? "http://127.0.0.1:3000";
const testResults = createTestResults("auth-scalability-test.mjs", BASE_URL, {
  scalability: true,
});
const FETCH_TIMEOUT_MS = Number(process.env.FETCH_TIMEOUT_MS ?? 10_000);

/** Bail out of a ramp wave when (transport + 429 + 5xx) / requests in wave exceeds this (strict >). */
const RAMP_NON_OK_BAIL_RATE = 0.01;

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
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), FETCH_TIMEOUT_MS);
  const started = performance.now();
  let res;
  try {
    res = await fetch(url, { method, headers, body, signal: ac.signal });
  } finally {
    clearTimeout(timer);
  }
  const text = await res.text();
  const ms = performance.now() - started;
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

/**
 * Median (p50) of samples; rounded to nearest integer ms for stable reporting.
 * @param {number[]} samples
 */
function medianRoundedMs(samples) {
  if (samples.length === 0) {return NaN;}
  const sorted = [...samples].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  if (sorted.length % 2 === 1) {
    return Math.round(sorted[mid]);
  }
  return Math.round((sorted[mid - 1] + sorted[mid]) / 2);
}

/**
 * p95 of samples; rounded to nearest integer ms for stable reporting.
 * @param {number[]} samples
 */
function p95RoundedMs(samples) {
  if (samples.length === 0) {return NaN;}
  const sorted = [...samples].sort((a, b) => a - b);
  const idx = Math.ceil(sorted.length * 0.95) - 1;
  return Math.round(sorted[Math.max(0, idx)]);
}

/**
 * Run many {@link api} calls in one burst (`Promise.allSettled`). Transport failures
 * become `{ ok: false, error, index }` rows so ramp tests can observe errors.
 * @param {Array<{ method: string; path: string; opts?: Parameters<typeof api>[2] }>} calls
 * @returns {Promise<Array<
 *   | { ok: true; response: Awaited<ReturnType<typeof api>>; index: number }
 *   | { ok: false; error: string; index: number }
 * >>}
 */
async function apiParallelSettled(calls) {
  const pending = calls.map(({ method, path, opts }) =>
    api(method, path, opts ?? {}),
  );
  const results = await Promise.allSettled(pending);
  return results.map((r, index) => {
    if (r.status === "fulfilled") {
      return { ok: true, response: r.value, index };
    }
    const reason = r.reason;
    const message =
      reason instanceof Error ? reason.message : String(reason ?? "unknown");
    return { ok: false, error: message, index };
  });
}

/**
 * Before wave 0, one call from `buildCalls(1, -1)` is executed and its result discarded. This
 * absorbs one-off costs (stale keep-alive sockets from a prior burst, first connect, server-side
 * lazy init) so the first measured wave does not carry them. Set `skipPrewarm: true` for ramps
 * whose `buildCalls` is expensive enough that a one-call discard is not worth paying.
 *
 * @param {{
 *   label: string;
 *   startConcurrency?: number;
 *   step?: number;
 *   maxConcurrency?: number;
 *   maxWaves?: number;
 *   maxP95LatencyMs?: number;
 *   maxMedianLatencyMs?: number; // deprecated: use maxP95LatencyMs
 *   allowedStatuses?: number[];
 *   buildCalls: (concurrency: number, waveIndex: number) => Array<{
 *     method: string;
 *     path: string;
 *     opts?: Parameters<typeof api>[2];
 *   }> | Promise<Array<{
 *     method: string;
 *     path: string;
 *     opts?: Parameters<typeof api>[2];
 *   }>>;
 *   rampMode?: "linear" | "geometric";
 *   geometricFactor?: number;
 *   postWaveSettled?: (
 *     settled: Awaited<ReturnType<typeof apiParallelSettled>>,
 *     waveIndex: number,
 *     concurrency: number,
 *   ) => void | Promise<void>;
 *   skipPrewarm?: boolean;
 * }} opts
 */
async function rampApiObservational(opts) {
  const {
    label,
    startConcurrency = 4,
    step = 4,
    maxConcurrency = 64,
    maxWaves = 16,
    maxP95LatencyMs: maxP95LatencyMsOption,
    maxMedianLatencyMs: maxMedianLatencyMsLegacy,
    allowedStatuses,
    buildCalls,
    rampMode = "linear",
    geometricFactor = 1.5,
    postWaveSettled,
    skipPrewarm = false,
  } = opts;
  const maxP95LatencyMs =
    maxP95LatencyMsOption ?? maxMedianLatencyMsLegacy ?? 200;

  if (!skipPrewarm) {
    try {
      const prewarmCalls = await buildCalls(1, -1);
      if (prewarmCalls.length > 0) {
        await apiParallelSettled([prewarmCalls[0]]);
      }
    } catch {
      // Prewarm setup is best-effort; a failure here should not abort the ramp.
    }
  }

  /** @type {Awaited<ReturnType<typeof rampApiObservational>>["waves"]} */
  const waves = [];
  /** @type {"non_ok_rate_exceeded" | "transport_error" | "p95_latency_exceeded" | "max_ramp" | "max_waves" | null} */
  let stoppedBecause = null;
  let lastConcurrency = startConcurrency;

  let n = startConcurrency;
  for (let waveIndex = 0; waveIndex < maxWaves; waveIndex++) {
    let calls;
    try {
      calls = await buildCalls(n, waveIndex);
    } catch (e) {
      const setupMessage = e instanceof Error ? e.message : String(e ?? "unknown");
      waves.push({
        waveIndex,
        concurrency: n,
        histogram: {},
        transportErrors: 1,
        setupError: setupMessage,
      });
      stoppedBecause = "transport_error";
      break;
    }
    const settled = await apiParallelSettled(calls);

    /** @type {Record<string, number>} */
    const histogram = {};
    let transportErrors = 0;
    let countMs = 0;
    /** @type {number[]} */
    const latencySamples = [];
    let count429 = 0;
    let fivexx = 0;
    /** @type {Set<number>} */
    const unexpected = new Set();

    for (const row of settled) {
      if (!row.ok) {
        transportErrors += 1;
        histogram.transport = (histogram.transport ?? 0) + 1;
        continue;
      }
      const { status, ms } = row.response;
      const key = String(status);
      histogram[key] = (histogram[key] ?? 0) + 1;
      if (status === 429) {count429 += 1;}
      if (status >= 500 && status < 600) {fivexx += 1;}
      if (
        allowedStatuses &&
        allowedStatuses.length &&
        !allowedStatuses.includes(status)
      ) {
        unexpected.add(status);
      }
      if (typeof ms === "number" && Number.isFinite(ms)) {
        countMs += 1;
        latencySamples.push(ms);
      }
    }

    if (postWaveSettled) {
      await postWaveSettled(settled, waveIndex, n);
    }

    const medianMs =
      countMs > 0 ? medianRoundedMs(latencySamples) : Number.NaN;
    const p95Ms = countMs > 0 ? p95RoundedMs(latencySamples) : Number.NaN;

    const waveRow = {
      waveIndex,
      concurrency: n,
      histogram,
      transportErrors,
      ...(countMs > 0 ? { medianMs, p95Ms } : {}),
      ...(unexpected.size
        ? { unexpectedStatuses: [...unexpected].sort((a, b) => a - b) }
        : {}),
    };
    waves.push(waveRow);
    lastConcurrency = n;

    const totalRequests = settled.length;
    const nonOkCount = transportErrors + count429 + fivexx;
    if (
      totalRequests > 0 &&
      nonOkCount / totalRequests > RAMP_NON_OK_BAIL_RATE
    ) {
      stoppedBecause = "non_ok_rate_exceeded";
      break;
    }
    if (
      countMs > 0 &&
      Number.isFinite(p95Ms) &&
      p95Ms > maxP95LatencyMs
    ) {
      stoppedBecause = "p95_latency_exceeded";
      break;
    }

    if (n >= maxConcurrency) {
      stoppedBecause = "max_ramp";
      break;
    }
    if (rampMode === "geometric") {
      const next = Math.ceil(n * geometricFactor);
      n = Math.min(Math.max(next, n + 1), maxConcurrency);
    } else {
      n = Math.min(n + step, maxConcurrency);
    }
  }

  if (stoppedBecause == null) {stoppedBecause = "max_waves";}

  return { label, stoppedBecause, lastConcurrency, waves, maxP95LatencyMs };
}

/**
 * @param {Awaited<ReturnType<typeof rampApiObservational>>} outcome
 */
function logRampObservationalSummary(outcome) {
  testResults.recordRamp(outcome, { kind: "http" });
  const { label, stoppedBecause, lastConcurrency, waves, maxP95LatencyMs } =
    outcome;
  const histStr = (h) =>
    Object.entries(h)
      .sort(([a], [b]) =>
        String(a).localeCompare(String(b), undefined, { numeric: true }),
      )
      .map(([k, v]) => `${k}:${v}`)
      .join(" ");
  console.log(
    `       ${dim(`[ramp] ${label}`)} stopped=${stoppedBecause} maxP95LatencyMs=${maxP95LatencyMs} lastConcurrency=${lastConcurrency} waves=${waves.length}`,
  );
  for (const w of waves) {
    const timing =
      w.p95Ms !== undefined
        ? ` ms median=${w.medianMs} p95=${w.p95Ms}`
        : "";
    const extra = w.unexpectedStatuses?.length
      ? ` unexpected={${w.unexpectedStatuses.join(",")}}`
      : "";
    const setup = w.setupError ? ` setupError=${w.setupError}` : "";
    console.log(
      `       ${dim(`[ramp] wave ${w.waveIndex} n=${w.concurrency} transport=${w.transportErrors}${timing}${extra}${setup}`)} ${histStr(w.histogram)}`,
    );
  }
}

function assertStatus(res, expected, label) {
  assert.equal(
    res.status,
    expected,
    `${label}: expected HTTP ${expected}, got ${res.status}: ${res.text?.slice(0, 200)}`,
  );
}

/**
 * Per-case auth cleanup hook (mirrors inbox pattern). There is no account-delete API;
 * registered users from ramps are not removed via HTTP. Intentionally no unblock after
 * the POST /me/blocked-users ramp. Extend this if reversible auth state is tracked later.
 */
async function cleanupTrackedAuth() {}

async function registerUser(prefix = "usr") {
  const email = `${unique(prefix)}@example.test`;
  const username = uniqueUsername(prefix);
  const password = "password123";
  const reg = await api("POST", "/auth/register", {
    body: { email, username, password },
  });
  assertStatus(reg, 200, "register");
  return { email, username, password, user: reg.json.user, reg };
}

async function loginUser(user, extra = {}) {
  const login = await api("POST", "/auth/login", {
    body: {
      identifier: user.email,
      password: user.password,
      ...extra,
    },
  });
  assertStatus(login, 200, "login");
  return login;
}

async function createBearer(prefix = "bearer") {
  const user = await registerUser(prefix);
  const login = await loginUser(user);
  return {
    user,
    accessToken: login.json.accessToken,
    refreshToken: login.json.refreshToken,
  };
}

async function createRefreshToken(prefix = "refresh") {
  const user = await registerUser(prefix);
  const login = await loginUser(user);
  return login.json.refreshToken;
}

async function createBlockTarget(prefix = "blockTarget") {
  const user = await registerUser(prefix);
  assert.ok(user.user?.id, "registered block target has id");
  return user.user.id;
}

/** @type {Array<{ name: string, fn: () => Promise<void> }>} */
const CASES = [
  {
    name: "register: ramp concurrency (observational)",
    fn: async () => {
      const outcome = await rampApiObservational({
        label: "POST /auth/register",
        startConcurrency: 20,
        step: 20,
        rampMode: "geometric",
        geometricFactor: 1.5,
        maxConcurrency: 1000,
        maxWaves: 100,
        maxP95LatencyMs: 200,
        allowedStatuses: [200, 400, 409, 429],
        buildCalls: (concurrency, waveIndex) =>
          Array.from({ length: concurrency }, (_, i) => ({
            method: "POST",
            path: "/auth/register",
            opts: {
              body: {
                email: `${unique("rgreg")}_w${waveIndex}_i${i}@example.test`,
                username: uniqueUsername(`rg_w${waveIndex}_${i}`),
                password: "password123",
              },
            },
          })),
      });
      logRampObservationalSummary(outcome);
    },
  },
  {
    name: "login: ramp valid credentials (observational)",
    fn: async () => {
      const user = await registerUser("lgramp");
      const outcome = await rampApiObservational({
        label: "POST /auth/login",
        startConcurrency: 4,
        step: 10,
        rampMode: "geometric",
        geometricFactor: 1.5,
        maxConcurrency: 1000,
        maxWaves: 100,
        maxP95LatencyMs: 200,
        allowedStatuses: [200, 429],
        buildCalls: (concurrency) =>
          Array.from({ length: concurrency }, (_, i) => ({
            method: "POST",
            path: "/auth/login",
            opts: {
              body: {
                identifier: user.email,
                password: user.password,
                deviceId: `login-${i}-${unique("d")}`,
              },
            },
          })),
      });
      logRampObservationalSummary(outcome);
    },
  },
  {
    name: "login: ramp bad password (observational)",
    fn: async () => {
      const user = await registerUser("badlgramp");
      const outcome = await rampApiObservational({
        label: "POST /auth/login bad password",
        startConcurrency: 4,
        step: 10,
        rampMode: "geometric",
        geometricFactor: 1.5,
        maxConcurrency: 1000,
        maxWaves: 100,
        maxP95LatencyMs: 200,
        allowedStatuses: [401, 429],
        buildCalls: (concurrency) =>
          Array.from({ length: concurrency }, () => ({
            method: "POST",
            path: "/auth/login",
            opts: {
              body: {
                identifier: user.email,
                password: `wrong-${unique("pw")}`,
              },
            },
          })),
      });
      logRampObservationalSummary(outcome);
    },
  },
  {
    name: "refresh: ramp unique tokens (observational)",
    fn: async () => {
      const outcome = await rampApiObservational({
        label: "POST /auth/refresh",
        startConcurrency: 20,
        step: 20,
        rampMode: "geometric",
        geometricFactor: 1.5,
        maxConcurrency: 1000,
        maxWaves: 100,
        maxP95LatencyMs: 200,
        allowedStatuses: [200, 429],
        buildCalls: async (concurrency, waveIndex) => {
          const tokens = await Promise.all(
            Array.from({ length: concurrency }, (_, i) =>
              createRefreshToken(`rfr_w${waveIndex}_${i}`),
            ),
          );
          return tokens.map((refreshToken) => ({
            method: "POST",
            path: "/auth/refresh",
            opts: { body: { refreshToken } },
          }));
        },
      });
      logRampObservationalSummary(outcome);
    },
  },
  {
    name: "logout: ramp refresh-token revokes (observational)",
    fn: async () => {
      const outcome = await rampApiObservational({
        label: "POST /auth/logout refreshToken",
        startConcurrency: 20,
        step: 20,
        rampMode: "geometric",
        geometricFactor: 1.5,
        maxConcurrency: 1000,
        maxWaves: 100,
        maxP95LatencyMs: 200,
        allowedStatuses: [204, 429],
        buildCalls: async (concurrency, waveIndex) => {
          const tokens = await Promise.all(
            Array.from({ length: concurrency }, (_, i) =>
              createRefreshToken(`lout_w${waveIndex}_${i}`),
            ),
          );
          return tokens.map((refreshToken) => ({
            method: "POST",
            path: "/auth/logout",
            opts: { body: { refreshToken } },
          }));
        },
      });
      logRampObservationalSummary(outcome);
    },
  },
  {
    name: "GET /me: ramp authenticated reads (observational)",
    fn: async () => {
      const { accessToken } = await createBearer("meramp");
      const outcome = await rampApiObservational({
        label: "GET /me",
        startConcurrency: 20,
        step: 20,
        rampMode: "geometric",
        geometricFactor: 1.5,
        maxConcurrency: 1000,
        maxWaves: 100,
        maxP95LatencyMs: 200,
        allowedStatuses: [200, 429],
        buildCalls: (concurrency) =>
          Array.from({ length: concurrency }, () => ({
            method: "GET",
            path: "/me",
            opts: { bearer: accessToken },
          })),
      });
      logRampObservationalSummary(outcome);
    },
  },
  {
    name: "PATCH /me: ramp profile writes (observational)",
    fn: async () => {
      const { accessToken } = await createBearer("patchramp");
      const outcome = await rampApiObservational({
        label: "PATCH /me",
        startConcurrency: 20,
        step: 20,
        rampMode: "geometric",
        geometricFactor: 1.5,
        maxConcurrency: 1000,
        maxWaves: 100,
        maxP95LatencyMs: 200,
        allowedStatuses: [200, 409, 429],
        buildCalls: (concurrency, waveIndex) =>
          Array.from({ length: concurrency }, (_, i) => ({
            method: "PATCH",
            path: "/me",
            opts: {
              bearer: accessToken,
              body: { displayName: `Ramp ${waveIndex}-${i}-${unique("dn")}` },
            },
          })),
      });
      logRampObservationalSummary(outcome);
    },
  },
  {
    name: "GET /me/devices: ramp authenticated list (observational)",
    fn: async () => {
      const { accessToken } = await createBearer("devlistramp");
      const outcome = await rampApiObservational({
        label: "GET /me/devices",
        startConcurrency: 20,
        step: 20,
        rampMode: "geometric",
        geometricFactor: 1.5,
        maxConcurrency: 1000,
        maxWaves: 100,
        maxP95LatencyMs: 200,
        allowedStatuses: [200, 429],
        buildCalls: (concurrency) =>
          Array.from({ length: concurrency }, () => ({
            method: "GET",
            path: "/me/devices?limit=100",
            opts: { bearer: accessToken },
          })),
      });
      logRampObservationalSummary(outcome);
    },
  },
  {
    name: "PUT push-token: ramp device token upserts (observational)",
    fn: async () => {
      const { accessToken } = await createBearer("putpushramp");
      const outcome = await rampApiObservational({
        label: "PUT /me/devices/{deviceId}/push-token",
        startConcurrency: 20,
        step: 20,
        rampMode: "geometric",
        geometricFactor: 1.5,
        maxConcurrency: 1000,
        maxWaves: 100,
        maxP95LatencyMs: 200,
        allowedStatuses: [200, 429],
        buildCalls: (concurrency, waveIndex) =>
          Array.from({ length: concurrency }, (_, i) => ({
            method: "PUT",
            path: `/me/devices/push-${waveIndex}-${i}-${unique("d")}/push-token`,
            opts: {
              bearer: accessToken,
              body: {
                provider: "fcm",
                token: `tok-${waveIndex}-${i}-${unique("t")}`,
                appVersion: "1.0.0",
                locale: "en-US",
              },
            },
          })),
      });
      logRampObservationalSummary(outcome);
    },
  },
  {
    name: "DELETE /me/devices: ramp revokes (observational)",
    fn: async () => {
      const { accessToken } = await createBearer("deldevramp");
      const outcome = await rampApiObservational({
        label: "DELETE /me/devices/{deviceId}",
        startConcurrency: 20,
        step: 20,
        rampMode: "geometric",
        geometricFactor: 1.5,
        maxConcurrency: 1000,
        maxWaves: 100,
        maxP95LatencyMs: 200,
        allowedStatuses: [204, 404, 429],
        buildCalls: async (concurrency, waveIndex) => {
          const deviceIds = Array.from(
            { length: concurrency },
            (_, i) => `del-${waveIndex}-${i}-${unique("d")}`,
          );
          await Promise.all(
            deviceIds.map((deviceId) =>
              api("PUT", `/me/devices/${deviceId}/push-token`, {
                bearer: accessToken,
                body: { provider: "fcm", token: `tok-${unique("t")}` },
              }),
            ),
          );
          return deviceIds.map((deviceId) => ({
            method: "DELETE",
            path: `/me/devices/${deviceId}`,
            opts: { bearer: accessToken },
          }));
        },
      });
      logRampObservationalSummary(outcome);
    },
  },
  {
    name: "DELETE push-token: ramp removals (observational)",
    fn: async () => {
      const { accessToken } = await createBearer("delpushramp");
      const outcome = await rampApiObservational({
        label: "DELETE /me/devices/{deviceId}/push-token",
        startConcurrency: 20,
        step: 20,
        rampMode: "geometric",
        geometricFactor: 1.5,
        maxConcurrency: 1000,
        maxWaves: 100,
        maxP95LatencyMs: 200,
        allowedStatuses: [204, 404, 429],
        buildCalls: async (concurrency, waveIndex) => {
          const deviceIds = Array.from(
            { length: concurrency },
            (_, i) => `delp-${waveIndex}-${i}-${unique("d")}`,
          );
          await Promise.all(
            deviceIds.map((deviceId) =>
              api("PUT", `/me/devices/${deviceId}/push-token`, {
                bearer: accessToken,
                body: { provider: "apns", token: `tok-${unique("t")}` },
              }),
            ),
          );
          return deviceIds.map((deviceId) => ({
            method: "DELETE",
            path: `/me/devices/${deviceId}/push-token`,
            opts: { bearer: accessToken },
          }));
        },
      });
      logRampObservationalSummary(outcome);
    },
  },
  {
    name: "GET /me/blocked-users: ramp authenticated list (observational)",
    fn: async () => {
      const { accessToken } = await createBearer("blocklistramp");
      const outcome = await rampApiObservational({
        label: "GET /me/blocked-users",
        startConcurrency: 20,
        step: 20,
        rampMode: "geometric",
        geometricFactor: 1.5,
        maxConcurrency: 1000,
        maxWaves: 100,
        maxP95LatencyMs: 200,
        allowedStatuses: [200, 429],
        buildCalls: (concurrency) =>
          Array.from({ length: concurrency }, () => ({
            method: "GET",
            path: "/me/blocked-users?limit=100",
            opts: { bearer: accessToken },
          })),
      });
      logRampObservationalSummary(outcome);
    },
  },
  {
    name: "POST /me/blocked-users: ramp idempotent upserts (observational)",
    fn: async () => {
      const { accessToken } = await createBearer("blockpostramp");
      const targetUserId = await createBlockTarget("blockposttarget");
      const outcome = await rampApiObservational({
        label: "POST /me/blocked-users",
        startConcurrency: 20,
        step: 20,
        rampMode: "geometric",
        geometricFactor: 1.5,
        maxConcurrency: 1000,
        maxWaves: 100,
        maxP95LatencyMs: 200,
        allowedStatuses: [200, 429],
        buildCalls: (concurrency, waveIndex) =>
          Array.from({ length: concurrency }, (_, i) => ({
            method: "POST",
            path: "/me/blocked-users",
            opts: {
              bearer: accessToken,
              body: { userId: targetUserId, reason: `r-${waveIndex}-${i}` },
            },
          })),
      });
      logRampObservationalSummary(outcome);
    },
  },
  {
    name: "DELETE /me/blocked-users: ramp removals (observational)",
    fn: async () => {
      const { accessToken } = await createBearer("blockdelramp");
      const targetUserId = await createBlockTarget("blockdeltarget");
      const outcome = await rampApiObservational({
        label: "DELETE /me/blocked-users/{userId}",
        startConcurrency: 20,
        step: 20,
        rampMode: "geometric",
        geometricFactor: 1.5,
        maxConcurrency: 1000,
        maxWaves: 100,
        maxP95LatencyMs: 200,
        allowedStatuses: [204, 404, 429],
        buildCalls: async (concurrency) => {
          await api("POST", "/me/blocked-users", {
            bearer: accessToken,
            body: { userId: targetUserId, reason: `seed-${unique("b")}` },
          });
          return Array.from({ length: concurrency }, () => ({
            method: "DELETE",
            path: `/me/blocked-users/${targetUserId}`,
            opts: { bearer: accessToken },
          }));
        },
      });
      logRampObservationalSummary(outcome);
    },
  },
  {
    name: "password reset: ramp concurrency (observational)",
    fn: async () => {
      const email = `${unique("rstramp")}@example.test`;
      const outcome = await rampApiObservational({
        label: "POST /auth/password/reset",
        startConcurrency: 20,
        step: 20,
        rampMode: "geometric",
        geometricFactor: 1.5,
        maxConcurrency: 1000,
        maxWaves: 100,
        maxP95LatencyMs: 200,
        allowedStatuses: [200, 429],
        buildCalls: (concurrency) =>
          Array.from({ length: concurrency }, () => ({
            method: "POST",
            path: "/auth/password/reset",
            opts: { body: { email } },
          })),
      });
      logRampObservationalSummary(outcome);
    },
  },
  {
    name: "email verify resend: ramp (observational)",
    fn: async () => {
      const email = `${unique("evramp")}@example.test`;
      const reg = await api("POST", "/auth/register", {
        body: {
          email,
          username: uniqueUsername("evramp"),
          password: "password123",
        },
      });
      assertStatus(reg, 200, "email-verify-resend register");
      const login = await api("POST", "/auth/login", {
        body: { identifier: email, password: "password123" },
      });
      assertStatus(login, 200, "email-verify-resend login");
      const token = login.json.accessToken;
      const outcome = await rampApiObservational({
        label: "POST /auth/email/verify/resend",
        startConcurrency: 20,
        step: 20,
        rampMode: "geometric",
        geometricFactor: 1.5,
        maxConcurrency: 1000,
        maxWaves: 100,
        maxP95LatencyMs: 200,
        allowedStatuses: [200, 400, 429],
        buildCalls: (concurrency) =>
          Array.from({ length: concurrency }, () => ({
            method: "POST",
            path: "/auth/email/verify/resend",
            opts: { bearer: token, body: {} },
          })),
      });
      logRampObservationalSummary(outcome);
    },
  },
  {
    name: "MFA enroll: ramp (observational)",
    fn: async () => {
      const reg = await api("POST", "/auth/register", {
        body: {
          email: `${unique("mframp")}@example.test`,
          username: uniqueUsername("mframp"),
          password: "password123",
        },
      });
      assertStatus(reg, 200, "mfa-enroll register");
      const bearer = reg.json.accessToken;
      const outcome = await rampApiObservational({
        label: "POST /auth/mfa/enroll",
        startConcurrency: 20,
        step: 20,
        rampMode: "geometric",
        geometricFactor: 1.5,
        maxConcurrency: 1000,
        maxWaves: 100,
        maxP95LatencyMs: 200,
        allowedStatuses: [200, 400, 429],
        buildCalls: (concurrency) =>
          Array.from({ length: concurrency }, () => ({
            method: "POST",
            path: "/auth/mfa/enroll",
            opts: {
              bearer,
              body: { method: "sms", phone: "+15550202" },
            },
          })),
      });
      logRampObservationalSummary(outcome);
    },
  },
];

async function main() {
  console.log(`Auth scalability ramps → ${BASE_URL}\n`);

  let passed = 0;
  let failed = 0;

  testResults.installIsolation();

  for (const { name, fn } of CASES) {
    testResults.beginCase(name);
    const caseStart = performance.now();
    const label = dim(`${passed + failed + 1}/${CASES.length}`);
    let runError = /** @type {unknown} */ (undefined);
    try {
      await fn();
    } catch (err) {
      runError = err;
    } finally {
      let cleanupError = /** @type {unknown} */ (undefined);
      try {
        await cleanupTrackedAuth();
      } catch (e) {
        cleanupError = e;
      }

      const asyncErrors = testResults.endCase();
      const fmt = (e) => (e instanceof Error ? e.message : String(e ?? ""));
      const parts = [];
      if (runError !== undefined) {parts.push(fmt(runError));}
      for (const e of asyncErrors) {parts.push(`Async: ${fmt(e)}`);}

      /** @type {"pass" | "fail"} */
      let status = "pass";
      /** @type {string | undefined} */
      let caseError;

      if (parts.length > 0) {
        failed += 1;
        status = "fail";
        caseError = parts.join("\n");
        console.log(`${red("FAIL")} ${label} ${name}`);
        for (const p of parts) {console.log(`       ${dim(p)}`);}
      } else {
        passed += 1;
        console.log(`${green("PASS")} ${label} ${name}`);
      }
      if (cleanupError !== undefined) {
        console.log(`       ${dim(`Cleanup warning: ${fmt(cleanupError)}`)}`);
      }

      testResults.recordCase({
        name,
        status,
        ...(caseError ? { error: caseError } : {}),
        durationMs: Math.round(performance.now() - caseStart),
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
