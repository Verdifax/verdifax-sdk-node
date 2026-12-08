// Case list group e_sdk, part shadowpar: SDK transport parity rows, Node
// side. Each test is named after its case ID. Servers listen on 127.0.0.1
// only; nothing leaves this machine.
import { test } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";

import {
  APIError,
  APIKeyRequiredError,
  AuthError,
  NotFoundError,
  VerdifaxClient,
  VerdifaxError,
  fromEnv,
} from "../dist/index.mjs";

const H = "a".repeat(64);
const H2 = "b".repeat(64);
const PDF = Buffer.from("%PDF-1.7\nbody\n", "latin1");

function serve(handler) {
  const seen = [];
  const server = http.createServer((req, res) => {
    let raw = "";
    req.on("data", (chunk) => (raw += chunk));
    req.on("end", () => {
      seen.push({ t: Date.now(), method: req.method, url: req.url, headers: req.headers, body: raw });
      handler(req, res, raw, seen);
    });
  });
  return new Promise((resolve) =>
    server.listen(0, "127.0.0.1", () =>
      resolve({ server, seen, base: `http://127.0.0.1:${server.address().port}` }),
    ),
  );
}

function close(s) {
  s.server.closeAllConnections();
  s.server.close();
}

function json(res, status, obj) {
  res.writeHead(status, { "Content-Type": "application/json" });
  res.end(typeof obj === "string" ? obj : JSON.stringify(obj));
}

const ENV_NAMES = [
  "VERDIFAX_BASE_URL",
  "VERDIFAX_API_URL",
  "VERDIFAX_API_KEY",
  "VERDIFAX_TIMEOUT_MS",
  "VERDIFAX_MAX_RETRIES",
  "VERDIFAX_USER_AGENT",
];

function withEnv(values, fn) {
  const saved = {};
  for (const n of ENV_NAMES) saved[n] = process.env[n];
  for (const n of ENV_NAMES) delete process.env[n];
  Object.assign(process.env, values);
  const restore = () => {
    for (const n of ENV_NAMES) {
      if (saved[n] === undefined) delete process.env[n];
      else process.env[n] = saved[n];
    }
  };
  try {
    const out = fn();
    if (out && typeof out.then === "function") return out.finally(restore);
    restore();
    return out;
  } catch (err) {
    restore();
    throw err;
  }
}

test("E-par-01: every trailing slash of the base URL is removed", async () => {
  // E-par-01 (SUSPECT; regression test test/case-list-k.test.mjs:"case E-par-01: ...")
  const s = await serve((req, res) => json(res, 200, { status: "ok" }));
  try {
    for (const tail of ["/", "//", "////"]) {
      await new VerdifaxClient({ baseURL: s.base + tail }).health();
    }
    assert.deepEqual(s.seen.map((r) => r.url), ["/health", "/health", "/health"]);
  } finally {
    close(s);
  }
});

test("E-par-02: a base URL's path prefix is kept", async () => {
  // E-par-02
  const s = await serve((req, res) => json(res, 200, { status: "ok" }));
  try {
    const c = new VerdifaxClient({ baseURL: s.base + "/verdifax/", apiKey: "k" });
    await c.health();
    await c.getRun(7).catch(() => {});
    assert.deepEqual(s.seen.map((r) => r.url), ["/verdifax/health", "/verdifax/runs/7"]);
  } finally {
    close(s);
  }
});

test("E-par-03: an empty base URL means the default", () => {
  // E-par-03 (SUSPECT; regression test test/case-list-k.test.mjs:"case E-par-03: ...")
  withEnv({}, () => {
    assert.equal(new VerdifaxClient({ baseURL: "" }).baseURL, "https://api.verdifax.com");
  });
});

test("E-par-05: an explicit empty apiKey sends no key even with VERDIFAX_API_KEY set", async () => {
  // E-par-05 (Node side: no key, like Go and R)
  const s = await serve((req, res) => json(res, 200, { status: "ok" }));
  try {
    await withEnv({ VERDIFAX_API_KEY: "env-key" }, () =>
      new VerdifaxClient({ baseURL: s.base, apiKey: "" }).health(),
    );
    assert.equal(s.seen[0].headers["x-verdifax-key"], undefined);
  } finally {
    close(s);
  }
});

test("E-par-06: an authenticated method with no key is refused before sending", async () => {
  // E-par-06 (Node side: APIKeyRequiredError, no request)
  const s = await serve((req, res) => json(res, 401, { error: "missing key" }));
  try {
    const c = new VerdifaxClient({ baseURL: s.base });
    await assert.rejects(c.getStats(), APIKeyRequiredError);
    await assert.rejects(c.getRun(7), APIKeyRequiredError);
    assert.equal(s.seen.length, 0);
  } finally {
    close(s);
  }
});

test("E-par-07: maxRetries 0 turns retries off", async () => {
  // E-par-07
  const s = await serve((req, res) => json(res, 503, { error: "busy" }));
  try {
    const c = new VerdifaxClient({ baseURL: s.base, maxRetries: 0, retryBaseDelayMs: 0 });
    await assert.rejects(c.health(), APIError);
    assert.equal(s.seen.length, 1);
  } finally {
    close(s);
  }
});

test("E-par-08: retryBaseDelayMs 0 means no wait between retries", async () => {
  // E-par-08
  const s = await serve((req, res) => json(res, 503, { error: "busy" }));
  try {
    const c = new VerdifaxClient({ baseURL: s.base, maxRetries: 3, retryBaseDelayMs: 0 });
    const start = Date.now();
    await assert.rejects(c.health(), APIError);
    assert.equal(s.seen.length, 4);
    assert.ok(Date.now() - start < 1000, `took ${Date.now() - start} ms`);
  } finally {
    close(s);
  }
});

test("E-par-09: a negative or NaN retryBaseDelayMs is refused at construction", () => {
  // E-par-09 (SUSPECT; regression test test/case-list-k.test.mjs:"case E-par-09: ...")
  for (const bad of [-1, -0.001, Number.NaN]) {
    assert.throws(() => new VerdifaxClient({ baseURL: "http://127.0.0.1:1", retryBaseDelayMs: bad }), VerdifaxError);
  }
  assert.doesNotThrow(() => new VerdifaxClient({ baseURL: "http://127.0.0.1:1", retryBaseDelayMs: 0 }));
});

test("E-par-12: each try of a GET gets its own timeout", async () => {
  // E-par-12 (Node side: per try, like Python and R)
  const s = await serve((req, res) => {
    const t = setTimeout(() => json(res, 200, { status: "ok" }), 600);
    res.on("close", () => clearTimeout(t));
  });
  try {
    const c = new VerdifaxClient({ baseURL: s.base, timeoutMs: 200, maxRetries: 2, retryBaseDelayMs: 0 });
    await assert.rejects(c.health(), (err) => err instanceof VerdifaxError && /HTTP transport/.test(err.message));
    assert.equal(s.seen.length, 3);
  } finally {
    close(s);
  }
});

test("E-par-13: VERDIFAX_TIMEOUT_MS and VERDIFAX_MAX_RETRIES with trailing text or a decimal are refused", () => {
  // E-par-13 (SUSPECT; regression test test/case-list-k.test.mjs:"case E-par-13: ...")
  for (const [name, bad] of [
    ["VERDIFAX_TIMEOUT_MS", "5000ms"],
    ["VERDIFAX_TIMEOUT_MS", "1.5"],
    ["VERDIFAX_MAX_RETRIES", "1.5"],
    ["VERDIFAX_MAX_RETRIES", "3x"],
  ]) {
    withEnv({ VERDIFAX_BASE_URL: "http://127.0.0.1:1", [name]: bad }, () => {
      assert.throws(() => fromEnv(), VerdifaxError, `${name}=${bad}`);
    });
  }
});

test("E-par-15: a stage refusal names its stage on the error", async () => {
  // E-par-15 (Node side: APIError.errorStage)
  const s = await serve((req, res) => json(res, 422, { error: "denied", error_stage: "PEPG" }));
  try {
    const c = new VerdifaxClient({ baseURL: s.base, apiKey: "k" });
    await assert.rejects(
      c.execute({ payload_text: "x", program_id: H, route_id: "r", registry_record_hash: H2 }),
      (err) => err instanceof APIError && err.status === 422 && err.errorStage === "PEPG",
    );
  } finally {
    close(s);
  }
});

test("E-par-16: 401 and 404 have their own error types", async () => {
  // E-par-16 (Node side: AuthError and NotFoundError)
  for (const [status, type] of [[401, AuthError], [404, NotFoundError]]) {
    const s = await serve((req, res) => json(res, status, { error: "e" + status }));
    try {
      await assert.rejects(new VerdifaxClient({ baseURL: s.base, apiKey: "k" }).getRun(7), type);
    } finally {
      close(s);
    }
  }
});

test("E-par-20: the PDF downloads go through the retried GET path", async () => {
  // E-par-20 (SUSPECT; regression tests test/case-list-k.test.mjs:"case E-par-20: ...")
  for (const [name, call] of [
    ["downloadAuditPDF", (c) => c.downloadAuditPDF(7)],
    ["downloadSummaryReport", (c) => c.downloadSummaryReport(3)],
  ]) {
    const s = await serve((req, res, raw, seen) => {
      if (seen.length === 1) return json(res, 503, { error: "busy" });
      res.writeHead(200, { "Content-Type": "application/pdf" });
      res.end(PDF);
    });
    try {
      const out = await call(new VerdifaxClient({ baseURL: s.base, apiKey: "k", retryBaseDelayMs: 0 }));
      assert.deepEqual(out, PDF, name);
      assert.equal(s.seen.length, 2, name);
    } finally {
      close(s);
    }
  }
  const refused = new VerdifaxClient({ baseURL: "http://127.0.0.1:1", apiKey: "k", retryBaseDelayMs: 0 });
  await assert.rejects(refused.downloadAuditPDF(7), (err) => err instanceof VerdifaxError && /HTTP transport/.test(err.message));
});

test("E-par-21: a run id that is not a whole number above zero is refused before sending", async () => {
  // E-par-21 (SUSPECT; regression test test/case-list-k.test.mjs:"case E-par-21: ...")
  const s = await serve((req, res) => json(res, 200, {}));
  try {
    const c = new VerdifaxClient({ baseURL: s.base, apiKey: "k" });
    for (const bad of [1.5, Number.NaN, "7/../admin", "../account", Infinity, 0, -1]) {
      for (const call of [(id) => c.getRun(id), (id) => c.verifyRun(id), (id) => c.getRunArtifacts(id), (id) => c.listDeletionReceipts(id)]) {
        await assert.rejects(call(bad), VerdifaxError, String(bad));
      }
    }
    assert.equal(s.seen.length, 0);
  } finally {
    close(s);
  }
});
