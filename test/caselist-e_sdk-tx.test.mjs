// Case list group e_sdk, SDK transport rows (December 8, 2026).
// Each test is named after its case ID and checks the "Right answer" column
// of business-records/case-list/E-sdks-connector-cli.md against the built
// SDK. Servers listen on 127.0.0.1 only; nothing leaves this machine. Rows
// whose right answer the code does not give today are in
// caselist-e_sdk-tx-open.test.mjs, skipped.
import { test } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import { syncBuiltinESMExports } from "node:module";
import os from "node:os";
import path from "node:path";

import {
  APIError,
  VerdifaxClient,
  VerdifaxError,
  captureEnvironment,
  fromEnv,
  validateHex64,
  validateRouteId,
} from "../dist/index.mjs";

const H = "a".repeat(64);
const H2 = "b".repeat(64);
const ROW = { payload_text: "p", program_id: H, route_id: "r", registry_record_hash: H2 };
const ENV_NAMES = [
  "VERDIFAX_BASE_URL",
  "VERDIFAX_API_URL",
  "VERDIFAX_API_KEY",
  "VERDIFAX_TIMEOUT_MS",
  "VERDIFAX_USER_AGENT",
  "VERDIFAX_MAX_RETRIES",
  "VERDIFAX_SIGNING_KEY",
];

/** Runs fn with the given environment, every Verdifax variable cleared first. */
async function withEnv(values, fn) {
  const saved = Object.fromEntries(ENV_NAMES.map((n) => [n, process.env[n]]));
  for (const n of ENV_NAMES) delete process.env[n];
  Object.assign(process.env, values);
  try {
    return await fn();
  } finally {
    for (const n of ENV_NAMES) {
      if (saved[n] === undefined) delete process.env[n];
      else process.env[n] = saved[n];
    }
  }
}

function serve(handler) {
  const seen = [];
  const server = http.createServer((req, res) => {
    let raw = "";
    req.on("data", (chunk) => (raw += chunk));
    req.on("end", () => {
      seen.push({ t: Date.now(), method: req.method, url: req.url, headers: req.headers, body: raw });
      handler(req, res, seen.length, raw);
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

function json(res, status, obj, headers = {}) {
  res.writeHead(status, { "Content-Type": "application/json", ...headers });
  res.end(typeof obj === "string" ? obj : JSON.stringify(obj));
}

function client(base, extra = {}) {
  return new VerdifaxClient({ baseURL: base, apiKey: "k", retryBaseDelayMs: 1, ...extra });
}

async function rejectsWith(promise) {
  try {
    await promise;
  } catch (err) {
    return err;
  }
  assert.fail("expected the call to throw");
}

// ── Client construction and settings ──────────────────────────────────────

test("E-tx-01: no base URL and no env sends requests to https://api.verdifax.com", async () => {
  await withEnv({}, async () => {
    const urls = [];
    const realFetch = globalThis.fetch;
    globalThis.fetch = async (url) => {
      urls.push(String(url));
      return new Response('{"ok":true}', { status: 200 });
    };
    try {
      await new VerdifaxClient().health();
      await fromEnv().health();
    } finally {
      globalThis.fetch = realFetch;
    }
    assert.deepEqual(urls, ["https://api.verdifax.com/health", "https://api.verdifax.com/health"]);
  });
});

test("E-tx-04: a base URL with no scheme is the SDK's own transport error", async () => {
  const c = new VerdifaxClient({ baseURL: "api.verdifax.com", apiKey: "k", retryBaseDelayMs: 0 });
  const err = await rejectsWith(c.health());
  assert.ok(err instanceof VerdifaxError, String(err));
  assert.ok(!(err instanceof APIError));
  assert.match(err.message, /HTTP transport/);
  const err2 = await rejectsWith(c.execute(ROW));
  assert.ok(err2 instanceof VerdifaxError);
  assert.match(err2.message, /HTTP transport/);
});

test("E-tx-08: an empty VERDIFAX_BASE_URL is treated as unset", async () => {
  const s = await serve((req, res) => json(res, 200, { ok: true }));
  try {
    await withEnv({ VERDIFAX_BASE_URL: "", VERDIFAX_API_URL: s.base }, async () => {
      await fromEnv().health();
    });
    assert.equal(s.seen.length, 1);
    await withEnv({ VERDIFAX_BASE_URL: "" }, async () => {
      assert.equal(fromEnv().baseURL, "https://api.verdifax.com");
    });
  } finally {
    close(s);
  }
});

test("E-tx-12: an empty VERDIFAX_API_KEY sends no key", async () => {
  const s = await serve((req, res) => json(res, 200, { ok: true }));
  try {
    await withEnv({ VERDIFAX_API_KEY: "", VERDIFAX_BASE_URL: s.base }, async () => {
      await fromEnv().health();
    });
    assert.equal(s.seen[0].headers["x-verdifax-key"], undefined);
  } finally {
    close(s);
  }
});

// ── Environment builders ───────────────────────────────────────────────────

test("E-tenv-03: a VERDIFAX_MAX_RETRIES that is a word is refused, naming the variable", async () => {
  await withEnv({ VERDIFAX_MAX_RETRIES: "three" }, async () => {
    assert.throws(() => fromEnv(), (err) => err instanceof VerdifaxError && /VERDIFAX_MAX_RETRIES/.test(err.message));
  });
});

test("E-tenv-05: VERDIFAX_MAX_RETRIES=-1 turns retries off", async () => {
  const s = await serve((req, res) => json(res, 503, { error: "down" }));
  try {
    await withEnv({ VERDIFAX_MAX_RETRIES: "-1", VERDIFAX_BASE_URL: s.base }, async () => {
      const err = await rejectsWith(fromEnv().health());
      assert.ok(err instanceof APIError);
      assert.equal(err.status, 503);
    });
    assert.equal(s.seen.length, 1);
  } finally {
    close(s);
  }
});

test("E-tenv-06: VERDIFAX_TIMEOUT_MS unset or empty gives 90 seconds", async () => {
  for (const env of [{}, { VERDIFAX_TIMEOUT_MS: "" }]) {
    await withEnv(env, async () => {
      assert.equal(fromEnv().timeoutMs, 90_000);
    });
  }
});

test("E-tenv-07: the from-environment builder never reads a signing key", async () => {
  await withEnv({ VERDIFAX_SIGNING_KEY: "00".repeat(32) }, async () => {
    assert.equal(fromEnv().signingKey, undefined);
  });
});

// ── Retries and backoff ────────────────────────────────────────────────────

test("E-rt-02: a GET answered 429, 502 or 504 is retried like 503", async () => {
  for (const status of [429, 502, 504]) {
    const s = await serve((req, res, n) => (n === 1 ? json(res, status, { error: "x" }) : json(res, 200, { ok: true })));
    try {
      const out = await client(s.base).health();
      assert.equal(out.ok, true);
      assert.equal(s.seen.length, 2, `status ${status}`);
    } finally {
      close(s);
    }
  }
});

test("E-rt-03: a GET after a network failure is retried and the answer returned", async () => {
  const s = await serve((req, res, n) => (n === 1 ? req.socket.destroy() : json(res, 200, { ok: true })));
  try {
    const out = await client(s.base).health();
    assert.equal(out.ok, true);
    assert.equal(s.seen.length, 2);
  } finally {
    close(s);
  }
});

test("E-rt-04: a GET answered 503 until the budget is spent gives the APIError", async () => {
  const s = await serve((req, res) => json(res, 503, { error: "down for maintenance" }));
  try {
    const err = await rejectsWith(client(s.base, { maxRetries: 2 }).health());
    assert.ok(err instanceof APIError, String(err));
    assert.equal(err.status, 503);
    assert.match(err.message, /down for maintenance/);
    assert.equal(s.seen.length, 3);
  } finally {
    close(s);
  }
});

test("E-rt-05: a GET that fails on the network every time is a transport error after budget + 1 tries", async () => {
  const s = await serve((req) => req.socket.destroy());
  try {
    const err = await rejectsWith(client(s.base, { maxRetries: 2 }).health());
    assert.ok(err instanceof VerdifaxError && !(err instanceof APIError), String(err));
    assert.match(err.message, /HTTP transport/);
    assert.equal(s.seen.length, 3);
  } finally {
    close(s);
  }
});

test("E-rt-07: a GET answered 500 is not retried", async () => {
  const s = await serve((req, res) => json(res, 500, { error: "boom" }));
  try {
    const err = await rejectsWith(client(s.base).health());
    assert.ok(err instanceof APIError);
    assert.equal(err.status, 500);
    assert.equal(s.seen.length, 1);
  } finally {
    close(s);
  }
});

test("E-rt-10: HEAD and OPTIONS are retried like GET", async () => {
  for (const method of ["HEAD", "OPTIONS"]) {
    const s = await serve((req, res, n) => {
      res.writeHead(n === 1 ? 503 : 200);
      res.end();
    });
    try {
      await client(s.base).request(method, "/health");
      assert.deepEqual(s.seen.map((r) => r.method), [method, method]);
    } finally {
      close(s);
    }
  }
});

test("E-rt-11: maxRetries 0 sends one request for every method", async () => {
  const s = await serve((req, res) => json(res, 503, { error: "down" }));
  try {
    const c = client(s.base, { maxRetries: 0 });
    await rejectsWith(c.health());
    assert.equal(s.seen.length, 1);
    await rejectsWith(c.execute(ROW));
    assert.equal(s.seen.length, 2);
  } finally {
    close(s);
  }
});

test("E-rt-12: a negative maxRetries sends one request", async () => {
  const s = await serve((req, res) => json(res, 503, { error: "down" }));
  try {
    await rejectsWith(client(s.base, { maxRetries: -3 }).health());
    assert.equal(s.seen.length, 1);
  } finally {
    close(s);
  }
});

test("E-rt-13: the wait before retry n is random between 0 and base x 2^(n-1)", async () => {
  // Gaps are timed at the server, so the upper bounds carry room for a busy machine.
  const base = 100;
  const gapsWith = async (random) => {
    const s = await serve((req, res) => json(res, 503, { error: "down" }));
    const realRandom = Math.random;
    Math.random = () => random;
    try {
      await rejectsWith(client(s.base, { maxRetries: 3, retryBaseDelayMs: base }).health());
    } finally {
      Math.random = realRandom;
      close(s);
    }
    return s.seen.slice(1).map((r, i) => r.t - s.seen[i].t);
  };
  const top = await gapsWith(0.999999);
  assert.equal(top.length, 3);
  top.forEach((gap, i) => {
    const max = base * 2 ** i;
    assert.ok(gap >= max * 0.8 && gap <= max + 250, `retry ${i + 1}: gap ${gap} ms, window 0..${max}`);
  });
  const bottom = await gapsWith(0);
  bottom.forEach((gap, i) => assert.ok(gap < 80, `retry ${i + 1}: gap ${gap} ms with jitter 0`));
});

test("E-rt-14: a Retry-After over 60 seconds returns the 429 at once", async () => {
  // Regression test: test/case-list-k.test.mjs "case E-rt-14: ...".
  const s = await serve((req, res) => json(res, 429, { error: "rate limit exceeded" }, { "Retry-After": "86400" }));
  try {
    const err = await rejectsWith(client(s.base).health());
    assert.ok(err instanceof APIError);
    assert.equal(err.status, 429);
    assert.equal(s.seen.length, 1);
  } finally {
    close(s);
  }
});

// ── Timeouts ───────────────────────────────────────────────────────────────

test("E-to-04: the timeout still ends a call whose body stalls after the headers", async () => {
  // Regression test: test/case-list-k.test.mjs "case E-to-04: ...".
  const s = await serve((req, res) => {
    res.writeHead(200, { "Content-Type": "application/json", "Content-Length": "100" });
    res.write('{"ok":');
  });
  try {
    const started = Date.now();
    const err = await rejectsWith(client(s.base, { timeoutMs: 200, maxRetries: 0 }).health());
    assert.ok(err instanceof VerdifaxError, String(err));
    assert.ok(Date.now() - started < 3000);
  } finally {
    close(s);
  }
});

// ── HTTP status to error mapping ───────────────────────────────────────────

test("E-err-09: a 413 is an APIError with status 413 and the server's message", async () => {
  const s = await serve((req, res) => json(res, 413, { error: "request body too large" }));
  try {
    const err = await rejectsWith(client(s.base).downloadAuditPDF(7, "brief", { aiOutputText: "answer" }));
    assert.ok(err instanceof APIError);
    assert.equal(err.status, 413);
    assert.match(err.message, /request body too large/);
  } finally {
    close(s);
  }
});

test("E-err-10: the trial quota 429 on POST /execute is not retried and reads the error code", async () => {
  const body = { error: "trial_quota_exceeded", message: "This trial key has used its runs.", limit: 100, used: 100, window_days: 30 };
  const s = await serve((req, res) => json(res, 429, body, { "Retry-After": "86400" }));
  try {
    const err = await rejectsWith(client(s.base).execute(ROW));
    assert.ok(err instanceof APIError);
    assert.equal(err.status, 429);
    assert.match(err.message, /trial_quota_exceeded/);
    assert.equal(s.seen.length, 1);
  } finally {
    close(s);
  }
});

test("E-err-12: an HTML error body is an APIError whose message is the raw body text", async () => {
  const html = "<html><body>Bad gateway from the proxy</body></html>";
  const s = await serve((req, res) => {
    res.writeHead(500, { "Content-Type": "text/html" });
    res.end(html);
  });
  try {
    const err = await rejectsWith(client(s.base).health());
    assert.ok(err instanceof APIError);
    assert.equal(err.status, 500);
    assert.equal(err.message, html);
  } finally {
    close(s);
  }
});

test("E-err-13: an empty error body gives an APIError with an empty message", async () => {
  const s = await serve((req, res) => {
    res.writeHead(500);
    res.end();
  });
  try {
    const err = await rejectsWith(client(s.base).health());
    assert.ok(err instanceof APIError);
    assert.equal(err.status, 500);
    assert.equal(err.message, "");
  } finally {
    close(s);
  }
});

// ── Response parsing ───────────────────────────────────────────────────────

test("E-rsp-02: a 2xx whose body is not JSON is an SDK error", async () => {
  const s = await serve((req, res) => {
    res.writeHead(200, { "Content-Type": "text/html" });
    res.end("<html>sign in</html>");
  });
  try {
    const err = await rejectsWith(client(s.base).health());
    assert.ok(err instanceof VerdifaxError);
    assert.match(err.message, /failed to decode response body/);
  } finally {
    close(s);
  }
});

test("E-rsp-04: a field the SDK does not know is kept, never an error", async () => {
  const s = await serve((req, res) => json(res, 200, { ok: true, brand_new_field: { x: 1 } }));
  try {
    const out = await client(s.base).health();
    assert.deepEqual(out.brand_new_field, { x: 1 });
  } finally {
    close(s);
  }
});

test("E-rsp-05: an answer with an empty list is an empty list", async () => {
  const s = await serve((req, res) => (req.url.startsWith("/policies") ? json(res, 200, []) : json(res, 200, { ok: true, webhooks: [] })));
  try {
    const history = await client(s.base).getPolicyHistory();
    assert.ok(Array.isArray(history));
    assert.equal(history.length, 0);
    const hooks = await client(s.base).listWebhooks();
    assert.deepEqual([...hooks.webhooks], []);
  } finally {
    close(s);
  }
});

test("E-rsp-07: a connection that drops mid-body is a transport error, and a GET is retried", async () => {
  // Regression test: test/case-list-k.test.mjs "case E-rsp-07: ...".
  const s = await serve((req, res, n) => {
    if (n === 1) {
      res.writeHead(200, { "Content-Type": "application/json", "Content-Length": "100" });
      res.write('{"ok":');
      setTimeout(() => req.socket.destroy(), 20);
      return;
    }
    json(res, 200, { ok: true });
  });
  try {
    const out = await client(s.base).health();
    assert.equal(out.ok, true);
    assert.equal(s.seen.length, 2);
  } finally {
    close(s);
  }
  const t = await serve((req, res) => {
    res.writeHead(200, { "Content-Type": "application/json", "Content-Length": "100" });
    res.write('{"ok":');
    setTimeout(() => req.socket.destroy(), 20);
  });
  try {
    const err = await rejectsWith(client(t.base, { maxRetries: 0 }).health());
    assert.ok(err instanceof VerdifaxError, String(err));
    assert.match(err.message, /HTTP transport/);
  } finally {
    close(t);
  }
});

test("E-rsp-08: a batch answer with fewer results than rows is refused, not paired by position (E-batch-11)", async () => {
  const { privateKey } = crypto.generateKeyPairSync("ed25519");
  const seed = privateKey.export({ format: "der", type: "pkcs8" }).subarray(-32);
  const s = await serve((req, res) =>
    json(res, 200, { ok: true, total: 3, results: [{ index: 0, ok: true }, { index: 1, ok: false, error: "x" }] }),
  );
  try {
    const c = client(s.base, { signingKey: seed });
    const rows = [0, 1, 2].map((i) => ({ ...ROW, payload_text: `p${i}` }));
    await assert.rejects(c.executeBatch(rows), (err) => err instanceof VerdifaxError && /2 results for 3 runs/.test(err.message));
    const sent = JSON.parse(s.seen[0].body).runs.map((r) => r.signed_request);
    assert.equal(new Set(sent).size, 3);
  } finally {
    close(s);
  }
});

// ── User agent ─────────────────────────────────────────────────────────────

test("E-ua-03: VERDIFAX_USER_AGENT set is used and empty gives the default", async () => {
  const s = await serve((req, res) => json(res, 200, { ok: true }));
  try {
    await withEnv({ VERDIFAX_BASE_URL: s.base, VERDIFAX_USER_AGENT: "custom/1" }, () => fromEnv().health());
    await withEnv({ VERDIFAX_BASE_URL: s.base, VERDIFAX_USER_AGENT: "" }, () => fromEnv().health());
    assert.equal(s.seen[0].headers["user-agent"], "custom/1");
    assert.match(s.seen[1].headers["user-agent"], /^verdifax-sdk-node\/\d+\.\d+\.\d+/);
  } finally {
    close(s);
  }
});

// ── Client-side validation helpers ─────────────────────────────────────────

test("E-val-04 E-val-05 E-val-06 E-val-08: validateHex64 refuses bad values", () => {
  const cases = [
    ["E-val-04", "a".repeat(65)],
    ["E-val-05", "g" + "a".repeat(63)],
    ["E-val-05", "Z" + "a".repeat(63)],
    ["E-val-06", ""],
    ["E-val-08", "a".repeat(63) + "é"],
    ["E-val-08", "a".repeat(63) + "\n"],
    ["E-val-08", "a".repeat(64) + "\n"],
  ];
  for (const [id, value] of cases) {
    assert.throws(() => validateHex64(value, "program_id"), VerdifaxError, `${id}: ${JSON.stringify(value)}`);
  }
});

test("E-val-07: validateHex64 refuses a value that is not a string", () => {
  for (const value of [7, null, undefined, ["a".repeat(64), "b".repeat(64)]]) {
    assert.throws(() => validateHex64(value, "program_id"), VerdifaxError);
  }
});

test("E-val-09 E-val-10: validateRouteId accepts printable ASCII and exactly 256 characters", () => {
  for (const value of ["a.b", "a/b", " ~", "x:y", "r".repeat(256)]) {
    assert.doesNotThrow(() => validateRouteId(value), JSON.stringify(value));
  }
});

test("E-val-14: validateRouteId refuses control characters", () => {
  for (const value of ["a\u0000b", "a\nb", "a\tb", "a\u007fb"]) {
    assert.throws(() => validateRouteId(value), VerdifaxError);
  }
});

test("E-val-15: validateRouteId refuses a value that is not a string", () => {
  for (const value of [null, undefined, 5, {}]) {
    assert.throws(() => validateRouteId(value), VerdifaxError);
  }
});

// ── Path parameter encoding ────────────────────────────────────────────────

test("E-path-02: a share token with non-ASCII letters is UTF-8 percent-encoded", async () => {
  const s = await serve((req, res) => json(res, 200, {}));
  try {
    await new VerdifaxClient({ baseURL: s.base }).getPublicBundleByToken("é");
    assert.equal(s.seen[0].url, "/public/runs/%C3%A9/bundle.json");
  } finally {
    close(s);
  }
});

test("E-path-03: a share token of dots is refused or still reaches the token route", async () => {
  const s = await serve((req, res) => json(res, 200, {}));
  try {
    for (const token of [".", ".."]) {
      const before = s.seen.length;
      try {
        await new VerdifaxClient({ baseURL: s.base, maxRetries: 0 }).getPublicBundleByToken(token);
      } catch (err) {
        assert.ok(err instanceof VerdifaxError);
        assert.equal(s.seen.length, before, `token ${token} was refused after a request was sent`);
        continue;
      }
      assert.match(s.seen[before].url, /^\/public\/runs\/[^/]+\/bundle\.json$/, `token ${JSON.stringify(token)}`);
    }
  } finally {
    close(s);
  }
});

test("E-path-05: customer ids (route, job, step) never change the route", async () => {
  const s = await serve((req, res) => json(res, 200, { ok: true, manifest: {} }));
  try {
    await client(s.base).execute({ ...ROW, route_id: "../x/y:z", job: { job_id: "..", step_id: "a:b.c" } }).catch(() => {});
    assert.equal(s.seen[0].url, "/execute");
    const body = JSON.parse(s.seen[0].body);
    assert.equal(body.route_id, "../x/y:z");
    assert.equal(body.job.job_id, "..");
  } finally {
    close(s);
  }
});

// ── Batch size limit ───────────────────────────────────────────────────────

test("E-bat-06: rows that are not an array are refused before sending", async () => {
  const s = await serve((req, res) => json(res, 200, { results: [] }));
  try {
    const c = client(s.base);
    for (const bad of [ROW, "rows", new Set([ROW])]) {
      const err = await rejectsWith(c.executeBatch(bad));
      assert.ok(err instanceof VerdifaxError, String(err));
    }
    assert.equal(s.seen.length, 0);
  } finally {
    close(s);
  }
});

// ── Environment capture ────────────────────────────────────────────────────

/** Runs fn in a fresh temporary directory, restoring the cwd and removing it after. */
function inTempDir(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "esdk-tx-"));
  const cwd = process.cwd();
  process.chdir(dir);
  try {
    return fn(dir);
  } finally {
    process.chdir(cwd);
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function writePackage(dir, name, version) {
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, "package.json"), JSON.stringify({ name, version }));
}

test("E-cap-03: no node_modules, no git, odd git output and no cgroup each leave the field out", () => {
  inTempDir((dir) => {
    const ctx = captureEnvironment();
    assert.equal(ctx.pinned_dependencies, undefined);
    assert.equal(ctx.git_commit_sha, undefined);
    assert.equal(ctx.container_image_hash, undefined);
    assert.equal(ctx.declared, true);

    // A git that prints something other than 40 or 64 hex characters.
    const bin = path.join(dir, "bin");
    fs.mkdirSync(bin);
    fs.writeFileSync(path.join(bin, "git"), "#!/bin/sh\necho not-a-commit\n", { mode: 0o755 });
    const savedPath = process.env.PATH;
    process.env.PATH = `${bin}${path.delimiter}${savedPath}`;
    try {
      assert.equal(captureEnvironment().git_commit_sha, undefined);
    } finally {
      process.env.PATH = savedPath;
    }
  });
});

test("E-cap-04: scoped packages are read one level down, hidden folders skipped, an empty list left out", () => {
  inTempDir((dir) => {
    fs.mkdirSync(path.join(dir, "node_modules"));
    assert.equal(captureEnvironment({ includeGit: false }).pinned_dependencies, undefined);
    writePackage(path.join(dir, "node_modules", "plain"), "plain", "1.0.0");
    writePackage(path.join(dir, "node_modules", "@org", "name"), "@org/name", "2.0.0");
    writePackage(path.join(dir, "node_modules", ".hidden"), "hidden", "9.9.9");
    const pins = captureEnvironment({ includeGit: false }).pinned_dependencies;
    assert.deepEqual(pins, ["@org/name==2.0.0", "plain==1.0.0"]);
  });
});

test("E-cap-05: the first 64-hex segment of /proc/self/cgroup is the container_image_hash", () => {
  const id = "c".repeat(64);
  const realRead = fs.readFileSync;
  fs.readFileSync = function (file, ...rest) {
    if (file === "/proc/self/cgroup") {
      return `12:memory:/docker/short\n0::/system.slice/docker/${id}\n1:cpu:/docker/${"d".repeat(64)}\n`;
    }
    return realRead.call(this, file, ...rest);
  };
  syncBuiltinESMExports();
  try {
    const ctx = captureEnvironment({ includeDependencies: false, includeGit: false });
    assert.equal(ctx.container_image_hash, id);
  } finally {
    fs.readFileSync = realRead;
    syncBuiltinESMExports();
  }
});

test("E-cap-06: win32 is recorded as windows, x64 as amd64 and ia32 as 386", () => {
  const platform = Object.getOwnPropertyDescriptor(process, "platform");
  const arch = Object.getOwnPropertyDescriptor(process, "arch");
  const record = (p, a) => {
    Object.defineProperty(process, "platform", { value: p, configurable: true });
    Object.defineProperty(process, "arch", { value: a, configurable: true });
    return captureEnvironment({ includeDependencies: false, includeGit: false, includeContainer: false }).platform;
  };
  try {
    assert.equal(record("win32", "x64"), "windows/amd64");
    assert.equal(record("win32", "ia32"), "windows/386");
    assert.equal(record("linux", "x64"), "linux/amd64");
    assert.equal(record("darwin", "arm64"), "darwin/arm64");
  } finally {
    Object.defineProperty(process, "platform", platform);
    Object.defineProperty(process, "arch", arch);
  }
});
