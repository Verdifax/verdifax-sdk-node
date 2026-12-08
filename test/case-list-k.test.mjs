// Regression tests for the December 7, 2026 case list, group K (SDK rows).
// Each test is named after its case ID. The servers listen on 127.0.0.1
// only; nothing leaves this machine.
import { test } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import http from "node:http";

import {
  APIError,
  AuthError,
  NotFoundError,
  VerdifaxClient,
  VerdifaxError,
  dcaeClosureHash,
  dseDispatchHash,
  cresReceiptHash,
  formatProviderPayload,
  fromEnv,
} from "../dist/index.mjs";

const H = "a".repeat(64);
const H2 = "b".repeat(64);
const ROW = { payload_text: "p", program_id: H, route_id: "r", registry_record_hash: H2 };
const PDF = Buffer.from("%PDF-1.7\nbody\n", "latin1");

function serve(handler) {
  const seen = [];
  const server = http.createServer((req, res) => {
    let raw = "";
    req.on("data", (chunk) => (raw += chunk));
    req.on("end", () => {
      seen.push({ t: Date.now(), method: req.method, url: req.url, body: raw });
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

function json(res, status, obj, headers = {}) {
  res.writeHead(status, { "Content-Type": "application/json", ...headers });
  res.end(typeof obj === "string" ? obj : JSON.stringify(obj));
}

function pdf(res) {
  res.writeHead(200, { "Content-Type": "application/pdf" });
  res.end(PDF);
}

/** Resolves to "STILL WAITING" after ms, for a race against a call that
 *  should have ended. The timer does not keep the process alive. */
function stillWaiting(ms) {
  return new Promise((resolve) => setTimeout(() => resolve("STILL WAITING"), ms).unref());
}

test("case C-jobsdk-06: a step whose run failed is not recorded, and the next step follows the step before", async () => {
  const s = await serve((req, res, raw, seen) => {
    if (seen.length === 2) {
      return json(res, 422, {
        ok: false,
        run_id: 9,
        error: "complete-record anchor could not be made",
        error_stage: "BUNDLE_ANCHOR",
        record_hash: "f".repeat(64),
      });
    }
    const n = String(seen.length);
    json(res, 200, { ok: true, run_id: seen.length, record_hash: n.repeat(64), manifest: { ManifestHash: n.repeat(64) } });
  });
  try {
    const job = new VerdifaxClient({ baseURL: s.base, apiKey: "k" }).job("j");
    await job.step("read", ROW);
    await assert.rejects(job.step("score", ROW), (err) => err instanceof APIError && err.status === 422);
    assert.deepEqual(job.recordHashes, { read: "1".repeat(64) });
    await job.step("decide", ROW);
    assert.deepEqual(JSON.parse(s.seen[2].body).job.previous_record_hashes, ["1".repeat(64)]);
  } finally {
    close(s);
  }
});

test("case C-jobsdk-06: a refused step (PEPG deny) is still recorded", async () => {
  const s = await serve((req, res, raw, seen) => {
    if (seen.length === 2) {
      return json(res, 422, {
        ok: false,
        run_id: 9,
        error: "denied",
        error_stage: "PEPG",
        record_hash: "d".repeat(64),
        deny_receipt: { envelope_id: "env-1", hash: "d".repeat(64) },
      });
    }
    const n = String(seen.length);
    json(res, 200, { ok: true, run_id: seen.length, record_hash: n.repeat(64) });
  });
  try {
    const job = new VerdifaxClient({ baseURL: s.base, apiKey: "k" }).job("j");
    await job.step("read", ROW);
    await assert.rejects(job.step("score", ROW), APIError);
    assert.equal(job.recordHashes.score, "d".repeat(64));
    await job.step("decide", ROW);
    assert.deepEqual(JSON.parse(s.seen[2].body).job.previous_record_hashes, ["d".repeat(64)]);
  } finally {
    close(s);
  }
});

test("case E-rt-14: a Retry-After of up to 60 seconds is waited before the next try", async () => {
  const s = await serve((req, res, raw, seen) => {
    if (seen.length === 1) return json(res, 429, { error: "rate limit exceeded" }, { "Retry-After": "1" });
    json(res, 200, { status: "ok" });
  });
  try {
    const c = new VerdifaxClient({ baseURL: s.base, apiKey: "k", retryBaseDelayMs: 1 });
    await c.health();
    assert.equal(s.seen.length, 2);
    const gap = s.seen[1].t - s.seen[0].t;
    assert.ok(gap >= 1000, `second try came ${gap} ms after the first, before Retry-After: 1`);
  } finally {
    close(s);
  }
});

test("case E-rt-14: a Retry-After over 60 seconds returns the 429 at once", async () => {
  const s = await serve((req, res) => json(res, 429, { error: "rate limit exceeded" }, { "Retry-After": "61" }));
  try {
    const c = new VerdifaxClient({ baseURL: s.base, apiKey: "k", retryBaseDelayMs: 1 });
    await assert.rejects(c.health(), (err) => err instanceof APIError && err.status === 429 && err.message === "rate limit exceeded");
    assert.equal(s.seen.length, 1);
  } finally {
    close(s);
  }
});

test("case E-par-09: a negative or NaN retry base delay is refused when the client is built", () => {
  assert.throws(() => new VerdifaxClient({ retryBaseDelayMs: -1 }), VerdifaxError);
  assert.throws(() => new VerdifaxClient({ retryBaseDelayMs: Number.NaN }), VerdifaxError);
  new VerdifaxClient({ retryBaseDelayMs: 0 });
});

test("case E-to-04: the timeout covers a body that stalls after the headers", async () => {
  const s = await serve((req, res) => {
    res.writeHead(200, { "Content-Type": "application/json", "Content-Length": "100" });
    res.write("{\"status\":");
  });
  try {
    const c = new VerdifaxClient({ baseURL: s.base, apiKey: "k", timeoutMs: 300, maxRetries: 0 });
    for (const [name, call] of [
      ["health", () => c.health()],
      ["downloadAuditPDF", () => c.downloadAuditPDF(7)],
      ["downloadSummaryReport", () => c.downloadSummaryReport(3)],
    ]) {
      const out = await Promise.race([
        call().then(() => "resolved", (err) => err),
        stillWaiting(3000),
      ]);
      assert.ok(out instanceof VerdifaxError, `${name}: ${String(out)}`);
    }
  } finally {
    close(s);
  }
});

test("case E-rsp-07: a connection that drops mid-body is a transport error, and a GET is retried", async () => {
  const s = await serve((req, res, raw, seen) => {
    if (seen.length === 1) {
      res.writeHead(200, { "Content-Type": "application/json", "Content-Length": "100" });
      res.write("{\"status\":", () => setTimeout(() => res.socket.destroy(), 20));
      return;
    }
    json(res, 200, { status: "ok" });
  });
  try {
    const c = new VerdifaxClient({ baseURL: s.base, apiKey: "k", retryBaseDelayMs: 1 });
    const out = await c.health();
    assert.equal(out.status, "ok");
    assert.equal(s.seen.length, 2);
  } finally {
    close(s);
  }
  const always = await serve((req, res) => {
    res.writeHead(200, { "Content-Type": "application/json", "Content-Length": "100" });
    res.write("{\"status\":", () => setTimeout(() => res.socket.destroy(), 20));
  });
  try {
    const c = new VerdifaxClient({ baseURL: always.base, apiKey: "k", retryBaseDelayMs: 1, maxRetries: 1 });
    await assert.rejects(c.health(), (err) => err instanceof VerdifaxError && /HTTP transport/.test(err.message));
    assert.equal(always.seen.length, 2);
  } finally {
    close(always);
  }
});

test("case E-par-01: every trailing slash of the base URL is removed", async () => {
  const s = await serve((req, res) => json(res, 200, { status: "ok" }));
  try {
    await new VerdifaxClient({ baseURL: s.base + "//", apiKey: "k" }).health();
    await new VerdifaxClient({ baseURL: s.base + "///", apiKey: "k" }).health();
    assert.deepEqual(s.seen.map((r) => r.url), ["/health", "/health"]);
  } finally {
    close(s);
  }
});

test("case E-par-03: an empty base URL falls back to the default", () => {
  const c = new VerdifaxClient({ baseURL: "", apiKey: "k" });
  assert.equal(c.baseURL, "https://api.verdifax.com");
});

test("case E-par-13: VERDIFAX_TIMEOUT_MS and VERDIFAX_MAX_RETRIES must be whole numbers", () => {
  const saved = { ...process.env };
  try {
    process.env.VERDIFAX_BASE_URL = "http://127.0.0.1:1";
    process.env.VERDIFAX_API_KEY = "k";
    delete process.env.VERDIFAX_MAX_RETRIES;
    for (const bad of ["5000ms", "1.5", "1e3", " 5000", ""]) {
      if (bad === "") continue;
      process.env.VERDIFAX_TIMEOUT_MS = bad;
      assert.throws(() => fromEnv(), VerdifaxError, `VERDIFAX_TIMEOUT_MS=${bad}`);
    }
    process.env.VERDIFAX_TIMEOUT_MS = "5000";
    for (const bad of ["1.5", "2x", "0x2"]) {
      process.env.VERDIFAX_MAX_RETRIES = bad;
      assert.throws(() => fromEnv(), VerdifaxError, `VERDIFAX_MAX_RETRIES=${bad}`);
    }
    process.env.VERDIFAX_MAX_RETRIES = "2";
    const c = fromEnv();
    assert.equal(c.timeoutMs, 5000);
    assert.equal(c.maxRetries, 2);
  } finally {
    for (const name of ["VERDIFAX_BASE_URL", "VERDIFAX_API_KEY", "VERDIFAX_TIMEOUT_MS", "VERDIFAX_MAX_RETRIES"]) {
      if (saved[name] === undefined) delete process.env[name];
      else process.env[name] = saved[name];
    }
  }
});

const DOWNLOADS = [
  ["downloadAuditPDF", (c) => c.downloadAuditPDF(7)],
  ["downloadPublicAuditPDF", (c) => c.downloadPublicAuditPDF("tok")],
  ["downloadSummaryReport", (c) => c.downloadSummaryReport(3)],
];

test("case E-par-20: the PDF downloads retry a GET answered 503, like every other GET", async () => {
  for (const [name, call] of DOWNLOADS) {
    const s = await serve((req, res, raw, seen) => {
      if (seen.length === 1) return json(res, 503, { error: "busy" });
      pdf(res);
    });
    try {
      const out = await call(new VerdifaxClient({ baseURL: s.base, apiKey: "k", retryBaseDelayMs: 1 }));
      assert.ok(Buffer.isBuffer(out), name);
      assert.deepEqual(out, PDF, name);
      assert.equal(s.seen.length, 2, name);
    } finally {
      close(s);
    }
  }
});

test("case E-par-20: the PDF downloads wrap a refused connection and a timeout", async () => {
  const refused = new VerdifaxClient({ baseURL: "http://127.0.0.1:1", apiKey: "k", retryBaseDelayMs: 1 });
  for (const [name, call] of DOWNLOADS) {
    await assert.rejects(call(refused), (err) => err instanceof VerdifaxError && /HTTP transport/.test(err.message), name);
  }
  const s = await serve(() => {});
  try {
    const slow = new VerdifaxClient({ baseURL: s.base, apiKey: "k", timeoutMs: 200, maxRetries: 0 });
    for (const [name, call] of DOWNLOADS) {
      await assert.rejects(call(slow), (err) => err instanceof VerdifaxError && /HTTP transport/.test(err.message), name);
    }
  } finally {
    close(s);
  }
});

test("case E-runs-46: the PDF downloads raise NotFoundError on 404 and AuthError on 401", async () => {
  for (const [status, type] of [[404, NotFoundError], [401, AuthError]]) {
    const s = await serve((req, res) => json(res, status, { error: "x" + status }));
    try {
      const c = new VerdifaxClient({ baseURL: s.base, apiKey: "k" });
      for (const [name, call] of DOWNLOADS) {
        await assert.rejects(call(c), (err) => err instanceof type && err.message === "x" + status, `${name} ${status}`);
      }
    } finally {
      close(s);
    }
  }
});

const BAD_IDS = [1.5, Number.NaN, "../account", "7/../../admin/keys", "7", Infinity, 0, -1];

function idMethods(c) {
  return [
    ["getRun", (id) => c.getRun(id)],
    ["verifyRun", (id) => c.verifyRun(id)],
    ["getAttestation", (id) => c.getAttestation(id)],
    ["getAllowToken", (id) => c.getAllowToken(id)],
    ["getDenyReceipt", (id) => c.getDenyReceipt(id)],
    ["getCCVHaltReceipt", (id) => c.getCCVHaltReceipt(id)],
    ["getMACCHaltReceipt", (id) => c.getMACCHaltReceipt(id)],
    ["getAivpT4HaltReceipt", (id) => c.getAivpT4HaltReceipt(id)],
    ["getAttestationGapReceipt", (id) => c.getAttestationGapReceipt(id)],
    ["getCESAuditRecord", (id) => c.getCESAuditRecord(id)],
    ["getFailureReceipt", (id) => c.getFailureReceipt(id)],
    ["getRunReport", (id) => c.getRunReport(id)],
    ["getRunArtifacts", (id) => c.getRunArtifacts(id)],
    ["getPublicBundle", (id) => c.getPublicBundle(id)],
    ["getPublicSignOff", (id) => c.getPublicSignOff(id)],
    ["downloadAuditPDF", (id) => c.downloadAuditPDF(id)],
    ["listDeletionReceipts", (id) => c.listDeletionReceipts(id)],
    ["adminRevokeKey", (id) => c.adminRevokeKey(id)],
    ["adminClearRequestKey", (id) => c.adminClearRequestKey(id)],
    ["adminErase", (id) => c.adminErase({ run_id: id, field_path: "f", ciphertext_hash: H })],
  ];
}

test("case E-par-21: a run id that is not a whole number above zero is refused before sending", async () => {
  const s = await serve((req, res) => json(res, 200, { id: 1 }));
  try {
    const c = new VerdifaxClient({ baseURL: s.base, apiKey: "k" });
    for (const [name, call] of idMethods(c)) {
      for (const id of BAD_IDS) {
        await assert.rejects(call(id), VerdifaxError, `${name}(${String(id)})`);
      }
    }
    assert.deepEqual(s.seen.map((r) => r.url), []);
  } finally {
    close(s);
  }
});

test("case E-runs-20: getRun(\"../account\") never reaches /account, and a share token cannot change the path", async () => {
  const s = await serve((req, res) => json(res, 200, { id: 1 }));
  try {
    const c = new VerdifaxClient({ baseURL: s.base, apiKey: "k" });
    await assert.rejects(c.getRun("../account"), VerdifaxError);
    for (const token of [".", ".."]) {
      await assert.rejects(c.getPublicBundleByToken(token), VerdifaxError, token);
      await assert.rejects(c.getPublicReceiptByToken(token), VerdifaxError, token);
      await assert.rejects(c.getPublicSignOffByToken(token), VerdifaxError, token);
      await assert.rejects(c.downloadPublicAuditPDF(token), VerdifaxError, token);
    }
    assert.equal(s.seen.length, 0);
    await c.getPublicBundleByToken("../account");
    assert.equal(s.seen[0].url, "/public/runs/..%2Faccount/bundle.json");
  } finally {
    close(s);
  }
});

test("case E-exec-41: a caller's own signed_request is refused before sending", async () => {
  const s = await serve((req, res) => json(res, 200, { ok: true, manifest: { ManifestHash: H } }));
  try {
    const fake = "{\"payload_text\":\"not what the caller thinks\"}";
    const unsigned = new VerdifaxClient({ baseURL: s.base, apiKey: "k" });
    const { privateKey } = crypto.generateKeyPairSync("ed25519");
    const seed = privateKey.export({ format: "der", type: "pkcs8" }).subarray(-32);
    const signed = new VerdifaxClient({ baseURL: s.base, apiKey: "k", signingKey: seed });
    for (const c of [unsigned, signed]) {
      await assert.rejects(c.execute({ ...ROW, signed_request: fake }), VerdifaxError);
      await assert.rejects(c.verifyDeterminism({ ...ROW, signed_request: fake }), VerdifaxError);
      await assert.rejects(c.executeBatch([{ ...ROW, signed_request: fake }]), VerdifaxError);
    }
    assert.equal(s.seen.length, 0);
  } finally {
    close(s);
  }
});

test("case E-exec-53: a provider helper refuses a prompt or response that is not text", async () => {
  const s = await serve((req, res) => json(res, 200, { ok: true, manifest: { ManifestHash: H } }));
  try {
    const c = new VerdifaxClient({ baseURL: s.base, apiKey: "k" });
    const base = { program_id: H, route_id: "r", registry_record_hash: H2 };
    await assert.rejects(c.attestClaudeResponse({ ...base, prompt: undefined, response: "hi" }), VerdifaxError);
    await assert.rejects(c.attestOpenAIResponse({ ...base, prompt: 5, response: "hi" }), VerdifaxError);
    await assert.rejects(c.attestOpenAIResponse({ ...base, prompt: "q", response: { text: "hi" } }), VerdifaxError);
    assert.equal(s.seen.length, 0);
    assert.throws(() => formatProviderPayload("anthropic", undefined, "hi"), VerdifaxError);
    assert.throws(() => formatProviderPayload("anthropic", "q", null), VerdifaxError);
    assert.equal(formatProviderPayload("anthropic", "", "hi"), "{\"prompt\":\"\",\"provider\":\"anthropic\",\"response\":\"hi\"}");
  } finally {
    close(s);
  }
});

test("case E-runs-59: an X-Verdifax-Total that is not decimal digits is unreadable", async () => {
  for (const [total, ok] of [["12abc", false], ["1.5", false], ["-5", false], ["", false], ["12", true]]) {
    const s = await serve((req, res) => {
      res.writeHead(200, { "Content-Type": "text/csv", "X-Verdifax-Total": total, "X-Verdifax-Truncated": "false" });
      res.end("run_id\n1\n");
    });
    try {
      const c = new VerdifaxClient({ baseURL: s.base, apiKey: "k" });
      if (ok) {
        assert.equal((await c.exportRunsCSV()).total, 12);
      } else {
        await assert.rejects(c.exportRunsCSV(), VerdifaxError, `X-Verdifax-Total=${total}`);
      }
    } finally {
      close(s);
    }
  }
});

test("case E-s0-06: a section 0 hash refuses a missing or non-text field", () => {
  const dse = { envelope_id: "env-1", sequence_id: "seq-1", program_id: H, registry_record_hash: H2 };
  for (const bad of [undefined, null, 5]) {
    assert.throws(() => dseDispatchHash({ ...dse, envelope_id: bad }), VerdifaxError, `envelope_id ${String(bad)}`);
    assert.throws(() => dseDispatchHash({ ...dse, sequence_id: bad }), VerdifaxError, `sequence_id ${String(bad)}`);
    assert.throws(
      () => dcaeClosureHash({ manifest_hash: H, aer_hash: H, envelope_id: bad, zksp_binding_hash: H, formal_verifier_status: "ok" }),
      VerdifaxError,
    );
    assert.throws(
      () => cresReceiptHash({ envelope_id: "e", field_path: bad, deletion_clock: "c", actor_id: "a", ciphertext_hash_at_shred: H, dsar_reference: "d" }),
      VerdifaxError,
    );
  }
  assert.match(dseDispatchHash({ ...dse, envelope_id: "" }), /^[0-9a-f]{64}$/);
});
