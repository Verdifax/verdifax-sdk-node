// Case list group e_sdk: findings fixed in this batch. Each test was a
// guarded (test.skip) test in a caselist-e_sdk-*-open file, or is a rule 9
// addition, and checks the case list's right answer. The case ID is in each
// title. Servers listen on 127.0.0.1 only.
import { test } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import http from "node:http";

import * as sdk from "../dist/index.mjs";
import {
  APIError,
  AuthError,
  NotFoundError,
  ValidationError,
  VerdifaxClient,
  VerdifaxError,
  fromEnv,
  generateRequestKeyPair,
  hmacSha256Reference,
  ownerChangePreimage,
  policyActivationApproval,
  policyActivationPreimage,
  requestKeyChangePreimage,
  requestSignaturePreimage,
  signalEventHash,
  signOffPreimage,
  signRequest,
  signRequestV2,
} from "../dist/index.mjs";

const P = "a".repeat(64);
const R = "b".repeat(64);
const H = "c".repeat(64);
const IDS = { program_id: P, route_id: "r", registry_record_hash: R };
const ROW = { payload_text: "p", ...IDS };
const BODY = { payload: "hello", ...IDS };
const OK = { ok: true, run_id: 1, record_hash: "1".repeat(64), manifest: { ManifestHash: "9".repeat(64) } };

function serve(handler) {
  const seen = [];
  const server = http.createServer((req, res) => {
    let raw = "";
    req.on("data", (chunk) => (raw += chunk));
    req.on("end", () => {
      seen.push({ method: req.method, url: req.url, headers: req.headers, body: raw });
      handler(req, res, seen);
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
  res.end(JSON.stringify(obj));
}

// Runs fn with a client on a server that answers every request with the
// handler, or with 200 and `answer` when answer is not a function, and
// returns the requests the server saw.
async function withServer(answer, fn, options = {}) {
  const handler = typeof answer === "function" ? answer : (req, res) => json(res, 200, answer);
  const s = await serve(handler);
  try {
    await fn(new VerdifaxClient({ baseURL: s.base, apiKey: "k", retryBaseDelayMs: 1, ...options }));
  } finally {
    close(s);
  }
  return s.seen;
}

async function withEnv(vars, fn) {
  const saved = {};
  for (const [name, value] of Object.entries(vars)) {
    saved[name] = process.env[name];
    if (value === undefined) delete process.env[name];
    else process.env[name] = value;
  }
  try {
    return await fn();
  } finally {
    for (const [name, value] of Object.entries(saved)) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
  }
}

// Transport and parity

test("E-rsp-03: an empty 2xx body is one clear answer (the SDK error Go gives)", async () => {
  const s = await serve((req, res) => {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end();
  });
  try {
    const err = await new VerdifaxClient({ baseURL: s.base }).health().catch((e) => e);
    assert.ok(err instanceof VerdifaxError);
    assert.ok(!(err instanceof ValidationError), "a server answer is not a validation error");
    assert.match(err.message, /could not be read: HTTP 200 with an empty body/);
  } finally {
    close(s);
  }
});

test("E-par-10: maxRetries 1.5 is refused before any request, as R does", () => {
  assert.throws(() => new VerdifaxClient({ baseURL: "http://127.0.0.1:1", maxRetries: 1.5 }), ValidationError);
  assert.doesNotThrow(() => new VerdifaxClient({ baseURL: "http://127.0.0.1:1", maxRetries: 2 }));
});

test("E-par-11: timeout 0 means the default, as Go does, from the constructor and from VERDIFAX_TIMEOUT_MS", async () => {
  const s = await serve((req, res) => setTimeout(() => json(res, 200, { status: "ok" }), 20));
  try {
    const c = new VerdifaxClient({ baseURL: s.base, timeoutMs: 0, maxRetries: 0 });
    assert.deepEqual(await c.health(), { status: "ok" });
    assert.equal(c.timeoutMs, 90_000);
    const e = await withEnv({ VERDIFAX_TIMEOUT_MS: "0", VERDIFAX_BASE_URL: s.base }, () => fromEnv());
    assert.equal(e.timeoutMs, 90_000);
    assert.deepEqual(await e.health(), { status: "ok" });
  } finally {
    close(s);
  }
});

test("E-par-14: fromEnv takes explicit overrides that beat the environment, as Python's from_env does", async () => {
  await withEnv(
    { VERDIFAX_BASE_URL: "http://env.invalid", VERDIFAX_API_KEY: "env-key", VERDIFAX_TIMEOUT_MS: "nonsense" },
    () => {
      const c = fromEnv({ baseURL: "http://arg.invalid", apiKey: "arg-key", timeoutMs: 5000 });
      assert.equal(c.baseURL, "http://arg.invalid");
      assert.equal(c.apiKey, "arg-key");
      assert.equal(c.timeoutMs, 5000);
      assert.throws(() => fromEnv(), ValidationError, "with no override the bad env value is still refused");
      assert.throws(() => fromEnv("http://arg.invalid"), ValidationError);
    },
  );
  await withEnv({ VERDIFAX_BASE_URL: "http://env.invalid", VERDIFAX_API_KEY: "env-key" }, () => {
    const c = fromEnv();
    assert.equal(c.baseURL, "http://env.invalid");
    assert.equal(c.apiKey, "env-key");
  });
});

test("E-par-17: an error body with message or detail but no error gives that text as the message", async () => {
  const bodies = [{ message: "from message" }, { detail: "from detail" }, { error: "from error", message: "m" }];
  const s = await serve((req, res, seen) => json(res, 400, bodies[seen.length - 1]));
  try {
    const c = new VerdifaxClient({ baseURL: s.base, apiKey: "k", maxRetries: 0 });
    await assert.rejects(c.health(), (err) => err.message === "from message");
    await assert.rejects(c.health(), (err) => err.message === "from detail");
    await assert.rejects(c.health(), (err) => err.message === "from error");
  } finally {
    close(s);
  }
});

test("E-par-18: an error body's error_code and extra fields are readable on the error", async () => {
  const answers = [
    [429, { error: "trial_quota_exceeded", error_code: "TRIAL_QUOTA", limit: 5000, used: 5000 }],
    [401, { error: "bad key", error_code: "AUTH" }],
    [404, { error: "not found", error_code: "NOPE" }],
  ];
  const s = await serve((req, res, seen) => json(res, ...answers[seen.length - 1]));
  try {
    const c = new VerdifaxClient({ baseURL: s.base, apiKey: "k", maxRetries: 0 });
    const err = await c.execute(ROW).catch((e) => e);
    assert.ok(err instanceof APIError);
    assert.equal(err.responseBody.error_code, "TRIAL_QUOTA");
    assert.equal(err.responseBody.limit, 5000);
    const auth = await c.getRun(1).catch((e) => e);
    assert.ok(auth instanceof AuthError);
    assert.equal(auth.responseBody.error_code, "AUTH");
    const missing = await c.getRun(2).catch((e) => e);
    assert.ok(missing instanceof NotFoundError);
    assert.equal(missing.responseBody.error_code, "NOPE");
  } finally {
    close(s);
  }
});

test("E-par-19: userAgent \"\" sends the default User-Agent, as Python and Go do", async () => {
  const s = await serve((req, res) => json(res, 200, { status: "ok" }));
  try {
    await new VerdifaxClient({ baseURL: s.base, userAgent: "" }).health();
    assert.match(s.seen[0].headers["user-agent"] ?? "", /^verdifax-sdk-node\//);
  } finally {
    close(s);
  }
});

test("E-par-22: a client-side validation error has its own catchable type", async () => {
  assert.equal(typeof sdk.ValidationError, "function", "no ValidationError export");
  assert.ok(new ValidationError("x") instanceof VerdifaxError);
  assert.throws(() => sdk.validateHex64("nothex", "program_id"), ValidationError);
  const seen = await withServer(OK, async (c) => {
    await assert.rejects(c.executeBatch([]), ValidationError);
    await assert.rejects(c.attest({ ...IDS }), ValidationError);
    await assert.rejects(c.getSignals({ limit: 0 }), ValidationError);
  });
  assert.equal(seen.length, 0);
});

test("E-par-23: an id beyond 2^53 that fits 64 bits is sent in full, as Python, Go and R do", async () => {
  const s = await serve((req, res) => json(res, 404, { error: "not found" }));
  try {
    const c = new VerdifaxClient({ baseURL: s.base, apiKey: "k" });
    const big = 2n ** 60n + 1n;
    await c.getRun(big).catch(() => {});
    assert.equal(s.seen[0]?.url, `/runs/${big}`);
    await assert.rejects(c.getRun(2n ** 63n), ValidationError);
    await assert.rejects(c.getRun(0n), ValidationError);
    assert.equal(s.seen.length, 1);
  } finally {
    close(s);
  }
});

// Run, batch and job answers

test("E-exec-54: govern given as the string \"false\" is refused before sending", async () => {
  const seen = await withServer(OK, (c) =>
    assert.rejects(c.attestClaudeResponse({ ...IDS, prompt: "p", response: "answer", govern: "false" }), ValidationError),
  );
  assert.equal(seen.length, 0);
});

test("E-batch-11: a batch answer with fewer results than rows, or out of order, is reported", async () => {
  await withServer({ ok: true, results: [{ index: 0, ok: true }] }, (c) =>
    assert.rejects(c.executeBatch([ROW, ROW, ROW]), /has 1 results for 3 runs/),
  );
  await withServer({ ok: true, results: [{ index: 1, ok: true }, { index: 0, ok: true }] }, (c) =>
    assert.rejects(c.executeBatch([ROW, ROW]), /result 0 out of order/),
  );
  await withServer({ ok: true, results: [{ index: 0, ok: true }, { index: 1, ok: false }] }, async (c) => {
    const out = await c.executeBatch([ROW, ROW]);
    assert.equal(out.results.length, 2);
  });
});

test("E-mjob-13: job step(stepId, null) is refused with a clear VerdifaxError", async () => {
  const seen = await withServer(OK, (c) => assert.rejects(c.job("j").step("s", null), ValidationError));
  assert.equal(seen.length, 0);
});

test("E-runs-38: a report answer with no report key is a clear error", async () => {
  await withServer({ ok: true }, (c) => assert.rejects(c.getRunReport(3), /has no report object/));
});

test("E-sum-06: a summary head with chain account-0 or account-01 is refused", async () => {
  for (const account of ["account-0", "account-01"]) {
    const head = {
      format: "verdifax.feed-head.v1",
      account,
      sequence: 4,
      head_hash: "d".repeat(64),
      head_statement_hash: "e".repeat(64),
      stated_at: "2026-12-01T00:00:00Z",
    };
    await withServer(head, (c) => assert.rejects(c.getSummaryHead(3), VerdifaxError));
  }
});

test("E-adm-19: an adminErase answer with no deletion_receipt is a clear error", async () => {
  await withServer({ ok: true }, (c) =>
    assert.rejects(c.adminErase({ run_id: 42, field_path: "payload", ciphertext_hash: H }), /deletion_receipt/),
  );
});

test("E-acct-40: the account CSV refusal names the account's JSON method, exportAccountRuns", async () => {
  const csv = (req, res) => {
    res.writeHead(200, { "Content-Type": "text/csv" });
    res.end("run_id\n1\n");
  };
  await withServer(csv, (c) => assert.rejects(c.exportAccountRunsCSV(), /use exportAccountRuns instead/));
  await withServer(csv, (c) => assert.rejects(c.exportRunsCSV(), /use exportRuns instead/));
});

test("E-mpar-11: execute follows attest's rule and refuses payload and payload_text together", async () => {
  const both = { payload: Buffer.from("p").toString("base64"), payload_text: "p", ...IDS };
  const seen = await withServer({ ok: true }, async (c) => {
    await assert.rejects(c.execute(both), ValidationError);
    await assert.rejects(c.verifyDeterminism(both), ValidationError);
    await assert.rejects(c.executeBatch([ROW, both]), /runs\[1\] carries both payload and payload_text/);
  });
  assert.equal(seen.length, 0);
});

// Signing helpers

test("E-sign-10: a lone surrogate in a signed field is refused as not valid Unicode (Node)", () => {
  const { privateKey } = generateRequestKeyPair();
  assert.throws(() => signRequestV2(privateKey, { ...BODY, payload: "x\ud800y" }), ValidationError);
  assert.throws(() => signRequest(privateKey, { ...BODY, payload: "x\ud800y" }), ValidationError);
  assert.throws(() => signRequestV2(privateKey, { ...BODY, policy_context: { ["k\udfff"]: 1 } }), ValidationError);
  assert.doesNotThrow(() => signRequestV2(privateKey, { ...BODY, payload: "x😀y" }));
});

test("E-hpar-20: a lone surrogate in a signed field is refused in all four (Node)", () => {
  const { privateKey } = generateRequestKeyPair();
  assert.throws(() => signRequestV2(privateKey, { ...BODY, route_id: "\udc00" }), ValidationError);
});

test("E-sign-11: signRequest and signRequestV2 refuse a request with no or an empty program_id", () => {
  const { privateKey } = generateRequestKeyPair();
  const { program_id: _drop, ...noProgram } = BODY;
  for (const req of [noProgram, { ...BODY, program_id: "" }]) {
    assert.throws(() => signRequestV2(privateKey, req), /needs program_id/);
    assert.throws(() => signRequest(privateKey, req), /needs program_id/);
    assert.throws(() => signRequestV2(privateKey, req), ValidationError);
  }
});

const NUL_BUILDS = {
  policyActivationPreimage: () => policyActivationPreimage({ chain_id: "c\0", document_hash: P, previous_activation_hash: "0".repeat(64), signed_at: "t", nonce: "n" }),
  ownerChangePreimage: () => ownerChangePreimage({ account: "account-1", change: "run.deleted", subject: "1:a\0b", signed_at: "t", nonce: "n" }),
  signOffPreimage: () => signOffPreimage({ chain_id: "c\0", previous_signoff_hash: P, target: { kind: "record", run_id: 1, digest: "d".repeat(64) }, decision: "approve", note_hash: "", signed_at: "t", nonce: "n" }),
  requestSignaturePreimage: () => requestSignaturePreimage({ payload_hash: "p\0", program_id: "a", route_id: "r", registry_record_hash: "h", signed_at: "t", nonce: "n" }),
  requestKeyChangePreimage: () => requestKeyChangePreimage({ new_public_key: "k\0", signed_at: "t", nonce: "n" }),
};

test("E-pre-06: any NUL-joined preimage given a field holding a zero byte is refused (Node)", () => {
  for (const [name, build] of Object.entries(NUL_BUILDS)) {
    assert.throws(build, ValidationError, name);
  }
});

test("E-hpar-03: zero byte in a NUL-joined preimage field is refused in all four (Node)", () => {
  assert.throws(NUL_BUILDS.ownerChangePreimage, ValidationError);
});

test("E-hpar-02: policy activation input checks are the same in all four (Node)", () => {
  const { privateKey } = generateRequestKeyPair();
  assert.throws(() => policyActivationApproval(privateKey, { chain_id: "api-key-7", document_hash: "zz", previous_activation_hash: "0".repeat(64) }), ValidationError);
  assert.throws(() => policyActivationApproval(privateKey, { chain_id: "", document_hash: P, previous_activation_hash: "0".repeat(64) }), ValidationError);
  assert.throws(() => policyActivationApproval(privateKey, { chain_id: "api-key-7", document_hash: P, previous_activation_hash: "zz" }), ValidationError);
  assert.doesNotThrow(() => policyActivationApproval(privateKey, { chain_id: "api-key-7", document_hash: P, previous_activation_hash: "0".repeat(64) }));
});

test("E-hpar-04: signOffPreimage makes the same field checks as R (Node)", () => {
  const good = { chain_id: "c", previous_signoff_hash: P, target: { kind: "record", run_id: 1, digest: "d".repeat(64) }, decision: "approve", note_hash: "", signed_at: "t", nonce: "n" };
  assert.doesNotThrow(() => signOffPreimage(good));
  assert.throws(() => signOffPreimage({ ...good, previous_signoff_hash: "zz" }), ValidationError);
  assert.throws(() => signOffPreimage({ ...good, decision: "maybe" }), ValidationError);
  assert.throws(() => signOffPreimage({ ...good, target: { ...good.target, run_id: 0 } }), ValidationError);
  assert.throws(() => signOffPreimage({ ...good, target: { ...good.target, kind: "other" } }), ValidationError);
  assert.throws(() => signOffPreimage({ ...good, target: { ...good.target, digest: "zz" } }), ValidationError);
  assert.throws(() => signOffPreimage({ ...good, note_hash: "zz" }), ValidationError);
});

test("E-hpar-05: signalEventHash makes the same field checks as R (Node)", () => {
  const fields = { account: "account-1", sequence: 1, previousSignalHash: "0".repeat(64) };
  assert.doesNotThrow(() => signalEventHash("k", "e".repeat(64), fields));
  assert.throws(() => signalEventHash("k", "e".repeat(64), { ...fields, sequence: 0 }), ValidationError);
  assert.throws(() => signalEventHash("k", "zz", fields), ValidationError);
  assert.throws(() => signalEventHash("k", "e".repeat(64), { ...fields, account: "nobody" }), ValidationError);
  assert.throws(() => signalEventHash("k", "e".repeat(64), { ...fields, previousSignalHash: "zz" }), ValidationError);
});

// Signal feed pages

async function withPages(pages, run) {
  const s = await serve((req, res) => json(res, 200, pages.length > 1 ? pages.shift() : pages[0]));
  try {
    return await run(new VerdifaxClient({ baseURL: s.base, apiKey: "k", retryBaseDelayMs: 1 }));
  } finally {
    close(s);
  }
}

test("E-feed-15: a page with no events list is refused as malformed (Node)", async () => {
  const later = { events: [{ id: "account-7/1", data: { kind: "run.refused", sequence: 1, event_hash: "f".repeat(64), entry: {} } }], next_after: 1, newest: 1 };
  await withPages([{ next_after: 0, newest: 0 }, later], async (c) => {
    await assert.rejects(async () => {
      for await (const _e of c.followSignals({ wait: 1 })) break;
    }, /events/);
  });
});

test("E-hpar-13: a page with no events list gets the same answer in all four: refused (Node)", async () => {
  await withPages([{ next_after: 0, newest: 0 }], (c) => assert.rejects(() => c.getSignals({ wait: 0 }), /returned no events list/));
});

test("E-hpar-14: a page head that is not a feed head is refused, as Python checks it (Node)", async () => {
  await withPages([{ events: [], next_after: 0, newest: 0, head: { format: "nope" } }], (c) =>
    assert.rejects(() => c.getSignals({ wait: 0 }), /verdifax\.feed-head\.v1/),
  );
  await withPages([{ events: [], next_after: 0, newest: 0, head: null }], async (c) => {
    const page = await c.getSignals({ wait: 0 });
    assert.equal(page.events.length, 0);
  });
});

// Rule 9 additions and checks

test("E-acct-16: createAccountKey refuses an empty or blank name before sending (rule 9)", async () => {
  const seen = await withServer({ ok: true, id: 3, secret: "s" }, async (c) => {
    await assert.rejects(c.createAccountKey(""), ValidationError);
    await assert.rejects(c.createAccountKey(" \t "), /name is required for createAccountKey/);
  });
  assert.equal(seen.length, 0);
});

test("E-pol-03: an empty policy document is refused before sending (rule 9)", async () => {
  const seen = await withServer({ ok: true }, async (c) => {
    await assert.rejects(c.uploadPolicy(""), ValidationError);
    await assert.rejects(c.uploadAccountPolicy(""), /document is required/);
  });
  assert.equal(seen.length, 0);
});

test("E-hmac-04: hmacSha256Reference refuses an identifier holding a lone surrogate (Node check)", () => {
  const key = Buffer.alloc(32, 7);
  assert.throws(() => hmacSha256Reference(key, "id\ud800"), ValidationError);
  assert.throws(() => hmacSha256Reference(key, "\udc00id"), /has no UTF-8 form/);
  assert.match(hmacSha256Reference(key, "id😀"), /^hmac-sha256:[0-9a-f]{64}$/);
});

// ── Robert's decisions of December 8 ─────────────────────────────────

test("E-par-04 (Node): the constructor with no key does not read VERDIFAX_API_KEY, and fromEnv does, as documented", async () => {
  const s = await serve((req, res) => json(res, 200, { status: "ok" }));
  try {
    await withEnv({ VERDIFAX_API_KEY: "env-key", VERDIFAX_BASE_URL: s.base }, async () => {
      await new VerdifaxClient({ baseURL: s.base }).health();
      await fromEnv().health();
    });
    assert.equal(s.seen.length, 2);
    assert.equal(s.seen[0].headers["x-verdifax-key"], undefined);
    assert.equal(s.seen[1].headers["x-verdifax-key"], "env-key");
  } finally {
    close(s);
  }
});

const WH_SECRET = "whsec_" + Buffer.alloc(32, "k").toString("base64");
const WH_NOW = 1765000000;
const WH_BODY = '{"id":"msg_1"}';

function whDelivery(stamp, secret = WH_SECRET) {
  const key = Buffer.from(secret.slice(6), "base64");
  const mac = crypto.createHmac("sha256", key).update(`msg_1.${stamp}.`).update(WH_BODY).digest("base64");
  return { "webhook-id": "msg_1", "webhook-timestamp": stamp, "webhook-signature": `v1,${mac}` };
}

const whCheck = (headers, secret = WH_SECRET) =>
  sdk.verifyWebhook(headers, WH_BODY, secret, { now: new Date(WH_NOW * 1000) });

test("E-hpar-06 (Node): webhook-id or webhook-timestamp given twice with the same value is read once, and two values are refused", () => {
  const sameId = whDelivery(String(WH_NOW));
  sameId["webhook-id"] = ["msg_1", "msg_1"];
  assert.equal(whCheck(sameId).id, "msg_1");
  const sameStamp = whDelivery(String(WH_NOW));
  sameStamp["webhook-timestamp"] = [String(WH_NOW), String(WH_NOW)];
  assert.equal(whCheck(sameStamp).id, "msg_1");
  const twoIds = whDelivery(String(WH_NOW));
  twoIds["webhook-id"] = ["msg_1", "msg_2"];
  assert.throws(() => whCheck(twoIds), /webhook-id header appears more than once with different values/);
  const twoStamps = whDelivery(String(WH_NOW));
  twoStamps["webhook-timestamp"] = [String(WH_NOW), String(WH_NOW + 1)];
  assert.throws(() => whCheck(twoStamps), /webhook-timestamp header appears more than once with different values/);
});

test("E-hpar-07 (Node): webhook-signature on two header lines is joined with a space, and a bad pair still fails", () => {
  const joined = whDelivery(String(WH_NOW));
  joined["webhook-signature"] = [joined["webhook-signature"], `v1,${Buffer.alloc(32).toString("base64")}`];
  assert.equal(whCheck(joined).id, "msg_1");
  const bad = whDelivery(String(WH_NOW));
  bad["webhook-signature"] = [`v1,${Buffer.alloc(32).toString("base64")}`, `v1,${Buffer.alloc(32, 1).toString("base64")}`];
  assert.throws(() => whCheck(bad), /no v1 signature/);
});

test("E-hpar-08 (Node): a webhook timestamp with leading zeros past 15 digits is read as its number and still checked against the tolerance", () => {
  for (const width of [16, 20, 40]) {
    assert.equal(whCheck(whDelivery(String(WH_NOW).padStart(width, "0"))).id, "msg_1", String(width));
  }
  // The signed content is the header text as received, zeros kept.
  const moved = whDelivery(String(WH_NOW));
  moved["webhook-timestamp"] = String(WH_NOW).padStart(16, "0");
  assert.throws(() => whCheck(moved), /no v1 signature/);
  assert.throws(() => whCheck(whDelivery(String(WH_NOW - 301).padStart(16, "0"))), /more than 300 seconds from now/);
  // The largest signed 64-bit integer is read, and is far from now.
  assert.throws(() => whCheck(whDelivery("9223372036854775807")), /more than 300 seconds from now/);
  for (const stamp of ["9223372036854775808", "0009223372036854775808", "99999999999999999999"]) {
    assert.throws(() => whCheck(whDelivery(stamp)), /not a whole number of seconds/, stamp);
  }
});

test("E-hpar-09 (Node): a whsec_ secret is accepted with or without base64 padding, and text that is not base64 is refused", () => {
  const padded = "whsec_" + Buffer.alloc(31, "k").toString("base64");
  assert.match(padded, /=$/);
  const unpadded = padded.replace(/=+$/, "");
  const headers = whDelivery(String(WH_NOW), padded);
  assert.equal(whCheck(headers, padded).id, "msg_1");
  assert.equal(whCheck(headers, unpadded).id, "msg_1");
  for (const secret of ["whsec_" + "A".repeat(41), "whsec_AAA*", "whsec_", "secret"]) {
    assert.throws(() => whCheck(headers, secret), /secret/, secret);
  }
});

const PP_PROMPT = "Say \"hi\" to <b>&\n";
const PP_RESPONSE = "café\t\\ /   \u0001 \u{1F600}";
const PP_PAYLOAD = "{\"prompt\":\"Say \\\"hi\\\" to <b>&\\n\",\"provider\":\"anthropic\",\"response\":\"café\\t\\\\ /   \\u0001 \u{1F600}\"}";

test("E-hpar-21 (Node): formatProviderPayload takes the response as bytes, UTF-8 as text and other bytes as base64 (shared vector)", () => {
  assert.equal(sdk.formatProviderPayload("anthropic", PP_PROMPT, new TextEncoder().encode(PP_RESPONSE)), PP_PAYLOAD);
  assert.equal(sdk.formatProviderPayload("anthropic", PP_PROMPT, Buffer.from(PP_RESPONSE, "utf8")), PP_PAYLOAD);
  const raw = sdk.formatProviderPayload("openai", "p", new Uint8Array([0xff, 0xfe]));
  assert.equal(raw, '{"prompt":"p","provider":"openai","response":"base64://4="}');
  assert.equal(crypto.createHash("sha256").update(raw, "utf8").digest("hex"), "7cee95840090079b374e998b0b1ab1b1b38bc5c26322559eafbc1b38ad032015");
  // A view into a larger buffer reads only its own bytes.
  const backing = new Uint8Array([0x41, 0xff, 0xfe, 0x42]);
  assert.equal(sdk.formatProviderPayload("openai", "p", backing.subarray(1, 3)), raw);
  assert.throws(() => sdk.formatProviderPayload("openai", "p", 12), ValidationError);
});

test("E-mcp-par-15 (Node): a runs page answer without total gives total null, and a real answer reads as before", async () => {
  const run = { run_id: 1, status: "ok" };
  await withServer({ ok: true, runs: [run] }, async (client) => {
    assert.equal((await client.listRuns()).total, null);
    assert.equal((await client.searchRuns()).total, null);
    assert.equal((await client.listAccountRuns()).total, null);
  });
  for (const total of [0, 7]) {
    await withServer({ ok: true, runs: [run], total }, async (client) => {
      for (const page of [await client.listRuns(), await client.searchRuns(), await client.listAccountRuns()]) {
        assert.equal(page.total, total);
        assert.equal(page.runs.length, 1);
      }
    });
  }
});

// A failed run at a decision stage (E-job-fail-01). Shapes copied from
// verdifax-orchestrator internal/api: the generic stage failure (server.go,
// executeResponse with no receipt) and the five sealed receipts that fill a
// job step (handlePEPGDeny, handleCCVHalt, handleMACCHalt, handleAivpT4Halt,
// attestation_gap.go).

const JF_FAILED = "f".repeat(64);

function jfOK(res, n) {
  const d = String(n);
  json(res, 200, { ok: true, run_id: n, duration_ms: 12, record_hash: d.repeat(64), manifest: { ManifestHash: d.repeat(64) } });
}

function jfFailure(res) {
  json(res, 422, {
    ok: false,
    run_id: 7,
    duration_ms: 12,
    error: "stage AIVP_T4: review call failed: upstream timeout",
    error_stage: "AIVP_T4",
    record_hash: JF_FAILED,
  });
}

function jfReceipt(clock, hash) {
  return { envelope_id: "env-1", evaluator_version: "v1", [clock]: "2026-12-08T00:00:00Z", anchor_required: true, hash };
}

function jfSealed(res, kind, hash) {
  const common = { ok: false, run_id: 7, duration_ms: 12, record_hash: hash };
  const partial = { ManifestHash: "9".repeat(64) };
  const bodies = {
    deny_receipt: { ...common, error: "PEPG denied: R1", error_stage: "PEPG", deny_receipt: jfReceipt("deny_clock", hash), partial_manifest: partial },
    ccv_halt_receipt: { ...common, error: "ccv halted", error_stage: "CCV", ccv_halt_receipt: jfReceipt("halt_clock", hash), partial_manifest: partial },
    macc_halt_receipt: { ...common, error: "macc halted", error_stage: "MACC", macc_halt_receipt: jfReceipt("halt_clock", hash), partial_manifest: partial },
    aivp_t4_halt_receipt: {
      ...common, error: "aivp-t4 halted", error_stage: "AIVP_T4", aivp_t4_halt_receipt: jfReceipt("halt_clock", hash),
      partial_manifest: partial, aivp_trace_text: "the reviewed text",
    },
    attestation_gap_receipt: {
      ...common, error: "ATTESTATION_GAP", error_stage: "PEPG_ADMISSION", attestation_gap_receipt: jfReceipt("gap_clock", hash),
    },
  };
  json(res, 422, bodies[kind]);
}

const jfPrevious = (seen, i) => JSON.parse(seen[i].body).job.previous_record_hashes;

test("E-job-fail-01: a failed run at a decision stage (AIVP_T4, no receipt) is not a job step, and the step can be sent again", async () => {
  let caught;
  const answers = [(res) => jfOK(res, 1), jfFailure, (res) => jfOK(res, 2), (res) => jfOK(res, 3)];
  const seen = await withServer((req, res, s) => answers[s.length - 1](res), async (c) => {
    const job = c.job("j");
    await job.step("read", ROW);
    await assert.rejects(job.step("score", ROW), (err) => {
      caught = err;
      return err instanceof APIError && err.status === 422 && err.recordHash === JF_FAILED;
    });
    assert.deepEqual(job.recordHashes, { read: "1".repeat(64) });
    assert.equal(caught.sealedReceipt, undefined);
    await job.step("score", ROW);
    await job.step("decide", ROW);
    assert.deepEqual(job.recordHashes, { read: "1".repeat(64), score: "2".repeat(64), decide: "3".repeat(64) });
  });
  assert.deepEqual(jfPrevious(seen, 2), ["1".repeat(64)]);
  assert.deepEqual(jfPrevious(seen, 3), ["2".repeat(64)]);
  assert.ok(!jfPrevious(seen, 3).includes(JF_FAILED));
});

for (const kind of ["aivp_t4_halt_receipt", "deny_receipt", "ccv_halt_receipt", "macc_halt_receipt", "attestation_gap_receipt"]) {
  test(`E-job-fail-01: a 422 with ${kind} is recorded as the step`, async () => {
    const sealed = "d".repeat(64);
    let caught;
    const answers = [(res) => jfOK(res, 1), (res) => jfSealed(res, kind, sealed), (res) => jfOK(res, 2)];
    const seen = await withServer((req, res, s) => answers[s.length - 1](res), async (c) => {
      const job = c.job("j");
      await job.step("read", ROW);
      await assert.rejects(job.step("score", ROW), (err) => {
        caught = err;
        return err instanceof APIError && err.status === 422;
      });
      assert.deepEqual(job.recordHashes, { read: "1".repeat(64), score: sealed });
      assert.equal(caught.sealedReceipt, kind);
      await job.step("decide", ROW);
    });
    assert.deepEqual(jfPrevious(seen, 2), [sealed]);
  });
}

// A deny whose store write failed: the receipt is sent, but no run was
// stored, so run_id is 0 (handlePEPGDeny leaves it out, as omitempty; the
// halt handlers send 0).
for (const runId of [0, undefined]) {
  test(`E-job-fail-01: a deny_receipt 422 with run_id ${runId} (not stored) is not a job step, and the step can be sent again`, async () => {
    const unstored = (res) => {
      const body = {
        ok: false, duration_ms: 12, error: "PEPG denied: R1", error_stage: "PEPG", record_hash: "d".repeat(64),
        deny_receipt: jfReceipt("deny_clock", "d".repeat(64)), partial_manifest: { ManifestHash: "9".repeat(64) },
      };
      if (runId !== undefined) body.run_id = runId;
      json(res, 422, body);
    };
    let caught;
    const answers = [(res) => jfOK(res, 1), unstored, (res) => jfOK(res, 2)];
    const seen = await withServer((req, res, s) => answers[s.length - 1](res), async (c) => {
      const job = c.job("j");
      await job.step("read", ROW);
      await assert.rejects(job.step("score", ROW), (err) => {
        caught = err;
        return err instanceof APIError && err.status === 422;
      });
      assert.deepEqual(job.recordHashes, { read: "1".repeat(64) });
      assert.equal(caught.sealedReceipt, "deny_receipt");
      await job.step("score", ROW);
      assert.deepEqual(job.recordHashes, { read: "1".repeat(64), score: "2".repeat(64) });
    });
    assert.deepEqual(jfPrevious(seen, 2), ["1".repeat(64)]);
  });
}
