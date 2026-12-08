// Case list group e_sdk, part m2: SDK methods for publications, accounts and
// keys, the account stop, policies, sign-offs, signals, webhooks, summaries,
// admin routes and the methods parity gaps. Each test carries its case ID
// (business-records/case-list/E-sdks-connector-cli.md) and checks that row's
// right answer against the built SDK. The stand-in server listens on
// 127.0.0.1 only; nothing leaves this machine.
import { test } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";

import {
  APIError,
  NotFoundError,
  ValidationError,
  VerdifaxClient,
  VerdifaxError,
} from "../dist/index.mjs";

const P = "a".repeat(64);
const R = "b".repeat(64);
const H = "c".repeat(64);
const ACCOUNT = "account-7";
const SEED = Buffer.alloc(32, 7);
const APPROVER = Buffer.from(Array.from({ length: 32 }, (_, i) => 64 + i));

function esdkM2Serve(handler) {
  const seen = [];
  const server = http.createServer((req, res) => {
    let raw = "";
    req.on("data", (chunk) => (raw += chunk));
    req.on("end", () => {
      const sent = { method: req.method, url: req.url, body: raw };
      seen.push(sent);
      handler(req, res, raw, seen);
    });
  });
  return new Promise((resolve) =>
    server.listen(0, "127.0.0.1", () =>
      resolve({ server, seen, base: `http://127.0.0.1:${server.address().port}` }),
    ),
  );
}

function esdkM2Close(s) {
  s.server.closeAllConnections();
  s.server.close();
}

function esdkM2Json(res, status, obj, headers = {}) {
  res.writeHead(status, { "Content-Type": "application/json", ...headers });
  res.end(typeof obj === "string" ? obj : JSON.stringify(obj));
}

function esdkM2Client(s, extra = {}) {
  return new VerdifaxClient({ baseURL: s.base, apiKey: "k", retryBaseDelayMs: 0, ...extra });
}

/** Runs `fn(client, s)` against a server that answers every request with
 *  `status` and `body`, and returns the requests it saw. */
async function esdkM2With(status, body, fn, extra = {}, headers = {}) {
  const s = await esdkM2Serve((req, res) => esdkM2Json(res, status, body, headers));
  try {
    await fn(esdkM2Client(s, extra), s);
  } finally {
    esdkM2Close(s);
  }
  return s.seen;
}

function esdkM2Body(sent) {
  return sent.body ? JSON.parse(sent.body) : undefined;
}

// ── API errors the server gives, passed on with their status, never retried ──

const API_ERRORS = [
  // E-acct-02
  ["E-acct-02 owner key on a run route", 403, (c) => c.getRun(42)],
  // E-acct-05
  ["E-acct-05 unknown time zone", 400, (c) => c.setAccountTimeZone("Mars/Base")],
  // E-acct-21
  ["E-acct-21 allowlists not accepted yet", 409, (c) => c.createAccountKey("agent", { allowedTools: ["verify_record"] })],
  // E-acct-26
  ["E-acct-26 registerRequestKey conflict", 409, (c) => c.registerRequestKey()],
  // E-acct-43
  ["E-acct-43 deleteRun wrong hash or public", 409, (c) => c.deleteRun(42, H, { accountId: ACCOUNT })],
  // E-mstop-08
  ["E-mstop-08 owner stop already stands", 409, (c) => c.stopAccount({ keyId: 12, accountId: ACCOUNT })],
  // E-mstop-10
  ["E-mstop-10 member key not granted account_stop", 403, (c) => c.stopAccount({ unsigned: true })],
  // E-mstop-14
  ["E-mstop-14 resume names another stop", 409, (c) => c.resumeAccount({ liftsSequence: 5, keyId: 12, accountId: ACCOUNT })],
  // E-sig-06
  ["E-sig-06 two waits already open", 429, (c) => c.getSignals({ wait: 10 })],
  // E-wh-06
  ["E-wh-06 ten webhooks already", 409, (c) => c.createWebhook("https://hooks.example.com/v", { accountId: ACCOUNT })],
  // E-wh-07
  ["E-wh-07 url stored differently", 400, (c) => c.createWebhook("https://Hooks.Example.com/v", { accountId: ACCOUNT })],
  // E-sum-04
  ["E-sum-04 too recent", 422, (c) => c.createSummary("2026-12-07T00:00:00Z", "2026-12-07T23:59:00Z")],
  // E-sum-04
  ["E-sum-04 reversed", 400, (c) => c.createSummary("2026-12-02T00:00:00Z", "2026-12-01T00:00:00Z")],
  // E-adm-09
  ["E-adm-09 admin delete blocked", 409, (c) => c.adminDeleteRun(42)],
  // E-adm-14
  ["E-adm-14 admin stop blocked", 409, (c) => c.adminStopAccount(7)],
  // E-adm-16
  ["E-adm-16 admin resume with no Verdifax stop", 409, (c) => c.adminResumeAccount(7, { liftsSequence: 5 })],
  // E-adm-20
  ["E-adm-20 admin erase by an owner key", 403, (c) => c.adminErase({ run_id: 42, field_path: "payload", ciphertext_hash: H })],
];

for (const [name, status, call] of API_ERRORS) {
  test(`case ${name}: the server's ${status} is an APIError with its message, sent once`, async () => {
    const message = `refused for ${name}`;
    let caught;
    const seen = await esdkM2With(
      status,
      { ok: false, error: message },
      async (c) => {
        caught = await call(c).then(() => undefined, (e) => e);
      },
      { signingKey: SEED, maxRetries: status === 429 ? 0 : 3 },
    );
    assert.ok(caught instanceof APIError, String(caught));
    assert.equal(caught.status, status);
    assert.equal(caught.message, message);
    assert.equal(seen.length, 1);
  });
}

// Node gives a 404 its own typed error.
const NOT_FOUND = [
  // E-pub-04
  ["E-pub-04 publish", (c) => c.publishRun(42)],
  // E-pub-04
  ["E-pub-04 unpublish", (c) => c.unpublishRun(42)],
  // E-pub-08
  ["E-pub-08 receipt by token", (c) => c.getPublicReceiptByToken("0".repeat(32))],
  // E-pub-08
  ["E-pub-08 bundle by token", (c) => c.getPublicBundleByToken("0".repeat(32))],
  // E-sum-11
  ["E-sum-11 summary of another account", (c) => c.getSummary(9)],
  // E-adm-20
  ["E-adm-20 admin erase on a run the admin key did not make", (c) => c.adminErase({ run_id: 42, field_path: "payload", ciphertext_hash: H })],
];

for (const [name, call] of NOT_FOUND) {
  test(`case ${name}: a 404 is a NotFoundError, sent once`, async () => {
    let caught;
    const seen = await esdkM2With(404, { error: "summary not found" }, async (c) => {
      caught = await call(c).then(() => undefined, (e) => e);
    });
    assert.ok(caught instanceof NotFoundError, String(caught));
    assert.equal(seen.length, 1);
  });
}

// ── publications ──────────────────────────────────────────────────────────────

test("case E-pub-02: publishing a public record returns it as it is, with publication null", async () => {
  const answer = { ok: true, run_id: 42, public: true, publication: null, verify_url: "v" };
  let got;
  const seen = await esdkM2With(200, answer, async (c) => {
    got = await c.publishRun(42);
  });
  assert.equal(got.public, true);
  assert.equal(got.publication, null);
  assert.deepEqual([seen[0].method, seen[0].url], ["POST", "/account/runs/42/publish"]);
});

test("case E-pub-05: publish and unpublish with a bad run id send nothing", async () => {
  const seen = await esdkM2With(200, { ok: true }, async (c) => {
    for (const bad of [0, -1, 1.5, "1", undefined, true]) {
      await assert.rejects(c.publishRun(bad), VerdifaxError);
      await assert.rejects(c.unpublishRun(bad), VerdifaxError);
    }
  });
  assert.equal(seen.length, 0);
});

test("case E-pub-11: a receipt, bundle or sign-off by an empty token sends nothing", async () => {
  const seen = await esdkM2With(200, { ok: true }, async (c) => {
    await assert.rejects(c.getPublicReceiptByToken(""), VerdifaxError);
    await assert.rejects(c.getPublicBundleByToken(""), VerdifaxError);
    await assert.rejects(c.getPublicSignOffByToken(""), VerdifaxError);
  });
  assert.equal(seen.length, 0);
});

// ── account and keys ──────────────────────────────────────────────────────────

test("case E-acct-04: Node counts a time zone's UTF-16 units and refuses over 64", async () => {
  const seen = await esdkM2With(200, { ok: true, time_zone: "x" }, async (c) => {
    await assert.rejects(c.setAccountTimeZone("a".repeat(65)), /64/);
    await assert.rejects(c.setAccountTimeZone("\u{1F600}".repeat(33)), /64/); // 33 characters, 66 units
    await c.setAccountTimeZone("\u{1F600}".repeat(32)); // 64 units: sent
  });
  assert.equal(seen.length, 1);
});

test("case E-acct-10: a setting answer with no account_change is an error", async () => {
  const s = await esdkM2Serve((req, res) => {
    if (req.method === "GET") return esdkM2Json(res, 200, { ok: true, account_id: ACCOUNT });
    esdkM2Json(res, 200, { ok: true, setting: "verdifax-deletion", value: "blocked" });
  });
  try {
    await assert.rejects(
      esdkM2Client(s, { signingKey: SEED }).setAccountSetting("verdifax-deletion", "blocked"),
      VerdifaxError,
    );
  } finally {
    esdkM2Close(s);
  }
});

test("case E-acct-16: Node checks createAccountKey's name only", async () => {
  const seen = await esdkM2With(200, { ok: true, id: 3, secret: "s" }, async (c) => {
    await assert.rejects(c.createAccountKey(""), /name is required/);
    await assert.rejects(c.createAccountKey("   "), /name is required/);
    await c.createAccountKey("agent", { expiresAt: 20270101 }); // not a string: sent
  });
  assert.equal(seen.length, 1);
  assert.equal(esdkM2Body(seen[0]).expires_at, 20270101);
});

test("case E-acct-26: a 409 on registerRequestKey keeps the server's message and is not retried", async () => {
  const msg = "the request key changed since this change was signed";
  let caught;
  const seen = await esdkM2With(409, { error: msg }, async (c) => {
    caught = await c.registerRequestKey().then(() => undefined, (e) => e);
  }, { signingKey: SEED });
  assert.ok(caught instanceof APIError);
  assert.equal(caught.message, msg);
  assert.equal(seen.length, 1);
});

test("case E-acct-31: clearRequestKey with no signing key sends no body", async () => {
  const seen = await esdkM2With(200, { ok: true }, (c) => c.clearRequestKey());
  assert.equal(seen[0].method, "DELETE");
  assert.equal(seen[0].body, "");
});

test("case E-acct-40: the account CSV with its counts is returned, and without them is refused", async () => {
  // Which method the refusal names is an open finding (caselist-e_sdk-m2-open.test.mjs).
  const text = "run_id,status\n1,completed\n";
  const s = await esdkM2Serve((req, res) => {
    const headers = { "Content-Type": "text/csv" };
    if (s.seen.length === 1) Object.assign(headers, { "X-Verdifax-Total": "1", "X-Verdifax-Truncated": "true" });
    if (s.seen.length === 2) Object.assign(headers, { "X-Verdifax-Total": "1" });
    if (s.seen.length === 3) Object.assign(headers, { "X-Verdifax-Total": "x", "X-Verdifax-Truncated": "false" });
    res.writeHead(200, headers);
    res.end(text);
  });
  try {
    const c = esdkM2Client(s);
    const got = await c.exportAccountRunsCSV();
    assert.deepEqual([got.csv, got.total, got.truncated], [text, 1, true]);
    assert.ok(s.seen[0].url.startsWith("/account/runs/export"));
    for (let i = 0; i < 3; i++) await assert.rejects(c.exportAccountRunsCSV(), /X-Verdifax-Total/);
  } finally {
    esdkM2Close(s);
  }
});

// ── account stop ──────────────────────────────────────────────────────────────

/** A stand-in for the account routes that seals each stop and resume from
 *  the request, as the server does. */
function esdkM2StopServer(holds) {
  return esdkM2Serve((req, res, raw) => {
    const path = req.url;
    if (req.method === "GET" && path === "/account") return esdkM2Json(res, 200, { ok: true, account_id: ACCOUNT });
    if (req.method === "GET" && path === "/account/keys") {
      return esdkM2Json(res, 200, { ok: true, keys: [{ id: 12, owner: true, revoked: false }] });
    }
    if (req.method === "GET" && path === "/account/stop") {
      return esdkM2Json(res, 200, { ok: true, stopped: holds.length > 0, holds });
    }
    const body = raw ? JSON.parse(raw) : {};
    const action = path.endsWith("/resume") ? "resume" : "stop";
    const record = { format: "verdifax.account-stop.v1", action, decided_by: "owner", key_id: 12 };
    if (action === "stop") record.scope = { signoffs: body.signoffs, webhooks: body.webhooks };
    else record.lifts_sequence = body.lifts_sequence;
    if (body.owner_signature) record.owner_signature = { ...body.owner_signature, public_key: body.__pk };
    else record.unsigned = "unsigned: the server's word";
    esdkM2Json(res, 200, { ok: true, stopped: true, account_stop: record });
  });
}

test("case E-mstop-07 and E-mpar-18: Node ignores keyId and accountId on an unsigned stop", async () => {
  // E-mstop-07
  // E-mpar-18
  const s = await esdkM2StopServer([]);
  try {
    await esdkM2Client(s).stopAccount({ unsigned: true, keyId: 0, accountId: "7" });
    assert.deepEqual(s.seen.map((r) => `${r.method} ${r.url}`), ["POST /account/stop"]);
    assert.deepEqual(esdkM2Body(s.seen[0]), { signoffs: "accept", webhooks: "continue" });
  } finally {
    esdkM2Close(s);
  }
});

test("case E-mstop-13: resumeAccount with no owner stop standing sends nothing", async () => {
  const s = await esdkM2StopServer([{ holder: "verdifax", stop_sequence: 5 }]);
  try {
    await assert.rejects(esdkM2Client(s, { signingKey: SEED }).resumeAccount(), /no owner stop/);
    assert.ok(!s.seen.some((r) => r.url === "/account/resume"));
  } finally {
    esdkM2Close(s);
  }
});

test("case E-mstop-15 and E-mstop-17: the owner's resume names the first owner hold, never Verdifax's", async () => {
  // E-mstop-15: both stops stand; only the owner's is lifted.
  // E-mstop-17: Node takes the first owner hold (Go takes the last).
  const s = await esdkM2StopServer([
    { holder: "owner", stop_sequence: 30 },
    { holder: "verdifax", stop_sequence: 5 },
    { holder: "owner", stop_sequence: 41 },
  ]);
  try {
    await esdkM2Client(s, { signingKey: SEED }).resumeAccount().catch(() => undefined);
    const post = s.seen.find((r) => r.url === "/account/resume");
    assert.equal(esdkM2Body(post).lifts_sequence, 30);
  } finally {
    esdkM2Close(s);
  }
});

// ── policies ──────────────────────────────────────────────────────────────────

test("case E-pol-03: Node refuses an empty policy document before sending, as Go and R do (rule 9)", async () => {
  const seen = await esdkM2With(201, { ok: true }, async (c) => {
    await assert.rejects(c.uploadPolicy(""), (err) => err instanceof ValidationError && /document is required/.test(err.message));
    await assert.rejects(c.uploadAccountPolicy(""), ValidationError);
  });
  assert.equal(seen.length, 0);
});

test("case E-pol-08: testPolicy with a documentHash not 64 hex sends nothing", async () => {
  const seen = await esdkM2With(200, { ok: true }, async (c) => {
    await assert.rejects(c.testPolicy({ inputs: {}, documentHash: "A".repeat(64) }), VerdifaxError);
  });
  assert.equal(seen.length, 0);
});

test("case E-pol-09: aiOutputDeclared true sends true, false sends nothing, a non-boolean is refused", async () => {
  const seen = await esdkM2With(200, { ok: true }, async (c) => {
    await c.testPolicy({ inputs: { a: 1 }, document: "d", aiOutputDeclared: true });
    await c.testPolicy({ inputs: { a: 1 }, document: "d", aiOutputDeclared: false });
    await assert.rejects(c.testPolicy({ inputs: { a: 1 }, document: "d", aiOutputDeclared: "true" }), /boolean/);
    await assert.rejects(c.testPolicy({ inputs: { a: 1 }, document: "d", aiOutputDeclared: 1 }), /boolean/);
  });
  assert.equal(seen.length, 2);
  assert.equal(esdkM2Body(seen[0]).ai_output_declared, true);
  assert.ok(!("ai_output_declared" in esdkM2Body(seen[1])));
});

test("case E-pol-10: empty inputs are sent as an object", async () => {
  const seen = await esdkM2With(200, { ok: true }, (c) => c.testPolicy({ inputs: {}, document: "d" }));
  assert.ok(seen[0].body.includes('"inputs":{}'));
});

function esdkM2PolicyServer(newest) {
  return esdkM2Serve((req, res) => {
    if (req.method === "GET") {
      return esdkM2Json(res, 200, { ok: true, chain_id: "key-3", newest_activation_hash: newest, policies: [] });
    }
    esdkM2Json(res, 200, { ok: true });
  });
}

test("case E-pol-17: Node returns undefined for an activation answer with none", async () => {
  const s = await esdkM2PolicyServer("0".repeat(64));
  try {
    assert.equal(await esdkM2Client(s).activatePolicy(H), undefined);
  } finally {
    esdkM2Close(s);
  }
});

test("case E-mpar-13: Node refuses a newest_activation_hash that is not hex before signing, as Python, Go and R do", async () => {
  const s = await esdkM2PolicyServer("z".repeat(64));
  try {
    await assert.rejects(
      esdkM2Client(s, { signingKey: SEED }).activatePolicy(H),
      (err) => err instanceof ValidationError && /previous_activation_hash/.test(err.message),
    );
    assert.deepEqual(s.seen.map((r) => r.method), ["GET"]);
  } finally {
    esdkM2Close(s);
  }
});

// ── sign-offs ─────────────────────────────────────────────────────────────────

test("case E-so-04: the trimmed name is measured and the whole name sent", async () => {
  const name = "  " + "n".repeat(200) + "  ";
  const seen = await esdkM2With(201, { ok: true, id: 1 }, async (c) => {
    await c.registerApprover(name, APPROVER);
    await assert.rejects(c.registerApprover(" " + "n".repeat(201) + " ", APPROVER), /200 bytes/);
  });
  assert.equal(seen.length, 1);
  assert.equal(esdkM2Body(seen[0]).name, name);
});

test("case E-so-20: a run with no sign-offs gives an empty list, from [] or null", async () => {
  for (const body of ["[]", "null"]) {
    let got;
    await esdkM2With(200, body, async (c) => {
      got = await c.getSignOffs(42);
    });
    assert.equal(got.length, 0);
  }
});

test("case E-so-23: sign-off lists and history keep numbers past 2^53 as the server's text", async () => {
  const big = "9007199254740993";
  const text = `[{"format":"verdifax.signoff.v1","sequence":${big},"run_id":${big}}]`;
  await esdkM2With(200, text, async (c) => {
    for (const got of [await c.getSignOffs(42), await c.getSignOffHistory()]) {
      assert.equal(got.sealedJson, text);
      assert.ok(got.sealedJson.includes(big));
    }
  });
});

// ── signals and webhooks ──────────────────────────────────────────────────────

test("case E-wh-02 and E-mpar-16: Node sends [] when given [] and leaves types out when not given", async () => {
  // E-wh-02
  // E-mpar-16
  const seen = await esdkM2With(200, { ok: true }, async (c) => {
    await c.createWebhook("https://hooks.example.com/v", { types: [], accountId: ACCOUNT }).catch(() => undefined);
    await c.createWebhook("https://hooks.example.com/v", { accountId: ACCOUNT }).catch(() => undefined);
  }, { signingKey: SEED });
  assert.deepEqual(esdkM2Body(seen[0]).types, []);
  assert.ok(!("types" in esdkM2Body(seen[1])));
});

test("case E-wh-03: a url not starting https://, a repeated kind or an unknown kind sends nothing", async () => {
  const seen = await esdkM2With(200, { ok: true }, async (c) => {
    for (const [url, types] of [
      ["http://hooks.example.com/v", undefined],
      ["hooks.example.com", undefined],
      ["https://hooks.example.com/v", ["run.refused", "run.refused"]],
      ["https://hooks.example.com/v", ["no.such.kind"]],
    ]) {
      await assert.rejects(c.createWebhook(url, { types, accountId: ACCOUNT }), VerdifaxError);
    }
  }, { signingKey: SEED });
  assert.equal(seen.length, 0);
});

// ── summaries ─────────────────────────────────────────────────────────────────

test("case E-sum-08: a summary list answer with no list is an error", async () => {
  await esdkM2With(200, { ok: true }, async (c) => {
    await assert.rejects(c.listSummaries(), /no summaries list/);
  });
});

test("case E-sum-13: Node refuses target 0", async () => {
  const seen = await esdkM2With(200, { ok: true }, async (c) => {
    await assert.rejects(c.getResponseTimes("2026-12-01T00:00:00Z", "2026-12-02T00:00:00Z", { target: 0 }), /target/);
  });
  assert.equal(seen.length, 0);
});

// ── admin ─────────────────────────────────────────────────────────────────────

test("case E-adm-04: adminCreateKey refuses an empty name and account 0, and sends a blank name", async () => {
  const seen = await esdkM2With(200, { ok: true }, async (c) => {
    await assert.rejects(c.adminCreateKey(""), /name is required/);
    await assert.rejects(c.adminCreateKey("n", { accountId: 0 }), VerdifaxError);
    await c.adminCreateKey("  ");
  });
  assert.equal(seen.length, 1);
  assert.deepEqual(esdkM2Body(seen[0]), { name: "  " });
});

test("case E-adm-18: adminErase refuses an empty field_path, a bad hash and run_id 0", async () => {
  const seen = await esdkM2With(200, { ok: true }, async (c) => {
    for (const req of [
      { run_id: 42, field_path: "", ciphertext_hash: H },
      { run_id: 42, field_path: "payload", ciphertext_hash: "z".repeat(64) },
      { run_id: 0, field_path: "payload", ciphertext_hash: H },
    ]) {
      await assert.rejects(c.adminErase(req), VerdifaxError);
    }
  });
  assert.equal(seen.length, 0);
});

// ── methods parity gaps ───────────────────────────────────────────────────────

const OK_RUN = { ok: true, run_id: 1, record_hash: "9".repeat(64), manifest: { ManifestHash: "9".repeat(64) } };

test("case E-mpar-01: Node attest base64s a byte payload, UTF-8 or not", async () => {
  const seen = await esdkM2With(200, OK_RUN, (c) =>
    c.attest({ payload: Buffer.from("héllo", "utf8"), program_id: P, route_id: "r", registry_record_hash: R }),
  );
  const body = esdkM2Body(seen[0]);
  assert.equal(body.payload, Buffer.from("héllo", "utf8").toString("base64"));
  assert.ok(!("payload_text" in body));
});

test("case E-mpar-02: Node refuses an empty payload before sending", async () => {
  const seen = await esdkM2With(200, OK_RUN, async (c) => {
    await assert.rejects(c.execute({ payload_text: "", program_id: P, route_id: "r", registry_record_hash: R }), VerdifaxError);
    await assert.rejects(c.attest({ payload_text: "", program_id: P, route_id: "r", registry_record_hash: R }), VerdifaxError);
  });
  assert.equal(seen.length, 0);
});

test("case E-mpar-04: Node refuses run ids that are not whole numbers above 0", async () => {
  // The working tree's requirePositiveId refuses non-integers too (the batch
  // fix for E-runs-20), so Node now refuses what Python and R refuse.
  const seen = await esdkM2With(200, { ok: true }, async (c) => {
    for (const bad of [0, -3, 1.5, true, "7", Infinity]) await assert.rejects(c.getRun(bad), VerdifaxError);
  });
  assert.equal(seen.length, 0);
});

test("case E-mpar-05: Node drops zero and negative paging silently", async () => {
  const seen = await esdkM2With(200, { ok: true, runs: [], total: 0 }, async (c) => {
    await c.listRuns({ limit: 0, offset: -1 });
    await c.listAccountRuns({ limit: -1, offset: 0 });
  });
  assert.deepEqual(seen.map((r) => r.url), ["/runs", "/account/runs"]);
});

test("case E-mpar-06: Node returns [] for a missing list", async () => {
  await esdkM2With(200, { ok: true }, async (c) => {
    assert.deepEqual([...(await c.listRuns()).runs], []);
    assert.deepEqual([...(await c.adminListKeys())], []);
    assert.deepEqual([...(await c.listDeletionReceipts(42))], []);
    assert.deepEqual([...(await c.listAccountKeys()).keys], []);
  });
});

test("case E-mpar-07: a 404 on a run read is Node's typed NotFoundError", async () => {
  await esdkM2With(404, { error: "run not found" }, async (c) => {
    await assert.rejects(c.getRun(5), NotFoundError);
  });
});

test("case E-mpar-08: Node keeps numbers past 2^53 in a sealed record's text", async () => {
  const text = '{"ok":true,"receipt":{"sequence":9007199254740993}}';
  await esdkM2With(200, text, async (c) => {
    const got = await c.getDenyReceipt(42);
    assert.equal(got.sealedJson, text);
  });
});

test("case E-mpar-09 and E-mpar-10: Node refuses an unknown attested_context key and an origin hash", async () => {
  // E-mpar-09
  // E-mpar-10 (Node refuses the origin hash, as Go should)
  const row = { payload_text: "p", program_id: P, route_id: "r", registry_record_hash: R };
  const seen = await esdkM2With(200, OK_RUN, async (c) => {
    await assert.rejects(c.execute({ ...row, attested_context: { no_such_field: "x" } }), VerdifaxError);
    await assert.rejects(c.executeBatch([{ ...row, attested_context: { no_such_field: "x" } }]), VerdifaxError);
    await assert.rejects(
      c.execute({ ...row, request_substance: { origin: { source_ip_hash: H } } }),
      /computed by the server/,
    );
  });
  assert.equal(seen.length, 0);
});

test("case E-mpar-11: Node attest refuses payload and payload_text together", async () => {
  const seen = await esdkM2With(200, OK_RUN, async (c) => {
    await assert.rejects(
      c.attest({ payload: Buffer.from("p"), payload_text: "p", program_id: P, route_id: "r", registry_record_hash: R }),
      /not both/,
    );
  });
  assert.equal(seen.length, 0);
});

test("case E-mpar-12: Node sends an empty policy_context as {}", async () => {
  const seen = await esdkM2With(200, OK_RUN, (c) =>
    c.execute({ payload_text: "p", program_id: P, route_id: "r", registry_record_hash: R, policy_context: {} }),
  );
  assert.deepEqual(esdkM2Body(seen[0]).policy_context, {});
});

test("case E-mpar-15: Node sends a non-string tier and expires_at as given", async () => {
  const seen = await esdkM2With(200, { ok: true, id: 1, secret: "s" }, async (c) => {
    await c.adminCreateAccount("n", { tier: 5, expiresAt: 20270101 });
    await c.createAccountKey("n", { expiresAt: 20270101 });
  });
  assert.deepEqual(esdkM2Body(seen[0]), { name: "n", tier: 5, expires_at: 20270101 });
  assert.equal(esdkM2Body(seen[1]).expires_at, 20270101);
});

test("case E-mpar-19: the owner sign-off read and the POST report.pdf route, called locally", async () => {
  const s = await esdkM2Serve((req, res) => {
    if (req.url.includes("report.pdf")) {
      res.writeHead(200, { "Content-Type": "application/pdf" });
      return res.end("%PDF-1.7\n");
    }
    esdkM2Json(res, 200, []);
  });
  try {
    const c = esdkM2Client(s);
    await c.getSignOffs(42, { asOwner: true });
    await c.downloadAuditPDF(42, "comprehensive", { aiOutputText: "the answer" });
    assert.deepEqual(s.seen.map((r) => `${r.method} ${r.url}`), [
      "GET /account/runs/42/signoffs",
      "POST /runs/42/report.pdf",
    ]);
  } finally {
    esdkM2Close(s);
  }
});

test("case E-mpar-22: a create call whose answer fails the check raises and returns no secret", async () => {
  let made;
  const seen = await esdkM2With(200, { ok: true, id: 40, secret: "s", allowed_tools: ["get_record"] }, async (c) => {
    made = await c.createAccountKey("agent", { allowedTools: ["verify_record"] }).catch((e) => e);
  });
  assert.ok(made instanceof VerdifaxError);
  assert.equal(seen.length, 1);
  let hook;
  await esdkM2With(200, { ok: true, id: 3, secret: "whsec" }, async (c) => {
    hook = await c.createWebhook("https://hooks.example.com/v", { accountId: ACCOUNT }).catch((e) => e);
  }, { signingKey: SEED });
  assert.ok(hook instanceof VerdifaxError);
});
