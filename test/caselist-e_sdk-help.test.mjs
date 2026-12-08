// Case list group E, SDK helpers part (December 8, 2026). Each test is named
// after its case ID in business-records/case-list/E-sdks-connector-cli.md and
// checks that row's right answer against the built SDK (dist, newer than
// src). The servers listen on 127.0.0.1 only; nothing leaves this machine.
// Rows whose right answer the code does not give today are in
// caselist-e_sdk-help-open.test.mjs, skipped.
import { test } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import http from "node:http";
import { readFileSync } from "node:fs";

import {
  VerdifaxClient,
  VerdifaxError,
  accountStopSubject,
  approverKeyProof,
  captureEnvironment,
  cresReceiptHash,
  dcaeClosureHash,
  dseDispatchHash,
  generateRequestKeyPair,
  hmacSha256Reference,
  pendingSignOffs,
  requestSignaturePreimage,
  requestSignaturePreimageV2,
  ruleInForce,
  signalEventHash,
  signRequest,
  signRequestV2,
  validateDataUse,
  verifyWebhook,
  webhookValue,
} from "../dist/index.mjs";

const PROGRAM = "a".repeat(64);
const RECORD = "b".repeat(64);
const BODY = { payload: "hello", program_id: PROGRAM, route_id: "r", registry_record_hash: RECORD };
const SIGNED_AT = "2026-12-08T00:00:00Z";
const NONCE = "0".repeat(32);
const SECRET = "whsec_" + Buffer.alloc(32, "k").toString("base64");
const NOW = 1765000000;
const RIF = JSON.parse(readFileSync(new URL("./sdk-rule-in-force-vector.json", import.meta.url), "utf8"));
const RIF_DOCUMENT = RIF.cases[0].document;
const SPKI = Buffer.from("302a300506032b6570032100", "hex");

const sha256 = (data) => crypto.createHash("sha256").update(data).digest("hex");
const publicOf = (raw) => crypto.createPublicKey({ key: Buffer.concat([SPKI, raw]), format: "der", type: "spki" });
const verifies = (raw, signature, preimage) => crypto.verify(null, preimage, publicOf(raw), Buffer.from(signature, "base64"));

function delivery(stamp, body = '{"id":"msg_1"}', id = "msg_1") {
  const key = Buffer.from(SECRET.slice(6), "base64");
  const mac = crypto.createHmac("sha256", key).update(`${id}.${stamp}.`).update(body).digest("base64");
  return { "webhook-id": id, "webhook-timestamp": stamp, "webhook-signature": `v1,${mac}` };
}

const event = (sequence, eventHash = "f".repeat(64)) => ({
  id: `account-7/${sequence}`,
  data: { kind: "run.refused", sequence, event_hash: eventHash, entry: {} },
});

async function esdkHpServer(pages, run) {
  const seen = [];
  const server = http.createServer((req, res) => {
    req.resume();
    req.on("end", () => {
      seen.push(req.url);
      const page = pages[Math.min(seen.length - 1, pages.length - 1)];
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify(page));
    });
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  try {
    const client = new VerdifaxClient({ baseURL: `http://127.0.0.1:${server.address().port}`, apiKey: "k", retryBaseDelayMs: 1 });
    return { seen, result: await run(client) };
  } finally {
    server.closeAllConnections();
    server.close();
  }
}

// ── Request signature ─────────────────────────────────────────────

test("E-sign-05: v1 and v2 preimages differ and a signature verifies only under its own form", () => {
  const { privateKey: raw, publicKey } = generateRequestKeyPair();
  const v1 = signRequest(raw, BODY, { signedAt: SIGNED_AT, nonce: NONCE });
  const v2 = signRequestV2(raw, BODY, { signedAt: SIGNED_AT, nonce: NONCE });
  const pre1 = requestSignaturePreimage({ payload_hash: sha256("hello"), program_id: PROGRAM, route_id: "r", registry_record_hash: RECORD, signed_at: SIGNED_AT, nonce: NONCE });
  const pre2 = requestSignaturePreimageV2({ body_hash: sha256(v2.signed_request), payload_hash: sha256("hello"), program_id: PROGRAM, route_id: "r", registry_record_hash: RECORD, ai_output_hash: "", signed_at: SIGNED_AT, nonce: NONCE });
  assert.notDeepEqual(pre1, pre2);
  assert.equal(pre1.toString("utf8").split("\0")[0], "verdifax.request.v1");
  assert.notEqual(pre2.toString("utf8").split("\0")[0], "verdifax.request.v1");
  assert.equal(verifies(publicKey, v1.signature, pre1), true);
  assert.equal(verifies(publicKey, v1.signature, pre2), false);
  assert.equal(verifies(publicKey, v2.request_signature.signature, pre2), true);
  assert.equal(verifies(publicKey, v2.request_signature.signature, pre1), false);
});

test("E-sign-07: Node signs the raw < > & characters it sends", () => {
  const { privateKey: raw, publicKey } = generateRequestKeyPair();
  const body = { ...BODY, payload: "<a href='x'>&amp;</a>" };
  const out = signRequestV2(raw, body, { signedAt: SIGNED_AT, nonce: NONCE });
  assert.ok(out.signed_request.includes("<a href='x'>&amp;</a>"));
  assert.ok(!out.signed_request.includes("\\u003c"));
  const pre = requestSignaturePreimageV2({ body_hash: sha256(out.signed_request), payload_hash: sha256(body.payload), program_id: PROGRAM, route_id: "r", registry_record_hash: RECORD, ai_output_hash: "", signed_at: SIGNED_AT, nonce: NONCE });
  assert.equal(verifies(publicKey, out.request_signature.signature, pre), true);
});

// ── Other preimages ────────────────────────────────────────────────

test("E-pre-10: approverKeyProof refuses a key of the wrong length", () => {
  for (const length of [0, 31, 33, 64]) {
    assert.throws(() => approverKeyProof(new Uint8Array(length).fill(1)), VerdifaxError, `length ${length}`);
  }
  assert.deepEqual(Object.keys(approverKeyProof(new Uint8Array(32).fill(1))).sort(), ["proof", "public_key"]);
});

const WV_URL = "https://é.example/hook?token=x";
const WV_DIGEST = sha256(Buffer.from(WV_URL, "utf8"));

test("E-wv-02: unsorted or repeated kinds and a non-ASCII URL give the sorted form's value", () => {
  const sorted = webhookValue(WV_URL, ["run.refused", "run.sealed", "run.sealed"]);
  assert.equal(webhookValue(WV_URL, ["run.sealed", "run.refused", "run.sealed"]), sorted);
  assert.equal(sorted, `sha256=${WV_DIGEST} kinds=run.refused,run.sealed,run.sealed`);
  assert.equal(webhookValue(WV_URL, ["b", "B", "a"]), `sha256=${WV_DIGEST} kinds=B,a,b`);
  assert.equal(webhookValue(WV_URL, []), `sha256=${WV_DIGEST} kinds=all`);
});

// ── Section 0 hashes ───────────────────────────────────────────────

test("E-s0-06 (SUSPECT; regression test test/case-list-k.test.mjs 'case E-s0-06'): a missing DSE field is refused", () => {
  for (const field of ["envelope_id", "sequence_id"]) {
    const fields = { envelope_id: "e", sequence_id: "s", program_id: PROGRAM, registry_record_hash: RECORD };
    delete fields[field];
    assert.throws(() => dseDispatchHash(fields), VerdifaxError);
    assert.throws(() => dseDispatchHash({ ...fields, [field]: null }), VerdifaxError);
  }
});

const CRES = { envelope_id: "e", field_path: "f", deletion_clock: SIGNED_AT, actor_id: "a", ciphertext_hash_at_shred: "c".repeat(64), dsar_reference: "r" };

test("E-s0-07 / E-hpar-18 (Node): CRES engine_version '' is hashed as given", () => {
  const got = cresReceiptHash({ ...CRES, engine_version: "" });
  assert.equal(got, sha256(["verdifax.cres.v1", "e", "f", SIGNED_AT, "a", "c".repeat(64), "r", ""].join("|")));
  assert.notEqual(got, cresReceiptHash(CRES));
});

test("E-s0-08: Unicode, a dot or a pipe inside envelope_id or sequence_id is hashed as given", () => {
  const env = "env.1|é";
  const seq = "seq|2.中";
  assert.equal(
    dseDispatchHash({ envelope_id: env, sequence_id: seq, program_id: PROGRAM, registry_record_hash: RECORD }),
    sha256(Buffer.from(`dse.tcu.dispatch.v1.${env}.${seq}.${PROGRAM}.${RECORD}`, "utf8")),
  );
  assert.equal(
    dcaeClosureHash({ manifest_hash: PROGRAM, aer_hash: PROGRAM, envelope_id: env, zksp_binding_hash: PROGRAM, formal_verifier_status: "S" }),
    sha256(Buffer.from(["verdifax.dcae.v1", PROGRAM, PROGRAM, env, PROGRAM, "S"].join("|"), "utf8")),
  );
});

test("E-hpar-26 (Node): a missing section 0 field is refused", () => {
  assert.throws(() => dcaeClosureHash({ manifest_hash: PROGRAM, aer_hash: PROGRAM, envelope_id: "e", zksp_binding_hash: PROGRAM }), VerdifaxError);
  const { field_path: _drop, ...noPath } = CRES;
  assert.throws(() => cresReceiptHash(noPath), VerdifaxError);
});

// ── Webhook check ──────────────────────────────────────────────────

test("E-wbh-07 / E-hpar-10 (Node): tolerance 0 passes only a timestamp equal to now", () => {
  const now = new Date(NOW * 1000);
  assert.equal(verifyWebhook(delivery(String(NOW)), '{"id":"msg_1"}', SECRET, { toleranceSeconds: 0, now }).id, "msg_1");
  assert.throws(() => verifyWebhook(delivery(String(NOW - 1)), '{"id":"msg_1"}', SECRET, { toleranceSeconds: 0, now }), /timestamp/);
  assert.throws(() => verifyWebhook(delivery(String(NOW + 1)), '{"id":"msg_1"}', SECRET, { toleranceSeconds: 0, now }), /timestamp/);
});

test("E-hpar-07 (Node): webhook-signature given as two header lines is joined, so the valid one passes", () => {
  const headers = delivery(String(NOW));
  headers["webhook-signature"] = [`v1,${Buffer.alloc(32).toString("base64")}`, headers["webhook-signature"]];
  assert.equal(verifyWebhook(headers, '{"id":"msg_1"}', SECRET, { now: new Date(NOW * 1000) }).id, "msg_1");
});

// ── Signal event hash ──────────────────────────────────────────────

test("E-hash-03: sequence 0 is refused in Node, as in R (the spec form starts at 1; parity E-hpar-05)", () => {
  assert.throws(
    () => signalEventHash("k", "e".repeat(64), { account: "account-1", sequence: 0, previousSignalHash: "0".repeat(64) }),
    /sequence must be a whole number of 1 or more/,
  );
});

test("E-hash-05: a Unicode or very long kind is hashed as UTF-8 bytes", () => {
  for (const kind of ["run.été中\u{1f600}", "k".repeat(100000)]) {
    const expected = sha256(Buffer.from(["verdifax.signal.v1", kind, "e".repeat(64), "account-1", "3", "0".repeat(64)].join("\0"), "utf8"));
    assert.equal(signalEventHash(kind, "e".repeat(64), { account: "account-1", sequence: 3, previousSignalHash: "0".repeat(64) }), expected);
  }
});

test("E-hpar-03 (Node, the helper that checks): signalEventHash refuses a zero byte", () => {
  assert.throws(() => signalEventHash("k\0", "e", { account: "account-1", sequence: 1, previousSignalHash: "p" }), VerdifaxError);
});

// ── Feed following ─────────────────────────────────────────────────

test("E-feed-10 / E-hpar-12 (Node): afterEventHash '' is read as none", async () => {
  const head = { format: "verdifax.feed-head.v1", account: "account-7", sequence: 3, head_hash: "f".repeat(64), head_statement_hash: "1".repeat(64), stated_at: SIGNED_AT };
  const pages = [{ events: [], next_after: 3, newest: 3, head }, { events: [event(4)], next_after: 4, newest: 4 }];
  const { seen, result } = await esdkHpServer(pages, async (c) => {
    const follower = c.followSignals({ after: 3, afterEventHash: "", wait: 1 });
    for await (const e of follower) return { sequence: e.data.sequence, head: follower.head };
  });
  assert.equal(result.sequence, 4);
  assert.equal(result.head, undefined);
  assert.equal(seen[0], "/signals?after=3&wait=1");
});

test("E-hpar-11 (Node): follow with wait 0 sends wait=0", async () => {
  const { seen, result } = await esdkHpServer([{ events: [event(1)], next_after: 1, newest: 1 }], async (c) => {
    for await (const e of c.followSignals({ wait: 0 })) return e.data.sequence;
  });
  assert.equal(result, 1);
  assert.equal(seen[0], "/signals?after=0&wait=0");
});

// ── Pending sign-offs ──────────────────────────────────────────────

test("E-pend-08 / E-hpar-15 (Node): a signoff.recorded event with no entry key is skipped", () => {
  const events = [
    { id: "1", data: { kind: "run.sealed", entry: { run_id: 5, signoff_required: true } } },
    { id: "2", data: { kind: "signoff.recorded" } },
    { id: "3", data: { kind: "signoff.recorded", entry: null } },
  ];
  assert.deepEqual(pendingSignOffs(events), [5]);
});

// ── Rule in force ──────────────────────────────────────────────────

test("E-rif-14 / E-hpar-16 (Node): a history that is not a list, JSON null included, is refused", () => {
  for (const history of [5, { a: 1 }, "5", '{"a":1}', "null"]) {
    assert.throws(() => ruleInForce(RIF_DOCUMENT, history), /must be a list/, JSON.stringify(history));
  }
});

test("E-rif-16 (Node): history text that does not parse is the SDK's validation error", () => {
  assert.throws(() => ruleInForce(RIF_DOCUMENT, "{bad"), (err) => err instanceof VerdifaxError && /not JSON/.test(err.message));
});

// ── Account stop subject ───────────────────────────────────────────

test("E-hpar-17 (Node): stop scope '' is refused, as Python and R refuse it", () => {
  assert.throws(() => accountStopSubject({ action: "stop", keyId: 1, signoffs: "" }), VerdifaxError);
  assert.throws(() => accountStopSubject({ action: "stop", keyId: 1, webhooks: "" }), VerdifaxError);
  assert.equal(accountStopSubject({ action: "stop", keyId: 1 }), "stop key=1 signoffs=accept webhooks=continue reason_sha256=");
});

// ── HMAC reference and data use ────────────────────────────────────

test("E-hmac-04 (Node): non-ASCII is hashed as UTF-8 and a lone surrogate is refused", () => {
  const key = Buffer.alloc(32, "k");
  assert.equal(hmacSha256Reference(key, "é中"), "hmac-sha256:" + crypto.createHmac("sha256", key).update(Buffer.from("é中", "utf8")).digest("hex"));
  assert.throws(() => hmacSha256Reference(key, "x\ud800"), VerdifaxError);
});

test("E-hpar-22 (Node): data use categories are any list of codes", () => {
  assert.deepEqual(validateDataUse({ purpose: "claims.review", basis: "contract", categories: ["health"] }).categories, ["health"]);
});

// ── Capture environment ────────────────────────────────────────────

test("E-env-03 (Node): empty seeds give no random_seeds (null)", () => {
  const ctx = captureEnvironment({ declaredSeeds: {} });
  assert.equal(ctx.random_seeds ?? null, null);
  assert.equal(JSON.parse(JSON.stringify(ctx)).random_seeds ?? null, null);
});

test("E-hpar-23 (Node): seeds with mixed-case and non-ASCII names come out in byte order", () => {
  const ctx = captureEnvironment({ declaredSeeds: { b: 1, "é": 4, B: 2, a: 3 } });
  assert.deepEqual(ctx.random_seeds, ["B=2", "a=3", "b=1", "é=4"]);
});

// ── Keys and signing parity sides that hold ────────────────────────

test("E-hpar-01 (Node): signing and approver keys are 32 bytes only, as in Python and R", () => {
  assert.throws(() => signRequest(new Uint8Array(64).fill(1), BODY), VerdifaxError);
  assert.throws(() => approverKeyProof(new Uint8Array(64).fill(1)), VerdifaxError);
});

test("E-hpar-19 (Node): Node signs its own sent text, < > & raw", () => {
  const { privateKey } = generateRequestKeyPair();
  assert.ok(signRequestV2(privateKey, { ...BODY, payload: "<&>" }).signed_request.includes('"payload":"<&>"'));
});
