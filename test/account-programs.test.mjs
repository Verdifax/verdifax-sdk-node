// SDK 1.22.0: the account's own program list. The owner registers and
// revokes program records, each signed by the owner key's request key over
// the record's hash and sealed in the account's feed. The mock server
// listens on localhost only; nothing leaves this machine.
import { test } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import http from "node:http";

import { APIError, VerdifaxError, ValidationError, programRecordHash } from "../dist/index.mjs";
import { VerdifaxClient } from "../dist/index.mjs";
import { publicKeyObject } from "./signed-body.mjs";

const SEED = Buffer.alloc(32, 9);
const PUBLIC_KEY = crypto
  .createPublicKey(crypto.createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), SEED]), format: "der", type: "pkcs8" }))
  .export({ format: "der", type: "spki" })
  .subarray(-32);
const ACCOUNT = { ok: true, account_id: "account-7", id: 7 };
const PROGRAM_ID = "a".repeat(64);
const PROGRAM_HASH = "c".repeat(64);
// Computed with the orchestrator's registry.RecordHash (Go).
const VECTORS = [
  [[PROGRAM_ID, "1.0.0", PROGRAM_HASH, "NONE_DEVELOPMENT", ["route-signed"]], "3593636109f897d53d9b51174a4650731ba8014bb9f68151c728359edd0c463e"],
  [[PROGRAM_ID, "2.0.0-\u00e9", PROGRAM_HASH, "SEV_SNP_VM", ["route-z", "route-a"]], "46c3d950d6e644a537ea8c07f3e4eb88bb21c97333e532650bd668048aa225e3"],
];

/** The server's record hash, written out independently of the SDK. */
function writtenOut(programId, version, programHash, hardware, routes) {
  const sorted = [...routes].sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)));
  let text = "program.registry.v1.";
  for (const f of [programId, version, programHash, hardware, ...sorted]) text += `${Buffer.byteLength(f)}:${f}`;
  return crypto.createHash("sha256").update(text, "utf8").digest("hex");
}

function ownerVerifies(signature, change, subject) {
  const signed = ["verdifax.owner-change-signature.v1", "account-7", change, subject, signature.signed_at, signature.nonce].join("\0");
  return crypto.verify(null, Buffer.from(signed, "utf8"), publicKeyObject(PUBLIC_KEY), Buffer.from(signature.signature, "base64"));
}

async function withServer(answer, run, config = { signingKey: SEED }) {
  const seen = [];
  const server = http.createServer((req, res) => {
    let raw = "";
    req.setEncoding("utf8");
    req.on("data", (chunk) => (raw += chunk));
    req.on("end", () => {
      const body = raw ? JSON.parse(raw) : undefined;
      seen.push({ method: req.method, url: req.url, body });
      const { status = 200, json } = answer(req, body);
      res.statusCode = status;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify(json));
    });
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  try {
    const client = new VerdifaxClient({ baseURL: `http://127.0.0.1:${server.address().port}`, apiKey: "owner", retryBaseDelayMs: 1, ...config });
    return { seen, result: await run(client) };
  } finally {
    server.closeAllConnections();
    server.close();
  }
}

function sealed(body, action, value) {
  return { format: "verdifax.account-change.v1", action, decided_by: "owner", key_id: 0, value, owner_signature: { public_key: PUBLIC_KEY.toString("base64"), ...body.owner_signature } };
}

/** Seals what it is sent, or answers with a change it altered. */
function programServer({ already = false, tamper = "" } = {}) {
  return (req, body) => {
    if (req.method === "GET" && req.url === "/account") return { json: ACCOUNT };
    if (req.method === "GET" && req.url === "/account/programs") {
      return { json: { ok: true, count: 0, records: [], program_check: { value: "required", source: "default" } } };
    }
    if (req.url === "/account/programs") {
      const hash = writtenOut(body.program_id, body.program_version, body.program_hash, body.hardware_class, body.routes);
      const record = { ...body, owner_signature: undefined, record_hash: tamper === "hash" ? "f".repeat(64) : hash, status: "active" };
      const change = already ? null : sealed(body, "program.registered", tamper === "value" ? "e".repeat(64) : hash);
      return { json: { ok: true, record, account_change: change } };
    }
    if (req.url === "/account/programs/revoke") {
      const change = sealed(body, tamper === "action" ? "program.registered" : "program.revoked", body.record_hash);
      return { json: { ok: true, record_hash: body.record_hash, revoked: true, account_change: change } };
    }
    return { status: 404, json: { error: "not found" } };
  };
}

const RECORD = { programId: PROGRAM_ID, programVersion: "1.0.0", programHash: PROGRAM_HASH, hardwareClass: "SEV_SNP_VM", routes: ["route-b", "route-a"] };

test("programRecordHash is the server's", () => {
  for (const [fields, expected] of VECTORS) {
    assert.equal(programRecordHash(...fields), expected);
    assert.equal(writtenOut(...fields), expected);
  }
});

test("registerAccountProgram signs the record hash and checks the seal", async () => {
  const { seen, result } = await withServer(programServer(), (c) => c.registerAccountProgram(RECORD));
  const expected = writtenOut(PROGRAM_ID, "1.0.0", PROGRAM_HASH, "SEV_SNP_VM", ["route-a", "route-b"]);
  assert.equal(result.record.record_hash, expected);
  assert.deepEqual(seen.map((r) => `${r.method} ${r.url}`), ["GET /account", "POST /account/programs"]);
  assert.deepEqual(Object.keys(seen[1].body), ["program_id", "program_version", "program_hash", "hardware_class", "routes", "owner_signature"]);
  assert.ok(ownerVerifies(seen[1].body.owner_signature, "program.registered", expected));
});

test("registerAccountProgram returns the unchanged answer for the same record", async () => {
  const { result } = await withServer(programServer({ already: true }), (c) => c.registerAccountProgram(RECORD));
  assert.equal(result.account_change, null);
});

test("registerAccountProgram refuses an answer that differs", async () => {
  for (const tamper of ["hash", "value"]) {
    await withServer(programServer({ tamper }), async (c) => {
      await assert.rejects(c.registerAccountProgram(RECORD), (err) => err instanceof VerdifaxError);
    });
  }
});

test("registerAccountProgram refuses a bad record before sending", async () => {
  const bad = [
    { programId: "A".repeat(64) },
    { programHash: "c".repeat(63) },
    { programVersion: "" },
    { programVersion: "v".repeat(65) },
    { hardwareClass: "SGX" },
    { routes: [] },
    { routes: "route-a" },
    { routes: ["r", "r"] },
    { routes: ["r".repeat(201)] },
    { routes: Array.from({ length: 257 }, (_, i) => `r${i}`) },
  ];
  for (const over of bad) {
    const { seen } = await withServer(programServer(), async (c) => {
      await assert.rejects(c.registerAccountProgram({ ...RECORD, ...over }), (err) => err instanceof ValidationError, JSON.stringify(over));
    });
    assert.equal(seen.length, 0, JSON.stringify(over));
  }
  const { seen } = await withServer(programServer(), async (c) => {
    await assert.rejects(c.registerAccountProgram(RECORD), (err) => err instanceof ValidationError && /signingKey/.test(err.message));
  }, {});
  assert.equal(seen.length, 0);
});

test("revokeAccountProgram signs the record hash and checks the seal", async () => {
  const hash = "d".repeat(64);
  const { seen, result } = await withServer(programServer(), (c) => c.revokeAccountProgram(hash));
  assert.equal(result.revoked, true);
  assert.deepEqual(Object.keys(seen[1].body), ["record_hash", "owner_signature"]);
  assert.ok(ownerVerifies(seen[1].body.owner_signature, "program.revoked", hash));
  await withServer(programServer({ tamper: "action" }), async (c) => {
    await assert.rejects(c.revokeAccountProgram(hash), (err) => err instanceof VerdifaxError);
    await assert.rejects(c.revokeAccountProgram("nothex"), (err) => err instanceof ValidationError);
  });
});

test("listAccountPrograms reads the records and the check", async () => {
  const { result } = await withServer(programServer(), (c) => c.listAccountPrograms());
  assert.deepEqual(result.program_check, { value: "required", source: "default" });
});

test("a server refusal is an APIError", async () => {
  const refuse = (req) => (req.url === "/account" ? { json: ACCOUNT } : { status: 409, json: { error: "registered with a different record" } });
  await withServer(refuse, async (c) => {
    await assert.rejects(c.registerAccountProgram(RECORD), (err) => err instanceof APIError && err.status === 409);
  });
});

test("setAccountSetting signs setting.program_check with required and not_required", async () => {
  for (const value of ["required", "not_required"]) {
    const answer = (req) => (req.url === "/account" ? { json: ACCOUNT } : { json: { ok: true, setting: "program-check", value, account_change: null } });
    const { seen } = await withServer(answer, (c) => c.setAccountSetting("program-check", value));
    assert.equal(seen[1].url, "/account/settings/program-check");
    assert.ok(ownerVerifies(seen[1].body.owner_signature, "setting.program_check", value));
  }
  const { seen } = await withServer(programServer(), async (c) => {
    await assert.rejects(c.setAccountSetting("program-check", "blocked"), (err) => err instanceof ValidationError);
  });
  assert.equal(seen.length, 0);
});
