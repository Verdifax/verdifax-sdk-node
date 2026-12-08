// Case list group e_sdk, part m1: SDK methods for execute, batch,
// verify-determinism, the job helper, and runs and records. Each test is
// named after its case ID and checks the "Right answer" column of
// business-records/case-list/E-sdks-connector-cli.md. Servers listen on
// 127.0.0.1 only; nothing leaves this machine.
import { test } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { readFileSync } from "node:fs";

import {
  APIError,
  AuthError,
  NotFoundError,
  VerdifaxClient,
  VerdifaxError,
} from "../dist/index.mjs";
import { signedFields, verifiesV2 } from "./signed-body.mjs";

const VECTOR = JSON.parse(readFileSync(new URL("./sdk-signature-vector.json", import.meta.url), "utf8"));
const SEED = Buffer.from(VECTOR.seed_hex, "hex");
const PUBLIC_KEY = Buffer.from(VECTOR.public_key, "base64");
const P = "a".repeat(64);
const R = "b".repeat(64);
const IDS = { program_id: P, route_id: "r", registry_record_hash: R };
const ROW = { payload_text: "p", ...IDS };
const OK = { ok: true, run_id: 1, record_hash: "1".repeat(64), manifest: { ManifestHash: "9".repeat(64) } };

function esdkM1Serve(handler) {
  const seen = [];
  const server = http.createServer((req, res) => {
    let raw = "";
    req.on("data", (chunk) => (raw += chunk));
    req.on("end", () => {
      seen.push({ method: req.method, url: req.url, raw, body: raw ? JSON.parse(raw) : undefined });
      handler(req, res, seen);
    });
  });
  return new Promise((resolve) =>
    server.listen(0, "127.0.0.1", () => resolve({ server, seen, base: `http://127.0.0.1:${server.address().port}` })),
  );
}

function esdkM1Json(res, status, obj, headers = {}) {
  res.writeHead(status, { "Content-Type": "application/json", ...headers });
  res.end(typeof obj === "string" ? obj : JSON.stringify(obj));
}

/** Runs fn(client, seen) against a server that answers every request with
 *  answer(req, res, seen), then closes the server. */
async function esdkM1With(answer, fn, config = {}) {
  const s = await esdkM1Serve(answer);
  try {
    const client = new VerdifaxClient({ baseURL: s.base, apiKey: "k", retryBaseDelayMs: 0, ...config });
    await fn(client, s.seen);
    return s.seen;
  } finally {
    s.server.closeAllConnections();
    s.server.close();
  }
}

const answerOK = (req, res) => esdkM1Json(res, 200, OK);
const answerWith = (status, body, headers) => (req, res) => esdkM1Json(res, status, body, headers);

// E-exec-04
test("E-exec-04: a route_id of 256 printable characters, and one with dots, slashes and spaces, is sent unchanged", async () => {
  const routes = ["~".repeat(256), "a.b/c d.e/f g"];
  const seen = await esdkM1With(answerOK, async (c) => {
    for (const route_id of routes) await c.attest({ ...ROW, route_id });
    await assert.rejects(c.attest({ ...ROW, route_id: "a".repeat(257) }), VerdifaxError);
  });
  assert.deepEqual(seen.map((r) => r.body.route_id), routes);
});

// E-exec-10
test("E-exec-10: an empty payload with no payload_text is refused before sending", async () => {
  const seen = await esdkM1With(answerOK, async (c) => {
    await assert.rejects(c.attest({ ...IDS, payload: "" }), VerdifaxError);
    await assert.rejects(c.attest({ ...IDS, payload: Buffer.alloc(0) }), VerdifaxError);
    await assert.rejects(c.attest({ ...IDS, payload_text: "" }), VerdifaxError);
    await assert.rejects(c.execute({ ...IDS, payload_text: "" }), VerdifaxError);
    await assert.rejects(c.execute({ ...IDS, payload: "" }), VerdifaxError);
  });
  assert.equal(seen.length, 0);
});

// E-exec-14
test("E-exec-14: Node sends an empty ai_output_text as \"\" and signs it as the empty field", async () => {
  const unsigned = await esdkM1With(answerOK, (c) => c.execute({ ...ROW, ai_output_text: "" }));
  assert.equal(unsigned[0].body.ai_output_text, "");
  const signed = await esdkM1With(answerOK, (c) => c.execute({ ...ROW, ai_output_text: "" }), { signingKey: SEED });
  assert.equal(signedFields(signed[0].body).ai_output_text, "");
  assert.ok(verifiesV2(signed[0].body, PUBLIC_KEY));
});

// E-exec-17
test("E-exec-17: an empty attested_context is sent as attested false", async () => {
  const seen = await esdkM1With(answerOK, async (c) => {
    await c.attest({ ...ROW, attested_context: {} });
    await c.attest({ ...ROW, attested_context: { actor_id: "", model_name: "" } });
  });
  for (const r of seen) assert.equal(r.body.attested_context.attested, false);
});

// E-exec-18
test("E-exec-18: an attested_context key the server does not read is refused before sending", async () => {
  const seen = await esdkM1With(answerOK, async (c) => {
    await assert.rejects(c.attest({ ...ROW, attested_context: { actor_idd: "a" } }), VerdifaxError);
    await assert.rejects(c.execute({ ...ROW, attested_context: { actor_idd: "a" } }), VerdifaxError);
    await assert.rejects(c.executeBatch([{ ...ROW, attested_context: { actor_idd: "a" } }]), VerdifaxError);
  });
  assert.equal(seen.length, 0);
});

// E-exec-29
test("E-exec-29: job hash lists over the server's limits or holding a non-hex string are not checked on the client", async () => {
  const previous = Array.from({ length: 65 }, (_, i) => i.toString(16).padStart(64, "0"));
  const external = [...Array.from({ length: 17 }, (_, i) => i.toString(16).padStart(64, "0")), "not-hex"];
  const seen = await esdkM1With(answerOK, (c) =>
    c.attest({ ...ROW, job: { job_id: "j", step_id: "s", previous_record_hashes: previous, external_previous: external } }),
  );
  assert.equal(seen[0].body.job.previous_record_hashes.length, 65);
  assert.equal(seen[0].body.job.external_previous.length, 18);
  assert.ok(seen[0].body.job.external_previous.includes("not-hex"));
});

// E-exec-35
test("E-exec-35: Node sends mfa_satisfied false and session_age_seconds 0", async () => {
  const seen = await esdkM1With(answerOK, (c) =>
    c.attest({ ...ROW, attested_context: { actor_id: "u1" }, policy_context: { mfa_satisfied: false, session_age_seconds: 0 } }),
  );
  assert.equal(seen[0].body.policy_context.mfa_satisfied, false);
  assert.equal(seen[0].body.policy_context.session_age_seconds, 0);
});

// E-exec-38
test("E-exec-38: expected_policy_hash refused with 409 is an APIError with the signed text, never retried", async () => {
  let err;
  const seen = await esdkM1With(
    answerWith(409, { ok: false, error: "another policy is active" }),
    async (c) => {
      err = await c.attest({ ...ROW, expected_policy_hash: "c".repeat(64) }).catch((e) => e);
    },
    { signingKey: SEED, maxRetries: 3 },
  );
  assert.ok(err instanceof APIError);
  assert.equal(err.status, 409);
  assert.equal(err.signedRequest, seen[0].body.signed_request);
  assert.equal(seen.length, 1);
});

// E-exec-40
test("E-exec-40: an unsigned Node client forwards a caller-made version 1 request_signature unchanged", async () => {
  const sig = { version: "1", signature: "c2ln", signed_at: "2026-12-01T00:00:00Z", nonce: "n" };
  const seen = await esdkM1With(answerOK, (c) => c.execute({ ...ROW, request_signature: sig }));
  assert.deepEqual(seen[0].body.request_signature, sig);
});

// E-exec-41 (regression test: test/case-list-k.test.mjs "case E-exec-41: a caller's own signed_request is refused before sending")
test("E-exec-41: a caller's own signed_request is refused before sending, signed or not", async () => {
  for (const config of [{}, { signingKey: SEED }]) {
    const seen = await esdkM1With(answerOK, async (c) => {
      await assert.rejects(c.execute({ ...ROW, signed_request: "{}" }), VerdifaxError);
      await assert.rejects(c.executeBatch([{ ...ROW, signed_request: "{}" }]), VerdifaxError);
      await assert.rejects(c.verifyDeterminism({ ...ROW, signed_request: "{}" }), VerdifaxError);
      await assert.rejects(c.attest({ ...ROW, signed_request: "{}" }), VerdifaxError);
    }, config);
    assert.equal(seen.length, 0);
  }
});

// E-exec-44
test("E-exec-44: Node returns a 2xx answer with no manifest as it got it", async () => {
  let out;
  await esdkM1With(answerWith(200, { ok: true, run_id: 3 }), async (c) => {
    out = await c.execute(ROW);
  });
  assert.equal(out.ok, true);
  assert.equal(out.run_id, 3);
  assert.equal(out.manifest, undefined);
});

// E-exec-45
test("E-exec-45: a dropped connection on a signed POST /execute is not retried and the error has no signed text", async () => {
  let err;
  const seen = await esdkM1With(
    (req, res) => req.socket.destroy(),
    async (c) => {
      err = await c.execute(ROW).catch((e) => e);
    },
    { signingKey: SEED, maxRetries: 3 },
  );
  assert.ok(err instanceof VerdifaxError);
  assert.equal(err.signedRequest, undefined);
  assert.equal(seen.length, 1);
});

test("E-exec-45: a timeout on a signed POST /execute is not retried and the error has no signed text", async () => {
  let err;
  const seen = await esdkM1With(
    () => {},
    async (c) => {
      err = await c.execute(ROW).catch((e) => e);
    },
    { signingKey: SEED, maxRetries: 3, timeoutMs: 150 },
  );
  assert.ok(err instanceof VerdifaxError);
  assert.equal(err.signedRequest, undefined);
  assert.equal(seen.length, 1);
});

// E-exec-50
test("E-exec-50: a provider helper with an empty response is refused before sending", async () => {
  const seen = await esdkM1With(answerOK, async (c) => {
    await assert.rejects(c.attestClaudeResponse({ ...IDS, prompt: "p", response: "" }), VerdifaxError);
    await assert.rejects(c.attestOpenAIResponse({ ...IDS, prompt: "p", response: "" }), VerdifaxError);
  });
  assert.equal(seen.length, 0);
});

// E-exec-51
test("E-exec-51: a provider helper refuses a lone surrogate in the response or prompt", async () => {
  const seen = await esdkM1With(answerOK, async (c) => {
    await assert.rejects(c.attestClaudeResponse({ ...IDS, prompt: "p", response: "a\ud800b" }), VerdifaxError);
    await assert.rejects(c.attestOpenAIResponse({ ...IDS, prompt: "\udfff", response: "ok" }), VerdifaxError);
  });
  assert.equal(seen.length, 0);
});

// E-exec-53 (regression test: test/case-list-k.test.mjs "case E-exec-53: a provider helper refuses a prompt or response that is not text")
test("E-exec-53: a provider helper with prompt undefined is refused before sending", async () => {
  const seen = await esdkM1With(answerOK, async (c) => {
    await assert.rejects(c.attestClaudeResponse({ ...IDS, prompt: undefined, response: "ok" }), VerdifaxError);
    await assert.rejects(c.attestOpenAIResponse({ ...IDS, prompt: undefined, response: "ok" }), VerdifaxError);
  });
  assert.equal(seen.length, 0);
});

// E-batch-09
test("E-batch-09: a batch row refused by policy has ok false with its deny receipt, and the other row is sealed", async () => {
  const answer = {
    ok: true,
    total: 2,
    successful: 1,
    failed: 1,
    results: [
      { index: 0, ok: true, run_id: 1, manifest: { ManifestHash: P } },
      { index: 1, ok: false, run_id: 2, error: "policy denied", error_stage: "PEPG", deny_receipt: { fired_rule_id: "r1" } },
    ],
  };
  let out;
  await esdkM1With(answerWith(200, answer), async (c) => {
    out = await c.executeBatch([ROW, ROW]);
  });
  assert.equal(out.results[0].ok, true);
  assert.deepEqual(out.results[0].manifest, { ManifestHash: P });
  assert.equal(out.results[1].ok, false);
  assert.deepEqual(out.results[1].deny_receipt, { fired_rule_id: "r1" });
});

// E-batch-12
test("E-batch-12: a request_substance origin hash in a batch row is sent, not refused on the client", async () => {
  const row = { ...ROW, request_substance: { origin: { source_ip_hash: "d".repeat(64) } } };
  const seen = await esdkM1With(answerWith(200, { ok: true, results: [{ index: 0, ok: false, error: "origin" }] }), (c) => c.executeBatch([row]));
  assert.equal(seen[0].body.runs[0].request_substance.origin.source_ip_hash, "d".repeat(64));
});

// E-batch-16
test("E-batch-16: a whole batch answered non-2xx is an error with no signedRequest, never retried", async () => {
  for (const status of [500, 503]) {
    let err;
    const seen = await esdkM1With(
      answerWith(status, { ok: false, error: "boom" }),
      async (c) => {
        err = await c.executeBatch([ROW]).catch((e) => e);
      },
      { signingKey: SEED, maxRetries: 3 },
    );
    assert.ok(err instanceof APIError);
    assert.equal(err.signedRequest, undefined);
    assert.equal(seen.length, 1);
  }
  let err;
  const seen = await esdkM1With((req) => req.socket.destroy(), async (c) => {
    err = await c.executeBatch([ROW]).catch((e) => e);
  }, { maxRetries: 3 });
  assert.ok(err instanceof VerdifaxError);
  assert.equal(seen.length, 1);
});

// E-det-02
test("E-det-02: Node refuses a job block passed to verifyDeterminism before sending", async () => {
  const seen = await esdkM1With(answerOK, (c) =>
    assert.rejects(c.verifyDeterminism({ ...ROW, job: { job_id: "j", step_id: "s" } }), VerdifaxError),
  );
  assert.equal(seen.length, 0);
});

const REFUSED_BOTH = {
  ok: true,
  deterministic: true,
  first: { run_id: 1, manifest_hash: "c".repeat(64), duration_ms: 1, status: "pepg_deny", receipt: { fired_rule_id: "r1" } },
  second: { run_id: 2, manifest_hash: "c".repeat(64), duration_ms: 1, status: "pepg_deny", receipt: { fired_rule_id: "r1" } },
  diff: { differs: false, manifest_hash_differs: false, bundle_hash_differs: false },
};

// E-det-03
test("E-det-03: a replay refused on both sides is deterministic true with the receipts kept as sent", async () => {
  let out;
  await esdkM1With(answerWith(200, REFUSED_BOTH), async (c) => {
    out = await c.verifyDeterminism(ROW);
  });
  assert.equal(out.deterministic, true);
  assert.deepEqual(out.first.receipt, { fired_rule_id: "r1" });
  assert.deepEqual(out.second.receipt, { fired_rule_id: "r1" });
  assert.equal(out.second.status, "pepg_deny");
});

// E-det-04
test("E-det-04: a refused determinism check is an APIError with record_hash and the signed text, never retried", async () => {
  for (const [status, extra] of [[409, {}], [422, { error_stage: "PEPG" }]]) {
    let err;
    const seen = await esdkM1With(
      answerWith(status, { ok: false, error: "refused", record_hash: "", ...extra }),
      async (c) => {
        err = await c.verifyDeterminism(ROW).catch((e) => e);
      },
      { signingKey: SEED, maxRetries: 3 },
    );
    assert.ok(err instanceof APIError);
    assert.equal(err.status, status);
    assert.equal(err.signedRequest, seen[0].body.signed_request);
    assert.ok(!err.recordHash);
    assert.equal(seen.length, 1);
  }
});

// E-mjob-12
test("E-mjob-12: the same step id run twice overwrites the first's recorded hash", async () => {
  await esdkM1With(
    (req, res, seen) => esdkM1Json(res, 200, { ...OK, record_hash: String(seen.length).repeat(64) }),
    async (c) => {
      const job = c.job("j");
      await job.step("s", ROW);
      await job.step("s", { ...ROW, after: [] });
      assert.deepEqual(job.recordHashes, { s: "2".repeat(64) });
    },
  );
});

// E-runs-07
test("E-runs-07: an empty X-Verdifax-Allowed-Tools header gives an empty list", async () => {
  await esdkM1With(answerWith(200, {}, { "X-Verdifax-Allowed-Tools": "" }), async (c) => {
    assert.deepEqual(await c.getAllowedTools(), []);
  });
});

// E-runs-08
test("E-runs-08: getAllowedTools answered 401 or 403 is an error and the header is not read", async () => {
  await esdkM1With(answerWith(401, { error: "no" }, { "X-Verdifax-Allowed-Tools": "verify_record" }), (c) =>
    assert.rejects(c.getAllowedTools(), AuthError),
  );
  await esdkM1With(answerWith(403, { error: "no" }, { "X-Verdifax-Allowed-Tools": "verify_record" }), (c) =>
    assert.rejects(c.getAllowedTools(), (e) => e instanceof VerdifaxError && e.status === 403),
  );
});

// E-runs-11
test("E-runs-11: listRuns drops a limit of 0 or below, and sends 1.5 and 501", async () => {
  const seen = await esdkM1With(answerWith(200, { runs: [], total: 0 }), async (c) => {
    for (const limit of [0, -1, 1.5, 501]) await c.listRuns({ limit });
  });
  assert.deepEqual(seen.map((r) => new URL(r.url, "http://x").searchParams.get("limit")), [null, null, "1.5", "501"]);
});

// E-runs-13
test("E-runs-13: listRuns with no runs gives [] and total 0", async () => {
  // A new key's answer carries total 0 and may leave runs out. An answer
  // with no total gives null (E-mcp-par-15).
  await esdkM1With(answerWith(200, { ok: true, total: 0 }), async (c) => {
    const out = await c.listRuns();
    assert.deepEqual([...out.runs], []);
    assert.equal(out.total, 0);
  });
});

// E-runs-15
test("E-runs-15: searchRuns with no filters sends no query", async () => {
  const seen = await esdkM1With(answerWith(200, { runs: [] }), (c) => c.searchRuns());
  assert.equal(seen[0].url, "/runs/search");
});

// E-runs-16
test("E-runs-16: searchRuns with an unreadable value is a 400 APIError; with lenient it sends lenient=1", async () => {
  const seen = await esdkM1With(
    (req, res) => (req.url.includes("lenient=1") ? esdkM1Json(res, 200, { runs: [] }) : esdkM1Json(res, 400, { error: "bad status" })),
    async (c) => {
      await assert.rejects(c.searchRuns({ status: "bogus" }), (e) => e instanceof APIError && e.status === 400);
      await c.searchRuns({ status: "bogus", lenient: true });
    },
  );
  assert.ok(!seen[0].url.includes("lenient"));
  assert.ok(seen[1].url.includes("lenient=1"));
});

// E-runs-18
test("E-runs-18: getRun for another key's run is a NotFoundError", async () => {
  await esdkM1With(answerWith(404, { error: "run not found" }), (c) => assert.rejects(c.getRun(7), NotFoundError));
});

// E-runs-19
test("E-runs-19: getRun refuses 0, negative, 1.5, NaN, Infinity, a string and true before sending", async () => {
  const seen = await esdkM1With(answerOK, async (c) => {
    for (const id of [0, -1, 1.5, NaN, Infinity, "7", true]) {
      await assert.rejects(c.getRun(id), VerdifaxError);
      await assert.rejects(c.verifyRun(id), VerdifaxError);
    }
  });
  assert.equal(seen.length, 0);
});

// E-runs-20 (regression test: test/case-list-k.test.mjs "case E-runs-20: getRun(\"../account\") never reaches /account, and a share token cannot change the path")
test("E-runs-20: run id getters refuse NaN, 1.5 and strings, and getRun(\"../account\") sends nothing", async () => {
  const seen = await esdkM1With(answerOK, async (c) => {
    for (const id of ["../account", NaN, 1.5]) {
      for (const call of [
        (x) => c.getRun(x),
        (x) => c.verifyRun(x),
        (x) => c.getAttestation(x),
        (x) => c.getRunReport(x),
        (x) => c.getRunArtifacts(x),
        (x) => c.getPublicBundle(x),
        (x) => c.getPublicSignOff(x),
        (x) => c.downloadAuditPDF(x),
        (x) => c.listDeletionReceipts(x),
        (x) => c.getFailureReceipt(x),
      ]) {
        await assert.rejects(call(id), VerdifaxError);
      }
    }
  });
  assert.equal(seen.length, 0);
});

// E-runs-23
test("E-runs-23: verifyRun on a stage error run gives ok true, verified false, a reason and no recomputed hash", async () => {
  await esdkM1With(answerWith(200, { ok: true, verified: false, reason: "stage error" }), async (c) => {
    const out = await c.verifyRun(3);
    assert.equal(out.ok, true);
    assert.equal(out.verified, false);
    assert.ok(out.reason);
    assert.ok(!out.recomputed_hash);
  });
});

// E-runs-24
test("E-runs-24: verifyRun 404 is a NotFoundError", async () => {
  await esdkM1With(answerWith(404, { error: "run not found" }), (c) => assert.rejects(c.verifyRun(3), NotFoundError));
});

// E-runs-36
test("E-runs-36: the failure receipt of a run from before failure receipts is a NotFoundError", async () => {
  const seen = await esdkM1With(answerWith(404, { error: "no failure receipt" }), (c) =>
    assert.rejects(c.getFailureReceipt(4), NotFoundError),
  );
  assert.equal(seen[0].url, "/runs/4/failure-receipt");
});

// E-runs-41
test("E-runs-41: report.pdf with an unknown format and no fallback is a 400 APIError", async () => {
  const seen = await esdkM1With(answerWith(400, { error: "format must be brief, auditor, legal or comprehensive" }), (c) =>
    assert.rejects(c.downloadAuditPDF(5, "poster"), (e) => e instanceof APIError && e.status === 400),
  );
  assert.ok(!seen[0].url.includes("fallback"));
});

// E-runs-46 (regression test: test/case-list-k.test.mjs "case E-runs-46: the PDF downloads raise NotFoundError on 404 and AuthError on 401")
test("E-runs-46: the PDF downloads raise NotFoundError on 404 and AuthError on 401", async () => {
  await esdkM1With(answerWith(404, { error: "no" }), async (c) => {
    await assert.rejects(c.downloadAuditPDF(5), NotFoundError);
    await assert.rejects(c.downloadPublicAuditPDF("tok"), NotFoundError);
  });
  await esdkM1With(answerWith(401, { error: "no" }), async (c) => {
    await assert.rejects(c.downloadAuditPDF(5), AuthError);
    await assert.rejects(c.downloadPublicAuditPDF("tok"), AuthError);
  });
});

// E-runs-47
test("E-runs-47: an audit PDF answer that is not a PDF is returned as sent", async () => {
  for (const text of ["<html>sign in</html>", ""]) {
    await esdkM1With(
      (req, res) => {
        res.writeHead(200, { "Content-Type": "text/html" });
        res.end(text);
      },
      async (c) => {
        const out = await c.downloadAuditPDF(5);
        assert.equal(Buffer.from(out).toString("utf8"), text);
      },
    );
  }
});

// E-runs-51
test("E-runs-51: deletion receipts on a run with none give []", async () => {
  for (const body of [{ ok: true }, { ok: true, receipts: [] }]) {
    await esdkM1With(answerWith(200, body), async (c) => {
      assert.deepEqual([...(await c.listDeletionReceipts(6))], []);
    });
  }
});

// E-runs-53
test("E-runs-53: exportRuns and exportRunsCSV send job_id", async () => {
  const seen = await esdkM1With(
    (req, res) =>
      req.url.includes("format=csv")
        ? (res.writeHead(200, { "Content-Type": "text/csv", "X-Verdifax-Total": "0", "X-Verdifax-Truncated": "false" }), res.end("run_id\n"))
        : esdkM1Json(res, 200, { runs: [] }),
    async (c) => {
      await c.exportRuns({ job_id: "job-1" });
      await c.exportRunsCSV({ job_id: "job-1" });
    },
  );
  for (const r of seen) assert.equal(new URL(r.url, "http://x").searchParams.get("job_id"), "job-1");
});

// E-runs-54
test("E-runs-54: an export period holding more than 10,000 rows reports truncated true", async () => {
  await esdkM1With(answerWith(200, { total: 10001, returned: 10000, truncated: true, runs: [] }), async (c) => {
    assert.equal((await c.exportRuns()).truncated, true);
  });
});

// E-runs-55
test("E-runs-55: an export with a time the server cannot parse is a 400 APIError", async () => {
  const seen = await esdkM1With(answerWith(400, { error: "from: bad time" }), (c) =>
    assert.rejects(c.exportRuns({ from: "yesterday" }), (e) => e instanceof APIError && e.status === 400),
  );
  assert.equal(new URL(seen[0].url, "http://x").searchParams.get("from"), "yesterday");
});

// E-runs-58
test("E-runs-58: exportRunsCSV returns truncated true", async () => {
  await esdkM1With(
    (req, res) => {
      res.writeHead(200, { "Content-Type": "text/csv", "X-Verdifax-Total": "10001", "X-Verdifax-Truncated": "true" });
      res.end("run_id\n1\n");
    },
    async (c) => {
      const out = await c.exportRunsCSV();
      assert.equal(out.truncated, true);
      assert.equal(out.total, 10001);
    },
  );
});

// E-runs-59 (regression test: test/case-list-k.test.mjs "case E-runs-59: an X-Verdifax-Total that is not decimal digits is unreadable")
test("E-runs-59: an X-Verdifax-Total of 12abc, 1.5 or -5 is unreadable", async () => {
  for (const total of ["12abc", "1.5", "-5"]) {
    await esdkM1With(
      (req, res) => {
        res.writeHead(200, { "Content-Type": "text/csv", "X-Verdifax-Total": total, "X-Verdifax-Truncated": "false" });
        res.end("run_id\n");
      },
      (c) => assert.rejects(c.exportRunsCSV(), VerdifaxError),
    );
  }
});
