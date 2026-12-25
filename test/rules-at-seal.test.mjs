// SDK 1.23.0: a run.sealed feed entry may carry rules_at_seal, the account's
// rules in force when the run was sealed. Driven by the shared vector
// run-sealed-rules-at-seal-vector.json, copied unchanged from the server's
// internal/artifacts/testdata. The mock server listens on localhost only;
// nothing leaves this machine.
import { test } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { readFileSync } from "node:fs";

import { VerdifaxClient } from "../dist/index.mjs";

const VECTOR = JSON.parse(readFileSync(new URL("./run-sealed-rules-at-seal-vector.json", import.meta.url), "utf8"));

async function withServer(text, run) {
  const server = http.createServer((req, res) => {
    req.resume();
    req.on("end", () => {
      res.statusCode = 200;
      res.setHeader("Content-Type", "application/json");
      res.end(text);
    });
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  try {
    const client = new VerdifaxClient({ baseURL: `http://127.0.0.1:${server.address().port}`, apiKey: "k", retryBaseDelayMs: 1, maxRetries: 0 });
    return await run(client);
  } finally {
    server.closeAllConnections();
    server.close();
  }
}

test("a run.sealed feed entry with rules_at_seal comes back from getSignals as the server sent it, with program_record and without", async () => {
  const samples = VECTOR.records;
  assert.deepEqual(
    samples.map((s) => s.name),
    [
      "no rules_at_seal: the rules did not change while the run ran",
      "rules_at_seal without program_record, after every other optional field",
      "rules_at_seal with program_record revoked",
    ],
  );
  // The server's text of each entry, and of the page that holds them.
  const sent = samples.map((s) => JSON.stringify(s.record));
  const events = sent.map(
    (entry, i) =>
      `{"specversion":"1.0","id":"account-7/${i + 1}","type":"com.verdifax.run.sealed","data":{"form":"verdifax.signal.v1",` +
      `"kind":"run.sealed","account":"account-7","sequence":${i + 1},"entry":${entry}}}`,
  );
  const page = `{"ok":true,"events":[${events.join(",")}],"next_after":${events.length},"newest":${events.length}}`;

  const result = await withServer(page, (c) => c.getSignals({ after: 0 }));
  assert.equal(result.sealedJson, page);
  assert.equal(result.events.length, samples.length);
  result.events.forEach((event, i) => {
    assert.equal(event.data.kind, "run.sealed");
    assert.equal(event.data.entry.sealedJson, sent[i], samples[i].name);
    assert.deepEqual(event.data.entry, samples[i].record, samples[i].name);
  });

  const [unchanged, withoutProgramRecord, withProgramRecord] = result.events.map((e) => e.data.entry);
  assert.equal("rules_at_seal" in unchanged, false);
  assert.deepEqual(withoutProgramRecord.rules_at_seal, {
    hardware: { value: "required:aws-sev-snp", source: "account" },
    program_check: { value: "required", source: "default" },
  });
  assert.equal("program_record" in withoutProgramRecord.rules_at_seal, false);
  assert.deepEqual(withProgramRecord.rules_at_seal, {
    hardware: { value: "not_required", source: "default" },
    program_check: { value: "required", source: "account" },
    program_record: "revoked",
  });
  assert.equal(withProgramRecord.rules_at_seal.sealedJson, JSON.stringify(samples[2].record.rules_at_seal));
});

test("RunSealedRecord types the optional rules_at_seal, and RulesAtSeal is exported", () => {
  for (const file of ["../dist/index.d.ts", "../dist/index.d.mts"]) {
    const dts = readFileSync(new URL(file, import.meta.url), "utf8").replace(/\/\*\*[\s\S]*?\*\//g, "").replace(/\s+/g, " ");
    const record = /interface RunSealedRecord \{.*?run_sealed_hash: Hex64;/.exec(dts)?.[0] ?? "";
    assert.match(record, /setup_hash\?: Hex64; signoff_target\?: SealedTarget; rules_at_seal\?: RulesAtSeal; run_sealed_hash: Hex64;$/, file);
    assert.match(
      dts,
      /interface RulesAtSeal \{ hardware: HardwareRequirement; program_check: ProgramRequirement; program_record\?: "revoked"; \}/,
      file,
    );
    const exported = /export \{([^}]*)\}/.exec(dts)?.[1] ?? "";
    assert.match(exported, /type RulesAtSeal\b/, file);
    assert.match(exported, /type SealedTarget\b/, file);
  }
});
