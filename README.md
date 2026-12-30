# verdifax (Node.js / TypeScript SDK)

The official Node.js SDK for the [Verdifax](https://verdifax.com)
orchestrator REST API. TypeScript-native, ships dual CJS+ESM,
zero runtime dependencies (uses native `fetch` from Node 22+).

## Install

```bash
npm install verdifax
# or
yarn add verdifax
# or
pnpm add verdifax
```

Requires Node 22 or newer.

## Quickstart

On a trial key, register a request key first and give the client that key: see [Request signing](#request-signing). Without it, a trial key refuses the run.

```typescript
import { VerdifaxClient } from "verdifax";

const client = new VerdifaxClient({
  baseURL: "https://api.verdifax.com",
  apiKey: process.env.VERDIFAX_API_KEY!,
});

// Attest a decision through the pipeline.
const run = await client.execute({
  program_id: "1111111111111111111111111111111111111111111111111111111111111111",
  route_id: "demo-attestation",
  registry_record_hash: "2222222222222222222222222222222222222222222222222222222222222222",
  payload_text: "first attestation",
});

console.log(`Sealed run ${run.run_id}, manifest hash ${run.manifest.ManifestHash}`);

// Verify the seal recomputes correctly.
const v = await client.verifyRun(run.run_id);
if (v.verified) {
  console.log("✓ Manifest hash recomputes.");
}
```

## What this SDK covers

| Method | Endpoint | Auth |
| --- | --- | --- |
| `client.health()` | `GET /health` | none |
| `client.version()` | `GET /version` | none |
| `client.getOpenAPI()` | `GET /openapi.json` | none |
| `client.getStats()` | `GET /stats` | required |
| `client.execute(req)` | `POST /execute` | required |
| `client.attest(req)` | `POST /execute` | required |
| `client.attestClaudeResponse(args)` | `POST /execute` | required |
| `client.attestOpenAIResponse(args)` | `POST /execute` | required |
| `client.executeBatch(runs)` | `POST /execute/batch` | required |
| `client.verifyDeterminism(req)` | `POST /execute/verify-determinism` | required |
| `client.getRun(id)` | `GET /runs/{id}` | required |
| `client.verifyRun(id)` | `GET /runs/{id}/verify` | required |
| `client.listRuns(params)` | `GET /runs`. A value the server cannot read throws an `APIError` (400) unless `lenient: true`; `searchRuns`, `listAccountRuns` and `listAttestations` take `lenient` too | required |
| `client.searchRuns(params)` | `GET /runs/search` | required |
| `client.exportRuns(params)` | `GET /runs/export` | required |
| `client.exportRunsCSV(params)` | `GET /runs/export?format=csv` | required |
| `client.getRunArtifacts(id)` | `GET /runs/{id}/artifacts` | required |
| `client.getRunReport(id)` | `GET /runs/{id}/report` | required |
| `client.downloadAuditPDF(id, format, { aiOutputText, fallback })` | `GET /runs/{id}/report.pdf`, or `POST` with the AI's answer, printed when its SHA-256 is the sealed hash. An unknown format throws an `APIError` (400) unless `fallback: "comprehensive"` | required |
| `client.downloadPublicAuditPDF(token, format, { aiOutputText, fallback })` | `GET` or `POST /public/runs/{token}/report.pdf` | none |
| `client.getAllowToken(id)` | `GET /runs/{id}/allow-token` | required |
| `client.getDenyReceipt(id)` | `GET /runs/{id}/deny-receipt` | required |
| `client.getCCVHaltReceipt(id)` | `GET /runs/{id}/ccv-halt-receipt` | required |
| `client.getMACCHaltReceipt(id)` | `GET /runs/{id}/macc-halt-receipt` | required |
| `client.getAivpT4HaltReceipt(id)` | `GET /runs/{id}/aivp-t4-halt-receipt` | required |
| `client.getAttestationGapReceipt(id)` | `GET /runs/{id}/attestation-gap-receipt` | required |
| `client.getCESAuditRecord(id)` | `GET /runs/{id}/ces-audit-record` | required |
| `client.listDeletionReceipts(id)` | `GET /runs/{id}/deletion-receipts` | required |
| `client.listAttestations(params)` | `GET /attestations` | required |
| `client.getAttestation(id)` | `GET /attestations/{id}` | required |
| `client.getPublicBundle(id)` | `GET /runs/{id}/bundle.json` | none |
| `client.getPublicBundleByToken(token)` | `GET /public/runs/{token}/bundle.json` | none |
| `client.getPublicSignOff(id)` | `GET /runs/{id}/signoff.json`: the sign-off a published run's audit report prints, and its job's decision in force | none |
| `client.getPublicSignOffByToken(token)` | `GET /public/runs/{token}/signoff.json` | none |
| `client.dcaeVerify(bundle)` | `POST /dcae/verify` | none |
| `client.registerRequestKey()` | `POST /keys/request-key` | required |
| `client.rotateRequestKey(newSigningKey)` | `POST /keys/request-key` | required |
| `client.clearRequestKey()` | `DELETE /keys/request-key` | required |
| `client.uploadPolicy(document)` | `POST /policies` | required |
| `client.listPolicies()` | `GET /policies` | required |
| `client.getPolicy(documentHash)` | `GET /policies/{document_hash}` | required |
| `client.testPolicy({ inputs, document?, documentHash? })` | `POST /policies/test` | required |
| `client.getPolicyHistory()` | `GET /policies/history` | required |
| `client.createSummary(from, to)` | `POST /account/summaries`: a period summary for a board, sealed and on the public log | owner key |
| `client.listSummaries(limit?)` | `GET /account/summaries` | owner key |
| `client.getSummary(id)` | `GET /account/summaries/{id}` | owner key |
| `client.getSummaryHead(id)` | `GET /account/summaries/{id}/head` | owner key |
| `client.downloadSummaryReport(id)` | `GET /account/summaries/{id}/report.pdf` | owner key |
| `client.getResponseTimes(from, to, { target, pack })` | `GET /account/signoffs/response-times` | owner key |
| `client.activatePolicy(documentHash)` | `POST /policies/{document_hash}/activate` | required |
| `client.getAccount()` | `GET /account` | owner key |
| `client.createAccountKey(name, { expiresAt? })` | `POST /account/keys` | owner key |
| `client.listAccountKeys()` | `GET /account/keys` | owner key |
| `client.revokeAccountKey(id)` | `DELETE /account/keys/{id}` | owner key |
| `client.registerAccountRequestKey()` | `POST /account/request-key` | owner key |
| `client.rotateAccountRequestKey(newSigningKey)` | `POST /account/request-key`, approved by the current request key | owner key |
| `client.clearAccountRequestKey()` | `DELETE /account/request-key` | owner key |
| `client.listAccountRuns(params)` | `GET /account/runs` | owner key |
| `client.exportAccountRuns(params)` | `GET /account/runs/export` | owner key |
| `client.exportAccountRunsCSV(params)` | `GET /account/runs/export?format=csv` | owner key |
| `client.uploadAccountPolicy(document)` | `POST /account/policies` | owner key |
| `client.listAccountPolicies()` | `GET /account/policies` | owner key |
| `client.getAccountPolicy(documentHash)` | `GET /account/policies/{document_hash}` | owner key |
| `client.testAccountPolicy({ inputs, document?, documentHash? })` | `POST /account/policies/test` | owner key |
| `client.getAccountPolicyHistory()` | `GET /account/policies/history` | owner key |
| `client.activateAccountPolicy(documentHash)` | `POST /account/policies/{document_hash}/activate` | owner key |
| `client.setAccountSetting(setting, value, { accountId? })` | `PUT /account/settings/{setting}`, signed by the owner key's request key | owner key |
| `client.deleteRun(runId, recordHash, { accountId? })` | `POST /account/runs/{id}/delete`, signed by the owner key's request key | owner key |
| `client.registerApprover(name, approver)` | `POST /account/approvers` | owner key |
| `client.listApprovers()` | `GET /account/approvers` | owner key |
| `client.revokeApprover(id)` | `DELETE /account/approvers/{id}` | owner key |
| `client.getSignOffHistory()` | `GET /account/signoffs/history` | owner key |
| `client.getNewestSignOff({ asOwner? })` | `GET /signoffs/newest`, or `GET /account/signoffs/newest` with `asOwner` | required, or owner key |
| `client.signOff(target, decision, approverKey, { note?, asOwner? })` | `POST /signoffs`, or `POST /account/signoffs` with `asOwner` | required, or owner key |
| `client.getSignOffs(runId, { asOwner? })` | `GET /runs/{id}/signoffs`, or `GET /account/runs/{id}/signoffs` with `asOwner` | required, or owner key |
| `client.getSignals({ after?, limit?, wait?, asOwner? })` | `GET /signals`, or `GET /account/signals` with `asOwner` | feed key, or owner key |
| `client.followSignals({ after?, wait?, asOwner? })` | `GET /signals` page after page, or `GET /account/signals` with `asOwner` | feed key, or owner key |
| `client.createFeedKey(name, { expiresAt? })` | `POST /account/feed-keys` | owner key |
| `client.revokeFeedKey(id)` | `DELETE /account/feed-keys/{id}` | owner key |
| `client.createWebhook(url, { types?, accountId? })` | `POST /account/webhooks` | owner key, signed by its request key |
| `client.listWebhooks()` | `GET /account/webhooks` | owner key |
| `client.deleteWebhook(id, { accountId? })` | `DELETE /account/webhooks/{id}` | owner key, signed by its request key |
| `client.listWebhookDeliveries(id, { limit? })` | `GET /account/webhooks/{id}/deliveries` | owner key |
| `client.getFailureReceipt(id)` | `GET /runs/{id}/failure-receipt` | required |
| `client.adminCreateKey(name, { accountId? })` | `POST /admin/keys` | admin |
| `client.adminListKeys()` | `GET /admin/keys` | admin |
| `client.adminRevokeKey(id)` | `DELETE /admin/keys/{id}` | admin |
| `client.adminClearRequestKey(id)` | `DELETE /admin/keys/{id}/request-key` | admin |
| `client.adminCreateAccount(name, { tier?, expiresAt? })` | `POST /admin/accounts` | admin |
| `client.adminListAccounts()` | `GET /admin/accounts` | admin |
| `client.adminReplaceOwnerKey(accountId)` | `POST /admin/accounts/{id}/owner-key/replace` | admin |
| `client.adminDeleteRun(runId)` | `POST /admin/runs/{id}/delete` | admin |
| `client.adminErase(req)` | `POST /admin/erase` | admin |

`client.job(jobId)` returns a [job helper](#jobs) and makes no request until a step runs.

These functions make no request: `captureEnvironment`, `formatProviderPayload`, `signRequest`, `signRequestV2`, `requestKeyRegistrationBody`, `requestKeyChangeApproval`, `requestKeyChangePreimage`, `policyActivationApproval`, `policyActivationPreimage`, `ownerChangePreimage`, `signOffPreimage`, `approverKeyProof`, `verifyWebhook`, `webhookValue`, `signalEventHash`, `requestSignaturePreimage`, `requestSignaturePreimageV2`, `generateRequestKeyPair`, `validateHex64`, `validateJobName`, `validateRouteId`, `dseDispatchHash`, `dcaeClosureHash` and `cresReceiptHash`. `RUN_STATUSES` lists every run status the server uses, and `EXECUTE_FIELDS` lists every top-level key a run request may hold.

`getRunArtifacts`, `getPublicBundle` and `getPublicBundleByToken` return the exact JSON text the server sent, so you can save it and check it with `verdifax-verify`.

## Versioning

From 1.0, a breaking change needs a new major version. See [CHANGELOG.md](CHANGELOG.md) for what each release added.

## Settings

`new VerdifaxClient(config)` takes these options. `fromEnv()` reads the same settings from the environment. `fromEnv(overrides)` takes the same options as an object, and each one given beats its environment variable.

| Setting | Option | Environment variable | Default |
| --- | --- | --- | --- |
| Base URL | `baseURL` | `VERDIFAX_BASE_URL`, then `VERDIFAX_API_URL` | `https://api.verdifax.com` |
| API key | `apiKey` | `VERDIFAX_API_KEY` | none |
| Timeout | `timeoutMs` | `VERDIFAX_TIMEOUT_MS` | 90 seconds |
| User agent | `userAgent` | `VERDIFAX_USER_AGENT` | `verdifax-sdk-node/<version>` |
| Retries | `maxRetries` | `VERDIFAX_MAX_RETRIES` | 3 |
| First retry delay | `retryBaseDelayMs` | none | 200 ms |

GET, HEAD and OPTIONS requests are retried after a network failure (including one while the body is read) or an HTTP 429, 502, 503 or 504, with exponential backoff and full jitter. When the answer carries a `Retry-After` of whole seconds, the next try waits at least that long; a `Retry-After` over 60 seconds is not waited out, and the call throws that answer's error at once. POST is never retried. The timeout covers each answer, its body included.

## Batch runs

`executeBatch(runs)` sends up to 1,000 runs in one request and refuses more before sending anything. A row that fails comes back in `results` with `ok: false`, so the call does not throw for it.

```typescript
const batch = await client.executeBatch([
  { program_id, route_id, registry_record_hash, payload_text: "first" },
  { program_id, route_id, registry_record_hash, payload_text: "second" },
]);

for (const row of batch.results) {
  console.log(row.index, row.ok, row.ok ? row.run_id : row.error);
}
```

The client's timeout covers the whole batch, so raise `timeoutMs` for a large one. A batch is one POST and it is never retried. After a timeout the server may have run some or all of the rows, so list your runs before you send them again.

## Jobs

A job links several runs into one map: each step names the records it directly follows, so work can split into branches and join again. `client.job(jobId)` returns a helper that keeps the map for you.

```typescript
const job = client.job("loan-1042");
const run = { program_id, route_id, registry_record_hash };

await job.step("intake", { ...run, payload_text: "application received" });

// Two branches after one step.
await job.step("credit", { ...run, payload_text: "credit check", after: ["intake"] });
await job.step("income", { ...run, payload_text: "income check", after: ["intake"] });

// A final step joining them.
await job.step("decide", {
  ...run,
  payload_text: "decision",
  after: ["credit", "income"],
  final: true,
});

console.log(job.recordHashes); // step id to record hash
console.log(job.signedRequests); // step id to signed text, when the client signs
```

`job.step(stepId, options)` takes everything `attest` takes, plus `after`, `external_previous` and `final`, and returns what `attest` returns. `after` lists step ids in this job. Without it, a step follows the one run just before it through this helper, and the first step follows nothing. An `after` that names an unknown step throws a `VerdifaxError` before anything is sent.

A refused or halted step stays in the map, so a later step can follow it. `job.step` records its hash and signed text, then throws the same `APIError` that `attest` throws, with the hash in `err.recordHash`. A step whose run failed (a 422 that carries no stored deny, halt or attestation-gap receipt, whatever stage it names) is not recorded: the server gives the step back, so send it again under the same step id. A step the account's program check refused is recorded as any refused step is. From verifier v0.52.0's server release on, it may also be sent again under the same step id, as long as no other step follows it; `job.step` then records the later run under that step id, and `verdifax-verify --job` lists the refusal as a blocked attempt. From verifier v0.53.0's server release on, the server also seals the refusal's receipt hash in the later run's job block as `blocked_attempt_hash`, whether or not the later step named the refusal, so the refusal cannot be left out of the job: `verdifax-verify --job` fails a job folder that lacks it. Only the server states `blocked_attempt_hash`: the client refuses a job block that carries it, and the server refuses a request that sends it. Use the latest release of `verdifax-verify`: v0.52.0 and earlier refuse a record that carries `blocked_attempt_hash`, and v0.51.0 and earlier fail a job folder that holds a refusal beside its later run. A step that sealed nothing, such as a timeout or a 409, is not in the map and does not move the default `after`, so it can run again under the same id. To run branches at the same time, give each one its `after`. An empty `after` starts another root step.

A successful step records `record_hash`, or `manifest_hash` if the response has no `record_hash`. If it has neither, `job.step` throws a `VerdifaxError`, so the map never silently gets a gap. A mistyped option such as `afer` is refused before sending, so a typo cannot silently drop a link.

`execute`, `attest` and each row of `executeBatch` also take a `job` block directly: `{ job_id, step_id, previous_record_hashes, external_previous, final }`. Results carry `record_hash`. `job_id` and `step_id` are 1 to 128 letters, digits, `.`, `_`, `:` or `-`, and any other name is refused before sending. The SDK sorts both lists and removes repeats, and refuses unknown fields, a `final` that is not true or false, and hash lists that are not lists. A determinism check runs twice, so `verifyDeterminism` refuses a job.

The server refuses a step in a closed job, a step id already used in the job (except by a step the account's program check refused that no other step follows), and a final step that leaves a branch with no step after it. To check a whole job, save each record in one folder and run `verdifax-verify --job FOLDER`.

A job map covers what was sent. It cannot show a step that was never sent.

## Policies

A policy is your own set of rules that decides whether a run is allowed or refused, from the facts the run declares. You upload its exact text, test it on sample inputs, then activate it. Each change is one more link in a chain of changes on the public log.

```typescript
import { readFileSync, writeFileSync } from "node:fs";

// Upload the exact text. Nothing changes until it is activated.
const stored = await client.uploadPolicy(readFileSync("policy.json", "utf8"));

// See which rule would fire on sample inputs. This seals nothing.
const trial = await client.testPolicy({
  documentHash: stored.document_hash,
  inputs: { subject_type: "agent", verb: "approve-loan", object_type: "transaction", classification: "CONFIDENTIAL" },
});
console.log(trial.outcome, trial.fired_rule_id, trial.reason_code);

// Make it the policy in force. With a signingKey the request key signs the change.
const change = await client.activatePolicy(stored.document_hash);

// A run declares the facts the rules read, and can name the policy it expects.
await client.attest({
  program_id,
  route_id,
  registry_record_hash,
  payload_text: "approve loan 1042",
  attested_context: { actor_id: "agent:loan-bot" },
  policy_context: {
    actor_type: "agent",
    mfa_satisfied: true,
    object_type: "transaction",
    object_id: "loan-1042",
    classification: "CONFIDENTIAL",
  },
  expected_policy_hash: change.policy_hash,
});

// Roll back by activating an earlier document.
await client.activatePolicy(earlierDocumentHash);

// Save the chain of changes and check it with verdifax-verify --policy-history policy-history.json.
writeFileSync("policy-history.json", (await client.getPolicyHistory()).sealedJson);
```

`uploadPolicy` sends the string it is given unchanged, because the server hashes the exact text, and it refuses anything that is not a string. `getPolicy` returns a stored document with its exact text. `testPolicy` takes exactly one of `document` and `documentHash`. `listPolicies` returns the documents, `chain_id`, the newest change as `newest_activation_hash` (64 zeros when there is none yet) and the document in force as `active_document_hash` (empty under the built-in policy).

`activatePolicy` reads `listPolicies` first and names the newest change as the one it follows. With the `signingKey` option it sends the request key's signature over the chain, the document and that change, which the server requires while a request key is registered. Rolling back is activating an earlier document: it is one more change, so the change it undoes stays on the record. An HTTP 409 means another change came first or the document is not yet effective. It throws the usual `APIError` and is not retried. `getPolicyHistory` returns the changes oldest first, in the form `verdifax-verify --policy-history FILE` reads.

`execute`, `attest`, each row of `executeBatch`, `verifyDeterminism`, `job.step` and the provider helpers take `policy_context` and `expected_policy_hash`. `policy_context` holds only `actor_type` (`agent`, `user`, `service` or `system`), `mfa_satisfied` (true or false), `session_age_seconds` (a whole number, not negative), `object_type` (`text`, `transaction`, `code`, `data`, `model` or `file`), `object_id` (at most 256 bytes), `classification` (`PUBLIC`, `INTERNAL`, `CONFIDENTIAL`, `RESTRICTED`, `TOP_SECRET` or `TS_SCI`) and `data_quality` (below). Any other key or value is refused before sending, because a misspelt key would be dropped and a rule on it would read its zero value. `actor_type`, `mfa_satisfied` and `session_age_seconds` describe the attested actor, so a run that sets one of them must also send `attested_context` with the actor, such as its `actor_id`. `expected_policy_hash` is 64 lowercase hex characters: when another policy is active the server refuses the run with HTTP 409. Both fields are inside `signed_request` on a signed client.

`policy_context.data_quality` is your declaration about the data the decision used: `source` (at most 200 bytes), `as_of` (a time such as `2026-11-11T09:00:00Z` or `2026-11-11T09:00:00+05:30`) and `checks`, up to 50, each a distinct `name` of at most 100 bytes and a `result` of `pass`, `fail` or `warn`. It needs no attested actor. It is sealed with the other values, a policy's `data_quality` condition can require and test it, and Verdifax judges none of it. A declaration the server would refuse is refused before sending.

`policy_context.data_use` (round 64) is your declaration of the data use the decision rests on, in your own short codes: `purpose` and `basis` (required), `categories` (up to 20, each once) and an optional `reference`. A code is a lowercase letter or digit, then up to 63 lowercase letters, digits, dots, underscores, colons or hyphens, so no space or `@` fits in one. The reference is only ever `hmac-sha256:` and 64 lowercase hex digits, a keyed digest you compute on your own machine with `hmacSha256Reference(key, id)` from an identifier such as a consent or contract number and a secret key of at least 32 bytes that you keep; the identifier itself is never sent. `validateDataUse` checks a declaration as the server does, and every run path calls it before sending. Verdifax seals the declaration as made, in the policy inputs and in its own `data_use` field of the record or receipt, a refusal before the rules ran included, and a rule's `data_use` condition can test it. Verdifax does not check the declaration and does not judge whether the use or the basis is right. Reading a record that carries it needs the verdifax-verify release that reads it, named in the verifier's release notes.

```typescript
import { hmacSha256Reference } from "verdifax";

const reference = hmacSha256Reference(referenceKey, "consent-48213"); // computed here; only the digest is sent
await client.attest({
  program_id, route_id, registry_record_hash,
  payload_text: "review claim 77",
  policy_context: { data_use: { purpose: "claims.review", basis: "contract", categories: ["claims"], reference } },
});
```

`attested_context` also takes `client_name` and `client_version` (round 64): the AI assistant's own declared name and version, as an MCP client gives them, each at most 128 characters of printable ASCII with no leading or trailing space. They are sealed as declared, not verified, and a policy's setup watch and `attested_setup` condition can read them.

Verdifax did not write, review or approve your policy. A pass means the rules ran, not that they are good rules.

A policy judges what you declared. It cannot show the declared facts are true.

A refusal stops the action only if your system waits for the answer.

## Accounts

An account is a company on Verdifax. Every API key belongs to one account for life. An account has an owner key, which manages the account: it creates and revokes the member keys, sets the account policy and reads the account's runs. The member keys are the keys that run things.

```typescript
import { readFileSync, writeFileSync } from "node:fs";
import { VerdifaxClient, generateRequestKeyPair } from "verdifax";

// Verdifax creates the account and its first owner key.
const admin = new VerdifaxClient({ apiKey: process.env.VERDIFAX_ADMIN_KEY! });
const { account, owner_key } = await admin.adminCreateAccount("Acme", { tier: "production" });
console.log(account.account_id, owner_key.secret); // the secret is shown once

// The owner registers a request key, which must sign every account policy change.
const { privateKey } = generateRequestKeyPair();
const owner = new VerdifaxClient({ apiKey: owner_key.secret, signingKey: privateKey });
await owner.registerAccountRequestKey();

// The owner creates member keys. Each one stays in the account for life.
const member = await owner.createAccountKey("loan-bot");
console.log(member.id, member.secret); // the secret is shown once

// The owner loads, tests and activates the account policy, signed by its request key.
const stored = await owner.uploadAccountPolicy(readFileSync("account-policy.json", "utf8"));
await owner.testAccountPolicy({ documentHash: stored.document_hash, inputs: { verb: "approve-loan" } });
await owner.activateAccountPolicy(stored.document_hash);

// The owner exports the runs of every key in the account, with the account policy and its changes.
const evidence = await owner.exportAccountRuns({ from: "2026-11-01T00:00:00Z", to: "2026-12-01T00:00:00Z" });
writeFileSync("account-runs.json", evidence.sealedJson);
```

An owner key cannot run anything. Every route that needs a key refuses it, apart from the `/account` routes, so give the member keys to the systems that run things.

The account number, such as `account-7`, is a label Verdifax assigned. It is not a verified company identity.

An account policy is the customer's own. Verdifax did not write, review or approve it. Every key in the account must pass the account policy on top of its own policy, and a run is admitted only when both allow it.

The account's view covers the runs its keys made through Verdifax. It does not cover runs made elsewhere.

`activateAccountPolicy` reads `listAccountPolicies` first, names the newest change as the one it follows and signs the change over the account's chain, `account-N`, with the same signature `activatePolicy` uses. The server refuses an unsigned account policy change, so `activateAccountPolicy` needs the `signingKey` option, set to the owner key's registered request key, and refuses before sending anything without it. It also refuses a `chain_id` that is not of the form `account-N`. The other account policy methods take and return what the matching key policy methods do. `getAccountPolicyHistory` returns the account's changes oldest first, in the form `verdifax-verify --policy-history FILE` reads.

`rotateAccountRequestKey(newSigningKey)` replaces the owner key's request key as `rotateRequestKey` does for a key's own: the new key proves itself, the current key, the client's `signingKey`, approves the change, and the client signs with the new key only after the server accepts it. A refusal, including an `APIError` (409) when another change replaced the request key first, leaves the client with its current key. The rotation is sealed in the account's signal feed as a `request_key.rotated` account change carrying the approval, so the owner key's request-key chain can be followed from its registration.

The owner sets two blocks on Verdifax with `setAccountSetting(setting, value)`. While `owner-replacement` is `blocked`, Verdifax cannot replace, revoke or start a replacement of the owner key, and from verifier v0.35.0's server release on it cannot clear the owner key's request key either. While `verdifax-deletion` is `blocked`, Verdifax cannot delete one of the account's records. `value` is `allowed` or `blocked`, and `getAccount` shows both as `owner_replacement` and `verdifax_deletion`. Each change is sealed in the account's signal feed as an `account.changed` event. Asking for the value already set changes nothing, and `account_change` is then null.

The `owner-reads` setting decides whether the owner key reads the account's records. While it is `allowed`, the owner key opens the record, receipts and reports of every run of the account, and the attestation receipts of every key of the account; it is `blocked` until the owner allows it, and the change is signed and sealed as the others are.

The `hardware` setting decides whether the account's runs must carry a verified hardware report, from verifier v0.48.0's server release on: `required` (a run whose report fails halts with no record, leaving only its sealed failure receipt), `not_required` (such a run seals without one, and its record says so) or `required:aws-sev-snp` (required, and only from that platform). An account that has not chosen follows the server: required on a server with a hardware agent, not required on one without. Each run's record discloses the requirement it ran under. A determinism check is the exception: it takes no hardware report, whatever the requirement, and its records disclose no hardware requirement. `getAccount()` shows the requirement as `hardware`, with its `value` and `source`. The change is signed as `setting.hardware` and sealed as the others are. `isHardwareSetting` checks a value before sending.

The `skip-gaps-after-clean-handoff` setting decides whether the account skips its restore gaps after a handoff that lost nothing, from verifier v0.49.0's server release on. After a restore from backup, every chain of the account gets a sealed restore gap naming the places it skips: that stays the default (`blocked`). With `allowed`, the account gets none when the machine that stopped did so in order and the restored database holds every place it had. `getAccount()` shows it as `skip_gaps_after_clean_handoff`. The change is signed as `setting.skip_gaps_after_clean_handoff` and sealed as the others are.

The `program-check` setting decides whether a run of the account must name a program its owner registered, from verifier v0.50.0's server release on: `required` (a run naming no active record of the account's own list is refused before transport, leaving only its sealed deny receipt) or `not_required` (a run takes its program as stated, and its record says so). From verifier v0.52.0's server release on, the refused run is a `run.refused` event in the feed, and its deny receipt has `fired_rule_id` `program_check` and a `decision_reason_code` such as `PROGRAM_NOT_REGISTERED` or `PROGRAM_REVOKED`. `attest` throws an `APIError` whose `errorStage` is `PROGRAM`, with the receipt's hash in `recordHash`. Before that release the refusal was sealed as a failure receipt at stage `program`. An account that has not chosen follows the server, and production's default is `required`. The owner registers a program with `registerAccountProgram({ programId, programVersion, programHash, hardwareClass, routes })` and sends the answer's `record.record_hash` as each run's `registry_record_hash`; `revokeAccountProgram(recordHash)` revokes it and `listAccountPrograms()` lists the records and the check. Each registration and revocation is signed by the owner key's request key over the record's hash (`programRecordHash`) and sealed in the account's signal feed. `getAccount()` shows the check as `program_check`, with its `value` and `source`.

`deleteRun(runId, recordHash)` deletes one of the account's records. `recordHash` is a completed run's `record_hash`, or a stopped run's receipt hash, and the server refuses a hash that is not this run's with an HTTP 409. A public record must be withdrawn first with `unpublishRun`. The record's tombstone, which names the exact record, stays in the signal feed as a `run.deleted` event.

```typescript
// signingKey is the owner key's registered request key, as in the example above.
const owner = new VerdifaxClient({ apiKey: process.env.VERDIFAX_OWNER_KEY!, signingKey: privateKey });
await owner.setAccountSetting("verdifax-deletion", "blocked");
await owner.setAccountSetting("owner-replacement", "blocked");
// recordHash is the record_hash that execute returned for run 42.
await owner.deleteRun(42, recordHash); // the owner's own deletions are never blocked
```

The owner key's request key signs each of these changes over `verdifax.owner-change-signature.v1`, the account's label, the change (`setting.owner_replacement`, `setting.verdifax_deletion` or `run.deleted`), its subject (the value, or `RUN_ID:RECORD_HASH`), the time and a fresh nonce, joined by zero bytes. The record seals the signature. Verdifax never holds the owner's request key, so it cannot make a signature with it, and `verdifax-verify --signals --owner-request-key` confirms every owner change in the feed was signed with the owner's key. The server refuses an unsigned owner change, so both methods need the `signingKey` option and refuse before sending anything without it. The label, `account-N`, is read from `getAccount` unless you pass `{ accountId: "account-N" }`. A setting or value outside the server's, a bad run id or a record hash that is not 64 lowercase hex characters is refused before sending. The record the server returns must seal what was sent, or the call throws `VerdifaxError`: for `setAccountSetting`, an `account_change` with the action and value sent, or `null` when the value was already set and nothing changed; for `deleteRun`, a `run_deletion` with the run and record hash sent; and in both, `decided_by` owner and an `owner_signature` whose `signature`, `signed_at` and `nonce` are the ones sent and whose `public_key` is the client's request key.

`adminReplaceOwnerKey(accountId)` starts the replacement of a lost owner key, on the owner's written request, by the account's number as `adminListAccounts` lists it in `id`. It seals the request in the account's feed and emails a one-time link, good for 72 hours, to the address on file. Its result never holds the link or a key: the new key is made when the owner opens the link. `adminDeleteRun(runId)` deletes a record as Verdifax's decision, sealed in the feed of the record's account. The server refuses either with an `APIError` (409) while the owner blocks it.

`exportAccountRuns` and `exportAccountRunsCSV` take the same period and `job_id` as `exportRuns` and check the CSV counts the same way. The JSON form also carries `account_id`, and `account_policy_documents` and `account_policy_history` once the account has loaded a policy. `listAccountRuns` pages like `listRuns`. `revokeAccountKey` revokes a member key, and a key in another account, or an owner key, throws `NotFoundError`. `adminCreateKey(name, { accountId })` puts a new customer key in an existing account, by its number.

### Account stop

The owner and Verdifax each hold a stop of their own on the account, and each lifts only its own (round 64). While any stop stands, every new run is refused with a sealed deny receipt (`fired_rule_id` `account_stop`, code `ACCOUNT_STOPPED`) and HTTP 422. Runs already in progress finish, and the stop's record counts them. No key is revoked or changed by a stop.

```typescript
// signingKey is the owner key's registered request key.
const owner = new VerdifaxClient({ apiKey: process.env.VERDIFAX_OWNER_KEY!, signingKey: privateKey });
await owner.stopAccount({ signoffs: "refuse", webhooks: "continue", reason: "incident 42" });
const state = await owner.getAccountStop(); // the stops standing, the verdifax-stop setting, runs in progress
await owner.resumeAccount(); // lifts the owner's stop named in GET /account/stop
await owner.setAccountSetting("verdifax-stop", "blocked"); // Verdifax can no longer stop the account
```

`stopAccount` sends the scope, `signoffs` (`accept`, the default, or `refuse` sign-offs on results already sealed) and `webhooks` (`continue`, the default, or `pause` deliveries), and an optional `reason` of at most 1000 bytes, of which only the SHA-256 is sealed. By default the owner key's request key signs it over the owner-change form with the change `account.stopped` and the subject `accountStopSubject` builds: the action, `key=` and the owner key's id, the scope, and `reason_sha256=`. The owner key's id is `keyId`, or the one owner key not revoked in `listAccountKeys`; the account's label is `accountId`, or `getAccount`'s. With `unsigned: true` no signature is sent, and the record seals the server's word that this key asked; a member key its owner granted `account_stop` stops only that way. `resumeAccount` is always signed (change `account.resumed`) and names the stop it lifts by its feed place, `liftsSequence`, read from `getAccountStop` when left out. The record each returns must seal what was sent, or the call throws `VerdifaxError`. `adminStopAccount(accountId)` and `adminResumeAccount(accountId)` place and lift Verdifax's own stop, sealed as `verdifax_admin`; the server refuses Verdifax's stop with an `APIError` (409) while the owner's `verdifax-stop` setting is `blocked`.

While a stop whose scope refuses sign-offs stands, `signOff` throws `SignOffRefusedError`, an `APIError` with status 409 whose `signoffRefusal` is the sealed refusal record (`verdifax.signoff-refusal.v1`, in the feed as `signoff.refused`) and whose `recordHash` is its hash. The client checks that the record names the sign-off it sent. A refused sign-off is not a sign-off.

### Tool allowlist

`createAccountKey(name, { allowedTools })` grants a new member key a tool allowlist (round 64): one or more distinct verdifax-mcp tool names, and `account_stop`, which lets the key place the owner's stop and never lift one. Owner powers and approver keys can never be granted, and a name outside the list is refused before sending. The server seals the list, sorted, in the key's `key.created` record and then refuses the key on every route outside the routes those tools call, apart from the key check (`GET /stats`) and the key's own request-key registration (`POST /keys/request-key`); the client checks the key it gets back carries that list. `getAllowedTools()` reads the key's own allowlist from the `X-Verdifax-Allowed-Tools` header of `GET /stats`, or returns `null` when the key has none.

### Board summary and response times

`createSummary(from, to)` asks the server to seal a period summary for a board (round 64): the figures the counting rules give over the account's feed from `from` to `to`, RFC 3339 times, up to a feed head on the public log, stated by Verdifax as `verdifax.period-summary.v1` and anchored as its own public-log entry. The answer is `{ id, reused, summary, head }`; `reused` is true when that period was already sealed over the same feed, and `head` is the feed-head statement the summary counted up to, as put on the public log. `listSummaries(limit)`, `getSummary(id)`, `getSummaryHead(id)` and `downloadSummaryReport(id)` read them back, the last as the PDF's bytes. `getSummaryHead(id)` serves the head also after later events reach the feed; save it beside the summary and give it to `verdifax-verify --summary --summary-head` when the feed page you check no longer ends with it. `getResponseTimes(from, to, { target, pack })` returns the response-time report, `verdifax.response-times.v1`: for each result of the period, the wait to its first sign-off, its first approval and the decision in force, public-log times first with the sealed record times beside, against the customer's own target where one applies; `pack: true` adds the feed it was counted from. A sign-off counted there shows that a registered approver key signed, not who reviewed. The SDK returns each document as the server sent it, with its exact text in `sealedJson`, and recounts nothing: `verdifax-verify` recounts every figure from the feed. None of it judges a result or a wait.

A policy may set a response target for a result's sign-off. When it asks, a `run.sealed` entry carries the target as `signoff_target` and a refused run's receipt context as `response_target` (a `SealedTarget`: `within`, `compare`, `notice`), and a `signoff.target_passed` event's entry, a `SignOffTargetPassedRecord`, states that no sign-off of the kind the target compares was on the public log by its deadline.

### Rule in force

`ruleInForce(document, policyHistory?)` names the policy change each decision in a record or receipt was made under. `document` is a record bundle, as `getRunArtifacts` returns it, or a receipt answer such as `getDenyReceipt` returns. Each decision gives `policy` (`account` or `key`), `activation_hash`, `policy_hash`, `fired_rule_id`, `outcome` and `found_by`. A refusal for missing fields sealed before round 64 names no change on its receipt; for it, pass `policyHistory`, the list `getPolicyHistory` or the account's history returns, and the helper takes the change in force at its `gap_clock`, compared to the nanosecond. With a history that holds the change, each decision also gives its `sequence`, `chain_id` and `activated_at`. It makes no request and checks nothing: `verdifax-verify` checks the history and the records.

## Sign-off

A sign-off is an approver's decision, approve or reject, on one exact result: a completed run's record, a refused or halted run's receipt, or a whole job by its final step. The approver signs it on their own machine with an approver key, and Verdifax links it to the account's previous sign-off and logs it on the public log.

```typescript
import { writeFileSync } from "node:fs";
import { VerdifaxClient, approverKeyProof, generateRequestKeyPair } from "verdifax";

// The approver creates a key on their own machine and keeps the private key.
const approverKey = generateRequestKeyPair().privateKey;
const proof = approverKeyProof(approverKey); // { public_key, proof }, safe to hand to the owner

// The account's owner registers the approver key.
const owner = new VerdifaxClient({ apiKey: process.env.VERDIFAX_OWNER_KEY! });
await owner.registerApprover("credit review", proof);

// Any key in the account submits the approver's signed decision on one exact result.
const member = new VerdifaxClient({ apiKey: process.env.VERDIFAX_API_KEY! });
const bundle = JSON.parse(await member.getRunArtifacts(1042));
const signOff = await member.signOff(
  { kind: "record", run_id: 1042, digest: bundle.bundle_anchor.anchored_digest },
  "approve",
  approverKey,
  { note: "Checked against the loan file." }, // only its SHA-256 is sent
);
console.log(signOff.sequence, signOff.signoff_hash);

// Save the run's sign-offs and check them with verdifax-verify --signoff signoffs.json.
writeFileSync("signoffs.json", (await member.getSignOffs(1042)).sealedJson);

// The owner saves the account's whole chain for verdifax-verify --signoff-history.
writeFileSync("signoff-history.json", (await owner.getSignOffHistory()).sealedJson);
```

An approver key is registered by the account's owner, and it is never a request key in the same account. The server refuses to register a key that is, so the key that requested a run cannot sign it off. `registerApprover` takes the approver's signing key, from which it makes the proof on this machine, or the `{ public_key, proof }` that `approverKeyProof` made on the approver's own machine, so the owner need not hold the approver's private key. It refuses a proof that does not verify before sending. `revokeApprover` revokes a key, and its earlier sign-offs stay on the record. `listApprovers` lists revoked keys too.

`signOff` reads `getNewestSignOff` first for the account's chain, `account-N`, and its newest sign-off, then signs over them, the target, the decision, the note's hash, the time and a fresh nonce. The approver's private key is never sent. The target's `digest` is what the result's public-log entry covers: for a record, the `bundle_anchor.anchored_digest` of the bundle `getRunArtifacts` returns; for a receipt, its hash; for a job, the final step's record digest, read the same way as a record's, with `job_id`. The note is hashed on your machine and only its SHA-256 is sent and signed: the note's text never reaches Verdifax, so keep it yourself. `signOff` refuses a bad target, decision, key or note before sending anything. It also checks that the record the server returns carries the signature, `approver_key`, `decision`, `previous_signoff_hash` and `target` that were sent, and throws `VerdifaxError` if not. An HTTP 409 means another sign-off came first or the target is not this account's result: it throws the usual `APIError` and is not retried.

With `asOwner: true`, `signOff`, `getNewestSignOff` and `getSignOffs` use the owner key's `/account` routes. `getSignOffs` returns a run's sign-offs oldest first, in the form `verdifax-verify --signoff FILE` reads: for a member key, a run it made; with `asOwner`, any run of the account. `getSignOffHistory` returns the account's whole chain, oldest first, in the form `verdifax-verify --signoff-history FILE` reads, ending with the chain's head statement (`SignOffHeadRecord`, `verdifax.signoff-head.v1`), anchored on the public log, from which the verifier reports the history complete as of that time (since v0.31.0), and `exportAccountRuns` carries the same chain as `signoffs`. The SDK returns `signoffs` as the server sent it, without checking it: check it with `verdifax-verify --signoff-history`.

A sign-off shows that the holder of a registered approver key signed that decision on that exact result, and that Verdifax logged it on the public log. It does not show that the review was careful, that the result is right, or who the person is. A key is not an identity.

A sign-off gates nothing on its own.

A later sign-off on the same result supersedes the earlier one, and nothing is deleted.

Verdifax did not review the result.

Since v0.22.0, the verifier reads sign-offs with `--signoff` and `--signoff-history`.

## Signal feed

The signal feed is every control signal Verdifax recorded for the account, in order: successful runs (`run.sealed`), refused, halted and failed runs, policy changes, sign-offs, approver keys registered and revoked, keys created and revoked, records made public or withdrawn (`run.published`, `run.unpublished`), changes to the account and its keys' terms (`account.changed`), deleted records (`run.deleted`), restore gaps (`chain.gap`) and interrupted entries (`chain.interrupted`). A key change may be `verdifax.key-change.v2`, which also seals who decided in `decided_by`: `owner` or `verdifax_admin`. Each request key of a key in a customer's account is sealed as an `account.changed` event when its holder registers it (`request_key.registered`), replaces it (`request_key.rotated`) or clears it (`request_key.cleared`, decided by `owner`); a rotation and a holder's clear carry `request_key_approval`, the replaced key's signature over the change, so `verdifax-verify` can follow each key's request-key chain. Each event is a CloudEvent that carries its sealed entry (or, for an event whose entry is a record that was deleted, such as a refused run's receipt event, that record's tombstone in place of the entry), its place in the feed and the hash of the event before it. The feed cannot show a signal Verdifax never recorded.

A feed key reads the feed and nothing else. The account's owner creates one with `createFeedKey` and revokes it with `revokeFeedKey`, and the owner key reads the same feed with `asOwner: true`.

```typescript
import { writeFileSync } from "node:fs";
import { SignalFeedError, VerdifaxClient } from "verdifax";

const owner = new VerdifaxClient({ apiKey: process.env.VERDIFAX_OWNER_KEY! });
const { secret } = await owner.createFeedKey("grc reader"); // shown this once

const feed = new VerdifaxClient({ apiKey: secret });
let after = 0; // the last sequence your system stored
let afterEventHash: string | undefined; // the event_hash stored with it
try {
  for await (const event of feed.followSignals({ after })) {
    console.log(event.data.sequence, event.type, event.data.reason ?? "");
    after = event.data.sequence;
    afterEventHash = event.data.event_hash;
  }
} catch (err) {
  if (!(err instanceof SignalFeedError)) throw err;
  after = err.lastSequence; // follow again from here and nothing is lost
  afterEventHash = err.afterEventHash; // the event_hash of event `after`, when known
}

// Save a page and check it with verdifax-verify --signals signals.json.
writeFileSync("signals.json", (await feed.getSignals({ limit: 500 })).sealedJson);
```

A page that reaches the feed's end carries the feed's head statement in `head` (`verdifax.feed-head.v1`): the feed's highest event (`sequence`) and that event's hash (`head_hash`), stated by Verdifax at `stated_at` and anchored on the public log. It is not an event. A saved page keeps it, and `verdifax-verify --signals` then says the feed is complete as of the log's time for that entry and fails a feed that ends below the head's event; without a head it says a later event may exist. `followSignals` never hands out the head as an event. The follower it returns keeps the newest head in `head`, undefined until one is kept, and passes each newer one to the `onHead` option. A head is kept only when its `sequence` is its page's `next_after` and its `head_hash` is the `event_hash` of the last event you finished, and only once you have moved past every event on that page, so it never states the feed beyond the events you handled. Before you finish an event in a follow, the last event's hash is the `afterEventHash` option: pass the `event_hash` you saved with event `after`, and a follower resuming at the feed's end keeps the head it is served; without it, no head is kept until you finish an event; a head on a page you stopped inside is not kept, and a head already kept, read again while the feed is idle, is not passed again.

```typescript
const follower = feed.followSignals({
  after,
  afterEventHash, // the event_hash you saved with event `after`, if any
  onHead: (head) => console.log("complete through", head.sequence, "as of", head.stated_at),
});
for await (const event of follower) {
  // store the event, then ask for the next
  after = event.data.sequence;
  afterEventHash = event.data.event_hash;
}
```

An event whose entry is a record that was deleted, the receipt event of a refused, halted or failed run, carries `entry: null` and the record's tombstone, a `RunDeletion`, in `data.deleted`. An event that is its own sealed record, such as `run.sealed`, keeps its entry. The tombstone names the record's public-log entries in `log_entries`, so the log still accounts for every entry once the record is gone, and the tombstone of a job step deleted since this server release carries the step's own `job_links` (`previous_record_hashes`, `external_previous` and `final`, and `blocked_attempt_hash` when the step was sent again after a program refusal), present even when empty, so the job stays checkable without the record. A tombstone written before carries none.

`followSignals` reads page after page and starts each read at the previous page's `next_after`, so it never skips an event, and it refuses a page that would skip or go back. When there is no new event, each read waits up to `wait` seconds (default 25) on the server. A failed read is retried like any GET. If it still fails, `followSignals` throws `SignalFeedError`, whose `lastSequence` is the last sequence it handed out, whose `afterEventHash` is that event's `event_hash` (or the `afterEventHash` the follow was given, before you finished an event; absent when there is neither) and whose `cause` is the error the read threw. Follow again with both, `after` and `afterEventHash`. It runs until you stop it with `break` or `return`. `getSignals` reads one page: `after` is the last sequence read (default 0), `limit` is 1 to 500 and `wait` is 0 to 25 seconds. The timeout of a signals call is at least its wait plus 30 seconds, whatever the client's `timeoutMs`. Bad options are refused before anything is sent.

`pendingSignOffs(events)` returns, in feed order, the run ids whose allowing policy rule requires a person's sign-off (their `run.sealed` event says `signoff_required`) and on which no approval is in force, read as `verdifax-verify` reads it: the latest sign-off on the run's whole job governs when there is one, and otherwise the latest sign-off on its record; a receipt sign-off does not count. Pass the feed from its start, or pages that include each run's sign-offs. A run whose deletion is in the events given, a `run.deleted` event for that run wherever it stands, is left out: its record is gone. A `run.sealed` or `run.deleted` entry that does not name a whole number above zero (a null entry, 0, a negative or fractional number, or a string) is refused with `VerdifaxError`; earlier releases accepted run 0, and the shared pending sign-offs vector holds all four SDKs to this. It makes no request.

The owner key subscribes an https address with `createWebhook(url, { types, accountId })`, at most ten per account, from a client whose `signingKey` is the owner key's request key. `types` are the kinds to deliver, each once; empty or left out takes every kind. The secret, `whsec_` and base64, is in the result this once.

From verifier v0.35.0's server release on, a webhook is added and removed only with its record in the account's feed: an `account.changed` event, `webhook.subscribed` or `webhook.deleted`, signed by the owner's request key over `webhookValue(url, types)`, which is `sha256=` and the SHA-256 of the address exactly as sent, then ` kinds=` and the kinds sorted and joined with commas, or `all`. The record never holds the address, which can carry a token, and Verdifax, which never holds the owner's request key, cannot add a destination for the account's events. Send the address exactly as the server stores it: the server refuses another form with HTTP 400 naming the stored one. `createWebhook` signs it; `deleteWebhook(id, { accountId })` reads the subscription from `listWebhooks()` and signs its value; both check the sealed record in the answer and throw `VerdifaxError` if it does not carry what was sent, and both refuse to send without the `signingKey` option. A new subscription receives its own record's event first, and a removed one is not sent the event that removes it. `verdifax-verify --signals` lists the subscriptions in place at the end of a feed read from its start. The shared vector `test/sdk-webhook-change-vector.json` fixes the value for all four SDKs.

Each delivery is signed under the Standard Webhooks scheme. Check it with `verifyWebhook` before you use it, passing the body exactly as received:

```typescript
import http from "node:http";
import { verifyWebhook } from "verdifax";

http
  .createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk) => chunks.push(chunk));
    req.on("end", () => {
      try {
        const event = verifyWebhook(req.headers, Buffer.concat(chunks), process.env.VERDIFAX_WEBHOOK_SECRET!);
        console.log(event.data.sequence, event.type);
        res.statusCode = 204;
      } catch (err) {
        console.error((err as Error).message); // names the check that failed, never the secret
        res.statusCode = 400;
      }
      res.end();
    });
  })
  .listen(8080);
```

`verifyWebhook` reads the `webhook-id`, `webhook-timestamp` and `webhook-signature` headers without regard to case. A header given twice with the same value is read once and two different values are refused, except `webhook-signature`, whose lines are joined with a space. The timestamp is whole seconds in ASCII digits, leading zeros allowed, and must fit a signed 64-bit integer. The base64 after `whsec_` may omit its padding. It refuses a timestamp more than `toleranceSeconds` (default 300) from `now` in either direction, accepts the delivery when any one `v1` signature matches, compares in constant time and returns the parsed CloudEvent. It throws `VerdifaxError` naming the check that failed, and never puts the secret in a message.

A webhook delivery is a copy: the pull feed and the public log are the record. A delivery can fail or arrive more than once, so store `data.sequence` and read the feed from the last one you stored. `listWebhookDeliveries(id, { limit })` shows each delivery's status and attempts, newest first. `deleteWebhook` ends a subscription, and its events stay in the feed.

`getFailureReceipt(runId)` returns a failed run's sealed failure receipt, in the form `verdifax-verify` reads. A run that failed before failure receipts were sealed has none, and the call throws `NotFoundError`.

`signalEventHash(kind, entryHash, { account, sequence, previousSignalHash })` recomputes an event's `event_hash`, the hash the next event names. It makes no request.

`verdifax-verify --signals FILE` checks a saved feed: each entry as its own kind, that the place each entry seals is the event's place, and that the numbers and links run without a gap.

### Round 64 feed kinds

The feed adds six kinds, each emitted only for an account that turned its feature on: `account.stopped` and `account.resumed` (an `AccountStopRecord`), `setup.changed` (a `SetupChangeRecord`: what the request declared and what Verdifax's AI review stated about itself, never which model ran), `review.due` (a `PolicyReviewDueRecord`), `signoff.target_passed` (a `SignOffTargetPassedRecord`) and `signoff.refused` (a `SignOffRefusalRecord`). A webhook may name them. When the policy in force watches the setup, `run.sealed` entries carry `setup_hash`, the run's setup fingerprint, and a refused run's receipt context carries it too when the watch counts refused runs (`include_refused`). The client reads any kind it does not know as the server sent it, and `pendingSignOffs` never counts a `signoff.refused` entry as a sign-off. Reading these records needs the verdifax-verify release that reads them, named in the verifier's release notes.

A `run.sealed` entry carries `rules_at_seal` (a `RulesAtSeal` on `RunSealedRecord`) only when the account's hardware requirement or program check changed, or the program record the run named was revoked, while the run was in flight. Its `hardware` and `program_check`, each a value and its source (`account`, `default` or `server`), state the rules in force when the run was sealed, its `program_record` is present only with the value `revoked`, and the run's own record still states the rules it started with. From verifier v0.52.0's server release on, the receipt of a refused, halted or failed run carries `rules_at_seal` the same way, in its `receipt_context`. `verdifax-verify` reads it on a `run.sealed` entry since v0.51.0 and on a receipt since v0.52.0; an earlier release fails a receipt, or a feed, that holds it.

## Exact records

Every object and list the SDK parses from the server's JSON answer carries `sealedJson`: its exact text as the server sent it. A method that returns part of an answer, such as the `activation` of a policy change or the `runs` of a run list, returns that part with its own `sealedJson`. Methods that return text, such as `getRunArtifacts` and the CSV exports, return it exactly. JavaScript rounds a number above 2^53, so a record parsed and written back with `JSON.stringify` could stop matching its hash; `sealedJson` keeps every field and every digit. Save `sealedJson` for `verdifax-verify`. It is read-only and not enumerable, so `JSON.stringify`, `Object.keys` and spreading never include it. `parseSealed(text)` reads text you hold, such as a saved file, the same way.

## Evidence export

`exportRuns` lists the runs the server holds for your key in a period, failures included, with up to 10,000 rows per export. `exportRunsCSV` returns the same rows as raw CSV text.

```typescript
const period = { from: "2026-11-01T00:00:00Z", to: "2026-12-01T00:00:00Z" };

const evidence = await client.exportRuns(period);
console.log(evidence.total, evidence.truncated, evidence.by_status);

const { csv, total, truncated } = await client.exportRunsCSV(period);
if (truncated) {
  console.log(`The CSV holds part of ${total} runs. Use a narrower period.`);
}
```

Pass `job_id` in the period to export one job. JSON rows also carry `anchor_source` (`bundle`, `receipt` or `none`), and `job_id` and `step_id` when the run is a job step.

The export states what the server stored, not a verdict. A call that never reached Verdifax cannot appear in it. Both forms say when a period holds more rows than the export returned: check `truncated`. `exportRunsCSV` reads `total` and `truncated` from the `X-Verdifax-Total` and `X-Verdifax-Truncated` response headers, and throws if the server does not send them. In the CSV, a `route_id` that a spreadsheet could read as a formula gets a leading `'`.

## Provider helpers

`attestClaudeResponse` and `attestOpenAIResponse` attest a prompt and response as one payload: canonical JSON, exactly `{"prompt":...,"provider":...,"response":...}` with sorted keys and no extra whitespace, UTF-8, with `provider` set to `anthropic` or `openai`. `formatProviderPayload` builds that text. Its `response` may also be a `Uint8Array`: UTF-8 bytes are carried as their text, and other bytes as `base64:` and their standard base64. All four Verdifax SDKs produce the same bytes. A helper call from an earlier version used a different payload, so it gave a different hash for the same text; records already stored are not touched.

```typescript
await client.attestClaudeResponse({
  program_id,
  route_id,
  registry_record_hash,
  prompt: "What is the boiling point of water?",
  response: "100 C at sea level.",
  govern: true,
});
```

Both helpers take the same optional `job` block as `attest` and return `record_hash` and `signed_request` the same way.

`govern` is false by default, which changes earlier behavior. Set `govern: true` to also send the response text as `ai_output_text` for the AIVP review, which runs on Anthropic in production. Without it, the AI output text is not sent for review.

## Optional execute fields

`execute`, `attest`, `executeBatch` and `verifyDeterminism` accept `attested_context`, `reproducibility_context`, `request_substance`, `authorization_chain`, `regulatory_scaffolding` and `causal_graph`. In a completed run's sealed record each is recorded as supplied, except the values the server observes itself (in `request_substance`, `latency.total_ms`, the authentication method and key, and the origin hashes it fills; in `regulatory_scaffolding`, empty data-residency regions it fills), and Verdifax does not check that what you declare is true. A refused or halted run's receipt holds none of these blocks, but its `receipt_context` seals the declared policy inputs (such as subject and object identifiers) when the policy names its author and its rules ran. The client derives `attested` and `declared` from the fields you provide. Leave out `request_substance.origin.source_ip_hash` and `user_agent_hash`: the server computes them. `execute`, `attest` and `verifyDeterminism` refuse them before sending, and a batch row that sets them fails in `results`.

The server refuses a field it does not define with an `APIError` (400) naming it. The client refuses it first, before sending: a run request for `execute`, `attest`, `verifyDeterminism`, `job.step` or a row of `executeBatch` with a top-level key outside `EXECUTE_FIELDS`, or an `attested_context` key outside `attested`, `actor_id`, `actor_role`, `authorization_policy`, `actor_signature`, `model_provider`, `model_name`, `model_version`, `model_temperature`, `prompt_hash`, `decision_kind`, `decision_result` and `decision_note`, throws a `VerdifaxError` naming the key. `attest` also refuses `request_signature` and `signed_request`, which it does not send. `attestClaudeResponse` and `attestOpenAIResponse` accept their own argument names and every name in `EXECUTE_FIELDS`, so a run request spread into the arguments keeps working, and refuse any other key the same way. Responses are not checked this way: a field a newer server adds is kept and does not throw.

`execute`, `attest` and `verifyDeterminism` check that `program_id` and `registry_record_hash` are 64 lowercase hex characters and that `route_id` is 1 to 256 printable ASCII characters.

## Environment capture

`captureEnvironment()` records the Node version, the platform, the packages under `node_modules`, the git commit and any seeds you declare. Pass the result as `reproducibility_context` on `execute`, `attest`, `executeBatch` or `verifyDeterminism`. Detection is best effort, and a value it cannot read is left out. The server records these values as given and does not check them.

## Determinism check

`verifyDeterminism(req)` runs one payload twice on the server and compares the manifest hashes. `deterministic` is true when both runs ended with the same status, completed, refused or halted, and sealed the same hash. Both runs are recorded, with the status `probe`, or `stage_error` for a replay that sealed nothing or whose record could not be anchored on the probe's in-process ledger.

## Authentication

Every authenticated endpoint expects the API key in the
`X-Verdifax-Key` header. The client injects it automatically when
the config carries `apiKey`.

Provision an API key via:

```bash
curl -X POST https://api.verdifax.com/admin/keys \
  -H "Content-Type: application/json" \
  -d '{"name": "node-sdk-prod"}'
```

The response carries the secret **once**, store it immediately.

## Error handling

The SDK throws typed errors so callers can `instanceof` to
discriminate:

```typescript
import { VerdifaxClient, AuthError, NotFoundError, APIError } from "verdifax";

try {
  await client.getRun(142);
} catch (err) {
  if (err instanceof NotFoundError) {
    // run doesn't exist (or belongs to a different key)
  } else if (err instanceof AuthError) {
    // missing or invalid API key
  } else if (err instanceof APIError) {
    // every other non-2xx, err.status carries the HTTP code
  }
}
```

Each of the three keeps the server's parsed JSON answer in `err.responseBody` when it was a JSON object. A bad argument is refused before anything is sent with `ValidationError`, a `VerdifaxError`.

## Request signing

A trial key, which is what a pilot receives, needs a request key: it seals nothing until one is registered. Its holder can then replace the request key but not clear it; only Verdifax can clear it, for a holder who lost it, after which the trial key again seals nothing until a new one is registered, and for a key in an account the clearing is sealed in that account's feed as an account change. On a production key, request signing is optional, and a client with no signing key sends the same requests as before.

You can register an Ed25519 public key on your API key, so that each run must also be signed with a private key that only you hold. The key pair is created on your machine, and Verdifax receives only the public key.

```typescript
import { writeFileSync } from "node:fs";
import { VerdifaxClient, generateRequestKeyPair } from "verdifax";

// Run once, then store privateKey as a secret.
const { privateKey } = generateRequestKeyPair();

const client = new VerdifaxClient({
  apiKey: process.env.VERDIFAX_API_KEY!,
  signingKey: privateKey, // the 32 raw bytes, as a Buffer or Uint8Array
});

await client.registerRequestKey(); // sends the public key with its proof

// execute, attest, attestClaudeResponse, attestOpenAIResponse, executeBatch
// and verifyDeterminism now sign.
const run = await client.execute({
  program_id: "1111111111111111111111111111111111111111111111111111111111111111",
  route_id: "demo-attestation",
  registry_record_hash: "2222222222222222222222222222222222222222222222222222222222222222",
  payload_text: "first signed attestation",
});

// The exact text that was signed. Keep it for verdifax-verify --request FILE.
writeFileSync("signed-request.json", run.signed_request!);

// The current key approves the change, and this client then signs with the new key.
await client.rotateRequestKey(generateRequestKeyPair().privateKey);

await client.clearRequestKey(); // stops requiring signatures, and this client stops signing
```

A signed call serializes the request once and signs that exact text, using signature version 2, so the signature covers the whole request. It sends `signed_request` and `request_signature` and nothing else, and a batch row has the same shape. The result carries the text as `signed_request`, on each row for a batch. A refused or halted run throws the usual `APIError`, with the text in `err.signedRequest`. It holds your payload, so it stays out of the error message and logging the error does not print it: read it by name.

For a key in a customer's account, each registration, rotation and clear is sealed in the account's signal feed as an `account.changed` event in the same transaction as the change, and the change is not made when it cannot be sealed. When another change replaced the request key first, the server refuses the registration, rotation or clear with an `APIError` (409), "the request key changed since this change was signed": read the key again and sign with the one in force.

Registering a key changes that API key for every client that uses it: the server then refuses a run without a valid signature, so every caller on the key needs the private key. An API key alone cannot replace or clear a registered key: `rotateRequestKey` and `clearRequestKey` send the current key's approval. After a successful `clearRequestKey` the client drops its signing key and sends unsigned requests, because the server refuses a signed run on an API key with no registered key. To sign again, create a client with a `signingKey` and register it. Each request carries the time and a fresh random nonce. The server refuses a repeated nonce and a time more than five minutes from its own clock.

In a batch each row carries its own signature and nonce, and the server checks them as it reaches that row. A row refused for its signature comes back in `results`, so a repeated batch returns HTTP 200 with failed rows, and a row reached more than five minutes after it was signed fails the same way. A determinism check uses one signature for the request, and repeating it returns HTTP 403.

A signature shows who requested the run, not that they accepted the outcome.

## Trust model

This SDK does NOT verify sealed
manifests or records on its own. Besides its HTTP calls, it signs
requests and owner changes and computes a few hashes and checks
(signal event hashes, webhook signatures and the section-0 helper hashes). For offline verification with no Verdifax
dependency, use the open-source [`verdifax-verify`](https://github.com/Verdifax/verdifax-verify)
CLI, at its latest release (signed binaries with SLSA provenance on its GitHub
Releases), which checks both audit bundles and deny or halt receipts.

## License

MIT, see [LICENSE](LICENSE).
