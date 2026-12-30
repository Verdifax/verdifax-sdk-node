# Changelog

## 1.24.0

- **A refusal that was sent again stays in its job.** From verifier v0.53.0's server release on, when a job step is sent again after the account's program check refused it, the server seals the refusal's receipt hash in the later run's job block as `blocked_attempt_hash`, whether or not the later step named the refusal. `verdifax-verify --job` then fails a job folder that lacks the refusal. `job.step` sends what it sent before.
- **Only the server states it.** A job block that carries `blocked_attempt_hash` is refused before anything is sent, with a message that says so, and the server refuses a request that sends it.
- **Deleted steps.** `DeletedJobLinks` has `blocked_attempt_hash`, which a deleted step's tombstone keeps.
- **Which verifier.** The README and the reference text now say to use the latest release of `verdifax-verify` where they named an older one as enough. v0.52.0 and earlier refuse a record that carries `blocked_attempt_hash`.
- The user agent is `verdifax-sdk-node/1.24.0`.

## 1.23.2

- **Version only.** Every call and every line of text is as in 1.23.1. The four SDKs move together, and the Go SDK's 1.23.2 corrects its package documentation.
- The user agent is `verdifax-sdk-node/1.23.2`.

## 1.23.1

- **Text only.** Every call behaves as in 1.23.0. This release corrects the README and the reference text for what the server does today.
- **Program check refusal.** A run the account's program check refuses is refused before transport, leaving only its sealed deny receipt: a `run.refused` event in the feed, whose deny receipt has `fired_rule_id` `program_check`. The text no longer says such a run leaves no record.
- **A refused step sent again.** A job step the program check refused may be sent again under the same step id while no other step follows it. `job.step` then records the later run under that step id, and `verdifax-verify --job` v0.52.0 and later lists the refusal as a blocked attempt.
- **Rules in force at the seal.** The receipt of a refused, halted or failed run may carry `rules_at_seal` too, under the same condition as a `run.sealed` entry, in its `receipt_context`.
- **Hardware requirement.** A determinism check takes no hardware report, whatever the requirement, and its records disclose no hardware requirement.
- **Program hardware class.** `SEV_SNP_VM` means the program runs only on a server that can make hardware reports; whether a run must carry a verified one is the account's hardware requirement. The text no longer says a run of such a program must carry one.
- The user agent is `verdifax-sdk-node/1.23.1`.

## 1.23.0

- **Rules at seal.** A `run.sealed` feed entry carries `rules_at_seal` only when the account's hardware requirement or program check changed, or the program record the run named was revoked, while the run was in flight. `RunSealedRecord` types it as the optional `rules_at_seal`, a `RulesAtSeal`: `hardware` (a `HardwareRequirement`) and `program_check` (a `ProgramRequirement`) are both present whenever the field is, each with `value` and `source` (`account`, `default` or `server`), and state the rules in force when the run was sealed; `program_record` is present only with the value `revoked`. The run's own record still states the rules it started with. `getSignals` returns the entry as the server sent it, with its exact text in `sealedJson`, as before. The shared vector `test/run-sealed-rules-at-seal-vector.json` is copied unchanged from the server's test data, and a test here reads it.
- The user agent is `verdifax-sdk-node/1.23.0`.

## 1.22.0

- **The account's own program list.** `registerAccountProgram({ programId, programVersion, programHash, hardwareClass, routes })` adds a program record to the account's list, `revokeAccountProgram(recordHash)` revokes one and `listAccountPrograms()` reads the list and the account's program check. The owner key's request key signs `program.registered` or `program.revoked` over the record's hash, which the client computes (`programRecordHash`, the server's `registry.RecordHash`) and checks against the server's answer.
- **Program-check setting.** `setAccountSetting("program-check", value)` takes `required` (a run must name an active record of its own account's list by its `registry_record_hash`, or it is refused before transport) or `not_required` (a run takes its program as stated, and its record says so). An account that has not chosen follows the server; production's default is `required`. `getAccount()` returns `program_check`, a `ProgramRequirement`. `AccountChangeAction` includes `setting.program_check`, `program.registered` and `program.revoked`; `verdifax-verify` v0.50.0 and later checks the requirement each record discloses.
- The user agent is `verdifax-sdk-node/1.22.0`.

## 1.21.0

- **Restore-gap setting.** `setAccountSetting("skip-gaps-after-clean-handoff", value)` sets whether the account skips its restore gaps after a handoff that lost nothing: the machine that stopped did so in order, and the restored database holds every place it had. `value` is `blocked` (the default: every chain gets its gap after every restore) or `allowed`. The owner key's request key signs `setting.skip_gaps_after_clean_handoff`, like the other settings.
- `getAccount()` returns `skip_gaps_after_clean_handoff`, `allowed` or `blocked`. `AccountChangeAction` includes `setting.skip_gaps_after_clean_handoff`; `verdifax-verify` v0.49.0 and later knows it.
- The user agent is `verdifax-sdk-node/1.21.0`.

## 1.20.0

- **Hardware setting.** `setAccountSetting("hardware", value)` sets whether the account's runs must carry a verified hardware report. `value` is `required` (a run whose hardware report fails halts with no record, leaving only its sealed failure receipt), `not_required` (such a run seals without one, and its record says so) or `required:aws-sev-snp` (required, and only from that platform). The owner key's request key signs `setting.hardware`, like the other settings. A value the server refuses is refused before sending; `isHardwareSetting` is the check, and `HARDWARE_PLATFORMS` lists the platforms.
- `getAccount()` returns `hardware`, a `HardwareRequirement`: `value` and `source` (`account` when the owner chose it, `default` when the owner has not, `server` when the server requires hardware for every run). `AccountChangeAction` includes `setting.hardware`.
- Each run's record discloses the requirement it ran under as `execution_record.hardware_requirement`; `verdifax-verify` v0.48.0 and later checks it.
- The user agent is `verdifax-sdk-node/1.20.0`.

## 1.19.1

- The client trims trailing slashes from the base URL with a loop instead of a regular expression, so a base URL ending in a long run of slashes costs one pass. The result is the same as in 1.19.0.
- The user agent is `verdifax-sdk-node/1.19.1`.

## 1.19.0

Retry-After is honored, inputs the SDK refuses before sending are checked by one rule in all four SDKs and throw their own error type, a failed job step is given back, and webhook headers are read the same way everywhere. Answers that are not what the server sends throw the SDK's own error.

- **Jobs.** `Job.step` records a step only when its run sealed a record, or its 422 carries a stored deny, halt or attestation-gap receipt (a receipt with a `run_id` above 0). A run that failed is not recorded: the server gives its job step back, so the next step follows the step before, and the failed step can be sent again under the same step id. `step` refuses `null` options.
- **Jobs.** A failed run at a decision stage (PEPG, CCV, MACC, AIVP_T4 or PEPG_ADMISSION) is no longer recorded as a job step, nor is a receipt the server could not store (`run_id` 0 or missing); `APIError.sealedReceipt` names the sealed receipt an error carries.
- **Retries.** A retryable answer (429, 502, 503 or 504 to GET, HEAD or OPTIONS) with a `Retry-After` of whole seconds is tried again no sooner than it says. Over 60 seconds, the answer is thrown at once as the usual `APIError`. Any other `Retry-After` form keeps the backoff.
- **Timeouts and bodies.** The timeout covers reading the body as well as the headers. A connection that drops while the body is read is the SDK's HTTP transport error, and a GET is retried.
- **Client settings.** A negative or NaN `retryBaseDelayMs`, and a `maxRetries` that is not a whole number, are refused when the client is built. `timeoutMs` 0 means the 90 second default, as in Go. An empty `baseURL` or `userAgent` means the default. Every trailing slash of the base URL is removed. `VERDIFAX_TIMEOUT_MS` and `VERDIFAX_MAX_RETRIES` must be whole numbers.
- **New: `fromEnv(overrides)`** takes a `ClientConfig` whose set fields beat the environment. `fromEnv()` reads the environment as before.
- **New error type and fields.** An input the SDK refuses before sending throws `ValidationError` (name `VerdifaxValidationError`), exported, a `VerdifaxError`, so code that catches `VerdifaxError` keeps working. Each check keeps its message; only the type is new. `APIError`, `AuthError`, `NotFoundError` and `SignOffRefusedError` carry `responseBody`, the error body, which is not printed when the error is logged. `APIError.errorStage` holds the answer's `error_stage`. An error's message is the body's `error`, then `message`, then `detail`.
- **Downloads.** `downloadAuditPDF` and `downloadSummaryReport` take the same path as every other GET: retried on 503, transport errors and timeouts wrapped, `NotFoundError` on 404 and `AuthError` on 401. The `downloadAuditPDF` call with `aiOutputText` is a POST and is still never retried. Both still return a Buffer.
- **Answers.** An empty 2xx answer on a route that answers JSON throws `VerdifaxError`. `executeBatch` throws unless the answer holds one result object per run, each at its own index. `getRunReport` and `adminErase` throw when the answer has no `report` or `deletion_receipt`, where they returned `undefined`. An `X-Verdifax-Total` that is not decimal digits is unreadable. A feed page with no `events` list is refused, and a feed head that is present gets the Python SDK's head checks. A summary head's chain must be `account-` and a whole number above zero.
- **Runs pages.** `listRuns`, `searchRuns` and `listAccountRuns` give `total: null` when a page carries no total; the type is `number | null`. The server always sends it, so real answers read as before.
- **Inputs refused before sending:** a run id or other path id that is not a whole number above zero (a `bigint` from 1 to 2^63-1 is accepted); a share token that is not a string, is empty, or is `.` or `..`; a caller's own `signed_request`; a request with both `payload` and `payload_text` on `execute`, `verifyDeterminism` and batch runs; a `govern` that is not a boolean; an empty policy document; a `newest_activation_hash` or other policy activation hash that is not 64 lowercase hex, and an empty `chain_id`; a provider helper's prompt that is not text. When an account CSV export has no count headers, the error now points to `exportAccountRuns`, not `exportRuns`.
- **Section 0 hashes.** `dseDispatchHash`, `dcaeClosureHash` and `cresReceiptHash` refuse a missing or non-text field, which was hashed as empty.
- **Signing.** `signRequest` and `signRequestV2` refuse a missing or empty `program_id`. A field holding a lone surrogate is refused, where it was signed as U+FFFD. A preimage field holding a zero byte is refused. `signOffPreimage` and `signalEventHash` make the R SDK's checks: 64 lowercase hex hashes, a run id and a sequence of 1 or more, a target kind of record, receipt or job with a `job_id` only on a job, a decision of approve or reject, and an account such as `account-7`.
- **Webhooks.** `verifyWebhook` reads a header given twice with the same value once, and refuses two different values. `webhook-signature` lines are still joined with a space. `webhook-timestamp` is ASCII digits, leading zeros allowed, up to 9223372036854775807, where it was at most 15 digits; it is still checked against the tolerance. A `whsec_` secret is still accepted with or without its base64 `=` padding. The four SDKs read webhooks by these rules. A Fetch `Headers` object joins repeated values itself, so it is read as one value.
- **New: `formatProviderPayload` takes bytes** as the response (a `Uint8Array` or `Buffer`): UTF-8 bytes are carried as their text, and other bytes as `base64:` and their standard base64, as in the Python SDK.
- `test/sdk-parity.json` notes where the four SDKs differ on purpose: the constructor's key from the environment, a call with no key, and how the timeout counts retries.
- The README says the owner-reads setting also opens attestation receipts, and the shared board summary vector is counted under counting rules v3.
- The user agent is `verdifax-sdk-node/1.19.0`.

## 1.18.0

The owner-reads setting.

- `setAccountSetting` takes `owner-reads`: while `allowed`, the owner key opens the record, receipts and reports of every run of its account; it is `blocked` until the owner allows it, so every account reads as it did. The change is signed by the owner key's request key over `setting.owner_reads` and sealed in the account's feed; `verdifax-verify` v0.40.0 reads it. `getAccount` reports it as `owner_reads`. Needs the server that accepts it.
- `AccountChangeAction` lists every action in the server's order again: `webhook.subscribed`, `webhook.deleted`, `setting.verdifax_stop` and `setting.owner_reads` join it. A newer action is still read as sent.
- The user agent is `verdifax-sdk-node/1.18.0`.

## 1.17.1

`verifyWebhook` removes a secret's trailing `=` padding in one pass from the end instead of with a regular expression, so the time it takes grows with the secret's length and never faster (GitHub code scanning, js/polynomial-redos). Every secret is accepted or refused exactly as in 1.17.0: the check before it already allowed at most two `=` characters, so no secret could reach the slow case.

- The user agent is `verdifax-sdk-node/1.17.1`.

## 1.17.0

Round 64: the data-use declaration, the declared client, the account stop, the tool allowlist, the new feed kinds, the board summary, response times and the rule in force. Each needs a server with its round 64 release setting on, and verdifax-verify v0.38.0 to read the records it makes.

- `policy_context.data_use` takes the customer's declaration of the data use a decision rests on: `purpose` and `basis` codes, up to 20 distinct `categories` codes and an optional `reference`, `hmac-sha256:` and 64 lowercase hex digits. `validateDataUse(value)` checks it as the server does, and every run path calls it before sending. `hmacSha256Reference(key, id)` computes the reference on the caller's machine from a key of at least 32 bytes, so the identifier is never sent. Verdifax seals the declaration as made and does not check it. The shared vector `sdk-data-use-vector.json` fixes both for the four SDKs and was checked against the server's code.
- `attested_context` takes `client_name` and `client_version`, the AI assistant's own declared name and version, each at most 128 characters of printable ASCII with no leading or trailing space, sealed as declared, not verified.
- The feed kinds add `account.stopped`, `account.resumed`, `setup.changed`, `review.due`, `signoff.target_passed` and `signoff.refused`, and a webhook may name them. New types: `AccountStopRecord`, `SetupChangeRecord`, `PolicyReviewDueRecord`, `SignOffRefusalRecord`; `RunSealedRecord` carries the optional `setup_hash`. A kind the client does not know is still read as sent, and `pendingSignOffs` never counts a refused sign-off.
- `stopAccount`, `resumeAccount` and `getAccountStop` place, lift and read the owner's stop at `POST /account/stop`, `POST /account/resume` and `GET /account/stop`; `adminStopAccount` and `adminResumeAccount` place and lift Verdifax's own. A stop is signed by the owner key's request key over the subject `accountStopSubject` builds, unless `unsigned: true`; a resume is always signed and names the stop it lifts. Each checks the sealed record against what was sent. `setAccountSetting` takes `verdifax-stop`. The shared vector `sdk-account-stop-vector.json` fixes the subjects and signatures.
- A sign-off refused during a stop whose scope refuses sign-offs throws `SignOffRefusedError`, an `APIError` (409) carrying the sealed `verdifax.signoff-refusal.v1` record in `signoffRefusal` and its hash in `recordHash`, after the client checks it names the sign-off sent. Every other 409 is thrown as before.
- `createAccountKey` takes `allowedTools`, a member key's tool allowlist, checked before sending and checked in the answer; `getAllowedTools()` reads a key's allowlist from the `X-Verdifax-Allowed-Tools` header of `GET /stats`, or `null` when it has none.
- `createSummary(from, to)`, `listSummaries(limit)`, `getSummary(id)` and `downloadSummaryReport(id)` seal and read a period summary for a board, `verdifax.period-summary.v1`, at `POST /account/summaries`, `GET /account/summaries`, `GET /account/summaries/{id}` and its `report.pdf`; `getResponseTimes(from, to, { target, pack })` reads the response-time report, `verdifax.response-times.v1`, at `GET /account/signoffs/response-times`. The client checks each document's form and returns it as sent, with its exact text in `sealedJson`; it never recounts a figure, which `verdifax-verify` does. The shared vector `sdk-board-summary-vector.json` holds answers the server's own code built.
- New types: `PeriodSummary`, `SummaryAnswer`, `SummaryList`, `ResponseTimesReport` with its results and aggregates, `SignOffTargetPassedRecord` for the `signoff.target_passed` entry, and `SealedTarget`, carried as `signoff_target` on `RunSealedRecord` and as `response_target` in a receipt context.
- `ruleInForce(document, policyHistory?)` names the policy change each decision in a record bundle or a receipt answer was made under, and, for a refusal for missing fields that names none, the change in force at its clock in the policy history given, compared to the nanosecond. It makes no request. The shared vector `sdk-rule-in-force-vector.json` fixes its answers for the four SDKs.
- The user agent is `verdifax-sdk-node/1.17.0`.

## 1.16.0

Webhook changes signed by the owner and sealed in the feed.

- From verifier v0.35.0's server release on, a webhook is added and removed only with its record in the account's feed: an `account.changed` event, `webhook.subscribed` or `webhook.deleted`, decided by the owner and signed by the owner key's request key over the webhook's value, `sha256=` and the SHA-256 of the address exactly as sent, then ` kinds=` and the kinds sorted and joined with commas, or `all`. The record never holds the address, which can carry a token, so Verdifax, which never holds the owner's request key, cannot add a destination for the account's events. The server refuses an address not sent in the form it stores, with a 400 naming that form.
- `createWebhook(url, { types, accountId })` and `deleteWebhook(id, { accountId })` sign the change with the `signingKey` option, the owner key's request key, and throw `VerdifaxError` before anything is sent without it. `deleteWebhook` reads the subscription from `listWebhooks()` and signs its value; an id the account holds no live webhook with throws before the removal is sent. Both check the record in the answer, now typed as `account_change` on `CreatedWebhook` and `WebhookDeletion`: it must carry the change, the value, `decided_by` owner and the signature sent, or they throw `VerdifaxError`. A webhook body is sent as the address, the kinds when named, then the owner's signature, the same in every SDK.
- `webhookValue(url, types)`, `WEBHOOK_SUBSCRIBED` and `WEBHOOK_DELETED` are exported; `webhookValue` makes no request. The shared vector `sdk-webhook-change-vector.json` fixes the value for the four SDKs, the server and the verifier, and a test here reads it.
- The owner-replacement setting's description now says that, from verifier v0.35.0's server release on, Verdifax also cannot clear the owner key's request key while the owner blocks owner-key replacement.
- The user agent is `verdifax-sdk-node/1.16.0`.

## 1.15.0

The feed head, and sealed request-key changes.

- A page of the signal feed that reaches the feed's end now carries the feed's head statement in `head`, a `FeedHead` (`verdifax.feed-head.v1`): the account, the feed's highest event (`sequence`), that event's hash (`head_hash`), `stated_at`, `head_statement_hash` and its public-log `anchor`. `getSignals` keeps it with its exact text in `sealedJson`, so a saved page carries it to `verdifax-verify --signals`, which then says the feed is complete as of the log's time for that entry.
- `followSignals` never hands out the head as an event. It returns a `SignalFollower`, whose `head` is the newest head kept, and the new `onHead` option is called with each newer head kept. A head is kept only when its `sequence` is its page's `next_after` and its `head_hash` is the `event_hash` of the last event the caller finished, and only once the caller has moved past every event on that page, so it never states the feed beyond the events the caller handled. Before the caller finishes an event in a follow, the last event's hash is the new `afterEventHash` option, the `event_hash` saved with event `after`, so a follower resuming at the feed's end keeps the head it is served; without it, no head is kept until the caller finishes an event. A head already kept, read again while the feed is idle, is not passed again.
- `RunDeletion` carries `log_entries`, the deleted record's public-log entries, and `job_links`, a `DeletedJobLinks`: a deleted job step's own `previous_record_hashes`, `external_previous` and `final`, present (even when empty) on the tombstone of a job step deleted since this server release and absent on one written before. `SignalEventData` carries `deleted`, the tombstone served in place of the entry of an event whose entry is a record that was deleted, the receipt event of a refused, halted or failed run, and its `entry` is typed as possibly null. An event that is its own sealed record, such as `run.sealed`, keeps its entry.
- The `account.changed` feed kind now also records each request key of a key in a customer's account: `request_key.registered` when the key's holder registers its first request key, `request_key.rotated` when it replaces it, and `request_key.cleared` decided by `owner` when it clears it. The value of a registered or rotated key is its base64 public key. A rotation and a holder's clear carry `request_key_approval`, a `RequestKeyApproval`: the replaced key's `public_key`, `signature`, `signed_at` and `nonce` over the change, the same approval `rotateRequestKey` and `clearRequestKey` already send. A clear by Verdifax carries none. `AccountChangeAction` lists every action in the server's order.
- `rotateAccountRequestKey(newSigningKey)` replaces the owner key's request key at `POST /account/request-key`, as `rotateRequestKey` does for a key's own: the new key's proof and the current key's approval are sent, and the client signs with the new key only after the server accepts it. A refusal leaves it with its current key.
- `SignalFeedError` carries `afterEventHash`, the `event_hash` of event `lastSequence`, or the `afterEventHash` the follow was given before the caller finished an event, and is absent when there is neither. A caller follows again with both values.
- `registerRequestKey`, `rotateRequestKey`, `clearRequestKey`, `registerAccountRequestKey`, `rotateAccountRequestKey` and `clearAccountRequestKey` pass on the server's HTTP 409, "the request key changed since this change was signed", as an `APIError` with status 409 and the server's message. After it, `rotateRequestKey`, `rotateAccountRequestKey` and `clearRequestKey` keep the client's current key.
- `pendingSignOffs` and the follow loop read the new account changes like any other event.
- `pendingSignOffs` now refuses, with `VerdifaxError`, a `run.sealed` or `run.deleted` entry that does not name a whole number above zero: a null entry, 0, a negative or fractional number, or a string. Earlier releases accepted run 0. The shared pending sign-offs vector holds all four SDKs to this.
- The user agent is `verdifax-sdk-node/1.15.0`.

## 1.14.0

The owner's blocks on Verdifax, run deletion, and owner-key replacement.

- `setAccountSetting(setting, value, { accountId })` sets one of the owner's blocks on Verdifax with `PUT /account/settings/{setting}`: `owner-replacement`, which while `blocked` stops Verdifax replacing the owner key, or `verdifax-deletion`, which while `blocked` stops Verdifax deleting a record. `value` is `allowed` or `blocked`. The owner key's request key signs the change over the account's label, read from `getAccount` unless `accountId` is given. Verdifax never holds the owner's request key, so it cannot make a signature with it, and `verdifax-verify --signals --owner-request-key` confirms every owner change in the feed was signed with the owner's key. Without the `signingKey` option it throws `VerdifaxError` before sending. A value already set changes nothing, and `account_change` is then null. Otherwise the change the server returns must seal the action and value sent, `decided_by` owner and the signature sent under the client's request key, or the call throws `VerdifaxError`.
- `deleteRun(runId, recordHash, { accountId })` deletes one of the account's records with `POST /account/runs/{id}/delete`, signed the same way over the run and its record hash. The tombstone the server returns must seal the run, the record hash, `decided_by` owner and the signature sent, or the call throws `VerdifaxError`. It stays in the signal feed as a `run.deleted` event. A public record must be withdrawn first with `unpublishRun`.
- `adminDeleteRun(runId)` deletes a record as Verdifax's decision, and `adminReplaceOwnerKey(accountId)` starts the replacement of a lost owner key, emailing a one-time link to the address on file. Its result never holds the link or a key. The server refuses both with an `APIError` (409) while the owner blocks them.
- `ownerChangePreimage` builds the bytes the owner key's request key signs for an owner change, `verdifax.owner-change-signature.v1`. It makes no request. The SDK signs them itself in `setAccountSetting` and `deleteRun`.
- `pendingSignOffs(events)` leaves out a run whose deletion is in the events given: a `run.deleted` event for that run, wherever it stands, removes it from the list.
- `getAccount()` and `adminListAccounts()` carry `owner_replacement` and `verdifax_deletion`, each `allowed` or `blocked`.
- The signal feed has two more kinds, `account.changed` (an `AccountChange`, `verdifax.account-change.v1`) and `run.deleted` (a `RunDeletion`, `verdifax.run-deletion.v1`), and `createWebhook` accepts both. A key change may now be `verdifax.key-change.v2`, which also seals who decided in `decided_by`.
- The server now refuses a field it does not define in a run request with an `APIError` (400) naming it. Every body the SDK sends holds only fields the server defines, and a test checks it on every run path, signed and unsigned.
- The user agent is `verdifax-sdk-node/1.14.0`.

## 1.13.0

Sign-off read as the verifier reads it, and the sign-off history's head statement.

- `pendingSignOffs(events)` reads the decision in force as `verdifax-verify` does: the latest job sign-off on a run governs when there is one, and otherwise the latest record sign-off. A run approved by a sign-off on its whole job is no longer listed, and one whose job was rejected is, even when the step carries its own approval.
- `getPublicSignOff` and `getPublicSignOffByToken`: `decision_in_force` names the kind of sign-off in force (`signed_as`), its place (`sequence`) and time (`signed_at`) and, when the job's decision governs, the result's own latest decision (`own_decision`). It is null for a step whose job's sign-offs could not be read.
- `getSignOffHistory()` ends with the chain's head statement, `SignOffHeadRecord` (`verdifax.signoff-head.v1`), anchored on the public log. `verdifax-verify --signoff-history` reports the history complete as of that entry's time, and requires the head when a rule requires a person's sign-off, since v0.31.0.
- The server now refuses a request that gives a query value more than once with an `APIError` (400). The SDK gives each value once.
- The user agent is `verdifax-sdk-node/1.13.0`.

## 1.12.0

Data-quality declarations, pending sign-offs, public sign-offs, and requests read strictly.

- `policy_context` takes `data_quality`: where the data came from (`source`), the time it describes (`as_of`, read as strictly as the server reads it) and the checks you ran on it (`checks`, each a `name` and a `result` of `pass`, `fail` or `warn`). It is sealed with the other policy values, and a policy's `data_quality` condition can require and test it. Verdifax judges none of it. The SDK checks it before sending, with the shared data-quality vector every SDK and the server test.
- `pendingSignOffs(events)` lists, in feed order, the runs whose allowing rule requires a person's sign-off and on which no approval is in force. It makes no request.
- `getPublicSignOff(id)` and `getPublicSignOffByToken(token)` read the sign-off a published run's audit report prints, and for a step of a job, the job's decision in force. No API key needed. Types `PublicSignOff`, `PublicJobSignOff` and `PublicSignOffAnswer`.
- `downloadAuditPDF` and `downloadPublicAuditPDF` take `{ fallback: "comprehensive" }`. The server now refuses a report format it does not know with an `APIError` (400); the fallback asks for the comprehensive report instead.
- `listRuns`, `searchRuns`, `listAccountRuns` and `listAttestations` take `lenient`. The server now refuses a value it cannot read, such as a date in `searchRuns`, with an `APIError` (400); `lenient: true` asks it to ignore or replace the value instead.
- The user agent is `verdifax-sdk-node/1.12.0`.

## 1.11.0

Interrupted sign-offs and policy changes, exact records, and time limits.

- The signal feed carries a new kind, `chain.interrupted` (`ChainInterruptedRecord`): a sign-off or policy change whose public-log entry was never confirmed has its place closed by a sealed, anchored record naming the entry it would have made. `verdifax-verify --signals`, `--signoff-history` and `--policy-history` accept a skipped place through one since v0.29.0. `getSignOffHistory`, `getPolicyHistory` and `getAccountPolicyHistory` return lists that may hold restore gaps and interrupted records in place.
- Every object and list the SDK parses from the server's JSON answer carries `sealedJson`, its exact text as the server sent it, read-only and never written by `JSON.stringify`. JavaScript rounds a number above 2^53, so save `sealedJson` for `verdifax-verify`; the README's examples do. `parseSealed(text)` reads text you hold the same way, and the types `Sealed` and `SealedList` describe it.
- Each test has a 60-second limit, and every CI job has its own time limit.

## 1.10.0

Successful runs in the feed, restore gaps, a required AI review, reports that print the AI's answer, and the account's time zone.

- The signal feed carries two new kinds: `run.sealed` (`RunSealedRecord`), a successful run's record naming the run and the exact record it sealed, and `chain.gap` (`RestoreGapRecord`), a restore gap that names the places a chain skips after a restore from backup. `verdifax-verify --signals` reads both since v0.28.0. `getSignOffHistory` returns `(SignOffRecord | RestoreGapRecord)[]`.
- `testPolicy` and `testAccountPolicy` take `aiOutputDeclared: true` to test a policy whose `ai_review` sets `"required": true`: the server refuses, with reason `ai_review_required`, a step under the requirement that declares no AI output.
- `downloadAuditPDF(id, format, { aiOutputText })` sends the AI's exact answer, and the report prints it on its first page, marked as supplied, only when its SHA-256 is the hash the record seals; other text throws an `APIError` (422) with the server's reason. `downloadPublicAuditPDF(token, format, { aiOutputText })` reads a published record's audit PDF with no key. Options type `AuditPDFOptions`.
- `setAccountTimeZone(timeZone)` (owner key) sets the second time zone the account's audit PDFs show beside UTC: an IANA zone, `"none"` for UTC alone, or `""` for the server region's zone (`AccountTimeZone`).

## 1.9.0

The AI review says what it found, and the trace that proves it comes back to you.

- When an account's AI review runs on a step's AI output, the record seals what it found: the review setup (prompt and model), the SHA-256 of the trace it checked, the checker, what the account policy chose a contradiction finding does (`halt` or `record`), the outcome (`clean`, `halted` or `recorded`) and the finding (two trace nodes and the opposing terms). Verdifax returns the trace once and does not store it; keep it to re-run the check with `verdifax-verify --aivp-trace` (or `--aivp-traces` for a job), since v0.27.0.
- `ExecuteResponse.aivp_trace_text` and each batch row's `aivp_trace_text` hold the trace of a released run; `APIError.aivpTraceText` holds it for a run the review halted. `manifest.AivpReview` (types `AivpReview`, `AivpFinding`) is the sealed review.

## 1.8.0

A publication says who decided.

- A run publication is now `verdifax.run-publication.v2` and seals who decided: `owner`, the account's owner key, or `verdifax_admin`, a Verdifax admin key, which can withdraw any public record and publish only records it made itself. Every change to a record's public state, Verdifax's included, is now sealed in the feed of the record's account. `RunPublication.decided_by` carries it. Publications sealed before v2 are v1, carry no `decided_by`, and were the owner's. `verdifax-verify --signals` reads v2 since v0.26.0.

## 1.7.0

A published stopped run is served as its sealed receipt.

- `PublicationResult` has `public_receipt_url`, the address of a stopped run's receipt while it is public, `/public/runs/{token}/receipt.json`; a stopped run has no bundle address, so `public_bundle_url` is absent for it. `verdifax-verify` checks the receipt address as it checks a saved receipt.
- `getPublicReceiptByToken(token)` reads a published stopped run's sealed receipt from `GET /public/runs/{token}/receipt.json`, as the exact text the server sent, with no key.

## 1.6.0

The account owner publishes the account's records.

- `publishRun(runId)` makes a record made by any key of the account public on its random link with `POST /account/runs/{id}/publish`, and `unpublishRun(runId)` withdraws it with `/unpublish`, keeping the link for a later publish. Both need the owner key and answer a `PublicationResult`: the run's public state, its links while public, and the `RunPublication` the call sealed (`null` when the run was already in the asked state). A publication, `verdifax.run-publication.v1`, names the run, its record hash, its job and step and the time, with its place in the account's signal feed. The service's admin key cannot publish another key's record.
- Signal kinds `run.published` and `run.unpublished`; `verdifax-verify --signals` reads them since v0.24.0.
- Types `RunPublication` and `PublicationResult`.

## 1.5.0

Adds the signal feed: every control signal Verdifax recorded for the account, in order, each with its sealed entry. The kinds are refused, halted and failed runs, policy changes, sign-offs, approver keys registered and revoked, and keys created and revoked. The feed cannot show a signal Verdifax never recorded.

- `getSignals({ after, limit, wait, asOwner })` reads one page of the feed, and `followSignals({ after, wait, asOwner })` is an async generator that reads page after page from `next_after`, never skips, waits on the server when there is no new event and retries a failed read like any GET. When a read still fails it throws `SignalFeedError`, whose `lastSequence` is the last sequence it handed out, so the feed is never lost. With `asOwner: true` both read the owner key's `/account/signals`. A signals call's timeout is at least its wait plus 30 seconds.
- Feed keys: `createFeedKey(name, { expiresAt })` and `revokeFeedKey(id)`, with the owner key. A feed key reads the feed and nothing else.
- Webhooks: `createWebhook(url, { types })`, `listWebhooks`, `deleteWebhook(id)` and `listWebhookDeliveries(id, { limit })`, with the owner key. A webhook delivery is a copy: the pull feed and the public log are the record.
- `verifyWebhook(headers, body, secret, { toleranceSeconds, now })` checks a delivery under the Standard Webhooks scheme: the `whsec_` secret, the `webhook-id` and `webhook-timestamp` headers, a timestamp within the tolerance (default 300 seconds) and any one `v1` signature in `webhook-signature`, compared in constant time. It returns the CloudEvent, or throws naming the check that failed, and never puts the secret in a message.
- `getFailureReceipt(runId)` returns a failed run's sealed failure receipt.
- `signalEventHash(kind, entryHash, { account, sequence, previousSignalHash })` recomputes an event's hash and makes no request.
- Every argument listed above is checked before anything is sent.
- Types for the events, pages, feed keys, webhooks and deliveries.
- The default User-Agent is `verdifax-sdk-node/1.5.0`.

`verdifax-verify --signals` checks a saved feed.

Every existing method behaves as before.

## 1.4.0

Adds customer sign-off. An approver signs a decision, approve or reject, on one exact result: a completed run's record, a refused or halted run's receipt, or a whole job by its final step.

- Owner key methods: `registerApprover`, `listApprovers`, `revokeApprover` and `getSignOffHistory`. `registerApprover` takes the approver's signing key and makes the proof on this machine, or the `{ public_key, proof }` that `approverKeyProof` made on the approver's own machine, and refuses a proof that does not verify before sending.
- `signOff(target, decision, approverKey, { note, asOwner })` reads the account's newest sign-off, hashes the note on this machine, signs with the approver key and submits. The note's text and the approver's private key are never sent. Bad input is refused before anything is sent, and the record the server returns must carry the signature, `approver_key`, `decision`, `previous_signoff_hash` and `target` that were sent.
- `getSignOffs(runId, { asOwner })` and `getNewestSignOff({ asOwner })`. With `asOwner: true`, `signOff`, `getSignOffs` and `getNewestSignOff` use the owner key's `/account` routes.
- Helpers `signOffPreimage` and `approverKeyProof`, which make no request.
- Types for the sign-off record, its target, the approver and the newest sign-off, and `signoffs` on `AccountRunsExport`, returned as the server sent it.
- The default User-Agent is `verdifax-sdk-node/1.4.0`.

An approver key is registered by the account's owner and is never a request key in the same account. A sign-off shows that the holder of a registered approver key signed that decision on that exact result, and that Verdifax logged it on the public log. It does not show that the review was careful, that the result is right, or who the person is: a key is not an identity. It gates nothing on its own. A later sign-off on the same result supersedes the earlier one, and nothing is deleted. Verdifax did not review the result. Since v0.22.0, the verifier reads sign-offs.

Every existing method behaves as before.

## 1.3.0

Adds the account layer. An account is a company on Verdifax, and every API key belongs to one account for life. The account's owner key manages the account and cannot run anything.

- Owner key methods: `getAccount`, `createAccountKey`, `listAccountKeys`, `revokeAccountKey`, `registerAccountRequestKey`, `clearAccountRequestKey`, `listAccountRuns`, `exportAccountRuns` and `exportAccountRunsCSV`.
- Account policy methods: `uploadAccountPolicy`, `listAccountPolicies`, `getAccountPolicy`, `testAccountPolicy`, `getAccountPolicyHistory` and `activateAccountPolicy`. Every key in the account must pass the account policy on top of its own, and a run is admitted only when both allow it. `activateAccountPolicy` signs the change with the owner key's request key over the account chain `account-N`, using the same signature as `activatePolicy`, and refuses to send without a `signingKey`.
- Admin methods: `adminCreateAccount` and `adminListAccounts`. `adminCreateKey` takes an optional `accountId`, sent as `account_id`, to put a customer key in an existing account.
- Types for the new responses, and `account_id`, `policy_documents`, `policy_history`, `account_policy_documents` and `account_policy_history` on `RunsExport`.
- `api_key_id` on `ExportRow` and `RunSummary`: the key that requested the run, so an account's export can be grouped by key.
- `DeterminismRun.receipt` and `DeterminismDiff.reason`: the server now compares two refused or halted replays by the manifest hashes they sealed, returns each sealed receipt, and says why there is no verdict when neither replay sealed a record.
- The default User-Agent is `verdifax-sdk-node/1.3.0`.

The account number is a label Verdifax assigned, not a verified company identity. An account policy is the customer's own: Verdifax did not write, review or approve it. The account's view covers the runs its keys made through Verdifax, not runs made elsewhere.

Every existing method behaves as before.

Earlier releases are listed on the GitHub Releases page.
