/**
 * Type definitions for the Verdifax orchestrator REST API.
 *
 * Mirrors the canonical schemas from the OpenAPI spec at
 * `verdifax-orchestrator/openapi/verdifax.yaml`. When the spec
 * adds a new field, update this file alongside the OpenAPI to
 * keep the SDK's surface in sync.
 */

/** A 64-character lowercase hex string, the canonical §0
 *  SHA-256 encoding. Aliased rather than newtyped so callers
 *  pass plain strings without ceremony. */
export type Hex64 = string;

// ── Health + Version ────────────────────────────────────────────

export interface Health {
  ok: boolean;
  service: string;
  version: string;
  orchestrator_version?: string;
  orchestrator_git_sha?: string;
  time: string;
}

export interface FormulaEra {
  era: string;
  label: string;
}

export interface VerdifaxVersion {
  service: string;
  api_contract_version?: string;
  orchestrator_version?: string;
  orchestrator_git_sha?: string;
  formula_version?: string;
  formula_eras?: FormulaEra[];
  kernel_versions?: Record<string, string>;
  engine_versions?: Record<string, string>;
  aivp_t4_mode?: string;
  region?: string;
  instance?: string;
  time: string;
}

// ── Execute ─────────────────────────────────────────────────────

export interface ExecuteRequest {
  /** Base64-encoded payload bytes. Mutually exclusive with payload_text. */
  payload?: string;
  /** Plain-text payload. Mutually exclusive with payload. */
  payload_text?: string;
  program_id: Hex64;
  route_id: string;
  registry_record_hash: Hex64;
  /** When non-empty, opts the request into the AIVP governance pipeline. */
  ai_output_text?: string;
  /** Caller-attested actor + decision metadata; open schema. The client
   *  derives `attested` from whether any other field is provided. */
  attested_context?: Record<string, unknown>;
  /** Caller-declared runtime fingerprint, recorded in the audit bundle.
   *  Build it with {@link captureEnvironment}. */
  reproducibility_context?: ReproducibilityContext;
  /** Caller-supplied substance of the request: prompt, output, cost,
   *  latency and origin metadata. Recorded as supplied. Leave out
   *  `origin.source_ip_hash` and `origin.user_agent_hash`: the server
   *  computes those and refuses them. */
  request_substance?: Record<string, unknown>;
  /** Caller-supplied approval chain. Recorded as supplied, not verified
   *  by Verdifax. */
  authorization_chain?: Record<string, unknown>;
  /** Caller-supplied regulatory metadata. Recorded as supplied, not an
   *  assessment by Verdifax. */
  regulatory_scaffolding?: Record<string, unknown>;
  /** Caller-supplied record of what led to this run. Recorded as
   *  supplied. */
  causal_graph?: Record<string, unknown>;
  /** Places this run in a job map. Not accepted by a determinism check,
   *  which runs twice. */
  job?: JobLink;
  /** What this request declares for the rules of an active customer policy
   *  to read. Unknown keys and values outside the lists are refused before
   *  sending. */
  policy_context?: PolicyContext;
  /** The policy hash this request expects to run under. When another policy
   *  is active the server refuses the run with HTTP 409. */
  expected_policy_hash?: Hex64;
  /** A version 1 signature for an unsigned client to send. A client with
   *  the `signingKey` option sends version 2 and drops this field. */
  request_signature?: RequestSignature;
}

/** Who the attested actor is, for a policy rule to read. */
export type PolicyActorType = "agent" | "user" | "service" | "system";

/** What the request acts on, for a policy rule to read. */
export type PolicyObjectType =
  | "text"
  | "transaction"
  | "code"
  | "data"
  | "model"
  | "file";

/** A classification level, for a policy rule to read. */
export type PolicyClassification =
  | "PUBLIC"
  | "INTERNAL"
  | "CONFIDENTIAL"
  | "RESTRICTED"
  | "TOP_SECRET"
  | "TS_SCI";

/** The facts a request declares for the rules of a customer policy. These
 *  are the caller's own statements: a rule on them judges what was
 *  declared, and cannot show that it is true. Every key is optional, and
 *  the client refuses any other key before sending, because a misspelt key
 *  would be dropped and a rule on it would read its zero value.
 *
 *  `actor_type`, `mfa_satisfied` and `session_age_seconds` describe the
 *  attested actor, so a request that sets one of them must also carry an
 *  `attested_context` naming the actor, for example its `actor_id`. */
export interface PolicyContext {
  actor_type?: PolicyActorType;
  mfa_satisfied?: boolean;
  /** A non-negative whole number of seconds. */
  session_age_seconds?: number;
  object_type?: PolicyObjectType;
  /** At most 256 bytes of UTF-8. */
  object_id?: string;
  classification?: PolicyClassification;
  /** Your declaration about the data the decision used: where it came
   *  from, the time it describes and the checks you ran on it. It is sealed
   *  with the policy inputs, and a rule's data_quality condition can
   *  require and test it. Verdifax judges none of it. */
  data_quality?: DataQuality;
  /** Your declaration of the data use the decision rests on, in your own
   *  short codes (round 64): the purpose, the basis you declare, the
   *  categories of data and an optional keyed reference. Verdifax seals the
   *  declaration as made, in the policy inputs and in its own data_use field
   *  of the run's record or receipt, and a rule's data_use condition can
   *  test it. Verdifax does not check it. Checked before sending by
   *  {@link validateDataUse}. verdifax-verify reads it since v0.38.0; use
   *  its latest release. */
  data_use?: DataUse;
}

/** A request's declaration of the data use its decision rests on, in the
 *  customer's own codes. Each code is a lowercase letter or digit, then up
 *  to 63 lowercase letters, digits, dots, underscores, colons or hyphens. */
export interface DataUse {
  /** Your code for the purpose, such as `claims.review`. */
  purpose: string;
  /** Your code for the basis you declare, such as `contract`. */
  basis: string;
  /** Your codes for the categories of data, at most 20, each once. */
  categories?: string[];
  /** Optional: `hmac-sha256:` and 64 lowercase hex digits, a keyed digest
   *  you computed on your own machine with {@link hmacSha256Reference}, so
   *  the identifier itself is never sent. */
  reference?: string;
}

/** A request's declaration about the data its decision used. */
export interface DataQuality {
  /** At most 200 bytes of UTF-8. */
  source?: string;
  /** A time such as 2026-11-11T09:00:00Z or 2026-11-11T09:00:00+05:30. */
  as_of?: string;
  /** At most 50 checks, each with a distinct name. */
  checks?: DataCheck[];
}

/** One named check you ran on the data, and its result. */
export interface DataCheck {
  /** At most 100 bytes of UTF-8, not only spaces. */
  name: string;
  result: DataCheckResult;
}

/** The result of one data check. */
export type DataCheckResult = "pass" | "fail" | "warn";

// ── Policies ────────────────────────────────────────────────────

/** A stored policy document, as POST /policies and GET /policies return
 *  it. */
export interface Policy {
  policy_id: string;
  policy_version: string;
  policy_hash: Hex64;
  /** SHA-256 of the exact text that was uploaded. */
  document_hash: Hex64;
  created_at: string;
}

/** Returned by {@link VerdifaxClient.getPolicy}: the stored policy and its
 *  exact text. */
export interface PolicyWithDocument extends Policy {
  document: string;
}

/** Returned by {@link VerdifaxClient.listPolicies}. */
export interface PolicyList {
  ok: boolean;
  /** The chain of this key's policy changes, for example `api-key-7`. */
  chain_id?: string;
  /** The newest change, or 64 zeros when there is none yet. */
  newest_activation_hash: Hex64;
  /** The document in force, or empty under the built-in policy. */
  active_document_hash: string;
  policies: Policy[];
}

/** The argument of {@link VerdifaxClient.testPolicy}: sample inputs and
 *  exactly one of `document` or `documentHash`. */
export interface PolicyTestRequest {
  /** Sample inputs for the rules, passed through as given. */
  inputs: Record<string, unknown>;
  /** The exact text of a policy to test. */
  document?: string;
  /** The document hash of a policy already uploaded under this key. */
  documentHash?: Hex64;
  /** Whether the request being tried declares an AI output, as
   *  `ai_output_text` does on a run: a policy that requires an AI review
   *  refuses a step without one. Sent only when true. */
  aiOutputDeclared?: boolean;
}

/** Returned by {@link VerdifaxClient.testPolicy}. A test seals nothing. */
export interface PolicyTestResult {
  ok: boolean;
  /** Always false. */
  sealed: boolean;
  outcome: string;
  fired_rule_id: string;
  reason_code: string;
}

/** The signature of a policy activation: the request key's approval of
 *  the change. */
export interface PolicyActivationSignature {
  /** Base64 Ed25519 signature by the request key. */
  signature: string;
  /** RFC 3339 UTC with whole seconds. */
  signed_at: string;
  /** 16 random bytes as 32 lowercase hex characters, fresh per change. */
  nonce: string;
}

/** The owner's signature over a change the owner decides, as a request
 *  sends it: the owner key's request key signs
 *  {@link ownerChangePreimage}. */
export interface OwnerChangeSignature {
  /** Base64 Ed25519 signature by the owner key's request key. */
  signature: string;
  /** RFC 3339 UTC with whole seconds, within five minutes of the server's
   *  clock. */
  signed_at: string;
  /** 16 random bytes as 32 lowercase hex characters, fresh per change. */
  nonce: string;
}

/** One policy change, as {@link VerdifaxClient.activatePolicy} and
 *  {@link VerdifaxClient.getPolicyHistory} return it. */
export interface PolicyActivation {
  format: string;
  chain_id: string;
  sequence: number;
  previous_activation_hash: Hex64;
  policy_id: string;
  policy_version: string;
  policy_hash: Hex64;
  document_hash: Hex64;
  activated_at: string;
  /** Present when the request key signed the change. */
  signature?: PolicyActivationSignature & { public_key: string };
  activation_hash: Hex64;
  /** Where the change was logged on the public log. */
  anchor?: Record<string, unknown>;
}

/** Places one run in a job. `job_id` and `step_id` are 1 to 128 letters,
 *  digits, dots, underscores, colons or dashes. The client sorts both
 *  lists, removes repeats and leaves out an empty list and a false
 *  `final`.
 *
 *  These are the fields a request sends. The job block a run seals may hold
 *  one more, `blocked_attempt_hash`: when a step is sent again after the
 *  account's program check refused it, the server writes the refusal's
 *  receipt hash there, so the refusal cannot be left out of the job. Only
 *  the server states it; the client refuses a job block that carries it. */
export interface JobLink {
  job_id: string;
  step_id: string;
  /** Record hashes of the steps this one directly follows, in this job. */
  previous_record_hashes?: Hex64[];
  /** Record hashes from another account that this step follows. */
  external_previous?: Hex64[];
  /** True on the step that closes the job. */
  final?: boolean;
}

/** The runtime a caller declares for a run. Every field is optional.
 *  The server records these values as given and does not check them. */
export interface ReproducibilityContext {
  /** True when any other field has a value. The client derives this. */
  declared?: boolean;
  /** 64 hex characters, without the `sha256:` prefix. */
  container_image_hash?: string;
  runtime_name?: string;
  runtime_version?: string;
  /** `name==version` strings, sorted. */
  pinned_dependencies?: string[];
  git_commit_sha?: string;
  /** `library=seed` strings, sorted. */
  random_seeds?: string[];
  /** GOOS/GOARCH style, for example `linux/amd64`. */
  platform?: string;
}

/** The signature an API key with a registered request key must carry.
 *  The public key comes from the registration, never from the request. */
export interface RequestSignature {
  /** Base64 Ed25519 signature. */
  signature: string;
  /** RFC 3339 UTC with whole seconds, for example 2026-11-05T02:18:00Z. */
  signed_at: string;
  /** 16 random bytes as 32 lowercase hex characters, fresh per request. */
  nonce: string;
}

/** A version 2 request signature, which covers the exact `signed_request`
 *  text. */
export interface RequestSignatureV2 extends RequestSignature {
  version: "2";
}

/** The whole body of a signed call, and of each row of a signed batch.
 *  The server reads the request from `signed_request` alone. */
export interface SignedRequestBody {
  /** The request as JSON text, exactly as it was signed. */
  signed_request: string;
  request_signature: RequestSignatureV2;
}

/** The current key's approval of replacing or clearing itself. */
export interface RequestKeyChange {
  /** Base64 Ed25519 signature by the current key. */
  signature: string;
  /** RFC 3339 UTC with whole seconds. */
  signed_at: string;
  /** 16 random bytes as 32 lowercase hex characters, fresh per change. */
  nonce: string;
}

/** A key pair from {@link generateRequestKeyPair}, as raw bytes. */
export interface RequestKeyPair {
  /** The 32-byte Ed25519 public key. */
  publicKey: Buffer;
  /** The 32-byte Ed25519 private key. Keep it secret. */
  privateKey: Buffer;
}

/** Body of POST /keys/request-key. */
export interface RequestKeyRegistrationBody {
  /** Base64 of the raw 32-byte public key. */
  public_key: string;
  /** Base64 signature proving the caller holds the private key. */
  proof: string;
}

/** Returned by {@link VerdifaxClient.registerRequestKey} and
 *  {@link VerdifaxClient.rotateRequestKey}. */
export interface RequestKeyRegistration {
  ok: boolean;
  public_key: string;
}

export interface ExecuteResponse {
  ok: boolean;
  run_id: number;
  /** The record's hash: the manifest hash of a completed run. A refused or
   *  halted run throws an {@link APIError} carrying its `recordHash` and,
   *  when signed, its `signedRequest`. */
  record_hash?: Hex64;
  manifest_hash?: Hex64;
  manifest: ExecutionManifest;
  duration_ms: number;
  /** The exact text that was signed, when the call was signed. Keep it to
   *  pass to `verdifax-verify --request FILE`. */
  signed_request?: string;
  /** The text the AI review checked, when a review ran on the run's AI
   *  output. Verdifax returns it once and does not store it; its SHA-256 is
   *  sealed in `manifest.AivpReview`. Keep it for `verdifax-verify
   *  --aivp-trace`. */
  aivp_trace_text?: string;
}

/** One row of {@link ExecuteBatchResponse}. A successful row has
 *  `manifest`. A failed row has `error`, and `error_stage` and a typed
 *  receipt when the pipeline halted. A row refused before it ran has
 *  no `run_id`. */
export interface ExecuteBatchResult {
  index: number;
  ok: boolean;
  run_id?: number;
  /** The manifest hash of a completed row, or the receipt hash of a refused
   *  or halted one. */
  record_hash?: Hex64;
  manifest_hash?: Hex64;
  manifest?: ExecutionManifest;
  error?: string;
  error_stage?: string;
  duration_ms: number;
  /** The exact text that was signed for this row, when it was signed. */
  signed_request?: string;
  partial_manifest?: ExecutionManifest;
  deny_receipt?: Record<string, unknown>;
  ccv_halt_receipt?: Record<string, unknown>;
  macc_halt_receipt?: Record<string, unknown>;
  aivp_t4_halt_receipt?: Record<string, unknown>;
  attestation_gap_receipt?: Record<string, unknown>;
  /** The text the AI review checked on this row, returned once and not
   *  stored; its hash is sealed in the review. */
  aivp_trace_text?: string;
}

/** Body returned by POST /execute/batch. */
export interface ExecuteBatchResponse {
  ok: boolean;
  total: number;
  successful: number;
  failed: number;
  duration_ms: number;
  results: ExecuteBatchResult[];
}

/** One of the two runs of a determinism check. */
export interface DeterminismRun {
  run_id: number;
  manifest_hash: string;
  bundle_hash: string;
  duration_ms: number;
  /** `ok`, `stage_error`, or the refusal or halt kind, such as
   *  `pepg_deny`. */
  status: string;
  error?: string;
  /** The sealed receipt of a refused or halted run. The run's manifest
   *  hash covers its hash. */
  receipt?: Record<string, unknown>;
}

/** How the two runs of a determinism check compared. */
export interface DeterminismDiff {
  differs: boolean;
  manifest_hash_differs: boolean;
  bundle_hash_differs: boolean;
  differing_fields?: string[];
  /** Why there is no verdict, when neither run sealed a record. */
  reason?: string;
}

/** Body returned by POST /execute/verify-determinism. `deterministic`
 *  means both runs ended the same way, completed or refused, with equal
 *  manifest hashes. */
export interface VerifyDeterminismResponse {
  ok: boolean;
  deterministic: boolean;
  first: DeterminismRun;
  second: DeterminismRun;
  diff: DeterminismDiff;
  /** The exact text that was signed, when the call was signed. */
  signed_request?: string;
}

/**
 * Sealed manifest. Field names match the orchestrator's Go-default
 * JSON encoding (CapitalCamelCase).
 *
 * Subset of the canonical fields, see the orchestrator's
 * `internal/pipeline/types.go` for the full struct. The fields
 * listed here are the ones every Track-2 / Track-3 / Track-5
 * surface depends on.
 */
export interface ExecutionManifest {
  EnvelopeID: string;
  EnvelopeHash: Hex64;
  ManifestHash: Hex64;
  DseCommitmentHash?: Hex64;
  TokOrderingHash?: Hex64;
  DscFinalStateHash?: Hex64;
  NrepActorID?: string;
  NrepActorPublicKey?: string;
  NrepSignature?: string;
  AivpOutcome?: string;
  AivpPiaHash?: Hex64;
  AivpAdapterID?: string;
  AivpDecision?: string;
  /** The AI review's record of the answer it read, on runs sealed since the
   *  server's v1.10 manifest formula. */
  AivpReviewForm?: string;
  AivpReview?: AivpReview;
  /** Phase-17 (CRES) sealed-at-write erasure state. */
  EraseStatus?: "intact" | "shredded" | "tombstone" | "";
  ExecutionRegion?: string;
  FormalVerifierStatus?: string;
  HardwareAttestationHash?: Hex64;
  LedgerBackend?: string;
  LedgerLeafHash?: Hex64;
  LedgerProofHash?: Hex64;
  LogEntryID?: string;
}

// ── Runs ────────────────────────────────────────────────────────

/** Every status the server gives a run. */
export const RUN_STATUSES = [
  "ok",
  "probe",
  "pepg_deny",
  "ccv_halt",
  "macc_halt",
  "aivp_t4_halt",
  "attestation_gap",
  "stage_error",
] as const;

/** A run's status: one of {@link RUN_STATUSES}, or a value a newer server
 *  adds. Written with `string & {}` so editors still offer the known
 *  values and any string can be compared. */
export type RunStatus = (typeof RUN_STATUSES)[number] | (string & {});

export interface Run {
  ok: boolean;
  id: number;
  created_at: string;
  payload_hash: Hex64;
  program_id: Hex64;
  route_id: string;
  manifest_hash: Hex64;
  duration_ms: number;
  status: RunStatus;
  error_stage?: string;
  error_message?: string;
  manifest: ExecutionManifest;
}

export interface VerifyResponse {
  ok: boolean;
  verified: boolean;
  manifest_hash: Hex64;
  recomputed_hash: Hex64;
  formula_version: string;
  verification_at: string;
  verification_kind: string;
  dcae_engine_hint?: {
    available_at: string;
    engine_version: string;
  };
}

// ── Client config ──────────────────────────────────────────────

export interface ClientConfig {
  /** Orchestrator endpoint. Trailing slash optional. Defaults to https://api.verdifax.com. */
  baseURL?: string;
  /** X-Verdifax-Key value. Required for every endpoint except /health, /version, /dcae/verify. */
  apiKey?: string;
  /** Per-request timeout in ms. Defaults to 90000. */
  timeoutMs?: number;
  /** Override the default User-Agent. Useful for telemetry attribution. */
  userAgent?: string;
  /** Retry budget for idempotent GET/HEAD/OPTIONS that fail with a
   *  transient error (502/503/504/429 or network failure).
   *  Defaults to 3. Set to 0 to disable retries entirely. */
  maxRetries?: number;
  /** First inter-retry sleep in ms. The retry middleware doubles
   *  it on each subsequent retry (exponential backoff with full
   *  jitter). Defaults to 200ms. */
  retryBaseDelayMs?: number;
  /** The 32 raw bytes of an Ed25519 private key. When set, every path to
   *  POST /execute signs its request. The key is never sent to the
   *  server. Leave unset for unsigned requests. */
  signingKey?: Uint8Array;
}

// ── Higher-level helpers + extended endpoints ─────────────────

/** Friendly shape for {@link VerdifaxClient.attest}. Mirrors the
 *  Python SDK's `attest()` signature so polyglot teams have parity. */
export interface AttestRequest {
  /** Raw bytes, auto-base64-encoded before sending. Mutually
   *  exclusive with `payload_text`. */
  payload?: Buffer | Uint8Array;
  /** Plain-text payload, sent as-is. Mutually exclusive with
   *  `payload`. */
  payload_text?: string;
  program_id: Hex64;
  route_id: string;
  registry_record_hash: Hex64;
  ai_output_text?: string;
  attested_context?: Record<string, unknown>;
  reproducibility_context?: ReproducibilityContext;
  request_substance?: Record<string, unknown>;
  authorization_chain?: Record<string, unknown>;
  regulatory_scaffolding?: Record<string, unknown>;
  causal_graph?: Record<string, unknown>;
  /** Places this run in a job map. {@link VerdifaxJob.step} fills it in. */
  job?: JobLink;
  /** What this request declares for the rules of a customer policy. */
  policy_context?: PolicyContext;
  /** The policy hash this request expects to run under. */
  expected_policy_hash?: Hex64;
}

/** The second argument of {@link VerdifaxJob.step}: everything
 *  {@link VerdifaxClient.attest} takes except `job`, which the helper
 *  builds, plus the step's place in the job. */
export interface JobStepOptions extends Omit<AttestRequest, "job"> {
  /** Step ids in this job that this step directly follows. When omitted,
   *  the step follows the one run just before it through this helper. An
   *  empty list means it follows none. */
  after?: string[];
  /** Record hashes from another account that this step follows. */
  external_previous?: Hex64[];
  /** True on the step that closes the job. */
  final?: boolean;
}

/** Optional filters for {@link VerdifaxClient.listRuns}. */
export interface ListRunsParams {
  limit?: number;
  offset?: number;
  /** Asks the server to ignore or replace a value it cannot read instead
   *  of refusing the request with an APIError (400). */
  lenient?: boolean;
}

/** Lightweight projection used in `/runs` and `/runs/search`
 *  responses. Excludes the heavy ManifestJSON; call `getRun(id)`
 *  for the full sealed manifest. */
export interface RunSummary {
  id: number;
  /** The key that requested the run. */
  api_key_id?: number;
  created_at: string;
  program_id: Hex64;
  route_id: string;
  manifest_hash: Hex64;
  status: RunStatus;
  outcome_kind?: string;
  duration_ms?: number;
  error_stage?: string;
  execution_region?: string;
}

/** Optional filters for {@link VerdifaxClient.searchRuns}. `from` and
 *  `to` are RFC 3339 times. */
export interface SearchRunsParams {
  /** Matches manifest hashes that start with this value. */
  manifest_hash?: string;
  program_id?: Hex64;
  route_id?: string;
  status?: string;
  from?: string;
  to?: string;
  limit?: number;
  offset?: number;
  /** Asks the server to ignore or replace a value it cannot read instead
   *  of refusing the request with an APIError (400). */
  lenient?: boolean;
}

/** Period for {@link VerdifaxClient.exportRuns} and
 *  {@link VerdifaxClient.exportRunsCSV}, as RFC 3339 times. `from` is
 *  inclusive and `to` is exclusive. `to` defaults to the time of the
 *  request. */
export interface ExportRunsParams {
  from?: string;
  to?: string;
  /** Limits the export to the runs of one job. */
  job_id?: string;
}

/** One run in an evidence export: what the server stored, not a verdict. */
export interface ExportRow {
  run_id: number;
  /** The key that requested the run, so an account's export can be
   *  grouped by key. */
  api_key_id?: number;
  created_at: string;
  status: RunStatus;
  error_stage: string;
  route_id: string;
  manifest_hash: string;
  log_entry_id: string;
  leaf_hash: string;
  complete_record_entry_id: string;
  complete_record_leaf_hash: string;
  /** Where the row's public-log entry was read from: `bundle`, `receipt`
   *  or `none`. */
  anchor_source?: string;
  job_id?: string;
  step_id?: string;
}

/** Body returned by GET /runs/export in JSON form. */
export interface RunsExport {
  ok: boolean;
  /** The upper bound the server used for this export. */
  to: string;
  /** Runs held for the period. */
  total: number;
  /** Rows in this response. */
  returned: number;
  /** True when the period holds more rows than this response. */
  truncated: boolean;
  /** Rows returned, counted by status. */
  by_status: Record<string, number>;
  runs: ExportRow[];
  /** The key's policy documents, when it has loaded any. */
  policy_documents?: PolicyWithDocument[];
  /** The key's policy changes, oldest first, when it has loaded any. */
  policy_history?: PolicyActivation[];
  /** The key's account, as `account-N`. */
  account_id?: string;
  /** The account's policy documents, when it has loaded any. */
  account_policy_documents?: PolicyWithDocument[];
  /** The account's policy changes, oldest first, when it has loaded any. */
  account_policy_history?: PolicyActivation[];
}

/** Returned by {@link VerdifaxClient.exportAccountRuns}: the runs of every
 *  key in the account, with the account's policy documents and changes. */
export interface AccountRunsExport extends RunsExport {
  account_id: string;
  /** The account's whole chain of sign-offs, oldest first, as
   *  {@link VerdifaxClient.getSignOffHistory} returns it. Only the owner
   *  key's export carries it, and the SDK returns it as the server sent
   *  it, without checking it: check it with `verdifax-verify`. */
  signoffs?: SignOffRecord[];
}

/** Returned by {@link VerdifaxClient.exportRunsCSV}. */
export interface RunsExportCSV {
  /** The CSV text, unparsed. */
  csv: string;
  /** Runs held for the period. */
  total: number;
  /** True when the period holds more rows than `csv`. */
  truncated: boolean;
}

/** Optional paging for {@link VerdifaxClient.listAttestations}. */
export interface ListAttestationsParams {
  limit?: number;
  offset?: number;
  /** Asks the server to ignore or replace a value it cannot read instead
   *  of refusing the request with an APIError (400). */
  lenient?: boolean;
}

/** Body returned by GET /attestations. Each row is a receipt as the
 *  server sends it, without its inclusion proof. */
export interface AttestationList {
  ok: boolean;
  count: number;
  limit: number;
  offset: number;
  attestations: Record<string, unknown>[];
}

/** Body returned by GET /stats. */
export interface RunStats {
  ok: boolean;
  total_runs: number;
  runs_today: number;
  runs_last_24h: number;
  pass_rate: number;
  avg_duration_ms: number;
  last_run_at: string;
  runs_by_program: Record<string, number>;
}

/** Audit-PDF format selector. */
export type PDFFormat = "brief" | "auditor" | "legal" | "comprehensive";

/** One sign-off as a published record shows it. */
export interface PublicSignOff {
  decision: string;
  /** The sign-off's place in the account's sign-off chain. */
  sequence: number;
  signed_at: string;
  /** True when the sign-off seals a note by its hash; the note is not served. */
  note_sealed: boolean;
}

/** The sign-off of the job a published step belongs to, recorded on the
 *  job's final step. `read` is false when it could not be read. */
export interface PublicJobSignOff {
  job_id: string;
  step_id: string;
  final: boolean;
  read: boolean;
  final_run_id?: number;
  final_run_public_url?: string;
  signoffs: PublicSignOff[];
}

/** The sign-off a published run's audit report prints. `read` is false
 *  when the run's sign-offs could not be read. `decision_in_force` is null
 *  when nothing is signed off, and for a step whose job's sign-offs could not
 *  be read (`job.read` false), since the job's decision would govern. The
 *  note, the approver key
 *  and the signatures are not served; `verdifax-verify --signoff` checks
 *  them from the account's sign-off records. */
export interface PublicSignOffAnswer {
  ok: boolean;
  run_id: number;
  read: boolean;
  signoffs: PublicSignOff[];
  job?: PublicJobSignOff;
  decision_in_force: {
    decision: string;
    run_id: number;
    on: "this_record" | "job_final_step";
    /** The kind of sign-off in force: record, receipt or job. */
    signed_as: "record" | "receipt" | "job";
    /** The sign-off in force's place in the account's chain. */
    sequence: number;
    /** When the sign-off in force was signed. */
    signed_at: string;
    /** When the job's decision governs, this result's own latest
     *  decision, shown under it; absent otherwise. */
    own_decision?: string;
  } | null;
}

/** Options of an audit PDF request. `aiOutputText` is the AI's exact
 *  answer: the report prints it, marked as supplied by the caller, only
 *  when its SHA-256 is the hash the record seals. `fallback:
 *  "comprehensive"` asks for the comprehensive report when the format is
 *  not one of the four names; without it, a format the server does not
 *  know is refused with an APIError (400) that lists the four names. */
export interface AuditPDFOptions {
  aiOutputText?: string;
  fallback?: "comprehensive";
}

/** Body shape for {@link VerdifaxClient.adminErase}. */
export interface AdminEraseRequest {
  run_id: number;
  field_path: string;
  /** SHA-256 hex of the ciphertext that was sealed for this field
   *  at encryption time. Caller looks this up in their own records. */
  ciphertext_hash: Hex64;
  /** Optional opaque reference for the originating DSAR / RTBF /
   *  HIPAA-authorization. */
  dsar_reference?: string;
}

/** A sealed CRES DeletionReceipt. Mirrors the orchestrator's
 *  `cres.DeletionReceipt` shape with snake_case JSON keys. */
export interface DeletionReceipt {
  preimage_version: string;
  envelope_id: string;
  field_path: string;
  deletion_clock: string;
  actor_id: string;
  ciphertext_hash_at_shred: Hex64;
  dsar_reference?: string;
  engine_version: string;
  receipt_hash: Hex64;
  id?: number;
}

/** Input shape for {@link VerdifaxClient.dcaeVerify}. */
export interface DCAEProofBundle {
  preimage_version?: string;
  envelope_id: string;
  envelope_hash: Hex64;
  aer_hash: Hex64;
  zksp_binding_hash: Hex64;
  formal_verifier_status: string;
  manifest_hash: Hex64;
  canonical_manifest_preimage?: string;
}

/** Output shape for {@link VerdifaxClient.dcaeVerify}. */
export interface DCAEVerdict {
  verified: boolean;
  failure_reason?: string;
  verified_closure_hash?: Hex64;
  engine_version: string;
}

/** Body returned by `POST /admin/keys`. The `secret` field is
 *  shown ONCE, store it immediately. */
export interface AdminCreateKeyResponse {
  ok: boolean;
  id: number;
  name: string;
  secret: string;
  hint: string;
  /** The key's account, as `account-N`. */
  account_id?: string;
}

/** Options for {@link VerdifaxClient.adminCreateKey}. */
export interface AdminCreateKeyOptions {
  /** Puts the customer key in this existing account, by its number. Without
   *  it the key gets an account of its own. A key never changes account. */
  accountId?: number;
}

// ── Accounts ────────────────────────────────────────────────────

/** A key's tier. */
export type KeyTier = "trial" | "production";

/** An account, a company on Verdifax, as GET /admin/accounts lists it. The
 *  account number is a label Verdifax assigned, not a verified company
 *  identity. */
export interface Account {
  /** `account-N`, as records seal it. */
  account_id: string;
  id: number;
  name: string;
  tier: string;
  created_at: string;
  /** Member keys not revoked. */
  member_keys: number;
  /** Owner keys not revoked. */
  owner_keys: number;
  /** The chain of the account's policy changes, `account-N`. */
  chain_id: string;
  identity?: string;
  policy_scope?: string;
  /** The second zone the account's reports show beside UTC: an IANA zone,
   *  `"none"` for UTC alone, or empty for the zone of the server's region. */
  time_zone?: string;
  /** The owner's block on Verdifax replacing the owner key: while
   *  `blocked`, Verdifax cannot replace, revoke or start a replacement of
   *  it, and from verifier v0.35.0's server release on it cannot clear its
   *  request key either. Set with {@link VerdifaxClient.setAccountSetting}. */
  owner_replacement?: AccountSettingValue;
  /** The owner's block on Verdifax deleting one of the account's records:
   *  while `blocked`, Verdifax cannot delete one. Set with
   *  {@link VerdifaxClient.setAccountSetting}. */
  verdifax_deletion?: AccountSettingValue;
  /** Whether the owner key reads the account's records: while `allowed` it
   *  opens the record, receipts and reports of every run of the account, and it is
   *  `blocked` until the owner allows it with
   *  {@link VerdifaxClient.setAccountSetting}. */
  owner_reads?: AccountSettingValue;
  /** The hardware requirement the account's runs run under, and where it
   *  comes from. Absent from a server before it. */
  hardware?: HardwareRequirement;
  /** Whether the account skips its restore gaps after a handoff that lost
   *  nothing: `blocked` (the default, every chain gets its gap after every
   *  restore) until the owner allows it with
   *  {@link VerdifaxClient.setAccountSetting}. Absent from a server before it. */
  skip_gaps_after_clean_handoff?: AccountSettingValue;
  /** The program check the account's runs run under, and where it comes
   *  from. Absent from a server before it. */
  program_check?: ProgramRequirement;
}

/** One of the owner's settings, as its route names it. */
export type AccountSetting =
  | "owner-replacement"
  | "verdifax-deletion"
  | "verdifax-stop"
  | "owner-reads"
  | "hardware"
  | "skip-gaps-after-clean-handoff"
  | "program-check";

/** A value of the `program-check` setting. */
export type ProgramCheckValue = "required" | "not_required";

/** The program check a run ran under, or an account's runs run under.
 *  `required`: a run must name an active record of its own account's
 *  program list (or, with `source` `server`, the server's own list).
 *  `source` is `account` when the owner chose it, `default` when the owner
 *  has not (production's default is `required`), or `server` when the server
 *  checks every run against its own list. */
export interface ProgramRequirement {
  value: ProgramCheckValue;
  source: "account" | "default" | "server";
}

/** A program's hardware class: `SEV_SNP_VM` (the program runs only on a
 *  server that can make hardware reports; the account's hardware
 *  requirement decides whether a run must carry one), `NONE_DEVELOPMENT`
 *  (with or without hardware) or `TPM2_PHYSICAL` (refused at run time
 *  until attestable). */
export type ProgramHardwareClass = "SEV_SNP_VM" | "NONE_DEVELOPMENT" | "TPM2_PHYSICAL";

/** A program record of the account's own list. */
export interface ProgramRecord {
  program_id: string;
  program_version: string;
  program_hash: string;
  hardware_class: ProgramHardwareClass;
  routes: string[];
  /** The value runs send as `registry_record_hash`. */
  record_hash: string;
  status: "active" | "revoked";
  created_at: string;
}

/** What {@link VerdifaxClient.registerAccountProgram} registers. */
export interface ProgramRecordInput {
  programId: string;
  programVersion: string;
  programHash: string;
  hardwareClass: ProgramHardwareClass;
  routes: string[];
}

/** The answer of POST /account/programs. `account_change` is null when the
 *  same record was already registered. */
export interface ProgramRegistrationResult {
  ok: boolean;
  record: ProgramRecord;
  account_change: AccountChange | null;
}

/** The answer of POST /account/programs/revoke. */
export interface ProgramRevocationResult {
  ok: boolean;
  record_hash: string;
  revoked: boolean;
  account_change: AccountChange;
}

/** The answer of GET /account/programs. */
export interface ProgramListResult {
  ok: boolean;
  count: number;
  records: ProgramRecord[];
  program_check: ProgramRequirement;
}

/** A setting's value. */
export type AccountSettingValue = "allowed" | "blocked";

/** A value of the `hardware` setting: `required`, `not_required`, or
 *  `required:` followed by hardware platforms, comma separated. */
export type HardwareSettingValue = "required" | "not_required" | `required:${string}`;

/** The hardware requirement a run ran under, or an account's runs run
 *  under. `source` is `account` when the owner chose it, `default` when the
 *  owner has not (required on a server with a hardware agent, not required
 *  on one without), or `server` when the server requires hardware for every
 *  run except a determinism check. */
export interface HardwareRequirement {
  value: HardwareSettingValue;
  source: "account" | "default" | "server";
}

/** The owner's signature as an account change or run deletion seals it:
 *  the signature sent, with the request key it verifies under. */
export interface OwnerSignature {
  /** The owner key's base64 request public key. */
  public_key: string;
  signature: string;
  signed_at: string;
  nonce: string;
}

/** Every account-change action, in the server's order. A key's holder
 *  registers its first request key (`request_key.registered`), replaces it
 *  with the current key's approval (`request_key.rotated`) or clears it
 *  (`request_key.cleared`, decided by `owner` with the approval, or by
 *  `verdifax_admin` with none). */
export type AccountChangeAction =
  | "account.created"
  | "request_key.cleared"
  | "key.tier_set"
  | "key.submitter_class_set"
  | "key.billing_set"
  | "owner_key.replacement_requested"
  | "setting.owner_replacement"
  | "setting.verdifax_deletion"
  | "request_key.registered"
  | "request_key.rotated"
  | "webhook.subscribed"
  | "webhook.deleted"
  | "setting.verdifax_stop"
  | "setting.owner_reads"
  | "setting.hardware"
  | "setting.skip_gaps_after_clean_handoff"
  | "setting.program_check"
  | "program.registered"
  | "program.revoked";

/** A key's current request key approving the change to its next one, as an
 *  account change seals it: its signature over the new public key, or over
 *  the empty key for a clear, the same bytes {@link requestKeyChangePreimage}
 *  builds and {@link VerdifaxClient.rotateRequestKey} and
 *  {@link VerdifaxClient.clearRequestKey} sign. Verdifax never holds that
 *  key, so the approval shows the holder of the key before made the change,
 *  and `verdifax-verify` follows each key's chain from its registration. */
export interface RequestKeyApproval {
  /** The base64 request public key being replaced or cleared. */
  public_key: string;
  signature: string;
  signed_at: string;
  nonce: string;
}

/** One change to an account's settings or to one of its keys' terms,
 *  verdifax.account-change.v1, by the owner or by Verdifax: the entry of an
 *  `account.changed` feed event, sealed with its place in the account's
 *  signal feed and anchored on the public log. Save it as the server sent
 *  it. */
export interface AccountChange {
  format: string;
  /** One of {@link AccountChangeAction}; a newer server may send another. */
  action: AccountChangeAction | (string & {});
  /** Who decided: the account's `owner`, or `verdifax_admin`. A key's
   *  holder registering, rotating or clearing its own request key is the
   *  account's side, `owner`. */
  decided_by: "owner" | "verdifax_admin";
  /** The key a key action changes, and 0 otherwise. */
  key_id: number;
  /** The new value: a tier, a submitter class, linked or unlinked, allowed
   *  or blocked, a claim expiry, a registered or rotated request key's
   *  base64 public key, or empty. */
  value: string;
  changed_at: string;
  /** On a change the owner decided, the owner's request-key signature over
   *  the account, the action and the value. A key holder's change to its
   *  own request key carries none: it is approved by that key. */
  owner_signature?: OwnerSignature;
  /** On `request_key.rotated`, and on `request_key.cleared` decided by
   *  `owner`, the current request key's approval of the change. A first
   *  registration, and a clear by Verdifax, carry none. */
  request_key_approval?: RequestKeyApproval;
  /** The change's place in the account's signal feed. */
  signal: { signal_account: string; signal_sequence: number; signal_previous_hash: Hex64 };
  account_change_hash: Hex64;
  /** The public-log anchor; absent while the entry is still being anchored. */
  anchor?: unknown;
}

/** One of the account's records deleted, by its owner or by Verdifax,
 *  verdifax.run-deletion.v1: the tombstone in a `run.deleted` feed event,
 *  sealed with its place in the account's signal feed and anchored on the
 *  public log. It binds the record's hash, so it names the exact record
 *  that was deleted. Save it as the server sent it. */
export interface RunDeletion {
  format: string;
  decided_by: "owner" | "verdifax_admin";
  run_id: number;
  /** A completed run's record hash, or a stopped run's receipt hash. */
  record_hash: Hex64;
  /** The record's job and step, when it had one. */
  job_id?: string;
  step_id?: string;
  /** The deleted record's own job links, on a job step deleted since this
   *  server release: present, possibly empty, on such a tombstone, and
   *  absent on one written before, which cannot vouch for the links. */
  job_links?: DeletedJobLinks;
  /** The public-log entries of the deleted record, decimal entry numbers in
   *  ascending order, so the log still accounts for every entry once the
   *  record is gone. Absent when there are none. */
  log_entries?: string[];
  changed_at: string;
  /** On a deletion the owner decided, the owner's request-key signature
   *  over the account, the run and its record hash. */
  owner_signature?: OwnerSignature;
  signal: { signal_account: string; signal_sequence: number; signal_previous_hash: Hex64 };
  deletion_hash: Hex64;
  anchor?: unknown;
}

/** A deleted job step's own links, as its job link held them, sealed in its
 *  {@link RunDeletion} tombstone so the job stays checkable without the
 *  record. The server leaves out an empty list and a false `final`. */
export interface DeletedJobLinks {
  /** The records the step followed: sorted, distinct, 64 lowercase hex
   *  characters each, at most 64. */
  previous_record_hashes?: string[];
  /** Its links to other accounts' records: the same form, at most 16. */
  external_previous?: string[];
  /** True when the step closed the job. */
  final?: boolean;
  /** The receipt hash of the program refusal the deleted step was sent
   *  again after, as the server sealed it in the step's job block; absent
   *  when the step was not sent again after one. */
  blocked_attempt_hash?: string;
}

/** Returned by {@link VerdifaxClient.setAccountSetting}. */
export interface AccountSettingResult {
  ok: boolean;
  setting: AccountSetting;
  value: AccountSettingValue;
  /** The change sealed, or null when the value was already set and nothing
   *  changed. */
  account_change: AccountChange | null;
}

/** Returned by {@link VerdifaxClient.deleteRun} and
 *  {@link VerdifaxClient.adminDeleteRun}. */
export interface RunDeletionResult {
  ok: boolean;
  run_id: number;
  deleted: boolean;
  run_deletion: RunDeletion;
}

/** Returned by {@link VerdifaxClient.adminReplaceOwnerKey}. It never holds
 *  the link or a key: the link goes by email to the address on file, and
 *  the new key is made when the owner opens it. */
export interface OwnerKeyReplacement {
  ok: boolean;
  /** The account, `account-N`. */
  account_id: string;
  /** When the link stops working, RFC 3339 UTC. */
  claim_expires: string;
  /** The request, sealed in the account's feed as Verdifax's decision. */
  account_change: AccountChange;
  /** Whether the email was sent: `stage` is `sent`, `not_configured` or
   *  `send_failed`. */
  email: { ok: boolean; stage: string; error?: string };
}

/** Options of {@link VerdifaxClient.setAccountSetting} and
 *  {@link VerdifaxClient.deleteRun}. */
export interface OwnerChangeOptions {
  /** The account's label, `account-N`, that the signature names. Left out,
   *  it is read from GET /account. */
  accountId?: string;
}

/** Returned by {@link VerdifaxClient.setAccountTimeZone}. */
export interface AccountTimeZone {
  ok: boolean;
  account_id: string;
  time_zone: string;
}

/** Returned by {@link VerdifaxClient.getAccount}. */
export interface AccountInfo extends Account {
  ok: boolean;
}

/** One of an account's keys, without its secret. */
export interface AccountKey {
  id: number;
  name: string;
  account_id: string;
  /** True for an owner key, which manages the account and cannot run
   *  anything. */
  owner: boolean;
  tier: string;
  created_at: string;
  last_used_at: string;
  run_count: number;
  revoked: boolean;
  expires_at?: string;
  /** A member key's tool allowlist, when its owner granted one (round 64). */
  allowed_tools?: AllowedTool[];
}

/** A name a member key's tool allowlist may hold (round 64): a
 *  verdifax-mcp tool, or `account_stop`, which lets the key place the
 *  owner's stop and never lift one. Owner powers and approver keys can
 *  never be granted. */
export type AllowedTool =
  | "verify_record"
  | "verify_feed"
  | "get_record"
  | "list_records"
  | "read_feed"
  | "list_pending_signoffs"
  | "get_signoffs"
  | "test_policy"
  | "seal_decision"
  | "prepare_signoff"
  | "account_stop";

/** Returned by {@link VerdifaxClient.listAccountKeys}. */
export interface AccountKeyList {
  ok: boolean;
  account_id: string;
  keys: AccountKey[];
}

/** A new key with its secret, which is shown this once. */
export interface CreatedAccountKey extends AccountKey {
  ok: boolean;
  secret: string;
  /** True when the key needs a request key before it can run. */
  request_key_required: boolean;
  hint: string;
}

/** Returned by {@link VerdifaxClient.revokeAccountKey}. */
export interface AccountKeyRevocation {
  ok: boolean;
  id: number;
  revoked: boolean;
}

/** Options for {@link VerdifaxClient.createAccountKey}. */
export interface CreateAccountKeyOptions {
  /** RFC 3339 or YYYY-MM-DD. */
  expiresAt?: string;
  /** The tool allowlist to grant the new member key (round 64): one or
   *  more distinct names. The server seals it, sorted, in the key's
   *  key.created record, and then refuses the key on every route outside
   *  the routes those tools call. Left out, the key is made as before. */
  allowedTools?: AllowedTool[];
}

/** Options for {@link VerdifaxClient.adminCreateAccount}. */
export interface AdminCreateAccountOptions {
  /** `trial` when left out. */
  tier?: KeyTier;
  /** When the owner key expires: RFC 3339 or YYYY-MM-DD. */
  expiresAt?: string;
}

/** Returned by {@link VerdifaxClient.adminCreateAccount}: the account and
 *  its first owner key, with the secret. */
export interface AdminCreateAccountResponse {
  ok: boolean;
  account: Account;
  owner_key: CreatedAccountKey;
}

/** Projection returned by {@link VerdifaxClient.adminListKeys}.
 *  Secrets are NEVER surfaced, only metadata. */
export interface AdminAPIKey {
  id: number;
  name: string;
  created_at: string;
  last_used_at?: string;
  run_count: number;
  revoked: boolean;
}

// ── Sign-off ────────────────────────────────────────────────────

/** The kind of result a sign-off names: a completed run's record, a
 *  refused or halted run's receipt, or a whole job by its final step. */
export type SignOffTargetKind = "record" | "receipt" | "job";

/** An approver's decision on one result. */
export type SignOffDecision = "approve" | "reject";

/** The exact result a sign-off names, by what its public-log entry
 *  covers. */
export interface SignOffTarget {
  kind: SignOffTargetKind;
  /** The run: for a job, the run of its final step. */
  run_id: number;
  /** What the result's public-log entry covers. For a record, its
   *  `bundle_anchor.anchored_digest` in the bundle
   *  {@link VerdifaxClient.getRunArtifacts} returns. For a receipt, its
   *  hash. For a job, the final step's record digest, read the same way
   *  as a record's. 64 lowercase hex characters. */
  digest: Hex64;
  /** The job, for a job target only. */
  job_id?: string;
}

/** One record made public or withdrawn by the account's owner,
 *  verdifax.run-publication.v1: sealed with its place in the account's signal
 *  feed and anchored on the public log. `verdifax-verify --signals` reads it
 *  since v0.24.0. Save it as the server sent it. */
export interface RunPublication {
  format: string;
  /** `run.published` or `run.unpublished`. */
  action: "run.published" | "run.unpublished";
  /** Who decided: `owner`, or `verdifax_admin` when a Verdifax admin key
   *  withdrew the record. Absent on a v1 publication, which was the owner's. */
  decided_by?: "owner" | "verdifax_admin";
  run_id: number;
  /** The record's own hash, so the publication binds the exact record. */
  record_hash: Hex64;
  /** The record's job and step, when it has one. */
  job_id?: string;
  step_id?: string;
  changed_at: string;
  /** The record's place in the account's signal feed. */
  signal: { signal_account: string; signal_sequence: number; signal_previous_hash: Hex64 };
  publication_hash: Hex64;
  /** The public-log anchor; absent while the entry is still being anchored. */
  anchor?: unknown;
}

/** The account's rules in force when a run was sealed, as a `run.sealed`
 *  entry carries them in `rules_at_seal`, and as the receipt of a refused,
 *  halted or failed run carries them in its `receipt_context` from verifier
 *  v0.52.0's server release on. `hardware` and `program_check`
 *  are both present whenever the field is, each with its `value` and its
 *  `source` (`account`, `default` or `server`). `program_record` is present
 *  only with the value `revoked`: the program record the run named was
 *  revoked while the run was in flight. The run's own record still states
 *  the rules it started with. */
export interface RulesAtSeal {
  hardware: HardwareRequirement;
  program_check: ProgramRequirement;
  program_record?: "revoked";
}

/** One successful run of an account, verdifax.run-sealed.v1: the entry of a
 *  `run.sealed` feed event, sealed with its place in the account's signal
 *  feed and anchored on the public log, so the feed lists every successful
 *  run. `verdifax-verify --signals` reads it since v0.28.0. Save it as the
 *  server sent it. */
export interface RunSealedRecord {
  format: string;
  run_id: number;
  /** The record's own hash, so the event binds the exact record. */
  record_hash: Hex64;
  /** The record's job and step, when it has one. */
  job_id?: string;
  step_id?: string;
  sealed_at: string;
  /** The event's place in the account's signal feed. */
  signal: { signal_account: string; signal_sequence: number; signal_previous_hash: Hex64 };
  /** The run's setup fingerprint (round 64), present only when the policy
   *  in force watches the setup (watch_setup). A refused run's receipt
   *  context carries the same field when the watch counts refused runs. */
  setup_hash?: Hex64;
  /** The response target the policy declares for this result (round 64),
   *  present only when the rule's `signoff.within` asks for it to be sealed
   *  in the result (`seal_in_result`) and the result requires a sign-off. */
  signoff_target?: SealedTarget;
  /** The account's rules in force when the run was sealed, present only
   *  when the account's hardware requirement or program check changed, or
   *  the program record the run named was revoked, while the run was in
   *  flight. The run's own record still states the rules it started with.
   *  From verifier v0.52.0's server release on, the receipt of a refused,
   *  halted or failed run carries the same field in its `receipt_context`. */
  rules_at_seal?: RulesAtSeal;
  run_sealed_hash: Hex64;
  /** The public-log anchor; absent while the entry is still being anchored. */
  anchor?: unknown;
}

/** A restore gap, verdifax.restore-gap.v1: after a restore from backup, one
 *  of the account's chains (`signals`, `signoffs`, `policy` or
 *  `account-policy`) skips places `lost_from` to `lost_to`, which may hold
 *  entries the restore lost, so no place on the public log is ever reused.
 *  It is the entry of a `chain.gap` feed event, sealed and anchored, and it
 *  sits in its place in a sign-off or policy history. `verdifax-verify`
 *  accepts a skip in a chain only through one, since v0.28.0. */
export interface RestoreGapRecord {
  format: "verdifax.restore-gap.v1";
  chain: "signals" | "signoffs" | "policy" | "account-policy";
  /** The key whose policy chain it is, for the `policy` chain only. */
  key_id?: number;
  lost_from: number;
  lost_to: number;
  recorded_at: string;
  signal: { signal_account: string; signal_sequence: number; signal_previous_hash: Hex64 };
  restore_gap_hash: Hex64;
  anchor?: unknown;
}

/** An interrupted record, verdifax.chain-interrupted.v1: a sign-off or
 *  policy change took place `place` of its chain (`signoffs`, `policy` or
 *  `account-policy`), and the public log never confirmed its entry. The
 *  record closes that place and names the record that was being logged and
 *  the leaf its entry would carry, so an entry the log may hold is still
 *  named. It is the entry of a `chain.interrupted` feed event, sealed and
 *  anchored, and it sits in its place in a sign-off or policy history.
 *  `verdifax-verify` accepts a skipped place only through one, since v0.29.0. */
export interface ChainInterruptedRecord {
  format: "verdifax.chain-interrupted.v1";
  chain: "signoffs" | "policy" | "account-policy";
  /** The key whose policy chain it is, for the `policy` chain only. */
  key_id?: number;
  place: number;
  record_kind: "signoff" | "policy_activation";
  planned_record_hash: Hex64;
  planned_leaf: Hex64;
  recorded_at: string;
  signal: { signal_account: string; signal_sequence: number; signal_previous_hash: Hex64 };
  interrupted_hash: Hex64;
  anchor?: unknown;
}

/** The head of the account's sign-off chain, verdifax.signoff-head.v1: the
 *  last item of {@link VerdifaxClient.getSignOffHistory}. Verdifax states the
 *  chain's highest place, taken by a sign-off or closed by a restore gap or
 *  an interrupted record, and the hash of its newest sign-off, and anchors the
 *  statement on the public log. `verdifax-verify --signoff-history` then says
 *  the history is complete as of the log's integration time, and requires it
 *  when a rule requires a person's sign-off, since v0.31.0 (round 59, N16). */
export interface SignOffHeadRecord {
  format: "verdifax.signoff-head.v1";
  chain_id: string;
  sequence: number;
  head_hash: Hex64;
  stated_at: string;
  head_statement_hash: Hex64;
  anchor?: unknown;
}

/** The answer to {@link VerdifaxClient.publishRun} and
 *  {@link VerdifaxClient.unpublishRun}: the run's public state, its links
 *  while public, and the publication the call sealed, null when the run was
 *  already in the asked state. */
export interface PublicationResult {
  ok: boolean;
  run_id: number;
  public: boolean;
  /** Where the record's audit bundle is served, while it is public and has one. */
  public_bundle_url?: string;
  /** Where a stopped run's sealed receipt is served, while it is public; a
   *  stopped run has no bundle address (R156). */
  public_receipt_url?: string;
  verify_url: string;
  publication: RunPublication | null;
}

/** One sign-off, verdifax.signoff.v1, as the server records it and
 *  `verdifax-verify --signoff` and `--signoff-history` read it. */
export interface SignOffRecord {
  format: string;
  /** The account's chain, `account-N`. */
  chain_id: string;
  sequence: number;
  /** The sign-off this one follows, or 64 zeros for the account's first. */
  previous_signoff_hash: Hex64;
  target: SignOffTarget;
  decision: SignOffDecision;
  /** SHA-256 of the approver's note, when there was one. The note's text
   *  never reaches Verdifax. */
  note_hash?: string;
  /** The base64 Ed25519 public key of the approver who signed. */
  approver_key: string;
  /** Base64 Ed25519 signature by the approver key. */
  signature: string;
  signed_at: string;
  nonce: string;
  recorded_at: string;
  signoff_hash: Hex64;
  /** Where the sign-off was logged on the public log. */
  anchor?: Record<string, unknown>;
}

/** What an approver signs against: the account's chain and its newest
 *  sign-off. Returned by {@link VerdifaxClient.getNewestSignOff}. */
export interface NewestSignOff {
  ok: boolean;
  /** The account's chain, `account-N`. */
  chain_id: string;
  /** The newest sign-off's hash, or 64 zeros when there is none yet. */
  newest_signoff_hash: Hex64;
  /** The newest sign-off's place in the chain, 0 when there is none. */
  sequence: number;
}

/** The approver key's part of a sign-off. */
export interface SignOffSignature {
  /** The base64 Ed25519 public key of the approver. */
  approver_key: string;
  /** Base64 Ed25519 signature by the approver key. */
  signature: string;
  /** RFC 3339 UTC with whole seconds. */
  signed_at: string;
  /** 16 random bytes as 32 lowercase hex characters, fresh per sign-off. */
  nonce: string;
}

/** Options for {@link VerdifaxClient.signOff}. */
export interface SignOffOptions {
  /** The approver's note. It is hashed on this machine and only its
   *  SHA-256 is sent and signed: the text never reaches Verdifax. Keep the
   *  text yourself to show it matches the hash. */
  note?: string;
  /** Use the owner key's routes, /account/signoffs/newest and
   *  /account/signoffs, instead of a member key's. */
  asOwner?: boolean;
}

/** For a method that serves both a member key's route and the owner
 *  key's /account route. */
export interface AsOwnerOptions {
  /** Use the owner key's /account route. */
  asOwner?: boolean;
}

/** An approver key's public key and the proof that its holder has the
 *  private key, from {@link approverKeyProof}. */
export interface ApproverKeyProof {
  /** Base64 of the raw 32-byte public key. */
  public_key: string;
  /** Base64 Ed25519 signature over verdifax.approver-key.v1, a zero byte
   *  and the base64 public key. */
  proof: string;
}

/** An approver key registered to an account. A key is not an identity:
 *  `name` is the label the owner gave it. */
export interface Approver {
  id: number;
  public_key: string;
  name: string;
  /** The account, `account-N`. */
  account_id: string;
  registered_at: string;
  revoked: boolean;
  revoked_at?: string;
}

/** Returned by {@link VerdifaxClient.registerApprover}. */
export interface ApproverRegistration extends Approver {
  ok: boolean;
}

/** Returned by {@link VerdifaxClient.listApprovers}: revoked keys
 *  included. */
export interface ApproverList {
  ok: boolean;
  account_id: string;
  approvers: Approver[];
}

/** Returned by {@link VerdifaxClient.revokeApprover}. */
export interface ApproverRevocation {
  ok: boolean;
  id: number;
  revoked: boolean;
}

// ── Signal feed ─────────────────────────────────────────────────

/** The kind of a control signal. Each is also a CloudEvents type,
 *  `com.verdifax.` and the kind. */
export type SignalKind =
  | "run.refused"
  | "run.halted"
  | "run.failed"
  | "policy.changed"
  | "signoff.recorded"
  /** An approver key registered or revoked, and below, a key created or
   *  revoked. Each entry is a key change, `verdifax.key-change.v1`, or
   *  `verdifax.key-change.v2`, which also seals who decided in
   *  `decided_by`: `owner` or `verdifax_admin`. */
  | "approver.registered"
  | "approver.revoked"
  | "key.created"
  | "key.revoked"
  | "run.published"
  | "run.unpublished"
  /** A restore from backup made one of the account's chains skip places its
   *  entries may have held; the gap is sealed and on the public log. */
  | "chain.gap"
  /** A successful run, so the feed is a complete account ledger. */
  | "run.sealed"
  /** A sign-off or policy change the public log never confirmed: its place
   *  in its chain is closed by a sealed, anchored record naming the entry it
   *  would have made. */
  | "chain.interrupted"
  /** A change to the account's settings or to one of its keys' terms, by
   *  the owner or by Verdifax, including each request key registered,
   *  rotated or cleared: its entry is an {@link AccountChange}. */
  | "account.changed"
  /** One of the account's records deleted, by the owner or by Verdifax: its
   *  entry is the {@link RunDeletion} tombstone. */
  | "run.deleted"
  /** Round 64. The owner or Verdifax placed, or lifted, its own stop on the
   *  account: the entry is an {@link AccountStopRecord}. */
  | "account.stopped"
  | "account.resumed"
  /** A run's setup facts differ from the last ones the policy's setup
   *  watch saw: the entry is a {@link SetupChangeRecord}. */
  | "setup.changed"
  /** The review date an activation's policy declares has passed while it
   *  is in force: the entry is a {@link PolicyReviewDueRecord}. */
  | "review.due"
  /** A response target the policy declares passed with no sign-off of the
   *  kind it compares. */
  | "signoff.target_passed"
  /** A sign-off refused because a stop whose scope refuses sign-offs
   *  stood: the entry is a {@link SignOffRefusalRecord}. It is not a
   *  sign-off, and {@link pendingSignOffs} never counts it as one. */
  | "signoff.refused";

/** The feed place a round 64 record seals. */
export interface SignalPlace {
  signal_account: string;
  signal_sequence: number;
  signal_previous_hash: Hex64;
}

/** A setup change, verdifax.setup-change.v1: the entry of a `setup.changed`
 *  event (round 64). It states what the request declared
 *  (`declared_by_caller`) and what Verdifax's AI review stated about itself
 *  (`attested_by_verdifax`), each as stated; it never says which model ran.
 *  `verdifax-verify` reads it from v0.38.0. Save it as the server sent it. */
export interface SetupChangeRecord {
  format: "verdifax.setup-change.v1";
  run_id: number;
  /** `record` for an allowed run, or the stopped run's receipt kind. */
  record_kind: string;
  record_hash: Hex64;
  /** `account`, or `key-N` for one key. */
  scope: string;
  activation_hash: Hex64;
  fields: string[];
  /** Empty for the first setup the watch saw in its scope. */
  previous_setup_hash: string;
  setup_hash: Hex64;
  setup: {
    declared_by_caller?: {
      model_provider?: string;
      model_name?: string;
      model_version?: string;
      model_temperature?: string;
      prompt_hash?: string;
      client_name?: string;
      client_version?: string;
    };
    attested_by_verdifax?: {
      review_model?: string;
      review_prompt_id?: string;
      review_checker_id?: string;
    };
  };
  changed_at: string;
  signal: SignalPlace;
  setup_change_hash: Hex64;
  anchor?: Record<string, unknown>;
}

/** A policy review date passed, verdifax.policy-review-due.v1: the entry
 *  of a `review.due` event (round 64), sealed once per activation when the
 *  review date its policy declares passes while it is still in force. */
export interface PolicyReviewDueRecord {
  format: "verdifax.policy-review-due.v1";
  /** `api-key-N` or `account-N`. */
  chain_id: string;
  activation_sequence: number;
  activation_hash: Hex64;
  document_hash: Hex64;
  activated_at: string;
  review_by?: string;
  interval_days?: number;
  due_at: string;
  statement: string;
  stated_at: string;
  signal: SignalPlace;
  review_due_hash: Hex64;
  anchor?: Record<string, unknown>;
}

/** A stop's scope: what it leaves working. */
export interface StopScope {
  /** Sign-offs on results already sealed: accepted (the default) or
   *  refused while the stop stands. */
  signoffs: "accept" | "refuse";
  /** Webhook deliveries: they continue (the default) or wait until the
   *  stop is lifted. */
  webhooks: "continue" | "pause";
}

/** An account stop placed or lifted, verdifax.account-stop.v1: the entry
 *  of an `account.stopped` or `account.resumed` event (round 64). The
 *  owner and Verdifax each hold a stop of their own and lift only their
 *  own. The record states who stopped or resumed the account, when, with
 *  what scope and how many runs were already in progress; a stop touches
 *  no key. */
export interface AccountStopRecord {
  format: "verdifax.account-stop.v1";
  action: "stop" | "resume";
  decided_by: "owner" | "verdifax_admin";
  /** The account key that asked; absent for Verdifax. */
  key_id?: number;
  /** A stop's scope; a resume carries none. */
  scope?: StopScope;
  /** SHA-256 of the reason text sent; the text is not kept. */
  reason_sha256?: string;
  runs_in_progress: number;
  /** On a resume, the feed place of the stop it lifts. */
  lifts_sequence?: number;
  /** The owner's request-key signature: on every owner resume, and on an
   *  owner stop when one came. */
  owner_signature?: OwnerSignature;
  /** On an owner stop sent without a signature, the fixed statement that
   *  the record is the server's word. */
  unsigned?: string;
  changed_at: string;
  signal: SignalPlace;
  account_stop_hash: Hex64;
  anchor?: Record<string, unknown>;
}

/** A sign-off refused during a stop, verdifax.signoff-refusal.v1: the
 *  entry of a `signoff.refused` event (round 64). It keeps the attempt
 *  exactly as the approver signed it. It is not a sign-off. */
export interface SignOffRefusalRecord {
  format: "verdifax.signoff-refusal.v1";
  chain_id: string;
  previous_signoff_hash: Hex64;
  target: SignOffTarget;
  decision: SignOffDecision;
  note_hash?: string;
  approver_key: string;
  approver_id: number;
  signature: string;
  signed_at: string;
  nonce: string;
  /** The feed place of the stop that refused it. */
  stop_sequence: number;
  reason_code: "ACCOUNT_STOPPED";
  refused_at: string;
  signal: SignalPlace;
  signoff_refusal_hash: Hex64;
  anchor?: Record<string, unknown>;
}

/** One stop standing on an account, as GET /account/stop shows it. */
export interface StopHold {
  holder: "owner" | "verdifax";
  /** The feed place of the stop's `account.stopped` event. */
  stop_sequence: number;
  stopped_at: string;
  scope: StopScope;
}

/** Returned by {@link VerdifaxClient.getAccountStop}. */
export interface AccountStopState {
  ok: boolean;
  account_id: string;
  /** True while any stop stands: the account runs only when neither the
   *  owner's nor Verdifax's stands. */
  stopped: boolean;
  holds: StopHold[];
  /** The owner's setting for Verdifax's own stop. */
  verdifax_stop: AccountSettingValue;
  runs_in_progress: number;
}

/** Returned by the stop and resume methods: the record sealed and the
 *  stops now standing. */
export interface AccountStopResult {
  ok: boolean;
  account_id: string;
  stopped: boolean;
  holds: StopHold[];
  account_stop: AccountStopRecord;
}

/** Options for {@link VerdifaxClient.stopAccount}. */
export interface StopAccountOptions {
  /** `accept` (the default) or `refuse` sign-offs while the stop stands. */
  signoffs?: "accept" | "refuse";
  /** `continue` (the default) or `pause` webhook deliveries. */
  webhooks?: "continue" | "pause";
  /** Optional text of at most 1000 bytes; only its SHA-256 is sealed. */
  reason?: string;
  /** Send the stop with no request-key signature. The record then seals
   *  the server's word that this key asked. A member key its owner granted
   *  `account_stop` sends only an unsigned stop. */
  unsigned?: boolean;
  /** The owner key's id, which the signature names. Left out, it is read
   *  from GET /account/keys: the one owner key not revoked. */
  keyId?: number;
  /** The account's label, `account-N`. Left out, it is read from GET
   *  /account. */
  accountId?: string;
}

/** Options for {@link VerdifaxClient.resumeAccount}. */
export interface ResumeAccountOptions {
  /** The feed place of the owner's stop to lift. Left out, it is read from
   *  GET /account/stop. */
  liftsSequence?: number;
  /** Optional text of at most 1000 bytes; only its SHA-256 is sealed. */
  reason?: string;
  /** The owner key's id; as for {@link StopAccountOptions}. */
  keyId?: number;
  /** The account's label; as for {@link StopAccountOptions}. */
  accountId?: string;
}

/** Options for {@link VerdifaxClient.adminStopAccount}. */
export interface AdminStopAccountOptions {
  signoffs?: "accept" | "refuse";
  webhooks?: "continue" | "pause";
  reason?: string;
}

/** Options for {@link VerdifaxClient.adminResumeAccount}. */
export interface AdminResumeAccountOptions {
  /** The feed place of Verdifax's stop. Left out, the server lifts the one
   *  that stands. */
  liftsSequence?: number;
  reason?: string;
}

/** The fields {@link accountStopSubject} reads. */
export interface AccountStopSubjectFields {
  action: "stop" | "resume";
  /** The owner key's id. */
  keyId: number;
  signoffs?: "accept" | "refuse";
  webhooks?: "continue" | "pause";
  /** A resume's stop, by its feed place. */
  liftsSequence?: number;
  reason?: string;
}

/** The Verdifax event inside a {@link SignalEvent}, verdifax.signal.v1. */
export interface SignalEventData {
  /** `verdifax.signal.v1`. */
  form: string;
  kind: SignalKind | (string & {});
  /** The account, `account-N`. */
  account: string;
  /** The event's place in the account's feed, from 1. */
  sequence: number;
  /** The previous event's `event_hash`, or 64 zeros for the account's
   *  first event. */
  previous_signal_hash: Hex64;
  /** {@link signalEventHash} of the kind, the entry's hash and the place. */
  event_hash: Hex64;
  run_id?: number;
  api_key_id?: number;
  /** A short reason a reader can route on, for a refused, halted or
   *  failed run. */
  reason?: string;
  /** The sealed entry the event names, in the exact form
   *  `verdifax-verify` reads. Null on an event whose entry is a record that
   *  was deleted, the receipt event of a refused, halted or failed run: the
   *  record's tombstone is then in `deleted`. An event that is its own
   *  sealed record, such as `run.sealed`, keeps its entry. */
  entry: Record<string, unknown> | null;
  /** On an event whose entry is a record that was deleted, that record's
   *  sealed {@link RunDeletion} tombstone, served in place of the entry. The
   *  event's hash then covers the record hash the tombstone names, so the
   *  feed still verifies without the record. Like every object read from
   *  the server, it keeps its exact text in `sealedJson`. */
  deleted?: RunDeletion;
}

/** One control signal, as a CloudEvents 1.0 envelope. */
export interface SignalEvent {
  specversion: string;
  /** `account-N/SEQUENCE`. */
  id: string;
  source: string;
  /** `com.verdifax.` and the kind. */
  type: string;
  time: string;
  datacontenttype: string;
  data: SignalEventData;
}

/** The head of an account's signal feed, verdifax.feed-head.v1: a
 *  statement Verdifax makes when it serves the feed's end, naming the feed's
 *  highest event (`sequence`) and that event's hash (`head_hash`), anchored
 *  on the public log. It is not an event. `verdifax-verify --signals` then
 *  says the saved feed is complete as of the log's integration time for that
 *  entry, and fails a feed that ends below the head's event; without a head
 *  it says a later event may exist. Like every object read from the server,
 *  it keeps its exact text in `sealedJson`. */
export interface FeedHead {
  format: "verdifax.feed-head.v1";
  /** The account, `account-N`. */
  account: string;
  sequence: number;
  head_hash: Hex64;
  stated_at: string;
  head_statement_hash: Hex64;
  /** The public-log anchor, receipt kind `feed_head`. */
  anchor?: unknown;
}

/** One page of the feed. Returned by {@link VerdifaxClient.getSignals}. */
export interface SignalPage {
  /** The events after the place asked for, oldest first. */
  events: SignalEvent[];
  /** The place to read from next: the last event's sequence, or the
   *  place asked for when the page is empty. */
  next_after: number;
  /** The newest sequence in the account's feed, 0 when it is empty. */
  newest: number;
  /** On a page that reaches the feed's end, the feed's head statement.
   *  A page that stops before the end, or whose head could not be made and
   *  anchored, carries none. */
  head?: FeedHead;
}

/** Returned by {@link VerdifaxClient.followSignals}: the events, one at a
 *  time, and `head`, the newest feed head kept. The head is never handed
 *  out as an event. */
export interface SignalFollower
  extends AsyncGenerator<SignalEvent, void, undefined> {
  /** The newest {@link FeedHead} kept: the head of a page that reaches the
   *  feed's end, whose `sequence` is the page's `next_after` and whose
   *  `head_hash` is the `event_hash` of the last event the caller finished,
   *  kept once the caller has moved past every event on that page. It
   *  states the feed through the last event the caller handled, never
   *  beyond it. A head on a page the caller stopped inside, or one that
   *  does not match the page's `next_after` or the last event's hash, is
   *  not kept. Before the caller finishes an event in this follow, the last
   *  event's hash is the `afterEventHash` option, when given. Undefined
   *  until a head is kept. Read-only. */
  readonly head: FeedHead | undefined;
}

/** Options for {@link VerdifaxClient.getSignals}. */
export interface GetSignalsOptions {
  /** The last sequence already read. 0, the default, reads from the start. */
  after?: number;
  /** 1 to 500 events. The server's default is 100. */
  limit?: number;
  /** 0 to 25 seconds to hold the request open when there is no event yet.
   *  Defaults to 0. */
  wait?: number;
  /** Read GET /account/signals with the owner key instead of GET /signals
   *  with a feed key. */
  asOwner?: boolean;
}

/** Options for {@link VerdifaxClient.followSignals}. */
export interface FollowSignalsOptions {
  /** The last sequence already read. 0, the default, reads from the start. */
  after?: number;
  /** 0 to 25 seconds each read waits for the next event. Defaults to 25. */
  wait?: number;
  /** Read GET /account/signals with the owner key instead of GET /signals
   *  with a feed key. */
  asOwner?: boolean;
  /** Called with each newer feed head the follower keeps, once the caller
   *  has moved past every event on the head's page, and before the next
   *  page is read: the same head as the follower's `head`. A head already
   *  kept is not passed again. What it throws ends the follow loop
   *  unchanged. Anything but a function is refused before sending. */
  onHead?: (head: FeedHead) => void;
  /** The `event_hash` of event `after`, as you saved it with that event's
   *  sequence: 64 lowercase hex characters. A follower resuming at the
   *  feed's end has no new event to finish, so with it the follower keeps
   *  a head for event `after` that names this hash. Left out, a head is
   *  kept only once you finish an event in this follow; an empty string is
   *  the same as leaving it out. Anything else is refused before sending. */
  afterEventHash?: string;
}

/** Options for {@link VerdifaxClient.createFeedKey}. */
export interface CreateFeedKeyOptions {
  /** RFC 3339 or YYYY-MM-DD. */
  expiresAt?: string;
}

/** A new feed key with its secret, which is shown this once. A feed key
 *  reads the account's signal feed and nothing else. Returned by
 *  {@link VerdifaxClient.createFeedKey}. */
export type CreatedFeedKey = CreatedAccountKey;

/** Returned by {@link VerdifaxClient.revokeFeedKey}. */
export interface FeedKeyRevocation {
  ok: boolean;
  id: number;
  revoked: boolean;
}

/** Options for {@link VerdifaxClient.createWebhook}. */
export interface CreateWebhookOptions extends OwnerChangeOptions {
  /** The kinds to deliver, each once. Empty or left out takes every kind. */
  types?: SignalKind[];
}

/** A webhook subscription, without its secret. */
export interface Webhook {
  id: number;
  url: string;
  /** The kinds it delivers. Empty means every kind. */
  types: SignalKind[];
  created_at: string;
}

/** A new webhook subscription with its secret, `whsec_` and base64,
 *  which is shown this once. Check each delivery with it using
 *  {@link verifyWebhook}. Returned by {@link VerdifaxClient.createWebhook}. */
export interface CreatedWebhook extends Webhook {
  ok: boolean;
  secret: string;
  hint: string;
  /** The subscription's record in the account's feed (round 62),
   *  `webhook.subscribed`, signed by the owner's request key. */
  account_change: AccountChange;
}

/** Returned by {@link VerdifaxClient.listWebhooks}. */
export interface WebhookList {
  ok: boolean;
  webhooks: Webhook[];
}

/** Returned by {@link VerdifaxClient.deleteWebhook}. */
export interface WebhookDeletion {
  ok: boolean;
  id: number;
  deleted: boolean;
  /** The removal's record in the account's feed (round 62),
   *  `webhook.deleted`, signed by the owner's request key. */
  account_change: AccountChange;
}

/** Options for {@link VerdifaxClient.listWebhookDeliveries}. */
export interface ListWebhookDeliveriesOptions {
  /** 1 to 500 deliveries. The server's default is 50. */
  limit?: number;
}

/** One delivery of one event to a webhook. A delivery is a copy: the pull
 *  feed and the public log are the record. */
export interface WebhookDelivery {
  /** The event's place in the account's feed. */
  sequence: number;
  /** `pending`, `delivered` or `failed`. */
  status: string;
  attempts: number;
  last_status_code: number;
  last_error: string;
  created_at: string;
  delivered_at?: string;
  next_attempt_at?: string;
}

/** Returned by {@link VerdifaxClient.listWebhookDeliveries}: the newest
 *  deliveries first. */
export interface WebhookDeliveryList {
  ok: boolean;
  webhook_id: number;
  deliveries: WebhookDelivery[];
}

/** The headers of a webhook delivery: a fetch `Headers`, or an object such
 *  as Node's `req.headers`. Names are read without regard to case. */
export type WebhookHeaders =
  | { get(name: string): string | null }
  | Record<string, string | string[] | undefined>;

/** Options for {@link verifyWebhook}. */
export interface VerifyWebhookOptions {
  /** How far, in seconds, `webhook-timestamp` may be from `now` in either
   *  direction. Defaults to 300. */
  toleranceSeconds?: number;
  /** The time to check the timestamp against. Defaults to the current
   *  time. */
  now?: Date;
}

/** An event's place in its account's feed, for {@link signalEventHash}. */
export interface SignalEventHashFields {
  /** The account, `account-N`. */
  account: string;
  /** The event's sequence, a whole number. */
  sequence: number;
  /** The previous event's hash, or 64 zeros for the account's first. */
  previousSignalHash: string;
}

/** The AI review's record of one answer it read: the review setup, the
 *  SHA-256 of the trace it checked, the checker, what the account policy
 *  chose a contradiction finding does, the outcome and the finding. */
export interface AivpReview {
  formula: string;
  prompt_id: string;
  model: string;
  trace_hash: Hex64;
  checker_id: string;
  contradiction_mode: "halt" | "record";
  contradiction_outcome: "clean" | "halted" | "recorded";
  finding?: AivpFinding;
}

/** The contradiction the review's checker found: two trace nodes, by id,
 *  and the opposing terms in them. */
export interface AivpFinding {
  node_a: string;
  node_b: string;
  term: string;
  opposite: string;
}

// ── Board summary, response times and the rule in force (round 64) ──

/** A response target as a record seals it (round 64): `within` seconds,
 *  the end point it is compared with (`first_signoff`, `first_approval` or
 *  `decision_in_force`) and how its passing is stated (`event`, `head` or
 *  `both`). A run.sealed entry carries it as `signoff_target`, and a
 *  refused run's receipt context as `response_target`, only when the
 *  customer's policy asks for it. It is the customer's own target, never
 *  Verdifax's judgement. */
export interface SealedTarget {
  within: number;
  compare: "first_signoff" | "first_approval" | "decision_in_force";
  notice: "event" | "head" | "both";
}

/** One figure of a period summary: its name, its value and the digest of
 *  the exact list of feed events it counts. */
export interface SummaryFigure {
  name: string;
  value: number;
  events_digest: Hex64;
}

/** A period summary, verdifax.period-summary.v1 (round 64): Verdifax's
 *  statement of the figures the counting rules give over the account's
 *  feed for a period, up to a feed head on the public log, anchored as its
 *  own public-log entry. The SDK returns it as sealed and never recounts
 *  it; `verdifax-verify` recounts it from the feed. Like every object read
 *  from the server, it keeps its exact text in `sealedJson`. */
export interface PeriodSummary {
  format: "verdifax.period-summary.v1";
  account: string;
  from: string;
  to: string;
  counting_rules: string;
  head_sequence: number;
  head_hash: Hex64;
  head_statement_hash: Hex64;
  figures: SummaryFigure[];
  stated_at: string;
  summary_hash: Hex64;
  anchor?: unknown;
}

/** The answer of {@link VerdifaxClient.createSummary}: the summary's id,
 *  whether it was already sealed for this period over this feed (`reused`,
 *  HTTP 200) or sealed now (HTTP 201), and the summary as sealed. */
export interface SummaryAnswer {
  id: number;
  reused: boolean;
  summary: PeriodSummary;
  /** The feed-head statement the summary counted up to, as put on the
   *  public log; save it beside the summary for `--summary-head`. */
  head?: FeedHead;
}

/** One row of {@link VerdifaxClient.listSummaries}. */
export interface SummaryListItem {
  id: number;
  from: string;
  to: string;
  head_sequence: number;
  stated_at: string;
  summary_hash: Hex64;
  on_public_log: boolean;
  log_entry_id?: string;
}

/** The answer of {@link VerdifaxClient.listSummaries}, newest first. */
export interface SummaryList {
  summaries: SummaryListItem[];
  limit: number;
}

/** Options for {@link VerdifaxClient.getResponseTimes}. */
export interface ResponseTimesOptions {
  /** A target in whole seconds, 1 to 31622400, for each result that seals
   *  none, compared with its first sign-off. */
  target?: number;
  /** Include the feed the report was counted from, so it can be checked
   *  offline. */
  pack?: boolean;
}

/** The target a result is measured against in the report. `source` is
 *  `sealed` (the policy's, sealed in the result) or `request` (the one the
 *  request gave). */
export interface ResultTarget {
  within: number;
  compare: string;
  notice?: string;
  source: "sealed" | "request";
}

/** One end point of a result's wait: the sign-off event, its decision, its
 *  sealed time and public-log time, and the waits to it on each clock. */
export interface ResponseEndPoint {
  sequence: number;
  decision: string;
  recorded_at: string;
  logged_at?: string;
  log_seconds?: number;
  record_seconds: number;
}

/** One result of the period and its waits. `standing` states the measured
 *  wait against the target, as measured. */
export interface ResultTime {
  run_id: number;
  result_kind: "record" | "receipt";
  event_kind: string;
  sequence: number;
  recorded_at: string;
  logged_at?: string;
  signoff_required?: boolean;
  target?: ResultTarget;
  first_signoff?: ResponseEndPoint;
  first_approval?: ResponseEndPoint;
  decision_in_force?: ResponseEndPoint;
  compared: string;
  compared_on: "public_log" | "record_time";
  compared_seconds: number;
  standing: string;
}

/** One end point's waits on one clock: how many, the median, the 90th
 *  percentile by nearest rank, and the longest with its run. */
export interface ResponseSpread {
  count: number;
  median_seconds: number;
  p90_seconds: number;
  longest_seconds: number;
  longest_run_id: number;
}

/** One end point's figures: how many results reached it, and its waits on
 *  the public log and on the sealed record times. */
export interface ResponseEndAggregate {
  reached: number;
  public_log?: ResponseSpread;
  record_time?: ResponseSpread;
}

/** The report's figures. */
export interface ResponseAggregates {
  results: number;
  results_deleted: number;
  with_target: number;
  first_signoff: ResponseEndAggregate;
  first_approval: ResponseEndAggregate;
  decision_in_force: ResponseEndAggregate;
  unsigned_as_of_head: number;
  longer_than_target_signed_after: number;
  longer_than_target_unsigned_as_of_head: number;
}

/** The response-time report, verdifax.response-times.v1 (round 64):
 *  computed by the server from the account's feed alone up to a feed head
 *  on the public log, public-log times first with the sealed record times
 *  beside. It is not sealed; `verdifax-verify` recounts it from the feed,
 *  which `pack` includes. */
export interface ResponseTimesReport {
  form: "verdifax.response-times.v1";
  account: string;
  from: string;
  to: string;
  counting_rules: string;
  request_target?: number;
  head_sequence: number;
  head: FeedHead | null;
  results: ResultTime[];
  aggregates: ResponseAggregates;
  /** With `pack`, the feed's events as served. */
  feed?: SignalEvent[];
}

/** verdifax.signoff-target-passed.v1 (round 64), the entry of a
 *  `signoff.target_passed` event: the response target the customer's
 *  policy declares for a result passed with no sign-off of the kind it
 *  compares on the public log by the deadline. It states that fact, never
 *  that anything was late. */
export interface SignOffTargetPassedRecord {
  format: "verdifax.signoff-target-passed.v1";
  result_kind: "record" | "receipt";
  run_id: number;
  result_sequence: number;
  result_hash: Hex64;
  source: "signoff.within" | "response_targets.refusals" | "response_targets.stops";
  within: number;
  compare: string;
  notice: string;
  start_basis: "public_log" | "record_time";
  start: string;
  deadline: string;
  statement: string;
  stated_at: string;
  signal: { signal_account: string; signal_sequence: number; signal_previous_hash: Hex64 };
  target_passed_hash: Hex64;
  anchor?: unknown;
}

/** One decision and the policy change it was made under, from
 *  {@link ruleInForce}. `policy` is `account`, `key`, or empty when nothing
 *  says which; `found_by` is `record`, `receipt_context`, `receipt` or
 *  `policy_history`; `sequence`, `chain_id` and `activated_at` come from the
 *  policy history when it holds the change, and are null otherwise. */
export interface RuleInForceDecision {
  policy: "account" | "key" | "";
  activation_hash: Hex64;
  policy_hash: Hex64;
  fired_rule_id: string;
  outcome: string;
  found_by: "record" | "receipt_context" | "receipt" | "policy_history";
  sequence: number | null;
  chain_id: string | null;
  activated_at: string | null;
}
