/**
 * Typed errors returned by the Verdifax SDK.
 *
 * Callers can use `instanceof` to discriminate:
 *
 * ```typescript
 * try {
 *   await client.getRun(142);
 * } catch (err) {
 *   if (err instanceof NotFoundError) {
 *     // run doesn't exist (or belongs to a different key)
 *   } else if (err instanceof AuthError) {
 *     // missing or invalid API key
 *   } else if (err instanceof APIError) {
 *     // every other non-2xx
 *   }
 * }
 * ```
 */

import type { SignOffRefusalRecord } from "./types.js";

// Base class types `name` as `string` (not a literal) so subclasses
// can narrow with their own literal types via `override`. Without
// this the dts compiler (tsup) refuses to emit declarations
// because each subclass's narrower literal isn't assignment-
// compatible with the parent's literal.
export class VerdifaxError extends Error {
  override readonly name: string = "VerdifaxError";
}

/** A client-side input check failed before anything was sent or built: a
 *  bad hex value, a missing field, a wrong type. Fix the input; never
 *  retry it. It is a {@link VerdifaxError}, so code that catches those
 *  still catches it. A check of the server's answer throws a plain
 *  {@link VerdifaxError}. */
export class ValidationError extends VerdifaxError {
  override readonly name: string = "VerdifaxValidationError";
}

/** Sets `responseBody` on an HTTP error, not enumerable, so logging the
 *  error prints what it did before. */
function keepResponseBody(error: object, body: Record<string, unknown> | undefined): void {
  if (body !== undefined) {
    Object.defineProperty(error, "responseBody", { value: body, enumerable: false });
  }
}

/** HTTP 401, missing or invalid API key. `responseBody` is the error body
 *  as a JSON object, when it is one. */
export class AuthError extends VerdifaxError {
  override readonly name: string = "VerdifaxAuthError";
  declare readonly responseBody?: Record<string, unknown>;
  constructor(
    public readonly status: number,
    public override readonly message: string,
    responseBody?: Record<string, unknown>,
  ) {
    super(`verdifax: auth error (HTTP ${status}): ${message}`);
    keepResponseBody(this, responseBody);
  }
}

/** HTTP 404, resource not found. Carries the path that 404'd
 *  for easier diagnosis, and `responseBody`, the error body as a JSON
 *  object, when it is one. */
export class NotFoundError extends VerdifaxError {
  override readonly name: string = "VerdifaxNotFoundError";
  declare readonly responseBody?: Record<string, unknown>;
  constructor(
    public readonly path: string,
    public override readonly message: string,
    responseBody?: Record<string, unknown>,
  ) {
    super(`verdifax: not found at ${path}: ${message}`);
    keepResponseBody(this, responseBody);
  }
}

// The sealed receipts a refused or halted run's 422 carries, one per body.
// A failed run's 422 carries none of them.
const SEALED_RECEIPT_KEYS = [
  "deny_receipt",
  "ccv_halt_receipt",
  "macc_halt_receipt",
  "aivp_t4_halt_receipt",
  "attestation_gap_receipt",
] as const;

/** Every other non-2xx response. Carries the HTTP status and
 *  the path so callers can switch on either dimension. `recordHash` is
 *  the receipt hash of a refused or halted run, when the server sealed
 *  one; it is undefined when no record exists.
 *
 *  `signedRequest` is the exact text that was signed, when the call was a
 *  signed run. Keep it to pass to `verdifax-verify --request FILE`. It holds
 *  the payload, so it stays out of the message and is not enumerable: read
 *  it by name, and logging the error does not print it.
 *
 *  `responseBody` is the error body as a JSON object, when it is one, so a
 *  caller can read fields such as `error_code` or the trial quota counts.
 *  It is not enumerable either. `sealedReceipt` names the deny, halt or
 *  attestation-gap receipt the body carries, if any. */
export class APIError extends VerdifaxError {
  override readonly name: string = "VerdifaxAPIError";
  declare readonly signedRequest?: string;
  declare readonly responseBody?: Record<string, unknown>;
  constructor(
    public readonly status: number,
    public readonly path: string,
    public override readonly message: string,
    public readonly recordHash?: string,
    signedRequest?: string,
    /** The text the AI review checked, on a run its review halted:
     *  returned once, and the halt receipt seals its hash. */
    public readonly aivpTraceText?: string,
    /** The `error_stage` the server named, when it named one: a deny or
     *  halt stage (PEPG, PROGRAM, CCV, MACC, AIVP_T4, PEPG_ADMISSION), or the stage
     *  whose failure the run's failure receipt records. */
    public readonly errorStage?: string,
    responseBody?: Record<string, unknown>,
  ) {
    super(`verdifax: API error at ${path} (HTTP ${status}): ${message}`);
    if (signedRequest !== undefined) {
      Object.defineProperty(this, "signedRequest", {
        value: signedRequest,
        enumerable: false,
      });
    }
    keepResponseBody(this, responseBody);
  }

  /** The name of the sealed receipt in the error body, such as
   *  `"deny_receipt"` or `"aivp_t4_halt_receipt"`, when it holds exactly
   *  one; undefined for a failed run, whose answer carries no deny, halt or
   *  attestation-gap receipt. */
  get sealedReceipt(): string | undefined {
    const body = this.responseBody;
    if (body === undefined || body === null || typeof body !== "object") return undefined;
    const found = SEALED_RECEIPT_KEYS.filter((key) => {
      const value = body[key];
      return typeof value === "object" && value !== null && !Array.isArray(value);
    });
    return found.length === 1 ? found[0] : undefined;
  }
}

/** HTTP 409 on a sign-off made while a stop whose scope refuses sign-offs
 *  stands on the account (round 64). The server sealed the refusal in the
 *  account's feed as a `signoff.refused` event; `signoffRefusal` is that
 *  record, verdifax.signoff-refusal.v1, which keeps the attempt exactly as
 *  the approver signed it, and `recordHash` is its hash. The client checks
 *  that the record names the sign-off it sent before throwing this. It is
 *  an {@link APIError}, so code that catches those still catches it. */
export class SignOffRefusedError extends APIError {
  override readonly name: string = "VerdifaxSignOffRefusedError";
  constructor(
    status: number,
    path: string,
    message: string,
    /** The sealed refusal record, as the server sent it. */
    public readonly signoffRefusal: SignOffRefusalRecord,
    recordHash?: string,
    responseBody?: Record<string, unknown>,
  ) {
    super(status, path, message, recordHash, undefined, undefined, undefined, responseBody);
  }
}

/** Returned when an authenticated method is called on a client
 *  constructed without an apiKey. */
export class APIKeyRequiredError extends VerdifaxError {
  override readonly name: string = "VerdifaxAPIKeyRequiredError";
  constructor() {
    super("verdifax: apiKey is required for this endpoint");
  }
}

/** Thrown by {@link VerdifaxClient.followSignals} when a read fails or a
 *  page does not follow on from the last one. `lastSequence` is the last
 *  sequence the generator handed out, so the feed is never lost: follow
 *  again with `after: lastSequence`. `afterEventHash` is the `event_hash`
 *  of that event, the last the caller finished, or the `afterEventHash`
 *  the follow was given before the caller finished one; it is undefined
 *  when neither exists. Follow again with both, `afterEventHash:
 *  err.afterEventHash`, and a follower resuming at the feed's end keeps
 *  the head it is served. The error the read threw, after the client's
 *  normal retries, is `cause`. */
export class SignalFeedError extends VerdifaxError {
  override readonly name: string = "VerdifaxSignalFeedError";
  /** The `event_hash` of event `lastSequence`, or undefined. Declared, so
   *  the property exists only when there is a hash. */
  declare readonly afterEventHash?: string;
  constructor(
    public readonly lastSequence: number,
    reason: string,
    options?: { cause?: unknown; afterEventHash?: string },
  ) {
    super(
      `verdifax: the signal feed stopped after sequence ${lastSequence}: ${reason}; follow again with after: ${lastSequence}`,
      options !== undefined && "cause" in options ? { cause: options.cause } : undefined,
    );
    if (options?.afterEventHash) this.afterEventHash = options.afterEventHash;
  }
}
