/**
 * Input-validation helpers, mirrors the Python SDK's
 * `_validation.py` and the Go SDK's `validation.go` for
 * cross-language parity.
 *
 * Every helper throws (rather than returning a boolean) so the
 * SDK's type system surfaces the failure as a typed error.
 */

import { ValidationError } from "./errors.js";

/** Throws unless `value` is exactly 64 lowercase hex characters , 
 *  the §0-canonical SHA-256 encoding the orchestrator expects for
 *  program_id, registry_record_hash, manifest_hash, and
 *  ciphertext_hash. */
export function validateHex64(value: string, fieldName: string): void {
  if (typeof value !== "string" || value.length !== 64) {
    throw new ValidationError(
      `verdifax: ${fieldName} must be 64 hex characters (got ${
        typeof value === "string" ? value.length : typeof value
      })`,
    );
  }
  if (!/^[0-9a-f]{64}$/.test(value)) {
    throw new ValidationError(
      `verdifax: ${fieldName} must contain only lowercase hex (0-9, a-f)`,
    );
  }
}

/** Throws unless `value` is a non-empty, printable-ASCII route
 *  identifier of bounded length (≤ 256). The orchestrator accepts
 *  a wider character set, but the SDK enforces the conservative
 *  subset by default to catch typos early. */
export function validateRouteId(value: string): void {
  if (!value || typeof value !== "string") {
    throw new ValidationError("verdifax: route_id is required");
  }
  if (value.length > 256) {
    throw new ValidationError(
      `verdifax: route_id is too long (${value.length} > 256)`,
    );
  }
  if (!/^[\x20-\x7E]+$/.test(value)) {
    throw new ValidationError(
      "verdifax: route_id contains non-printable-ASCII character",
    );
  }
}

/** Throws unless `value` is a job or step name: 1 to 128 letters, digits,
 *  dots, underscores, colons or dashes, the server's own rule. */
export function validateJobName(value: string, fieldName: string): void {
  if (typeof value !== "string" || !/^[A-Za-z0-9._:-]{1,128}$/.test(value)) {
    throw new ValidationError(
      `verdifax: ${fieldName} must be 1 to 128 letters, digits, dots, underscores, colons or dashes`,
    );
  }
}

/** Refuses an id that is not a whole number above zero, before it can
 *  reach a path or a body. */
export function requirePositiveId(id: number, name: string): void {
  if (!Number.isSafeInteger(id) || id <= 0) {
    throw new ValidationError(`verdifax: ${name} must be a whole number > 0`);
  }
}

const MAX_INT64 = 2n ** 63n - 1n;

/** Refuses an id that goes only in a path unless it is a whole number above
 *  zero: a safe integer, or a BigInt up to 2^63 - 1, which is sent in full,
 *  as the Python, Go and R SDKs send a large id. A Number above 2^53 has
 *  already lost digits, so it is still refused. */
export function requirePathId(id: number | bigint, name: string): void {
  if (typeof id === "bigint") {
    if (id <= 0n || id > MAX_INT64) {
      throw new ValidationError(`verdifax: ${name} must be a whole number > 0 that fits in 64 bits`);
    }
    return;
  }
  requirePositiveId(id, name);
}

/** The `asOwner` option, refused unless it is true, false or left out. */
export function asOwnerOf(
  options: { asOwner?: boolean } | undefined,
  method: string,
): boolean {
  const asOwner = options?.asOwner;
  if (asOwner !== undefined && typeof asOwner !== "boolean") {
    throw new ValidationError(`verdifax: ${method} asOwner must be true or false`);
  }
  return asOwner === true;
}
