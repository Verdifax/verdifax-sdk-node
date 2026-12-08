/**
 * Environment-variable constructor, mirrors the Python SDK's
 * `from_env()` and the Go SDK's `FromEnv()` for polyglot parity.
 *
 * Variables consumed (identical names across SDKs):
 *
 *   VERDIFAX_BASE_URL    base URL, read first
 *   VERDIFAX_API_URL     base URL, read when VERDIFAX_BASE_URL is unset
 *                        (defaults to https://api.verdifax.com)
 *   VERDIFAX_API_KEY     X-Verdifax-Key value
 *   VERDIFAX_TIMEOUT_MS  per-request timeout in ms (defaults to 90000)
 *   VERDIFAX_USER_AGENT  override the default User-Agent
 *   VERDIFAX_MAX_RETRIES retry budget for idempotent GETs (defaults to 3)
 */

import { VerdifaxClient } from "./client.js";
import { ValidationError } from "./errors.js";
import type { ClientConfig } from "./types.js";

/** The value as a whole decimal number, or undefined when it holds anything
 *  else ("5000ms", "1.5", "1e3", " 5"), so a typo is refused instead of
 *  being read up to its first stray character. */
function wholeNumber(raw: string): number | undefined {
  if (!/^-?[0-9]+$/.test(raw)) return undefined;
  const value = Number(raw);
  return Number.isSafeInteger(value) ? value : undefined;
}

/** Builds a client from the environment. `overrides` takes the
 *  constructor's options; each one given (not undefined) beats the
 *  environment, as the Python SDK's `from_env` arguments do, and the
 *  environment variable it replaces is not read. */
export function fromEnv(overrides: ClientConfig = {}): VerdifaxClient {
  if (typeof overrides !== "object" || overrides === null || Array.isArray(overrides)) {
    throw new ValidationError("verdifax: fromEnv overrides must be an object of client options");
  }
  const cfg: ClientConfig = {
    baseURL:
      process.env.VERDIFAX_BASE_URL || process.env.VERDIFAX_API_URL || undefined,
    apiKey: process.env.VERDIFAX_API_KEY ?? undefined,
    userAgent: process.env.VERDIFAX_USER_AGENT || undefined,
  };

  const timeoutRaw = process.env.VERDIFAX_TIMEOUT_MS;
  if (overrides.timeoutMs === undefined && timeoutRaw !== undefined && timeoutRaw !== "") {
    const ms = wholeNumber(timeoutRaw);
    if (ms === undefined) {
      throw new ValidationError(
        `verdifax: VERDIFAX_TIMEOUT_MS=${timeoutRaw!} is not an integer`,
      );
    }
    cfg.timeoutMs = ms;
  }

  const retriesRaw = process.env.VERDIFAX_MAX_RETRIES;
  if (overrides.maxRetries === undefined && retriesRaw !== undefined && retriesRaw !== "") {
    const n = wholeNumber(retriesRaw);
    if (n === undefined) {
      throw new ValidationError(
        `verdifax: VERDIFAX_MAX_RETRIES=${retriesRaw!} is not an integer`,
      );
    }
    cfg.maxRetries = n;
  }

  for (const [name, value] of Object.entries(overrides)) {
    if (value !== undefined) (cfg as Record<string, unknown>)[name] = value;
  }
  return new VerdifaxClient(cfg);
}
