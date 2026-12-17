// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

// Failure classification for sharded pools, kept free of imports so it can be exercised directly.
//
// Two layers need this decision and they must not disagree: the pool picks ONE error out of a set of
// failed shards to throw, and the activity layer re-classifies whatever it receives to decide
// retry. If the pool ranked a failure as retryable while the activity called it terminal (or the
// reverse), the stage's retry budget would hinge on which shard happened to fail first.

/**
 * How a failed shard affects its stage, in the order a caller must prefer them.
 *
 * `cancelled` — the scan is being torn down; nothing may be retried or reported as a fault.
 * `terminal` — retrying the same input cannot succeed (auth, configuration, contract, confinement).
 * `transient` — worth another attempt within the stage policy's cap.
 */
export type ShardFailureKind = 'cancelled' | 'terminal' | 'transient';

/** Error names that no amount of retrying resolves. */
const TERMINAL_ERROR_NAMES: ReadonlySet<string> = new Set([
  'AuthenticationError',
  'ConfinementError',
  'ConfigurationError',
  'InvalidInputError',
  'SastContractError',
]);

/** Provider-side faults worth another attempt. */
const TRANSIENT_ERROR_NAMES: ReadonlySet<string> = new Set(['CapellaRetryableError', 'ProviderTransientError']);

function namedFailure(error: unknown, name: string): boolean {
  if (!(error instanceof Error)) return false;
  if (error.name === name) return true;
  // A Temporal ApplicationFailure carries its own class name, so the meaningful type sits on `type`.
  return (error as { readonly type?: unknown }).type === name;
}

/**
 * True when the error chain is Temporal's cancellation, however deeply it was wrapped.
 *
 * Only `CancelledFailure` counts. A bare `AbortError` must NOT: the activity layer treats provider
 * timeouts and aborted requests as ordinary failures unless the activity's own signal fired, so
 * ranking one as cancellation would let an aborted shard hide a sibling's authentication failure.
 */
export function isCancellationFailure(error: unknown): boolean {
  let current: unknown = error;
  const seen = new Set<unknown>();
  let depth = 0;
  while (current !== undefined && current !== null && !seen.has(current) && depth < 20) {
    if (namedFailure(current, 'CancelledFailure')) return true;
    seen.add(current);
    current = current instanceof Error ? current.cause : undefined;
    depth += 1;
  }
  return false;
}

/** Classify one failed shard's error. Unrecognized errors are presumed transient, as the activity does. */
export function shardFailureKind(
  error: unknown,
  options?: { readonly allowCancellation?: boolean },
): ShardFailureKind {
  if (options?.allowCancellation !== false && isCancellationFailure(error)) return 'cancelled';
  if (!(error instanceof Error)) return 'transient';
  if (error.name === 'CapellaAgentError') {
    const retryable = (error as { readonly retryable?: unknown }).retryable;
    if (typeof retryable === 'boolean') return retryable ? 'transient' : 'terminal';
  }
  if (TERMINAL_ERROR_NAMES.has(error.name)) return 'terminal';
  if (TRANSIENT_ERROR_NAMES.has(error.name)) return 'transient';
  const nonRetryable = (error as { readonly nonRetryable?: unknown }).nonRetryable;
  if (typeof nonRetryable === 'boolean') return nonRetryable ? 'terminal' : 'transient';
  const retryable = (error as { readonly retryable?: unknown }).retryable;
  if (typeof retryable === 'boolean') return retryable ? 'transient' : 'terminal';
  return 'transient';
}
