// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * Process-wide turn-level LLM request concurrency gate (`GlobalLlmGate`).
 *
 * Acquires one permit per HTTP LLM turn (`ModelRuntime.stream` / `streamSimple`) and releases
 * it immediately when that turn stream completes — BEFORE any tool call begins — so parent
 * sessions waiting on subagents (`task`) or sibling pools never hold permits while blocked and
 * cannot deadlock even at `limit = 1`. Virtual model routing recurses via `this.streamSimple`
 * inside an active turn context and is detected via `AsyncLocalStorage` to avoid double-acquiring.
 */

import { AsyncLocalStorage } from 'node:async_hooks';
import type {
  Api,
  AssistantMessage,
  AssistantMessageEventStream,
  Context,
  Model,
  StreamOptions,
} from '@earendil-works/pi-ai';
import { createAssistantMessageEventStream } from '@earendil-works/pi-ai';
import type { ModelRuntime } from '@earendil-works/pi-coding-agent';
import {
  DEFAULT_GLOBAL_LLM_CONCURRENCY,
  GLOBAL_LLM_CONCURRENCY_ENV,
  GLOBAL_LLM_CONCURRENCY_LIMIT,
  parseGlobalLlmConcurrency,
} from '../types/run-limits.js';

interface Waiter {
  readonly resolve: () => void;
  readonly reject: (reason?: unknown) => void;
  readonly signal?: AbortSignal;
  readonly onAbort?: () => void;
  readonly prefixGroupKey?: string | undefined;
  skips: number;
  settled: boolean;
}

export interface GlobalLlmGateSnapshot {
  readonly limit: number;
  readonly inFlight: number;
  readonly queued: number;
  readonly peakInFlight: number;
  readonly totalAcquired: number;
}

const ANTI_STARVATION_MAX_SKIPS = 4;
const prefixGroupStorage = new AsyncLocalStorage<string>();

/** Run work inside an LLM KV-prefix group (e.g., agent/class/stage key) for slot affinity. */
export function runWithLlmPrefixGroup<T>(groupKey: string, fn: () => T): T {
  const normalized = groupKey.trim();
  if (!normalized) return fn();
  return prefixGroupStorage.run(normalized, fn);
}

function isAffinityEnabled(limit: number): boolean {
  const raw = process.env.SHANNON_LLM_GATE_AFFINITY?.trim();
  if (raw === '0' || raw === 'false') return false;
  if (raw === '1' || raw === 'true') return true;
  return limit <= 3;
}

export class GlobalLlmGate {
  private limit: number;
  private inFlight = 0;
  private peakInFlight = 0;
  private totalAcquired = 0;
  private lastGroupKey: string | undefined;
  private readonly waiters: Waiter[] = [];
  private readonly heldTurnPermit = new AsyncLocalStorage<boolean>();

  constructor(limit: number = DEFAULT_GLOBAL_LLM_CONCURRENCY) {
    this.limit = clampLimit(limit);
  }

  isHeldInCurrentContext(): boolean {
    return this.heldTurnPermit.getStore() === true;
  }

  runInTurnContext<T>(fn: () => T): T {
    return this.heldTurnPermit.run(true, fn);
  }

  getLimit(): number {
    return this.limit;
  }

  setLimit(limit: number): void {
    this.limit = clampLimit(limit);
    this.drainQueue();
  }

  snapshot(): GlobalLlmGateSnapshot {
    return {
      limit: this.limit,
      inFlight: this.inFlight,
      queued: this.waiters.length,
      peakInFlight: this.peakInFlight,
      totalAcquired: this.totalAcquired,
    };
  }

  acquire(signal?: AbortSignal, groupKey: string | undefined = prefixGroupStorage.getStore()): Promise<() => void> {
    if (signal?.aborted) {
      return Promise.reject(abortError(signal.reason));
    }

    if (this.inFlight < this.limit && this.waiters.length === 0) {
      if (groupKey) this.lastGroupKey = groupKey;
      return Promise.resolve(this.enterSlot());
    }

    return new Promise<() => void>((resolve, reject) => {
      const waiter: Waiter = {
        resolve: () => resolve(this.enterSlot()),
        reject,
        ...(signal !== undefined && { signal }),
        ...(groupKey !== undefined && { prefixGroupKey: groupKey }),
        skips: 0,
        settled: false,
      };
      if (signal) {
        const onAbort = () => {
          if (waiter.settled) return;
          waiter.settled = true;
          const idx = this.waiters.indexOf(waiter);
          if (idx >= 0) this.waiters.splice(idx, 1);
          signal.removeEventListener('abort', onAbort);
          reject(abortError(signal.reason));
        };
        (waiter as { onAbort?: () => void }).onAbort = onAbort;
        signal.addEventListener('abort', onAbort, { once: true });
      }
      this.waiters.push(waiter);
      this.drainQueue();
    });
  }

  private enterSlot(): () => void {
    this.inFlight += 1;
    this.totalAcquired += 1;
    if (this.inFlight > this.peakInFlight) {
      this.peakInFlight = this.inFlight;
    }
    let released = false;
    return () => {
      if (released) return;
      released = true;
      this.inFlight = Math.max(0, this.inFlight - 1);
      this.drainQueue();
    };
  }

  private pickNextWaiter(): Waiter | undefined {
    while (this.waiters.length > 0 && this.waiters[0]!.settled) {
      this.waiters.shift();
    }
    if (this.waiters.length === 0) return undefined;

    if (!isAffinityEnabled(this.limit) || !this.lastGroupKey) {
      return this.waiters.shift();
    }

    // Starvation guard: promote the oldest waiter skipped at least ANTI_STARVATION_MAX_SKIPS times.
    const starvedIdx = this.waiters.findIndex((w) => !w.settled && w.skips >= ANTI_STARVATION_MAX_SKIPS);
    if (starvedIdx >= 0) {
      const [picked] = this.waiters.splice(starvedIdx, 1);
      return picked;
    }

    const affinityIdx = this.waiters.findIndex((w) => !w.settled && w.prefixGroupKey === this.lastGroupKey);
    if (affinityIdx > 0) {
      for (let i = 0; i < affinityIdx; i++) {
        const skipped = this.waiters[i];
        if (skipped && !skipped.settled) skipped.skips += 1;
      }
      const [picked] = this.waiters.splice(affinityIdx, 1);
      return picked;
    }

    return this.waiters.shift();
  }

  private drainQueue(): void {
    while (this.inFlight < this.limit && this.waiters.length > 0) {
      const next = this.pickNextWaiter();
      if (!next || next.settled) continue;
      next.settled = true;
      if (next.prefixGroupKey) {
        this.lastGroupKey = next.prefixGroupKey;
      }
      if (next.signal && next.onAbort) {
        next.signal.removeEventListener('abort', next.onAbort);
      }
      next.resolve();
    }
  }
}

function clampLimit(limit: number): number {
  if (!Number.isFinite(limit)) return DEFAULT_GLOBAL_LLM_CONCURRENCY;
  return Math.max(1, Math.min(GLOBAL_LLM_CONCURRENCY_LIMIT, Math.trunc(limit)));
}

function abortError(reason: unknown): Error {
  if (reason instanceof Error) return reason;
  const err = new Error(typeof reason === 'string' && reason.length > 0 ? reason : 'Request aborted');
  err.name = 'AbortError';
  return err;
}

function resolveInitialGateLimit(): number {
  const parsed = parseGlobalLlmConcurrency(process.env[GLOBAL_LLM_CONCURRENCY_ENV]);
  if (parsed.ok && parsed.value !== undefined) return parsed.value;
  return DEFAULT_GLOBAL_LLM_CONCURRENCY;
}

const defaultGlobalLlmGate = new GlobalLlmGate(resolveInitialGateLimit());
const wrappedRuntimes = new WeakSet<object>();

export function getGlobalLlmGate(): GlobalLlmGate {
  return defaultGlobalLlmGate;
}

export function configureGlobalLlmGate(limit: number): void {
  defaultGlobalLlmGate.setLimit(limit);
}

function buildErrorAssistantMessage(model: Model<Api>, error: unknown, aborted: boolean): AssistantMessage {
  const message = error instanceof Error ? error.message : String(error);
  return {
    role: 'assistant',
    content: [],
    api: model.api,
    provider: model.provider,
    model: model.id,
    usage: {
      input: 0,
      output: 0,
      cacheRead: 0,
      cacheWrite: 0,
      totalTokens: 0,
      cost: {
        input: 0,
        output: 0,
        cacheRead: 0,
        cacheWrite: 0,
        total: 0,
      },
    },
    stopReason: aborted ? 'aborted' : 'error',
    errorMessage: message,
    timestamp: Date.now(),
  };
}

const UNSETTLED_RESULT = Symbol('unsettled-stream-result');

function runGatedTurnStream(
  gate: GlobalLlmGate,
  model: Model<Api>,
  signal: AbortSignal | undefined,
  invokeInner: () => AssistantMessageEventStream,
): AssistantMessageEventStream {
  // Virtual model routing in ModelRuntime calls `this.streamSimple` recursively from inside
  // the enclosing gated call on this gate. Reuse the already-held turn permit so `limit = 1`
  // never deadlocks while keeping distinct gate instances isolated.
  if (gate.isHeldInCurrentContext()) {
    return invokeInner();
  }

  const outerStream = createAssistantMessageEventStream();

  void (async () => {
    let release: (() => void) | undefined;
    let sawTerminal = false;
    try {
      release = await gate.acquire(signal);
      if (signal?.aborted) {
        throw abortError(signal.reason);
      }
      const innerStream = gate.runInTurnContext(() => invokeInner());
      for await (const event of innerStream) {
        if (event.type === 'done' || event.type === 'error') {
          sawTerminal = true;
          // Release the turn permit before pushing the terminal event so any caller
          // resuming from `await stream.result()` sees the freed slot immediately.
          release?.();
          release = undefined;
        }
        outerStream.push(event);
      }
      // Always release as soon as iteration stops so a stream closing without a terminal event
      // never holds or leaks a permit while we resolve the final message.
      release?.();
      release = undefined;
      if (sawTerminal) {
        outerStream.end();
      } else {
        // Guard against an inner stream calling `end()` without passing a result (which leaves
        // `innerStream.result()` permanently pending).
        const settled = await Promise.race<AssistantMessage | typeof UNSETTLED_RESULT>([
          innerStream.result(),
          Promise.resolve(UNSETTLED_RESULT),
        ]);
        if (settled === UNSETTLED_RESULT) {
          const errMsg = buildErrorAssistantMessage(
            model,
            new Error('Inner model stream ended without a terminal event or result'),
            Boolean(signal?.aborted),
          );
          outerStream.push({
            type: 'error',
            reason: signal?.aborted ? 'aborted' : 'error',
            error: errMsg,
          });
          outerStream.end(errMsg);
        } else {
          outerStream.end(settled);
        }
      }
    } catch (error) {
      release?.();
      release = undefined;
      if (!sawTerminal) {
        const isAborted = Boolean(signal?.aborted) || (error instanceof Error && error.name === 'AbortError');
        const errMsg = buildErrorAssistantMessage(model, error, isAborted);
        outerStream.push({
          type: 'error',
          reason: isAborted ? 'aborted' : 'error',
          error: errMsg,
        });
        outerStream.end(errMsg);
      } else {
        outerStream.end();
      }
    } finally {
      release?.();
      release = undefined;
    }
  })();

  return outerStream;
}

export type StreamableModelRuntime = Pick<ModelRuntime, 'stream' | 'streamSimple'>;

/**
 * Wrap a `ModelRuntime` (or minimal `{ stream, streamSimple }` duck in tests) so every
 * LLM turn shares `gate`. Mutates the target methods in-place so `instanceof ModelRuntime`
 * and internal callers (`complete` -> `this.stream`, `completeSimple` -> `this.streamSimple`)
 * stay routed through the gate transparently and idempotently.
 */
export function wrapModelRuntimeWithLlmGate<T extends StreamableModelRuntime>(
  runtime: T,
  gate: GlobalLlmGate = defaultGlobalLlmGate,
): T {
  if (wrappedRuntimes.has(runtime)) return runtime;
  wrappedRuntimes.add(runtime);

  const origStream = runtime.stream.bind(runtime);
  const origStreamSimple = runtime.streamSimple.bind(runtime);

  runtime.stream = ((model: Model<Api>, context: Context, options?: StreamOptions) =>
    runGatedTurnStream(gate, model, options?.signal, () => origStream(model, context, options))) as T['stream'];

  runtime.streamSimple = ((
    model: Model<Api>,
    context: Context,
    options?: Parameters<ModelRuntime['streamSimple']>[2],
  ) =>
    runGatedTurnStream(gate, model, options?.signal, () =>
      origStreamSimple(model, context, options),
    )) as T['streamSimple'];

  return runtime;
}
