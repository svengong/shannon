// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * Pure, Node-free lane scheduling and workspace-cleanup policy.
 *
 * Imported directly by the Temporal workflow (`temporal/workflows.ts`), so every export here MUST
 * stay free of Node built-in modules (`node:path`, `node:fs`, etc.) and non-deterministic APIs:
 * Temporal's webpack workflow bundler rejects any transitive `node:*` import at worker startup.
 */

import {
  DEFAULT_SHARDED_LANE_CONCURRENCY,
  GLOBAL_LANE_CONCURRENCY_LIMIT,
  LANE_INSTANCE_LIMIT,
  PIPELINE_LANE_COUNT,
} from './run-limits.js';

/** Minimal shape of a partial-reason entry checked for class/lane failures. */
export interface LanePartialReasonLike {
  readonly code: string;
}

/**
 * Whether any vulnerability class (including `miscellaneous`) recorded a failure during the
 * vulnerability-exploitation phase.
 *
 * Fixed classes report failures into `failedPipelines` (and `failedReconciliations` when
 * reconciliation failed). The `miscellaneous` class is not a `VulnClass`, so a post-reconciliation
 * failure (`checkExploitationQueue`, `persistMiscellaneousOutcome`, `runExploitLaneInstances`, or
 * `runMiscellaneousExploitAgent`) only appears in `partialReasons` (as `class_pipeline_failed`)
 * and in `failedMiscellaneousCount` — checking `failedPipelines` and `failedReconciliations` alone
 * missed that branch and deleted the private inputs of a partial run.
 */
export function hasLaneClassFailure(input: {
  readonly failedPipelineCount: number;
  readonly failedReconciliationCount: number;
  readonly failedMiscellaneousCount?: number;
  readonly partialReasons?: readonly LanePartialReasonLike[];
}): boolean {
  if (input.failedPipelineCount > 0 || input.failedReconciliationCount > 0) return true;
  if ((input.failedMiscellaneousCount ?? 0) > 0) return true;
  return (input.partialReasons ?? []).some(
    (reason) => reason.code === 'class_pipeline_failed' || reason.code === 'class_reconciliation_failed',
  );
}

/**
 * Whether a run may delete the shared lane-private tree.
 *
 * Two conditions, and both are about the run rather than about tidiness:
 *
 *  - only a SHARDED run creates the tree, so the default single-instance path must not schedule a
 *    cleanup activity for work that never happened;
 *  - a run with ANY failed class (fixed or `miscellaneous`, during or after reconciliation) keeps
 *    the tree so a human debugging the partial run still has the private inputs.
 *
 * The tree is each confined shell's mask mount point, which is why it may only go away after every
 * lane has settled, and never by the class that finished first.
 */
export function shouldCleanLaneWorkspace(input: {
  readonly sharded: boolean;
  readonly failedPipelineCount: number;
  readonly failedReconciliationCount: number;
  readonly failedMiscellaneousCount?: number;
  readonly partialReasons?: readonly LanePartialReasonLike[];
}): boolean {
  return input.sharded && !hasLaneClassFailure(input);
}

/** Effective global session budget and per-category instance cap for the pentest lane phase. */
export interface LaneConcurrencyBudget {
  /** Shared maximum number of concurrent agent/shard sessions across all lanes. */
  readonly globalLimit: number;
  /** Maximum number of concurrent exploit instances any single category may occupy. */
  readonly perCategoryLimit: number;
  /** Whether per-category exploit sharding is enabled (`perCategoryLimit > 1`). */
  readonly sharded: boolean;
}

/**
 * Resolve the shared global session budget and per-category cap.
 *
 * - An explicit `maxConcurrency` is always respected as the hard global ceiling (never raised).
 * - Without an explicit `maxConcurrency`, sharded runs use `DEFAULT_SHARDED_LANE_CONCURRENCY` (10)
 *   and classic single-instance runs keep `PIPELINE_LANE_COUNT` (6).
 * - Per-category exploit concurrency is bounded by both `laneInstances` (default 1) and
 *   `globalLimit`, so one category can never ask for more slots than the global pool holds.
 */
export function resolveLaneConcurrencyBudget(input: {
  readonly maxConcurrency?: number;
  readonly laneInstances?: number;
}): LaneConcurrencyBudget {
  const rawLaneInstances = input.laneInstances ?? 1;
  const boundedLaneInstances = Number.isFinite(rawLaneInstances) ? Math.floor(rawLaneInstances) : 1;
  const requestedPerCategory = Math.max(1, Math.min(LANE_INSTANCE_LIMIT, boundedLaneInstances));
  const sharded = requestedPerCategory > 1;
  const rawMaxConcurrency =
    input.maxConcurrency ?? (sharded ? DEFAULT_SHARDED_LANE_CONCURRENCY : PIPELINE_LANE_COUNT);
  const boundedMaxConcurrency = Number.isFinite(rawMaxConcurrency)
    ? Math.floor(rawMaxConcurrency)
    : sharded
      ? DEFAULT_SHARDED_LANE_CONCURRENCY
      : PIPELINE_LANE_COUNT;
  const globalLimit = Math.max(1, Math.min(GLOBAL_LANE_CONCURRENCY_LIMIT, boundedMaxConcurrency));
  const perCategoryLimit = Math.min(requestedPerCategory, globalLimit);
  return { globalLimit, perCategoryLimit, sharded };
}

/** Desired exploit shard count for one category given its queue size and per-category cap. */
export function desiredExploitShards(perCategoryLimit: number, queueSize: number): number {
  return Math.max(1, Math.min(perCategoryLimit, Math.max(1, queueSize)));
}

/**
 * Recommended minimum exploit shard slots for a class queue.
 *
 * When the global pool has headroom (`globalLimit >= 4` and `perCategoryLimit >= 2`), larger
 * queues (`queueSize >= 6`, such as auth/authz/miscellaneous with 8–13 items) require at least 2
 * concurrent shards so they cannot be starved down to 1 serial worker by smaller 1–2 item queues.
 */
export function recommendedMinExploitSlots(
  globalLimit: number,
  perCategoryLimit: number,
  queueSize: number,
): number {
  if (globalLimit >= 4 && perCategoryLimit >= 2 && queueSize >= 6) {
    return Math.min(2, perCategoryLimit, globalLimit);
  }
  return 1;
}

interface SlotWaiter {
  readonly minSlots: number;
  readonly maxSlots: number;
  readonly priority: number;
  readonly seq: number;
  readonly resolve: (granted: number) => void;
}

/**
 * Deterministic shared slot pool for Temporal workflows.
 *
 * Unlike a static `floor(globalLimit / perCategoryLimit)` lane cap (which caps 10/3 at 3 classes ×
 * 3 instances = 9 sessions and starves smaller queues), this pool allocates `min..desired` slots from
 * one shared global budget:
 *
 * - Total in-use slots never exceed `capacity` (e.g. 4 or 10).
 * - Each category requests at most `min(perCategoryLimit, queueSize)` slots, so no category ever
 *   exceeds its own limit.
 * - Higher-priority waiters (e.g., larger vulnerability queues) wake first, with FIFO tie-breaking.
 *   If `minSlots` is clamped <= `capacity` and holders always release on completion, the pool
 *   cannot deadlock.
 */
export class LaneSlotPool {
  readonly capacity: number;
  private inUse = 0;
  private peak = 0;
  private nextSeq = 0;
  private readonly waiters: SlotWaiter[] = [];

  constructor(capacity: number) {
    if (!Number.isInteger(capacity) || capacity < 1) {
      throw new RangeError(`LaneSlotPool capacity must be a positive integer, got ${String(capacity)}`);
    }
    this.capacity = capacity;
  }

  /** Currently held slots across all lanes. */
  get activeSlots(): number {
    return this.inUse;
  }

  /** Peak concurrent slots observed over this pool's lifetime. */
  get peakActiveSlots(): number {
    return this.peak;
  }

  /**
   * Acquire between `minSlots` and `maxSlots` slots from the global pool.
   *
   * Grants immediately when no earlier waiter is ahead and at least `minSlots` are free; otherwise
   * queues by descending `priority` (FIFO tie-break) until a release frees enough slots.
   */
  acquire(minSlots: number, maxSlots: number, priority = 0): Promise<number> {
    if (!Number.isInteger(minSlots) || !Number.isInteger(maxSlots) || minSlots < 1 || maxSlots < minSlots) {
      throw new RangeError(`Invalid slot request: minSlots=${String(minSlots)}, maxSlots=${String(maxSlots)}`);
    }
    const clampedMin = Math.min(minSlots, this.capacity);
    const clampedMax = Math.min(maxSlots, this.capacity);
    const available = this.capacity - this.inUse;
    if (this.waiters.length === 0 && available >= clampedMin) {
      const granted = Math.min(clampedMax, available);
      this.inUse += granted;
      if (this.inUse > this.peak) this.peak = this.inUse;
      return Promise.resolve(granted);
    }
    const seq = this.nextSeq++;
    return new Promise<number>((resolve) => {
      this.waiters.push({ minSlots: clampedMin, maxSlots: clampedMax, priority, seq, resolve });
    });
  }

  /** Return `slots` to the global pool and wake eligible waiters by priority/FIFO. */
  release(slots: number): void {
    if (!Number.isInteger(slots) || slots < 1 || slots > this.inUse) {
      throw new RangeError(`Invalid slot release: ${String(slots)} (inUse=${this.inUse})`);
    }
    this.inUse -= slots;
    this.drainWaiters();
  }

  /** Run `work` while holding `minSlots..maxSlots` slots, always releasing in `finally`. */
  async withSlots<T>(
    minSlots: number,
    maxSlots: number,
    work: (granted: number) => Promise<T>,
    priority = 0,
  ): Promise<T> {
    const granted = await this.acquire(minSlots, maxSlots, priority);
    try {
      return await work(granted);
    } finally {
      this.release(granted);
    }
  }

  private drainWaiters(): void {
    while (this.waiters.length > 0) {
      let bestIdx = 0;
      for (let i = 1; i < this.waiters.length; i++) {
        const candidate = this.waiters[i]!;
        const best = this.waiters[bestIdx]!;
        if (
          candidate.priority > best.priority ||
          (candidate.priority === best.priority && candidate.seq < best.seq)
        ) {
          bestIdx = i;
        }
      }
      const next = this.waiters[bestIdx];
      if (next === undefined) break;
      const available = this.capacity - this.inUse;
      if (available < next.minSlots) break;
      this.waiters.splice(bestIdx, 1);
      const granted = Math.min(next.maxSlots, available);
      this.inUse += granted;
      if (this.inUse > this.peak) this.peak = this.inUse;
      next.resolve(granted);
    }
  }
}
