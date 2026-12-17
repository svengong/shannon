// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * The arithmetic that folds per-instance lane records into one class row.
 *
 * A sharded class has N executions of one role. Their attempts live in N separate instance records
 * (`metrics.lane_instances`), and every existing reader — resume, phase metrics, the report — still
 * asks for the role's single row. Turning one into the other is the only place lane sharding can
 * silently corrupt the numbers, so it lives here, as a pure function of the instance set.
 *
 * Deriving the row rather than accumulating into it is what makes N shards finishing in any order
 * converge: the result depends only on which instance records exist, never on which write ran last.
 * That is also why re-running the fold is harmless — replaying a write recomputes the same totals
 * instead of adding them a second time. Accumulating (`+=` on the shared row) was the original bug:
 * every shard and the terminal promotion each added their own copy.
 *
 * Deliberately free of value imports so `node --test` type stripping can load it:
 * `audit/metrics-tracker.ts` cannot be loaded there at all (it value-imports a TypeScript enum),
 * which is precisely how this arithmetic went unverified.
 */

/** Attempt status as the audit trail records it. */
export type LaneAuditStatus = 'in-progress' | 'success' | 'failed';

export interface ModelUsageTotals {
  readonly cost_usd: number;
  readonly input_tokens: number;
  readonly output_tokens: number;
  readonly cache_read_tokens: number;
  readonly cache_write_tokens: number;
  readonly turns: number;
}

/** The billable totals a class row carries, always summed from attempts. */
export interface LaneAttemptTotals {
  readonly cost_usd: number;
  readonly input_tokens: number;
  readonly output_tokens: number;
  readonly cache_read_tokens: number;
  readonly cache_write_tokens: number;
}

/**
 * The attempt fields the totals are computed from.
 *
 * Structural rather than imported so this module stays loadable: the real persisted `AttemptData`
 * satisfies it, and carrying provenance fields (`lane_instance`) through untouched keeps the class
 * row a faithful copy of what the instances actually recorded.
 */
export interface LaneAttemptLike {
  readonly duration_ms: number;
  readonly wall_duration_ms?: number | undefined;
  readonly cumulative_work_duration_ms?: number | undefined;
  readonly cost_usd: number;
  readonly input_tokens?: number | undefined;
  readonly output_tokens?: number | undefined;
  readonly cache_read_tokens?: number | undefined;
  readonly cache_write_tokens?: number | undefined;
  readonly turns?: number | undefined;
  readonly model?: string | undefined;
  readonly by_model?: Readonly<Record<string, ModelUsageTotals>> | undefined;
  /**
   * Which instance produced this attempt, absent on an attempt recorded outside any instance.
   *
   * It is the marker the fold uses to decide what it owns: attempts that name an instance are
   * re-derived from the instance rows on every fold, and attempts that do not are history the class
   * row accumulated itself (a pre-sharding run, or a failure written before shards had a bucket).
   * Carrying the latter across a fold is what stops a rebuild from deleting usage nobody re-adds.
   */
  readonly lane_instance?: string | undefined;
}

/** One instance's record, as much of it as the fold needs. */
export interface LaneInstanceRowLike<TAttempt extends LaneAttemptLike> {
  readonly instance_index: number;
  readonly status: LaneAuditStatus;
  readonly attempts: readonly TAttempt[];
  readonly model?: string | undefined;
}

/** What the existing role row contributes to a fold. */
export interface LaneClassRowCarryOver<TAttempt extends LaneAttemptLike = LaneAttemptLike> {
  /**
   * Attempts the class row already holds that belong to no instance.
   *
   * These are kept. A class row can legitimately carry attempts of its own — written before lane
   * sharding existed, or by a failure path that predates instance recording — and a fold that
   * replaced the row wholesale would silently drop their cost and tokens.
   */
  readonly attempts?: readonly TAttempt[] | undefined;
  /** The merge commit identity, which the shards do not have; only promotion sets it. */
  readonly checkpoint?: string | undefined;
}

/** Knobs a fold needs beyond the records themselves. */
export interface LaneFoldOptions {
  /**
   * The instance indexes whose records produced the evidence being folded.
   *
   * Defaults to every record. Promotion passes the instances of THIS run, because a record can
   * outlive the attempt that wrote it: a class first planned as three shards and re-run as two leaves
   * the third one's queue and its failed attempt behind. Those attempts still count — the money was
   * spent — but their status cannot speak for evidence they are not part of, or a class with complete,
   * committed proof would stay 'failed' forever. Their absence from this list is what says "not this
   * run's proof", not a deletion, so nothing is ever un-billed.
   */
  readonly statusIndexes?: readonly number[] | undefined;
}

/** A role row rebuilt from one class's instance records. */
export interface LaneClassRow<TAttempt extends LaneAttemptLike> {
  readonly status: LaneAuditStatus;
  readonly attempts: TAttempt[];
  readonly final_duration_ms: number;
  readonly cumulative_work_duration_ms: number;
  readonly totals: LaneAttemptTotals;
  readonly by_model?: Record<string, ModelUsageTotals> | undefined;
  readonly model?: string | undefined;
  readonly checkpoint?: string | undefined;
}

/**
 * Normalize a model key so `<provider>:<model-id>` (e.g. `local-qwen4:dealignai/...:Q4` or
 * `anthropic:claude-sonnet-4-6`) merges cleanly with bare `<model-id>` (`dealignai/...:Q4`).
 * Leaves quantization suffixes (where `/` precedes `:`) untouched.
 */
export function canonicalizeModelKey(rawModel: string): string {
  const trimmed = rawModel.trim();
  if (!trimmed) return '';
  const colonIdx = trimmed.indexOf(':');
  if (colonIdx <= 0) return trimmed;
  const prefix = trimmed.slice(0, colonIdx);
  const rest = trimmed.slice(colonIdx + 1).trim();
  if (!rest || prefix.includes('/')) return trimmed;
  if (/^[a-z0-9][a-z0-9._-]*$/i.test(prefix)) {
    return rest;
  }
  return trimmed;
}

/** Merge two per-model usage maps without mutating either input. */
export function mergeModelUsageMaps(
  base: Readonly<Record<string, ModelUsageTotals>> | undefined,
  addition: Readonly<Record<string, ModelUsageTotals>> | undefined,
): Record<string, ModelUsageTotals> {
  const out: Record<string, { cost_usd: number; input_tokens: number; output_tokens: number; cache_read_tokens: number; cache_write_tokens: number; turns: number }> = {};
  for (const src of [base, addition]) {
    if (!src) continue;
    for (const [rawModel, usage] of Object.entries(src)) {
      const model = canonicalizeModelKey(rawModel);
      if (!model) continue;
      const prev = out[model] ?? {
        cost_usd: 0,
        input_tokens: 0,
        output_tokens: 0,
        cache_read_tokens: 0,
        cache_write_tokens: 0,
        turns: 0,
      };
      out[model] = {
        cost_usd: prev.cost_usd + (Number.isFinite(usage.cost_usd) ? usage.cost_usd : 0),
        input_tokens: prev.input_tokens + (Number.isFinite(usage.input_tokens) ? usage.input_tokens : 0),
        output_tokens: prev.output_tokens + (Number.isFinite(usage.output_tokens) ? usage.output_tokens : 0),
        cache_read_tokens: prev.cache_read_tokens + (Number.isFinite(usage.cache_read_tokens) ? usage.cache_read_tokens : 0),
        cache_write_tokens: prev.cache_write_tokens + (Number.isFinite(usage.cache_write_tokens) ? usage.cache_write_tokens : 0),
        turns: prev.turns + (Number.isFinite(usage.turns) ? usage.turns : 0),
      };
    }
  }
  return out;
}

/** Aggregate per-model usage totals across attempts (preserving all models when runs mix models). */
export function sumAttemptByModel(attempts: readonly LaneAttemptLike[]): Record<string, ModelUsageTotals> {
  let acc: Record<string, ModelUsageTotals> = {};
  for (const attempt of attempts) {
    if (attempt.by_model && Object.keys(attempt.by_model).length > 0) {
      acc = mergeModelUsageMaps(acc, attempt.by_model);
    } else if (attempt.model) {
      acc = mergeModelUsageMaps(acc, {
        [attempt.model]: {
          cost_usd: attempt.cost_usd,
          input_tokens: attempt.input_tokens ?? 0,
          output_tokens: attempt.output_tokens ?? 0,
          cache_read_tokens: attempt.cache_read_tokens ?? 0,
          cache_write_tokens: attempt.cache_write_tokens ?? 0,
          turns: attempt.turns ?? 0,
        },
      });
    }
  }
  return acc;
}

/** The all-zero totals, so an empty attempt list sums to zeroes rather than to `undefined`. */
export const EMPTY_LANE_TOTALS: LaneAttemptTotals = {
  cost_usd: 0,
  input_tokens: 0,
  output_tokens: 0,
  cache_read_tokens: 0,
  cache_write_tokens: 0,
};

/**
 * Sum attempts into totals.
 *
 * Totals are always recomputed from the attempt list rather than incremented, because a
 * reload-then-write cycle can replay the same attempt; recomputing keeps them correct however many
 * times that happens. Shared so the role path and the instance fold cannot drift apart.
 *
 * An absent token field counts as zero, never as `NaN`: token counts are optional on the recorded
 * attempt, and one model response that reported none must not poison a whole class's totals.
 */
export function sumLaneAttemptTotals(attempts: readonly LaneAttemptLike[]): LaneAttemptTotals {
  const totals: {
    cost_usd: number;
    input_tokens: number;
    output_tokens: number;
    cache_read_tokens: number;
    cache_write_tokens: number;
  } = { ...EMPTY_LANE_TOTALS };
  for (const attempt of attempts) {
    totals.cost_usd += attempt.cost_usd;
    totals.input_tokens += attempt.input_tokens ?? 0;
    totals.output_tokens += attempt.output_tokens ?? 0;
    totals.cache_read_tokens += attempt.cache_read_tokens ?? 0;
    totals.cache_write_tokens += attempt.cache_write_tokens ?? 0;
  }
  return totals;
}

/**
 * The class status implied by its instance records.
 *
 * Derived, never carried over: the class row's own status is what promotion reads, so inheriting
 * whatever was there before meant a class whose shards all succeeded kept the `in-progress` (or
 * `failed`) status it had mid-run, and resume then treated a finished class as unfinished.
 *
 * Precedence follows what the state means. A failed instance makes the class failed even if its
 * siblings succeeded — the class's evidence is incomplete. Only every instance succeeding makes the
 * class succeed; anything else is still in progress.
 */
export function foldLaneInstanceStatus(instances: readonly { readonly status: LaneAuditStatus }[]): LaneAuditStatus {
  if (instances.length === 0) return 'in-progress';
  if (instances.some((record) => record.status === 'failed')) return 'failed';
  if (instances.every((record) => record.status === 'success')) return 'success';
  return 'in-progress';
}

/**
 * Fold one class's instance records into that class's role row.
 *
 * Returns `undefined` when the class has no instance records, so a caller cannot conjure an empty
 * row that later looks like a completed agent. Rows are ordered by instance index before folding so
 * the attempt order — and therefore which instance's model is reported — is stable regardless of
 * the order the records were written.
 *
 * Status is derived from the instances (see {@link foldLaneInstanceStatus}), narrowed to
 * `options.statusIndexes` when a caller is promoting one run's proof; the checkpoint is not derived,
 * because only the promotion step knows the merge commit.
 */
export function foldLaneInstances<TAttempt extends LaneAttemptLike>(
  instances: readonly LaneInstanceRowLike<TAttempt>[],
  existing?: LaneClassRowCarryOver<TAttempt>,
  options?: LaneFoldOptions,
): LaneClassRow<TAttempt> | undefined {
  if (instances.length === 0) return undefined;
  const ordered = [...instances].sort((left, right) => left.instance_index - right.instance_index);
  // Attempts the class row owns itself are history, not duplicates: instance-attributed attempts
  // are re-derived below, and only those are dropped first, so the fold stays idempotent.
  const historical = (existing?.attempts ?? []).filter((attempt) => attempt.lane_instance === undefined);
  const attempts = [...historical, ...ordered.flatMap((record) => record.attempts)];
  const totals = sumLaneAttemptTotals(attempts);
  const model = ordered.find((record) => record.model !== undefined)?.model;
  const statusIndexes = options?.statusIndexes;
  const requiredIndexes = statusIndexes === undefined ? undefined : new Set(statusIndexes);
  const statusRows =
    requiredIndexes === undefined ? ordered : ordered.filter((record) => requiredIndexes.has(record.instance_index));
  const rawStatus = foldLaneInstanceStatus(statusRows);
  // If a promotion narrowed status to explicit instance indexes, missing even one of them means
  // the ledger is incomplete for that set: never report 'success' when a named instance has no row.
  const status: LaneAuditStatus =
    requiredIndexes !== undefined && statusRows.length < requiredIndexes.size && rawStatus === 'success'
      ? 'in-progress'
      : rawStatus;
  const byModel = sumAttemptByModel(attempts);
  const totalDuration = attempts.reduce((sum, attempt) => sum + attempt.duration_ms, 0);
  const cumulativeWorkDuration = attempts.reduce(
    (sum, attempt) => sum + (attempt.cumulative_work_duration_ms ?? attempt.duration_ms),
    0,
  );
  return {
    status,
    attempts,
    final_duration_ms: totalDuration,
    cumulative_work_duration_ms: cumulativeWorkDuration,
    totals,
    ...(Object.keys(byModel).length > 0 && { by_model: byModel }),
    ...(model !== undefined && { model }),
    ...(existing?.checkpoint !== undefined && { checkpoint: existing.checkpoint }),
  };
}
