// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * Agent metrics types used across services and activities.
 * Centralized here to avoid temporal/shared.ts import boundary violations.
 */

export interface AgentMetrics {
  durationMs: number;
  wallDurationMs?: number | undefined;
  cumulativeWorkDurationMs?: number | undefined;
  inputTokens: number | null;
  outputTokens: number | null;
  cacheReadTokens: number | null;
  cacheWriteTokens: number | null;
  costUsd: number | null;
  numTurns: number | null;
  model?: string | undefined;
  byModel?: Record<string, import('../audit/lane-rollup.js').ModelUsageTotals> | undefined;
  /** Non-zero when L1 slices reused verified cached checkpoints (excluded from billable totals above). */
  cacheHits?: number | undefined;
  reusedSliceKeys?: readonly string[] | undefined;
  /** Durable Git checkpoint associated with this result when one exists. */
  checkpoint?: string;
  // True when the checkpoint provider skipped the agent (resume path).
  // Callers that perform post-agent work on collected state should short-circuit
  // when this is set, since no fresh state was produced this run.
  skipped?: boolean;
}
