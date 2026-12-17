// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * Audit system type definitions
 */

/**
 * Cross-cutting session metadata used by services, temporal, and audit.
 */
export interface SessionMetadata {
  id: string;
  webUrl: string;
  repoPath?: string;
  outputPath?: string;
  [key: string]: unknown;
}

/**
 * Result data passed to audit system when an agent execution ends.
 * Used by both AuditSession and MetricsTracker.
 */
export interface AgentEndResult {
  attemptNumber: number;
  duration_ms: number;
  wall_duration_ms?: number | undefined;
  cumulative_work_duration_ms?: number | undefined;
  cost_usd: number;
  input_tokens?: number | undefined;
  output_tokens?: number | undefined;
  cache_read_tokens?: number | undefined;
  cache_write_tokens?: number | undefined;
  turns?: number | undefined;
  success: boolean;
  model?: string | undefined;
  by_model?: Record<string, import('../audit/lane-rollup.js').ModelUsageTotals> | undefined;
  error?: string | undefined;
  errorCode?: import('./errors.js').ErrorCode | undefined;
  checkpoint?: string | undefined;
  isFinalAttempt?: boolean | undefined;
  /** Workflow execution ID that produced this attempt, scoping retry status attribution per run. */
  workflowId?: string | undefined;
  /** Temporal activity ID when available, scoping retry comparisons to one activity invocation. */
  activityId?: string | undefined;
  /** True when this attempt lost publish ownership or adopted an already-committed peer checkpoint. */
  superseded?: boolean | undefined;
}
