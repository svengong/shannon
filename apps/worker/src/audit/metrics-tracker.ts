// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * Metrics Tracker
 *
 * Manages session.json with comprehensive timing, cost, and validation metrics.
 * Tracks attempt-level data for complete forensic trail.
 */

import { PentestError } from '../services/error-handling.js';
import { AGENT_PHASE_MAP, type PhaseName } from '../session-manager.js';
import { ErrorCode } from '../types/errors.js';
import type { AgentEndResult, AgentName } from '../types/index.js';
import {
  exploitAgentNameFor,
  type LaneInstance,
  laneInstanceKey,
  parseLaneInstanceKey,
} from '../types/lane-instance.js';
import type { AgentMetrics } from '../types/metrics.js';
import type { ReconciliationClass } from '../types/reconciliation.js';
import {
  appendPartialReasons,
  createInitialDurableScanState,
  type DurableScanState,
  isCommitHash,
  isDurableScanState,
  isOrderedPartialReasonSet,
  type MiscellaneousOutcome,
  type PartialReason,
  type ReportProgress,
  type ReportSarifDisposition,
  RunStateError,
  recordMiscellaneousOutcome,
  recordSkippedAgent,
  type StoredPdfProvenance,
  withoutReportProgress,
} from '../types/run-state.js';
import { atomicWrite, fileExists, readJson } from '../utils/file-io.js';
import { calculatePercentage, formatTimestamp } from '../utils/formatting.js';
import { resolveActiveWorkspaceWorkflowId } from '../utils/workspace-lock.js';
import {
  foldLaneInstances,
  type ModelUsageTotals,
  mergeModelUsageMaps,
  sumAttemptByModel,
  sumLaneAttemptTotals,
} from './lane-rollup.js';
import { mergeIntervalsDurationMs, type OperationalStageTiming } from './operational-summary.js';
import { safeErrorFromCode } from './safe-fields.js';
import { generateSessionJsonPath, type SessionMetadata } from './utils.js';

interface AttemptData {
  attempt_number: number;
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
  timestamp: string;
  model?: string | undefined;
  by_model?: Record<string, ModelUsageTotals> | undefined;
  error?: string | undefined;
  error_code?: ErrorCode | undefined;
  /**
   * The lane instance that produced this attempt, when one did.
   *
   * Provenance is recorded on the attempt rather than inferred from where it is stored, so a class
   * row can be rebuilt from its instance rows without guessing which of its attempts were already
   * folded in. Absent on every attempt an unsharded run records, which is what makes the rebuild
   * idempotent: instance-attributed attempts are dropped and re-added, the rest are left alone.
   */
  lane_instance?: string | undefined;
  /** Workflow execution ID that ran this attempt, isolating status transitions across resumes. */
  workflow_id?: string | undefined;
  /** Activity invocation ID within the workflow, when supplied by Temporal. */
  activity_id?: string | undefined;
  /** Git commit hash produced by this specific attempt, matching report models to checkpoints. */
  checkpoint?: string | undefined;
  /** True when this attempt was fenced out or adopted a peer's already-saved checkpoint. */
  superseded?: boolean | undefined;
}

interface AgentAuditMetrics {
  status: 'in-progress' | 'success' | 'failed';
  attempts: AttemptData[];
  final_duration_ms: number;
  wall_duration_ms?: number | undefined;
  cumulative_work_duration_ms?: number | undefined;
  total_cost_usd: number;
  total_input_tokens: number;
  total_output_tokens: number;
  total_cache_read_tokens: number;
  total_cache_write_tokens: number;
  source_workflow_id?: string | undefined;
  model?: string | undefined;
  by_model?: Record<string, ModelUsageTotals> | undefined;
  checkpoint?: string | undefined;
}

/**
 * One lane instance's own record, keyed by `<class>-instance-<n>`.
 *
 * The role row in `metrics.agents` is keyed by role, and a sharded class has several executions of
 * one role. Appending every shard's attempt to that one row made it a mixture: its totals were a sum
 * that some other write had to recompute, and two shards writing concurrently both "owned" it. Here
 * each execution owns its attempts, and the role's row is DERIVED from them
 * ({@link MetricsTracker.classRollupFromInstances}), so no write needs to know how many siblings
 * exist or how far along they are.
 */
interface LaneInstanceAuditMetrics {
  vuln_class: string;
  instance_index: number;
  status: 'in-progress' | 'success' | 'failed';
  attempts: AttemptData[];
  final_duration_ms: number;
  model?: string | undefined;
}

interface PhaseMetrics {
  duration_ms: number;
  duration_percentage: number;
  cost_usd: number;
  agent_count: number;
}

interface OperationalAuditMetrics {
  duration_ms: number;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
  cost_usd: number;
  turns: number;
  usage_complete: boolean;
  model?: string | undefined;
}

/** One operational stage's wall-clock span, as persisted per run. */
interface StageSpan {
  started_at_ms: number;
  duration_ms: number;
}

/**
 * The stage families `total_operational_duration_ms` and the `background` phase are defined over:
 * agentic SAST and finding reconciliation. Report steps and the miscellaneous lane are pipeline
 * work, not operational spend, so their spans are excluded and those two fields keep the meaning
 * they document.
 */
const OPERATIONAL_STAGE_FAMILIES: readonly string[] = ['agentic-sast', 'reconciliation'];

function isOperationalStageKey(stageKey: string): boolean {
  return OPERATIONAL_STAGE_FAMILIES.some((family) => stageKey === family || stageKey.startsWith(`${family}:`));
}

interface TerminalRunMetrics {
  status: 'in-progress' | 'completed' | 'failed' | 'cancelled' | 'partial';
  started_at: string;
  ended_at?: string;
  wall_duration_ms: number;
  usage_accounting_complete: boolean;
  /** Usage-accounting warnings for this run; always an array, empty when the ledger reconciled. */
  usage_accounting_warnings: string[];
}

/** One workflow's usage for a single operational metric key (an agentic-SAST stage, a reconciliation class). */
export interface WorkflowOperationalMetric {
  readonly durationMs: number;
  readonly inputTokens: number | null;
  readonly outputTokens: number | null;
  readonly cacheReadTokens: number | null;
  readonly cacheWriteTokens: number | null;
  readonly costUsd: number | null;
  readonly numTurns: number | null;
  readonly usageComplete?: boolean;
  readonly model?: string | undefined;
}

/** The terminal projection recorded for one workflow execution, keyed by its retry-stable workflow id. */
export interface TerminalWorkflowMetricsInput {
  readonly status: TerminalRunMetrics['status'];
  readonly startedAtMs: number;
  readonly endedAtMs: number;
  readonly usageAccountingComplete: boolean;
  readonly usageAccountingWarnings: readonly string[];
  readonly operationalMetrics: Readonly<Record<string, WorkflowOperationalMetric>>;
  /**
   * Real wall-clock spans for this run's operational stages. Priced metrics carry no faithful
   * duration — a reconciliation stage's `StageMetrics` records cost and tokens only — so this is
   * the sole source of operational timing.
   */
  readonly operationalStages: Readonly<Record<string, OperationalStageTiming>>;
}

/** Workspace-wide totals recomputed across every recorded run, returned after a terminal metrics write. */
export interface TerminalWorkflowMetricTotals {
  readonly totalDurationMs: number;
  readonly totalCostUsd: number;
  readonly totalTurns: number;
  readonly runCount: number;
  readonly usageAccountingComplete: boolean;
}

/** Workspace identity and execution lineage tracked by `session.json`. */
export interface WorkspaceProvenance {
  readonly sessionId: string;
  readonly webUrl: string;
  readonly workflowHistory: readonly string[];
  readonly expectedInputCheckpoints: readonly string[];
}

/** One recorded resume of a workspace, with the prior workflows it terminated and the checkpoint it restored. */
export interface ResumeAttempt {
  workflowId: string;
  timestamp: string;
  terminatedPrevious?: string;
  resumedFromCheckpoint?: string;
}

export interface SessionTotalsSummary {
  combined_cost_usd: number;
  combined_input_tokens: number;
  combined_output_tokens: number;
  combined_cache_read_tokens: number;
  combined_cache_write_tokens: number;
  combined_turns: number;
  agent_usage: ModelUsageTotals;
  operational_usage: ModelUsageTotals;
  by_model: Record<string, ModelUsageTotals>;
}

interface SessionData {
  session: {
    id: string;
    webUrl: string;
    repoPath?: string;
    status: 'in-progress' | 'completed' | 'failed' | 'cancelled' | 'partial';
    createdAt: string;
    completedAt?: string;
    originalWorkflowId?: string; // First workflow that created this workspace
    activeWorkflowId?: string; // Current authoritative active workflow owning this workspace
    lastTerminalWorkflowId?: string | null; // Workflow that produced the latest terminal outcome
    currentPhase?: string | null; // Persisted active phase for live status monitors
    resumeAttempts?: ResumeAttempt[]; // Track all resume attempts
  };
  metrics: {
    total_duration_ms: number;
    total_agent_duration_ms?: number;
    /** Wall time attributed to operational (non-agent) work — agentic SAST and reconciliation. */
    total_operational_duration_ms?: number;
    total_cost_usd: number;
    total_turns?: number;
    usage_accounting_complete?: boolean;
    totals?: SessionTotalsSummary;
    phases: Record<string, PhaseMetrics>;
    agents: Record<string, AgentAuditMetrics>;
    /**
     * Per-lane-instance records, keyed by `<class>-instance-<n>`.
     *
     * Absent on every scan that never sharded a lane, so an existing session.json stays valid
     * without a migration. When present, `agents` keeps a derived row for the class role (see
     * {@link MetricsTracker.classRollupFromInstances}) and these rows hold the underlying attempts.
     */
    lane_instances?: Record<string, LaneInstanceAuditMetrics>;
    operational?: Record<string, Record<string, OperationalAuditMetrics>>;
    /** Operational stage spans per run, keyed by workflow id then stage key. */
    stages?: Record<string, Record<string, StageSpan>>;
    runs?: Record<string, TerminalRunMetrics>;
  };
  durableScanState?: DurableScanState;
}

interface ActiveTimer {
  startTime: number;
  attemptNumber: number;
}

// Attempt totals are summed by `sumLaneAttemptTotals` from `lane-rollup.ts`: a pure, import-free
// module, because THIS file cannot be loaded by `node --test` (it value-imports a TypeScript enum)
// and an unverified sum is how lane shards got double-counted. One implementation now serves both
// the ordinary role path and the instance fold.

/**
 * MetricsTracker - Manages metrics for a session
 */
export class MetricsTracker {
  private sessionMetadata: SessionMetadata;
  private sessionJsonPath: string;
  private data: SessionData | null = null;
  private activeTimers: Map<string, ActiveTimer> = new Map();
  private currentWorkflowId: string | undefined;

  constructor(sessionMetadata: SessionMetadata) {
    this.sessionMetadata = sessionMetadata;
    this.sessionJsonPath = generateSessionJsonPath(sessionMetadata);
  }

  /**
   * Initialize session.json (idempotent)
   *
   * @param workflowId - Optional workflow ID to set as originalWorkflowId for new sessions
   *                     and as the active workflow scope for subsequent attempt attributions
   */
  async initialize(workflowId?: string): Promise<void> {
    if (workflowId !== undefined) {
      this.currentWorkflowId = workflowId;
    }
    // Check if session.json already exists
    const exists = await fileExists(this.sessionJsonPath);

    if (exists) {
      // Load existing data
      this.data = await readJson<SessionData>(this.sessionJsonPath);
    } else {
      // Create new session.json
      this.data = this.createInitialData(workflowId);
      await this.save();
    }
  }

  /**
   * Create initial session.json structure
   *
   * @param workflowId - Optional workflow ID to set as originalWorkflowId
   */
  private createInitialData(workflowId?: string): SessionData {
    const now = (this.sessionMetadata as { createdAt?: string }).createdAt || formatTimestamp();
    const sessionData: SessionData = {
      session: {
        id: this.sessionMetadata.id,
        webUrl: this.sessionMetadata.webUrl,
        status: 'in-progress',
        createdAt: now,
        lastTerminalWorkflowId: null,
        currentPhase: null,
        resumeAttempts: [],
      },
      metrics: {
        total_duration_ms: 0,
        total_agent_duration_ms: 0,
        total_operational_duration_ms: 0,
        total_cost_usd: 0,
        total_turns: 0,
        usage_accounting_complete: true,
        phases: {}, // Phase-level aggregations
        agents: {}, // Agent-level metrics
        operational: {},
        stages: {},
        runs: {},
      },
    };

    // Set originalWorkflowId and activeWorkflowId if provided (for new workspaces)
    if (workflowId) {
      sessionData.session.originalWorkflowId = workflowId;
      sessionData.session.activeWorkflowId = workflowId;
      sessionData.metrics.runs = {
        [workflowId]: {
          status: 'in-progress',
          started_at: now,
          wall_duration_ms: 0,
          usage_accounting_complete: true,
          usage_accounting_warnings: [],
        },
      };
    }

    // Only add repoPath if it exists
    if (this.sessionMetadata.repoPath) {
      sessionData.session.repoPath = this.sessionMetadata.repoPath;
    }
    return sessionData;
  }

  /**
   * Start tracking an agent execution
   */
  startAgent(agentName: string, attemptNumber: number): void {
    this.activeTimers.set(agentName, {
      startTime: Date.now(),
      attemptNumber,
    });
  }

  /**
   * End agent execution and update metrics
   */
  async endAgent(agentName: string, result: AgentEndResult): Promise<void> {
    if (!this.data) {
      throw new PentestError(
        'MetricsTracker not initialized',
        'validation',
        false,
        {},
        ErrorCode.AGENT_EXECUTION_FAILED,
      );
    }

    // The report agent never reaches success through this ordinary path. Its model attempt is
    // recorded as a nonterminal draft, and only verified finalization promotes it to success,
    // so a success here would let an unfinalized report look complete.
    if (agentName === 'report' && result.success) {
      throw new RunStateError('DurableStateConflictError', 'report-success-requires-terminal-promotion');
    }

    const resolvedWorkflowId = this.resolveAttemptWorkflowId(result);
    const isStaleWorkflow = this.isSupersededWorkflow(resolvedWorkflowId);
    const effectiveResult: AgentEndResult = isStaleWorkflow ? { ...result, superseded: true } : result;
    const existingAttempts = this.data.metrics.agents[agentName]?.attempts ?? [];
    // Compare prior outcomes across two strict boundaries:
    // 1. `sameWorkflowAttempts`: all attempts recorded under this same workflow (even across
    //    different Temporal activity invocations), used as a workflow-wide downgrade guard so a late
    //    failure from an earlier activity invocation can never regress a newer invocation's success.
    // 2. `sameExecutionAttempts`: attempts scoped further to matching `activity_id` when both carry
    //    it, used for per-activity winning-retry precedence.
    // Attempts from prior workflows never belong to either set.
    const sameWorkflowAttempts = existingAttempts.filter((attempt) =>
      resolvedWorkflowId !== undefined && attempt.workflow_id !== undefined
        ? attempt.workflow_id === resolvedWorkflowId
        : resolvedWorkflowId === undefined && attempt.workflow_id === undefined,
    );
    const sameExecutionAttempts = sameWorkflowAttempts.filter((attempt) =>
      effectiveResult.activityId !== undefined && attempt.activity_id !== undefined
        ? attempt.activity_id === effectiveResult.activityId
        : true,
    );

    const hasWinningHigherSuccess = sameExecutionAttempts.some(
      (attempt) => attempt.success && attempt.attempt_number > effectiveResult.attemptNumber,
    );
    const hasAnyPriorSuccessInWorkflow = sameWorkflowAttempts.some((attempt) => attempt.success);
    const hasHigherAttemptInWorkflow = sameWorkflowAttempts.some(
      (attempt) => attempt.attempt_number > effectiveResult.attemptNumber,
    );
    const reportAlreadyHasWinningDraftOrFinal =
      agentName === 'report' &&
      (this.data.durableScanState?.report?.stage === 'draft' ||
        this.data.durableScanState?.report?.stage === 'finalized');

    // Record or update the attempt row keyed by `(workflow_id, activity_id, attempt_number)` so
    // billable duration, tokens, and cost are preserved without ever double-counting or clobbering
    // an already-verified successful outcome if failure/recovery messages arrive out of order.
    const agent = this.upsertAttempt(agentName, effectiveResult);

    // 5. Update agent stage status ONLY when this attempt belongs to the workspace's active
    //    workflow, is not marked superseded, and no winning retry or newer workflow attempt owns it.
    if (isStaleWorkflow || effectiveResult.superseded === true) {
      // Stale-workflow, superseded, or draft-adopting attempts contribute billable totals only;
      // workspace-level stage status, checkpoint, and model remain owned by the active workflow.
    } else if (effectiveResult.success) {
      if (!hasWinningHigherSuccess) {
        agent.status = 'success';
        agent.final_duration_ms = effectiveResult.wall_duration_ms ?? effectiveResult.duration_ms;
        agent.wall_duration_ms = effectiveResult.wall_duration_ms ?? effectiveResult.duration_ms;
        agent.cumulative_work_duration_ms = effectiveResult.cumulative_work_duration_ms ?? effectiveResult.duration_ms;
        if (resolvedWorkflowId !== undefined) {
          agent.source_workflow_id = resolvedWorkflowId;
        }

        // 6. Attach model and checkpoint metadata on success
        if (effectiveResult.model) {
          agent.model = effectiveResult.model;
        }

        if (effectiveResult.checkpoint) {
          agent.checkpoint = effectiveResult.checkpoint;
        }

        if (agentName === 'miscellaneous-exploit') {
          const durableState = this.requireDurableScanState();
          this.data.durableScanState = recordMiscellaneousOutcome(durableState, 'completed');
        }
      }
    } else if (!hasAnyPriorSuccessInWorkflow && !reportAlreadyHasWinningDraftOrFinal && !hasHigherAttemptInWorkflow) {
      // A non-final failed attempt stays in-progress (Temporal will retry); only the
      // terminal attempt (or an unqualified failure) marks the agent failed.
      agent.status = effectiveResult.isFinalAttempt === false ? 'in-progress' : 'failed';
    }

    // 7. Clear active timer only if this write belongs to the active workflow and not an older retry
    if (!isStaleWorkflow) {
      const activeTimer = this.activeTimers.get(agentName);
      if (activeTimer === undefined || activeTimer.attemptNumber <= effectiveResult.attemptNumber) {
        this.activeTimers.delete(agentName);
      }
    }

    // 8. Recalculate phase and session-level aggregations
    this.recalculateAggregations();

    // 9. Persist to session.json
    await this.save();
  }

  /**
   * Record billable spend for an attempt that adopted an already-committed peer checkpoint
   * without mutating the agent's status, checkpoint, model, or durable state.
   */
  async recordSupersededAttempt(agentName: string, result: AgentEndResult): Promise<void> {
    this.upsertAttempt(agentName, { ...result, superseded: true });
    this.recalculateAggregations();
    await this.save();
  }

  /** Initialize or validate the schema-1 state without reconstructing a missing resume record. */
  async initializeDurableScanState(exploit: boolean, context: 'fresh' | 'resume'): Promise<DurableScanState> {
    const data = this.requireData();
    const existing = data.durableScanState;
    if (existing !== undefined) {
      if (!isDurableScanState(existing)) {
        throw new RunStateError('CorruptedSessionError', 'durable-state-malformed');
      }
      if (existing.exploit !== exploit) {
        throw new RunStateError('IncompatibleWorkspaceError', 'exploit-mode-changed');
      }
      return structuredClone(existing);
    }

    if (context === 'resume') {
      throw new RunStateError('IncompatibleWorkspaceError', 'durable-state-missing-on-resume');
    }
    const hasRecordedWork =
      Object.keys(data.metrics.agents).length > 0 || (data.session.resumeAttempts?.length ?? 0) > 0;
    if (hasRecordedWork) {
      throw new RunStateError('CorruptedSessionError', 'durable-state-missing-after-work');
    }

    const initialized = createInitialDurableScanState(exploit);
    data.durableScanState = initialized;
    await this.save();
    return structuredClone(initialized);
  }

  /** Return validated durable state. */
  getDurableScanState(): DurableScanState {
    return structuredClone(this.requireDurableScanState());
  }

  /** Persist the internal `miscellaneous` result and append its agent only for actionable exploitation. */
  async updateMiscellaneousOutcome(outcome: MiscellaneousOutcome): Promise<DurableScanState> {
    const data = this.requireData();
    if (this.isSupersededWorkflow(this.currentWorkflowId)) {
      throw new RunStateError('DurableStateConflictError', 'misc-outcome-workflow-superseded');
    }
    const next = recordMiscellaneousOutcome(this.requireDurableScanState(), outcome);
    if (!isDurableScanState(next)) {
      throw new RunStateError('DurableStateConflictError', 'miscellaneous-outcome-produced-invalid-state');
    }
    data.durableScanState = next;
    await this.save();
    return structuredClone(next);
  }

  /** Persist the complete failed-class set and durable partial reasons before report assembly. */
  async initializeReportProgress(
    failedClasses: readonly import('../types/reconciliation.js').ReconciliationClass[],
    partialReasons: readonly PartialReason[],
  ): Promise<ReportProgress> {
    const data = this.requireData();
    if (this.isSupersededWorkflow(this.currentWorkflowId)) {
      throw new RunStateError('DurableStateConflictError', 'report-pending-workflow-superseded');
    }
    const durableState = this.requireDurableScanState();
    if (!isOrderedPartialReasonSet(partialReasons)) {
      throw new RunStateError('DurableStateConflictError', 'report-pending-reasons-invalid');
    }
    if (durableState.report !== undefined) {
      if (!this.arraysEqual(durableState.report.renumber_failed_classes, failedClasses)) {
        throw new RunStateError('DurableStateConflictError', 'report-failed-class-set-changed');
      }
      // A lost-acknowledgement re-drive adopts the same set; a resume may append newly
      // observed reasons, but never removes a durable one. Append preserves every existing
      // member, so an unchanged length means nothing new was observed.
      const merged = appendPartialReasons(durableState.report.partial_reasons, partialReasons);
      if (merged.length === durableState.report.partial_reasons.length) {
        return structuredClone(durableState.report);
      }
      const report: ReportProgress = { ...durableState.report, partial_reasons: merged };
      const next = { ...durableState, report };
      if (!isDurableScanState(next)) {
        throw new RunStateError('DurableStateConflictError', 'report-pending-reasons-conflict');
      }
      data.durableScanState = next;
      await this.save();
      return structuredClone(report);
    }

    const report: ReportProgress = {
      stage: 'pending',
      renumber_failed_classes: [...failedClasses],
      partial_reasons: appendPartialReasons([], partialReasons),
    };
    const next = { ...durableState, report };
    if (!isDurableScanState(next)) {
      throw new RunStateError('DurableStateConflictError', 'report-pending-invalid');
    }
    data.durableScanState = next;
    await this.save();
    return structuredClone(report);
  }

  /**
   * Record ONE lane-instance attempt under the INSTANCE's identity, whatever its outcome.
   *
   * Every attempt a shard makes lands here — success and failure alike — because the instance is
   * what was billed, and splitting the two across different records loses money: a failed attempt
   * written to the class row was then erased the moment the class row was rebuilt from the instance
   * rows, so the scan under-reported what it spent (10 USD and 1000 input tokens became 8 and 800
   * over three attempts). One writer per execution is also what makes concurrent shards safe: each
   * write only ever touches its own bucket, and the class row is DERIVED from those buckets by
   * {@link refreshClassRollup} rather than appended to by everyone.
   *
   * Status is the attempt's own outcome, and it is NOT terminal success: a successful shard stays
   * 'in-progress' until the class's merge commits and {@link completeLaneShards} promotes it, because
   * one shard succeeding proves nothing about a sibling that can still fail. No durable outcome is
   * recorded here for the same reason.
   */
  private applyLaneAttemptToData(instance: LaneInstance, result: AgentEndResult): void {
    const data = this.requireData();
    const instances = data.metrics.lane_instances ?? {};
    data.metrics.lane_instances = instances;
    const key = laneInstanceKey(instance);
    const record: LaneInstanceAuditMetrics = instances[key] ?? {
      vuln_class: instance.vulnClass,
      instance_index: instance.index,
      status: 'in-progress',
      attempts: [],
      final_duration_ms: 0,
    };
    const role = exploitAgentNameFor(instance);
    const resolvedWorkflowId = this.resolveAttemptWorkflowId(result);
    const isStaleWorkflow = this.isSupersededWorkflow(resolvedWorkflowId);
    const effectiveResult: AgentEndResult = isStaleWorkflow ? { ...result, superseded: true } : result;

    const sameWorkflowAttempts = record.attempts.filter((attempt) =>
      resolvedWorkflowId !== undefined && attempt.workflow_id !== undefined
        ? attempt.workflow_id === resolvedWorkflowId
        : resolvedWorkflowId === undefined && attempt.workflow_id === undefined,
    );
    const sameExecutionAttempts = sameWorkflowAttempts.filter((attempt) =>
      effectiveResult.activityId !== undefined && attempt.activity_id !== undefined
        ? attempt.activity_id === effectiveResult.activityId
        : true,
    );
    const hasWinningHigherSuccess = sameExecutionAttempts.some(
      (attempt) => attempt.success && attempt.attempt_number > effectiveResult.attemptNumber,
    );
    const hasHigherAttemptInWorkflow = sameWorkflowAttempts.some(
      (attempt) => attempt.attempt_number > effectiveResult.attemptNumber,
    );
    const hasCrossActivitySuccess =
      effectiveResult.activityId !== undefined &&
      sameWorkflowAttempts.some(
        (attempt) =>
          attempt.success && attempt.activity_id !== undefined && attempt.activity_id !== effectiveResult.activityId,
      );
    const alreadyPromoted = record.status === 'success' || data.metrics.agents[role]?.status === 'success';

    let existingIdx = -1;
    if (effectiveResult.activityId !== undefined) {
      for (let i = record.attempts.length - 1; i >= 0; i--) {
        const candidate = record.attempts[i];
        if (candidate === undefined) continue;
        if (
          candidate.attempt_number === effectiveResult.attemptNumber &&
          candidate.workflow_id === resolvedWorkflowId &&
          candidate.activity_id === effectiveResult.activityId
        ) {
          existingIdx = i;
          break;
        }
      }
    }
    if (existingIdx >= 0) {
      const existingAttempt = record.attempts[existingIdx];
      if (!(existingAttempt?.success && !effectiveResult.success)) {
        record.attempts[existingIdx] = this.buildAttempt(effectiveResult, key);
      }
    } else {
      record.attempts.push(this.buildAttempt(effectiveResult, key));
    }

    if (!isStaleWorkflow && effectiveResult.superseded !== true && !alreadyPromoted) {
      if (effectiveResult.success) {
        if (!hasWinningHigherSuccess) {
          record.status = 'in-progress';
          if (effectiveResult.model !== undefined) {
            record.model = effectiveResult.model;
          }
        }
      } else if (!hasHigherAttemptInWorkflow && !hasCrossActivitySuccess) {
        record.status = 'failed';
        if (effectiveResult.model !== undefined) {
          record.model = effectiveResult.model;
        }
      }
    }
    record.final_duration_ms = record.attempts.reduce((sum, attempt) => sum + attempt.duration_ms, 0);
    instances[key] = record;
  }

  async recordLaneAttempt(instance: LaneInstance, result: AgentEndResult): Promise<void> {
    this.applyLaneAttemptToData(instance, result);
    this.refreshClassRollup(instance.vulnClass);
    this.recalculateAggregations();
    await this.save();
  }

  /**
   * Batch-record multiple lane-instance shard attempts in a single save, rebuilding each affected
   * class rollup once. Used on shard settlement/failure to avoid per-shard lock contention.
   */
  async recordLaneAttempts(
    entries: ReadonlyArray<{ readonly instance: LaneInstance; readonly result: AgentEndResult }>,
  ): Promise<void> {
    if (entries.length === 0) return;
    const classes = new Set<ReconciliationClass>();
    for (const entry of entries) {
      this.applyLaneAttemptToData(entry.instance, entry.result);
      classes.add(entry.instance.vulnClass);
    }
    for (const vulnClass of classes) {
      this.refreshClassRollup(vulnClass);
    }
    this.recalculateAggregations();
    await this.save();
  }

  /**
   * Promote a sharded class to terminal success once its merge is committed.
   *
   * When `attempts` is passed, records every settled shard attempt in the same single save so
   * shards execute lock-free and converge at one writer.
   */
  async completeLaneShards(
    vulnClass: ReconciliationClass,
    instances: readonly LaneInstance[],
    checkpoint?: string,
    attempts?: ReadonlyArray<{ readonly instance: LaneInstance; readonly result: AgentEndResult }>,
  ): Promise<void> {
    const data = this.requireData();
    if (this.isSupersededWorkflow(this.currentWorkflowId)) {
      throw new RunStateError('DurableStateConflictError', 'lane-shard-workflow-superseded');
    }
    if (attempts !== undefined && attempts.length > 0) {
      for (const entry of attempts) {
        this.applyLaneAttemptToData(entry.instance, entry.result);
      }
      this.refreshClassRollup(vulnClass);
    }
    // Promotion names the instances this run actually scheduled instead of promoting whatever rows
    // happen to exist. Rows are not garbage-collected between attempts: a class first planned as
    // three shards and re-run as two still has the third one's record, and promoting "all rows of
    // this class" marked that abandoned instance successful even though no evidence of it was ever
    // verified — the class looked finished on the strength of a run that never happened. Attempts are
    // untouched, so the abandoned shard's cost stays on the books.
    const keys = instances.map((instance) => {
      if (instance.vulnClass !== vulnClass) {
        throw new RunStateError('DurableStateConflictError', 'lane-shard-instance-class-mismatch');
      }
      return laneInstanceKey(instance);
    });
    if (keys.length === 0) {
      throw new RunStateError('DurableStateConflictError', 'lane-shard-success-without-attempt');
    }
    const uniqueKeys = [...new Set(keys)];
    if (uniqueKeys.length !== keys.length) {
      throw new RunStateError('DurableStateConflictError', 'lane-shard-duplicate-instance');
    }
    const records = (data.metrics.lane_instances ?? {}) as Record<string, LaneInstanceAuditMetrics>;
    const present: LaneInstanceAuditMetrics[] = [];
    const missing: string[] = [];
    for (const key of uniqueKeys) {
      const record = records[key];
      if (record === undefined || record.attempts.length === 0) {
        missing.push(key);
      } else {
        present.push(record);
      }
    }
    if (present.length === 0) {
      throw new RunStateError('DurableStateConflictError', 'lane-shard-success-without-attempt');
    }
    if (missing.length > 0) {
      // Every instance the receipt (or run) names MUST have a recorded attempt in the ledger
      // before the class can be promoted to terminal success: promoting a 2-shard receipt when
      // session.json only holds 1 instance row would mark an unaccounted publication as complete.
      throw new RunStateError('DurableStateConflictError', 'lane-shard-ledger-incomplete');
    }
    const role = exploitAgentNameFor({ vulnClass, index: 1 });
    const classRow = data.metrics.agents[role];
    if (classRow?.status === 'success') {
      // Idempotent when already promoted, but still persist any newly folded attempts, missing
      // checkpoint, or missing `miscellaneous_outcome` before returning.
      let changed = attempts !== undefined && attempts.length > 0;
      if (checkpoint !== undefined && classRow.checkpoint !== checkpoint) {
        classRow.checkpoint = checkpoint;
        changed = true;
      }
      if (role === 'miscellaneous-exploit') {
        const durableState = this.requireDurableScanState();
        if (durableState.miscellaneous_outcome !== 'completed') {
          data.durableScanState = recordMiscellaneousOutcome(durableState, 'completed');
          changed = true;
        }
      }
      if (changed) {
        this.recalculateAggregations();
        await this.save();
      }
      return;
    }
    for (const record of present) {
      record.status = 'success';
    }
    this.refreshClassRollup(
      vulnClass,
      instances.map((instance) => instance.index),
    );
    const rolled = data.metrics.agents[role];
    if (rolled !== undefined && checkpoint !== undefined) {
      rolled.checkpoint = checkpoint;
    }
    if (role === 'miscellaneous-exploit') {
      const durableState = this.requireDurableScanState();
      data.durableScanState = recordMiscellaneousOutcome(durableState, 'completed');
    }
    this.activeTimers.delete(role);
    this.recalculateAggregations();
    await this.save();
  }

  /**
   * Rebuild a class role's row from its instance rows.
   *
   * The role row is the one every existing reader uses (resume, phase metrics, `AGENT_PHASE_MAP`), so
   * it has to stay a faithful summary of what the instances did. Deriving rather than accumulating is
   * what lets N shards finish in any order: the result depends only on the set of instance rows, not
   * on which write happened last. Status is derived from the instance rows by
   * {@link foldLaneInstanceStatus}; only the checkpoint is carried over from the existing row,
   * because only the promotion step knows the merge commit.
   */
  private refreshClassRollup(vulnClass: ReconciliationClass, statusIndexes?: readonly number[]): void {
    const data = this.requireData();
    const records = Object.entries(data.metrics.lane_instances ?? {})
      .filter(([key]) => parseLaneInstanceKey(key)?.vulnClass === vulnClass)
      .map(([, record]) => record);
    if (records.length === 0) return;
    const role = exploitAgentNameFor({ vulnClass, index: records[0]?.instance_index ?? 1 });
    const existing = data.metrics.agents[role];
    const folded = foldLaneInstances(
      records,
      existing === undefined
        ? undefined
        : {
            // Passed so attempts the class row owns itself survive the rebuild; the status is NOT
            // passed, because it is derived from the instance rows now.
            attempts: existing.attempts,
            ...(existing.checkpoint !== undefined && { checkpoint: existing.checkpoint }),
          },
      // Promotion narrows the status to the instances whose evidence it verified; every other
      // rebuild (a shard just recorded an attempt) speaks for all the rows there are.
      statusIndexes === undefined ? undefined : { statusIndexes },
    );
    if (folded === undefined) return;
    const status: typeof folded.status =
      statusIndexes === undefined && existing?.status === 'success' ? 'success' : folded.status;
    const rolled: AgentAuditMetrics = {
      status,
      attempts: folded.attempts,
      final_duration_ms: folded.final_duration_ms,
      cumulative_work_duration_ms: folded.cumulative_work_duration_ms,
      total_cost_usd: folded.totals.cost_usd,
      total_input_tokens: folded.totals.input_tokens,
      total_output_tokens: folded.totals.output_tokens,
      total_cache_read_tokens: folded.totals.cache_read_tokens,
      total_cache_write_tokens: folded.totals.cache_write_tokens,
      ...(folded.by_model !== undefined && { by_model: folded.by_model }),
      ...(folded.model !== undefined && { model: folded.model }),
      ...(folded.checkpoint !== undefined && { checkpoint: folded.checkpoint }),
    };
    data.metrics.agents[role] = rolled;
  }

  /** Record billable report-model metrics and a real Git checkpoint without terminal success. */
  async recordReportDraft(
    result: AgentEndResult,
    options?: { readonly reconciledByWorkflowId?: string },
  ): Promise<ReportProgress> {
    const data = this.requireData();
    const checkpoint = result.checkpoint;
    if (!result.success || checkpoint === undefined) {
      throw new RunStateError('DurableStateConflictError', 'report-draft-requires-success-checkpoint');
    }
    if (options?.reconciledByWorkflowId !== undefined) {
      if (this.isSupersededWorkflow(options.reconciledByWorkflowId)) {
        throw new RunStateError('DurableStateConflictError', 'report-draft-workflow-superseded');
      }
      if (result.workflowId === undefined || !this.belongsToWorkspaceWorkflowHistory(result.workflowId)) {
        throw new RunStateError('DurableStateConflictError', 'report-draft-workflow-foreign');
      }
    } else {
      const resolvedWorkflowId = this.resolveAttemptWorkflowId(result);
      if (this.isSupersededWorkflow(resolvedWorkflowId)) {
        throw new RunStateError('DurableStateConflictError', 'report-draft-workflow-superseded');
      }
    }
    const durableState = this.requireDurableScanState();
    const current = durableState.report;
    if (current === undefined || current.stage === 'finalized') {
      throw new RunStateError('DurableStateConflictError', 'report-draft-invalid-source-stage');
    }
    if (current.stage === 'draft') {
      if (current.model_checkpoint !== checkpoint) {
        throw new RunStateError('DurableStateConflictError', 'report-model-checkpoint-conflict');
      }
      return structuredClone(current);
    }

    const agent = this.upsertAttempt('report', result);
    agent.status = 'in-progress';
    agent.final_duration_ms = result.duration_ms;
    agent.checkpoint = checkpoint;
    if (result.model !== undefined) {
      agent.model = result.model;
    } else {
      delete agent.model;
    }

    const report: ReportProgress = {
      stage: 'draft',
      renumber_failed_classes: [...current.renumber_failed_classes],
      partial_reasons: [...current.partial_reasons],
      model_checkpoint: checkpoint,
    };
    const next = { ...durableState, report };
    if (!isDurableScanState(next)) {
      throw new RunStateError('DurableStateConflictError', 'report-draft-invalid');
    }
    data.durableScanState = next;
    this.activeTimers.delete('report');
    this.recalculateAggregations();
    await this.save();
    return structuredClone(report);
  }

  /** Record the post-compaction canonical checkpoint while keeping report nonterminal. */
  async recordCanonicalReportCheckpoint(
    checkpoint: string,
    appendReasons: readonly PartialReason[] = [],
  ): Promise<ReportProgress> {
    const data = this.requireData();
    if (this.isSupersededWorkflow(this.currentWorkflowId)) {
      throw new RunStateError('DurableStateConflictError', 'report-canonical-workflow-superseded');
    }
    const durableState = this.requireDurableScanState();
    const current = durableState.report;
    if (current?.stage === 'finalized') {
      if (current.canonical_checkpoint !== checkpoint) {
        throw new RunStateError('DurableStateConflictError', 'report-canonical-checkpoint-conflict');
      }
      return structuredClone(current);
    }
    if (current?.stage !== 'draft') {
      throw new RunStateError('DurableStateConflictError', 'report-canonical-invalid-source-stage');
    }
    const mergedReasons = appendPartialReasons(current.partial_reasons, appendReasons);
    if (current.canonical_checkpoint !== undefined) {
      if (current.canonical_checkpoint !== checkpoint) {
        throw new RunStateError('DurableStateConflictError', 'report-canonical-checkpoint-conflict');
      }
      if (mergedReasons.length === current.partial_reasons.length) {
        return structuredClone(current);
      }
    }

    const report: ReportProgress = {
      ...current,
      partial_reasons: mergedReasons,
      canonical_checkpoint: checkpoint,
    };
    const next = { ...durableState, report };
    if (!isDurableScanState(next)) {
      throw new RunStateError('DurableStateConflictError', 'report-canonical-invalid');
    }
    data.durableScanState = next;
    await this.save();
    return structuredClone(report);
  }

  /**
   * Promote a verified finalization commit to the only terminal report state.
   *
   * `final_checkpoint` and the manifest digest are strict match-or-conflict fields. The SARIF
   * disposition and its `report_sarif_failed` reason are derived from the committed manifest,
   * partial reasons stay append-only, and the PDF provenance is replaceable after finalization.
   */
  async finalizeReportProgress(
    finalCheckpoint: string,
    manifestSha256: string,
    terminal: {
      readonly sarifDisposition: ReportSarifDisposition;
      readonly pdfProvenance: StoredPdfProvenance | null;
      readonly partialReasons: readonly PartialReason[];
    },
  ): Promise<ReportProgress> {
    const data = this.requireData();
    if (this.isSupersededWorkflow(this.currentWorkflowId)) {
      throw new RunStateError('DurableStateConflictError', 'report-final-workflow-superseded');
    }
    const durableState = this.requireDurableScanState();
    const current = durableState.report;
    if (current?.stage === 'finalized') {
      if (current.final_checkpoint !== finalCheckpoint || current.finalization_manifest_sha256 !== manifestSha256) {
        throw new RunStateError('DurableStateConflictError', 'report-final-checkpoint-conflict');
      }
      if (current.sarif_disposition !== terminal.sarifDisposition) {
        throw new RunStateError('DurableStateConflictError', 'report-final-disposition-conflict');
      }
      const { pdf_provenance: _priorProvenance, ...currentWithoutProvenance } = current;
      let adopted: ReportProgress = {
        ...currentWithoutProvenance,
        partial_reasons: appendPartialReasons(current.partial_reasons, terminal.partialReasons),
      };
      if (terminal.pdfProvenance !== null) {
        adopted = { ...adopted, pdf_provenance: terminal.pdfProvenance };
      }
      return await this.persistFinalizedReport(data, durableState, adopted);
    }
    if (current?.stage !== 'draft' || current.canonical_checkpoint === undefined) {
      throw new RunStateError('DurableStateConflictError', 'report-final-invalid-source-stage');
    }

    const sarifReasons: readonly PartialReason[] =
      terminal.sarifDisposition === 'render_failed' ? [{ code: 'report_sarif_failed' }] : [];
    const report: ReportProgress = {
      stage: 'finalized',
      renumber_failed_classes: [...current.renumber_failed_classes],
      partial_reasons: appendPartialReasons(current.partial_reasons, [...terminal.partialReasons, ...sarifReasons]),
      model_checkpoint: current.model_checkpoint,
      canonical_checkpoint: current.canonical_checkpoint,
      final_checkpoint: finalCheckpoint,
      finalization_manifest_sha256: manifestSha256,
      sarif_disposition: terminal.sarifDisposition,
      ...(terminal.pdfProvenance !== null && { pdf_provenance: terminal.pdfProvenance }),
    };

    const agent = data.metrics.agents.report;
    if (agent === undefined || agent.attempts.length === 0) {
      throw new RunStateError('DurableStateConflictError', 'report-final-without-model-metrics');
    }
    const persisted = await this.persistFinalizedReport(data, durableState, report, () => {
      agent.status = 'success';
      agent.checkpoint = finalCheckpoint;
      const winningAttempt = [...agent.attempts]
        .reverse()
        .find((attempt) => attempt.success && !attempt.superseded && attempt.checkpoint === current.model_checkpoint);
      const fallbackAttempt = [...agent.attempts].reverse().find((attempt) => attempt.success && !attempt.superseded);
      agent.final_duration_ms = winningAttempt?.duration_ms ?? fallbackAttempt?.duration_ms ?? agent.final_duration_ms;
      this.recalculateAggregations();
    });
    return persisted;
  }

  private async persistFinalizedReport(
    data: SessionData,
    durableState: DurableScanState,
    report: ReportProgress,
    beforeSave?: () => void,
  ): Promise<ReportProgress> {
    const next = { ...durableState, report };
    if (!isDurableScanState(next)) {
      throw new RunStateError('DurableStateConflictError', 'report-final-invalid');
    }
    beforeSave?.();
    data.durableScanState = next;
    await this.save();
    return structuredClone(report);
  }

  /** Roll back only report state after a coherent draft shape fails checkpoint validation. */
  async rollbackReportDraft(): Promise<ReportProgress> {
    const data = this.requireData();
    if (this.isSupersededWorkflow(this.currentWorkflowId)) {
      throw new RunStateError('DurableStateConflictError', 'report-rollback-workflow-superseded');
    }
    const durableState = this.requireDurableScanState();
    const current = durableState.report;
    if (current?.stage !== 'draft') {
      throw new RunStateError('DurableStateConflictError', 'report-draft-rollback-invalid-source-stage');
    }
    const report: ReportProgress = {
      stage: 'pending',
      renumber_failed_classes: [...current.renumber_failed_classes],
      partial_reasons: [...current.partial_reasons],
    };
    const agent = data.metrics.agents.report;
    if (agent !== undefined) {
      agent.status = 'in-progress';
      delete agent.checkpoint;
      delete agent.model;
    }
    data.durableScanState = { ...durableState, report };
    this.recalculateAggregations();
    await this.save();
    return structuredClone(report);
  }

  /** Discard report progress for a resume retry, keeping the report agent's billable attempts. */
  async reopenReport(): Promise<void> {
    const data = this.requireData();
    if (this.isSupersededWorkflow(this.currentWorkflowId)) {
      throw new RunStateError('DurableStateConflictError', 'report-reopen-workflow-superseded');
    }
    const next = withoutReportProgress(this.requireDurableScanState());
    if (!isDurableScanState(next)) {
      throw new RunStateError('DurableStateConflictError', 'report-reopen-invalid');
    }
    const agent = data.metrics.agents.report;
    if (agent !== undefined) {
      agent.status = 'in-progress';
      delete agent.checkpoint;
      delete agent.model;
    }
    data.durableScanState = next;
    this.recalculateAggregations();
    await this.save();
  }

  /** Return persisted report metrics for a coherent draft/finalized model-skip path. */
  getReportMetrics(): AgentMetrics {
    const durableState = this.requireDurableScanState();
    if (durableState.report?.stage !== 'draft' && durableState.report?.stage !== 'finalized') {
      throw new RunStateError('DurableStateConflictError', 'report-metrics-before-draft');
    }
    const agent = this.requireData().metrics.agents.report;
    if (agent === undefined || agent.attempts.length === 0) {
      throw new RunStateError('CorruptedSessionError', 'report-draft-metrics-missing');
    }
    // Resolve the model strictly from the successful attempt that produced `model_checkpoint`
    // (falling back to `agent.model` or the latest non-superseded successful attempt for legacy
    // rows), NEVER from a trailing failed or superseded attempt.
    const modelCheckpoint = durableState.report.model_checkpoint;
    const checkpointAttempt = [...agent.attempts]
      .reverse()
      .find((attempt) => attempt.success && !attempt.superseded && attempt.checkpoint === modelCheckpoint);
    const fallbackSuccessAttempt = [...agent.attempts]
      .reverse()
      .find((attempt) => attempt.success && !attempt.superseded);
    const winningModel =
      checkpointAttempt !== undefined ? checkpointAttempt.model : (agent.model ?? fallbackSuccessAttempt?.model);
    const winningCheckpoint =
      durableState.report.stage === 'finalized'
        ? durableState.report.final_checkpoint
        : (agent.checkpoint ?? durableState.report.model_checkpoint);
    const winningDurationMs = checkpointAttempt?.duration_ms ?? agent.final_duration_ms;
    return {
      durationMs: winningDurationMs,
      inputTokens: agent.total_input_tokens,
      outputTokens: agent.total_output_tokens,
      cacheReadTokens: agent.total_cache_read_tokens,
      cacheWriteTokens: agent.total_cache_write_tokens,
      costUsd: agent.total_cost_usd,
      numTurns: agent.attempts.reduce((sum, attempt) => sum + (attempt.turns ?? 0), 0),
      ...(winningModel !== undefined && { model: winningModel }),
      ...(winningCheckpoint !== undefined && { checkpoint: winningCheckpoint }),
      skipped: true,
    };
  }

  /**
   * Update session status
   */
  async updateSessionStatus(status: 'in-progress' | 'completed' | 'failed' | 'cancelled' | 'partial'): Promise<void> {
    if (!this.data) return;

    this.data.session.status = status;

    if (status === 'in-progress') {
      delete this.data.session.completedAt;
    } else if (status === 'completed' || status === 'failed' || status === 'cancelled' || status === 'partial') {
      this.data.session.completedAt = formatTimestamp();
    }

    await this.save();
  }

  /** Persist the active workflow's current phase into `session.json` for external status readers. */
  async updateCurrentPhase(phase: string | null, workflowId?: string): Promise<void> {
    const data = this.requireData();
    const effectiveWf = workflowId ?? this.currentWorkflowId;
    if (this.isSupersededWorkflow(effectiveWf)) return;
    if (data.session.currentPhase === phase) return;
    data.session.currentPhase = phase;
    await this.save();
  }

  /** Persist a skipped exploit agent in `durableScanState` so resumes do not re-enter empty classes. */
  async recordSkippedAgentOutcome(agentName: AgentName, workflowId?: string): Promise<DurableScanState> {
    const data = this.requireData();
    if (this.isSupersededWorkflow(workflowId ?? this.currentWorkflowId)) {
      throw new RunStateError('DurableStateConflictError', 'skipped-agent-workflow-superseded');
    }
    const next = recordSkippedAgent(this.requireDurableScanState(), agentName);
    if (!isDurableScanState(next)) {
      throw new RunStateError('DurableStateConflictError', 'skipped-agent-produced-invalid-state');
    }
    data.durableScanState = next;
    await this.save();
    return structuredClone(next);
  }

  /** Persist the restored checkpoint hash onto an already-registered resume attempt. */
  async setResumeCheckpoint(workflowId: string, checkpointHash: string): Promise<void> {
    const data = this.requireData();
    const attempt = data.session.resumeAttempts?.find((entry) => entry.workflowId === workflowId);
    if (!attempt || attempt.resumedFromCheckpoint === checkpointHash) return;
    attempt.resumedFromCheckpoint = checkpointHash;
    await this.save();
  }

  /** True when at least one prior workflow has complete operational metrics recorded for `vulnClass`. */
  hasCompleteOperationalSpendForClass(vulnClass: ReconciliationClass): boolean {
    const operational = this.data?.metrics.operational;
    if (!operational) return false;
    const enrichKey = `reconciliation:${vulnClass}:enrich`;
    const formKey = `reconciliation:${vulnClass}:form`;
    for (const perRun of Object.values(operational)) {
      const enrich = perRun[enrichKey];
      const form = perRun[formKey];
      if (
        (enrich !== undefined && enrich.usage_complete !== false) ||
        (form !== undefined && form.usage_complete !== false)
      ) {
        return true;
      }
    }
    return false;
  }

  /** Upsert one workflow's terminal wall time and operational usage, then recompute workspace totals. */
  async recordTerminalWorkflowMetrics(
    workflowId: string,
    input: TerminalWorkflowMetricsInput,
  ): Promise<TerminalWorkflowMetricTotals> {
    const data = this.requireData();
    if (
      !Number.isSafeInteger(input.startedAtMs) ||
      !Number.isSafeInteger(input.endedAtMs) ||
      input.startedAtMs < 0 ||
      input.endedAtMs < input.startedAtMs
    ) {
      throw new RunStateError('DurableStateConflictError', 'terminal-metric-time-invalid');
    }

    data.metrics.operational ??= {};
    const operational = data.metrics.operational;
    operational[workflowId] = Object.fromEntries(
      Object.entries(input.operationalMetrics).map(([key, metric]) => [
        key,
        {
          duration_ms: metric.durationMs,
          input_tokens: metric.inputTokens ?? 0,
          output_tokens: metric.outputTokens ?? 0,
          cache_read_tokens: metric.cacheReadTokens ?? 0,
          cache_write_tokens: metric.cacheWriteTokens ?? 0,
          cost_usd: metric.costUsd ?? 0,
          turns: metric.numTurns ?? 0,
          usage_complete: metric.usageComplete !== false,
          ...(metric.model !== undefined && { model: metric.model }),
        },
      ]),
    );

    data.metrics.stages ??= {};
    data.metrics.stages[workflowId] = this.collectOperationalSpans(input.operationalStages);

    data.metrics.runs ??= {};
    const runs = data.metrics.runs;
    const endedAtIso = new Date(input.endedAtMs).toISOString();
    runs[workflowId] = {
      status: input.status,
      started_at: new Date(input.startedAtMs).toISOString(),
      ended_at: endedAtIso,
      wall_duration_ms: input.endedAtMs - input.startedAtMs,
      usage_accounting_complete: input.usageAccountingComplete,
      usage_accounting_warnings: [...input.usageAccountingWarnings],
    };

    if (!this.isSupersededWorkflow(workflowId)) {
      data.session.status = input.status;
      data.session.completedAt = endedAtIso;
      data.session.lastTerminalWorkflowId = workflowId;
      data.session.currentPhase = null;
    }
    this.recalculateAggregations();
    await this.save();

    return {
      totalDurationMs: data.metrics.total_duration_ms,
      totalCostUsd: data.metrics.total_cost_usd,
      totalTurns: data.metrics.total_turns ?? 0,
      runCount: Object.keys(runs).length,
      usageAccountingComplete: data.metrics.usage_accounting_complete ?? false,
    };
  }

  /**
   * Add a resume attempt to the session
   *
   * @param workflowId - The new workflow ID for this resume attempt
   * @param terminatedWorkflows - IDs of workflows that were terminated
   * @param checkpointHash - Git checkpoint hash that was restored
   */
  async addResumeAttempt(workflowId: string, terminatedWorkflows: string[], checkpointHash?: string): Promise<void> {
    if (!this.data) {
      throw new PentestError(
        'MetricsTracker not initialized',
        'validation',
        false,
        {},
        ErrorCode.AGENT_EXECUTION_FAILED,
      );
    }
    this.currentWorkflowId = workflowId;

    // Ensure originalWorkflowId is set (backfill if missing from old sessions)
    if (!this.data.session.originalWorkflowId) {
      this.data.session.originalWorkflowId = this.data.session.id;
    }

    // Ensure resumeAttempts array exists
    if (!this.data.session.resumeAttempts) {
      this.data.session.resumeAttempts = [];
    }

    // A lost-acknowledgement re-drive of the same resume adopts the earlier record instead
    // of appending a duplicate row for the same workflow id.
    if (this.data.session.resumeAttempts.some((attempt) => attempt.workflowId === workflowId)) {
      return;
    }

    // Refuse delayed registration of a workflow that has already been superseded/terminated
    // by a newer resume attempt recorded in `session.json`.
    const alreadyTerminatedByNewerResume = this.data.session.resumeAttempts.some((attempt) =>
      attempt.terminatedPrevious
        ?.split(',')
        .map((id) => id.trim())
        .includes(workflowId),
    );
    const supersededOriginalWorkflow =
      this.data.session.resumeAttempts.length > 0 && workflowId === this.data.session.originalWorkflowId;
    if (alreadyTerminatedByNewerResume || supersededOriginalWorkflow) {
      throw new RunStateError('DurableStateConflictError', 'resume-attempt-workflow-superseded');
    }

    // Add new resume attempt
    const now = formatTimestamp();
    const resumeAttempt: ResumeAttempt = {
      workflowId,
      timestamp: now,
    };

    if (terminatedWorkflows.length > 0) {
      resumeAttempt.terminatedPrevious = terminatedWorkflows.join(',');
    }

    if (checkpointHash) {
      resumeAttempt.resumedFromCheckpoint = checkpointHash;
    }

    this.data.session.resumeAttempts.push(resumeAttempt);
    this.data.session.activeWorkflowId = workflowId;
    this.data.session.status = 'in-progress';
    this.data.session.currentPhase = null;
    delete this.data.session.completedAt;
    this.data.metrics.runs ??= {};
    if (this.data.metrics.runs[workflowId] === undefined) {
      this.data.metrics.runs[workflowId] = {
        status: 'in-progress',
        started_at: now,
        wall_duration_ms: 0,
        usage_accounting_complete: true,
        usage_accounting_warnings: [],
      };
    }

    await this.save();
  }

  /**
   * Recalculate aggregations (total duration, total cost, phases)
   */
  private recalculateAggregations(): void {
    if (!this.data) return;

    const agents = this.data.metrics.agents;

    // Only count successful agents for duration breakdown
    const successfulAgents = Object.entries(agents).filter(([, data]) => data.status === 'success');

    const totalAgentDuration = successfulAgents.reduce((sum, [, data]) => sum + data.final_duration_ms, 0);
    const operational = Object.values(this.data.metrics.operational ?? {}).flatMap((metrics) => Object.values(metrics));
    const runs = Object.values(this.data.metrics.runs ?? {});

    const agentUsage: { -readonly [K in keyof ModelUsageTotals]: number } = {
      cost_usd: 0,
      input_tokens: 0,
      output_tokens: 0,
      cache_read_tokens: 0,
      cache_write_tokens: 0,
      turns: 0,
    };
    let byModel: Record<string, ModelUsageTotals> = {};
    for (const agent of Object.values(agents)) {
      agentUsage.cost_usd += agent.total_cost_usd;
      agentUsage.input_tokens += agent.total_input_tokens;
      agentUsage.output_tokens += agent.total_output_tokens;
      agentUsage.cache_read_tokens += agent.total_cache_read_tokens;
      agentUsage.cache_write_tokens += agent.total_cache_write_tokens;
      agentUsage.turns += agent.attempts.reduce((attemptSum, attempt) => attemptSum + (attempt.turns ?? 0), 0);
      byModel = mergeModelUsageMaps(byModel, agent.by_model ?? sumAttemptByModel(agent.attempts));
    }

    const operationalUsage: { -readonly [K in keyof ModelUsageTotals]: number } = {
      cost_usd: 0,
      input_tokens: 0,
      output_tokens: 0,
      cache_read_tokens: 0,
      cache_write_tokens: 0,
      turns: 0,
    };
    for (const metric of operational) {
      operationalUsage.cost_usd += metric.cost_usd;
      operationalUsage.input_tokens += metric.input_tokens;
      operationalUsage.output_tokens += metric.output_tokens;
      operationalUsage.cache_read_tokens += metric.cache_read_tokens;
      operationalUsage.cache_write_tokens += metric.cache_write_tokens;
      operationalUsage.turns += metric.turns;
      if (metric.model) {
        byModel = mergeModelUsageMaps(byModel, {
          [metric.model]: {
            cost_usd: metric.cost_usd,
            input_tokens: metric.input_tokens,
            output_tokens: metric.output_tokens,
            cache_read_tokens: metric.cache_read_tokens,
            cache_write_tokens: metric.cache_write_tokens,
            turns: metric.turns,
          },
        });
      }
    }

    this.data.metrics.total_agent_duration_ms = totalAgentDuration;
    this.data.metrics.total_operational_duration_ms = this.operationalWallClockMs(this.data);
    this.data.metrics.total_duration_ms = runs.reduce((sum, run) => sum + run.wall_duration_ms, 0);
    this.data.metrics.total_cost_usd = agentUsage.cost_usd + operationalUsage.cost_usd;
    this.data.metrics.total_turns = agentUsage.turns + operationalUsage.turns;
    this.data.metrics.usage_accounting_complete =
      runs.every((run) => run.usage_accounting_complete) && operational.every((metric) => metric.usage_complete);
    this.data.metrics.totals = {
      combined_cost_usd: this.data.metrics.total_cost_usd,
      combined_input_tokens: agentUsage.input_tokens + operationalUsage.input_tokens,
      combined_output_tokens: agentUsage.output_tokens + operationalUsage.output_tokens,
      combined_cache_read_tokens: agentUsage.cache_read_tokens + operationalUsage.cache_read_tokens,
      combined_cache_write_tokens: agentUsage.cache_write_tokens + operationalUsage.cache_write_tokens,
      combined_turns: this.data.metrics.total_turns,
      agent_usage: agentUsage,
      operational_usage: operationalUsage,
      by_model: byModel,
    };

    // Calculate phase-level metrics
    this.data.metrics.phases = this.calculatePhaseMetrics(successfulAgents, operational);
  }

  /**
   * Keep the operational stage spans this run can place on a timeline. A stage that never ran, or
   * that was still running, has no complete span and is dropped rather than guessed at; a present
   * but nonsensical value is corruption and fails closed.
   */
  private collectOperationalSpans(
    operationalStages: Readonly<Record<string, OperationalStageTiming>>,
  ): Record<string, StageSpan> {
    const spans: Record<string, StageSpan> = {};
    for (const [stageKey, timing] of Object.entries(operationalStages)) {
      if (!isOperationalStageKey(stageKey)) continue;
      if (timing.startedAt === undefined || timing.durationMs === undefined) continue;
      const spanIsWellFormed =
        Number.isSafeInteger(timing.startedAt) &&
        Number.isSafeInteger(timing.durationMs) &&
        timing.startedAt >= 0 &&
        timing.durationMs >= 0;
      if (!spanIsWellFormed) {
        throw new RunStateError('DurableStateConflictError', 'terminal-stage-span-invalid');
      }
      spans[stageKey] = { started_at_ms: timing.startedAt, duration_ms: timing.durationMs };
    }
    return spans;
  }

  /**
   * Wall time the workspace actually spent on operational work. Reconciliation stages carry no
   * duration in their priced metrics, so the timing comes from the stage spans, merged so classes
   * that overlapped count once instead of once each. A run recorded before spans were persisted has
   * none, so it falls back to summing its priced durations — the same fallback
   * `summarizeOperationalMetrics` applies to a metrics-only view. The two sets never intersect, so
   * no run is counted twice.
   */
  private operationalWallClockMs(data: SessionData): number {
    const spansByRun = data.metrics.stages ?? {};
    const spans = Object.values(spansByRun).flatMap((stages) =>
      Object.values(stages).map((span) => ({ startedAt: span.started_at_ms, durationMs: span.duration_ms })),
    );
    const spanlessRunDuration = Object.entries(data.metrics.operational ?? {})
      .filter(([workflowId]) => spansByRun[workflowId] === undefined)
      .reduce(
        (sum, [, metrics]) => sum + Object.values(metrics).reduce((inner, metric) => inner + metric.duration_ms, 0),
        0,
      );
    return mergeIntervalsDurationMs(spans) + spanlessRunDuration;
  }

  /**
   * Calculate phase-level metrics
   */
  private calculatePhaseMetrics(
    successfulAgents: Array<[string, AgentAuditMetrics]>,
    operational: OperationalAuditMetrics[],
  ): Record<string, PhaseMetrics> {
    const phases: Record<PhaseName, AgentAuditMetrics[]> = {
      'pre-recon': [],
      recon: [],
      'vulnerability-analysis': [],
      exploitation: [],
      reporting: [],
    };

    // Group agents by phase using imported AGENT_PHASE_MAP
    for (const [agentName, agentData] of successfulAgents) {
      const phase = AGENT_PHASE_MAP[agentName as AgentName];
      if (phase) {
        phases[phase].push(agentData);
      }
    }

    // Calculate metrics per phase
    const phaseMetrics: Record<string, PhaseMetrics> = {};
    // Percentages share one basis — agent plus operational duration — so the synthetic background
    // phase below is comparable to the agent phases rather than measured against a different total.
    // (`this.data` is guaranteed by the recalculateAggregations caller; optional chaining keeps it lint-clean.)
    const operationalDuration = this.data?.metrics.total_operational_duration_ms ?? 0;
    const totalDuration = (this.data?.metrics.total_agent_duration_ms ?? 0) + operationalDuration;

    for (const [phaseName, agentList] of Object.entries(phases)) {
      if (agentList.length === 0) continue;

      const phaseDuration = agentList.reduce((sum, agent) => sum + agent.final_duration_ms, 0);
      const phaseCost = agentList.reduce((sum, agent) => sum + agent.total_cost_usd, 0);

      phaseMetrics[phaseName] = {
        duration_ms: phaseDuration,
        duration_percentage: calculatePercentage(phaseDuration, totalDuration),
        cost_usd: phaseCost,
        agent_count: agentList.length,
      };
    }

    // Operational work (agentic SAST, reconciliation) runs concurrently with the agent phases and is
    // otherwise absent from this breakdown; surface it as one `background` phase. `agent_count` here
    // is the number of operational metric entries, not agents.
    if (operational.length > 0) {
      const backgroundCost = operational.reduce((sum, metric) => sum + metric.cost_usd, 0);
      phaseMetrics.background = {
        duration_ms: operationalDuration,
        duration_percentage: calculatePercentage(operationalDuration, totalDuration),
        cost_usd: backgroundCost,
        agent_count: operational.length,
      };
    }

    return phaseMetrics;
  }

  /**
   * Get current metrics
   */
  getMetrics(): SessionData {
    return JSON.parse(JSON.stringify(this.data)) as SessionData;
  }

  /**
   * Save metrics to session.json (atomic write)
   */
  private async save(): Promise<void> {
    if (!this.data) return;
    await atomicWrite(this.sessionJsonPath, this.data);
  }

  /**
   * Reload metrics from disk
   */
  async reload(): Promise<void> {
    this.data = await readJson<SessionData>(this.sessionJsonPath);
  }

  private requireData(): SessionData {
    if (this.data === null) {
      throw new RunStateError('CorruptedSessionError', 'metrics-tracker-not-initialized');
    }
    return this.data;
  }

  private requireDurableScanState(): DurableScanState {
    const durableState = this.requireData().durableScanState;
    if (durableState === undefined) {
      throw new RunStateError('CorruptedSessionError', 'durable-state-missing');
    }
    if (!isDurableScanState(durableState)) {
      throw new RunStateError('CorruptedSessionError', 'durable-state-malformed');
    }
    return durableState;
  }

  /**
   * Append one attempt and recompute the agent's cumulative totals from the full attempt list,
   * rather than incrementing them. A reload-then-write cycle can replay this on the same agent
   * more than once across a retry, and recomputing from the stored attempts keeps the totals
   * correct regardless of how many times that happens.
   */
  /**
   * Record or promote an attempt keyed by `(workflow_id, activity_id, attempt_number)` and recompute
   * cumulative totals from the full attempt list. Preserves an already-verified successful attempt
   * untouched if a late failure arrives for the same attempt identity.
   */
  private upsertAttempt(agentName: string, result: AgentEndResult): AgentAuditMetrics {
    const data = this.requireData();
    const existingAgent = data.metrics.agents[agentName];
    const agent = existingAgent ?? {
      status: 'in-progress' as const,
      attempts: [],
      final_duration_ms: 0,
      total_cost_usd: 0,
      total_input_tokens: 0,
      total_output_tokens: 0,
      total_cache_read_tokens: 0,
      total_cache_write_tokens: 0,
    };
    data.metrics.agents[agentName] = agent;

    const resolvedWorkflowId = this.resolveAttemptWorkflowId(result);
    let existingIdx = -1;
    for (let i = agent.attempts.length - 1; i >= 0; i--) {
      const candidate = agent.attempts[i];
      if (candidate === undefined) continue;
      if (
        candidate.attempt_number === result.attemptNumber &&
        candidate.workflow_id === resolvedWorkflowId &&
        candidate.activity_id === result.activityId
      ) {
        existingIdx = i;
        break;
      }
    }

    if (existingIdx >= 0) {
      const existing = agent.attempts[existingIdx];
      if (existing?.success && !result.success) {
        // Keep the already-verified successful attempt (with its checkpoint and model) intact and
        // avoid appending a second copy of the same invocation's spend.
      } else {
        agent.attempts[existingIdx] = this.buildAttempt(result);
      }
    } else {
      agent.attempts.push(this.buildAttempt(result));
    }
    const totals = sumLaneAttemptTotals(agent.attempts);
    const byModel = sumAttemptByModel(agent.attempts);
    agent.total_cost_usd = totals.cost_usd;
    agent.total_input_tokens = totals.input_tokens;
    agent.total_output_tokens = totals.output_tokens;
    agent.total_cache_read_tokens = totals.cache_read_tokens;
    agent.total_cache_write_tokens = totals.cache_write_tokens;
    if (Object.keys(byModel).length > 0) {
      agent.by_model = byModel;
    }
    return agent;
  }

  /** Return workspace identity, recorded workflow execution history, and upstream Git checkpoints. */
  getWorkspaceProvenance(): WorkspaceProvenance {
    const data = this.requireData();
    const workflowHistory = new Set<string>();
    if (data.session.originalWorkflowId !== undefined && data.session.originalWorkflowId !== '') {
      workflowHistory.add(data.session.originalWorkflowId);
    }
    for (const resume of data.session.resumeAttempts ?? []) {
      if (resume.workflowId !== '') {
        workflowHistory.add(resume.workflowId);
      }
    }

    const expectedInputCheckpoints = new Set<string>();
    for (const [agentName, agentData] of Object.entries(data.metrics.agents)) {
      if (agentName === 'report') continue;
      if (agentData.status === 'success' && isCommitHash(agentData.checkpoint)) {
        expectedInputCheckpoints.add(agentData.checkpoint);
      }
    }
    for (const resume of data.session.resumeAttempts ?? []) {
      if (isCommitHash(resume.resumedFromCheckpoint)) {
        expectedInputCheckpoints.add(resume.resumedFromCheckpoint);
      }
    }

    return {
      sessionId: data.session.id,
      webUrl: data.session.webUrl,
      workflowHistory: [...workflowHistory],
      expectedInputCheckpoints: [...expectedInputCheckpoints],
    };
  }

  private belongsToWorkspaceWorkflowHistory(workflowId: string | undefined): boolean {
    if (workflowId === undefined) return false;
    return this.getWorkspaceProvenance().workflowHistory.includes(workflowId);
  }

  /**
   * Build one attempt row, the single place `AgentEndResult` becomes persisted `AttemptData`.
   *
   * Shared by the role path (`upsertAttempt`) and the instance path (`recordLaneShard`) so a shard's
   * attempt cannot record different fields from an ordinary agent's — the two are compared in the
   * rolled-up class row, and a field present on only one path would silently vanish from the totals.
   */
  private resolveAttemptWorkflowId(result: AgentEndResult): string | undefined {
    if (result.workflowId !== undefined) return result.workflowId;
    if (this.currentWorkflowId !== undefined) return this.currentWorkflowId;
    return this.activeWorkspaceWorkflowId();
  }

  /**
   * The workflow execution that currently owns this workspace's mutable ledger state:
   * the latest recorded resume workflow if any, otherwise `originalWorkflowId`.
   */
  private activeWorkspaceWorkflowId(): string | undefined {
    return resolveActiveWorkspaceWorkflowId(this.data);
  }

  /**
   * True when `workflowId` (or this tracker's active workflow) is still the workspace's active
   * owner, i.e. has not been superseded by a newer resume workflow in `session.json`.
   */
  isActiveWorkflow(workflowId?: string): boolean {
    const effectiveWorkflowId = workflowId ?? this.currentWorkflowId;
    return !this.isSupersededWorkflow(effectiveWorkflowId);
  }

  /**
   * True when `attemptWorkflowId` belongs to an older workflow that has already been superseded
   * by a newer resume workflow owning this workspace.
   */
  private isSupersededWorkflow(attemptWorkflowId: string | undefined): boolean {
    if (attemptWorkflowId === undefined) return false;
    const activeWorkflowId = this.activeWorkspaceWorkflowId();
    return activeWorkflowId !== undefined && attemptWorkflowId !== activeWorkflowId;
  }

  private buildAttempt(result: AgentEndResult, laneInstance?: string): AttemptData {
    const safeError = result.errorCode === undefined ? undefined : safeErrorFromCode(result.errorCode);
    const workflowId = this.resolveAttemptWorkflowId(result);
    return {
      attempt_number: result.attemptNumber,
      duration_ms: result.duration_ms,
      ...(result.wall_duration_ms !== undefined && { wall_duration_ms: result.wall_duration_ms }),
      ...(result.cumulative_work_duration_ms !== undefined && {
        cumulative_work_duration_ms: result.cumulative_work_duration_ms,
      }),
      cost_usd: result.cost_usd,
      success: result.success,
      timestamp: formatTimestamp(),
      ...(result.input_tokens !== undefined && { input_tokens: result.input_tokens }),
      ...(result.output_tokens !== undefined && { output_tokens: result.output_tokens }),
      ...(result.cache_read_tokens !== undefined && { cache_read_tokens: result.cache_read_tokens }),
      ...(result.cache_write_tokens !== undefined && { cache_write_tokens: result.cache_write_tokens }),
      ...(result.turns !== undefined && { turns: result.turns }),
      ...(result.model !== undefined && { model: result.model }),
      ...(result.by_model !== undefined && { by_model: result.by_model }),
      ...(result.checkpoint !== undefined && { checkpoint: result.checkpoint }),
      ...(workflowId !== undefined && { workflow_id: workflowId }),
      ...(result.activityId !== undefined && { activity_id: result.activityId }),
      ...(result.superseded === true && { superseded: true }),
      ...(laneInstance !== undefined && { lane_instance: laneInstance }),
      ...(safeError !== undefined && { error: safeError.message, error_code: safeError.code }),
    };
  }

  private arraysEqual<T>(left: readonly T[], right: readonly T[]): boolean {
    return left.length === right.length && left.every((value, index) => value === right[index]);
  }
}
