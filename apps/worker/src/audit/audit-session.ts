// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * Audit Session - Main Facade
 *
 * Coordinates logger, metrics tracker, and concurrency control for comprehensive
 * crash-safe audit logging.
 */

import { PentestError } from '../services/error-handling.js';
import { ErrorCode } from '../types/errors.js';
import type { AgentEndResult } from '../types/index.js';
import { exploitAgentNameFor, type LaneInstance } from '../types/lane-instance.js';
import type { AgentMetrics } from '../types/metrics.js';
import type { ReconciliationClass } from '../types/reconciliation.js';
import {
  type DurableScanState,
  type MiscellaneousOutcome,
  type PartialReason,
  type ReportProgress,
  type ReportSarifDisposition,
  RunStateError,
  type StoredPdfProvenance,
} from '../types/run-state.js';
import { fileExists } from '../utils/file-io.js';
import { withWorkspaceLock, workspaceLockPath } from '../utils/workspace-lock.js';
import { type AgentScope, instanceScope, toAgentScope } from './agent-scope.js';
import {
  MetricsTracker,
  type TerminalWorkflowMetricsInput,
  type TerminalWorkflowMetricTotals,
  type WorkspaceProvenance,
} from './metrics-tracker.js';

export type { WorkspaceProvenance };

import type { LoggableAgentName, WorkflowPhase } from './safe-fields.js';
import {
  generateInternalPath,
  generateSessionJsonPath,
  generateWorkflowLogPath,
  initializeAuditStructure,
  type SessionMetadata,
} from './utils.js';
import { type AgentLogDetails, WorkflowLogger, type WorkflowSummary } from './workflow-logger.js';

/**
 * AuditSession - Main audit system facade
 *
 * Construct a fresh instance per agent execution rather than sharing one across concurrent
 * agents. `WorkflowLogger.close()` (called after every logged unit of work) releases every
 * per-agent lease the instance currently holds, not just the caller's; a shared instance would
 * let one agent's completion sever another agent's still-open log file mid-write.
 */
export class AuditSession {
  readonly sessionMetadata: SessionMetadata;
  private sessionId: string;
  private readonly workspaceLockDir: string;
  private metricsTracker: MetricsTracker;
  private workflowLogger: WorkflowLogger;
  private initialized: boolean = false;
  private workflowId: string | undefined;

  constructor(sessionMetadata: SessionMetadata) {
    this.sessionMetadata = sessionMetadata;
    this.sessionId = sessionMetadata.id;
    this.workspaceLockDir = workspaceLockPath(generateInternalPath(sessionMetadata));

    // Validate required fields
    if (!this.sessionId) {
      throw new PentestError(
        'sessionMetadata.id is required',
        'config',
        false,
        { field: 'sessionMetadata.id' },
        ErrorCode.CONFIG_VALIDATION_FAILED,
      );
    }
    if (!this.sessionMetadata.webUrl) {
      throw new PentestError(
        'sessionMetadata.webUrl is required',
        'config',
        false,
        { field: 'sessionMetadata.webUrl' },
        ErrorCode.CONFIG_VALIDATION_FAILED,
      );
    }

    // Components
    this.metricsTracker = new MetricsTracker(sessionMetadata);
    this.workflowLogger = new WorkflowLogger(sessionMetadata);
  }

  /**
   * Initialize audit session (creates directories, session.json)
   * Idempotent and race-safe
   *
   * @param workflowId - Optional workflow ID for tracking original or resume workflows
   */
  async initialize(workflowId?: string): Promise<void> {
    if (workflowId !== undefined) {
      this.workflowId = workflowId;
    }
    if (this.initialized) {
      if (workflowId !== undefined) {
        await this.metricsTracker.initialize(workflowId);
        this.workflowLogger.setWorkflowId(workflowId);
      }
      return; // Already initialized
    }

    // Create directory structure
    await initializeAuditStructure(this.sessionMetadata);

    // Initialize metrics tracker (loads or creates session.json)
    await this.metricsTracker.initialize(workflowId);

    if (workflowId !== undefined) {
      this.workflowLogger.setWorkflowId(workflowId);
    }

    this.initialized = true;
  }

  /**
   * Ensure initialized (helper for lazy initialization)
   */
  private async ensureInitialized(): Promise<void> {
    if (!this.initialized) {
      await this.initialize();
    }
  }

  /**
   * Start agent execution
   *
   * The scope names both the role (which durable row and prompt this is) and, for a lane instance,
   * which execution it is. Metrics stay keyed by role — the instance's own row is created when its
   * attempt is recorded — while the log line and its file carry the instance.
   */
  async startAgent(scope: AgentScope | LoggableAgentName, attemptNumber: number = 1): Promise<void> {
    await this.ensureInitialized();
    this.metricsTracker.startAgent(toAgentScope(scope).role, attemptNumber);
    await this.workflowLogger.logAgent(scope, 'start', { attemptNumber });
  }

  /** Absolute path to this scan's human-readable log, for path-based trace writers. */
  get workflowLogPath(): string {
    return generateWorkflowLogPath(this.sessionMetadata);
  }

  /** Record an agent attempt's closed-vocabulary error to the workflow log. */
  async logAgentError(
    scope: AgentScope | LoggableAgentName,
    code: ErrorCode,
    category: string,
    attempt: number,
    durationMs: number,
    turns: number,
  ): Promise<void> {
    await this.workflowLogger.logAgentError(scope, code, category, attempt, durationMs, turns);
  }

  /**
   * Release an agent's open per-agent log lease without recording an end. A backstop for an
   * abnormal abort where {@link endAgent} never ran; idempotent, so a normal end makes it a no-op.
   */
  async releaseAgentLog(scope: AgentScope | LoggableAgentName): Promise<void> {
    await this.workflowLogger.releaseAgentLog(scope);
  }

  /**
   * End agent execution (mutex-protected)
   */
  async endAgent(agentName: LoggableAgentName, result: AgentEndResult): Promise<void> {
    const withWf =
      result.workflowId === undefined && this.workflowId !== undefined
        ? { ...result, workflowId: this.workflowId }
        : result;
    await this.finishAgentLogs(agentName, withWf);

    // 3. Acquire cross-worker workspace lock before touching session.json
    await this.withWorkspaceLock(async () => {
      // 4. Reload-then-write inside lock to prevent lost updates during parallel phases or resumes
      await this.metricsTracker.reload();
      await this.metricsTracker.endAgent(agentName, withWf);
    });
  }

  /**
   * Record one lane-instance shard attempt as NONTERMINAL, whether it succeeded or failed.
   *
   * Failures come through here too, and that is deliberate. A failed shard attempt is billable spend
   * belonging to the instance that spent it, so it must land in that instance's record; sending it
   * to the class row instead lost it the moment the class row was rebuilt from the instance rows.
   * Recording it here also means the class row's status ends up 'failed' by derivation, which is the
   * truth the resume path needs when the activity is retried.
   *
   * Success is still not terminal: each shard of a sharded exploit lane runs independently while
   * siblings may still fail, and the whole class only completes when the lane activity's merge + git
   * commit succeeds. A per-shard terminal success here would let a partial run — one shard succeeded,
   * a sibling failed — write `miscellaneous-exploit: success` + durable `completed` into session.json
   * that a later resume would trust as a settled class.
   */
  async recordLaneAttempt(instance: LaneInstance, result: AgentEndResult): Promise<void> {
    const withWf =
      result.workflowId === undefined && this.workflowId !== undefined
        ? { ...result, workflowId: this.workflowId }
        : result;
    await this.finishAgentLogs(instanceScope(exploitAgentNameFor(instance), instance), withWf);

    await this.withWorkspaceLock(async () => {
      await this.metricsTracker.reload();
      await this.metricsTracker.recordLaneAttempt(instance, withWf);
    });
  }

  /** Close out a lane shard's workflow/agent log without acquiring the workspace lock. */
  async finishLaneShardLog(instance: LaneInstance, result: AgentEndResult): Promise<void> {
    const withWf =
      result.workflowId === undefined && this.workflowId !== undefined
        ? { ...result, workflowId: this.workflowId }
        : result;
    await this.finishAgentLogs(instanceScope(exploitAgentNameFor(instance), instance), withWf);
  }

  /** Batch-record settled lane shard attempts in a single workspace lock + session.json write. */
  async recordLaneAttempts(
    entries: ReadonlyArray<{ readonly instance: LaneInstance; readonly result: AgentEndResult }>,
  ): Promise<void> {
    if (entries.length === 0) return;
    const normalized = entries.map(({ instance, result }) => ({
      instance,
      result:
        result.workflowId === undefined && this.workflowId !== undefined
          ? { ...result, workflowId: this.workflowId }
          : result,
    }));
    await this.withWorkspaceLock(async () => {
      await this.metricsTracker.reload();
      await this.metricsTracker.recordLaneAttempts(normalized);
    });
  }

  /**
   * Promote lane shard attempts already recorded by `recordLaneAttempt` (or supplied inline as
   * `attempts`) to the class terminal success in one workspace lock + save.
   */
  async completeLaneShards(
    vulnClass: ReconciliationClass,
    instances: readonly LaneInstance[],
    checkpoint?: string,
    attempts?: ReadonlyArray<{ readonly instance: LaneInstance; readonly result: AgentEndResult }>,
  ): Promise<void> {
    const normalized = attempts?.map(({ instance, result }) => ({
      instance,
      result:
        result.workflowId === undefined && this.workflowId !== undefined
          ? { ...result, workflowId: this.workflowId }
          : result,
    }));
    await this.withWorkspaceLock(async () => {
      await this.metricsTracker.reload();
      await this.metricsTracker.completeLaneShards(vulnClass, instances, checkpoint, normalized);
    });
  }

  /** Record billable spend for an attempt that adopted an already-saved peer checkpoint. */
  async recordSupersededAttempt(agentName: LoggableAgentName, result: AgentEndResult): Promise<void> {
    const withWf =
      result.workflowId === undefined && this.workflowId !== undefined
        ? { ...result, workflowId: this.workflowId, superseded: true }
        : { ...result, superseded: true };
    await this.finishAgentLogs(agentName, withWf);
    await this.withWorkspaceLock(async () => {
      await this.metricsTracker.reload();
      await this.metricsTracker.recordSupersededAttempt(agentName, withWf);
    });
  }

  /** Record a successful report-model attempt as a nonterminal durable draft. */
  async endReportDraft(
    result: AgentEndResult,
    options?: { readonly reconciledByWorkflowId?: string },
  ): Promise<ReportProgress> {
    const withWf =
      result.workflowId === undefined && this.workflowId !== undefined
        ? { ...result, workflowId: this.workflowId }
        : result;
    await this.finishAgentLogs('report', withWf);

    return await this.withWorkspaceLock(async () => {
      await this.metricsTracker.reload();
      return await this.metricsTracker.recordReportDraft(withWf, options);
    });
  }

  /** Write the agent's end line and close this instance's logger before touching session.json. */
  private async finishAgentLogs(scope: AgentScope | LoggableAgentName, result: AgentEndResult): Promise<void> {
    const agentLogDetails: AgentLogDetails = {
      attemptNumber: result.attemptNumber,
      duration_ms: result.duration_ms,
      cost_usd: result.cost_usd,
      success: result.success,
      ...(result.errorCode !== undefined && { errorCode: result.errorCode }),
    };
    await this.workflowLogger.logAgent(scope, 'end', agentLogDetails);
    await this.workflowLogger.close();
  }

  /**
   * Initialize fresh durable state or validate a resume record without reconstructing it.
   *
   * This is the first activity of every run, so it is also where a fresh workspace's
   * session.json is created. It therefore takes the workflow id explicitly: initializing
   * without one would persist a session with no `originalWorkflowId`, and later calls load
   * the existing file rather than rewriting identity, leaving the scan unresolvable.
   */
  async initializeDurableScanState(
    workflowId: string,
    exploit: boolean,
    context: 'fresh' | 'resume',
  ): Promise<DurableScanState> {
    if (context === 'resume' && !(await fileExists(generateSessionJsonPath(this.sessionMetadata)))) {
      throw new RunStateError('IncompatibleWorkspaceError', 'session-json-missing-on-resume');
    }
    await this.initialize(workflowId);
    await this.workflowLogger.initialize(workflowId);
    await this.workflowLogger.close();

    return await this.withWorkspaceLock(async () => {
      await this.metricsTracker.reload();
      return await this.metricsTracker.initializeDurableScanState(exploit, context);
    });
  }

  /** Return a validated snapshot of durable execution state. */
  async getDurableScanState(): Promise<DurableScanState> {
    await this.ensureInitialized();
    return await this.withWorkspaceLock(async () => {
      await this.metricsTracker.reload();
      return this.metricsTracker.getDurableScanState();
    });
  }

  /** Persist the current phase in `session.json` for external monitors (respecting workflow ownership). */
  async updateCurrentPhase(phase: WorkflowPhase | null): Promise<void> {
    await this.ensureInitialized();
    await this.withWorkspaceLock(async () => {
      await this.metricsTracker.reload();
      await this.metricsTracker.updateCurrentPhase(phase, this.workflowId);
    });
  }

  /** Persist a skipped exploit agent durably so resumes do not re-enter empty classes. */
  async recordSkippedAgent(agentName: import('../types/agents.js').AgentName): Promise<DurableScanState> {
    await this.ensureInitialized();
    return await this.withWorkspaceLock(async () => {
      await this.metricsTracker.reload();
      return await this.metricsTracker.recordSkippedAgentOutcome(agentName, this.workflowId);
    });
  }

  /** Persist the restored checkpoint hash onto this resume workflow's record in `session.json`. */
  async setResumeCheckpoint(workflowId: string, checkpointHash: string): Promise<void> {
    await this.ensureInitialized();
    await this.withWorkspaceLock(async () => {
      await this.metricsTracker.reload();
      await this.metricsTracker.setResumeCheckpoint(workflowId, checkpointHash);
    });
  }

  /** Return whether at least one prior run already recorded complete operational spend for `vulnClass`. */
  async hasCompleteOperationalSpendForClass(vulnClass: ReconciliationClass): Promise<boolean> {
    await this.ensureInitialized();
    return await this.withWorkspaceLock(async () => {
      await this.metricsTracker.reload();
      return this.metricsTracker.hasCompleteOperationalSpendForClass(vulnClass);
    });
  }

  /** Persist a `miscellaneous` branch outcome under the workspace lock. */
  async updateMiscellaneousOutcome(outcome: MiscellaneousOutcome): Promise<DurableScanState> {
    await this.ensureInitialized();
    return await this.withWorkspaceLock(async () => {
      await this.metricsTracker.reload();
      return await this.metricsTracker.updateMiscellaneousOutcome(outcome);
    });
  }

  /** Persist the ordered renumber-failure set and durable partial reasons before assembly. */
  async initializeReportProgress(
    failedClasses: readonly import('../types/reconciliation.js').ReconciliationClass[],
    partialReasons: readonly PartialReason[],
  ): Promise<ReportProgress> {
    await this.ensureInitialized();
    return await this.withWorkspaceLock(async () => {
      await this.metricsTracker.reload();
      return await this.metricsTracker.initializeReportProgress(failedClasses, partialReasons);
    });
  }

  /** Persist the post-compaction canonical report checkpoint without terminal success. */
  async recordCanonicalReportCheckpoint(
    checkpoint: string,
    appendReasons: readonly PartialReason[] = [],
  ): Promise<ReportProgress> {
    await this.ensureInitialized();
    return await this.withWorkspaceLock(async () => {
      await this.metricsTracker.reload();
      return await this.metricsTracker.recordCanonicalReportCheckpoint(checkpoint, appendReasons);
    });
  }

  /** Atomically mark report finalized and successful after external proof validation. */
  async finalizeReportProgress(
    finalCheckpoint: string,
    manifestSha256: string,
    terminal: {
      readonly sarifDisposition: ReportSarifDisposition;
      readonly pdfProvenance: StoredPdfProvenance | null;
      readonly partialReasons: readonly PartialReason[];
    },
  ): Promise<ReportProgress> {
    await this.ensureInitialized();
    return await this.withWorkspaceLock(async () => {
      await this.metricsTracker.reload();
      return await this.metricsTracker.finalizeReportProgress(finalCheckpoint, manifestSha256, terminal);
    });
  }

  /** Return an invalid model draft to pending without erasing its billable attempt. */
  async rollbackReportDraft(): Promise<ReportProgress> {
    await this.ensureInitialized();
    return await this.withWorkspaceLock(async () => {
      await this.metricsTracker.reload();
      return await this.metricsTracker.rollbackReportDraft();
    });
  }

  /** Discard report progress for a resume retry. */
  async reopenReport(): Promise<void> {
    await this.ensureInitialized();
    await this.withWorkspaceLock(async () => {
      await this.metricsTracker.reload();
      await this.metricsTracker.reopenReport();
    });
  }

  /**
   * Run `operation` while holding the cross-worker workspace lock protecting `session.json`,
   * ownership takeovers, shared artifact commits, and shared cleanups. Reentrant within the same
   * async call chain.
   */
  async withWorkspaceLock<T>(operation: () => Promise<T>): Promise<T> {
    return withWorkspaceLock(this.workspaceLockDir, operation);
  }

  /**
   * Reload `session.json` under the workspace lock and verify whether `workflowId` (defaulting
   * to this session's workflow) is still the workspace's active owner (not superseded by a newer
   * resume).
   */
  async isActiveWorkflow(workflowId?: string): Promise<boolean> {
    const effectiveWorkflowId = workflowId ?? this.workflowId;
    if (effectiveWorkflowId === undefined) return true;
    await this.ensureInitialized();
    return await this.withWorkspaceLock(async () => {
      await this.metricsTracker.reload();
      return this.metricsTracker.isActiveWorkflow(effectiveWorkflowId);
    });
  }

  /** Read workspace identity, execution workflow history, and upstream Git checkpoints under lock. */
  async getWorkspaceProvenance(): Promise<WorkspaceProvenance> {
    await this.ensureInitialized();
    return await this.withWorkspaceLock(async () => {
      await this.metricsTracker.reload();
      return this.metricsTracker.getWorkspaceProvenance();
    });
  }

  /** Read persisted report metrics for model-skip resume. */
  async getReportMetrics(): Promise<AgentMetrics> {
    await this.ensureInitialized();
    return await this.withWorkspaceLock(async () => {
      await this.metricsTracker.reload();
      return this.metricsTracker.getReportMetrics();
    });
  }

  /**
   * Update session status
   */
  async updateSessionStatus(status: 'in-progress' | 'completed' | 'failed' | 'cancelled' | 'partial'): Promise<void> {
    await this.ensureInitialized();

    await this.withWorkspaceLock(async () => {
      await this.metricsTracker.reload();
      await this.metricsTracker.updateSessionStatus(status);
    });
  }

  /** Persist the terminal workflow projection under its retry-stable workflow id. */
  async recordTerminalWorkflowMetrics(
    workflowId: string,
    input: TerminalWorkflowMetricsInput,
  ): Promise<TerminalWorkflowMetricTotals> {
    await this.ensureInitialized();

    return await this.withWorkspaceLock(async () => {
      await this.metricsTracker.reload();
      return await this.metricsTracker.recordTerminalWorkflowMetrics(workflowId, input);
    });
  }

  /**
   * Get current metrics (read-only)
   */
  async getMetrics(): Promise<unknown> {
    await this.ensureInitialized();
    return this.metricsTracker.getMetrics();
  }

  /**
   * Log phase start to unified workflow log
   */
  async logPhaseStart(phase: WorkflowPhase): Promise<void> {
    await this.ensureInitialized();
    try {
      await this.workflowLogger.logPhase(phase, 'start');
    } finally {
      await this.workflowLogger.close();
    }
  }

  /**
   * Log phase completion to unified workflow log
   */
  async logPhaseComplete(phase: WorkflowPhase): Promise<void> {
    await this.ensureInitialized();
    try {
      await this.workflowLogger.logPhase(phase, 'complete');
    } finally {
      await this.workflowLogger.close();
    }
  }

  /**
   * Log workflow completion to unified workflow log
   */
  async logWorkflowComplete(summary: WorkflowSummary): Promise<void> {
    await this.ensureInitialized();
    try {
      await this.workflowLogger.logWorkflowComplete(summary);
    } finally {
      await this.workflowLogger.close();
    }
  }

  /**
   * Add a resume attempt to the session
   * Call this when a workflow is resuming from an existing workspace
   *
   * @param workflowId - The new workflow ID for this resume attempt
   * @param terminatedWorkflows - IDs of workflows that were terminated
   * @param checkpointHash - Git checkpoint hash that was restored
   */
  async addResumeAttempt(workflowId: string, terminatedWorkflows: string[], checkpointHash?: string): Promise<void> {
    await this.ensureInitialized();

    await this.withWorkspaceLock(async () => {
      await this.metricsTracker.reload();
      await this.metricsTracker.addResumeAttempt(workflowId, terminatedWorkflows, checkpointHash);
    });
  }

  /** Write and flush the new execution boundary before publishing its durable resume record. */
  async logResumeBoundary(workflowId: string): Promise<void> {
    await this.ensureInitialized();
    try {
      await this.workflowLogger.logResumeBoundary(workflowId);
    } finally {
      await this.workflowLogger.close();
    }
  }

  /** Add checkpoint details beneath the already-durable resume boundary. */
  async logResumeDetails(resumeInfo: {
    previousWorkflowId: string;
    newWorkflowId: string;
    checkpointHash: string;
    completedAgents: string[];
  }): Promise<void> {
    await this.ensureInitialized();
    try {
      await this.workflowLogger.logResumeDetails(resumeInfo);
    } finally {
      await this.workflowLogger.close();
    }
  }
}
