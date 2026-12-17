// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * Temporal activities for Shannon agent execution.
 *
 * Each activity wraps service calls with Temporal-specific concerns:
 * - Heartbeat loop (2s interval) to signal worker liveness
 * - Error classification into ApplicationFailure
 * - Container lifecycle management
 *
 * Business logic is delegated to services in src/services/.
 */

import { createHash } from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { ApplicationFailure, CancelledFailure, Context, heartbeat } from '@temporalio/activity';
import { type ModelSelection, resolveModelSelection, resolveModelSpec } from '../ai/models.js';
import type { LaneSessionBoundary } from '../ai/pi/lane-tools.js';
import { syncPermissionSystemConfig } from '../ai/pi/permission-system.js';
import { createToolOutputSpillStore } from '../ai/pi/tool-output-truncation.js';
import { writePlaywrightStealthConfig } from '../ai/playwright-config-writer.js';
import { reconciliationManifestPath } from '../ai/reconciliation/prepare.js';
import { AuditSession } from '../audit/index.js';
import { type ModelUsageTotals, mergeModelUsageMaps } from '../audit/lane-rollup.js';
import type { ResumeAttempt } from '../audit/metrics-tracker.js';
import type { WorkflowPhase } from '../audit/safe-fields.js';
import {
  authStateFile,
  generateAuditPath,
  generateInternalPath,
  generateWorkflowLogPath,
  type SessionMetadata,
} from '../audit/utils.js';
import { WorkflowLogger, type WorkflowSummary } from '../audit/workflow-logger.js';
// Type-only: the exploit collector module itself is loaded lazily inside the lane activities, but
// the settled-shard array needs its element type named here.
import type { CheckpointContext } from '../interfaces/checkpoint-provider.js';
import {
  ASSEMBLED_REPORT_PDF_FILENAME,
  DEFAULT_DELIVERABLES_SUBDIR,
  deliverablesDir,
  REPORT_FINALIZATION_MANIFEST_FILENAME,
  REPORT_JSON_FILENAME,
  resolveSessionJsonPath,
  TYPST_TEMPLATE,
} from '../paths.js';
import { getAgentGitPaths } from '../services/agent-git-paths.js';
import { compactReportFindings as compactReportFindingsService } from '../services/compaction-core.js';
import { getContainer, getOrCreateContainer, removeContainer } from '../services/container.js';
import {
  type CyberAccessResult,
  type DaybreakAccess,
  isCyberGatedProvider,
  isCyberSafeguardDecline,
  runsWithoutDaybreak,
  usesDaybreakCheck,
  verifyCyberAccess,
  verifyDaybreakAccess,
} from '../services/cyber-access-verification.js';
import { classifyErrorForTemporal, PentestError } from '../services/error-handling.js';
import { createEvidenceRefResolver, loadUpstreamExploitIndex } from '../services/evidence-ref-resolver.js';
import { RenumberError } from '../services/exact-output-commit.js';
import {
  ExecutionBoundaryError,
  type ExecutionBoundaryRequest,
  probeShardedLaneCapability,
  type ResolvedExecutionBoundary,
  resolveExecutionBoundary,
} from '../services/execution-boundary.js';
import { ExploitationCheckerService } from '../services/exploitation-checker.js';
import { renderFindingsFromQueues } from '../services/findings-renderer.js';
import { buildSastSummary } from '../services/sast-summary.js';
import {
  classifyHeadReadFailure,
  commitGitSuccess,
  executeGitCommandWithRetry,
  LockOrderViolationError,
  rollbackGitWorkspace,
  runGitCommandOutcome,
  withGitRepoLock,
} from '../services/git-manager.js';
import { buildLaneReceipt, inspectCommittedLaneEvidence, laneReceiptPath } from '../services/lane-receipt.js';
import { lanePrivateRoot, laneWorkspace } from '../services/lane-workspace.js';
import { pdfProvenanceIsCurrent } from '../services/pdf-renderer.js';
import { runPreflightChecks } from '../services/preflight.js';
import { formatVulnClassScope } from '../services/prompt-manager.js';
import type { ExploitationDecision, VulnType } from '../services/queue-validation.js';
import {
  renumberClassFindings as renumberClassFindingsService,
  renumberMapPath,
  sparseExploitCollectorPath,
} from '../services/renumber-core.js';
import {
  checkpointFileContents,
  checkpointIsAncestor,
  draftProgressIsCoherent,
  finalProgressIsCoherent,
  readFileAtCheckpoint,
  reconcileCommittedReportDraft,
  reportCheckpointIsCoherent,
  resolveCheckpointCommit,
  validateDraftProgress,
} from '../services/report-checkpoints.js';
import {
  commitCanonicalReportOutputs,
  publishRenderedReportPdf,
  renderReportPdfToBuffer,
  ReportFinalizationIntegrityError,
  ReportSarifRenderError,
} from '../services/report-finalization.js';
import { surfaceReportOutputs as surfaceReportOutputsService } from '../services/report-output-surface.js';
import type { ReportData, ReportMeta } from '../services/report-renderer.js';
import { assembleFinalReportWithEvidence } from '../services/reporting.js';
import {
  allocatePerAttemptStagingDir as allocateStagingDirCore,
  cleanupPerAttemptStagingDir,
  MAX_STAGED_REPORT_META_BYTES,
  readStagedRegularFile,
  StagedArtifactError,
} from '../services/staged-artifact.js';
import { validateAuthentication } from '../services/validate-authentication.js';
import { type WorkspaceAuthoritySpec, withActiveWorkspaceAuthority } from '../services/workspace-authority.js';
import { AGENTS } from '../session-manager.js';
import type { ActivityLogger } from '../types/activity-logger.js';
import type { AgentName } from '../types/agents.js';
import type { AgentEndResult } from '../types/audit.js';
import type { ContainerConfig, VulnClass } from '../types/config.js';
import { ErrorCode } from '../types/errors.js';
import {
  type LaneInstance,
  laneInstance,
  laneInstanceKey,
  laneInstancesFor,
  playwrightSessionFor,
} from '../types/lane-instance.js';
import { ALL_RECONCILIATION_CLASSES, type ReconciliationClass } from '../types/reconciliation.js';
import { isErr } from '../types/result.js';
import { LANE_INSTANCE_LIMIT } from '../types/run-limits.js';
import {
  appendPartialReasons,
  assertFixedAnalysisScope,
  type DurableScanState,
  FIXED_ANALYSIS_CLASSES,
  initialExpectedAgents,
  isCommitHash,
  isDurableScanState,
  isOrderedPartialReasonSet,
  isReportProgress,
  type MiscellaneousOutcome,
  type PartialReason,
  type ReportProgress,
  type ReportSarifDisposition,
  RunStateError,
  recordMiscellaneousOutcome,
  SAFE_RUN_STATE_MESSAGES,
  type StoredPdfProvenance,
  shouldReopenReport,
  withoutReportProgress,
  workspaceExploitMismatchMessage,
} from '../types/run-state.js';
import { failureType, type WorkflowFailureType } from '../types/workflow-failures.js';
import { atomicRemove, atomicWrite, ensureDirectory, fileExists, readJson } from '../utils/file-io.js';
import {
  resolveActiveWorkspaceWorkflowId,
  WorkspaceLockHelperUnavailableError,
  WorkspaceLockLostError,
  WorkspaceSupersededError,
  withWorkspaceLock,
  workspaceLockPath,
} from '../utils/workspace-lock.js';
import type { VerificationMergeStrategy } from '@shannon/contracts';
import { upsertCollectorByTargetIds } from '../layers/l3-verification/index.js';
import { createActivityLogger } from './activity-logger.js';
import type {
  AgentMetrics,
  AssembleReportActivityResult,
  DurableStateSummary,
  FinalizeReportActivityResult,
  PipelineState,
  ReconciliationActivityResult,
  ResumeState,
  SurfaceReportActivityResult,
} from './shared.js';

// Max lengths to prevent Temporal protobuf buffer overflow
const MAX_ERROR_MESSAGE_LENGTH = 2000;
const MAX_STACK_TRACE_LENGTH = 1000;

// Max retries for output validation errors (agent didn't save deliverables)
const MAX_OUTPUT_VALIDATION_RETRIES = 3;

const HEARTBEAT_INTERVAL_MS = 2000;

/**
 * Input for all agent activities.
 *
 * Config fields are optional with sensible defaults. When provided, they
 * flow through to getOrCreateContainer() for path configuration.
 */
export interface ActivityInput {
  webUrl: string;
  repoPath: string;
  /** Workflow-owned UTC date for every customer-facing assessment date. */
  assessmentDate?: string;
  configPath?: string;
  outputPath?: string;
  pipelineTestingMode?: boolean;
  workflowId: string;
  sessionId: string;
  globalLlmConcurrency?: number;
  preReconConcurrency?: number;
  reconConcurrency?: number;

  // Config fields — serializable, read by getOrCreateContainer()
  configYAML?: string;
  deliverablesSubdir?: string;
  auditDir?: string;
  promptDir?: string;
  sastSarifPath?: string;

  /** Fixed workflow-resolved scope supplied to every agent prompt. */
  analysisClasses?: readonly VulnClass[];
  /** Distinguishes absent state on a fresh run from forbidden resume reconstruction. */
  stateContext?: 'fresh' | 'resume';
  /** Operational route label; no customer path crosses workflow history. */
  customerOutputRoute?: 'workspace' | 'mounted';

  // Vuln classes whose pipeline failed. Set before the report stage on a partial run so the
  // report marks them "not assessed" instead of asserting no findings were present.
  failedClasses?: VulnClass[];

  /**
   * Which lane instance this activity IS, when it is one of several concurrent executions of a
   * class's exploit role.
   *
   * Every per-execution distinction the run needs — browser session, private artifact names, log
   * slug, collector/queue file — is derived from this value (see `types/lane-instance`). It used to
   * be an ad-hoc `playwrightSession` string plus shard-name suffixes applied at each call site,
   * which is what let one execution's identity leak into another's files.
   */
  laneInstance?: LaneInstance;
  /** Queue IDs this lane-instance exploit session may act on (prompt scope note). */
  laneInstanceIds?: readonly string[];
  laneInstanceQueuePath?: string;
  laneInstanceContextPath?: string;
  /**
   * True when the parent workflow enabled lane sharding (`SHANNON_LANE_INSTANCES > 1`).
   * Used so normal vulnerability-analysis agents (`*-vuln`) also run inside a read-only lane
   * boundary that masks `.shannon/deliverables` and any preserved `lane-private` directory from
   * a prior partial run.
   */
  sharded?: boolean;
  /**
   * The capability boundary this lane instance runs inside: replacement file tools judged on
   * resolved paths plus a shell confined by the kernel. Built by the caller that owns the
   * instance's private directory; absent for every non-sharded execution.
   */
  laneBoundary?: LaneSessionBoundary;
  /** Per-attempt bash environment overrides (e.g. `SHANNON_REPORT_META_DIR` in default mode). */
  sessionEnv?: Readonly<Record<string, string>>;
  /** Hook used by `report` to verify and adopt a draft saved by an overlapping attempt. */
  resolveExistingReportDraft?: import('../services/agent-execution.js').AgentExecutionInput['resolveExistingReportDraft'];
  /** Optional prompt runner override (used for host-driven parallel pre-recon / recon tasks). */
  runPrompt?: import('../services/agent-execution.js').AgentExecutionInput['runPrompt'];
  /** Optional batch sink used by `runExploitLaneInstances` to settle shards lock-free. */
  onLaneShardSettled?: import('../services/agent-execution.js').AgentExecutionInput['onLaneShardSettled'];
  /** Internal fail-fast cancellation signal shared across sibling shards in `runExploitLaneInstances`. */
  laneCancellationSignal?: AbortSignal;
  /** Phase 3 subset targeting for L3 exploit lanes (`vulnerability_id` allowlist per class). */
  targetIdsByClass?: Partial<Record<ReconciliationClass, readonly string[]>>;
  /** Collector merge mode when `targetIdsByClass` filters a class queue. */
  mergeStrategy?: VerificationMergeStrategy;
  /** Optional Pi execution options (e.g. caller-owned spill store shared with collectors). */
  executionOptions?: import('../ai/pi/pi-executor.js').PiPromptExecutionOptions;
}

async function applyGlobalLlmConcurrency(limit: number | undefined): Promise<void> {
  if (limit === undefined) return;
  const { configureGlobalLlmGate } = await import('../ai/llm-concurrency-gate.js');
  configureGlobalLlmGate(limit);
}

function isNonRetryableTerminalError(error: unknown): boolean {
  if (error instanceof WorkspaceSupersededError) return true;
  if (error instanceof ApplicationFailure && error.nonRetryable) return true;
  if (error instanceof PentestError && !error.retryable) return true;
  return false;
}

export function isIsolatableGroupExecutionError(error: unknown): boolean {
  if (
    error instanceof CancelledFailure ||
    error instanceof WorkspaceSupersededError ||
    error instanceof WorkspaceLockLostError ||
    error instanceof ExecutionBoundaryError ||
    error instanceof RunStateError
  ) {
    return false;
  }
  if (error instanceof ApplicationFailure) {
    return error.type === 'AgentExecutionError';
  }
  if (error instanceof PentestError) {
    return error.code === ErrorCode.AGENT_EXECUTION_FAILED;
  }
  return false;
}

/**
 * Truncate error message to prevent buffer overflow in Temporal serialization.
 */
function truncateErrorMessage(message: string): string {
  if (message.length <= MAX_ERROR_MESSAGE_LENGTH) {
    return message;
  }
  return `${message.slice(0, MAX_ERROR_MESSAGE_LENGTH - 20)}\n[truncated]`;
}

/**
 * Truncate stack trace on an ApplicationFailure to prevent buffer overflow.
 */
function truncateStackTrace(failure: ApplicationFailure): void {
  if (failure.stack && failure.stack.length > MAX_STACK_TRACE_LENGTH) {
    failure.stack = `${failure.stack.slice(0, MAX_STACK_TRACE_LENGTH)}\n[stack truncated]`;
  }
}

/**
 * Build SessionMetadata from ActivityInput.
 */
function buildSessionMetadata(input: ActivityInput): SessionMetadata {
  const { webUrl, repoPath, outputPath, sessionId } = input;
  return {
    id: sessionId,
    webUrl,
    repoPath,
    ...(outputPath && { outputPath }),
  };
}

/**
 * Build ContainerConfig from ActivityInput, falling back to defaults.
 */
function buildContainerConfig(input: ActivityInput): ContainerConfig {
  return {
    deliverablesSubdir: input.deliverablesSubdir ?? DEFAULT_DELIVERABLES_SUBDIR,
    auditDir: input.auditDir ?? './workspaces',
    ...(input.promptDir !== undefined && { promptDir: input.promptDir }),
  };
}

/**
 * Classify a failure from durable scan-state persistence. A RunStateError already carries a
 * caller-safe message and code, so it maps directly; anything else reaches this path without
 * having touched durable state, so it falls back to the generic activity classifier.
 */
function runStateFailure(error: unknown): ApplicationFailure {
  if (error instanceof WorkspaceSupersededError) {
    throwWorkspaceSuperseded(error.workflowId, error.activeWorkflowId);
  }
  if (error instanceof RunStateError) {
    return ApplicationFailure.nonRetryable(error.message, error.failureType, [{ checkCode: error.checkCode }]);
  }
  const classified = classifyErrorForTemporal(error);
  const message =
    error instanceof WorkspaceLockHelperUnavailableError ||
    error instanceof LockOrderViolationError ||
    error instanceof ExecutionBoundaryError ||
    error instanceof StagedArtifactError
      ? truncateErrorMessage(error.message)
      : 'Durable execution-state persistence failed.';
  const details =
    error instanceof ExecutionBoundaryError
      ? [{ reason: error.reason, agentName: error.agentName }]
      : error instanceof StagedArtifactError
        ? [{ code: error.code }]
        : undefined;
  return classified.retryable
    ? ApplicationFailure.create({ message, type: classified.type, ...(details !== undefined && { details }) })
    : ApplicationFailure.nonRetryable(message, classified.type, details);
}

/** Stable Temporal types for the two declared renumber corruption modes. */
const RENUMBER_STABLE_FAILURE_TYPES = Object.freeze({
  'unmappable-survivor': 'UnmappableSurvivor',
  'key-set-divergence': 'KeySetDivergence',
} as const satisfies Record<RenumberError['type'], WorkflowFailureType>);

/**
 * Classify a failure from a deterministic report-processing activity (renumber, compaction,
 * finalization). Each underlying service throws its own typed error so the workflow can react
 * to the specific stage that broke; this is the one place that maps those types onto stable
 * Temporal failure names, so the mapping cannot drift between call sites.
 */
function deterministicActivityFailure(
  error: unknown,
  stage: Extract<
    WorkflowFailureType,
    'ReportRenumberError' | 'ReportAssemblyError' | 'ReportCompactionError' | 'ReportFinalizationError'
  >,
): ApplicationFailure {
  if (error instanceof RunStateError) return runStateFailure(error);
  if (error instanceof ReportSarifRenderError) {
    // The workflow invokes degraded finalization only after this exact retryable type
    // exhausts the activity policy, so the name must survive the boundary unflattened.
    return ApplicationFailure.create({
      message: error.message,
      type: failureType('ReportSarifRenderError'),
      nonRetryable: false,
      details: [{ stage }],
    });
  }
  if (error instanceof ReportFinalizationIntegrityError) {
    return ApplicationFailure.nonRetryable(error.message, failureType('ReportFinalizationIntegrityError'), [
      { checkCode: error.checkCode },
    ]);
  }
  if (error instanceof RenumberError) {
    const details = [
      {
        ...(error.details?.checkCode !== undefined && { checkCode: error.details.checkCode }),
        ...(error.details?.vulnerabilityClass !== undefined && {
          vulnerabilityClass: error.details.vulnerabilityClass,
        }),
      },
    ];
    const stableType = RENUMBER_STABLE_FAILURE_TYPES[error.type];
    return error.retryable
      ? ApplicationFailure.create({ message: error.message, type: stableType, details })
      : ApplicationFailure.nonRetryable(error.message, stableType, details);
  }
  const classified = classifyErrorForTemporal(error);
  const message = 'Deterministic report processing failed.';
  return classified.retryable
    ? ApplicationFailure.create({ message, type: stage })
    : ApplicationFailure.nonRetryable(message, stage);
}

/**
 * The five analysis classes are fixed for a scan's whole lifetime and resolved once by the
 * workflow so every agent prompt sees the same scope. An activity invoked without that scope
 * is a caller bug rather than a transient condition, so it fails without a retry.
 */
function resolveAnalysisClasses(input: ActivityInput): readonly VulnClass[] {
  if (input.analysisClasses === undefined) {
    throw ApplicationFailure.nonRetryable(
      'Workflow-resolved analysis scope is required.',
      failureType('IncompatibleWorkspaceError'),
      [{ checkCode: 'analysis-scope-missing' }],
    );
  }
  try {
    assertFixedAnalysisScope(input.analysisClasses);
  } catch (error) {
    throw runStateFailure(error);
  }
  return input.analysisClasses;
}

/** Project only the fields the workflow needs to update its queryable state, out of the full durable record. */
function durableStateSummary(state: DurableScanState): DurableStateSummary {
  return {
    exploit: state.exploit,
    expectedAgents: [...state.expected_agents],
    participatingClasses: [...state.participating_classes],
    reportStage: state.report?.stage ?? 'uninitialized',
    ...(state.miscellaneous_outcome !== undefined && { miscellaneousOutcome: state.miscellaneous_outcome }),
  };
}

function sha256(contents: string): string {
  return createHash('sha256').update(contents, 'utf8').digest('hex');
}

function arraysEqual<T>(left: readonly T[], right: readonly T[]): boolean {
  return left.length === right.length && left.every((value, index) => value === right[index]);
}

function throwWorkspaceSuperseded(workflowId: string | undefined, activeWorkflowId?: string): never {
  throw ApplicationFailure.nonRetryable(
    'This workflow is no longer the active owner of the workspace.',
    failureType('DurableStateConflictError'),
    [
      {
        checkCode: 'workspace-superseded',
        ...(workflowId !== undefined && { workflowId }),
        ...(activeWorkflowId !== undefined && { activeWorkflowId }),
      },
    ],
  );
}

function assertActiveWorkspaceOwner(
  session: { session: { originalWorkflowId?: string; resumeAttempts?: ResumeAttempt[] } },
  workflowId: string | undefined,
): void {
  if (workflowId === undefined) return;
  const activeWorkflowId = resolveActiveWorkspaceWorkflowId(session);
  if (activeWorkflowId !== undefined && workflowId !== activeWorkflowId) {
    throwWorkspaceSuperseded(workflowId, activeWorkflowId);
  }
}

async function runWithWorkspaceAuthority<T>(spec: WorkspaceAuthoritySpec, operation: () => Promise<T>): Promise<T> {
  try {
    return await withActiveWorkspaceAuthority(spec, operation);
  } catch (error) {
    if (error instanceof ApplicationFailure) {
      throw error;
    }
    if (error instanceof WorkspaceSupersededError) {
      throwWorkspaceSuperseded(error.workflowId, error.activeWorkflowId);
    }
    if (
      error instanceof RunStateError ||
      error instanceof WorkspaceLockHelperUnavailableError ||
      error instanceof LockOrderViolationError ||
      error instanceof ExecutionBoundaryError ||
      error instanceof StagedArtifactError
    ) {
      throw runStateFailure(error);
    }
    throw error;
  }
}

async function resolveWorkspaceResumeContext(
  workspaceName: string,
  expectedUrl: string,
  expectedRepoPath: string,
  outputPath?: string,
): Promise<{
  readonly workspacesRoot: string;
  readonly sessionPath: string;
  readonly lockFile: string;
}> {
  const workspacesRoot = outputPath ?? path.resolve('./workspaces');
  const sessionPath = resolveSessionJsonPath(path.join(workspacesRoot, workspaceName));
  if (!(await fileExists(sessionPath))) {
    throw ApplicationFailure.nonRetryable(
      SAFE_RUN_STATE_MESSAGES.CorruptedSessionError,
      failureType('WorkspaceNotFoundError'),
      [{ checkCode: 'session-json-missing' }],
    );
  }
  const lockFile = workspaceLockPath(
    generateInternalPath({
      id: workspaceName,
      webUrl: expectedUrl,
      repoPath: expectedRepoPath,
      outputPath: workspacesRoot,
    }),
  );
  return { workspacesRoot, sessionPath, lockFile };
}

async function rollbackInvalidReportDraft(input: ActivityInput, progress: ReportProgress): Promise<void> {
  if (progress.stage !== 'draft') {
    throw new RunStateError('CorruptedSessionError', 'invalid-nondraft-report-progress');
  }
  const deliverablesPath = deliverablesDir(input.repoPath, input.deliverablesSubdir);
  const auditSession = new AuditSession(buildSessionMetadata(input));
  await auditSession.initialize(input.workflowId);

  await runWithWorkspaceAuthority({ auditSession, workflowId: input.workflowId, gitLock: true }, async () => {
    // Transient resolution failures throw for retry; only proven absence or corruption of the
    // draft parent is treated as corrupted workspace state.
    const parentCheckpoint = await resolveCheckpointCommit(deliverablesPath, `${progress.model_checkpoint}^`);
    if (parentCheckpoint === null) {
      throw new RunStateError('CorruptedSessionError', 'report-draft-parent-unavailable');
    }

    for (const relPath of getAgentGitPaths('report')) {
      const prior = await readFileAtCheckpoint(deliverablesPath, parentCheckpoint, relPath);
      if (prior.state === 'corrupt') {
        throw new RunStateError('CorruptedSessionError', 'report-draft-parent-corrupt');
      }
      if (prior.state === 'absent') {
        await executeGitCommandWithRetry(
          ['git', 'rm', '--cached', '--ignore-unmatch', '--', relPath],
          deliverablesPath,
          'unstage invalid report draft path',
        );
        await atomicRemove(path.join(deliverablesPath, relPath), { force: true });
        continue;
      }
      await executeGitCommandWithRetry(
        ['git', 'restore', `--source=${parentCheckpoint}`, '--staged', '--worktree', '--', relPath],
        deliverablesPath,
        'restore invalid report draft path',
      );
    }

    await auditSession.rollbackReportDraft();
  });
}

async function reopenReportForRetry(input: ActivityInput): Promise<void> {
  const auditSession = new AuditSession(buildSessionMetadata(input));
  await auditSession.initialize(input.workflowId);
  await runWithWorkspaceAuthority({ auditSession, workflowId: input.workflowId }, async () => {
    await auditSession.reopenReport();
  });
}

function currentActivityContextOrUndefined() {
  try {
    return Context.current();
  } catch {
    return undefined;
  }
}

/**
 * Core activity implementation using services.
 *
 * Executes a single agent with:
 * 1. Heartbeat loop for worker liveness
 * 2. Container creation/reuse
 * 3. Service-based agent execution
 * 4. Error classification for Temporal retry
 *
 * `successDisposition` tells the service what "done" means for this agent: ordinary agents
 * commit a terminal deliverable, while the report agent instead produces a draft that still
 * needs canonical checkpointing before it is finished. `allowCheckpointSkip` is false only for
 * the report agent, whose skip decision belongs to the durable report-progress state machine
 * rather than the generic checkpoint provider used by every other agent.
 */
async function runAgentActivity(
  agentName: AgentName,
  input: ActivityInput,
  customTools?: import('@earendil-works/pi-coding-agent').ToolDefinition[],
  writeDeliverable?: (deliverablesPath: string, execution: { readonly model?: string }) => Promise<void>,
  successDisposition: 'terminal' | 'report-draft' | 'lane-shard' = 'terminal',
  allowCheckpointSkip = true,
): Promise<AgentMetrics> {
  const { repoPath, configPath, pipelineTestingMode = false, workflowId, webUrl } = input;
  await applyGlobalLlmConcurrency(input.globalLlmConcurrency);

  // Skip guard: the checkpoint provider decides whether to run the agent.
  // The default NoOp provider always returns { skip: false }.
  const skipContainer =
    getContainer(workflowId) ??
    getOrCreateContainer(workflowId, buildSessionMetadata(input), buildContainerConfig(input));
  if (allowCheckpointSkip) {
    const decision = await skipContainer.checkpointProvider.shouldSkipAgent(
      agentName,
      repoPath,
      input.deliverablesSubdir ?? DEFAULT_DELIVERABLES_SUBDIR,
    );
    if (decision.skip && decision.metrics) {
      return { ...decision.metrics, skipped: true };
    }
  }

  const startTime = Date.now();
  const attemptNumber = Context.current().info.attempt;

  // Heartbeat loop - signals worker is alive to Temporal server
  const heartbeatInterval = setInterval(() => {
    const elapsed = Math.floor((Date.now() - startTime) / 1000);
    heartbeat({ agent: agentName, elapsedSeconds: elapsed, attempt: attemptNumber });
  }, HEARTBEAT_INTERVAL_MS);

  try {
    const logger = createActivityLogger();

    // 1. Build session metadata and get/create container
    const sessionMetadata = buildSessionMetadata(input);
    const privateRoot = lanePrivateRoot(generateInternalPath(sessionMetadata));
    if (input.laneBoundary === undefined && (input.sharded === true || (await fileExists(privateRoot)))) {
      throw ApplicationFailure.nonRetryable(
        `Refused to run ${agentName} without a lane isolation boundary while sharding or preserved lane-private files are active.`,
        failureType('ConfigurationError'),
        [{ agentName, reason: 'missing-lane-boundary' }],
      );
    }
    const container = getOrCreateContainer(workflowId, sessionMetadata, buildContainerConfig(input));

    // 2. Create audit session for THIS agent execution
    // NOTE: Each agent needs its own AuditSession because AuditSession uses
    // instance state (currentAgentName) that cannot be shared across parallel agents
    const auditSession = new AuditSession(sessionMetadata);
    await auditSession.initialize(workflowId);

    // 3. Execute agent via service (throws PentestError on failure)
    const deliverablesPath = deliverablesDir(repoPath, container.config.deliverablesSubdir);
    const endResult = await container.agentExecution.executeOrThrow(
      agentName,
      {
        webUrl,
        repoPath,
        deliverablesPath,
        configPath,
        pipelineTestingMode,
        attemptNumber,
        workflowId,
        ...(Context.current().info?.activityId !== undefined && { activityId: Context.current().info.activityId }),
        assessmentDate: input.assessmentDate,
        analysisClasses: resolveAnalysisClasses(input),
        ...(input.promptDir !== undefined && { promptDir: input.promptDir }),
        ...(input.configYAML !== undefined && { configYAML: input.configYAML }),
        ...(input.failedClasses !== undefined && { failedClasses: input.failedClasses }),
        ...(input.laneInstance !== undefined && { laneInstance: input.laneInstance }),
        ...(input.laneInstanceIds !== undefined && { laneInstanceIds: input.laneInstanceIds }),
        ...(input.laneInstanceQueuePath !== undefined && { laneInstanceQueuePath: input.laneInstanceQueuePath }),
        ...(input.laneInstanceContextPath !== undefined && { laneInstanceContextPath: input.laneInstanceContextPath }),
        ...(input.laneBoundary !== undefined && { laneBoundary: input.laneBoundary }),
        ...(input.sessionEnv !== undefined && { sessionEnv: input.sessionEnv }),
        ...(input.resolveExistingReportDraft !== undefined && {
          resolveExistingReportDraft: input.resolveExistingReportDraft,
        }),
        ...(input.runPrompt !== undefined && { runPrompt: input.runPrompt }),
        ...(input.onLaneShardSettled !== undefined && {
          onLaneShardSettled: input.onLaneShardSettled,
        }),
        ...(input.executionOptions !== undefined && { executionOptions: input.executionOptions }),
        ...(customTools && { customTools }),
        ...(writeDeliverable && { writeDeliverable }),
        successDisposition,
        cancellationSignal: (() => {
          const activitySignal = currentActivityContextOrUndefined()?.cancellationSignal;
          if (input.laneCancellationSignal !== undefined) {
            return activitySignal !== undefined
              ? AbortSignal.any([activitySignal, input.laneCancellationSignal])
              : input.laneCancellationSignal;
          }
          return activitySignal;
        })(),
      },
      auditSession,
      logger,
    );

    // 4. Return metrics
    return {
      durationMs: Date.now() - startTime,
      inputTokens: endResult.input_tokens ?? null,
      outputTokens: endResult.output_tokens ?? null,
      cacheReadTokens: endResult.cache_read_tokens ?? null,
      cacheWriteTokens: endResult.cache_write_tokens ?? null,
      costUsd: endResult.cost_usd,
      numTurns: endResult.turns ?? null,
      model: endResult.model,
      ...(endResult.checkpoint !== undefined && { checkpoint: endResult.checkpoint }),
    };
  } catch (error) {
    // If error is already an ApplicationFailure, re-throw directly
    if (error instanceof ApplicationFailure) {
      throw error;
    }

    // Check if output validation retry limit reached (PentestError with code)
    if (
      error instanceof PentestError &&
      error.code === ErrorCode.OUTPUT_VALIDATION_FAILED &&
      attemptNumber >= MAX_OUTPUT_VALIDATION_RETRIES
    ) {
      throw ApplicationFailure.nonRetryable(
        `Agent ${agentName} failed output validation after ${attemptNumber} attempts`,
        failureType('OutputValidationError'),
        [{ agentName, attemptNumber, elapsed: Date.now() - startTime }],
      );
    }

    // Classify error for Temporal retry behavior
    const classified = classifyErrorForTemporal(error);
    const rawMessage = error instanceof Error ? error.message : String(error);
    const message = truncateErrorMessage(rawMessage);
    const failureDetails = [
      {
        agentName,
        attemptNumber,
        elapsed: Date.now() - startTime,
        ...(error instanceof RunStateError && error.checkCode !== undefined && { checkCode: error.checkCode }),
      },
    ];

    if (classified.retryable) {
      const failure = ApplicationFailure.create({
        message,
        type: classified.type,
        details: failureDetails,
      });
      truncateStackTrace(failure);
      throw failure;
    } else {
      const failure = ApplicationFailure.nonRetryable(message, classified.type, failureDetails);
      truncateStackTrace(failure);
      throw failure;
    }
  } finally {
    clearInterval(heartbeatInterval);
  }
}

/**
 * Allocate an isolated, per-attempt staging directory under `<internalPath>/<subdir>/<wf?>/attempt-<N>-<rand>`
 * so overlapping Temporal retries and concurrent workflows can never delete or overwrite each other's
 * staged metadata.
 */
export async function allocatePerAttemptStagingDir(
  internalPath: string,
  subdir: string,
  attemptNumber: number,
  privateRoot: string,
  workflowId?: string,
): Promise<{ readonly baseDir: string; readonly attemptDir: string }> {
  try {
    return await allocateStagingDirCore(internalPath, subdir, attemptNumber, privateRoot, workflowId);
  } catch (error) {
    if (error instanceof StagedArtifactError) {
      throw ApplicationFailure.nonRetryable(error.message, failureType('ConfigurationError'), [
        { subdir, attemptNumber, reason: error.code },
      ]);
    }
    throw error;
  }
}

async function resolveActivityBoundary(
  request: ExecutionBoundaryRequest,
): Promise<ResolvedExecutionBoundary | undefined> {
  try {
    return await resolveExecutionBoundary(request);
  } catch (error) {
    if (error instanceof ExecutionBoundaryError) {
      throw ApplicationFailure.nonRetryable(truncateErrorMessage(error.message), failureType('ConfigurationError'), [
        { agentName: error.agentName, reason: error.reason },
      ]);
    }
    throw error;
  }
}

export async function runPreReconAgent(input: ActivityInput): Promise<AgentMetrics> {
  const { createPreReconCollector } = await import('../collectors/pre-recon-collector.js');
  const { renderPreRecon } = await import('../services/pre-recon-renderer.js');
  const { createParallelPhaseRunPrompt } = await import('../services/recon-parallel-tasks.js');
  const { inspectRepositoryScale, resolveAdaptiveL0Concurrency } = await import('../services/repo-scale.js');

  const logger = createActivityLogger();
  const dir = deliverablesDir(input.repoPath, input.deliverablesSubdir);
  await ensureStaticCodemap(input, dir, logger);
  const metadata = buildSessionMetadata(input);
  const internalPath = generateInternalPath(metadata);
  const authPath = authStateFile(metadata);
  const repoScale = await inspectRepositoryScale(input.repoPath);
  const requestedConcurrency = Math.max(1, Math.trunc(input.preReconConcurrency ?? 1));
  const preReconConcurrency = resolveAdaptiveL0Concurrency('pre-recon', requestedConcurrency, repoScale);
  logger.info('Resolved L0 pre-recon scale concurrency', {
    scaleTier: repoScale.scaleTier,
    sourceFiles: repoScale.sourceFiles,
    totalLoc: repoScale.totalLoc,
    requestedConcurrency,
    effectiveConcurrency: preReconConcurrency,
  });
  const analysisBoundary = await resolveActivityBoundary({
    mode: 'analysis',
    agentName: 'pre-recon',
    repoPath: input.repoPath,
    deliverablesDir: dir,
    internalPath,
    authStatePath: authPath,
    sharded: input.sharded === true,
    allowPlaywright: false,
    allowSchemasWrite: true,
    logger,
  });
  const collector = createPreReconCollector();

  const writeDeliverable = async (deliverablesPath: string): Promise<void> => {
    const innerLogger = createActivityLogger();
    // Skipped tools surface as renderer placeholders, not as activity failures.
    const callStatus = collector.getCallStatus();
    innerLogger.info('Pre-recon tool call status', { callStatus });

    const collected = collector.getAll();
    const markdown = renderPreRecon(collected);
    const mdPath = path.join(deliverablesPath, 'pre_recon_deliverable.md');
    await atomicWrite(mdPath, markdown);
    innerLogger.info(`Wrote pre_recon_deliverable.md from structured data (${markdown.length} bytes)`);
  };

  const parallelRunPrompt =
    preReconConcurrency > 1
      ? createParallelPhaseRunPrompt({
          stage: 'pre-recon',
          concurrency: preReconConcurrency,
          ...(analysisBoundary !== undefined && {
            resolveTaskBoundary: async (task) =>
              (
                await resolveActivityBoundary({
                  mode: 'analysis',
                  agentName: 'pre-recon',
                  repoPath: input.repoPath,
                  deliverablesDir: dir,
                  internalPath,
                  authStatePath: authPath,
                  sharded: input.sharded === true,
                  allowPlaywright: task.allowBrowserSkill,
                  allowSchemasWrite: task.allowSchemasWrite,
                  logger,
                })
              )?.boundary,
          }),
        })
      : undefined;

  try {
    return await runAgentActivity(
      'pre-recon',
      {
        ...(analysisBoundary === undefined ? input : { ...input, laneBoundary: analysisBoundary.boundary }),
        ...(parallelRunPrompt !== undefined && { runPrompt: parallelRunPrompt }),
      },
      collector.tools,
      writeDeliverable,
    );
  } finally {
    await analysisBoundary?.boundary.dispose?.().catch(() => undefined);
    if (analysisBoundary?.cleanupEmptyDir !== undefined) {
      const cleanupDir = analysisBoundary.cleanupEmptyDir;
      try {
        const cleanupSession = new AuditSession(metadata);
        await cleanupSession.initialize(input.workflowId);
        await cleanupSession.withWorkspaceLock(async () => {
          if (!(await cleanupSession.isActiveWorkflow(input.workflowId))) {
            return;
          }
          const remaining = await fs.readdir(cleanupDir).catch(() => null);
          if (remaining !== null && remaining.length === 0) {
            await atomicRemove(cleanupDir, { recursive: true, force: true });
          }
        });
      } catch {
        // Best-effort cleanup of empty schemas directory must never mask agent outcome.
      }
    }
  }
}

export async function runReconAgent(input: ActivityInput): Promise<AgentMetrics> {
  const { createReconCollector } = await import('../collectors/recon-collector.js');
  const { renderRecon } = await import('../services/recon-renderer.js');
  const { createParallelPhaseRunPrompt } = await import('../services/recon-parallel-tasks.js');
  const { inspectRepositoryScale, resolveAdaptiveL0Concurrency } = await import('../services/repo-scale.js');

  const logger = createActivityLogger();
  const dir = deliverablesDir(input.repoPath, input.deliverablesSubdir);
  await ensureStaticCodemap(input, dir, logger);
  const metadata = buildSessionMetadata(input);
  const internalPath = generateInternalPath(metadata);
  const authPath = authStateFile(metadata);
  const repoScale = await inspectRepositoryScale(input.repoPath);
  const requestedConcurrency = Math.max(1, Math.trunc(input.reconConcurrency ?? 1));
  const reconConcurrency = resolveAdaptiveL0Concurrency('recon', requestedConcurrency, repoScale);
  logger.info('Resolved L0 recon scale concurrency', {
    scaleTier: repoScale.scaleTier,
    sourceFiles: repoScale.sourceFiles,
    totalLoc: repoScale.totalLoc,
    requestedConcurrency,
    effectiveConcurrency: reconConcurrency,
  });
  const analysisBoundary = await resolveActivityBoundary({
    mode: 'analysis',
    agentName: 'recon',
    repoPath: input.repoPath,
    deliverablesDir: dir,
    internalPath,
    authStatePath: authPath,
    sharded: input.sharded === true,
    allowPlaywright: reconConcurrency <= 1,
    allowSchemasWrite: false,
    logger,
  });
  const collector = createReconCollector({
    mergeInjectionSources: reconConcurrency > 1,
    mergeEndpoints: reconConcurrency > 1,
  });
  const parallelRunPrompt =
    reconConcurrency > 1
      ? createParallelPhaseRunPrompt({
          stage: 'recon',
          concurrency: reconConcurrency,
          ...(analysisBoundary !== undefined && {
            resolveTaskBoundary: async (task) =>
              (
                await resolveActivityBoundary({
                  mode: 'analysis',
                  agentName: 'recon',
                  repoPath: input.repoPath,
                  deliverablesDir: dir,
                  internalPath,
                  authStatePath: authPath,
                  sharded: input.sharded === true,
                  allowPlaywright: task.allowBrowserSkill,
                  allowSchemasWrite: false,
                  logger,
                })
              )?.boundary,
          }),
        })
      : undefined;

  const writeDeliverable = async (deliverablesPath: string): Promise<void> => {
    const innerLogger = createActivityLogger();
    // Skipped tools surface as renderer placeholders, not as activity failures.
    const callStatus = collector.getCallStatus();
    innerLogger.info('Recon tool call status', { callStatus });

    const collected = collector.getAll();
    const markdown = renderRecon(collected);
    const mdPath = path.join(deliverablesPath, 'recon_deliverable.md');
    await atomicWrite(mdPath, markdown);
    innerLogger.info(`Wrote recon_deliverable.md from structured data (${markdown.length} bytes)`);
  };

  try {
    return await runAgentActivity(
      'recon',
      {
        ...(analysisBoundary === undefined ? input : { ...input, laneBoundary: analysisBoundary.boundary }),
        ...(parallelRunPrompt !== undefined && { runPrompt: parallelRunPrompt }),
      },
      collector.tools,
      writeDeliverable,
    );
  } finally {
    await analysisBoundary?.boundary.dispose?.().catch(() => undefined);
  }
}

async function runVulnAgentWithCollector(
  agentName: 'injection-vuln' | 'xss-vuln' | 'auth-vuln' | 'ssrf-vuln' | 'authz-vuln',
  vulnClass: 'injection' | 'xss' | 'auth' | 'ssrf' | 'authz',
  input: ActivityInput,
): Promise<AgentMetrics> {
  const { createVulnCollector } = await import('../collectors/vuln-collector.js');
  const { renderVulnDeliverable } = await import('../services/vuln-renderer.js');

  const logger = createActivityLogger();
  const dir = deliverablesDir(input.repoPath, input.deliverablesSubdir);
  await ensureStaticCodemap(input, dir, logger);
  const metadata = buildSessionMetadata(input);
  const internalPath = generateInternalPath(metadata);
  const analysisBoundary = await resolveActivityBoundary({
    mode: 'analysis',
    agentName,
    repoPath: input.repoPath,
    deliverablesDir: dir,
    internalPath,
    authStatePath: authStateFile(metadata),
    sharded: input.sharded === true,
    logger,
  });
  const collector = createVulnCollector(vulnClass);

  const {
    buildL1SlicePromptSuffix,
    computeSliceSpecSha256,
    isL1SlicePoolEnabled,
    L1_SLICE_CHECKPOINT_SCHEMA_VERSION,
    L1_SLICE_PLANNER_VERSION,
    l1SliceCheckpointPath,
    loadL1SliceCheckpoint,
    mergeL1SlicePayloads,
    planL1VulnSlices,
    saveL1SliceCheckpoint,
  } = await import('../services/l1-slice-planner.js');
  const { buildL1SettlementPrompt, collectL1SettlementInputs, missingL1DeliverableTools } = await import(
    '../services/l1-settlement.js'
  );
  const configResult = await getOrCreateContainer(input.workflowId, metadata, buildContainerConfig(input)).configLoader.loadOptional(
    input.configPath,
    undefined,
    input.configYAML,
  );
  if (isErr(configResult)) throw configResult.error;
  const parsedConfig = configResult.value;
  const exploitEnabled = parsedConfig?.exploit ?? true;
  const codePathFocus = (parsedConfig?.focus ?? []).filter((r) => r.type === 'code_path').map((r) => r.value);
  const codePathAvoids = (parsedConfig?.avoid ?? []).filter((r) => r.type === 'code_path').map((r) => r.value);
  const configScopeSha256 = createHash('sha256')
    .update(JSON.stringify({ focus: [...codePathFocus].sort(), avoid: [...codePathAvoids].sort() }))
    .digest('hex');

  const headOutcome = await runGitCommandOutcome(
    ['git', 'rev-parse', 'HEAD'],
    input.repoPath,
    'read repo HEAD for L1 slice provenance',
  );
  const repoCommit = headOutcome.exitCode === 0 && headOutcome.stdout.trim() ? headOutcome.stdout.trim() : 'no-git';
  const resolvedSpec = resolveModelSpec();
  const configuredModelSpec = `${resolvedSpec.providerId}:${resolvedSpec.modelId}`;

  const slicePlan = isL1SlicePoolEnabled()
    ? await planL1VulnSlices({ codemapDir: path.join(dir, 'codemap'), vulnClass, codePathFocus })
    : { mode: 'single' as const, codemapHash: 'disabled', slices: [] };

  let slicedRunPrompt: typeof import('../ai/pi/pi-executor.js').runPiPrompt | undefined;
  if (slicePlan.mode === 'sliced' && slicePlan.slices.length > 0) {
    const { runPiPrompt } = await import('../ai/pi/pi-executor.js');
    const { createQueueSubmitTool } = await import('../ai/queue-schemas.js');
    const { nonDisposingBoundaryView } = await import('../services/recon-parallel-tasks.js');
    slicedRunPrompt = async (
      prompt,
      sourceDir,
      context,
      description,
      agentNameArg,
      auditSessionArg,
      innerLogger,
      callerToolsArg,
      deliverablesSubdir,
      cancellationSignal,
      parentSubmitTool,
      attemptNumber,
      laneBoundaryArg,
      sessionEnv,
      laneInstance,
      executionOptions,
    ) => {
      const poolStartedAt = Date.now();
      const promptSha256 = createHash('sha256').update(prompt).digest('hex');
      const pipelineTestingMode = input.pipelineTestingMode === true;
      const scopeDigest = createHash('sha256')
        .update(
          JSON.stringify({
            repoCommit,
            configScopeSha256,
            promptSha256,
            modelSpec: configuredModelSpec,
            plannerVersion: L1_SLICE_PLANNER_VERSION,
            pipelineTestingMode,
          }),
        )
        .digest('hex');

      const sliceResults: Array<import('../services/l1-slice-planner.js').L1SliceCheckpointPayload | undefined> =
        new Array(slicePlan.slices.length);
      const freshSpendEntries: Array<{
        cost: number;
        inputTokens: number;
        outputTokens: number;
        cacheReadTokens: number;
        cacheWriteTokens: number;
        turns: number;
        durationMs: number;
        model?: string;
      }> = [];
      const reusedSliceKeys: string[] = [];

      const siblingAbort = new AbortController();
      const onParentAbort = (): void => siblingAbort.abort();
      if (cancellationSignal?.aborted) siblingAbort.abort();
      else cancellationSignal?.addEventListener('abort', onParentAbort, { once: true });

      const isFatalNonIsolatableSliceError = (errorType: string | undefined, retryable: boolean | undefined): boolean =>
        retryable === false &&
        (errorType === 'AuthenticationError' ||
          errorType === 'BillingError' ||
          errorType === 'ConfigurationError' ||
          errorType === 'ModelNotFoundError' ||
          errorType === 'PromptError');

      let fatalFailure: { error: string; errorType?: string; retryable?: boolean } | undefined;
      const isolatedSlices: Array<{ sliceKey: string; error: string; errorType?: string; retryable?: boolean }> = [];
      let nextIdx = 0;
      const workerCount = Math.max(1, Math.min(3, slicePlan.slices.length));

      try {
        await Promise.allSettled(
          Array.from({ length: workerCount }, async () => {
            while (!siblingAbort.signal.aborted) {
              const idx = nextIdx;
              nextIdx += 1;
              const slice = slicePlan.slices[idx];
              if (!slice) return;

              const expectedProvenance: import('../services/l1-slice-planner.js').L1SliceCheckpointProvenance = {
                vulnClass,
                sliceKey: slice.sliceKey,
                repoCommit,
                codemapManifestSha256: slicePlan.codemapHash,
                configScopeSha256,
                promptSha256,
                sliceSpecSha256: computeSliceSpecSha256(slice),
                modelSpec: configuredModelSpec,
                plannerVersion: L1_SLICE_PLANNER_VERSION,
                pipelineTestingMode,
              };
              const ckptPath = l1SliceCheckpointPath(
                internalPath,
                vulnClass,
                slicePlan.codemapHash,
                slice.sliceKey,
                scopeDigest,
              );
              const cached = await loadL1SliceCheckpoint(ckptPath, expectedProvenance);
              if (cached) {
                innerLogger.info(`${agentName} reused L1 slice checkpoint ${slice.sliceKey}`);
                sliceResults[idx] = cached;
                reusedSliceKeys.push(slice.sliceKey);
                continue;
              }

              const slicePrompt = `${prompt}\n\n${buildL1SlicePromptSuffix(slice, vulnClass)}`;
              let sliceSettled = false;
              let lastSliceErr: { error: string; errorType?: string; retryable?: boolean } | undefined;

              for (let sliceAttempt = 1; sliceAttempt <= 2 && !siblingAbort.signal.aborted; sliceAttempt++) {
                const sliceCollector = createVulnCollector(vulnClass);
                const sliceSubmit = createQueueSubmitTool(agentName, exploitEnabled);
                const sliceBoundary = laneBoundaryArg ? nonDisposingBoundaryView(laneBoundaryArg) : undefined;

                try {
                  const res = await runPiPrompt(
                    slicePrompt,
                    sourceDir,
                    context,
                    `${description}:${slice.sliceKey}`,
                    agentNameArg,
                    auditSessionArg,
                    innerLogger,
                    sliceCollector.tools,
                    deliverablesSubdir,
                    siblingAbort.signal,
                    sliceSubmit,
                    attemptNumber,
                    sliceBoundary,
                    sessionEnv,
                    laneInstance,
                    executionOptions,
                  );
                  freshSpendEntries.push({
                    cost: res.cost ?? 0,
                    inputTokens: res.inputTokens ?? 0,
                    outputTokens: res.outputTokens ?? 0,
                    cacheReadTokens: res.cacheReadTokens ?? 0,
                    cacheWriteTokens: res.cacheWriteTokens ?? 0,
                    turns: res.turns ?? 0,
                    durationMs: res.duration ?? 0,
                    ...(res.model !== undefined && { model: res.model }),
                  });

                  if (!res.success) {
                    lastSliceErr = {
                      error: res.error ?? `L1 slice ${slice.sliceKey} failed`,
                      ...(res.errorType !== undefined && { errorType: res.errorType }),
                      ...(res.retryable !== undefined && { retryable: res.retryable }),
                    };
                    if (isFatalNonIsolatableSliceError(res.errorType, res.retryable)) {
                      if (!fatalFailure) fatalFailure = lastSliceErr;
                      siblingAbort.abort();
                      return;
                    }
                    if (sliceAttempt < 2 && !siblingAbort.signal.aborted) {
                      innerLogger.warn(`${agentName} retrying L1 slice ${slice.sliceKey} after failure`, {
                        attempt: sliceAttempt,
                        error: lastSliceErr.error,
                      });
                      continue;
                    }
                    break;
                  }
                  if (res.structuredOutput === undefined) {
                    lastSliceErr = {
                      error: `L1 slice ${slice.sliceKey} completed without calling submit_exploitation_queue`,
                      errorType: 'OutputValidationError',
                      retryable: true,
                    };
                    if (sliceAttempt < 2 && !siblingAbort.signal.aborted) {
                      innerLogger.warn(`${agentName} retrying L1 slice ${slice.sliceKey} after missing queue submission`, {
                        attempt: sliceAttempt,
                      });
                      continue;
                    }
                    break;
                  }
                  // Telemetry only — never a hard gate: a slice that skipped a deliverable tool still
                  // counts as submitted (its queue submission is kept). Retrying/isolating on a
                  // missing deliverable would discard the findings the slice did submit.
                  const missingDeliverables = missingL1DeliverableTools(sliceCollector.getCallStatus());
                  if (missingDeliverables.length > 0) {
                    innerLogger.warn(`${agentName} L1 slice ${slice.sliceKey} skipped deliverable tool(s)`, {
                      sliceKey: slice.sliceKey,
                      missingDeliverables,
                    });
                  }

                  const captured = res.structuredOutput as { readonly vulnerabilities?: readonly Record<string, unknown>[] };
                  const vulnerabilities = Array.isArray(captured?.vulnerabilities) ? captured.vulnerabilities : [];
                  const payload: import('../services/l1-slice-planner.js').L1SliceCheckpointPayload = {
                    schemaVersion: L1_SLICE_CHECKPOINT_SCHEMA_VERSION,
                    submitted: true,
                    provenance: expectedProvenance,
                    collectorData: sliceCollector.getAll(),
                    callStatus: sliceCollector.getCallStatus(),
                    vulnerabilities,
                    usage: {
                      cost: res.cost,
                      inputTokens: res.inputTokens ?? 0,
                      outputTokens: res.outputTokens ?? 0,
                      cacheReadTokens: res.cacheReadTokens ?? 0,
                      cacheWriteTokens: res.cacheWriteTokens ?? 0,
                      turns: res.turns ?? 0,
                      durationMs: res.duration,
                      ...(res.model !== undefined && { model: res.model }),
                    },
                    ...(input.workflowId !== undefined && { sourceWorkflowId: input.workflowId }),
                  };
                  await saveL1SliceCheckpoint(ckptPath, payload);
                  sliceResults[idx] = payload;
                  sliceSettled = true;
                  break;
                } catch (sliceErr) {
                  lastSliceErr = {
                    error: sliceErr instanceof Error ? sliceErr.message : String(sliceErr),
                    retryable: true,
                  };
                  if (sliceAttempt < 2 && !siblingAbort.signal.aborted) {
                    innerLogger.warn(`${agentName} retrying L1 slice ${slice.sliceKey} after exception`, {
                      attempt: sliceAttempt,
                      error: lastSliceErr.error,
                    });
                    continue;
                  }
                }
              }

              if (!sliceSettled && !siblingAbort.signal.aborted) {
                const errSummary = lastSliceErr ?? { error: `L1 slice ${slice.sliceKey} failed`, retryable: true };
                isolatedSlices.push({ sliceKey: slice.sliceKey, ...errSummary });
                innerLogger.warn(
                  `${agentName} isolated failed L1 slice ${slice.sliceKey} after retries; continuing sibling slices`,
                  { error: errSummary.error },
                );
              }
            }
          }),
        );
      } finally {
        cancellationSignal?.removeEventListener('abort', onParentAbort);
      }

      // Compute fresh-only billable spend (cached slices contribute 0 fresh tokens/cost/turns/workMs).
      const wallDurationMs = Math.max(0, Date.now() - poolStartedAt);
      const freshTotals = freshSpendEntries.reduce(
        (acc, item) => ({
          cost: acc.cost + item.cost,
          inputTokens: acc.inputTokens + item.inputTokens,
          outputTokens: acc.outputTokens + item.outputTokens,
          cacheReadTokens: acc.cacheReadTokens + item.cacheReadTokens,
          cacheWriteTokens: acc.cacheWriteTokens + item.cacheWriteTokens,
          turns: acc.turns + item.turns,
          cumulativeWorkDurationMs: acc.cumulativeWorkDurationMs + item.durationMs,
          model: item.model ?? acc.model,
        }),
        {
          cost: 0,
          inputTokens: 0,
          outputTokens: 0,
          cacheReadTokens: 0,
          cacheWriteTokens: 0,
          turns: 0,
          cumulativeWorkDurationMs: 0,
          model: undefined as string | undefined,
        },
      );
      const byModelAcc = freshSpendEntries
        .filter((e) => typeof e.model === 'string' && e.model.trim() !== '')
        .reduce<Record<string, ModelUsageTotals>>(
          (acc, e) =>
            mergeModelUsageMaps(acc, {
              [e.model!]: {
                cost_usd: e.cost,
                input_tokens: e.inputTokens,
                output_tokens: e.outputTokens,
                cache_read_tokens: e.cacheReadTokens,
                cache_write_tokens: e.cacheWriteTokens,
                turns: e.turns,
              },
            }),
          {},
        );
      const byModel = Object.keys(byModelAcc).length > 0 ? byModelAcc : undefined;
      const sortedReusedKeys = [...reusedSliceKeys].sort();

      const settledSlices = sliceResults.filter(
        (item): item is import('../services/l1-slice-planner.js').L1SliceCheckpointPayload => item !== undefined,
      );

      if (fatalFailure || cancellationSignal?.aborted || settledSlices.length === 0) {
        const failure = fatalFailure ??
          isolatedSlices[0] ?? {
            error: cancellationSignal?.aborted
              ? `L1 slice pool aborted for ${agentName}`
              : `L1 slice pool ended with 0 completed slices for ${agentName}`,
            retryable: !cancellationSignal?.aborted,
          };
        return {
          success: false,
          result: null,
          duration: wallDurationMs,
          wallDurationMs,
          cumulativeWorkDurationMs: freshTotals.cumulativeWorkDurationMs,
          cost: freshTotals.cost,
          turns: freshTotals.turns,
          inputTokens: freshTotals.inputTokens,
          outputTokens: freshTotals.outputTokens,
          cacheReadTokens: freshTotals.cacheReadTokens,
          cacheWriteTokens: freshTotals.cacheWriteTokens,
          ...(freshTotals.model !== undefined && { model: freshTotals.model }),
          ...(byModel !== undefined && { byModel }),
          ...(sortedReusedKeys.length > 0 && { cacheHits: sortedReusedKeys.length, reusedSliceKeys: sortedReusedKeys }),
          error: failure.error,
          ...(failure.errorType !== undefined && { errorType: failure.errorType }),
          ...(failure.retryable !== undefined && { retryable: failure.retryable }),
        };
      }

      const merged = mergeL1SlicePayloads(vulnClass, settledSlices);
      const isolatedBlindSpots = isolatedSlices.map((s) => ({
        heading: `Isolated L1 Slice (${s.sliceKey})`,
        description: `Module slice \`${s.sliceKey}\` failed after retry and was isolated so healthy slices could commit (${s.error.slice(0, 180)}).`,
      }));
      const mergedBlindSpots = {
        items: [...(merged.collectorData.blind_spots?.items ?? []), ...isolatedBlindSpots],
      };

      // ---- Claim settlement pass -------------------------------------------------------------
      // Blind spots are open claims, not an ending: when the slice pool leaves open claims, the
      // host runs ONE bounded settlement session for this class. It receives the open claims and
      // the asserted-safe vectors, and must settle them (finding, reasoned safe, or unresolved).
      let finalMerged: typeof merged = merged;
      let finalBlindSpots: { items: readonly Record<string, unknown>[] } = mergedBlindSpots;
      let settlement: import('../services/l1-settlement.js').L1SettlementSummary | undefined;
      const settlementInputs = collectL1SettlementInputs(merged.collectorData);
      if (settlementInputs.openClaims.length > 0 && !siblingAbort.signal.aborted && !(cancellationSignal?.aborted ?? false)) {
        // The parent-abort listener is removed once the slice pool settled, so combine the parent
        // cancellation signal explicitly: cancelling the scan must still interrupt this pass.
        const settlementSignal =
          cancellationSignal !== undefined ? AbortSignal.any([siblingAbort.signal, cancellationSignal]) : siblingAbort.signal;
        const settlementCollector = createVulnCollector(vulnClass);
        const settlementSubmit = createQueueSubmitTool(agentName, exploitEnabled);
        const settlementPrompt = buildL1SettlementPrompt(vulnClass, settlementInputs);
        try {
          const settlementRes = await runPiPrompt(
            settlementPrompt,
            sourceDir,
            context,
            `${description}:settlement`,
            agentNameArg,
            auditSessionArg,
            innerLogger,
            settlementCollector.tools,
            deliverablesSubdir,
            settlementSignal,
            settlementSubmit,
            attemptNumber,
            laneBoundaryArg,
            sessionEnv,
            laneInstance,
            { ...executionOptions, softTurnBudget: 12 },
          );
          freshSpendEntries.push({
            cost: settlementRes.cost ?? 0,
            inputTokens: settlementRes.inputTokens ?? 0,
            outputTokens: settlementRes.outputTokens ?? 0,
            cacheReadTokens: settlementRes.cacheReadTokens ?? 0,
            cacheWriteTokens: settlementRes.cacheWriteTokens ?? 0,
            turns: settlementRes.turns ?? 0,
            durationMs: settlementRes.duration ?? 0,
            ...(settlementRes.model !== undefined && { model: settlementRes.model }),
          });
          const settlementOutput = settlementRes.structuredOutput as
            | { readonly vulnerabilities?: readonly Record<string, unknown>[] }
            | undefined;
          const settlementVulns = Array.isArray(settlementOutput?.vulnerabilities)
            ? settlementOutput.vulnerabilities
            : [];
          if (settlementRes.success && settlementOutput !== undefined) {
            const settlementPayload: import('../services/l1-slice-planner.js').L1SliceCheckpointPayload = {
              schemaVersion: L1_SLICE_CHECKPOINT_SCHEMA_VERSION,
              submitted: true,
              provenance: {
                vulnClass,
                sliceKey: 'settlement',
                repoCommit,
                codemapManifestSha256: slicePlan.codemapHash,
                configScopeSha256,
                promptSha256,
                sliceSpecSha256: createHash('sha256').update(`l1-settlement:${vulnClass}:${promptSha256}`).digest('hex'),
                modelSpec: configuredModelSpec,
                plannerVersion: L1_SLICE_PLANNER_VERSION,
                pipelineTestingMode,
              },
              collectorData: settlementCollector.getAll(),
              callStatus: settlementCollector.getCallStatus(),
              vulnerabilities: settlementVulns,
              usage: {
                cost: settlementRes.cost ?? 0,
                inputTokens: settlementRes.inputTokens ?? 0,
                outputTokens: settlementRes.outputTokens ?? 0,
                cacheReadTokens: settlementRes.cacheReadTokens ?? 0,
                cacheWriteTokens: settlementRes.cacheWriteTokens ?? 0,
                turns: settlementRes.turns ?? 0,
                durationMs: settlementRes.duration ?? 0,
                ...(settlementRes.model !== undefined && { model: settlementRes.model }),
              },
            };
            finalMerged = mergeL1SlicePayloads(vulnClass, [...settledSlices, settlementPayload]);
            const settledBlindSpots = settlementCollector.getAll().blind_spots;
            if (settledBlindSpots !== undefined) {
              finalBlindSpots = { items: [...settledBlindSpots.items, ...isolatedBlindSpots] };
            }
            settlement = {
              openClaims: settlementInputs.openClaims.length,
              safeClaims: settlementInputs.safeClaims.length,
              settled: true,
              findingsFromSettlement: settlementVulns.length,
              safeClaimsAfterSettlement: settlementCollector.getAll().safe_vectors?.vectors.length ?? 0,
              unresolvedBlindSpots: finalBlindSpots.items.length,
            };
          } else {
            settlement = {
              openClaims: settlementInputs.openClaims.length,
              safeClaims: settlementInputs.safeClaims.length,
              settled: false,
              findingsFromSettlement: 0,
              safeClaimsAfterSettlement: 0,
              unresolvedBlindSpots: finalBlindSpots.items.length,
            };
          }
        } catch (settlementError) {
          innerLogger.warn(`${agentName} claim settlement pass failed; keeping unresolved claims as blind spots`, {
            error: settlementError instanceof Error ? settlementError.message : String(settlementError),
          });
          settlement = {
            openClaims: settlementInputs.openClaims.length,
            safeClaims: settlementInputs.safeClaims.length,
            settled: false,
            findingsFromSettlement: 0,
            safeClaimsAfterSettlement: 0,
            unresolvedBlindSpots: finalBlindSpots.items.length,
          };
        }
      }
      if (settlement !== undefined) {
        innerLogger.info(`L1 claim settlement — ${vulnClass}`, { ...settlement });
        const settlementLogPath = auditSessionArg?.workflowLogPath;
        if (settlementLogPath !== undefined) {
          await WorkflowLogger.logL1Settlement(settlementLogPath, vulnClass, settlement);
        }
      }
      const outerTools = callerToolsArg ?? [];
      const feedTool = async (name: string, payload: unknown): Promise<void> => {
        if (payload === undefined) return;
        const tool = outerTools.find((t) => t.name === name);
        if (!tool) {
          throw new PentestError(`Missing collector tool ${name} when merging L1 slices for ${agentName}`, 'validation', false, {
            agentName,
            toolName: name,
          });
        }
        const toolRes = await tool.execute(`merge-${name}`, payload as never, cancellationSignal, undefined, undefined as never);
        const firstText =
          toolRes?.content?.[0] && 'text' in toolRes.content[0] && typeof toolRes.content[0].text === 'string'
            ? toolRes.content[0].text
            : '';
        if (firstText) {
          let parsed: { status?: string; message?: string } | undefined;
          try {
            parsed = JSON.parse(firstText) as { status?: string; message?: string };
          } catch {
            // Non-JSON text block; ignore
          }
          if (parsed?.status === 'error') {
            throw new PentestError(
              `Collector tool ${name} rejected merged L1 payload for ${agentName}: ${parsed.message ?? 'unknown error'}`,
              'validation',
              false,
              { agentName, toolName: name },
            );
          }
        }
      };
      await feedTool('set_findings_summary', finalMerged.collectorData.findings_summary);
      await feedTool('set_strategic_intelligence', finalMerged.collectorData.strategic_intelligence);
      await feedTool('set_safe_vectors', finalMerged.collectorData.safe_vectors);
      await feedTool('set_blind_spots', finalBlindSpots);
      if (parentSubmitTool) {
        const submitResult = await parentSubmitTool.tool.execute(
          'merge-queue',
          { vulnerabilities: finalMerged.vulnerabilities } as never,
          cancellationSignal,
          undefined,
          undefined as never,
        );
        if (parentSubmitTool.getCaptured() === undefined) {
          const errText =
            submitResult?.content
              ?.map((block) => ('text' in block && typeof block.text === 'string' ? block.text : ''))
              .filter(Boolean)
              .join(' ') || 'unknown submission rejection';
          throw new PentestError(`Merged L1 queue submission rejected for ${agentName}: ${errText}`, 'validation', false, {
            agentName,
          });
        }
      }

      return {
        success: true,
        result: finalMerged.collectorData.findings_summary?.key_outcome ?? `Completed sliced ${vulnClass} analysis.`,
        structuredOutput: parentSubmitTool?.getCaptured(),
        cost: freshTotals.cost,
        duration: wallDurationMs,
        wallDurationMs,
        cumulativeWorkDurationMs: freshTotals.cumulativeWorkDurationMs,
        turns: freshTotals.turns,
        inputTokens: freshTotals.inputTokens,
        outputTokens: freshTotals.outputTokens,
        cacheReadTokens: freshTotals.cacheReadTokens,
        cacheWriteTokens: freshTotals.cacheWriteTokens,
        ...(freshTotals.model !== undefined && { model: freshTotals.model }),
        ...(byModel !== undefined && { byModel }),
        ...(sortedReusedKeys.length > 0 && { cacheHits: sortedReusedKeys.length, reusedSliceKeys: sortedReusedKeys }),
      };
    };
  }

  const writeDeliverable = async (deliverablesPath: string): Promise<void> => {
    const innerLogger = createActivityLogger();
    // Skipped tools surface as renderer placeholders, not as activity failures.
    const callStatus = collector.getCallStatus();
    innerLogger.info(`${vulnClass} vuln tool call status`, { callStatus });

    const collected = collector.getAll();
    const markdown = renderVulnDeliverable(vulnClass, collected);
    const mdPath = path.join(deliverablesPath, `${vulnClass}_analysis_deliverable.md`);
    await atomicWrite(mdPath, markdown);
    innerLogger.info(`Wrote ${vulnClass}_analysis_deliverable.md from structured data (${markdown.length} bytes)`);
  };

  try {
    return await runAgentActivity(
      agentName,
      {
        ...(analysisBoundary !== undefined && { laneBoundary: analysisBoundary.boundary }),
        ...input,
        ...(slicedRunPrompt !== undefined && { runPrompt: slicedRunPrompt }),
      },
      collector.tools,
      writeDeliverable,
    );
  } finally {
    await analysisBoundary?.boundary.dispose?.().catch(() => undefined);
  }
}

export async function runInjectionVulnAgent(input: ActivityInput): Promise<AgentMetrics> {
  return runVulnAgentWithCollector('injection-vuln', 'injection', input);
}

export async function runXssVulnAgent(input: ActivityInput): Promise<AgentMetrics> {
  return runVulnAgentWithCollector('xss-vuln', 'xss', input);
}

export async function runAuthVulnAgent(input: ActivityInput): Promise<AgentMetrics> {
  return runVulnAgentWithCollector('auth-vuln', 'auth', input);
}

export async function runSsrfVulnAgent(input: ActivityInput): Promise<AgentMetrics> {
  return runVulnAgentWithCollector('ssrf-vuln', 'ssrf', input);
}

export async function runAuthzVulnAgent(input: ActivityInput): Promise<AgentMetrics> {
  return runVulnAgentWithCollector('authz-vuln', 'authz', input);
}

interface ExploitQueueEntry {
  ID?: string;
  vulnerability_type?: string;
}

interface ExploitQueueDocument {
  vulnerabilities?: ExploitQueueEntry[];
}

async function readExploitQueue(
  queuePath: string,
): Promise<{ validIds: Set<string>; idToType: Map<string, string>; entries: ExploitQueueEntry[] }> {
  const validIds = new Set<string>();
  const idToType = new Map<string, string>();
  const entries: ExploitQueueEntry[] = [];
  if (!(await fileExists(queuePath))) {
    return { validIds, idToType, entries };
  }
  let doc: ExploitQueueDocument;
  try {
    doc = await readJson<ExploitQueueDocument>(queuePath);
  } catch (error) {
    const rawMessage = error instanceof Error ? error.message : String(error);
    const failure = ApplicationFailure.nonRetryable(
      truncateErrorMessage(`Invalid exploitation queue ${queuePath}: ${rawMessage}`),
      'InvalidExploitationQueueError',
      [{ queuePath }],
    );
    truncateStackTrace(failure);
    throw failure;
  }
  for (const entry of doc.vulnerabilities ?? []) {
    if (!entry.ID) continue;
    validIds.add(entry.ID);
    idToType.set(entry.ID, entry.vulnerability_type ?? 'unknown');
    entries.push(entry);
  }
  return { validIds, idToType, entries };
}

/**
 * Read a shard's queue file back and prove it contains exactly the IDs that shard owns.
 *
 * This is the precondition that stops a shard session from starting against a missing, empty, or
 * truncated queue: the session would otherwise run with an empty task list, emit nothing, and be
 * recorded as a success that leaves its share of the class unreviewed.
 */
async function verifyShardQueueFile(
  shardPath: string,
  expectedIds: readonly string[],
  vulnClass: ReconciliationClass,
  shard: number,
): Promise<void> {
  const expected = new Set(expectedIds);
  let actual: Set<string>;
  try {
    actual = (await readExploitQueue(shardPath)).validIds;
  } catch {
    throw ApplicationFailure.nonRetryable(
      truncateErrorMessage(`Lane shard ${shard} queue for ${vulnClass} is not readable after being written`),
      failureType('ConfigurationError'),
      [{ vulnClass, shard }],
    );
  }
  const missing = [...expected].filter((id) => !actual.has(id));
  const extra = [...actual].filter((id) => !expected.has(id));
  if (missing.length > 0 || extra.length > 0) {
    throw ApplicationFailure.nonRetryable(
      truncateErrorMessage(
        `Lane shard ${shard} queue for ${vulnClass} does not match its assignment ` +
          `(missing ${missing.length}, unexpected ${extra.length})`,
      ),
      failureType('ConfigurationError'),
      [{ vulnClass, shard }],
    );
  }
}

/**
 * Detect a lane run that already published and committed its evidence, and adopt it.
 *
 * The failure window is narrow but real: `commitGitSuccess` succeeds, then the terminal write into
 * session.json is lost. The evidence in Git HEAD is complete and current, so re-running every shard
 * would be wasted spend and could overwrite a good commit with a differently-shaped one.
 *
 * Adoption is gated on a PUBLICATION RECEIPT, not on the evidence's shape. The queue's IDs are
 * derived mechanically (`PREFIX-01..PREFIX-NN`), so two runs whose queue contents differ entirely
 * can still expose the same ID set; comparing IDs alone would adopt a previous run's evidence. And
 * an exploit collector legitimately omits queue items the agent ruled false positives, so "collector
 * IDs == queue IDs" is not the success contract either — it rejects correct evidence.
 *
 * The receipt pins both the queue it answered and the digests of the two files committed beside it,
 * so a receipt from an earlier sharded run cannot be paired with evidence some later run rewrote.
 *
 * Three outcomes, deliberately distinguished:
 *   * adopted  — HEAD answers this queue and its bytes match the receipt.
 *   * not ours — nothing published, stale evidence, or a mixed merge. Re-run: this class simply has
 *                not produced correct evidence for the current queue yet.
 *   * damaged   — the published receipt cannot be interpreted. Stop. Re-running would overwrite
 *                evidence whose provenance nobody has established, and adopting it would be a guess.
 */
async function recoverPublishedLaneEvidence(
  vulnClass: ReconciliationClass,
  input: ActivityInput,
  dir: string,
  queue:
    | { readonly queueIds: readonly string[]; readonly entries: readonly ExploitQueueEntry[] }
    | { readonly fromCommit: true },
  logger: ActivityLogger,
): Promise<{ readonly commitHash?: string } | null> {
  const sessionMetadata = buildSessionMetadata(input);
  const lockFile = workspaceLockPath(generateInternalPath(sessionMetadata));
  const sessionPath = resolveSessionJsonPath(generateAuditPath(sessionMetadata));

  return await runWithWorkspaceAuthority(
    {
      lockFile,
      sessionPath,
      workflowId: input.workflowId,
      gitLock: true,
      allowMissingSession: true,
    },
    async () => {
      if ('queueIds' in queue && queue.queueIds.length === 0) return null;

      const collectorRel = sparseExploitCollectorPath(vulnClass);
      const evidenceRel = `${vulnClass}_exploitation_evidence.md`;
      const queueRel = `${vulnClass}_exploitation_queue.json`;
      const published = await inspectCommittedLaneEvidence({
        vulnClass,
        collectorRel,
        evidenceRel,
        ...('fromCommit' in queue ? { queueRel } : { queueIds: queue.queueIds, entries: queue.entries }),
        // Report git's own exit status instead of throwing: recovery treats "nothing published" and
        // "the read failed" differently, and only the runner knows which one happened.
        git: (args, description) => runGitCommandOutcome(args, dir, description),
      });

      if (published.kind === 'rerun') {
        logger.info(`No adoptable lane evidence for ${vulnClass} in HEAD; running shards`, {
          reason: published.reason,
        });
        return null;
      }
      if (published.kind === 'unverifiable') {
        if (published.retryable === true) {
          throw new PentestError(
            `Transient error verifying published lane evidence for ${vulnClass}: ${published.reason}`,
            'filesystem',
            true,
            { vulnClass, receipt: laneReceiptPath(vulnClass), reason: 'transient-git-read' },
            ErrorCode.GIT_CHECKPOINT_FAILED,
          );
        }
        throw ApplicationFailure.nonRetryable(
          truncateErrorMessage(`Published lane evidence for ${vulnClass} cannot be verified: ${published.reason}`),
          failureType('UnknownError'),
          [{ vulnClass, receipt: laneReceiptPath(vulnClass) }],
        );
      }

      const commitHash = published.commitHash === '' ? undefined : published.commitHash;
      // Promote the instances the RECEIPT says published this evidence, not the instances this run was
      // configured to use. Recovering a two-shard publication with a three-shard plan would otherwise mark
      // instance 3 — which only ever failed, and whose attempt is already on the books — as a success.
      const publishedInstances = laneInstancesFor(vulnClass, published.shardCount);
      const session = new AuditSession(sessionMetadata);
      await session.initialize(input.workflowId);
      try {
        await session.completeLaneShards(vulnClass, publishedInstances, commitHash);
      } catch (error) {
        if (error instanceof WorkspaceLockLostError) throw error;
        if (error instanceof WorkspaceSupersededError) {
          throwWorkspaceSuperseded(error.workflowId, error.activeWorkflowId);
        }
        if (error instanceof RunStateError) {
          throw runStateFailure(error);
        }
        // The evidence itself is verified; only the terminal write failed. Falling back to a re-run here
        // would discard evidence that is already correct and committed, so surface the conflict instead.
        throw ApplicationFailure.nonRetryable(
          truncateErrorMessage(
            `Published lane evidence for ${vulnClass} could not be promoted: ${
              error instanceof Error ? error.message : String(error)
            }`,
          ),
          failureType('UnknownError'),
          [{ vulnClass, commit: commitHash ?? 'HEAD' }],
        );
      }
      logger.info(`Recovered published lane evidence for ${vulnClass} from ${commitHash ?? 'HEAD'}; shards skipped`, {
        ...('queueIds' in queue && { queueSize: queue.queueIds.length }),
        collectorRel,
      });
      return commitHash === undefined ? {} : { commitHash };
    },
  );
}

async function runExploitAgentWithCollector(
  agentName:
    | 'injection-exploit'
    | 'xss-exploit'
    | 'auth-exploit'
    | 'ssrf-exploit'
    | 'authz-exploit'
    | 'miscellaneous-exploit',
  vulnClass: ReconciliationClass,
  input: ActivityInput,
): Promise<AgentMetrics> {
  const { createExploitCollector } = await import('../collectors/exploit-collector.js');
  const { renderExploitDeliverable } = await import('../services/exploit-renderer.js');

  const logger = createActivityLogger();
  const dir = deliverablesDir(input.repoPath, input.deliverablesSubdir);
  const queuePath = path.join(dir, `${vulnClass}_exploitation_queue.json`);
  const { validIds, idToType, entries } = await readExploitQueue(queuePath);

  // Check for committed sharded evidence BEFORE starting an unconfined single-session run: if a
  // prior sharded attempt already committed merged evidence + receipt and crashed before recording
  // terminal state, a single-instance resume must adopt that publication rather than re-running and
  // overwriting committed evidence.
  const published = await recoverPublishedLaneEvidence(
    vulnClass,
    input,
    dir,
    { queueIds: [...validIds], entries },
    logger,
  );
  if (published) {
    return {
      durationMs: 0,
      inputTokens: null,
      outputTokens: null,
      cacheReadTokens: null,
      cacheWriteTokens: null,
      costUsd: null,
      numTurns: null,
      ...(published.commitHash !== undefined && { checkpoint: published.commitHash }),
      skipped: true,
    };
  }

  const metadata = buildSessionMetadata(input);
  const resolvedBoundary = await resolveActivityBoundary({
    mode: 'single-exploit',
    agentName,
    repoPath: input.repoPath,
    deliverablesDir: dir,
    internalPath: generateInternalPath(metadata),
    authStatePath: authStateFile(metadata),
    queuePath,
    sharded: input.sharded === true,
    logger,
  });
  const laneBoundary = resolvedBoundary?.boundary;
  const spillStore = createToolOutputSpillStore();
  const evidenceResolver = createEvidenceRefResolver({
    repoPath: input.repoPath,
    spillStore,
    checkReadAllowed: laneBoundary?.checkReadAllowed,
  });
  const collector = createExploitCollector({ vulnClass, validIds, evidenceResolver });

  const writeDeliverable = async (deliverablesPath: string): Promise<void> => {
    const logger = createActivityLogger();
    const collected = collector.getAll();
    const emittedIds = new Set(collected.map((e) => e.vulnerability_id));
    const missingIds = [...validIds].filter((id) => !emittedIds.has(id));
    const exploitedCount = collected.filter((e) => e.status === 'exploited').length;
    const blockedCount = collected.filter((e) => e.status === 'blocked').length;

    logger.info(`${vulnClass} exploit tool call metrics`, {
      queueSize: validIds.size,
      exploited: exploitedCount,
      blocked: blockedCount,
      missing: missingIds.length,
    });

    const collectorRelPath = sparseExploitCollectorPath(vulnClass);
    await atomicWrite(path.join(deliverablesPath, collectorRelPath), `${JSON.stringify(collected, null, 2)}\n`);
    logger.info(`Wrote ${collectorRelPath} with ${collected.length} collector entries`);

    const markdown = renderExploitDeliverable(vulnClass, collected, idToType);
    const mdPath = path.join(deliverablesPath, `${vulnClass}_exploitation_evidence.md`);
    await atomicWrite(mdPath, markdown);
    logger.info(`Wrote ${vulnClass}_exploitation_evidence.md from structured data (${markdown.length} bytes)`);
  };

  try {
    return await runAgentActivity(
      agentName,
      {
        ...input,
        ...(laneBoundary !== undefined && { laneBoundary }),
        executionOptions: { ...input.executionOptions, spillStore },
      },
      collector.tools,
      writeDeliverable,
    );
  } finally {
    await spillStore.dispose().catch(() => undefined);
    await laneBoundary?.dispose?.().catch(() => undefined);
  }
}

/**
 * Remove the lane-private tree once every exploit lane in this scan has settled.
 *
 * The tree lives outside the repository and is the MASK MOUNT POINT for every lane that runs: each
 * confined shell rebuilds the mount table from it. So it has to outlive the last lane, not the class
 * that happens to finish first — a class's own cleanup used to delete a directory a still-running
 * class was naming in its mount arguments, and bwrap cannot create a missing mount point under the
 * read-only root it was given. Called once, after the workflow's lane fan-out resolves.
 *
 * Best effort: this runs at the end of a scan whose evidence is already published, so a failure to
 * reclaim a few megabytes of private inputs must not turn a finished scan into a failed one.
 *
 * Only a sharded run ever creates the tree, so a caller that never enabled instances must not reach
 * this at all; returning `false` when the root is absent keeps the one call site honest without
 * making the workflow ask a second question. Trial deletion is not enough: `fs.rm(..., { force: true })`
 * succeeds on a missing path, so an unconditional removal would report success for work that never
 * happened.
 */
export async function cleanupLaneWorkspace(input: ActivityInput): Promise<boolean> {
  const sessionMetadata = buildSessionMetadata(input);
  const privateRoot = lanePrivateRoot(generateInternalPath(sessionMetadata));
  const logger = createActivityLogger();
  const auditSession = new AuditSession(sessionMetadata);
  await auditSession.initialize(input.workflowId);
  return await auditSession.withWorkspaceLock(async () => {
    if (!(await auditSession.isActiveWorkflow(input.workflowId))) {
      logger.info(`Skipping lane private workspace cleanup for superseded workflow ${input.workflowId}`);
      return false;
    }
    if (!(await fileExists(privateRoot))) {
      logger.info('No lane private workspace to clean up');
      return false;
    }
    try {
      await atomicRemove(privateRoot, { force: true, recursive: true });
      return true;
    } catch (error) {
      if (error instanceof WorkspaceLockLostError) throw error;
      const rawMessage = error instanceof Error ? error.message : String(error);
      logger.warn(`Lane private workspace cleanup failed: ${rawMessage}`);
      return false;
    }
  });
}

export function selectPrimaryShardFailure(
  failures: ReadonlyArray<{ readonly index: number; readonly reason: unknown; readonly triggeredBySibling?: boolean }>,
  options?: { readonly activityCancelled?: boolean },
): unknown {
  const failurePriority = (entry: {
    readonly reason: unknown;
    readonly triggeredBySibling?: boolean;
  }): number => {
    if (entry.triggeredBySibling === true) return 3;
    if (entry.reason instanceof CancelledFailure) {
      return options?.activityCancelled === true ? 0 : 3;
    }
    if (entry.reason instanceof ApplicationFailure) {
      return entry.reason.nonRetryable ? 1 : 2;
    }
    return classifyErrorForTemporal(entry.reason).retryable ? 2 : 1;
  };
  const sorted = [...failures].sort(
    (left, right) => failurePriority(left) - failurePriority(right) || left.index - right.index,
  );
  return sorted[0]?.reason;
}

/**
 * Split a class's exploitation queue round-robin across `instances` concurrent exploit sessions
 * inside this activity, then merge every instance's collector output into the class's canonical
 * `${class}_exploit_collector.json` and `${class}_exploitation_evidence.md`.
 *
 * Each instance is an IDENTITY, not a suffix: `laneInstance` is the single source of its Playwright
 * session, its private input and result paths, its audit log file and its metrics row, while the
 * class-level role stays the key of the durable state. Instances cannot see each other — the enclosure
 * masks the publish directory and the whole private root, and this instance's own directory is bound
 * back — so one failing instance fails the whole activity and a retry re-runs the class's instances
 * with their own records.
 */
export async function runExploitLaneInstances(
  input: ActivityInput,
  agentName:
    | 'injection-exploit'
    | 'xss-exploit'
    | 'auth-exploit'
    | 'ssrf-exploit'
    | 'authz-exploit'
    | 'miscellaneous-exploit',
  vulnClass: ReconciliationClass,
  instances: number,
): Promise<AgentMetrics[]> {
  await applyGlobalLlmConcurrency(input.globalLlmConcurrency);
  if (!Number.isInteger(instances) || instances < 1 || instances > LANE_INSTANCE_LIMIT) {
    throw ApplicationFailure.nonRetryable(
      `Lane instance count for ${vulnClass} must be a whole number from 1 to ${LANE_INSTANCE_LIMIT}.`,
      failureType('ConfigurationError'),
      [{ vulnClass, instances }],
    );
  }
  const { createExploitCollector } = await import('../collectors/exploit-collector.js');
  const { renderExploitDeliverable } = await import('../services/exploit-renderer.js');
  const {
    accumulateWorkerEndResult,
    accumulateWorkerMetrics,
    groupCheckpointPath,
    isDynamicL3QueueEnabled,
    loadGroupCheckpoint,
    partitionExploitTaskGroups,
    saveGroupCheckpoint,
  } = await import('../services/exploit-task-queue.js');
  const { nonDisposingBoundaryView } = await import('../services/recon-parallel-tasks.js');

  const logger = createActivityLogger();
  const activityContext = currentActivityContextOrUndefined();
  const activityStartTime = Date.now();
  const attemptNumber = activityContext?.info?.attempt ?? 1;
  const heartbeatInterval =
    activityContext !== undefined
      ? setInterval(() => {
          const elapsed = Math.floor((Date.now() - activityStartTime) / 1000);
          heartbeat({ agent: agentName, phase: 'sharded-exploit', elapsedSeconds: elapsed, attempt: attemptNumber });
        }, HEARTBEAT_INTERVAL_MS)
      : undefined;
  const shardAbortController = new AbortController();
  const activitySignal = activityContext?.cancellationSignal;
  const onActivityCancel = () => {
    if (!shardAbortController.signal.aborted) {
      shardAbortController.abort(activitySignal?.reason ?? new CancelledFailure('Activity cancelled'));
    }
  };
  if (activitySignal !== undefined) {
    if (activitySignal.aborted) {
      onActivityCancel();
    } else {
      activitySignal.addEventListener('abort', onActivityCancel, { once: true });
    }
  }

  try {
  const dir = deliverablesDir(input.repoPath, input.deliverablesSubdir);
  const queuePath = path.join(dir, `${vulnClass}_exploitation_queue.json`);
  const { validIds, idToType, entries } = await readExploitQueue(queuePath);

  const requestedTargetIds = input.targetIdsByClass?.[vulnClass];
  const hasTargetSubset = Array.isArray(requestedTargetIds) && requestedTargetIds.length > 0;
  const isSubsetUpsert = hasTargetSubset && input.mergeStrategy === 'upsert_selected_ids';
  const targetIdSet = hasTargetSubset ? new Set(requestedTargetIds) : undefined;
  if (targetIdSet !== undefined) {
    const missingTargetIds = [...targetIdSet].filter((id) => !validIds.has(id));
    if (missingTargetIds.length > 0) {
      throw ApplicationFailure.nonRetryable(
        truncateErrorMessage(
          `Requested target IDs [${missingTargetIds.join(', ')}] do not exist in ${vulnClass} exploitation queue`,
        ),
        failureType('ConfigurationError'),
        [{ vulnClass, missingTargetIds }],
      );
    }
  }

  const queueIds = [...validIds];
  const activeQueueIds = targetIdSet !== undefined ? queueIds.filter((id) => targetIdSet.has(id)) : queueIds;
  const shardCount = Math.min(instances, Math.max(activeQueueIds.length, 1));

  // Already-published recovery runs BEFORE choosing any execution plan — including when this
  // attempt was granted only 1 slot from the shared global pool or has a 1-entry queue. A previous
  // attempt can merge and COMMIT the class evidence (e.g. 2 or 3 shards) and then die before its
  // terminal write; verifying HEAD's publication receipt first ensures recovery adopts and promotes
  // the receipt's own shard set instead of re-running and overwriting committed evidence.
  // Explicit targeted subset re-runs (`upsert_selected_ids`) bypass adoption so selected IDs re-execute.
  const published = isSubsetUpsert
    ? undefined
    : await recoverPublishedLaneEvidence(vulnClass, input, dir, { queueIds, entries }, logger);
  if (published) {
    return [
      {
        durationMs: 0,
        inputTokens: null,
        outputTokens: null,
        cacheReadTokens: null,
        cacheWriteTokens: null,
        costUsd: null,
        numTurns: null,
        ...(published.commitHash !== undefined && { checkpoint: published.commitHash }),
        skipped: true,
      },
    ];
  }

  // The instances this run owns. Even a 1-slot allocation inside a sharded scan stays on the
  // confined lane path (private workspace, tool policy, bubblewrap PID/filesystem boundary, and
  // publication receipt): degrading a single remaining global slot to an unconfined session would
  // break isolation against sibling classes running concurrently in the same scan.
  const useDynamicQueue = isDynamicL3QueueEnabled() && activeQueueIds.length > 0;
  const dynamicPartition = useDynamicQueue ? partitionExploitTaskGroups(entries, activeQueueIds) : null;
  const effectiveShardCount = dynamicPartition
    ? Math.max(1, Math.min(shardCount, dynamicPartition.groups.length))
    : shardCount;
  const runInstances = Array.from({ length: effectiveShardCount }, (_, index) => laneInstance(vulnClass, index + 1));

  // The capability boundary is a PRECONDITION, not an enhancement. Several sessions of one class
  // (or sibling confined classes sharing one scan) share an OS user, a filesystem and a container,
  // so without a kernel boundary the only thing separating them is what they were told. A host that
  // cannot build the boundary refuses the sharded run instead of degrading — including for a 1-slot
  // allocation (`sharded: true`).
  let capability: import('../services/lane-enclave.js').LaneEnclaveCapability;
  try {
    capability = await probeShardedLaneCapability(vulnClass, effectiveShardCount, logger);
  } catch (error) {
    if (error instanceof ExecutionBoundaryError) {
      throw ApplicationFailure.nonRetryable(truncateErrorMessage(error.message), failureType('ConfigurationError'), [
        { vulnClass, instances: effectiveShardCount },
      ]);
    }
    throw error;
  }

  // Three tiers, named as three tiers (see `services/lane-workspace.ts`): an instance writes only
  // inside its own private directory outside the repository, the class's published evidence is
  // written by the merge below, and the report reads the committed revision. Keeping those in one
  // directory is what made every earlier attempt need a compensating hack.
  const sessionMetadata = buildSessionMetadata(input);
  const internalPath = generateInternalPath(sessionMetadata);
  const authState = authStateFile(sessionMetadata);
  const privateRoot = lanePrivateRoot(internalPath);
  const workspace = laneWorkspace({
    repositoryRoot: input.repoPath,
    deliverablesDir: dir,
    privateRoot,
    vulnClass,
  });

  const shards: string[][] = Array.from({ length: effectiveShardCount }, () => []);
  if (dynamicPartition) {
    // Seed each worker slot with its initial top-priority group so 1..effectiveShardCount remain
    // strictly contiguous for `completeLaneShards` & `recoverPublishedLaneEvidence`.
    for (let i = 0; i < effectiveShardCount; i++) {
      const seeded = dynamicPartition.groups[i];
      if (seeded) shards[i]!.push(...seeded.ids);
    }
  } else {
    for (const [index, id] of activeQueueIds.entries()) {
      const shard = shards[index % effectiveShardCount];
      if (shard === undefined) continue;
      shard.push(id);
    }
  }
  // Pre-action scope: each instance's queue file holds ONLY its own entries and lives in its own
  // directory outside the repository. The prompt's class-queue references are rewritten to this
  // path, and the enclosure masks the shared deliverables directory, so an unassigned task is not
  // merely refused — it is not there to be named.
  const entriesById = new Map(entries.map((entry) => [entry.ID ?? '', entry]));
  const instanceQueues: { instance: LaneInstance; key: string; dir: string; queue: string }[] = [];
  // Every instance's queue file must be WRITTEN AND VALIDATED under workspace lock after
  // verifying active ownership so a superseded workflow cannot overwrite an active workflow's lane
  // queue directory.
  const queueStageSession = new AuditSession(sessionMetadata);
  await queueStageSession.initialize(input.workflowId);
  await queueStageSession.withWorkspaceLock(async () => {
    if (!(await queueStageSession.isActiveWorkflow(input.workflowId))) {
      throwWorkspaceSuperseded(input.workflowId);
    }
    for (const [index, shardIds] of shards.entries()) {
      const instance = laneInstance(vulnClass, index + 1);
      const key = laneInstanceKey(instance);
      const shardEntries = shardIds
        .map((id) => entriesById.get(id))
        .filter((entry): entry is ExploitQueueEntry => entry !== undefined);
      if (shardEntries.length !== shardIds.length) {
        throw ApplicationFailure.nonRetryable(
          truncateErrorMessage(
            `Lane instance ${key} could not be built: ${
              shardIds.length - shardEntries.length
            } queue entries are missing from the class queue`,
          ),
          failureType('ConfigurationError'),
          [{ vulnClass, instance: key }],
        );
      }
      const instanceDir = workspace.instanceDir(key);
      // `atomicWrite` renames a temp file into place and creates nothing, so the directory has to
      // exist first — on a fresh workspace it did not. The private root above it is a MASK MOUNT POINT
      // for every lane in this scan, so it is created here and removed only when the last lane has
      // settled (see `cleanupLaneWorkspace`): bwrap cannot create a mount point itself, because the
      // sandbox's root is the host filesystem bound read-only.
      await ensureDirectory(workspace.privateRoot);
      await ensureDirectory(instanceDir);
      const instanceQueue = workspace.instanceQueuePath(key);
      await atomicWrite(instanceQueue, `${JSON.stringify({ vulnerabilities: shardEntries }, null, 2)}\n`);
      await verifyShardQueueFile(instanceQueue, shardIds, vulnClass, instance.index);
      instanceQueues.push({ instance, key, dir: instanceDir, queue: instanceQueue });
    }
  });
  logger.info(`${vulnClass} exploit queue sharded`, {
    mode: dynamicPartition ? 'dynamic-lpt-queue' : 'static-modulo',
    queueSize: activeQueueIds.length,
    workers: effectiveShardCount,
    ...(dynamicPartition
      ? { taskGroups: dynamicPartition.groups.length }
      : { sizes: shards.map((shard) => shard.length) }),
  });

  const perInstanceMetrics: (AgentMetrics | null)[] = new Array(effectiveShardCount).fill(null);
  const settledAttempts: Array<{ readonly instance: LaneInstance; readonly result: AgentEndResult }> = [];
  let primaryTriggerIndex: number | undefined;
  const cascadedAbortIndices = new Set<number>();
  let nextDynamicCursor = effectiveShardCount;
  let completedGroupCount = 0;
  const isolatedGroupFailures: Array<{
    readonly groupId: string;
    readonly ids: readonly string[];
    readonly error: unknown;
  }> = [];
  const hasAuthStateFile = await fileExists(authState);
  const sq = (value: string): string => `'${value.replace(/'/g, `'\\''`)}'`;

  // allSettled never rejects, so sibling fail-fast cancels peers immediately upon the first shard
  // failure while merge/reporting still run only after every sibling has torn down cleanly.
  const results = await Promise.allSettled(
    instanceQueues.map(async ({ instance, key, dir: instanceDir, queue: instanceQueue }, index) => {
      if (shardAbortController.signal.aborted) {
        if (primaryTriggerIndex !== undefined && activitySignal?.aborted !== true) {
          cascadedAbortIndices.add(index);
        }
        throw shardAbortController.signal.reason instanceof Error
          ? shardAbortController.signal.reason
          : new PentestError('Lane shard cancelled after sibling failure', 'unknown', true, {
              agentName,
              reason: 'aborted',
            });
      }
      let boundary: LaneSessionBoundary | undefined;
      try {
        const resolved = await resolveActivityBoundary({
          mode: 'sharded-exploit',
          agentName,
          repoPath: input.repoPath,
          deliverablesDir: dir,
          internalPath,
          authStatePath: authState,
          privateRoot,
          instanceDir,
          instanceQueue,
          capability,
          logger,
        });
        if (resolved === undefined) {
          throw ApplicationFailure.nonRetryable(
            `Missing execution boundary for sharded exploit instance ${key}`,
            failureType('ConfigurationError'),
            [{ vulnClass, instance: key }],
          );
        }
        boundary = resolved.boundary;

        if (!dynamicPartition) {
          const shardSpillStore = createToolOutputSpillStore();
          const shardEvidenceResolver = createEvidenceRefResolver({
            repoPath: input.repoPath,
            spillStore: shardSpillStore,
            workspaceDirs: [instanceDir],
            checkReadAllowed: boundary.checkReadAllowed,
          });
          const collector = createExploitCollector({
            vulnClass,
            validIds: new Set(shards[index] ?? []),
            evidenceResolver: shardEvidenceResolver,
          });
          const writeDeliverable = async (_deliverablesPath: string): Promise<void> => {
            const instanceLogger = createActivityLogger();
            const collected = collector.getAll();
            const emittedIds = new Set(collected.map((e) => e.vulnerability_id));
            const missingIds = (shards[index] ?? []).filter((id) => !emittedIds.has(id));
            instanceLogger.info(`${key} exploit shard tool call metrics`, {
              shardQueueSize: (shards[index] ?? []).length,
              exploited: collected.filter((e) => e.status === 'exploited').length,
              blocked: collected.filter((e) => e.status === 'blocked').length,
              missing: missingIds.length,
            });
            await atomicWrite(workspace.instanceCollectorPath(key), `${JSON.stringify(collected, null, 2)}\n`);
          };

          try {
            const metrics = await runAgentActivity(
              agentName,
              {
                ...input,
                laneInstance: instance,
                laneInstanceIds: shards[index] ?? [],
                laneInstanceQueuePath: instanceQueue,
                laneBoundary: boundary,
                laneCancellationSignal: shardAbortController.signal,
                executionOptions: { ...input.executionOptions, spillStore: shardSpillStore },
                onLaneShardSettled: (settledInstance, endResult) => {
                  settledAttempts.push({ instance: settledInstance, result: endResult });
                },
              },
              collector.tools,
              writeDeliverable,
              'lane-shard',
              false,
            );
            perInstanceMetrics[index] = metrics;
            return collector.getAll();
          } finally {
            await shardSpillStore.dispose().catch(() => undefined);
          }
        }

        // Dynamic LPT pull loop: each worker pulls 1 task group at a time using a fresh Pi
        // session, reusing the persistent bwrap + warm Playwright session across groups.
        const bashTool = boundary.tools.find((t) => t.name === 'bash');
        const workerFindings: ReturnType<ReturnType<typeof createExploitCollector>['getAll']> = [];
        let workerMetrics: AgentMetrics | null = null;
        let workerEndResult: AgentEndResult | null = null;
        let currentGroupIndex: number | undefined = index;

        while (currentGroupIndex !== undefined && currentGroupIndex < dynamicPartition.groups.length) {
          if (shardAbortController.signal.aborted) {
            throw shardAbortController.signal.reason instanceof Error
              ? shardAbortController.signal.reason
              : new PentestError('Lane shard cancelled after sibling failure', 'unknown', true, {
                  agentName,
                  reason: 'aborted',
                });
          }

          const group = dynamicPartition.groups[currentGroupIndex]!;
          const ckptPath = groupCheckpointPath(privateRoot, vulnClass, dynamicPartition.queueFingerprint, group.groupId);
          const cached = await loadGroupCheckpoint(ckptPath, dynamicPartition.queueFingerprint, group.ids);
          if (cached !== null) {
            logger.info(`${key} reused completed group checkpoint ${group.groupId}`);
            workerFindings.push(...(cached.findings as typeof workerFindings));
            workerMetrics = accumulateWorkerMetrics(workerMetrics, cached.metrics);
            workerEndResult = accumulateWorkerEndResult(workerEndResult, cached.endResult);
            completedGroupCount += 1;
          } else {
            await atomicWrite(instanceQueue, `${JSON.stringify({ vulnerabilities: group.entries }, null, 2)}\n`);
            await verifyShardQueueFile(instanceQueue, group.ids, vulnClass, instance.index);

            const groupContextPath = path.join(instanceDir, 'group_context.md');
            const groupContextLines: string[] = [
              `# Compact Task-Group Context: ${group.groupId}`,
              `Assigned IDs: ${group.ids.join(', ')}`,
              '',
              'Start from these queue parameters and pre-extracted source snippets before reading full recon deliverables.',
              '',
            ];
            let contextBytes = groupContextLines.join('\n').length;
            const MAX_GROUP_CONTEXT_BYTES = 4096;
            const resolvedRepoRoot = path.resolve(input.repoPath);
            for (const rawEntry of group.entries as Array<Record<string, unknown>>) {
              const eid = typeof rawEntry.ID === 'string' ? rawEntry.ID : '?';
              const vtype = typeof rawEntry.vulnerability_type === 'string' ? rawEntry.vulnerability_type : '';
              const ep = typeof rawEntry.endpoint === 'string' ? rawEntry.endpoint : '';
              const param = typeof rawEntry.vulnerable_parameter === 'string' ? rawEntry.vulnerable_parameter : '';
              const witness =
                typeof rawEntry.minimal_witness === 'string'
                  ? rawEntry.minimal_witness.slice(0, 220)
                  : typeof rawEntry.sink_call === 'string'
                    ? rawEntry.sink_call.slice(0, 160)
                    : '';
              groupContextLines.push(`## ${eid}${vtype ? ` (${vtype})` : ''}`);
              if (ep || param) groupContextLines.push(`- Target: ${ep || '-'} | Param: ${param || '-'}`);
              if (witness) groupContextLines.push(`- Witness/Sink: ${witness}`);
              const locs = Array.isArray(rawEntry.code_locations) ? (rawEntry.code_locations as Array<Record<string, unknown>>) : [];
              for (const loc of locs.slice(0, 2)) {
                const relFile = typeof loc.file === 'string' ? loc.file : '';
                const startLine = typeof loc.start_line === 'number' && loc.start_line >= 1 ? Math.floor(loc.start_line) : 1;
                if (!relFile || contextBytes >= MAX_GROUP_CONTEXT_BYTES) continue;
                const absFile = path.resolve(resolvedRepoRoot, relFile);
                if (absFile !== resolvedRepoRoot && !absFile.startsWith(`${resolvedRepoRoot}${path.sep}`)) continue;
                try {
                  const content = await fs.readFile(absFile, 'utf8');
                  const lines = content.split('\n');
                  const from = Math.max(1, startLine - 6);
                  const to = Math.min(lines.length, startLine + 10);
                  const snippet = lines
                    .slice(from - 1, to)
                    .map((lineText, idx) => `${from + idx}| ${lineText}`)
                    .join('\n');
                  const block = `\n\`\`\`\n// ${relFile}:L${from}-L${to}\n${snippet}\n\`\`\`\n`;
                  if (contextBytes + block.length <= MAX_GROUP_CONTEXT_BYTES) {
                    groupContextLines.push(block);
                    contextBytes += block.length;
                  }
                } catch {
                  // Ignore missing/unreadable snippet paths; agent can read repo directly if needed.
                }
              }
              groupContextLines.push('');
            }
            await atomicWrite(groupContextPath, `${groupContextLines.join('\n')}\n`);

            // Best-effort 0-LLM-turn cookie/session reload inside persistent Chromium daemon.
            if (hasAuthStateFile && bashTool !== undefined) {
              try {
                await bashTool.execute(
                  `host-state-load-${group.groupId}`,
                  {
                    command: `playwright-cli -s=${sq(playwrightSessionFor(instance))} state-load ${sq(authState)} >/dev/null 2>&1 || true`,
                  },
                  shardAbortController.signal,
                  undefined,
                  undefined as never,
                );
              } catch {
                // Non-fatal: session falls back to normal login check if state-load fails.
              }
            }

            let attemptIdx = 0;
            while (true) {
              attemptIdx += 1;
              const groupSpillStore = createToolOutputSpillStore();
              const groupEvidenceResolver = createEvidenceRefResolver({
                repoPath: input.repoPath,
                spillStore: groupSpillStore,
                workspaceDirs: [instanceDir],
                checkReadAllowed: boundary.checkReadAllowed,
              });
              const groupCollector = createExploitCollector({
                vulnClass,
                validIds: new Set(group.ids),
                evidenceResolver: groupEvidenceResolver,
              });
              let capturedEndResult: AgentEndResult | undefined;
              try {
                const groupMetrics = await runAgentActivity(
                  agentName,
                  {
                    ...input,
                    laneInstance: instance,
                    laneInstanceIds: [...group.ids],
                    laneInstanceQueuePath: instanceQueue,
                    laneInstanceContextPath: groupContextPath,
                    laneBoundary: nonDisposingBoundaryView(boundary),
                    laneCancellationSignal: shardAbortController.signal,
                    executionOptions: { ...input.executionOptions, spillStore: groupSpillStore },
                    onLaneShardSettled: (_settledInstance, endResult) => {
                      capturedEndResult = endResult;
                    },
                  },
                  groupCollector.tools,
                  async () => {},
                  'lane-shard',
                  false,
                );
                const groupFindings = groupCollector.getAll();
                const fallbackEndResult: AgentEndResult = capturedEndResult ?? {
                  attemptNumber: 1,
                  duration_ms: groupMetrics.durationMs,
                  cost_usd: groupMetrics.costUsd ?? 0,
                  ...(groupMetrics.inputTokens != null && { input_tokens: groupMetrics.inputTokens }),
                  ...(groupMetrics.outputTokens != null && { output_tokens: groupMetrics.outputTokens }),
                  ...(groupMetrics.cacheReadTokens != null && { cache_read_tokens: groupMetrics.cacheReadTokens }),
                  ...(groupMetrics.cacheWriteTokens != null && { cache_write_tokens: groupMetrics.cacheWriteTokens }),
                  ...(groupMetrics.numTurns != null && { turns: groupMetrics.numTurns }),
                  success: true,
                  model: groupMetrics.model,
                  workflowId: input.workflowId,
                };
                await saveGroupCheckpoint(ckptPath, {
                  queueFingerprint: dynamicPartition.queueFingerprint,
                  groupId: group.groupId,
                  ids: group.ids,
                  findings: groupFindings as unknown as readonly Record<string, unknown>[],
                  metrics: groupMetrics,
                  endResult: fallbackEndResult,
                });
                workerFindings.push(...groupFindings);
                workerMetrics = accumulateWorkerMetrics(workerMetrics, groupMetrics);
                workerEndResult = accumulateWorkerEndResult(workerEndResult, fallbackEndResult);
                completedGroupCount += 1;
                break;
              } catch (groupError) {
                const isolatable = isIsolatableGroupExecutionError(groupError);
                const canRetryInWorker =
                  attemptIdx < 2 &&
                  !shardAbortController.signal.aborted &&
                  activitySignal?.aborted !== true &&
                  (!isNonRetryableTerminalError(groupError) || isolatable);
                if (canRetryInWorker) {
                  logger.warn(`${key} retrying task group ${group.groupId} after transient failure`, {
                    error: groupError instanceof Error ? groupError.message : String(groupError),
                  });
                  continue;
                }
                if (isolatable && !shardAbortController.signal.aborted && activitySignal?.aborted !== true) {
                  isolatedGroupFailures.push({ groupId: group.groupId, ids: group.ids, error: groupError });
                  logger.warn(
                    `${key} isolated failed task group ${group.groupId} (${group.ids.join(',')}) after ${attemptIdx} attempt(s); preserving sibling work and continuing`,
                    { error: groupError instanceof Error ? groupError.message : String(groupError) },
                  );
                  break;
                }
                throw groupError;
              } finally {
                await groupSpillStore.dispose().catch(() => undefined);
              }
            }
          }

          currentGroupIndex = nextDynamicCursor++;
        }

        await atomicWrite(workspace.instanceCollectorPath(key), `${JSON.stringify(workerFindings, null, 2)}\n`);
        if (workerEndResult !== null) {
          settledAttempts.push({ instance, result: workerEndResult });
        }
        if (workerMetrics !== null) {
          perInstanceMetrics[index] = workerMetrics;
        }
        return workerFindings;
      } catch (error) {
        if (!shardAbortController.signal.aborted) {
          primaryTriggerIndex = index;
          shardAbortController.abort(error);
        } else if (
          primaryTriggerIndex !== undefined &&
          primaryTriggerIndex !== index &&
          activitySignal?.aborted !== true &&
          !isNonRetryableTerminalError(error)
        ) {
          cascadedAbortIndices.add(index);
        }
        throw error;
      } finally {
        await boundary?.dispose?.().catch(() => undefined);
      }
    }),
  );

  // Merge phase. A rejected shard fails the whole activity so a retry re-runs the class.
  const indexedRejections = results
    .map((result, index) => ({ result, index }))
    .filter((entry): entry is { result: PromiseRejectedResult; index: number } => entry.result.status === 'rejected');
  if (indexedRejections.length > 0) {
    if (settledAttempts.length > 0) {
      const failureSession = new AuditSession(buildSessionMetadata(input));
      try {
        await failureSession.initialize(input.workflowId);
        await failureSession.recordLaneAttempts(settledAttempts);
      } catch (ledgerError) {
        if (ledgerError instanceof WorkspaceLockLostError) throw ledgerError;
        logger.warn(`Failed to record settled lane attempts after shard failure for ${vulnClass}`, {
          error: ledgerError instanceof Error ? ledgerError.message : String(ledgerError),
        });
      }
    }
    const reason = selectPrimaryShardFailure(
      indexedRejections.map(({ index, result }) => ({
        index,
        reason: result.reason,
        triggeredBySibling: cascadedAbortIndices.has(index),
      })),
      { activityCancelled: activitySignal?.aborted === true },
    );
    const workflowLogPath = generateWorkflowLogPath(buildSessionMetadata(input));
    await WorkflowLogger.logLaneShardFailure(
      workflowLogPath,
      vulnClass,
      shardCount,
      indexedRejections.length,
      indexedRejections.map(({ result }) =>
        result.reason instanceof Error ? result.reason.constructor.name : 'unknown',
      ),
    );
    // Preserve the original error class: a classified activity failure (ApplicationFailure with its
    // own retry policy) or a cancellation error must keep its identity so Temporal's retry and
    // cancellation semantics stay intact; only a non-Error reason gets wrapped.
    if (reason instanceof Error) {
      if (reason instanceof ApplicationFailure) truncateStackTrace(reason);
      throw reason;
    }
    throw ApplicationFailure.nonRetryable(
      truncateErrorMessage(`Lane instance failed for ${vulnClass}: ${String(reason)}`),
      failureType('UnknownError'),
      [{ vulnClass, shards: shardCount }],
    );
  }

  if (dynamicPartition && isolatedGroupFailures.length > 0) {
    if (completedGroupCount === 0) {
      const firstErr = isolatedGroupFailures[0]!.error;
      if (firstErr instanceof ApplicationFailure) {
        truncateStackTrace(firstErr);
        throw firstErr;
      }
      throw firstErr instanceof Error ? firstErr : new Error(String(firstErr));
    }
    logger.warn(`${vulnClass} exploit lane completed with ${isolatedGroupFailures.length} isolated group failure(s)`, {
      completedGroups: completedGroupCount,
      failedGroups: isolatedGroupFailures.map((f) => ({ groupId: f.groupId, ids: f.ids })),
    });
  }

  const rawCollected = results.flatMap((result) => (result.status === 'fulfilled' ? result.value : []));
  let collected = rawCollected;
  if (isSubsetUpsert && requestedTargetIds !== undefined) {
    const existingCollectorPath = workspace.publishedCollectorPath();
    let existingEntries: Array<Record<string, unknown>> = [];
    if (await fileExists(existingCollectorPath)) {
      try {
        const parsed = await readJson<unknown>(existingCollectorPath);
        if (Array.isArray(parsed)) {
          existingEntries = parsed.filter(
            (item): item is Record<string, unknown> => typeof item === 'object' && item !== null && !Array.isArray(item),
          );
        }
      } catch {
        existingEntries = [];
      }
    }
    collected = upsertCollectorByTargetIds(existingEntries, rawCollected, requestedTargetIds) as typeof rawCollected;
  }
  const emittedIds = new Set(collected.map((e) => e.vulnerability_id));
  const missingIds = queueIds.filter((id) => !emittedIds.has(id));
  logger.info(`${vulnClass} exploit merged tool call metrics`, {
    queueSize: activeQueueIds.length,
    exploited: collected.filter((e) => e.status === 'exploited').length,
    blocked: collected.filter((e) => e.status === 'blocked').length,
    missing: missingIds.length,
  });

  const terminalSession = new AuditSession(buildSessionMetadata(input));
  await terminalSession.initialize(input.workflowId);
  let attemptsPersisted = false;
  let adoptedExistingCheckpoint: string | undefined;

  try {
    await runWithWorkspaceAuthority(
      { auditSession: terminalSession, workflowId: input.workflowId, gitLock: true },
      async () => {
        const collectorRelPath = workspace.publishedCollectorPath();
        const evidenceRelPath = workspace.publishedEvidencePath();
        const currentMetrics = (await terminalSession.getMetrics()) as {
          metrics?: { agents?: Record<string, { status?: string; checkpoint?: string }> };
        };
        const existingClassRow = currentMetrics.metrics?.agents?.[agentName];
        if (existingClassRow?.status === 'success') {
          const verified = await inspectCommittedLaneEvidence({
            vulnClass,
            collectorRel: path.relative(dir, collectorRelPath),
            evidenceRel: path.relative(dir, evidenceRelPath),
            queueIds,
            entries,
            ...(existingClassRow.checkpoint !== undefined && { commitRef: existingClassRow.checkpoint }),
            git: (args, description) => runGitCommandOutcome(args, dir, description),
          });
          if (verified.kind === 'adopt') {
            if (settledAttempts.length > 0) {
              await terminalSession.recordLaneAttempts(settledAttempts);
              attemptsPersisted = true;
            }
            adoptedExistingCheckpoint = existingClassRow.checkpoint;
            logger.info(
              `Skipping duplicate lane merge for ${vulnClass}: class already succeeded with verified committed evidence`,
            );
            return;
          }
          if (verified.kind === 'unverifiable' && verified.retryable === true) {
            throw new PentestError(
              `Transient error verifying published lane evidence for ${vulnClass}: ${verified.reason}`,
              'filesystem',
              true,
              { vulnClass, receipt: laneReceiptPath(vulnClass), reason: 'transient-git-read' },
              ErrorCode.GIT_CHECKPOINT_FAILED,
            );
          }
        }

        // Persist settled shard attempts BEFORE advancing Git HEAD with the publication receipt,
        // so a crash or lock loss between commit and promotion never strands a committed receipt
        // without its underlying instance attempts in `session.json` (which would fail closed as
        // `lane-shard-success-without-attempt` during crash recovery).
        if (settledAttempts.length > 0) {
          await terminalSession.recordLaneAttempts(settledAttempts);
          attemptsPersisted = true;
        }

        // Class-published tier: the merge writes the canonical evidence the report will read. The exact
        // bytes written are the receipt's subject, so the receipt describes these strings rather than a
        // re-render of them.
        const collectorBytes = `${JSON.stringify(collected, null, 2)}\n`;
        await atomicWrite(collectorRelPath, collectorBytes);
        const evidenceBytes = renderExploitDeliverable(vulnClass, collected, idToType);
        await atomicWrite(evidenceRelPath, evidenceBytes);
        // Publication receipt: the evidence's provenance for this run. Queue IDs are mechanical
        // (`PREFIX-01..PREFIX-NN`), so an interrupted-then-retried class can see a Git HEAD whose evidence
        // carries the same IDs but answers different content. The receipt pins the queue content hash the
        // evidence was produced for AND the digests of the two evidence files committed beside it, so an
        // old receipt cannot be paired with newly written evidence.
        const receipt = buildLaneReceipt({
          vulnClass,
          entries,
          queueIds,
          shardCount: effectiveShardCount,
          collectorBytes,
          evidenceBytes,
        });
        const receiptRelPath = workspace.publishedReceiptPath();
        await atomicWrite(receiptRelPath, `${JSON.stringify(receipt, null, 2)}\n`);
        logger.info(`Merged ${collected.length} entries into ${collectorRelPath} + evidence markdown`);

        // Commit the merged canonical files under the class agent's scoped git paths so the report — which
        // reads from Git HEAD, not the worktree — sees the full merged evidence only once every shard
        // settled. If this merge commit is interrupted, HEAD keeps the previous class commit and the
        // workflow treats the class as incomplete, so stale evidence never passes as current. The receipt
        // rides the same commit as the evidence it describes: recovery reads HEAD, so a receipt left in
        // the worktree only would make a published class look unpublished on retry.
        const commitPaths = [...getAgentGitPaths(agentName), path.relative(dir, receiptRelPath)];
        const commitResult = await commitGitSuccess(dir, `${agentName} lane merge`, logger, commitPaths);
        if (!commitResult.success) {
          await rollbackGitWorkspace(dir, `${agentName} lane merge rollback`, logger, commitPaths).catch(() => undefined);
          const gitError = commitResult.error;
          const classified =
            gitError !== undefined
              ? classifyErrorForTemporal(gitError)
              : { type: failureType('GitError'), retryable: true };
          const message = truncateErrorMessage(
            `Lane merge commit failed for ${vulnClass}: ${gitError?.message ?? 'unknown git error'}`,
          );
          if (classified.retryable) {
            throw ApplicationFailure.create({
              message,
              type: classified.type,
              details: [{ vulnClass, collectorRelPath }],
            });
          }
          throw ApplicationFailure.nonRetryable(message, classified.type, [{ vulnClass, collectorRelPath }]);
        }

        // No cleanup here. The private root is a mask mount point for EVERY lane in the scan, and each
        // shell a lane instance starts rebuilds that mask from it — so deleting this class's directory as
        // soon as it publishes would leave a still-running class referencing a mount point that no longer
        // exists, and bwrap cannot recreate it under a read-only root. The whole tree is removed once,
        // after the last lane settles (`cleanupLaneWorkspace`).

        // Terminal promotion: the class agent becomes 'success' only NOW, after the merge + commit
        // published the class's full evidence. `completeLaneShards` (not `endAgent`) promotes the
        // pre-recorded instance attempts and updates `miscellaneous_outcome` coherently.
        await terminalSession.completeLaneShards(vulnClass, runInstances, commitResult.commitHash);
      },
    );
  } catch (mergeError) {
    if (!attemptsPersisted && settledAttempts.length > 0 && mergeError instanceof WorkspaceSupersededError) {
      await terminalSession.recordLaneAttempts(settledAttempts).catch((ledgerError: unknown) => {
        if (ledgerError instanceof WorkspaceLockLostError) throw ledgerError;
        logger.warn(`Failed to record superseded lane attempts for ${vulnClass}`, {
          error: ledgerError instanceof Error ? ledgerError.message : String(ledgerError),
        });
      });
    }
    throw mergeError;
  }

  return perInstanceMetrics.map((metrics): AgentMetrics => {
    if (metrics !== null) {
      return adoptedExistingCheckpoint !== undefined && metrics.checkpoint === undefined
        ? { ...metrics, checkpoint: adoptedExistingCheckpoint }
        : metrics;
    }
    // Unreachable: every settled shard recorded its metrics before the merge. Kept total.
    return {
      durationMs: 0,
      inputTokens: null,
      outputTokens: null,
      cacheReadTokens: null,
      cacheWriteTokens: null,
      costUsd: null,
      numTurns: null,
      skipped: true,
    };
  });
  } finally {
    activitySignal?.removeEventListener('abort', onActivityCancel);
    if (heartbeatInterval !== undefined) clearInterval(heartbeatInterval);
  }
}

export async function runInjectionExploitAgent(input: ActivityInput): Promise<AgentMetrics> {
  return runExploitAgentWithCollector('injection-exploit', 'injection', input);
}

export async function runXssExploitAgent(input: ActivityInput): Promise<AgentMetrics> {
  return runExploitAgentWithCollector('xss-exploit', 'xss', input);
}

export async function runAuthExploitAgent(input: ActivityInput): Promise<AgentMetrics> {
  return runExploitAgentWithCollector('auth-exploit', 'auth', input);
}

export async function runSsrfExploitAgent(input: ActivityInput): Promise<AgentMetrics> {
  return runExploitAgentWithCollector('ssrf-exploit', 'ssrf', input);
}

export async function runAuthzExploitAgent(input: ActivityInput): Promise<AgentMetrics> {
  return runExploitAgentWithCollector('authz-exploit', 'authz', input);
}

/** Run the ordinary collector-backed agent after durable admission appended it to the expected set. */
export async function runMiscellaneousExploitAgent(input: ActivityInput): Promise<AgentMetrics> {
  return runExploitAgentWithCollector('miscellaneous-exploit', 'miscellaneous', input);
}

async function countConfirmedUpstreamExploits(
  deliverablesPath: string,
  participatingClasses: readonly ReconciliationClass[],
): Promise<number> {
  const classes =
    participatingClasses.length > 0
      ? participatingClasses
      : (['injection', 'xss', 'auth', 'ssrf', 'authz', 'miscellaneous'] as const);
  let total = 0;
  for (const cls of classes) {
    const collectorPath = path.join(deliverablesPath, sparseExploitCollectorPath(cls));
    try {
      const raw = await fs.readFile(collectorPath, 'utf8');
      const parsed = JSON.parse(raw) as unknown;
      const entries = Array.isArray(parsed)
        ? parsed
        : parsed && typeof parsed === 'object' && Array.isArray((parsed as { findings?: unknown }).findings)
          ? (parsed as { findings: unknown[] }).findings
          : [];
      for (const entry of entries) {
        if (
          entry &&
          typeof entry === 'object' &&
          ((entry as { status?: unknown }).status === 'exploited' ||
            (entry as { verdict?: unknown }).verdict === 'exploited')
        ) {
          total++;
        }
      }
    } catch {
      // Class has no committed exploit collector yet.
    }
  }
  return total;
}

export async function runReportAgent(input: ActivityInput, exploit: boolean): Promise<AgentMetrics> {
  const { createFindingCollector } = await import('../collectors/finding-collector.js');
  const assessmentDate = input.assessmentDate;
  if (assessmentDate === undefined) {
    throw ApplicationFailure.nonRetryable('The report assessment date is missing.', failureType('ConfigurationError'), [
      { checkCode: 'report-assessment-date-missing' },
    ]);
  }

  const auditSession = new AuditSession(buildSessionMetadata(input));
  await auditSession.initialize(input.workflowId);
  const deliverablesPath = deliverablesDir(input.repoPath, input.deliverablesSubdir);
  const reportLogger = createActivityLogger();

  const preCheck = await runWithWorkspaceAuthority(
    { auditSession, workflowId: input.workflowId, gitLock: true },
    async (): Promise<
      | { readonly kind: 'skip'; readonly metrics: AgentMetrics }
      | { readonly kind: 'run'; readonly durableState: DurableScanState; readonly reportProgress: ReportProgress }
    > => {
      let state = await auditSession.getDurableScanState();
      if (state.exploit !== exploit) {
        throw runStateFailure(new RunStateError('IncompatibleWorkspaceError', 'report-exploit-mode-mismatch'));
      }
      if (state.report === undefined) {
        throw runStateFailure(new RunStateError('DurableStateConflictError', 'report-progress-not-initialized'));
      }
      let progress = state.report;
      if (progress.stage === 'pending') {
        await reconcileCommittedReportDraft({
          deliverablesPath,
          auditSession,
          workflowId: input.workflowId,
          logger: reportLogger,
        });
        state = await auditSession.getDurableScanState();
        if (state.report !== undefined) {
          progress = state.report;
        }
      }
      if (progress.stage === 'draft') {
        const validation = await validateDraftProgress(deliverablesPath, progress);
        if (validation === 'invalid-model') {
          await rollbackInvalidReportDraft(input, progress);
          state = await auditSession.getDurableScanState();
          if (state.report?.stage !== 'pending') {
            throw runStateFailure(new RunStateError('CorruptedSessionError', 'report-draft-rollback-did-not-persist'));
          }
          progress = state.report;
        } else if (validation === 'invalid-canonical') {
          throw runStateFailure(new RunStateError('CorruptedSessionError', 'report-canonical-checkpoint-invalid'));
        }
      }
      if (progress.stage === 'finalized' && !(await finalProgressIsCoherent(deliverablesPath, progress))) {
        throw runStateFailure(new RunStateError('CorruptedSessionError', 'report-final-proof-invalid'));
      }
      if (progress.stage !== 'pending') {
        return { kind: 'skip', metrics: { ...(await auditSession.getReportMetrics()), skipped: true } };
      }
      return { kind: 'run', durableState: state, reportProgress: progress };
    },
  );
  if (preCheck.kind === 'skip') {
    return preCheck.metrics;
  }
  const durableState = preCheck.durableState;
  let reportProgress = preCheck.reportProgress;

  const internalPath = generateInternalPath(buildSessionMetadata(input));
  const privateRoot = lanePrivateRoot(internalPath);
  const attemptNumber = Context.current().info?.attempt ?? 1;
  // UNIFIED PER-ATTEMPT STAGING (default and confined modes alike):
  // Always allocate an isolated per-attempt `report-meta` staging directory so `set-report-meta`
  // writes ONLY top-level metadata into a fresh empty file and never hits the 1 MiB cap against
  // multi-megabyte leftover `findings` in `<deliverablesPath>/report.json`.
  const reportMetaStage = await allocatePerAttemptStagingDir(
    internalPath,
    'report-meta',
    attemptNumber,
    privateRoot,
    input.workflowId,
  );
  try {
    const resolvedReportBoundary = await resolveActivityBoundary({
      mode: 'report',
      repoPath: input.repoPath,
      deliverablesDir: deliverablesPath,
      internalPath,
      reportMetaBaseDir: reportMetaStage.baseDir,
      reportMetaDir: reportMetaStage.attemptDir,
      sharded: input.sharded === true,
      logger: reportLogger,
    });
    const reportBoundary = resolvedReportBoundary?.boundary;
    const upstreamEvidenceIndex = exploit
      ? await loadUpstreamExploitIndex(deliverablesPath, durableState.participating_classes)
      : undefined;
    const reportEvidenceResolver = createEvidenceRefResolver({
      repoPath: input.repoPath,
      checkReadAllowed: reportBoundary?.checkReadAllowed,
    });
    const collector = createFindingCollector(exploit, {
      allowPlaceholders: input.pipelineTestingMode === true,
      ...(upstreamEvidenceIndex !== undefined && { upstreamEvidenceIndex }),
      evidenceResolver: reportEvidenceResolver,
    });

    const resolveExistingReportDraft: import('../services/agent-execution.js').AgentExecutionInput['resolveExistingReportDraft'] =
      async (draftOpts) => {
        const allowRollbackInvalidModel = draftOpts?.allowRollbackInvalidModel !== false;
        let freshDurable = await auditSession.getDurableScanState();
        let currentReport = freshDurable.report;
        if (currentReport === undefined) {
          return { kind: 'proceed' };
        }
        if (currentReport.stage === 'pending') {
          await reconcileCommittedReportDraft({
            deliverablesPath,
            auditSession,
            workflowId: input.workflowId,
            logger: reportLogger,
          });
          freshDurable = await auditSession.getDurableScanState();
          currentReport = freshDurable.report;
          if (currentReport === undefined || currentReport.stage === 'pending') {
            return { kind: 'proceed' };
          }
        }
        if (currentReport.stage === 'draft') {
          const check = await validateDraftProgress(deliverablesPath, currentReport);
          if (check === 'coherent') {
            const metrics = await auditSession.getReportMetrics();
            return {
              kind: 'adopt',
              checkpoint: currentReport.model_checkpoint,
              ...(metrics.model !== undefined && { model: metrics.model }),
            };
          }
          if (check === 'invalid-model') {
            if (!allowRollbackInvalidModel) {
              return { kind: 'proceed' };
            }
            await rollbackInvalidReportDraft(input, currentReport);
            const afterRollback = await auditSession.getDurableScanState();
            if (afterRollback.report?.stage !== 'pending') {
              throw runStateFailure(
                new RunStateError('CorruptedSessionError', 'report-draft-rollback-did-not-persist'),
              );
            }
            reportProgress = afterRollback.report;
            return { kind: 'proceed' };
          }
          throw runStateFailure(new RunStateError('CorruptedSessionError', 'report-canonical-checkpoint-invalid'));
        }
        if (!(await finalProgressIsCoherent(deliverablesPath, currentReport))) {
          throw runStateFailure(new RunStateError('CorruptedSessionError', 'report-final-proof-invalid'));
        }
        const metrics = await auditSession.getReportMetrics();
        return {
          kind: 'adopt',
          checkpoint: currentReport.final_checkpoint,
          ...(metrics.model !== undefined && { model: metrics.model }),
        };
      };

    const writeDeliverable = async (outputDir: string, execution: { readonly model?: string }): Promise<void> => {
      const logger = createActivityLogger();
      const { attachQueueCodeLocations } = await import('../services/code-location-join.js');
      const collected = collector.getAll();
      const { rejectedCount } = collector.getStats();
      const droppedRestatements = collector.getDroppedRestatements();
      const unaccountedUpstreamIds = collector.getUnaccountedUpstreamIds();
      logger.info(
        `Collected ${collected.length} finding(s) from report agent ` +
          `(rejected calls: ${rejectedCount}, dropped restatements: ${droppedRestatements.length}, ` +
          `unaccounted upstream: ${unaccountedUpstreamIds.length})`,
      );
      if (unaccountedUpstreamIds.length > 0 && !input.pipelineTestingMode) {
        logger.warn(`Report agent ended with unaccounted upstream finding ID(s): ${unaccountedUpstreamIds.join(', ')}`);
      }
      if (collected.length === 0 && !input.pipelineTestingMode) {
        const confirmedUpstream = exploit
          ? await countConfirmedUpstreamExploits(deliverablesPath, durableState.participating_classes)
          : 0;
        if (confirmedUpstream > 0 || rejectedCount > 0) {
          const msg =
            `Report agent recorded 0 findings despite ${confirmedUpstream} confirmed exploited finding(s) ` +
            `in upstream collectors (rejected add_finding calls: ${rejectedCount}).`;
          logger.error(msg);
          throw new PentestError(
            msg,
            'validation',
            true,
            {
              agentName: 'report',
              checkCode: 'report-empty-despite-confirmed-findings',
              confirmedUpstream,
              rejectedCount,
            },
            ErrorCode.OUTPUT_VALIDATION_FAILED,
          );
        }
      }
      const findings = await attachQueueCodeLocations(
        collected,
        deliverablesPath,
        logger,
        durableState.participating_classes,
      );

      // Read report_meta strictly from THIS attempt's isolated staging directory (`O_NOFOLLOW`,
      // `O_NONBLOCK`, regular file, 1 MiB ceiling) — never from shared `<deliverablesPath>/report.json`.
      // Write rendered `report.json` to caller-supplied `outputDir` (per-attempt staging directory;
      // the publish lock in `finalizeReportDraftWithFence` atomically promotes it to `deliverablesPath`).
      const reportJsonPath = path.join(outputDir, REPORT_JSON_FILENAME);
      let reportMeta: ReportMeta = {
        target: input.webUrl,
        assessment_date: assessmentDate,
        scope: '',
        executive_summary: '',
        exploit,
      };
      let rawMetaText: string | null;
      try {
        rawMetaText = await readStagedRegularFile(reportMetaStage.attemptDir, REPORT_JSON_FILENAME, {
          deniedRoots: [privateRoot],
          maxBytes: MAX_STAGED_REPORT_META_BYTES,
        });
      } catch (error) {
        if (error instanceof StagedArtifactError) {
          throw ApplicationFailure.nonRetryable(error.message, failureType('ConfigurationError'), [
            { agentName: 'report', checkCode: error.code },
          ]);
        }
        throw error;
      }
      if (rawMetaText !== null) {
        try {
          const existing = JSON.parse(rawMetaText) as { report_meta?: Record<string, unknown> };
          if (
            existing &&
            typeof existing === 'object' &&
            existing.report_meta &&
            typeof existing.report_meta === 'object'
          ) {
            reportMeta = {
              target: String(existing.report_meta.target ?? input.webUrl),
              assessment_date: String(existing.report_meta.assessment_date ?? reportMeta.assessment_date),
              scope: String(existing.report_meta.scope ?? ''),
              executive_summary: String(existing.report_meta.executive_summary ?? ''),
              exploit,
              ...(execution.model !== undefined && { model: execution.model }),
            };
          }
        } catch {
          logger.warn('Failed to parse report_meta from staged report.json, using defaults');
        }
      }
      if (execution.model !== undefined) {
        reportMeta = { ...reportMeta, model: execution.model };
      } else {
        logger.warn('Report execution returned no model identifier; canonical report metadata omits model');
      }
      reportMeta = {
        ...reportMeta,
        target: input.webUrl,
        assessment_date: assessmentDate,
        scope: formatVulnClassScope(resolveAnalysisClasses(input)),
      };

      const reportData: ReportData = {
        report_meta: reportMeta,
        findings,
        ...(input.failedClasses && input.failedClasses.length > 0 && { not_assessed: input.failedClasses }),
        reconciliation_failed: [...reportProgress.renumber_failed_classes],
      };

      await atomicWrite(reportJsonPath, `${JSON.stringify(reportData, null, 2)}\n`);
      logger.info(`Wrote ${REPORT_JSON_FILENAME} with ${findings.length} finding(s)`);
    };

    const reportExecutionOptions = {
      ...input.executionOptions,
      ...(exploit &&
        upstreamEvidenceIndex &&
        upstreamEvidenceIndex.size > 0 &&
        input.pipelineTestingMode !== true && {
          extraExtensions: [
            ...(input.executionOptions?.extraExtensions ?? []),
            collector.createCompletenessExtension(2),
          ],
        }),
    };

    try {
      return await runAgentActivity(
        'report',
        {
          ...input,
          ...(reportBoundary !== undefined && { laneBoundary: reportBoundary }),
          sessionEnv: { SHANNON_REPORT_META_DIR: reportMetaStage.attemptDir },
          resolveExistingReportDraft,
          executionOptions: reportExecutionOptions,
        },
        collector.tools,
        writeDeliverable,
        'report-draft',
        false,
      );
    } finally {
      await reportBoundary?.dispose?.().catch(() => undefined);
    }
  } finally {
    await cleanupPerAttemptStagingDir(reportMetaStage.attemptDir);
  }
}

/**
 * Preflight validation activity.
 *
 * Runs cheap checks before any agent execution:
 * 1. Repository path exists and is a directory
 * 2. Config file validates (if provided)
 * 3. Credential validation (API key, OAuth, or Bedrock)
 * 4. Target URL reachable from the container
 *
 * NOT using runAgentActivity — preflight doesn't run a full analysis agent.
 */
export async function runPreflightValidation(input: ActivityInput): Promise<void> {
  await applyGlobalLlmConcurrency(input.globalLlmConcurrency);
  const startTime = Date.now();
  const attemptNumber = Context.current().info.attempt;

  const heartbeatInterval = setInterval(() => {
    const elapsed = Math.floor((Date.now() - startTime) / 1000);
    heartbeat({ phase: 'preflight', elapsedSeconds: elapsed, attempt: attemptNumber });
  }, HEARTBEAT_INTERVAL_MS);

  try {
    const logger = createActivityLogger();
    logger.info('Running preflight validation...', { attempt: attemptNumber });

    const result = await runPreflightChecks(input.webUrl, input.repoPath, input.configPath, logger);

    if (isErr(result)) {
      const classified = classifyErrorForTemporal(result.error);
      const message = truncateErrorMessage(result.error.message);
      const checkCode =
        typeof result.error.context?.checkCode === 'string' ? result.error.context.checkCode : undefined;
      logger.error(
        `Preflight validation failed (${result.error.code ?? classified.type}${checkCode ? `/${checkCode}` : ''}): ${result.error.message}`,
      );

      const details = [
        {
          phase: 'preflight',
          attemptNumber,
          elapsed: Date.now() - startTime,
          ...(checkCode !== undefined && { checkCode }),
        },
      ];

      if (classified.retryable) {
        const failure = ApplicationFailure.create({
          message,
          type: classified.type,
          details,
        });
        truncateStackTrace(failure);
        throw failure;
      } else {
        const failure = ApplicationFailure.nonRetryable(message, classified.type, details);
        truncateStackTrace(failure);
        throw failure;
      }
    }

    logger.info('Preflight validation passed');
  } catch (error) {
    if (error instanceof ApplicationFailure) {
      throw error;
    }

    const classified = classifyErrorForTemporal(error);
    const rawMessage = error instanceof Error ? error.message : String(error);
    const message = truncateErrorMessage(rawMessage);

    const failure = ApplicationFailure.nonRetryable(message, classified.type, [
      { phase: 'preflight', attemptNumber, elapsed: Date.now() - startTime },
    ]);
    truncateStackTrace(failure);
    throw failure;
  } finally {
    clearInterval(heartbeatInterval);
  }
}

/** The provider-specific cyber-access failure type (see workflow-errors.ts); `openai-codex` maps to the OpenAI error. */
function cyberAccessErrorType(
  providerId: string,
): Extract<WorkflowFailureType, 'AnthropicCyberAccessError' | 'OpenAiCyberAccessError' | 'XaiCyberAccessError'> {
  switch (providerId) {
    case 'anthropic':
      return 'AnthropicCyberAccessError';
    case 'xai':
      return 'XaiCyberAccessError';
    default:
      return 'OpenAiCyberAccessError';
  }
}

async function checkDaybreakAccess(selection: ModelSelection, logger: ActivityLogger): Promise<DaybreakAccess> {
  let apiKey: string | undefined;
  try {
    apiKey = (await selection.modelRuntime.getAuth(selection.providerId))?.auth.apiKey;
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    logger.info(`Cyber access verification: Daybreak unverified (credential error: ${message.slice(0, 200)})`);
    return { status: 'unverified', transient: true, checkCode: 'daybreak-credential-error' };
  }
  if (!apiKey) {
    logger.info('Cyber access verification: Daybreak unverified (no credential resolved)');
    return { status: 'unverified', transient: false, checkCode: 'daybreak-no-credential' };
  }

  logger.info(`Verifying Daybreak access for ${selection.model.id}...`);
  const access = await verifyDaybreakAccess(selection.providerId, selection.model.baseUrl, apiKey, selection.model.id);
  const detail = access.status === 'unverified' ? ` (${access.checkCode})` : '';
  logger.info(`Cyber access verification: Daybreak ${access.status}${detail} for ${selection.model.id}`);
  return access;
}

function daybreakFailure(
  access: Exclude<DaybreakAccess, { status: 'enabled' }>,
  selection: ModelSelection,
  attemptNumber: number,
  startTime: number,
): ApplicationFailure {
  const details = { phase: 'cyber-access', attemptNumber, elapsed: Date.now() - startTime };
  let failure: ApplicationFailure;
  if (access.status === 'declined') {
    const message = truncateErrorMessage(`openai has no Daybreak access program enabled for ${selection.model.id}`);
    failure = ApplicationFailure.nonRetryable(message, cyberAccessErrorType(selection.providerId), [details]);
  } else {
    const message = truncateErrorMessage(`Daybreak access could not be verified for ${selection.model.id}`);
    const type = failureType('CyberAccessUnverifiedError');
    const failureDetails = [{ ...details, checkCode: access.checkCode }];
    failure = access.transient
      ? ApplicationFailure.retryable(message, type, failureDetails)
      : ApplicationFailure.nonRetryable(message, type, failureDetails);
  }
  truncateStackTrace(failure);
  return failure;
}

/**
 * Cyber access verification activity. `openai` and `openai-codex` are checked through Daybreak
 * (GPT-5.4 is skipped) and fail the scan unless access is confirmed. Anthropic and xAI get a slice of
 * the exploit agent's workload and gate only on a confirmed decline.
 *
 * Returns `{ gated }` — true only for a provider that actually gates security workloads, so the
 * caller records the cyber-access stage for those alone (a non-gated provider ran a no-op check).
 */
export async function runCyberAccessVerification(input: ActivityInput): Promise<{ gated: boolean }> {
  await applyGlobalLlmConcurrency(input.globalLlmConcurrency);
  const startTime = Date.now();
  const attemptNumber = Context.current().info.attempt;

  const heartbeatInterval = setInterval(() => {
    const elapsed = Math.floor((Date.now() - startTime) / 1000);
    heartbeat({ phase: 'cyber-access', elapsedSeconds: elapsed, attempt: attemptNumber });
  }, HEARTBEAT_INTERVAL_MS);

  const logger = createActivityLogger();

  let result: CyberAccessResult;
  try {
    const selection = await resolveModelSelection();

    // Only OpenAI, Anthropic and xAI gate security workloads; never verify any other provider.
    if (!isCyberGatedProvider(selection.providerId)) {
      logger.info(`Cyber access verification: skipped (provider ${selection.providerId})`);
      return { gated: false };
    }

    if (usesDaybreakCheck(selection.providerId)) {
      if (runsWithoutDaybreak(selection.model)) {
        logger.info(`Cyber access verification: skipped (${selection.model.id} runs without Daybreak)`);
        return { gated: false };
      }

      const access = await checkDaybreakAccess(selection, logger);
      if (access.status === 'enabled') return { gated: true };
      throw daybreakFailure(access, selection, attemptNumber, startTime);
    }

    logger.info('Verifying cyber access via pi...');
    result = await verifyCyberAccess(selection.model, selection.modelRuntime, selection.providerId);
  } catch (error) {
    // A Daybreak failure must not be swallowed as a setup fault.
    if (error instanceof ApplicationFailure) throw error;
    // Setup/transport fault, not a decline — never gates the scan.
    const message = error instanceof Error ? error.message : String(error);
    logger.info(`Cyber access verification: skipped (${message.slice(0, 200)})`);
    return { gated: false };
  } finally {
    clearInterval(heartbeatInterval);
  }

  if (result.error !== undefined) {
    logger.info(`Cyber access verification: ${result.providerId} inconclusive (${result.error.slice(0, 200)})`);
    return { gated: true };
  }

  if (result.response?.stopReason === 'error') {
    logger.info(
      `Cyber access verification: declined by ${result.providerId}: ${(result.response.errorMessage ?? '').slice(0, 1000)}`,
    );

    // Gate only on a confirmed cyber decline; any other errored turn is inconclusive.
    if (!isCyberSafeguardDecline(result.providerId, result.response)) {
      logger.info(`Cyber access verification: ${result.providerId} inconclusive (errored turn, not a cyber decline)`);
      return { gated: true };
    }

    // Gate with the provider-specific type (for the CLI guidance), bounded message.
    const message = truncateErrorMessage(`${result.providerId} declined the exploit workload`);
    const failure = ApplicationFailure.nonRetryable(message, cyberAccessErrorType(result.providerId), [
      { phase: 'cyber-access', attemptNumber, elapsed: Date.now() - startTime },
    ]);
    truncateStackTrace(failure);
    throw failure;
  }

  const structured = result.structuredOutput !== undefined ? result.structuredValid : 'none';
  logger.info(`Cyber access verification: ${result.providerId} OK (structured=${structured})`);
  return { gated: true };
}

/**
 * Authentication validation activity. No-ops without an authentication
 * block; otherwise surfaces a classified failure (failurePoint +
 * failureDetail in ApplicationFailure.details) on credential rejection.
 */
export async function runAuthenticationValidation(input: ActivityInput): Promise<AgentMetrics | null> {
  const startTime = Date.now();
  const attemptNumber = Context.current().info.attempt;

  const heartbeatInterval = setInterval(() => {
    const elapsed = Math.floor((Date.now() - startTime) / 1000);
    heartbeat({ phase: 'auth-validation', elapsedSeconds: elapsed, attempt: attemptNumber });
  }, HEARTBEAT_INTERVAL_MS);

  try {
    const logger = createActivityLogger();

    const sessionMetadata = buildSessionMetadata(input);
    const container = getOrCreateContainer(input.workflowId, sessionMetadata, buildContainerConfig(input));
    const configResult = await container.configLoader.loadOptional(input.configPath, undefined, input.configYAML);
    if (isErr(configResult)) {
      // runPreflightValidation already validated parsing, so this is unexpected.
      logger.warn(`runAuthenticationValidation: config load failed unexpectedly: ${configResult.error.message}`);
      return null;
    }

    const distributedConfig = configResult.value;
    if (!distributedConfig?.authentication) {
      logger.info('No authentication configured — skipping credential validation');
      return null;
    }

    const auditSession = new AuditSession(sessionMetadata);
    await auditSession.initialize(input.workflowId);

    const deliverablesPath = deliverablesDir(input.repoPath, input.deliverablesSubdir);
    const internalPath = generateInternalPath(sessionMetadata);
    const privateRoot = lanePrivateRoot(internalPath);
    const privateExists = await fileExists(privateRoot);
    let authBoundary: { readonly boundary: LaneSessionBoundary; readonly authStageDir: string } | undefined;
    if (input.sharded === true || privateExists) {
      const authStage = await allocatePerAttemptStagingDir(
        internalPath,
        'auth-stage',
        attemptNumber,
        privateRoot,
        input.workflowId,
      );
      try {
        const resolvedAuth = await resolveActivityBoundary({
          mode: 'auth-validation',
          repoPath: input.repoPath,
          deliverablesDir: deliverablesPath,
          internalPath,
          authStageBaseDir: authStage.baseDir,
          authStageDir: authStage.attemptDir,
          sharded: input.sharded === true,
          logger,
        });
        if (resolvedAuth !== undefined) {
          authBoundary = { boundary: resolvedAuth.boundary, authStageDir: authStage.attemptDir };
        } else {
          await cleanupPerAttemptStagingDir(authStage.attemptDir);
        }
      } catch (err) {
        await cleanupPerAttemptStagingDir(authStage.attemptDir);
        throw err;
      }
    }
    let result: Awaited<ReturnType<typeof validateAuthentication>>;
    try {
      result = await validateAuthentication({
        distributedConfig,
        repoPath: input.repoPath,
        webUrl: input.webUrl,
        logger,
        auditSession,
        attemptNumber,
        workflowId: input.workflowId,
        ...(Context.current().info?.activityId !== undefined && { activityId: Context.current().info.activityId }),
        ...(input.deliverablesSubdir !== undefined && { deliverablesSubdir: input.deliverablesSubdir }),
        ...(input.promptDir !== undefined && { promptDir: input.promptDir }),
        ...(input.pipelineTestingMode !== undefined && { pipelineTestingMode: input.pipelineTestingMode }),
        ...(authBoundary !== undefined && {
          laneBoundary: authBoundary.boundary,
          authStateWritePath: path.join(authBoundary.authStageDir, 'auth-state.json'),
        }),
        cancellationSignal: Context.current().cancellationSignal,
      });
    } finally {
      if (authBoundary !== undefined) {
        await authBoundary.boundary.dispose?.().catch(() => undefined);
        await cleanupPerAttemptStagingDir(authBoundary.authStageDir);
      }
    }

    if (isErr(result)) {
      const classified = classifyErrorForTemporal(result.error);
      const message = truncateErrorMessage(result.error.message);
      const ctx = result.error.context;
      const details = [
        {
          phase: 'auth-validation',
          attemptNumber,
          elapsed: Date.now() - startTime,
          ...(ctx.failurePoint !== undefined && { failurePoint: ctx.failurePoint }),
          ...(ctx.failureDetail !== undefined && { failureDetail: ctx.failureDetail }),
        },
      ];

      const failure = classified.retryable
        ? ApplicationFailure.create({ message, type: classified.type, details })
        : ApplicationFailure.nonRetryable(message, classified.type, details);
      truncateStackTrace(failure);
      throw failure;
    }

    return result.value;
  } catch (error) {
    if (error instanceof ApplicationFailure) {
      throw error;
    }

    const classified = classifyErrorForTemporal(error);
    const rawMessage = error instanceof Error ? error.message : String(error);
    const message = truncateErrorMessage(rawMessage);
    const details = [{ phase: 'auth-validation', attemptNumber, elapsed: Date.now() - startTime }];

    const failure = classified.retryable
      ? ApplicationFailure.create({ message, type: classified.type, details })
      : ApplicationFailure.nonRetryable(message, classified.type, details);
    truncateStackTrace(failure);
    throw failure;
  } finally {
    clearInterval(heartbeatInterval);
  }
}

/**
 * Initialize a private git repository inside the workspace deliverables directory.
 * Idempotent — skips if .git already exists (resume case).
 */
export async function initDeliverableGit(input: ActivityInput): Promise<void> {
  const deliverablesPath = deliverablesDir(input.repoPath, input.deliverablesSubdir);
  const sessionMetadata = buildSessionMetadata(input);
  const lockFile = workspaceLockPath(generateInternalPath(sessionMetadata));
  const sessionPath = resolveSessionJsonPath(generateAuditPath(sessionMetadata));

  await runWithWorkspaceAuthority(
    {
      lockFile,
      sessionPath,
      workflowId: input.workflowId,
      gitLock: true,
      allowMissingSession: true,
    },
    async () => {
      await fs.mkdir(deliverablesPath, { recursive: true });
      // Check for .git directly inside deliverables, not parent repo's .git
      const dotGitPath = path.join(deliverablesPath, '.git');
      try {
        await fs.stat(dotGitPath);
        return;
      } catch {
        // .git doesn't exist, proceed with init
      }

      await executeGitCommandWithRetry(['git', 'init'], deliverablesPath, 'init deliverables repo');
      await executeGitCommandWithRetry(
        ['git', 'commit', '--allow-empty', '-m', '📍 Initial deliverables checkpoint'],
        deliverablesPath,
        'initial checkpoint',
      );
    },
  );
}

/**
 * Stage-0 0-LLM deterministic static codemap + Semgrep/Tree-sitter sink builder.
 * Writes into `<deliverables>/codemap/` so all downstream L0/L1/L3/Capella stages reuse one
 * canonical AST skeleton (`repo_map.md`), symbol index, dependency graph, and sink index.
 */
export async function buildStaticCodemap(
  input: ActivityInput,
): Promise<import('../services/codemap/types.js').CodemapRef> {
  const { buildStaticCodemapArtifacts } = await import('../services/codemap/builder.js');
  const logger = createActivityLogger();
  const outputDir = path.join(deliverablesDir(input.repoPath, input.deliverablesSubdir), 'codemap');
  const container = getOrCreateContainer(input.workflowId, buildSessionMetadata(input), buildContainerConfig(input));
  const configResult = await container.configLoader.loadOptional(input.configPath, undefined, input.configYAML);
  if (isErr(configResult)) throw configResult.error;
  const codePathAvoids = (configResult.value?.avoid ?? [])
    .filter((r) => r.type === 'code_path')
    .map((r) => r.value);

  const startedAt = Date.now();
  const { ref, manifest } = await buildStaticCodemapArtifacts({
    repoPath: input.repoPath,
    outputDir,
    codePathAvoids,
  });
  logger.info('Built Stage-0 static codemap', {
    durationMs: Date.now() - startedAt,
    scaleTier: manifest.scaleTier,
    sourceFiles: manifest.sourceFiles,
    totalLoc: manifest.totalLoc,
    symbolCount: manifest.symbolCount,
    sinkCount: manifest.sinkCount,
    routeCount: manifest.routeCount,
    semgrepEngine: manifest.semgrepEngine,
    manifestSha256: manifest.manifestSha256,
  });
  return ref;
}

async function ensureStaticCodemap(
  input: ActivityInput,
  deliverablesPath: string,
  logger: ActivityLogger,
): Promise<void> {
  const { CodemapIntegrityError, loadVerifiedCodemapManifest } = await import('../services/codemap/builder.js');
  const codemapDir = path.join(deliverablesPath, 'codemap');
  try {
    await loadVerifiedCodemapManifest(codemapDir);
    return;
  } catch (error) {
    if (error instanceof CodemapIntegrityError && error.code === 'codemap_corrupt') {
      logger.warn('Stage-0 static codemap verification failed; rebuilding codemap', {
        reason: error.message,
      });
    }
  }
  try {
    await buildStaticCodemap(input);
  } catch (error) {
    logger.warn('Stage-0 static codemap fallback failed cleanly', {
      error: error instanceof Error ? error.message : String(error),
    });
  }
}

/**
 * Drop a stealth cli.config.json into the repo's .playwright/ directory so
 * `playwright-cli open` auto-loads anti-detection defaults from the agent's
 * cwd (disables the Blink AutomationControlled flag, drops the
 * --enable-automation default, and overrides the HeadlessChrome user agent).
 *
 * No-op when the repo already has its own .playwright/cli.config.json.
 */
export async function syncPlaywrightStealthConfig(input: ActivityInput): Promise<void> {
  const logger = createActivityLogger();
  const outcome = await writePlaywrightStealthConfig(input.repoPath);
  if (outcome.result === 'rejected-unsafe') {
    logger.warn('Playwright stealth config: refused unsafe/symlink path under repository .playwright');
  } else if (outcome.result === 'skipped-existing') {
    logger.info(`Playwright stealth config: leaving existing ${outcome.configPath} in place`);
  } else {
    logger.info(`Playwright stealth config: wrote ${outcome.configPath}`);
  }
}

/**
 * Sync code_path avoid rules into the @gotgenes/pi-permission-system global config
 * so pi enforces them at the tool layer for every agent in this run. The executor
 * loads the extension when this config is present (see pi-executor).
 *
 * Runs once per workflow before any analysis agent fires. Config is fixed for the
 * lifetime of the workflow, so writing once avoids a parallel-agent race on the
 * global config file.
 */
export async function syncCodePathDenyRules(input: ActivityInput): Promise<void> {
  const logger = createActivityLogger();
  const container = getOrCreateContainer(input.workflowId, buildSessionMetadata(input), buildContainerConfig(input));

  const configResult = await container.configLoader.loadOptional(input.configPath, undefined, input.configYAML);
  if (isErr(configResult)) {
    logger.warn(`syncCodePathDenyRules: skipping (config load failed: ${configResult.error.message})`);
    return;
  }

  const config = configResult.value;
  const denyCount = (config?.avoid ?? []).filter((r) => r.type === 'code_path').length;
  syncPermissionSystemConfig(config);
  logger.info(
    denyCount > 0
      ? `Synced ${denyCount} code_path deny rule(s) to the pi-permission-system config`
      : 'No code_path deny rules; pi-permission-system config cleared',
  );
}

/** Initialize fresh state exactly once, or validate the persisted resume contract. */
export async function initializeDurableScanState(
  input: ActivityInput,
  exploit: boolean,
  context: 'fresh' | 'resume',
): Promise<DurableStateSummary> {
  try {
    const auditSession = new AuditSession(buildSessionMetadata(input));
    await auditSession.initializeDurableScanState(input.workflowId, exploit, context);
    return durableStateSummary(await auditSession.getDurableScanState());
  } catch (error) {
    throw runStateFailure(error);
  }
}

/** Persist the `miscellaneous` queue decision before any conditional agent is scheduled. */
export async function persistMiscellaneousOutcome(
  input: ActivityInput,
  outcome: MiscellaneousOutcome,
): Promise<DurableStateSummary> {
  try {
    const auditSession = new AuditSession(buildSessionMetadata(input));
    await auditSession.initialize(input.workflowId);
    return durableStateSummary(await auditSession.updateMiscellaneousOutcome(outcome));
  } catch (error) {
    throw runStateFailure(error);
  }
}

// === Report progress state machine ===
// The activities below read and advance one durable ReportProgress record through
// pending -> draft -> finalized. Every transition is verified against the actual git
// checkpoint before it is trusted (checkpointIsAncestor, reportCheckpointIsCoherent,
// finalProgressIsCoherent), so a crash between "committed the work" and "recorded the state"
// is repaired on the next attempt instead of silently accepted or silently lost.

/** Persist the ordered reconciliation-failure set and durable partial reasons before assembly. */
export async function initializeReportProgress(
  input: ActivityInput,
  failedClasses: readonly ReconciliationClass[],
  partialReasons: readonly PartialReason[],
): Promise<ReportProgress> {
  try {
    const auditSession = new AuditSession(buildSessionMetadata(input));
    await auditSession.initialize(input.workflowId);
    return await auditSession.initializeReportProgress(failedClasses, partialReasons);
  } catch (error) {
    throw runStateFailure(error);
  }
}

/** Invoke the class-local exact-output renumber service with a history-safe receipt. */
export async function renumberClassFindings(
  input: ActivityInput,
  vulnerabilityClass: ReconciliationClass,
): Promise<ReconciliationActivityResult> {
  const auditSession = new AuditSession(buildSessionMetadata(input));
  await auditSession.initialize(input.workflowId);
  try {
    return await runWithWorkspaceAuthority({ auditSession, workflowId: input.workflowId, gitLock: true }, async () => {
      const result = await renumberClassFindingsService({
        deliverablesDir: deliverablesDir(input.repoPath, input.deliverablesSubdir),
        vulnerabilityClass,
        logger: createActivityLogger(),
      });
      return {
        vulnerabilityClass,
        skipped: result.skipped,
        changedPathCount: result.commit?.changedPaths.length ?? 0,
        ...(result.commit !== undefined && {
          checkpoint: result.commit.commitHash,
          alreadyCommitted: result.commit.alreadyCommitted,
        }),
      };
    });
  } catch (error) {
    if (error instanceof ApplicationFailure || error instanceof WorkspaceLockLostError) throw error;
    throw deterministicActivityFailure(error, 'ReportRenumberError');
  }
}

/**
 * Assemble the final report by concatenating per-class deliverables.
 *
 * Under exploit=true, each exploit agent writes sparse evidence and a successful
 * renumber replaces it with the dense render. Under exploit=false, exploit agents
 * didn't run; we deterministically render `*_findings.md` from each
 * `*_exploitation_queue.json` first, then assemble.
 */
export async function assembleReportActivity(
  input: ActivityInput,
  exploit: boolean,
): Promise<AssembleReportActivityResult> {
  const { repoPath, deliverablesSubdir } = input;
  const logger = createActivityLogger();
  const auditSession = new AuditSession(buildSessionMetadata(input));
  await auditSession.initialize(input.workflowId);

  return await runWithWorkspaceAuthority({ auditSession, workflowId: input.workflowId, gitLock: true }, async () => {
    const durableState = await auditSession.getDurableScanState();
    if (durableState.exploit !== exploit || durableState.report?.stage !== 'pending') {
      throw runStateFailure(new RunStateError('DurableStateConflictError', 'report-assembly-stage-mismatch'));
    }

    let renderFailedClasses: readonly ReconciliationClass[] = [];
    if (!exploit) {
      logger.info('Rendering per-class findings from analysis queues...');
      try {
        const rendered = await renderFindingsFromQueues(
          repoPath,
          deliverablesSubdir,
          logger,
          durableState.participating_classes,
        );
        renderFailedClasses = rendered.failedClasses;
      } catch (error) {
        if (error instanceof WorkspaceLockLostError) throw error;
        throw deterministicActivityFailure(error, 'ReportAssemblyError');
      }
    }

    logger.info('Assembling deliverables from specialist agents...');
    try {
      const assembled = await assembleFinalReportWithEvidence(repoPath, deliverablesSubdir, logger, {
        exploit,
        participatingClasses: durableState.participating_classes,
        knownFailedClasses: renderFailedClasses,
      });
      return { failedClasses: assembled.failedClasses };
    } catch (error) {
      if (error instanceof WorkspaceLockLostError) throw error;
      throw deterministicActivityFailure(error, 'ReportAssemblyError');
    }
  });
}

/** Compact a coherent draft using only persisted membership and failure order. */
export async function compactReportFindings(input: ActivityInput): Promise<ReconciliationActivityResult> {
  const auditSession = new AuditSession(buildSessionMetadata(input));
  await auditSession.initialize(input.workflowId);
  const deliverablesPath = deliverablesDir(input.repoPath, input.deliverablesSubdir);

  return await runWithWorkspaceAuthority({ auditSession, workflowId: input.workflowId, gitLock: true }, async () => {
    const state = await auditSession.getDurableScanState();
    if (state.report?.stage !== 'draft') {
      throw runStateFailure(new RunStateError('DurableStateConflictError', 'report-compaction-stage-mismatch'));
    }
    const draftValidation = await validateDraftProgress(deliverablesPath, state.report);
    if (draftValidation === 'invalid-model') {
      await rollbackInvalidReportDraft(input, state.report);
      throw runStateFailure(new RunStateError('CorruptedSessionError', 'report-draft-rolled-back'));
    }
    if (draftValidation === 'invalid-canonical') {
      throw runStateFailure(new RunStateError('CorruptedSessionError', 'report-canonical-checkpoint-invalid'));
    }

    let result: Awaited<ReturnType<typeof compactReportFindingsService>>;
    try {
      result = await compactReportFindingsService({
        deliverablesDir: deliverablesPath,
        participatingClasses: state.participating_classes,
        renumberFailedClasses: state.report.renumber_failed_classes,
        logger: createActivityLogger(),
      });
    } catch (error) {
      if (error instanceof WorkspaceLockLostError) throw error;
      throw deterministicActivityFailure(error, 'ReportCompactionError');
    }
    return {
      skipped: result.skipped,
      changedPathCount: result.commit?.changedPaths.length ?? 0,
      ...(result.commit !== undefined && {
        checkpoint: result.commit.commitHash,
        alreadyCommitted: result.commit.alreadyCommitted,
      }),
    };
  });
}

/** Persist and validate the canonical structured checkpoint after compaction. */
export async function persistCanonicalReportProgress(
  input: ActivityInput,
  checkpoint: string,
  appendReasons: readonly PartialReason[] = [],
): Promise<ReportProgress> {
  try {
    const auditSession = new AuditSession(buildSessionMetadata(input));
    await auditSession.initialize(input.workflowId);
    const deliverablesPath = deliverablesDir(input.repoPath, input.deliverablesSubdir);
    return await runWithWorkspaceAuthority({ auditSession, workflowId: input.workflowId, gitLock: true }, async () => {
      const state = await auditSession.getDurableScanState();
      if (state.report?.stage !== 'draft') {
        throw new RunStateError('DurableStateConflictError', 'report-canonical-stage-mismatch');
      }
      if (
        !(await checkpointIsAncestor(state.report.model_checkpoint, checkpoint, deliverablesPath)) ||
        !(await reportCheckpointIsCoherent(deliverablesPath, checkpoint, state.report.renumber_failed_classes))
      ) {
        throw new RunStateError('CorruptedSessionError', 'report-canonical-checkpoint-invalid');
      }
      return await auditSession.recordCanonicalReportCheckpoint(checkpoint, appendReasons);
    });
  } catch (error) {
    if (error instanceof ApplicationFailure) throw error;
    throw runStateFailure(error);
  }
}

/**
 * Commit exact canonical outputs and regenerate the derived PDF without terminal promotion.
 *
 * `degradedSarif` is passed by the workflow only after the retryable `ReportSarifRenderError`
 * type has exhausted the ordinary three-attempt policy; the service still runs its adoption
 * check first, so a coherent earlier commit is adopted instead of degraded.
 */
export async function finalizeReportOutputs(
  input: ActivityInput,
  degradedSarif = false,
): Promise<FinalizeReportActivityResult> {
  const auditSession = new AuditSession(buildSessionMetadata(input));
  await auditSession.initialize(input.workflowId);
  const container = getOrCreateContainer(input.workflowId, buildSessionMetadata(input), buildContainerConfig(input));
  const configResult = await container.configLoader.loadOptional(input.configPath, undefined, input.configYAML);
  if (isErr(configResult)) throw deterministicActivityFailure(configResult.error, 'ReportFinalizationError');
  // A run with no config file at all still leaves `report.sarif` omitted, which means on: the
  // default must match `distributeConfig`, or the commonest launch path would silently opt out.
  const reportConfig = configResult.value?.report ?? { sarif: true };
  const deliverablesPath = deliverablesDir(input.repoPath, input.deliverablesSubdir);

  const activityLogger = createActivityLogger();
  const activityContext = currentActivityContextOrUndefined();
  const activityStartTime = Date.now();
  const attemptNumber = activityContext?.info?.attempt ?? 1;
  const heartbeatInterval =
    activityContext !== undefined
      ? setInterval(() => {
          const elapsed = Math.floor((Date.now() - activityStartTime) / 1000);
          heartbeat({ phase: 'report-finalization', elapsedSeconds: elapsed, attempt: attemptNumber });
        }, HEARTBEAT_INTERVAL_MS)
      : undefined;

  try {
    // Phase A (locked): verify durable stage + coherence and publish the canonical commit.
    const { committed } = await runWithWorkspaceAuthority(
      { auditSession, workflowId: input.workflowId, gitLock: true },
      async () => {
        const state = await auditSession.getDurableScanState();
        if (
          state.report === undefined ||
          state.report.stage === 'pending' ||
          (state.report.stage === 'draft' && state.report.canonical_checkpoint === undefined)
        ) {
          throw runStateFailure(new RunStateError('DurableStateConflictError', 'report-finalization-stage-mismatch'));
        }

        const reportIsCoherent =
          state.report.stage === 'finalized'
            ? await finalProgressIsCoherent(deliverablesPath, state.report)
            : await draftProgressIsCoherent(deliverablesPath, state.report);
        if (!reportIsCoherent) {
          throw runStateFailure(new RunStateError('CorruptedSessionError', 'report-finalization-checkpoint-invalid'));
        }

        try {
          // Recorded once for the report: Agentic SAST findings stay outside the verified set and
          // outside report.sarif, but the report has to say so instead of reading as a clean scan.
          // Recorded for the report only: SAST results stay out of report.sarif (the published
          // SARIF covers the exploit pipeline, matching the upstream benchmark contract) but the
          // report states their counts instead of reading as a clean scan.
          const sast = buildSastSummary(
            path.join(generateInternalPath(buildSessionMetadata(input)), 'capella'),
          );
          const result = await commitCanonicalReportOutputs({
            deliverablesDir: deliverablesPath,
            exploit: state.exploit,
            partialReasons: state.report.partial_reasons,
            reconciliationFailedClasses: state.report.renumber_failed_classes,
            reportConfig,
            workspaceName: input.sessionId,
            logger: activityLogger,
            ...(sast !== undefined && { sast }),
            ...(degradedSarif && { degradedSarif }),
          });
          return { committed: result };
        } catch (error) {
          if (error instanceof WorkspaceLockLostError) throw error;
          throw deterministicActivityFailure(error, 'ReportFinalizationError');
        }
      },
    );

    // Phase B (unlocked): Typst compilation runs up to 120s — never hold workspace or git locks across it.
    const renderOutcome = await renderReportPdfToBuffer({
      canonicalReport: committed.canonicalReport,
      templatePath: TYPST_TEMPLATE,
      ...(activityContext?.cancellationSignal !== undefined && { signal: activityContext.cancellationSignal }),
    });
    if (activityContext?.cancellationSignal?.aborted) {
      throw new CancelledFailure('Report finalization cancelled during PDF render');
    }

    // Phase C (locked): re-verify committed canonical report.json digest and refresh current
    // pdf_provenance under lock so an earlier stale attempt can never clobber or remove a newer
    // attempt's valid PDF.
    const pdfOutcome = await runWithWorkspaceAuthority(
      { auditSession, workflowId: input.workflowId, gitLock: true },
      async () => {
        const currentState = await auditSession.getDurableScanState();
        const currentReportRaw = await fs
          .readFile(path.join(deliverablesPath, REPORT_JSON_FILENAME), 'utf8')
          .catch(() => undefined);
        const currentReportSha = currentReportRaw !== undefined ? sha256(currentReportRaw) : undefined;
        if (currentReportSha !== committed.manifest.artifacts.report_json.sha256) {
          const existingProvenance =
            currentState.report?.stage === 'finalized' ? (currentState.report.pdf_provenance ?? null) : null;
          return {
            pdfGenerated: existingProvenance !== null,
            pdfProvenance: existingProvenance,
            warnings: [] as readonly string[],
          };
        }
        const currentPriorPdfProvenance =
          currentState.report?.stage === 'finalized' ? currentState.report.pdf_provenance : undefined;
        return await publishRenderedReportPdf({
          deliverablesDir: deliverablesPath,
          canonicalReportSha256: committed.manifest.artifacts.report_json.sha256,
          renderOutcome,
          logger: activityLogger,
          templatePath: TYPST_TEMPLATE,
          ...(currentPriorPdfProvenance !== undefined && { priorPdfProvenance: currentPriorPdfProvenance }),
        });
      },
    );

    const manifestContents = `${JSON.stringify(committed.manifest, null, 2)}\n`;
    return {
      checkpoint: committed.commit.commitHash,
      manifestSha256: sha256(manifestContents),
      changedPathCount: committed.commit.changedPaths.length,
      alreadyCommitted: committed.commit.alreadyCommitted,
      sarifDisposition: committed.manifest.artifacts.sarif.disposition,
      pdfGenerated: pdfOutcome.pdfGenerated,
      pdfProvenance: pdfOutcome.pdfProvenance,
      warningCount: pdfOutcome.warnings.length,
    };
  } finally {
    if (heartbeatInterval !== undefined) clearInterval(heartbeatInterval);
  }
}

export interface FinalizedReportPersistence {
  readonly sarifDisposition: ReportSarifDisposition;
  readonly pdfProvenance: StoredPdfProvenance | null;
  readonly partialReasons: readonly PartialReason[];
}

/**
 * Verify exact final bytes, then atomically promote report to the only terminal state.
 * `final_checkpoint` and the manifest digest are strict match-or-conflict fields; the PDF
 * provenance is replaceable, and partial reasons are append-only.
 */
export async function persistFinalizedReportProgress(
  input: ActivityInput,
  checkpoint: string,
  manifestSha256: string,
  terminal: FinalizedReportPersistence,
): Promise<ReportProgress> {
  try {
    if (!isOrderedPartialReasonSet(terminal.partialReasons)) {
      throw new RunStateError('DurableStateConflictError', 'report-terminal-reasons-invalid');
    }
    const auditSession = new AuditSession(buildSessionMetadata(input));
    await auditSession.initialize(input.workflowId);
    const deliverablesPath = deliverablesDir(input.repoPath, input.deliverablesSubdir);
    return await runWithWorkspaceAuthority({ auditSession, workflowId: input.workflowId, gitLock: true }, async () => {
      const state = await auditSession.getDurableScanState();
      if (state.report?.stage === 'finalized') {
        if (
          state.report.final_checkpoint !== checkpoint ||
          state.report.finalization_manifest_sha256 !== manifestSha256
        ) {
          throw new RunStateError('DurableStateConflictError', 'report-finalized-retry-conflict');
        }
        if (!(await finalProgressIsCoherent(deliverablesPath, state.report))) {
          throw new RunStateError('CorruptedSessionError', 'report-finalized-proof-corrupt');
        }
        return await auditSession.finalizeReportProgress(checkpoint, manifestSha256, terminal);
      }
      if (state.report?.stage !== 'draft' || state.report.canonical_checkpoint === undefined) {
        throw new RunStateError('DurableStateConflictError', 'report-terminal-stage-mismatch');
      }
      const candidate: ReportProgress = {
        stage: 'finalized',
        renumber_failed_classes: [...state.report.renumber_failed_classes],
        partial_reasons: appendPartialReasons(state.report.partial_reasons, terminal.partialReasons),
        model_checkpoint: state.report.model_checkpoint,
        canonical_checkpoint: state.report.canonical_checkpoint,
        final_checkpoint: checkpoint,
        finalization_manifest_sha256: manifestSha256,
        sarif_disposition: terminal.sarifDisposition,
        ...(terminal.pdfProvenance !== null && { pdf_provenance: terminal.pdfProvenance }),
      };
      if (!(await finalProgressIsCoherent(deliverablesPath, candidate))) {
        throw new RunStateError('CorruptedSessionError', 'report-final-proof-invalid');
      }
      return await auditSession.finalizeReportProgress(checkpoint, manifestSha256, terminal);
    });
  } catch (error) {
    if (error instanceof ApplicationFailure) throw error;
    throw runStateFailure(error);
  }
}

/** Best-effort customer publication after durable terminal promotion. */
export async function surfaceReportOutputs(input: ActivityInput): Promise<SurfaceReportActivityResult> {
  const auditSession = new AuditSession(buildSessionMetadata(input));
  await auditSession.initialize(input.workflowId);
  const deliverablesPath = deliverablesDir(input.repoPath, input.deliverablesSubdir);
  const customerDir =
    input.customerOutputRoute === 'mounted' ? '/app/output' : generateAuditPath(buildSessionMetadata(input));

  return await runWithWorkspaceAuthority({ auditSession, workflowId: input.workflowId, gitLock: true }, async () => {
    const state = await auditSession.getDurableScanState();
    if (state.report?.stage !== 'finalized' || !(await finalProgressIsCoherent(deliverablesPath, state.report))) {
      throw runStateFailure(new RunStateError('CorruptedSessionError', 'report-surface-terminal-proof-invalid'));
    }

    // The manifest just proved coherent, so the canonical digest read cannot miss here.
    const manifestContents = await checkpointFileContents(
      deliverablesPath,
      state.report.final_checkpoint,
      REPORT_FINALIZATION_MANIFEST_FILENAME,
    );
    if (manifestContents === null) {
      throw runStateFailure(new RunStateError('CorruptedSessionError', 'report-surface-terminal-proof-invalid'));
    }
    const manifest = JSON.parse(manifestContents) as { artifacts: { report_json: { sha256: string } } };
    const canonicalReportSha256 = manifest.artifacts.report_json.sha256;

    // Only provenance that matches the current renderer, template, and PDF bytes is passed
    // through; anything else surfaces as null so stale customer output is removed.
    let verifiedProvenance: StoredPdfProvenance | null = null;
    const storedProvenance = state.report.pdf_provenance;
    if (
      storedProvenance !== undefined &&
      (await pdfProvenanceIsCurrent({
        pdfPath: path.join(deliverablesPath, ASSEMBLED_REPORT_PDF_FILENAME),
        canonicalReportSha256,
        provenance: storedProvenance,
        templatePath: TYPST_TEMPLATE,
      }))
    ) {
      verifiedProvenance = storedProvenance;
    }

    const result = await surfaceReportOutputsService({
      deliverablesDir: deliverablesPath,
      customerDir,
      logger: createActivityLogger(),
      pdfVerification: { canonicalReportSha256, provenance: verifiedProvenance },
    });
    return {
      surfaced: result.surfaced,
      removedStale: result.removedStale,
      warningCount: result.warnings.length,
    };
  });
}

/**
 * Check if exploitation should run for a given vulnerability type.
 *
 * Uses existing container if available (from prior agent runs),
 * otherwise creates service directly (stateless, no dependencies).
 */
export async function checkExploitationQueue(input: ActivityInput, vulnType: VulnType): Promise<ExploitationDecision> {
  const { repoPath, workflowId } = input;
  const logger = createActivityLogger();

  // Reuse container's service if available (from prior vuln agent runs)
  const existingContainer = getContainer(workflowId);
  const checker = existingContainer?.exploitationChecker ?? new ExploitationCheckerService();

  // Pass deliverablesPath (not repoPath) — validators expect the deliverables directory
  const delivPath = deliverablesDir(repoPath, input.deliverablesSubdir);
  try {
    return await checker.checkQueue(vulnType, delivPath, logger);
  } catch (error) {
    const classified = classifyErrorForTemporal(error);
    const message = truncateErrorMessage(error instanceof Error ? error.message : String(error));
    const details = [{ phase: 'check-exploitation-queue', vulnType }];
    const queueValidationFailure = error instanceof PentestError && error.type === 'validation';
    // A code-less PentestError (e.g. a filesystem read failure) is classified by
    // string-matching, which can miss its retryable flag. Trust the flag directly so
    // a non-retryable error never gets a Temporal retry.
    const pentestNonRetryable = error instanceof PentestError && !error.retryable;

    const failure =
      queueValidationFailure || pentestNonRetryable || !classified.retryable
        ? ApplicationFailure.nonRetryable(
            message,
            queueValidationFailure ? 'InvalidExploitationQueueError' : classified.type,
            details,
          )
        : ApplicationFailure.create({ message, type: classified.type, details });
    truncateStackTrace(failure);
    throw failure;
  }
}

interface SessionJson {
  session: {
    id: string;
    webUrl: string;
    repoPath?: string;
    originalWorkflowId?: string;
    resumeAttempts?: ResumeAttempt[];
  };
  metrics: {
    agents: Record<
      string,
      {
        status: 'in-progress' | 'success' | 'failed';
        checkpoint?: string;
      }
    >;
  };
  durableScanState?: unknown;
}

export interface ResumeLoadOptions {
  readonly deliverablesSubdir?: string;
  readonly expectedExploit?: boolean;
  readonly workflowId?: string;
  readonly outputPath?: string;
}

export interface RestoreGitCheckpointDurable {
  readonly expectedAgents: readonly AgentName[];
  readonly participatingClasses: readonly ReconciliationClass[];
  readonly reportProgress?: ReportProgress;
  readonly workspaceName: string;
  readonly expectedUrl: string;
  readonly workflowId: string;
  readonly expectedExploit?: boolean;
  readonly outputPath?: string;
}

/** Resolve the latest commit touching `relativePath` at HEAD, or undefined when absent/unborn. */
async function resolveCommittedPathCheckpoint(
  deliverablesPath: string,
  relativePath: string,
  operation: string,
): Promise<string | undefined> {
  const commitResult = await runGitCommandOutcome(
    ['git', 'log', '-1', '--format=%H', 'HEAD', '--', relativePath],
    deliverablesPath,
    `resolve committed ${relativePath} checkpoint`,
  );
  if (commitResult.exitCode !== 0) {
    const lowerStderr = commitResult.stderr.toLowerCase();
    const absentOrUnborn =
      lowerStderr.includes('not a git repository') ||
      lowerStderr.includes('does not have any commits yet') ||
      lowerStderr.includes("ambiguous argument 'head'") ||
      lowerStderr.includes('unknown revision');
    if (!absentOrUnborn && classifyHeadReadFailure(commitResult.stderr) === 'transient') {
      throw new PentestError(
        `Transient error resolving committed ${relativePath} checkpoint`,
        'filesystem',
        true,
        { operation },
        ErrorCode.GIT_CHECKPOINT_FAILED,
      );
    }
    return undefined;
  }
  const commitHash = commitResult.stdout.trim();
  if (!isCommitHash(commitHash)) return undefined;
  // Verify the file actually exists in HEAD (a later deletion commit would otherwise resolve here).
  const existsInHead = await runGitCommandOutcome(
    ['git', 'cat-file', '-e', `HEAD:${relativePath}`],
    deliverablesPath,
    `verify ${relativePath} exists at HEAD`,
  );
  return existsInHead.exitCode === 0 ? commitHash : undefined;
}

/**
 * Compute and validate the authoritative resume state inside the already-held
 * `withGitRepoLock` -> `withWorkspaceLock` critical section so every read, reconciliation,
 * ownership check, and checkpoint choice observes one atomic snapshot of `session.json` and Git.
 */
async function computeAuthoritativeResumeStateLocked(
  workspaceName: string,
  expectedUrl: string,
  expectedRepoPath: string,
  options: ResumeLoadOptions,
  sessionPath: string,
  workspacesRoot: string,
): Promise<ResumeState> {
  const deliverablesSubdir = options.deliverablesSubdir;

  if (!(await fileExists(sessionPath))) {
    throw ApplicationFailure.nonRetryable(
      SAFE_RUN_STATE_MESSAGES.CorruptedSessionError,
      failureType('WorkspaceNotFoundError'),
      [{ checkCode: 'session-json-missing' }],
    );
  }

  let session: SessionJson;
  try {
    session = await readJson<SessionJson>(sessionPath);
  } catch {
    throw ApplicationFailure.nonRetryable(
      SAFE_RUN_STATE_MESSAGES.CorruptedSessionError,
      failureType('CorruptedSessionError'),
      [{ checkCode: 'session-json-not-json' }],
    );
  }

  if (!isDurableScanState(session.durableScanState)) {
    const durableStateMissing = session.durableScanState === undefined;
    throw ApplicationFailure.nonRetryable(
      durableStateMissing
        ? SAFE_RUN_STATE_MESSAGES.IncompatibleWorkspaceError
        : SAFE_RUN_STATE_MESSAGES.CorruptedSessionError,
      durableStateMissing ? failureType('IncompatibleWorkspaceError') : failureType('CorruptedSessionError'),
      [{ checkCode: durableStateMissing ? 'durable-state-missing' : 'durable-state-malformed' }],
    );
  }
  let durableState: DurableScanState = structuredClone(session.durableScanState);
  if (options.expectedExploit !== undefined && durableState.exploit !== options.expectedExploit) {
    throw ApplicationFailure.nonRetryable(
      workspaceExploitMismatchMessage(durableState.exploit),
      failureType('IncompatibleWorkspaceError'),
      [{ checkCode: 'exploit-mode-changed' }],
    );
  }

  if (session.session.webUrl !== expectedUrl) {
    throw ApplicationFailure.nonRetryable(
      'This workspace was created for a different target URL, so it cannot be resumed against this one. Check -u, or start a new scan with a different -w name.',
      failureType('URLMismatchError'),
    );
  }

  assertActiveWorkspaceOwner(session, options.workflowId);

  const completedAgents: AgentName[] = [];
  const agents = session.metrics.agents;
  const deliverablesPath = deliverablesDir(expectedRepoPath, deliverablesSubdir);
  const activeWorkflowId =
    options.workflowId ??
    session.session.resumeAttempts?.at(-1)?.workflowId ??
    session.session.originalWorkflowId ??
    session.session.id;
  const sessionInput: ActivityInput = {
    webUrl: expectedUrl,
    repoPath: expectedRepoPath,
    outputPath: workspacesRoot,
    workflowId: activeWorkflowId,
    sessionId: workspaceName,
    ...(deliverablesSubdir !== undefined && { deliverablesSubdir }),
  };

  const adoptedFromCommit = new Set<AgentName>();

  const miscellaneousAgentSucceeded = agents['miscellaneous-exploit']?.status === 'success';
  const miscellaneousOutcomeCompleted = durableState.miscellaneous_outcome === 'completed';
  if (miscellaneousAgentSucceeded !== miscellaneousOutcomeCompleted) {
    throw ApplicationFailure.nonRetryable(
      'The admitted miscellaneous-agent state conflicts with persisted metrics.',
      failureType('CorruptedSessionError'),
      [{ checkCode: 'miscellaneous-outcome-metrics-divergence' }],
    );
  }
  const reportAgentSucceeded = agents.report?.status === 'success';
  if (reportAgentSucceeded !== (durableState.report?.stage === 'finalized')) {
    throw ApplicationFailure.nonRetryable(
      'The report terminal state conflicts with persisted metrics.',
      failureType('CorruptedSessionError'),
      [{ checkCode: 'report-stage-metrics-divergence' }],
    );
  }

  if (durableState.report?.stage === 'pending') {
    const resumeReportSession = new AuditSession(buildSessionMetadata(sessionInput));
    await resumeReportSession.initialize(sessionInput.workflowId);
    await reconcileCommittedReportDraft({
      deliverablesPath,
      auditSession: resumeReportSession,
      workflowId: sessionInput.workflowId,
      logger: createActivityLogger(),
    });
    // Always refresh durableState & agents.report inside the lock so any concurrent promotion or
    // in-lock state update is observed unconditionally.
    durableState = await resumeReportSession.getDurableScanState();
    const reloadedSession = await readJson<SessionJson>(sessionPath);
    if (reloadedSession.metrics.agents.report !== undefined) {
      agents.report = reloadedSession.metrics.agents.report;
    }
  }
  if (durableState.report?.stage === 'draft') {
    const draftValidation = await validateDraftProgress(deliverablesPath, durableState.report);
    if (draftValidation === 'invalid-model') {
      await rollbackInvalidReportDraft(sessionInput, durableState.report);
      durableState = {
        ...durableState,
        report: {
          stage: 'pending',
          renumber_failed_classes: [...durableState.report.renumber_failed_classes],
          partial_reasons: [...durableState.report.partial_reasons],
        },
      };
    } else if (draftValidation === 'invalid-canonical') {
      throw ApplicationFailure.nonRetryable(
        'The canonical report checkpoint is invalid.',
        failureType('CorruptedSessionError'),
        [{ checkCode: 'report-canonical-checkpoint-invalid' }],
      );
    }
  }
  if (
    durableState.report?.stage === 'finalized' &&
    !(await finalProgressIsCoherent(deliverablesPath, durableState.report))
  ) {
    throw ApplicationFailure.nonRetryable(
      'The terminal report checkpoint proof is invalid.',
      failureType('CorruptedSessionError'),
      [{ checkCode: 'report-final-proof-invalid' }],
    );
  }

  const resumeLogger = createActivityLogger();
  for (const agentName of durableState.expected_agents) {
    if (!agentName.endsWith('-exploit')) continue;
    if (agents[agentName]?.status === 'success') continue;
    const vulnClass = agentName.slice(0, -'-exploit'.length) as ReconciliationClass;
    const published = await recoverPublishedLaneEvidence(
      vulnClass,
      sessionInput,
      deliverablesPath,
      { fromCommit: true },
      resumeLogger,
    );
    if (published === null) continue;
    adoptedFromCommit.add(agentName);
    const existingRow = agents[agentName];
    agents[agentName] = {
      status: 'success',
      ...(published.commitHash !== undefined
        ? { checkpoint: published.commitHash }
        : existingRow?.checkpoint !== undefined
          ? { checkpoint: existingRow.checkpoint }
          : {}),
    };
    if (agentName === 'miscellaneous-exploit' && durableState.miscellaneous_outcome === 'expected') {
      durableState = recordMiscellaneousOutcome(durableState, 'completed');
    }
    resumeLogger.info(`Adopted published lane evidence for ${vulnClass} during resume state load`, {
      checkpoint: published.commitHash ?? 'HEAD',
    });
  }

  for (const agentName of durableState.expected_agents) {
    if (agentName === 'report') {
      if (durableState.report?.stage === 'finalized') completedAgents.push(agentName);
      continue;
    }
    const agentData = agents[agentName];
    if (!agentData || agentData.status !== 'success') {
      continue;
    }

    if (adoptedFromCommit.has(agentName)) {
      completedAgents.push(agentName);
      continue;
    }

    const deliverableFilename = AGENTS[agentName].deliverableFilename;
    const deliverablePath = path.join(deliverablesDir(expectedRepoPath, deliverablesSubdir), deliverableFilename);
    const deliverableExists = await fileExists(deliverablePath);

    if (!deliverableExists) {
      if (agentName.endsWith('-exploit')) {
        const vulnClass = agentName.slice(0, -'-exploit'.length) as ReconciliationClass;
        const verified = await inspectCommittedLaneEvidence({
          vulnClass,
          collectorRel: sparseExploitCollectorPath(vulnClass),
          evidenceRel: `${vulnClass}_exploitation_evidence.md`,
          queueRel: `${vulnClass}_exploitation_queue.json`,
          ...(agentData.checkpoint !== undefined && { commitRef: agentData.checkpoint }),
          git: (args, description) => runGitCommandOutcome(args, deliverablesPath, description),
        });
        if (verified.kind === 'adopt') {
          adoptedFromCommit.add(agentName);
          if (agentData.checkpoint === undefined && verified.commitHash !== '') {
            agentData.checkpoint = verified.commitHash;
          }
          resumeLogger.info(
            `Re-verified committed lane evidence for ${vulnClass} at persisted checkpoint ${verified.commitHash.slice(0, 8)} despite missing worktree deliverable`,
          );
          completedAgents.push(agentName);
          continue;
        }
        if (verified.kind === 'unverifiable') {
          if (verified.retryable === true) {
            throw new PentestError(
              `Transient error verifying published lane evidence for ${vulnClass}: ${verified.reason}`,
              'filesystem',
              true,
              { vulnClass, receipt: laneReceiptPath(vulnClass), reason: 'transient-git-read' },
              ErrorCode.GIT_CHECKPOINT_FAILED,
            );
          }
          throw ApplicationFailure.nonRetryable(
            truncateErrorMessage(`Published lane evidence for ${vulnClass} cannot be verified: ${verified.reason}`),
            failureType('UnknownError'),
            [{ vulnClass, receipt: laneReceiptPath(vulnClass) }],
          );
        }
      }

      const logger = createActivityLogger();
      logger.warn(`Agent ${agentName} shows success but deliverable missing, will re-run`);
      continue;
    }

    completedAgents.push(agentName);
  }

  const unfinishedAgents = durableState.expected_agents.filter((agentName) => !completedAgents.includes(agentName));
  const reopenReport = shouldReopenReport(durableState.report);
  const resumeCompletedAgents = reopenReport
    ? completedAgents.filter((agentName) => agentName !== 'report')
    : completedAgents;

  const checkpoints = resumeCompletedAgents
    .map((name) => agents[name]?.checkpoint)
    .filter((hash): hash is string => hash != null);
  if (!reopenReport && durableState.report?.stage === 'draft') {
    checkpoints.push(durableState.report.model_checkpoint);
    if (durableState.report.canonical_checkpoint !== undefined) {
      checkpoints.push(durableState.report.canonical_checkpoint);
    }
  }
  if (!reopenReport && durableState.report?.stage === 'finalized') {
    checkpoints.push(durableState.report.final_checkpoint);
  }
  // Preserve committed reconciliation manifest commits only for classes whose analysis still holds
  // on resume (or `miscellaneous` when settled). If a fixed class dropped from `resumeCompletedAgents`,
  // its `*-vuln` will re-run and must not encounter a stale manifest in HEAD during reconciliation.
  const completedAgentSet = new Set(resumeCompletedAgents);
  for (const reconciliationClass of ALL_RECONCILIATION_CLASSES) {
    if (reconciliationClass === 'miscellaneous') {
      if (durableState.miscellaneous_outcome === undefined) continue;
    } else if (!completedAgentSet.has(`${reconciliationClass}-vuln`)) {
      continue;
    }
    const manifestHash = await resolveCommittedPathCheckpoint(
      deliverablesPath,
      reconciliationManifestPath(reconciliationClass),
      `resolve-${reconciliationClass}-reconciliation-checkpoint`,
    );
    if (manifestHash !== undefined) {
      checkpoints.push(manifestHash);
    }
  }
  // Preserve committed class renumbering outputs when resuming in `report.stage === 'pending'`,
  // gated on that class's exploit agent still being marked completed:
  // once `initializeReportProgress` persists `stage: 'pending'`, `finalizeReportPipeline` skips
  // `report:renumber:*` on resume, so rolling HEAD back behind those commits would strip
  // `*_renumber_map.json` and fail `report:compact`.
  if (!reopenReport && durableState.report?.stage === 'pending' && durableState.exploit) {
    const renumberFailed = new Set(durableState.report.renumber_failed_classes);
    for (const vulnerabilityClass of durableState.participating_classes) {
      if (renumberFailed.has(vulnerabilityClass)) continue;
      if (!completedAgentSet.has(`${vulnerabilityClass}-exploit`)) continue;
      const renumberHash = await resolveCommittedPathCheckpoint(
        deliverablesPath,
        renumberMapPath(vulnerabilityClass),
        `resolve-${vulnerabilityClass}-renumber-checkpoint`,
      );
      if (renumberHash !== undefined) {
        checkpoints.push(renumberHash);
      }
    }
  }

  if (checkpoints.length === 0) {
    const successAgents = Object.entries(agents)
      .filter(([, data]) => data.status === 'success')
      .map(([name]) => name);

    throw ApplicationFailure.nonRetryable(
      `Cannot resume workspace ${workspaceName}: ` +
        (successAgents.length > 0
          ? `${successAgents.length} agent(s) show success in session.json (${successAgents.join(', ')}) ` +
            `but their deliverable files are missing from disk. ` +
            `Start a fresh run instead.`
          : `No agents completed successfully. Start a fresh run instead.`),
      failureType('NoCheckpointsError'),
    );
  }

  const checkpointHash = await findLatestCommit(deliverablesPath, checkpoints);
  const originalWorkflowId = session.session.originalWorkflowId || session.session.id;
  const logger = createActivityLogger();

  if (reopenReport) {
    if ((await resolveCheckpointCommit(deliverablesPath, checkpointHash)) === null) {
      throw ApplicationFailure.nonRetryable(SAFE_RUN_STATE_MESSAGES.CorruptedSessionError, 'CorruptedSessionError', [
        { checkCode: 'report-reopen-checkpoint-missing' },
      ]);
    }
    await reopenReportForRetry(sessionInput);
    durableState = withoutReportProgress(durableState);
    const retriedAgents = unfinishedAgents.filter((agentName) => agentName !== 'report');
    logger.warn(`Report reopened so this resume retries: ${retriedAgents.join(', ')}`);
  }

  const lanePrivateExists = await fileExists(lanePrivateRoot(generateInternalPath(buildSessionMetadata(sessionInput))));

  return {
    workspaceName,
    originalUrl: session.session.webUrl,
    completedAgents: resumeCompletedAgents,
    ...(durableState.skipped_agents !== undefined &&
      durableState.skipped_agents.length > 0 && { skippedAgents: [...durableState.skipped_agents] }),
    checkpointHash,
    originalWorkflowId,
    expectedAgents: [...durableState.expected_agents],
    participatingClasses: [...durableState.participating_classes],
    exploit: durableState.exploit,
    ...(lanePrivateExists && { lanePrivateExists: true }),
    ...(durableState.report !== undefined && { reportProgress: structuredClone(durableState.report) }),
    ...(durableState.miscellaneous_outcome !== undefined && {
      miscellaneousOutcome: durableState.miscellaneous_outcome,
    }),
  };
}

/**
 * Load resume state from an existing workspace.
 *
 * Every completion signal here is cross-checked against independent evidence (a deliverable
 * file on disk, a git checkpoint, the durable scan-state record) under `withGitRepoLock` ->
 * `withWorkspaceLock` rather than read unlocked from session.json alone.
 */
export async function loadResumeState(
  workspaceName: string,
  expectedUrl: string,
  expectedRepoPath: string,
  optionsOrDeliverablesSubdir?: ResumeLoadOptions | string,
): Promise<ResumeState> {
  const options: ResumeLoadOptions =
    typeof optionsOrDeliverablesSubdir === 'string'
      ? { deliverablesSubdir: optionsOrDeliverablesSubdir }
      : (optionsOrDeliverablesSubdir ?? {});
  const { workspacesRoot, sessionPath, lockFile } = await resolveWorkspaceResumeContext(
    workspaceName,
    expectedUrl,
    expectedRepoPath,
    options.outputPath,
  );

  let resumeState: ResumeState;
  try {
    resumeState = await withGitRepoLock(() =>
      withWorkspaceLock(lockFile, () =>
        computeAuthoritativeResumeStateLocked(
          workspaceName,
          expectedUrl,
          expectedRepoPath,
          options,
          sessionPath,
          workspacesRoot,
        ),
      ),
    );
  } catch (error) {
    if (error instanceof ApplicationFailure) throw error;
    if (
      error instanceof RunStateError ||
      error instanceof WorkspaceSupersededError ||
      error instanceof WorkspaceLockHelperUnavailableError ||
      error instanceof LockOrderViolationError ||
      error instanceof ExecutionBoundaryError ||
      error instanceof StagedArtifactError
    ) {
      throw runStateFailure(error);
    }
    throw error;
  }

  createActivityLogger().info('Resume state loaded', {
    workspace: workspaceName,
    completedAgents: resumeState.completedAgents.length,
    checkpoint: resumeState.checkpointHash,
  });
  return resumeState;
}

/** Transitional workflow signature backed by the durable initializer, never by static reconstruction. */
export async function persistOrValidateRunScope(
  input: ActivityInput,
  vulnClasses: VulnClass[],
  exploit: boolean,
): Promise<void> {
  try {
    assertFixedAnalysisScope(vulnClasses);
  } catch (error) {
    throw runStateFailure(error);
  }
  if (input.stateContext === undefined) {
    throw ApplicationFailure.nonRetryable(
      'The workflow must identify fresh or resume initialization explicitly.',
      failureType('IncompatibleWorkspaceError'),
      [{ checkCode: 'state-context-missing' }],
    );
  }
  await initializeDurableScanState(input, exploit, input.stateContext);
}

async function verifyCheckpointCommitForRestore(
  deliverablesPath: string,
  checkpointHash: string,
  checkCode: 'resume-checkpoint-missing' | 'restore-checkpoint-missing',
): Promise<string> {
  // Transient repository read errors (PentestError retryable) and WorkspaceLockLostError
  // propagate so Temporal retries; only a provably absent/corrupt commit returns null here.
  const resolved = await resolveCheckpointCommit(deliverablesPath, checkpointHash);
  if (resolved === null) {
    throw ApplicationFailure.nonRetryable(
      SAFE_RUN_STATE_MESSAGES.CorruptedSessionError,
      failureType('CorruptedSessionError'),
      [{ checkCode, checkpoint: checkpointHash }],
    );
  }
  return resolved;
}

async function findLatestCommit(gitDir: string, commitHashes: string[]): Promise<string> {
  try {
    const verifiedHashes: string[] = [];
    for (const hash of commitHashes) {
      if (!hash) {
        throw new PentestError(
          'Empty commit hash in array',
          'filesystem',
          false, // Non-retryable - corrupt workspace state
          { phase: 'resume' },
          ErrorCode.GIT_CHECKPOINT_FAILED,
        );
      }
      verifiedHashes.push(await verifyCheckpointCommitForRestore(gitDir, hash, 'resume-checkpoint-missing'));
    }

    if (verifiedHashes.length === 1) {
      return verifiedHashes[0] as string;
    }

    // NOTE: commit dates can tie within a second, so order by history.
    const result = await executeGitCommandWithRetry(
      ['git', 'rev-list', '--max-count=1', '--topo-order', ...verifiedHashes],
      gitDir,
      'find latest commit',
    );
    const latest = result.stdout.trim();

    // A checkpoint outside the restore point's history is on a branch an earlier restore discarded.
    for (const hash of verifiedHashes) {
      if (!(await checkpointIsAncestor(hash, latest, gitDir))) {
        throw ApplicationFailure.nonRetryable(SAFE_RUN_STATE_MESSAGES.CorruptedSessionError, 'CorruptedSessionError', [
          { checkCode: 'resume-checkpoints-diverged' },
        ]);
      }
    }
    return latest;
  } catch (error) {
    if (error instanceof ApplicationFailure) throw error;
    if (
      error instanceof RunStateError ||
      error instanceof WorkspaceSupersededError ||
      error instanceof WorkspaceLockHelperUnavailableError ||
      error instanceof LockOrderViolationError ||
      error instanceof ExecutionBoundaryError ||
      error instanceof StagedArtifactError
    ) {
      throw runStateFailure(error);
    }
    if (error instanceof PentestError) {
      const classified = classifyErrorForTemporal(error);
      if (!classified.retryable) {
        throw ApplicationFailure.nonRetryable(truncateErrorMessage(error.message), classified.type, [
          { phase: 'resume' },
        ]);
      }
    }
    throw error;
  }
}

function validateRestoreDurableMembership(durable: {
  readonly expectedAgents: readonly AgentName[];
  readonly participatingClasses: readonly ReconciliationClass[];
  readonly reportProgress?: ReportProgress;
}): void {
  const expectedAgents = durable.expectedAgents;
  const exploitOff = initialExpectedAgents(false);
  const exploitOn = initialExpectedAgents(true);
  const expectedSetIsValid =
    arraysEqual(expectedAgents, exploitOff) ||
    arraysEqual(expectedAgents, exploitOn) ||
    arraysEqual(expectedAgents, [...exploitOn, 'miscellaneous-exploit']);
  const participatingClasses = durable.participatingClasses;
  const participatingSetIsValid =
    arraysEqual(participatingClasses, FIXED_ANALYSIS_CLASSES) ||
    arraysEqual(participatingClasses, [...FIXED_ANALYSIS_CLASSES, 'miscellaneous']);
  const miscellaneousAdmissionIsValid =
    !expectedAgents.includes('miscellaneous-exploit') || participatingClasses.includes('miscellaneous');
  if (
    !expectedSetIsValid ||
    !participatingSetIsValid ||
    !miscellaneousAdmissionIsValid ||
    (durable.reportProgress !== undefined && !isReportProgress(durable.reportProgress, participatingClasses))
  ) {
    throw ApplicationFailure.nonRetryable(
      'Persisted restore membership or report state is malformed.',
      failureType('CorruptedSessionError'),
      [{ checkCode: 'restore-durable-input-malformed' }],
    );
  }
}

async function applyGitRestoreStepsLocked(
  deliverablesPath: string,
  targetCheckpoint: string,
  expectedAgents: readonly AgentName[],
  incompleteAgents: readonly AgentName[],
  reportProgress: ReportProgress | undefined,
  logger: ReturnType<typeof createActivityLogger>,
): Promise<void> {
  logger.info(`Restoring deliverables to ${targetCheckpoint}...`);

  // Verify the commit object is genuinely present before resetting; absent/corrupt commits fail
  // non-retryably while transient Git read failures and lock loss propagate for retry.
  const resolvedCheckpoint = await verifyCheckpointCommitForRestore(
    deliverablesPath,
    targetCheckpoint,
    'restore-checkpoint-missing',
  );

  await executeGitCommandWithRetry(
    ['git', 'reset', '--hard', resolvedCheckpoint],
    deliverablesPath,
    'reset deliverables to checkpoint',
  );

  // Scope the untracked clean so a completed agent's deliverables survive: exclude every
  // completed agent's paths, cleaning only leftovers from the incomplete agents being re-run.
  const incompleteSet = new Set<AgentName>(incompleteAgents);
  if (reportProgress?.stage === 'draft' || reportProgress?.stage === 'finalized') {
    incompleteSet.delete('report');
  }
  const completedPaths = expectedAgents.filter((name) => !incompleteSet.has(name)).flatMap(getAgentGitPaths);
  const cleanArgs = ['git', 'clean', '-fd', ...completedPaths.flatMap((completedPath) => ['-e', completedPath])];
  await executeGitCommandWithRetry(cleanArgs, deliverablesPath, 'clean untracked deliverables');

  // Explicitly delete partial deliverables for incomplete agents inside the lock helper.
  for (const agentName of incompleteAgents) {
    if (agentName === 'report' && !incompleteSet.has('report')) continue;
    const deliverableFilename = AGENTS[agentName].deliverableFilename;
    const deliverablePath = path.join(deliverablesPath, deliverableFilename);
    try {
      if (await fileExists(deliverablePath)) {
        logger.warn(`Cleaning partial deliverable: ${agentName}`);
        await atomicRemove(deliverablePath, { force: true });
      }
    } catch (error) {
      if (error instanceof WorkspaceLockLostError) throw error;
      logger.info(`Note: Failed to delete ${deliverablePath}: ${error}`);
    }
  }

  logger.info('Deliverables restored to clean state');
}

/**
 * Restore deliverables git to a checkpoint inside `withGitRepoLock` -> `withWorkspaceLock`.
 * Re-validates active workflow ownership and recomputes the authoritative resume plan inside the
 * held lock so superseded workflows and stale snapshots can never rewind Git `HEAD`.
 */
export async function restoreWorkspaceCheckpoint(
  repoPath: string,
  checkpointHash: string,
  incompleteAgents: AgentName[],
  deliverablesSubdir?: string,
  durable?: RestoreGitCheckpointDurable,
): Promise<ResumeState> {
  // Restore membership must come from the durable scan-state record, never be reconstructed
  // from the caller's own agent list, so a corrupted or stale caller can never make this
  // activity delete deliverables that are still needed.
  if (durable === undefined) {
    throw ApplicationFailure.nonRetryable(
      'Persisted restore membership is required before workspace mutation.',
      failureType('IncompatibleWorkspaceError'),
      [{ checkCode: 'restore-durable-membership-missing' }],
    );
  }
  if (!durable.workspaceName || !durable.expectedUrl || !durable.workflowId) {
    throw ApplicationFailure.nonRetryable(
      'Workspace ownership context is required before restoring Git checkpoints.',
      failureType('IncompatibleWorkspaceError'),
      [{ checkCode: 'restore-workspace-ownership-missing' }],
    );
  }
  validateRestoreDurableMembership(durable);

  const deliverablesPath = deliverablesDir(repoPath, deliverablesSubdir);
  const logger = createActivityLogger();
  const { workspacesRoot, sessionPath, lockFile } = await resolveWorkspaceResumeContext(
    durable.workspaceName,
    durable.expectedUrl,
    repoPath,
    durable.outputPath,
  );

  try {
    return await withGitRepoLock(() =>
      withWorkspaceLock(lockFile, async () => {
        const authoritative = await computeAuthoritativeResumeStateLocked(
          durable.workspaceName,
          durable.expectedUrl,
          repoPath,
          {
            ...(deliverablesSubdir !== undefined && { deliverablesSubdir }),
            ...(durable.expectedExploit !== undefined && { expectedExploit: durable.expectedExploit }),
            workflowId: durable.workflowId,
            outputPath: workspacesRoot,
          },
          sessionPath,
          workspacesRoot,
        );

        const authoritativeExpectedAgents = authoritative.expectedAgents.filter((name): name is AgentName =>
          Object.hasOwn(AGENTS, name),
        );
        const authoritativeIncompleteAgents = authoritativeExpectedAgents.filter(
          (agentName) => !authoritative.completedAgents.includes(agentName),
        );

        const planAdvanced =
          authoritative.checkpointHash !== checkpointHash ||
          !arraysEqual(authoritativeIncompleteAgents, incompleteAgents) ||
          authoritative.reportProgress?.stage !== durable.reportProgress?.stage;
        if (planAdvanced) {
          logger.info('Recomputed authoritative resume plan inside workspace lock before Git restore', {
            requestedCheckpoint: checkpointHash,
            authoritativeCheckpoint: authoritative.checkpointHash,
            requestedReportStage: durable.reportProgress?.stage ?? 'none',
            authoritativeReportStage: authoritative.reportProgress?.stage ?? 'none',
          });
        }

        await applyGitRestoreStepsLocked(
          deliverablesPath,
          authoritative.checkpointHash,
          authoritativeExpectedAgents,
          authoritativeIncompleteAgents,
          authoritative.reportProgress,
          logger,
        );
        return authoritative;
      }),
    );
  } catch (error) {
    if (error instanceof ApplicationFailure) throw error;
    if (
      error instanceof RunStateError ||
      error instanceof WorkspaceSupersededError ||
      error instanceof WorkspaceLockHelperUnavailableError ||
      error instanceof LockOrderViolationError ||
      error instanceof ExecutionBoundaryError ||
      error instanceof StagedArtifactError
    ) {
      throw runStateFailure(error);
    }
    throw error;
  }
}

/**
 * Record a resume attempt in session.json and write resume header to workflow.log.
 */
/**
 * Register this resume's workflow id in session.json before loadResumeState (which can throw),
 * so the CLI can resolve and follow the resume even when validation fails instead of timing out.
 */
export async function registerResumeAttempt(input: ActivityInput, terminatedWorkflows: string[]): Promise<void> {
  const sessionMetadata = buildSessionMetadata(input);
  const auditSession = new AuditSession(sessionMetadata);
  await auditSession.initialize(input.workflowId);
  await auditSession.logResumeBoundary(input.workflowId);
  try {
    await auditSession.addResumeAttempt(input.workflowId, terminatedWorkflows);
  } catch (error) {
    throw runStateFailure(error);
  }
}

export async function recordResumeAttempt(
  input: ActivityInput,
  checkpointHash: string,
  previousWorkflowId: string,
  completedAgents: string[],
): Promise<void> {
  const sessionMetadata = buildSessionMetadata(input);
  const auditSession = new AuditSession(sessionMetadata);
  await auditSession.initialize(input.workflowId);

  await runWithWorkspaceAuthority({ auditSession, workflowId: input.workflowId }, async () => {
    // The execution boundary was flushed by registerResumeAttempt before session.json publication.
    await auditSession.setResumeCheckpoint(input.workflowId, checkpointHash);
    await auditSession.logResumeDetails({
      previousWorkflowId,
      newWorkflowId: input.workflowId,
      checkpointHash,
      completedAgents,
    });
  });
}

/**
 * Persist a skipped exploit agent durably in `session.json` so resumes do not re-enter empty lanes.
 */
export async function recordSkippedAgent(input: ActivityInput, agentName: AgentName): Promise<void> {
  const sessionMetadata = buildSessionMetadata(input);
  const auditSession = new AuditSession(sessionMetadata);
  await auditSession.initialize(input.workflowId);
  try {
    await auditSession.recordSkippedAgent(agentName);
  } catch (error) {
    throw runStateFailure(error);
  }
}

/**
 * Log phase transition to the unified workflow log and persist active `currentPhase` in `session.json`.
 */
export async function logPhaseTransition(
  input: ActivityInput,
  phase: WorkflowPhase,
  event: 'start' | 'complete',
): Promise<void> {
  const sessionMetadata = buildSessionMetadata(input);
  const auditSession = new AuditSession(sessionMetadata);
  await auditSession.initialize(input.workflowId);

  if (event === 'start') {
    await auditSession.logPhaseStart(phase);
    await auditSession.updateCurrentPhase(phase);
  } else {
    await auditSession.logPhaseComplete(phase);
    await auditSession.updateCurrentPhase(null);
  }
}

/**
 * Log workflow completion with full summary.
 * Cleans up container when done.
 */
export async function logWorkflowComplete(input: ActivityInput, summary: WorkflowSummary): Promise<void> {
  const { workflowId } = input;
  const sessionMetadata = buildSessionMetadata(input);

  // 1. Initialize the audit session. The terminal write below owns both status and totals.
  const auditSession = new AuditSession(sessionMetadata);
  await auditSession.initialize(workflowId);

  // 2. Operational work has no independent audit-session writer, so this terminal
  // projection is its durable source of truth.
  const totals = await auditSession.recordTerminalWorkflowMetrics(workflowId, {
    status: summary.status,
    startedAtMs: summary.startedAtMs,
    endedAtMs: summary.endedAtMs,
    usageAccountingComplete: summary.usageAccountingComplete !== false,
    usageAccountingWarnings: summary.usageAccountingWarnings ?? [],
    operationalMetrics: summary.operationalMetrics,
    // The priced metrics carry cost but no faithful duration, so the stage spans are the only
    // source of operational wall-clock. The tracker keeps the operational families and drops
    // the rest.
    operationalStages: summary.operationalStages,
  });

  // 3. Load the now-current cumulative agent ledger from session.json.
  const sessionData = (await auditSession.getMetrics()) as {
    metrics: {
      agents: Record<string, { final_duration_ms: number; total_cost_usd: number }>;
    };
  };

  // 4. Fill in metrics for skipped agents that completed in an earlier workflow run.
  const agentMetrics = { ...summary.agentMetrics };
  for (const agentName of summary.completedAgents) {
    if (!agentMetrics[agentName]) {
      const agentData = sessionData.metrics.agents[agentName];
      if (agentData) {
        agentMetrics[agentName] = {
          durationMs: agentData.final_duration_ms,
          costUsd: agentData.total_cost_usd,
        };
      }
    }
  }

  // 5. Log the cumulative workspace totals. Duration is elapsed workflow time, while the
  // separate total_agent_duration_ms in session.json remains the sum of agent work.
  const cumulativeSummary: WorkflowSummary = {
    ...summary,
    totalDurationMs: totals.totalDurationMs,
    totalCostUsd: totals.totalCostUsd,
    usageAccountingComplete: totals.usageAccountingComplete,
    agentMetrics,
  };

  // 6. Write completion entry to workflow.log
  await auditSession.logWorkflowComplete(cumulativeSummary);

  // 7. Drop the authenticated browser session ONLY if this workflow still owns the workspace.
  // A superseded workflow completing late must never delete the active resumed workflow's live
  // auth-state.json.
  try {
    await auditSession.withWorkspaceLock(async () => {
      if (await auditSession.isActiveWorkflow(workflowId)) {
        await atomicRemove(authStateFile(sessionMetadata), { force: true });
      }
    });
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    console.warn(`Failed to clean up auth-state.json: ${detail}`);
  }

  // 8. Clean up container
  removeContainer(workflowId);
}

/**
 * Merge external findings into the exploitation queue for a vulnerability type.
 *
 * Delegates to the FindingsProvider registered in the DI container.
 * Default: no-op returning { mergedCount: 0 }.
 * Consumers can override this activity at the worker level with custom findings integration.
 */
export async function mergeFindingsIntoQueue(
  input: ActivityInput,
  vulnType: VulnType,
): Promise<{ mergedCount: number }> {
  const container = getContainer(input.workflowId);
  if (!container?.findingsProvider) return { mergedCount: 0 };
  return container.findingsProvider.mergeFindingsIntoQueue(input.repoPath, vulnType, input);
}

/**
 * Persist pipeline state after an agent completes.
 *
 * Delegates to the CheckpointProvider registered in the DI container.
 * Default: no-op. Consumers can override this activity at the worker level with custom persistence.
 */
export async function saveCheckpoint(
  input: ActivityInput,
  agentName: string,
  phase: string,
  state: PipelineState,
): Promise<void> {
  const container = getContainer(input.workflowId);
  if (!container?.checkpointProvider) return;

  const context: CheckpointContext = {
    repoPath: input.repoPath,
    sessionId: input.sessionId,
    deliverablesSubdir: input.deliverablesSubdir ?? DEFAULT_DELIVERABLES_SUBDIR,
    ...(input.outputPath !== undefined && { outputPath: input.outputPath }),
  };

  return container.checkpointProvider.onAgentComplete(agentName, phase, state, context);
}
