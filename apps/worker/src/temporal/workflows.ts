// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * Current-release Temporal orchestration for the Shannon pentest pipeline.
 *
 * Every side effect (network, filesystem, git, model calls) is confined to an activity, reached
 * only through the proxied namespaces below (`acts`, `testActs`, `preflightActs`, and the rest)
 * or through `executeChild` for the Capella child workflow. The functions in this file must stay
 * deterministic: Temporal replays them from recorded history instead of re-running real time or
 * I/O, so calling `Date.now()` directly in workflow code is safe (the SDK records and replays the
 * value), but a raw file read, network call, or `Math.random()` is not.
 */

import type { EntryStage } from '@shannon/contracts';
import type { ActivityOptions } from '@temporalio/workflow';
import {
  ActivityCancellationType,
  type ActivityInterfaceFor,
  ApplicationFailure,
  CancellationScope,
  executeChild,
  isCancellation,
  log,
  proxyActivities,
  setHandler,
  workflowInfo,
} from '@temporalio/workflow';
import type { StageMetrics } from '../ai/reconciliation/stage-contracts.js';
import { capellaTerminalStageLabel, isCapellaSafeFailureMessage } from '../ai/sast/capella/safe-failures.js';
import {
  type CapellaWorkflowInput,
  capellaChildWorkflowTimeoutMs,
  researchBudgetFactor,
} from '../ai/sast/capella/temporal/activity-types.js';
import { CAPELLA_CHILD_WORKFLOW_OPTIONS, capellaWorkflow } from '../ai/sast/capella/temporal/workflow.js';
import {
  CAPELLA_AUDIT_CONCURRENCY,
  CAPELLA_REVIEW_CONCURRENCY,
  CAPELLA_TRIAGE_CONCURRENCY,
} from '../ai/sast/capella/types.js';
import {
  CAPELLA_PROGRESS_STAGES,
  CAPELLA_STAGE_LABELS,
  type CapellaRunResult,
  type SarifRef,
} from '../ai/sast/types.js';
import type { WorkflowPhase } from '../audit/safe-fields.js';
import type { AgentName, VulnType } from '../types/agents.js';
import { ALL_AGENTS } from '../types/agents.js';
import { ALL_VULN_CLASSES, type VulnClass } from '../types/config.js';
import {
  desiredExploitShards,
  LaneSlotPool,
  recommendedMinExploitSlots,
  resolveLaneConcurrencyBudget,
  shouldCleanLaneWorkspace,
} from '../types/lane-scheduling.js';
import type { ReconciliationClass } from '../types/reconciliation.js';
import {
  CAPELLA_VERDICT_DEFAULT_CONCURRENCY,
  DEFAULT_AGENT_TIMEOUT_MS,
  DEFAULT_PRE_RECON_CONCURRENCY,
  DEFAULT_RECON_CONCURRENCY,
  limitedWorkers,
} from '../types/run-limits.js';
import {
  appendPartialReasons,
  type MiscellaneousOutcome,
  miscellaneousLaneIsSettled,
  type PartialReason,
  partialReasonFromReduction,
  projectPartialReasons,
  reductionIsTolerable,
  renderSafeMessage,
  reportIsAuthored,
} from '../types/run-state.js';
import { failureType, type WorkflowFailureType } from '../types/workflow-failures.js';
import type * as activities from './activities.js';
import type { ActivityInput } from './activities.js';
import {
  isAcceptedTaskFormationFallbackReason,
  RECONCILIATION_ACTIVITY_PROFILES,
  type ReconciliationActivityRegistry,
  type ReconciliationClassActivityName,
  reconciliationClassDeadlineFrom,
  resolveReconciliationActivityBudget,
} from './reconcile-activity-types.js';
import {
  type AgentMetrics,
  type CapellaStageProgress,
  capellaStageProgress,
  type DurableStateSummary,
  type FinalizeReportActivityResult,
  getProgress,
  type NonFatalFailure,
  type OperationalMetrics,
  type PipelineInput,
  type PipelineProgress,
  type PipelineState,
  type PipelineSummary,
  type ResumeState,
  type VulnExploitPipelineResult,
} from './shared.js';
import { toWorkflowSummary } from './summary-mapper.js';
import {
  classifyErrorCode,
  classifyWorkflowFailure,
  formatWorkflowError,
  terminalFailureDetails,
} from './workflow-errors.js';

export { capellaWorkflow };

// Ordinary agent activities get long timeouts and Temporal's own retry loop, since an
// individual agent run (a model conversation plus tool calls) can legitimately take a long
// time and the workflow, not the agent process, owns restart decisions. The error types listed
// as non-retryable are ones a retry can never fix (bad credentials, invalid config, an
// unreachable target, a failed login), so retrying them would only burn time before failing anyway.
const PRODUCTION_RETRY = {
  initialInterval: '1 minute',
  maximumInterval: '8 minutes',
  backoffCoefficient: 2,
  maximumAttempts: 5,
  nonRetryableErrorTypes: [
    'AuthenticationError',
    'ConfigurationError',
    'InvalidTargetError',
    'AuthLoginFailedError',
    'PermanentError',
    'OpenAiCyberAccessError',
    'AnthropicCyberAccessError',
    'XaiCyberAccessError',
  ] satisfies WorkflowFailureType[],
};

const TESTING_RETRY = {
  initialInterval: '10 seconds',
  maximumInterval: '30 seconds',
  backoffCoefficient: 2,
  maximumAttempts: 5,
  nonRetryableErrorTypes: PRODUCTION_RETRY.nonRetryableErrorTypes,
};

// Per scan, since the timeout comes from SHANNON_AGENT_TIMEOUT_HOURS.
function agentActs(startToCloseTimeoutMs: number): ActivityInterfaceFor<typeof activities> {
  return proxyActivities<typeof activities>({
    startToCloseTimeout: startToCloseTimeoutMs,
    // Bounds "scheduled but nobody is polling": without it a worker that never comes back leaves
    // the exploit/agent activity parked in Scheduled forever instead of failing into the retry
    // policy and surfacing a stage failure.
    scheduleToStartTimeout: '10 minutes',
    heartbeatTimeout: '5 minutes',
    retry: PRODUCTION_RETRY,
    cancellationType: ActivityCancellationType.TRY_CANCEL,
  });
}

const DEFAULT_TESTING_AGENT_TIMEOUT_MS = 30 * 60 * 1000;

function testActs(startToCloseTimeoutMs: number): ActivityInterfaceFor<typeof activities> {
  return proxyActivities<typeof activities>({
    startToCloseTimeout: startToCloseTimeoutMs,
    scheduleToStartTimeout: '10 minutes',
    heartbeatTimeout: '5 minutes',
    retry: TESTING_RETRY,
    cancellationType: ActivityCancellationType.TRY_CANCEL,
  });
}

const SHORT_RETRY = {
  initialInterval: '10 seconds',
  maximumInterval: '1 minute',
  backoffCoefficient: 2,
  maximumAttempts: 3,
  nonRetryableErrorTypes: PRODUCTION_RETRY.nonRetryableErrorTypes,
};

const preflightActs = proxyActivities<typeof activities>({
  startToCloseTimeout: '2 minutes',
  heartbeatTimeout: '2 minutes',
  retry: SHORT_RETRY,
  cancellationType: ActivityCancellationType.TRY_CANCEL,
});

const authValidationActs = proxyActivities<typeof activities>({
  startToCloseTimeout: '10 minutes',
  heartbeatTimeout: '10 minutes',
  retry: SHORT_RETRY,
  cancellationType: ActivityCancellationType.TRY_CANCEL,
});

// From here down, every proxied namespace mutates durable, git-checkpointed state (report
// progress, reconciliation artifacts, finalization). They use WAIT_CANCELLATION_COMPLETED so a
// cancelled scan lets an in-flight write finish cleanly instead of racing a mid-commit abort;
// the agent activities above use the cheaper TRY_CANCEL because an agent process can simply be
// killed without leaving a half-written checkpoint behind.
const deterministicActs = proxyActivities<typeof activities>({
  startToCloseTimeout: '2 minutes',
  retry: { initialInterval: '1 second', backoffCoefficient: 2, maximumAttempts: 5 },
  cancellationType: ActivityCancellationType.WAIT_CANCELLATION_COMPLETED,
});

const finalReportActs = proxyActivities<typeof activities>({
  startToCloseTimeout: '10 minutes',
  retry: { initialInterval: '1 second', backoffCoefficient: 2, maximumAttempts: 3 },
  cancellationType: ActivityCancellationType.WAIT_CANCELLATION_COMPLETED,
});

const surfaceReportActs = proxyActivities<typeof activities>({
  startToCloseTimeout: '2 minutes',
  retry: { initialInterval: '1 second', backoffCoefficient: 2, maximumAttempts: 3 },
  cancellationType: ActivityCancellationType.WAIT_CANCELLATION_COMPLETED,
});

const seedMiscellaneousActs = proxyActivities<Pick<ReconciliationActivityRegistry, 'seedEmptyProducerQueue'>>({
  startToCloseTimeout: RECONCILIATION_ACTIVITY_PROFILES.seedEmptyProducerQueue.startToCloseTimeoutMs,
  scheduleToCloseTimeout: '12 minutes',
  retry: {
    initialInterval: RECONCILIATION_ACTIVITY_PROFILES.seedEmptyProducerQueue.retryInitialIntervalMs,
    backoffCoefficient: RECONCILIATION_ACTIVITY_PROFILES.seedEmptyProducerQueue.retryBackoffCoefficient,
    maximumAttempts: RECONCILIATION_ACTIVITY_PROFILES.seedEmptyProducerQueue.maximumAttempts,
  },
  cancellationType: ActivityCancellationType.WAIT_CANCELLATION_COMPLETED,
});

const MAX_NON_FATAL_FAILURES = 32;

const CAPELLA_OPERATION_KEY = 'agentic-sast';
const CAPELLA_OPERATION_LABEL = 'Agentic SAST';
const CAPELLA_INFRASTRUCTURE_FAILURE = 'Agentic SAST infrastructure failed before producing a usable result.';
const CAPELLA_UNFINISHED = 'Agentic SAST had not finished when the scan stopped.';
const OPERATION_FAILURE = 'This scan step could not be completed.';
const CLASS_PIPELINE_FAILURE = 'A vulnerability analysis lane could not be completed.';
const CLASS_RECONCILIATION_FAILURE = 'Findings reconciliation could not be completed.';
const MISCELLANEOUS_PIPELINE_FAILURE = 'The additional findings lane could not be completed.';
const REPORT_RENUMBER_FAILURE = 'Report finding identifiers could not be refreshed for this class.';
const REPORT_COMPACTION_FAILURE = 'Report findings could not be compacted.';

/**
 * The single Capella outcome every vulnerability class joins on. Agentic SAST overlaps the
 * pentest, so its result is settled once and read by all five classes: a usable SARIF, no
 * SARIF, or the original cancellation that every waiter rethrows unchanged.
 */
type CapellaSettlement =
  | { readonly outcome: 'settled'; readonly sarif?: SarifRef }
  | { readonly outcome: 'cancelled'; readonly error: unknown };

/** Walk a rejection's `.cause` chain into an array, deduped and depth-bounded against a cycle. */
function failureChain(error: unknown): unknown[] {
  const chain: unknown[] = [];
  const visited = new Set<unknown>();
  let current: unknown = error;
  while (current !== undefined && current !== null && !visited.has(current) && chain.length < 20) {
    chain.push(current);
    visited.add(current);
    current = current instanceof Error ? current.cause : undefined;
  }
  return chain;
}

function hasCancellationInCauseChain(error: unknown): boolean {
  return failureChain(error).some((cause) => isCancellation(cause));
}

function applicationFailureInChain(error: unknown): ApplicationFailure | undefined {
  return failureChain(error).find((cause): cause is ApplicationFailure => cause instanceof ApplicationFailure);
}

function failureDetailRecord(failure: ApplicationFailure | undefined): Record<string, unknown> | undefined {
  const first = failure?.details?.[0];
  if (first === null || typeof first !== 'object' || Array.isArray(first)) return undefined;
  return first as Record<string, unknown>;
}

/**
 * Semantic fallback is restricted to the executor's closed set of accepted Pass 1
 * model-failure reasons. A bare Temporal timeout (heartbeat, schedule-to-close, dead
 * worker), an infrastructure failure, a cancellation, or a deterministic integrity error
 * must fail the class instead of silently publishing a zero-dedup queue as success.
 */
function shouldUseSingletonFallback(error: unknown): boolean {
  if (hasCancellationInCauseChain(error)) return false;
  const failure = applicationFailureInChain(error);
  if (failure?.type !== 'TaskFormationModelError' || failure.nonRetryable) return false;
  return isAcceptedTaskFormationFallbackReason(failureDetailRecord(failure)?.fallbackReason);
}

function fallbackMetrics(error: unknown): StageMetrics | undefined {
  const details = applicationFailureInChain(error)?.details;
  if (!Array.isArray(details)) return undefined;
  const first = details[0];
  if (first === null || typeof first !== 'object') return undefined;
  const metrics = (first as { metrics?: unknown }).metrics;
  if (metrics === null || typeof metrics !== 'object') return undefined;
  const value = metrics as Partial<StageMetrics>;
  if (
    typeof value.costUsd !== 'number' ||
    typeof value.modelCalls !== 'number' ||
    typeof value.inputTokens !== 'number' ||
    typeof value.outputTokens !== 'number'
  ) {
    return undefined;
  }
  return {
    costUsd: value.costUsd,
    modelCalls: value.modelCalls,
    inputTokens: value.inputTokens,
    outputTokens: value.outputTokens,
  };
}

function reconciliationActivityOptions(
  activityName: ReconciliationClassActivityName,
  classDeadlineMs: number,
  vulnerabilityClass: ReconciliationClass,
): ActivityOptions {
  const budget = resolveReconciliationActivityBudget(activityName, classDeadlineMs, Date.now());
  if (!budget.shouldSchedule) {
    throw ApplicationFailure.nonRetryable(
      renderSafeMessage(
        '{Class} findings took too long to process and the scan stopped that class. Re-running this workspace retries it.',
        { vulnerabilityClass },
      ),
      failureType('ConfigurationError'),
      [{ activityName }],
    );
  }
  const profile = RECONCILIATION_ACTIVITY_PROFILES[activityName];
  return {
    scheduleToCloseTimeout: budget.scheduleToCloseTimeoutMs,
    startToCloseTimeout: budget.startToCloseTimeoutMs,
    ...(budget.heartbeatTimeoutMs !== null && { heartbeatTimeout: budget.heartbeatTimeoutMs }),
    retry: {
      initialInterval: profile.retryInitialIntervalMs,
      backoffCoefficient: profile.retryBackoffCoefficient,
      maximumAttempts: profile.maximumAttempts,
    },
    cancellationType: ActivityCancellationType.WAIT_CANCELLATION_COMPLETED,
  };
}

function reconciliationActs(
  activityName: ReconciliationClassActivityName,
  classDeadlineMs: number,
  vulnerabilityClass: ReconciliationClass,
): ReconciliationActivityRegistry {
  return proxyActivities<ReconciliationActivityRegistry>(
    reconciliationActivityOptions(activityName, classDeadlineMs, vulnerabilityClass),
  );
}

function stripModelProviderPrefix(rawModel: string): string {
  const trimmed = rawModel.trim();
  const colonIdx = trimmed.indexOf(':');
  if (colonIdx <= 0) return trimmed;
  const prefix = trimmed.slice(0, colonIdx);
  const rest = trimmed.slice(colonIdx + 1).trim();
  if (!rest || prefix.includes('/')) return trimmed;
  return /^[a-z0-9][a-z0-9._-]*$/i.test(prefix) ? rest : trimmed;
}

function capellaMetrics(result: CapellaRunResult, model: string): OperationalMetrics {
  return {
    durationMs: result.durationMs,
    inputTokens: result.usage.inputTokens,
    outputTokens: result.usage.outputTokens,
    cacheReadTokens: result.usage.cacheReadTokens,
    cacheWriteTokens: result.usage.cacheWriteTokens,
    costUsd: result.usage.costUsd,
    numTurns: result.usage.turns,
    model: stripModelProviderPrefix(model),
    usageComplete: result.usageComplete,
  };
}

/**
 * A reconciliation stage's priced metrics. `StageMetrics` records spend only, so the duration
 * stays zero rather than being invented here; the stage's real wall-clock is carried separately
 * by `operationalStages` and is what terminal accounting reads.
 */
function stageMetrics(metrics: StageMetrics, model?: string): OperationalMetrics {
  const normalizedModel = model ? stripModelProviderPrefix(model) : '';
  return {
    durationMs: 0,
    inputTokens: metrics.inputTokens,
    outputTokens: metrics.outputTokens,
    cacheReadTokens: 0,
    cacheWriteTokens: 0,
    costUsd: metrics.costUsd,
    numTurns: metrics.modelCalls,
    ...(normalizedModel !== '' && { model: normalizedModel }),
    usageComplete: true,
  };
}

function computeSummary(state: PipelineState, usageAccountingComplete: boolean): PipelineSummary {
  const metrics = [...Object.values(state.agentMetrics), ...Object.values(state.operationalMetrics)];
  return {
    totalCostUsd: metrics.reduce((sum, metric) => sum + (metric.costUsd ?? 0), 0),
    totalDurationMs: Date.now() - state.startTime,
    totalTurns: metrics.reduce((sum, metric) => sum + (metric.numTurns ?? 0), 0),
    agentCount: state.completedAgents.length + state.skippedAgents.length,
    usageAccountingComplete,
  };
}

function isAgentName(value: string): value is AgentName {
  return (ALL_AGENTS as readonly string[]).includes(value);
}

/** Core current-release pipeline orchestration. */
export async function pentestPipeline(input: PipelineInput): Promise<PipelineState> {
  if (!input.repoPath || input.repoPath.includes('..')) {
    throw ApplicationFailure.nonRetryable('Invalid repository path.', failureType('ConfigurationError'));
  }
  if (!input.repoPath.startsWith('/')) {
    throw ApplicationFailure.nonRetryable(
      'An absolute repository path is required.',
      failureType('ConfigurationError'),
    );
  }
  if (input.agenticSast !== undefined && input.sastSarif !== undefined) {
    throw ApplicationFailure.nonRetryable(
      'Agentic SAST cannot run when a static-analysis report is already supplied. Remove the agentic_sast block from your config file, or remove the supplied report.',
      failureType('ConfigurationError'),
    );
  }
  if (input.customerOutputPath !== undefined && input.customerOutputPath !== '/app/output') {
    throw ApplicationFailure.nonRetryable(
      'The customer output mount must use the stable worker path.',
      failureType('ConfigurationError'),
    );
  }

  const { workflowId } = workflowInfo();
  const a = input.pipelineTestingMode
    ? testActs(input.agentTimeoutMs ?? DEFAULT_TESTING_AGENT_TIMEOUT_MS)
    : agentActs(input.agentTimeoutMs ?? DEFAULT_AGENT_TIMEOUT_MS);
  const exploit = input.exploit ?? true;
  const authOnly = input.authOnly ?? false;
  const validateModel = input.validateModel ?? false;
  const sessionId = input.sessionId || input.resumeFromWorkspace || workflowId;
  const stateContext: 'fresh' | 'resume' = input.resumeFromWorkspace ? 'resume' : 'fresh';

  const state: PipelineState = {
    status: 'running',
    authOnly,
    validateModel,
    currentPhase: null,
    currentAgent: null,
    completedAgents: [],
    expectedAgents: [],
    participatingClasses: [],
    failedPipelines: [],
    failedReconciliations: [],
    failedAgent: null,
    error: null,
    startTime: Date.now(),
    skippedAgents: [],
    agentMetrics: {},
    operationalMetrics: {},
    operationalStages: {},
    agenticSast: { status: 'disabled' },
    nonFatalFailures: [],
    partialReasons: [],
    summary: null,
  };

  // The durable degradation record. Codes plus bounded context are the identity; the
  // projection into state carries derived safe messages for every consumer surface.
  let partialReasons: readonly PartialReason[] = [];
  // True once reconciliation adopted a prior run's publication, whose model spend is not
  // visible to this run's metrics. Surfaced instead of inventing the missing spend.
  let operationalSpendMissing = false;

  function addPartialReason(reason: PartialReason): void {
    partialReasons = appendPartialReasons(partialReasons, [reason]);
    state.partialReasons = [...projectPartialReasons(partialReasons)];
  }

  function adoptDurableReasons(durable: readonly PartialReason[]): void {
    partialReasons = appendPartialReasons(partialReasons, durable);
    state.partialReasons = [...projectPartialReasons(partialReasons)];
  }

  function usageAccountingComplete(): boolean {
    const everyOperationalMetricComplete = Object.values(state.operationalMetrics).every(
      (metric) => metric.usageComplete !== false,
    );
    return everyOperationalMetricComplete && !operationalSpendMissing;
  }

  setHandler(
    getProgress,
    (): PipelineProgress => ({
      ...state,
      workflowId,
      elapsedMs: Date.now() - state.startTime,
    }),
  );

  setHandler(capellaStageProgress, (progress: CapellaStageProgress): void => {
    recordCapellaStage(progress);
  });

  const effectiveLaneBudget = input.maxConcurrency ?? input.maxLanes;
  const laneBudget = resolveLaneConcurrencyBudget({
    ...(effectiveLaneBudget !== undefined && { maxConcurrency: effectiveLaneBudget }),
    ...(input.laneInstances !== undefined && { laneInstances: input.laneInstances }),
  });
  const laneSlotPool = new LaneSlotPool(laneBudget.globalLimit);

  const activityInput: ActivityInput = {
    webUrl: input.webUrl,
    repoPath: input.repoPath,
    assessmentDate: new Date(state.startTime).toISOString().slice(0, 10),
    workflowId,
    sessionId,
    analysisClasses: [...ALL_VULN_CLASSES],
    stateContext,
    customerOutputRoute: input.customerOutputPath === undefined ? 'workspace' : 'mounted',
    ...(laneBudget.sharded && { sharded: true }),
    ...(input.configPath !== undefined && { configPath: input.configPath }),
    ...(input.pipelineTestingMode !== undefined && { pipelineTestingMode: input.pipelineTestingMode }),
    ...(input.configYAML !== undefined && { configYAML: input.configYAML }),
    ...(input.deliverablesSubdir !== undefined && { deliverablesSubdir: input.deliverablesSubdir }),
    ...(input.auditDir !== undefined && { auditDir: input.auditDir }),
    ...(input.promptDir !== undefined && { promptDir: input.promptDir }),
    ...(input.globalLlmConcurrency !== undefined && { globalLlmConcurrency: input.globalLlmConcurrency }),
    preReconConcurrency: input.preReconConcurrency ?? limitedWorkers(DEFAULT_PRE_RECON_CONCURRENCY, input.maxConcurrency),
    reconConcurrency: input.reconConcurrency ?? limitedWorkers(DEFAULT_RECON_CONCURRENCY, input.maxConcurrency),
    ...(input.targetIdsByClass !== undefined && { targetIdsByClass: input.targetIdsByClass }),
    ...(input.mergeStrategy !== undefined && { mergeStrategy: input.mergeStrategy }),
  };

  let resumeState: ResumeState | null = null;
  let resumeInProgress = false;
  // The one shared Capella settlement, once analysis has started it. The terminal paths read
  // it so a stopping run can account for a child that is still working.
  let capellaSettlement: Promise<CapellaSettlement> | null = null;
  // What durable state records for the internal `miscellaneous` class, kept current by every
  // durable summary this run reads or writes. The lane consults it before deciding admission,
  // rather than re-deciding from a queue an earlier run already settled.
  let miscellaneousOutcome: MiscellaneousOutcome | undefined;
  // Latched when a stopped run has recorded the terminal Capella state. The hard-failure path
  // does not wait for the child, so the child can still return while the terminal activity
  // yields; from that point the recorded state is final and no continuation may rewrite it.
  let capellaTerminallyProjected = false;
  // Tracks any non-cancellation failure in the `miscellaneous` lane (both during and after
  // reconciliation) so cleanup decisions see the complete class failure state, not only fixed
  // classes and failed reconciliations.
  let miscellaneousFailed = false;

  function applyDurableSummary(summary: DurableStateSummary): void {
    state.expectedAgents = [...summary.expectedAgents];
    state.participatingClasses = [...summary.participatingClasses];
    if (summary.miscellaneousOutcome !== undefined) miscellaneousOutcome = summary.miscellaneousOutcome;
  }

  /** An agent that actually ran and finished. Mutually exclusive from markSkipped. */
  function markCompleted(agentName: AgentName): void {
    if (!state.expectedAgents.includes(agentName)) return;
    if (!state.completedAgents.includes(agentName)) state.completedAgents.push(agentName);
  }

  /**
   * An expected agent that never ran because its class had nothing to exploit. It is tracked
   * only in `skippedAgents`, mutually exclusive from `completedAgents`. Pipeline resolution is
   * the union of the two lists; the summary counts them together.
   */
  function markSkipped(agentName: AgentName): void {
    if (!state.expectedAgents.includes(agentName)) return;
    if (!state.skippedAgents.includes(agentName)) state.skippedAgents.push(agentName);
  }

  async function persistSkipped(agentName: AgentName): Promise<void> {
    markSkipped(agentName);
    await deterministicActs.recordSkippedAgent(activityInput, agentName);
  }

  function shouldSkip(agentName: AgentName): boolean {
    return resumeState?.completedAgents.includes(agentName) ?? false;
  }

  function wasSkippedPreviously(agentName: AgentName): boolean {
    return resumeState?.skippedAgents?.includes(agentName) ?? false;
  }

  // Bounded so a pathological run cannot grow workflow state, and workflow history, without
  // limit; an entry past the cap is dropped silently rather than turned into a failure of its own.
  function addNonFatal(failure: NonFatalFailure): void {
    if (state.nonFatalFailures.length >= MAX_NON_FATAL_FAILURES) return;
    state.nonFatalFailures.push(failure);
  }

  function startOperation(key: string, label: string): number {
    const startedAt = Date.now();
    state.operationalStages[key] = { key, label, status: 'running', startedAt };
    return startedAt;
  }

  function completeOperation(key: string, label: string, startedAt: number): void {
    state.operationalStages[key] = {
      key,
      label,
      status: 'completed',
      startedAt,
      durationMs: Date.now() - startedAt,
    };
  }

  function failOperation(key: string, label: string, startedAt: number, message: string = OPERATION_FAILURE): void {
    state.operationalStages[key] = {
      key,
      label,
      status: 'failed',
      startedAt,
      durationMs: Date.now() - startedAt,
      error: message,
    };
  }

  async function runOperation<T>(key: string, label: string, operation: () => Promise<T>): Promise<T> {
    const startedAt = startOperation(key, label);
    try {
      const result = await operation();
      completeOperation(key, label, startedAt);
      return result;
    } catch (error) {
      failOperation(key, label, startedAt);
      throw error;
    }
  }

  /**
   * Record one Capella stage transition signalled by the SAST child workflow.
   *
   * The payload crosses a workflow boundary, so every field is revalidated here rather
   * than trusted: only model-backed stages and valid state/timing payloads are accepted.
   */
  function recordCapellaStage(progress: unknown): void {
    if (typeof progress !== 'object' || progress === null) return;
    const candidate = progress as Record<string, unknown>;
    const stageValue = candidate.stage;
    if (typeof stageValue !== 'string') return;
    const stage = CAPELLA_PROGRESS_STAGES.find((value) => value === stageValue);
    if (stage === undefined) return;
    const status = candidate.status;
    if (status !== 'running' && status !== 'completed' && status !== 'failed') return;
    const startedAt = candidate.startedAt;
    if (!Number.isSafeInteger(startedAt) || (startedAt as number) < 0) return;

    const key = `${CAPELLA_OPERATION_KEY}:${stage}`;
    const label = CAPELLA_STAGE_LABELS[stage];
    if (status === 'running') {
      state.operationalStages[key] = { key, label, status: 'running', startedAt: startedAt as number };
      return;
    }
    // Trust the child's own span for duration: the signal may be delivered after the stage
    // ended, so measuring from the parent's clock here would inflate every stage.
    const durationMs = candidate.durationMs;
    if (!Number.isSafeInteger(durationMs) || (durationMs as number) < 0) {
      return;
    }
    state.operationalStages[key] = {
      key,
      label,
      status,
      startedAt: startedAt as number,
      durationMs: durationMs as number,
      ...(status === 'failed' && { error: OPERATION_FAILURE }),
    };
  }

  function addReconciliationMetrics(
    vulnerabilityClass: ReconciliationClass,
    stage: 'enrich' | 'form',
    metrics: StageMetrics,
  ): void {
    const inferredModel =
      Object.values(state.agentMetrics).find((m) => typeof m.model === 'string' && m.model.trim() !== '')?.model ??
      input.agenticSast?.modelSpec;
    state.operationalMetrics[`reconciliation:${vulnerabilityClass}:${stage}`] = stageMetrics(metrics, inferredModel);
  }

  async function runSequentialPhase(
    phaseName: WorkflowPhase,
    agentName: AgentName,
    runAgent: (input: ActivityInput) => Promise<AgentMetrics>,
  ): Promise<void> {
    if (shouldSkip(agentName)) {
      log.info(`Skipping ${agentName} (already complete)`);
      markCompleted(agentName);
      return;
    }
    state.currentPhase = phaseName;
    state.currentAgent = agentName;
    await deterministicActs.logPhaseTransition(activityInput, phaseName, 'start');
    state.agentMetrics[agentName] = await runAgent(activityInput);
    markCompleted(agentName);
    if (input.checkpointsEnabled) await deterministicActs.saveCheckpoint(activityInput, agentName, phaseName, state);
    await deterministicActs.logPhaseTransition(activityInput, phaseName, 'complete');
  }

  async function reconcileClass(vulnerabilityClass: ReconciliationClass, sarif?: SarifRef): Promise<void> {
    const key = `reconciliation:${vulnerabilityClass}`;
    const label = `Reconcile ${vulnerabilityClass}`;
    await runOperation(key, label, async () => {
      const classDeadlineMs = reconciliationClassDeadlineFrom(Date.now());
      const baseInput = { sessionId, vulnerabilityClass, classDeadlineMs };
      const prepared = await reconciliationActs(
        'prepareClassReconciliation',
        classDeadlineMs,
        vulnerabilityClass,
      ).prepareClassReconciliation({
        ...baseInput,
        includeSastProvenance: sarif !== undefined,
      });
      if (prepared.outcome === 'already_published') {
        if (prepared.priorSpendRecorded !== true) {
          // Only flag missing spend when prior operational spend wasn't recorded for this class.
          operationalSpendMissing = true;
        }
        return;
      }

      const enriched = await reconciliationActs(
        'enrichClassSastObservations',
        classDeadlineMs,
        vulnerabilityClass,
      ).enrichClassSastObservations({
        ...baseInput,
        ...(sarif !== undefined && { sarif }),
      });
      addReconciliationMetrics(vulnerabilityClass, 'enrich', enriched.metrics);

      let formation:
        | Awaited<ReturnType<ReconciliationActivityRegistry['formClassExploitTasks']>>
        | 'singleton_fallback';
      try {
        formation = await reconciliationActs(
          'formClassExploitTasks',
          classDeadlineMs,
          vulnerabilityClass,
        ).formClassExploitTasks({
          ...baseInput,
          producerRef: prepared.ref,
          supplementalRef: enriched.ref,
        });
        addReconciliationMetrics(vulnerabilityClass, 'form', formation.metrics);
      } catch (error) {
        if (!shouldUseSingletonFallback(error)) throw error;
        const metrics = fallbackMetrics(error);
        if (metrics !== undefined) addReconciliationMetrics(vulnerabilityClass, 'form', metrics);
        formation = 'singleton_fallback';
        // Make the degradation visible in queryable state: every observation becomes its
        // own task, so duplicates are expected instead of silently absent dedup.
        const fallbackKey = `reconciliation:${vulnerabilityClass}:fallback`;
        completeOperation(fallbackKey, `Grouping skipped (${vulnerabilityClass})`, Date.now());
        log.info(
          renderSafeMessage(
            '{Class} findings could not be grouped, so each one will be tested separately. Expect duplicates in the results.',
            { vulnerabilityClass },
          ),
        );
      }

      const materialized = await reconciliationActs(
        'materializeClassExploitTasks',
        classDeadlineMs,
        vulnerabilityClass,
      ).materializeClassExploitTasks({
        ...baseInput,
        producerRef: prepared.ref,
        supplementalRef: enriched.ref,
        form: formation,
      });
      await reconciliationActs(
        'publishClassReconciliationOss',
        classDeadlineMs,
        vulnerabilityClass,
      ).publishClassReconciliationOss({
        ...baseInput,
        producerRef: prepared.ref,
        supplementalRef: enriched.ref,
        fixedTasksRef: materialized.ref,
      });
    });
  }

  function buildPipelineConfigs(): Array<{
    vulnType: VulnType;
    runVuln: () => Promise<AgentMetrics>;
    runExploit: () => Promise<AgentMetrics>;
  }> {
    return [
      {
        vulnType: 'injection',
        runVuln: () => a.runInjectionVulnAgent(activityInput),
        runExploit: () => a.runInjectionExploitAgent(activityInput),
      },
      {
        vulnType: 'xss',
        runVuln: () => a.runXssVulnAgent(activityInput),
        runExploit: () => a.runXssExploitAgent(activityInput),
      },
      {
        vulnType: 'auth',
        runVuln: () => a.runAuthVulnAgent(activityInput),
        runExploit: () => a.runAuthExploitAgent(activityInput),
      },
      {
        vulnType: 'authz',
        runVuln: () => a.runAuthzVulnAgent(activityInput),
        runExploit: () => a.runAuthzExploitAgent(activityInput),
      },
      {
        vulnType: 'ssrf',
        runVuln: () => a.runSsrfVulnAgent(activityInput),
        runExploit: () => a.runSsrfExploitAgent(activityInput),
      },
    ];
  }

  /**
   * One vulnerability class's full lane: the vuln agent, joining the shared Capella settlement,
   * reconciliation, the exploitation decision, and (if warranted) the exploit agent. Every
   * failure except cancellation is caught here and turned into a per-class result instead of
   * being rethrown, so one class failing never aborts the classes running alongside it. Whether
   * reconciliation had already started when the failure hit picks which of the two safe messages
   * and partial-reason codes the class is recorded under.
   */
  async function runVulnExploitPipeline(
    vulnType: VulnType,
    runVulnAgent: () => Promise<AgentMetrics>,
    runExploitAgent: () => Promise<AgentMetrics>,
    capella: Promise<CapellaSettlement>,
  ): Promise<VulnExploitPipelineResult> {
    const vulnAgentName = `${vulnType}-vuln` as AgentName;
    const exploitAgentName = `${vulnType}-exploit` as AgentName;
    let reconciliationStarted = false;
    let reconciliationCompleted = false;
    try {
      let vulnMetrics: AgentMetrics | null = null;
      if (shouldSkip(vulnAgentName)) {
        markCompleted(vulnAgentName);
      } else {
        vulnMetrics = await laneSlotPool.withSlots(1, 1, () => runVulnAgent());
        state.agentMetrics[vulnAgentName] = vulnMetrics;
        markCompleted(vulnAgentName);
        if (input.checkpointsEnabled)
          await deterministicActs.saveCheckpoint(activityInput, vulnAgentName, 'vulnerability-analysis', state);
      }

      // The class joins the shared Capella outcome here: reconciliation needs the settled
      // SARIF, and every class awaits the same promise, so no class waits on another class.
      const settled = await capella;
      if (settled.outcome === 'cancelled') throw settled.error;

      reconciliationStarted = true;
      await laneSlotPool.withSlots(1, 1, () => reconcileClass(vulnType, settled.sarif));
      reconciliationCompleted = true;
      const decision = await deterministicActs.checkExploitationQueue(activityInput, vulnType);
      let exploitMetrics: AgentMetrics | null = null;
      if (exploit && shouldSkip(exploitAgentName)) {
        markCompleted(exploitAgentName);
      } else if (exploit && wasSkippedPreviously(exploitAgentName) && !decision.shouldExploit) {
        markSkipped(exploitAgentName);
      } else if (exploit && decision.shouldExploit) {
        exploitMetrics = await laneSlotPool.withSlots(1, 1, () => runExploitAgent());
        if (exploitMetrics.skipped && exploitMetrics.costUsd === null) {
          operationalSpendMissing = true;
        }
        state.agentMetrics[exploitAgentName] = exploitMetrics;
        markCompleted(exploitAgentName);
        if (input.checkpointsEnabled)
          await deterministicActs.saveCheckpoint(activityInput, exploitAgentName, 'exploitation', state);
      } else if (exploit) {
        await persistSkipped(exploitAgentName);
        if (input.checkpointsEnabled)
          await deterministicActs.saveCheckpoint(activityInput, exploitAgentName, 'exploitation', state);
      }

      return {
        vulnType,
        vulnMetrics,
        exploitMetrics,
        exploitDecision: { shouldExploit: decision.shouldExploit, vulnerabilityCount: decision.vulnerabilityCount },
        error: null,
      };
    } catch (error) {
      if (hasCancellationInCauseChain(error)) throw error;
      const message =
        reconciliationStarted && !reconciliationCompleted ? CLASS_RECONCILIATION_FAILURE : CLASS_PIPELINE_FAILURE;
      if (reconciliationStarted && !reconciliationCompleted) {
        state.failedReconciliations.push({ vulnerabilityClass: vulnType, error: message });
        addPartialReason({ code: 'class_reconciliation_failed', vulnerabilityClass: vulnType });
      } else {
        addPartialReason({ code: 'class_pipeline_failed', vulnerabilityClass: vulnType });
      }
      return {
        vulnType,
        vulnMetrics: state.agentMetrics[vulnAgentName] ?? null,
        exploitMetrics: state.agentMetrics[exploitAgentName] ?? null,
        exploitDecision: null,
        error: message,
      };
    }
  }

  /** Sum lane-instance metrics into the class-level record (instance count kept in numTurns' place). */
  function aggregateLaneInstanceMetrics(metrics: readonly AgentMetrics[]): AgentMetrics {
    const recorded = metrics.filter((m) => !m.skipped);
    const firstCheckpoint = metrics.find((m) => m.checkpoint !== undefined)?.checkpoint;
    if (metrics.length > 0 && recorded.length === 0) {
      return {
        durationMs: metrics.reduce((sum, m) => sum + m.durationMs, 0),
        inputTokens: null,
        outputTokens: null,
        cacheReadTokens: null,
        cacheWriteTokens: null,
        costUsd: null,
        numTurns: null,
        skipped: true,
        ...(firstCheckpoint !== undefined && { checkpoint: firstCheckpoint }),
      };
    }
    return {
      durationMs: recorded.reduce((sum, m) => sum + m.durationMs, 0),
      inputTokens: sumOrNull(recorded.map((m) => m.inputTokens)),
      outputTokens: sumOrNull(recorded.map((m) => m.outputTokens)),
      cacheReadTokens: sumOrNull(recorded.map((m) => m.cacheReadTokens)),
      cacheWriteTokens: sumOrNull(recorded.map((m) => m.cacheWriteTokens)),
      costUsd: sumOrNull(recorded.map((m) => m.costUsd)),
      numTurns: sumOrNull(recorded.map((m) => m.numTurns)),
      ...(recorded.some((m) => m.model !== undefined) && { model: recorded.find((m) => m.model !== undefined)?.model }),
      ...(firstCheckpoint !== undefined && { checkpoint: firstCheckpoint }),
    };
  }

  function sumOrNull(values: readonly (number | null)[]): number | null {
    if (values.some((value) => value === null)) return null;
    return values.reduce((sum: number, value) => sum + (value ?? 0), 0);
  }

  function aggregatePipelineResults(results: PromiseSettledResult<VulnExploitPipelineResult>[]): void {
    const cancelled = results.find(
      (result): result is PromiseRejectedResult =>
        result.status === 'rejected' && hasCancellationInCauseChain(result.reason),
    );
    if (cancelled) throw cancelled.reason;

    const failed: { vulnType: VulnClass; error: string }[] = [];
    const unattributable: string[] = [];
    for (const result of results) {
      if (result.status === 'fulfilled') {
        if (result.value.error !== null) failed.push({ vulnType: result.value.vulnType, error: result.value.error });
      } else {
        unattributable.push(CLASS_PIPELINE_FAILURE);
      }
    }
    if (failed.length === 0 && unattributable.length === 0) return;
    // Fail the whole phase when every class failed, or when any result is unattributable.
    // A class pipeline catches its own errors and reports them in `error`, so a rejected
    // thunk means a failure escaped that path and cannot be pinned to one class, which is
    // never safe to downgrade to a partial run.
    if (failed.length + unattributable.length === ALL_VULN_CLASSES.length || unattributable.length > 0) {
      const errors = [...failed.map((failure) => `${failure.vulnType}: ${failure.error}`), ...unattributable];
      throw ApplicationFailure.nonRetryable(
        'The vulnerability analysis phase failed and the scan cannot continue. Re-running this workspace retries it from the last checkpoint.',
        failureType('PipelineFailedError'),
        [{ failures: errors }],
      );
    }
    state.failedPipelines = failed;
  }

  /**
   * The failed projection shared by every Capella outcome that produced no usable result:
   * an infrastructure failure, and a parent that stopped while the child was still running.
   * `startedAt` is the operation's real start, so a projection made after the status already
   * moved on still records the true duration.
   */
  function projectCapellaWorkflowFailure(message: string, startedAt: number): void {
    if (capellaTerminallyProjected) return;
    state.agenticSast = {
      status: 'failed',
      failedStage: 'workflow',
      failedStageLabel: capellaTerminalStageLabel('workflow'),
      error: message,
      completedStages: [],
      warnings: [],
      durationMs: Date.now() - startedAt,
    };
    failOperation(CAPELLA_OPERATION_KEY, CAPELLA_OPERATION_LABEL, startedAt, message);
  }

  /**
   * The one recovery for a Capella failure that returned no result of its own: the failed
   * projection, its single durable reason, and one non-fatal entry.
   */
  function projectCapellaInfrastructureFailure(startedAt: number): void {
    if (capellaTerminallyProjected) return;
    projectCapellaWorkflowFailure(CAPELLA_INFRASTRUCTURE_FAILURE, startedAt);
    addPartialReason({ code: 'agentic_sast_failed', stage: 'workflow' });
    addNonFatal({ phase: 'agentic-sast', error: CAPELLA_INFRASTRUCTURE_FAILURE });
  }

  /**
   * Run Capella as a child workflow when agentic SAST is configured, or pass through a
   * pre-supplied SARIF report unchanged when it is not. Every outcome this function can observe,
   * whether success, reduced coverage, a Capella-reported failure, or an escaped exception, is
   * projected into `state.agenticSast` and, where relevant, a durable partial reason before
   * returning, so a caller reads the settled SARIF (`undefined` on anything but success) without
   * needing its own failure-handling path.
   */
  async function runCapella(
    codemapRef?: { readonly dirPath: string; readonly manifestSha256: string },
  ): Promise<SarifRef | undefined> {
    if (input.agenticSast === undefined) {
      state.agenticSast = { status: 'disabled' };
      return input.sastSarif;
    }

    const startedAt = startOperation(CAPELLA_OPERATION_KEY, CAPELLA_OPERATION_LABEL);
    state.agenticSast = { status: 'running', startedAt };
    const auditRoot = (input.auditDir ?? '/app/workspaces').replace(/\/+$/, '');
    const capellaInput: CapellaWorkflowInput = {
      repoPath: input.repoPath,
      artifactRoot: `${auditRoot}/${sessionId}/.shannon/capella`,
      workflowLogPath: `${auditRoot}/${sessionId}/.shannon/workflow.log`,
      promptDir: input.promptDir ?? '/app/apps/worker/prompts',
      codePathAvoids: [...input.agenticSast.codePathAvoids],
      codePathFocus: [...input.agenticSast.codePathFocus],
      modelSpec: input.agenticSast.modelSpec,
      capellaFormatVersion: input.agenticSast.capellaFormatVersion,
      promptSetVersion: input.agenticSast.promptSetVersion,
      pipelineTestingMode: input.pipelineTestingMode ?? false,
      ...(codemapRef !== undefined && { codemapRef }),
      ...(input.globalLlmConcurrency !== undefined && { globalLlmConcurrency: input.globalLlmConcurrency }),
      ...(input.capellaTriageWorkers !== undefined
        ? { triageWorkers: input.capellaTriageWorkers }
        : input.maxConcurrency !== undefined
          ? { triageWorkers: limitedWorkers(CAPELLA_TRIAGE_CONCURRENCY, input.maxConcurrency) }
          : {}),
      ...(input.capellaAuditWorkers !== undefined
        ? { auditWorkers: input.capellaAuditWorkers }
        : input.maxConcurrency !== undefined
          ? { auditWorkers: limitedWorkers(CAPELLA_AUDIT_CONCURRENCY, input.maxConcurrency) }
          : {}),
      // Verdict shard widths are ALWAYS set so the shard plan rides the stage fingerprint cleanly
      // and a changed grouping never adopts stale checkpoints.
      reviewWorkers: input.capellaReviewWorkers ?? limitedWorkers(CAPELLA_REVIEW_CONCURRENCY, input.maxConcurrency),
      criticWorkers:
        input.capellaCriticWorkers ?? limitedWorkers(CAPELLA_VERDICT_DEFAULT_CONCURRENCY, input.maxConcurrency),
      confirmWorkers:
        input.capellaConfirmWorkers ?? limitedWorkers(CAPELLA_VERDICT_DEFAULT_CONCURRENCY, input.maxConcurrency),
      calibrateWorkers:
        input.capellaCalibrateWorkers ?? limitedWorkers(CAPELLA_VERDICT_DEFAULT_CONCURRENCY, input.maxConcurrency),
    };
    const researchFactor = researchBudgetFactor(capellaInput.auditWorkers ?? CAPELLA_AUDIT_CONCURRENCY);

    try {
      const result = await executeChild(capellaWorkflow, {
        ...CAPELLA_CHILD_WORKFLOW_OPTIONS,
        workflowExecutionTimeout: capellaChildWorkflowTimeoutMs(researchFactor),
        workflowId: `${workflowId}-capella`,
        args: [capellaInput],
      });
      // A run that already stopped owns the terminal Capella state. Its projection is made
      // while this child is still working, so a late result must write nothing: not the
      // status, not the operational stage, not the metrics the summary was computed from.
      if (capellaTerminallyProjected) return undefined;

      const metricKey = result.status === 'succeeded' ? 'agentic-sast:export' : `agentic-sast:${result.failedStage}`;
      state.operationalMetrics[metricKey] = capellaMetrics(result, input.agenticSast.modelSpec);
      if (result.status === 'succeeded') {
        // Only reductions that lost real coverage or a whole finding make the run partial;
        // hygiene reductions (malformed model output, salvage, rejected duplicates) are recorded
        // as evidence but tolerated. Display coverage follows the same split so `shannon status`
        // agrees with the terminal state, while `reductions` still carries the full list.
        const nonTolerableReductions = (result.reductions ?? []).filter(
          (reduction) => !reductionIsTolerable(reduction),
        );
        state.agenticSast = {
          status: 'succeeded',
          findingCount: result.findingCount,
          sarifSha256: result.sarif.sha256,
          coverage: nonTolerableReductions.length > 0 ? 'reduced' : 'complete',
          warnings: [...result.warnings],
          durationMs: result.durationMs,
          ...(result.reductions !== undefined && { reductions: result.reductions }),
          ...(result.recoveredFailure !== undefined && { recoveredFailure: result.recoveredFailure }),
        };
        completeOperation(CAPELLA_OPERATION_KEY, CAPELLA_OPERATION_LABEL, startedAt);
        // One durable reason per non-tolerable reduction (research before export); each renders
        // its own bounded safe message. A child that reports reduced coverage without any
        // structured reduction keeps the bare code, so an unclassified coverage loss is never
        // silently accepted.
        const coverageReducedWithoutDetail = result.coverage === 'reduced' && (result.reductions ?? []).length === 0;
        const reasons = coverageReducedWithoutDetail
          ? [{ code: 'agentic_sast_reduced' } satisfies PartialReason]
          : nonTolerableReductions.map(partialReasonFromReduction);
        for (const reason of reasons) {
          addPartialReason(reason);
          addNonFatal({ phase: 'agentic-sast', error: projectPartialReasons([reason])[0]?.message ?? '' });
        }
        return result.sarif;
      }

      const safeFailureMessage = isCapellaSafeFailureMessage(result.error)
        ? result.error
        : 'An agentic SAST step failed.';
      state.agenticSast = {
        status: 'failed',
        failedStage: result.failedStage,
        failedStageLabel: capellaTerminalStageLabel(result.failedStage),
        error: safeFailureMessage,
        ...(result.errorCode !== undefined && { errorCode: result.errorCode }),
        completedStages: [...result.completedStages],
        warnings: [...result.warnings],
        durationMs: result.durationMs,
      };
      addPartialReason({ code: 'agentic_sast_failed', stage: result.failedStage });
      failOperation(CAPELLA_OPERATION_KEY, CAPELLA_OPERATION_LABEL, startedAt, safeFailureMessage);
      addNonFatal({
        phase: 'agentic-sast',
        error: safeFailureMessage,
      });
      return undefined;
    } catch (error) {
      if (hasCancellationInCauseChain(error)) throw error;
      projectCapellaInfrastructureFailure(startedAt);
      return undefined;
    }
  }

  /**
   * Start the one shared Capella settlement. The returned promise is total: the classes that
   * join it later must never observe a background rejection, so a non-cancellation failure
   * resolves as the shared no-SARIF outcome and only cancellation is carried through.
   */
  async function settleCapella(
    codemapRef?: { readonly dirPath: string; readonly manifestSha256: string },
  ): Promise<CapellaSettlement> {
    try {
      const sarif = await runCapella(codemapRef);
      if (sarif === undefined) return { outcome: 'settled' };
      return { outcome: 'settled', sarif };
    } catch (error) {
      if (hasCancellationInCauseChain(error)) return { outcome: 'cancelled', error };
      // `runCapella` projects every failure it can see, so an escape means that projection
      // itself failed partway; only the part it never reached is recovered here, and it is one
      // shared Capella outcome, never five separate class failures. Nothing in this recovery
      // may reject: on some paths no class ever joins, and an unobserved rejection in the
      // workflow VM is escalated rather than dropped.
      const running = state.agenticSast;
      try {
        if (running.status === 'running') projectCapellaInfrastructureFailure(running.startedAt);
      } catch {
        try {
          log.warn('Capella failure projection did not complete', { code: 'CAPELLA_PROJECTION_FAILED' });
        } catch {
          // Even the warning is best-effort. A log that cannot be written must not turn the
          // settlement every class joins into a rejected promise.
        }
      }
      return { outcome: 'settled' };
    }
  }

  /**
   * The Capella child runs under wait-for-cancellation, so a cancelled parent observes its
   * settlement before projecting the terminal state. Waiting never replaces the cancellation
   * this path is already reporting.
   */
  async function awaitCapellaSettlement(settlement: Promise<CapellaSettlement>): Promise<void> {
    try {
      await settlement;
    } catch {
      log.warn('Capella settlement did not resolve while the scan was stopping', {
        code: 'CAPELLA_SETTLEMENT_FAILED',
      });
    }
  }

  /**
   * A Capella child that never returned recorded no complete operational metric, so a run that
   * stops while it is still running reports the stage as failed and its spend as incomplete
   * rather than inventing either. A stopped run carries no partial reasons, so none is added.
   */
  function projectUnfinishedCapella(): void {
    const running = state.agenticSast;
    if (running.status !== 'running') return;
    projectCapellaWorkflowFailure(CAPELLA_UNFINISHED, running.startedAt);
    capellaTerminallyProjected = true;
    operationalSpendMissing = true;
  }

  /**
   * The internal `miscellaneous` class: findings outside the five fixed vulnerability classes,
   * carried through the same reconciliation and exploitation-decision path those classes use.
   * Its outcome is durably recorded (not just success/failure) so a resumed run knows whether
   * the class was ever admitted for exploitation, rather than re-deciding admission from scratch.
   */
  async function runMiscellaneousPipeline(effectiveSarif: SarifRef | undefined): Promise<void> {
    // This lane records no operational stage of its own. It is a span around work that
    // already reports itself -- `reconcileClass('miscellaneous')` and the miscellaneous
    // exploit agent -- so a row here would count both a second time.
    //
    // An earlier run already settled this class. Re-deciding admission would ask durable state to
    // move backwards, which fails closed and would be recorded as a class failure that never
    // happened; re-running the lane would also repeat work that run already paid for.
    if (miscellaneousLaneIsSettled(miscellaneousOutcome)) {
      if (miscellaneousOutcome === 'completed') markCompleted('miscellaneous-exploit');
      return;
    }
    let reconciliationCompleted = false;
    try {
      if (effectiveSarif !== undefined) {
        await seedMiscellaneousActs.seedEmptyProducerQueue({ sessionId });
        await laneSlotPool.withSlots(1, 1, () => reconcileClass('miscellaneous', effectiveSarif));
      }
      reconciliationCompleted = true;
      const decision = await deterministicActs.checkExploitationQueue(activityInput, 'miscellaneous' as VulnType);
      let outcome: MiscellaneousOutcome;
      if (!exploit) {
        outcome = 'exploitation_disabled';
      } else if (!decision.shouldExploit) {
        outcome = 'not_actionable';
      } else {
        const admitted = await deterministicActs.persistMiscellaneousOutcome(activityInput, 'expected');
        applyDurableSummary(admitted);
        if (!shouldSkip('miscellaneous-exploit')) {
          const miscMetrics = await laneSlotPool.withSlots(1, 1, () =>
            a.runMiscellaneousExploitAgent(activityInput),
          );
          if (miscMetrics.skipped && miscMetrics.costUsd === null) {
            operationalSpendMissing = true;
          }
          state.agentMetrics['miscellaneous-exploit'] = miscMetrics;
        }
        outcome = 'completed';
      }
      const persisted = await deterministicActs.persistMiscellaneousOutcome(activityInput, outcome);
      applyDurableSummary(persisted);
      if (outcome === 'completed') {
        markCompleted('miscellaneous-exploit');
      }
    } catch (error) {
      if (hasCancellationInCauseChain(error)) throw error;
      miscellaneousFailed = true;
      const message = reconciliationCompleted ? MISCELLANEOUS_PIPELINE_FAILURE : CLASS_RECONCILIATION_FAILURE;
      if (!reconciliationCompleted) {
        state.failedReconciliations.push({ vulnerabilityClass: 'miscellaneous', error: message });
        addPartialReason({ code: 'class_reconciliation_failed', vulnerabilityClass: 'miscellaneous' });
      } else {
        addPartialReason({ code: 'class_pipeline_failed', vulnerabilityClass: 'miscellaneous' });
      }
      addNonFatal({
        phase: reconciliationCompleted ? 'miscellaneous-pipeline' : 'reconciliation:miscellaneous',
        error: message,
      });
    }
  }

  /**
   * The sixth exploitation lane. It joins the same settled Capella SARIF the five fixed classes
   * join and runs concurrently with them, rather than trailing them serially. Only cancellation
   * escapes; runMiscellaneousPipeline reports every other outcome as durable state and non-fatal reasons.
   */
  async function runMiscellaneousExploitLane(capella: Promise<CapellaSettlement>): Promise<void> {
    const settled = await capella;
    if (settled.outcome === 'cancelled') throw settled.error;
    if (settled.sarif !== undefined) {
      await runMiscellaneousPipeline(settled.sarif);
      return;
    }
    if (miscellaneousOutcome === 'expected') {
      await runMiscellaneousPipeline(undefined);
    } else if (miscellaneousOutcome === 'completed') {
      markCompleted('miscellaneous-exploit');
    }
  }

  function recordAssemblyOmissions(failedClasses: readonly ReconciliationClass[]): void {
    for (const vulnerabilityClass of failedClasses) {
      // The append rules drop the omission when the class already carries an upstream reason.
      addPartialReason({ code: 'report_class_omitted', vulnerabilityClass });
      const isAnalysisClass = (ALL_VULN_CLASSES as readonly string[]).includes(vulnerabilityClass);
      if (isAnalysisClass && !(activityInput.failedClasses ?? []).includes(vulnerabilityClass as VulnClass)) {
        activityInput.failedClasses = [...(activityInput.failedClasses ?? []), vulnerabilityClass as VulnClass];
      }
    }
  }

  /** True only for the exact retryable SARIF-render failure type after its own activity retry policy exhausted; nothing else may trigger degraded finalization. */
  function isSarifRenderExhaustion(error: unknown): boolean {
    return applicationFailureInChain(error)?.type === 'ReportSarifRenderError';
  }

  /**
   * Drive the durable report state machine from wherever a fresh or resumed run finds it
   * (pending, draft, or finalized) through to a finalized, surfaced report. Each stage below
   * persists its result before the next stage begins, so a crash mid-pipeline resumes from the
   * last persisted stage instead of re-running work that already completed.
   */
  async function finalizeReportPipeline(): Promise<void> {
    state.currentPhase = 'reporting';
    state.currentAgent = 'report';
    await deterministicActs.logPhaseTransition(activityInput, 'reporting', 'start');

    if (state.reportProgress === undefined) {
      const renumberFailed: ReconciliationClass[] = [];
      if (exploit) {
        for (const vulnerabilityClass of state.participatingClasses) {
          if (!state.completedAgents.includes(`${vulnerabilityClass}-exploit`)) continue;
          const key = `report:renumber:${vulnerabilityClass}`;
          try {
            await runOperation(key, `Renumber ${vulnerabilityClass}`, () =>
              deterministicActs.renumberClassFindings(activityInput, vulnerabilityClass),
            );
          } catch (error) {
            if (hasCancellationInCauseChain(error)) throw error;
            renumberFailed.push(vulnerabilityClass);
            addPartialReason({ code: 'report_renumber_failed', vulnerabilityClass });
            addNonFatal({ phase: key, error: REPORT_RENUMBER_FAILURE });
          }
        }
      }
      state.reportProgress = await runOperation('report:initialize', 'Initialize report state', () =>
        deterministicActs.initializeReportProgress(activityInput, renumberFailed, partialReasons),
      );
      adoptDurableReasons(state.reportProgress.partial_reasons);
    }

    if (state.reportProgress.stage === 'pending') {
      const assembled = await runOperation('report:assemble', 'Assemble report inputs', () =>
        deterministicActs.assembleReportActivity(activityInput, exploit),
      );
      recordAssemblyOmissions(assembled.failedClasses);
      const reportMetrics = await a.runReportAgent(activityInput, exploit);
      state.agentMetrics.report = reportMetrics;
      if (reportMetrics.checkpoint === undefined) {
        throw ApplicationFailure.nonRetryable(
          'The report was written but could not be saved. Re-running this workspace retries the reporting phase without repeating the analysis.',
          failureType('ReportDraftError'),
        );
      }
      state.reportProgress = {
        stage: 'draft',
        renumber_failed_classes: [...state.reportProgress.renumber_failed_classes],
        partial_reasons: [...state.reportProgress.partial_reasons],
        model_checkpoint: reportMetrics.checkpoint,
      };
    }

    if (state.reportProgress.stage === 'draft' && state.reportProgress.canonical_checkpoint === undefined) {
      let canonicalCheckpoint = state.reportProgress.model_checkpoint;
      if (exploit) {
        try {
          const compacted = await runOperation('report:compact', 'Compact report findings', () =>
            deterministicActs.compactReportFindings(activityInput),
          );
          canonicalCheckpoint = compacted.checkpoint ?? canonicalCheckpoint;
        } catch (error) {
          if (hasCancellationInCauseChain(error)) throw error;
          addPartialReason({ code: 'report_compaction_failed' });
          addNonFatal({ phase: 'report:compact', error: REPORT_COMPACTION_FAILURE });
        }
      }
      state.reportProgress = await runOperation('report:checkpoint', 'Saving report progress', () =>
        deterministicActs.persistCanonicalReportProgress(activityInput, canonicalCheckpoint, partialReasons),
      );
      adoptDurableReasons(state.reportProgress.partial_reasons);
    }

    let finalized: FinalizeReportActivityResult;
    try {
      finalized = await runOperation('report:finalize', 'Finalize report outputs', () =>
        finalReportActs.finalizeReportOutputs(activityInput),
      );
    } catch (error) {
      if (hasCancellationInCauseChain(error)) throw error;
      // Only the exact retryable SARIF render type may degrade, and only after its ordinary
      // three-attempt policy exhausted. The degraded call still adopts a coherent earlier
      // commit first, so a prior committed finalization keeps its committed disposition.
      if (!isSarifRenderExhaustion(error)) throw error;
      addPartialReason({ code: 'report_sarif_failed' });
      const canonicalProgress = state.reportProgress;
      if (canonicalProgress.stage !== 'draft' || canonicalProgress.canonical_checkpoint === undefined) {
        throw ApplicationFailure.nonRetryable(
          'The report could not save its reduced-output state. Re-running this workspace retries reporting.',
          failureType('ReportDraftError'),
        );
      }
      // Persist the limitation before producing replacement outputs so report.json, Markdown,
      // PDF, session state, and CLI status all derive from the same durable reason set.
      state.reportProgress = await deterministicActs.persistCanonicalReportProgress(
        activityInput,
        canonicalProgress.canonical_checkpoint,
        partialReasons,
      );
      adoptDurableReasons(state.reportProgress.partial_reasons);
      finalized = await runOperation('report:finalize-degraded', 'Finalize report without SARIF', () =>
        finalReportActs.finalizeReportOutputs(activityInput, true),
      );
    }
    state.reportProgress = await runOperation('report:terminal', 'Saving final report state', () =>
      deterministicActs.persistFinalizedReportProgress(activityInput, finalized.checkpoint, finalized.manifestSha256, {
        sarifDisposition: finalized.sarifDisposition,
        pdfProvenance: finalized.pdfProvenance,
        partialReasons,
      }),
    );
    adoptDurableReasons(state.reportProgress.partial_reasons);
    markCompleted('report');

    if (finalized.warningCount > 0) {
      addNonFatal({ phase: 'report-output', error: 'One or more derived report outputs emitted warnings.' });
    }
    try {
      const surfaced = await runOperation('report:surface', 'Surface customer report', () =>
        surfaceReportActs.surfaceReportOutputs(activityInput),
      );
      if (surfaced.warningCount > 0) {
        addNonFatal({ phase: 'report-surface', error: 'One or more customer report copies emitted warnings.' });
      }
    } catch (error) {
      if (hasCancellationInCauseChain(error)) throw error;
      addNonFatal({
        phase: 'report-surface',
        error: 'Customer report copies could not be refreshed; canonical outputs remain finalized.',
      });
    }
    await deterministicActs.logPhaseTransition(activityInput, 'reporting', 'complete');
  }

  try {
    const durable = await deterministicActs.initializeDurableScanState(activityInput, exploit, stateContext);
    applyDurableSummary(durable);

    if (!authOnly && input.resumeFromWorkspace) {
      resumeInProgress = true;
      // The new workflow id lands in session.json before anything that can reject the resume, so a
      // validation or checkpoint-restore failure still leaves the CLI an attempt to follow.
      await deterministicActs.registerResumeAttempt(activityInput, input.terminatedWorkflows ?? []);
      resumeState = await deterministicActs.loadResumeState(input.resumeFromWorkspace, input.webUrl, input.repoPath, {
        ...(input.deliverablesSubdir !== undefined && { deliverablesSubdir: input.deliverablesSubdir }),
        expectedExploit: exploit,
        workflowId: activityInput.workflowId,
      });
      state.expectedAgents = [...resumeState.expectedAgents];
      state.participatingClasses = [...resumeState.participatingClasses];
      if (resumeState.miscellaneousOutcome !== undefined) miscellaneousOutcome = resumeState.miscellaneousOutcome;

      const expectedAgentNames = resumeState.expectedAgents.filter(isAgentName);
      const incompleteAgents = expectedAgentNames.filter(
        (agentName) => !resumeState?.completedAgents.includes(agentName),
      );
      const restoredState = await deterministicActs.restoreWorkspaceCheckpoint(
        input.repoPath,
        resumeState.checkpointHash,
        incompleteAgents,
        input.deliverablesSubdir,
        {
          workspaceName: input.resumeFromWorkspace,
          expectedUrl: input.webUrl,
          workflowId: activityInput.workflowId,
          expectedExploit: exploit,
          expectedAgents: expectedAgentNames,
          participatingClasses: resumeState.participatingClasses,
          ...(resumeState.reportProgress !== undefined && { reportProgress: resumeState.reportProgress }),
        },
      );
      if (restoredState !== undefined) {
        resumeState = restoredState;
        state.expectedAgents = [...resumeState.expectedAgents];
        state.participatingClasses = [...resumeState.participatingClasses];
        if (resumeState.miscellaneousOutcome !== undefined) miscellaneousOutcome = resumeState.miscellaneousOutcome;
      }
      partialReasons = [];
      state.partialReasons = [];
      if (resumeState.reportProgress !== undefined) {
        state.reportProgress = resumeState.reportProgress;
        adoptDurableReasons(resumeState.reportProgress.partial_reasons);
      } else {
        delete state.reportProgress;
      }
      await deterministicActs.recordResumeAttempt(
        activityInput,
        resumeState.checkpointHash,
        resumeState.originalWorkflowId,
        resumeState.completedAgents,
      );
      for (const agentName of resumeState.completedAgents) {
        if (isAgentName(agentName)) markCompleted(agentName);
      }
      for (const agentName of resumeState.skippedAgents ?? []) {
        if (isAgentName(agentName)) markSkipped(agentName);
      }
      resumeInProgress = false;
    }

    const shouldSkipPreflight =
      input.skipPreflight === true || input.entryStage === 'L2' || input.entryStage === 'L4';

    if (!shouldSkipPreflight) {
      state.currentPhase = 'preflight';
      state.currentAgent = null;
      await runOperation('preflight', 'Preflight', () => preflightActs.runPreflightValidation(activityInput));
      if (!authOnly) {
        const startedAt = startOperation('cyber-access', 'Cyber access verification');
        try {
          const verification = await preflightActs.runCyberAccessVerification(activityInput);
          if (verification.gated) {
            completeOperation('cyber-access', 'Cyber access verification', startedAt);
          } else {
            delete state.operationalStages['cyber-access'];
          }
        } catch (error) {
          failOperation('cyber-access', 'Cyber access verification', startedAt);
          throw error;
        }
      }

      if (validateModel) {
        state.status = 'completed';
        state.currentPhase = null;
        state.summary = computeSummary(state, usageAccountingComplete());
        await deterministicActs.logWorkflowComplete(activityInput, toWorkflowSummary(state, 'completed'));
        return state;
      }

      await preflightActs.syncPlaywrightStealthConfig(activityInput);

      state.currentPhase = 'auth-validation';
      state.currentAgent = 'validate-authentication';
      const authMetrics = await authValidationActs.runAuthenticationValidation(activityInput);
      if (authMetrics !== null) state.agentMetrics['validate-authentication'] = authMetrics;
      state.currentAgent = null;

      // Auth-only runs stop here; a null result means no authentication block, which is a misconfig.
      if (authOnly) {
        if (authMetrics === null) {
          throw ApplicationFailure.nonRetryable(
            'An auth-validation run needs an authentication block in the config. Add one, or drop --validate-auth.',
            failureType('ConfigurationError'),
          );
        }
        state.status = 'completed';
        state.currentPhase = null;
        state.summary = computeSummary(state, usageAccountingComplete());
        await deterministicActs.logWorkflowComplete(activityInput, toWorkflowSummary(state, 'completed'));
        return state;
      }
    }

    await deterministicActs.initDeliverableGit(activityInput);
    await deterministicActs.syncCodePathDenyRules(activityInput);

    const allExpectedDone = state.expectedAgents.every(
      (agentName) => state.completedAgents.includes(agentName) || state.skippedAgents.includes(agentName),
    );
    // Resumes that retry a failed class reopen the report in loadResumeState, so an authored report
    // here means only reporting remains.
    const reportAlreadyAuthored = reportIsAuthored(resumeState?.reportProgress?.stage);
    const EXPLOIT_AGENT_BY_CLASS: Readonly<
      Record<
        ReconciliationClass,
        'injection-exploit' | 'xss-exploit' | 'auth-exploit' | 'ssrf-exploit' | 'authz-exploit' | 'miscellaneous-exploit'
      >
    > = {
      injection: 'injection-exploit',
      xss: 'xss-exploit',
      auth: 'auth-exploit',
      ssrf: 'ssrf-exploit',
      authz: 'authz-exploit',
      miscellaneous: 'miscellaneous-exploit',
    };

    const STAGE_INDEX: Readonly<Record<EntryStage, number>> = {
      L0: 0,
      L1: 1,
      L2: 2,
      L3: 3,
      L4: 4,
    };
    const entryStage: EntryStage = input.entryStage ?? 'L0';
    const stopAfterStage: EntryStage =
      input.stopAfterStage ?? (input.triggerL4After === false ? 'L3' : 'L4');
    const entryIdx = STAGE_INDEX[entryStage];
    const stopIdx = STAGE_INDEX[stopAfterStage];
    const hasSubsetSelection =
      (input.l0Subtasks !== undefined && input.l0Subtasks.length > 0) ||
      (input.targetClasses !== undefined && input.targetClasses.length > 0) ||
      (input.targetIdsByClass !== undefined && Object.keys(input.targetIdsByClass).length > 0);
    // Unrestricted L0 -> L4 runs (including zero_llm_e2e global verification) follow the classic
    // production orchestration below so end-to-end barrier/sharding/Sast overlap is verified verbatim.
    const isTargetedRange =
      hasSubsetSelection || entryStage !== 'L0' || stopAfterStage !== 'L4';

    if (isTargetedRange) {
      let l1Sarif: SarifRef | undefined;

      // L0: Context & Recon (selective pre-recon / recon)
      if (entryIdx <= 0 && stopIdx >= 0) {
        const sub = input.l0Subtasks;
        const runPreRecon = sub === undefined || sub.length === 0 || sub.includes('pre-recon');
        const runRecon = sub === undefined || sub.length === 0 || sub.includes('recon');
        if (runPreRecon) {
          await runSequentialPhase('pre-recon', 'pre-recon', a.runPreReconAgent);
        }
        if (runRecon) {
          await runSequentialPhase('recon', 'recon', a.runReconAgent);
        }
      }

      // L1: Discovery (selective vuln-analysis classes + optional Capella SAST)
      if (entryIdx <= 1 && stopIdx >= 1) {
        const shouldRunCapella =
          input.includeCapella === true || (input.includeCapella !== false && input.agenticSast !== undefined);
        let l1CapellaPromise: Promise<CapellaSettlement> | null = null;
        if (shouldRunCapella) {
          let stage0CodemapRef: { readonly dirPath: string; readonly manifestSha256: string } | undefined;
          try {
            const ref = await deterministicActs.buildStaticCodemap(activityInput);
            stage0CodemapRef = { dirPath: ref.dirPath, manifestSha256: ref.manifestSha256 };
          } catch {
            log.warn('Stage-0 static codemap failed on targeted L1 path, continuing without codemapRef');
          }
          l1CapellaPromise = settleCapella(stage0CodemapRef);
          capellaSettlement = l1CapellaPromise;
          if (input.maxConcurrency !== undefined) {
            const settled = await l1CapellaPromise;
            if (settled.outcome === 'cancelled') throw settled.error;
            l1Sarif = settled.sarif;
          }
        }

        const fixedSet =
          input.targetClasses && input.targetClasses.length > 0
            ? new Set(input.targetClasses)
            : new Set<ReconciliationClass>(ALL_VULN_CLASSES);
        const l1Configs = buildPipelineConfigs().filter((cfg) => fixedSet.has(cfg.vulnType));

        if (l1Configs.length > 0) {
          state.currentPhase = 'vulnerability-exploitation';
          state.currentAgent = 'targeted-l1';
          await deterministicActs.logPhaseTransition(activityInput, 'vulnerability-exploitation', 'start');
          const l1Results = await Promise.allSettled(
            l1Configs.map(async (cfg) => {
              const vulnAgentName = `${cfg.vulnType}-vuln` as AgentName;
              if (shouldSkip(vulnAgentName)) {
                log.info(`Skipping ${vulnAgentName} on targeted L1 resume (already complete)`);
                markCompleted(vulnAgentName);
                return cfg.vulnType;
              }
              const metrics = await laneSlotPool.withSlots(1, 1, () => cfg.runVuln());
              state.agentMetrics[vulnAgentName] = metrics;
              markCompleted(vulnAgentName);
              return cfg.vulnType;
            }),
          );
          const l1Rej = l1Results.find((r): r is PromiseRejectedResult => r.status === 'rejected');
          if (l1Rej) throw l1Rej.reason;
          await deterministicActs.logPhaseTransition(activityInput, 'vulnerability-exploitation', 'complete');
        }

        if (l1CapellaPromise !== null) {
          const settled = await l1CapellaPromise;
          if (settled.outcome === 'cancelled') throw settled.error;
          l1Sarif = settled.sarif;
        }
      }

      // L2: Reconciliation & Risk Queue materialization (single-class or full-class)
      let executedL2Classes: readonly ReconciliationClass[] | undefined;
      if (entryIdx <= 2 && stopIdx >= 2) {
        const effectiveSarif =
          input.useCapellaSarif === false ? input.sastSarif : (l1Sarif ?? input.existingCapellaSarif ?? input.sastSarif);
        const l2Classes: readonly ReconciliationClass[] =
          input.targetClasses && input.targetClasses.length > 0
            ? input.targetClasses
            : input.targetIdsByClass !== undefined && Object.keys(input.targetIdsByClass).length > 0
              ? (Object.keys(input.targetIdsByClass) as ReconciliationClass[])
              : effectiveSarif !== undefined
                ? [...ALL_VULN_CLASSES, 'miscellaneous']
                : [...ALL_VULN_CLASSES];

        state.currentPhase = 'vulnerability-exploitation';
        state.currentAgent = 'targeted-l2';
        await deterministicActs.logPhaseTransition(activityInput, 'vulnerability-exploitation', 'start');
        const l2Results = await Promise.allSettled(
          l2Classes.map(async (vulnClass) => {
            if (vulnClass === 'miscellaneous') {
              if (effectiveSarif === undefined) return;
              await seedMiscellaneousActs.seedEmptyProducerQueue({ sessionId });
              await laneSlotPool.withSlots(1, 1, () => reconcileClass('miscellaneous', effectiveSarif));
              await deterministicActs.checkExploitationQueue(activityInput, 'miscellaneous' as VulnType);
              return;
            }
            await laneSlotPool.withSlots(1, 1, () => reconcileClass(vulnClass, effectiveSarif));
            await deterministicActs.checkExploitationQueue(activityInput, vulnClass as VulnType);
          }),
        );
        const l2Rej = l2Results.find((r): r is PromiseRejectedResult => r.status === 'rejected');
        if (l2Rej) throw l2Rej.reason;
        executedL2Classes = l2Classes;
        await deterministicActs.logPhaseTransition(activityInput, 'vulnerability-exploitation', 'complete');
      }

      // L3: Active Exploit Verification (class and/or Risk ID subset)
      if (entryIdx <= 3 && stopIdx >= 3) {
        state.currentPhase = 'vulnerability-exploitation';
        state.currentAgent = 'targeted-l3';
        await deterministicActs.logPhaseTransition(activityInput, 'vulnerability-exploitation', 'start');

        const l2RanInWorkflow = executedL2Classes !== undefined;
        const explicitIdClasses =
          input.targetIdsByClass !== undefined ? (Object.keys(input.targetIdsByClass) as ReconciliationClass[]) : [];
        const directL3Classes = Array.from(
          new Set<ReconciliationClass>([...(input.targetClasses ?? []), ...explicitIdClasses]),
        );

        const requestedClasses: ReconciliationClass[] = l2RanInWorkflow
          ? [...executedL2Classes!]
          : directL3Classes.length > 0
            ? directL3Classes
            : [...state.participatingClasses];

        // When L2 already reconciled & freshly renumbered a sliced queue, L3 must not re-filter by pre-L2 IDs.
        const { targetIdsByClass: _omittedTargetIds, ...activityInputWithoutTargetIds } = activityInput;
        const l3ActivityInput: ActivityInput = l2RanInWorkflow
          ? activityInputWithoutTargetIds
          : activityInput;

        const targetedResults = await Promise.allSettled(
          requestedClasses.map(async (vulnClass) => {
            const exploitAgentName = EXPLOIT_AGENT_BY_CLASS[vulnClass];
            const explicitIds = l2RanInWorkflow ? undefined : input.targetIdsByClass?.[vulnClass];
            let requestedCount = explicitIds?.length ?? 0;
            if (requestedCount === 0) {
              const decision = await deterministicActs.checkExploitationQueue(l3ActivityInput, vulnClass as VulnType);
              if (!decision.shouldExploit) {
                if (!state.expectedAgents.includes(exploitAgentName)) state.expectedAgents.push(exploitAgentName);
                await persistSkipped(exploitAgentName);
                return;
              }
              requestedCount = Math.max(1, decision.vulnerabilityCount);
            }
            const desired = desiredExploitShards(laneBudget.perCategoryLimit, Math.max(1, requestedCount));
            const metrics = await laneSlotPool.withSlots(1, desired, async (granted) => {
              const opKey = `exploit-lane:${vulnClass}`;
              const opLabel = `Exploit ${vulnClass}`;
              const startedAt = startOperation(opKey, opLabel);
              try {
                const shardMetrics = await a.runExploitLaneInstances(
                  l3ActivityInput,
                  exploitAgentName,
                  vulnClass,
                  granted,
                );
                completeOperation(opKey, opLabel, startedAt);
                return aggregateLaneInstanceMetrics(shardMetrics);
              } catch (error) {
                failOperation(opKey, opLabel, startedAt);
                throw error;
              }
            });
            if (!state.participatingClasses.includes(vulnClass)) {
              state.participatingClasses.push(vulnClass);
            }
            if (!state.expectedAgents.includes(exploitAgentName)) {
              state.expectedAgents.push(exploitAgentName);
            }
            state.agentMetrics[exploitAgentName] = metrics;
            markCompleted(exploitAgentName);
            if (vulnClass === 'miscellaneous') {
              const persisted = await deterministicActs.persistMiscellaneousOutcome(activityInput, 'completed');
              applyDurableSummary(persisted);
            }
          }),
        );
        const firstRejected = targetedResults.find((r): r is PromiseRejectedResult => r.status === 'rejected');
        if (firstRejected) throw firstRejected.reason;
        if (laneBudget.sharded || resumeState?.lanePrivateExists === true) {
          await deterministicActs.cleanupLaneWorkspace(activityInput);
        }
        await deterministicActs.logPhaseTransition(activityInput, 'vulnerability-exploitation', 'complete');
      }

      // Seed prior completed exploit collectors so direct L4 re-synthesizes every existing class cleanly
      if (stopIdx >= 4 && input.triggerL4After !== false && input.existingExploitClasses) {
        for (const cls of input.existingExploitClasses) {
          const agentName = EXPLOIT_AGENT_BY_CLASS[cls];
          if (!state.participatingClasses.includes(cls)) state.participatingClasses.push(cls);
          if (!state.expectedAgents.includes(agentName)) state.expectedAgents.push(agentName);
          markCompleted(agentName);
        }
      }
    } else if (!allExpectedDone && !reportAlreadyAuthored) {
      // Agentic SAST overlaps the pentest by default: it starts here and is joined per class before
      // reconciliation, so preliminary analysis and reconnaissance never wait on it. Under a
      // concurrency limit it finishes first instead, so the two never compete for the model.
      let stage0CodemapRef: { readonly dirPath: string; readonly manifestSha256: string } | undefined;
      try {
        const ref = await deterministicActs.buildStaticCodemap(activityInput);
        stage0CodemapRef = { dirPath: ref.dirPath, manifestSha256: ref.manifestSha256 };
      } catch {
        log.warn('Stage-0 static codemap failed, continuing without codemapRef');
      }
      const settlement = settleCapella(stage0CodemapRef);
      capellaSettlement = settlement;
      if (input.maxConcurrency !== undefined) {
        const settled = await settlement;
        if (settled.outcome === 'cancelled') throw settled.error;
      }
      await runSequentialPhase('pre-recon', 'pre-recon', a.runPreReconAgent);
      await runSequentialPhase('recon', 'recon', a.runReconAgent);

      state.currentPhase = 'vulnerability-exploitation';
      state.currentAgent = 'pipelines';
      await deterministicActs.logPhaseTransition(activityInput, 'vulnerability-exploitation', 'start');
      // Sharded runs enforce a strict phase barrier between unconfined vulnerability analysis +
      // reconciliation (Stage 1) and confined sharded exploitation (Stage 2). Without this barrier,
      // an unconfined vuln-analysis agent (default tools, no bubblewrap boundary) for one class
      // could run concurrently alongside another class's confined sharded exploit instances and
      // access their private queues/artifacts. Unsharded runs keep the classic pipelined schedule.
      let laneResults: PromiseSettledResult<VulnExploitPipelineResult | undefined>[];
      if (laneBudget.sharded) {
        interface PreparedFixedLane {
          readonly vulnType: VulnType;
          readonly exploitAgentName:
            | 'injection-exploit'
            | 'xss-exploit'
            | 'auth-exploit'
            | 'ssrf-exploit'
            | 'authz-exploit';
          readonly vulnMetrics: AgentMetrics | null;
          readonly decision: { readonly shouldExploit: boolean; readonly vulnerabilityCount: number };
          readonly shouldRunExploit: boolean;
        }
        type FixedStage1Outcome =
          | { readonly kind: 'ready'; readonly lane: PreparedFixedLane }
          | { readonly kind: 'settled'; readonly result: VulnExploitPipelineResult };

        const configs = buildPipelineConfigs();
        const fixedStage1 = configs.map((config) => async (): Promise<FixedStage1Outcome> => {
          const vulnAgentName = `${config.vulnType}-vuln` as AgentName;
          const exploitAgentName = `${config.vulnType}-exploit` as PreparedFixedLane['exploitAgentName'];
          let reconciliationStarted = false;
          let reconciliationCompleted = false;
          try {
            let vulnMetrics: AgentMetrics | null = null;
            if (shouldSkip(vulnAgentName)) {
              markCompleted(vulnAgentName);
            } else {
              vulnMetrics = await laneSlotPool.withSlots(1, 1, () => config.runVuln());
              state.agentMetrics[vulnAgentName] = vulnMetrics;
              markCompleted(vulnAgentName);
              if (input.checkpointsEnabled)
                await deterministicActs.saveCheckpoint(activityInput, vulnAgentName, 'vulnerability-analysis', state);
            }

            const settled = await settlement;
            if (settled.outcome === 'cancelled') throw settled.error;

            reconciliationStarted = true;
            await laneSlotPool.withSlots(1, 1, () => reconcileClass(config.vulnType, settled.sarif));
            reconciliationCompleted = true;
            const decision = await deterministicActs.checkExploitationQueue(activityInput, config.vulnType);
            if (exploit && shouldSkip(exploitAgentName)) {
              markCompleted(exploitAgentName);
              return {
                kind: 'settled',
                result: {
                  vulnType: config.vulnType,
                  vulnMetrics,
                  exploitMetrics: null,
                  exploitDecision: {
                    shouldExploit: decision.shouldExploit,
                    vulnerabilityCount: decision.vulnerabilityCount,
                  },
                  error: null,
                },
              };
            }
            if (exploit && wasSkippedPreviously(exploitAgentName) && !decision.shouldExploit) {
              markSkipped(exploitAgentName);
              return {
                kind: 'settled',
                result: {
                  vulnType: config.vulnType,
                  vulnMetrics,
                  exploitMetrics: null,
                  exploitDecision: {
                    shouldExploit: decision.shouldExploit,
                    vulnerabilityCount: decision.vulnerabilityCount,
                  },
                  error: null,
                },
              };
            }
            if (exploit && decision.shouldExploit) {
              return {
                kind: 'ready',
                lane: {
                  vulnType: config.vulnType,
                  exploitAgentName,
                  vulnMetrics,
                  decision: {
                    shouldExploit: decision.shouldExploit,
                    vulnerabilityCount: decision.vulnerabilityCount,
                  },
                  shouldRunExploit: true,
                },
              };
            }
            if (exploit) {
              await persistSkipped(exploitAgentName);
              if (input.checkpointsEnabled)
                await deterministicActs.saveCheckpoint(activityInput, exploitAgentName, 'exploitation', state);
            }
            return {
              kind: 'settled',
              result: {
                vulnType: config.vulnType,
                vulnMetrics,
                exploitMetrics: null,
                exploitDecision: {
                  shouldExploit: decision.shouldExploit,
                  vulnerabilityCount: decision.vulnerabilityCount,
                },
                error: null,
              },
            };
          } catch (error) {
            if (hasCancellationInCauseChain(error)) throw error;
            const message =
              reconciliationStarted && !reconciliationCompleted ? CLASS_RECONCILIATION_FAILURE : CLASS_PIPELINE_FAILURE;
            if (reconciliationStarted && !reconciliationCompleted) {
              state.failedReconciliations.push({ vulnerabilityClass: config.vulnType, error: message });
              addPartialReason({ code: 'class_reconciliation_failed', vulnerabilityClass: config.vulnType });
            } else {
              addPartialReason({ code: 'class_pipeline_failed', vulnerabilityClass: config.vulnType });
            }
            return {
              kind: 'settled',
              result: {
                vulnType: config.vulnType,
                vulnMetrics: state.agentMetrics[vulnAgentName] ?? null,
                exploitMetrics: state.agentMetrics[exploitAgentName] ?? null,
                exploitDecision: null,
                error: message,
              },
            };
          }
        });

        type MiscStage1Outcome =
          | { readonly kind: 'done' }
          | { readonly kind: 'ready'; readonly vulnerabilityCount: number };

        const miscStage1 = async (): Promise<MiscStage1Outcome> => {
          const settled = await settlement;
          if (settled.outcome === 'cancelled') throw settled.error;
          if (miscellaneousLaneIsSettled(miscellaneousOutcome)) {
            if (miscellaneousOutcome === 'completed') markCompleted('miscellaneous-exploit');
            return { kind: 'done' };
          }
          const sarif = settled.sarif;
          if (sarif === undefined && miscellaneousOutcome !== 'expected') {
            return { kind: 'done' };
          }
          let reconciliationCompleted = false;
          try {
            if (sarif !== undefined) {
              await seedMiscellaneousActs.seedEmptyProducerQueue({ sessionId });
              await laneSlotPool.withSlots(1, 1, () => reconcileClass('miscellaneous', sarif));
            }
            reconciliationCompleted = true;
            const decision = await deterministicActs.checkExploitationQueue(activityInput, 'miscellaneous' as VulnType);
            if (!exploit) {
              const persisted = await deterministicActs.persistMiscellaneousOutcome(
                activityInput,
                'exploitation_disabled',
              );
              applyDurableSummary(persisted);
              return { kind: 'done' };
            }
            if (!decision.shouldExploit) {
              const persisted = await deterministicActs.persistMiscellaneousOutcome(activityInput, 'not_actionable');
              applyDurableSummary(persisted);
              return { kind: 'done' };
            }
            const admitted = await deterministicActs.persistMiscellaneousOutcome(activityInput, 'expected');
            applyDurableSummary(admitted);
            if (shouldSkip('miscellaneous-exploit')) {
              markCompleted('miscellaneous-exploit');
              const persisted = await deterministicActs.persistMiscellaneousOutcome(activityInput, 'completed');
              applyDurableSummary(persisted);
              return { kind: 'done' };
            }
            return { kind: 'ready', vulnerabilityCount: decision.vulnerabilityCount };
          } catch (error) {
            if (hasCancellationInCauseChain(error)) throw error;
            miscellaneousFailed = true;
            const message = reconciliationCompleted ? MISCELLANEOUS_PIPELINE_FAILURE : CLASS_RECONCILIATION_FAILURE;
            if (!reconciliationCompleted) {
              state.failedReconciliations.push({ vulnerabilityClass: 'miscellaneous', error: message });
              addPartialReason({ code: 'class_reconciliation_failed', vulnerabilityClass: 'miscellaneous' });
            } else {
              addPartialReason({ code: 'class_pipeline_failed', vulnerabilityClass: 'miscellaneous' });
            }
            addNonFatal({
              phase: reconciliationCompleted ? 'miscellaneous-pipeline' : 'reconciliation:miscellaneous',
              error: message,
            });
            return { kind: 'done' };
          }
        };

        // Stage 1 barrier: EVERY unconfined vulnerability-analysis agent and reconciliation settles
        // before ANY confined sharded exploit lane starts.
        const stage1Settled = await Promise.allSettled<FixedStage1Outcome | MiscStage1Outcome>([
          ...fixedStage1.map((step) => step()),
          miscStage1(),
        ]);
        const miscStage1Settled = stage1Settled[stage1Settled.length - 1];
        if (miscStage1Settled?.status === 'rejected') throw miscStage1Settled.reason;
        const fixedStage1Settled = stage1Settled.slice(0, -1) as PromiseSettledResult<FixedStage1Outcome>[];
        const cancelledStage1 = fixedStage1Settled.find(
          (result): result is PromiseRejectedResult =>
            result.status === 'rejected' && hasCancellationInCauseChain(result.reason),
        );
        if (cancelledStage1) throw cancelledStage1.reason;

        // If every fixed class already failed during Stage 1 (or any unattributable rejection
        // escaped), short-circuit immediately instead of burning Stage-2 exploit LLM sessions.
        const stage1PreFailures = fixedStage1Settled.filter(
          (result) =>
            result.status === 'rejected' || (result.value.kind === 'settled' && result.value.result.error !== null),
        );
        if (
          stage1PreFailures.length === ALL_VULN_CLASSES.length ||
          fixedStage1Settled.some((result) => result.status === 'rejected')
        ) {
          aggregatePipelineResults(
            fixedStage1Settled.map(
              (result): PromiseSettledResult<VulnExploitPipelineResult> =>
                result.status === 'rejected'
                  ? result
                  : {
                      status: 'fulfilled',
                      value:
                        result.value.kind === 'settled'
                          ? result.value.result
                          : {
                              vulnType: result.value.lane.vulnType,
                              vulnMetrics: result.value.lane.vulnMetrics,
                              exploitMetrics: null,
                              exploitDecision: result.value.lane.decision,
                              error: null,
                            },
                    },
            ),
          );
        }

        // Stage 2: ONLY confined sharded exploit lanes run here, sharing `laneSlotPool`
        // (global <= globalLimit, per-category <= perCategoryLimit).
        const fixedStage2 = fixedStage1Settled.map((settledOutcome) => async (): Promise<VulnExploitPipelineResult> => {
          if (settledOutcome.status === 'rejected') throw settledOutcome.reason;
          if (settledOutcome.value.kind === 'settled') return settledOutcome.value.result;
          const { vulnType, exploitAgentName, vulnMetrics, decision } = settledOutcome.value.lane;
          try {
            const desired = desiredExploitShards(laneBudget.perCategoryLimit, decision.vulnerabilityCount);
            const minSlots = recommendedMinExploitSlots(
              laneBudget.globalLimit,
              laneBudget.perCategoryLimit,
              decision.vulnerabilityCount,
            );
            const exploitMetrics = await laneSlotPool.withSlots(
              minSlots,
              desired,
              async (granted) => {
                const opKey = `exploit-lane:${vulnType}`;
                const opLabel = `Exploit ${vulnType}`;
                const startedAt = startOperation(opKey, opLabel);
                try {
                  const shardMetrics = await a.runExploitLaneInstances(
                    activityInput,
                    exploitAgentName,
                    vulnType,
                    granted,
                  );
                  completeOperation(opKey, opLabel, startedAt);
                  return aggregateLaneInstanceMetrics(shardMetrics);
                } catch (error) {
                  failOperation(opKey, opLabel, startedAt);
                  throw error;
                }
              },
              decision.vulnerabilityCount,
            );
            if (exploitMetrics.skipped && exploitMetrics.costUsd === null) {
              operationalSpendMissing = true;
            }
            state.agentMetrics[exploitAgentName] = exploitMetrics;
            markCompleted(exploitAgentName);
            if (input.checkpointsEnabled)
              await deterministicActs.saveCheckpoint(activityInput, exploitAgentName, 'exploitation', state);
            return {
              vulnType,
              vulnMetrics,
              exploitMetrics,
              exploitDecision: decision,
              error: null,
            };
          } catch (error) {
            if (hasCancellationInCauseChain(error)) throw error;
            addPartialReason({ code: 'class_pipeline_failed', vulnerabilityClass: vulnType });
            return {
              vulnType,
              vulnMetrics: state.agentMetrics[`${vulnType}-vuln` as AgentName] ?? null,
              exploitMetrics: state.agentMetrics[exploitAgentName] ?? null,
              exploitDecision: null,
              error: CLASS_PIPELINE_FAILURE,
            };
          }
        });

        const miscStage2 = async (): Promise<undefined> => {
          if (miscStage1Settled?.status !== 'fulfilled') return undefined;
          const miscPlan = miscStage1Settled.value as MiscStage1Outcome;
          if (miscPlan.kind !== 'ready') return undefined;
          try {
            const desired = desiredExploitShards(laneBudget.perCategoryLimit, miscPlan.vulnerabilityCount);
            const minSlots = recommendedMinExploitSlots(
              laneBudget.globalLimit,
              laneBudget.perCategoryLimit,
              miscPlan.vulnerabilityCount,
            );
            const miscMetrics = await laneSlotPool.withSlots(
              minSlots,
              desired,
              async (granted) => {
                const opKey = 'exploit-lane:miscellaneous';
                const opLabel = 'Exploit miscellaneous';
                const startedAt = startOperation(opKey, opLabel);
                try {
                  const shardMetrics = await a.runExploitLaneInstances(
                    activityInput,
                    'miscellaneous-exploit',
                    'miscellaneous',
                    granted,
                  );
                  completeOperation(opKey, opLabel, startedAt);
                  return aggregateLaneInstanceMetrics(shardMetrics);
                } catch (error) {
                  failOperation(opKey, opLabel, startedAt);
                  throw error;
                }
              },
              miscPlan.vulnerabilityCount,
            );
            if (miscMetrics.skipped && miscMetrics.costUsd === null) {
              operationalSpendMissing = true;
            }
            state.agentMetrics['miscellaneous-exploit'] = miscMetrics;
            const persisted = await deterministicActs.persistMiscellaneousOutcome(activityInput, 'completed');
            applyDurableSummary(persisted);
            markCompleted('miscellaneous-exploit');
          } catch (error) {
            if (hasCancellationInCauseChain(error)) throw error;
            miscellaneousFailed = true;
            addPartialReason({ code: 'class_pipeline_failed', vulnerabilityClass: 'miscellaneous' });
            addNonFatal({ phase: 'miscellaneous-pipeline', error: MISCELLANEOUS_PIPELINE_FAILURE });
          }
          return undefined;
        };

        laneResults = await Promise.allSettled<VulnExploitPipelineResult | undefined>([
          ...fixedStage2.map((step) => step()),
          miscStage2(),
        ]);
      } else {
        const classLanes = buildPipelineConfigs().map(
          (config) => () => runVulnExploitPipeline(config.vulnType, config.runVuln, config.runExploit, settlement),
        );
        // Queued last: it waits on the SARIF settlement, so it should not hold a slot while waiting.
        const miscellaneousLane = async (): Promise<undefined> => {
          await runMiscellaneousExploitLane(settlement);
          return undefined;
        };
        laneResults = await Promise.allSettled<VulnExploitPipelineResult | undefined>([
          ...classLanes.map((lane) => lane()),
          miscellaneousLane(),
        ]);
      }
      // The miscellaneous lane only rejects on cancellation, which must propagate.
      const miscellaneousResult = laneResults[laneResults.length - 1];
      if (miscellaneousResult?.status === 'rejected') throw miscellaneousResult.reason;
      aggregatePipelineResults(laneResults.slice(0, -1) as PromiseSettledResult<VulnExploitPipelineResult>[]);
      if (state.failedPipelines.length > 0) {
        activityInput.failedClasses = state.failedPipelines.map((failure) => failure.vulnType);
      }
      // Every lane has settled, so the shared lane-private tree has no remaining caller. Pass the
      // complete class failure state (including post-reconciliation `miscellaneous` failures) so a
      // partial run never wipes the private inputs needed to debug it.
      if (
        shouldCleanLaneWorkspace({
          sharded: laneBudget.sharded || resumeState?.lanePrivateExists === true,
          failedPipelineCount: state.failedPipelines.length,
          failedReconciliationCount: state.failedReconciliations.length,
          failedMiscellaneousCount: miscellaneousFailed ? 1 : 0,
          partialReasons,
        })
      ) {
        await deterministicActs.cleanupLaneWorkspace(activityInput);
      }
      await deterministicActs.logPhaseTransition(activityInput, 'vulnerability-exploitation', 'complete');
    } else if (
      resumeState?.lanePrivateExists === true &&
      shouldCleanLaneWorkspace({
        sharded: true,
        failedPipelineCount: state.failedPipelines.length,
        failedReconciliationCount: state.failedReconciliations.length,
        failedMiscellaneousCount: miscellaneousFailed ? 1 : 0,
        partialReasons,
      })
    ) {
      await deterministicActs.cleanupLaneWorkspace(activityInput);
    }

    if (STAGE_INDEX[stopAfterStage] >= 4 && input.triggerL4After !== false) {
      await finalizeReportPipeline();
    }

    // One terminal contract everywhere: reaching this point proved the canonical report
    // (a failed proof throws), so the durable reason set alone decides completed vs partial.
    // PDF and customer-copy warnings never create reasons and never change the status.
    const terminalStatus: 'completed' | 'partial' = partialReasons.length > 0 ? 'partial' : 'completed';
    state.status = terminalStatus;
    state.currentPhase = null;
    state.currentAgent = null;
    state.summary = computeSummary(state, usageAccountingComplete());
    await deterministicActs.logWorkflowComplete(activityInput, toWorkflowSummary(state, terminalStatus));
    return state;
  } catch (error) {
    if (hasCancellationInCauseChain(error)) {
      // A cancelled parent lets the child settle first; its cancellation is only complete once
      // the child's own promise settles. The cancellation being reported is unchanged by it.
      if (capellaSettlement !== null) await awaitCapellaSettlement(capellaSettlement);
      projectUnfinishedCapella();
      state.status = 'cancelled';
      state.error = `Cancelled during phase: ${state.currentPhase ?? 'unknown'}`;
      state.summary = computeSummary(state, usageAccountingComplete());
      await CancellationScope.nonCancellable(async () => {
        try {
          await deterministicActs.logWorkflowComplete(activityInput, toWorkflowSummary(state, 'cancelled'));
        } catch {
          log.warn('Failed to finalize cancelled workflow', { code: 'WORKFLOW_LOG_WRITE_FAILED' });
        }
      });
      return state;
    }

    // A hard failure does not wait for the child; parent-close termination is its cleanup.
    projectUnfinishedCapella();
    state.status = 'failed';
    state.failedAgent = state.currentAgent;
    state.error = formatWorkflowError(error, state.currentPhase, state.currentAgent, resumeInProgress);
    const errorCode = classifyErrorCode(error);
    if (errorCode) state.errorCode = errorCode;
    const failure = classifyWorkflowFailure(error);
    if (failure !== undefined) {
      state.failureType = failure.type;
      if (failure.checkCode !== undefined) state.failureCheckCode = failure.checkCode;
    }
    state.summary = computeSummary(state, usageAccountingComplete());
    try {
      await deterministicActs.logWorkflowComplete(activityInput, toWorkflowSummary(state, 'failed'));
    } catch {
      log.warn('Failed to finalize failed workflow', { code: 'WORKFLOW_LOG_WRITE_FAILED' });
    }
    // Terminate the workflow in Temporal's FAILED state. WARNING: this must be an
    // ApplicationFailure — any other thrown type becomes an unhandled workflow-task failure
    // that Temporal retries indefinitely, leaving the run stuck in RUNNING.
    // The details carry the closed type and check code, so consumers never parse the display text.
    throw ApplicationFailure.nonRetryable(
      state.error ?? 'Pipeline failed',
      'PipelineExecutionError',
      ...(failure !== undefined ? [terminalFailureDetails(failure)] : []),
    );
  }
}

/** OSS workflow entry point. */
export async function pentestPipelineWorkflow(input: PipelineInput): Promise<PipelineState> {
  return pentestPipeline(input);
}
