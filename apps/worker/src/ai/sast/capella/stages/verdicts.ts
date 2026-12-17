// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

import { resolve } from 'node:path';
import { CAPELLA_VERDICT_CONCURRENCY_LIMIT } from '../../../../types/run-limits.js';
import { WorkflowLogger } from '../../../../audit/workflow-logger.js';
import {
  addUsage,
  buildFingerprint,
  loadArtifactRef,
  loadCompletedArtifact,
  publishCheckpointArtifact,
  sha256Bytes,
} from '../artifacts.js';
import {
  createCalibrationCollector,
  createConfirmationCollector,
  createDuplicateCollector,
  createReviewCollector,
  createViabilityCollector,
  quarantineUngradedReviewFindings,
  type ReviewRecord,
  type VerdictRejectionCounts,
} from '../collectors.js';
import {
  CAPELLA_CONFIRM_STATUSES,
  CAPELLA_REVIEW_STATUSES,
  CAPELLA_SEVERITIES,
  CAPELLA_VIABILITIES,
  type CapellaFinding,
} from '../finding-types.js';
import {
  buildFindingsContext,
  buildKnowledgeBaseContext,
  CALIBRATE_TOOLS,
  CONFIRM_TOOLS,
  CRITIC_TOOLS,
  DEDUPE_TOOLS,
  REVIEW_TOOLS,
} from '../prompt-context.js';
import {
  type CapellaPromptId,
  type CapellaSystemPromptId,
  createCapellaPromptLoader,
  DEFAULT_CAPELLA_SYSTEM_PROMPTS,
} from '../prompt-loader.js';
import type {
  CalibrateValue,
  CapellaStageRuntime,
  CompletedStage,
  ConfirmValue,
  CriticValue,
  DedupeValue,
  FindingStageInput,
  KnowledgeFindingStageInput,
  ResearchValue,
  ReviewValue,
} from '../types.js';
import { ZERO_CAPELLA_USAGE } from '../types.js';
import {
  calculateVerdictSetDetails,
  isArchitectureValue,
  isCalibrateValue,
  isCapellaFinding,
  isConfirmValue,
  isCriticValue,
  isDedupeValue,
  isResearchValue,
  isReviewValue,
  isThreatModelValue,
} from '../validation.js';
import { CapellaAgentError } from '../../../pi/capella-agent-executor.js';
import { shardFailureKind } from '../shard-failures.js';
import { runSettledPool } from './research.js';
import {
  type ActiveFindingOmission,
  type ActiveFindingsResult,
  aggregateShardFailure,
  artifactLineage,
  buildStageFingerprint,
  completeStage,
  effectiveSessionTimeoutMs,
  maybeReuseStage,
  readActiveFindings,
  resolveStageIdentity,
  runCollectorSession,
  withTemporaryFindings,
} from './shared.js';
import {
  clusterFindingsForVerdicts,
  extractConfinedCodeSlices,
  VERDICT_MAX_CLUSTER_SIZE,
} from './verdict-clustering.js';

const DEDUPE_MAX_TURNS = 200;
const REVIEW_MAX_TURNS = 40;
/** Versions the review shard plan shape; bump when the sharding rule itself changes. */
const REVIEW_SHARD_SCHEME = 2;

const CRITIC_MAX_TURNS = 30;
const CONFIRM_MAX_TURNS = 30;
const CALIBRATE_MAX_TURNS = 25;
const PER_MICRO_SESSION_TIMEOUT_MS = 25 * 60_000;

function isTurnLimitError(error: unknown): boolean {
  return error instanceof CapellaAgentError && error.code === 'TURN_LIMIT';
}

interface VerdictReductionCounts {
  readonly consideredCount: number;
  readonly gradedCount: number;
  readonly missingCount: number;
  readonly unreadableCount: number;
  readonly rejectedUnexpectedCount: number;
  readonly rejectedDuplicateCount: number;
  readonly salvagedTurnLimitCount: number;
}

function verdictReductionCounts(
  expectedIds: readonly string[],
  acceptedIds: readonly string[],
  active: ActiveFindingsResult,
  rejected: VerdictRejectionCounts,
  salvagedTurnLimitCount: number,
): VerdictReductionCounts {
  const details = calculateVerdictSetDetails(expectedIds, acceptedIds);
  return {
    consideredCount: expectedIds.length,
    gradedCount: acceptedIds.length,
    missingCount: details.missingIds.length,
    unreadableCount: active.omissions.length,
    rejectedUnexpectedCount: rejected.unexpected,
    rejectedDuplicateCount: rejected.duplicate,
    salvagedTurnLimitCount,
  };
}

function verdictWasReduced(counts: VerdictReductionCounts): boolean {
  return counts.missingCount > 0 || counts.unreadableCount > 0 || counts.salvagedTurnLimitCount > 0;
}

function renderFindingsPrompt(
  input: FindingStageInput,
  promptId: CapellaPromptId,
  context: Readonly<Record<string, unknown>>,
  findings: readonly CapellaFinding[],
  extraContext = '',
  trailingInstruction = '',
  codeSlices = '',
): string {
  const loader = createCapellaPromptLoader(input.promptDir);
  return [
    loader.render(promptId, context, { pipelineTestingMode: input.pipelineTestingMode }),
    extraContext,
    trailingInstruction,
    buildFindingsContext(findings),
    codeSlices,
  ]
    .filter(Boolean)
    .join('\n\n');
}

function renderVerdictRepairPrompt(
  input: FindingStageInput,
  promptId: CapellaPromptId,
  context: Readonly<Record<string, unknown>>,
  missingFindings: readonly CapellaFinding[],
  extraContext = '',
  codeSlices = '',
): string {
  return renderFindingsPrompt(
    input,
    promptId,
    context,
    missingFindings,
    extraContext,
    'Repair pass: submit exactly one decision for every finding below. Do not submit any other finding ID.',
    codeSlices,
  );
}

function missingFindings(
  expectedFindings: readonly CapellaFinding[],
  acceptedIds: readonly string[],
): CapellaFinding[] {
  const expectedIds = expectedFindings.map((finding) => finding.id);
  const missingIds = new Set(calculateVerdictSetDetails(expectedIds, acceptedIds).missingIds);
  return expectedFindings.filter((finding) => missingIds.has(finding.id));
}

/** Return remaining positive integer timeout budget for a follow-up repair pass, or undefined if exhausted. */
export function remainingRepairTimeoutMs(startedAtMs: number, totalTimeoutMs: number, nowMs = Date.now()): number | undefined {
  const remaining = Math.trunc(totalTimeoutMs - Math.max(0, nowMs - startedAtMs));
  return remaining >= 1 ? remaining : undefined;
}

async function loadResearchFindings(input: FindingStageInput): Promise<ResearchValue> {
  return (await loadArtifactRef(input.artifactRoot, input.findingsArtifact, 'research', isResearchValue)).value;
}

async function loadDedupeFindings(input: FindingStageInput): Promise<DedupeValue> {
  return (await loadArtifactRef(input.artifactRoot, input.findingsArtifact, 'dedupe', isDedupeValue)).value;
}

async function loadReviewFindings(input: FindingStageInput): Promise<ReviewValue> {
  return (await loadArtifactRef(input.artifactRoot, input.findingsArtifact, 'review', isReviewValue)).value;
}

async function loadCriticFindings(input: FindingStageInput): Promise<CriticValue> {
  return (await loadArtifactRef(input.artifactRoot, input.findingsArtifact, 'critic', isCriticValue)).value;
}

async function loadConfirmFindings(input: FindingStageInput): Promise<ConfirmValue> {
  return (await loadArtifactRef(input.artifactRoot, input.findingsArtifact, 'confirm', isConfirmValue)).value;
}

async function knowledgeContext(input: KnowledgeFindingStageInput): Promise<string> {
  const architecture = await loadArtifactRef(
    input.artifactRoot,
    input.architectureArtifact,
    'architecture',
    isArchitectureValue,
  );
  const threatModel = await loadArtifactRef(
    input.artifactRoot,
    input.threatModelArtifact,
    'threat-model',
    isThreatModelValue,
  );
  return `${buildKnowledgeBaseContext(architecture.value.knowledgeBase)}\n\n<capella_threat_model>\n${threatModel.value.threatModel}\n</capella_threat_model>`;
}

export async function runDedupeStage(
  input: FindingStageInput,
  runtime: CapellaStageRuntime,
): Promise<CompletedStage<DedupeValue>> {
  const startedAt = Date.now();
  const source = await loadResearchFindings(input);
  const identity = await resolveStageIdentity(input);
  const loader = createCapellaPromptLoader(input.promptDir);
  const systemPrompt = loader.renderSystemPrompt('dedupe', DEFAULT_CAPELLA_SYSTEM_PROMPTS.dedupe);
  const prompt = renderFindingsPrompt(input, 'sast.capella.dedupe', DEDUPE_TOOLS, source.findings);
  const fingerprint = buildStageFingerprint('dedupe', identity, prompt, {
    findings: artifactLineage(input.findingsArtifact),
    ...(systemPrompt !== DEFAULT_CAPELLA_SYSTEM_PROMPTS.dedupe && {
      systemPromptSha256: sha256Bytes(systemPrompt),
    }),
  });
  const reused = await maybeReuseStage(input, 'dedupe', fingerprint, isDedupeValue, identity, startedAt);
  if (reused) return reused;

  const outcome = await withTemporaryFindings(input.artifactRoot, source.findings, async (findingsDir) => {
    const collector = createDuplicateCollector({ findingsDir });
    const session = await runCollectorSession(
      () =>
        runtime.executor.run<void>({
          stage: 'dedupe',
          role: 'small',
          cwd: input.repoPath,
          systemPrompt,
          userPrompt: prompt,
          maxTurns: DEDUPE_MAX_TURNS,
          timeoutMs: effectiveSessionTimeoutMs(input.timeoutMs, runtime),
          tools: [...runtime.repositoryTools, ...collector.tools],
          signal: runtime.signal,
          sessionLabel: 'primary',
        }),
      () => collector.getDuplicates().length,
    );
    const active = await readActiveFindings(findingsDir);
    const salvagedTurnLimitCount = session.salvagedTurnLimit ? 1 : 0;
    const reduced = active.omissions.length > 0 || salvagedTurnLimitCount > 0;
    const value: DedupeValue = {
      findings: active.findings,
      duplicateCount: collector.getDuplicates().length,
      survivorCount: active.findings.length,
      ...(reduced && {
        reduction: {
          stage: 'dedupe',
          reason: 'incomplete_dedupe',
          consideredCount: source.findings.length,
          survivorCount: active.findings.length,
          unreadableCount: active.omissions.length,
          salvagedTurnLimitCount,
        },
      }),
    };
    return { usage: session.usage, value };
  });
  return completeStage(input, 'dedupe', fingerprint, outcome.usage, outcome.value, identity, startedAt);
}

interface ReviewShardCheckpoint {
  readonly shardId: string;
  readonly shardIds: string[];
  readonly salvagedTurnLimitCount: number;
  readonly verdicts: ReviewRecord[];
  readonly acceptedIds: string[];
  readonly rejected: VerdictRejectionCounts;
  readonly activeFindings: CapellaFinding[];
  readonly omissions: ActiveFindingOmission[];
  readonly quarantinedCount: number;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isNonNegativeInteger(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

function isReviewShardCheckpoint(
  value: unknown,
  expectedShardIds: readonly string[],
  expectedShardId?: string,
): value is ReviewShardCheckpoint {
  if (!isPlainRecord(value)) return false;
  if (typeof value.shardId !== 'string' || value.shardId.length === 0) return false;
  if (expectedShardId !== undefined && value.shardId !== expectedShardId) return false;
  if (
    !Array.isArray(value.shardIds) ||
    value.shardIds.length !== expectedShardIds.length ||
    !value.shardIds.every((id, index) => id === expectedShardIds[index])
  ) {
    return false;
  }
  if (
    !isNonNegativeInteger(value.salvagedTurnLimitCount) ||
    value.salvagedTurnLimitCount > 2 ||
    !isNonNegativeInteger(value.quarantinedCount)
  ) {
    return false;
  }
  if (
    !isPlainRecord(value.rejected) ||
    !isNonNegativeInteger(value.rejected.unexpected) ||
    !isNonNegativeInteger(value.rejected.duplicate)
  ) {
    return false;
  }
  const expectedSet = new Set(expectedShardIds);
  if (
    !Array.isArray(value.acceptedIds) ||
    !value.acceptedIds.every((id) => typeof id === 'string' && expectedSet.has(id))
  ) {
    return false;
  }
  const acceptedSet = new Set(value.acceptedIds as string[]);
  if (acceptedSet.size !== value.acceptedIds.length) return false;
  if (!Array.isArray(value.verdicts) || value.verdicts.length !== acceptedSet.size) return false;
  const verdictStatusById = new Map<string, string>();
  for (const verdict of value.verdicts) {
    if (
      !isPlainRecord(verdict) ||
      typeof verdict.id !== 'string' ||
      !acceptedSet.has(verdict.id) ||
      verdictStatusById.has(verdict.id) ||
      typeof verdict.status !== 'string' ||
      !(CAPELLA_REVIEW_STATUSES as readonly string[]).includes(verdict.status)
    ) {
      return false;
    }
    verdictStatusById.set(verdict.id, verdict.status);
  }
  if (!Array.isArray(value.activeFindings)) return false;
  const activeById = new Map<string, CapellaFinding>();
  for (const finding of value.activeFindings) {
    if (!isCapellaFinding(finding) || !expectedSet.has(finding.id) || activeById.has(finding.id)) {
      return false;
    }
    activeById.set(finding.id, finding);
  }
  if (!Array.isArray(value.omissions)) return false;
  const omittedIds = new Set<string>();
  for (const omission of value.omissions) {
    if (
      !isPlainRecord(omission) ||
      typeof omission.filename !== 'string' ||
      !omission.filename.endsWith('.json') ||
      (omission.reason !== 'invalid_json' && omission.reason !== 'invalid_schema')
    ) {
      return false;
    }
    const omittedId = omission.filename.slice(0, -'.json'.length);
    if (!expectedSet.has(omittedId) || omittedIds.has(omittedId) || activeById.has(omittedId)) {
      return false;
    }
    omittedIds.add(omittedId);
  }
  // Cross-field consistency:
  // 1. Every finding assigned to this shard must appear either in `activeFindings` or in
  //    `omissions` (disjoint partition), so a checkpoint cannot silently drop findings while
  //    reporting complete coverage.
  if (activeById.size + omittedIds.size !== expectedSet.size) return false;
  // 2. Every accepted verdict must match the persisted finding's status, unless that finding is
  //    explicitly recorded in `omissions` (which surfaces as reduced coverage on merge).
  for (const [id, status] of verdictStatusById.entries()) {
    const active = activeById.get(id);
    if (active !== undefined) {
      if (active.status !== status) return false;
    } else if (!omittedIds.has(id)) {
      return false;
    }
  }
  // 3. Every ungraded finding that remained readable must have been quarantined to NEEDS_RESEARCH,
  //    and quarantinedCount cannot exceed the count of readable ungraded findings.
  let ungradedActiveCount = 0;
  for (const id of expectedShardIds) {
    if (acceptedSet.has(id)) continue;
    const active = activeById.get(id);
    if (active !== undefined) {
      ungradedActiveCount += 1;
      if (active.status !== 'NEEDS_RESEARCH') return false;
    }
  }
  if (value.quarantinedCount > ungradedActiveCount) return false;
  return true;
}

export async function runReviewStage(
  input: FindingStageInput,
  runtime: CapellaStageRuntime,
): Promise<CompletedStage<ReviewValue>> {
  const startedAt = Date.now();
  const source = await loadDedupeFindings(input);
  const identity = await resolveStageIdentity(input);
  const loader = createCapellaPromptLoader(input.promptDir);
  const systemPrompt = loader.renderSystemPrompt('review', DEFAULT_CAPELLA_SYSTEM_PROMPTS.review);
  const prompt = renderFindingsPrompt(input, 'sast.capella.review', REVIEW_TOOLS, source.findings);
  const rawReviewWorkers = input.reviewWorkers ?? 1;
  const normalizedWorkers =
    typeof rawReviewWorkers === 'number' && Number.isFinite(rawReviewWorkers) ? Math.trunc(rawReviewWorkers) : 1;
  const reviewWorkers = Math.max(1, Math.min(normalizedWorkers, CAPELLA_VERDICT_CONCURRENCY_LIMIT));
  // Cluster findings deterministically by file/directory (`<= VERDICT_MAX_CLUSTER_SIZE`) independent
  // of `reviewWorkers` so micro-session checkpoints reuse cleanly when worker concurrency changes.
  const shards = clusterFindingsForVerdicts(source.findings);
  const shardCount = shards.length;
  const fingerprint = buildStageFingerprint('review', identity, prompt, {
    findings: artifactLineage(input.findingsArtifact),
    reviewSharding: { scheme: REVIEW_SHARD_SCHEME, maxClusterSize: VERDICT_MAX_CLUSTER_SIZE, shardCount },
    ...(systemPrompt !== DEFAULT_CAPELLA_SYSTEM_PROMPTS.review && {
      systemPromptSha256: sha256Bytes(systemPrompt),
    }),
  });
  const reused = await maybeReuseStage(input, 'review', fingerprint, isReviewValue, identity, startedAt);
  if (reused) return reused;
  const expectedIds = source.findings.map((finding) => finding.id);

  if (source.findings.length === 0) {
    return completeStage(
      input,
      'review',
      fingerprint,
      ZERO_CAPELLA_USAGE,
      {
        findings: [],
        validCount: 0,
        provisionalCount: 0,
        falsePositiveCount: 0,
        rejectedUnexpectedCount: 0,
        rejectedDuplicateCount: 0,
      },
      identity,
      startedAt,
    );
  }

  await WorkflowLogger.logAgenticSastShardPlan(
    input.workflowLogPath,
    'review',
    'review-shard',
    source.findings.length,
    shardCount,
  );

  const outcomes = await runSettledPool(shards, Math.min(reviewWorkers, shardCount), async (shard, index) => {
    const sessionLabel = `review ${index + 1}`;
    const shardIds = shard.map((finding) => finding.id);
    const shardId = buildFingerprint({ shardIndex: index, shardIds }).slice(0, 20);
    const checkpointPath = resolve(input.artifactRoot, 'review', 'shards', `${shardId}.json`);
    const checkpointFingerprint = buildFingerprint({
      reviewFingerprint: fingerprint,
      shardIndex: index,
      shardIds,
    });
    // Per-shard checkpointing mirrors research triage/audit: if one shard throws a transient
    // error, every sibling shard that already finished is persisted atomically and reused on
    // Temporal activity retry without re-running its LLM session.
    const cached = await loadCompletedArtifact(
      input.artifactRoot,
      checkpointPath,
      'review',
      checkpointFingerprint,
      (candidate): candidate is ReviewShardCheckpoint => isReviewShardCheckpoint(candidate, shardIds, shardId),
    );
    if (cached) {
      return { ...cached.value, usage: cached.usage, reused: true };
    }

    const fresh = await withTemporaryFindings(input.artifactRoot, shard, async (findingsDir) => {
      const attemptStartedAt = Date.now();
      const sessionTimeoutMs = effectiveSessionTimeoutMs(Math.min(input.timeoutMs, PER_MICRO_SESSION_TIMEOUT_MS), runtime);
      const codeSlices = await extractConfinedCodeSlices({
        repoPath: input.repoPath,
        deniedPaths: input.codePathAvoids,
        findings: shard,
      });
      const collector = createReviewCollector({ findingsDir, expectedIds: shardIds });
      const primary = await runCollectorSession(
        () =>
          runtime.executor.run<void>({
            stage: 'review',
            role: 'medium',
            cwd: input.repoPath,
            systemPrompt,
            userPrompt: renderFindingsPrompt(
              input,
              'sast.capella.review',
              REVIEW_TOOLS,
              shard,
              '',
              '',
              codeSlices,
            ),
            maxTurns: REVIEW_MAX_TURNS,
            timeoutMs: sessionTimeoutMs,
            tools: [...runtime.repositoryTools, ...collector.tools],
            signal: runtime.signal,
            sessionLabel,
          }),
        () => collector.getAcceptedIds().length,
      );
      let usage = primary.usage;
      let salvagedTurnLimitCount = primary.salvagedTurnLimit ? 1 : 0;
      // One bounded repair pass, scoped to only the findings the primary session skipped: this
      // recovers a session that ran out of turns or omitted a few findings without re-running the
      // full finding set, which would double the cost of every unaffected verdict alongside it.
      const missing = missingFindings(shard, collector.getAcceptedIds());
      const repairTimeoutMs = remainingRepairTimeoutMs(attemptStartedAt, sessionTimeoutMs);
      if (missing.length > 0 && repairTimeoutMs !== undefined) {
        const repairSlices = await extractConfinedCodeSlices({
          repoPath: input.repoPath,
          deniedPaths: input.codePathAvoids,
          findings: missing,
        });
        const repair = await runCollectorSession(
          () =>
            runtime.executor.run<void>({
              stage: 'review',
              role: 'medium',
              cwd: input.repoPath,
              systemPrompt,
              userPrompt: renderVerdictRepairPrompt(
                input,
                'sast.capella.review',
                REVIEW_TOOLS,
                missing,
                '',
                repairSlices,
              ),
              maxTurns: REVIEW_MAX_TURNS,
              timeoutMs: repairTimeoutMs,
              tools: [...runtime.repositoryTools, ...collector.tools],
              signal: runtime.signal,
              sessionLabel: `${sessionLabel} repair`,
            }),
          () => collector.getAcceptedIds().length,
        );
        usage = addUsage(usage, repair.usage);
        if (repair.salvagedTurnLimit) salvagedTurnLimitCount += 1;
      }
      const quarantinedCount = quarantineUngradedReviewFindings(
        findingsDir,
        calculateVerdictSetDetails(shardIds, collector.getAcceptedIds()).missingIds,
      );
      const active = await readActiveFindings(findingsDir);
      const checkpoint: ReviewShardCheckpoint = {
        shardId,
        shardIds,
        salvagedTurnLimitCount,
        verdicts: collector.getVerdicts(),
        acceptedIds: collector.getAcceptedIds(),
        rejected: collector.getRejectionCounts(),
        activeFindings: active.findings,
        omissions: active.omissions,
        quarantinedCount,
      };
      return { checkpoint, usage };
    });
    await publishCheckpointArtifact(
      input.artifactRoot,
      checkpointPath,
      'review',
      checkpointFingerprint,
      fresh.usage,
      fresh.checkpoint,
    );
    return { ...fresh.checkpoint, usage: fresh.usage, reused: false };
  });

  const failures = outcomes.filter((outcome) => outcome.status === 'failed');
  const succeededShards = outcomes.filter((outcome) => outcome.status === 'succeeded');
  // A shard failure normally fails the stage so completed sibling checkpoints are reused and only
  // the failed shard re-runs on retry. On the FINAL attempt, if at least one sibling shard
  // succeeded and the error is transient (e.g., TURN_LIMIT / provider hiccup), quarantine the
  // failed shard's findings to NEEDS_RESEARCH instead of throwing away 19 completed shards and
  // falling back to 0 exported findings.
  if (failures.length > 0) {
    const errorClasses = failures.map((failure) => {
      const err = failure.error;
      if (!(err instanceof Error)) return 'unknown';
      const type = (err as { readonly type?: unknown }).type;
      return typeof type === 'string' && type.length > 0 ? type : err.name || err.constructor.name;
    });
    await WorkflowLogger.logAgenticSastShardFailure(
      input.workflowLogPath,
      'review',
      'review-shard',
      shardCount,
      failures.length,
      errorClasses,
    );
    const aggregated = aggregateShardFailure(failures, { allowCancellation: runtime.signal?.aborted === true, stage: 'review' });
    const canSalvageReview =
      runtime.isFinalAttempt === true &&
      succeededShards.length > 0 &&
      shardFailureKind(aggregated, { allowCancellation: runtime.signal?.aborted === true }) === 'transient';
    if (!canSalvageReview) throw aggregated;
  }

  let mergedUsage = ZERO_CAPELLA_USAGE;
  let salvagedTurnLimitCount = 0;
  let quarantinedCount = 0;
  const acceptedIds: string[] = [];
  const verdicts: ReviewRecord[] = [];
  const activeFindings: CapellaFinding[] = [];
  const omissions: ActiveFindingsResult['omissions'] = [];
  const rejected = { unexpected: 0, duplicate: 0 };
  for (let index = 0; index < outcomes.length; index++) {
    const outcome = outcomes[index]!;
    if (outcome.status === 'succeeded') {
      const shard = outcome.value;
      mergedUsage = addUsage(mergedUsage, shard.usage);
      salvagedTurnLimitCount += shard.salvagedTurnLimitCount;
      quarantinedCount += shard.quarantinedCount;
      acceptedIds.push(...shard.acceptedIds);
      verdicts.push(...shard.verdicts);
      activeFindings.push(...shard.activeFindings);
      omissions.push(...shard.omissions);
      rejected.unexpected += shard.rejected.unexpected;
      rejected.duplicate += shard.rejected.duplicate;
      continue;
    }
    const failedShard = shards[index] ?? [];
    if (isTurnLimitError(outcome.error)) {
      salvagedTurnLimitCount += 1;
    }
    quarantinedCount += failedShard.length;
    for (const finding of failedShard) {
      activeFindings.push({ ...finding, status: 'NEEDS_RESEARCH' });
    }
  }
  // Stable code-unit order so downstream fingerprints stay deterministic across host locales.
  const compareCodeUnits = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);
  acceptedIds.sort(compareCodeUnits);
  activeFindings.sort((a, b) => compareCodeUnits(a.id, b.id));
  verdicts.sort((a, b) => compareCodeUnits(a.id, b.id));
  omissions.sort((a, b) => compareCodeUnits(a.filename, b.filename));

  const reductionCounts = verdictReductionCounts(
    expectedIds,
    acceptedIds,
    { findings: activeFindings, omissions },
    rejected,
    salvagedTurnLimitCount,
  );
  const value: ReviewValue = {
    findings: activeFindings,
    validCount: verdicts.filter((verdict) => verdict.status === 'VALID').length,
    provisionalCount: verdicts.filter((verdict) => verdict.status === 'PROVISIONALLY_VALID').length,
    falsePositiveCount: verdicts.filter((verdict) => verdict.status === 'FALSE_POSITIVE').length,
    rejectedUnexpectedCount: rejected.unexpected,
    rejectedDuplicateCount: rejected.duplicate,
    ...(verdictWasReduced(reductionCounts) && {
      reduction: {
        stage: 'review',
        reason: 'incomplete_review',
        ...reductionCounts,
        quarantinedCount,
      },
    }),
  };
  return completeStage(input, 'review', fingerprint, mergedUsage, value, identity, startedAt);
}

interface PostReviewShardCheckpoint {
  readonly shardId: string;
  readonly shardIds: string[];
  readonly salvagedTurnLimitCount: number;
  readonly acceptedIds: string[];
  readonly rejected: VerdictRejectionCounts;
  readonly activeFindings: CapellaFinding[];
  readonly omissions: ActiveFindingOmission[];
  readonly outcomeCount: number;
}

function isPostReviewShardCheckpoint(
  value: unknown,
  expectedShardIds: readonly string[],
  stage: 'critic' | 'confirm' | 'calibrate',
  expectedShardId: string,
): value is PostReviewShardCheckpoint {
  if (!isPlainRecord(value)) return false;
  if (value.shardId !== expectedShardId) return false;
  if (
    !Array.isArray(value.shardIds) ||
    value.shardIds.length !== expectedShardIds.length ||
    !value.shardIds.every((id, index) => id === expectedShardIds[index])
  ) {
    return false;
  }
  if (!isNonNegativeInteger(value.salvagedTurnLimitCount) || value.salvagedTurnLimitCount > 2) {
    return false;
  }
  if (
    !isPlainRecord(value.rejected) ||
    !isNonNegativeInteger(value.rejected.unexpected) ||
    !isNonNegativeInteger(value.rejected.duplicate)
  ) {
    return false;
  }
  const expectedSet = new Set(expectedShardIds);
  if (
    !Array.isArray(value.acceptedIds) ||
    !value.acceptedIds.every((id) => typeof id === 'string' && expectedSet.has(id))
  ) {
    return false;
  }
  const acceptedSet = new Set(value.acceptedIds as string[]);
  if (acceptedSet.size !== value.acceptedIds.length) return false;
  if (value.salvagedTurnLimitCount > acceptedSet.size) return false;
  if (!isNonNegativeInteger(value.outcomeCount) || value.outcomeCount > acceptedSet.size) {
    return false;
  }
  if (!Array.isArray(value.activeFindings)) return false;
  const activeById = new Map<string, CapellaFinding>();
  for (const finding of value.activeFindings) {
    if (!isCapellaFinding(finding) || !expectedSet.has(finding.id) || activeById.has(finding.id)) {
      return false;
    }
    activeById.set(finding.id, finding);
  }
  if (!Array.isArray(value.omissions)) return false;
  const omittedIds = new Set<string>();
  for (const omission of value.omissions) {
    if (
      !isPlainRecord(omission) ||
      typeof omission.filename !== 'string' ||
      !omission.filename.endsWith('.json') ||
      (omission.reason !== 'invalid_json' && omission.reason !== 'invalid_schema')
    ) {
      return false;
    }
    const omittedId = omission.filename.slice(0, -'.json'.length);
    if (!expectedSet.has(omittedId) || omittedIds.has(omittedId) || activeById.has(omittedId)) {
      return false;
    }
    omittedIds.add(omittedId);
  }
  if (activeById.size + omittedIds.size !== expectedSet.size) return false;

  // Stage-aware cross-field consistency between `acceptedIds`, `activeFindings`, `omissions`, and `outcomeCount`.
  let omittedAcceptedCount = 0;
  for (const id of omittedIds) {
    if (acceptedSet.has(id)) omittedAcceptedCount += 1;
  }

  if (stage === 'critic') {
    let readableViable = 0;
    for (const id of acceptedSet) {
      const active = activeById.get(id);
      if (active === undefined) continue;
      if (
        typeof active.production_viability !== 'string' ||
        !(CAPELLA_VIABILITIES as readonly string[]).includes(active.production_viability) ||
        typeof active.critic_reasoning !== 'string' ||
        active.critic_reasoning.trim().length === 0
      ) {
        return false;
      }
      if (active.production_viability === 'VIABLE' || active.production_viability === 'CONDITIONAL_VIABLE') {
        readableViable += 1;
      }
    }
    if (value.outcomeCount < readableViable || value.outcomeCount > readableViable + omittedAcceptedCount) {
      return false;
    }
  } else if (stage === 'confirm') {
    let readableConfirmedValid = 0;
    for (const id of acceptedSet) {
      const active = activeById.get(id);
      if (active === undefined) continue;
      if (
        typeof active.repro_status !== 'string' ||
        !(CAPELLA_CONFIRM_STATUSES as readonly string[]).includes(active.repro_status)
      ) {
        return false;
      }
      if (active.repro_status === 'statically_confirmed' && active.status === 'VALID') {
        readableConfirmedValid += 1;
      }
    }
    if (value.outcomeCount > readableConfirmedValid + omittedAcceptedCount) {
      return false;
    }
  } else {
    if (value.outcomeCount !== acceptedSet.size) {
      return false;
    }
    for (const id of acceptedSet) {
      const active = activeById.get(id);
      if (active === undefined) continue;
      if (
        typeof active.impact_score !== 'number' ||
        typeof active.likelihood_score !== 'number' ||
        typeof active.mantis_risk_score !== 'number' ||
        typeof active.priority !== 'string' ||
        !(CAPELLA_SEVERITIES as readonly string[]).includes(active.priority) ||
        !isPlainRecord(active.calibration_checklist)
      ) {
        return false;
      }
    }
  }

  return true;
}

function normalizeShardWorkers(rawWorkers: number | undefined): number {
  const normalized =
    typeof rawWorkers === 'number' && Number.isFinite(rawWorkers) ? Math.trunc(rawWorkers) : 1;
  return Math.max(1, Math.min(normalized, CAPELLA_VERDICT_CONCURRENCY_LIMIT));
}

function compareCodeUnits(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

interface ShardedPostReviewSpec<TValue> {
  readonly stage: 'critic' | 'confirm' | 'calibrate';
  readonly promptId: CapellaPromptId;
  readonly toolContext: Readonly<Record<string, unknown>>;
  readonly role: 'medium' | 'small';
  readonly maxTurns: number;
  readonly systemId: CapellaSystemPromptId;
  readonly fallbackSystemPrompt: string;
  readonly sourceFindings: readonly CapellaFinding[];
  readonly expectedPredicate: (finding: CapellaFinding) => boolean;
  readonly quarantineFailedShardOnSalvage?: boolean;
  readonly workersRequested: number | undefined;
  readonly kbContext?: string;
  readonly lineage: Readonly<Record<string, unknown>>;
  readonly isValidStageValue: (candidate: unknown) => candidate is TValue;
  readonly createCollector: (findingsDir: string, expectedIds: readonly string[]) => {
    readonly tools: Parameters<CapellaStageRuntime['executor']['run']>[0]['tools'];
    getAcceptedIds(): string[];
    getRejectionCounts(): VerdictRejectionCounts;
    getOutcomeCount(): number;
  };
  readonly buildValue: (args: {
    readonly findings: CapellaFinding[];
    readonly outcomeCount: number;
    readonly rejectedUnexpectedCount: number;
    readonly rejectedDuplicateCount: number;
    readonly reductionCounts: VerdictReductionCounts;
  }) => TValue;
}

async function runShardedPostReviewStage<TValue>(
  input: FindingStageInput,
  runtime: CapellaStageRuntime,
  spec: ShardedPostReviewSpec<TValue>,
): Promise<CompletedStage<TValue>> {
  const startedAt = Date.now();
  const identity = await resolveStageIdentity(input);
  const prompt = renderFindingsPrompt(
    input,
    spec.promptId,
    spec.toolContext,
    spec.sourceFindings,
    spec.kbContext ?? '',
  );
  const expected = spec.sourceFindings.filter(spec.expectedPredicate);
  const passthrough = spec.sourceFindings.filter((finding) => !spec.expectedPredicate(finding));
  const workers = normalizeShardWorkers(spec.workersRequested);
  const shards = clusterFindingsForVerdicts(expected);
  const shardCount = shards.length;
  const loader = createCapellaPromptLoader(input.promptDir);
  const systemPrompt = loader.renderSystemPrompt(spec.systemId, spec.fallbackSystemPrompt);
  const fingerprint = buildStageFingerprint(spec.stage, identity, prompt, {
    ...spec.lineage,
    [`${spec.stage}Sharding`]: { scheme: REVIEW_SHARD_SCHEME, maxClusterSize: VERDICT_MAX_CLUSTER_SIZE, shardCount },
    ...(systemPrompt !== DEFAULT_CAPELLA_SYSTEM_PROMPTS[spec.systemId] && {
      systemPromptSha256: sha256Bytes(systemPrompt),
    }),
  });
  const reused = await maybeReuseStage(input, spec.stage, fingerprint, spec.isValidStageValue, identity, startedAt);
  if (reused) return reused;

  if (expected.length === 0) {
    const emptyReduction: VerdictReductionCounts = {
      consideredCount: 0,
      gradedCount: 0,
      missingCount: 0,
      unreadableCount: 0,
      rejectedUnexpectedCount: 0,
      rejectedDuplicateCount: 0,
      salvagedTurnLimitCount: 0,
    };
    const sortedPassthrough = [...passthrough].sort((a, b) => compareCodeUnits(a.id, b.id));
    const value = spec.buildValue({
      findings: sortedPassthrough,
      outcomeCount: 0,
      rejectedUnexpectedCount: 0,
      rejectedDuplicateCount: 0,
      reductionCounts: emptyReduction,
    });
    return completeStage(input, spec.stage, fingerprint, ZERO_CAPELLA_USAGE, value, identity, startedAt);
  }

  const shardLabel = `${spec.stage}-shard` as const;
  await WorkflowLogger.logAgenticSastShardPlan(
    input.workflowLogPath,
    spec.stage,
    shardLabel,
    expected.length,
    shardCount,
  );

  const outcomes = await runSettledPool(shards, Math.min(workers, shardCount), async (shard, index) => {
    const sessionLabel = `${spec.stage} ${index + 1}`;
    const shardIds = shard.map((finding) => finding.id);
    const shardId = buildFingerprint({ shardIndex: index, shardIds }).slice(0, 20);
    const checkpointPath = resolve(input.artifactRoot, spec.stage, 'shards', `${shardId}.json`);
    const checkpointFingerprint = buildFingerprint({
      stageFingerprint: fingerprint,
      shardIndex: index,
      shardIds,
    });
    const cached = await loadCompletedArtifact(
      input.artifactRoot,
      checkpointPath,
      spec.stage,
      checkpointFingerprint,
      (candidate): candidate is PostReviewShardCheckpoint =>
        isPostReviewShardCheckpoint(candidate, shardIds, spec.stage, shardId),
    );
    if (cached) {
      return { ...cached.value, usage: cached.usage, reused: true };
    }

    const fresh = await withTemporaryFindings(input.artifactRoot, shard, async (findingsDir) => {
      const attemptStartedAt = Date.now();
      const sessionTimeoutMs = effectiveSessionTimeoutMs(Math.min(input.timeoutMs, PER_MICRO_SESSION_TIMEOUT_MS), runtime);
      const codeSlices = await extractConfinedCodeSlices({
        repoPath: input.repoPath,
        deniedPaths: input.codePathAvoids,
        findings: shard,
      });
      const collector = spec.createCollector(findingsDir, shardIds);
      const primary = await runCollectorSession(
        () =>
          runtime.executor.run<void>({
            stage: spec.stage,
            role: spec.role,
            cwd: input.repoPath,
            systemPrompt,
            userPrompt: renderFindingsPrompt(
              input,
              spec.promptId,
              spec.toolContext,
              shard,
              spec.kbContext ?? '',
              '',
              codeSlices,
            ),
            maxTurns: spec.maxTurns,
            timeoutMs: sessionTimeoutMs,
            tools: [...runtime.repositoryTools, ...collector.tools],
            signal: runtime.signal,
            sessionLabel,
          }),
        () => collector.getAcceptedIds().length,
      );
      let usage = primary.usage;
      let salvagedTurnLimitCount = primary.salvagedTurnLimit ? 1 : 0;
      const missing = missingFindings(shard, collector.getAcceptedIds());
      const repairTimeoutMs = remainingRepairTimeoutMs(attemptStartedAt, sessionTimeoutMs);
      if (missing.length > 0 && repairTimeoutMs !== undefined) {
        const repairSlices = await extractConfinedCodeSlices({
          repoPath: input.repoPath,
          deniedPaths: input.codePathAvoids,
          findings: missing,
        });
        const repair = await runCollectorSession(
          () =>
            runtime.executor.run<void>({
              stage: spec.stage,
              role: spec.role,
              cwd: input.repoPath,
              systemPrompt,
              userPrompt: renderVerdictRepairPrompt(
                input,
                spec.promptId,
                spec.toolContext,
                missing,
                spec.kbContext ?? '',
                repairSlices,
              ),
              maxTurns: spec.maxTurns,
              timeoutMs: repairTimeoutMs,
              tools: [...runtime.repositoryTools, ...collector.tools],
              signal: runtime.signal,
              sessionLabel: `${sessionLabel} repair`,
            }),
          () => collector.getAcceptedIds().length,
        );
        usage = addUsage(usage, repair.usage);
        if (repair.salvagedTurnLimit) salvagedTurnLimitCount += 1;
      }
      const active = await readActiveFindings(findingsDir);
      const checkpoint: PostReviewShardCheckpoint = {
        shardId,
        shardIds,
        salvagedTurnLimitCount,
        acceptedIds: collector.getAcceptedIds(),
        rejected: collector.getRejectionCounts(),
        activeFindings: active.findings,
        omissions: active.omissions,
        outcomeCount: collector.getOutcomeCount(),
      };
      return { checkpoint, usage };
    });
    await publishCheckpointArtifact(
      input.artifactRoot,
      checkpointPath,
      spec.stage,
      checkpointFingerprint,
      fresh.usage,
      fresh.checkpoint,
    );
    return { ...fresh.checkpoint, usage: fresh.usage, reused: false };
  });

  const failures = outcomes.filter((outcome) => outcome.status === 'failed');
  const succeededShards = outcomes.filter((outcome) => outcome.status === 'succeeded');
  if (failures.length > 0) {
    const errorClasses = failures.map((failure) => {
      const err = failure.error;
      if (!(err instanceof Error)) return 'unknown';
      const type = (err as { readonly type?: unknown }).type;
      return typeof type === 'string' && type.length > 0 ? type : err.name || err.constructor.name;
    });
    await WorkflowLogger.logAgenticSastShardFailure(
      input.workflowLogPath,
      spec.stage,
      shardLabel,
      shardCount,
      failures.length,
      errorClasses,
    );
    const aggregated = aggregateShardFailure(failures, { allowCancellation: runtime.signal?.aborted === true, stage: spec.stage });
    const canSalvageStage =
      runtime.isFinalAttempt === true &&
      succeededShards.length > 0 &&
      shardFailureKind(aggregated, { allowCancellation: runtime.signal?.aborted === true }) === 'transient';
    if (!canSalvageStage) throw aggregated;
  }

  let mergedUsage = ZERO_CAPELLA_USAGE;
  let salvagedTurnLimitCount = 0;
  let outcomeCount = 0;
  const acceptedIds: string[] = [];
  const activeFindings: CapellaFinding[] = [...passthrough];
  const omissions: ActiveFindingsResult['omissions'] = [];
  const rejected = { unexpected: 0, duplicate: 0 };
  for (let index = 0; index < outcomes.length; index++) {
    const outcome = outcomes[index]!;
    if (outcome.status === 'succeeded') {
      const shard = outcome.value;
      mergedUsage = addUsage(mergedUsage, shard.usage);
      salvagedTurnLimitCount += shard.salvagedTurnLimitCount;
      outcomeCount += shard.outcomeCount;
      acceptedIds.push(...shard.acceptedIds);
      activeFindings.push(...shard.activeFindings);
      omissions.push(...shard.omissions);
      rejected.unexpected += shard.rejected.unexpected;
      rejected.duplicate += shard.rejected.duplicate;
      continue;
    }
    if (isTurnLimitError(outcome.error)) {
      salvagedTurnLimitCount += 1;
    }
    const failedShard = shards[index] ?? [];
    if (spec.quarantineFailedShardOnSalvage === true) {
      for (const finding of failedShard) {
        activeFindings.push({ ...finding, status: 'NEEDS_RESEARCH' });
      }
    } else {
      activeFindings.push(...failedShard);
    }
  }
  acceptedIds.sort(compareCodeUnits);
  activeFindings.sort((a, b) => compareCodeUnits(a.id, b.id));
  omissions.sort((a, b) => compareCodeUnits(a.filename, b.filename));

  const expectedIds = expected.map((finding) => finding.id);
  const reductionCounts = verdictReductionCounts(
    expectedIds,
    acceptedIds,
    { findings: activeFindings, omissions },
    rejected,
    salvagedTurnLimitCount,
  );
  const value = spec.buildValue({
    findings: activeFindings,
    outcomeCount,
    rejectedUnexpectedCount: rejected.unexpected,
    rejectedDuplicateCount: rejected.duplicate,
    reductionCounts,
  });
  return completeStage(input, spec.stage, fingerprint, mergedUsage, value, identity, startedAt);
}

export async function runCriticStage(
  input: KnowledgeFindingStageInput,
  runtime: CapellaStageRuntime,
): Promise<CompletedStage<CriticValue>> {
  const source = await loadReviewFindings(input);
  const kbContext = await knowledgeContext(input);
  return runShardedPostReviewStage<CriticValue>(input, runtime, {
    stage: 'critic',
    promptId: 'sast.capella.critic',
    toolContext: { ...CRITIC_TOOLS, KB_DIR: 'the host-provided context below' },
    role: 'medium',
    maxTurns: CRITIC_MAX_TURNS,
    systemId: 'critic',
    fallbackSystemPrompt: DEFAULT_CAPELLA_SYSTEM_PROMPTS.critic,
    sourceFindings: source.findings,
    // The model sees every finding for context in fingerprint, but viability verdicts are owed
    // only for findings that survived review; FALSE_POSITIVE passes through untouched.
    expectedPredicate: (finding) => finding.status === 'VALID' || finding.status === 'PROVISIONALLY_VALID',
    quarantineFailedShardOnSalvage: true,
    workersRequested: input.criticWorkers,
    kbContext,
    lineage: {
      findings: artifactLineage(input.findingsArtifact),
      architecture: artifactLineage(input.architectureArtifact),
      threatModel: artifactLineage(input.threatModelArtifact),
    },
    isValidStageValue: isCriticValue,
    createCollector: (findingsDir, expectedIds) => {
      const collector = createViabilityCollector({ findingsDir, expectedIds });
      return {
        tools: collector.tools,
        getAcceptedIds: () => collector.getAcceptedIds(),
        getRejectionCounts: () => collector.getRejectionCounts(),
        getOutcomeCount: () =>
          collector
            .getViabilities()
            .filter((verdict) => verdict.viability === 'VIABLE' || verdict.viability === 'CONDITIONAL_VIABLE').length,
      };
    },
    buildValue: ({ findings, outcomeCount, rejectedUnexpectedCount, rejectedDuplicateCount, reductionCounts }) => ({
      findings,
      viableCount: outcomeCount,
      rejectedUnexpectedCount,
      rejectedDuplicateCount,
      ...(verdictWasReduced(reductionCounts) && {
        reduction: { stage: 'critic', reason: 'incomplete_critic', ...reductionCounts },
      }),
    }),
  });
}

export async function runConfirmStage(
  input: FindingStageInput,
  runtime: CapellaStageRuntime,
): Promise<CompletedStage<ConfirmValue>> {
  const source = await loadCriticFindings(input);
  return runShardedPostReviewStage<ConfirmValue>(input, runtime, {
    stage: 'confirm',
    promptId: 'sast.capella.confirm',
    toolContext: CONFIRM_TOOLS,
    role: 'medium',
    maxTurns: CONFIRM_MAX_TURNS,
    systemId: 'confirm',
    fallbackSystemPrompt: DEFAULT_CAPELLA_SYSTEM_PROMPTS.confirm,
    sourceFindings: source.findings,
    // Critic assigns production viability without changing status, so the set owed confirmation
    // is still the review survivors.
    expectedPredicate: (finding) => finding.status === 'VALID' || finding.status === 'PROVISIONALLY_VALID',
    workersRequested: input.confirmWorkers,
    lineage: {
      findings: artifactLineage(input.findingsArtifact),
    },
    isValidStageValue: isConfirmValue,
    createCollector: (findingsDir, expectedIds) => {
      const collector = createConfirmationCollector({ findingsDir, expectedIds });
      return {
        tools: collector.tools,
        getAcceptedIds: () => collector.getAcceptedIds(),
        getRejectionCounts: () => collector.getRejectionCounts(),
        getOutcomeCount: () => collector.getConfirmations().filter((confirmation) => confirmation.promoted).length,
      };
    },
    buildValue: ({ findings, outcomeCount, rejectedUnexpectedCount, rejectedDuplicateCount, reductionCounts }) => ({
      findings,
      confirmedCount: outcomeCount,
      rejectedUnexpectedCount,
      rejectedDuplicateCount,
      ...(verdictWasReduced(reductionCounts) && {
        reduction: { stage: 'confirm', reason: 'incomplete_confirm', ...reductionCounts },
      }),
    }),
  });
}

export async function runCalibrateStage(
  input: KnowledgeFindingStageInput,
  runtime: CapellaStageRuntime,
): Promise<CompletedStage<CalibrateValue>> {
  const source = await loadConfirmFindings(input);
  const kbContext = await knowledgeContext(input);
  return runShardedPostReviewStage<CalibrateValue>(input, runtime, {
    stage: 'calibrate',
    promptId: 'sast.capella.calibrate',
    toolContext: { ...CALIBRATE_TOOLS, KB_DIR: 'the host-provided context below' },
    role: 'small',
    maxTurns: CALIBRATE_MAX_TURNS,
    systemId: 'calibrate',
    fallbackSystemPrompt: DEFAULT_CAPELLA_SYSTEM_PROMPTS.calibrate,
    sourceFindings: source.findings,
    // Calibration covers review survivors that remain viable in production.
    expectedPredicate: (finding) =>
      (finding.status === 'VALID' || finding.status === 'PROVISIONALLY_VALID') &&
      finding.production_viability !== 'NON_VIABLE',
    workersRequested: input.calibrateWorkers,
    kbContext,
    lineage: {
      findings: artifactLineage(input.findingsArtifact),
      architecture: artifactLineage(input.architectureArtifact),
      threatModel: artifactLineage(input.threatModelArtifact),
    },
    isValidStageValue: isCalibrateValue,
    createCollector: (findingsDir, expectedIds) => {
      const collector = createCalibrationCollector({ findingsDir, expectedIds });
      return {
        tools: collector.tools,
        getAcceptedIds: () => collector.getAcceptedIds(),
        getRejectionCounts: () => collector.getRejectionCounts(),
        getOutcomeCount: () => collector.getCalibrations().length,
      };
    },
    buildValue: ({ findings, outcomeCount, rejectedUnexpectedCount, rejectedDuplicateCount, reductionCounts }) => ({
      findings,
      calibratedCount: outcomeCount,
      rejectedUnexpectedCount,
      rejectedDuplicateCount,
      ...(verdictWasReduced(reductionCounts) && {
        reduction: { stage: 'calibrate', reason: 'incomplete_calibrate', ...reductionCounts },
      }),
    }),
  });
}
