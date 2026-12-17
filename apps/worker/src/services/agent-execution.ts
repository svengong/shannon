// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * Agent Execution Service
 *
 * Handles the full agent lifecycle:
 * - Load config via ConfigLoaderService
 * - Load prompt template using AGENTS[agentName].promptTemplate
 * - Create git checkpoint
 * - Start audit logging
 * - Invoke the pi agent via runPiPrompt
 * - Handle failure (rollback, audit)
 * - Validate output using AGENTS[agentName].deliverableFilename
 * - Render the deliverable to disk via the writeDeliverable hook (if provided)
 * - Commit on success, log metrics
 *
 * No Temporal dependencies - pure domain logic.
 */

import { fs, path } from 'zx';
import type { LaneSessionBoundary } from '../ai/pi/lane-tools.js';
import { type PiPromptResult, runPiPrompt, validateAgentOutput } from '../ai/pi/pi-executor.js';
import { createQueueSubmitTool, getQueueFilename } from '../ai/queue-schemas.js';
import { type AgentScope, instanceScope, roleScope } from '../audit/agent-scope.js';
import type { AuditSession } from '../audit/index.js';
import { safeErrorFromCode } from '../audit/safe-fields.js';
import { authStateFile, generateInternalPath } from '../audit/utils.js';
import { REPORT_FINALIZATION_MANIFEST_FILENAME } from '../paths.js';
import { AGENTS } from '../session-manager.js';
import type { ActivityLogger } from '../types/activity-logger.js';
import type { AgentName } from '../types/agents.js';
import type { AgentEndResult } from '../types/audit.js';
import { ErrorCode, type PentestErrorType } from '../types/errors.js';
import { type LaneInstance, playwrightSessionFor } from '../types/lane-instance.js';
import type { AgentMetrics } from '../types/metrics.js';
import { err, isErr, ok, type Result } from '../types/result.js';
import { assertFixedAnalysisScope, RunStateError } from '../types/run-state.js';
import { atomicRemove, atomicWrite } from '../utils/file-io.js';
import {
  WorkspaceLockHelperUnavailableError,
  WorkspaceLockLostError,
  WorkspaceSupersededError,
} from '../utils/workspace-lock.js';
import { getAgentGitPaths } from './agent-git-paths.js';
import type { ConfigLoaderService } from './config-loader.js';
import { PentestError } from './error-handling.js';
import { ExecutionBoundaryError } from './execution-boundary.js';
import {
  commitGitSuccess,
  createGitCheckpoint,
  executeGitCommandWithRetry,
  LockOrderViolationError,
  rollbackGitWorkspace,
  runGitCommandOutcome,
  withGitRepoLock,
} from './git-manager.js';
import { lanePrivateRoot } from './lane-workspace.js';
import { loadPrompt } from './prompt-manager.js';
import { loadCapellaPriorContext } from './capella-prior-context.js';
import {
  finalProgressIsCoherent,
  formatReportDraftCommitMessage,
  readCommittedReportDraftProvenance,
  readFileAtCheckpoint,
  reconcileCommittedReportDraft,
  resolveCheckpointCommit,
  validateDraftProgress,
} from './report-checkpoints.js';
import {
  type AttemptPublishFence,
  allocatePerAttemptStagingDir,
  checkDurableAttemptOwnership,
  cleanupPerAttemptStagingDir,
  MAX_HOST_RENDERED_DELIVERABLE_BYTES,
  markDurableAttemptPublished,
  publishFence,
  readStagedRegularFile,
  recordDurableAttemptFence,
  StagedArtifactError,
} from './staged-artifact.js';

export type ExistingReportDraftResolution =
  | { readonly kind: 'adopt'; readonly checkpoint: string; readonly model?: string }
  | { readonly kind: 'proceed' };

export type FencedReportDraftOutcome =
  | { readonly status: 'published'; readonly commitHash: string; readonly endResult: AgentEndResult }
  | { readonly status: 'superseded'; readonly error: PentestError }
  | { readonly status: 'failed'; readonly error: PentestError };

async function resolveSavedReportDraftDefault(
  deliverablesPath: string,
  gitPaths: readonly string[],
  auditSession: AuditSession,
  logger: ActivityLogger,
  allowRollbackInvalidModel: boolean,
  workflowId?: string,
): Promise<ExistingReportDraftResolution> {
  let fresh = await auditSession.getDurableScanState();
  let current = fresh.report;
  if (current === undefined) return { kind: 'proceed' };
  if (current.stage === 'pending') {
    const reconciled = await reconcileCommittedReportDraft({
      deliverablesPath,
      auditSession,
      ...(workflowId !== undefined && { workflowId }),
      logger,
    });
    if (!reconciled.reconciled) {
      return { kind: 'proceed' };
    }
    fresh = await auditSession.getDurableScanState();
    current = fresh.report;
    if (current === undefined || current.stage === 'pending') {
      return { kind: 'proceed' };
    }
  }
  if (current.stage === 'draft') {
    const check = await validateDraftProgress(deliverablesPath, current);
    if (check === 'coherent') {
      const metrics = await auditSession.getReportMetrics();
      return {
        kind: 'adopt',
        checkpoint: current.model_checkpoint,
        ...(metrics.model !== undefined && { model: metrics.model }),
      };
    }
    if (check === 'invalid-model') {
      if (allowRollbackInvalidModel) {
        await withGitRepoLock(async () =>
          auditSession.withWorkspaceLock(async () => {
            if (!(await auditSession.isActiveWorkflow(workflowId))) {
              throw new PentestError(
                `Report workflow ${workflowId ?? '(unknown)'} has been superseded by a newer workspace resume; preserving active workspace state.`,
                'validation',
                false,
                { agentName: 'report', reason: 'report-workflow-superseded' },
                ErrorCode.AGENT_EXECUTION_FAILED,
              );
            }
            const parentCheckpoint = await resolveCheckpointCommit(deliverablesPath, `${current.model_checkpoint}^`);
            if (parentCheckpoint === null) {
              throw new RunStateError('CorruptedSessionError', 'report-draft-parent-unavailable');
            }
            for (const relPath of gitPaths) {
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
          }),
        );
      }
      return { kind: 'proceed' };
    }
    throw new RunStateError('CorruptedSessionError', 'report-canonical-checkpoint-invalid');
  }
  if (!(await finalProgressIsCoherent(deliverablesPath, current))) {
    throw new RunStateError('CorruptedSessionError', 'report-final-proof-invalid');
  }
  const metrics = await auditSession.getReportMetrics();
  return {
    kind: 'adopt',
    checkpoint: current.final_checkpoint,
    ...(metrics.model !== undefined && { model: metrics.model }),
  };
}

/**
 * When a `report-draft` retry encounters an execution failure (including a non-retryable model
 * error) AFTER an earlier attempt already committed a coherent draft/finalized checkpoint, verify
 * and adopt that saved checkpoint inside `withGitRepoLock` instead of discarding it.
 */
async function adoptSavedReportDraftOnFailure(options: {
  readonly fenceKey: string;
  readonly attemptNumber: number;
  readonly workflowId?: string;
  readonly activityId?: string;
  readonly deliverablesPath: string;
  readonly gitPaths: readonly string[];
  readonly auditSession: AuditSession;
  readonly logger: ActivityLogger;
  readonly result: PiPromptResult;
  readonly errorCode: ErrorCode;
  readonly category: PentestErrorType;
  readonly resolveExistingDraft?: (opts?: {
    readonly allowRollbackInvalidModel?: boolean;
  }) => Promise<ExistingReportDraftResolution>;
  readonly fence?: AttemptPublishFence;
}): Promise<AgentEndResult | null> {
  const fence = options.fence ?? publishFence;
  return withGitRepoLock(async (): Promise<AgentEndResult | null> => {
    return await options.auditSession.withWorkspaceLock(async (): Promise<AgentEndResult | null> => {
      if (!(await options.auditSession.isActiveWorkflow(options.workflowId))) {
        return null;
      }
      const internalPath = generateInternalPath(options.auditSession.sessionMetadata);
      const ownership = fence.checkOwnership(options.fenceKey, options.attemptNumber);
      const durableOwnership = await checkDurableAttemptOwnership(
        internalPath,
        options.fenceKey,
        options.attemptNumber,
      );
      const isLatestAttempt =
        (ownership.owned || ownership.reason === 'already-published') &&
        (durableOwnership.owned || durableOwnership.reason === 'already-published');
      if (!isLatestAttempt) {
        return null;
      }
      let durableState = await options.auditSession.getDurableScanState();
      if (durableState.report?.stage === 'pending') {
        await reconcileCommittedReportDraft({
          deliverablesPath: options.deliverablesPath,
          auditSession: options.auditSession,
          ...(options.workflowId !== undefined && { workflowId: options.workflowId }),
          logger: options.logger,
        });
        durableState = await options.auditSession.getDurableScanState();
      }
      if (durableState.report === undefined || durableState.report.stage === 'pending') {
        return null;
      }

      const resolution = await (
        options.resolveExistingDraft !== undefined
          ? options.resolveExistingDraft({ allowRollbackInvalidModel: false })
          : resolveSavedReportDraftDefault(
              options.deliverablesPath,
              options.gitPaths,
              options.auditSession,
              options.logger,
              false,
              options.workflowId,
            )
      );
      if (resolution.kind !== 'adopt') {
        return null;
      }

      const safeError = safeErrorFromCode(options.errorCode, options.category);
      await options.auditSession.recordSupersededAttempt('report', {
        attemptNumber: options.attemptNumber,
        duration_ms: options.result.duration,
        cost_usd: options.result.cost || 0,
        input_tokens: options.result.inputTokens,
        output_tokens: options.result.outputTokens,
        cache_read_tokens: options.result.cacheReadTokens,
        cache_write_tokens: options.result.cacheWriteTokens,
        turns: options.result.turns,
        success: false,
        model: options.result.model,
        error: safeError.message,
        errorCode: safeError.code,
        superseded: true,
        ...(options.workflowId !== undefined && { workflowId: options.workflowId }),
        ...(options.activityId !== undefined && { activityId: options.activityId }),
      });
      fence.markPublished(options.fenceKey, options.attemptNumber);
      await markDurableAttemptPublished(internalPath, options.fenceKey, options.attemptNumber);
      options.logger.info(
        `Adopted already-saved coherent report checkpoint ${resolution.checkpoint.slice(0, 8)} despite retry attempt ${options.attemptNumber} execution failure`,
      );
      return {
        attemptNumber: options.attemptNumber,
        duration_ms: options.result.duration,
        cost_usd: options.result.cost || 0,
        input_tokens: options.result.inputTokens,
        output_tokens: options.result.outputTokens,
        cache_read_tokens: options.result.cacheReadTokens,
        cache_write_tokens: options.result.cacheWriteTokens,
        turns: options.result.turns,
        success: true,
        ...(resolution.model !== undefined && { model: resolution.model }),
        checkpoint: resolution.checkpoint,
        ...(options.workflowId !== undefined && { workflowId: options.workflowId }),
        ...(options.activityId !== undefined && { activityId: options.activityId }),
      };
    });
  });
}

/**
 * Atomic, attempt-fenced publication critical section for `report-draft`.
 *
 * Holds `withGitRepoLock` across ownership check → `writeDeliverable` → `commitGitSuccess` →
 * `auditSession.endReportDraft`.
 * - If an earlier attempt ALREADY saved a coherent draft while the current highest retry was in
 *   flight (`stage !== 'pending'` and `attemptNumber >= highestAttempt`), `resolveExistingDraft`
 *   verifies and ADOPTS that saved checkpoint + winning model instead of failing the retry.
 * - If a late-returning older attempt (`attemptNumber < highestAttempt`) arrives after a newer
 *   attempt started or won, it aborts BEFORE mutating `report.json` or Git HEAD.
 */
export async function finalizeReportDraftWithFence(options: {
  readonly fenceKey: string;
  readonly attemptNumber: number;
  readonly workflowId?: string;
  readonly activityId?: string;
  readonly deliverablesPath: string;
  readonly gitPaths: readonly string[];
  readonly auditSession: AuditSession;
  readonly logger: ActivityLogger;
  readonly result: PiPromptResult;
  readonly writeDeliverable?: (deliverablesPath: string, execution: { readonly model?: string }) => Promise<void>;
  readonly validateOutput?: () => Promise<boolean>;
  readonly resolveExistingDraft?: (opts?: {
    readonly allowRollbackInvalidModel?: boolean;
  }) => Promise<ExistingReportDraftResolution>;
  /** Optional hook invoked right after Git commit succeeds and before `endReportDraft` ledger registration. */
  readonly afterCommitBeforeLedger?: () => Promise<void> | void;
  readonly fence?: AttemptPublishFence;
}): Promise<FencedReportDraftOutcome> {
  const fence = options.fence ?? publishFence;
  return withGitRepoLock(async (): Promise<FencedReportDraftOutcome> => {
    try {
      if (!(await options.auditSession.isActiveWorkflow(options.workflowId))) {
        options.logger.warn(
          `Refused stale report-draft publication from superseded workflow ${options.workflowId ?? '(unknown)'}`,
        );
        return {
          status: 'superseded',
          error: new PentestError(
            `Report workflow ${options.workflowId ?? '(unknown)'} has been superseded by a newer workspace resume; preserving active workspace state.`,
            'validation',
            false,
            { agentName: 'report', attemptNumber: options.attemptNumber, reason: 'report-workflow-superseded' },
            ErrorCode.AGENT_EXECUTION_FAILED,
          ),
        };
      }

      const draftInternalPath = generateInternalPath(options.auditSession.sessionMetadata);
      const adoptExistingDraftIfCoherent = async (): Promise<
        { readonly kind: 'adopted'; readonly outcome: FencedReportDraftOutcome } | { readonly kind: 'proceed' }
      > => {
        const resolution = await (
          options.resolveExistingDraft !== undefined
            ? options.resolveExistingDraft({ allowRollbackInvalidModel: true })
            : resolveSavedReportDraftDefault(
                options.deliverablesPath,
                options.gitPaths,
                options.auditSession,
                options.logger,
                true,
                options.workflowId,
              )
        );
        if (resolution.kind !== 'adopt') {
          return { kind: 'proceed' };
        }
        await options.auditSession.recordSupersededAttempt('report', {
          attemptNumber: options.attemptNumber,
          duration_ms: options.result.duration,
          cost_usd: options.result.cost || 0,
          input_tokens: options.result.inputTokens,
          output_tokens: options.result.outputTokens,
          cache_read_tokens: options.result.cacheReadTokens,
          cache_write_tokens: options.result.cacheWriteTokens,
          turns: options.result.turns,
          success: false,
          model: options.result.model,
          superseded: true,
          ...(options.workflowId !== undefined && { workflowId: options.workflowId }),
          ...(options.activityId !== undefined && { activityId: options.activityId }),
        });
        fence.markPublished(options.fenceKey, options.attemptNumber);
        await markDurableAttemptPublished(draftInternalPath, options.fenceKey, options.attemptNumber);
        const adoptedEndResult: AgentEndResult = {
          attemptNumber: options.attemptNumber,
          duration_ms: options.result.duration,
          cost_usd: options.result.cost || 0,
          input_tokens: options.result.inputTokens,
          output_tokens: options.result.outputTokens,
          cache_read_tokens: options.result.cacheReadTokens,
          cache_write_tokens: options.result.cacheWriteTokens,
          turns: options.result.turns,
          success: true,
          ...(resolution.model !== undefined && { model: resolution.model }),
          checkpoint: resolution.checkpoint,
          ...(options.workflowId !== undefined && { workflowId: options.workflowId }),
          ...(options.activityId !== undefined && { activityId: options.activityId }),
        };
        options.logger.info(
          `Adopted already-saved coherent report checkpoint ${resolution.checkpoint.slice(0, 8)} on retry attempt ${options.attemptNumber}`,
        );
        return {
          kind: 'adopted',
          outcome: { status: 'published', commitHash: resolution.checkpoint, endResult: adoptedEndResult },
        };
      };

      const preRenderGate = await options.auditSession.withWorkspaceLock(async (): Promise<
        | { readonly status: 'proceed' }
        | { readonly status: 'done'; readonly outcome: FencedReportDraftOutcome }
      > => {
        if (!(await options.auditSession.isActiveWorkflow(options.workflowId))) {
          return {
            status: 'done',
            outcome: {
              status: 'superseded',
              error: new PentestError(
                `Report workflow ${options.workflowId ?? '(unknown)'} has been superseded by a newer workspace resume; preserving active workspace state.`,
                'validation',
                false,
                { agentName: 'report', attemptNumber: options.attemptNumber, reason: 'report-workflow-superseded' },
                ErrorCode.AGENT_EXECUTION_FAILED,
              ),
            },
          };
        }
        const ownership = fence.checkOwnership(options.fenceKey, options.attemptNumber);
        const durableOwnership = await checkDurableAttemptOwnership(
          draftInternalPath,
          options.fenceKey,
          options.attemptNumber,
        );
        let durableState = await options.auditSession.getDurableScanState();

        // If a draft or finalized checkpoint already exists in durable state (or was committed to
        // HEAD with `Shannon-Report-Stage: draft` provenance trailers before `endReportDraft` ran)
        // while this active retry enters finalization, reconcile and adopt the saved checkpoint rather
        // than turning an already-saved report into a duplicate generation or non-retryable failure.
        const isLatestAttempt =
          (ownership.owned || ownership.reason === 'already-published') &&
          (durableOwnership.owned || durableOwnership.reason === 'already-published');
        if (isLatestAttempt && durableState.report?.stage === 'pending') {
          await reconcileCommittedReportDraft({
            deliverablesPath: options.deliverablesPath,
            auditSession: options.auditSession,
            ...(options.workflowId !== undefined && { workflowId: options.workflowId }),
            logger: options.logger,
          });
          durableState = await options.auditSession.getDurableScanState();
        }
        if (isLatestAttempt && durableState.report?.stage !== 'pending') {
          const adopted = await adoptExistingDraftIfCoherent();
          if (adopted.kind === 'adopted') {
            return { status: 'done', outcome: adopted.outcome };
          }
          // `proceed`: an invalid model draft was rolled back to `pending`; reload fresh state.
          durableState = await options.auditSession.getDurableScanState();
        }

        const refreshedOwnership = fence.checkOwnership(options.fenceKey, options.attemptNumber, {
          singlePublish: durableState.report?.stage !== 'pending',
        });
        const refreshedDurableOwnership = await checkDurableAttemptOwnership(
          draftInternalPath,
          options.fenceKey,
          options.attemptNumber,
          { singlePublish: durableState.report?.stage !== 'pending' },
        );
        if (!refreshedOwnership.owned || !refreshedDurableOwnership.owned || durableState.report?.stage !== 'pending') {
          const lost = !refreshedOwnership.owned ? refreshedOwnership : refreshedDurableOwnership;
          const detail = !lost.owned
            ? `attempt ${options.attemptNumber} superseded (${lost.reason}, highest=${lost.highestAttempt})`
            : `report stage is already ${durableState.report?.stage ?? 'missing'}`;
          options.logger.warn(`Refused stale report-draft publication: ${detail}`);
          return {
            status: 'done',
            outcome: {
              status: 'superseded',
              error: new PentestError(
                `Report attempt ${options.attemptNumber} lost publish ownership (${detail}); preserving winning draft.`,
                'validation',
                false,
                { agentName: 'report', attemptNumber: options.attemptNumber, reason: 'report-attempt-superseded' },
                ErrorCode.AGENT_EXECUTION_FAILED,
              ),
            },
          };
        }
        return { status: 'proceed' };
      });
      if (preRenderGate.status === 'done') {
        return preRenderGate.outcome;
      }

      if (options.validateOutput !== undefined && !(await options.validateOutput())) {
        return {
          status: 'failed',
          error: new PentestError(
            'Agent report failed output validation',
            'validation',
            true,
            { agentName: 'report', deliverableFilename: AGENTS.report.deliverableFilename },
            ErrorCode.OUTPUT_VALIDATION_FAILED,
          ),
        };
      }

      let draftStageDir: string | undefined;
      let draftPrivateRoot: string | undefined;
      try {
        if (options.writeDeliverable !== undefined) {
          // Render `report.json` into THIS attempt's isolated staging directory BEFORE acquiring
          // `withWorkspaceLock` so a concurrent/stale attempt from another worker can NEVER overwrite
          // shared `<deliverablesPath>/report.json` ahead of the active workflow's commit.
          const internalPath = generateInternalPath(options.auditSession.sessionMetadata);
          draftPrivateRoot = lanePrivateRoot(internalPath);
          const allocated = await allocatePerAttemptStagingDir(
            internalPath,
            'report-draft-stage',
            options.attemptNumber,
            draftPrivateRoot,
            options.workflowId,
          );
          draftStageDir = allocated.attemptDir;
          await options.writeDeliverable(draftStageDir, {
            ...(options.result.model !== undefined && { model: options.result.model }),
          });
        }

        // Hold BOTH `withGitRepoLock` (outer) AND `auditSession.withWorkspaceLock` (inner) across
        // ownership check -> promote staged `report.json` -> `commitGitSuccess` -> `endReportDraft`
        // so no concurrent resume takeover or stale renderer (in this or any worker process) can
        // inject stale bytes into the active commit or slip between Git commit and `session.json`.
        return await options.auditSession.withWorkspaceLock(async (): Promise<FencedReportDraftOutcome> => {
          const stillActiveWorkflow = await options.auditSession.isActiveWorkflow(options.workflowId);
          const commitOwnership = fence.checkOwnership(options.fenceKey, options.attemptNumber, {
            singlePublish: false,
          });
          const draftInternalPath = generateInternalPath(options.auditSession.sessionMetadata);
          const durableCommitOwnership = await checkDurableAttemptOwnership(
            draftInternalPath,
            options.fenceKey,
            options.attemptNumber,
            { singlePublish: false },
          );
          if (!stillActiveWorkflow || !commitOwnership.owned || !durableCommitOwnership.owned) {
            const reason = !stillActiveWorkflow ? 'report-workflow-superseded' : 'report-attempt-superseded';
            const lost = !commitOwnership.owned ? commitOwnership : durableCommitOwnership;
            const detail = !stillActiveWorkflow
              ? `workflow ${options.workflowId ?? '(unknown)'} superseded by a newer workspace resume`
              : !lost.owned
                ? lost.reason
                : 'superseded';
            return {
              status: 'superseded',
              error: new PentestError(
                `Report attempt ${options.attemptNumber} lost publish ownership before commit (${detail}); preserving active workspace state.`,
                'validation',
                false,
                { agentName: 'report', attemptNumber: options.attemptNumber, reason },
                ErrorCode.AGENT_EXECUTION_FAILED,
              ),
            };
          }

          let lockedDurable = await options.auditSession.getDurableScanState();
          if (lockedDurable.report?.stage === 'pending') {
            await reconcileCommittedReportDraft({
              deliverablesPath: options.deliverablesPath,
              auditSession: options.auditSession,
              ...(options.workflowId !== undefined && { workflowId: options.workflowId }),
              logger: options.logger,
            });
            lockedDurable = await options.auditSession.getDurableScanState();
          }
          if (lockedDurable.report?.stage !== 'pending') {
            // If an earlier attempt (including in another worker process) saved a valid draft while
            // this retry was rendering, verify and adopt its saved checkpoint instead of failing.
            const adopted = await adoptExistingDraftIfCoherent();
            if (adopted.kind === 'adopted') {
              return adopted.outcome;
            }
            lockedDurable = await options.auditSession.getDurableScanState();
            if (lockedDurable.report?.stage !== 'pending') {
              return {
                status: 'superseded',
                error: new PentestError(
                  `Report attempt ${options.attemptNumber} observed already-committed report stage (${lockedDurable.report?.stage ?? 'missing'}) inside publish lock; preserving winning draft.`,
                  'validation',
                  false,
                  { agentName: 'report', attemptNumber: options.attemptNumber, reason: 'report-attempt-superseded' },
                  ErrorCode.AGENT_EXECUTION_FAILED,
                ),
              };
            }
          }

          if (draftStageDir !== undefined && draftPrivateRoot !== undefined) {
            for (const relPath of options.gitPaths) {
              const stagedContent = await readStagedRegularFile(draftStageDir, relPath, {
                deniedRoots: [draftPrivateRoot],
                maxBytes: MAX_HOST_RENDERED_DELIVERABLE_BYTES,
              });
              if (stagedContent !== null) {
                await atomicWrite(path.join(options.deliverablesPath, relPath), stagedContent);
              }
            }
          }

          // Any report_finalization_manifest.json still in deliverables came from an earlier,
          // superseded report cycle (for instance after reopening/resetting report progress);
          // remove it atomically in the draft commit so subsequent finalization writes a fresh manifest.
          await atomicRemove(path.join(options.deliverablesPath, REPORT_FINALIZATION_MANIFEST_FILENAME), {
            force: true,
          });

          const headBeforeOutcome = await runGitCommandOutcome(
            ['git', 'rev-parse', 'HEAD'],
            options.deliverablesPath,
            'read report HEAD before draft commit',
          );
          const headBefore = headBeforeOutcome.exitCode === 0 ? headBeforeOutcome.stdout.trim() : undefined;

          const commitPaths = [...new Set([...options.gitPaths, REPORT_FINALIZATION_MANIFEST_FILENAME])];
          const commitResult = await commitGitSuccess(options.deliverablesPath, 'report', options.logger, commitPaths, {
            commitMessage: formatReportDraftCommitMessage('report', {
              attemptNumber: options.attemptNumber,
              durationMs: options.result.duration,
              costUsd: options.result.cost || 0,
              ...(options.result.turns !== undefined && { turns: options.result.turns }),
              ...(options.workflowId !== undefined && { workflowId: options.workflowId }),
              ...(options.activityId !== undefined && { activityId: options.activityId }),
              sessionId: options.auditSession.sessionMetadata.id,
              target: options.auditSession.sessionMetadata.webUrl,
              ...(headBefore !== undefined && { baseCheckpoint: headBefore }),
              ...(options.result.model !== undefined && { model: options.result.model }),
              ...(options.result.inputTokens !== undefined && { inputTokens: options.result.inputTokens }),
              ...(options.result.outputTokens !== undefined && { outputTokens: options.result.outputTokens }),
              ...(options.result.cacheReadTokens !== undefined && {
                cacheReadTokens: options.result.cacheReadTokens,
              }),
              ...(options.result.cacheWriteTokens !== undefined && {
                cacheWriteTokens: options.result.cacheWriteTokens,
              }),
            }),
          });
          if (!commitResult.success) {
            await rollbackGitWorkspace(
              options.deliverablesPath,
              'report draft commit failure',
              options.logger,
              commitPaths,
            ).catch(() => undefined);
            const errorMessage = commitResult.error?.message || 'Git command failed';
            return {
              status: 'failed',
              error: new PentestError(
                `Agent report could not commit successful results: ${errorMessage}`,
                'filesystem',
                true,
                { agentName: 'report', gitOperation: 'commit successful results', originalError: errorMessage },
                ErrorCode.GIT_CHECKPOINT_FAILED,
              ),
            };
          }

          const commitHash = commitResult.commitHash;
          if (commitHash === undefined) {
            return {
              status: 'failed',
              error: new PentestError(
                'The report was written but could not be saved. Re-running this workspace retries the reporting phase without repeating the analysis.',
                'filesystem',
                false,
                { agentName: 'report' },
                ErrorCode.GIT_CHECKPOINT_FAILED,
              ),
            };
          }

          if (options.afterCommitBeforeLedger !== undefined) {
            await options.afterCommitBeforeLedger();
          }

          const endResult: AgentEndResult = {
            attemptNumber: options.attemptNumber,
            duration_ms: options.result.duration,
            cost_usd: options.result.cost || 0,
            input_tokens: options.result.inputTokens,
            output_tokens: options.result.outputTokens,
            cache_read_tokens: options.result.cacheReadTokens,
            cache_write_tokens: options.result.cacheWriteTokens,
            turns: options.result.turns,
            success: true,
            model: options.result.model,
            checkpoint: commitHash,
            ...(options.workflowId !== undefined && { workflowId: options.workflowId }),
            ...(options.activityId !== undefined && { activityId: options.activityId }),
          };
          try {
            await options.auditSession.endReportDraft(endResult);
          } catch (error) {
            if (error instanceof RunStateError) {
              // Compensation: if `endReportDraft` rejects for any deterministic RunStateError after
              // Git commit succeeded, roll Git HEAD back to `headBefore` so an orphan commit never
              // remains in deliverables before either returning `superseded` or rethrowing.
              if (headBefore) {
                const currentHead = await runGitCommandOutcome(
                  ['git', 'rev-parse', 'HEAD'],
                  options.deliverablesPath,
                  'verify report HEAD before compensating reset',
                );
                if (currentHead.exitCode === 0 && currentHead.stdout.trim() === commitHash) {
                  await executeGitCommandWithRetry(
                    ['git', 'reset', '--hard', headBefore],
                    options.deliverablesPath,
                    'revert orphaned report draft commit',
                  );
                }
              }
              if (error.checkCode === 'report-draft-workflow-superseded') {
                return {
                  status: 'superseded',
                  error: new PentestError(
                    `Report workflow ${options.workflowId ?? '(unknown)'} lost workspace ownership before ledger registration; reverted commit and preserved active workspace state.`,
                    'validation',
                    false,
                    {
                      agentName: 'report',
                      attemptNumber: options.attemptNumber,
                      reason: 'report-workflow-superseded',
                    },
                    ErrorCode.AGENT_EXECUTION_FAILED,
                  ),
                };
              }
            }
            throw error;
          }
          fence.markPublished(options.fenceKey, options.attemptNumber);
          await markDurableAttemptPublished(draftInternalPath, options.fenceKey, options.attemptNumber);
          return { status: 'published', commitHash, endResult };
        });
      } finally {
        if (draftStageDir !== undefined) {
          await cleanupPerAttemptStagingDir(draftStageDir);
        }
      }
    } catch (error) {
      if (
        error instanceof RunStateError ||
        error instanceof StagedArtifactError ||
        error instanceof WorkspaceLockHelperUnavailableError ||
        error instanceof LockOrderViolationError ||
        error instanceof ExecutionBoundaryError ||
        error instanceof WorkspaceSupersededError
      ) {
        throw error;
      }
      if (error instanceof PentestError) return { status: 'failed', error };
      if (error instanceof WorkspaceLockLostError) {
        return {
          status: 'failed',
          error: new PentestError(
            error.message,
            'filesystem',
            true,
            { agentName: 'report', reason: 'workspace-lock-lost', originalError: error.message },
            ErrorCode.AGENT_EXECUTION_FAILED,
          ),
        };
      }
      const errorMessage = error instanceof Error ? error.message : String(error);
      return {
        status: 'failed',
        error: new PentestError(
          `Agent report post-processing failed: ${errorMessage}`,
          'validation',
          false,
          { agentName: 'report', originalError: errorMessage },
          ErrorCode.OUTPUT_VALIDATION_FAILED,
        ),
      };
    }
  });
}

/**
 * Input for agent execution.
 */
export interface AgentExecutionInput {
  webUrl: string;
  repoPath: string;
  /** Workflow-owned UTC date used by the report prompt. */
  assessmentDate?: string | undefined;
  deliverablesPath: string;
  configPath?: string | undefined;
  configData?: import('../types/config.js').DistributedConfig | undefined;
  configYAML?: string | undefined;
  pipelineTestingMode?: boolean | undefined;
  attemptNumber: number;
  /** Workflow execution ID used to scope per-workflow attempt publish fencing and ledger status. */
  workflowId?: string | undefined;
  /** Temporal activity invocation ID when available. */
  activityId?: string | undefined;
  /** Per-attempt environment variables injected into pi's bash tool without mutating process.env. */
  sessionEnv?: Readonly<Record<string, string>> | undefined;
  /** Hook used by `report-draft` to verify and adopt an already-saved coherent checkpoint. */
  resolveExistingReportDraft?: (opts?: {
    readonly allowRollbackInvalidModel?: boolean;
  }) => Promise<ExistingReportDraftResolution>;
  /**
   * Optional batch sink for settled lane shards (`successDisposition === 'lane-shard'`). When
   * supplied, the shard skips per-shard `withWorkspaceLock` ledger writes so all shards run
   * lock-free and converge in one batch write at the parent merge.
   */
  onLaneShardSettled?: ((instance: LaneInstance, result: AgentEndResult) => void) | undefined;
  /** Optional test hook invoked right after Git commit succeeds and before `endReportDraft`. */
  afterCommitBeforeLedger?: () => Promise<void> | void;
  /** Optional prompt executor override for deterministic testing without live LLM calls. */
  runPrompt?: typeof runPiPrompt | undefined;
  /** Workflow-resolved fixed scope; prompt generation never derives this from public config. */
  analysisClasses: readonly import('../types/config.js').VulnClass[];
  promptDir?: string | undefined;
  /**
   * Which lane instance this execution is, when it is one of several concurrent instances of the
   * class's exploit role. It is the single source of the execution's per-instance identity: the
   * Playwright session, the log slug and the audit row all derive from it.
   */
  laneInstance?: LaneInstance | undefined;
  /**
   * Queue IDs this lane-instance exploit session may act on; appended to the prompt as a scope
   * note. The collector's validIds remain the hard enforcement.
   */
  laneInstanceIds?: readonly string[] | undefined;
  laneInstanceQueuePath?: string | undefined;
  laneInstanceContextPath?: string | undefined;
  /**
   * The capability boundary this lane instance runs inside.
   *
   * Supplied by the caller that owns the instance's private directory, because only it knows the
   * three roots the boundary is defined against. Absent for every non-sharded execution.
   */
  laneBoundary?: LaneSessionBoundary | undefined;
  customTools?: import('@earendil-works/pi-coding-agent').ToolDefinition[];
  failedClasses?: readonly import('../types/config.js').VulnClass[] | undefined;
  // Renders the deliverable to disk; invoked after validation, before the success commit.
  writeDeliverable?: (deliverablesPath: string, execution: { readonly model?: string }) => Promise<void>;
  /**
   * 'report-draft' routes a successful attempt through `AuditSession.endReportDraft` instead of
   * `endAgent`, recording a nonterminal checkpoint. The report agent only becomes terminal once
   * finalization verifies and promotes the draft; `MetricsTracker.endAgent` rejects a successful
   * report attempt outright, so this must stay 'report-draft' for that agent or execution fails.
   */
  successDisposition?: 'terminal' | 'report-draft' | 'lane-shard';
  cancellationSignal?: AbortSignal | undefined;
  executionOptions?: import('../ai/pi/pi-executor.js').PiPromptExecutionOptions | undefined;
}

interface FailAgentOpts {
  attemptNumber: number;
  result: PiPromptResult;
  rollbackReason: string;
  errorMessage: string;
  errorCode: ErrorCode;
  category: PentestErrorType;
  retryable: boolean;
  context: Record<string, unknown>;
  /**
   * Skip the git rollback. Set by lane instance sessions: they run concurrently in one deliverables
   * repository and write nothing into it (their inputs and results live in their instance-private
   * directory, see `services/lane-workspace`). A scoped rollback would restore the CLASS's canonical
   * paths from HEAD, i.e. rewrite files no instance wrote, and two siblings would race the same
   * paths. The class's merge step owns every git write for a sharded lane.
   */
  skipRollback?: boolean;
  superseded?: boolean;
  workflowId?: string;
  activityId?: string;
  /**
   * The lane instance this attempt belongs to, when there is one.
   *
   * A failed shard attempt is spend the instance made, so it is recorded in that instance's bucket
   * (`recordLaneAttempt`), exactly like a successful one. Writing it to the class role instead lost
   * it: the class row is rebuilt from the instance rows, so the failure's cost and tokens vanished
   * from the totals as soon as a sibling shard finished.
   */
  attemptFenceKey?: string | undefined;
  laneInstance?: LaneInstance | undefined;
  onLaneShardSettled?: ((instance: LaneInstance, result: AgentEndResult) => void) | undefined;
}

function errorCodeFromResult(result: PiPromptResult): ErrorCode {
  if (result.errorType && Object.values(ErrorCode).includes(result.errorType as ErrorCode)) {
    return result.errorType as ErrorCode;
  }
  return ErrorCode.AGENT_EXECUTION_FAILED;
}

// Only the codes this service can itself raise from execution failure get a specific category;
// every other code (including provider-classified ones) falls through to 'validation' because
// this path only runs for a failed agent attempt, never for a config or preflight error.
function categoryForErrorCode(code: ErrorCode): PentestErrorType {
  switch (code) {
    case ErrorCode.GIT_CHECKPOINT_FAILED:
    case ErrorCode.GIT_ROLLBACK_FAILED:
      return 'filesystem';
    case ErrorCode.PROMPT_LOAD_FAILED:
      return 'prompt';
    default:
      return 'validation';
  }
}

/** Wrap a failed git operation result into a PentestError attributed to the agent. */
function gitFailureForAgent(
  agentName: AgentName,
  operation: string,
  error: Error | undefined,
  code: ErrorCode = ErrorCode.GIT_CHECKPOINT_FAILED,
): PentestError {
  // An unclassified git failure is assumed transient (filesystem contention, not a permanent
  // fault), so it does not cost the class its one shot at succeeding on retry.
  const retryable = error instanceof PentestError ? error.retryable : true;
  const message = error?.message ?? 'unknown git failure';
  return new PentestError(
    `Failed to ${operation} for ${agentName}: ${message}`,
    'filesystem',
    retryable,
    { agentName, originalError: message },
    code,
  );
}

/**
 * Service for executing agents with full lifecycle management.
 *
 * NOTE: AuditSession is passed per-execution, NOT stored on the service.
 * This is critical for parallel agent execution - each agent needs its own
 * AuditSession instance because AuditSession uses instance state (currentAgentName)
 * to track which agent is currently logging.
 */
export class AgentExecutionService {
  private readonly configLoader: ConfigLoaderService;

  constructor(configLoader: ConfigLoaderService) {
    this.configLoader = configLoader;
  }

  /**
   * Execute an agent with full lifecycle management.
   *
   * @param agentName - Name of the agent to execute
   * @param input - Execution input parameters
   * @param auditSession - Audit session for this specific agent execution
   * @returns Result containing AgentEndResult on success, PentestError on failure
   */
  async execute(
    agentName: AgentName,
    input: AgentExecutionInput,
    auditSession: AuditSession,
    logger: ActivityLogger,
  ): Promise<Result<AgentEndResult, PentestError>> {
    const {
      webUrl,
      repoPath,
      deliverablesPath,
      configPath,
      configData,
      configYAML,
      pipelineTestingMode = false,
      attemptNumber,
      assessmentDate,
      analysisClasses,
      promptDir,
      laneInstance,
      laneInstanceIds,
      laneInstanceQueuePath,
      laneInstanceContextPath,
      laneBoundary,
      customTools,
      failedClasses,
      writeDeliverable,
      successDisposition = 'terminal',
      cancellationSignal,
    } = input;
    const gitPaths = getAgentGitPaths(agentName);

    // The parameter type only constrains element type, not that this is exactly the fixed five
    // classes in order; this runtime check catches a caller that bypasses the workflow's contract.
    assertFixedAnalysisScope(analysisClasses);
    if (successDisposition === 'report-draft' && agentName !== 'report') {
      return err(
        new PentestError(
          'Draft success is reserved for the report agent',
          'validation',
          false,
          { agentName },
          ErrorCode.CONFIG_VALIDATION_FAILED,
        ),
      );
    }

    const internalPath = generateInternalPath(auditSession.sessionMetadata);
    const attemptFenceKey = `${input.workflowId ?? auditSession.sessionMetadata.id}:agent:${agentName}`;
    const reportFenceKey =
      successDisposition === 'report-draft'
        ? `${input.workflowId ?? auditSession.sessionMetadata.id}:report-draft:${path.resolve(deliverablesPath)}`
        : undefined;
    if (reportFenceKey !== undefined) {
      publishFence.registerAttempt(reportFenceKey, attemptNumber);
    }

    // 1. Load config (pre-parsed configData → raw YAML → file path)
    const configResult = await this.configLoader.loadOptional(configPath, configData, configYAML);
    if (isErr(configResult)) {
      return configResult;
    }
    const distributedConfig = configResult.value;

    // 2. Load prompt
    const promptTemplate = AGENTS[agentName].promptTemplate;
    let prompt: string;
    try {
      prompt = await loadPrompt(
        promptTemplate,
        {
          webUrl,
          repoPath,
          ...(assessmentDate !== undefined && { assessmentDate }),
          AUTH_STATE_FILE: authStateFile(auditSession.sessionMetadata),
          analysisClasses,
          ...(failedClasses !== undefined && { failedClasses }),
          ...(laneInstance !== undefined && { PLAYWRIGHT_SESSION: playwrightSessionFor(laneInstance) }),
          ...(laneInstanceIds !== undefined && { LANE_INSTANCE_IDS: laneInstanceIds }),
          ...(laneInstanceQueuePath !== undefined && { LANE_INSTANCE_QUEUE_PATH: laneInstanceQueuePath }),
          ...(laneInstanceContextPath !== undefined && { LANE_INSTANCE_CONTEXT_PATH: laneInstanceContextPath }),
        },
        distributedConfig,
        pipelineTestingMode,
        logger,
        promptDir,
      );
    } catch (error) {
      const errorMessage = error instanceof Error ? error.message : String(error);
      return err(
        new PentestError(
          `Failed to load prompt for ${agentName}: ${errorMessage}`,
          'prompt',
          false,
          { agentName, promptTemplate, originalError: errorMessage },
          ErrorCode.PROMPT_LOAD_FAILED,
        ),
      );
    }

    // Reuse completed Capella SAST prior context (architecture, threat model, SARIF leads) on
    // L0/L1 prompts. Attaching before any per-slice suffix keeps L1 slice KV-cache prefixes intact.
    if (!pipelineTestingMode) {
      const priorVulnClassMap: Partial<Record<AgentName, import('../types/config.js').VulnClass>> = {
        'injection-vuln': 'injection',
        'xss-vuln': 'xss',
        'auth-vuln': 'auth',
        'ssrf-vuln': 'ssrf',
        'authz-vuln': 'authz',
      };
      const isPriorEligible =
        agentName === 'pre-recon' || agentName === 'recon' || agentName in priorVulnClassMap;
      if (isPriorEligible) {
        const capellaPrior = await loadCapellaPriorContext(deliverablesPath, {
          ...(priorVulnClassMap[agentName] !== undefined && { vulnClass: priorVulnClassMap[agentName] }),
        }).catch(() => undefined);
        if (capellaPrior) {
          prompt = `${prompt}\n\n${capellaPrior}`;
        }
      }
    }

    // 3. Verify active workflow ownership before invoking the model, and create a pre-execution git
    //    checkpoint when running on the shared deliverables repository.
    //
    // A lane instance skips the git checkpoint because its paths belong to the CLASS's canonical
    // files, which it never writes, and still performs the ownership fast-fail check before execution.
    if (successDisposition === 'lane-shard') {
      try {
        if (!(await auditSession.isActiveWorkflow(input.workflowId))) {
          return err(
            new PentestError(
              `Agent ${agentName} workflow ${input.workflowId ?? '(unknown)'} has been superseded by a newer workspace resume; skipping execution.`,
              'validation',
              false,
              { agentName, reason: 'agent-workflow-superseded' },
              ErrorCode.AGENT_EXECUTION_FAILED,
            ),
          );
        }
      } catch (error) {
        const retryable = error instanceof WorkspaceLockLostError;
        const errorMessage = error instanceof Error ? error.message : String(error);
        return err(
          new PentestError(
            `Failed workspace ownership check for ${agentName}: ${errorMessage}`,
            'filesystem',
            retryable,
            {
              agentName,
              deliverablesPath,
              originalError: errorMessage,
              ...(retryable && { reason: 'workspace-lock-lost' }),
            },
            ErrorCode.AGENT_EXECUTION_FAILED,
          ),
        );
      }
    } else {
      try {
        const checkpointResult = await withGitRepoLock(async () =>
          auditSession.withWorkspaceLock(async () => {
            if (!(await auditSession.isActiveWorkflow(input.workflowId))) {
              return { status: 'superseded-workflow' as const };
            }
            await recordDurableAttemptFence(internalPath, attemptFenceKey, attemptNumber);
            if (reportFenceKey !== undefined) {
              await recordDurableAttemptFence(internalPath, reportFenceKey, attemptNumber);
            }
            const fenceOwned = await checkDurableAttemptOwnership(internalPath, attemptFenceKey, attemptNumber, {
              singlePublish: false,
            });
            if (!fenceOwned.owned) {
              return { status: 'superseded-attempt' as const };
            }
            if (successDisposition === 'report-draft') {
              const durableState = await auditSession.getDurableScanState();
              if (
                durableState.report?.stage === 'draft' &&
                (await readCommittedReportDraftProvenance(deliverablesPath)) !== null
              ) {
                return { status: 'ok' as const, outcome: { success: true as const } };
              }
            }
            return {
              status: 'ok' as const,
              outcome: await createGitCheckpoint(deliverablesPath, agentName, attemptNumber, logger, gitPaths),
            };
          }),
        );
        if (checkpointResult.status !== 'ok') {
          const reason =
            checkpointResult.status === 'superseded-workflow'
              ? agentName === 'report' && successDisposition === 'report-draft'
                ? 'report-workflow-superseded'
                : 'agent-workflow-superseded'
              : 'agent-attempt-superseded';
          return err(
            new PentestError(
              `Agent ${agentName} workflow ${input.workflowId ?? '(unknown)'} attempt ${attemptNumber} has been superseded; skipping execution.`,
              'validation',
              false,
              { agentName, attemptNumber, reason },
              ErrorCode.AGENT_EXECUTION_FAILED,
            ),
          );
        }
        if (!checkpointResult.outcome.success) {
          const code =
            checkpointResult.outcome.error instanceof PentestError && checkpointResult.outcome.error.code
              ? checkpointResult.outcome.error.code
              : ErrorCode.GIT_CHECKPOINT_FAILED;
          return err(gitFailureForAgent(agentName, 'create git checkpoint', checkpointResult.outcome.error, code));
        }
      } catch (error) {
        const retryable = error instanceof WorkspaceLockLostError;
        const errorMessage = error instanceof Error ? error.message : String(error);
        return err(
          new PentestError(
            `Failed to create git checkpoint for ${agentName}: ${errorMessage}`,
            'filesystem',
            retryable,
            {
              agentName,
              deliverablesPath,
              originalError: errorMessage,
              ...(retryable && { reason: 'workspace-lock-lost' }),
            },
            ErrorCode.GIT_CHECKPOINT_FAILED,
          ),
        );
      }
    }

    // 4. Start audit logging under the execution's identity: the same role, and — for a lane
    // instance — which concurrent execution of it is running. Metrics stay keyed by role (the
    // instance's own row appears when its attempt is recorded); the log line and its per-agent file
    // carry the instance, so two shards never interleave in one file.
    const executionScope: AgentScope =
      laneInstance === undefined ? roleScope(agentName) : instanceScope(agentName, laneInstance);
    await auditSession.startAgent(executionScope, attemptNumber);

    // startAgent opens this agent's per-agent log lease. Run the rest under try/finally so an
    // unexpected throw between here and the agent's end still releases that lease.
    try {
      // 5. Execute agent. Vuln agents get a submit tool that captures the structured
      //    exploitation queue (pi has no JSON-schema output format).
      const submitTool = createQueueSubmitTool(agentName, distributedConfig?.exploit ?? true);
      const executePrompt = input.runPrompt ?? runPiPrompt;
      const result: PiPromptResult = await executePrompt(
        prompt,
        repoPath,
        '', // context
        agentName, // description
        agentName,
        auditSession,
        logger,
        customTools,
        path.relative(repoPath, deliverablesPath),
        cancellationSignal,
        submitTool,
        attemptNumber,
        // A sharded lane session runs inside its instance boundary: replacement file tools judged
        // on resolved paths, and a shell that only sees the mount table the enclosure built.
        laneBoundary,
        input.sessionEnv,
        laneInstance,
        input.executionOptions,
      );

      // 6. Handle execution failure
      if (!result.success) {
        const errorCode = errorCodeFromResult(result);
        const category = categoryForErrorCode(errorCode);
        if (successDisposition === 'report-draft' && reportFenceKey !== undefined) {
          const adopted = await adoptSavedReportDraftOnFailure({
            fenceKey: reportFenceKey,
            attemptNumber,
            ...(input.workflowId !== undefined && { workflowId: input.workflowId }),
            ...(input.activityId !== undefined && { activityId: input.activityId }),
            deliverablesPath,
            gitPaths,
            auditSession,
            logger,
            result,
            errorCode,
            category,
            ...(input.resolveExistingReportDraft !== undefined && {
              resolveExistingDraft: input.resolveExistingReportDraft,
            }),
          });
          if (adopted !== null) {
            return ok(adopted);
          }
        }
        let isSupersededReportAttempt = false;
        if (successDisposition === 'report-draft' && reportFenceKey !== undefined) {
          const durableOwned = await auditSession.withWorkspaceLock(async () =>
            (await checkDurableAttemptOwnership(internalPath, reportFenceKey, attemptNumber, { singlePublish: false }))
              .owned,
          );
          isSupersededReportAttempt =
            !durableOwned || !publishFence.checkOwnership(reportFenceKey, attemptNumber, { singlePublish: false }).owned;
        }
        const isSupersededWorkflow = !(await auditSession.isActiveWorkflow(input.workflowId));
        return this.failAgent(agentName, deliverablesPath, auditSession, logger, {
          attemptNumber,
          result,
          rollbackReason: 'execution failure',
          errorMessage: result.error || 'Agent execution failed',
          errorCode,
          category,
          retryable: result.retryable ?? true,
          context: { agentName, originalError: result.error },
          skipRollback: successDisposition === 'lane-shard' || isSupersededReportAttempt || isSupersededWorkflow,
          superseded: isSupersededReportAttempt || isSupersededWorkflow,
          ...(input.workflowId !== undefined && { workflowId: input.workflowId }),
          ...(input.activityId !== undefined && { activityId: input.activityId }),
          attemptFenceKey,
          laneInstance,
          onLaneShardSettled: input.onLaneShardSettled,
        });
      }

      // 8-11. Write structured output, validate, render, and commit under one repo lock so
      //       the write→validate→commit sequence is atomic against concurrent sibling agents.
      if (successDisposition === 'report-draft' && reportFenceKey !== undefined) {
        const fenced = await finalizeReportDraftWithFence({
          fenceKey: reportFenceKey,
          attemptNumber,
          ...(input.workflowId !== undefined && { workflowId: input.workflowId }),
          ...(input.activityId !== undefined && { activityId: input.activityId }),
          deliverablesPath,
          gitPaths,
          auditSession,
          logger,
          result,
          ...(writeDeliverable !== undefined && { writeDeliverable }),
          ...(input.resolveExistingReportDraft !== undefined && {
            resolveExistingDraft: input.resolveExistingReportDraft,
          }),
          ...(input.afterCommitBeforeLedger !== undefined && {
            afterCommitBeforeLedger: input.afterCommitBeforeLedger,
          }),
          validateOutput: () => validateAgentOutput(result, agentName, deliverablesPath, logger),
        });
        if (fenced.status === 'published') {
          return ok(fenced.endResult);
        }
        const rollbackReason =
          fenced.error.code === ErrorCode.OUTPUT_VALIDATION_FAILED ? 'validation failure' : 'post-processing failure';
        return this.failAgent(agentName, deliverablesPath, auditSession, logger, {
          attemptNumber,
          result,
          rollbackReason,
          errorMessage: fenced.error.message,
          errorCode: fenced.error.code ?? ErrorCode.AGENT_EXECUTION_FAILED,
          category: fenced.error.type,
          retryable: fenced.error.retryable,
          context: { agentName, ...fenced.error.context },
          // A superseded attempt MUST NEVER roll back the winning attempt's committed files or
          // overwrite its ledger status; an attempt that lost its workspace lock must likewise
          // leave shared repository state untouched.
          skipRollback: fenced.status === 'superseded' || fenced.error.context.reason === 'workspace-lock-lost',
          superseded: fenced.status === 'superseded',
          ...(input.workflowId !== undefined && { workflowId: input.workflowId }),
          ...(input.activityId !== undefined && { activityId: input.activityId }),
          attemptFenceKey,
          laneInstance,
          onLaneShardSettled: input.onLaneShardSettled,
        });
      }

      let commitHash: string | undefined;
      let recordedInLock = false;
      let recordedEndResult: AgentEndResult | undefined;
      let finalizationError: PentestError | null;
      if (successDisposition === 'lane-shard') {
        // Shards are isolated in their own private directory and never mutate shared deliverables
        // or Git, so post-execution validation + private collector writes run lock-free.
        finalizationError = await (async (): Promise<PentestError | null> => {
          try {
            const validationPassed = await validateAgentOutput(result, agentName, deliverablesPath, logger);
            if (!validationPassed) {
              return new PentestError(
                `Agent ${agentName} failed output validation`,
                'validation',
                true,
                { agentName, deliverableFilename: AGENTS[agentName].deliverableFilename },
                ErrorCode.OUTPUT_VALIDATION_FAILED,
              );
            }
            if (writeDeliverable) {
              await writeDeliverable(deliverablesPath, {
                ...(result.model !== undefined && { model: result.model }),
              });
            }
            return null;
          } catch (error) {
            if (
              error instanceof RunStateError ||
              error instanceof StagedArtifactError ||
              error instanceof WorkspaceLockHelperUnavailableError ||
              error instanceof LockOrderViolationError ||
              error instanceof ExecutionBoundaryError ||
              error instanceof WorkspaceSupersededError
            ) {
              throw error;
            }
            if (error instanceof PentestError) return error;
            if (error instanceof WorkspaceLockLostError) {
              return new PentestError(
                error.message,
                'filesystem',
                true,
                { agentName, reason: 'workspace-lock-lost', originalError: error.message },
                ErrorCode.AGENT_EXECUTION_FAILED,
              );
            }
            const errorMessage = error instanceof Error ? error.message : String(error);
            return new PentestError(
              `Agent ${agentName} post-processing failed: ${errorMessage}`,
              'validation',
              true,
              { agentName, originalError: errorMessage },
              ErrorCode.OUTPUT_VALIDATION_FAILED,
            );
          }
        })();
      } else {
        finalizationError = await withGitRepoLock(async (): Promise<PentestError | null> => {
          // Every step below must surface as a returned error rather than a throw: only the
          // returned path rolls the workspace back and records the failed attempt.
          const finalizeInsideLock = async (): Promise<PentestError | null> => {
            if (!(await auditSession.isActiveWorkflow(input.workflowId))) {
              return new PentestError(
                `Agent ${agentName} workflow ${input.workflowId ?? '(unknown)'} has been superseded by a newer workspace resume; preserving active workspace state.`,
                'validation',
                false,
                { agentName, reason: 'agent-workflow-superseded' },
                ErrorCode.AGENT_EXECUTION_FAILED,
              );
            }

            const durableOwnership = await checkDurableAttemptOwnership(internalPath, attemptFenceKey, attemptNumber, {
              singlePublish: true,
            });
            if (!durableOwnership.owned) {
              return new PentestError(
                `Agent ${agentName} attempt ${attemptNumber} lost publish ownership (${durableOwnership.reason}); preserving active workspace state.`,
                'validation',
                false,
                { agentName, attemptNumber, reason: 'agent-attempt-superseded' },
                ErrorCode.AGENT_EXECUTION_FAILED,
              );
            }

            if (input.workflowId !== undefined) {
              const metricsSnapshot = (await auditSession.getMetrics()) as {
                metrics?: {
                  agents?: Record<
                    string,
                    { status?: string; attempts?: ReadonlyArray<{ success?: boolean; workflow_id?: string }> }
                  >;
                };
              };
              const agentRow = metricsSnapshot.metrics?.agents?.[agentName];
              const alreadySucceededInActiveWorkflow =
                agentRow?.status === 'success' &&
                agentRow.attempts?.some(
                  (attempt) => attempt.success === true && attempt.workflow_id === input.workflowId,
                ) === true;
              if (alreadySucceededInActiveWorkflow) {
                return new PentestError(
                  `Agent ${agentName} attempt ${attemptNumber} lost publish ownership because a winning attempt already succeeded; preserving active workspace state.`,
                  'validation',
                  false,
                  { agentName, attemptNumber, reason: 'agent-attempt-superseded' },
                  ErrorCode.AGENT_EXECUTION_FAILED,
                );
              }
            }

            // 8. Write structured output to disk (vuln agents only) from the executor's capture
            const queueFilename = getQueueFilename(agentName);
            if (submitTool && queueFilename && result.structuredOutput !== undefined) {
              await fs.ensureDir(deliverablesPath);
              const queuePath = path.join(deliverablesPath, queueFilename);
              await atomicWrite(queuePath, JSON.stringify(result.structuredOutput, null, 2));
              logger.info(`Wrote structured output queue to ${queueFilename}`);
            }

            // 9. Validate output
            const validationPassed = await validateAgentOutput(result, agentName, deliverablesPath, logger);
            if (!validationPassed) {
              return new PentestError(
                `Agent ${agentName} failed output validation`,
                'validation',
                true,
                { agentName, deliverableFilename: AGENTS[agentName].deliverableFilename },
                ErrorCode.OUTPUT_VALIDATION_FAILED,
              );
            }

            // 10. Render the deliverable to disk so the success commit below stages it
            if (writeDeliverable) {
              await writeDeliverable(deliverablesPath, {
                ...(result.model !== undefined && { model: result.model }),
              });
            }

            // 11. Success - commit deliverables (scoped) and capture the checkpoint hash atomically
            //     under the already-held `auditSession.withWorkspaceLock` so a concurrent resume
            //     takeover cannot interleave between deliverable writes, Git commit, and `endAgent`.
            //
            // A lane instance does not commit. Its git paths are the CLASS's canonical files, which it
            // never writes: committing here would record someone else's state, and two siblings would
            // race each other into the same commit chain. An instance's contribution reaches git only
            // through the class merge commit, after every instance settled.
            const commitResult = await commitGitSuccess(deliverablesPath, agentName, logger, gitPaths);
            if (!commitResult.success) {
              return gitFailureForAgent(agentName, 'commit successful results', commitResult.error);
            }
            commitHash = commitResult.commitHash;
            recordedEndResult = {
              attemptNumber,
              duration_ms: result.duration,
              ...(result.wallDurationMs !== undefined && { wall_duration_ms: result.wallDurationMs }),
              ...(result.cumulativeWorkDurationMs !== undefined && {
                cumulative_work_duration_ms: result.cumulativeWorkDurationMs,
              }),
              cost_usd: result.cost || 0,
              input_tokens: result.inputTokens,
              output_tokens: result.outputTokens,
              cache_read_tokens: result.cacheReadTokens,
              cache_write_tokens: result.cacheWriteTokens,
              turns: result.turns,
              success: true,
              model: result.model,
              ...(result.byModel !== undefined && { by_model: result.byModel }),
              ...(commitHash && { checkpoint: commitHash }),
              ...(input.workflowId !== undefined && { workflowId: input.workflowId }),
              ...(input.activityId !== undefined && { activityId: input.activityId }),
            };
            await auditSession.endAgent(agentName, recordedEndResult);
            await markDurableAttemptPublished(internalPath, attemptFenceKey, attemptNumber);
            recordedInLock = true;
            return null;
          };

          try {
            return await auditSession.withWorkspaceLock(finalizeInsideLock);
          } catch (error) {
            if (
              error instanceof RunStateError ||
              error instanceof StagedArtifactError ||
              error instanceof WorkspaceLockHelperUnavailableError ||
              error instanceof LockOrderViolationError ||
              error instanceof ExecutionBoundaryError ||
              error instanceof WorkspaceSupersededError
            ) {
              throw error;
            }
            if (error instanceof PentestError) return error;
            if (error instanceof WorkspaceLockLostError) {
              return new PentestError(
                error.message,
                'filesystem',
                true,
                { agentName, reason: 'workspace-lock-lost', originalError: error.message },
                ErrorCode.AGENT_EXECUTION_FAILED,
              );
            }
            const errorMessage = error instanceof Error ? error.message : String(error);
            return new PentestError(
              `Agent ${agentName} post-processing failed: ${errorMessage}`,
              'validation',
              true,
              { agentName, originalError: errorMessage },
              ErrorCode.OUTPUT_VALIDATION_FAILED,
            );
          }
        });
      }

      if (finalizationError) {
        const isSuperseded =
          finalizationError.context.reason === 'agent-workflow-superseded' ||
          finalizationError.context.reason === 'agent-attempt-superseded';
        const isWorkspaceLockLost = finalizationError.context.reason === 'workspace-lock-lost';
        const rollbackReason =
          finalizationError.code === ErrorCode.OUTPUT_VALIDATION_FAILED
            ? 'validation failure'
            : 'post-processing failure';
        return this.failAgent(agentName, deliverablesPath, auditSession, logger, {
          attemptNumber,
          result,
          rollbackReason,
          errorMessage: finalizationError.message,
          errorCode: finalizationError.code ?? ErrorCode.AGENT_EXECUTION_FAILED,
          category: finalizationError.type,
          retryable: finalizationError.retryable,
          context: { agentName, ...finalizationError.context },
          skipRollback: successDisposition === 'lane-shard' || isSuperseded || isWorkspaceLockLost,
          superseded: isSuperseded,
          ...(input.workflowId !== undefined && { workflowId: input.workflowId }),
          ...(input.activityId !== undefined && { activityId: input.activityId }),
          attemptFenceKey,
          laneInstance,
          onLaneShardSettled: input.onLaneShardSettled,
        });
      }

      if (recordedInLock && recordedEndResult !== undefined) {
        return ok(recordedEndResult);
      }

      const endResult: AgentEndResult = {
        attemptNumber,
        duration_ms: result.duration,
        ...(result.wallDurationMs !== undefined && { wall_duration_ms: result.wallDurationMs }),
        ...(result.cumulativeWorkDurationMs !== undefined && {
          cumulative_work_duration_ms: result.cumulativeWorkDurationMs,
        }),
        cost_usd: result.cost || 0,
        input_tokens: result.inputTokens,
        output_tokens: result.outputTokens,
        cache_read_tokens: result.cacheReadTokens,
        cache_write_tokens: result.cacheWriteTokens,
        turns: result.turns,
        success: true,
        model: result.model,
        ...(result.byModel !== undefined && { by_model: result.byModel }),
        ...(commitHash && { checkpoint: commitHash }),
        ...(input.workflowId !== undefined && { workflowId: input.workflowId }),
        ...(input.activityId !== undefined && { activityId: input.activityId }),
      };
      if (successDisposition === 'lane-shard') {
        if (laneInstance === undefined) {
          return err(
            new PentestError(
              'Lane shard success requires a lane instance',
              'validation',
              false,
              { agentName },
              ErrorCode.CONFIG_VALIDATION_FAILED,
            ),
          );
        }
        if (input.onLaneShardSettled !== undefined) {
          await auditSession.finishLaneShardLog(laneInstance, endResult);
          input.onLaneShardSettled(laneInstance, endResult);
        } else {
          await auditSession.recordLaneAttempt(laneInstance, endResult);
        }
      }

      return ok(endResult);
    } finally {
      // Normal completion already released this agent's log lease (endAgent → close()); this is the
      // backstop for an unexpected throw between start and end. Idempotent and best-effort.
      await auditSession.releaseAgentLog(executionScope);
    }
  }

  private async failAgent(
    agentName: AgentName,
    deliverablesPath: string,
    auditSession: AuditSession,
    logger: ActivityLogger,
    opts: FailAgentOpts,
  ): Promise<Result<AgentEndResult, PentestError>> {
    // Hold `withGitRepoLock` (outer) -> `auditSession.withWorkspaceLock` (inner) across ownership
    // check and `rollbackGitWorkspace` so a stale or superseded workflow can never roll back over a
    // newer active workflow's deliverables.
    let effectiveSuperseded = opts.superseded === true;
    let effectiveRetryable = opts.retryable;
    let rollbackResult: Awaited<ReturnType<typeof rollbackGitWorkspace>> | undefined;
    if (opts.skipRollback !== true) {
      const internalPath = generateInternalPath(auditSession.sessionMetadata);
      try {
        rollbackResult = await withGitRepoLock(async () =>
          auditSession.withWorkspaceLock(async () => {
            if (!(await auditSession.isActiveWorkflow(opts.workflowId))) {
              effectiveSuperseded = true;
              return undefined;
            }
            if (opts.attemptFenceKey !== undefined) {
              const ownership = await checkDurableAttemptOwnership(
                internalPath,
                opts.attemptFenceKey,
                opts.attemptNumber,
                {
                  singlePublish: false,
                },
              );
              if (!ownership.owned) {
                effectiveSuperseded = true;
                return undefined;
              }
            }
            return await rollbackGitWorkspace(
              deliverablesPath,
              opts.rollbackReason,
              logger,
              getAgentGitPaths(agentName),
            );
          }),
        );
      } catch (error) {
        if (error instanceof WorkspaceLockLostError) {
          effectiveRetryable = true;
        } else {
          rollbackResult = { success: false, error: error instanceof Error ? error : new Error(String(error)) };
        }
      }
    }

    const safeError = safeErrorFromCode(opts.errorCode, opts.category);
    const endResult: AgentEndResult = {
      attemptNumber: opts.attemptNumber,
      duration_ms: opts.result.duration,
      ...(opts.result.wallDurationMs !== undefined && { wall_duration_ms: opts.result.wallDurationMs }),
      ...(opts.result.cumulativeWorkDurationMs !== undefined && {
        cumulative_work_duration_ms: opts.result.cumulativeWorkDurationMs,
      }),
      cost_usd: opts.result.cost || 0,
      input_tokens: opts.result.inputTokens,
      output_tokens: opts.result.outputTokens,
      cache_read_tokens: opts.result.cacheReadTokens,
      cache_write_tokens: opts.result.cacheWriteTokens,
      turns: opts.result.turns,
      success: false,
      model: opts.result.model,
      ...(opts.result.byModel !== undefined && { by_model: opts.result.byModel }),
      error: safeError.message,
      errorCode: safeError.code,
      ...(effectiveSuperseded && { superseded: true }),
      ...(opts.workflowId !== undefined && { workflowId: opts.workflowId }),
      ...(opts.activityId !== undefined && { activityId: opts.activityId }),
    };
    if (opts.laneInstance !== undefined) {
      if (opts.onLaneShardSettled !== undefined) {
        await auditSession.finishLaneShardLog(opts.laneInstance, endResult);
        opts.onLaneShardSettled(opts.laneInstance, endResult);
      } else {
        await auditSession.recordLaneAttempt(opts.laneInstance, endResult);
      }
    } else {
      await auditSession.endAgent(agentName, endResult);
    }

    const context =
      rollbackResult === undefined
        ? opts.context
        : rollbackResult.success
          ? opts.context
          : {
              ...opts.context,
              rollbackFailed: true,
              rollbackError: rollbackResult.error?.message ?? 'unknown rollback failure',
              rollbackErrorCode:
                rollbackResult.error instanceof PentestError
                  ? (rollbackResult.error.code ?? ErrorCode.GIT_ROLLBACK_FAILED)
                  : ErrorCode.GIT_ROLLBACK_FAILED,
            };

    return err(new PentestError(opts.errorMessage, opts.category, effectiveRetryable, context, opts.errorCode));
  }

  /**
   * Execute an agent, throwing PentestError on failure.
   *
   * This is the preferred method for Temporal activities, which need to
   * catch errors and classify them into ApplicationFailure. Avoids requiring
   * activities to import Result utilities, keeping the boundary clean.
   *
   * @param agentName - Name of the agent to execute
   * @param input - Execution input parameters
   * @param auditSession - Audit session for this specific agent execution
   * @returns AgentEndResult on success
   * @throws PentestError on failure
   */
  async executeOrThrow(
    agentName: AgentName,
    input: AgentExecutionInput,
    auditSession: AuditSession,
    logger: ActivityLogger,
  ): Promise<AgentEndResult> {
    const result = await this.execute(agentName, input, auditSession, logger);
    if (isErr(result)) {
      throw result.error;
    }
    return result.value;
  }

  /**
   * Convert AgentEndResult to AgentMetrics for workflow state.
   */
  static toMetrics(endResult: AgentEndResult, result: PiPromptResult): AgentMetrics {
    return {
      durationMs: endResult.duration_ms,
      ...(endResult.wall_duration_ms !== undefined && { wallDurationMs: endResult.wall_duration_ms }),
      ...(endResult.cumulative_work_duration_ms !== undefined && {
        cumulativeWorkDurationMs: endResult.cumulative_work_duration_ms,
      }),
      inputTokens: result.inputTokens ?? null,
      outputTokens: result.outputTokens ?? null,
      cacheReadTokens: result.cacheReadTokens ?? null,
      cacheWriteTokens: result.cacheWriteTokens ?? null,
      costUsd: endResult.cost_usd,
      numTurns: result.turns ?? null,
      model: result.model,
      ...(endResult.by_model !== undefined && { byModel: endResult.by_model }),
      ...(result.cacheHits !== undefined && { cacheHits: result.cacheHits }),
      ...(result.reusedSliceKeys !== undefined && { reusedSliceKeys: result.reusedSliceKeys }),
      ...(endResult.checkpoint !== undefined && { checkpoint: endResult.checkpoint }),
    };
  }
}
