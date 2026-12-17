// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * Authentication validation service.
 *
 * Drives a real browser via the playwright-cli skill to confirm
 * user-supplied credentials log in successfully, before the pentest
 * pipeline burns hours on broken auth.
 */

import { rm } from 'node:fs/promises';
import path from 'node:path';
import { defineTool } from '@earendil-works/pi-coding-agent';
import { Type } from 'typebox';
import type { LaneSessionBoundary } from '../ai/pi/lane-tools.js';
import { runPiPrompt } from '../ai/pi/pi-executor.js';
import type { CapturedSubmitTool } from '../ai/submit-tool.js';
import type { AuditSession } from '../audit/index.js';
import { safeErrorFromUnknown } from '../audit/safe-fields.js';
import { authStateFile, generateInternalPath } from '../audit/utils.js';
import type { ActivityLogger } from '../types/activity-logger.js';
import type { AgentEndResult } from '../types/audit.js';
import type { DistributedConfig } from '../types/config.js';
import { ErrorCode } from '../types/errors.js';
import type { AgentMetrics } from '../types/metrics.js';
import { err, ok, type Result } from '../types/result.js';
import { atomicRemove, atomicWrite } from '../utils/file-io.js';
import { WorkspaceLockLostError } from '../utils/workspace-lock.js';
import { PentestError } from './error-handling.js';
import { lanePrivateRoot } from './lane-workspace.js';
import { loadPrompt } from './prompt-manager.js';
import {
  type AttemptPublishFence,
  allocatePerAttemptStagingDir,
  checkDurableAttemptOwnership,
  cleanupPerAttemptStagingDir,
  MAX_STAGED_AUTH_STATE_BYTES,
  markDurableAttemptPublished,
  publishFence,
  readStagedRegularFile,
  recordDurableAttemptFence,
  StagedArtifactError,
} from './staged-artifact.js';

const FAILURE_POINTS = ['username_or_password', 'totp_secret', 'out_of_band'] as const;
type AuthFailurePoint = (typeof FAILURE_POINTS)[number];

function isAuthFailurePoint(v: unknown): v is AuthFailurePoint {
  return typeof v === 'string' && (FAILURE_POINTS as readonly string[]).includes(v);
}

interface AuthValidationVerdict {
  login_success: boolean;
  failure_point?: AuthFailurePoint;
  failure_detail?: string;
}

/** Submit tool capturing the login verdict (pi has no JSON-schema output format). */
function createAuthSubmitTool(): CapturedSubmitTool {
  let captured: AuthValidationVerdict | undefined;
  return {
    tool: defineTool({
      name: 'submit_auth_result',
      label: 'Submit Auth Result',
      description: 'Report the login outcome. Call exactly once when the login attempt has concluded.',
      promptSnippet: 'submit_auth_result: record the authentication validation verdict',
      promptGuidelines: [
        'You MUST call submit_auth_result exactly once as your final action.',
        'Set login_success to true only after saving the authenticated browser session.',
      ],
      parameters: Type.Object({
        login_success: Type.Boolean(),
        failure_point: Type.Optional(
          Type.Union([Type.Literal('username_or_password'), Type.Literal('totp_secret'), Type.Literal('out_of_band')]),
        ),
        failure_detail: Type.Optional(
          Type.String({
            maxLength: 250,
            description:
              'Free-form 1-2 sentence diagnostic of what the page showed (error messages, page state) when login failed. Required when login_success is false. Mask any sensitive values.',
          }),
        ),
      }),
      execute: async (_toolCallId, params) => {
        captured = params as AuthValidationVerdict;
        return {
          content: [{ type: 'text' as const, text: 'Auth result recorded.' }],
          details: params,
          terminate: true,
        };
      },
    }),
    getCaptured: () => captured,
    directive:
      '\n\nYou MUST call the submit_auth_result tool exactly once as your final action ' +
      'to deliver the authentication verdict. Do not output JSON as text.',
  };
}

const AGENT_NAME = 'validate-authentication';

export interface ValidateAuthInput {
  readonly distributedConfig: DistributedConfig;
  readonly repoPath: string;
  readonly webUrl: string;
  readonly logger: ActivityLogger;
  readonly auditSession: AuditSession;
  readonly attemptNumber: number;
  /** Workflow execution ID used to scope monotonic attempt publish fencing and ledger state. */
  readonly workflowId?: string;
  /** Temporal activity invocation ID when available. */
  readonly activityId?: string;
  readonly deliverablesSubdir?: string;
  readonly promptDir?: string;
  readonly pipelineTestingMode?: boolean;
  readonly cancellationSignal?: AbortSignal;
  /** Optional lane boundary when preserved `lane-private` files exist on disk. */
  readonly laneBoundary?: LaneSessionBoundary;
  /** Optional staged auth-state file path inside the confined boundary's writable dir. */
  readonly authStateWritePath?: string;
  /** Optional prompt executor override for deterministic testing without live LLM calls. */
  readonly runPrompt?: typeof runPiPrompt;
}

/**
 * Safely ingest, validate, and atomically publish a staged auth-state file inside a monotonic
 * attempt-fenced critical section.
 *
 *   1. Reads `sourceFile` via `readStagedRegularFile` (`O_NOFOLLOW`, regular file, strictly inside
 *      its attempt directory — never follows symlinks planted by the agent).
 *   2. Validates JSON and `{ cookies, origins }` arrays in memory BEFORE touching `stateFile`.
 *   3. Verifies `attemptNumber` still owns publish rights on `fenceKey` so a late-returning
 *      superseded Attempt 1 never overwrites Attempt 2's published `auth-state.json`.
 *   4. Atomically publishes validated bytes to `stateFile`.
 */
export async function publishAuthStateWithFence(options: {
  readonly fenceKey: string;
  /** Workspace-wide mutex key shared across all workflows targeting `stateFile`. */
  readonly resourceLockKey?: string;
  readonly attemptNumber: number;
  readonly stateFile: string;
  readonly sourceFile: string;
  readonly deniedRoots?: readonly string[];
  readonly logger: ActivityLogger;
  readonly auditSession?: AuditSession;
  readonly workflowId?: string;
  readonly fence?: AttemptPublishFence;
  /** Optional test hook invoked right after read+validation and before final commit lock/check. */
  readonly beforeCommit?: () => Promise<void> | void;
  /** Optional test hook invoked INSIDE the workspace commit lock right after ownership check and before `atomicWrite`. */
  readonly afterOwnershipCheckBeforeWrite?: () => Promise<void> | void;
}): Promise<Result<void, PentestError>> {
  const fence = options.fence ?? publishFence;
  const lockKey = options.resourceLockKey ?? `auth-state:${path.resolve(options.stateFile)}`;
  const isWorkflowActive = async (): Promise<boolean> =>
    options.auditSession === undefined ? true : options.auditSession.isActiveWorkflow(options.workflowId);

  return fence.withPublishLock(lockKey, async (): Promise<Result<void, PentestError>> => {
    if (!(await isWorkflowActive())) {
      return err(
        new PentestError(
          `Authentication validation workflow ${options.workflowId ?? '(unknown)'} has been superseded by a newer workspace resume; preserving active auth state.`,
          'validation',
          false,
          {
            stateFile: options.stateFile,
            attemptNumber: options.attemptNumber,
            reason: 'auth-workflow-superseded',
          },
          ErrorCode.AGENT_EXECUTION_FAILED,
        ),
      );
    }

    const initialOwnership = fence.checkOwnership(options.fenceKey, options.attemptNumber, { singlePublish: false });
    if (!initialOwnership.owned) {
      return err(
        new PentestError(
          `Authentication validation attempt ${options.attemptNumber} lost publish ownership (${initialOwnership.reason}); preserving winning auth state.`,
          'validation',
          false,
          {
            stateFile: options.stateFile,
            attemptNumber: options.attemptNumber,
            reason: 'auth-attempt-superseded',
          },
          ErrorCode.AGENT_EXECUTION_FAILED,
        ),
      );
    }

    let contents: string | null;
    try {
      contents = await readStagedRegularFile(path.dirname(options.sourceFile), path.basename(options.sourceFile), {
        ...(options.deniedRoots !== undefined && { deniedRoots: options.deniedRoots }),
        maxBytes: MAX_STAGED_AUTH_STATE_BYTES,
      });
    } catch (error) {
      if (error instanceof StagedArtifactError) {
        return err(
          new PentestError(
            `Refused unsafe staged authentication session file: ${error.message}`,
            'config',
            false,
            { stateFile: options.stateFile, checkCode: error.code },
            ErrorCode.CONFIG_VALIDATION_FAILED,
          ),
        );
      }
      throw error;
    }

    if (contents === null) {
      return err(
        new PentestError(
          `Preflight reported login success but did not save the authenticated session to ${options.sourceFile}.`,
          'validation',
          true,
          { stateFile: options.stateFile },
          ErrorCode.AGENT_EXECUTION_FAILED,
        ),
      );
    }

    const parsedCheck = parseAndVerifyAuthStateJson(contents, options.stateFile, options.logger);
    if (!parsedCheck.ok) {
      return parsedCheck;
    }

    if (options.beforeCommit !== undefined) {
      await options.beforeCommit();
    }

    const runCommitCriticalSection = async (): Promise<Result<void, PentestError>> => {
      // Hold the cross-worker workspace lock across BOTH the final durable ownership check AND
      // `atomicWrite` so a concurrent resume takeover in this or any other worker process cannot
      // slip between checking `isActiveWorkflow` and publishing `stateFile`.
      if (!(await isWorkflowActive())) {
        return err(
          new PentestError(
            `Authentication validation workflow ${options.workflowId ?? '(unknown)'} lost workspace ownership before commit; preserving active auth state.`,
            'validation',
            false,
            {
              stateFile: options.stateFile,
              attemptNumber: options.attemptNumber,
              reason: 'auth-workflow-superseded',
            },
            ErrorCode.AGENT_EXECUTION_FAILED,
          ),
        );
      }

      const commitOwnership = fence.checkOwnership(options.fenceKey, options.attemptNumber, { singlePublish: false });
      const durableInternalPath =
        options.auditSession !== undefined ? generateInternalPath(options.auditSession.sessionMetadata) : undefined;
      const durableOwnership =
        durableInternalPath !== undefined
          ? await checkDurableAttemptOwnership(durableInternalPath, options.fenceKey, options.attemptNumber, {
              singlePublish: false,
            })
          : { owned: true as const };
      if (!commitOwnership.owned || !durableOwnership.owned) {
        const lost = !commitOwnership.owned ? commitOwnership : durableOwnership;
        const lostReason = !lost.owned ? lost.reason : 'superseded';
        return err(
          new PentestError(
            `Authentication validation attempt ${options.attemptNumber} lost publish ownership before commit (${lostReason}); preserving newer attempt.`,
            'validation',
            false,
            {
              stateFile: options.stateFile,
              attemptNumber: options.attemptNumber,
              reason: 'auth-attempt-superseded',
            },
            ErrorCode.AGENT_EXECUTION_FAILED,
          ),
        );
      }

      if (options.afterOwnershipCheckBeforeWrite !== undefined) {
        await options.afterOwnershipCheckBeforeWrite();
      }

      if (path.resolve(options.sourceFile) !== path.resolve(options.stateFile)) {
        await atomicWrite(options.stateFile, contents, { mode: 0o600 });
      }
      fence.markPublished(options.fenceKey, options.attemptNumber);
      if (durableInternalPath !== undefined) {
        await markDurableAttemptPublished(durableInternalPath, options.fenceKey, options.attemptNumber);
      }
      return ok(undefined);
    };

    if (options.auditSession !== undefined) {
      try {
        return await options.auditSession.withWorkspaceLock(runCommitCriticalSection);
      } catch (error) {
        if (error instanceof WorkspaceLockLostError) {
          return err(
            new PentestError(
              error.message,
              'filesystem',
              true,
              {
                stateFile: options.stateFile,
                attemptNumber: options.attemptNumber,
                reason: 'workspace-lock-lost',
              },
              ErrorCode.AGENT_EXECUTION_FAILED,
            ),
          );
        }
        throw error;
      }
    }
    return await runCommitCriticalSection();
  });
}

export async function validateAuthentication(
  input: ValidateAuthInput,
): Promise<Result<AgentMetrics | null, PentestError>> {
  const {
    distributedConfig,
    repoPath,
    webUrl,
    logger,
    auditSession,
    attemptNumber,
    workflowId,
    activityId,
    deliverablesSubdir,
    promptDir,
    pipelineTestingMode,
    cancellationSignal,
    laneBoundary,
    authStateWritePath,
    runPrompt,
  } = input;

  const authentication = distributedConfig.authentication;
  if (!authentication) {
    return ok(null);
  }

  logger.info('Validating authentication credentials with live browser...', {
    loginUrl: authentication.login_url,
    loginType: authentication.login_type,
  });

  // UNIFIED PER-ATTEMPT STAGING (default and confined modes alike):
  // Every attempt ALWAYS writes into its own fresh, isolated `attempt-<N>-<rand>/auth-state.json`
  // staging file so a retry that fails to save a session can NEVER accidentally reuse an earlier
  // attempt's `auth-state.json`. Any leftover shared `stateFile` from a prior workflow is cleared
  // once before this workflow's first publish.
  const internalPath = generateInternalPath(auditSession.sessionMetadata);
  const stateFile = authStateFile(auditSession.sessionMetadata);
  const privateRoot = lanePrivateRoot(internalPath);
  // Serialize ALL workflows and retries touching the shared `stateFile` on one workspace-wide
  // mutex key, while keeping monotonic attempt numbers scoped per workflow.
  const resourceLockKey = `auth-state:${path.resolve(stateFile)}`;
  const fenceKey = `${workflowId ?? auditSession.sessionMetadata.id}:auth-state:${path.resolve(stateFile)}`;
  publishFence.registerAttempt(fenceKey, attemptNumber);

  const preCheck = await auditSession.withWorkspaceLock(async (): Promise<
    { readonly superseded: false } | { readonly superseded: true; readonly reason: string }
  > => {
    const isActive = await auditSession.isActiveWorkflow(workflowId);
    if (!isActive) {
      return { superseded: true, reason: 'auth-workflow-superseded' };
    }
    await recordDurableAttemptFence(internalPath, fenceKey, attemptNumber);
    const durableOwned = (
      await checkDurableAttemptOwnership(internalPath, fenceKey, attemptNumber, { singlePublish: false })
    ).owned;
    if (!durableOwned || !publishFence.checkOwnership(fenceKey, attemptNumber, { singlePublish: false }).owned) {
      return { superseded: true, reason: 'auth-attempt-superseded' };
    }
    await atomicRemove(stateFile, { force: true });
    return { superseded: false };
  });
  if (preCheck.superseded) {
    return err(
      new PentestError(
        `Authentication validation workflow ${workflowId ?? '(unknown)'} ${preCheck.reason === 'auth-workflow-superseded' ? 'has been superseded by a newer workspace resume' : `attempt ${attemptNumber} was superseded`}; skipping login.`,
        'validation',
        false,
        { stateFile, attemptNumber, reason: preCheck.reason },
        ErrorCode.AGENT_EXECUTION_FAILED,
      ),
    );
  }

  let ownedAttemptDir: string | undefined;
  let targetStateFile: string;
  if (authStateWritePath !== undefined) {
    targetStateFile = authStateWritePath;
  } else {
    const allocated = await allocatePerAttemptStagingDir(
      internalPath,
      'auth-stage',
      attemptNumber,
      privateRoot,
      workflowId,
    );
    ownedAttemptDir = allocated.attemptDir;
    targetStateFile = path.join(allocated.attemptDir, 'auth-state.json');
  }
  await rm(targetStateFile, { force: true });

  try {
    const prompt = await loadPrompt(
      AGENT_NAME,
      { webUrl, repoPath, AUTH_STATE_FILE: targetStateFile },
      distributedConfig,
      pipelineTestingMode ?? false,
      logger,
      promptDir,
    );

    await auditSession.startAgent(AGENT_NAME, attemptNumber);
    const startTime = Date.now();

    const submitTool = createAuthSubmitTool();
    const executePrompt = runPrompt ?? runPiPrompt;
    const result = await executePrompt(
      prompt,
      repoPath,
      '',
      'Authentication validation',
      AGENT_NAME,
      auditSession,
      logger,
      undefined, // callerTools
      deliverablesSubdir,
      cancellationSignal,
      submitTool,
      attemptNumber,
      laneBoundary,
    );

    let classification = classifyResult(result, authentication);

    if (classification.ok) {
      const published = await publishAuthStateWithFence({
        fenceKey,
        resourceLockKey,
        attemptNumber,
        stateFile,
        sourceFile: targetStateFile,
        deniedRoots: [privateRoot],
        logger,
        auditSession,
        ...(workflowId !== undefined && { workflowId }),
      });
      if (!published.ok) {
        classification = published;
      }
    }

    const durationMs = Date.now() - startTime;
    const isSuperseded =
      !classification.ok &&
      (classification.error.context.reason === 'auth-attempt-superseded' ||
        classification.error.context.reason === 'auth-workflow-superseded');
    const safeError = classification.ok ? undefined : safeErrorFromUnknown(classification.error);
    const endResult: AgentEndResult = {
      attemptNumber,
      duration_ms: durationMs,
      cost_usd: result.cost || 0,
      ...(result.inputTokens !== undefined && { input_tokens: result.inputTokens }),
      ...(result.outputTokens !== undefined && { output_tokens: result.outputTokens }),
      ...(result.cacheReadTokens !== undefined && { cache_read_tokens: result.cacheReadTokens }),
      ...(result.cacheWriteTokens !== undefined && { cache_write_tokens: result.cacheWriteTokens }),
      ...(result.turns !== undefined && { turns: result.turns }),
      success: classification.ok,
      ...(result.model !== undefined && { model: result.model }),
      ...(safeError !== undefined && { error: safeError.message, errorCode: safeError.code }),
      ...(isSuperseded && { superseded: true }),
      ...(workflowId !== undefined && { workflowId }),
      ...(activityId !== undefined && { activityId }),
    };
    await auditSession.endAgent(AGENT_NAME, endResult);

    if (!classification.ok) {
      return err(classification.error);
    }

    const metrics: AgentMetrics = {
      durationMs,
      inputTokens: result.inputTokens ?? null,
      outputTokens: result.outputTokens ?? null,
      cacheReadTokens: result.cacheReadTokens ?? null,
      cacheWriteTokens: result.cacheWriteTokens ?? null,
      costUsd: result.cost ?? null,
      numTurns: result.turns ?? null,
      ...(result.model !== undefined && { model: result.model }),
    };
    return ok(metrics);
  } finally {
    await auditSession.releaseAgentLog(AGENT_NAME);
    if (ownedAttemptDir !== undefined) {
      await cleanupPerAttemptStagingDir(ownedAttemptDir);
    }
  }
}

function parseAndVerifyAuthStateJson(
  contents: string,
  stateFile: string,
  logger: ActivityLogger,
): Result<void, PentestError> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(contents);
  } catch (parseErr) {
    const detail = parseErr instanceof Error ? parseErr.message : String(parseErr);
    return err(
      new PentestError(
        `Preflight saved an authenticated session to ${stateFile}, but the file is not valid JSON: ${detail}`,
        'validation',
        true,
        { stateFile, parseError: detail },
        ErrorCode.AGENT_EXECUTION_FAILED,
      ),
    );
  }

  const cookies = storageEntries(parsed, 'cookies');
  const origins = storageEntries(parsed, 'origins');
  if (!cookies || !origins) {
    return err(
      new PentestError(
        `Preflight saved an authenticated session to ${stateFile}, but it is not a storage state — cookies and origins arrays are missing.`,
        'validation',
        true,
        { stateFile, hasCookies: !!cookies, hasOrigins: !!origins },
        ErrorCode.AGENT_EXECUTION_FAILED,
      ),
    );
  }

  logger.info('Preflight authenticated session saved', {
    stateFile,
    cookieCount: cookies.length,
    originCount: origins.length,
  });
  return ok(undefined);
}

function storageEntries(parsed: unknown, key: 'cookies' | 'origins'): unknown[] | null {
  if (typeof parsed !== 'object' || parsed === null) return null;
  const value = (parsed as Record<string, unknown>)[key];
  return Array.isArray(value) ? value : null;
}

function classifyResult(
  result: import('../ai/pi/pi-executor.js').PiPromptResult,
  authentication: NonNullable<DistributedConfig['authentication']>,
): Result<void, PentestError> {
  if (!result.success) {
    const detail = result.error ?? 'Validator agent terminated unexpectedly.';
    return err(
      new PentestError(
        `Authentication validator failed to run: ${detail}`,
        'validation',
        result.retryable ?? true,
        { originalError: detail, errorType: result.errorType, cost: result.cost },
        ErrorCode.AGENT_EXECUTION_FAILED,
      ),
    );
  }

  if (!result.structuredOutput || typeof result.structuredOutput !== 'object') {
    return err(
      new PentestError(
        'Authentication validator did not return a structured verdict.',
        'validation',
        true,
        { cost: result.cost },
        ErrorCode.AGENT_EXECUTION_FAILED,
      ),
    );
  }

  const verdict = result.structuredOutput as Partial<AuthValidationVerdict>;

  if (verdict.login_success === true) {
    return ok(undefined);
  }

  const failurePoint: AuthFailurePoint = isAuthFailurePoint(verdict.failure_point)
    ? verdict.failure_point
    : 'out_of_band';
  const failureDetail =
    verdict.failure_detail?.trim() || 'Login failed without a specific diagnostic from the validator agent.';

  return err(
    new PentestError(
      `Authentication failed at "${failurePoint}": ${failureDetail}`,
      'config',
      false,
      {
        failurePoint,
        failureDetail,
        loginUrl: authentication.login_url,
        loginType: authentication.login_type,
        cost: result.cost,
      },
      ErrorCode.AUTH_LOGIN_FAILED,
    ),
  );
}
