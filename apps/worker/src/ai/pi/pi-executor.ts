// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

// Production agent execution on the pi harness, with git checkpoints and audit logging.
// The checkpoint itself is created by the caller (AgentExecutionService) before and after
// runPiPrompt runs; this module owns the session, its audit/error logging, and the trace it
// produces, not the git commit around it.

import { constants as fsConstants } from 'node:fs';
import nodeFs from 'node:fs/promises';
import os from 'node:os';
import type { AgentMessage } from '@earendil-works/pi-agent-core';
import {
  type AgentSession,
  type AgentSessionEvent,
  type BashSpawnContext,
  createAgentSession,
  createBashToolDefinition,
  DefaultResourceLoader,
  getAgentDir,
  type InlineExtension,
  type ResourceLoader,
  SessionManager,
  SettingsManager,
  type Skill,
  type ToolDefinition,
} from '@earendil-works/pi-coding-agent';
import { fs, path } from 'zx';
import { type AgentScope, instanceScope } from '../../audit/agent-scope.js';
import type { AuditSession } from '../../audit/index.js';
import { isLoggableAgentName, type SafeErrorDetails, safeErrorFromUnknown } from '../../audit/safe-fields.js';
import { generateInternalPath } from '../../audit/utils.js';
import { BASH_TIMEOUT_EXTENSION_DIR, deliverablesDir } from '../../paths.js';
import { createSymbolNavigationTools } from '../../services/codemap/index.js';
import { isRetryableFailure, PentestError } from '../../services/error-handling.js';
import { lanePrivateRoot } from '../../services/lane-workspace.js';
import { AGENT_VALIDATORS } from '../../session-manager.js';
import type { ActivityLogger } from '../../types/activity-logger.js';
import { type LaneInstance, playwrightSessionFor } from '../../types/lane-instance.js';
import { isBrowserAgent } from '../../utils/browser-agents.js';
import { formatTimestamp } from '../../utils/formatting.js';
import { Timer } from '../../utils/metrics.js';
import { createAuditLogger } from '../audit-logger.js';
import { runWithLlmPrefixGroup } from '../llm-concurrency-gate.js';
import { resolveModelSelection } from '../models.js';
import {
  detectExecutionContext,
  formatAssistantOutput,
  formatCompletionMessage,
  formatErrorOutput,
  formatToolCall,
} from '../output-formatters.js';
import { createProgressManager } from '../progress-manager.js';
import type { CapturedSubmitTool } from '../submit-tool.js';
import type { LaneSessionBoundary } from './lane-tools.js';
import {
  isPathDeniedByPermissionConfig,
  permissionSystemConfigExists,
  permissionSystemPackageDir,
} from './permission-system.js';
import { PI_RETRY_SETTINGS } from './retry-settings.js';
import { createGlobTool, createTodoWriteTool } from './session-tools.js';
import { createTaskTool } from './task-tool.js';
import {
  buildRelayUserPrompt,
  compactionReserveTokens,
  createRelayController,
} from './session-relay.js';
import { PI_THINKING_LEVEL } from './thinking-level.js';
import { createTargetUnreachableCircuitBreakerExtension } from './target-circuit-breaker.js';
import { TraceEmitter } from './trace-emitter.js';
import {
  createReadToolOutputTool,
  createToolOutputSpillStore,
  createToolOutputTruncationExtension,
  type ToolOutputSpillStore,
} from './tool-output-truncation.js';
import { providerTurnError, type SafeProviderTurnDetails, safeProviderTurnDetails } from './turn-error.js';

const SHANNON_CORE_SYSTEM_PROMPT =
  'You are an autonomous security engineer operating inside Shannon. ' +
  'Verify every claim against actual source code or live execution evidence. ' +
  'Long tool outputs are truncated and saved under opaque tool-XXX IDs: ' +
  'use read_tool_output(id, offset_line, limit_lines, grep) or read(path, offset, limit) for larger ranges, ' +
  'and read wider ranges or the complete file whenever uncertain.';

function splitLeadingSystemInstructions(prompt: string): {
  readonly extractedOverride: string | undefined;
  readonly userPrompt: string;
} {
  const openTag = '[SYSTEM INSTRUCTIONS]\n';
  const closeTag = '\n[/SYSTEM INSTRUCTIONS]';
  if (!prompt.startsWith(openTag)) {
    return { extractedOverride: undefined, userPrompt: prompt };
  }
  const endIdx = prompt.indexOf(closeTag, openTag.length);
  if (endIdx === -1) {
    return { extractedOverride: undefined, userPrompt: prompt };
  }
  const extractedOverride = prompt.slice(openTag.length, endIdx).trim();
  const userPrompt = prompt.slice(endIdx + closeTag.length).replace(/^\n+/, '');
  return { extractedOverride, userPrompt };
}

declare global {
  var SHANNON_DISABLE_LOADER: boolean | undefined;
}

/** Built-in pi tools enabled for every agent (custom tool names are appended). */
const BUILTIN_TOOLS = ['read', 'bash', 'edit', 'write', 'grep', 'find', 'ls'];

const PLAYWRIGHT_ENV_KEYS = [
  'PLAYWRIGHT_MCP_CONFIG',
  'PLAYWRIGHT_CLI_CONFIG',
  'PLAYWRIGHT_MCP_OUTPUT_DIR',
  'PLAYWRIGHT_CHROMIUM_SANDBOX',
  'PLAYWRIGHT_CLI_SESSION',
] as const;

const MAX_SYMBOL_READ_BYTES = 2 * 1024 * 1024;

function isRelayAbortError(error: unknown): boolean {
  if (!(error instanceof Error)) return false;
  if (error.name === 'TimeoutError') return false;
  return error.name === 'AbortError' || /\babort(?:ed)?\b/i.test(error.message);
}

/**
 * Compute session-scoped environment variables cleanly with strict boundary precedence:
 * - When `laneBoundary` is active and `allowBrowserEnv` is true, boundary Playwright config overrides
 *   both host `process.env` and any caller `sessionEnv` (`PLAYWRIGHT_MCP_CONFIG === PLAYWRIGHT_CLI_CONFIG`),
 *   and never falls back to untrusted `<sourceDir>/.playwright/cli.config.json`.
 * - When `allowBrowserEnv` is false, caller/inherited `PLAYWRIGHT_*` keys are stripped.
 */
export async function buildPiSessionEnv(options: {
  readonly sourceDir: string;
  readonly deliverablesSubdir?: string | undefined;
  readonly allowBrowserEnv: boolean;
  readonly laneBoundary?: LaneSessionBoundary | undefined;
  readonly laneInstance?: LaneInstance | undefined;
  readonly sessionEnv?: Readonly<Record<string, string>> | undefined;
  readonly processEnv?: NodeJS.ProcessEnv | undefined;
}): Promise<Record<string, string>> {
  const procEnv = options.processEnv ?? process.env;
  const subParent = options.deliverablesSubdir ? path.dirname(options.deliverablesSubdir) : '.shannon';
  const defaultPlaywrightDir = path.join(
    options.sourceDir,
    subParent === '.' ? '.shannon' : subParent,
    '.playwright-cli',
  );
  const boundaryMcpConfig = options.laneBoundary?.enclosure?.env?.PLAYWRIGHT_MCP_CONFIG?.trim();
  const boundaryCliConfig = options.laneBoundary?.enclosure?.env?.PLAYWRIGHT_CLI_CONFIG?.trim() || boundaryMcpConfig;

  const base: Record<string, string> = {};
  if (options.deliverablesSubdir !== undefined && options.deliverablesSubdir !== '') {
    base.SHANNON_DELIVERABLES_SUBDIR = options.deliverablesSubdir;
  }

  if (options.sessionEnv) {
    for (const [k, v] of Object.entries(options.sessionEnv)) {
      if (!options.allowBrowserEnv && (PLAYWRIGHT_ENV_KEYS as readonly string[]).includes(k)) continue;
      base[k] = v;
    }
  }

  if (!options.allowBrowserEnv) {
    for (const key of PLAYWRIGHT_ENV_KEYS) delete base[key];
    return base;
  }

  if (options.laneBoundary !== undefined) {
    const outputDir = options.laneBoundary.enclosure?.env?.PLAYWRIGHT_MCP_OUTPUT_DIR?.trim() || defaultPlaywrightDir;
    base.PLAYWRIGHT_MCP_OUTPUT_DIR = base.PLAYWRIGHT_MCP_OUTPUT_DIR ?? outputDir;
    if (boundaryMcpConfig) {
      base.PLAYWRIGHT_MCP_CONFIG = boundaryMcpConfig;
      base.PLAYWRIGHT_CLI_CONFIG = boundaryCliConfig ?? boundaryMcpConfig;
    }
    base.PLAYWRIGHT_CHROMIUM_SANDBOX = options.laneBoundary.enclosure?.env?.PLAYWRIGHT_CHROMIUM_SANDBOX ?? 'false';
    if (options.laneInstance !== undefined) {
      base.PLAYWRIGHT_CLI_SESSION = playwrightSessionFor(options.laneInstance);
    }
    return base;
  }

  // Unconfined path: validate repo `.playwright/cli.config.json` without following symlinks.
  const { resolveVerifiedExistingPlaywrightConfig } = await import('../playwright-config-writer.js');
  const verifiedRepoConfig = await resolveVerifiedExistingPlaywrightConfig(options.sourceDir);
  const fallbackConfig =
    procEnv.PLAYWRIGHT_MCP_CONFIG?.trim() ||
    procEnv.PLAYWRIGHT_CLI_CONFIG?.trim() ||
    verifiedRepoConfig ||
    '/app/.playwright/cli.config.json';

  if (!base.PLAYWRIGHT_MCP_OUTPUT_DIR) base.PLAYWRIGHT_MCP_OUTPUT_DIR = defaultPlaywrightDir;
  if (!base.PLAYWRIGHT_CLI_CONFIG) base.PLAYWRIGHT_CLI_CONFIG = procEnv.PLAYWRIGHT_CLI_CONFIG?.trim() || fallbackConfig;
  if (!base.PLAYWRIGHT_MCP_CONFIG) base.PLAYWRIGHT_MCP_CONFIG = procEnv.PLAYWRIGHT_MCP_CONFIG?.trim() || fallbackConfig;
  if (!base.PLAYWRIGHT_CHROMIUM_SANDBOX) {
    base.PLAYWRIGHT_CHROMIUM_SANDBOX = procEnv.PLAYWRIGHT_CHROMIUM_SANDBOX?.trim() || 'false';
  }
  if (options.laneInstance !== undefined) {
    base.PLAYWRIGHT_CLI_SESSION = playwrightSessionFor(options.laneInstance);
  }
  return base;
}

/** Build the playwright-cli Skill object injected for browser-using agents. */
function buildPlaywrightSkill(): Skill {
  const filePath =
    process.env.PLAYWRIGHT_CLI_SKILL_PATH?.trim() || path.join(os.homedir(), '.claude/skills/playwright-cli/SKILL.md');
  const baseDir = path.dirname(filePath);
  return {
    name: 'playwright-cli',
    description:
      'Drive a real browser via the playwright-cli binary. Use for any task that navigates, clicks, ' +
      'fills forms, takes screenshots, or reads live pages.',
    filePath,
    baseDir,
    sourceInfo: { path: filePath, source: 'custom', scope: 'user', origin: 'top-level', baseDir },
    disableModelInvocation: false,
  };
}

async function buildResourceLoader(
  cwd: string,
  logger: ActivityLogger,
  agentName: string | null,
  allowBrowserSkill?: boolean,
  extensionFactories: InlineExtension[] = [],
  systemPrompt?: string,
): Promise<ResourceLoader> {
  // Always enforce bounded bash timeouts so an unbounded command cannot hang the agent.
  const additionalExtensionPaths: string[] = [BASH_TIMEOUT_EXTENSION_DIR];
  if (permissionSystemConfigExists(getAgentDir())) {
    try {
      additionalExtensionPaths.push(permissionSystemPackageDir());
    } catch {
      logger.warn(
        'code_path deny config present but @gotgenes/pi-permission-system not resolvable — skipping enforcement',
      );
    }
  }

  // Only browser-driving agents get the playwright-cli skill; the rest run with no skills.
  // A lane instance is confined by its tool set (see `lane-tools.ts`) and the kernel enclosure
  // around `bash`, not by an argument-text hook: a hook sees names and strings, which is not a
  // permission boundary.
  const grantBrowserSkill = allowBrowserSkill ?? isBrowserAgent(agentName);
  const loader = new DefaultResourceLoader({
    cwd,
    agentDir: getAgentDir(),
    noContextFiles: true,
    ...(systemPrompt !== undefined && { systemPrompt }),
    ...(extensionFactories.length > 0 && { extensionFactories }),
    ...(additionalExtensionPaths.length > 0 && { additionalExtensionPaths }),
    ...(grantBrowserSkill
      ? {
          skillsOverride: (base) => ({
            skills: [buildPlaywrightSkill()],
            diagnostics: base.diagnostics,
          }),
        }
      : { noSkills: true }),
  });
  await loader.reload();
  return loader;
}

interface ChildUsage {
  cost: number;
  inputTokens: number;
  outputTokens: number;
  cacheReadTokens: number;
  cacheWriteTokens: number;
}

function accumulateSessionUsage(session: AgentSession | undefined, target: ChildUsage): void {
  const stats = session?.getSessionStats();
  if (!stats) return;
  target.cost += stats.cost ?? 0;
  target.inputTokens += stats.tokens.input ?? 0;
  target.outputTokens += stats.tokens.output ?? 0;
  target.cacheReadTokens += stats.tokens.cacheRead ?? 0;
  target.cacheWriteTokens += stats.tokens.cacheWrite ?? 0;
}

/**
 * Usage for one agent: all completed relay hops + live active session + every `task`
 * sub-session it spawned.
 */
function totalUsage(accumulated: ChildUsage, session: AgentSession | undefined, childUsage: ChildUsage) {
  const stats = session?.getSessionStats();
  return {
    cost: accumulated.cost + (stats?.cost ?? 0) + childUsage.cost,
    inputTokens: accumulated.inputTokens + (stats?.tokens.input ?? 0) + childUsage.inputTokens,
    outputTokens: accumulated.outputTokens + (stats?.tokens.output ?? 0) + childUsage.outputTokens,
    cacheReadTokens: accumulated.cacheReadTokens + (stats?.tokens.cacheRead ?? 0) + childUsage.cacheReadTokens,
    cacheWriteTokens: accumulated.cacheWriteTokens + (stats?.tokens.cacheWrite ?? 0) + childUsage.cacheWriteTokens,
  };
}

export interface PiPromptResult {
  result?: string | null | undefined;
  success: boolean;
  duration: number;
  wallDurationMs?: number | undefined;
  cumulativeWorkDurationMs?: number | undefined;
  turns?: number | undefined;
  cost: number;
  inputTokens?: number | undefined;
  outputTokens?: number | undefined;
  cacheReadTokens?: number | undefined;
  cacheWriteTokens?: number | undefined;
  model?: string | undefined;
  byModel?: Record<string, import('../../audit/lane-rollup.js').ModelUsageTotals> | undefined;
  cacheHits?: number | undefined;
  reusedSliceKeys?: readonly string[] | undefined;
  error?: string | undefined;
  errorType?: string | undefined;
  retryable?: boolean | undefined;
  structuredOutput?: unknown;
}

function outputLines(lines: string[]): void {
  for (const line of lines) {
    console.log(line);
  }
}

async function writeErrorLog(
  sourceDir: string,
  error: SafeErrorDetails,
  duration: number,
  turns: number,
  retryable: boolean,
  providerDetails?: SafeProviderTurnDetails,
  deliverablesSubdir?: string,
): Promise<void> {
  try {
    const errorLog = {
      timestamp: formatTimestamp(),
      agent: 'pi-executor',
      error: { code: error.code, category: error.category, message: error.message },
      duration,
      turns,
      retryable,
      ...(providerDetails !== undefined && { provider: providerDetails }),
    };
    const logPath = path.join(deliverablesDir(sourceDir, deliverablesSubdir), 'error.log');
    await fs.appendFile(logPath, `${JSON.stringify(errorLog)}\n`);
  } catch {
    // Best-effort error log writing - don't propagate failures
  }
}

export async function validateAgentOutput(
  result: PiPromptResult,
  agentName: string | null,
  sourceDir: string,
  logger: ActivityLogger,
): Promise<boolean> {
  logger.info(`Validating ${agentName} agent output`);
  try {
    if (!result.success || (!result.result && result.structuredOutput === undefined)) {
      logger.error('Validation failed: Agent execution was unsuccessful');
      return false;
    }
    // Not every agent has a deliverable-structure validator registered. Absence is not treated as
    // a failure: the agent already reported success above, so an agent with no validator passes on
    // that alone rather than being held to a check that was never defined for it.
    const validator = agentName ? AGENT_VALIDATORS[agentName as keyof typeof AGENT_VALIDATORS] : undefined;
    if (!validator) {
      logger.warn(`No validator found for agent "${agentName}" - assuming success`);
      return true;
    }
    logger.info(`Using validator for agent: ${agentName}`, { sourceDir });
    const validationResult = await validator(sourceDir, logger);
    if (validationResult) {
      logger.info('Validation passed: Required files/structure present');
    } else {
      logger.error('Validation failed: Missing required deliverable files');
    }
    return validationResult;
  } catch (error) {
    const errMsg = error instanceof Error ? error.message : String(error);
    logger.error(`Validation failed with error: ${errMsg}`);
    return false;
  }
}

/** Concatenate the text blocks of an assistant message (skips thinking + tool calls). */
function extractAssistantText(message: AgentMessage): string {
  if (message.role !== 'assistant') return '';
  const blocks = message.content as Array<{ type: string; text?: string }>;
  return blocks
    .filter((c) => c.type === 'text')
    .map((c) => c.text ?? '')
    .join('\n');
}

export interface PiPromptExecutionOptions {
  readonly allowBrowserSkill?: boolean;
  readonly readOnlyBuiltinTools?: boolean;
  readonly suppressErrorLogOnAbort?: boolean;
  readonly softTurnBudget?: number;
  readonly spillStore?: ToolOutputSpillStore;
  readonly extraExtensions?: readonly InlineExtension[];
}

// Low-level pi execution. Drives one agent session to completion with progress and
// audit logging. Exported for Temporal activities to call single-attempt execution.
export async function runPiPrompt(
  prompt: string,
  sourceDir: string,
  context: string = '',
  description: string = 'Agent analysis',
  agentName: string | null = null,
  auditSession: AuditSession | null = null,
  logger: ActivityLogger,
  callerTools?: ToolDefinition[],
  deliverablesSubdir?: string,
  cancellationSignal?: AbortSignal,
  submitTool?: CapturedSubmitTool,
  attemptNumber: number = 1,
  laneBoundary?: LaneSessionBoundary,
  sessionEnv?: Readonly<Record<string, string>>,
  laneInstance?: LaneInstance,
  executionOptions?: PiPromptExecutionOptions,
): Promise<PiPromptResult> {
  // Central fail-closed invariant: no live pi session may ever execute unconfined while preserved
  // `lane-private` files exist on disk for this session.
  if (laneBoundary === undefined && auditSession !== null) {
    const privateRoot = lanePrivateRoot(generateInternalPath(auditSession.sessionMetadata));
    if (await fs.pathExists(privateRoot)) {
      throw new PentestError(
        `Refused to run ${agentName ?? description} unconfined while preserved lane-private files exist on disk.`,
        'config',
        false,
        { agentName: agentName ?? description, reason: 'missing-lane-boundary' },
      );
    }
  }

  // 1. Initialize timing and prompt. A submit tool appends its directive so the
  //    instruction to call it lives with the tool, not in every prompt file.
  const timer = new Timer(`agent-${description.toLowerCase().replace(/\s+/g, '-')}`);
  const { extractedOverride, userPrompt: strippedPrompt } = splitLeadingSystemInstructions(prompt);
  const resolvedSystemPrompt = extractedOverride
    ? `${SHANNON_CORE_SYSTEM_PROMPT}\n\n${extractedOverride}`
    : SHANNON_CORE_SYSTEM_PROMPT;
  const basePrompt = context ? `${context}\n\n${strippedPrompt}` : strippedPrompt;
  const fullPrompt = submitTool?.directive ? basePrompt + submitTool.directive : basePrompt;

  // 2. Set up progress and audit infrastructure
  const execContext = detectExecutionContext(description);
  const progress = createProgressManager(
    { description, useCleanOutput: execContext.useCleanOutput },
    global.SHANNON_DISABLE_LOADER ?? false,
  );
  const agentNameCandidate = agentName ?? '';
  const executionScope: AgentScope | string | null =
    isLoggableAgentName(agentNameCandidate) && laneInstance !== undefined
      ? instanceScope(agentNameCandidate, laneInstance)
      : agentName;
  const auditLogger = createAuditLogger(auditSession, executionScope, attemptNumber);

  logger.info(`Running pi agent: ${description}...`);

  // 3. Build isolated per-session environment for bash-invoked CLI tooling without mutating `process.env`.
  const resolvedAgentName = isLoggableAgentName(agentNameCandidate) ? agentNameCandidate : undefined;
  const allowBrowserEnv =
    executionOptions?.allowBrowserSkill ??
    (resolvedAgentName !== undefined ? isBrowserAgent(resolvedAgentName) : true);
  const resolvedSessionEnv = await buildPiSessionEnv({
    sourceDir,
    deliverablesSubdir,
    allowBrowserEnv,
    laneBoundary,
    laneInstance,
    sessionEnv,
  });
  if (laneBoundary !== undefined && !laneBoundary.withSessionEnv && Object.keys(resolvedSessionEnv).length > 0) {
    throw new PentestError('Lane boundary missing required withSessionEnv hook', 'config', false);
  }
  const effectiveBoundary = laneBoundary?.withSessionEnv?.(resolvedSessionEnv) ?? laneBoundary;

  // 4. Resolve model + auth, then assemble the tool set inside cancellation-aware error handling.
  const parentAgentName = isLoggableAgentName(agentNameCandidate) ? agentNameCandidate : 'pre-recon';
  const workflowLogPath = auditSession?.workflowLogPath;
  const traceEmitter = workflowLogPath
    ? new TraceEmitter(workflowLogPath, {
        kind: 'agent',
        agent: parentAgentName,
        ...(laneInstance !== undefined && { instance: laneInstance }),
      })
    : undefined;
  const accumulatedUsage: ChildUsage = {
    cost: 0,
    inputTokens: 0,
    outputTokens: 0,
    cacheReadTokens: 0,
    cacheWriteTokens: 0,
  };
  const childUsage: ChildUsage = { cost: 0, inputTokens: 0, outputTokens: 0, cacheReadTokens: 0, cacheWriteTokens: 0 };
  const spillStore = executionOptions?.spillStore ?? createToolOutputSpillStore();
  const truncationExtension = createToolOutputTruncationExtension(spillStore);
  const readToolOutputTool = createReadToolOutputTool(spillStore);
  const isExploitExecution = agentNameCandidate.endsWith('-exploit') || laneInstance !== undefined;
  const targetCircuitBreaker = isExploitExecution ? createTargetUnreachableCircuitBreakerExtension(5) : undefined;
  const prefixGroupKey = agentName ?? description;

  let turnCount = 0;
  let pendingError: PentestError | null = null;
  let lastStopReason: string | undefined;
  let pendingProviderDetails: SafeProviderTurnDetails | null = null;
  let session: AgentSession | undefined;
  let plannedRelay = false;
  let lastAssistantText: string | null = null;

  const onCancellation = (): void => {
    void session?.abort().catch(() => {
      // Best-effort — the session is torn down regardless once the prompt unwinds.
    });
  };

  progress.start();

  try {
    if (cancellationSignal?.aborted) {
      throw new PentestError('Agent execution was cancelled before starting', 'unknown', true, {
        agentName: agentName ?? description,
        reason: 'aborted',
      });
    }

    const selection = await resolveModelSelection();
    const softTurnBudget = executionOptions?.softTurnBudget ?? (laneInstance !== undefined ? 18 : undefined);
    const relayController = createRelayController({
      contextWindow: selection.model.contextWindow,
      ...(softTurnBudget !== undefined && { softTurnBudget }),
      ...(submitTool !== undefined && {
        submission: {
          required: true,
          isSubmitted: () => submitTool.getCaptured() !== undefined,
          finishHint:
            'No relay is needed (remaining_queue and active_hypotheses are empty). Do NOT terminate or relay — finish calling your remaining deliverable/verdict tools (`add_exploit`, `set_*`, `submit_*`) and end your turn normally.',
        },
      }),
      progressAdvisoryHint:
        laneInstance !== undefined
          ? 'Do NOT repeat unchanged failing probes or sleep loops: pivot immediately to a distinct exploit mechanism backed by source code, or finalize `add_exploit` verdict (`exploited` or `blocked`) with exact evidence.'
          : undefined,
      onPlannedRelayReady: () => {
        plannedRelay = true;
        void session?.abort().catch(() => undefined);
      },
    });
    const sessionExtensions = [
      truncationExtension,
      relayController.extension,
      ...(targetCircuitBreaker !== undefined ? [targetCircuitBreaker.extension] : []),
      ...(executionOptions?.extraExtensions ?? []),
    ];
    const envBashOverrides: ToolDefinition[] =
      effectiveBoundary === undefined
        ? [
            createBashToolDefinition(sourceDir, {
              spawnHook: (ctx: BashSpawnContext) => {
                const nextEnv: Record<string, string | undefined> = { ...ctx.env, ...resolvedSessionEnv };
                if (!allowBrowserEnv) {
                  for (const key of PLAYWRIGHT_ENV_KEYS) delete nextEnv[key];
                }
                return {
                  ...ctx,
                  env: nextEnv,
                };
              },
            }) as unknown as ToolDefinition,
          ]
        : [];
    const rawChildOverrides = effectiveBoundary?.tools ?? (envBashOverrides.length > 0 ? envBashOverrides : undefined);
    const baseBoundaryTools = executionOptions?.readOnlyBuiltinTools
      ? effectiveBoundary?.tools.filter((tool) => tool.name !== 'edit' && tool.name !== 'write')
      : effectiveBoundary?.tools;
    const baseChildOverrides = executionOptions?.readOnlyBuiltinTools
      ? rawChildOverrides?.filter((tool) => tool.name !== 'edit' && tool.name !== 'write')
      : rawChildOverrides;

    const realSourceDir = await nodeFs.realpath(sourceDir);
    const codemapDirPath = path.join(deliverablesDir(sourceDir, deliverablesSubdir), 'codemap');
    const symbolTools = createSymbolNavigationTools({
      repoPath: realSourceDir,
      codemapDir: codemapDirPath,
      checkPathAllowed: async (requestedPath) => {
        const clean = requestedPath.trim().replace(/^\.\//u, '');
        if (!clean || clean.includes('\0') || clean === '..' || clean.startsWith('../') || clean.includes('/../')) {
          throw new Error(`Invalid repository path: ${requestedPath}`);
        }
        const resolved = await nodeFs.realpath(path.resolve(realSourceDir, clean));
        if (!resolved.startsWith(`${realSourceDir}${path.sep}`)) {
          throw new Error(`Path escapes repository root: ${requestedPath}`);
        }
        const relPosix = path.relative(realSourceDir, resolved).split(path.sep).join('/');
        if (
          relPosix === '.shannon' ||
          relPosix.startsWith('.shannon/') ||
          relPosix === '.playwright' ||
          relPosix.startsWith('.playwright/') ||
          relPosix === '.git' ||
          relPosix.startsWith('.git/')
        ) {
          throw new Error(`Protected internal path denied: ${relPosix}`);
        }
        if (isPathDeniedByPermissionConfig(relPosix) || isPathDeniedByPermissionConfig(resolved)) {
          throw new Error(`Path denied by code_path avoid rules: ${relPosix}`);
        }
        if (effectiveBoundary?.checkReadAllowed) {
          const allowed = await effectiveBoundary.checkReadAllowed(resolved);
          if (!allowed) {
            throw new Error(`Blocked by lane isolation: ${relPosix}`);
          }
        }
        return relPosix;
      },
      readConfinedFile: async (relPosix) => {
        const abs = path.resolve(realSourceDir, relPosix);
        const handle = await nodeFs.open(abs, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW | (fsConstants.O_NONBLOCK ?? 0));
        try {
          const st = await handle.stat();
          if (!st.isFile()) throw new Error(`Refused to read non-regular file: ${relPosix}`);
          if (st.size > MAX_SYMBOL_READ_BYTES) {
            throw new Error(`File exceeds ${MAX_SYMBOL_READ_BYTES} byte cap: ${relPosix}`);
          }
          return await handle.readFile({ encoding: 'utf8' });
        } finally {
          await handle.close();
        }
      },
    });
    const childOverrides = [...(baseChildOverrides ?? []), ...symbolTools, readToolOutputTool];

    const customTools: ToolDefinition[] = [
      createTaskTool({
        model: selection.model,
        modelRuntime: selection.modelRuntime,
        cwd: sourceDir,
        parentAgentName,
        ...(laneInstance !== undefined && { parentLaneInstance: laneInstance }),
        ...(workflowLogPath !== undefined && { workflowLogPath }),
        ...(traceEmitter !== undefined && {
          onDelegationStart: (child: string) => traceEmitter.delegationStart(child),
        }),
        onUsage: (usage) => {
          childUsage.cost += usage.cost;
          childUsage.inputTokens += usage.inputTokens;
          childUsage.outputTokens += usage.outputTokens;
          childUsage.cacheReadTokens += usage.cacheReadTokens;
          childUsage.cacheWriteTokens += usage.cacheWriteTokens;
        },
        createResourceLoader: () =>
          buildResourceLoader(
            sourceDir,
            logger,
            agentName,
            executionOptions?.allowBrowserSkill,
            [truncationExtension],
            resolvedSystemPrompt,
          ),
        // A child session runs in this same process, so it must receive the lane's tool overrides
        // (or per-attempt bash env overrides) explicitly.
        childToolOverrides: childOverrides,
        ...(executionOptions?.readOnlyBuiltinTools === true && { readOnly: true }),
        ...(cancellationSignal && { cancellationSignal }),
      }),
      createTodoWriteTool(),
      readToolOutputTool,
      ...(relayController.enabled && relayController.maxRelays > 0 ? [relayController.tool] : []),
      ...symbolTools,
      // The lane supplies its own `glob` over the policy; the generic one walks the whole tree with confinement + avoids.
      ...(effectiveBoundary === undefined ? [createGlobTool(sourceDir), ...envBashOverrides] : []),
      ...(baseBoundaryTools ?? []),
      ...(callerTools ?? []),
      ...(submitTool ? [submitTool.tool] : []),
    ];
    // pi's `tools` allowlist gates custom tools too — list every unique name.
    const builtinTools = executionOptions?.readOnlyBuiltinTools
      ? BUILTIN_TOOLS.filter((name) => name !== 'edit' && name !== 'write')
      : BUILTIN_TOOLS;
    const tools = Array.from(new Set([...builtinTools, ...customTools.map((t) => t.name)]));
    const settingsManager = SettingsManager.inMemory({
      retry: PI_RETRY_SETTINGS,
      compaction: {
        enabled: true,
        reserveTokens: compactionReserveTokens(selection.model.contextWindow),
      },
    });

    if (cancellationSignal?.aborted) {
      throw new PentestError('Agent execution was cancelled before session creation', 'unknown', true, {
        agentName: agentName ?? description,
        reason: 'aborted',
      });
    }

    cancellationSignal?.addEventListener('abort', onCancellation, { once: true });

    let hopPrompt = fullPrompt;
    while (true) {
      plannedRelay = false;
      lastStopReason = undefined;
      pendingError = null;
      // Rebuild per hop so session.dispose() invalidating the previous ExtensionRuntime never leaves a stale ctx.
      const resourceLoader = await buildResourceLoader(
        sourceDir,
        logger,
        agentName,
        executionOptions?.allowBrowserSkill,
        sessionExtensions,
        resolvedSystemPrompt,
      );
      ({ session } = await createAgentSession({
        cwd: sourceDir,
        model: selection.model,
        thinkingLevel: PI_THINKING_LEVEL,
        tools,
        customTools,
        modelRuntime: selection.modelRuntime,
        sessionManager: SessionManager.inMemory(),
        settingsManager,
        resourceLoader,
      }));

      if (cancellationSignal?.aborted) {
        onCancellation();
      }

      // 5. Map pi events to audit logging + progress + error capture.
      const unsubscribe = session.subscribe((event: AgentSessionEvent) => {
        switch (event.type) {
          case 'turn_end': {
            turnCount += 1;
            const msg = event.message;
            if (msg.role === 'assistant') {
              lastStopReason = msg.stopReason;
            }
            const text = extractAssistantText(msg);
            if (text.trim()) {
              progress.stop();
              outputLines(formatAssistantOutput(text, execContext, turnCount, description, laneInstance?.index));
              progress.start();
            }
            if (msg.role === 'assistant' && msg.stopReason === 'error') {
              pendingError = pendingError ?? providerTurnError(msg, 'Agent error', selection.model.contextWindow);
              pendingProviderDetails =
                pendingProviderDetails ?? safeProviderTurnDetails(msg, selection.model.contextWindow);
            }
            break;
          }
          case 'tool_execution_start': {
            const count = submitTool?.tool.name === event.toolName ? submitTool.safeCount : undefined;
            traceEmitter?.toolStart(event.toolCallId, event.toolName, event.args, count);
            const toolLines = formatToolCall(
              event.toolName,
              event.args as Record<string, unknown>,
              execContext,
              description,
              laneInstance?.index,
            );
            if (toolLines.length > 0) {
              progress.stop();
              outputLines(toolLines);
              progress.start();
            }
            break;
          }
          case 'tool_execution_end': {
            traceEmitter?.toolEnd(event.toolCallId, event.isError);
            break;
          }
          case 'compaction_end':
            if (!event.aborted && !event.willRetry && event.errorMessage) {
              pendingError =
                pendingError ??
                new PentestError(`Context compaction failed: ${event.errorMessage.slice(0, 200)}`, 'unknown', true);
            }
            break;
          default:
            break;
        }
      });

      let handoff: ReturnType<typeof relayController.consumePendingHandoff> = null;
      try {
        if (cancellationSignal?.aborted) {
          throw new PentestError('Agent execution was cancelled before prompt', 'unknown', true, {
            agentName: agentName ?? description,
            reason: 'aborted',
          });
        }

        // 6. Run the hop to completion within prefix-group affinity context.
        try {
          await runWithLlmPrefixGroup(prefixGroupKey, () => session!.prompt(hopPrompt));
        } catch (err) {
          if (!plannedRelay || cancellationSignal?.aborted || !isRelayAbortError(err)) {
            throw err;
          }
        }

        lastAssistantText = session.getLastAssistantText() ?? lastAssistantText;

        // 7. Surface any real error or external cancellation captured during the hop.
        if (pendingError) throw pendingError;
        if (cancellationSignal?.aborted || (lastStopReason === 'aborted' && !plannedRelay)) {
          throw new PentestError('Agent execution was cancelled', 'unknown', true, {
            agentName: agentName ?? description,
            reason: 'aborted',
          });
        }

        if (submitTool?.getCaptured() === undefined) {
          handoff = relayController.consumePendingHandoff();
        }
      } finally {
        unsubscribe();
        accumulateSessionUsage(session, accumulatedUsage);
        session?.dispose();
        session = undefined;
      }

      if (handoff !== null && submitTool?.getCaptured() === undefined) {
        logger.info(`Relaying session to fresh hop ${relayController.getRelaysCompleted()}/${relayController.maxRelays}`, {
          agent: agentName ?? description,
          completedItems: handoff.completed_items.length,
          activeHypotheses: handoff.active_hypotheses.length,
        });
        hopPrompt = buildRelayUserPrompt(
          fullPrompt,
          relayController.getRelaysCompleted(),
          relayController.maxRelays,
          handoff,
        );
        continue;
      }
      break;
    }

    // 8. Read usage/cost and final text across all hops.
    const usage = totalUsage(accumulatedUsage, session, childUsage);
    const result = lastAssistantText;

    const duration = timer.stop();
    progress.finish(formatCompletionMessage(execContext, description, turnCount, duration, laneInstance?.index));

    // Capture the submit tool's structured payload so callers read it off the
    // result instead of holding a reference to the tool.
    const structuredOutput = submitTool?.getCaptured();
    await auditLogger.flush();
    await traceEmitter?.flush();

    return {
      result,
      success: true,
      duration,
      turns: turnCount,
      cost: usage.cost,
      inputTokens: usage.inputTokens,
      outputTokens: usage.outputTokens,
      cacheReadTokens: usage.cacheReadTokens,
      cacheWriteTokens: usage.cacheWriteTokens,
      model: selection.model.id,
      ...(structuredOutput !== undefined && { structuredOutput }),
    };
  } catch (error) {
    // 9. Handle errors: log, write error file, return failure
    const duration = timer.stop();
    const err = error as Error & { code?: string; status?: number };
    const safeError = safeErrorFromUnknown(err);
    const retryable = isRetryableFailure(err);
    const isSiblingAbortSuppress =
      executionOptions?.suppressErrorLogOnAbort === true &&
      (Boolean(cancellationSignal?.aborted) ||
        err.name === 'AbortError' ||
        safeError.message.toLowerCase().includes('cancelled'));
    if (!isSiblingAbortSuppress) {
      await auditLogger.logError(safeError, duration, turnCount);
      await auditLogger.flush();
      await traceEmitter?.flush();
      progress.stop();
      outputLines(formatErrorOutput(safeError, execContext, duration, turnCount, retryable));
      if (pendingProviderDetails) {
        console.log(`  provider-turn: ${JSON.stringify(pendingProviderDetails)}`);
      }
      if (laneInstance === undefined) {
        await writeErrorLog(
          sourceDir,
          safeError,
          duration,
          turnCount,
          retryable,
          pendingProviderDetails ?? undefined,
          deliverablesSubdir,
        );
      }
    } else {
      await auditLogger.flush();
      await traceEmitter?.flush();
      progress.stop();
    }

    // A failed agent still spent money — on its own turns and, since Shannon's
    // prompts delegate the heavy work, mostly on `task` sub-agents. Both count
    // toward the run's usage.
    const usage = totalUsage(accumulatedUsage, session, childUsage);

    return {
      error: safeError.message,
      errorType: safeError.code,
      success: false,
      duration,
      turns: turnCount,
      cost: usage.cost,
      inputTokens: usage.inputTokens,
      outputTokens: usage.outputTokens,
      cacheReadTokens: usage.cacheReadTokens,
      cacheWriteTokens: usage.cacheWriteTokens,
      retryable,
    };
  } finally {
    session?.dispose();
    await spillStore.dispose();
    await effectiveBoundary?.dispose?.().catch(() => undefined);
    cancellationSignal?.removeEventListener('abort', onCancellation);
  }
}
