// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * Host-driven task-level parallel orchestration for `pre-recon` and `recon`.
 *
 * Splits the large monolithic analysis session into independent sub-tasks sharing an in-memory
 * collector (`pre-recon`: 5 tasks with `pre-recon:codebase-index` owning `.shannon/deliverables/schemas/`;
 * `recon`: 1 exclusive Playwright browser task + 5 read-only source tasks). No Git commits or
 * `session.json` writes run inside tasks — the caller (`agentExecutionService.execute`) still
 * performs the single atomic deliverable render, Git commit, and `endAgent` settlement after all
 * tasks finish cleanly. Each task receives its own isolated `LaneSessionBoundary` (or non-disposing
 * view when no factory is given) so one finishing task can never tear down siblings' enclaves.
 */

import type { ToolDefinition } from '@earendil-works/pi-coding-agent';
import type { LaneSessionBoundary } from '../ai/pi/lane-tools.js';
import { type PiPromptResult, runPiPrompt } from '../ai/pi/pi-executor.js';
import type { AuditSession } from '../audit/index.js';
import { isRetryableFailure, PentestError } from './error-handling.js';
import { readPromptOverrideSync } from './prompt-overrides.js';
import type { ActivityLogger } from '../types/activity-logger.js';

export type ParallelPhaseStage = 'pre-recon' | 'recon';

export interface ParallelTaskSpec {
  readonly id: string;
  readonly toolNames: readonly string[];
  readonly allowBrowserSkill: boolean;
  readonly readOnlyBuiltinTools: boolean;
  readonly allowSchemasWrite: boolean;
  readonly focusInstruction: string;
}

export const PRE_RECON_TASK_SPECS: readonly ParallelTaskSpec[] = [
  {
    id: 'pre-recon:architecture',
    toolNames: ['set_executive_summary', 'set_application_intelligence'],
    allowBrowserSkill: false,
    readOnlyBuiltinTools: true,
    allowSchemasWrite: false,
    focusInstruction:
      'Focus ONLY on high-level application architecture, executive summary, data security, attack surface, and infrastructure. Ignore detailed auth flows, XSS sinks, and SSRF sinks.',
  },
  {
    id: 'pre-recon:auth-deep-dive',
    toolNames: ['set_auth_deep_dive'],
    allowBrowserSkill: false,
    readOnlyBuiltinTools: true,
    allowSchemasWrite: false,
    focusInstruction:
      'Focus ONLY on authentication, session management, token/cookie verification, and authorization guards.',
  },
  {
    id: 'pre-recon:codebase-index',
    toolNames: ['set_codebase_indexing', 'set_critical_file_paths'],
    allowBrowserSkill: false,
    readOnlyBuiltinTools: false,
    allowSchemasWrite: true,
    focusInstruction:
      'Focus ONLY on indexing the repository layout, cataloging security-critical file paths, and copying any discovered OpenAPI/GraphQL/JSON Schema files into `.shannon/deliverables/schemas/`.',
  },
  {
    id: 'pre-recon:xss-sinks',
    toolNames: ['set_xss_sinks'],
    allowBrowserSkill: false,
    readOnlyBuiltinTools: true,
    allowSchemasWrite: false,
    focusInstruction: 'Focus ONLY on discovering frontend/template XSS sinks across render contexts.',
  },
  {
    id: 'pre-recon:ssrf-sinks',
    toolNames: ['set_ssrf_sinks'],
    allowBrowserSkill: false,
    readOnlyBuiltinTools: true,
    allowSchemasWrite: false,
    focusInstruction: 'Focus ONLY on discovering server-side outbound request (SSRF) sinks.',
  },
];

export const RECON_TASK_SPECS: readonly ParallelTaskSpec[] = [
  {
    id: 'recon:live-browser-routes',
    toolNames: ['set_authentication', 'add_endpoints', 'set_input_vectors'],
    allowBrowserSkill: true,
    readOnlyBuiltinTools: false,
    allowSchemasWrite: false,
    focusInstruction:
      'You are the EXCLUSIVE browser operator for recon. Use Playwright / live HTTP exploration alongside code inspection to verify login/authentication flows, enumerate API & UI endpoints (`add_endpoints`), and catalog user-controlled input vectors (`set_input_vectors`).',
  },
  {
    id: 'recon:stack-and-surface',
    toolNames: ['set_executive_summary', 'set_technology_stack', 'set_network_map', 'add_endpoints'],
    allowBrowserSkill: false,
    readOnlyBuiltinTools: true,
    allowSchemasWrite: false,
    focusInstruction:
      'Focus on static source verification of executive summary, frontend/backend/infrastructure technology stack, network & service topology (`set_network_map`), and any code-defined routes (`add_endpoints`). Do NOT launch a browser or use playwright-cli.',
  },
  {
    id: 'recon:role-architecture',
    toolNames: ['set_role_architecture', 'add_endpoints'],
    allowBrowserSkill: false,
    readOnlyBuiltinTools: true,
    allowSchemasWrite: false,
    focusInstruction:
      'Focus ONLY on role definitions, privilege hierarchy, multi-tenant boundaries, and role-gated endpoints with exact code pointers and authorization mechanisms. Do NOT launch a browser or use playwright-cli.',
  },
  {
    id: 'recon:authz-candidates',
    toolNames: ['set_authz_candidates'],
    allowBrowserSkill: false,
    readOnlyBuiltinTools: true,
    allowSchemasWrite: false,
    focusInstruction:
      'Focus ONLY on discovering horizontal, vertical, and context-dependent authorization vulnerability candidates (`set_authz_candidates`). Do NOT launch a browser or use playwright-cli.',
  },
  {
    id: 'recon:injection-exec-sql',
    toolNames: ['set_injection_sources'],
    allowBrowserSkill: false,
    readOnlyBuiltinTools: true,
    allowSchemasWrite: false,
    focusInstruction:
      'Focus ONLY on command_injection and sql_injection user-input sources reaching shell/SQL sinks via network-accessible code paths. Leave unrelated categories empty when submitting `set_injection_sources`. Do NOT launch a browser or use playwright-cli.',
  },
  {
    id: 'recon:injection-path-template',
    toolNames: ['set_injection_sources'],
    allowBrowserSkill: false,
    readOnlyBuiltinTools: true,
    allowSchemasWrite: false,
    focusInstruction:
      'Focus ONLY on lfi_rfi, path_traversal, ssti, and deserialization user-input sources via network-accessible code paths. Leave unrelated categories empty when submitting `set_injection_sources`. Do NOT launch a browser or use playwright-cli.',
  },
];

export function getParallelTaskSpecs(stage: ParallelPhaseStage): readonly ParallelTaskSpec[] {
  return stage === 'pre-recon' ? PRE_RECON_TASK_SPECS : RECON_TASK_SPECS;
}

export function selectTaskTools(
  allTools: readonly ToolDefinition[] | undefined,
  toolNames: readonly string[],
): ToolDefinition[] {
  if (!allTools || allTools.length === 0) return [];
  const wanted = new Set(toolNames);
  return allTools.filter((tool) => wanted.has(tool.name));
}

function stripXmlSection(text: string, tag: string): string {
  const re = new RegExp(`\\n*<${tag}>[\\s\\S]*?<\\/${tag}>\\n*`, 'g');
  return text.replace(re, '\n\n');
}

/**
 * Strip monolithic multi-tool, browser-driving, and conclude instructions that contradict
 * a scoped sub-task's own tool catalog and focus charter.
 */
export function stripConflictingPromptSections(basePrompt: string, task: ParallelTaskSpec): string {
  let stripped = basePrompt;
  const tags = ['task_agent_strategy', 'systematic_approach', 'deliverable_tools', 'conclusion_trigger'];
  if (!task.allowBrowserSkill) {
    tags.push('shared_authenticated_session', 'login_instructions', 'cli_tools');
  }
  for (const tag of tags) {
    stripped = stripXmlSection(stripped, tag);
  }
  return stripped.trim();
}

function buildTaskPrompt(basePrompt: string, task: ParallelTaskSpec, scopedTools: readonly ToolDefinition[]): string {
  const toolList = scopedTools.map((t) => t.name).join(', ') || 'none';
  const cleanedBase = stripConflictingPromptSections(basePrompt, task);
  const override = readPromptOverrideSync(task.id);
  const focus = override?.user_template ?? task.focusInstruction;
  const sysPrefix =
    override?.system_prompt !== undefined && override.system_prompt.trim().length > 0
      ? `[SYSTEM INSTRUCTIONS]\n${override.system_prompt.trim()}\n[/SYSTEM INSTRUCTIONS]`
      : undefined;
  return [
    ...(sysPrefix !== undefined ? [sysPrefix] : []),
    cleanedBase,
    '',
    `[PARALLEL SUB-TASK: ${task.id}]`,
    `You own ONLY this sub-task. Populate ONLY these structured output tools before finishing: ${toolList}.`,
    'Do NOT attempt to call tools omitted from your tool list.',
    focus,
  ].join('\n');
}

export function nonDisposingBoundaryView(boundary: LaneSessionBoundary): LaneSessionBoundary {
  return {
    ...boundary,
    dispose: undefined,
    withSessionEnv: boundary.withSessionEnv
      ? (sessionEnv) => {
          const inner = boundary.withSessionEnv!(sessionEnv);
          return nonDisposingBoundaryView(inner);
        }
      : undefined,
  };
}

function syntheticFailureResult(error: unknown, durationMs: number): PiPromptResult {
  const errObj = error instanceof Error ? error : new Error(String(error));
  const retryable = error instanceof PentestError ? error.retryable : isRetryableFailure(errObj);
  return {
    result: null,
    success: false,
    duration: durationMs,
    turns: 0,
    cost: 0,
    inputTokens: 0,
    outputTokens: 0,
    cacheReadTokens: 0,
    cacheWriteTokens: 0,
    error: errObj.message,
    ...(error instanceof PentestError && error.type !== undefined && { errorType: error.type }),
    retryable,
  };
}

function aggregateTaskResults(
  results: readonly PiPromptResult[],
  wallDurationMs: number,
  primaryFailure?: PiPromptResult,
): PiPromptResult {
  const failed = primaryFailure ?? results.find((r) => !r.success);
  const turns = results.reduce((acc, r) => acc + (r.turns ?? 0), 0);
  const cost = results.reduce((acc, r) => acc + (r.cost ?? 0), 0);
  const inputTokens = results.reduce((acc, r) => acc + (r.inputTokens ?? 0), 0);
  const outputTokens = results.reduce((acc, r) => acc + (r.outputTokens ?? 0), 0);
  const cacheReadTokens = results.reduce((acc, r) => acc + (r.cacheReadTokens ?? 0), 0);
  const cacheWriteTokens = results.reduce((acc, r) => acc + (r.cacheWriteTokens ?? 0), 0);
  const model = results.find((r) => typeof r.model === 'string' && r.model.length > 0)?.model;
  const combinedText = results
    .map((r) => r.result?.trim() ?? '')
    .filter((text) => text.length > 0)
    .join('\n\n');

  if (failed) {
    return {
      result: null,
      success: false,
      duration: wallDurationMs,
      turns,
      cost,
      inputTokens,
      outputTokens,
      cacheReadTokens,
      cacheWriteTokens,
      ...(model !== undefined && { model }),
      error: failed.error ?? 'Parallel analysis sub-task failed',
      ...(failed.errorType !== undefined && { errorType: failed.errorType }),
      ...(failed.retryable !== undefined && { retryable: failed.retryable }),
    };
  }

  return {
    result: combinedText || 'Parallel tasks completed.',
    success: true,
    duration: wallDurationMs,
    turns,
    cost,
    inputTokens,
    outputTokens,
    cacheReadTokens,
    cacheWriteTokens,
    ...(model !== undefined && { model }),
  };
}

export interface ParallelPhaseRunPromptOptions {
  readonly stage: ParallelPhaseStage;
  readonly concurrency: number;
  readonly executePrompt?: typeof runPiPrompt;
  readonly resolveTaskBoundary?: (task: ParallelTaskSpec) => Promise<LaneSessionBoundary | undefined>;
  readonly onTaskStart?: (task: ParallelTaskSpec) => void;
  readonly onTaskEnd?: (task: ParallelTaskSpec, result: PiPromptResult) => void;
}

/**
 * Build a `runPrompt`-compatible adapter that fans `pre-recon` or `recon` out across
 * bounded concurrent sub-tasks sharing the parent collector and `GlobalLlmGate`, with
 * zero per-task Git or `session.json` locks and isolated per-task enclaves.
 */
export function createParallelPhaseRunPrompt(options: ParallelPhaseRunPromptOptions): typeof runPiPrompt {
  const executeSingle = options.executePrompt ?? runPiPrompt;
  const specs = getParallelTaskSpecs(options.stage);

  return async (
    prompt,
    sourceDir,
    context = '',
    _description,
    agentName = options.stage,
    auditSession: AuditSession | null = null,
    logger: ActivityLogger,
    callerTools,
    deliverablesSubdir,
    cancellationSignal,
    submitTool,
    attemptNumber = 1,
    laneBoundary,
    sessionEnv,
    laneInstance,
  ): Promise<PiPromptResult> => {
    const startedAt = Date.now();
    const runnable = specs
      .map((task) => ({ task, tools: selectTaskTools(callerTools, task.toolNames) }))
      .filter((entry) => entry.tools.length > 0 || !callerTools || callerTools.length === 0);

    if (runnable.length === 0) {
      return {
        result: null,
        success: false,
        duration: Date.now() - startedAt,
        turns: 0,
        cost: 0,
        inputTokens: 0,
        outputTokens: 0,
        cacheReadTokens: 0,
        cacheWriteTokens: 0,
        error: `No matching collector tools for ${options.stage} parallel tasks`,
        retryable: false,
      };
    }

    const workerCount = Math.max(1, Math.min(Math.trunc(options.concurrency), runnable.length));
    logger.info(
      `Running ${options.stage} across ${runnable.length} parallel tasks (concurrency=${workerCount})`,
    );

    const siblingAbort = new AbortController();
    const forwardAbort = (): void => siblingAbort.abort(cancellationSignal?.reason);
    if (cancellationSignal?.aborted) {
      siblingAbort.abort(cancellationSignal.reason);
    } else {
      cancellationSignal?.addEventListener('abort', forwardAbort, { once: true });
    }

    const results: Array<PiPromptResult | undefined> = new Array(runnable.length);
    let primaryFailure: PiPromptResult | undefined;
    let cursor = 0;

    async function workerLoop(): Promise<void> {
      while (true) {
        if (siblingAbort.signal.aborted) return;
        const idx = cursor;
        cursor += 1;
        const entry = runnable[idx];
        if (!entry) return;
        const { task, tools } = entry;
        options.onTaskStart?.(task);
        const taskStartedAt = Date.now();
        let ownTaskBoundary: LaneSessionBoundary | undefined;
        let boundaryForTask: LaneSessionBoundary | undefined;
        try {
          if (options.resolveTaskBoundary !== undefined) {
            ownTaskBoundary = await options.resolveTaskBoundary(task);
            boundaryForTask = ownTaskBoundary;
          } else if (laneBoundary !== undefined) {
            // Never allow parallel siblings to dispose a caller-shared boundary.
            boundaryForTask = nonDisposingBoundaryView(laneBoundary);
          }

          const taskPrompt = buildTaskPrompt(prompt, task, tools);
          const res = await executeSingle(
            taskPrompt,
            sourceDir,
            context,
            task.id,
            agentName,
            auditSession,
            logger,
            tools,
            deliverablesSubdir,
            siblingAbort.signal,
            submitTool,
            attemptNumber,
            boundaryForTask,
            sessionEnv,
            laneInstance,
            {
              allowBrowserSkill: task.allowBrowserSkill,
              readOnlyBuiltinTools: task.readOnlyBuiltinTools,
              suppressErrorLogOnAbort: true,
            },
          );
          results[idx] = res;
          options.onTaskEnd?.(task, res);
          if (!res.success && !siblingAbort.signal.aborted) {
            primaryFailure ??= res;
            siblingAbort.abort(new Error(res.error ?? `${task.id} failed`));
          }
        } catch (error) {
          // If boundary resolution failed before runPiPrompt took ownership, dispose ownTaskBoundary cleanly.
          if (ownTaskBoundary !== undefined && boundaryForTask === undefined) {
            await ownTaskBoundary.dispose?.().catch(() => undefined);
          } else if (options.resolveTaskBoundary !== undefined && boundaryForTask === undefined && ownTaskBoundary === undefined) {
            // nothing allocated
          }
          const failure = syntheticFailureResult(error, Date.now() - taskStartedAt);
          results[idx] = failure;
          if (!siblingAbort.signal.aborted) {
            primaryFailure ??= failure;
            siblingAbort.abort(error);
          }
        }
      }
    }

    try {
      await Promise.allSettled(Array.from({ length: workerCount }, () => workerLoop()));
      const populated = results.filter((r): r is PiPromptResult => r !== undefined);
      if (populated.length === 0 || primaryFailure !== undefined || populated.some((r) => !r.success)) {
        const fallbackFailure: PiPromptResult = primaryFailure ??
          populated.find((r) => !r.success) ?? {
            result: null,
            success: false,
            duration: Date.now() - startedAt,
            turns: 0,
            cost: 0,
            inputTokens: 0,
            outputTokens: 0,
            cacheReadTokens: 0,
            cacheWriteTokens: 0,
            error: cancellationSignal?.aborted
              ? 'Agent execution was cancelled'
              : `${options.stage} parallel tasks aborted before completion`,
            retryable: true,
          };
        return aggregateTaskResults(populated, Date.now() - startedAt, fallbackFailure);
      }
      if (populated.length < runnable.length) {
        return aggregateTaskResults(populated, Date.now() - startedAt, {
          result: null,
          success: false,
          duration: Date.now() - startedAt,
          turns: 0,
          cost: 0,
          inputTokens: 0,
          outputTokens: 0,
          cacheReadTokens: 0,
          cacheWriteTokens: 0,
          error: 'Agent execution was cancelled',
          retryable: true,
        });
      }
      return aggregateTaskResults(populated, Date.now() - startedAt);
    } finally {
      cancellationSignal?.removeEventListener('abort', forwardAbort);
    }
  };
}
