// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/** Generic child-session delegation for the pi harness. */

import type { AssistantMessage, Model } from '@earendil-works/pi-ai';
import {
  createAgentSession,
  defineTool,
  getAgentDir,
  type ModelRuntime,
  type ResourceLoader,
  SessionManager,
  SettingsManager,
  type ToolDefinition,
} from '@earendil-works/pi-coding-agent';
import { Type } from 'typebox';
import { type LoggableAgentName, normalizeSemanticLabel } from '../../audit/safe-fields.js';
import type { LaneInstance } from '../../types/lane-instance.js';
import { SYMBOL_NAVIGATION_TOOL_NAMES } from '../../services/codemap/symbol-tools.js';
import { PI_RETRY_SETTINGS } from './retry-settings.js';
import { PI_THINKING_LEVEL } from './thinking-level.js';
import { TraceEmitter } from './trace-emitter.js';

export interface TaskToolContext {
  readonly cwd: string;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  readonly model: Model<any>;
  readonly modelRuntime: ModelRuntime;
  readonly createResourceLoader: () => Promise<ResourceLoader>;
  readonly parentAgentName: LoggableAgentName;
  readonly parentLaneInstance?: LaneInstance | undefined;
  readonly workflowLogPath?: string | undefined;
  readonly onDelegationStart?: ((child: string) => Promise<void>) | undefined;
  readonly cancellationSignal?: AbortSignal | undefined;
  /**
   * Tools that replace the child's built-in file/shell tools by name.
   *
   * A child session runs in the same process as its parent, so it inherits the parent's filesystem
   * view. Without this, a lane instance's confined tool set would stop at the parent and a
   * sub-agent's `bash` would reach everything the enclosure hid.
   */
  readonly childToolOverrides?: readonly ToolDefinition[] | undefined;
  readonly readOnly?: boolean | undefined;
  readonly onUsage?: (usage: {
    readonly cost: number;
    readonly inputTokens: number;
    readonly outputTokens: number;
    readonly cacheReadTokens: number;
    readonly cacheWriteTokens: number;
  }) => void;
}

// Deliberately excludes `task` (no recursive delegation, so a child cannot spawn further children)
// and every collector/submit tool (structured output stays owned by the top-level agent session
// that the workflow reads back). A child session gets only plain file and shell access.
const CHILD_TOOLS = ['read', 'grep', 'find', 'ls', 'write', 'bash'];
const CHILD_READ_ONLY_TOOLS = ['read', 'grep', 'find', 'ls', 'bash'];
const CHILD_FAILURE_TEXT = '[Sub-agent task failed before completion]';
const CHILD_CANCELLED_TEXT = '[Sub-agent task was cancelled]';
const TASK_MAX_TURNS_ENV = 'SHANNON_TASK_MAX_TURNS';
const DEFAULT_CHILD_MAX_TURNS = 25;

function resolveChildMaxTurns(): number {
  const raw = process.env[TASK_MAX_TURNS_ENV]?.trim();
  if (!raw) return DEFAULT_CHILD_MAX_TURNS;
  const parsed = Number(raw);
  return Number.isInteger(parsed) && parsed >= 1 ? parsed : DEFAULT_CHILD_MAX_TURNS;
}

function textResult(text: string) {
  return { content: [{ type: 'text' as const, text }], details: undefined };
}

/**
 * Assigns each child a stable, safe display identity from its description. A duplicate of a
 * live sibling's name gets a monotonic start-order suffix (`route mapper #2`); a missing or
 * unsafe description becomes `subagent N`. State is shared across one parent's task calls,
 * and the assignment block runs synchronously so parallel calls never race on it.
 */
// Keep the base short enough that a `#N` suffix still fits the identity validator's length
// bound (48); a longer description falls back to `subagent N` rather than being dropped.
const MAX_CHILD_BASE_LENGTH = 40;

function createChildNamer(): (description: unknown) => string {
  const namedCounts = new Map<string, number>();
  let anonymousCount = 0;
  return (description) => {
    const base = normalizeSemanticLabel(description);
    if (base === undefined || base.length > MAX_CHILD_BASE_LENGTH) {
      anonymousCount += 1;
      return `subagent ${anonymousCount}`;
    }
    const nextOrdinal = (namedCounts.get(base) ?? 0) + 1;
    namedCounts.set(base, nextOrdinal);
    return nextOrdinal === 1 ? base : `${base} #${nextOrdinal}`;
  };
}

export function createTaskTool(config: TaskToolContext): ToolDefinition {
  const nameChild = createChildNamer();
  const logPath = config.workflowLogPath;

  return defineTool({
    name: 'task',
    label: 'Task',
    description:
      'Delegate a focused task to a sub-agent that runs independently with its own tools and returns ' +
      'the result. Use this to break complex work into smaller, parallelizable sub-tasks.',
    executionMode: 'parallel',
    promptSnippet: 'task - Delegate a focused task to a sub-agent with read, grep, find, ls, write, and bash.',
    promptGuidelines: [
      'Use the task tool to delegate focused work: code review, reconnaissance, automation scripting, validation.',
      'Pass all necessary context in the "prompt" parameter — the sub-agent cannot see your conversation history.',
      'The sub-agent can use read, grep, find, ls, write, and bash, but cannot call task or custom collector tools.',
      'You can launch multiple task tool calls in a single message to run sub-tasks in parallel.',
    ],
    parameters: Type.Object({
      prompt: Type.String({
        description: 'The task for the sub-agent to perform. Include all necessary context.',
      }),
      description: Type.Optional(Type.String({ description: 'A short (3-5 word) description of the task.' })),
    }),
    async execute(_toolCallId, params) {
      // Assign the identity synchronously, before any await, so concurrent siblings can't race.
      const child = nameChild(params.description);
      const emitter = logPath
        ? new TraceEmitter(logPath, {
            kind: 'child',
            parent: config.parentAgentName,
            child,
            ...(config.parentLaneInstance !== undefined && { instance: config.parentLaneInstance }),
          })
        : undefined;
      const startedAt = Date.now();
      if (config.cancellationSignal?.aborted) {
        await config.onDelegationStart?.(child);
        emitter?.sessionFailure('CANCELLED', Date.now() - startedAt);
        await emitter?.flush();
        return textResult(CHILD_CANCELLED_TEXT);
      }

      // The parent's emitter first writes the raw task invocation, then this delegation
      // record. Awaiting it prevents the child emitter from overtaking its lineage start.
      await config.onDelegationStart?.(child);

      const agentDir = getAgentDir();
      const maxChildTurns = resolveChildMaxTurns();
      let subSession: Awaited<ReturnType<typeof createAgentSession>>['session'] | undefined;
      let lastTurnText = '';
      let subCost = 0;
      let turns = 0;
      let operations = 0;
      let failed = false;
      let fatalFailure = false;
      let hitTurnCap = false;
      let lastStopReason: string | undefined;

      const abortChildSession = (): void => {
        void subSession?.abort().catch(() => {
          // Dispose below still tears down the child session.
        });
      };
      const onCancellation = (): void => abortChildSession();

      try {
        const resourceLoader = await config.createResourceLoader();
        const extraChildToolNames = (config.childToolOverrides ?? [])
          .map((tool) => tool.name)
          .filter(
            (name) =>
              name === 'glob' ||
              name === 'read_tool_output' ||
              (SYMBOL_NAVIGATION_TOOL_NAMES as readonly string[]).includes(name),
          );
        const childTools = Array.from(
          new Set([...(config.readOnly ? CHILD_READ_ONLY_TOOLS : CHILD_TOOLS), ...extraChildToolNames]),
        );
        ({ session: subSession } = await createAgentSession({
          cwd: config.cwd,
          agentDir,
          resourceLoader,
          model: config.model,
          thinkingLevel: PI_THINKING_LEVEL,
          tools: childTools,
          ...(config.childToolOverrides !== undefined &&
            config.childToolOverrides.length > 0 && { customTools: [...config.childToolOverrides] }),
          modelRuntime: config.modelRuntime,
          sessionManager: SessionManager.inMemory(config.cwd),
          settingsManager: SettingsManager.inMemory({
            retry: PI_RETRY_SETTINGS,
            compaction: { enabled: true },
          }),
        }));

        if (config.cancellationSignal?.aborted) {
          abortChildSession();
        } else {
          config.cancellationSignal?.addEventListener('abort', onCancellation, { once: true });
        }

        subSession.subscribe((event) => {
          if (event.type === 'tool_execution_start') {
            operations += 1;
            emitter?.toolStart(event.toolCallId, event.toolName, event.args);
            return;
          }
          if (event.type === 'tool_execution_end') {
            emitter?.toolEnd(event.toolCallId, event.isError);
            return;
          }
          if (event.type !== 'turn_end') return;
          turns += 1;
          const message = event.message as AssistantMessage | undefined;
          if (message?.stopReason !== undefined) {
            lastStopReason = message.stopReason;
          }
          const turnText = (message?.content ?? [])
            .filter((block): block is { type: 'text'; text: string } => block.type === 'text' && Boolean(block.text))
            .map((block) => block.text)
            .join('\n')
            .trim();
          if (turnText) {
            lastTurnText = turnText;
          }
          if (message?.usage?.cost?.total != null) subCost += message.usage.cost.total;
          if (turns >= maxChildTurns && message?.stopReason === 'toolUse') {
            hitTurnCap = true;
            abortChildSession();
          }
        });

        let finalAssistantText = '';
        try {
          if (config.cancellationSignal?.aborted) {
            abortChildSession();
          } else {
            await subSession.prompt(params.prompt);
          }
          finalAssistantText = subSession.getLastAssistantText()?.trim() ?? '';
        } catch {
          if (!hitTurnCap) {
            failed = true;
          }
        }
        if (subSession.state.errorMessage !== undefined || lastStopReason === 'error') failed = true;
        if (finalAssistantText) {
          lastTurnText = finalAssistantText;
        }

        const subStats = subSession.getSessionStats();
        if (subStats.cost > subCost) subCost = subStats.cost;
        config.onUsage?.({
          cost: subCost,
          inputTokens: subStats.tokens.input,
          outputTokens: subStats.tokens.output,
          cacheReadTokens: subStats.tokens.cacheRead,
          cacheWriteTokens: subStats.tokens.cacheWrite,
        });
      } catch {
        fatalFailure = true;
      } finally {
        config.cancellationSignal?.removeEventListener('abort', onCancellation);
        subSession?.dispose();
      }

      const durationMs = Date.now() - startedAt;
      if (config.cancellationSignal?.aborted || (lastStopReason === 'aborted' && !hitTurnCap)) {
        emitter?.sessionFailure('CANCELLED', durationMs);
        await emitter?.flush();
        return textResult(CHILD_CANCELLED_TEXT);
      }
      // `fatalFailure` means the child session itself never came up (createAgentSession threw), so
      // there is no session result to hand back, and this rethrows, which pi surfaces to the parent
      // as a failed tool call. `failed` means the session ran but ended in error; that gets a normal
      // text result instead, so the parent model sees the failure and can decide how to proceed.
      if (fatalFailure) {
        emitter?.sessionFailure('CHILD_TASK_FAILED', durationMs);
        await emitter?.flush();
        throw new Error(CHILD_FAILURE_TEXT);
      }
      if (failed) {
        emitter?.sessionFailure('CHILD_TASK_FAILED', durationMs);
        await emitter?.flush();
        return textResult(CHILD_FAILURE_TEXT);
      }

      emitter?.sessionComplete(durationMs, turns, operations);
      await emitter?.flush();
      if (hitTurnCap) {
        const capNote = `[Sub-agent reached ${turns}-turn cap and stopped cleanly.]`;
        return textResult(lastTurnText ? `${lastTurnText}\n\n${capNote}` : capNote);
      }
      return textResult(lastTurnText || '[Sub-agent produced no output]');
    },
  });
}
