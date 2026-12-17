// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * Structured Working State + Active Session Relay (`save_working_state` + `pi.on('turn_end')`).
 *
 * Unified single-source-of-truth state machine across prompt advisories, `save_working_state`
 * tool gates, and hop consumption:
 *   - 60% / 70% context-pressure advisories injected synchronously via Pi's `turn_end` hook
 *   - `effectiveBudget` clamped strictly below passive compaction threshold
 *   - No overwrite on repeated `save_working_state` calls within the same hop
 *   - Disabled or already-submitted sessions cannot arm a relay handoff
 */

import { defineTool, type InlineExtension, type ToolDefinition } from '@earendil-works/pi-coding-agent';
import { Type } from 'typebox';

export const RELAY_ENABLED_ENV = 'SHANNON_ACTIVE_RELAY';
export const RELAY_CONTEXT_BUDGET_ENV = 'SHANNON_RELAY_CONTEXT_BUDGET_TOKENS';
export const RELAY_MAX_HOPS_ENV = 'SHANNON_RELAY_MAX_HOPS';
export const DEFAULT_RELAY_CONTEXT_BUDGET_TOKENS = 96_000;
export const DEFAULT_RELAY_MAX_HOPS = 3;

export interface WorkingStateHandoff {
  readonly completed_items: readonly string[];
  readonly active_hypotheses: readonly string[];
  readonly remaining_queue: readonly string[];
  readonly verified_facts: readonly string[];
  readonly do_not_repeat: readonly string[];
  readonly next_step: string;
}

const WorkingStateSchema = Type.Object(
  {
    completed_items: Type.Array(Type.String(), {
      description: 'IDs or endpoints already finalized, including proof.',
    }),
    active_hypotheses: Type.Array(Type.String(), {
      description: 'In-flight suspects with file:line, tested hypotheses/results, and next experiment.',
    }),
    remaining_queue: Type.Array(Type.String(), {
      description: 'Unstarted queue IDs, endpoints, or module slices remaining.',
    }),
    verified_facts: Type.Array(Type.String(), {
      description: 'Confirmed framework/auth/defense facts, cross-module edges, or tool-XXX spill IDs.',
    }),
    do_not_repeat: Type.Array(Type.String(), {
      description: 'Dead ends already disproven with structural proof.',
    }),
    next_step: Type.String({
      description: 'Exact first concrete action the next fresh relay session should take immediately.',
    }),
  },
  { additionalProperties: false },
);

export function resolveRelayContextBudgetTokens(): number {
  const raw = process.env[RELAY_CONTEXT_BUDGET_ENV]?.trim();
  if (!raw) return DEFAULT_RELAY_CONTEXT_BUDGET_TOKENS;
  const parsed = Number(raw);
  return Number.isInteger(parsed) && parsed >= 8_192 ? parsed : DEFAULT_RELAY_CONTEXT_BUDGET_TOKENS;
}

export function resolveRelayMaxHops(): number {
  const raw = process.env[RELAY_MAX_HOPS_ENV]?.trim();
  if (!raw) return DEFAULT_RELAY_MAX_HOPS;
  const parsed = Number(raw);
  return Number.isInteger(parsed) && parsed >= 0 && parsed <= 10 ? parsed : DEFAULT_RELAY_MAX_HOPS;
}

export function isActiveRelayEnabled(): boolean {
  const raw = process.env[RELAY_ENABLED_ENV]?.trim().toLowerCase();
  return raw !== '0' && raw !== 'false';
}

/** Keep passive auto-compaction enabled at ~85% of contextWindow as a last-resort overflow net. */
export function compactionReserveTokens(contextWindow?: number): number {
  const effectiveWindow =
    typeof contextWindow === 'number' && Number.isFinite(contextWindow) && contextWindow > 0
      ? contextWindow
      : 200_000;
  return Math.max(16_384, Math.floor(effectiveWindow * 0.15));
}

export interface RelaySubmissionContract {
  readonly required: boolean;
  readonly isSubmitted: () => boolean;
  readonly finishHint?: string | undefined;
}

export interface RelayControllerOptions {
  readonly enabled?: boolean | undefined;
  readonly contextWindow?: number | undefined;
  readonly contextBudgetTokens?: number | undefined;
  readonly maxRelays?: number | undefined;
  readonly softTurnBudget?: number | undefined;
  readonly submission?: RelaySubmissionContract | undefined;
  readonly progressAdvisoryHint?: string | undefined;
  readonly onPlannedRelayReady?: (() => void) | undefined;
}

export interface RelayController {
  readonly enabled: boolean;
  readonly tool: ToolDefinition;
  readonly extension: InlineExtension;
  readonly effectiveBudget: number;
  readonly maxRelays: number;
  consumePendingHandoff(): WorkingStateHandoff | null;
  getRelaysCompleted(): number;
  remainingRelays(): number;
  hasPendingHandoff(): boolean;
  canRelay(): boolean;
}

export function createRelayController(options: RelayControllerOptions = {}): RelayController {
  const enabled = options.enabled ?? isActiveRelayEnabled();
  const modelWindow =
    typeof options.contextWindow === 'number' && Number.isFinite(options.contextWindow) && options.contextWindow > 0
      ? options.contextWindow
      : 200_000;
  const compactionThreshold = Math.max(8_192, modelWindow - compactionReserveTokens(modelWindow));
  const configuredBudget = options.contextBudgetTokens ?? resolveRelayContextBudgetTokens();
  // Ensure 70% relay advisory fires strictly below passive compaction threshold.
  const effectiveBudget = Math.min(compactionThreshold, Math.max(8_192, configuredBudget));
  const maxRelays = options.maxRelays ?? resolveRelayMaxHops();

  let pendingState: WorkingStateHandoff | null = null;
  let relaysCompleted = 0;
  let nudgeCount = 0;
  let turnsInHop = 0;
  let turnBudgetNudged = false;
  let convergenceBudgetNudged = false;

  const isSubmitted = (): boolean => options.submission?.isSubmitted() === true;
  const remainingRelays = (): number => Math.max(0, maxRelays - relaysCompleted);
  const hasPendingHandoff = (): boolean => pendingState !== null;
  const canRelay = (): boolean =>
    enabled && pendingState === null && relaysCompleted < maxRelays && !isSubmitted();

  const defaultFinishHint =
    'No relay is needed (remaining_queue and active_hypotheses are empty). Do NOT terminate or relay — complete your required final deliverable or submission tool calls and end your turn normally.';

  const tool: ToolDefinition = defineTool({
    name: 'save_working_state',
    label: 'Save working state for session relay',
    description:
      'Persist structured, self-contained working state and hand off cleanly to a fresh relay session when context grows large or before starting a new sub-batch.',
    executionMode: 'sequential',
    promptSnippet: 'save_working_state: checkpoint verified evidence and hand off to a fresh relay session',
    promptGuidelines: [
      'Call save_working_state when context approaches ~60-70% (or after receiving [CONTEXT_BUDGET_ADVISORY]) so the next fresh session continues without lossy compaction.',
      'Include exact file:line citations, tested hypotheses, remaining items, and tool-XXX references.',
      'Do NOT call save_working_state when remaining_queue and active_hypotheses are both empty; just conclude cleanly.',
    ],
    parameters: WorkingStateSchema,
    async execute(_toolCallId, params) {
      if (!enabled) {
        return {
          content: [
            {
              type: 'text' as const,
              text: 'Session relay is disabled in this execution. Continue working and finish cleanly in this session.',
            },
          ],
          details: {
            relay: relaysCompleted,
            maxRelays,
            noOpComplete: false,
            relayExhausted: false,
            needsSubmission: false,
            relayDisabled: true,
            alreadySubmitted: false,
            alreadyPending: false,
          },
        };
      }

      if (isSubmitted()) {
        return {
          content: [
            {
              type: 'text' as const,
              text: 'Final submission is already recorded. Do NOT relay — conclude your turn normally now.',
            },
          ],
          details: {
            relay: relaysCompleted,
            maxRelays,
            noOpComplete: true,
            relayExhausted: false,
            needsSubmission: false,
            relayDisabled: false,
            alreadySubmitted: true,
            alreadyPending: false,
          },
        };
      }

      if (pendingState !== null) {
        return {
          content: [
            {
              type: 'text' as const,
              text: 'Working state has already been checkpointed for this hop. End your turn so the relay session can start.',
            },
          ],
          details: {
            relay: relaysCompleted + 1,
            maxRelays,
            noOpComplete: false,
            relayExhausted: false,
            needsSubmission: false,
            relayDisabled: false,
            alreadySubmitted: false,
            alreadyPending: true,
          },
        };
      }

      if (params.remaining_queue.length === 0 && params.active_hypotheses.length === 0) {
        if (options.submission?.required === true) {
          return {
            content: [
              {
                type: 'text' as const,
                text: options.submission.finishHint ?? defaultFinishHint,
              },
            ],
            details: {
              relay: relaysCompleted,
              maxRelays,
              noOpComplete: false,
              relayExhausted: false,
              needsSubmission: true,
              relayDisabled: false,
              alreadySubmitted: false,
              alreadyPending: false,
            },
          };
        }
        return {
          content: [
            {
              type: 'text' as const,
              text: 'No remaining work recorded (remaining_queue and active_hypotheses are empty). Do NOT spin up another relay — conclude your turn normally now.',
            },
          ],
          details: {
            relay: relaysCompleted,
            maxRelays,
            noOpComplete: true,
            relayExhausted: false,
            needsSubmission: false,
            relayDisabled: false,
            alreadySubmitted: false,
            alreadyPending: false,
          },
        };
      }

      if (relaysCompleted >= maxRelays) {
        return {
          content: [
            {
              type: 'text' as const,
              text: `Relay budget exhausted (${relaysCompleted}/${maxRelays}). Do not relay again; finalize all deliverable tools / submission in this session now.`,
            },
          ],
          details: {
            relay: relaysCompleted,
            maxRelays,
            noOpComplete: false,
            relayExhausted: true,
            needsSubmission: false,
            relayDisabled: false,
            alreadySubmitted: false,
            alreadyPending: false,
          },
        };
      }

      pendingState = {
        completed_items: [...params.completed_items],
        active_hypotheses: [...params.active_hypotheses],
        remaining_queue: [...params.remaining_queue],
        verified_facts: [...params.verified_facts],
        do_not_repeat: [...params.do_not_repeat],
        next_step: params.next_step,
      };
      return {
        content: [
          {
            type: 'text' as const,
            text: `Working state saved (relay ${relaysCompleted + 1}/${maxRelays}). Handing off cleanly to fresh relay session.`,
          },
        ],
        details: {
          relay: relaysCompleted + 1,
          maxRelays,
          noOpComplete: false,
          relayExhausted: false,
          needsSubmission: false,
          relayDisabled: false,
          alreadySubmitted: false,
          alreadyPending: false,
        },
        terminate: true,
      };
    },
  });

  const defaultProgressHint =
    'Do NOT repeat unchanged failing probes or sleep loops: pivot immediately to a distinct mechanism backed by source code, or finalize your deliverable / required verdict with exact evidence.';

  const extension: InlineExtension = {
    name: 'shannon-active-relay',
    hidden: true,
    factory(pi) {
      pi.on('turn_end', (event, ctx) => {
        const msg = event.message as { role?: string; stopReason?: string } | undefined;
        if (msg?.role === 'assistant') {
          turnsInHop += 1;
        }
        if (pendingState !== null) {
          options.onPlannedRelayReady?.();
          return undefined;
        }
        if (msg?.role !== 'assistant' || msg.stopReason !== 'toolUse') {
          return undefined;
        }
        if (
          options.softTurnBudget !== undefined &&
          turnsInHop >= Math.max(options.softTurnBudget * 2, options.softTurnBudget + 16) &&
          !convergenceBudgetNudged &&
          !isSubmitted()
        ) {
          convergenceBudgetNudged = true;
          return {
            entries: [
              {
                type: 'custom_message' as const,
                customType: 'shannon_convergence_advisory',
                content:
                  `[CONVERGENCE_BUDGET_ADVISORY] You have spent ${turnsInHop} turns (2x soft budget) on this task group without finalizing. ` +
                  'Stop exploratory retries and repeated failing probes immediately: submit `add_exploit` verdicts (`exploited` with captured proof, or `blocked` with concrete blocker evidence) for all remaining assigned IDs and conclude your turn.',
                display: false,
              },
            ],
            continue: true,
          };
        }
        if (
          options.softTurnBudget !== undefined &&
          turnsInHop >= options.softTurnBudget &&
          !turnBudgetNudged &&
          !isSubmitted()
        ) {
          turnBudgetNudged = true;
          return {
            entries: [
              {
                type: 'custom_message' as const,
                customType: 'shannon_progress_advisory',
                content:
                  `[PROGRESS_BUDGET_ADVISORY] You have spent ${turnsInHop} turns in this session without finalizing. ` +
                  (options.progressAdvisoryHint ?? defaultProgressHint),
                display: false,
              },
            ],
            continue: true,
          };
        }
        if (!canRelay()) return undefined;
        const usage = ctx.getContextUsage();
        const tokens = usage?.tokens;
        if (typeof tokens !== 'number' || !Number.isFinite(tokens) || tokens <= 0) {
          return undefined;
        }
        // Check urgent 70% threshold first so a large single-turn token jump escalates immediately.
        if (nudgeCount < 2 && tokens >= effectiveBudget * 0.7) {
          nudgeCount = 2;
          return {
            entries: [
              {
                type: 'custom_message' as const,
                customType: 'shannon_relay_advisory',
                content:
                  `[CONTEXT_BUDGET_ADVISORY] Context usage (${tokens} tokens) exceeded 70% of active budget (${effectiveBudget}). ` +
                  'Call save_working_state(...) on your very next turn to preserve line-level evidence before auto-compaction.',
                display: false,
              },
            ],
            continue: true,
          };
        }
        if (nudgeCount === 0 && tokens >= effectiveBudget * 0.6) {
          nudgeCount = 1;
          return {
            entries: [
              {
                type: 'custom_message' as const,
                customType: 'shannon_relay_advisory',
                content:
                  `[CONTEXT_BUDGET_ADVISORY] Context usage (${tokens} tokens) reached >=60% of active budget (${effectiveBudget}). ` +
                  'Finish your current atomic step and call save_working_state(...) to hand off cleanly to a fresh relay session.',
                display: false,
              },
            ],
            continue: true,
          };
        }
        return undefined;
      });
    },
  };

  return {
    enabled,
    tool,
    extension,
    effectiveBudget,
    maxRelays,
    canRelay,
    remainingRelays,
    hasPendingHandoff,
    getRelaysCompleted: () => relaysCompleted,
    consumePendingHandoff(): WorkingStateHandoff | null {
      if (pendingState === null) return null;
      const captured = pendingState;
      pendingState = null;
      nudgeCount = 0;
      turnsInHop = 0;
      turnBudgetNudged = false;
      convergenceBudgetNudged = false;
      relaysCompleted += 1;
      return captured;
    },
  };
}

export function buildRelayUserPrompt(
  baseUserPrompt: string,
  relayIndex: number,
  maxRelays: number,
  state: WorkingStateHandoff,
  hostProgressSummary?: string,
): string {
  const payload = {
    ...state,
    ...(hostProgressSummary ? { host_progress_summary: hostProgressSummary } : {}),
  };
  return [
    baseUserPrompt,
    `<WORKING_STATE_HANDOFF relay="${relayIndex}/${maxRelays}">`,
    'You are continuing from an earlier relay session with a fresh context window. Do NOT repeat completed items or dead ends listed below; execute `next_step` directly.',
    JSON.stringify(payload, null, 2),
    '</WORKING_STATE_HANDOFF>',
  ].join('\n');
}
