// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * Lane-instance identity.
 *
 * Every other place in the pipeline identifies work by ROLE: `injection-exploit` is both the
 * instruction to load and the name of the single thing that runs it. That equivalence — one role,
 * one instance — is what made class-internal concurrency unsafe: two sessions of the same role
 * share one artifact path, one browser session and one resume key, and no amount of per-activity
 * suffixing fixes it because the suffix has no owner.
 *
 * This module gives that suffix an owner. A `LaneInstance` is the (class, index) pair, and every
 * per-instance name — resume key, log slug, browser session — is DERIVED from it here rather than
 * spelled at each call site. The names are deliberately distinct from `AgentName`s: a role name
 * names the instruction set, an instance key names one execution of it, and nothing downstream may
 * confuse the two.
 *
 * Kept import-free (type-only imports excepted) so `node --test` type stripping can load it
 * directly; see the note in services/lane-workspace.ts for why `.js` value imports are avoided in
 * modules under test.
 */

import type { AgentName } from './agents.js';
import type { ReconciliationClass } from './reconciliation.js';

/**
 * The classes a lane instance can belong to, mirroring `ALL_RECONCILIATION_CLASSES`.
 *
 * Duplicated rather than imported because a value import of `./reconciliation.js` cannot be
 * resolved by `node --test` type stripping. The two assertions below make drift a compile error in
 * both directions, so the duplication cannot silently go stale.
 */
export const LANE_INSTANCE_CLASSES = [
  'injection',
  'xss',
  'auth',
  'authz',
  'ssrf',
  'miscellaneous',
] as const satisfies readonly ReconciliationClass[];

/** Compile error if `ReconciliationClass` gains a member this list does not carry. */
export type LaneInstanceClassesCoverReconciliation =
  Exclude<ReconciliationClass, (typeof LANE_INSTANCE_CLASSES)[number]> extends never ? true : never;

/** One execution of a class's exploit stage. `index` is 1-based, matching operator-facing counts. */
export interface LaneInstance {
  readonly vulnClass: ReconciliationClass;
  readonly index: number;
}

/**
 * The stable key for one instance: `<class>-instance-<n>`.
 *
 * Slug-safe on purpose (`^[a-z0-9][a-z0-9-]{0,63}$`, the shape `audit/actor-projection` accepts for
 * a per-agent log file), unique against every `AgentName`, and readable in a log directory listing.
 */
export type LaneInstanceKey = `${ReconciliationClass}-instance-${number}`;

const LANE_INSTANCE_KEY_PATTERN = /^(injection|xss|auth|authz|ssrf|miscellaneous)-instance-([1-9][0-9]*)$/;

/** Class name as it appears in the browser-session label, where `miscellaneous` is shortened. */
const PLAYWRIGHT_CLASS_LABELS: Readonly<Record<ReconciliationClass, string>> = Object.freeze({
  injection: 'injection',
  xss: 'xss',
  auth: 'auth',
  authz: 'authz',
  ssrf: 'ssrf',
  miscellaneous: 'misc',
});

function isReconciliationClass(value: string): value is ReconciliationClass {
  return (LANE_INSTANCE_CLASSES as readonly string[]).includes(value);
}

/**
 * Build an instance identity, rejecting an index that cannot name one.
 *
 * The upper bound is NOT enforced here: it is a configuration limit (`LANE_INSTANCE_LIMIT`,
 * parsed from `SHANNON_LANE_INSTANCES`), and an identity module that silently disagreed with the
 * parser would be a second source of truth for the same number.
 */
export function laneInstance(vulnClass: ReconciliationClass, index: number): LaneInstance {
  if (!Number.isInteger(index) || index < 1) {
    throw new RangeError(`Lane instance index must be a whole number from 1, got ${String(index)}`);
  }
  return { vulnClass, index };
}

/**
 * The instance identities 1..count of one class, in order.
 *
 * Recovery promotes exactly the instances a published receipt names, so this is the only place that
 * turns a recorded shard count back into identities — the same way `runExploitLaneInstances` turns a
 * plan into them. Keeping it here means the two paths cannot disagree about what `shardCount: 3`
 * means.
 */
export function laneInstancesFor(vulnClass: ReconciliationClass, count: number): LaneInstance[] {
  if (!Number.isInteger(count) || count < 1) {
    throw new RangeError(`Lane instance count must be a whole number from 1, got ${String(count)}`);
  }
  return Array.from({ length: count }, (_, index) => laneInstance(vulnClass, index + 1));
}

export function laneInstanceKey(instance: LaneInstance): LaneInstanceKey {
  return `${instance.vulnClass}-instance-${instance.index}`;
}

export function isLaneInstanceKey(value: string): value is LaneInstanceKey {
  return LANE_INSTANCE_KEY_PATTERN.test(value);
}

/** Recover an identity from its key, or `undefined` when the string names no instance. */
export function parseLaneInstanceKey(key: string): LaneInstance | undefined {
  const match = LANE_INSTANCE_KEY_PATTERN.exec(key);
  if (!match) return undefined;
  const vulnClass = match[1];
  const index = match[2];
  if (vulnClass === undefined || index === undefined || !isReconciliationClass(vulnClass)) return undefined;
  return { vulnClass, index: Number(index) };
}

/**
 * The Playwright session one instance owns.
 *
 * Derived here, not passed in, so an instance cannot be handed a sibling's browser profile by a
 * typo at a call site. `misc` mirrors `PLAYWRIGHT_SESSION_MAPPING`'s existing abbreviation.
 */
export function playwrightSessionFor(instance: LaneInstance): string {
  return `agent-${PLAYWRIGHT_CLASS_LABELS[instance.vulnClass]}-${instance.index}`;
}

/**
 * The per-agent log slug for one instance.
 *
 * Equal to the instance key: `audit` accepts any label matching the slug pattern, so instance logs
 * land in their own files beside the role-level ones instead of being multiplexed into them.
 */
export function laneInstanceLogSlug(instance: LaneInstance): string {
  return laneInstanceKey(instance);
}

/**
 * The exploit role an instance runs.
 *
 * This is the one place the two identities are related explicitly: the role says which instructions
 * to load and which class-level artifact to publish; the instance says which execution did it. Both
 * are needed downstream — audit renders the pair, the resume state only ever stores the role — so
 * the mapping lives here rather than being respelled as a template literal at each call site.
 */
export function exploitAgentNameFor(instance: LaneInstance): AgentName {
  return `${instance.vulnClass}-exploit`;
}

/**
 * The scratch collector file one instance writes its own results to.
 *
 * Named after the instance, not the class: it is that execution's private output, and the class's
 * canonical `<class>_exploit_collector.json` is produced later by the merge. Spelling the class name
 * plus a shard ordinal here is what previously put two executables' outputs into one namespace.
 */
export function laneInstanceCollectorName(instance: LaneInstance): string {
  return `${laneInstanceKey(instance)}_exploit_collector.json`;
}

/** The queue file one instance is assigned, named after the instance for the same reason. */
export function laneInstanceQueueName(instance: LaneInstance): string {
  return `${laneInstanceKey(instance)}_exploitation_queue.json`;
}
