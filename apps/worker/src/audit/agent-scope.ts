// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * The audit identity of one agent execution: the ROLE that runs, plus the lane instance running it.
 *
 * Audit used to receive a bare `AgentName`, which conflated the two. An unsharded run happens to
 * have exactly one execution per role, so the conflation was invisible; a sharded lane has several,
 * and every one of them wrote the same per-agent log file and the same `[role]` prefix. Rather than
 * append an optional suffix at each call site — which is what made the earlier per-activity
 * patching fragile — the pair travels as one value, and the rendered label, the log slug and the
 * resume key are all derived from it in one place.
 *
 * Only the role reaches durable state: `session.json` keys agents by role so an existing workspace
 * stays resumable, and the per-instance detail lives in the metrics tracker's own instance rows.
 */

import { isLaneInstanceKey, type LaneInstance, laneInstanceKey } from '../types/lane-instance.js';
import { isLoggableAgentName, type LoggableAgentName } from './safe-fields.js';

/** One agent execution's audit identity. `instance` is absent for every unsharded agent. */
export interface AgentScope {
  readonly role: LoggableAgentName;
  readonly instance?: LaneInstance;
}

/** The scope of a role's single execution — the shape every pre-sharding caller used. */
export function roleScope(role: LoggableAgentName): AgentScope {
  return { role };
}

/** The scope of one lane instance running a role. */
export function instanceScope(role: LoggableAgentName, instance: LaneInstance): AgentScope {
  return { role, instance };
}

/**
 * Accept either shape at a call site and normalize to a scope.
 *
 * Every pre-sharding caller passes a bare role and means "the one execution of it"; only a sharded
 * lane has a second thing to say. Allowing both keeps that distinction additive — no existing call
 * site had to change to gain instance support, and a call site that forgets the instance still
 * produces the correct role-level label rather than failing.
 */
export function toAgentScope(value: AgentScope | LoggableAgentName): AgentScope {
  return typeof value === 'string' ? { role: value } : value;
}

/**
 * The rendered actor label: the role alone, or `role#<n>` for one of several concurrent instances.
 *
 * The `#N` form matches the ordinal convention `safeIdentityLabel` already accepts (Capella sessions
 * use it), so a reader can tell two concurrent executions apart without the label growing into a
 * new name space.
 */
export function agentScopeLabel(scope: AgentScope): string {
  return scope.instance === undefined ? scope.role : `${scope.role}#${scope.instance.index}`;
}

/**
 * The per-agent log file stem, or `undefined` when the scope cannot name a safe file.
 *
 * An instance gets its OWN file (`<class>-instance-<n>.log`): two concurrent executions sharing one
 * file interleave their lines, which is exactly the loss of identity this type exists to prevent.
 */
export function agentScopeSlug(scope: AgentScope): string | undefined {
  if (scope.instance !== undefined) {
    const key = laneInstanceKey(scope.instance);
    return isLaneInstanceKey(key) ? key : undefined;
  }
  return isLoggableAgentName(scope.role) ? scope.role : undefined;
}
