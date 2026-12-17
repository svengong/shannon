// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * The durable scan state is what a resume reads, and it is validated with exact key sets. Instance
 * identities are deliberately NOT in it: `expected_agents` is a closed list of ROLES, so a run that
 * fanned a class out into five instances must still describe the same expected set as a run that ran
 * it once — otherwise an interrupted fan-out could not resume into a single-instance run, and a
 * resumed single-instance run could not resume into a fan-out.
 *
 * The per-instance detail lives in session.json (`metrics.lane_instances`), which is not
 * schema-validated, so adding it cannot invalidate an existing workspace.
 */

import assert from 'node:assert/strict';
import { registerHooks } from 'node:module';
import { test } from 'node:test';

// The worker compiles with `.js` specifiers; these sources are run directly, so map them back to the
// TypeScript files beside them. Only for TypeScript parents, so a dependency's own `./x.js` is left
// alone.
registerHooks({
  resolve(specifier, context, next) {
    const fromTypeScript = (context.parentURL ?? '').endsWith('.ts');
    if (fromTypeScript && specifier.endsWith('.js') && (specifier.startsWith('./') || specifier.startsWith('../'))) {
      try {
        return next(`${specifier.slice(0, -3)}.ts`, context);
      } catch (error) {
        if (error?.code !== 'ERR_MODULE_NOT_FOUND') throw error;
      }
    }
    return next(specifier, context);
  },
});

const {
  DURABLE_SCAN_STATE_SCHEMA_VERSION,
  createInitialDurableScanState,
  initialExpectedAgents,
  isDurableScanState,
  recordMiscellaneousOutcome,
} = await import('../apps/worker/src/types/run-state.ts');
const { laneInstance, laneInstanceKey } = await import('../apps/worker/src/types/lane-instance.ts');

test('the durable expected-agent set is roles only, whatever the instance count is', () => {
  const exploit = initialExpectedAgents(true);
  const analyze = initialExpectedAgents(false);

  assert.ok(exploit.every((agent) => !agent.includes('-instance-')));
  assert.ok(analyze.every((agent) => !agent.includes('-instance-')));
  // Exploit adds the five class exploit roles on top of the analysis set.
  assert.equal(exploit.length, analyze.length + 5);
});

test('a durable state is valid for both a sharded and an unsharded run of the same scope', () => {
  // The SAME durable state must be accepted no matter how many instances the lane chose, because the
  // choice is a concurrency decision and resuming must not depend on repeating it. Nothing about the
  // fan-out reaches this record, so there is exactly one state to compare against.
  const state = createInitialDurableScanState(true);
  assert.ok(isDurableScanState(state));

  const restored = JSON.parse(JSON.stringify(state));
  assert.deepEqual(restored.expected_agents, initialExpectedAgents(true));
  assert.ok(isDurableScanState(restored));

  // The analysis-only scope differs only by the exploit roles, again independent of instance count.
  assert.ok(isDurableScanState(createInitialDurableScanState(false)));
});

test('instance keys are distinct from agent roles, so neither can be mistaken for the other', () => {
  const roles = new Set(initialExpectedAgents(true));
  for (const vulnClass of ['injection', 'xss', 'auth', 'authz', 'ssrf', 'miscellaneous']) {
    for (const index of [1, 2, 5]) {
      const key = laneInstanceKey(laneInstance(vulnClass, index));
      assert.equal(roles.has(key), false, `${key} must not be an expected agent`);
      assert.match(key, /-instance-[1-9][0-9]*$/);
    }
  }
});

test('a durable state rejecting an instance key proves resume cannot depend on one', () => {
  const state = createInitialDurableScanState(true);
  // Rejected today BY DESIGN: `expected_agents` is the closed role list. If this ever starts passing,
  // the resume path has begun depending on instance identity and the invariants above no longer hold.
  const corrupted = { ...state, expected_agents: [...state.expected_agents, 'injection-instance-1'] };
  assert.equal(isDurableScanState(corrupted), false);
});

test('the miscellaneous outcome is recorded once, independent of how many instances ran', () => {
  // Admission and completion are pure transitions: each returns the next state, so the caller has to
  // keep what it returns. A fan-out runs the class's instances concurrently but still records exactly
  // this one pair of outcomes, keyed by class rather than by instance.
  const admitted = recordMiscellaneousOutcome(createInitialDurableScanState(true), 'expected');
  assert.equal(admitted.miscellaneous_outcome, 'expected');
  assert.deepEqual(admitted.expected_agents, [...initialExpectedAgents(true), 'miscellaneous-exploit']);

  const settled = recordMiscellaneousOutcome(admitted, 'completed');
  assert.equal(settled.miscellaneous_outcome, 'completed');
  // Completing the class adds no agent and drops none, so the expected set a resume checks is the one
  // admission already wrote — the count of instances that produced the result never enters it.
  assert.deepEqual(settled.expected_agents, admitted.expected_agents);

  // Re-recording the outcome already stored is the same fact twice rather than a conflict: a retried
  // promotion must not fail the run, which is what lets the merge commit and the terminal write land
  // in either order.
  assert.deepEqual(recordMiscellaneousOutcome(settled, 'completed'), settled);
  // A sideways move is still a conflict, so "idempotent" never widens into "any order is fine".
  assert.throws(
    () => recordMiscellaneousOutcome(settled, 'expected'),
    (error) => error.checkCode === 'miscellaneous-outcome-transition-conflict',
  );
  assert.equal(DURABLE_SCAN_STATE_SCHEMA_VERSION, 1);
});
