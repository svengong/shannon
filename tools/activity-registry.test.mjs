// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * Every activity a workflow schedules must be registered on the worker that runs it.
 *
 * Temporal does not check this at worker start: an activity name that no worker advertises is only
 * discovered when a workflow reaches the call, and it arrives as a NotFoundError in the middle of a
 * scan. Two lane activities were scheduled for months while missing from the registry — one of them
 * (`cleanupLaneWorkspace`) on the DEFAULT path, so every single-instance scan would have failed
 * after the class phase. Neither a type check nor an activity test can see that: the proxy is typed
 * from `typeof activities`, and the missing entry is on the worker side.
 *
 * The workflow sources are read as text rather than imported because importing them needs a
 * Temporal runtime; the registry files are read the same way and for the same reason. Both sides of
 * the comparison are therefore the shipped strings, which is what Temporal dispatches on.
 */

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';

const WORKER_ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'apps', 'worker', 'src');

function read(relativePath) {
  return readFileSync(path.join(WORKER_ROOT, relativePath), 'utf8');
}

/** Names inside a `const X = Object.freeze([ 'a', 'b' ] as const)` style list. */
function frozenNameList(source, identifier) {
  const start = source.indexOf(`export const ${identifier} = Object.freeze([`);
  assert.notEqual(start, -1, `${identifier} not found`);
  const end = source.indexOf(']', start);
  assert.notEqual(end, -1, `${identifier} has no closing bracket`);
  const block = source.slice(start, end);
  return [...block.matchAll(/'([A-Za-z_][A-Za-z0-9_]*)'/g)].map((match) => match[1]);
}

/** Keys of `export const pentestActivities = Object.freeze({ a, b })`. */
function frozenObjectKeys(source, identifier) {
  const start = source.indexOf(`export const ${identifier} = Object.freeze({`);
  assert.notEqual(start, -1, `${identifier} not found`);
  const end = source.indexOf('})', start);
  assert.notEqual(end, -1, `${identifier} has no closing brace`);
  const block = source.slice(start, end);
  return [...block.matchAll(/^\s{2}([A-Za-z_][A-Za-z0-9_]*),$/gm)].map((match) => match[1]);
}

/**
 * Activity names the workflows dispatch through a proxied namespace.
 *
 * `namespaces` are the identifiers `proxyActivities()` is bound to; `reconciliationActs(...)` is a
 * factory whose first argument is the activity name, so it is matched separately.
 */
function scheduledActivityNames(source) {
  const namespaces = [
    'a',
    'acts',
    'agentActs',
    'testActs',
    'preflightActs',
    'authValidationActs',
    'deterministicActs',
    'finalReportActs',
    'surfaceReportActs',
    'seedMiscellaneousActs',
  ];
  const scheduled = new Set();
  const callPattern = new RegExp(`\\b(?:${namespaces.join('|')})\\.([A-Za-z_][A-Za-z0-9_]*)\\(`, 'g');
  for (const match of source.matchAll(callPattern)) scheduled.add(match[1]);
  for (const match of source.matchAll(/reconciliationActs\(\s*'([A-Za-z0-9_]+)'/g)) scheduled.add(match[1]);
  return [...scheduled].sort();
}

test('every activity the pentest workflow schedules is in the production registry', () => {
  const workerSource = read('temporal/worker.ts');
  const registry = new Set([
    ...frozenNameList(workerSource, 'PENTEST_ACTIVITY_NAMES'),
    ...frozenNameList(read('ai/sast/capella/temporal/activity-types.ts'), 'CAPELLA_ACTIVITY_NAMES'),
    ...frozenNameList(read('temporal/reconcile-activity-types.ts'), 'RECONCILIATION_ACTIVITY_NAMES'),
  ]);

  const scheduled = scheduledActivityNames(read('temporal/workflows.ts'));
  assert.ok(scheduled.length > 20, `expected the workflow to schedule many activities, saw ${scheduled.length}`);
  const unregistered = scheduled.filter((name) => !registry.has(name));
  assert.deepEqual(
    unregistered,
    [],
    `workflow schedules activities no worker registers: ${unregistered.join(', ')}`,
  );
});

test('the frozen name list and the registered object describe the same activities', () => {
  const workerSource = read('temporal/worker.ts');
  const names = frozenNameList(workerSource, 'PENTEST_ACTIVITY_NAMES');
  const keys = frozenObjectKeys(workerSource, 'pentestActivities');
  assert.deepEqual([...names].sort(), [...keys].sort());
});

test('the lane activities stay registered, on the sharded and the default path alike', () => {
  const workerSource = read('temporal/worker.ts');
  const names = new Set(frozenNameList(workerSource, 'PENTEST_ACTIVITY_NAMES'));
  const keys = new Set(frozenObjectKeys(workerSource, 'pentestActivities'));
  for (const name of ['runExploitLaneInstances', 'cleanupLaneWorkspace']) {
    assert.ok(names.has(name), `${name} missing from PENTEST_ACTIVITY_NAMES`);
    assert.ok(keys.has(name), `${name} missing from pentestActivities`);
  }
});

test('CLI pipeline progress mirror recognizes sharded lane and cleanup operations', () => {
  const cliPipeline = readFileSync(path.join(WORKER_ROOT, '..', '..', 'cli', 'src', 'scan', 'pipeline.ts'), 'utf8');
  for (const name of ['runExploitLaneInstances', 'cleanupLaneWorkspace']) {
    assert.match(cliPipeline, new RegExp(`\\b${name}\\b`), `${name} missing from CLI OPERATION_ACTIVITY_PROGRESS`);
  }
});
