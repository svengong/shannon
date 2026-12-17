// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { registerHooks } from 'node:module';
import { test } from 'node:test';
import ts from 'typescript';

// Load the CLI TypeScript sources directly; no build step and no Docker/Temporal dependency.
const base = new URL('../apps/cli/src/', import.meta.url).href;
const hooks = registerHooks({
  resolve(spec, ctx, next) {
    if (ctx.parentURL?.startsWith(base) && spec.startsWith('.') && spec.endsWith('.js')) {
      return next(`${spec.slice(0, -3)}.ts`, ctx);
    }
    return next(spec, ctx);
  },
  load(url, ctx, next) {
    if (!url.startsWith(base) || !url.endsWith('.ts')) return next(url, ctx);
    const code = ts.transpileModule(readFileSync(new URL(url), 'utf8'), {
      compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
    }).outputText;
    return { shortCircuit: true, format: 'module', source: code };
  },
});
const { startWorkerSupervisor, classifyDockerInspect } = await import(base + 'worker-supervisor.ts');
hooks.deregister();

/** A supervisor with a manual clock and no timers, so ticks are deterministic. */
function harness(overrides = {}) {
  const log = [];
  const state = { probe: 'running', workflowOpen: true, restartSucceeds: true, restarts: 0 };
  let clock = 1_000_000;
  const supervisor = startWorkerSupervisor(
    {
      probeWorker: () => state.probe,
      isWorkflowOpen: () => state.workflowOpen,
      restartWorker: () => {
        state.restarts += 1;
        if (state.restartSucceeds) state.probe = 'running';
        return state.restartSucceeds;
      },
      log: (message, level) => log.push({ message, level: level ?? 'info' }),
      ...overrides.deps,
    },
    {
      graceMs: 20_000,
      maxRestarts: 3,
      now: () => clock,
      setIntervalFn: () => ({ unref() {} }),
      clearIntervalFn: () => {},
      ...overrides.options,
    },
  );
  return {
    supervisor,
    log,
    state,
    advance(ms) {
      clock += ms;
    },
  };
}

test('supervisor ignores a healthy worker and an unreadable probe', async () => {
  const { supervisor, state } = harness();
  await supervisor.tick();
  assert.equal(state.restarts, 0);

  state.probe = 'unknown';
  await supervisor.tick();
  assert.equal(state.restarts, 0, 'an unreadable probe is not proof the worker is gone');

  assert.deepEqual(supervisor.stats(), { restarts: 0, failures: 0, attempts: 0, stopped: false });
});

test('supervisor waits out the startup grace before recovering', async () => {
  const { supervisor, state, advance } = harness();
  state.probe = 'stopped';

  await supervisor.tick();
  assert.equal(state.restarts, 0, 'grace period must not be pre-empted');

  advance(20_001);
  await supervisor.tick();
  assert.equal(state.restarts, 1);
  assert.equal(state.probe, 'running');
  assert.deepEqual(supervisor.stats(), { restarts: 1, failures: 0, attempts: 1, stopped: false });
});

test('supervisor stops instead of resurrecting a finished scan', async () => {
  const { supervisor, state, advance, log } = harness();
  state.probe = 'gone';
  state.workflowOpen = false;

  advance(60_000);
  await supervisor.tick();

  assert.equal(state.restarts, 0);
  assert.equal(supervisor.stats().stopped, true);
  assert.equal(supervisor.stats().reason, 'workflow-closed');
  assert.ok(log.some((entry) => /no longer running/.test(entry.message)));
});

test('supervisor bounds restarts and reports exhausted budget', async () => {
  const { supervisor, state, advance, log } = harness({ options: { maxRestarts: 2 } });
  state.restartSucceeds = false;
  state.probe = 'stopped';

  advance(60_000);
  await supervisor.tick();
  await supervisor.tick();
  assert.equal(state.restarts, 2);
  assert.equal(supervisor.stats().stopped, false);

  await supervisor.tick();
  assert.equal(state.restarts, 2, 'no restart attempt beyond the budget');
  assert.equal(supervisor.stats().stopped, true);
  assert.equal(supervisor.stats().reason, 'restart-budget-exhausted');
  assert.ok(log.some((entry) => entry.level === 'error' && /budget exhausted/.test(entry.message)));
});

test('a failed recovery is counted and retried on the next pass', async () => {
  const { supervisor, state, advance } = harness();
  state.restartSucceeds = false;
  state.probe = 'stopped';

  advance(60_000);
  await supervisor.tick();
  assert.equal(supervisor.stats().failures, 1);
  assert.equal(supervisor.stats().restarts, 0);

  state.restartSucceeds = true;
  await supervisor.tick();
  assert.equal(supervisor.stats().restarts, 1);
  assert.equal(supervisor.stats().failures, 1);
});

test('supervisor reports probe errors without stopping supervision', async () => {
  const { supervisor, advance } = harness({
    deps: {
      probeWorker: () => {
        throw new Error('docker socket unavailable');
      },
    },
  });
  advance(60_000);
  await supervisor.tick();
  assert.equal(supervisor.stats().failures, 1);
  assert.equal(supervisor.stats().stopped, false);
});

test('docker inspect output maps onto probe states', () => {
  assert.equal(classifyDockerInspect(0, 'true\n'), 'running');
  assert.equal(classifyDockerInspect(0, 'false\n'), 'stopped');
  assert.equal(classifyDockerInspect(0, 'weird'), 'unknown');
  assert.equal(classifyDockerInspect(1, ''), 'gone');
});

test('recovery re-attaches in poll-only mode instead of starting or resuming a workflow', () => {
  // The container entrypoint decides resume-vs-attach from these two pieces of wiring. A `docker
  // start` (no attach env) resumes, and a resume terminates the very execution being recovered.
  const dockerSource = readFileSync(new URL('../apps/cli/src/docker.ts', import.meta.url), 'utf8');
  assert.match(dockerSource, /attachExisting\?: boolean/);
  assert.match(dockerSource, /SHANNON_WORKER_ATTACH=1/);

  const workerSource = readFileSync(new URL('../apps/worker/src/temporal/worker.ts', import.meta.url), 'utf8');
  assert.match(workerSource, /WORKER_ATTACH_ENV = 'SHANNON_WORKER_ATTACH'/);
  assert.match(workerSource, /attachToRunningScan\(client, connection, args\)/);
  // Attach mode must never reach the workflow lifecycle calls that supersede a live run.
  const attachBody = workerSource.slice(
    workerSource.indexOf('async function attachToRunningScan'),
    workerSource.indexOf('async function startScan'),
  );
  assert.ok(!attachBody.includes('workflow.start('), 'attach mode must not start a workflow');
  assert.ok(!attachBody.includes('terminateExistingWorkflows'), 'attach mode must not terminate runs');

  const startSource = readFileSync(new URL('../apps/cli/src/commands/start.ts', import.meta.url), 'utf8');
  assert.match(startSource, /attachExisting: true/);
  assert.ok(!startSource.includes("['start', containerName]"), 'supervisor must not plain-start the container');
});
