// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * Drives the REAL `pentestPipeline` workflow with simulated activities.
 *
 * The failure this guards against is invisible to a type check and to any single activity's test:
 * the workflow asked the worker to schedule an activity nobody registered, and every default
 * single-instance scan would have stopped between the class phase and the report phase. So the
 * assertion is about sequencing — the class phase ends, the report phase begins — executed against
 * the shipped workflow source with the activity boundary mocked.
 */

import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { registerHooks } from 'node:module';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const STUB_URL = pathToFileURL(path.join(HERE, 'temporal-workflow-stub.mjs')).href;

registerHooks({
  resolve(specifier, context, next) {
    if (specifier === '@temporalio/workflow') return { url: STUB_URL, shortCircuit: true };
    const fromTypeScript = (context.parentURL ?? '').endsWith('.ts');
    if (
      fromTypeScript &&
      specifier.endsWith('.js') &&
      (specifier.startsWith('./') || specifier.startsWith('../'))
    ) {
      try {
        return next(`${specifier.slice(0, -3)}.ts`, context);
      } catch (error) {
        if (error?.code !== 'ERR_MODULE_NOT_FOUND') throw error;
      }
    }
    return next(specifier, context);
  },
});

const sim = await import('./temporal-workflow-stub.mjs');
const { pentestPipeline } = await import('../apps/worker/src/temporal/workflows.ts');

const VULN_CLASSES = ['injection', 'xss', 'auth', 'authz', 'ssrf'];
const AGENT_ROLES = [
  'pre-recon',
  'recon',
  'injection-vuln',
  'xss-vuln',
  'auth-vuln',
  'ssrf-vuln',
  'authz-vuln',
  'injection-exploit',
  'xss-exploit',
  'auth-exploit',
  'ssrf-exploit',
  'authz-exploit',
  'miscellaneous-exploit',
  'report',
];

function agentMetrics() {
  return {
    durationMs: 1,
    inputTokens: 0,
    outputTokens: 0,
    cacheReadTokens: 0,
    cacheWriteTokens: 0,
    costUsd: 0,
    numTurns: 1,
    checkpoint: 'checkpoint-sha',
  };
}

function stageMetrics() {
  return { inputTokens: 0, outputTokens: 0, costUsd: 0, modelCalls: 1 };
}

/** The activity responses a default (single-instance, no agentic SAST) run needs. */
function defaultResponses() {
  return {
    initializeDurableScanState: () => ({
      expectedAgents: [...AGENT_ROLES],
      participatingClasses: [...VULN_CLASSES],
    }),
    runPreflightValidation: () => undefined,
    runCyberAccessVerification: () => ({ gated: true }),
    syncPlaywrightStealthConfig: () => undefined,
    runAuthenticationValidation: () => null,
    initDeliverableGit: () => undefined,
    syncCodePathDenyRules: () => undefined,
    logPhaseTransition: () => undefined,
    saveCheckpoint: () => undefined,
    logWorkflowComplete: () => undefined,
    runPreReconAgent: () => agentMetrics(),
    runReconAgent: () => agentMetrics(),
    runInjectionVulnAgent: () => agentMetrics(),
    runXssVulnAgent: () => agentMetrics(),
    runAuthVulnAgent: () => agentMetrics(),
    runAuthzVulnAgent: () => agentMetrics(),
    runSsrfVulnAgent: () => agentMetrics(),
    prepareClassReconciliation: () => ({ outcome: 'published', ref: 'prepared-ref' }),
    enrichClassSastObservations: () => ({ ref: 'enriched-ref', metrics: stageMetrics() }),
    formClassExploitTasks: () => ({ ref: 'formed-ref', metrics: stageMetrics() }),
    materializeClassExploitTasks: () => ({ ref: 'materialized-ref' }),
    publishClassReconciliationOss: () => undefined,
    checkExploitationQueue: () => ({ shouldExploit: true, vulnerabilityCount: 2 }),
    runInjectionExploitAgent: () => agentMetrics(),
    runXssExploitAgent: () => agentMetrics(),
    runAuthExploitAgent: () => agentMetrics(),
    runAuthzExploitAgent: () => agentMetrics(),
    runSsrfExploitAgent: () => agentMetrics(),
    runMiscellaneousExploitAgent: () => agentMetrics(),
    seedEmptyProducerQueue: () => undefined,
    persistMiscellaneousOutcome: () => undefined,
    renumberClassFindings: () => undefined,
    initializeReportProgress: () => ({ stage: 'pending', renumber_failed_classes: [], partial_reasons: [] }),
    assembleReportActivity: () => ({ failedClasses: [] }),
    runReportAgent: () => agentMetrics(),
    compactReportFindings: () => ({ checkpoint: 'compacted-sha' }),
    persistCanonicalReportProgress: () => ({
      stage: 'draft',
      canonical_checkpoint: 'canonical-sha',
      renumber_failed_classes: [],
      partial_reasons: [],
    }),
    finalizeReportOutputs: () => ({
      checkpoint: 'final-sha',
      manifestSha256: 'manifest-sha',
      sarifDisposition: 'included',
      pdfProvenance: { kind: 'rendered' },
      warningCount: 0,
    }),
    persistFinalizedReportProgress: () => ({
      stage: 'finalized',
      renumber_failed_classes: [],
      partial_reasons: [],
    }),
    surfaceReportOutputs: () => ({ warningCount: 0 }),
    runExploitLaneInstances: () => [
      agentMetrics(),
      agentMetrics(),
    ],
    cleanupLaneWorkspace: () => true,
  };
}

function indexOfLast(calls, name) {
  return calls.lastIndexOf(name);
}

test('a default single-instance run reaches the report phase without asking for lane cleanup', async () => {
  sim.resetSimulation(defaultResponses());
  const state = await pentestPipeline({
    webUrl: 'https://example.test',
    repoPath: '/simulated/repo',
  });
  const calls = sim.recordedCalls();

  // The class phase ran in full: every vuln agent, the exploitation decision, the exploit agents.
  for (const name of ['runInjectionVulnAgent', 'runSsrfVulnAgent', 'checkExploitationQueue']) {
    assert.ok(calls.includes(name), `class phase never called ${name}`);
  }
  assert.ok(
    indexOfLast(calls, 'checkExploitationQueue') > indexOfLast(calls, 'runInjectionVulnAgent'),
    'the exploitation decision must follow the vulnerability analysis',
  );

  // ... and the workflow moved on into reporting rather than stopping at the class boundary.
  const lastClassWork = Math.max(...calls.map((name, index) => (/VulnAgent|ExploitAgent|checkExploitationQueue/.test(name) ? index : -1)));
  assert.ok(lastClassWork >= 0, 'the class phase never ran');
  assert.ok(
    indexOfLast(calls, 'initializeReportProgress') > lastClassWork,
    'the report phase never started after the class phase',
  );

  // A default run never creates the lane-private tree, so it must never schedule its cleanup either:
  // that call is what once made every single-instance scan fail once a worker had no such activity.
  assert.equal(calls.includes('cleanupLaneWorkspace'), false, 'a default run must not clean up a tree it never made');
  assert.equal(calls.includes('runExploitLaneInstances'), false, 'a default run must not use the sharded entry point');
  assert.equal(state.status, 'completed');
});

test('a sharded run schedules the instance activity and cleans the tree only after the class phase', async () => {
  sim.resetSimulation(defaultResponses());
  const state = await pentestPipeline({
    webUrl: 'https://example.test',
    repoPath: '/simulated/repo',
    laneInstances: 2,
  });
  const calls = sim.recordedCalls();

  const instanceCall = indexOfLast(calls, 'runExploitLaneInstances');
  const cleanupCall = indexOfLast(calls, 'cleanupLaneWorkspace');
  assert.ok(instanceCall >= 0, 'a sharded run must use the instance activity');
  assert.ok(cleanupCall >= 0, 'a sharded run must reclaim its private tree');
  assert.ok(cleanupCall > instanceCall, 'cleanup must follow the last instance call');
  assert.ok(
    indexOfLast(calls, 'initializeReportProgress') > cleanupCall,
    'the report phase must follow the cleanup, not be skipped by it',
  );
  assert.equal(state.status, 'completed');
});

test('a run with one failed class keeps the lane tree and still produces its partial report', async () => {
  const responses = defaultResponses();
  responses.runAuthVulnAgent = () => {
    throw new Error('simulated class failure');
  };
  sim.resetSimulation(responses);
  const state = await pentestPipeline({
    webUrl: 'https://example.test',
    repoPath: '/simulated/repo',
    laneInstances: 2,
  });
  const calls = sim.recordedCalls();

  // The failed class is recorded as a partial reason instead of aborting the scan, and its private
  // inputs are what a human debugging it needs: the tree must survive the run.
  assert.equal(calls.includes('cleanupLaneWorkspace'), false, 'a partial run must keep the failed class private tree');
  assert.ok(
    indexOfLast(calls, 'initializeReportProgress') > indexOfLast(calls, 'runInjectionVulnAgent'),
    'a partial run must still reach the report phase',
  );
  assert.equal(state.status, 'partial');
  assert.deepEqual(
    state.failedPipelines.map((failure) => failure.vulnType),
    ['auth'],
  );
});

test('miscellaneous failing after reconciliation keeps the lane tree and produces a partial report', async () => {
  // P1 regression: miscellaneous reconciliation succeeds (so failedReconciliations is empty) and
  // the 5 fixed classes succeed (so failedPipelines is empty), then a post-reconciliation activity
  // (`runExploitLaneInstances` for miscellaneous) throws. The failure only enters `partialReasons`
  // (`class_pipeline_failed`), yet cleanup MUST NOT wipe the lane-private tree.
  const responses = defaultResponses();
  responses.persistMiscellaneousOutcome = (_input, outcome) => ({
    expectedAgents: [...AGENT_ROLES],
    participatingClasses: [...VULN_CLASSES, 'miscellaneous'],
    miscellaneousOutcome: outcome,
  });
  responses.runExploitLaneInstances = (_input, agentName) => {
    if (agentName === 'miscellaneous-exploit') {
      throw new Error('simulated miscellaneous exploit failure after reconciliation');
    }
    return [agentMetrics(), agentMetrics()];
  };
  sim.resetSimulation(responses);
  const state = await pentestPipeline({
    webUrl: 'https://example.test',
    repoPath: '/simulated/repo',
    laneInstances: 2,
    sastSarif: { path: '/simulated/sast.sarif', sha256: 'a'.repeat(64) },
  });
  const calls = sim.recordedCalls();

  assert.equal(state.status, 'partial');
  assert.equal(state.failedPipelines.length, 0);
  assert.equal(state.failedReconciliations.length, 0);
  assert.ok(
    state.partialReasons.some(
      (reason) => reason.code === 'class_pipeline_failed' && reason.vulnerabilityClass === 'miscellaneous',
    ),
    'miscellaneous post-reconciliation failure must be recorded in partialReasons',
  );
  assert.equal(
    calls.includes('cleanupLaneWorkspace'),
    false,
    'miscellaneous failure after reconciliation must preserve the lane-private tree',
  );
  assert.ok(
    indexOfLast(calls, 'initializeReportProgress') > indexOfLast(calls, 'runExploitLaneInstances'),
    'report phase must still run after miscellaneous fails',
  );
});

test('shared global 10 / per-category 3 lane pool reaches 10 concurrent sessions across 4 categories', async () => {
  const responses = defaultResponses();
  responses.checkExploitationQueue = () => ({ shouldExploit: true, vulnerabilityCount: 5 });
  responses.persistMiscellaneousOutcome = (_input, outcome) => ({
    expectedAgents: [...AGENT_ROLES],
    participatingClasses: [...VULN_CLASSES, 'miscellaneous'],
    miscellaneousOutcome: outcome,
  });

  let activeSessions = 0;
  let peakActiveSessions = 0;
  let activeCategories = 0;
  let peakActiveCategories = 0;
  const peakPerCategory = new Map();
  const allocatedByCategory = new Map();
  const deferred = [];

  function trackExploit(category, instances) {
    activeSessions += instances;
    activeCategories += 1;
    peakActiveSessions = Math.max(peakActiveSessions, activeSessions);
    peakActiveCategories = Math.max(peakActiveCategories, activeCategories);
    peakPerCategory.set(category, Math.max(peakPerCategory.get(category) ?? 0, instances));
    allocatedByCategory.set(category, instances);

    return new Promise((resolve) => {
      deferred.push(() => {
        activeSessions -= instances;
        activeCategories -= 1;
        resolve(Array.from({ length: instances }, () => agentMetrics()));
      });
    });
  }

  // Release queued exploit barriers once the wave settles at capacity.
  const pump = setInterval(() => {
    if (deferred.length > 0) {
      const next = deferred.shift();
      if (next) next();
    }
  }, 5);

  responses.runExploitLaneInstances = (_input, _agentName, vulnClass, instances) =>
    trackExploit(vulnClass, instances);
  // In a sharded scan, even a category granted only 1 slot from the shared global pool MUST stay
  // on `runExploitLaneInstances` and never fall back to an unconfined single-instance activity.
  const forbidUnconfined = (name) => () => {
    throw new Error(`sharded run bypassed lane isolation by calling unconfined ${name}`);
  };
  responses.runInjectionExploitAgent = forbidUnconfined('runInjectionExploitAgent');
  responses.runXssExploitAgent = forbidUnconfined('runXssExploitAgent');
  responses.runAuthExploitAgent = forbidUnconfined('runAuthExploitAgent');
  responses.runAuthzExploitAgent = forbidUnconfined('runAuthzExploitAgent');
  responses.runSsrfExploitAgent = forbidUnconfined('runSsrfExploitAgent');
  responses.runMiscellaneousExploitAgent = forbidUnconfined('runMiscellaneousExploitAgent');

  sim.resetSimulation(responses);
  let state;
  try {
    state = await pentestPipeline({
      webUrl: 'https://example.test',
      repoPath: '/simulated/repo',
      maxConcurrency: 10,
      laneInstances: 3,
      sastSarif: { path: '/simulated/sast.sarif', sha256: 'b'.repeat(64) },
    });
  } finally {
    clearInterval(pump);
  }

  assert.equal(state.status, 'completed');
  assert.equal(peakActiveSessions, 10, 'global shared pool must reach 10 concurrent sessions (not stall at 9)');
  assert.ok(peakActiveCategories >= 4, `expected at least 4 active categories (3+3+3+1), saw ${peakActiveCategories}`);
  for (const [category, peak] of peakPerCategory.entries()) {
    assert.ok(peak <= 3, `category ${category} exceeded per-category limit 3 (saw ${peak})`);
  }
  assert.equal(allocatedByCategory.size, 6, 'all 6 categories (5 fixed + miscellaneous) must execute');
  assert.ok(
    [...allocatedByCategory.values()].includes(1),
    'the 4th concurrent category receives 1 slot and must still execute via runExploitLaneInstances',
  );
});

test('explicit maxConcurrency below 10 is never raised by sharding and keeps 1-slot grants confined', async () => {
  const responses = defaultResponses();
  responses.checkExploitationQueue = () => ({ shouldExploit: true, vulnerabilityCount: 5 });

  let activeSessions = 0;
  let peakActiveSessions = 0;
  const grantedCounts = [];
  const deferred = [];
  function track(instances) {
    grantedCounts.push(instances);
    activeSessions += instances;
    peakActiveSessions = Math.max(peakActiveSessions, activeSessions);
    return new Promise((resolve) => {
      deferred.push(() => {
        activeSessions -= instances;
        resolve(Array.from({ length: instances }, () => agentMetrics()));
      });
    });
  }
  const pump = setInterval(() => {
    const next = deferred.shift();
    if (next) next();
  }, 5);

  responses.runExploitLaneInstances = (_input, _agentName, _vulnClass, instances) => track(instances);
  const forbidUnconfined = (name) => () => {
    throw new Error(`sharded run bypassed lane isolation by calling unconfined ${name}`);
  };
  responses.runInjectionExploitAgent = forbidUnconfined('runInjectionExploitAgent');
  responses.runXssExploitAgent = forbidUnconfined('runXssExploitAgent');
  responses.runAuthExploitAgent = forbidUnconfined('runAuthExploitAgent');
  responses.runAuthzExploitAgent = forbidUnconfined('runAuthzExploitAgent');
  responses.runSsrfExploitAgent = forbidUnconfined('runSsrfExploitAgent');

  sim.resetSimulation(responses);
  let state;
  try {
    state = await pentestPipeline({
      webUrl: 'https://example.test',
      repoPath: '/simulated/repo',
      maxConcurrency: 4,
      laneInstances: 3,
    });
  } finally {
    clearInterval(pump);
  }

  assert.equal(state.status, 'completed');
  assert.equal(peakActiveSessions, 4, 'explicit maxConcurrency=4 must cap global sessions at 4 (3+1)');
  assert.ok(grantedCounts.includes(1), '1-slot grant must flow through runExploitLaneInstances');
});

test('a sharded scan keeps single-item queues on runExploitLaneInstances rather than degrading', async () => {
  const responses = defaultResponses();
  responses.checkExploitationQueue = () => ({ shouldExploit: true, vulnerabilityCount: 1 });
  const forbidUnconfined = (name) => () => {
    throw new Error(`sharded scan must not fall back to unconfined ${name}`);
  };
  responses.runInjectionExploitAgent = forbidUnconfined('runInjectionExploitAgent');
  responses.runXssExploitAgent = forbidUnconfined('runXssExploitAgent');
  responses.runAuthExploitAgent = forbidUnconfined('runAuthExploitAgent');
  responses.runAuthzExploitAgent = forbidUnconfined('runAuthzExploitAgent');
  responses.runSsrfExploitAgent = forbidUnconfined('runSsrfExploitAgent');
  responses.runExploitLaneInstances = () => [agentMetrics()];

  sim.resetSimulation(responses);
  const state = await pentestPipeline({
    webUrl: 'https://example.test',
    repoPath: '/simulated/repo',
    laneInstances: 3,
  });

  assert.equal(state.status, 'completed');
  assert.equal(sim.recordedCalls().filter((name) => name === 'runExploitLaneInstances').length, 5);
});

test('sharded scan blocks unconfined vuln agents from overlapping confined sharded exploit lanes', async (t) => {
  // P1 regression: when auth-vuln is slow while injection/xss/authz/ssrf finish analysis quickly,
  // NO sharded exploit activity may start until EVERY unconfined vuln-analysis agent has settled.
  // Verified with both live concurrency counters and a harmless private marker file written when
  // the first sharded exploit starts.
  const scratch = await mkdtemp(path.join(tmpdir(), 'shannon-cross-phase-'));
  t.after(() => rm(scratch, { recursive: true, force: true }));
  const harmlessMarker = path.join(scratch, 'lane-private-harmless-marker.txt');

  const responses = defaultResponses();
  let activeVulnAgents = 0;
  let activeShardedExploits = 0;
  let crossPhaseOverlap = 0;
  let unconfinedSawPrivateMarker = false;
  const timeline = [];

  function trackVuln(name, delayMs) {
    return async (activityInput) => {
      assert.equal(
        activityInput?.sharded,
        true,
        `sharded scan must flag activityInput.sharded=true for ${name}-vuln so it runs inside the analysis boundary`,
      );
      activeVulnAgents += 1;
      timeline.push(`vuln:start:${name}`);
      if (activeShardedExploits > 0) crossPhaseOverlap += 1;
      if (existsSync(harmlessMarker)) unconfinedSawPrivateMarker = true;
      if (delayMs > 0) await new Promise((resolve) => setTimeout(resolve, delayMs));
      if (activeShardedExploits > 0) crossPhaseOverlap += 1;
      if (existsSync(harmlessMarker)) unconfinedSawPrivateMarker = true;
      timeline.push(`vuln:end:${name}`);
      activeVulnAgents -= 1;
      return agentMetrics();
    };
  }

  responses.runInjectionVulnAgent = trackVuln('injection', 0);
  responses.runXssVulnAgent = trackVuln('xss', 0);
  responses.runAuthVulnAgent = trackVuln('auth', 40);
  responses.runAuthzVulnAgent = trackVuln('authz', 0);
  responses.runSsrfVulnAgent = trackVuln('ssrf', 0);
  responses.runExploitLaneInstances = async (_input, _agentName, vulnClass, instances) => {
    activeShardedExploits += 1;
    timeline.push(`sharded:start:${vulnClass}`);
    if (activeVulnAgents > 0) crossPhaseOverlap += 1;
    await writeFile(harmlessMarker, `harmless-private-queue:${vulnClass}\n`, 'utf8');
    await new Promise((resolve) => setTimeout(resolve, 5));
    timeline.push(`sharded:end:${vulnClass}`);
    activeShardedExploits -= 1;
    return Array.from({ length: instances }, () => agentMetrics());
  };

  sim.resetSimulation(responses);
  const state = await pentestPipeline({
    webUrl: 'https://example.test',
    repoPath: '/simulated/repo',
    maxConcurrency: 10,
    laneInstances: 3,
  });

  assert.equal(state.status, 'completed');
  assert.equal(crossPhaseOverlap, 0, 'unconfined vuln agents must never run concurrently with sharded exploits');
  assert.equal(
    unconfinedSawPrivateMarker,
    false,
    'harmless private marker file must not exist while any unconfined vuln agent is running',
  );
  const lastVulnEnd = Math.max(
    ...timeline.map((event, idx) => (event.startsWith('vuln:end:') ? idx : -1)),
  );
  const firstShardedStart = timeline.findIndex((event) => event.startsWith('sharded:start:'));
  assert.ok(lastVulnEnd >= 0 && firstShardedStart > lastVulnEnd, 'all vuln agents must finish before first shard');
});

test('shared global 10 / per-category 5 multi-class lane pool reaches 10 concurrent sessions with width up to 5', async () => {
  const queueSizes = {
    injection: 5,
    xss: 5,
    auth: 4,
    authz: 3,
    ssrf: 2,
    miscellaneous: 5,
  };
  const responses = defaultResponses();
  responses.checkExploitationQueue = (_input, vulnType) => ({
    shouldExploit: true,
    vulnerabilityCount: queueSizes[vulnType] ?? 5,
  });
  responses.persistMiscellaneousOutcome = (_input, outcome) => ({
    expectedAgents: [...AGENT_ROLES],
    participatingClasses: [...VULN_CLASSES, 'miscellaneous'],
    miscellaneousOutcome: outcome,
  });

  let activeSessions = 0;
  let peakActiveSessions = 0;
  const peakPerCategory = new Map();
  const deferred = [];
  responses.runExploitLaneInstances = (_input, _agentName, vulnClass, instances) => {
    activeSessions += instances;
    peakActiveSessions = Math.max(peakActiveSessions, activeSessions);
    peakPerCategory.set(vulnClass, Math.max(peakPerCategory.get(vulnClass) ?? 0, instances));
    return new Promise((resolve) => {
      deferred.push(() => {
        activeSessions -= instances;
        resolve(Array.from({ length: instances }, () => agentMetrics()));
      });
    });
  };
  const pump = setInterval(() => {
    const next = deferred.shift();
    if (next) next();
  }, 5);

  sim.resetSimulation(responses);
  let state;
  try {
    state = await pentestPipeline({
      webUrl: 'https://example.test',
      repoPath: '/simulated/repo',
      maxConcurrency: 10,
      laneInstances: 5,
      sastSarif: { path: '/simulated/sast.sarif', sha256: 'c'.repeat(64) },
    });
  } finally {
    clearInterval(pump);
  }

  assert.equal(state.status, 'completed');
  assert.equal(peakActiveSessions, 10, 'global shared 10 / per-category 5 pool must reach 10 active sessions');
  assert.equal(
    Math.max(...peakPerCategory.values()),
    5,
    'full-width classes must scale up to 5 concurrent shards per category',
  );
  for (const [category, peak] of peakPerCategory.entries()) {
    assert.ok(peak <= 5, `category ${category} exceeded per-category limit 5 (saw ${peak})`);
  }
  assert.equal(peakPerCategory.size, 6, 'all 6 categories must execute under confined sharded lanes');
});

test('uses restoreWorkspaceCheckpoint with ownership binding and adopts advanced checkpoint on resume', async () => {
  const responses = defaultResponses();
  let capturedDurable;
  let recordedCheckpoint;
  responses.registerResumeAttempt = () => undefined;
  responses.loadResumeState = (_ws, _url, _repo, options) => ({
    workspaceName: 'v2-ws',
    originalUrl: 'https://example.test',
    completedAgents: ['pre-recon', 'recon'],
    checkpointHash: 'base-sha',
    originalWorkflowId: 'wf-orig-1',
    expectedAgents: [...AGENT_ROLES],
    participatingClasses: [...VULN_CLASSES],
    exploit: true,
    reportProgress: { stage: 'pending', renumber_failed_classes: [], partial_reasons: [] },
    loadedWorkflowId: options?.workflowId,
  });
  responses.restoreWorkspaceCheckpoint = (_repo, _hash, _incomplete, _subdir, durable) => {
    capturedDurable = durable;
    return {
      workspaceName: 'v2-ws',
      originalUrl: 'https://example.test',
      completedAgents: ['pre-recon', 'recon'],
      checkpointHash: 'draft-sha',
      originalWorkflowId: 'wf-orig-1',
      expectedAgents: [...AGENT_ROLES],
      participatingClasses: [...VULN_CLASSES],
      exploit: true,
      reportProgress: {
        stage: 'draft',
        model_checkpoint: 'draft-sha',
        renumber_failed_classes: [],
        partial_reasons: [],
      },
    };
  };
  responses.recordResumeAttempt = (_input, checkpointHash) => {
    recordedCheckpoint = checkpointHash;
  };
  responses.runReportAgent = () => {
    throw new Error('should skip model when v2 restore adopts draft');
  };

  sim.resetSimulation(responses);
  const state = await pentestPipeline({
    webUrl: 'https://example.test',
    repoPath: '/simulated/repo',
    resumeFromWorkspace: 'v2-ws',
  });

  assert.equal(state.status, 'completed');
  const calls = sim.recordedCalls();
  assert.ok(calls.includes('restoreWorkspaceCheckpoint'));
  assert.ok(!calls.includes('runReportAgent'), 'model run must be skipped once v2 restore adopts the draft');
  assert.equal(capturedDurable?.workspaceName, 'v2-ws');
  assert.equal(capturedDurable?.expectedUrl, 'https://example.test');
  assert.equal(capturedDurable?.workflowId, 'simulated-workflow');
  assert.equal(recordedCheckpoint, 'draft-sha');
});

test('resumed sharded run with disabled agentic SAST still executes admitted miscellaneous lane and completes it', async () => {
  const responses = defaultResponses();
  const persistedOutcomes = [];
  let reconciledMisc = false;
  let miscInstancesCalled = false;

  responses.registerResumeAttempt = () => undefined;
  responses.loadResumeState = () => ({
    workspaceName: 'misc-resume-sharded',
    originalUrl: 'https://example.test',
    completedAgents: AGENT_ROLES.filter((name) => name !== 'miscellaneous-exploit' && name !== 'report'),
    checkpointHash: 'resume-sha',
    originalWorkflowId: 'wf-orig-misc-1',
    expectedAgents: [...AGENT_ROLES],
    participatingClasses: [...VULN_CLASSES, 'miscellaneous'],
    exploit: true,
    miscellaneousOutcome: 'expected',
  });
  responses.restoreWorkspaceCheckpoint = () => ({
    workspaceName: 'misc-resume-sharded',
    originalUrl: 'https://example.test',
    completedAgents: AGENT_ROLES.filter((name) => name !== 'miscellaneous-exploit' && name !== 'report'),
    checkpointHash: 'resume-sha',
    originalWorkflowId: 'wf-orig-misc-1',
    expectedAgents: [...AGENT_ROLES],
    participatingClasses: [...VULN_CLASSES, 'miscellaneous'],
    exploit: true,
    miscellaneousOutcome: 'expected',
  });
  responses.prepareClassReconciliation = (_input, vulnClass) => {
    if (vulnClass === 'miscellaneous') reconciledMisc = true;
    return { outcome: 'published', ref: 'prepared-ref' };
  };
  responses.persistMiscellaneousOutcome = (_input, outcome) => {
    persistedOutcomes.push(outcome);
    return {
      expectedAgents: [...AGENT_ROLES],
      participatingClasses: [...VULN_CLASSES, 'miscellaneous'],
      miscellaneousOutcome: outcome,
    };
  };
  responses.runExploitLaneInstances = (_input, agentName) => {
    if (agentName === 'miscellaneous-exploit') miscInstancesCalled = true;
    return [agentMetrics(), agentMetrics()];
  };

  sim.resetSimulation(responses);
  const state = await pentestPipeline({
    webUrl: 'https://example.test',
    repoPath: '/simulated/repo',
    laneInstances: 5,
    agenticSastEnabled: false,
    resumeFromWorkspace: 'misc-resume-sharded',
  });
  const calls = sim.recordedCalls();

  assert.equal(state.status, 'completed');
  assert.equal(miscInstancesCalled, true, 'sharded miscellaneous-exploit instances must execute on resume');
  assert.equal(reconciledMisc, false, 'miscellaneous reconciliation must not re-run without SARIF');
  assert.deepEqual(persistedOutcomes, ['expected', 'completed']);
  assert.ok(
    indexOfLast(calls, 'initializeReportProgress') > indexOfLast(calls, 'persistMiscellaneousOutcome'),
    'reporting must follow miscellaneous completion',
  );
});

test('resumed unsharded run with disabled agentic SAST still executes admitted miscellaneous lane and completes it', async () => {
  const responses = defaultResponses();
  const persistedOutcomes = [];
  let reconciledMisc = false;
  let miscSingleCalled = false;

  responses.registerResumeAttempt = () => undefined;
  responses.loadResumeState = () => ({
    workspaceName: 'misc-resume-single',
    originalUrl: 'https://example.test',
    completedAgents: AGENT_ROLES.filter((name) => name !== 'miscellaneous-exploit' && name !== 'report'),
    checkpointHash: 'resume-sha',
    originalWorkflowId: 'wf-orig-misc-2',
    expectedAgents: [...AGENT_ROLES],
    participatingClasses: [...VULN_CLASSES, 'miscellaneous'],
    exploit: true,
    miscellaneousOutcome: 'expected',
  });
  responses.restoreWorkspaceCheckpoint = () => ({
    workspaceName: 'misc-resume-single',
    originalUrl: 'https://example.test',
    completedAgents: AGENT_ROLES.filter((name) => name !== 'miscellaneous-exploit' && name !== 'report'),
    checkpointHash: 'resume-sha',
    originalWorkflowId: 'wf-orig-misc-2',
    expectedAgents: [...AGENT_ROLES],
    participatingClasses: [...VULN_CLASSES, 'miscellaneous'],
    exploit: true,
    miscellaneousOutcome: 'expected',
  });
  responses.prepareClassReconciliation = (_input, vulnClass) => {
    if (vulnClass === 'miscellaneous') reconciledMisc = true;
    return { outcome: 'published', ref: 'prepared-ref' };
  };
  responses.persistMiscellaneousOutcome = (_input, outcome) => {
    persistedOutcomes.push(outcome);
    return {
      expectedAgents: [...AGENT_ROLES],
      participatingClasses: [...VULN_CLASSES, 'miscellaneous'],
      miscellaneousOutcome: outcome,
    };
  };
  responses.runMiscellaneousExploitAgent = () => {
    miscSingleCalled = true;
    return agentMetrics();
  };

  sim.resetSimulation(responses);
  const state = await pentestPipeline({
    webUrl: 'https://example.test',
    repoPath: '/simulated/repo',
    agenticSastEnabled: false,
    resumeFromWorkspace: 'misc-resume-single',
  });
  const calls = sim.recordedCalls();

  assert.equal(state.status, 'completed');
  assert.equal(miscSingleCalled, true, 'unsharded miscellaneous-exploit must execute on resume');
  assert.equal(reconciledMisc, false, 'miscellaneous reconciliation must not re-run without SARIF');
  assert.deepEqual(persistedOutcomes, ['expected', 'completed']);
  assert.ok(
    indexOfLast(calls, 'initializeReportProgress') > indexOfLast(calls, 'persistMiscellaneousOutcome'),
    'reporting must follow miscellaneous completion',
  );
});

test('fresh run with disabled agentic SAST and unadmitted miscellaneous skips miscellaneous queue check', async () => {
  const responses = defaultResponses();
  const checkedClasses = [];
  responses.checkExploitationQueue = (_input, vulnType) => {
    checkedClasses.push(vulnType);
    return { shouldExploit: true, vulnerabilityCount: 1 };
  };

  sim.resetSimulation(responses);
  const state = await pentestPipeline({
    webUrl: 'https://example.test',
    repoPath: '/simulated/repo',
    laneInstances: 2,
    agenticSastEnabled: false,
  });

  assert.equal(state.status, 'completed');
  assert.equal(checkedClasses.includes('miscellaneous'), false);
});

test('unsharded run skips exploit lanes and cleanup activities cleanly under shared slot pool', async () => {
  const responses = defaultResponses();
  sim.resetSimulation(responses);
  const state = await pentestPipeline({
    webUrl: 'https://example.test',
    repoPath: '/simulated/repo',
    maxConcurrency: 2,
  });
  const calls = sim.recordedCalls();
  assert.equal(state.status, 'completed');
  assert.equal(calls.includes('runExploitLaneInstances'), false);
  assert.equal(calls.includes('cleanupLaneWorkspace'), false);
});

test('short-circuits before Stage 2 when all 5 fixed lanes fail in Stage 1', async () => {
  const responses = defaultResponses();
  const nonRetryableFail = () => {
    throw sim.ApplicationFailure.nonRetryable('stage1 failure', 'ConfigurationError');
  };
  responses.runInjectionVulnAgent = nonRetryableFail;
  responses.runXssVulnAgent = nonRetryableFail;
  responses.runAuthVulnAgent = nonRetryableFail;
  responses.runAuthzVulnAgent = nonRetryableFail;
  responses.runSsrfVulnAgent = nonRetryableFail;

  sim.resetSimulation(responses);
  await assert.rejects(
    pentestPipeline({
      webUrl: 'https://example.test',
      repoPath: '/simulated/repo',
      agenticSastEnabled: false,
    }),
  );
  const calls = sim.recordedCalls();
  assert.equal(calls.includes('initializeReportProgress'), false);
  assert.equal(calls.includes('runReportAgent'), false);
  assert.equal(calls.includes('checkExploitationQueue'), false);
});

test('preserves null spend and marks usage accounting incomplete when a lane shard returns null metrics', async () => {
  const responses = defaultResponses();
  let recordedSummary;
  responses.runExploitLaneInstances = () => [
    {
      durationMs: 10,
      inputTokens: null,
      outputTokens: null,
      cacheReadTokens: null,
      cacheWriteTokens: null,
      costUsd: null,
      numTurns: null,
      skipped: true,
    },
  ];
  responses.logWorkflowComplete = (_input, summary) => {
    recordedSummary = summary;
  };

  sim.resetSimulation(responses);
  const state = await pentestPipeline({
    webUrl: 'https://example.test',
    repoPath: '/simulated/repo',
    laneInstances: 2,
    agenticSastEnabled: false,
  });

  assert.equal(state.status, 'completed');
  assert.equal(recordedSummary?.usageAccountingComplete, false);
});
