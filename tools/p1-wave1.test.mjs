// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

import assert from 'node:assert/strict';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { after, describe, it } from 'node:test';

const {
  buildRelayUserPrompt,
  compactionReserveTokens,
  createRelayController,
} = await import('../apps/worker/dist/ai/pi/session-relay.js');
const {
  classifyRepositoryScale,
  inspectRepositoryScale,
  resolveAdaptiveL0Concurrency,
} = await import('../apps/worker/dist/services/repo-scale.js');
const {
  accumulateWorkerEndResult,
  accumulateWorkerMetrics,
  groupCheckpointPath,
  loadGroupCheckpoint,
  partitionExploitTaskGroups,
  saveGroupCheckpoint,
} = await import('../apps/worker/dist/services/exploit-task-queue.js');
const {
  clusterFindingsForVerdicts,
  extractConfinedCodeSlices,
  VERDICT_MAX_CLUSTER_SIZE,
} = await import('../apps/worker/dist/ai/sast/capella/stages/verdict-clustering.js');
const { isAgenticSastReduction } = await import('../apps/worker/dist/ai/sast/capella/validation.js');

const roots = [];

after(async () => {
  await Promise.all(roots.map((dir) => rm(dir, { recursive: true, force: true })));
});

function makeFinding(id, codePath) {
  return {
    id,
    title: `Finding ${id}`,
    description: 'Sink',
    code_paths: codePath ? [codePath] : [],
    impact: 'Impact',
    severity: 'HIGH',
    privileges_required: 'NONE',
    attacker_position: 'EXTERNAL',
    user_interaction: 'NONE',
    mitigation: 'Fix it',
    cwe: 'CWE-89',
    history: [{ stage: 'researcher', action: 'created', details: codePath || 'unknown', timestamp: 1 }],
    status: 'VALID',
    recordedAt: 1,
  };
}

describe('P1-Wave-1 unit tests', () => {
  it('session-relay enforces 60%/70% turn_end advisories, save_working_state capture, batched-tool callback, maxRelays cap, and prefix-stable relay prompt', async () => {
    assert.equal(compactionReserveTokens(200_000), 30_000);
    assert.equal(compactionReserveTokens(80_000), 16_384);

    let readyCalls = 0;
    let submitted = false;
    const prevBudget = process.env.SHANNON_RELAY_CONTEXT_BUDGET_TOKENS;
    process.env.SHANNON_RELAY_CONTEXT_BUDGET_TOKENS = '10000';
    try {
      const controller = createRelayController({
        contextWindow: 100_000,
        maxRelays: 1,
        submission: { required: true, isSubmitted: () => submitted },
        onPlannedRelayReady: () => {
          readyCalls += 1;
        },
      });
      assert.equal(controller.effectiveBudget, 10_000);
      assert.equal(controller.canRelay(), true);

      let turnEndHandler;
      const fakePi = {
        on(eventName, handler) {
          if (eventName === 'turn_end') turnEndHandler = handler;
        },
      };
      controller.extension.factory(fakePi);
      assert.ok(turnEndHandler, 'turn_end handler must be registered');

      // Below 60% -> no advisory
      const low = turnEndHandler(
        { message: { role: 'assistant', stopReason: 'toolUse' } },
        { getContextUsage: () => ({ tokens: 5_000 }) },
      );
      assert.equal(low, undefined);

      // >= 60% -> first advisory
      const adv60 = turnEndHandler(
        { message: { role: 'assistant', stopReason: 'toolUse' } },
        { getContextUsage: () => ({ tokens: 6_200 }) },
      );
      assert.ok(adv60?.entries?.[0]?.content.includes('>=60%'));

      // >= 70% -> second advisory
      const adv70 = turnEndHandler(
        { message: { role: 'assistant', stopReason: 'toolUse' } },
        { getContextUsage: () => ({ tokens: 7_200 }) },
      );
      assert.ok(adv70?.entries?.[0]?.content.includes('exceeded 70%'));

      // Execute save_working_state
      const handoff = {
        completed_items: ['SQ-1 verified at src/db.ts:12'],
        active_hypotheses: ['SQ-2 partial union check'],
        remaining_queue: ['SQ-3'],
        verified_facts: ['Postgres 15 backend'],
        do_not_repeat: ['GET /health static'],
        next_step: 'Test boolean blind payload on SQ-2',
      };
      const toolResult = await controller.tool.execute('tc-1', handoff);
      assert.equal(toolResult.terminate, true);

      // Batched tool calls on same turn trigger onPlannedRelayReady
      turnEndHandler(
        { message: { role: 'assistant', stopReason: 'toolUse' } },
        { getContextUsage: () => ({ tokens: 7_500 }) },
      );
      assert.equal(readyCalls, 1);

      const consumed = controller.consumePendingHandoff();
      assert.deepEqual(consumed, handoff);
      assert.equal(controller.getRelaysCompleted(), 1);
      // maxRelays: 1 reached -> canRelay flips false
      assert.equal(controller.canRelay(), false);

      // Verify submission blocks relay too
      const ctrl2 = createRelayController({
        maxRelays: 3,
        submission: { required: true, isSubmitted: () => true },
      });
      assert.equal(ctrl2.canRelay(), false);

      // buildRelayUserPrompt preserves baseUserPrompt prefix byte-identically
      const basePrompt = 'LAYER1_STATIC\n\nLAYER2_DISPATCH_AND_QUEUE';
      const relayPrompt = buildRelayUserPrompt(basePrompt, 1, 3, handoff, '1/3 complete');
      assert.equal(relayPrompt.startsWith(`${basePrompt}\n`), true);
      assert.ok(relayPrompt.includes('<WORKING_STATE_HANDOFF relay="1/3">'));
      assert.ok(relayPrompt.includes('1/3 complete'));
    } finally {
      if (prevBudget === undefined) delete process.env.SHANNON_RELAY_CONTEXT_BUDGET_TOKENS;
      else process.env.SHANNON_RELAY_CONTEXT_BUDGET_TOKENS = prevBudget;
    }
  });

  it('repo-scale classifies tiny/medium/large repos and honors SHANNON_ADAPTIVE_L0 override', async () => {
    assert.equal(classifyRepositoryScale(5, 200), 'tiny');
    assert.equal(classifyRepositoryScale(100, 15_000), 'medium');
    assert.equal(classifyRepositoryScale(300, 50_000), 'large');

    const root = await mkdtemp(path.join(tmpdir(), 'shannon-p1-scale-'));
    roots.push(root);
    await mkdir(path.join(root, 'src'), { recursive: true });
    await mkdir(path.join(root, 'node_modules', 'pkg'), { recursive: true });
    await writeFile(path.join(root, 'src', 'app.py'), 'def ok():\n    return 1\n');
    await writeFile(path.join(root, 'node_modules', 'pkg', 'ignored.js'), 'const x = 1;\n'.repeat(4000));

    const info = await inspectRepositoryScale(root);
    assert.equal(info.sourceFiles, 1);
    assert.equal(info.scaleTier, 'tiny');
    assert.equal(resolveAdaptiveL0Concurrency('pre-recon', 6, info), 1);
    assert.equal(resolveAdaptiveL0Concurrency('recon', 5, { sourceFiles: 80, totalLoc: 8000, scaleTier: 'medium' }), 3);

    const prev = process.env.SHANNON_ADAPTIVE_L0;
    process.env.SHANNON_ADAPTIVE_L0 = '0';
    try {
      assert.equal(resolveAdaptiveL0Concurrency('pre-recon', 6, info), 6);
    } finally {
      if (prev === undefined) delete process.env.SHANNON_ADAPTIVE_L0;
      else process.env.SHANNON_ADAPTIVE_L0 = prev;
    }
  });

  it('exploit-task-queue builds strict 1-ID LPT groups, persists checkpoints, and accumulates worker metrics', async () => {
    const entries = [
      { ID: 'XSS-LOW-1', vulnerability_type: 'xss', severity: 'Low', notes: 'reflected' },
      { ID: 'SQLI-CRIT-1', vulnerability_type: 'sql_injection', severity: 'Critical', notes: 'blind multi-step' },
      { ID: 'IDOR-HIGH-1', vulnerability_type: 'idor', severity: 'High', notes: 'direct object reference' },
    ];
    const partition = partitionExploitTaskGroups(entries, ['XSS-LOW-1', 'SQLI-CRIT-1', 'IDOR-HIGH-1', 'XSS-LOW-1']);
    assert.equal(partition.groups.length, 3);
    assert.deepEqual(
      partition.groups.map((g) => g.ids[0]),
      ['SQLI-CRIT-1', 'IDOR-HIGH-1', 'XSS-LOW-1'],
    );
    assert.ok(partition.groups.every((g) => g.ids.length === 1));

    const root = await mkdtemp(path.join(tmpdir(), 'shannon-p1-l3-'));
    roots.push(root);
    const ckptPath = groupCheckpointPath(root, 'injection', partition.queueFingerprint, partition.groups[0].groupId);
    const metrics1 = {
      durationMs: 1000,
      inputTokens: 100,
      outputTokens: 50,
      cacheReadTokens: 20,
      cacheWriteTokens: 10,
      costUsd: 0.02,
      numTurns: 3,
      model: 'mock',
    };
    const end1 = {
      attemptNumber: 1,
      duration_ms: 1000,
      cost_usd: 0.02,
      input_tokens: 100,
      output_tokens: 50,
      cache_read_tokens: 20,
      cache_write_tokens: 10,
      turns: 3,
      success: true,
    };

    await saveGroupCheckpoint(ckptPath, {
      queueFingerprint: partition.queueFingerprint,
      groupId: partition.groups[0].groupId,
      ids: ['SQLI-CRIT-1'],
      findings: [{ vulnerability_id: 'SQLI-CRIT-1', proof: 'ok' }],
      metrics: metrics1,
      endResult: end1,
    });
    const loaded = await loadGroupCheckpoint(ckptPath, partition.queueFingerprint, ['SQLI-CRIT-1']);
    assert.ok(loaded);
    assert.equal(loaded.findings.length, 1);

    // Rejects wrong IDs or fingerprint
    assert.equal(await loadGroupCheckpoint(ckptPath, 'bad-fp', ['SQLI-CRIT-1']), null);
    assert.equal(await loadGroupCheckpoint(ckptPath, partition.queueFingerprint, ['IDOR-HIGH-1']), null);

    const mergedMetrics = accumulateWorkerMetrics(metrics1, { ...metrics1, durationMs: 500, numTurns: 2, costUsd: 0.01 });
    assert.equal(mergedMetrics.durationMs, 1500);
    assert.equal(mergedMetrics.numTurns, 5);
    assert.equal(mergedMetrics.costUsd, 0.03);

    const mergedEnd = accumulateWorkerEndResult(end1, { ...end1, attemptNumber: 2, duration_ms: 500, turns: 2, cost_usd: 0.01, success: true });
    assert.equal(mergedEnd.attemptNumber, 2);
    assert.equal(mergedEnd.duration_ms, 1500);
    assert.equal(mergedEnd.turns, 5);
    assert.equal(mergedEnd.success, true);
  });

  it('verdict-clustering clusters deterministically by file/dir, merges slices while confining .shannon, and validation accepts salvagedTurnLimitCount <= consideredCount * 2', async () => {
    const findings = [
      makeFinding('f1', 'src/auth/login.ts:10'),
      makeFinding('f2', 'src/auth/login.ts:45'),
      makeFinding('f3', 'src/auth/login.ts:90'),
      makeFinding('f4', 'src/auth/login.ts:140'),
      makeFinding('f5', 'src/auth/session.ts:12'),
      makeFinding('f6', 'src/auth/tokens.ts:22'),
      makeFinding('f7', 'src/billing/invoice.ts:8'),
    ];
    const clusters = clusterFindingsForVerdicts(findings);
    assert.ok(clusters.every((c) => c.length >= 1 && c.length <= VERDICT_MAX_CLUSTER_SIZE));
    assert.deepEqual(
      clusters.flat().map((f) => f.id).sort(),
      ['f1', 'f2', 'f3', 'f4', 'f5', 'f6', 'f7'],
    );
    // Singletons sharing src/auth directory (f5, f6) pack together; src/billing stays separate.
    const singletonAuth = clusters.find((c) => c.some((f) => f.id === 'f5'));
    assert.deepEqual(singletonAuth?.map((f) => f.id), ['f5', 'f6']);

    const repoRoot = await mkdtemp(path.join(tmpdir(), 'shannon-p1-slices-'));
    roots.push(repoRoot);
    await mkdir(path.join(repoRoot, 'src', 'auth'), { recursive: true });
    await mkdir(path.join(repoRoot, '.shannon'), { recursive: true });
    await writeFile(
      path.join(repoRoot, 'src', 'auth', 'login.ts'),
      Array.from({ length: 120 }, (_, i) => `const line${i + 1} = ${i + 1};`).join('\n'),
    );
    await writeFile(path.join(repoRoot, 'src', 'secret.ts'), 'SECRET_DO_NOT_READ\n');
    await writeFile(path.join(repoRoot, '.shannon', 'internal.json'), '{"secret":true}\n');

    const slices = await extractConfinedCodeSlices({
      repoPath: repoRoot,
      deniedPaths: ['src/secret.ts'],
      findings: [
        makeFinding('s1', 'src/auth/login.ts:30'),
        makeFinding('s2', 'src/auth/login.ts:50'),
        makeFinding('s3', 'src/secret.ts:1'),
        makeFinding('s4', '.shannon/internal.json:1'),
      ],
      contextLines: 20,
    });
    // Lines 10..50 and 30..70 overlap -> merged into a single lines 10-70 block.
    assert.ok(slices.includes('### src/auth/login.ts (lines 10-70)'));
    assert.equal(slices.includes('SECRET_DO_NOT_READ'), false);
    assert.equal(slices.includes('.shannon/internal.json'), false);

    assert.equal(
      isAgenticSastReduction({
        stage: 'review',
        reason: 'incomplete_review',
        consideredCount: 50,
        gradedCount: 50,
        missingCount: 0,
        unreadableCount: 0,
        rejectedUnexpectedCount: 0,
        rejectedDuplicateCount: 0,
        salvagedTurnLimitCount: 30,
        quarantinedCount: 0,
      }),
      true,
    );
  });

  it('save_working_state enforces maxRelays without terminating when relay budget is exhausted', async () => {
    const controller = createRelayController({ maxRelays: 1 });
    const first = await controller.tool.execute('c-1', {
      completed_items: ['step 1'],
      active_hypotheses: ['hyp 1'],
      remaining_queue: ['item 2'],
      verified_facts: ['fact 1'],
      do_not_repeat: [],
      next_step: 'check item 2',
    });
    assert.equal(first.terminate, true);
    assert.ok(controller.consumePendingHandoff() !== null);
    assert.equal(controller.getRelaysCompleted(), 1);
    assert.equal(controller.canRelay(), false);

    const second = await controller.tool.execute('c-2', {
      completed_items: ['step 1'],
      active_hypotheses: ['hyp 1'],
      remaining_queue: ['item 2'],
      verified_facts: ['fact 1'],
      do_not_repeat: [],
      next_step: 'still trying to relay',
    });
    assert.equal(second.terminate, undefined);
    assert.equal(second.details.relayExhausted, true);
    assert.equal(controller.consumePendingHandoff(), null);
  });

  it('rebuilding DefaultResourceLoader per hop keeps extension ctx active after previous session invalidation', async () => {
    const pi = await import('../apps/worker/node_modules/@earendil-works/pi-coding-agent/dist/index.js');
    const cwd = await mkdtemp(path.join(tmpdir(), 'shannon-relay-loader-'));
    const agentDir = await mkdtemp(path.join(tmpdir(), 'shannon-relay-agent-'));
    roots.push(cwd, agentDir);

    let ctxCalls = 0;
    const probeExtension = {
      name: 'probe-ext',
      factory(extApi) {
        extApi.on('tool_call', (_event, ctx) => {
          ctx.isIdle();
          ctxCalls += 1;
          return undefined;
        });
      },
    };
    const makeLoader = async () => {
      const loader = new pi.DefaultResourceLoader({
        cwd,
        agentDir,
        extensionFactories: [probeExtension],
        noExtensions: true,
        noSkills: true,
        noPromptTemplates: true,
        noThemes: true,
        noContextFiles: true,
      });
      await loader.reload();
      return loader;
    };

    const runtime = await pi.ModelRuntime.create({ authPath: path.join(agentDir, 'auth.json') });
    const registry = new pi.ModelRegistry(runtime);

    // Hop 1 works, then dispose() invalidates its ExtensionRunner + ExtensionRuntime.
    const hop1Loader = await makeLoader();
    const hop1Ext = hop1Loader.getExtensions();
    const hop1Runner = new pi.ExtensionRunner(hop1Ext.extensions, hop1Ext.runtime, cwd, pi.SessionManager.inMemory(), registry);
    let capturedErr = null;
    hop1Runner.onError((e) => {
      capturedErr = e;
    });
    await hop1Runner.emitToolCall({ type: 'tool_call', toolCallId: 't1', toolName: 'read', input: {} });
    assert.equal(capturedErr, null);
    assert.equal(ctxCalls, 1);

    hop1Runner.invalidate();

    // Reusing hop1Loader across hops carries the invalidated ExtensionRuntime (stale ctx/runtime).
    const staleReusedExt = hop1Loader.getExtensions();
    assert.throws(
      () => staleReusedExt.runtime.assertActive(),
      /stale after session replacement or reload/i,
    );

    // Rebuilding DefaultResourceLoader for Hop 2 yields a fresh, non-stale runtime.
    const hop2Loader = await makeLoader();
    const hop2Ext = hop2Loader.getExtensions();
    assert.doesNotThrow(() => hop2Ext.runtime.assertActive());
    const hop2Runner = new pi.ExtensionRunner(hop2Ext.extensions, hop2Ext.runtime, cwd, pi.SessionManager.inMemory(), registry);
    let hop2Err = null;
    hop2Runner.onError((e) => {
      hop2Err = e;
    });
    await hop2Runner.emitToolCall({ type: 'tool_call', toolCallId: 't3', toolName: 'read', input: {} });
    assert.equal(hop2Err, null);
    assert.equal(ctxCalls, 2);
  });

  it('pi-executor and capella-agent-executor both create resourceLoader inside the while(true) relay loop', async () => {
    const [piExecSrc, capellaExecSrc] = await Promise.all([
      readFile('apps/worker/src/ai/pi/pi-executor.ts', 'utf8'),
      readFile('apps/worker/src/ai/pi/capella-agent-executor.ts', 'utf8'),
    ]);

    const piWhileIdx = piExecSrc.indexOf('while (true)');
    const piLoaderIdx = piExecSrc.indexOf('const resourceLoader = await buildResourceLoader(');
    assert.ok(piWhileIdx > 0 && piLoaderIdx > piWhileIdx, 'pi-executor must build resourceLoader inside while (true)');

    const capWhileIdx = capellaExecSrc.indexOf('while (true)');
    const capLoaderIdx = capellaExecSrc.indexOf('const resourceLoader = new DefaultResourceLoader(');
    assert.ok(capWhileIdx > 0 && capLoaderIdx > capWhileIdx, 'capella-agent-executor must build resourceLoader inside while (true)');
  });
});
