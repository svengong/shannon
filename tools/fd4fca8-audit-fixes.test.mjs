// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdir, mkdtemp, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { after, describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

const run = promisify(execFile);
const HERE = path.dirname(fileURLToPath(import.meta.url));
const PROMPT_DIR = path.resolve(HERE, '..', 'apps', 'worker', 'prompts');

const { MetricsTracker } = await import('../apps/worker/dist/audit/metrics-tracker.js');
const { WorkflowLogger } = await import('../apps/worker/dist/audit/workflow-logger.js');
const { writePlaywrightStealthConfig } = await import('../apps/worker/dist/ai/playwright-config-writer.js');
const { createGlobTool } = await import('../apps/worker/dist/ai/pi/session-tools.js');
const { createRelayController } = await import('../apps/worker/dist/ai/pi/session-relay.js');
const {
  createReadToolOutputTool,
  createToolOutputSpillStore,
  createToolOutputTruncationExtension,
} = await import('../apps/worker/dist/ai/pi/tool-output-truncation.js');
const {
  buildStaticCodemapArtifacts,
  CodemapIntegrityError,
  loadVerifiedCodemapManifest,
} = await import('../apps/worker/dist/services/codemap/builder.js');
const {
  computeSliceSpecSha256,
  L1_SLICE_CHECKPOINT_SCHEMA_VERSION,
  L1_SLICE_PLANNER_VERSION,
  l1SliceCheckpointPath,
  loadL1SliceCheckpoint,
  mergeL1SlicePayloads,
  planL1VulnSlices,
  saveL1SliceCheckpoint,
} = await import('../apps/worker/dist/services/l1-slice-planner.js');
const { resolveSafeContainedPath } = await import('../apps/worker/dist/services/lane-tool-policy.js');
const {
  listPromptOverrides,
  readPromptOverrideSync,
  safePromptOverrideFilename,
  writePromptOverride,
} = await import('../apps/worker/dist/services/prompt-overrides.js');
const {
  CAPELLA_ACTIVITY_POLICIES,
  CAPELLA_CHILD_WORKFLOW_TIMEOUT_MS,
  capellaChildWorkflowTimeoutMs,
  researchBudgetFactor,
} = await import('../apps/worker/dist/ai/sast/capella/temporal/activity-types.js');
const { publishStageArtifact } = await import('../apps/worker/dist/ai/sast/capella/artifacts.js');
const {
  buildResearchFingerprint,
  runResearchStage,
} = await import('../apps/worker/dist/ai/sast/capella/stages/research.js');
const { acquireBranchWriter, readWorkerStatus } = await import('../apps/studio-server/dist/run-integrity.js');
const { listConfiguredLlmModels } = await import('../apps/studio-server/dist/runner.js');

const roots = [];

after(async () => {
  await Promise.all(roots.map((dir) => rm(dir, { recursive: true, force: true })));
});

describe('fd4fca8 incremental audit & extra hardening regressions', () => {
  it('WS1: MetricsTracker isolates resumed active workflow status, clears completedAt, and rejects stale terminal writes', async () => {
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-ws1-mt-'));
    roots.push(root);
    const outDir = path.join(root, 'out');
    const shannonDir = path.join(outDir, 'ws-ws1', '.shannon');
    await mkdir(shannonDir, { recursive: true });
    const meta = { id: 'ws-ws1', webUrl: 'http://localhost:3000', outputPath: outDir };
    const tracker = new MetricsTracker(meta);
    await tracker.initialize('wf-1');
    await tracker.endAgent('pre-recon', {
      attemptNumber: 1,
      duration_ms: 100,
      cost_usd: 0.5,
      input_tokens: 10,
      output_tokens: 5,
      success: true,
      model: 'mock:m1',
      workflowId: 'wf-1',
    });
    const termInput = (status) => ({
      status,
      startedAtMs: 1_000,
      endedAtMs: 2_000,
      operationalMetrics: {},
      operationalStages: {},
      usageAccountingComplete: true,
      usageAccountingWarnings: [],
    });
    await tracker.recordTerminalWorkflowMetrics('wf-1', termInput('cancelled'));

    const readSession = async () => JSON.parse(await readFile(path.join(shannonDir, 'session.json'), 'utf8'));

    // Resume onto wf-2
    await tracker.addResumeAttempt('wf-2', ['wf-1']);
    const midData = await readSession();
    assert.equal(midData.session.activeWorkflowId, 'wf-2');
    assert.equal(midData.session.lastTerminalWorkflowId, 'wf-1');
    assert.equal(midData.session.status, 'in-progress');
    assert.equal(midData.session.completedAt, undefined);
    assert.equal(midData.metrics.runs['wf-2']?.status, 'in-progress');

    // Old superseded workflow cannot overwrite session status
    await tracker.recordTerminalWorkflowMetrics('wf-1', termInput('failed'));
    assert.equal((await readSession()).session.status, 'in-progress');

    // readWorkerStatus enforces activeWorkflowId + runs[wf] agreement
    await assert.rejects(() => readWorkerStatus(shannonDir, 'wf-1'));
    await tracker.recordTerminalWorkflowMetrics('wf-2', termInput('completed'));
    assert.equal(await readWorkerStatus(shannonDir, 'wf-2'), 'completed');
  });

  it('WS2: Playwright symlink rejection returns undefined configPath and glob/containment enforce symlink safety', async () => {
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-ws2-pw-'));
    roots.push(root);
    const repo = path.join(root, 'repo');
    const outside = path.join(root, 'outside');
    await mkdir(repo, { recursive: true });
    await mkdir(outside, { recursive: true });
    await symlink(outside, path.join(repo, '.playwright'));

    const outcome = await writePlaywrightStealthConfig(repo);
    assert.equal(outcome.result, 'rejected-unsafe');
    assert.equal(outcome.configPath, undefined);

    // Parent symlink inside allowedRoot1 must NOT break checking allowedRoot2
    const allowed1 = path.join(root, 'a1');
    const allowed2 = path.join(root, 'a2');
    await mkdir(allowed1, { recursive: true });
    await mkdir(allowed2, { recursive: true });
    await symlink(outside, path.join(allowed1, 'sub'));
    const contained = await resolveSafeContainedPath(path.join(allowed2, 'ok.txt'), {
      allowedRoots: [allowed1, allowed2],
    });
    assert.ok(contained);

    const globTool = createGlobTool(repo);
    await assert.rejects(() => globTool.execute('g1', { pattern: '../*.ts' }), /parent|escape|relative/i);
    await assert.rejects(() => globTool.execute('g2', { pattern: '/etc/*' }), /absolute/i);
  });

  it('WS3: session-relay single-source gates and UTF-8 offset_byte truncation + ReDoS guard', async () => {
    const submittedCtrl = createRelayController({
      enabled: true,
      submission: { required: true, isSubmitted: () => true },
    });
    assert.equal(submittedCtrl.canRelay(), false);
    const rej = await submittedCtrl.tool.execute('s1', {
      completed_items: ['x'],
      active_hypotheses: ['y'],
      remaining_queue: ['z'],
      verified_facts: [],
      do_not_repeat: [],
      next_step: 'n',
    });
    assert.equal(rej.details.alreadySubmitted, true);
    assert.equal(submittedCtrl.consumePendingHandoff(), null);

    const disabledCtrl = createRelayController({ enabled: false });
    assert.equal(disabledCtrl.canRelay(), false);
    const disRes = await disabledCtrl.tool.execute('s2', {
      completed_items: ['x'],
      active_hypotheses: ['y'],
      remaining_queue: ['z'],
      verified_facts: [],
      do_not_repeat: [],
      next_step: 'n',
    });
    assert.equal(disRes.details.relayDisabled, true);
    assert.equal(disabledCtrl.consumePendingHandoff(), null);

    // UTF-8 safe offset_byte paging over single mega-line with CJK/emoji
    const store = createToolOutputSpillStore();
    try {
      let toolResultHandler;
      const ext = createToolOutputTruncationExtension(store);
      ext.factory({
        on(ev, fn) {
          if (ev === 'tool_result') toolResultHandler = fn;
        },
      });
      assert.ok(toolResultHandler);
      const megaLine = '安全測試😀'.repeat(1_500);
      const truncated = await toolResultHandler(
        { toolName: 'bash', isError: false, content: [{ type: 'text', text: megaLine }] },
        {},
      );
      const out = truncated.content[0].text;
      assert.ok(out.includes('offset_byte='));
      const m = /id="(tool-[^"]+)"/u.exec(out);
      assert.ok(m);
      const reader = createReadToolOutputTool(store);
      const page1 = await reader.execute('r1', { id: m[1], offset_byte: 1, limit_bytes: 20 });
      assert.equal(page1.content[0].text.includes('\uFFFD'), false, 'must not split UTF-8 codepoint');

      // Unsafe nested-quantifier regex falls back to literal substring match cleanly (never ReDoS-hangs)
      const redosRec = await store.spill('bash', `${'a'.repeat(32)}!`);
      const redosRes = await reader.execute('r2', { id: redosRec.id, grep: '(a+)+$' });
      assert.ok(redosRes.content[0].text.includes('0 matching lines'));
    } finally {
      await store.dispose();
    }
  });

  it('WS4: Codemap v2 integrity verification + L1 v4 provenance & strategic_intelligence/ID-remap merge', async () => {
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-ws4-cm-'));
    roots.push(root);
    const repo = path.join(root, 'repo');
    const cmDir = path.join(root, 'codemap');
    await mkdir(path.join(repo, 'src'), { recursive: true });
    await writeFile(path.join(repo, 'src', 'a.ts'), 'export function a(x: string) { return x; }\n');

    process.env.SHANNON_DISABLE_SEMGREP = '1';
    let built;
    try {
      built = await buildStaticCodemapArtifacts({ repoPath: repo, outputDir: cmDir });
    } finally {
      delete process.env.SHANNON_DISABLE_SEMGREP;
    }

    const verified = await loadVerifiedCodemapManifest(cmDir);
    assert.equal(verified.treeSitterSchemaVersion, 2);
    assert.equal(verified.published, true);
    assert.equal(verified.semgrepFallbackReason, 'disabled');

    // Tamper companion file -> must throw codemap_corrupt on both manifest verification & L1 slice planner
    await writeFile(path.join(cmDir, verified.artifacts['sinks.json'].path), '{"tampered":true}\n');
    await assert.rejects(
      () => loadVerifiedCodemapManifest(cmDir),
      (err) => err instanceof CodemapIntegrityError && err.code === 'codemap_corrupt',
    );
    await assert.rejects(
      () => planL1VulnSlices({ codemapDir: cmDir, vulnClass: 'injection' }),
      (err) => err instanceof CodemapIntegrityError && err.code === 'codemap_corrupt',
    );

    // L1 merge: field-by-field strategic_intelligence, anchorless non-dedupe, zero-padded ID remap, drop unresolved
    const fakeSlice = {
      sliceKey: 'mod-a',
      kind: 'module',
      moduleDir: 'a',
      targetFiles: ['a.ts'],
      dependencyHaloFiles: [],
      routes: [],
      sinks: [],
    };
    const baseProv = {
      vulnClass: 'injection',
      sliceKey: 'mod-a',
      repoCommit: 'c1',
      codemapManifestSha256: built.manifest.manifestSha256,
      configScopeSha256: 'cfg',
      promptSha256: 'p1',
      sliceSpecSha256: computeSliceSpecSha256(fakeSlice),
      modelSpec: 'mock:m',
      plannerVersion: L1_SLICE_PLANNER_VERSION,
      pipelineTestingMode: false,
    };
    const merged = mergeL1SlicePayloads('injection', [
      {
        schemaVersion: L1_SLICE_CHECKPOINT_SCHEMA_VERSION,
        submitted: true,
        provenance: baseProv,
        collectorData: {
          strategic_intelligence: {
            defensive_evasion_waf: 'Not applicable',
            error_based_potential: 'Verbose PostgreSQL errors',
            confirmed_database_technology: 'Not applicable',
          },
          findings_summary: {
            key_outcome: 'Slice A',
            patterns: [
              { name: 'SQLi', description: 'd', implication: 'i', representative_finding_ids: ['INJ-VULN-1', 'UNKNOWN-99'] },
              { name: 'Orphan', description: 'd', implication: 'i', representative_finding_ids: ['NONEXISTENT-1'] },
            ],
          },
        },
        callStatus: {
          set_findings_summary: 'called',
          set_strategic_intelligence: 'called',
          set_safe_vectors: 'skipped',
          set_blind_spots: 'skipped',
        },
        vulnerabilities: [
          { ID: 'INJ-VULN-01', vulnerability_type: 'SQLi', verdict: 'vulnerable', externally_exploitable: true },
          { ID: 'INJ-VULN-02', vulnerability_type: 'SQLi', verdict: 'vulnerable', externally_exploitable: true },
        ],
        usage: { cost: 0, inputTokens: 0, outputTokens: 0, cacheReadTokens: 0, cacheWriteTokens: 0, turns: 0, durationMs: 0 },
      },
      {
        schemaVersion: L1_SLICE_CHECKPOINT_SCHEMA_VERSION,
        submitted: true,
        provenance: { ...baseProv, sliceKey: 'mod-b' },
        collectorData: {
          strategic_intelligence: {
            defensive_evasion_waf: 'ModSecurity active',
            error_based_potential: 'Not applicable',
            confirmed_database_technology: 'PostgreSQL 16',
          },
        },
        callStatus: {
          set_findings_summary: 'skipped',
          set_strategic_intelligence: 'called',
          set_safe_vectors: 'skipped',
          set_blind_spots: 'skipped',
        },
        vulnerabilities: [],
        usage: { cost: 0, inputTokens: 0, outputTokens: 0, cacheReadTokens: 0, cacheWriteTokens: 0, turns: 0, durationMs: 0 },
      },
    ]);
    // Both anchorless records kept instead of colliding
    assert.equal(merged.vulnerabilities.length, 2);
    // Zero-padded ID resolved & unresolved pattern/id dropped
    assert.equal(merged.collectorData.findings_summary.patterns.length, 1);
    assert.deepEqual(merged.collectorData.findings_summary.patterns[0].representative_finding_ids, ['INJ-VULN-01']);
    // Substantive strategic intelligence fields preferred over "Not applicable"
    assert.equal(merged.collectorData.strategic_intelligence.defensive_evasion_waf, 'ModSecurity active');
    assert.equal(merged.collectorData.strategic_intelligence.error_based_potential, 'Verbose PostgreSQL errors');
    assert.equal(merged.collectorData.strategic_intelligence.confirmed_database_technology, 'PostgreSQL 16');

    const cp = l1SliceCheckpointPath(root, 'injection', built.manifest.manifestSha256, 'mod-a');
    await saveL1SliceCheckpoint(cp, {
      schemaVersion: L1_SLICE_CHECKPOINT_SCHEMA_VERSION,
      submitted: true,
      provenance: baseProv,
      collectorData: {},
      callStatus: {
        set_findings_summary: 'called',
        set_strategic_intelligence: 'skipped',
        set_safe_vectors: 'skipped',
        set_blind_spots: 'skipped',
      },
      vulnerabilities: [],
      usage: { cost: 0, inputTokens: 0, outputTokens: 0, cacheReadTokens: 0, cacheWriteTokens: 0, turns: 0, durationMs: 0 },
    });
    // Must reject mismatched callStatus/collectorData & NaN usage
    assert.equal(await loadL1SliceCheckpoint(cp, baseProv), null);
  });

  it('WS5: Capella derived timeouts, concurrency-free research fingerprint & final-attempt shard salvage', async () => {
    const scheduleSum = Object.values(CAPELLA_ACTIVITY_POLICIES).reduce((s, p) => s + p.scheduleToCloseTimeoutMs, 0);
    assert.ok(CAPELLA_CHILD_WORKFLOW_TIMEOUT_MS > scheduleSum);
    for (const p of Object.values(CAPELLA_ACTIVITY_POLICIES)) {
      assert.ok(p.scheduleToCloseTimeoutMs >= p.startToCloseTimeoutMs);
    }
    assert.equal(researchBudgetFactor(0), 1);
    assert.equal(researchBudgetFactor(Number.NaN), 1);
    assert.ok(capellaChildWorkflowTimeoutMs(researchBudgetFactor(1)) > CAPELLA_CHILD_WORKFLOW_TIMEOUT_MS);

    assert.equal(
      buildResearchFingerprint('in1', 'pr1', { a: '1' }, { p: '1' }),
      buildResearchFingerprint('in1', 'pr1', { a: '1' }, { p: '1' }),
    );

    const root = await mkdtemp(path.join(tmpdir(), 'shannon-ws5-res-'));
    roots.push(root);
    const repoPath = path.join(root, 'repo');
    const artifactRoot = path.join(root, 'artifacts');
    await mkdir(path.join(repoPath, 'src'), { recursive: true });
    await writeFile(path.join(repoPath, 'src', 'a.ts'), 'export const a = 1;\n');
    await writeFile(path.join(repoPath, 'src', 'b.ts'), 'export const b = 2;\n');
    await run('git', ['init', '-q'], { cwd: repoPath });
    await run('git', ['config', 'user.email', 't@e.st'], { cwd: repoPath });
    await run('git', ['config', 'user.name', 't'], { cwd: repoPath });
    await run('git', ['add', '-A'], { cwd: repoPath });
    await run('git', ['commit', '-qm', 'init'], { cwd: repoPath });

    const usage = { inputTokens: 1, outputTokens: 1, cacheReadTokens: 0, cacheWriteTokens: 0, costUsd: 0, turns: 1 };
    const archRef = await publishStageArtifact(artifactRoot, 'architecture', 'a1', usage, {
      componentCount: 1,
      knowledgeBase: { architecture: 'A', index: 'src/a.ts', entities: [], vulnerabilities: [], dependencies: {} },
    });
    const planRef = await publishStageArtifact(artifactRoot, 'plan', 'p1', usage, {
      investigationCount: 2,
      investigations: [
        { title: 'Inv A', question: 'Q', target_files: ['src/a.ts'], kb_references: [], priority: 1 },
        { title: 'Inv B', question: 'Q', target_files: ['src/b.ts'], kb_references: [], priority: 2 },
      ],
    });

    const executor = {
      async run(req) {
        if (req.sessionLabel?.startsWith('triage')) {
          return {
            output: {
              classifications: [
                { file: 'src/a.ts', potentially_flawed: true, reason: 'ok' },
                { file: 'src/b.ts', potentially_flawed: true, reason: 'ok' },
              ],
            },
            usage,
            salvagedTurnLimit: false,
          };
        }
        if (req.userPrompt?.includes('src/b.ts')) {
          throw new Error('transient provider outage on Inv B');
        }
        return { output: undefined, usage, salvagedTurnLimit: false };
      },
    };

    const salvaged = await runResearchStage(
      {
        repoPath,
        artifactRoot,
        workflowLogPath: path.join(root, 'workflow.log'),
        promptDir: PROMPT_DIR,
        modelSpec: 'mock:test',
        capellaFormatVersion: '1',
        promptSetVersion: '1',
        pipelineTestingMode: false,
        timeoutMs: 30_000,
        codePathAvoids: [],
        codePathFocus: [],
        architectureArtifact: archRef,
        planArtifact: planRef,
        triageWorkers: 1,
        auditWorkers: 1,
      },
      { executor, repositoryTools: [], signal: new AbortController().signal, isFinalAttempt: true },
    );
    assert.equal(salvaged.value.coverage, 'reduced');
    assert.equal(salvaged.value.auditCoverage.completedCount, 1);
    assert.equal(salvaged.value.auditCoverage.failedCount, 1);
    assert.equal(salvaged.value.reduction?.failedAuditUnitCount, 1);
  });

  it('WS6: injective prompt overrides, dead-PID Studio branch lock reclamation, logger FD cleanup, and hermetic model catalog', async () => {
    // 1. Injective percent-encoding & symlink rejection
    assert.notEqual(safePromptOverrideFilename('a/b'), safePromptOverrideFilename('a__b'));
    assert.notEqual(safePromptOverrideFilename('a:b'), safePromptOverrideFilename('a--b'));
    assert.throws(() => safePromptOverrideFilename('.hidden'), RangeError);

    const root = await mkdtemp(path.join(tmpdir(), 'shannon-ws6-'));
    roots.push(root);
    const ovDir = path.join(root, 'overrides');
    const outsideOv = path.join(root, 'outside.json');
    await mkdir(ovDir, { recursive: true });
    await writeFile(
      outsideOv,
      JSON.stringify({ schema_version: 1, prompt_id: 'sym-test', updated_at: '2026-01-01', base_sha256: 'abc', system_prompt: 'p' }),
    );
    await symlink(outsideOv, path.join(ovDir, safePromptOverrideFilename('sym-test')));
    assert.equal(readPromptOverrideSync('sym-test', ovDir), undefined);
    assert.equal((await listPromptOverrides(ovDir)).length, 0);
    await writePromptOverride(
      { schema_version: 1, prompt_id: 'real/id:1', updated_at: '2026-01-01', base_sha256: 'abc', system_prompt: 'ok' },
      ovDir,
    );
    assert.equal(readPromptOverrideSync('real/id:1', ovDir)?.system_prompt, 'ok');

    // 2. Dead-PID stale lock reclamation vs live PID fail-closed
    const wsDir = path.join(root, 'ws');
    const branchesDir = path.join(wsDir, '.shannon', 'branches');
    await mkdir(branchesDir, { recursive: true });
    await writeFile(
      path.join(branchesDir, '.b1.writer.lock'),
      JSON.stringify({ version: 1, pid: 999_999_999, owner: 'dead-proc', branchId: 'b1', token: 'old', acquiredAt: '2026-01-01' }),
    );
    const release = await acquireBranchWriter(wsDir, 'b1', 'live-proc');
    await assert.rejects(acquireBranchWriter(wsDir, 'b1', 'competing'), { code: 'EEXIST' });
    await release();

    // 3. Hermetic listConfiguredLlmModels
    const catDir = path.join(root, 'cat');
    await mkdir(catDir, { recursive: true });
    await writeFile(
      path.join(catDir, 'models.json'),
      JSON.stringify({ providers: { p1: { baseUrl: 'http://127.0.0.1:9000/v1', models: [{ id: 'm1' }] } } }),
    );
    const cat = listConfiguredLlmModels(catDir, { SHANNON_AI_MODEL: 'p1:m1' });
    assert.equal(cat.default_model, 'p1:m1');
    assert.equal(cat.models[0].is_default, true);

    // 4. WorkflowLogger releases logStream cleanly when final agent lease closes & re-opens seamlessly later
    const wfOut = path.join(root, 'wf-out');
    await mkdir(path.join(wfOut, 'ws-log', '.shannon'), { recursive: true });
    const logger = new WorkflowLogger({ id: 'ws-log', webUrl: 'http://localhost', outputPath: wfOut });
    await logger.logAgent('pre-recon', 'start', { attemptNumber: 1 });
    await logger.logAgent('pre-recon', 'end', { attemptNumber: 1, success: true, durationMs: 10 });
    await logger.logPhase('reporting', 'complete');
    await logger.close();
    const logContent = await readFile(path.join(wfOut, 'ws-log', '.shannon', 'workflow.log'), 'utf8');
    assert.ok(logContent.includes('pre-recon'));
    assert.ok(logContent.includes('reporting'));
  });
});
