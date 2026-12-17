#!/usr/bin/env node

import assert from 'node:assert/strict';
import fs from 'node:fs';
import { cp, mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  createStudioServer,
  discoverWorkspaceRepoCandidates,
  listConfiguredLlmModels,
  resolveConfiguredLlmEnv,
  rewriteLocalhostForDocker,
  startManagedMockLlm,
  StudioRunStore as StudioSettingsRunStore,
} from '../apps/studio-server/dist/index.js';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const BUILT_IN_PROMPTS_DIR = path.join(REPO_ROOT, 'apps', 'worker', 'prompts');
const BUILT_STATIC_DIR = path.join(REPO_ROOT, 'apps', 'studio-web', 'dist');

async function seedSyntheticWorkspace(workspacesDir, workspaceName) {
  const wsDir = path.join(workspacesDir, workspaceName);
  const delivDir = path.join(wsDir, '.shannon', 'deliverables');
  const capellaDir = path.join(wsDir, '.shannon', 'capella');
  await mkdir(delivDir, { recursive: true });
  await mkdir(capellaDir, { recursive: true });
  await writeFile(
    path.join(wsDir, '.shannon', 'session.json'),
    JSON.stringify({
      session: {
        id: workspaceName,
        webUrl: 'http://target.local:4800',
        status: 'completed',
        createdAt: new Date().toISOString(),
      },
    }),
    'utf8',
  );
  await writeFile(path.join(delivDir, 'pre_recon_deliverable.md'), '# Pre-Recon\nEndpoints found.\n', 'utf8');
  await writeFile(path.join(delivDir, 'recon_deliverable.md'), '# Recon\nAuth surface mapped.\n', 'utf8');
  await writeFile(path.join(delivDir, 'injection_analysis_deliverable.md'), '# Injection L1\nCandidate SQLi.\n', 'utf8');
  await writeFile(path.join(delivDir, 'xss_analysis_deliverable.md'), '# XSS L1\nCandidate reflected XSS.\n', 'utf8');
  await writeFile(
    path.join(delivDir, 'injection_exploitation_queue.json'),
    JSON.stringify({
      vulnerabilities: [
        {
          ID: 'SQLI-1',
          vulnerability_type: 'SQL Injection',
          title: 'Raw query string in /search',
          source: 'src/search.go:42',
          severity: 'high',
          confidence: 'high',
        },
        {
          ID: 'SQLI-2',
          vulnerability_type: 'SQL Injection',
          title: 'Sort parameter interpolation in /list',
          source: 'src/list.go:19',
          severity: 'medium',
          confidence: 'medium',
        },
      ],
    }),
    'utf8',
  );
  await writeFile(
    path.join(delivDir, 'auth_exploitation_queue.json'),
    JSON.stringify({
      vulnerabilities: [
        {
          ID: 'AUTH-1',
          vulnerability_type: 'Broken Auth',
          title: 'Missing CSRF on /token',
          source: 'src/auth.go:88',
          severity: 'medium',
          confidence: 'medium',
        },
      ],
    }),
    'utf8',
  );
  await writeFile(path.join(capellaDir, 'capella.sarif'), JSON.stringify({ version: '2.1.0', runs: [] }), 'utf8');
  return wsDir;
}

async function reqJson(baseUrl, reqPath, init = {}) {
  const res = await fetch(`${baseUrl}${reqPath}`, {
    ...init,
    headers: {
      'Content-Type': 'application/json',
      ...(init.headers ?? {}),
    },
  });
  const text = await res.text();
  const data = text.length > 0 ? JSON.parse(text) : {};
  return { status: res.status, headers: res.headers, data };
}

test('studio-server: decoupled flows (single_step, multi_step, zero_llm_e2e), Quick Runs, Prompt snapshots & bounds', async (t) => {
  const tmpRoot = await mkdtemp(path.join(os.tmpdir(), 'shannon-studio-test-'));
  t.after(async () => {
    await rm(tmpRoot, { recursive: true, force: true });
  });

  const workspacesDir = path.join(tmpRoot, 'workspaces');
  const studioStateDir = path.join(tmpRoot, '.shannon-studio');
  const overridesDir = path.join(studioStateDir, 'prompt-overrides');
  const promptDirCopy = path.join(tmpRoot, 'prompts-copy');
  await mkdir(workspacesDir, { recursive: true });
  await mkdir(overridesDir, { recursive: true });
  await cp(BUILT_IN_PROMPTS_DIR, promptDirCopy, {
    recursive: true,
    filter: (src) => !/^(?:exploit-|_exploit-scope|exploitation$)/.test(path.basename(src)),
  });

  const wsName = 'demo-scan';
  const wsDir = await seedSyntheticWorkspace(workspacesDir, wsName);

  const recordedPlans = [];
  const server = createStudioServer({
    workspacesDir,
    overridesDir,
    studioStateDir,
    promptDir: promptDirCopy,
    staticDir: BUILT_STATIC_DIR,
    runExecutor: async (ctx) => {
      if (ctx.run.flow_kind === 'zero_llm_e2e') {
        assert.equal(
          fs.existsSync(path.join(ctx.plan.deliverablesDir, 'injection_exploitation_queue.json')),
          false,
          'zero_llm_e2e must start with an empty clean deliverables dir',
        );
      }
      recordedPlans.push({ run: ctx.run, plan: ctx.plan });
      if (ctx.run.run_mode === 'quick' && ctx.run.entry_stage === 'L2') {
        await writeFile(
          path.join(ctx.plan.deliverablesDir, 'injection_reconciliation_manifest.json'),
          JSON.stringify({ reconciled: ['injection'], targeted: true }),
          'utf8',
        );
      }
      ctx.emit('info', `Executed ${ctx.run.entry_stage}->${ctx.plan.stopAfterStage} (${ctx.plan.llmBackend})`, ctx.run.entry_stage);
      return { workflowId: `test-wf-${ctx.run.run_id}` };
    },
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(async () => {
    await new Promise((resolve) => { server.close(resolve); server.closeAllConnections(); });
  });
  const addr = server.address();
  assert.ok(addr && typeof addr === 'object');
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  // 1. Static SPA, health, concurrency bounds (12), fixtures & workspace settings
  if (fs.existsSync(path.join(BUILT_STATIC_DIR, 'index.html'))) {
    const htmlRes = await fetch(`${baseUrl}/`);
    assert.equal(htmlRes.status, 200);
    const html = await htmlRes.text();
    assert.match(html, /Shannon Studio/);
  }

  const health = await reqJson(baseUrl, '/api/health');
  assert.equal(health.status, 200);
  assert.equal(health.data.ok, true);
  assert.equal(typeof health.data.engine_git_branch, 'string');
  assert.ok(health.data.engine_git_branch.length > 0);

  const bounds = await reqJson(baseUrl, '/api/concurrency/bounds');
  assert.equal(bounds.status, 200);
  assert.equal(bounds.data.bounds.global_llm, 64);
  assert.equal(bounds.data.bounds.capella_triage, 12);
  assert.equal(bounds.data.bounds.max_lanes, 12);

  const fixtures = await reqJson(baseUrl, '/api/fixtures');
  assert.equal(fixtures.status, 200);
  assert.ok(fixtures.data.fixtures.some((f) => f.workspace === wsName && f.branch_id === 'main'));

  const modelsRes = await reqJson(baseUrl, '/api/models');
  assert.equal(modelsRes.status, 200);
  assert.equal(Array.isArray(modelsRes.data.models), true);

  const settingsGet = await reqJson(baseUrl, `/api/workspaces/${wsName}/settings`);
  assert.equal(settingsGet.status, 200);
  assert.equal(settingsGet.data.settings.web_url, 'http://target.local:4800');

  const settingsPut = await reqJson(baseUrl, `/api/workspaces/${wsName}/settings`, {
    method: 'PUT',
    body: JSON.stringify({ web_url: 'http://custom:4800', repo_path: '/repos/custom' }),
  });
  assert.equal(settingsPut.status, 200);
  assert.equal(settingsPut.data.settings.repo_path, '/repos/custom');

  // Non-loopback origin rejection
  const corsReject = await fetch(`${baseUrl}/api/health`, {
    headers: { Origin: 'https://evil.example.com' },
  });
  assert.equal(corsReject.status, 403);

  // 2. Decoupled Flow Validation: single_step (real LLM only), multi_step (L*->L4 real LLM), zero_llm_e2e (global L0->L4 only)
  const singleZeroReject = await reqJson(baseUrl, `/api/workspaces/${wsName}/dispatch`, {
    method: 'POST',
    body: JSON.stringify({
      flow_kind: 'single_step',
      run_mode: 'quick',
      entry_stage: 'L2',
      stage_scope: 'single_stage',
      mode: 'active-exploit',
      llm_backend: 'zero_llm',
      mock_fixture: { workspace: wsName, branch_id: 'main' },
    }),
  });
  assert.equal(singleZeroReject.status, 400);

  const singleDownstreamReject = await reqJson(baseUrl, `/api/workspaces/${wsName}/dispatch`, {
    method: 'POST',
    body: JSON.stringify({
      flow_kind: 'single_step',
      run_mode: 'quick',
      entry_stage: 'L2',
      stage_scope: 'downstream',
      mode: 'active-exploit',
    }),
  });
  assert.equal(singleDownstreamReject.status, 400);

  const l2MiscReject = await reqJson(baseUrl, `/api/workspaces/${wsName}/dispatch`, {
    method: 'POST',
    body: JSON.stringify({
      flow_kind: 'single_step',
      run_mode: 'quick',
      source_branch_id: 'main',
      entry_stage: 'L2',
      stage_scope: 'single_stage',
      target_classes: ['miscellaneous'],
      use_capella_sarif: false,
      mode: 'active-exploit',
      llm_backend: 'real',
    }),
  });
  assert.equal(l2MiscReject.status, 400);

  const quickL2 = await reqJson(baseUrl, `/api/workspaces/${wsName}/dispatch`, {
    method: 'POST',
    body: JSON.stringify({
      flow_kind: 'single_step',
      run_mode: 'quick',
      source_branch_id: 'main',
      entry_stage: 'L2',
      stage_scope: 'single_stage',
      target_classes: ['injection'],
      target_ids: ['SQLI-1'],
      use_capella_sarif: false,
      mode: 'active-exploit',
      llm_backend: 'real',
    }),
  });
  assert.equal(quickL2.status, 202);
  const quickRunId = quickL2.data.run.run_id;
  assert.equal(quickL2.data.run.flow_kind, 'single_step');
  assert.equal(quickL2.data.run.run_mode, 'quick');
  assert.equal(quickL2.data.run.stop_after_stage, 'L2');
  assert.equal(quickL2.data.run.llm_backend, 'real');
  assert.deepEqual(quickL2.data.run.target_classes, ['injection']);
  assert.deepEqual(quickL2.data.run.target_ids, ['SQLI-1']);

  const sseQuick = await fetch(`${baseUrl}/api/runs/${encodeURIComponent(quickRunId)}/events`, { signal: AbortSignal.timeout(10_000) });
  assert.equal(sseQuick.status, 200);
  const sseQuickBody = await sseQuick.text();
  assert.match(sseQuickBody, /"status":"completed"/);
  assert.equal(sseQuickBody.match(/^event: run-end$/gm)?.length, 1);
  const lastId = [...sseQuickBody.matchAll(/^id: (\d+)$/gm)].at(-1)?.[1];
  assert.ok(lastId);
  const replay = await fetch(sseQuick.url, {
    headers: { 'Last-Event-ID': lastId },
    signal: AbortSignal.timeout(10_000),
  });
  const body = await replay.text();
  assert.doesNotMatch(body, /^event: run-event$/m);
  assert.equal(body.match(/^event: run-end$/gm)?.length, 1);
  assert.match(body, /"status":"completed"/);

  // Confirm branches list still only contains main (quick run did NOT pollute branches)
  const branchesAfterQuick = await reqJson(baseUrl, `/api/workspaces/${wsName}/branches`);
  assert.equal(branchesAfterQuick.data.branches.length, 1);

  // Inspect Quick Run outputs & risk queue
  const quickArtifacts = await reqJson(baseUrl, `/api/runs/${encodeURIComponent(quickRunId)}/artifacts`);
  assert.equal(quickArtifacts.status, 200);
  const l2Node = quickArtifacts.data.stages.find((s) => s.stage === 'L2');
  assert.ok(l2Node && l2Node.files.includes('deliverables/injection_reconciliation_manifest.json'));

  const quickRisks = await reqJson(baseUrl, `/api/runs/${encodeURIComponent(quickRunId)}/risks`);
  assert.equal(quickRisks.status, 200);
  assert.ok(quickRisks.data.manifest.items.some((i) => i.id === 'SQLI-1'));

  // Chain next single_step L3 from Quick Run deliverables (target_ids alone derives target_classes)
  const quickL3 = await reqJson(baseUrl, `/api/workspaces/${wsName}/dispatch`, {
    method: 'POST',
    body: JSON.stringify({
      flow_kind: 'single_step',
      run_mode: 'quick',
      source_run_id: quickRunId,
      entry_stage: 'L3',
      stage_scope: 'single_stage',
      target_ids: ['SQLI-1'],
      mode: 'active-exploit',
      llm_backend: 'real',
    }),
  });
  assert.equal(quickL3.status, 202);
  assert.equal(quickL3.data.run.flow_kind, 'single_step');
  assert.deepEqual(quickL3.data.run.target_classes, ['injection']);
  await (await fetch(`${baseUrl}/api/runs/${encodeURIComponent(quickL3.data.run.run_id)}/events`, { signal: AbortSignal.timeout(10_000) })).text();

  // Promote Quick Run to a formal branch & verify
  const promoteRes = await reqJson(baseUrl, `/api/runs/${encodeURIComponent(quickRunId)}/promote`, {
    method: 'POST',
    body: JSON.stringify({ branch_id: 'promoted-l2', notes: 'from quick test' }),
  });
  assert.equal(promoteRes.status, 201);
  assert.equal(promoteRes.data.branch.branch_id, 'promoted-l2');

  // Verify started plan state for L2 explicit class + item selection
  const planL2 = recordedPlans.find((p) => p.run.run_id === quickRunId);
  assert.ok(planL2);
  assert.deepEqual(planL2.plan.targetClasses, ['injection']);
  assert.deepEqual(planL2.plan.selectedIdsByClass, { injection: ['SQLI-1'] });
  assert.equal(planL2.plan.useCapellaSarif, false);

  // multi_step validation + dispatch (L2 -> L4)
  const multiZeroReject = await reqJson(baseUrl, `/api/workspaces/${wsName}/dispatch`, {
    method: 'POST',
    body: JSON.stringify({
      flow_kind: 'multi_step',
      run_mode: 'quick',
      entry_stage: 'L2',
      stage_scope: 'downstream',
      mode: 'active-exploit',
      llm_backend: 'zero_llm',
      mock_fixture: { workspace: wsName, branch_id: 'main' },
    }),
  });
  assert.equal(multiZeroReject.status, 400);

  const multiSingleReject = await reqJson(baseUrl, `/api/workspaces/${wsName}/dispatch`, {
    method: 'POST',
    body: JSON.stringify({
      flow_kind: 'multi_step',
      run_mode: 'quick',
      entry_stage: 'L2',
      stage_scope: 'single_stage',
      mode: 'active-exploit',
    }),
  });
  assert.equal(multiSingleReject.status, 400);

  const multiL2 = await reqJson(baseUrl, `/api/workspaces/${wsName}/dispatch`, {
    method: 'POST',
    body: JSON.stringify({
      flow_kind: 'multi_step',
      run_mode: 'quick',
      source_branch_id: 'main',
      entry_stage: 'L2',
      stage_scope: 'downstream',
      mode: 'active-exploit',
      llm_backend: 'real',
    }),
  });
  assert.equal(multiL2.status, 202);
  assert.equal(multiL2.data.run.flow_kind, 'multi_step');
  assert.equal(multiL2.data.run.stop_after_stage, 'L4');
  assert.deepEqual(multiL2.data.run.target_ids, []);
  await (await fetch(`${baseUrl}/api/runs/${encodeURIComponent(multiL2.data.run.run_id)}/events`, { signal: AbortSignal.timeout(10_000) })).text();
  const planMultiL2 = recordedPlans.find((p) => p.run.run_id === multiL2.data.run.run_id);
  assert.ok(planMultiL2);
  assert.deepEqual(planMultiL2.plan.selectedIdsByClass, {});
  await reqJson(baseUrl, `/api/runs/${encodeURIComponent(multiL2.data.run.run_id)}`, { method: 'DELETE' });

  // zero_llm_e2e validation + clean-slate L0 -> L4 execution
  const e2eMissingFix = await reqJson(baseUrl, `/api/workspaces/${wsName}/dispatch`, {
    method: 'POST',
    body: JSON.stringify({
      flow_kind: 'zero_llm_e2e',
      entry_stage: 'L0',
      mode: 'mock-replay',
    }),
  });
  assert.equal(e2eMissingFix.status, 400);

  const e2eNonL0Reject = await reqJson(baseUrl, `/api/workspaces/${wsName}/dispatch`, {
    method: 'POST',
    body: JSON.stringify({
      flow_kind: 'zero_llm_e2e',
      entry_stage: 'L2',
      mode: 'mock-replay',
      mock_fixture: { workspace: wsName, branch_id: 'main' },
    }),
  });
  assert.equal(e2eNonL0Reject.status, 400);

  const e2eBranchReject = await reqJson(baseUrl, `/api/workspaces/${wsName}/dispatch`, {
    method: 'POST',
    body: JSON.stringify({
      flow_kind: 'zero_llm_e2e',
      run_mode: 'branch',
      branch_id: 'promoted-l2',
      entry_stage: 'L0',
      mode: 'mock-replay',
      mock_fixture: { workspace: wsName, branch_id: 'main' },
    }),
  });
  assert.equal(e2eBranchReject.status, 400);

  const e2eOk = await reqJson(baseUrl, `/api/workspaces/${wsName}/dispatch`, {
    method: 'POST',
    body: JSON.stringify({
      flow_kind: 'zero_llm_e2e',
      run_mode: 'quick',
      entry_stage: 'L0',
      stage_scope: 'downstream',
      stop_after_stage: 'L4',
      mode: 'mock-replay',
      llm_backend: 'zero_llm',
      mock_fixture: { workspace: wsName, branch_id: 'main' },
      concurrency: { capella_triage: 12, max_lanes: 12 },
    }),
  });
  assert.equal(e2eOk.status, 202);
  assert.equal(e2eOk.data.run.flow_kind, 'zero_llm_e2e');
  assert.equal(e2eOk.data.run.entry_stage, 'L0');
  assert.equal(e2eOk.data.run.stop_after_stage, 'L4');
  assert.equal(e2eOk.data.run.llm_backend, 'zero_llm');
  await (await fetch(`${baseUrl}/api/runs/${encodeURIComponent(e2eOk.data.run.run_id)}/events`, { signal: AbortSignal.timeout(10_000) })).text();
  await reqJson(baseUrl, `/api/runs/${encodeURIComponent(e2eOk.data.run.run_id)}`, { method: 'DELETE' });

  // Verify L2 item-level slicing + SARIF filtering helper (`prepareTargetedL2Inputs`) & stage repo_path rules
  const { StudioRunStore, prepareTargetedL2Inputs, stageRangeRequiresSourceRepo } = await import(
    '../apps/studio-server/dist/index.js'
  );
  assert.equal(stageRangeRequiresSourceRepo('L2', 'L2', 'real'), false);
  assert.equal(stageRangeRequiresSourceRepo('L4', 'L4', 'real'), false);
  assert.equal(stageRangeRequiresSourceRepo('L0', 'L4', 'zero_llm'), false);
  assert.equal(stageRangeRequiresSourceRepo('L2', 'L4', 'real'), true);
  assert.equal(stageRangeRequiresSourceRepo('L3', 'L3', 'real'), true);
  assert.equal(stageRangeRequiresSourceRepo('L1', 'L1', 'real'), true);
  const { execFileSync } = await import('node:child_process');
  const seedL2SliceFixture = async (subName) => {
    const baseDir = path.join(tmpRoot, subName);
    const dDir = path.join(baseDir, 'deliverables');
    const cDir = path.join(baseDir, 'capella');
    await mkdir(dDir, { recursive: true });
    await mkdir(cDir, { recursive: true });
    execFileSync('git', ['init', '-q'], { cwd: dDir });
    execFileSync('git', ['config', 'user.email', 'test@local'], { cwd: dDir });
    execFileSync('git', ['config', 'user.name', 'Test'], { cwd: dDir });
    await writeFile(
      path.join(dDir, 'injection_exploitation_queue.json'),
      JSON.stringify({
        vulnerabilities: [
          { ID: 'INJ-VULN-01', vulnerability_type: 'SQLi' },
          { ID: 'INJ-VULN-02', vulnerability_type: 'PathTraversal' },
          { ID: 'INJ-VULN-03', vulnerability_type: 'LFI' },
        ],
      }),
      'utf8',
    );
    execFileSync('git', ['add', '-A'], { cwd: dDir });
    execFileSync('git', ['commit', '-qm', 'L1 producer queue'], { cwd: dDir });

    await writeFile(
      path.join(dDir, 'injection_exploitation_queue.json'),
      JSON.stringify({
        vulnerabilities: [
          {
            ID: 'INJ-01',
            vulnerability_type: 'SQLi',
            sast_source_location: { file: 'api/routes/downloads.go', line: 25, rule_id: 'CWE-89' },
          },
          { ID: 'INJ-02', vulnerability_type: 'PathTraversal' },
        ],
      }),
      'utf8',
    );
    await writeFile(
      path.join(dDir, 'injection_reconciliation_manifest.json'),
      JSON.stringify({
        lineage: {
          'INJ-01': { primary: 'INJ-SAST-01', absorbed: ['INJ-VULN-01'] },
          'INJ-02': { primary: 'INJ-VULN-02', absorbed: [] },
        },
      }),
      'utf8',
    );
    await writeFile(
      path.join(cDir, 'capella.sarif'),
      JSON.stringify({
        runs: [
          {
            properties: { repository: 'demo', totalFindings: 2 },
            results: [
              {
                ruleId: 'CWE-89',
                locations: [{ physicalLocation: { artifactLocation: { uri: 'api/routes/downloads.go' }, region: { startLine: 25 } } }],
              },
              {
                ruleId: 'CWE-79',
                locations: [{ physicalLocation: { artifactLocation: { uri: 'api/routes/search.go' }, region: { startLine: 10 } } }],
              },
            ],
          },
        ],
      }),
      'utf8',
    );
    return { dDir, cDir };
  };

  const fixA = await seedL2SliceFixture('l2-slice-a');
  await prepareTargetedL2Inputs({
    deliverablesDir: fixA.dDir,
    capellaDir: fixA.cDir,
    targetClasses: ['injection'],
    targetIdsByClass: { injection: ['INJ-02'] },
    useCapellaSarif: true,
    emit: () => {},
  });
  const slicedA = JSON.parse(fs.readFileSync(path.join(fixA.dDir, 'injection_exploitation_queue.json'), 'utf8'));
  assert.deepEqual(slicedA.vulnerabilities.map((v) => v.ID), ['INJ-VULN-02']);
  assert.equal(fs.existsSync(path.join(fixA.dDir, 'injection_reconciliation_manifest.json')), false);
  const sarifA = JSON.parse(fs.readFileSync(path.join(fixA.cDir, 'capella.sarif'), 'utf8'));
  assert.equal(sarifA.runs[0].results.length, 0);
  assert.equal(sarifA.runs[0].properties.totalFindings, 0);

  const fixB = await seedL2SliceFixture('l2-slice-b');
  await prepareTargetedL2Inputs({
    deliverablesDir: fixB.dDir,
    capellaDir: fixB.cDir,
    targetClasses: ['injection'],
    targetIdsByClass: { injection: ['INJ-01'] },
    useCapellaSarif: true,
    emit: () => {},
  });
  const slicedB = JSON.parse(fs.readFileSync(path.join(fixB.dDir, 'injection_exploitation_queue.json'), 'utf8'));
  assert.deepEqual(slicedB.vulnerabilities.map((v) => v.ID), ['INJ-VULN-01']);
  const sarifB = JSON.parse(fs.readFileSync(path.join(fixB.cDir, 'capella.sarif'), 'utf8'));
  assert.deepEqual(sarifB.runs[0].results.map((r) => r.ruleId), ['CWE-89']);
  assert.equal(sarifB.runs[0].properties.totalFindings, 1);

  // Verify real managed Zero-LLM mock server starts and answers /health
  const runStore = new StudioRunStore(studioStateDir);
  const mockHandle = await startManagedMockLlm({
    repoRoot: REPO_ROOT,
    workspacesDir,
    runStore,
    runId: quickRunId,
    fixture: { workspace: wsName, branch_id: 'main' },
    emit: () => {},
  });
  try {
    const mockHealth = await fetch(`http://127.0.0.1:${mockHandle.port}/health`);
    assert.equal(mockHealth.status, 200);
    assert.equal(fs.existsSync(mockHandle.modelsConfigPath), true);
  } finally {
    await mockHandle.stop();
  }

  // Delete Quick Runs
  const delQuick = await reqJson(baseUrl, `/api/runs/${encodeURIComponent(quickL3.data.run.run_id)}`, {
    method: 'DELETE',
  });
  assert.equal(delQuick.status, 200);
  await reqJson(baseUrl, `/api/workspaces/${wsName}/branches/promoted-l2`, { method: 'DELETE' });

  // 3. Branch Mode + Protection + Prompt Workbench CRUD
  const forkMainFail = await reqJson(baseUrl, `/api/workspaces/${wsName}/branches`, {
    method: 'POST',
    body: JSON.stringify({ branch_id: 'main' }),
  });
  assert.equal(forkMainFail.status, 400);

  const forkOk = await reqJson(baseUrl, `/api/workspaces/${wsName}/branches`, {
    method: 'POST',
    body: JSON.stringify({ branch_id: 'fork-sqli-1', from_stage: 'L2', notes: 'debug sqli' }),
  });
  assert.equal(forkOk.status, 201);

  const traversalRead = await reqJson(
    baseUrl,
    `/api/workspaces/${wsName}/artifact?branch=fork-sqli-1&path=${encodeURIComponent('../../secret.txt')}`,
  );
  assert.equal(traversalRead.status, 400);

  const promptCatalog = await reqJson(baseUrl, '/api/prompts');
  assert.equal(promptCatalog.status, 200);
  const piEntry = promptCatalog.data.prompts.find((p) => p.engine === 'pi-txt' && p.supports_user_template);
  const capellaSysEntry = promptCatalog.data.prompts.find((p) => p.engine === 'capella-system-txt');
  assert.ok(piEntry && capellaSysEntry);

  const detailRes = await reqJson(baseUrl, `/api/prompts/${encodeURIComponent(capellaSysEntry.id)}`);
  assert.equal(detailRes.status, 200);
  assert.ok(detailRes.data.detail.readonly_runtime.tools.length > 0);

  const putOv = await reqJson(baseUrl, `/api/prompts/${encodeURIComponent(capellaSysEntry.id)}/override`, {
    method: 'PUT',
    body: JSON.stringify({ system_prompt: `${detailRes.data.detail.default_system_prompt}\n# Override` }),
  });
  assert.equal(putOv.status, 200);
  assert.equal(putOv.data.detail.summary.is_overridden, true);

  const exportRes = await reqJson(baseUrl, `/api/prompts/${encodeURIComponent(capellaSysEntry.id)}/export-to-repo`, {
    method: 'POST',
    body: '{}',
  });
  assert.equal(exportRes.status, 200);
  assert.equal(exportRes.data.detail.summary.is_overridden, false);

  const piDetail = await reqJson(baseUrl, `/api/prompts/${encodeURIComponent(piEntry.id)}`);
  await reqJson(baseUrl, `/api/prompts/${encodeURIComponent(piEntry.id)}/override`, {
    method: 'PUT',
    body: JSON.stringify({ user_template: `${piDetail.data.detail.default_user_template}\n<!-- studio-tuned -->` }),
  });

  // Reverse stage order & main branch refusal
  const reverseFail = await reqJson(baseUrl, `/api/workspaces/${wsName}/dispatch`, {
    method: 'POST',
    body: JSON.stringify({
      run_mode: 'branch',
      branch_id: 'fork-sqli-1',
      entry_stage: 'L3',
      stage_scope: 'downstream',
      stop_after_stage: 'L2',
      mode: 'active-exploit',
    }),
  });
  assert.equal(reverseFail.status, 400);

  const dispatchMainFail = await reqJson(baseUrl, `/api/workspaces/${wsName}/dispatch`, {
    method: 'POST',
    body: JSON.stringify({
      run_mode: 'branch',
      branch_id: 'main',
      entry_stage: 'L3',
      mode: 'active-exploit',
      target_ids: ['SQLI-1'],
    }),
  });
  assert.equal(dispatchMainFail.status, 400);

  const dispatchOk = await reqJson(baseUrl, `/api/workspaces/${wsName}/dispatch`, {
    method: 'POST',
    body: JSON.stringify({
      flow_kind: 'multi_step',
      run_mode: 'branch',
      branch_id: 'fork-sqli-1',
      entry_stage: 'L3',
      stage_scope: 'downstream',
      mode: 'active-exploit',
      target_ids: ['SQLI-1'],
      trigger_l4_after: true,
      concurrency: { global_llm: 6, capella_triage: 12, max_lanes: 12, lane_instances: 2 },
    }),
  });
  assert.equal(dispatchOk.status, 202);
  const runId = dispatchOk.data.run.run_id;
  const sseRes = await fetch(`${baseUrl}/api/runs/${encodeURIComponent(runId)}/events`, { signal: AbortSignal.timeout(10_000) });
  assert.equal(sseRes.status, 200);
  assert.match(await sseRes.text(), /"status":"completed"/);

  const runDetail = await reqJson(baseUrl, `/api/runs/${encodeURIComponent(runId)}`);
  assert.equal(runDetail.status, 200);
  assert.equal(runDetail.data.prompt_snapshot?.override_count, 1);
  assert.ok(runDetail.data.prompt_snapshot?.overrides.some((o) => o.prompt_id === piEntry.id));

  const snapshotFile = path.join(wsDir, '.shannon', 'branches', 'fork-sqli-1', 'runs', `${runId}.prompt-snapshot.json`);
  assert.equal(fs.existsSync(snapshotFile), true);
  assert.equal(JSON.parse(fs.readFileSync(snapshotFile, 'utf8')).override_count, 1);

  await reqJson(baseUrl, `/api/prompts/${encodeURIComponent(piEntry.id)}/override`, { method: 'DELETE' });
  await reqJson(baseUrl, `/api/workspaces/${wsName}/branches/fork-sqli-1`, { method: 'DELETE' });
});

test('StudioRunStore 4-tier workspace repo and config auto-discovery rules', async () => {
  const tmpRoot = await mkdtemp(path.join(os.tmpdir(), 'shannon-repo-discovery-'));
  try {
    const fakeRepoRoot = path.join(tmpRoot, 'shannon');
    const studioStateDir = path.join(fakeRepoRoot, '.shannon-studio');
    const workspacesDir = path.join(fakeRepoRoot, 'workspaces');
    const wsName = 'demo-app-run2-conc8';
    const wsDir = path.join(workspacesDir, wsName);
    await mkdir(path.join(wsDir, '.shannon'), { recursive: true });
    await mkdir(studioStateDir, { recursive: true });

    // Tier 3: sibling <parent>/demo-app-target/repo + config.yaml (prefix match)
    const siblingBase = path.join(tmpRoot, 'demo-app-target');
    const siblingRepo = path.join(siblingBase, 'repo');
    const siblingConfig = path.join(siblingBase, 'config.yaml');
    await mkdir(siblingRepo, { recursive: true });
    await writeFile(siblingConfig, 'rules: []\n', 'utf8');

    const store = new StudioSettingsRunStore(studioStateDir);
    const autoSettings = store.getWorkspaceSettings(wsName, wsDir);
    assert.equal(autoSettings.repo_path, path.resolve(siblingRepo));
    assert.equal(autoSettings.config_path, path.resolve(siblingConfig));
    assert.equal(autoSettings.repo_path_source, 'auto');
    assert.equal(autoSettings.config_path_source, 'auto');
    assert.ok(autoSettings.discovered_repo_candidates?.some((c) => c.repo_path === path.resolve(siblingRepo)));

    // Dedicated repos root (<repoRoot>/repos/<exact>) & SHANNON_REPOS_ROOT priority check
    const envReposRoot = path.join(tmpRoot, 'custom-repos');
    const envRepo = path.join(envReposRoot, 'demo-app');
    const envConfig = path.join(envReposRoot, 'demo-app.yml');
    await mkdir(envRepo, { recursive: true });
    await writeFile(envConfig, 'auth: {}\n', 'utf8');

    const localReposDir = path.join(fakeRepoRoot, 'repos', 'demo-app');
    await mkdir(localReposDir, { recursive: true });

    const envCandidates = discoverWorkspaceRepoCandidates(wsName, wsDir, {
      SHANNON_REPOS_ROOT: envReposRoot,
    });
    assert.equal(envCandidates[0]?.repo_path, path.resolve(envRepo));
    assert.equal(envCandidates[0]?.config_path, path.resolve(envConfig));

    // Tier 2: CLI launch.json host_repo_path / host_config_path overrides auto discovery
    const launchRepo = path.join(tmpRoot, 'launch-repo');
    const launchConfig = path.join(tmpRoot, 'launch-config.yaml');
    await mkdir(launchRepo, { recursive: true });
    await writeFile(launchConfig, 'target: launch\n', 'utf8');
    await writeFile(
      path.join(wsDir, '.shannon', 'launch.json'),
      JSON.stringify({
        schema_version: 1,
        host_repo_path: path.resolve(launchRepo),
        host_config_path: path.resolve(launchConfig),
      }),
      'utf8',
    );

    const launchSettings = store.getWorkspaceSettings(wsName, wsDir);
    assert.equal(launchSettings.repo_path, path.resolve(launchRepo));
    assert.equal(launchSettings.config_path, path.resolve(launchConfig));
    assert.equal(launchSettings.repo_path_source, 'launch');
    assert.equal(launchSettings.config_path_source, 'launch');

    // Tier 1: Saved workspace settings override launch.json and auto discovery
    const savedRepo = path.join(tmpRoot, 'saved-repo');
    const savedConfig = path.join(tmpRoot, 'saved-config.yaml');
    await mkdir(savedRepo, { recursive: true });
    await writeFile(savedConfig, 'target: saved\n', 'utf8');
    await store.saveWorkspaceSettings(wsName, {
      repo_path: path.resolve(savedRepo),
      config_path: path.resolve(savedConfig),
    });

    const savedSettings = store.getWorkspaceSettings(wsName, wsDir);
    assert.equal(savedSettings.repo_path, path.resolve(savedRepo));
    assert.equal(savedSettings.config_path, path.resolve(savedConfig));
    assert.equal(savedSettings.repo_path_source, 'saved');
    assert.equal(savedSettings.config_path_source, 'saved');
  } finally {
    await rm(tmpRoot, { recursive: true, force: true });
  }
});

test('LLM model catalog, localhost Docker rewrite, and cross-provider env resolution', async () => {
  assert.equal(rewriteLocalhostForDocker('http://127.0.0.1:8000/v1'), 'http://host.docker.internal:8000/v1');
  assert.equal(rewriteLocalhostForDocker('http://localhost:8000'), 'http://host.docker.internal:8000');

  const tmpRoot = await mkdtemp(path.join(os.tmpdir(), 'shannon-llm-env-'));
  try {
    await writeFile(
      path.join(tmpRoot, '.env'),
      [
        'SHANNON_AI_MODEL=workbuddy:deepseek-v4.1-flash',
        'SHANNON_AI_BASE_URL=http://127.0.0.1:3425/v1',
        'SHANNON_AI_API_KEY=workbuddy-secret',
      ].join('\n'),
      'utf8',
    );
    await writeFile(
      path.join(tmpRoot, 'models.json'),
      JSON.stringify({
        providers: {
          workbuddy: {
            api: 'openai-completions',
            baseUrl: 'http://host.docker.internal:3425/v1',
            models: [{ id: 'deepseek-v4.1-flash', name: 'DeepSeek' }],
          },
          'local-qwen4': {
            api: 'openai-completions',
            baseUrl: 'http://127.0.0.1:8000/v1',
            apiKey: '123',
            models: [
              {
                id: 'OpenUncensored/Qwen4-35B-A3B-Uncensored-GGUF:Q4_K_M',
                contextWindow: 524288,
                maxTokens: 16000,
                reasoning: true,
              },
            ],
          },
        },
      }),
      'utf8',
    );

    const isolatedCatalog = listConfiguredLlmModels(tmpRoot, {});
    const qwen = isolatedCatalog.models.find(
      (m) => m.spec === 'local-qwen4:OpenUncensored/Qwen4-35B-A3B-Uncensored-GGUF:Q4_K_M',
    );
    assert.ok(qwen, 'local-qwen4 model should be listed from isolated models.json');
    assert.equal(qwen.context_window, 524288);
    assert.equal(qwen.max_tokens, 16000);
    assert.equal(qwen.reasoning, true);
    assert.equal('apiKey' in qwen, false, 'catalog must not leak apiKey');
    assert.equal(isolatedCatalog.default_model, 'workbuddy:deepseek-v4.1-flash');

    const envOverrideCatalog = listConfiguredLlmModels(tmpRoot, {
      SHANNON_AI_MODEL: 'local-qwen4:OpenUncensored/Qwen4-35B-A3B-Uncensored-GGUF:Q4_K_M',
    });
    assert.equal(
      envOverrideCatalog.default_model,
      'local-qwen4:OpenUncensored/Qwen4-35B-A3B-Uncensored-GGUF:Q4_K_M',
    );

    await writeFile(
      path.join(tmpRoot, 'models.json'),
      JSON.stringify({
        providers: {
          workbuddy: {
            api: 'openai-completions',
            baseUrl: 'http://host.docker.internal:3425/v1',
            models: [{ id: 'deepseek-v4.1-flash', name: 'DeepSeek' }],
          },
          'local-qwen4': {
            api: 'openai-completions',
            baseUrl: 'http://127.0.0.1:8000/v1',
            apiKey: '123',
            models: [
              {
                id: 'OpenUncensored/Qwen4-35B-A3B-Uncensored-GGUF:Q4_K_M',
                contextWindow: 256000,
                maxTokens: 16000,
              },
            ],
          },
        },
      }),
      'utf8',
    );

    const qwenEnv = resolveConfiguredLlmEnv(
      tmpRoot,
      'local-qwen4:OpenUncensored/Qwen4-35B-A3B-Uncensored-GGUF:Q4_K_M',
      {},
    );
    assert.equal(qwenEnv.SHANNON_AI_MODEL, 'local-qwen4:OpenUncensored/Qwen4-35B-A3B-Uncensored-GGUF:Q4_K_M');
    assert.equal(qwenEnv.SHANNON_AI_BASE_URL, 'http://host.docker.internal:8000/v1');
    assert.equal(qwenEnv.SHANNON_AI_API_KEY, '123');

    const defaultEnv = resolveConfiguredLlmEnv(tmpRoot, undefined, {});
    assert.equal(defaultEnv.SHANNON_AI_MODEL, 'workbuddy:deepseek-v4.1-flash');
    assert.equal(defaultEnv.SHANNON_AI_BASE_URL, 'http://host.docker.internal:3425/v1');
    assert.equal(defaultEnv.SHANNON_AI_API_KEY, 'workbuddy-secret');
  } finally {
    await rm(tmpRoot, { recursive: true, force: true });
  }
});

test('SSE settles once when completion occurs before subscription or during replay', { timeout: 3000 }, async t => {
  t.mock.timers.enable({ apis: ['setInterval'] });
  const { EventEmitter } = await import('node:events');
  const { handleSseRunEvents } = await import('../apps/studio-server/dist/server.js');
  for (const timing of ['before-subscribe', 'during-replay', 'live', 'missed-callback', 'disconnect']) {
    const req = Object.assign(new EventEmitter(), { headers: { 'last-event-id': '1' } });
    let data = '', ends = 0, releases = 0, onEnd, onEvent;
    const res = Object.assign(new EventEmitter(), {
      writableEnded: false,
      writeHead() {},
      write(text) { data += text; },
      end() { this.writableEnded = true; ends++; },
    });
    const running = { status: 'running' }, final = { status: 'partial' };
    let state = running;
    const dispatcher = {
      getRun: () => state,
      subscribe(_id, event, settled) {
        if (timing === 'before-subscribe') state = final; // no callback for the lost notification
        onEnd = settled;
        onEvent = event;
        return () => { releases++; };
      },
      getRunEvents() {
        if (timing === 'during-replay') {
          onEvent({ seq: 2 });
          onEvent({ seq: 3 });
          onEnd(final);
        }
        return [{ seq: 1 }, { seq: 2 }];
      },
    };
    handleSseRunEvents(dispatcher, 'sample', req, res);
    if (timing === 'disconnect') res.emit('close');
    if (timing === 'live') onEnd(final);
    if (timing === 'missed-callback') {
      state = final;
      t.mock.timers.tick(15_000);
    }
    const endedBeforeLateEvent = res.writableEnded;
    res.emit('close');
    onEnd(final);
    assert.equal(endedBeforeLateEvent, true, timing);
    assert.equal(ends, 1);
    assert.equal(releases, 1);
    assert.doesNotMatch(data, /^id: 1$/m);
    assert.equal(data.match(/^id: 2$/gm)?.length, 1);
    if (timing === 'during-replay') assert.match(data, /^id: 3$/m);
    assert.equal(data.match(/^event: run-end$/gm)?.length ?? 0, timing === 'disconnect' ? 0 : 1);
  }
});
