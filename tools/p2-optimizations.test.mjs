// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { after, describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

const run = promisify(execFile);
const HERE = path.dirname(fileURLToPath(import.meta.url));
const PROMPT_DIR = path.resolve(HERE, '..', 'apps', 'worker', 'prompts');

const { createQueueSubmitTool } = await import('../apps/worker/dist/ai/queue-schemas.js');
const { isProducerId } = await import('../apps/worker/dist/ai/reconciliation/refs.js');
const { createRelayController } = await import('../apps/worker/dist/ai/pi/session-relay.js');
const {
  createReadToolOutputTool,
  createToolOutputSpillStore,
} = await import('../apps/worker/dist/ai/pi/tool-output-truncation.js');
const {
  computeCodemapManifestSha256,
} = await import('../apps/worker/dist/services/codemap/builder.js');
const {
  CODEMAP_ARTIFACT_NAMES,
  TREE_SITTER_SCHEMA_VERSION,
} = await import('../apps/worker/dist/services/codemap/types.js');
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
const { publishStageArtifact } = await import('../apps/worker/dist/ai/sast/capella/artifacts.js');
const { runResearchStage } = await import('../apps/worker/dist/ai/sast/capella/stages/research.js');

const ZERO_SKIPS = {
  ignoredDirs: 0,
  avoided: 0,
  symlinks: 0,
  outsideRoot: 0,
  emptyFiles: 0,
  oversizedFiles: 0,
  maxFilesTruncated: 0,
  binaryFiles: 0,
  unreadableFiles: 0,
};

async function writeCodemapV2Fixture(
  codemapDir,
  { scaleTier = 'medium', repoMap = '# Repo Map\n', routes = [], sinks = [], edges = [], pageRank = {}, symbols = [], unsupportedFiles = [] } = {},
) {
  const genId = createHash('sha256').update(`${codemapDir}:${scaleTier}:${repoMap}`).digest('hex').slice(0, 16);
  const genDir = path.join(codemapDir, 'generations', genId);
  await mkdir(genDir, { recursive: true });
  const contents = {
    'repo_map.md': repoMap,
    'symbols.json': `${JSON.stringify({ schemaVersion: TREE_SITTER_SCHEMA_VERSION, symbols, unsupportedFiles }, null, 2)}\n`,
    'graph.json': `${JSON.stringify({ schemaVersion: TREE_SITTER_SCHEMA_VERSION, edges, pageRank }, null, 2)}\n`,
    'sinks.json': `${JSON.stringify({ schemaVersion: TREE_SITTER_SCHEMA_VERSION, sinks }, null, 2)}\n`,
    'routes_static.json': `${JSON.stringify({ schemaVersion: TREE_SITTER_SCHEMA_VERSION, routes }, null, 2)}\n`,
  };
  const artifacts = {};
  for (const name of CODEMAP_ARTIFACT_NAMES) {
    const buf = Buffer.from(contents[name], 'utf8');
    await writeFile(path.join(genDir, name), buf);
    artifacts[name] = {
      path: `generations/${genId}/${name}`,
      sha256: createHash('sha256').update(buf).digest('hex'),
      bytes: buf.byteLength,
    };
  }
  const manifestSha256 = computeCodemapManifestSha256({
    artifacts,
    skips: ZERO_SKIPS,
    semgrepEngine: 'semgrep',
    semgrepRulesetSha256: 'rulesettest0001',
  });
  const manifest = {
    treeSitterSchemaVersion: TREE_SITTER_SCHEMA_VERSION,
    published: true,
    generationId: genId,
    truncated: false,
    discoveredFiles: 10,
    sourceFiles: 10,
    totalLoc: scaleTier === 'tiny' ? 100 : scaleTier === 'medium' ? 5000 : 30000,
    scaleTier,
    languages: {},
    languageStats: {},
    skips: ZERO_SKIPS,
    symbolCount: symbols.length,
    sinkCount: sinks.length,
    routeCount: routes.length,
    semgrepEngine: 'semgrep',
    semgrepRulesetSha256: 'rulesettest0001',
    artifacts,
    manifestSha256,
  };
  await writeFile(path.join(codemapDir, 'manifest.json'), `${JSON.stringify(manifest, null, 2)}\n`);
  return manifest;
}

const roots = [];

after(async () => {
  await Promise.all(roots.map((dir) => rm(dir, { recursive: true, force: true })));
});

describe('Post-Gate-1 fixes & P2 optimizations', () => {
  it('session-relay skips no-op save_working_state relays and emits softTurnBudget advisory once', async () => {
    const controller = createRelayController({ softTurnBudget: 3 });
    let turnEndHandler;
    controller.extension.factory({
      on(ev, fn) {
        if (ev === 'turn_end') turnEndHandler = fn;
      },
    });
    assert.ok(turnEndHandler);

    // Turns 1 & 2 -> no advisory
    assert.equal(
      turnEndHandler({ message: { role: 'assistant', stopReason: 'toolUse' } }, { getContextUsage: () => ({ tokens: 1000 }) }),
      undefined,
    );
    assert.equal(
      turnEndHandler({ message: { role: 'assistant', stopReason: 'toolUse' } }, { getContextUsage: () => ({ tokens: 2000 }) }),
      undefined,
    );
    // Turn 3 -> [PROGRESS_BUDGET_ADVISORY] once
    const adv = turnEndHandler(
      { message: { role: 'assistant', stopReason: 'toolUse' } },
      { getContextUsage: () => ({ tokens: 3000 }) },
    );
    assert.ok(adv?.entries?.[0]?.content.includes('[PROGRESS_BUDGET_ADVISORY]'));
    // Turn 4 -> does not repeat
    assert.equal(
      turnEndHandler({ message: { role: 'assistant', stopReason: 'toolUse' } }, { getContextUsage: () => ({ tokens: 4000 }) }),
      undefined,
    );

    // Empty save_working_state NEVER terminates (not even after submission).
    const unsubmittedController = createRelayController({
      submission: { required: true, isSubmitted: () => false },
    });
    const blockedRes = await unsubmittedController.tool.execute('noop-blocked', {
      completed_items: ['analyzed slice'],
      active_hypotheses: [],
      remaining_queue: [],
      verified_facts: ['verified'],
      do_not_repeat: [],
      next_step: 'submit',
    });
    assert.equal(blockedRes.terminate, undefined);
    assert.equal(blockedRes.details.needsSubmission, true);

    // No-op save_working_state with empty remaining_queue & active_hypotheses never terminates even when submitted
    const submittedController = createRelayController({
      submission: { required: true, isSubmitted: () => true },
    });
    const noOpRes = await submittedController.tool.execute('noop-1', {
      completed_items: ['AUTH-04 exploited'],
      active_hypotheses: [],
      remaining_queue: [],
      verified_facts: ['verified'],
      do_not_repeat: [],
      next_step: 'None',
    });
    assert.equal(noOpRes.details.noOpComplete, true);
    assert.equal(noOpRes.terminate, undefined);
    assert.equal(submittedController.consumePendingHandoff(), null);
  });

  it('read_tool_output accepts offset/limit aliases and stringified integers', async () => {
    const store = createToolOutputSpillStore();
    try {
      const rec = await store.spill('read', ['line1', 'line2', 'line3', 'line4', 'line5'].join('\n'));
      const tool = createReadToolOutputTool(store);
      const res = await tool.execute('rt-1', { id: rec.id, offset: '2', limit: '2' });
      const text = res.content[0].text;
      assert.ok(text.includes('2| line2'));
      assert.ok(text.includes('3| line3'));
      assert.equal(text.includes('4| line4'), false);
    } finally {
      await store.dispose();
    }
  });

  it('l1-slice-planner uses single mode on tiny repos and deterministic module + seam slices with checkpointing on medium repos', async () => {
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-p2-l1-'));
    roots.push(root);
    const tinyCodemap = path.join(root, 'tiny-codemap');
    const medCodemap = path.join(root, 'med-codemap');
    const internalPath = path.join(root, 'internal');

    await writeCodemapV2Fixture(tinyCodemap, { scaleTier: 'tiny' });
    const tinyPlan = await planL1VulnSlices({ codemapDir: tinyCodemap, vulnClass: 'injection' });
    assert.equal(tinyPlan.mode, 'single');

    await writeCodemapV2Fixture(medCodemap, {
      scaleTier: 'medium',
      routes: [
        { file: 'api/orders/routes.ts', line: 10, method: 'GET', path: '/orders', handler: 'listOrders', framework: 'express' },
        { file: 'api/users/routes.ts', line: 12, method: 'POST', path: '/users', handler: 'createUser', framework: 'express' },
      ],
      sinks: [
        { id: 's1', file: 'api/orders/repo.ts', line: 44, col: 5, enclosing_symbol: 'findOrder', category: 'sqli', engine: 'semgrep', rule_id: 'r1', confidence: 'high', snippet: 'db.Raw(q)' },
      ],
      edges: [{ from: 'api/orders/routes.ts', to: 'shared/auth.ts', weight: 2, symbols: ['requireUser'] }],
      pageRank: {},
    });

    const medPlan = await planL1VulnSlices({ codemapDir: medCodemap, vulnClass: 'injection' });
    assert.equal(medPlan.mode, 'sliced');
    assert.ok(medPlan.slices.some((s) => s.kind === 'module' && s.dependencyHaloFiles.includes('shared/auth.ts')));
    assert.ok(medPlan.slices.some((s) => s.kind === 'seam' && s.sliceKey === 'cross-module-seam'));

    const slice0 = medPlan.slices[0];
    const provenance0 = {
      vulnClass: 'injection',
      sliceKey: slice0.sliceKey,
      repoCommit: 'abc123',
      codemapManifestSha256: medPlan.codemapHash,
      configScopeSha256: 'cfg0',
      promptSha256: 'prompt0',
      sliceSpecSha256: computeSliceSpecSha256(slice0),
      modelSpec: 'anthropic:claude-sonnet-4-5',
      plannerVersion: L1_SLICE_PLANNER_VERSION,
      pipelineTestingMode: false,
    };

    const ckptPath = l1SliceCheckpointPath(internalPath, 'injection', medPlan.codemapHash, slice0.sliceKey);
    await saveL1SliceCheckpoint(ckptPath, {
      schemaVersion: L1_SLICE_CHECKPOINT_SCHEMA_VERSION,
      submitted: true,
      provenance: provenance0,
      collectorData: {
        findings_summary: {
          key_outcome: 'Found order SQLi.',
          patterns: [{ name: 'Raw SQL', description: 'd', implication: 'i', representative_finding_ids: ['INJ-VULN-01'] }],
        },
      },
      callStatus: {
        set_findings_summary: 'called',
        set_strategic_intelligence: 'skipped',
        set_safe_vectors: 'skipped',
        set_blind_spots: 'skipped',
      },
      vulnerabilities: [
        { ID: 'INJ-VULN-01', vulnerability_type: 'SQL_Injection', externally_exploitable: true, confidence: 'high', verdict: 'vulnerable', source: 'id', sink_call: 'db.Raw(q)' },
      ],
      usage: { cost: 0.1, inputTokens: 10, outputTokens: 5, cacheReadTokens: 0, cacheWriteTokens: 0, turns: 1, durationMs: 100 },
    });
    const loaded = await loadL1SliceCheckpoint(ckptPath, provenance0);
    assert.ok(loaded);
    assert.equal(await loadL1SliceCheckpoint(ckptPath, { ...provenance0, modelSpec: 'other:model' }), null);

    // Reject legacy schemaVersion < 4 checkpoints
    const legacyCkptPath = l1SliceCheckpointPath(internalPath, 'injection', medPlan.codemapHash, 'legacy-poisoned');
    await mkdir(path.dirname(legacyCkptPath), { recursive: true });
    await writeFile(
      legacyCkptPath,
      JSON.stringify({
        schemaVersion: 3,
        submitted: true,
        codemapHash: medPlan.codemapHash,
        sliceKey: 'legacy-poisoned',
        collectorData: {},
        vulnerabilities: [],
        usage: { cost: 0, inputTokens: 0, outputTokens: 0, cacheReadTokens: 0, cacheWriteTokens: 0, turns: 0, durationMs: 0 },
      }),
    );
    assert.equal(await loadL1SliceCheckpoint(legacyCkptPath, { ...provenance0, sliceKey: 'legacy-poisoned' }), null);

    // Merging across slices must emit REF_PREFIX IDs (INJ-VULN-*), satisfy createQueueSubmitTool,
    // and upgrade an earlier verdict="safe" entry when another slice finds verdict="vulnerable" on the same fingerprint.
    const safeFirstSlice = {
      ...loaded,
      provenance: { ...provenance0, sliceKey: 'mod-4-cluster-4' },
      vulnerabilities: [
        { ID: 'INJ-VULN-01', vulnerability_type: 'SQLi', externally_exploitable: false, confidence: 'high', verdict: 'safe', source: 'album_id', sink_call: 'db.Find(&album, albumID)' },
      ],
    };
    const vulnerableSecondSlice = {
      ...loaded,
      provenance: { ...provenance0, sliceKey: 'cross-module-seam' },
      vulnerabilities: [
        { ID: 'INJ-VULN-01', vulnerability_type: 'SQLi', externally_exploitable: true, confidence: 'high', verdict: 'vulnerable', source: 'album_id', sink_call: 'db.Find(&album, albumID)' },
        { ID: 'INJ-VULN-02', vulnerability_type: 'Command_Injection', externally_exploitable: true, confidence: 'high', verdict: 'vulnerable', source: 'cmd', sink_call: 'exec.Command' },
      ],
    };
    const merged = mergeL1SlicePayloads('injection', [safeFirstSlice, vulnerableSecondSlice]);
    assert.deepEqual(
      merged.vulnerabilities.map((v) => v.ID),
      ['INJ-VULN-01', 'INJ-VULN-02'],
    );
    assert.equal(merged.vulnerabilities[0].verdict, 'vulnerable');
    assert.equal(merged.vulnerabilities[0].externally_exploitable, true);
    assert.ok(merged.vulnerabilities.every((v) => isProducerId(String(v.ID), 'injection', 'VULN')));

    const submitTool = createQueueSubmitTool('injection-vuln', true);
    await submitTool.tool.execute('verify-merge-submit', { vulnerabilities: merged.vulnerabilities });
    assert.ok(submitTool.getCaptured(), 'merged INJ-VULN-* vulnerabilities must pass createQueueSubmitTool validation');

    // Synthesize fallback key_outcome when a slice submits vulnerabilities without calling set_findings_summary
    const fallbackOutcomeMerged = mergeL1SlicePayloads('authz', [
      {
        ...loaded,
        provenance: { ...provenance0, vulnClass: 'authz', sliceKey: 'mod-boundary' },
        collectorData: {},
        vulnerabilities: [
          { ID: 'AUTHZ-VULN-01', vulnerability_type: 'IDOR', externally_exploitable: true, confidence: 'high', verdict: 'vulnerable' },
        ],
      },
    ]);
    assert.ok(fallbackOutcomeMerged.collectorData.findings_summary.key_outcome.includes('[mod-boundary] Submitted 1 candidate(s) (1 vulnerable/exploitable).'));

    // planL1VulnSlices includes codePathFocus & symbols.json security-boundary files even with 0 class sinks
    const authzCodemap = path.join(root, 'authz-codemap');
    await writeCodemapV2Fixture(authzCodemap, {
      scaleTier: 'large',
      routes: [],
      sinks: [{ id: 's1', file: 'api/scanner/scan.go', line: 10, col: 1, enclosing_symbol: 'Run', category: 'sqli', engine: 'semgrep', rule_id: 'r', confidence: 'high', snippet: 'db.Where' }],
      symbols: [
        { name: 'SetFaceGroupLabel', kind: 'method', file: 'api/graphql/resolvers/faces.go', signature: 'func', startLine: 1, endLine: 20 },
        { name: 'Middleware', kind: 'function', file: 'api/graphql/auth/auth.go', signature: 'func', startLine: 1, endLine: 20 },
      ],
      unsupportedFiles: ['api/graphql/schema.graphql'],
      edges: [],
      pageRank: { 'api/graphql/resolvers/faces.go': 0.8, 'api/graphql/auth/auth.go': 0.7 },
    });
    const authzPlan = await planL1VulnSlices({
      codemapDir: authzCodemap,
      vulnClass: 'authz',
      codePathFocus: ['api/graphql/resolvers/*.go'],
    });
    assert.equal(authzPlan.mode, 'sliced');
    const allPlannedFiles = new Set(authzPlan.slices.flatMap((s) => s.targetFiles));
    assert.equal(allPlannedFiles.has('api/graphql/resolvers/faces.go'), true);
    assert.equal(allPlannedFiles.has('api/graphql/auth/auth.go'), true);
    assert.equal(allPlannedFiles.has('api/graphql/schema.graphql'), true);
  });

  it('Capella research deterministically prefilters zero-sink test/asset files and shares <shannon_codemap> prefix across audits', async () => {
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-p2-research-'));
    roots.push(root);
    const repoPath = path.join(root, 'repo');
    const artifactRoot = path.join(root, 'artifacts');
    const codemapDir = path.join(root, 'codemap');

    await mkdir(path.join(repoPath, 'src'), { recursive: true });
    await mkdir(path.join(repoPath, 'tests'), { recursive: true });
    await mkdir(path.join(repoPath, 'styles'), { recursive: true });
    await writeFile(path.join(repoPath, 'src', 'a.ts'), 'export function a() { return 1; }\n');
    await writeFile(path.join(repoPath, 'src', 'b.ts'), 'export function b() { return 2; }\n');
    await writeFile(path.join(repoPath, 'tests', 'unit.test.ts'), 'test("ok", () => {});\n');
    await writeFile(path.join(repoPath, 'styles', 'app.css'), 'body { color: red; }\n');
    const codemapManifest = await writeCodemapV2Fixture(codemapDir, {
      scaleTier: 'tiny',
      repoMap: '# Repo Map\n## src/a.ts\n',
      sinks: [{ file: 'src/a.ts', line: 1, category: 'sqli', engine: 'semgrep', enclosing_symbol: 'a', snippet: 'db.Raw' }],
      routes: [],
    });

    await run('git', ['init', '-q'], { cwd: repoPath });
    await run('git', ['config', 'user.email', 't@e.st'], { cwd: repoPath });
    await run('git', ['config', 'user.name', 't'], { cwd: repoPath });
    await run('git', ['add', '-A'], { cwd: repoPath });
    await run('git', ['commit', '-qm', 'init'], { cwd: repoPath });

    const usage = { inputTokens: 1, outputTokens: 1, cacheReadTokens: 0, cacheWriteTokens: 0, costUsd: 0, turns: 1 };
    const archRef = await publishStageArtifact(artifactRoot, 'architecture', 'arch-1', usage, {
      componentCount: 1,
      knowledgeBase: { architecture: 'Arch', index: 'src/a.ts', entities: [], vulnerabilities: [], dependencies: {} },
    });
    const planRef = await publishStageArtifact(artifactRoot, 'plan', 'plan-1', usage, {
      investigationCount: 2,
      investigations: [
        { title: 'Inv A', question: 'Check A', target_files: ['src/a.ts', 'tests/unit.test.ts'], kb_references: [], priority: 1 },
        { title: 'Inv B', question: 'Check B', target_files: ['src/b.ts', 'styles/app.css'], kb_references: [], priority: 2 },
      ],
    });

    const seenTriageFiles = [];
    const seenAuditPrompts = [];
    const executor = {
      async run(req) {
        if (req.sessionLabel?.startsWith('triage')) {
          const section = req.userPrompt.split('Assigned files:\n')[1] ?? '';
          const files = [...section.matchAll(/^- (.+)$/gm)].map((m) => m[1]);
          seenTriageFiles.push(...files);
          return {
            output: {
              classifications: files.map((f) => ({
                file: f,
                potentially_flawed: f.startsWith('src/'),
                reason: 'checked',
              })),
            },
            usage,
            salvagedTurnLimit: false,
          };
        }
        seenAuditPrompts.push(req.userPrompt);
        return { output: undefined, usage, salvagedTurnLimit: false };
      },
    };

    const res = await runResearchStage(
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
        codemapRef: { dirPath: codemapDir, manifestSha256: codemapManifest.manifestSha256 },
      },
      { executor, repositoryTools: [], signal: new AbortController().signal },
    );

    assert.deepEqual(seenTriageFiles.sort(), ['src/a.ts', 'src/b.ts']);
    assert.equal(res.value.triageCoverage.consideredCount, 4);
    assert.equal(res.value.triageCoverage.classifiedCount, 4);
    assert.equal(res.value.triageCoverage.omittedCount, 0);
    assert.equal(res.value.coverage, 'complete');
    assert.equal(seenAuditPrompts.length, 2);
    const marker = '</shannon_codemap>';
    const i0 = seenAuditPrompts[0].indexOf(marker) + marker.length;
    const i1 = seenAuditPrompts[1].indexOf(marker) + marker.length;
    assert.ok(i0 > marker.length);
    assert.equal(seenAuditPrompts[0].slice(0, i0), seenAuditPrompts[1].slice(0, i1));
  });
});
