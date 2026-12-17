// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * Tests for unified PromptRegistry, global hot-editable overrides, per-run snapshot capture,
 * Capella extracted system prompts + stage fingerprint invalidation, and read-only tool metadata.
 */

import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { cp, mkdir, mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { after, describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

const run = promisify(execFile);
const HERE = path.dirname(fileURLToPath(import.meta.url));
const PROMPTS_DIR = path.resolve(HERE, '..', 'apps', 'worker', 'prompts');

const {
  capturePromptRunSnapshot,
  PROMPT_OVERRIDES_ENV,
} = await import('../apps/worker/dist/services/prompt-overrides.js');
const {
  exportPromptOverrideToBuiltIn,
  getPromptDetail,
  listPrompts,
  previewPrompt,
  resetPromptOverride,
  savePromptOverride,
} = await import('../apps/worker/dist/services/prompt-registry.js');
const { loadPrompt } = await import('../apps/worker/dist/services/prompt-manager.js');
const { createParallelPhaseRunPrompt } = await import('../apps/worker/dist/services/recon-parallel-tasks.js');
const { TRIAGE_RULE_KEYS } = await import('../apps/worker/dist/ai/sast/capella/finding-types.js');
const { publishStageArtifact } = await import('../apps/worker/dist/ai/sast/capella/artifacts.js');
const { runReviewStage } = await import('../apps/worker/dist/ai/sast/capella/stages/verdicts.js');

const NOOP_LOGGER = { info() {}, warn() {}, error() {} };
const roots = [];

after(async () => {
  await Promise.all(roots.map((dir) => rm(dir, { recursive: true, force: true })));
});

async function makeTempDir(prefix) {
  const dir = await mkdtemp(path.join(tmpdir(), prefix));
  roots.push(dir);
  return dir;
}

async function listAllPromptSourceRelFiles(dir, prefix = '') {
  const out = [];
  for (const entry of await readdir(dir, { withFileTypes: true })) {
    const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
    if (entry.isDirectory()) {
      if (rel === 'pipeline-testing') continue;
      out.push(...(await listAllPromptSourceRelFiles(path.join(dir, entry.name), rel)));
    } else if (entry.isFile() && !entry.name.endsWith('.test.hbs') && !entry.name.endsWith('.system.txt')) {
      out.push(`apps/worker/prompts/${rel}`);
    }
  }
  return out;
}

describe('Unified PromptRegistry & Global Hot Overrides', () => {
  it('covers every non-test prompt file in apps/worker/prompts and attaches read-only tool metadata', async () => {
    const catalog = await listPrompts();
    const byId = new Map(catalog.map((c) => [c.id, c]));

    assert.ok(byId.has('pre-recon-code'));
    assert.ok(byId.has('recon:live-browser-routes'));
    assert.ok(byId.has('sast.capella.review'));
    assert.ok(byId.has('sast.capella.triage_repair'));
    assert.ok(byId.has('task-formation-injection'));
    assert.ok(byId.has('exploit-injection'));
    assert.ok(byId.has('report-executive'));
    assert.ok(byId.has('cyber-access-probe'));
    assert.ok(byId.has('shared/_rules'));
    assert.ok(byId.has('partials/capella-tools'));

    const allFiles = await listAllPromptSourceRelFiles(PROMPTS_DIR);
    const catalogSourcePaths = new Set(catalog.map((c) => c.source_path.split(' ')[0]));
    for (const filePath of allFiles) {
      assert.ok(catalogSourcePaths.has(filePath), `PromptRegistry missing source file ${filePath}`);
    }

    const reviewDetail = await getPromptDetail('sast.capella.review');
    assert.match(reviewDetail.default_system_prompt, /independent validator/);
    assert.ok(reviewDetail.readonly_runtime.tools.some((t) => t.name === 'record_review_verdict'));
    assert.ok(reviewDetail.readonly_runtime.guardrails.write_scope.includes('read-only'));
  });

  it('persists global hot overrides, previews drafts, captures run snapshots, and supports reset', async () => {
    const overrideDir = await makeTempDir('shannon-prompt-ov-');

    const saved = await savePromptOverride(
      'vuln-injection',
      {
        system_prompt: 'Prioritize parameterized-query boundary verification.',
        user_template: '@include(shared/_rules.txt)\nCustom SQLi focus for {{WEB_URL}} at {{REPO_PATH}}',
      },
      { overrideDir },
    );
    assert.equal(saved.summary.is_overridden, true);
    assert.equal(saved.active_system_prompt, 'Prioritize parameterized-query boundary verification.');

    const snap = await capturePromptRunSnapshot(overrideDir);
    assert.equal(snap.override_count, 1);
    assert.equal(snap.overrides[0].prompt_id, 'vuln-injection');
    assert.match(snap.snapshot_sha256, /^[a-f0-9]{64}$/);

    const preview = await previewPrompt('vuln-injection', {
      overrideDir,
      draft_user_template: '@include(shared/_rules.txt)\nDraft probe target {{WEB_URL}}',
    });
    assert.match(preview.rendered_user_prompt, /Rules to Avoid:/);
    assert.match(preview.rendered_user_prompt, /Draft probe target https:\/\/target\.example\.test/);

    const prevEnv = process.env[PROMPT_OVERRIDES_ENV];
    try {
      process.env[PROMPT_OVERRIDES_ENV] = overrideDir;
      const loaded = await loadPrompt(
        'vuln-injection',
        { webUrl: 'https://demo.local', repoPath: '/repo', AUTH_STATE_FILE: '/tmp/a.json' },
        null,
        false,
        NOOP_LOGGER,
      );
      assert.match(loaded, /\[SYSTEM INSTRUCTIONS\]/);
      assert.match(loaded, /Prioritize parameterized-query boundary verification/);
      assert.match(loaded, /Custom SQLi focus for https:\/\/demo\.local/);

      // Saving an override on a shared fragment propagates dynamically to loadPrompt hosts
      await savePromptOverride('shared/_rules', { user_template: '<rules>CUSTOM_GLOBAL_RULE {{RULES_FOCUS}}</rules>' }, { overrideDir });
      const loadedWithShared = await loadPrompt(
        'vuln-injection',
        { webUrl: 'https://demo.local', repoPath: '/repo', AUTH_STATE_FILE: '/tmp/a.json' },
        { avoid: [], focus: [{ type: 'path', value: '/api', description: 'api' }] },
        false,
        NOOP_LOGGER,
      );
      assert.match(loadedWithShared, /CUSTOM_GLOBAL_RULE/);
    } finally {
      if (prevEnv === undefined) delete process.env[PROMPT_OVERRIDES_ENV];
      else process.env[PROMPT_OVERRIDES_ENV] = prevEnv;
    }

    const reset = await resetPromptOverride('vuln-injection', { overrideDir });
    assert.equal(reset.summary.is_overridden, false);
    assert.equal(reset.active_system_prompt, '');
  });

  it('applies global task-overlay override to parallel recon tasks without mutating read-only tool scope', async () => {
    const overrideDir = await makeTempDir('shannon-task-ov-');
    await savePromptOverride(
      'recon:injection-exec-sql',
      {
        system_prompt: 'Inspect Go database/sql calls closely.',
        user_template: 'CUSTOM_SQLI_CHARTER',
      },
      { overrideDir },
    );

    const prevEnv = process.env[PROMPT_OVERRIDES_ENV];
    try {
      process.env[PROMPT_OVERRIDES_ENV] = overrideDir;
      const captured = [];
      const runner = createParallelPhaseRunPrompt({
        stage: 'recon',
        concurrency: 2,
        async executePrompt(prompt, _cwd, _ctx, desc, _agent, _audit, _log, tools, _sub, _sig, _subTool, _att, _b, _env, _li, execOpts) {
          captured.push({ desc, prompt, toolNames: (tools ?? []).map((t) => t.name), execOpts });
          return {
            result: 'ok',
            success: true,
            duration: 5,
            turns: 1,
            cost: 0.001,
            inputTokens: 1,
            outputTokens: 1,
            cacheReadTokens: 0,
            cacheWriteTokens: 0,
          };
        },
      });
      const fakeTools = [
        { name: 'set_authentication' },
        { name: 'add_endpoints' },
        { name: 'set_input_vectors' },
        { name: 'set_executive_summary' },
        { name: 'set_technology_stack' },
        { name: 'set_network_map' },
        { name: 'set_role_architecture' },
        { name: 'set_authz_candidates' },
        { name: 'set_injection_sources' },
      ];
      const res = await runner('Base prompt', '/repo', '', 'recon', 'recon', null, NOOP_LOGGER, fakeTools);
      assert.equal(res.success, true);
      const sqli = captured.find((c) => c.desc === 'recon:injection-exec-sql');
      assert.ok(sqli);
      assert.match(sqli.prompt, /Inspect Go database\/sql calls closely/);
      assert.match(sqli.prompt, /CUSTOM_SQLI_CHARTER/);
      assert.equal(sqli.execOpts.allowBrowserSkill, false);
      assert.equal(sqli.execOpts.readOnlyBuiltinTools, true);
    } finally {
      if (prevEnv === undefined) delete process.env[PROMPT_OVERRIDES_ENV];
      else process.env[PROMPT_OVERRIDES_ENV] = prevEnv;
    }
  });

  it('invalidates Capella review stage cache when system_prompt override changes and exports back cleanly', async () => {
    const workDir = await makeTempDir('shannon-capella-ov-');
    const repoPath = path.join(workDir, 'repo');
    const artifactRoot = path.join(workDir, 'artifacts');
    const overrideDir = path.join(workDir, 'overrides');
    const copyPromptsDir = path.join(workDir, 'prompts');

    await cp(PROMPTS_DIR, copyPromptsDir, { recursive: true });
    await mkdir(path.join(repoPath, 'src'), { recursive: true });
    await writeFile(path.join(repoPath, 'src', 'app.ts'), 'export const x = 1;\n');
    await run('git', ['init', '-q'], { cwd: repoPath });
    await run('git', ['config', 'user.email', 'test@example.test'], { cwd: repoPath });
    await run('git', ['config', 'user.name', 'test'], { cwd: repoPath });
    await run('git', ['add', '-A'], { cwd: repoPath });
    await run('git', ['commit', '-qm', 'init'], { cwd: repoPath });

    const finding = {
      id: 'cwe-89--app--l1--sql',
      title: 'SQLi',
      description: 'Desc',
      code_paths: ['src/app.ts:1'],
      impact: 'High',
      severity: 'HIGH',
      privileges_required: 'NONE',
      attacker_position: 'EXTERNAL',
      user_interaction: 'NONE',
      mitigation: 'Bind params',
      cwe: 'CWE-89',
      history: [{ stage: 'researcher', action: 'created', details: 'src/app.ts:1', timestamp: 1 }],
      status: 'PROVISIONALLY_VALID',
      recordedAt: 1,
    };
    const usage = { inputTokens: 5, outputTokens: 2, cacheReadTokens: 0, cacheWriteTokens: 0, costUsd: 0.01, turns: 1 };
    const dedupeRef = await publishStageArtifact(artifactRoot, 'dedupe', 'dedupe-fp', usage, {
      findings: [finding],
      duplicateCount: 0,
      survivorCount: 1,
    });

    const systemPromptsSeen = [];
    const passingChecklist = Object.fromEntries(TRIAGE_RULE_KEYS.map((k) => [k, { outcome: 'PASS' }]));
    const runtime = {
      repositoryTools: [],
      executor: {
        async run(req) {
          systemPromptsSeen.push(req.systemPrompt);
          const tool = req.tools.find((t) => t.name === 'record_review_verdict');
          const res = await tool.execute('c1', {
            finding_id: finding.id,
            status: 'VALID',
            reasoning: 'ok',
            triage_checklist: passingChecklist,
          });
          return { usage, salvagedTurnLimit: false, toolRes: res };
        },
      },
    };
    const stageInput = {
      repoPath,
      artifactRoot,
      workflowLogPath: path.join(workDir, 'workflow.log'),
      modelSpec: 'mock:m',
      capellaFormatVersion: '1',
      promptSetVersion: '1',
      codePathAvoids: [],
      codePathFocus: [],
      pipelineTestingMode: false,
      promptDir: copyPromptsDir,
      timeoutMs: 30_000,
      findingsArtifact: dedupeRef,
      reviewWorkers: 1,
    };

    const prevEnv = process.env[PROMPT_OVERRIDES_ENV];
    try {
      process.env[PROMPT_OVERRIDES_ENV] = overrideDir;
      await runReviewStage(stageInput, runtime);
      assert.equal(systemPromptsSeen.length, 1);

      // Re-run with no overrides -> hits cache
      await runReviewStage(stageInput, runtime);
      assert.equal(systemPromptsSeen.length, 1);

      // Override Capella review system_prompt -> invalidates fingerprint & re-runs review
      await savePromptOverride(
        'sast.capella.review',
        { system_prompt: 'OVERRIDDEN_REVIEW_SYSTEM_PROMPT' },
        { promptDir: copyPromptsDir, overrideDir },
      );
      await runReviewStage(stageInput, runtime);
      assert.equal(systemPromptsSeen.length, 2);
      assert.equal(systemPromptsSeen[1], 'OVERRIDDEN_REVIEW_SYSTEM_PROMPT');

      // Explicit export writes to review.system.txt and clears override
      const exported = await exportPromptOverrideToBuiltIn('sast.capella.review', {
        promptDir: copyPromptsDir,
        overrideDir,
      });
      assert.equal(exported.exportedPaths.length, 1);
      assert.equal(exported.detail.summary.is_overridden, false);
      const written = await readFile(path.join(copyPromptsDir, 'sast', 'capella', 'review.system.txt'), 'utf8');
      assert.equal(written.trim(), 'OVERRIDDEN_REVIEW_SYSTEM_PROMPT');
    } finally {
      if (prevEnv === undefined) delete process.env[PROMPT_OVERRIDES_ENV];
      else process.env[PROMPT_OVERRIDES_ENV] = prevEnv;
    }
  });
});
