// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * Sharded execution, per-shard checkpoint reuse, passthrough preservation, and shard-plan
 * invalidation tests for Capella's `critic`, `confirm`, and `calibrate` stages.
 */

import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdir, mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { after, describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

const run = promisify(execFile);
const HERE = path.dirname(fileURLToPath(import.meta.url));
const PROMPT_DIR = path.resolve(HERE, '..', 'apps', 'worker', 'prompts');

const { publishStageArtifact } = await import('../apps/worker/dist/ai/sast/capella/artifacts.js');
const { CapellaRetryableError } = await import('../apps/worker/dist/ai/sast/capella/errors.js');
const { CALIBRATION_RULE_KEYS } = await import('../apps/worker/dist/ai/sast/capella/finding-types.js');
const {
  remainingRepairTimeoutMs,
  runCalibrateStage,
  runConfirmStage,
  runCriticStage,
} = await import('../apps/worker/dist/ai/sast/capella/stages/verdicts.js');

const roots = [];

after(async () => {
  await Promise.all(roots.map((root) => rm(root, { recursive: true, force: true })));
});

function passingCalibrationChecklist() {
  return Object.fromEntries(CALIBRATION_RULE_KEYS.map((key) => [key, { outcome: 'DOES_NOT_APPLY' }]));
}

function makeFinding(index, overrides = {}) {
  return {
    id: `cwe-89--app--l${index}--sql-injection-${index}`,
    title: `SQL Injection ${index}`,
    description: `Unsanitized parameter reaches SQL sink #${index}.`,
    code_paths: [`src/app.ts:${index}`],
    impact: 'Database read/write',
    severity: 'HIGH',
    privileges_required: 'NONE',
    attacker_position: 'EXTERNAL',
    user_interaction: 'NONE',
    mitigation: 'Use parameterized queries.',
    cwe: 'CWE-89',
    history: [{ stage: 'researcher', action: 'created', details: `src/app.ts:${index}`, timestamp: 1 }],
    status: 'PROVISIONALLY_VALID',
    recordedAt: 1,
    ...overrides,
  };
}

async function setupKnowledgeFixture(findings) {
  const root = await mkdtemp(path.join(tmpdir(), 'shannon-capella-verdicts-shard-'));
  roots.push(root);
  const repoPath = path.join(root, 'repo');
  const artifactRoot = path.join(root, 'artifacts');
  const workflowLogPath = path.join(root, 'workflow.log');
  await mkdir(path.join(repoPath, 'src'), { recursive: true });
  await mkdir(artifactRoot, { recursive: true });
  await writeFile(path.join(repoPath, 'src', 'app.ts'), 'export const ok = true;\n');
  await run('git', ['init', '-q'], { cwd: repoPath });
  await run('git', ['config', 'user.email', 'test@example.test'], { cwd: repoPath });
  await run('git', ['config', 'user.name', 'test'], { cwd: repoPath });
  await run('git', ['add', '-A'], { cwd: repoPath });
  await run('git', ['commit', '-qm', 'initial'], { cwd: repoPath });

  const usage = { inputTokens: 10, outputTokens: 5, cacheReadTokens: 0, cacheWriteTokens: 0, costUsd: 0.01, turns: 1 };
  const archRef = await publishStageArtifact(artifactRoot, 'architecture', 'arch-fp-1', usage, {
    componentCount: 0,
    knowledgeBase: {
      architecture: 'Mock app architecture',
      index: 'src/app.ts entrypoint',
      entities: [],
      vulnerabilities: [],
      dependencies: {},
    },
  });
  const tmPath = path.join(artifactRoot, 'threat-model.md');
  await writeFile(tmPath, '# Mock threat model\n');
  const tmRef = await publishStageArtifact(artifactRoot, 'threat-model', 'tm-fp-1', usage, {
    intent: 'PRODUCTION',
    threatModel: 'Mock threat model.',
    threatModelPath: tmPath,
  });
  const reviewRef = await publishStageArtifact(artifactRoot, 'review', 'review-fp-1', usage, {
    findings,
    validCount: findings.filter((f) => f.status === 'VALID').length,
    provisionalCount: findings.filter((f) => f.status === 'PROVISIONALLY_VALID').length,
    falsePositiveCount: findings.filter((f) => f.status === 'FALSE_POSITIVE').length,
    rejectedUnexpectedCount: 0,
    rejectedDuplicateCount: 0,
  });

  return {
    baseInput: {
      repoPath,
      artifactRoot,
      workflowLogPath,
      promptDir: PROMPT_DIR,
      modelSpec: 'mock:test-model',
      capellaFormatVersion: '1',
      promptSetVersion: '1',
      pipelineTestingMode: false,
      timeoutMs: 60_000,
      codePathAvoids: [],
      codePathFocus: [],
      architectureArtifact: archRef,
      threatModelArtifact: tmRef,
      findingsArtifact: reviewRef,
    },
    artifactRoot,
  };
}

function parseIdsFromPrompt(userPrompt) {
  const match = userPrompt.match(/<capella_findings_json>\s*([\s\S]*?)\s*<\/capella_findings_json>/);
  assert.ok(match, 'expected <capella_findings_json> block in prompt');
  return JSON.parse(match[1]).map((f) => f.id);
}

describe('Capella post-review sharded verdicts (critic / confirm / calibrate)', () => {
  it('shards critic with passthrough FALSE_POSITIVE and reuses completed shards across retries', async () => {
    const findings = [
      makeFinding(1, { status: 'VALID' }),
      makeFinding(2, { status: 'PROVISIONALLY_VALID' }),
      makeFinding(3, { status: 'FALSE_POSITIVE' }),
      makeFinding(4, { status: 'VALID' }),
      makeFinding(5, { status: 'PROVISIONALLY_VALID' }),
    ];
    const { baseInput, artifactRoot } = await setupKnowledgeFixture(findings);

    const attempt1Calls = [];
    const runtime1 = {
      repositoryTools: [],
      executor: {
        async run(request) {
          const ids = parseIdsFromPrompt(request.userPrompt);
          attempt1Calls.push(ids);
          if (request.sessionLabel === 'critic 2') {
            throw new CapellaRetryableError('transient critic shard 2 failure', 'PROVIDER_ERROR');
          }
          const tool = request.tools.find((t) => t.name === 'record_viability');
          for (const id of ids) {
            await tool.execute(`call-${id}`, {
              finding_id: id,
              production_viability: id.includes('l4') ? 'NON_VIABLE' : 'VIABLE',
              critic_reasoning: 'Verified in source.',
            });
          }
          return {
            usage: { inputTokens: 100, outputTokens: 20, cacheReadTokens: 0, cacheWriteTokens: 0, costUsd: 0.02, turns: 1 },
            salvagedTurnLimit: false,
          };
        },
      },
    };

    await assert.rejects(runCriticStage({ ...baseInput, criticWorkers: 2 }, runtime1), /transient critic shard 2/);
    // 4 survivors across 2 shards => shard 1 checkpoint persisted, shard 2 failed; FALSE_POSITIVE skipped completely.
    const allAttempt1Ids = attempt1Calls.flat();
    assert.equal(allAttempt1Ids.includes(findings[2].id), false);
    const shardFiles = await readdir(path.join(artifactRoot, 'critic', 'shards'));
    assert.equal(shardFiles.filter((f) => f.endsWith('.json')).length, 1);

    const attempt2Calls = [];
    const runtime2 = {
      repositoryTools: [],
      executor: {
        async run(request) {
          const ids = parseIdsFromPrompt(request.userPrompt);
          attempt2Calls.push(ids);
          const tool = request.tools.find((t) => t.name === 'record_viability');
          for (const id of ids) {
            await tool.execute(`call-${id}`, {
              finding_id: id,
              production_viability: 'VIABLE',
              critic_reasoning: 'Verified on retry.',
            });
          }
          return {
            usage: { inputTokens: 100, outputTokens: 20, cacheReadTokens: 0, cacheWriteTokens: 0, costUsd: 0.02, turns: 1 },
            salvagedTurnLimit: false,
          };
        },
      },
    };

    const criticResult = await runCriticStage({ ...baseInput, criticWorkers: 2 }, runtime2);
    // Only shard 2 re-ran!
    assert.equal(attempt2Calls.length, 1);
    assert.equal(criticResult.value.findings.length, 5);
    assert.equal(criticResult.value.findings.find((f) => f.id === findings[2].id)?.status, 'FALSE_POSITIVE');
    // Shard 1 checkpoint had finding 1 (VIABLE) + finding 4 (NON_VIABLE) => 1;
    // Shard 2 retry had finding 2 (VIABLE) + finding 5 (VIABLE) => 2; total = 3.
    assert.equal(criticResult.value.viableCount, 3);
  });

  it('shards confirm & calibrate with NON_VIABLE passthrough and handles zero-survivor fast path', async () => {
    const findings = [
      makeFinding(1, { status: 'VALID', production_viability: 'VIABLE', code_paths: ['src/mod1/app.ts:1'] }),
      makeFinding(2, { status: 'PROVISIONALLY_VALID', production_viability: 'NON_VIABLE', code_paths: ['src/mod2/app.ts:2'] }),
      makeFinding(3, { status: 'VALID', production_viability: 'CONDITIONAL_VIABLE', code_paths: ['src/mod3/app.ts:3'] }),
      makeFinding(4, { status: 'FALSE_POSITIVE' }),
    ];
    const { baseInput, artifactRoot } = await setupKnowledgeFixture(findings);
    const usage = { inputTokens: 10, outputTokens: 5, cacheReadTokens: 0, cacheWriteTokens: 0, costUsd: 0.01, turns: 1 };
    const criticArtifact = await publishStageArtifact(artifactRoot, 'critic', 'critic-fp-1', usage, {
      findings,
      viableCount: 2,
      rejectedUnexpectedCount: 0,
      rejectedDuplicateCount: 0,
    });

    const confirmCalls = [];
    const confirmResult = await runConfirmStage(
      { ...baseInput, findingsArtifact: criticArtifact, confirmWorkers: 3 },
      {
        repositoryTools: [],
        executor: {
          async run(request) {
            const ids = parseIdsFromPrompt(request.userPrompt);
            confirmCalls.push(ids);
            const tool = request.tools.find((t) => t.name === 'record_static_confirmation');
            for (const id of ids) {
              await tool.execute(`confirm-${id}`, {
                finding_id: id,
                repro_status: 'statically_confirmed',
                repro_hints: 'Confirmed source to sink.',
              });
            }
            return { usage, salvagedTurnLimit: false };
          },
        },
      },
    );
    assert.equal(confirmCalls.length, 3); // findings 1, 2, 3 (not finding 4 FALSE_POSITIVE)
    assert.equal(confirmResult.value.findings.length, 4);

    const calibrateCalls = [];
    const calibrateResult = await runCalibrateStage(
      { ...baseInput, findingsArtifact: confirmResult.artifact, calibrateWorkers: 2 },
      {
        repositoryTools: [],
        executor: {
          async run(request) {
            const ids = parseIdsFromPrompt(request.userPrompt);
            calibrateCalls.push(ids);
            const tool = request.tools.find((t) => t.name === 'record_calibration');
            for (const id of ids) {
              await tool.execute(`cal-${id}`, {
                finding_id: id,
                impact_score: 4,
                likelihood_score: 4,
                mantis_risk_score: 7.5,
                priority: 'HIGH',
                calibration_checklist: passingCalibrationChecklist(),
              });
            }
            return { usage, salvagedTurnLimit: false };
          },
        },
      },
    );
    // Calibrate excludes both finding 4 (FALSE_POSITIVE) and finding 2 (NON_VIABLE): only 1 and 3 run.
    assert.deepEqual(calibrateCalls.flat().sort(), [findings[0].id, findings[2].id].sort());
    assert.equal(calibrateResult.value.findings.length, 4);
    assert.equal(calibrateResult.value.calibratedCount, 2);

    // Zero expected findings fast path runs 0 executor calls while preserving passthrough findings.
    const allFpArtifact = await publishStageArtifact(artifactRoot, 'confirm', 'confirm-all-fp', usage, {
      findings: [makeFinding(9, { status: 'FALSE_POSITIVE' })],
      confirmedCount: 0,
      rejectedUnexpectedCount: 0,
      rejectedDuplicateCount: 0,
    });
    let zeroCalibrateCalls = 0;
    const zeroCalibrate = await runCalibrateStage(
      { ...baseInput, findingsArtifact: allFpArtifact, calibrateWorkers: 4 },
      {
        repositoryTools: [],
        executor: {
          async run() {
            zeroCalibrateCalls += 1;
            return { usage, salvagedTurnLimit: false };
          },
        },
      },
    );
    assert.equal(zeroCalibrateCalls, 0);
    assert.equal(zeroCalibrate.value.findings.length, 1);
    assert.equal(zeroCalibrate.value.calibratedCount, 0);
  });

  it('rejects corrupt post-review shard checkpoints failing stage-specific cross-field validation and computes remaining repair budget', async () => {
    const findings = [makeFinding(1, { status: 'VALID' }), makeFinding(2, { status: 'VALID' })];
    const { baseInput, artifactRoot } = await setupKnowledgeFixture(findings);
    const runtime = {
      repositoryTools: [],
      executor: {
        async run(request) {
          const ids = parseIdsFromPrompt(request.userPrompt);
          const tool = request.tools.find((t) => t.name === 'record_viability');
          for (const id of ids) {
            await tool.execute(`call-${id}`, {
              finding_id: id,
              production_viability: 'VIABLE',
              critic_reasoning: 'Initial check.',
            });
          }
          return {
            usage: { inputTokens: 10, outputTokens: 5, cacheReadTokens: 0, cacheWriteTokens: 0, costUsd: 0.01, turns: 1 },
            salvagedTurnLimit: false,
          };
        },
      },
    };
    await runCriticStage({ ...baseInput, criticWorkers: 1 }, runtime);
    const shardDir = path.join(artifactRoot, 'critic', 'shards');
    const shardFiles = await readdir(shardDir);
    assert.equal(shardFiles.length, 1);
    const ckptPath = path.join(shardDir, shardFiles[0]);
    const ckpt = JSON.parse(await readFile(ckptPath, 'utf8'));
    // Corrupt stage-specific outcomeCount (valid is 2, claim 0 despite both readable VIABLE findings!)
    ckpt.value.outcomeCount = 0;
    await writeFile(ckptPath, JSON.stringify(ckpt));

    // Delete stage artifact so runCriticStage inspects shard checkpoint instead of stage cache.
    await rm(path.join(artifactRoot, 'stages', 'critic.json'), { force: true });
    let rerunCalls = 0;
    await runCriticStage(
      { ...baseInput, criticWorkers: 1 },
      {
        repositoryTools: [],
        executor: {
          async run(request) {
            rerunCalls += 1;
            return runtime.executor.run(request);
          },
        },
      },
    );
    assert.equal(rerunCalls, 1, 'corrupt outcomeCount checkpoint must be rejected and re-run');

    assert.equal(remainingRepairTimeoutMs(10_000, 60_000, 35_000), 35_000);
    assert.equal(remainingRepairTimeoutMs(10_000, 60_000, 70_000), undefined);
    assert.equal(remainingRepairTimeoutMs(10_000, 60_000, 75_000), undefined);
  });
});
