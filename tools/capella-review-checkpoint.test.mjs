// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * Per-shard checkpointing and retry reuse for Capella's sharded `review` stage.
 *
 * Drives the real `runReviewStage` against a real temporary Git repository and real artifact
 * directory with a mocked `CapellaStageRuntime` (no real LLM calls), verifying:
 *   1. Completed review shards persist atomic fingerprinted checkpoints before any sibling fails.
 *   2. Retrying `runReviewStage` reuses completed shard checkpoints with zero executor calls and
 *      runs only the shard(s) that failed.
 *   3. Corrupt shard checkpoints are discarded safely and re-executed.
 *   4. Changing `reviewWorkers` (shard grouping) invalidates prior shard checkpoints.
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
const { TRIAGE_RULE_KEYS } = await import('../apps/worker/dist/ai/sast/capella/finding-types.js');
const { runReviewStage } = await import('../apps/worker/dist/ai/sast/capella/stages/verdicts.js');

const roots = [];

after(async () => {
  await Promise.all(roots.map((root) => rm(root, { recursive: true, force: true })));
});

function passingChecklist() {
  return Object.fromEntries(TRIAGE_RULE_KEYS.map((key) => [key, { outcome: 'PASS' }]));
}

function makeFinding(index) {
  return {
    id: `cwe-89--app--l${index}--sql-injection-${index}`,
    title: `SQL Injection ${index}`,
    description: `Unsanitized parameter reaches SQL sink #${index}.`,
    code_paths: [`src/mod${index}/app.ts:${index}`],
    impact: 'Database read/write',
    severity: 'HIGH',
    privileges_required: 'NONE',
    attacker_position: 'EXTERNAL',
    user_interaction: 'NONE',
    mitigation: 'Use parameterized queries.',
    cwe: 'CWE-89',
    history: [{ stage: 'researcher', action: 'created', details: `src/mod${index}/app.ts:${index}`, timestamp: 1 }],
    status: 'PROVISIONALLY_VALID',
    recordedAt: 1,
  };
}

async function setupReviewFixture(findingCount) {
  const root = await mkdtemp(path.join(tmpdir(), 'shannon-capella-review-ckpt-'));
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

  const findings = Array.from({ length: findingCount }, (_, idx) => makeFinding(idx + 1));
  const dedupeValue = {
    findings,
    duplicateCount: 0,
    survivorCount: findings.length,
  };
  const dedupeRef = await publishStageArtifact(
    artifactRoot,
    'dedupe',
    'dedupe-fingerprint-v1',
    { inputTokens: 10, outputTokens: 5, cacheReadTokens: 0, cacheWriteTokens: 0, costUsd: 0.01, turns: 1 },
    dedupeValue,
  );

  const baseInput = {
    repoPath,
    artifactRoot,
    workflowLogPath,
    promptDir: PROMPT_DIR,
    modelSpec: 'mock:test-model',
    capellaFormatVersion: '1',
    promptSetVersion: 'capella-prompts.v1',
    codePathAvoids: [],
    codePathFocus: [],
    pipelineTestingMode: true,
    timeoutMs: 60_000,
    findingsArtifact: dedupeRef,
    reviewWorkers: 4,
  };

  return { root, repoPath, artifactRoot, findings, baseInput };
}

/** Extract finding IDs embedded in the rendered prompt for a shard. */
function findingIdsInPrompt(prompt, knownIds) {
  return knownIds.filter((id) => prompt.includes(id));
}

function makeMockRuntime(allFindingIds, options = {}) {
  const executedLabels = [];
  const executedFindingIds = [];
  const failOnLabels = new Set(options.failOnLabels ?? []);

  const executor = {
    async run(request) {
      executedLabels.push(request.sessionLabel);
      const shardIds = findingIdsInPrompt(request.userPrompt, allFindingIds);
      executedFindingIds.push(...shardIds);

      if (failOnLabels.has(request.sessionLabel)) {
        throw new CapellaRetryableError(`transient failure on ${request.sessionLabel}`, 'RATE_LIMITED');
      }

      const verdictTool = request.tools.find((tool) => tool.name === 'record_review_verdict');
      assert.ok(verdictTool, 'record_review_verdict tool must be registered');
      for (const id of shardIds) {
        const res = await verdictTool.execute(`call-${id}`, {
          finding_id: id,
          status: 'VALID',
          reasoning: `Confirmed source-to-sink path for ${id}.`,
          triage_checklist: passingChecklist(),
        });
        const payload = JSON.parse(res.content[0].text);
        assert.equal(payload.success, true, `verdict rejected for ${id}: ${res.content[0].text}`);
      }

      return {
        output: undefined,
        usage: {
          inputTokens: 100,
          outputTokens: 50,
          cacheReadTokens: 0,
          cacheWriteTokens: 0,
          costUsd: 0.05,
          turns: 2,
        },
      };
    },
  };

  return {
    runtime: {
      executor,
      repositoryTools: [],
      signal: new AbortController().signal,
    },
    executedLabels,
    executedFindingIds,
  };
}

describe('Capella review per-shard checkpointing', () => {
  it('reuses completed shards on retry and only re-runs the failed shard', async () => {
    const { artifactRoot, findings, baseInput } = await setupReviewFixture(4);
    const allIds = findings.map((f) => f.id);

    // Attempt 1: 4 shards run concurrently, shard 2 fails with a transient error.
    const attempt1 = makeMockRuntime(allIds, { failOnLabels: ['review 2'] });
    await assert.rejects(runReviewStage(baseInput, attempt1.runtime), /transient failure on review 2/);
    assert.equal(attempt1.executedLabels.length, 4, 'all 4 shards were attempted on the first run');

    const shardsDir = path.join(artifactRoot, 'review', 'shards');
    const savedFiles = (await readdir(shardsDir)).filter((name) => name.endsWith('.json'));
    assert.equal(savedFiles.length, 3, 'the 3 succeeded shards must have written checkpoints on disk');

    // Attempt 2 (Temporal retry): shards 1, 3, 4 hit their checkpoints; ONLY shard 2 runs.
    const attempt2 = makeMockRuntime(allIds);
    const completed = await runReviewStage(baseInput, attempt2.runtime);

    assert.deepEqual(attempt2.executedLabels, ['review 2'], 'only the previously failed shard may run on retry');
    assert.equal(attempt2.executedFindingIds.length, 1);
    assert.equal(completed.reused, false);
    assert.equal(completed.value.findings.length, 4);
    assert.equal(completed.value.validCount, 4);
    assert.equal(completed.value.falsePositiveCount, 0);
    // Usage combines the 3 cached shards (3 * 100) + the 1 retried shard (100) = 400.
    assert.equal(completed.usage.inputTokens, 400);
    assert.equal(completed.usage.turns, 8);
  });

  it('discards a corrupted shard checkpoint and re-executes only that shard', async () => {
    const { artifactRoot, findings, baseInput } = await setupReviewFixture(4);
    const allIds = findings.map((f) => f.id);

    const attempt1 = makeMockRuntime(allIds, { failOnLabels: ['review 4'] });
    await assert.rejects(runReviewStage(baseInput, attempt1.runtime), /transient failure on review 4/);

    const shardsDir = path.join(artifactRoot, 'review', 'shards');
    const savedFiles = (await readdir(shardsDir)).filter((name) => name.endsWith('.json')).sort();
    assert.equal(savedFiles.length, 3);
    // Corrupt one of the saved shard checkpoints on disk.
    await writeFile(path.join(shardsDir, savedFiles[0]), '{corrupt-json', 'utf8');

    const attempt2 = makeMockRuntime(allIds);
    const completed = await runReviewStage(baseInput, attempt2.runtime);

    // 2 valid checkpoints reused; 1 corrupted shard + 1 previously failed shard re-run.
    assert.equal(attempt2.executedLabels.length, 2, 'only the failed and corrupted shards should execute');
    assert.equal(completed.value.findings.length, 4);
    assert.equal(completed.value.validCount, 4);
  });

  it('reuses completed cluster checkpoints when reviewWorkers changes under Scheme 2 clustering', async () => {
    const { findings, baseInput } = await setupReviewFixture(4);
    const allIds = findings.map((f) => f.id);

    const attempt1 = makeMockRuntime(allIds, { failOnLabels: ['review 3'] });
    await assert.rejects(runReviewStage(baseInput, attempt1.runtime), /transient failure on review 3/);

    // Under Scheme 2, cluster grouping is independent of worker concurrency: changing
    // reviewWorkers from 4 -> 2 preserves completed cluster checkpoints and runs only review 3.
    const attempt2 = makeMockRuntime(allIds);
    const completed = await runReviewStage({ ...baseInput, reviewWorkers: 2 }, attempt2.runtime);

    assert.deepEqual(attempt2.executedLabels, ['review 3'], 'completed cluster checkpoints must be reused when reviewWorkers changes');
    assert.equal(completed.value.findings.length, 4);
    assert.equal(completed.value.validCount, 4);
  });

  it('rejects a checkpoint whose verdicts drop activeFindings and re-runs only that shard', async () => {
    // P1 regression: checkpoint keeps acceptedIds + verdicts, removes activeFindings without an
    // explicit omission. Must NOT be reused (which would silently publish 4 verdicts / 3 findings
    // with no reduction), and only the affected shard + previously failed shard should re-run.
    const { artifactRoot, findings, baseInput } = await setupReviewFixture(4);
    const allIds = findings.map((f) => f.id);

    const attempt1 = makeMockRuntime(allIds, { failOnLabels: ['review 4'] });
    await assert.rejects(runReviewStage(baseInput, attempt1.runtime), /transient failure on review 4/);

    const shardsDir = path.join(artifactRoot, 'review', 'shards');
    const savedFiles = (await readdir(shardsDir)).filter((name) => name.endsWith('.json')).sort();
    assert.equal(savedFiles.length, 3);
    const tamperedPath = path.join(shardsDir, savedFiles[0]);
    const envelope = JSON.parse(await readFile(tamperedPath, 'utf8'));
    envelope.value.activeFindings = [];
    await writeFile(tamperedPath, `${JSON.stringify(envelope, null, 2)}\n`, 'utf8');

    const attempt2 = makeMockRuntime(allIds);
    const completed = await runReviewStage(baseInput, attempt2.runtime);

    assert.equal(attempt2.executedLabels.length, 2, 'only the tampered shard and failed shard may re-run');
    assert.equal(completed.value.findings.length, 4, 'no finding may be silently dropped');
    assert.equal(completed.value.validCount, 4);
    assert.equal(completed.value.reduction, undefined);
  });

  it('rejects a checkpoint whose verdict status disagrees with activeFindings and re-runs only that shard', async () => {
    const { artifactRoot, findings, baseInput } = await setupReviewFixture(4);
    const allIds = findings.map((f) => f.id);

    const attempt1 = makeMockRuntime(allIds, { failOnLabels: ['review 4'] });
    await assert.rejects(runReviewStage(baseInput, attempt1.runtime), /transient failure on review 4/);

    const shardsDir = path.join(artifactRoot, 'review', 'shards');
    const savedFiles = (await readdir(shardsDir)).filter((name) => name.endsWith('.json')).sort();
    const tamperedPath = path.join(shardsDir, savedFiles[0]);
    const envelope = JSON.parse(await readFile(tamperedPath, 'utf8'));
    envelope.value.activeFindings[0].status = 'FALSE_POSITIVE';
    await writeFile(tamperedPath, `${JSON.stringify(envelope, null, 2)}\n`, 'utf8');

    const attempt2 = makeMockRuntime(allIds);
    const completed = await runReviewStage(baseInput, attempt2.runtime);

    assert.equal(attempt2.executedLabels.length, 2, 'status mismatch must invalidate only the affected shard');
    assert.equal(completed.value.findings.length, 4);
    assert.equal(completed.value.validCount, 4);
    assert.ok(completed.value.findings.every((f) => f.status === 'VALID'));
  });

  it('rejects an ungraded checkpoint whose active finding was not quarantined to NEEDS_RESEARCH', async () => {
    const { artifactRoot, findings, baseInput } = await setupReviewFixture(4);
    const allIds = findings.map((f) => f.id);

    const attempt1 = makeMockRuntime(allIds, { failOnLabels: ['review 4'] });
    await assert.rejects(runReviewStage(baseInput, attempt1.runtime), /transient failure on review 4/);

    const shardsDir = path.join(artifactRoot, 'review', 'shards');
    const savedFiles = (await readdir(shardsDir)).filter((name) => name.endsWith('.json')).sort();
    const tamperedPath = path.join(shardsDir, savedFiles[0]);
    const envelope = JSON.parse(await readFile(tamperedPath, 'utf8'));
    // Contradiction: no accepted verdict, yet activeFinding still claims VALID instead of NEEDS_RESEARCH.
    envelope.value.acceptedIds = [];
    envelope.value.verdicts = [];
    envelope.value.activeFindings[0].status = 'VALID';
    await writeFile(tamperedPath, `${JSON.stringify(envelope, null, 2)}\n`, 'utf8');

    const attempt2 = makeMockRuntime(allIds);
    const completed = await runReviewStage(baseInput, attempt2.runtime);

    assert.equal(attempt2.executedLabels.length, 2);
    assert.equal(completed.value.findings.length, 4);
    assert.equal(completed.value.validCount, 4);
  });

  it('accepts a checkpoint with an explicit omission and surfaces incomplete_review reduction', async () => {
    const { artifactRoot, findings, baseInput } = await setupReviewFixture(4);
    const allIds = findings.map((f) => f.id);

    const attempt1 = makeMockRuntime(allIds, { failOnLabels: ['review 4'] });
    await assert.rejects(runReviewStage(baseInput, attempt1.runtime), /transient failure on review 4/);

    const shardsDir = path.join(artifactRoot, 'review', 'shards');
    const savedFiles = (await readdir(shardsDir)).filter((name) => name.endsWith('.json')).sort();
    const omittedPath = path.join(shardsDir, savedFiles[0]);
    const envelope = JSON.parse(await readFile(omittedPath, 'utf8'));
    const omittedId = envelope.value.shardIds[0];
    envelope.value.activeFindings = [];
    envelope.value.omissions = [{ filename: `${omittedId}.json`, reason: 'invalid_schema' }];
    await writeFile(omittedPath, `${JSON.stringify(envelope, null, 2)}\n`, 'utf8');

    const attempt2 = makeMockRuntime(allIds);
    const completed = await runReviewStage(baseInput, attempt2.runtime);

    assert.deepEqual(attempt2.executedLabels, ['review 4'], 'consistent omission checkpoint is reused');
    assert.equal(completed.value.findings.length, 3);
    assert.equal(completed.value.reduction?.reason, 'incomplete_review');
    assert.equal(completed.value.reduction?.unreadableCount, 1);
  });

  it('rejects shard checkpoint with salvagedTurnLimitCount > 2 and clamps excessive reviewWorkers', async () => {
    const { artifactRoot, findings, baseInput } = await setupReviewFixture(4);
    const allIds = findings.map((f) => f.id);

    const attempt1 = makeMockRuntime(allIds, { failOnLabels: ['review 4'] });
    await assert.rejects(runReviewStage({ ...baseInput, reviewWorkers: 99 }, attempt1.runtime), /transient failure on review 4/);

    const shardsDir = path.join(artifactRoot, 'review', 'shards');
    const savedFiles = (await readdir(shardsDir)).filter((name) => name.endsWith('.json')).sort();
    const tamperedPath = path.join(shardsDir, savedFiles[0]);
    const envelope = JSON.parse(await readFile(tamperedPath, 'utf8'));
    envelope.value.salvagedTurnLimitCount = 3;
    await writeFile(tamperedPath, `${JSON.stringify(envelope, null, 2)}\n`, 'utf8');

    const attempt2 = makeMockRuntime(allIds);
    const completed = await runReviewStage({ ...baseInput, reviewWorkers: 99 }, attempt2.runtime);
    assert.equal(attempt2.executedLabels.length, 2, 'tampered salvagedTurnLimitCount > 2 must invalidate shard');
    assert.equal(completed.value.findings.length, 4);

    const { shardFailureKind } = await import('../apps/worker/dist/ai/sast/capella/shard-failures.js');
    const cancelled = Object.assign(new Error('stray cancel'), { name: 'CancelledFailure' });
    assert.equal(shardFailureKind(cancelled, { allowCancellation: false }), 'transient');
    assert.equal(shardFailureKind(cancelled, { allowCancellation: true }), 'cancelled');
  });
});
