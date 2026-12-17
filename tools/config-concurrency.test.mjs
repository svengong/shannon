import assert from 'node:assert/strict';
import test from 'node:test';

import { distributeConfig, parseConfigYAML } from '../apps/worker/dist/config-parser.js';
import { mergeRunLimits } from '../apps/worker/dist/temporal/worker.js';
import {
  CAPELLA_TRIAGE_CONCURRENCY_LIMIT,
  CAPELLA_VERDICT_CONCURRENCY_LIMIT,
  DEFAULT_GLOBAL_LLM_CONCURRENCY,
  GLOBAL_LLM_CONCURRENCY_LIMIT,
  MAX_CONCURRENCY_LIMIT,
  PRE_RECON_CONCURRENCY_LIMIT,
  RECON_CONCURRENCY_LIMIT,
} from '../apps/worker/dist/types/run-limits.js';

test('config.yaml concurrency parses bare integers (YAML FAILSAFE_SCHEMA strings) and distributes integers', () => {
  const rawYaml = `
concurrency:
  global_llm: 16
  max_lanes: 6
  lane_instances: 3
  pre_recon: 5
  recon: 6
  capella_triage: 8
  capella_audit: 9
  capella_review: 8
  capella_critic: 4
  capella_confirm: 3
  capella_calibrate: 2
`;
  const parsed = parseConfigYAML(rawYaml);
  const dist = distributeConfig(parsed);
  assert.deepEqual(dist.concurrency, {
    global_llm: 16,
    max_lanes: 6,
    lane_instances: 3,
    pre_recon: 5,
    recon: 6,
    capella_triage: 8,
    capella_audit: 9,
    capella_review: 8,
    capella_critic: 4,
    capella_confirm: 3,
    capella_calibrate: 2,
  });
});

test('config validation rejects empty concurrency object and out-of-range concurrency values', () => {
  assert.throws(() => parseConfigYAML('concurrency: {}\n'), /Configuration validation failed/);
  assert.throws(
    () => parseConfigYAML(`concurrency:\n  global_llm: ${GLOBAL_LLM_CONCURRENCY_LIMIT + 1}\n`),
    /Configuration validation failed|must match/,
  );
  assert.throws(
    () => parseConfigYAML(`concurrency:\n  pre_recon: ${PRE_RECON_CONCURRENCY_LIMIT + 1}\n`),
    /Configuration validation failed|must match/,
  );
  assert.throws(
    () => parseConfigYAML(`concurrency:\n  recon: ${RECON_CONCURRENCY_LIMIT + 1}\n`),
    /Configuration validation failed|must match/,
  );
  assert.throws(
    () => parseConfigYAML(`concurrency:\n  capella_triage: ${CAPELLA_TRIAGE_CONCURRENCY_LIMIT + 1}\n`),
    /Configuration validation failed|must match/,
  );
  assert.throws(
    () => parseConfigYAML(`concurrency:\n  max_lanes: ${MAX_CONCURRENCY_LIMIT + 1}\n`),
    /Configuration validation failed|must match/,
  );
  assert.equal(CAPELLA_TRIAGE_CONCURRENCY_LIMIT, 12);
  assert.equal(MAX_CONCURRENCY_LIMIT, 12);
  const max12 = distributeConfig(parseConfigYAML('concurrency:\n  capella_triage: 12\n  max_lanes: 12\n'));
  assert.equal(max12.concurrency?.capella_triage, 12);
  assert.equal(max12.concurrency?.max_lanes, 12);
  assert.throws(
    () => parseConfigYAML(`concurrency:\n  capella_critic: ${CAPELLA_VERDICT_CONCURRENCY_LIMIT + 1}\n`),
    /Configuration validation failed|must match/,
  );
  assert.throws(
    () => parseConfigYAML('concurrency:\n  global_llm: 0\n'),
    /Configuration validation failed/,
  );
});

test('config validation rejects unknown concurrency keys and max_lanes < lane_instances', () => {
  assert.throws(
    () => parseConfigYAML('concurrency:\n  unknown_knob: 3\n'),
    /Configuration validation failed/,
  );
  assert.throws(
    () => parseConfigYAML('concurrency:\n  max_lanes: 2\n  lane_instances: 3\n'),
    /concurrency\.max_lanes=2 is too small for concurrency\.lane_instances=3/,
  );
});

test('mergeRunLimits separates maxLanes from legacy maxConcurrency and preserves env > config.yaml > default', () => {
  const fromConfigOnly = mergeRunLimits({}, { max_lanes: 4, lane_instances: 2, pre_recon: 3 });
  assert.equal(fromConfigOnly.globalLlmConcurrency, DEFAULT_GLOBAL_LLM_CONCURRENCY);
  assert.equal(fromConfigOnly.maxConcurrency, undefined);
  assert.equal(fromConfigOnly.maxLanes, 4);
  assert.equal(fromConfigOnly.laneInstances, 2);
  assert.equal(fromConfigOnly.preReconConcurrency, 3);

  const envOverrides = mergeRunLimits(
    { globalLlmConcurrency: 20, maxConcurrency: 5, preReconConcurrency: 2 },
    { global_llm: 8, max_lanes: 4, lane_instances: 3, pre_recon: 5 },
  );
  assert.equal(envOverrides.globalLlmConcurrency, 20);
  assert.equal(envOverrides.maxConcurrency, 5);
  assert.equal(envOverrides.maxLanes, 5);
  assert.equal(envOverrides.laneInstances, 3);
  assert.equal(envOverrides.preReconConcurrency, 2);

  assert.throws(
    () => mergeRunLimits({ maxConcurrency: 2 }, { lane_instances: 3 }),
    /SHANNON_MAX_CONCURRENCY=2 is too small for concurrency\.lane_instances=3/,
  );
  assert.throws(
    () => mergeRunLimits({ laneInstances: 4 }, { max_lanes: 2 }),
    /concurrency\.max_lanes=2 is too small for SHANNON_LANE_INSTANCES=4/,
  );
});

test('CLI and worker run-limits mirror parity (env names and upper bounds match)', async () => {
  const workerLimits = await import('../apps/worker/dist/types/run-limits.js');
  const cliLimits = await import('../apps/cli/src/run-limits.ts');
  const { readFile } = await import('node:fs/promises');
  const cliEnvSrc = await readFile(new URL('../apps/cli/src/env.ts', import.meta.url), 'utf8');

  const forwardMatch = cliEnvSrc.match(/const COMMON_FORWARD_VARS = \[[\s\S]*?\] as const;/);
  assert.ok(forwardMatch, 'COMMON_FORWARD_VARS definition should exist in apps/cli/src/env.ts');
  const forwardBlock = forwardMatch[0];

  const envConstNames = [
    'MAX_CONCURRENCY_ENV',
    'AGENT_TIMEOUT_ENV',
    'GLOBAL_LLM_CONCURRENCY_ENV',
    'PRE_RECON_CONCURRENCY_ENV',
    'RECON_CONCURRENCY_ENV',
    'CAPELLA_TRIAGE_CONCURRENCY_ENV',
    'CAPELLA_AUDIT_CONCURRENCY_ENV',
    'CAPELLA_REVIEW_CONCURRENCY_ENV',
    'CAPELLA_CRITIC_CONCURRENCY_ENV',
    'CAPELLA_CONFIRM_CONCURRENCY_ENV',
    'CAPELLA_CALIBRATE_CONCURRENCY_ENV',
    'LANE_INSTANCE_ENV',
  ];
  for (const constName of envConstNames) {
    assert.equal(cliLimits[constName], workerLimits[constName], `CLI/worker mismatch for ${constName}`);
    assert.ok(forwardBlock.includes(constName), `CLI COMMON_FORWARD_VARS missing ${constName}`);
  }
  const saved = process.env[workerLimits.CAPELLA_TRIAGE_CONCURRENCY_ENV];
  const savedMax = process.env[workerLimits.MAX_CONCURRENCY_ENV];
  try {
    process.env[workerLimits.CAPELLA_TRIAGE_CONCURRENCY_ENV] = String(CAPELLA_TRIAGE_CONCURRENCY_LIMIT + 1);
    assert.match(cliLimits.runLimitsError() ?? '', /must be a whole number from 1 to 12/);
    process.env[workerLimits.CAPELLA_TRIAGE_CONCURRENCY_ENV] = String(CAPELLA_TRIAGE_CONCURRENCY_LIMIT);
    process.env[workerLimits.MAX_CONCURRENCY_ENV] = String(MAX_CONCURRENCY_LIMIT);
    assert.equal(cliLimits.runLimitsError(), undefined);
    process.env[workerLimits.MAX_CONCURRENCY_ENV] = String(MAX_CONCURRENCY_LIMIT + 1);
    assert.match(cliLimits.runLimitsError() ?? '', /must be a whole number from 1 to 12/);
  } finally {
    if (saved === undefined) delete process.env[workerLimits.CAPELLA_TRIAGE_CONCURRENCY_ENV];
    else process.env[workerLimits.CAPELLA_TRIAGE_CONCURRENCY_ENV] = saved;
    if (savedMax === undefined) delete process.env[workerLimits.MAX_CONCURRENCY_ENV];
    else process.env[workerLimits.MAX_CONCURRENCY_ENV] = savedMax;
  }
});
