// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * What a sharded class actually writes to session.json, read back through the real filesystem.
 *
 * The previous test of this arithmetic exercised a pure fold, which cannot see the bug that was
 * reported: the fold was right, but the WRITES were split by outcome — a failed shard attempt went
 * to the class row, a successful one to the instance bucket — and the class row was then rebuilt
 * from the buckets, deleting the failure's spend. Only the real `MetricsTracker` writing a real
 * `session.json` and reading it back shows that, so that is what this file does. Every assertion
 * reads the file the tracker persisted, not the object it kept in memory.
 *
 * It also covers the state a RESUME reads: a class whose shards all succeeded must persist as
 * 'success', because that status is exactly what the resume path checks before re-running a class.
 */

import assert from 'node:assert/strict';
import { mkdir, mkdtemp, readFile, rm } from 'node:fs/promises';
import { registerHooks } from 'node:module';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { after, describe, it } from 'node:test';

// The worker's sources import each other with `.js` specifiers, which is correct for the build and
// unresolvable by the test runner's type stripping. This hook resolves those to the `.ts` sources so
// the audit layer can be driven directly.
registerHooks({
  resolve(specifier, context, next) {
    const fromTypeScript = (context.parentURL ?? '').endsWith('.ts');
    if (fromTypeScript && specifier.endsWith('.js') && (specifier.startsWith('./') || specifier.startsWith('../'))) {
      try {
        return next(`${specifier.slice(0, -3)}.ts`, context);
      } catch (error) {
        if (error?.code !== 'ERR_MODULE_NOT_FOUND') throw error;
      }
    }
    return next(specifier, context);
  },
});

const { MetricsTracker } = await import('../apps/worker/src/audit/metrics-tracker.ts');
const { laneInstance, laneInstancesFor } = await import('../apps/worker/src/types/lane-instance.ts');

/** Temporary workspace roots, removed when the file's tests finish. */
const roots = [];

after(async () => {
  await Promise.all(roots.map((root) => rm(root, { recursive: true, force: true })));
});

/** A tracker bound to a fresh temporary audit directory, plus the path it persists to. */
async function openTracker() {
  const outputPath = await mkdtemp(path.join(tmpdir(), 'shannon-lane-ledger-'));
  roots.push(outputPath);
  const metadata = { id: 'ledger-test', webUrl: 'https://example.test', outputPath };
  const tracker = new MetricsTracker(metadata);
  // `atomicWrite` renames a temp file into place and creates nothing, so the audit tree has to exist
  // first — in a real run `AuditSession` creates it before any tracker writes.
  await mkdir(path.dirname(tracker.sessionJsonPath), { recursive: true });
  await tracker.initialize('workflow-ledger');
  // The persisted file, so assertions can read what was really written.
  const sessionPath = tracker.sessionJsonPath;
  const readSession = async () => JSON.parse(await readFile(sessionPath, 'utf8'));
  return { tracker, sessionPath, readSession, metadata };
}

/** One lane attempt result, as `agent-execution` builds it. */
function result(costUsd, inputTokens, success, extra = {}) {
  return {
    attemptNumber: 1,
    duration_ms: 1_000,
    cost_usd: costUsd,
    input_tokens: inputTokens,
    output_tokens: 0,
    turns: 1,
    success,
    ...(success ? {} : { error: 'shard failed', errorCode: 'AGENT_EXECUTION_FAILED' }),
    ...extra,
  };
}

describe('a sharded class in session.json', () => {
  it('bills every instance attempt once, failure included', async () => {
    const { tracker, readSession } = await openTracker();
    const injection1 = laneInstance('injection', 1);

    await tracker.recordLaneAttempt(injection1, result(2, 200, false));
    await tracker.recordLaneAttempt(injection1, result(8, 800, true));

    const persisted = await readSession();
    const row = persisted.metrics.agents['injection-exploit'];

    assert.equal(row.total_cost_usd, 10, 'the failed attempt is spend and cannot disappear');
    assert.equal(row.total_input_tokens, 1_000);
    assert.equal(row.attempts.length, 2, 'both attempts are recorded');
    assert.equal(
      persisted.metrics.lane_instances['injection-instance-1'].attempts.length,
      2,
      'both attempts belong to the instance that made them',
    );
  });

  it('reports the class as in progress while any instance is unsettled', async () => {
    const { tracker, readSession } = await openTracker();

    await tracker.recordLaneAttempt(laneInstance('injection', 1), result(1, 10, true));

    const row = (await readSession()).metrics.agents['injection-exploit'];
    assert.equal(row.status, 'in-progress', 'one shard finishing never settles its class');
  });

  it('reports the class as failed when one of its instances failed', async () => {
    const { tracker, readSession } = await openTracker();

    await tracker.recordLaneAttempt(laneInstance('injection', 1), result(1, 10, true));
    await tracker.recordLaneAttempt(laneInstance('injection', 2), result(1, 10, false));

    const row = (await readSession()).metrics.agents['injection-exploit'];
    assert.equal(row.status, 'failed', 'a class with a failed shard has incomplete evidence');
  });

  it('persists a promoted class as success, so a resume does not re-run it', async () => {
    const { tracker, sessionPath, readSession, metadata } = await openTracker();
    for (const index of [1, 2, 3]) {
      await tracker.recordLaneAttempt(laneInstance('injection', index), result(1, 100, true));
    }
    await tracker.completeLaneShards(
      'injection',
      [laneInstance('injection', 1), laneInstance('injection', 2), laneInstance('injection', 3)],
      'deadbeef',
    );

    const promoted = (await readSession()).metrics.agents['injection-exploit'];
    assert.equal(promoted.status, 'success', 'every shard succeeded and the merge committed');
    assert.equal(promoted.checkpoint, 'deadbeef');
    assert.equal(promoted.total_cost_usd, 3);
    assert.equal(promoted.attempts.length, 3, 'promotion appends no attempt of its own');

    // The resume path: a NEW tracker on the same file, exactly as the workflow's resume does.
    const resumed = new MetricsTracker(metadata);
    await resumed.initialize('workflow-ledger');
    await resumed.reload();
    assert.equal(
      (await readSession()).metrics.agents['injection-exploit'].status,
      'success',
      `a resumed run must see the class as settled (${sessionPath})`,
    );
  });

  it('settles the miscellaneous class and its durable outcome in one write', async () => {
    const { tracker, readSession } = await openTracker();
    await tracker.initializeDurableScanState(true, 'fresh');
    // The workflow admits the miscellaneous lane before it runs; completion without admission is a
    // conflict by design, so the test walks the same transition the workflow does.
    await tracker.updateMiscellaneousOutcome('expected');

    await tracker.recordLaneAttempt(laneInstance('miscellaneous', 1), result(1, 10, true));
    await tracker.completeLaneShards('miscellaneous', [laneInstance('miscellaneous', 1)], 'cafebabe');

    const persisted = await readSession();
    assert.equal(persisted.metrics.agents['miscellaneous-exploit'].status, 'success');
    assert.equal(
      persisted.durableScanState.miscellaneous_outcome,
      'completed',
      'the durable outcome must agree with the class status, or resume refuses to continue',
    );
    assert.equal(persisted.durableScanState.report, undefined, 'nothing else was touched');
  });

  it('is idempotent, so a resume that promotes twice does not conflict with itself', async () => {
    const { tracker, readSession } = await openTracker();
    for (const index of [1, 2, 3]) {
      await tracker.recordLaneAttempt(laneInstance('injection', index), result(2, 20, true));
    }

    await tracker.completeLaneShards(
      'injection',
      [laneInstance('injection', 1), laneInstance('injection', 2), laneInstance('injection', 3)],
      'deadbeef',
    );
    await tracker.completeLaneShards(
      'injection',
      [laneInstance('injection', 1), laneInstance('injection', 2), laneInstance('injection', 3)],
      'deadbeef',
    );

    const row = (await readSession()).metrics.agents['injection-exploit'];
    assert.equal(row.status, 'success');
    assert.equal(row.total_cost_usd, 6, 'the second promotion adds nothing');
    assert.equal(row.attempts.length, 3);
  });

  it('refuses promotion when a receipt names instances missing from the ledger', async () => {
    // P2 regression: receipt corresponds to 2 instances, but session.json only holds 1 instance
    // row. Promoting anyway would write status='success' for an unaccounted publication.
    const { tracker, readSession } = await openTracker();
    await tracker.recordLaneAttempt(laneInstance('injection', 1), result(3, 300, true));

    await assert.rejects(
      tracker.completeLaneShards('injection', laneInstancesFor('injection', 2), 'sha-incomplete'),
      (error) =>
        error?.name === 'RunStateError' &&
        error?.failureType === 'DurableStateConflictError' &&
        error?.checkCode === 'lane-shard-ledger-incomplete',
    );

    const persisted = await readSession();
    assert.equal(
      persisted.metrics.agents['injection-exploit'].status,
      'in-progress',
      'class must not be marked success when a receipt-named instance has no ledger row',
    );
    assert.equal(persisted.metrics.lane_instances['injection-instance-1'].status, 'in-progress');
  });

  it('promotes only the instances this run scheduled, leaving an abandoned plan alone', async () => {
    const { tracker, readSession } = await openTracker();
    // An earlier attempt planned three shards; the third one failed and that plan was abandoned.
    await tracker.recordLaneAttempt(laneInstance('injection', 1), result(1, 10, true));
    await tracker.recordLaneAttempt(laneInstance('injection', 2), result(1, 10, true));
    await tracker.recordLaneAttempt(laneInstance('injection', 3), result(5, 50, false));
    // The retry runs TWO shards and succeeds.
    await tracker.recordLaneAttempt(laneInstance('injection', 1), result(1, 10, true));
    await tracker.recordLaneAttempt(laneInstance('injection', 2), result(1, 10, true));
    await tracker.completeLaneShards(
      'injection',
      [laneInstance('injection', 1), laneInstance('injection', 2)],
      'cafe',
    );

    const persisted = await readSession();
    assert.equal(
      persisted.metrics.agents['injection-exploit'].status,
      'success',
      'the evidence this run produced is complete, so the class is settled',
    );
    assert.equal(
      persisted.metrics.lane_instances['injection-instance-3'].status,
      'failed',
      'an abandoned instance is not part of this run and may not be marked successful',
    );
    assert.equal(
      persisted.metrics.agents['injection-exploit'].total_cost_usd,
      9,
      'its spend still happened, so it stays billed',
    );
  });

  it('keeps a class-row attempt that belongs to no instance through later folds', async () => {
    const { tracker, readSession } = await openTracker();
    // A failure recorded against the role rather than an instance: what the old path wrote, and what
    // a workspace written by an earlier build still contains.
    await tracker.endAgent('injection-exploit', result(5, 500, false));

    await tracker.recordLaneAttempt(laneInstance('injection', 1), result(2, 200, true));

    const row = (await readSession()).metrics.agents['injection-exploit'];
    assert.equal(row.total_cost_usd, 7, 'the role attempt is history and stays billed');
    assert.equal(row.total_input_tokens, 700);
  });

  it('produces the same totals whichever order the attempts were written in', async () => {
    const failureFirst = await openTracker();
    await failureFirst.tracker.recordLaneAttempt(laneInstance('injection', 1), result(2, 200, false));
    await failureFirst.tracker.recordLaneAttempt(laneInstance('injection', 1), result(8, 800, true));

    const successFirst = await openTracker();
    await successFirst.tracker.recordLaneAttempt(laneInstance('injection', 1), result(8, 800, true));
    await successFirst.tracker.recordLaneAttempt(laneInstance('injection', 1), result(2, 200, false));

    const left = (await failureFirst.readSession()).metrics.agents['injection-exploit'];
    const right = (await successFirst.readSession()).metrics.agents['injection-exploit'];
    assert.deepEqual(
      { cost: left.total_cost_usd, input: left.total_input_tokens },
      { cost: right.total_cost_usd, input: right.total_input_tokens },
      'money and tokens cannot depend on which attempt was written first',
    );
    assert.equal(left.total_cost_usd, 10);

    // Status is NOT order independent, and must not be: it describes the instance's latest attempt,
    // which is what a retry has to act on. A failed shard retried successfully is no longer failed.
    assert.equal(left.status, 'in-progress', 'the last attempt succeeded');
    assert.equal(right.status, 'failed', 'the last attempt failed');
  });

  it('promotes only the instances a two-shard publication names, not the three this run planned', async () => {
    // The reported scenario: a two-shard receipt is recovered by a run configured for three shards.
    // The third instance has only a failed attempt on the books; promoting it would report a success
    // that never happened, and dropping its spend would lose the money it already cost.
    const { tracker, readSession } = await openTracker();
    await tracker.recordLaneAttempt(laneInstance('injection', 1), result(3, 300, true));
    await tracker.recordLaneAttempt(laneInstance('injection', 2), result(3, 300, true));
    await tracker.recordLaneAttempt(laneInstance('injection', 3), result(2, 200, false));

    // What recovery does: the receipt said two shards published, so two are promoted.
    await tracker.completeLaneShards('injection', laneInstancesFor('injection', 2), 'sha-two');

    const persisted = await readSession();
    const row = persisted.metrics.agents['injection-exploit'];
    assert.equal(row.status, 'success', 'the class published its evidence, so a resume must not re-run it');
    assert.equal(row.total_cost_usd, 8, 'the abandoned instance is still billed: its attempt happened');
    assert.equal(
      persisted.metrics.lane_instances['injection-instance-3'].status,
      'failed',
      'an instance the receipt never names cannot be marked successful',
    );
  });

  it('promotes every instance a three-shard publication names, even though this run planned two', async () => {
    // The mirror image: a wider publication recovered by a narrower plan. All three instances took
    // part in what was published, so all three settle; the current plan's width is irrelevant.
    const { tracker, readSession } = await openTracker();
    await tracker.recordLaneAttempt(laneInstance('injection', 1), result(3, 300, true));
    await tracker.recordLaneAttempt(laneInstance('injection', 2), result(3, 300, true));
    await tracker.recordLaneAttempt(laneInstance('injection', 3), result(2, 200, false));

    await tracker.completeLaneShards('injection', laneInstancesFor('injection', 3), 'sha-three');

    const persisted = await readSession();
    const row = persisted.metrics.agents['injection-exploit'];
    assert.equal(row.status, 'success');
    assert.equal(row.total_cost_usd, 8, 'promotion appends no attempt, so the recorded spend is unchanged');
    for (const index of [1, 2, 3]) {
      assert.equal(persisted.metrics.lane_instances[`injection-instance-${index}`].status, 'success');
    }
  });

  it('batches settled shard attempts in recordLaneAttempts and completeLaneShards', async () => {
    const { tracker, readSession } = await openTracker();
    await tracker.recordLaneAttempts([
      { instance: laneInstance('xss', 1), result: result(4, 400, true) },
      { instance: laneInstance('xss', 2), result: result(6, 600, false) },
    ]);
    let persisted = await readSession();
    assert.equal(persisted.metrics.agents['xss-exploit'].status, 'failed');
    assert.equal(persisted.metrics.agents['xss-exploit'].total_cost_usd, 10);

    await tracker.completeLaneShards('xss', laneInstancesFor('xss', 2), 'sha-xss-batch', [
      { instance: laneInstance('xss', 2), result: result(5, 500, true) },
    ]);
    persisted = await readSession();
    assert.equal(persisted.metrics.agents['xss-exploit'].status, 'success');
    assert.equal(persisted.metrics.agents['xss-exploit'].checkpoint, 'sha-xss-batch');
    assert.equal(persisted.metrics.agents['xss-exploit'].total_cost_usd, 15);

    // Repeating completeLaneShards on an already-promoted class with additional attempts/checkpoint
    // must persist the updated rollup + checkpoint rather than returning early with dirty memory.
    await tracker.completeLaneShards('xss', laneInstancesFor('xss', 2), 'sha-xss-updated', [
      { instance: laneInstance('xss', 1), result: result(3, 300, true) },
    ]);
    persisted = await readSession();
    assert.equal(persisted.metrics.agents['xss-exploit'].checkpoint, 'sha-xss-updated');
    assert.equal(persisted.metrics.agents['xss-exploit'].total_cost_usd, 18);
  });

  it('allows sharded Capella verdict stages salvagedTurnLimitCount up to max(24, consideredCount * 2)', async () => {
    const { isAgenticSastReduction } = await import('../apps/worker/dist/ai/sast/capella/validation.js');
    const { createInitialDurableScanState, isDurableScanState, isPartialReason } = await import(
      '../apps/worker/dist/types/run-state.js'
    );
    const mkReduction = (stage, salvagedTurnLimitCount, consideredCount = 10) => ({
      stage,
      reason: `incomplete_${stage}`,
      consideredCount,
      gradedCount: Math.min(consideredCount, 5),
      missingCount: 0,
      unreadableCount: 0,
      rejectedUnexpectedCount: 0,
      rejectedDuplicateCount: 0,
      salvagedTurnLimitCount,
      ...(stage === 'review' ? { quarantinedCount: 0 } : {}),
    });
    const mkPartialReason = (stage, salvagedTurnLimitCount, consideredCount = 10) => ({
      code: 'agentic_sast_reduced',
      stage,
      reductionReason: `incomplete_${stage}`,
      consideredCount,
      gradedCount: Math.min(consideredCount, 5),
      missingCount: 0,
      unreadableCount: 0,
      rejectedUnexpectedCount: 0,
      rejectedDuplicateCount: 0,
      salvagedTurnLimitCount,
      ...(stage === 'review' ? { quarantinedCount: 0 } : {}),
    });
    for (const stage of ['review', 'critic', 'confirm', 'calibrate']) {
      // Floor CAPELLA_VERDICT_CONCURRENCY_LIMIT * 2 = 24 when consideredCount = 10
      assert.equal(isAgenticSastReduction(mkReduction(stage, 3, 10)), true);
      assert.equal(isAgenticSastReduction(mkReduction(stage, 24, 10)), true);
      assert.equal(isAgenticSastReduction(mkReduction(stage, 25, 10)), false);
      assert.equal(isPartialReason(mkPartialReason(stage, 24, 10)), true);
      assert.equal(isPartialReason(mkPartialReason(stage, 25, 10)), false);

      // Scaled bound consideredCount * 2 = 60 when consideredCount = 30
      assert.equal(isAgenticSastReduction(mkReduction(stage, 60, 30)), true);
      assert.equal(isAgenticSastReduction(mkReduction(stage, 61, 30)), false);
      assert.equal(isPartialReason(mkPartialReason(stage, 60, 30)), true);
      assert.equal(isPartialReason(mkPartialReason(stage, 61, 30)), false);
    }

    assert.equal(
      isDurableScanState({
        ...createInitialDurableScanState(true),
        report: {
          stage: 'pending',
          renumber_failed_classes: [],
          partial_reasons: [mkPartialReason('review', 12)],
        },
      }),
      true,
    );
  });
});
