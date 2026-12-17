// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * The arithmetic a sharded class's numbers are made of.
 *
 * This is the stage-1 claim that had no executable test: that N lane instances of one class produce
 * one role row whose totals are the SUM of what the instances actually spent — counted once. The
 * original defect here was not a wrong lookup or a stale path; it was `+=` on a shared row, which no
 * type checker can see. So the fold is exercised directly, and the properties asserted are the ones
 * that were violated: no double counting, order independence, replay safety.
 */

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

const { EMPTY_LANE_TOTALS, foldLaneInstances, sumLaneAttemptTotals } = await import(
  '../apps/worker/src/audit/lane-rollup.ts'
);

/** One recorded attempt, with the fields the fold actually reads. */
function attempt(costUsd, durationMs, extra = {}) {
  return { cost_usd: costUsd, duration_ms: durationMs, ...extra };
}

/** One instance record, as `recordLaneShard` writes it. */
function instanceRow(instanceIndex, attempts, extra = {}) {
  return { instance_index: instanceIndex, status: 'in-progress', attempts, ...extra };
}

describe('lane attempt totals', () => {
  it('sums absent token counts as zero rather than poisoning the total', () => {
    const totals = sumLaneAttemptTotals([
      attempt(0.5, 1_000, { input_tokens: 100, output_tokens: 20 }),
      // A response that reported no token usage at all.
      attempt(0.25, 500),
    ]);

    assert.equal(totals.cost_usd, 0.75);
    assert.equal(totals.input_tokens, 100);
    assert.equal(totals.output_tokens, 20);
    assert.ok(Number.isFinite(totals.cache_read_tokens));
    assert.equal(totals.cache_read_tokens, 0);
  });

  it('sums every billable field, not just the ones a single shard happened to set', () => {
    const totals = sumLaneAttemptTotals([
      attempt(1, 10, { input_tokens: 1, output_tokens: 2, cache_read_tokens: 3, cache_write_tokens: 4 }),
      attempt(2, 20, { input_tokens: 10, output_tokens: 20, cache_read_tokens: 30, cache_write_tokens: 40 }),
    ]);

    assert.deepEqual(totals, {
      cost_usd: 3,
      input_tokens: 11,
      output_tokens: 22,
      cache_read_tokens: 33,
      cache_write_tokens: 44,
    });
  });

  it('sums an empty attempt list to zeroes, not to undefined', () => {
    assert.deepEqual(sumLaneAttemptTotals([]), EMPTY_LANE_TOTALS);
  });
});

describe('folding a class row from its instances', () => {
  it('counts each instance attempt exactly once — the double-counting defect', () => {
    const folded = foldLaneInstances([
      instanceRow(1, [attempt(1, 1_000, { input_tokens: 100 })]),
      instanceRow(2, [attempt(2, 2_000, { input_tokens: 200 })]),
      instanceRow(3, [attempt(3, 3_000, { input_tokens: 300 })]),
    ]);

    assert.equal(folded.attempts.length, 3, 'three shards, three attempts — none duplicated');
    assert.equal(folded.totals.cost_usd, 6, 'the class spent 1 + 2 + 3, not twice that');
    assert.equal(folded.totals.input_tokens, 600);
    assert.equal(folded.final_duration_ms, 6_000);
  });

  it('reports the same numbers whatever order the instances finished in', () => {
    // Three shards completing concurrently can have their records written in any order; the class
    // row must not depend on which write happened last.
    const early = instanceRow(1, [attempt(1, 1_000, { input_tokens: 100 })], { model: 'model-a' });
    const middle = instanceRow(2, [attempt(2, 2_000, { input_tokens: 200 })], { model: 'model-b' });
    const late = instanceRow(3, [attempt(3, 3_000, { input_tokens: 300 })]);

    const forward = foldLaneInstances([early, middle, late]);
    const shuffled = foldLaneInstances([late, early, middle]);
    const reversed = foldLaneInstances([late, middle, early]);

    assert.deepEqual(shuffled, forward);
    assert.deepEqual(reversed, forward);
    assert.equal(forward.attempts.length, 3, 'a reordering never duplicates an attempt');
  });

  it('is replay-safe: folding the same instances twice gives the same row', () => {
    // A reload-then-write cycle can replay the fold over records that already exist. Deriving makes
    // that harmless; accumulating would double every total on the second pass, which is exactly how
    // the original bug behaved.
    const rows = [instanceRow(1, [attempt(2, 1_000)]), instanceRow(2, [attempt(3, 1_000)])];
    const once = foldLaneInstances(rows);
    const twice = foldLaneInstances(rows);

    assert.deepEqual(twice, once);
    assert.equal(once.totals.cost_usd, 5);
  });

  it('has no row at all for a class with no instances, rather than an empty one', () => {
    // An empty row would look like a class that ran and spent nothing, which resume would then treat
    // as a completed agent.
    assert.equal(foldLaneInstances([]), undefined);
  });

  it('derives the class status from its instances instead of inheriting the old row', () => {
    // The defect this replaces: the fold carried `existing.status` over, so a class whose every shard
    // had succeeded was rebuilt as 'in-progress' (or as the 'failed' it had mid-run) and resume then
    // treated a finished class as unfinished.
    const running = [instanceRow(1, [attempt(1, 1_000)]), instanceRow(2, [attempt(1, 1_000)])];
    assert.equal(foldLaneInstances(running).status, 'in-progress', 'shards still running');

    const done = [
      instanceRow(1, [attempt(1, 1_000)], { status: 'success' }),
      instanceRow(2, [attempt(1, 1_000)], { status: 'success' }),
    ];
    assert.equal(foldLaneInstances(done).status, 'success', 'every shard succeeded, so the class did');

    const oneFailed = [
      instanceRow(1, [attempt(1, 1_000)], { status: 'success' }),
      instanceRow(2, [attempt(1, 1_000)], { status: 'failed' }),
    ];
    assert.equal(foldLaneInstances(oneFailed).status, 'failed', 'a failed shard leaves the class incomplete');

    const oneRunning = [
      instanceRow(1, [attempt(1, 1_000)], { status: 'success' }),
      instanceRow(2, [attempt(1, 1_000)], { status: 'in-progress' }),
    ];
    assert.equal(foldLaneInstances(oneRunning).status, 'in-progress', 'neither settled nor failed');
  });

  it('ignores a status supplied by the caller, because derived state cannot be handed in', () => {
    const shards = [instanceRow(1, [attempt(1, 1_000)]), instanceRow(2, [attempt(1, 1_000)])];

    const folded = foldLaneInstances(shards, { status: 'success', checkpoint: 'deadbeef' });

    assert.equal(folded.status, 'in-progress', 'the instances are still running, whatever was passed');
    assert.equal(folded.checkpoint, 'deadbeef', 'the merge commit still comes from the caller');
    assert.equal(folded.totals.cost_usd, 2, 'promotion adds no cost of its own');
  });

  it("derives the status from THIS run's instances while still folding abandoned ones", () => {
    // A three-shard plan that failed, then a two-shard retry that succeeded. The abandoned third
    // instance is not part of the evidence promotion verified, so its failure must not keep the class
    // failed — and its spend must still be counted, because the money was really spent.
    const shards = [
      instanceRow(1, [attempt(1, 1_000)], { status: 'success' }),
      instanceRow(2, [attempt(1, 1_000)], { status: 'success' }),
      instanceRow(3, [attempt(5, 1_000)], { status: 'failed' }),
    ];

    const folded = foldLaneInstances(shards, undefined, { statusIndexes: [1, 2] });

    assert.equal(folded.status, 'success');
    assert.equal(folded.totals.cost_usd, 7, 'the abandoned instance is still billed');
    assert.equal(folded.attempts.length, 3);
    // Without the narrowing the same records describe an unfinished class: that is the difference
    // between "which run's proof" and "what was spent".
    assert.equal(foldLaneInstances(shards).status, 'failed');
  });

  it('keeps attempts the class row owns itself, and re-derives only the instance ones', () => {
    // A class row can hold attempts of its own: written before lane sharding existed, or by a failure
    // path that predates instance recording. Rebuilding the row must not delete that spend.
    const shards = [instanceRow(1, [attempt(2, 1_000, { lane_instance: 'injection-instance-1' })])];
    const existing = {
      attempts: [
        attempt(5, 900), // no lane_instance: the class row's own, kept
        attempt(99, 1, { lane_instance: 'injection-instance-1' }), // stale instance attempt, re-derived
      ],
      checkpoint: 'deadbeef',
    };

    const folded = foldLaneInstances(shards, existing);

    assert.equal(folded.totals.cost_usd, 7, '5 of its own plus 2 from the instance, never 99');
    assert.equal(folded.attempts.length, 2);
    assert.equal(folded.checkpoint, 'deadbeef');
  });

  it('folds to the same totals whatever order the attempts landed in', () => {
    // Three attempts, 10 USD / 1000 input tokens in total: one failed shard attempt and two that
    // succeeded. The old accounting wrote the failure to the class row, which the rebuild then
    // replaced, leaving 8 USD and 800 tokens.
    const failure = attempt(2, 500, { input_tokens: 200, lane_instance: 'injection-instance-1' });
    const success = attempt(8, 1_500, { input_tokens: 800, lane_instance: 'injection-instance-1' });

    const attemptsFirst = foldLaneInstances([
      { ...instanceRow(1, [failure, success]), status: 'success' },
    ]);
    const attemptsLast = foldLaneInstances([
      { ...instanceRow(1, [success, failure]), status: 'success' },
    ]);

    assert.equal(attemptsFirst.totals.cost_usd, 10);
    assert.equal(attemptsFirst.totals.input_tokens, 1_000);
    assert.deepEqual(attemptsFirst.totals, attemptsLast.totals, 'totals cannot depend on arrival order');
  });

  it('takes the model from the first instance that reported one', () => {
    const folded = foldLaneInstances([
      instanceRow(2, [attempt(1, 1_000)], { model: 'model-b' }),
      instanceRow(1, [attempt(1, 1_000)]),
    ]);

    assert.equal(folded.model, 'model-b');
  });

  it('preserves attempt provenance, so a class row stays a faithful copy', () => {
    const folded = foldLaneInstances([
      instanceRow(1, [attempt(1, 1_000, { lane_instance: 'injection-instance-1' })]),
      instanceRow(2, [attempt(1, 1_000, { lane_instance: 'injection-instance-2' })]),
    ]);

    assert.deepEqual(
      folded.attempts.map((entry) => entry.lane_instance),
      ['injection-instance-1', 'injection-instance-2'],
      'the folded row says which instance produced each attempt',
    );
  });
});
