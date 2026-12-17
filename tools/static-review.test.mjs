import assert from 'node:assert/strict';
import { mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { test } from 'node:test';

import { checkpointKey, modelReviewer, reviewBatch } from './static-review.mjs';

const findings = Array.from({ length: 22 }, (_, index) => ({ id: String(index + 1), concern: 'Check display format.', code: 'formatLabel(label)' }));
const response = { verdict: 'needs_context', summary: 'Confirm the formatting contract.' };

async function settings(t, overrides = {}) {
  const output = await mkdtemp(join(tmpdir(), 'shannon-static-review-'));
  t.after(() => rm(output, { recursive: true, force: true }));
  return { output, concurrency: 8, requestTimeoutMs: 1000, batchTimeoutMs: 5000, modelIdentity: 'synthetic', ...overrides };
}

test('8 and 10 workers use identical budgets and share completed checkpoints', async (t) => {
  const options = await settings(t);
  const calls = [];
  const request = async (finding, signal) => {
    calls.push(finding.id);
    await delay(15, undefined, { signal });
    return response;
  };
  const eight = await reviewBatch(findings.slice(0, 10), options, request);
  const ten = await reviewBatch(findings, { ...options, concurrency: 10 }, request);
  assert.equal(eight.status, 'complete');
  assert.equal(eight.peak_active, 8);
  assert.equal(ten.peak_active, 10);
  assert.deepEqual(ten.counts, { reused: 10, completed: 12 });
  assert.equal(ten.request_timeout_ms, eight.request_timeout_ms);
  assert.equal(ten.batch_timeout_ms, eight.batch_timeout_ms);
  assert.equal(calls.length, findings.length);
  assert.deepEqual(ten.results.map(({ id }) => id), findings.map(({ id }) => id));
});

test('categories share the global budget and each stay within their own limit', async (t) => {
  const options = await settings(t, { concurrency: 10, categoryConcurrency: 3 });
  const grouped = findings.map((finding, index) => ({
    ...finding,
    category: index < 8 ? 'formatting' : index < 13 ? 'schema' : index < 18 ? 'logging' : 'localization',
  }));
  const categoriesById = new Map(grouped.map(({ id, category }) => [id, category]));
  const starts = [];
  const byCategory = new Map();
  const requestInputs = [];
  let active = 0;
  let peak = 0;
  const summary = await reviewBatch(grouped, options, async (finding, signal) => {
    const category = categoriesById.get(finding.id);
    requestInputs.push(finding);
    starts.push(category);
    const usage = byCategory.get(category) ?? { active: 0, peak: 0 };
    byCategory.set(category, usage);
    usage.active++;
    usage.peak = Math.max(usage.peak, usage.active);
    active++;
    peak = Math.max(peak, active);
    try {
      await delay(15, undefined, { signal });
      return response;
    } finally {
      active--;
      usage.active--;
    }
  });
  assert.equal(summary.status, 'complete');
  assert.equal(peak, 10);
  assert.equal(summary.peak_active, peak);
  assert.equal(summary.category_concurrency, 3);
  assert.deepEqual(new Set(starts.slice(0, peak)), new Set(categoriesById.values()));
  assert.equal(summary.category_metrics.length, 4);
  for (const { category, concurrency, peak_active, counts } of summary.category_metrics) {
    assert.equal(concurrency, 3);
    assert.equal(peak_active, byCategory.get(category).peak);
    assert.ok(peak_active <= 3);
    assert.equal(counts.completed, grouped.filter((finding) => finding.category === category).length);
  }
  assert.ok(requestInputs.every((finding) => !Object.hasOwn(finding, 'category')));
  assert.deepEqual(summary.results.map(({ id, category }) => ({ id, category })), [...categoriesById].map(
    ([id, category]) => ({ id, category }),
  ));
});

test('adding a category or changing its quota reuses existing verdicts', async (t) => {
  const options = await settings(t);
  const original = findings.slice(0, 3);
  await reviewBatch(original, options, async () => response);
  const grouped = original.map((finding) => ({ ...finding, category: '  formatting  ' }));
  const summary = await reviewBatch(grouped, { ...options, categoryConcurrency: 1 }, async () => {
    assert.fail('cached verdicts do not need another request');
  });
  assert.equal(summary.peak_active, 0);
  assert.deepEqual(summary.counts, { reused: 3 });
  assert.deepEqual(summary.category_metrics, [
    { category: 'formatting', concurrency: 1, peak_active: 0, counts: { reused: 3 } },
  ]);
});

test('batch cutoff preserves completed work and reports timed out and undispatched items', async (t) => {
  const options = await settings(t, { concurrency: 2, batchTimeoutMs: 150 });
  const summary = await reviewBatch(findings, options, async ({ id }, signal) => {
    if (id !== '1') await delay(3000, undefined, { signal });
    return response;
  });
  assert.equal(summary.status, 'partial');
  assert.deepEqual(summary.counts, { completed: 1, batch_timed_out: 2, pending: 19 });
  const resumed = await reviewBatch(findings, { ...options, concurrency: 8, batchTimeoutMs: 5000 }, async () => response);
  assert.equal(resumed.status, 'complete');
  assert.deepEqual(resumed.counts, { reused: 1, completed: 21 });
});

test('request timeout and HTTP rate limit are recorded independently', async (t) => {
  const options = await settings(t, { requestTimeoutMs: 20 });
  const limited = await reviewBatch(findings.slice(0, 2), options, async ({ id }, signal) => {
    if (id === '1') throw new Error('http_429');
    await delay(3000, undefined, { signal });
    return response;
  });
  assert.equal(limited.status, 'partial');
  assert.deepEqual(limited.counts, { http_429: 1, request_timed_out: 1 });
});

test('7 completed + 1 transient failure rerun reviews only the failed item', async (t) => {
  const options = await settings(t, { concurrency: 8 });
  const eight = findings.slice(0, 8).map((finding, index) => ({
    ...finding, category: index < 6 ? 'formatting' : 'schema',
  }));
  const firstRun = [];
  const first = await reviewBatch(eight, options, async ({ id }) => {
    firstRun.push(id);
    if (id === '5') throw new Error('http_503');
    return response;
  });
  assert.equal(first.status, 'partial');
  assert.deepEqual(first.counts, { completed: 7, http_503: 1 });
  assert.equal(first.category_concurrency, 3);
  assert.ok(first.category_metrics.every(({ peak_active }) => peak_active <= 3));
  assert.equal(firstRun.length, 8);

  const secondRun = [];
  const second = await reviewBatch(eight, options, async ({ id }) => {
    secondRun.push(id);
    return response;
  });
  assert.equal(second.status, 'complete');
  assert.deepEqual(second.counts, { reused: 7, completed: 1 });
  assert.deepEqual(secondRun, ['5']);
});

test('cancellation stops the batch and preserves completed verdicts for reuse', async (t) => {
  const options = await settings(t, { concurrency: 2, batchTimeoutMs: 150 });
  const summary = await reviewBatch(findings.slice(0, 4), options, async ({ id }, signal) => {
    if (id !== '1') await delay(3000, undefined, { signal });
    return response;
  });
  assert.equal(summary.status, 'partial');
  assert.deepEqual(summary.counts, { completed: 1, batch_timed_out: 2, pending: 1 });
  const resumed = await reviewBatch(findings.slice(0, 4), { ...options, batchTimeoutMs: 5000 }, async () => response);
  assert.deepEqual(resumed.counts, { reused: 1, completed: 3 });
});

test('changed finding input produces a fresh review instead of a stale checkpoint hit', async (t) => {
  const options = await settings(t, { concurrency: 1 });
  const original = [findings[0]];
  const edited = [{ ...findings[0], concern: 'Check display format in the admin table.' }];
  const first = await reviewBatch(original, options, async () => response);
  assert.deepEqual(first.counts, { completed: 1 });
  const cached = await reviewBatch(original, options, async () => response);
  assert.deepEqual(cached.counts, { reused: 1 });
  const changed = await reviewBatch(edited, options, async () => response);
  assert.deepEqual(changed.counts, { completed: 1 });
});

test('a corrupted checkpoint is discarded, counted, and re-reviewed without failing the batch', async (t) => {
  const options = await settings(t, { concurrency: 1 });
  const target = [findings[0], findings[1]];
  const seeded = await reviewBatch(target, options, async () => response);
  assert.deepEqual(seeded.counts, { completed: 2 });
  const checkpointDir = join(options.output, 'checkpoints');
  const [first] = await readdir(checkpointDir);
  await writeFile(join(checkpointDir, first), '{"verdict": "not_a_verdict"}\n');
  const calls = [];
  const summary = await reviewBatch(target, options, async ({ id }) => {
    calls.push(id);
    return response;
  });
  assert.equal(summary.status, 'complete');
  assert.deepEqual(summary.counts, { reused: 1, completed: 1 });
  assert.equal(summary.corrupted_checkpoint_count, 1);
  assert.equal(summary.corrupted_checkpoints.length, 1);
  assert.equal(summary.corrupted_checkpoints[0].reason, 'invalid_review');
  assert.equal(calls.length, 1);
});

test('an unparseable checkpoint file does not abort the batch', async (t) => {
  const options = await settings(t, { concurrency: 1 });
  const target = [findings[0]];
  await reviewBatch(target, options, async () => response);
  const checkpointDir = join(options.output, 'checkpoints');
  const [first] = await readdir(checkpointDir);
  await writeFile(join(checkpointDir, first), 'not json at all');
  const summary = await reviewBatch(target, options, async () => response);
  assert.equal(summary.status, 'complete');
  assert.deepEqual(summary.counts, { completed: 1 });
  assert.equal(summary.corrupted_checkpoint_count, 1);
  assert.equal(summary.corrupted_checkpoints[0].reason, 'invalid_json');
});

test('DeepSeek request uses low reasoning and requires structured output', async () => {
  const reviewer = modelReviewer({ baseUrl: 'https://provider.invalid/v1/', model: 'deepseek-flash', apiKey: 'test' }, async (url, options) => {
    assert.equal(url.href, 'https://provider.invalid/v1/chat/completions');
    const payload = JSON.parse(options.body);
    assert.equal(payload.reasoning_effort, 'low');
    assert.deepEqual(payload.thinking, { type: 'enabled' });
    assert.deepEqual(JSON.parse(payload.messages[1].content), findings[0]);
    return Response.json({ choices: [{ message: { content: JSON.stringify(response) } }] });
  });
  assert.deepEqual(await reviewer(findings[0], new AbortController().signal), response);
});

test('an unusable checkpoint write path keeps the verdict and leaves a truthful summary', async (t) => {
  const options = await settings(t);
  const finding = findings[0];
  const { mkdir: makeDir } = await import('node:fs/promises');
  // Reproduce the reviewer's probe: replace the checkpoint file with a DIRECTORY of the same name,
  // so the cache write fails with EISDIR after the review itself succeeded.
  await makeDir(join(options.output, 'checkpoints', `${checkpointKey(finding, options.modelIdentity)}.json`), {
    recursive: true,
  });
  const summary = await reviewBatch([finding], options, async () => response);
  assert.equal(summary.status, 'complete');
  assert.deepEqual(summary.counts, { completed: 1 });
  assert.equal(summary.results[0].verdict, response.verdict);
  assert.equal(summary.cache_write_failure_count, 1);
  assert.equal(summary.cache_write_failures[0].id, finding.id);
  // The summary on disk must carry the fresh run, not the previous 'complete' file's verdicts.
  const onDisk = JSON.parse(await readFile(join(options.output, 'summary.json'), 'utf8'));
  assert.equal(onDisk.status, 'complete');
  assert.equal(onDisk.cache_write_failure_count, 1);
  assert.equal(onDisk.results[0].summary, response.summary);
  // The failed write must not leave its scratch file behind. The rename is what fails here, so the
  // temp file was already created; a run that keeps failing would otherwise litter the checkpoint
  // directory with one .tmp per attempt.
  const checkpointDir = await readdir(join(options.output, 'checkpoints'));
  assert.deepEqual(
    checkpointDir.filter((entry) => entry.endsWith('.tmp')),
    [],
  );
});

test('a mixed shard-style failure set ranks cancellation before auth, and auth before transient', async () => {
  // The pool that throws one error and the activity that decides retry share this classifier, so a
  // mixed set must rank identically no matter the order the failures arrive in.
  const { isCancellationFailure, shardFailureKind } = await import(
    '../apps/worker/src/ai/sast/capella/shard-failures.ts'
  );
  const auth = Object.assign(new Error('bad credentials'), { name: 'AuthenticationError' });
  const transient = new Error('socket hang up');
  const cancelled = Object.assign(new Error('teardown'), { name: 'CancelledFailure' });
  const bareAbort = Object.assign(new Error('aborted'), { name: 'AbortError' });
  const nested = Object.assign(new Error('wrapped'), { cause: cancelled });

  assert.equal(shardFailureKind(cancelled), 'cancelled');
  assert.equal(shardFailureKind(nested), 'cancelled');
  assert.equal(shardFailureKind(auth), 'terminal');
  assert.equal(shardFailureKind(transient), 'transient');
  // A bare AbortError is a provider abort, not scan cancellation: it must not mask a sibling's
  // terminal failure and force a retry that cannot succeed.
  assert.equal(shardFailureKind(bareAbort), 'transient');
  assert.equal(isCancellationFailure(bareAbort), false);

  const rank = { cancelled: 0, terminal: 1, transient: 2 };
  const pickFirst = (errors) =>
    [...errors].map((error, index) => ({ error, index })).sort(
      (left, right) => rank[shardFailureKind(left.error)] - rank[shardFailureKind(right.error)] || left.index - right.index,
    )[0].error;
  const set = [transient, auth, bareAbort];
  const forward = pickFirst(set);
  const reversed = pickFirst([...set].reverse());
  assert.equal(shardFailureKind(forward), 'terminal');
  assert.equal(shardFailureKind(reversed), 'terminal');
});
