import assert from 'node:assert/strict';
import { test } from 'node:test';
import { registerHooks } from 'node:module';
import { readFileSync } from 'node:fs';
import ts from 'typescript';
import metrics from './temporal-metrics.cjs';

// Load the CLI sources with a transport double, without connecting to a cluster.
const base = new URL('../apps/cli/src/', import.meta.url).href;
const fake = 'data:text/javascript,' + encodeURIComponent(`
  export class WorkflowFailedError extends Error {}
  export class WorkflowNotFoundError extends Error {}
  export const Connection = {connect:async()=>({})};
  export class Client { constructor(){ return globalThis.__statusFixture; } }
`);
const hooks = registerHooks({
  resolve(spec, ctx, next) {
    if (ctx.parentURL?.startsWith(base)) {
      if (spec === '@temporalio/client') return { shortCircuit: true, url: fake };
      if (spec.startsWith('.') && spec.endsWith('.js')) spec = spec.slice(0, -3) + '.ts';
    }
    return next(spec, ctx);
  },
  load(url, ctx, next) {
    if (!url.startsWith(base) || !url.endsWith('.ts')) return next(url, ctx);
    const code = ts.transpileModule(readFileSync(new URL(url), 'utf8'), {
      compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
    }).outputText;
    return { shortCircuit: true, format: 'module', source: code };
  },
});
const { describeScan, classifyWorker, countRecentPollers, queryProgress } = await import(base + 'temporal-client.ts');
const { toStatusJson } = await import(base + 'scan/status-json.ts');
const { renderScan } = await import(base + 'scan/render.ts');
hooks.deregister();

const now = Date.now();
const stamp = ms => ({ seconds: Math.floor(ms / 1000), nanos: ms % 1000 * 1e6 });
const root = { workspace: 'sample', workflowId: 'run-B', state: null, temporalStatus: 'RUNNING', running: [] };

test('worker polling has startup grace and expires stale registry entries', () => {
  assert.equal(classifyWorker(0, now - 10_000, now), 'starting');
  assert.equal(classifyWorker(0, now - 31_000, now), 'missing');
  assert.equal(classifyWorker(null, now - 70_000, now), 'unknown');
  assert.equal(countRecentPollers([{ lastAccessTime: stamp(now - 91_000) }], now), 0);
  assert.equal(countRecentPollers([{}, { lastAccessTime: stamp(now - 3000) }], now), 1);
  assert.equal(countRecentPollers([{}], now), null);
});

test('description uses queue string and last attempt start, not the first schedule time', async t => {
  const requests = [];
  let fail = false;
  globalThis.__statusFixture = {
    withDeadline(deadline, fn) {
      assert.ok(deadline - Date.now() <= 3000);
      return fn();
    },
    workflow: { getHandle: () => ({
      describe: async () => ({
        taskQueue: 'sample-queue', status: { name: 'RUNNING' }, startTime: new Date(now - 250_000),
        raw: { workflowExecutionInfo: { taskQueue: 'sample-queue' }, pendingActivities:
          [2, 1].map(state => ({ state, activityType: { name: 'runPreflightValidation' }, attempt: 3,
            scheduledTime: stamp(now - 200_000), lastStartedTime: stamp(now - 6400) })) },
      }),
      query: async () => { throw Error('deadline'); },
    }) },
    workflowService: { async describeTaskQueue(q) {
      if (fail) throw Error('transport unavailable');
      requests.push([q.taskQueue.name, q.taskQueueType]);
      return { pollers: [{ lastAccessTime: stamp(now - 100_000) }] };
    } },
  };
  t.after(() => { delete globalThis.__statusFixture; });
  const d = await describeScan('run-B');
  assert.deepEqual(requests, [['sample-queue', 1], ['sample-queue', 2]]);
  assert.equal(d.workerStatus, 'missing');
  const input = { ...root, workerStatus: d.workerStatus, workerPollerCount: d.workerPollerCount, running: d.runningAgents };
  const out = toStatusJson(input, now);
  assert.equal(out.status, 'degraded');
  assert.equal(out.degradedReason, 'no_worker');
  assert.equal(out.workerPollerCount, 0);
  assert.equal(out.completedAgents, null);
  assert.equal(out.pendingActivities[0].attempt, 3);
  assert.equal(out.pendingActivities[0].elapsedMs, 6400);
  assert.equal(out.pendingActivities[1].elapsedMs, null);
  assert.match(renderScan(input, { now, live: false, color: false, unicode: false, frame: 0 }), /degraded \(no worker\)/);
  fail = true;
  assert.equal((await describeScan('run-B')).workerStatus, 'unknown');
  assert.equal(await queryProgress('run-B'), null);
});

test('paused, unknown and terminal statuses are not treated as a missing worker', () => {
  for (const [temporalStatus, status] of [['PAUSED', 'paused'], ['UNSPECIFIED','unknown'], ['CANCELLED','cancelled'], ['COMPLETED','completed']]) {
    const out = toStatusJson({ ...root, temporalStatus, workerStatus: 'missing' }, now);
    assert.equal(out.status, status);
    assert.equal(out.degradedReason, undefined);
  }
});

const old = { session: { originalWorkflowId: 'run-A', resumeAttempts: [{ workflowId: 'run-B' }], status: 'cancelled' },
  metrics: { runs: { 'run-A': { status: 'cancelled', wall_duration_ms: 999999 } } } };
test('scorecards prefer the current Temporal execution over cancelled workspace history', () => {
  const live = metrics.readMetrics('sample', old, id => {
    assert.equal(id, 'run-B');
    return { ...root, status: 'running', completedAgents: 8, expectedAgents: 14, elapsedMs: 10500,
      pendingActivities: [{ name: 'preflight', attempt: 2, elapsedMs: 5500 }] };
  });
  assert.equal(live.statusSource, 'temporal');
  assert.equal(live.elapsedMs, 10500);
  assert.deepEqual(live.runningAgents, ['preflight']);
  assert.match(metrics.statusLines(live).join('\n'), /8\/14/);
  assert.match(metrics.statusLines(live).join('\n'), /preflight \| running \| 2 \| 5500/);
});
test('wrong workflow or unavailable Temporal cannot resurrect stale terminal status', () => {
  const mismatched = () => ({ ...root, workflowId: 'run-A', status: 'cancelled' });
  assert.equal(metrics.readMetrics('sample', old, mismatched).status, 'unknown');
  const offline = () => { throw Error('unreachable'); };
  assert.equal(metrics.readMetrics('sample', old, offline).elapsedMs, null);
  const resumed = structuredClone(old);
  resumed.metrics.runs['run-B'] = { status: 'partial', wall_duration_ms: 3400 };
  const result = metrics.readMetrics('sample', resumed, offline);
  assert.equal(result.statusSource, 'workflow-archive');
  assert.equal(result.status, 'partial');
  assert.equal(result.elapsedMs, 3400);
  assert.equal(result.completedAgents, null);
});
