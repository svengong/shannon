import assert from 'node:assert/strict';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { StudioDispatcher } from '../apps/studio-server/dist/dispatcher.js';
import { acquireBranchWriter, materializeOverrides, readWorkerStatus } from '../apps/studio-server/dist/run-integrity.js';
import { executeDockerWorkerRun } from '../apps/studio-server/dist/runner.js';
import { capturePromptRunSnapshot, writePromptOverride } from '../apps/worker/dist/services/prompt-overrides.js';

async function setup(t) {
  const root = await mkdtemp(path.join(tmpdir(), 'studio-integrity-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const workspacesDir = path.join(root, 'workspaces');
  const workspace = path.join(workspacesDir, 'sample');
  const source = path.join(workspace, '.shannon', 'deliverables');
  await mkdir(source, { recursive: true });
  await writeFile(path.join(source, 'old.md'), 'inherited');
  return { root, workspace, workspacesDir, source };
}

const request = {
  workspace: 'sample', entry_stage: 'L4', flow_kind: 'single_step',
  run_mode: 'quick', mode: 'mock-replay',
};

async function finished(dispatcher, id) {
  for (let i = 0; i < 300; i++) {
    const run = dispatcher.getRun(id);
    if (['completed', 'partial', 'failed', 'cancelled'].includes(run.status)) return run;
    await delay(10);
  }
  assert.fail('Run never reached a terminal state');
}

test('a terminal status requires matching workflow and session records', async (t) => {
  const { root } = await setup(t);
  const save = (id, status, recorded) => writeFile(path.join(root, 'session.json'),
    JSON.stringify({ session: { id, status }, metrics: { runs: { current: { status: recorded } } } }));
  await assert.rejects(readWorkerStatus(root, 'current'));
  for (const status of ['completed', 'partial', 'failed', 'cancelled']) {
    await save('current', status, status);
    assert.equal(await readWorkerStatus(root, 'current'), status);
  }
  for (const args of [['old', 'completed', 'completed'], ['current', 'completed', 'partial'], ['current', 'running', 'running']]) {
    await save(...args);
    await assert.rejects(readWorkerStatus(root, 'current'), /inconsistent/);
  }
});

test('partial is persisted and inherited files are excluded from new outputs', async (t) => {
  const { workspacesDir } = await setup(t);
  const dispatcher = new StudioDispatcher({
    workspacesDir,
    runExecutor: async ({ plan }) => {
      await writeFile(path.join(plan.deliverablesDir, 'current.md'), 'new');
      return { workflowId: 'current', status: 'partial' };
    },
  });
  const { run_id } = await dispatcher.dispatch(request);
  const result = await finished(dispatcher, run_id);
  assert.equal(result.status, 'partial');
  assert.deepEqual(result.produced_files, ['deliverables/current.md']);
  await assert.rejects(dispatcher.dispatch({ ...request, source_run_id: run_id }), /must be complete/);
  await delay(25);
  assert.equal(new StudioDispatcher({ workspacesDir }).getRun(run_id).status, 'partial');
});

test('cancelled executor retains ownership until cleanup finishes', async (t) => {
  const { workspacesDir } = await setup(t);
  const started = Promise.withResolvers();
  const cleanup = Promise.withResolvers();
  const dispatcher = new StudioDispatcher({
    workspacesDir,
    runExecutor: async () => {
      started.resolve();
      await cleanup.promise;
      return { status: 'completed' };
    },
  });
  const { run_id } = await dispatcher.dispatch(request);
  await started.promise;
  assert.equal((await dispatcher.cancelRun(run_id)).status, 'cancelling');
  await assert.rejects(dispatcher.runStore.deleteRun(run_id), /active run/);
  cleanup.resolve();
  assert.equal((await finished(dispatcher, run_id)).status, 'cancelled');
});

test('independent writers exclude each other only on the same branch', async (t) => {
  const { workspace } = await setup(t);
  const release = await acquireBranchWriter(workspace, 'one', 'first');
  await assert.rejects(acquireBranchWriter(workspace, 'one', 'second'), { code: 'EEXIST' });
  await (await acquireBranchWriter(workspace, 'two', 'other'))();
  await release();
  await (await acquireBranchWriter(workspace, 'one', 'later'))();
});

test('a queued override snapshot stays pinned after global edits', async (t) => {
  const { root } = await setup(t);
  const dir = path.join(root, 'global');
  const record = { schema_version: 1, prompt_id: 'demo', updated_at: 'today', base_sha256: 'original', user_template: 'one' };
  await writePromptOverride(record, dir);
  const snapshot = await capturePromptRunSnapshot(dir);
  await writePromptOverride({ ...record, user_template: 'two' }, dir);
  await materializeOverrides(snapshot, path.join(root, 'pinned'));
  assert.equal((await capturePromptRunSnapshot(path.join(root, 'pinned'))).overrides[0].user_template, 'one');
  await assert.rejects(materializeOverrides({ ...snapshot, snapshot_sha256: 'wrong' }, path.join(root, 'bad')), /differ/);
});

test('pre-cancellation and absent config fail before any Docker command', async (t) => {
  const { root } = await setup(t);
  await assert.rejects(executeDockerWorkerRun({ signal: AbortSignal.abort() }), { name: 'AbortError' });
  await assert.rejects(executeDockerWorkerRun({ signal: new AbortController().signal, configPath: path.join(root, 'absent') }), /config_path/);
});

test('simulated Docker exit zero preserves partial and cannot mask missing final state', async (t) => {
  const { root, source } = await setup(t);
  const originalPath = process.env.PATH;
  t.after(() => { process.env.PATH = originalPath; });
  // No live Docker or provider. This executable writes synthetic worker state only.
  await writeFile(path.join(root, 'docker'), '#!' + process.execPath + '\n' + `
    const fs = require('node:fs'), path = require('node:path');
    const args = process.argv.slice(2);
    if (args[0] === 'exec') console.log('SERVING');
    if (args[0] === 'run') {
      const id = args[args.indexOf('--workflow-id') + 1];
      const mount = args.find(x => x.endsWith(':/app/workspaces')).split(':')[0];
      const dir = path.join(mount, id, '.shannon');
      fs.writeFileSync(path.join(dir, 'started'), 'yes');
      if (id !== 'absent') fs.writeFileSync(path.join(dir, 'session.json'), JSON.stringify({
        session: { id, status: id }, metrics: { runs: { [id]: { status: id } } }
      }));
    }
  `, { mode: 0o700 });
  process.env.PATH = root;
  const run = (id, ac = new AbortController(), emit = () => {}) => executeDockerWorkerRun({
    runId: id, studioSessionId: id, containerName: 'fixture', deliverablesDir: source, repoPath: root,
    entryStage: 'L4', stopAfterStage: 'L4', llmBackend: 'real', signal: ac.signal, emit,
    runStore: { runDir: (key) => path.join(root, key) },
  });
  const marker = (id) => readFile(path.join(root, id, 'worker-workspaces', id, '.shannon', 'started'), 'utf8');
  assert.equal((await run('partial')).status, 'partial');
  assert.equal(await marker('partial'), 'yes');
  await assert.rejects(run('absent'), /session.json/);
  assert.equal(await marker('absent'), 'yes');
  assert.equal((await run('completed')).status, 'completed');
  await assert.rejects(marker('completed'), { code: 'ENOENT' });
  const ac = new AbortController();
  await assert.rejects(run('cancel', ac, () => ac.abort()), { name: 'AbortError' });
  await assert.rejects(marker('cancel'), { code: 'ENOENT' });
});
