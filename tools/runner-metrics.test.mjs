import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

// The local drivers live alongside the checkout. Exercise only the two Node
// formatters with temporary artifacts. Never source or launch a driver.
for (const name of ['photoview', 'benchmark-suite']) {
  const runnerDir = process.env.SHANNON_RUNNER_DIR;
  const script = runnerDir && ([join(runnerDir, 'run-' + name + '.sh'), join(runnerDir, 'run-' + name + '-qwen4.sh')].find((candidate) => existsSync(candidate)) ?? join(runnerDir, 'run-' + name + '.sh'));
  test(name + ' progress and scorecard agree on the resumed workflow', {
    skip: !script && 'set SHANNON_RUNNER_DIR to the trusted local runner directory',
  }, t => {
    assert.ok(existsSync(script), script);
    const dir = mkdtempSync(join(tmpdir(), 'shannon-metrics-'));
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    const ws = join(dir, 'sample');
    const meta = join(ws, '.shannon');
    mkdirSync(meta, { recursive: true });
    writeFileSync(join(meta, 'session.json'), JSON.stringify({
      session: { activeWorkflowId: 'run-B', status: 'cancelled' },
      metrics: { agents: {}, runs: { 'run-A': { status: 'cancelled' } } },
    }));
    const helper = fileURLToPath(new URL('./temporal-metrics.cjs', import.meta.url));
    const mock = join(dir, 'metrics.cjs');
    writeFileSync(mock, [
      'const real = require(' + JSON.stringify(helper) + ');',
      'module.exports = { ...real, readMetrics: (w,r) => real.readMetrics(w,r,id => ({',
      '  workspace: "sample", workflowId: id, status:"running", temporalStatus:"RUNNING",',
      '  completedAgents:8, expectedAgents:14, elapsedMs:65000,',
      '  pendingActivities:[{name:"preflight",attempt:2,elapsedMs:1234}]',
      '})) };',
    ].join('\n'));
    const snippets = readFileSync(script, 'utf8').split('SHANNON_METRICS_MODULE="').slice(1)
      .map(s => s.split(" node -e '")[1].split("\n  ' \"")[0]);
    assert.equal(snippets.length, 2);
    const suite = name === 'benchmark-suite';
    const run = (code, args) => execFileSync(process.execPath,
      ['-e', code, ...(suite ? ['dummy'] : []), ...args],
      { cwd: dir, env: { SHANNON_METRICS_MODULE: mock }, timeout: 5000 });
    const log = join(dir, 'progress.jsonl');
    const score = join(dir, 'scorecard.md');
    run(snippets[0], [meta, log, '']);
    const iso = new Date().toISOString();
    run(snippets[1], ['sample', ws, dir, score, 'model', 'local', '1', '0', iso, iso, ...(suite ? ['65'] : [])]);
    const rows = [JSON.parse(readFileSync(log, 'utf8'))];
    if (suite) rows.push(JSON.parse(readFileSync(join(dir, 'summary.json'), 'utf8')));
    for (const row of rows) {
      assert.equal(row.workflowId, 'run-B');
      assert.equal(row.statusSource, 'temporal');
      assert.equal(row.status, 'running');
      assert.equal(row.completedAgents, 8);
      assert.equal(row.elapsedMs, 65000);
      assert.equal(row.pendingActivities[0].elapsedMs, 1234);
    }
    const md = readFileSync(score, 'utf8');
    assert.match(md, /Completed agents: 8\/14/);
    assert.match(md, /preflight \| running \| 2 \| 1234/);
    assert.doesNotMatch(md, /cancelled/);
  });
}
