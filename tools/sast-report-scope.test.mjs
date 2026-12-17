// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { test } from 'node:test';

import { renderReport } from '../apps/worker/dist/services/report-renderer.js';
import { buildSastSummary, formatSastSeverities } from '../apps/worker/dist/services/sast-summary.js';

const meta = {
  target: 'http://127.0.0.1:4800',
  assessment_date: '2026-12-14',
  scope: 'demo',
  executive_summary: 'Summary.',
  exploit: true,
};

function capellaFixture(t, { run, sarif }) {
  const dir = mkdtempSync(path.join(tmpdir(), 'shannon-sast-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  mkdirSync(path.join(dir, 'capella'), { recursive: true });
  const capellaDir = path.join(dir, 'capella');
  if (run !== undefined) writeFileSync(path.join(capellaDir, 'run.json'), JSON.stringify(run));
  if (sarif !== undefined) writeFileSync(path.join(capellaDir, 'capella.sarif'), JSON.stringify(sarif));
  return capellaDir;
}

const RUN = { finalState: 'succeeded', completedStages: ['architecture', 'review', 'export'], warnings: [] };
const SARIF = {
  runs: [
    {
      results: [
        { level: 'error', ruleId: 'CWE-862' },
        { level: 'warning', ruleId: 'CWE-613' },
        { level: 'note', ruleId: 'CWE-1021' },
      ],
    },
  ],
};

test('R8 static-analysis results roll up into counts, severity order is stable', t => {
  const dir = capellaFixture(t, { run: RUN, sarif: SARIF });
  const summary = buildSastSummary(dir);
  assert.deepEqual(summary, {
    status: 'succeeded',
    completedStages: 3,
    findingCount: 3,
    severities: { error: 1, warning: 1, note: 1 },
    warnings: [],
  });
  assert.equal(formatSastSeverities({ note: 2, error: 5, warning: 1 }), 'error 5, warning 1, note 2');
});

test('R8 a missing capella directory yields no summary, so no section is claimed', t => {
  const dir = capellaFixture(t, {});
  assert.equal(buildSastSummary(dir), undefined);
});

test('R8 report states the static-analysis counts and that they stay out of report.sarif', t => {
  const dir = capellaFixture(t, { run: RUN, sarif: SARIF });
  const markdown = renderReport({ report_meta: meta, findings: [], sast: buildSastSummary(dir) });
  assert.match(markdown, /## Static Analysis Scope/);
  assert.match(markdown, /\*\*3\*\* result\(s\): error 1, warning 1, note 1/);
  assert.match(markdown, /not\*\* included in `report\.sarif`/);
  assert.match(markdown, /static-analysis candidates/);
});

test('R8 caveats from the SAST stage are carried into the report', t => {
  const dir = capellaFixture(t, {
    run: { ...RUN, finalState: 'succeeded', warnings: ['review stage usage accounting incomplete'] },
    sarif: SARIF,
  });
  const markdown = renderReport({ report_meta: meta, findings: [], sast: buildSastSummary(dir) });
  assert.match(markdown, /Static-analysis caveats: review stage usage accounting incomplete/);
});

test('R8 a report without SAST data renders no static-analysis section', () => {
  const markdown = renderReport({ report_meta: meta, findings: [] });
  assert.ok(!markdown.includes('## Static Analysis Scope'));
});

test('R8 an unreadable SAST artifact degrades to no summary instead of throwing', t => {
  const dir = capellaFixture(t, {});
  writeFileSync(path.join(dir, 'capella.sarif'), '{not json');
  writeFileSync(path.join(dir, 'run.json'), '{"finalState":"succeeded"}');
  const summary = buildSastSummary(dir);
  assert.equal(summary?.findingCount, 0);
  assert.equal(summary?.status, 'succeeded');
});
