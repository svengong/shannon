import assert from 'node:assert/strict';
import { test } from 'node:test';
import { readFile } from 'node:fs/promises';
import { createFindingCollector } from '../apps/worker/dist/collectors/finding-collector.js';
import { ASSEMBLED_REPORT_FILENAME, REPORT_EVIDENCE_INPUT_FILENAME } from '../apps/worker/dist/paths.js';

const sample = {
  finding_id: 'DEMO-01', category: 'Miscellaneous', severity: 'low', confidence: 'medium',
  owasp_category: 'A02:2025 — Security Misconfiguration', vulnerable_location: 'fixture.txt',
  title: 'Fixture has a stale label', overview: 'The label on the synthetic fixture is out of date.',
  impact: 'The displayed value is inconsistent.', remediation: 'Refresh the label when updating the fixture.',
};
const record = async (collector, value) => JSON.parse((await collector.tools[0].execute('mock', value)).content[0].text);

test('R1 reports missing keys and enum constraints without recording an invalid row', async () => {
  const c = createFindingCollector(false);
  const { category, ...incomplete } = sample;
  const r = await record(c, { ...incomplete, severity: 'invalid' });
  assert.equal(r.status, 'error');
  assert.deepEqual(r.missing_required_fields, ['category']);
  assert.ok(r.invalid_fields.some(f => f.field === 'severity' && f.expected.includes('low')));
  assert.deepEqual(c.getAll(), []);
});

test('R2 rejects placeholders and repeated text before insertion', async () => {
  const c = createFindingCollector(false);
  for (const fields of [{ title: 'test', impact: 'test', overview: 'test' }, { overview: sample.impact }, { title: 'placeholder' }]) {
    assert.equal((await record(c, { ...sample, ...fields })).errorType, 'PlaceholderContentError');
  }
  assert.equal(c.getAll().length, 0);
});

test('R3 valid edits replace the same ID once and rejected edits preserve the last valid version', async () => {
  const c = createFindingCollector(false);
  assert.equal((await record(c, sample)).revision, 1);
  const edited = { ...sample, title: 'The fixture label has expired' };
  assert.equal((await record(c, edited)).revision, 2);
  assert.equal((await record(c, { ...edited, title: 'TODO' })).status, 'error');
  assert.deepEqual(c.getAll(), [edited]);
});

test('R2 terse but specific findings are accepted, only empty or placeholder content is rejected', async () => {
  const c = createFindingCollector(false);
  const terse = {
    ...sample,
    title: 'IDOR on albums',
    overview: 'Leaks all users.',
    impact: 'Full DB read.',
    remediation: 'Bind the ID.',
  };
  const recorded = await record(c, terse);
  assert.equal(recorded.status, 'success', JSON.stringify(recorded));
  assert.equal(recorded.revision, 1);

  // The guard still rejects content that carries no information at all.
  const empty = createFindingCollector(false);
  assert.equal((await record(empty, { ...sample, overview: '   ' })).status, 'error');
  assert.equal((await record(empty, { ...sample, impact: 'TODO' })).errorType, 'PlaceholderContentError');
});

test('R4 and R9 the reporting contract names the input bundle separately from the published report', async () => {
  assert.notEqual(ASSEMBLED_REPORT_FILENAME, REPORT_EVIDENCE_INPUT_FILENAME);
  for (const folder of ['', 'pipeline-testing/']) {
    const prompt = await readFile(new URL('../apps/worker/prompts/' + folder + 'report-executive.txt', import.meta.url), 'utf8');
    assert.ok(prompt.includes(REPORT_EVIDENCE_INPUT_FILENAME));
    if (!folder) {
      assert.match(prompt, /Minimal valid JSON example/);
      for (const key of Object.keys(sample).filter(k => k !== 'confidence')) assert.ok(prompt.includes(key), key);
    }
  }
});

test('R9 assembling analysis input never creates or overwrites the published report', async t => {
  const { registerHooks } = await import('node:module');
  const { mkdtemp, rm, writeFile, unlink } = await import('node:fs/promises');
  const { join } = await import('node:path');
  const { tmpdir } = await import('node:os');
  const root = await mkdtemp(join(tmpdir(), 'report-input-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const file = new URL('../apps/worker/dist/services/reporting.js', import.meta.url);
  // Isolate assembly from the renderer, Git, and publication services.
  const blocked = new Map([
    ['./exploit-renderer.js', 'renderExploitDeliverable'],
    ['./git-manager.js', 'readCommittedFile'],
    ['./report-output-surface.js', 'surfaceReportOutputs'],
    ['./error-handling.js', 'PentestError'],
  ]);
  const hooks = registerHooks({
    resolve(spec, ctx, next) {
      if (ctx.parentURL === file.href && blocked.has(spec)) {
        const stub = 'export class ' + blocked.get(spec) + ' { constructor() { throw Error("unexpected service"); } }';
        return { shortCircuit: true, url: 'data:text/javascript,' + encodeURIComponent(stub) };
      }
      return next(spec, ctx);
    },
  });
  t.after(() => hooks.deregister());
  const { assembleFinalReport } = await import(file.href);
  const { AGENT_VALIDATORS } = await import('../apps/worker/dist/session-manager.js');
  const logger = { info() {}, warn() {}, error() {} };
  const input = join(root, REPORT_EVIDENCE_INPUT_FILENAME);
  const output = join(root, ASSEMBLED_REPORT_FILENAME);
  const assemble = () => assembleFinalReport(root, '.', logger, { exploit: false, participatingClasses: ['miscellaneous'] });
  await writeFile(join(root, 'miscellaneous_findings.md'), 'Synthetic fixture');
  await assemble();
  assert.match(await readFile(input, 'utf8'), /^<!-- SHANNON_REPORT_EVIDENCE_INPUT -->\s+Synthetic fixture/);
  await assert.rejects(readFile(output), { code: 'ENOENT' });
  assert.equal(await AGENT_VALIDATORS.report(root, logger), true);
  await writeFile(output, 'Archived report');
  await unlink(input);
  assert.equal(await AGENT_VALIDATORS.report(root, logger), false);
  await assemble();
  assert.equal(await readFile(output, 'utf8'), 'Archived report');
});

test('add_finding parses JSON-stringified nested arrays/objects and advertises structured schema types', async () => {
  const c = createFindingCollector(true);
  const schema = c.tools[0].parameters;
  assert.ok(schema.properties.exploitation_steps.anyOf?.some((b) => b.type === 'array'));
  assert.ok(schema.properties.http_location.anyOf?.some((b) => b.type === 'object'));

  const res = await record(c, {
    finding_id: 'AUTH-01',
    category: 'Authentication',
    severity: 'HIGH',
    owasp_category: 'A07:2025 — Authentication Failures',
    auth_state: 'Unauthenticated',
    prerequisites: 'Network reachability to target HTTP endpoint.',
    vulnerable_location: 'main.py:14 (SECRET_KEY)',
    title: 'Hardcoded JWT signing secret',
    overview: 'Application signs JWT session cookies with a hardcoded secret string.',
    impact: 'Attacker can forge arbitrary tenant session cookies without credentials.',
    remediation: 'Load a high-entropy signing secret from environment configuration.',
    status: 'EXPLOITED',
    http_location: JSON.stringify({ method: 'POST', url: 'http://host.docker.internal:18081/token', parameter: 'username' }),
    exploitation_steps: JSON.stringify([
      {
        title: 'Forge JWT and access protected jobs route',
        items: [{ kind: 'code', block: { language: 'bash', content: 'curl -i http://host.docker.internal:18081/company/2/jobs' } }],
      },
    ]),
    proof_of_impact: JSON.stringify([
      { kind: 'prose', text: 'Server returned HTTP 200 with protected tenant job listing and flag.' },
    ]),
    notes: 'null',
  });
  assert.equal(res.status, 'success', JSON.stringify(res));
  assert.equal(c.getAll().length, 1);
  assert.equal(c.getAll()[0].severity, 'high');
  assert.equal(c.getAll()[0].status, 'exploited');
  assert.ok(Array.isArray(c.getAll()[0].exploitation_steps));
  assert.equal(c.getAll()[0].http_location?.method, 'POST');
  assert.equal(c.getStats().acceptedCount, 1);
  assert.equal(c.getStats().rejectedCount, 0);

  const badJson = await record(c, {
    finding_id: 'AUTH-02',
    category: 'Authentication',
    severity: 'high',
    owasp_category: 'A07:2025 — Authentication Failures',
    auth_state: 'Unauthenticated',
    prerequisites: 'None',
    vulnerable_location: 'main.py:14',
    title: 'Malformed JSON step payload',
    overview: 'Application accepts malformed token payload under test conditions.',
    impact: 'Unauthorized access to protected route responses occurs cleanly.',
    remediation: 'Validate session signature and input formatting before decoding.',
    exploitation_steps: '[{broken json',
    proof_of_impact: [{ kind: 'prose', text: 'Valid proof of impact string exceeding length check.' }],
  });
  assert.equal(badJson.status, 'error');
  assert.equal(badJson.errorType, 'ValidationError');
  assert.ok(badJson.invalid_fields.some((f) => f.field === 'exploitation_steps'));
  assert.equal(c.getStats().rejectedCount, 1);
});

test('validateCodePathsExist warns on unmatched avoid globs and only fails on unmatched focus globs', async (t) => {
  const { mkdtemp, mkdir, rm, writeFile } = await import('node:fs/promises');
  const { join } = await import('node:path');
  const { tmpdir } = await import('node:os');
  const { validateCodePathsExist } = await import('../apps/worker/dist/services/preflight.js');
  const repo = await mkdtemp(join(tmpdir(), 'preflight-paths-'));
  t.after(() => rm(repo, { recursive: true, force: true }));
  await mkdir(join(repo, 'app', 'routes'), { recursive: true });
  await writeFile(join(repo, 'app', 'routes', 'users.py'), 'pass\n');

  const warnings = [];
  const logger = { info() {}, warn: (msg) => warnings.push(msg), error() {} };
  const avoidOnlyUnmatched = await validateCodePathsExist(
    {
      rules: {
        avoid: [
          { type: 'code_path', value: '**/node_modules/**', description: 'Frontend deps' },
          { type: 'code_path', value: '**/__pycache__/**', description: 'Python bytecode' },
        ],
        focus: [{ type: 'code_path', value: 'app/routes/*.py', description: 'API routes' }],
      },
    },
    repo,
    logger,
  );
  assert.equal(avoidOnlyUnmatched.ok, true);
  assert.equal(warnings.length, 1);
  assert.match(warnings[0], /node_modules/);

  const missingFocus = await validateCodePathsExist(
    {
      rules: {
        avoid: [{ type: 'code_path', value: '**/node_modules/**' }],
        focus: [{ type: 'code_path', value: 'nonexistent/**/*.py' }],
      },
    },
    repo,
    logger,
  );
  assert.equal(missingFocus.ok, false);
  assert.match(missingFocus.error.message, /focus code_path/);
  assert.equal(missingFocus.error.context.checkCode, 'focus-code-path-not-found');
});
