import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { after, describe, it } from 'node:test';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

const {
  loadUpstreamExploitIndex,
} = await import('../apps/worker/dist/services/evidence-ref-resolver.js');
const {
  createFindingCollector,
} = await import('../apps/worker/dist/collectors/finding-collector.js');
const {
  attachQueueCodeLocations,
} = await import('../apps/worker/dist/services/code-location-join.js');
const {
  mergeModelUsageMaps,
  canonicalizeModelKey,
} = await import('../apps/worker/dist/audit/lane-rollup.js');
const {
  computeTriageCoverage,
} = await import('../apps/worker/dist/ai/sast/capella/stages/research.js');
const {
  buildL1SlicePromptSuffix,
  isSecurityBoundaryPath,
} = await import('../apps/worker/dist/services/l1-slice-planner.js');
const {
  createRelayController,
} = await import('../apps/worker/dist/ai/pi/session-relay.js');
const {
  parseFileSymbolsAndSignals,
} = await import('../apps/worker/dist/services/codemap/parser.js');
const {
  createReadToolOutputTool,
  createToolOutputSpillStore,
  createToolOutputTruncationExtension,
} = await import('../apps/worker/dist/ai/pi/tool-output-truncation.js');
const {
  assembleFinalReport,
  buildReportFindingIndexHeader,
} = await import('../apps/worker/dist/services/reporting.js');
const {
  publishStageArtifact,
} = await import('../apps/worker/dist/ai/sast/capella/artifacts.js');
const {
  CapellaAgentError,
} = await import('../apps/worker/dist/ai/pi/capella-agent-executor.js');
const {
  TRIAGE_RULE_KEYS,
} = await import('../apps/worker/dist/ai/sast/capella/finding-types.js');
const {
  runCriticStage,
  runReviewStage,
} = await import('../apps/worker/dist/ai/sast/capella/stages/verdicts.js');
const {
  runCollectorSession,
} = await import('../apps/worker/dist/ai/sast/capella/stages/shared.js');
const {
  exportCapellaFindings,
} = await import('../apps/worker/dist/ai/sast/capella/sarif-exporter.js');
const {
  REPORT_EVIDENCE_INPUT_FILENAME,
} = await import('../apps/worker/dist/paths.js');
const { readFile } = await import('node:fs/promises');
const { fileURLToPath } = await import('node:url');

const NOOP_LOGGER = { info() {}, warn() {}, error() {} };
const tempDirs = [];

async function makeTempDir(prefix) {
  const dir = await mkdtemp(path.join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

after(async () => {
  await Promise.all(tempDirs.map((dir) => rm(dir, { recursive: true, force: true })));
});

describe('Wave A+B+C (bench-v6 hardening, speedups & recall closure)', () => {
  it('P0-1: loadUpstreamExploitIndex keeps renumbered and stable refs separate so stale IDs never overwrite renumbered findings', async () => {
    const delivDir = await makeTempDir('shannon-upstream-idx-');
    await execFileAsync('git', ['init', '-b', 'main'], { cwd: delivDir });
    await execFileAsync('git', ['config', 'user.email', 'test@example.com'], { cwd: delivDir });
    await execFileAsync('git', ['config', 'user.name', 'Test'], { cwd: delivDir });

    const collectorEntries = [
      {
        status: 'exploited',
        vulnerability_id: 'MISC-02',
        vulnerable_location: 'api/routes/spa.go:46',
        prerequisites: 'None',
        exploitation_steps: ['Request /nonexistent-path to trigger SPA os.Stat path leak.'],
        proof_of_impact: 'HTTP 500 revealed internal /photos/secret filesystem path.',
      },
      {
        status: 'exploited',
        vulnerability_id: 'MISC-05',
        vulnerable_location: 'api/routes/photos.go:21-37',
        prerequisites: 'None',
        exploitation_steps: ['Request /photos/raw with unescaped SQL or panic trigger.'],
        proof_of_impact: 'Server leaked DB driver error and panic trace.',
      },
    ];
    // MISC-05 was renumbered to MISC-02, while original MISC-02 became MISC-01.
    // Order in JSON put MISC-05 before MISC-02 — the old flat Map let MISC-02 overwrite MISC-05!
    const renumberedReversed = [collectorEntries[1], collectorEntries[0]];
    await writeFile(path.join(delivDir, 'miscellaneous_exploit_collector.json'), JSON.stringify(renumberedReversed, null, 2));
    await writeFile(
      path.join(delivDir, 'miscellaneous_renumber_map.json'),
      JSON.stringify({ map: { 'MISC-02': 'MISC-01', 'MISC-05': 'MISC-02' }, order: ['MISC-01', 'MISC-02'], excluded: [] }),
    );
    await writeFile(
      path.join(delivDir, 'auth_exploit_collector.json'),
      JSON.stringify([
        {
          status: 'exploited',
          vulnerability_id: 'AUTH-01',
          vulnerable_location: 'api/routes/auth.go:19',
          exploitation_steps: ['Call endpoint cleanly without cookie.'],
          proof_of_impact: 'Bypassed auth gate cleanly.',
        },
      ]),
    );
    await execFileAsync('git', ['add', '.'], { cwd: delivDir });
    await execFileAsync('git', ['commit', '-m', 'commit upstream'], { cwd: delivDir });

    const idx = await loadUpstreamExploitIndex(delivDir, ['miscellaneous', 'auth']);
    assert.equal(idx.renumberedClasses.has('miscellaneous'), true);
    assert.equal(idx.renumberedClasses.has('auth'), false);

    // Current renumbered MISC-02 must point to MISC-05 (photos.go), NOT stale MISC-02 (spa.go).
    const misc02 = idx.get('MISC-02');
    assert.equal(misc02?.vulnerability_id, 'MISC-05');
    assert.equal(misc02?.vulnerable_location, 'api/routes/photos.go:21-37');

    // Current MISC-01 must point to original MISC-02 (spa.go).
    assert.equal(idx.get('MISC-01')?.vulnerable_location, 'api/routes/spa.go:46');
    // Unmapped current ID MISC-05 must NOT leak through get('MISC-05') because miscellaneous was renumbered.
    assert.equal(idx.get('MISC-05'), undefined);
    // Explicit source_finding_id lookup can still resolve stable ID MISC-05.
    assert.equal(idx.lookup('MISC-99', 'MISC-05')?.vulnerability_id, 'MISC-05');
    // Unrenumbered class resolves directly.
    assert.equal(idx.get('AUTH-01')?.vulnerable_location, 'api/routes/auth.go:19');

    const fc = createFindingCollector(true, { upstreamEvidenceIndex: idx });
    const res = JSON.parse(
      (
        await fc.tools[0].execute('t1', {
          finding_id: 'MISC-02',
          category: 'Miscellaneous',
          severity: 'high',
          owasp_category: 'A02:2025 — Security Misconfiguration',
          auth_state: 'Unauthenticated',
          title: 'Unhandled error leak in photo route',
          overview: 'Photo route exposes raw internal error messages and stack metadata.',
          impact: 'Attackers can fingerprint filesystem paths and backend internals.',
          remediation: 'Return generic 404/500 responses without exposing os.Stat or DB errors.',
          inherit_evidence: true,
        })
      ).content[0].text,
    );
    assert.equal(res.status, 'success', JSON.stringify(res));
    assert.equal(fc.getAll()[0].vulnerable_location, 'api/routes/photos.go:21-37');
  });

  it('P0-2: attachQueueCodeLocations and finding-collector merge duplicate (file, start_line, role) rows with enriched end_line/symbol', async () => {
    const delivDir = await makeTempDir('shannon-codeloc-merge-');
    await execFileAsync('git', ['init', '-b', 'main'], { cwd: delivDir });
    await execFileAsync('git', ['config', 'user.email', 'test@example.com'], { cwd: delivDir });
    await execFileAsync('git', ['config', 'user.name', 'Test'], { cwd: delivDir });

    await writeFile(
      path.join(delivDir, 'injection_exploitation_queue.json'),
      JSON.stringify({
        vulnerabilities: [
          {
            ID: 'INJ-01',
            code_locations: [
              { file: 'api/routes/downloads.go', start_line: 25, role: 'sink' },
              { file: 'api/routes/downloads.go', start_line: 25, end_line: 25, role: 'sink', symbol: 'DownloadAlbum' },
              { file: 'api/routes/downloads.go', start_line: null, role: 'sink' },
            ],
          },
        ],
      }),
    );
    await execFileAsync('git', ['add', '.'], { cwd: delivDir });
    await execFileAsync('git', ['commit', '-m', 'queue'], { cwd: delivDir });

    const joined = await attachQueueCodeLocations(
      [
        {
          finding_id: 'INJ-01',
          category: 'Injection',
          severity: 'critical',
          owasp_category: 'A05:2025 — Injection',
          auth_state: 'Unauthenticated',
          prerequisites: 'None',
          vulnerable_location: 'api/routes/downloads.go:25',
          title: 'Unauthenticated SQL Injection in album download',
          overview: 'Route parameter album_id reaches db.Find directly as raw SQL condition.',
          impact: 'Full unauthenticated SQL execution against backend database.',
          remediation: 'Parse album_id as integer and pass parameterized db.Where("id = ?", id).',
          exploitation_steps: [{ items: [{ kind: 'prose', text: 'Send crafted album_id SQL payload to download endpoint.' }] }],
          proof_of_impact: [{ kind: 'prose', text: 'Returned HTTP 200 with protected zip contents from SQL bypass.' }],
          code_locations: [{ file: 'api/routes/downloads.go', start_line: 25, end_line: 27, role: 'sink' }],
        },
      ],
      delivDir,
      NOOP_LOGGER,
      ['injection'],
    );
    assert.equal(joined[0].code_locations.length, 1);
    assert.equal(joined[0].code_locations[0].file, 'api/routes/downloads.go');
    assert.equal(joined[0].code_locations[0].start_line, 25);
    assert.equal(joined[0].code_locations[0].end_line, 27);
    assert.equal(joined[0].code_locations[0].symbol, 'DownloadAlbum');
  });

  it('P0-3: add_finding marks inherited fields [OPTIONAL], tolerates evidence_refs:[], and normalizes shorthand step kinds', async () => {
    const emptyCollector = createFindingCollector(true);
    assert.match(emptyCollector.tools[0].parameters.properties.exploitation_steps.description, /^\[REQUIRED\]/);

    const upstreamMap = new Map([
      [
        'AUTH-01',
        {
          vulnerability_id: 'AUTH-01',
          vulnerable_location: 'api/auth.go:19',
          prerequisites: 'None',
          exploitation_steps: ['Replay stale token against protected query.'],
          proof_of_impact: 'HTTP 200 leaked private user metadata cleanly.',
        },
      ],
    ]);
    const inheritedCollector = createFindingCollector(true, { upstreamEvidenceIndex: upstreamMap });
    assert.match(
      inheritedCollector.tools[0].parameters.properties.exploitation_steps.description,
      /^\[OPTIONAL — auto-inherited/,
    );
    assert.match(
      inheritedCollector.tools[0].parameters.properties.proof_of_impact.description,
      /^\[OPTIONAL — auto-inherited/,
    );

    // Compact inherited submission with empty evidence_refs: []
    const compactRes = JSON.parse(
      (
        await inheritedCollector.tools[0].execute('c1', {
          finding_id: 'AUTH-01',
          category: 'Authentication',
          severity: 'medium',
          owasp_category: 'A07:2025 — Authentication Failures',
          auth_state: 'Authenticated user',
          title: 'Revoked session token remains valid',
          overview: 'Logout does not delete server-side session token rows cleanly.',
          impact: 'Captured session tokens can be replayed indefinitely until TTL expires.',
          remediation: 'Delete or revoke the session token record in persistent storage on logout.',
          inherit_evidence: true,
          evidence_refs: [],
        })
      ).content[0].text,
    );
    assert.equal(compactRes.status, 'success', JSON.stringify(compactRes));

    // Manual override submission with shorthand kind:"http" and kind:"bash"
    const shorthandRes = JSON.parse(
      (
        await emptyCollector.tools[0].execute('c2', {
          finding_id: 'INJ-01',
          category: 'Injection',
          severity: 'high',
          owasp_category: 'A05:2025 — Injection',
          auth_state: 'Unauthenticated',
          prerequisites: 'None',
          vulnerable_location: 'api/routes/downloads.go:25',
          title: 'Unauthenticated SQL Injection via album_id',
          overview: 'Unsanitized string album_id reaches GORM db.Find directly.',
          impact: 'Attackers extract rows or evaluate arbitrary SQL expressions.',
          remediation: 'Convert album_id to uint and bind via db.Where("id = ?", id).',
          evidence_refs: [],
          exploitation_steps: [
            {
              title: 'Send HTTP exploit payload',
              items: [{ kind: 'http', content: 'GET /api/albums/1%20OR%201=1/download HTTP/1.1' }],
            },
          ],
          proof_of_impact: [{ kind: 'bash', text: 'HTTP/1.1 200 OK Content-Length: 4120' }],
        })
      ).content[0].text,
    );
    assert.equal(shorthandRes.status, 'success', JSON.stringify(shorthandRes));
    assert.equal(emptyCollector.getAll()[0].exploitation_steps[0].items[0].kind, 'code');
    assert.equal(emptyCollector.getAll()[0].exploitation_steps[0].items[0].block.language, 'http');
    assert.equal(emptyCollector.getAll()[0].proof_of_impact[0].kind, 'code');
    assert.equal(emptyCollector.getAll()[0].proof_of_impact[0].block.language, 'bash');
  });

  it('P0-4: canonicalizeModelKey & mergeModelUsageMaps collapse provider-prefixed and bare model IDs cleanly', () => {
    assert.equal(
      canonicalizeModelKey('local-qwen4:dealignai/Qwen4-35B-A3B-UNCENSORED-GGUF:A3B-Q4_K_M'),
      'dealignai/Qwen4-35B-A3B-UNCENSORED-GGUF:A3B-Q4_K_M',
    );
    assert.equal(
      canonicalizeModelKey('dealignai/Qwen4-35B-A3B-UNCENSORED-GGUF:A3B-Q4_K_M'),
      'dealignai/Qwen4-35B-A3B-UNCENSORED-GGUF:A3B-Q4_K_M',
    );
    assert.equal(canonicalizeModelKey('anthropic:claude-sonnet-4-6'), 'claude-sonnet-4-6');

    const merged = mergeModelUsageMaps(
      {
        'dealignai/Qwen4-35B-A3B-UNCENSORED-GGUF:A3B-Q4_K_M': {
          cost_usd: 0,
          input_tokens: 1000,
          output_tokens: 200,
          cache_read_tokens: 5000,
          cache_write_tokens: 0,
          turns: 10,
        },
      },
      {
        'local-qwen4:dealignai/Qwen4-35B-A3B-UNCENSORED-GGUF:A3B-Q4_K_M': {
          cost_usd: 0,
          input_tokens: 500,
          output_tokens: 100,
          cache_read_tokens: 2000,
          cache_write_tokens: 0,
          turns: 5,
        },
      },
    );
    const keys = Object.keys(merged);
    assert.deepEqual(keys, ['dealignai/Qwen4-35B-A3B-UNCENSORED-GGUF:A3B-Q4_K_M']);
    assert.equal(merged[keys[0]].input_tokens, 1500);
    assert.equal(merged[keys[0]].turns, 15);
  });

  it('P0-5: Capella computeTriageCoverage counts deterministically prefiltered assets as classified (zero false omittedCount)', () => {
    const coverage = computeTriageCoverage([
      {
        batchId: 'stage0-prefilter',
        files: ['app/static/styles.css'],
        classifications: [
          {
            file: 'app/static/styles.css',
            potentially_flawed: false,
            reason: 'Deterministic Stage-0 prefilter classification.',
          },
        ],
      },
      {
        batchId: 'batch-1',
        files: ['app/routes.py', 'app/models.py'],
        classifications: [
          { file: 'app/routes.py', potentially_flawed: true, reason: 'SQL sink' },
          { file: 'app/models.py', potentially_flawed: false, reason: 'ORM definitions' },
        ],
      },
    ]);
    assert.equal(coverage.consideredCount, 3);
    assert.equal(coverage.classifiedCount, 3);
    assert.equal(coverage.omittedCount, 0);
    assert.equal(coverage.affectedBatchCount, 0);
  });

  it('P1-1: buildL1SlicePromptSuffix allows reporting verified Primary + direct Halo findings while forbidding L1 fuzz scripts', () => {
    const modPrompt = buildL1SlicePromptSuffix({
      sliceKey: 'mod-1-api',
      kind: 'module',
      moduleDir: 'api',
      targetFiles: ['api/routes/downloads.go'],
      dependencyHaloFiles: ['api/auth/middleware.go'],
      routes: [],
      sinks: [],
    });
    assert.match(modPrompt, /Slice scope & reporting ownership/);
    assert.match(modPrompt, /Primary files OR in a direct Dependency Halo file/i);
    assert.match(modPrompt, /Do NOT write or execute bash\/python\/node fuzzing scripts/i);
  });

  it('P1-2: createRelayController emits both PROGRESS_BUDGET_ADVISORY and CONVERGENCE_BUDGET_ADVISORY', () => {
    const controller = createRelayController({
      contextWindow: 100_000,
      softTurnBudget: 4,
      submission: { required: true, isSubmitted: () => false },
    });
    let turnEndHandler;
    controller.extension.factory({
      on(evt, fn) {
        if (evt === 'turn_end') turnEndHandler = fn;
      },
    });
    const emitTurn = () =>
      turnEndHandler(
        { message: { role: 'assistant', stopReason: 'toolUse' } },
        { getContextUsage: () => ({ tokens: 1_000 }) },
      );

    // Turns 1..3 -> nothing
    assert.equal(emitTurn(), undefined);
    assert.equal(emitTurn(), undefined);
    assert.equal(emitTurn(), undefined);
    // Turn 4 (= softTurnBudget) -> PROGRESS_BUDGET_ADVISORY
    const adv1 = emitTurn();
    assert.match(adv1?.entries?.[0]?.content ?? '', /\[PROGRESS_BUDGET_ADVISORY\]/);
    // Turns 5..19 -> quiet until 2 * softTurnBudget + ... = Math.max(8, 20) = 20
    for (let t = 5; t <= 19; t += 1) {
      assert.equal(emitTurn(), undefined, `turn ${t} should not re-nudge`);
    }
    // Turn 20 -> CONVERGENCE_BUDGET_ADVISORY
    const adv2 = emitTurn();
    assert.match(adv2?.entries?.[0]?.content ?? '', /\[CONVERGENCE_BUDGET_ADVISORY\]/);
  });

  it('P2-1: Stage-0 codemap parses .graphql SDL object child resolvers and Go gqlgen object resolvers cleanly', async () => {
    const sdl = [
      'type Query {',
      '  album(id: ID!): Album!',
      '}',
      '',
      'type Media {',
      '  id: ID!',
      '  album: Album!',
      '}',
      '',
      'type ShareToken {',
      '  token: String!',
      '  owner: User!',
      '}',
    ].join('\n');
    const gqlSignals = await parseFileSymbolsAndSignals('api/graphql/schema.graphql', sdl);
    assert.equal(gqlSignals.supported, true);
    assert.equal(gqlSignals.parseStatus, 'parsed');
    assert.ok(gqlSignals.symbols.some((s) => s.kind === 'class' && s.name === 'Media'));
    assert.ok(gqlSignals.symbols.some((s) => s.kind === 'method' && s.parent === 'Media' && s.name === 'album'));
    assert.ok(gqlSignals.symbols.some((s) => s.kind === 'method' && s.parent === 'ShareToken' && s.name === 'owner'));
    assert.ok(gqlSignals.routes.some((r) => r.method === 'QUERY' && r.path === '/graphql#album'));
    assert.ok(gqlSignals.routes.some((r) => r.method === 'FIELD' && r.path === '/graphql#Media.album'));
    assert.ok(gqlSignals.routes.some((r) => r.method === 'FIELD' && r.path === '/graphql#ShareToken.owner'));

    const goCode = [
      'package resolvers',
      '',
      'func (r *mediaResolver) Album(ctx context.Context, obj *models.Media) (*models.Album, error) {',
      '    return nil, nil',
      '}',
      '',
      'func (r *shareTokenResolver) Owner(ctx context.Context, obj *models.ShareToken) (*models.User, error) {',
      '    return nil, nil',
      '}',
    ].join('\n');
    const goSignals = await parseFileSymbolsAndSignals('api/graphql/resolvers/media.go', goCode);
    assert.ok(goSignals.routes.some((r) => r.method === 'FIELD' && r.handler === 'Media.Album'));
    assert.ok(goSignals.routes.some((r) => r.method === 'FIELD' && r.handler === 'ShareToken.Owner'));
  });

  it('v6-RC1A: tool-output-truncation surfaces underlying read() 50KB continuation in both initial spill and read_tool_output EOF', async () => {
    const store = createToolOutputSpillStore();
    const ext = createToolOutputTruncationExtension(store, { enabled: true });
    const readToolOutput = createReadToolOutputTool(store);
    let toolResultHandler;
    ext.factory({
      on(evt, handler) {
        if (evt === 'tool_result') toolResultHandler = handler;
      },
    });
    assert.ok(toolResultHandler);

    const lines = Array.from({ length: 816 }, (_, i) => `Line ${i + 1}: payload content filler to exceed 6KB tier1`);
    lines.push('');
    lines.push('[Showing lines 1-816 of 3219 (50KB limit). Use offset=817 to continue.]');
    const simulatedReadOutput = lines.join('\n');

    const truncated = await toolResultHandler({
      toolName: 'read',
      input: { path: '.shannon/deliverables/comprehensive_security_assessment_report.input.md' },
      content: [{ type: 'text', text: simulatedReadOutput }],
    });
    const firstMsg = truncated?.content?.[0]?.text ?? '';
    assert.match(firstMsg, /tool-001/);
    assert.match(firstMsg, /UNDERLYING FILE TRUNCATED BY read\(\) AT LINE 816 OF 3219/);
    assert.match(firstMsg, /offset=817/);

    const eofPage = await readToolOutput.execute('rto1', { id: 'tool-001', offset_line: 750, limit_lines: 200 });
    const eofText = eofPage?.content?.[0]?.text ?? '';
    assert.match(eofText, /WARNING: UNDERLYING FILE TRUNCATED BY read\(\) AT LINE 816 OF 3219/);
    assert.match(eofText, /offset=817/);
    await store.dispose();
  });

  it('v6-RC1B: assembleFinalReport prepends Complete Finding Index with exact 1-based line numbers', async () => {
    const dir = await makeTempDir('shannon-report-index-');
    await execFileAsync('git', ['init', '-b', 'main'], { cwd: dir });
    await execFileAsync('git', ['config', 'user.email', 'test@example.com'], { cwd: dir });
    await execFileAsync('git', ['config', 'user.name', 'Test'], { cwd: dir });
    await writeFile(
      path.join(dir, 'injection_exploitation_evidence.md'),
      '# Injection\n\n### INJ-01: Pre-auth SQLi\n\nDetail line 1\n\n### INJ-02: Path Traversal\n\nDetail line 2\n',
    );
    await writeFile(
      path.join(dir, 'auth_exploitation_evidence.md'),
      '# Authentication\n\n### AUTH-01: User Enumeration\n\nDetail line 3\n',
    );
    await execFileAsync('git', ['add', '.'], { cwd: dir });
    await execFileAsync('git', ['commit', '-m', 'evidence'], { cwd: dir });

    assert.equal(buildReportFindingIndexHeader(['No headings fixture']), null);

    const assembled = await assembleFinalReport(dir, '.', NOOP_LOGGER, {
      exploit: true,
      participatingClasses: ['injection', 'auth'],
    });
    const diskContent = await readFile(path.join(dir, REPORT_EVIDENCE_INPUT_FILENAME), 'utf8');
    assert.equal(assembled, diskContent);
    assert.match(diskContent, /## Complete Finding Index \(3 findings across 2 classes\)/);

    const allLines = diskContent.split('\n');
    for (const id of ['INJ-01', 'INJ-02', 'AUTH-01']) {
      const rowRegex = new RegExp(`\\|\\s*\\\`${id}\\\`\\s*\\|\\s*L(\\d+)-L(\\d+)\\s*\\|`);
      const m = rowRegex.exec(diskContent);
      assert.ok(m, `Index row missing for ${id}`);
      const startLine = Number(m[1]);
      assert.ok(allLines[startLine - 1].startsWith(`### ${id}:`), `Expected L${startLine} to start with ### ${id}: got ${allLines[startLine - 1]}`);
    }
  });

  it('v6-RC1C: add_finding returns recorded_count, upstream_total_count, and unrecorded_upstream_ids', async () => {
    const upstreamMap = new Map([
      ['INJ-01', { vulnerability_id: 'INJ-01', vulnerable_location: 'a.go:1', exploitation_steps: ['Send SQL injection payload in album_id.'], proof_of_impact: 'impact 1 exceeding min len' }],
      ['AUTH-01', { vulnerability_id: 'AUTH-01', vulnerable_location: 'b.go:2', exploitation_steps: ['Replay stale auth cookie against API.'], proof_of_impact: 'impact 2 exceeding min len' }],
      ['AUTHZ-01', { vulnerability_id: 'AUTHZ-01', vulnerable_location: 'c.go:3', exploitation_steps: ['Access another tenant album without permission.'], proof_of_impact: 'impact 3 exceeding min len' }],
    ]);
    const fc = createFindingCollector(true, { upstreamEvidenceIndex: upstreamMap });
    const r1 = JSON.parse(
      (
        await fc.tools[0].execute('t1', {
          finding_id: 'INJ-01',
          category: 'Injection',
          severity: 'high',
          owasp_category: 'A05:2025 — Injection',
          auth_state: 'Unauthenticated',
          title: 'Pre-auth SQL Injection',
          overview: 'Unsanitized route string flows directly into GORM Find condition.',
          impact: 'Unauthenticated database row extraction and arbitrary query evaluation.',
          remediation: 'Parse parameter cleanly and pass bound db.Where condition.',
          inherit_evidence: true,
        })
      ).content[0].text,
    );
    assert.equal(r1.status, 'success', JSON.stringify(r1));
    assert.equal(r1.recorded_count, 1);
    assert.equal(r1.upstream_total_count, 3);
    assert.deepEqual(r1.unrecorded_upstream_ids, ['AUTH-01', 'AUTHZ-01']);
  });

  it('v6-RC2: Capella runReviewStage preserves completed shards on final-attempt transient/TURN_LIMIT shard failure', async () => {
    const root = await makeTempDir('shannon-capella-review-salvage-');
    const repoPath = path.join(root, 'repo');
    const artifactRoot = path.join(root, 'artifacts');
    const promptDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'apps', 'worker', 'prompts');
    await mkdir(path.join(repoPath, 'src'), { recursive: true });
    await mkdir(artifactRoot, { recursive: true });
    await writeFile(path.join(repoPath, 'src', 'app.ts'), 'export const ok = true;\n');
    await execFileAsync('git', ['init', '-q'], { cwd: repoPath });
    await execFileAsync('git', ['config', 'user.email', 't@e.st'], { cwd: repoPath });
    await execFileAsync('git', ['config', 'user.name', 'test'], { cwd: repoPath });
    await execFileAsync('git', ['add', '-A'], { cwd: repoPath });
    await execFileAsync('git', ['commit', '-qm', 'init'], { cwd: repoPath });

    const passingChecklist = Object.fromEntries(TRIAGE_RULE_KEYS.map((k) => [k, { outcome: 'PASS' }]));
    const findings = [1, 2, 3].map((i) => ({
      id: `cwe-89--mod${i}--l${i}--sqli-${i}`,
      title: `SQLi ${i}`,
      description: `Sink ${i}`,
      code_paths: [`src/mod${i}/app.ts:${i}`],
      impact: 'DB read',
      severity: 'HIGH',
      privileges_required: 'NONE',
      attacker_position: 'EXTERNAL',
      user_interaction: 'NONE',
      mitigation: 'Parameterize query',
      cwe: 'CWE-89',
      history: [{ stage: 'researcher', action: 'created', details: `src/mod${i}/app.ts:${i}`, timestamp: 1 }],
      status: 'PROVISIONALLY_VALID',
      recordedAt: 1,
    }));
    const dedupeRef = await publishStageArtifact(
      artifactRoot,
      'dedupe',
      'dedupe-salvage-test-v1',
      { inputTokens: 1, outputTokens: 1, cacheReadTokens: 0, cacheWriteTokens: 0, costUsd: 0, turns: 1 },
      { findings, duplicateCount: 0, survivorCount: 3 },
    );

    const baseInput = {
      repoPath,
      artifactRoot,
      workflowLogPath: path.join(root, 'workflow.log'),
      promptDir,
      modelSpec: 'mock:test',
      capellaFormatVersion: '1',
      promptSetVersion: 'capella-prompts.v1',
      codePathAvoids: [],
      codePathFocus: [],
      pipelineTestingMode: true,
      timeoutMs: 60_000,
      findingsArtifact: dedupeRef,
      reviewWorkers: 3,
    };

    const makeExecutor = () => ({
      async run(req) {
        if (req.sessionLabel === 'review 2') {
          throw new CapellaAgentError('CapellaExecutionError', 'TURN_LIMIT', 'Turn limit reached', true);
        }
        const matchIds = findings.map((f) => f.id).filter((id) => req.userPrompt.includes(id));
        const verdictTool = req.tools.find((t) => t.name === 'record_review_verdict');
        for (const id of matchIds) {
          const toolRes = await verdictTool.execute(`c-${id}`, {
            finding_id: id,
            status: 'VALID',
            reasoning: 'Verified live source-to-sink path.',
            triage_checklist: passingChecklist,
          });
          const parsed = JSON.parse(toolRes.content[0].text);
          assert.equal(parsed.success, true, toolRes.content[0].text);
        }
        return { output: undefined, usage: { inputTokens: 10, outputTokens: 5, cacheReadTokens: 0, cacheWriteTokens: 0, costUsd: 0, turns: 2 }, salvagedTurnLimit: false };
      },
    });

    // Non-final attempt must still throw so Temporal retries review 2 while reusing review 1 & 3 checkpoints
    await assert.rejects(
      runReviewStage(baseInput, { executor: makeExecutor(), repositoryTools: [], signal: new AbortController().signal, isFinalAttempt: false }),
      /Turn limit reached/,
    );

    // Final attempt must salvage review 1 & 3 as VALID and quarantine review 2 to NEEDS_RESEARCH
    const res = await runReviewStage(baseInput, {
      executor: makeExecutor(),
      repositoryTools: [],
      signal: new AbortController().signal,
      isFinalAttempt: true,
    });
    assert.equal(res.value.validCount, 2);
    assert.equal(res.value.findings.length, 3);
    assert.equal(res.value.findings.find((f) => f.id === findings[1].id)?.status, 'NEEDS_RESEARCH');
    assert.equal(res.value.reduction?.stage, 'review');
    assert.equal(res.value.reduction?.salvagedTurnLimitCount, 1);
  });

  it('prompt-closure-1: drop_restatement clears unrecorded_upstream_ids and completeness extension nudges up to maxNudges=2', async () => {
    const upstreamMap = new Map([
      ['INJ-01', { vulnerability_id: 'INJ-01', vulnerable_location: 'a.go:1', exploitation_steps: ['Exploit SQLi sink directly.'], proof_of_impact: 'impact 1 exceeding min len' }],
      ['AUTH-01', { vulnerability_id: 'AUTH-01', vulnerable_location: 'a.go:1', exploitation_steps: ['Bypass auth via SQLi sink.'], proof_of_impact: 'impact 2 exceeding min len' }],
    ]);
    const fc = createFindingCollector(true, { upstreamEvidenceIndex: upstreamMap });
    const dropTool = fc.tools.find((t) => t.name === 'drop_restatement');
    assert.ok(dropTool, 'expected drop_restatement tool');
    assert.equal(fc.tools[0].name, 'add_finding');

    // Self-referential drop rejected
    const selfDrop = JSON.parse((await dropTool.execute('d0', { finding_id: 'AUTH-01', canonical_finding_id: 'AUTH-01', reason: 'dup' })).content[0].text);
    assert.equal(selfDrop.status, 'error');

    // Record INJ-01
    const addRes = JSON.parse((await fc.tools[0].execute('a1', {
      finding_id: 'INJ-01',
      category: 'Injection',
      severity: 'high',
      owasp_category: 'A05:2025 — Injection',
      auth_state: 'Unauthenticated',
      title: 'Pre-auth SQLi',
      overview: 'Raw query string reaches GORM Find condition directly.',
      impact: 'Unauthenticated database row extraction and arbitrary query evaluation.',
      remediation: 'Use parameterized db.Where conditions with validated numeric IDs.',
      inherit_evidence: true,
    })).content[0].text);
    assert.equal(addRes.status, 'success');
    assert.deepEqual(fc.getUnaccountedUpstreamIds(), ['AUTH-01']);

    // Wire completeness extension and verify stopReason filtering + maxNudges=2
    const handlers = new Map();
    const ext = fc.createCompletenessExtension(2);
    ext.factory({ on: (ev, fn) => handlers.set(ev, fn) });
    const onTurnEnd = handlers.get('turn_end');
    assert.ok(onTurnEnd, 'expected turn_end listener');

    assert.equal(await onTurnEnd({ message: { role: 'assistant', stopReason: 'toolUse' } }), undefined);
    assert.equal(await onTurnEnd({ message: { role: 'assistant', stopReason: 'error' } }), undefined);
    assert.equal(await onTurnEnd({ message: { role: 'assistant', stopReason: 'aborted' } }), undefined);

    const nudge1 = await onTurnEnd({ message: { role: 'assistant', stopReason: 'stop' } });
    assert.equal(nudge1?.continue, true);
    assert.match(nudge1?.entries?.[0]?.content ?? '', /\[REPORT_COMPLETENESS_CHECK\].*AUTH-01/);

    const nudge2 = await onTurnEnd({ message: { role: 'assistant', stopReason: 'stop' } });
    assert.equal(nudge2?.continue, true);

    // Budget exhausted at maxNudges=2
    assert.equal(await onTurnEnd({ message: { role: 'assistant', stopReason: 'stop' } }), undefined);

    // Drop AUTH-01 cleanly and verify 0 unaccounted IDs + fresh extension stays quiet
    const dropRes = JSON.parse((await dropTool.execute('d1', {
      finding_id: 'AUTH-01',
      canonical_finding_id: 'INJ-01',
      reason: 'Same unauth downloads.go SQLi defect reported under auth angle.',
    })).content[0].text);
    assert.equal(dropRes.status, 'success', JSON.stringify(dropRes));
    assert.deepEqual(dropRes.unrecorded_upstream_ids, []);
    assert.deepEqual(fc.getUnaccountedUpstreamIds(), []);
    assert.equal(fc.getDroppedRestatements().length, 1);

    const quietHandlers = new Map();
    fc.createCompletenessExtension(2).factory({ on: (ev, fn) => quietHandlers.set(ev, fn) });
    assert.equal(await quietHandlers.get('turn_end')({ message: { role: 'assistant', stopReason: 'stop' } }), undefined);
  });

  it('prompt-closure-2: exportCapellaFindings emits viability warning vs avoid-rules warning accurately', async () => {
    const dirA = await makeTempDir('shannon-sarif-viability-');
    const dirB = await makeTempDir('shannon-sarif-avoid-');
    const baseFinding = {
      id: 'cwe-89--api--l10--sqli',
      title: 'SQL Injection',
      description: 'Unsanitized SQL query.',
      code_paths: ['src/api/handler.ts:10'],
      impact: 'DB read',
      severity: 'HIGH',
      privileges_required: 'NONE',
      attacker_position: 'EXTERNAL',
      user_interaction: 'NONE',
      mitigation: 'Parameterize query',
      cwe: 'CWE-89',
      status: 'VALID',
      recordedAt: 1,
      history: [{ stage: 'review', action: 'reviewed', details: 'ok', timestamp: 1 }],
    };

    const nonViableRes = await exportCapellaFindings([baseFinding], {
      artifactRoot: dirA,
      repositoryLabel: 'test/repo',
      codePathAvoids: [],
    });
    assert.equal(nonViableRes.findingCount, 0);
    assert.ok(nonViableRes.warnings.some((w) => /production-viability export gate/i.test(w)));
    assert.ok(!nonViableRes.warnings.some((w) => /avoid rules in your config file/i.test(w)));

    const avoidedRes = await exportCapellaFindings(
      [{ ...baseFinding, production_viability: 'VIABLE', code_paths: ['vendor/pkg/handler.ts:10'] }],
      {
        artifactRoot: dirB,
        repositoryLabel: 'test/repo',
        codePathAvoids: ['vendor/**'],
      },
    );
    assert.equal(avoidedRes.findingCount, 0);
    assert.ok(avoidedRes.warnings.some((w) => /avoid rules in your config file/i.test(w)));
  });

  it('prompt-closure-3: runCollectorSession salvages TIMEOUT; runCriticStage quarantines failed shard and gates salvagedTurnLimitCount on TURN_LIMIT', async () => {
    let count = 0;
    const timeoutOutcome = await runCollectorSession(async () => {
      count += 1;
      throw new CapellaAgentError('AgentExecutionError', 'TIMEOUT', 'Micro-session timed out', true, {
        inputTokens: 100,
        outputTokens: 25,
        cacheReadTokens: 0,
        cacheWriteTokens: 0,
        costUsd: 0,
        turns: 3,
      });
    }, () => count);
    assert.equal(timeoutOutcome.salvagedTurnLimit, true);
    assert.equal(timeoutOutcome.usage.turns, 3);

    const passingChecklist = Object.fromEntries(TRIAGE_RULE_KEYS.map((k) => [k, { outcome: 'PASS' }]));
    const setupCritic = async (label, failShardWithTurnLimit) => {
      const root = await makeTempDir(`shannon-critic-${label}-`);
      const repoPath = path.join(root, 'repo');
      const artifactRoot = path.join(root, 'artifacts');
      const promptDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'apps', 'worker', 'prompts');
      await mkdir(path.join(repoPath, 'src'), { recursive: true });
      await mkdir(artifactRoot, { recursive: true });
      await writeFile(path.join(repoPath, 'src', 'app.ts'), 'export const ok = true;\n');
      await execFileAsync('git', ['init', '-q'], { cwd: repoPath });
      await execFileAsync('git', ['config', 'user.email', 't@e.st'], { cwd: repoPath });
      await execFileAsync('git', ['config', 'user.name', 'test'], { cwd: repoPath });
      await execFileAsync('git', ['add', '-A'], { cwd: repoPath });
      await execFileAsync('git', ['commit', '-qm', 'init'], { cwd: repoPath });

      const findings = [1, 2].map((i) => ({
        id: `cwe-89--mod${i}--l${i}--sqli-${i}`,
        title: `SQLi ${i}`,
        description: `Sink ${i}`,
        code_paths: [`src/mod${i}/app.ts:${i}`],
        impact: 'DB read',
        severity: 'HIGH',
        privileges_required: 'NONE',
        attacker_position: 'EXTERNAL',
        user_interaction: 'NONE',
        mitigation: 'Parameterize query',
        cwe: 'CWE-89',
        history: [{ stage: 'review', action: 'reviewed', details: `src/mod${i}/app.ts:${i}`, timestamp: 1 }],
        status: 'VALID',
        reasoning: 'Verified source-to-sink path.',
        triage_checklist: passingChecklist,
        recordedAt: 1,
      }));
      const usage = { inputTokens: 1, outputTokens: 1, cacheReadTokens: 0, cacheWriteTokens: 0, costUsd: 0, turns: 1 };
      const archRef = await publishStageArtifact(artifactRoot, 'architecture', 'arch-critic-1', usage, {
        componentCount: 0,
        knowledgeBase: { architecture: 'Mock', index: 'src/app.ts', entities: [], vulnerabilities: [], dependencies: {} },
      });
      const tmPath = path.join(artifactRoot, 'threat-model.md');
      await writeFile(tmPath, '# Mock\n');
      const tmRef = await publishStageArtifact(artifactRoot, 'threat-model', 'tm-critic-1', usage, {
        intent: 'PRODUCTION',
        threatModel: 'Mock threat model.',
        threatModelPath: tmPath,
      });
      const reviewRef = await publishStageArtifact(artifactRoot, 'review', 'rev-critic-1', usage, {
        findings,
        validCount: 2,
        provisionalCount: 0,
        falsePositiveCount: 0,
        rejectedUnexpectedCount: 0,
        rejectedDuplicateCount: 0,
      });

      const res = await runCriticStage(
        {
          repoPath,
          artifactRoot,
          workflowLogPath: path.join(root, 'workflow.log'),
          promptDir,
          modelSpec: 'mock:test',
          capellaFormatVersion: '1',
          promptSetVersion: 'capella-prompts.v1',
          codePathAvoids: [],
          codePathFocus: [],
          pipelineTestingMode: true,
          timeoutMs: 60_000,
          architectureArtifact: archRef,
          threatModelArtifact: tmRef,
          findingsArtifact: reviewRef,
          criticWorkers: 2,
        },
        {
          executor: {
            async run(req) {
              if (req.sessionLabel === 'critic 2') {
                if (failShardWithTurnLimit) {
                  throw new CapellaAgentError('AgentExecutionError', 'TURN_LIMIT', 'Turn limit hit', true);
                }
                throw new CapellaAgentError('AgentExecutionError', 'PROVIDER_FAILURE', 'Transient 503', true, undefined, 'transient_provider');
              }
              const matchIds = findings.map((f) => f.id).filter((id) => req.userPrompt.includes(id));
              const viabilityTool = req.tools.find((t) => t.name === 'record_viability');
              for (const id of matchIds) {
                const toolRes = await viabilityTool.execute(`v-${id}`, {
                  finding_id: id,
                  production_viability: 'VIABLE',
                  critic_reasoning: 'Reachable in production release.',
                });
                const parsed = JSON.parse(toolRes.content[0].text);
                assert.equal(parsed.success, true, toolRes.content[0].text);
              }
              return { output: undefined, usage: { inputTokens: 10, outputTokens: 5, cacheReadTokens: 0, cacheWriteTokens: 0, costUsd: 0, turns: 2 }, salvagedTurnLimit: false };
            },
          },
          repositoryTools: [],
          signal: new AbortController().signal,
          isFinalAttempt: true,
        },
      );
      return { res, findings };
    };

    const providerFail = await setupCritic('provider', false);
    assert.equal(providerFail.res.value.findings.find((f) => f.id === providerFail.findings[0].id)?.status, 'VALID');
    assert.equal(providerFail.res.value.findings.find((f) => f.id === providerFail.findings[1].id)?.status, 'NEEDS_RESEARCH');
    assert.equal(providerFail.res.value.reduction?.missingCount, 1);
    assert.equal(providerFail.res.value.reduction?.salvagedTurnLimitCount, 0);

    const turnLimitFail = await setupCritic('turnlimit', true);
    assert.equal(turnLimitFail.res.value.findings.find((f) => f.id === turnLimitFail.findings[1].id)?.status, 'NEEDS_RESEARCH');
    assert.equal(turnLimitFail.res.value.reduction?.salvagedTurnLimitCount, 1);
  });

  it('prompt-closure-4: buildL1SlicePromptSuffix and isSecurityBoundaryPath apply per-class reminders and tight boundary tokens', async () => {
    const sampleSlice = {
      sliceKey: 'mod-1-cluster-1',
      kind: 'module',
      moduleDir: 'api',
      targetFiles: ['api/routes/downloads.go'],
      dependencyHaloFiles: ['api/middleware/auth.go'],
      routes: [],
      sinks: [],
      priorityScore: 10,
    };
    for (const cls of ['injection', 'xss', 'ssrf']) {
      assert.doesNotMatch(buildL1SlicePromptSuffix(sampleSlice, cls), /<coverage_invariants>/);
    }
    for (const cls of ['auth', 'authz', 'miscellaneous']) {
      assert.match(buildL1SlicePromptSuffix(sampleSlice, cls), /<coverage_invariants>/);
    }

    for (const p of ['schema.graphql', 'api/schema.gql', 'api/resolvers/share_token.go', 'ui/src/loginUtilities.tsx', 'api/wsHandler.go']) {
      assert.equal(isSecurityBoundaryPath(p), true, `Expected boundary match for ${p}`);
    }
    for (const p of ['api/models/author.go', 'src/tokenizer.py', 'app/wsgi.py']) {
      assert.equal(isSecurityBoundaryPath(p), false, `Expected non-boundary for ${p}`);
    }
  });

  it('prompt-closure-5: exploit prompts share synced non-destructive scope and context-first intelligence gathering', async () => {
    const promptsDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'apps', 'worker', 'prompts');
    const sharedExploitScope = await readFile(path.join(promptsDir, 'shared', 'exploitation', '_exploit-scope.txt'), 'utf8');
    assert.match(sharedExploitScope, /NON-DESTRUCTIVE TARGET PROTECTION/);
    assert.match(sharedExploitScope, /VERIFICATION BUDGET/);
    assert.match(sharedExploitScope, /evidence_refs/);

    for (const cls of ['injection', 'xss', 'auth', 'authz', 'ssrf']) {
      const content = await readFile(path.join(promptsDir, `exploit-${cls}.txt`), 'utf8');
      assert.doesNotMatch(content, /INTELLIGENCE GATHERING PHASE \(MANDATORY\)/, `exploit-${cls}.txt still mandates full-deliverable read`);
      assert.match(content, /INTELLIGENCE GATHERING \(CONTEXT-FIRST\)/, `exploit-${cls}.txt missing CONTEXT-FIRST header`);
    }
    const injContent = await readFile(path.join(promptsDir, 'exploit-injection.txt'), 'utf8');
    assert.doesNotMatch(injContent, /reverse shell/i);
  });

  it('prompt-closure-6: L3/L1/Capella prompts enforce dead-end short-circuit over blind exhaustive loops', async () => {
    const promptsDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'apps', 'worker', 'prompts');
    const fastExit = await readFile(path.join(promptsDir, 'shared', '_fast-exit-guardrail.txt'), 'utf8');
    assert.match(fastExit, /Dead-End Short-Circuit \(STOP IMMEDIATELY\)/);

    const vulnScope = await readFile(path.join(promptsDir, 'shared', '_vuln-scope.txt'), 'utf8');
    assert.match(vulnScope, /FIRST-GUARD SHORT-CIRCUIT/);

    for (const cls of ['injection', 'xss', 'auth', 'authz', 'ssrf']) {
      const exploitContent = await readFile(path.join(promptsDir, `exploit-${cls}.txt`), 'utf8');
      assert.doesNotMatch(exploitContent, /Exhaustive Verification is Non-Negotiable/);
      assert.doesNotMatch(exploitContent, /not permitted to skip tasks/);
      assert.doesNotMatch(exploitContent, /Mandatory coder-executor/);

      const vulnContent = await readFile(path.join(promptsDir, `vuln-${cls}.txt`), 'utf8');
      assert.match(vulnContent, /First-Guard Short-Circuit/);
      assert.doesNotMatch(vulnContent, /FAILURE TO COMPLETE TODOS = INCOMPLETE ANALYSIS/);
    }

    const capellaReview = await readFile(path.join(promptsDir, 'sast', 'capella', 'review.prompt.hbs'), 'utf8');
    assert.match(capellaReview, /Fail-Fast Disqualification/);
  });
});
