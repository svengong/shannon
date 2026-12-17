import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtemp, mkdir, rm, symlink, writeFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { after, describe, it } from 'node:test';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);
const workerRequire = createRequire(new URL('../apps/worker/package.json', import.meta.url));
const { CancelledFailure } = workerRequire('@temporalio/activity');
const { ApplicationFailure } = createRequire(workerRequire.resolve('@temporalio/activity'))('@temporalio/common');

const { repositoryIdentity } = await import('../apps/worker/dist/ai/sast/capella/artifacts.js');
const { createTargetUnreachableCircuitBreakerExtension } = await import('../apps/worker/dist/ai/pi/target-circuit-breaker.js');
const { LaneSlotPool, recommendedMinExploitSlots } = await import('../apps/worker/dist/types/lane-scheduling.js');
const { buildStaticCodemapArtifacts } = await import('../apps/worker/dist/services/codemap/index.js');
const { buildL1SlicePromptSuffix, planL1VulnSlices } = await import('../apps/worker/dist/services/l1-slice-planner.js');
const { isIsolatableGroupExecutionError } = await import('../apps/worker/dist/temporal/activities.js');
const { WorkspaceSupersededError } = await import('../apps/worker/dist/utils/workspace-lock.js');
const { loadCapellaPriorContext } = await import('../apps/worker/dist/services/capella-prior-context.js');
const { createToolOutputSpillStore } = await import('../apps/worker/dist/ai/pi/tool-output-truncation.js');
const {
  createEvidenceRefResolver,
  loadUpstreamExploitIndex,
} = await import('../apps/worker/dist/services/evidence-ref-resolver.js');
const { createExploitCollector } = await import('../apps/worker/dist/collectors/exploit-collector.js');
const { renderExploitDeliverable } = await import('../apps/worker/dist/services/exploit-renderer.js');
const { createFindingCollector } = await import('../apps/worker/dist/collectors/finding-collector.js');
const { attachQueueCodeLocations } = await import('../apps/worker/dist/services/code-location-join.js');
const { renderReport } = await import('../apps/worker/dist/services/report-renderer.js');
const { renderSarif } = await import('../apps/worker/dist/services/sarif-renderer.js');

const NOOP_LOGGER = { info() {}, warn() {}, error() {} };
const cleanupDirs = [];

after(async () => {
  await Promise.all(cleanupDirs.map((dir) => rm(dir, { recursive: true, force: true })));
});

async function makeTempDir(prefix) {
  const dir = await mkdtemp(path.join(tmpdir(), prefix));
  cleanupDirs.push(dir);
  return dir;
}

describe('WS1-WS5 Optimizations & Evidence Copy-by-Reference', () => {
  it('WS1: repositoryIdentity computes deterministic SHA-256 fallback for non-Git repos', async () => {
    const repo = await makeTempDir('shannon-nongit-');
    await mkdir(path.join(repo, 'app', '.shannon'), { recursive: true });
    await mkdir(path.join(repo, 'app', 'node_modules', 'pkg'), { recursive: true });
    await writeFile(path.join(repo, 'app', 'main.py'), 'print("ok")\n');
    await writeFile(path.join(repo, 'app', '.shannon', 'ignored.txt'), 'v1\n');
    await writeFile(path.join(repo, 'app', 'node_modules', 'pkg', 'index.js'), 'v1\n');

    const id1 = await repositoryIdentity(path.join(repo, 'app'));
    assert.match(id1, /^[0-9a-f]{64}$/);

    // Changing ignored directories does not change identity
    await writeFile(path.join(repo, 'app', '.shannon', 'ignored.txt'), 'v2\n');
    await writeFile(path.join(repo, 'app', 'node_modules', 'pkg', 'index.js'), 'v2\n');
    const id2 = await repositoryIdentity(path.join(repo, 'app'));
    assert.equal(id2, id1);

    // Changing actual source changes identity deterministically
    await writeFile(path.join(repo, 'app', 'main.py'), 'print("changed")\n');
    const id3 = await repositoryIdentity(path.join(repo, 'app'));
    assert.notEqual(id3, id1);
    assert.match(id3, /^[0-9a-f]{64}$/);
  });

  it('WS1: target-unreachable circuit breaker resets on HTTP success and trips after 5 consecutive failures', async () => {
    let toolResultHandler;
    const fakePi = {
      on(event, handler) {
        if (event === 'tool_result') toolResultHandler = handler;
      },
    };
    const breaker = createTargetUnreachableCircuitBreakerExtension(5);
    breaker.extension(fakePi);
    assert.ok(typeof toolResultHandler === 'function');

    const failEvent = {
      toolName: 'bash',
      isError: true,
      content: [{ type: 'text', text: 'curl: (7) Failed to connect to host.docker.internal port 8000: Connection refused' }],
    };

    for (let i = 0; i < 4; i += 1) {
      const res = await toolResultHandler(failEvent);
      assert.equal(res, undefined);
      assert.equal(breaker.isTripped(), false);
    }

    // HTTP 200 resets counter
    await toolResultHandler({
      toolName: 'bash',
      isError: false,
      content: [{ type: 'text', text: 'HTTP/1.1 200 OK\n{"status":"ok"}' }],
    });
    assert.equal(breaker.getConsecutiveFailures(), 0);

    for (let i = 0; i < 4; i += 1) {
      assert.equal(await toolResultHandler(failEvent), undefined);
    }
    const trippedRes = await toolResultHandler(failEvent);
    assert.equal(breaker.isTripped(), true);
    assert.ok(trippedRes.content.some((c) => c.type === 'text' && c.text.includes('[TARGET_CIRCUIT_BREAKER]')));
  });

  it('WS2: LaneSlotPool honors priority and recommendedMinExploitSlots prevents large-queue starvation', async () => {
    assert.equal(recommendedMinExploitSlots(4, 4, 10), 2);
    assert.equal(recommendedMinExploitSlots(4, 4, 8), 2);
    assert.equal(recommendedMinExploitSlots(4, 4, 2), 1);
    assert.equal(recommendedMinExploitSlots(2, 2, 10), 1);

    const pool = new LaneSlotPool(4);
    const heldAll = await pool.acquire(4, 4, 1);
    assert.equal(heldAll, 4);

    const order = [];
    const smallWaiter = pool.withSlots(1, 1, async (granted) => {
      order.push(`small:${granted}`);
    }, 1);
    const largeWaiter = pool.withSlots(2, 3, async (granted) => {
      order.push(`large:${granted}`);
    }, 10);

    // Releasing 1 slot cannot satisfy top-priority largeWaiter (minSlots=2), so it waits cleanly.
    pool.release(1);
    await new Promise((r) => setTimeout(r, 10));
    assert.deepEqual(order, []);

    // Releasing 3 more slots wakes largeWaiter first with up to 3 slots, then smallWaiter gets the rest.
    pool.release(3);
    await Promise.all([smallWaiter, largeWaiter]);
    assert.equal(order[0], 'large:3');
    assert.equal(order[1], 'small:1');
  });

  it('WS3 & WS4: L1 slice prompts guide symbol navigation and loadCapellaPriorContext summarizes Capella SAST', async () => {
    const suffix = buildL1SlicePromptSuffix({
      sliceKey: 'mod-1-routes',
      kind: 'module',
      moduleDir: 'api/routes',
      targetFiles: ['api/routes/downloads.go'],
      dependencyHaloFiles: [],
      routes: [],
      sinks: [],
    });
    assert.match(suffix, /get_file_outline/);
    assert.match(suffix, /find_references/);

    const wsRoot = await makeTempDir('shannon-capella-prior-');
    const delivDir = path.join(wsRoot, '.shannon', 'deliverables');
    const capellaDir = path.join(wsRoot, '.shannon', 'capella');
    await mkdir(delivDir, { recursive: true });
    await mkdir(path.join(capellaDir, 'stages'), { recursive: true });

    await writeFile(path.join(capellaDir, 'run.json'), JSON.stringify({ finalState: 'succeeded' }));
    await writeFile(
      path.join(capellaDir, 'stages', 'architecture.json'),
      JSON.stringify({ value: { summary: 'Go API + GORM + React frontend', techStack: ['Go', 'GORM', 'SQLite'] } }),
    );
    await writeFile(
      path.join(capellaDir, 'stages', 'threat-model.json'),
      JSON.stringify({ value: { trustBoundaries: ['Public -> /api/albums'], threats: [{ severity: 'high', title: 'Unauth SQLi' }] } }),
    );
    await writeFile(
      path.join(capellaDir, 'capella.sarif'),
      JSON.stringify({
        runs: [
          {
            results: [
              {
                ruleId: 'sqli/gorm-raw',
                level: 'error',
                message: { text: 'Raw album_id passed into db.Find' },
                locations: [{ physicalLocation: { artifactLocation: { uri: 'api/routes/downloads.go' }, region: { startLine: 25 } } }],
              },
            ],
          },
        ],
      }),
    );

    const prior = await loadCapellaPriorContext(delivDir, { vulnClass: 'injection' });
    assert.ok(prior);
    assert.match(prior, /Prior Static Analysis Context/);
    assert.match(prior, /api\/routes\/downloads\.go:25/);
    assert.match(prior, /Go API \+ GORM/);

    // Failed Capella run should not produce prior context
    await writeFile(path.join(capellaDir, 'run.json'), JSON.stringify({ finalState: 'failed' }));
    assert.equal(await loadCapellaPriorContext(delivDir), undefined);
  });

  it('WS5: copy-by-reference resolves branch/file/line-range & tool spills end-to-end across L3 and L4 (markdown + SARIF)', async () => {
    const root = await makeTempDir('shannon-ws5-e2e-');
    const repoDir = path.join(root, 'repo');
    const delivDir = path.join(root, 'deliv');
    const instanceDir = path.join(root, 'instance');
    await mkdir(path.join(repoDir, 'api', 'routes'), { recursive: true });
    await mkdir(path.join(delivDir), { recursive: true });
    await mkdir(path.join(instanceDir, 'scratchpad'), { recursive: true });

    // Initialize git repo with branch + commit history
    await execFileAsync('git', ['init', '-b', 'main'], { cwd: repoDir });
    await execFileAsync('git', ['config', 'user.email', 'test@example.com'], { cwd: repoDir });
    await execFileAsync('git', ['config', 'user.name', 'Test'], { cwd: repoDir });
    await writeFile(
      path.join(repoDir, 'api', 'routes', 'downloads.go'),
      [
        'package routes',
        'func DownloadAlbum(w http.ResponseWriter, r *http.Request) {',
        '  albumID := mux.Vars(r)["album_id"]',
        '  var album models.Album',
        '  if err := db.Find(&album, albumID).Error; err != nil { return }',
        '}',
      ].join('\n') + '\n',
    );
    await execFileAsync('git', ['add', '.'], { cwd: repoDir });
    await execFileAsync('git', ['commit', '-m', 'init main'], { cwd: repoDir });

    await writeFile(path.join(instanceDir, 'scratchpad', 'poc.py'), 'import requests\nprint(requests.get(url).status_code)\n');
    await writeFile(path.join(root, 'outside.txt'), 'secret-outside\n');
    await symlink(path.join(root, 'outside.txt'), path.join(repoDir, 'escape-link.txt'));

    const spillStore = createToolOutputSpillStore();
    const spill = await spillStore.spill('bash', 'HTTP/1.1 200 OK\nContent-Type: application/zip\nFLAG=leaked-row-1\n');
    const resolver = createEvidenceRefResolver({
      repoPath: repoDir,
      spillStore,
      workspaceDirs: [instanceDir],
    });

    // Security checks: traversal, .git, symlink, leading-dash git ref rejected
    const badPath = await resolver.resolveAll([{ path: '../outside.txt', start_line: 1, end_line: 1 }]);
    assert.equal(badPath.ok, false);
    const badLink = await resolver.resolveAll([{ path: 'escape-link.txt', start_line: 1, end_line: 1 }]);
    assert.equal(badLink.ok, false);
    const badRef = await resolver.resolveAll([{ ref: '--upload-pack=evil', path: 'api/routes/downloads.go', start_line: 1 }]);
    assert.equal(badRef.ok, false);

    // L3 exploit collector resolves branch+file+lines + spill + scratchpad with zero code regurgitation
    const exploitCollector = createExploitCollector({
      vulnClass: 'injection',
      validIds: new Set(['INJ-01']),
      evidenceResolver: resolver,
    });
    const addExploitRes = JSON.parse(
      (
        await exploitCollector.tools[0].execute('c1', {
          status: 'exploited',
          vulnerability_id: 'INJ-01',
          title: 'SQL Injection in DownloadAlbum',
          vulnerable_location: 'api/routes/downloads.go (GET /api/albums/{album_id}/download)',
          overview: 'Unsanitized string album_id reaches GORM db.Find.',
          prerequisites: 'None',
          severity: 'high',
          severity_rationale: 'Unauthenticated database row read demonstrated.',
          impact: 'Arbitrary album row extraction without auth.',
          exploitation_steps: ['Send SQLi payload in album_id path parameter to target download route.'],
          evidence_refs: [
            { ref: 'main', path: 'api/routes/downloads.go', start_line: 3, end_line: 5, label: 'SQLi sink' },
            { source: spill.id, start_line: 1, end_line: 3, label: 'HTTP 200 leaked output' },
            { kind: 'workspace', source: 'scratchpad/poc.py', start_line: 1, end_line: 2, label: 'PoC script', target: 'exploitation_steps' },
          ],
        })
      ).content[0].text,
    );
    assert.equal(addExploitRes.status, 'success', JSON.stringify(addExploitRes));
    const exploitEntries = exploitCollector.getAll();
    assert.equal(exploitEntries.length, 1);
    assert.equal(exploitEntries[0].resolved_evidence_refs.length, 3);
    assert.equal(exploitEntries[0].resolved_evidence_refs[0].branch, 'main');
    assert.equal(exploitEntries[0].resolved_evidence_refs[0].start_line, 3);
    assert.equal(exploitEntries[0].resolved_evidence_refs[0].end_line, 5);
    assert.match(exploitEntries[0].proof_of_impact, /db\.Find\(&album, albumID\)/);
    assert.match(exploitEntries[0].proof_of_impact, /FLAG=leaked-row-1/);
    assert.equal(exploitEntries[0].code_locations[0].workspace_relative_file_path, 'api/routes/downloads.go');
    assert.equal(exploitEntries[0].code_locations[0].line_number, 3);

    const exploitMd = renderExploitDeliverable('injection', exploitEntries, new Map([['INJ-01', 'SQLi']]));
    assert.match(exploitMd, /\*\*Evidence References:\*\*/);
    assert.match(exploitMd, /main@[0-9a-f]+ api\/routes\/downloads\.go:L3-L5/);

    // Commit queue & exploit collector in deliverables git repo so L4 hydrates verbatim from upstream
    await execFileAsync('git', ['init', '-b', 'main'], { cwd: delivDir });
    await execFileAsync('git', ['config', 'user.email', 'test@example.com'], { cwd: delivDir });
    await execFileAsync('git', ['config', 'user.name', 'Test'], { cwd: delivDir });
    await writeFile(path.join(delivDir, 'injection_exploit_collector.json'), JSON.stringify(exploitEntries, null, 2));
    await writeFile(
      path.join(delivDir, 'injection_exploitation_queue.json'),
      JSON.stringify({
        vulnerabilities: [
          {
            ID: 'INJ-01',
            code_locations: [{ file: 'api/routes/downloads.go', start_line: 3, role: 'source', symbol: 'DownloadAlbum' }],
          },
        ],
      }),
    );
    await execFileAsync('git', ['add', '.'], { cwd: delivDir });
    await execFileAsync('git', ['commit', '-m', 'commit upstream evidence'], { cwd: delivDir });

    const upstreamIndex = await loadUpstreamExploitIndex(delivDir, ['injection']);
    const findingCollector = createFindingCollector(true, {
      upstreamEvidenceIndex: upstreamIndex,
      evidenceResolver: resolver,
    });

    // Report LLM omits exploitation_steps, proof_of_impact, prerequisites, vulnerable_location!
    const addFindingRes = JSON.parse(
      (
        await findingCollector.tools[0].execute('r1', {
          finding_id: 'INJ-01',
          category: 'Injection',
          severity: 'high',
          owasp_category: 'A05:2025 — Injection',
          auth_state: 'Unauthenticated',
          title: 'SQL Injection in Album Download Handler',
          overview: 'Route parameter album_id flows unsanitized into GORM db.Find in DownloadAlbum.',
          impact: 'Unauthenticated attackers can execute arbitrary SQL expressions against the album table.',
          remediation: 'Parse album_id as an integer and use db.Where("id = ?", id).First(&album).',
          inherit_evidence: true,
        })
      ).content[0].text,
    );
    assert.equal(addFindingRes.status, 'success', JSON.stringify(addFindingRes));

    const joined = await attachQueueCodeLocations(findingCollector.getAll(), delivDir, NOOP_LOGGER, ['injection']);
    assert.equal(joined.length, 1);
    assert.ok(joined[0].code_locations.some((l) => l.role === 'source' && l.file === 'api/routes/downloads.go'));
    assert.ok(joined[0].code_locations.some((l) => l.role === 'sink' && l.file === 'api/routes/downloads.go' && l.end_line === 5));

    const reportData = {
      report_meta: {
        target: 'http://localhost:4800',
        assessment_date: '2026-12-14',
        scope: 'injection',
        executive_summary: 'One confirmed SQL injection.',
        exploit: true,
      },
      findings: joined,
    };
    const reportMd = renderReport(reportData);
    assert.match(reportMd, /\*\*Evidence References:\*\*/);
    assert.match(reportMd, /main@[0-9a-f]+ api\/routes\/downloads\.go:L3-L5/);
    assert.match(reportMd, /FLAG=leaked-row-1/);

    const sarif = JSON.parse(renderSarif(reportData, { workspaceName: 'test-ws' }));
    const res0 = sarif.runs[0].results[0];
    assert.equal(res0.locations[0].physicalLocation.artifactLocation.uri, 'api/routes/downloads.go');
    assert.equal(res0.locations[0].physicalLocation.region.startLine, 3);
    assert.equal(res0.locations[0].physicalLocation.region.endLine, 5);
    assert.equal(res0.properties.evidenceRefs.length, 3);
    assert.equal(res0.properties.evidenceRefs[0].branch, 'main');
    assert.equal(res0.properties.evidenceRefs[0].startLine, 3);

    await spillStore.dispose();
  });

  it('Root Cause B: isIsolatableGroupExecutionError isolates AgentExecutionError while failing fast on fatal infra errors', () => {
    assert.equal(
      isIsolatableGroupExecutionError(
        ApplicationFailure.nonRetryable('Agent aborted', 'AgentExecutionError', [{ agentName: 'miscellaneous-exploit' }]),
      ),
      true,
    );
    assert.equal(
      isIsolatableGroupExecutionError(ApplicationFailure.create({ message: 'Transient', type: 'AgentExecutionError' })),
      true,
    );
    assert.equal(
      isIsolatableGroupExecutionError(ApplicationFailure.nonRetryable('Bad key', 'AuthenticationError')),
      false,
    );
    assert.equal(
      isIsolatableGroupExecutionError(ApplicationFailure.nonRetryable('Bad cfg', 'ConfigurationError')),
      false,
    );
    assert.equal(isIsolatableGroupExecutionError(new CancelledFailure('cancelled')), false);
    assert.equal(isIsolatableGroupExecutionError(new WorkspaceSupersededError('superseded')), false);
  });

  it('Root Cause D: planL1VulnSlices retains client login/session helpers and scanner handlers via broadened boundary regex', async () => {
    const root = await makeTempDir('shannon-l1-boundary-');
    const repo = path.join(root, 'repo');
    const codemapDir = path.join(root, 'codemap');
    await mkdir(path.join(repo, 'ui', 'src', 'helpers'), { recursive: true });
    await mkdir(path.join(repo, 'api', 'scanner'), { recursive: true });
    await mkdir(path.join(repo, 'api', 'misc'), { recursive: true });

    await writeFile(
      path.join(repo, 'ui', 'src', 'helpers', 'loginUtilities.tsx'),
      'export function storeAuthCookie(t: string) { document.cookie = "auth-token=" + t; }\n',
    );
    await writeFile(
      path.join(repo, 'api', 'scanner', 'scanner_album.go'),
      'package scanner\nfunc userAddRootPath(dir string) string { return dir }\n',
    );
    // Create >=30 files so repository is classified above tiny tier
    for (let i = 0; i < 30; i += 1) {
      await writeFile(path.join(repo, 'api', 'misc', `helper_${i}.go`), `package misc\nfunc Helper${i}() int { return ${i} }\n`);
    }

    const prevSemgrep = process.env.SHANNON_DISABLE_SEMGREP;
    process.env.SHANNON_DISABLE_SEMGREP = '1';
    try {
      await buildStaticCodemapArtifacts({
        repoPath: repo,
        outputDir: codemapDir,
        codePathAvoids: [],
      });
    } finally {
      if (prevSemgrep === undefined) delete process.env.SHANNON_DISABLE_SEMGREP;
      else process.env.SHANNON_DISABLE_SEMGREP = prevSemgrep;
    }

    const authPlan = await planL1VulnSlices({ codemapDir, vulnClass: 'auth' });
    assert.equal(authPlan.mode, 'sliced');
    const authFiles = new Set(authPlan.slices.flatMap((s) => s.targetFiles));
    assert.equal(authFiles.has('ui/src/helpers/loginUtilities.tsx'), true);
    assert.equal(authFiles.has('api/scanner/scanner_album.go'), true);

    const authzPlan = await planL1VulnSlices({ codemapDir, vulnClass: 'authz' });
    const authzFiles = new Set(authzPlan.slices.flatMap((s) => s.targetFiles));
    assert.equal(authzFiles.has('api/scanner/scanner_album.go'), true);
    assert.match(buildL1SlicePromptSuffix(authPlan.slices[0]), /<coverage_invariants>/);
  });
});
