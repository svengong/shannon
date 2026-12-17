// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * Tests for Milestone 3.2: Git Worktree branch manager (`branch-manager.ts`),
 * stage artifact inspection, risk queue aggregation, containment guards, and prompt snapshot archival.
 */

import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { existsSync, statSync } from 'node:fs';
import { mkdir, mkdtemp, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { after, describe, it } from 'node:test';
import { promisify } from 'node:util';

const run = promisify(execFile);

const {
  deleteBranch,
  forkBranch,
  listBranches,
  listFixtureSources,
  listStageArtifacts,
  listStudioWorkspaces,
  promoteDeliverablesToBranch,
  readBranchArtifact,
  readBranchRiskQueue,
  resolveBranchDeliverablesDir,
  writeBranchPromptSnapshot,
} = await import('../apps/worker/dist/services/branch-manager.js');

const roots = [];

after(async () => {
  await Promise.all(roots.map((dir) => rm(dir, { recursive: true, force: true })));
});

async function setupGitWorkspaceFixture() {
  const root = await mkdtemp(path.join(tmpdir(), 'shannon-branch-mgr-'));
  roots.push(root);
  const wsDir = path.join(root, 'workspaces', 'demo-ws');
  const shannonDir = path.join(wsDir, '.shannon');
  const delivDir = path.join(shannonDir, 'deliverables');
  const capellaDir = path.join(shannonDir, 'capella');
  await mkdir(delivDir, { recursive: true });
  await mkdir(capellaDir, { recursive: true });

  await writeFile(
    path.join(shannonDir, 'session.json'),
    JSON.stringify({
      session: {
        id: 'demo-ws',
        webUrl: 'https://demo.local',
        status: 'completed',
        createdAt: '2026-12-07T00:00:00.000Z',
      },
    }),
  );
  await writeFile(path.join(delivDir, 'recon_deliverable.md'), '# Recon main\n');
  await writeFile(
    path.join(delivDir, 'injection_exploitation_queue.json'),
    JSON.stringify({
      vulnerabilities: [
        { ID: 'INJ-01', vulnerability_type: 'SQLi', confidence: 'high', code_locations: [{ file: 'a.go', start_line: 10 }] },
        { ID: 'INJ-02', vulnerability_type: 'CMDi', confidence: 'medium', code_locations: [{ file: 'b.go', start_line: 20 }] },
      ],
    }),
  );
  await writeFile(
    path.join(delivDir, 'injection_exploit_collector.json'),
    JSON.stringify([
      { vulnerability_id: 'INJ-01', status: 'exploited', severity: 'critical', title: 'SQLi in downloads' },
      { vulnerability_id: 'INJ-02', status: 'blocked', severity: 'high', title: 'CMDi blocked' },
    ]),
  );
  await writeFile(path.join(delivDir, 'report.json'), JSON.stringify({ findings: [] }));
  await writeFile(path.join(wsDir, 'Security-Assessment-Report.md'), '# Main Report\n');
  await writeFile(path.join(capellaDir, 'capella.sarif'), JSON.stringify({ version: '2.1.0', runs: [] }));

  await run('git', ['init', '-q'], { cwd: delivDir });
  await run('git', ['config', 'user.email', 'test@example.test'], { cwd: delivDir });
  await run('git', ['config', 'user.name', 'test'], { cwd: delivDir });
  await run('git', ['add', '-A'], { cwd: delivDir });
  await run('git', ['commit', '-qm', 'main baseline'], { cwd: delivDir });

  return { root, workspacesDir: path.join(root, 'workspaces'), wsDir, delivDir };
}

describe('Branch Manager & Non-Destructive Worktrees', () => {
  it('lists workspaces, forks isolated git worktree branches, and deletes cleanly without touching main', async () => {
    const { workspacesDir, wsDir, delivDir } = await setupGitWorkspaceFixture();

    const list = await listStudioWorkspaces(workspacesDir);
    assert.equal(list.length, 1);
    assert.equal(list[0].workspace, 'demo-ws');
    assert.equal(list[0].branch_count, 1);
    assert.equal(list[0].status, 'completed');

    const fork = await forkBranch(wsDir, {
      branchId: 'tune-inj01',
      fromStage: 'L2',
      notes: 'Targeted INJ-01 retry',
    });
    assert.equal(fork.branch_id, 'tune-inj01');
    assert.equal(fork.is_main, false);
    assert.equal(fork.created_from_stage, 'L2');

    const forkDeliv = resolveBranchDeliverablesDir(wsDir, 'tune-inj01');
    assert.notEqual(forkDeliv, delivDir);
    assert.equal(statSync(path.join(forkDeliv, '.git')).isDirectory(), true);

    // Mutate file inside forked branch; verify main stays untouched
    await writeFile(path.join(forkDeliv, 'recon_deliverable.md'), '# Modified in fork\n');
    const mainContent = await readFile(path.join(delivDir, 'recon_deliverable.md'), 'utf8');
    assert.equal(mainContent, '# Recon main\n');

    // Promote standalone quick deliverables into a branch & verify fixture discovery
    const promoSrc = path.join(wsDir, '..', 'quick-promo-src');
    await mkdir(promoSrc, { recursive: true });
    await writeFile(path.join(promoSrc, 'recon_deliverable.md'), '# Promoted quick recon\n');
    await writeFile(
      path.join(promoSrc, 'injection_exploitation_queue.json'),
      JSON.stringify({ vulnerabilities: [{ ID: 'INJ-Q1', vulnerability_type: 'SQLi' }] }),
    );
    const promoted = await promoteDeliverablesToBranch(wsDir, {
      branchId: 'promoted-quick',
      sourceDeliverablesDir: promoSrc,
      fromStage: 'L2',
      notes: 'promoted',
    });
    assert.equal(promoted.branch_id, 'promoted-quick');
    assert.equal(statSync(path.join(promoted.worktree_path, '.git')).isDirectory(), true);

    const fixtures = await listFixtureSources(workspacesDir);
    const mainFix = fixtures.find((f) => f.workspace === 'demo-ws' && f.branch_id === 'main');
    assert.ok(mainFix);
    assert.equal(mainFix.has_capella_sarif, true);
    assert.ok(mainFix.queue_classes.includes('injection'));
    assert.ok(mainFix.collector_classes.includes('injection'));

    const branches = await listBranches(wsDir);
    assert.deepEqual(
      branches.map((b) => b.branch_id).sort(),
      ['main', 'promoted-quick', 'tune-inj01'].sort(),
    );

    await deleteBranch(wsDir, 'promoted-quick');

    await assert.rejects(() => deleteBranch(wsDir, 'main'), /Cannot delete primary/);
    const deleted = await deleteBranch(wsDir, 'tune-inj01');
    assert.equal(deleted, true);
    assert.equal(existsSync(forkDeliv), false);
    assert.equal((await listBranches(wsDir)).length, 1);
  });

  it('inspects stage artifacts, rejects path traversal / escaping symlinks, and merges risk queue statuses', async () => {
    const { root, wsDir } = await setupGitWorkspaceFixture();
    await forkBranch(wsDir, { branchId: 'inspect-test', fromStage: 'L2' });

    const stages = await listStageArtifacts(wsDir, 'inspect-test');
    assert.equal(stages.length, 5);
    assert.equal(stages.find((s) => s.stage === 'L0')?.status, 'completed');
    assert.equal(stages.find((s) => s.stage === 'L2')?.status, 'completed');
    assert.equal(stages.find((s) => s.stage === 'L3')?.status, 'completed');
    assert.equal(stages.find((s) => s.stage === 'L4')?.status, 'completed');

    const safeRead = await readBranchArtifact(wsDir, 'inspect-test', 'deliverables/recon_deliverable.md');
    assert.match(safeRead.content, /# Recon main/);

    await assert.rejects(
      () => readBranchArtifact(wsDir, 'inspect-test', '../session.json'),
      /traversal rejected|outside inspectable/,
    );

    const secretFile = path.join(root, 'outside-secret.txt');
    await writeFile(secretFile, 'TOP_SECRET');
    const forkDeliv = resolveBranchDeliverablesDir(wsDir, 'inspect-test');
    await symlink(secretFile, path.join(forkDeliv, 'escape.txt'));
    await assert.rejects(
      () => readBranchArtifact(wsDir, 'inspect-test', 'deliverables/escape.txt'),
      /escapes branch containment/,
    );

    const queueView = await readBranchRiskQueue(wsDir, 'inspect-test');
    assert.equal(queueView.manifest.total_items, 2);
    assert.equal(queueView.statuses['INJ-01']?.status, 'exploited');
    assert.equal(queueView.statuses['INJ-02']?.status, 'blocked');

    const snapPath = await writeBranchPromptSnapshot(wsDir, 'inspect-test', 'run-001', {
      schema_version: 1,
      captured_at: '2026-12-07T00:10:00.000Z',
      snapshot_sha256: 'abc123',
      override_count: 0,
      overrides: [],
    });
    assert.equal(existsSync(snapPath), true);
  });
});
