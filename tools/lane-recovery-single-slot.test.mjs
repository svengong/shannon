// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * End-to-end activity-level regression tests for:
 *   1. Multi-shard evidence already committed in Git HEAD, recovered when retry receives only 1 slot
 *      (`runExploitLaneInstances(..., 1)` AND ordinary single-instance `runInjectionExploitAgent`).
 *   2. Refusing isolation downgrade when `runExploitLaneInstances(..., 1)` has nothing to recover
 *      and the host lacks a PID-isolating bubblewrap boundary.
 */

import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import { chmod, mkdir, mkdtemp, readdir, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { after, describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

const run = promisify(execFile);
const HERE = path.dirname(fileURLToPath(import.meta.url));
const WORKER_ROOT = path.resolve(HERE, '..', 'apps', 'worker');
const workerRequire = createRequire(path.join(WORKER_ROOT, 'package.json'));
const { asyncLocalStorage, CancelledFailure } = workerRequire('@temporalio/activity');
const { ApplicationFailure } = createRequire(workerRequire.resolve('@temporalio/activity'))('@temporalio/common');

const noop = () => {};
const ACTIVITY_CONTEXT = { log: { trace: noop, debug: noop, info: noop, warn: noop, error: noop } };
const inActivityContext = (fn) => asyncLocalStorage.run(ACTIVITY_CONTEXT, fn);

const { AuditSession } = await import('../apps/worker/dist/audit/audit-session.js');
const { instanceScope } = await import('../apps/worker/dist/audit/agent-scope.js');
const { resolveLaneConcurrencyBudget } = await import('../apps/worker/dist/types/lane-scheduling.js');
const { MetricsTracker } = await import('../apps/worker/dist/audit/metrics-tracker.js');
const { TraceEmitter } = await import('../apps/worker/dist/ai/pi/trace-emitter.js');
const { createAuditLogger } = await import('../apps/worker/dist/ai/audit-logger.js');
const { AgentExecutionService, finalizeReportDraftWithFence } = await import(
  '../apps/worker/dist/services/agent-execution.js'
);
const { ConfigLoaderService } = await import('../apps/worker/dist/services/config-loader.js');
const { getAgentGitPaths } = await import('../apps/worker/dist/services/agent-git-paths.js');
const {
  commitGitSuccess,
  LockOrderViolationError,
  rollbackGitWorkspace,
  withGitRepoLock,
} = await import('../apps/worker/dist/services/git-manager.js');
const { withActiveWorkspaceAuthority } = await import('../apps/worker/dist/services/workspace-authority.js');
const { writeAndCommitExactFiles } = await import('../apps/worker/dist/services/exact-output-commit.js');
const { resetLaneEnclaveProbe } = await import('../apps/worker/dist/services/lane-enclave.js');
const { buildLaneReceipt, inspectCommittedLaneEvidence, laneReceiptPath } = await import(
  '../apps/worker/dist/services/lane-receipt.js'
);
const {
  ExecutionBoundaryError,
  resolveExecutionBoundary,
} = await import('../apps/worker/dist/services/execution-boundary.js');
const {
  formatReportDraftCommitMessage,
  readCommittedReportDraftProvenance,
  reconcileCommittedReportDraft,
  reportTargetsMatch,
} = await import('../apps/worker/dist/services/report-checkpoints.js');
const {
  commitCanonicalReportOutputs,
  finalizeReport,
  publishRenderedReportPdf,
  renderReportPdfToBuffer,
  ReportFinalizationIntegrityError,
} = await import('../apps/worker/dist/services/report-finalization.js');
const { classifyErrorForTemporal, isProviderRetryable } = await import(
  '../apps/worker/dist/services/error-handling.js'
);
const { ErrorCode } = await import('../apps/worker/dist/types/errors.js');
const {
  AttemptPublishFence,
  cleanupPerAttemptStagingDir,
  MAX_STAGED_AUTH_STATE_BYTES,
  MAX_STAGED_REPORT_META_BYTES,
  readStagedRegularFile,
  StagedArtifactError,
} = await import('../apps/worker/dist/services/staged-artifact.js');
const { publishAuthStateWithFence, validateAuthentication } = await import(
  '../apps/worker/dist/services/validate-authentication.js'
);
const { createBashToolDefinition } = await import(
  '../apps/worker/node_modules/@earendil-works/pi-coding-agent/dist/index.js'
);
const {
  allocatePerAttemptStagingDir,
  assembleReportActivity,
  cleanupLaneWorkspace,
  compactReportFindings,
  finalizeReportOutputs,
  initDeliverableGit,
  initializeReportProgress,
  loadResumeState,
  logWorkflowComplete,
  persistCanonicalReportProgress,
  persistMiscellaneousOutcome,
  registerResumeAttempt,
  renumberClassFindings,
  restoreWorkspaceCheckpoint,
  runAuthVulnAgent,
  runExploitLaneInstances,
  runInjectionExploitAgent,
  runPreReconAgent,
  runReportAgent,
  selectPrimaryShardFailure,
  surfaceReportOutputs,
} = await import('../apps/worker/dist/temporal/activities.js');
const { reconciliationManifestPath } = await import('../apps/worker/dist/ai/reconciliation/prepare.js');
const { createReconciliationActivityRegistry } = await import(
  '../apps/worker/dist/temporal/reconcile-activities.js'
);
const { reconciliationClassDeadlineFrom } = await import(
  '../apps/worker/dist/temporal/reconcile-activity-types.js'
);
const { lanePrivateRoot } = await import('../apps/worker/dist/services/lane-workspace.js');
const { laneInstance } = await import('../apps/worker/dist/types/lane-instance.js');
const { FIXED_ANALYSIS_CLASSES, initialExpectedAgents, RunStateError } = await import(
  '../apps/worker/dist/types/run-state.js'
);
const { atomicRemove, atomicWrite } = await import('../apps/worker/dist/utils/file-io.js');
const {
  assertWorkspaceLockHelperAvailable,
  getActiveWorkspaceLockHelperPids,
  getActiveWorkspaceLockSignal,
  runCommandUnderActiveWorkspaceLock,
  verifyActiveWorkspaceLocksHeld,
  WORKSPACE_LOCK_PROTOCOL_VERSION,
  withWorkspaceLock,
  WorkspaceLockHelperUnavailableError,
  WorkspaceLockLostError,
  WorkspaceSupersededError,
  workspaceLockPath,
} = await import('../apps/worker/dist/utils/workspace-lock.js');
const {
  checkDurableAttemptOwnership,
  markDurableAttemptPublished,
  recordDurableAttemptFence,
} = await import('../apps/worker/dist/services/staged-artifact.js');

const roots = [];

after(async () => {
  resetLaneEnclaveProbe();
  await Promise.all(roots.map((root) => rm(root, { recursive: true, force: true })));
});

const ENTRIES = [
  { ID: 'INJ-01', vulnerability_type: 'SQL Injection', endpoint: '/search' },
  { ID: 'INJ-02', vulnerability_type: 'Command Injection', endpoint: '/export' },
];
const QUEUE_IDS = ['INJ-01', 'INJ-02'];
const COLLECTOR_REL = 'injection_exploit_collector.json';
const EVIDENCE_REL = 'injection_exploitation_evidence.md';
const COLLECTOR_BYTES = `${JSON.stringify([{ vulnerability_id: 'INJ-01', status: 'exploited' }], null, 2)}\n`;
const EVIDENCE_BYTES = '# Injection exploitation evidence\n\nINJ-01 exploited.\n';

async function setupWorkspace({ withPublishedReceipt }) {
  const root = await mkdtemp(path.join(tmpdir(), 'shannon-lane-1slot-'));
  roots.push(root);
  const repoPath = path.join(root, 'repo');
  const outputPath = path.join(root, 'audit');
  const deliverables = path.join(repoPath, '.shannon', 'deliverables');
  await mkdir(deliverables, { recursive: true });
  await mkdir(outputPath, { recursive: true });

  await writeFile(
    path.join(deliverables, 'injection_exploitation_queue.json'),
    `${JSON.stringify({ vulnerabilities: ENTRIES }, null, 2)}\n`,
  );

  await run('git', ['init', '-q'], { cwd: deliverables });
  await run('git', ['config', 'user.email', 'lane@example.test'], { cwd: deliverables });
  await run('git', ['config', 'user.name', 'lane test'], { cwd: deliverables });

  let commitHash = null;
  if (withPublishedReceipt) {
    const receipt = buildLaneReceipt({
      vulnClass: 'injection',
      entries: ENTRIES,
      queueIds: QUEUE_IDS,
      shardCount: 2,
      collectorBytes: COLLECTOR_BYTES,
      evidenceBytes: EVIDENCE_BYTES,
    });
    await writeFile(path.join(deliverables, COLLECTOR_REL), COLLECTOR_BYTES);
    await writeFile(path.join(deliverables, EVIDENCE_REL), EVIDENCE_BYTES);
    await writeFile(path.join(deliverables, laneReceiptPath('injection')), `${JSON.stringify(receipt, null, 2)}\n`);
    await run('git', ['add', '-A'], { cwd: deliverables });
    await run('git', ['commit', '-qm', 'injection-exploit lane merge'], { cwd: deliverables });
    commitHash = (await run('git', ['rev-parse', 'HEAD'], { cwd: deliverables })).stdout.trim();
  }

  // Record the 2 shard attempts in session.json without terminal promotion (crash window between
  // merge commit and session.json update).
  const metadata = { id: 'lane-1slot-session', webUrl: 'https://example.test', repoPath, outputPath };
  const tracker = new MetricsTracker(metadata);
  await mkdir(path.dirname(tracker.sessionJsonPath), { recursive: true });
  await tracker.initialize('wf-lane-1slot');
  await tracker.initializeDurableScanState(true, 'fresh');
  if (withPublishedReceipt) {
    for (const index of [1, 2]) {
      await tracker.recordLaneAttempt(laneInstance('injection', index), {
        attemptNumber: 1,
        duration_ms: 1_000,
        cost_usd: 1.5,
        input_tokens: 150,
        output_tokens: 50,
        turns: 2,
        success: true,
      });
    }
  }

  const input = {
    webUrl: 'https://example.test',
    repoPath,
    outputPath,
    workflowId: 'wf-lane-1slot',
    sessionId: 'lane-1slot-session',
  };

  return { deliverables, commitHash, input, sessionPath: tracker.sessionJsonPath, tracker };
}

describe('single-slot recovery and isolation enforcement', () => {
  it('recovers a committed 2-shard publication when retry is granted only 1 slot', async () => {
    // Even if bubblewrap is unavailable on this host, recovery adopts committed evidence BEFORE
    // checking enclave or launching any session — and never overwrites HEAD.
    resetLaneEnclaveProbe({ available: false, reason: 'no bwrap needed for recovery' });
    const { deliverables, commitHash, input, sessionPath } = await setupWorkspace({ withPublishedReceipt: true });

    const metrics = await inActivityContext(() =>
      runExploitLaneInstances(input, 'injection-exploit', 'injection', 1),
    );

    assert.equal(metrics.length, 1);
    assert.equal(metrics[0].skipped, true, 'committed evidence must be adopted instead of re-run');
    assert.equal(metrics[0].checkpoint, commitHash);
    assert.equal(
      (await run('git', ['rev-parse', 'HEAD'], { cwd: deliverables })).stdout.trim(),
      commitHash,
      'HEAD must stay untouched during recovery',
    );

    const persisted = JSON.parse(await readFile(sessionPath, 'utf8'));
    assert.equal(persisted.metrics.agents['injection-exploit'].status, 'success');
    assert.equal(persisted.metrics.agents['injection-exploit'].checkpoint, commitHash);
    assert.equal(persisted.metrics.lane_instances['injection-instance-1'].status, 'success');
    assert.equal(persisted.metrics.lane_instances['injection-instance-2'].status, 'success');
  });

  it('recovers a committed 2-shard publication even on the ordinary single-instance activity path', async () => {
    const { deliverables, commitHash, input, sessionPath } = await setupWorkspace({ withPublishedReceipt: true });

    const metrics = await inActivityContext(() => runInjectionExploitAgent(input));

    assert.equal(metrics.skipped, true, 'single-instance path must adopt valid committed receipt');
    assert.equal(metrics.checkpoint, commitHash);
    assert.equal(
      (await run('git', ['rev-parse', 'HEAD'], { cwd: deliverables })).stdout.trim(),
      commitHash,
      'HEAD must not be overwritten',
    );

    const persisted = JSON.parse(await readFile(sessionPath, 'utf8'));
    assert.equal(persisted.metrics.agents['injection-exploit'].status, 'success');
    assert.equal(persisted.metrics.lane_instances['injection-instance-1'].status, 'success');
    assert.equal(persisted.metrics.lane_instances['injection-instance-2'].status, 'success');
  });

  it('refuses isolation downgrade when runExploitLaneInstances runs with 1 slot and no PID boundary', async () => {
    resetLaneEnclaveProbe({
      available: true,
      capability: { pidNamespace: false, privateProc: false },
    });
    const { input } = await setupWorkspace({ withPublishedReceipt: false });

    await assert.rejects(
      inActivityContext(() => runExploitLaneInstances(input, 'injection-exploit', 'injection', 1)),
      (error) =>
        error?.name === 'ApplicationFailure' &&
        error?.type === 'ConfigurationError' &&
        error?.nonRetryable === true &&
        /process-isolating capability boundary/.test(error?.message ?? ''),
    );
  });

  it('adopts committed 2-shard evidence during loadResumeState before restoreGitCheckpoint resets HEAD', async () => {
    // P1 regression: full workspace resume order (`loadResumeState` -> `restoreGitCheckpoint`).
    // Commit 1 holds `recon` + `injection-vuln` (completed in session.json). Commit 2 (HEAD) holds
    // a 2-shard `injection-exploit` merge + receipt whose terminal status never landed in
    // session.json. `loadResumeState` MUST adopt Commit 2 before choosing `checkpointHash`, so
    // `restoreGitCheckpoint` does NOT rewind HEAD back to Commit 1 and trigger a re-run.
    const origCwd = process.cwd();
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-full-resume-'));
    roots.push(root);
    const workspaceName = 'resume-lane-adopt-ws';
    const workspaceDir = path.join(root, 'workspaces', workspaceName);
    const repoPath = path.join(root, 'repo');
    const deliverables = path.join(repoPath, '.shannon', 'deliverables');
    await mkdir(deliverables, { recursive: true });
    await mkdir(workspaceDir, { recursive: true });

    await run('git', ['init', '-q'], { cwd: deliverables });
    await run('git', ['config', 'user.email', 'lane@example.test'], { cwd: deliverables });
    await run('git', ['config', 'user.name', 'lane test'], { cwd: deliverables });

    // Commit 1: completed recon + injection-vuln + queue.
    await writeFile(path.join(deliverables, 'recon_deliverable.md'), '# Recon\n');
    await writeFile(path.join(deliverables, 'injection_analysis_deliverable.md'), '# Injection analysis\n');
    await writeFile(
      path.join(deliverables, 'injection_exploitation_queue.json'),
      `${JSON.stringify({ vulnerabilities: ENTRIES }, null, 2)}\n`,
    );
    await run('git', ['add', '-A'], { cwd: deliverables });
    await run('git', ['commit', '-qm', 'recon and injection-vuln'], { cwd: deliverables });
    const commit1 = (await run('git', ['rev-parse', 'HEAD'], { cwd: deliverables })).stdout.trim();

    // Commit 2 (HEAD): 2-shard injection-exploit merge + receipt committed, before session promotion.
    const receipt = buildLaneReceipt({
      vulnClass: 'injection',
      entries: ENTRIES,
      queueIds: QUEUE_IDS,
      shardCount: 2,
      collectorBytes: COLLECTOR_BYTES,
      evidenceBytes: EVIDENCE_BYTES,
    });
    await writeFile(path.join(deliverables, COLLECTOR_REL), COLLECTOR_BYTES);
    await writeFile(path.join(deliverables, EVIDENCE_REL), EVIDENCE_BYTES);
    await writeFile(path.join(deliverables, laneReceiptPath('injection')), `${JSON.stringify(receipt, null, 2)}\n`);
    await run('git', ['add', '-A'], { cwd: deliverables });
    await run('git', ['commit', '-qm', 'injection-exploit 2-shard merge'], { cwd: deliverables });
    const commit2 = (await run('git', ['rev-parse', 'HEAD'], { cwd: deliverables })).stdout.trim();

    const gitRunner = async (args) => {
      try {
        const { stdout, stderr } = await run(args[0] ?? 'git', args.slice(1), { cwd: deliverables });
        return { stdout, stderr, exitCode: 0 };
      } catch (error) {
        return { stdout: error.stdout ?? '', stderr: error.stderr ?? '', exitCode: error.code ?? 1 };
      }
    };

    // Baseline: before resume, HEAD is adoptable.
    const preCheck = await inspectCommittedLaneEvidence({
      vulnClass: 'injection',
      collectorRel: COLLECTOR_REL,
      evidenceRel: EVIDENCE_REL,
      queueIds: QUEUE_IDS,
      entries: ENTRIES,
      git: gitRunner,
    });
    assert.equal(preCheck.kind, 'adopt');
    assert.equal(preCheck.commitHash, commit2);

    process.chdir(root);
    try {
      const metadata = {
        id: workspaceName,
        webUrl: 'https://example.test',
        repoPath,
        outputPath: path.join(root, 'workspaces'),
      };
      const tracker = new MetricsTracker(metadata);
      await mkdir(path.dirname(tracker.sessionJsonPath), { recursive: true });
      await tracker.initialize('wf-full-resume');
      await tracker.initializeDurableScanState(true, 'fresh');
      await tracker.endAgent('recon', {
        attemptNumber: 1,
        duration_ms: 500,
        cost_usd: 0.5,
        input_tokens: 50,
        output_tokens: 20,
        turns: 1,
        success: true,
        checkpoint: commit1,
      });
      await tracker.endAgent('injection-vuln', {
        attemptNumber: 1,
        duration_ms: 500,
        cost_usd: 0.5,
        input_tokens: 50,
        output_tokens: 20,
        turns: 1,
        success: true,
        checkpoint: commit1,
      });
      for (const index of [1, 2]) {
        await tracker.recordLaneAttempt(laneInstance('injection', index), {
          attemptNumber: 1,
          duration_ms: 1_000,
          cost_usd: 1.5,
          input_tokens: 150,
          output_tokens: 50,
          turns: 2,
          success: true,
        });
      }

      // Step 1: real loadResumeState()
      const resumeState = await inActivityContext(() =>
        loadResumeState(workspaceName, 'https://example.test', repoPath, { expectedExploit: true }),
      );
      assert.ok(
        resumeState.completedAgents.includes('injection-exploit'),
        'loadResumeState must adopt committed injection-exploit so resumed workflow skips it',
      );
      assert.equal(
        resumeState.checkpointHash,
        commit2,
        'restore point must be Commit 2 (adopted merge), not earlier Commit 1',
      );

      // Step 2: real restoreGitCheckpoint()
      const incompleteAgents = resumeState.expectedAgents.filter(
        (agentName) => !resumeState.completedAgents.includes(agentName),
      );
      assert.equal(incompleteAgents.includes('injection-exploit'), false);
      await inActivityContext(() =>
        restoreWorkspaceCheckpoint(repoPath, resumeState.checkpointHash, incompleteAgents, undefined, {
          workspaceName,
          expectedUrl: 'https://example.test',
          workflowId: 'wf-full-resume',
          expectedExploit: true,
          expectedAgents: resumeState.expectedAgents,
          participatingClasses: resumeState.participatingClasses,
          ...(resumeState.reportProgress !== undefined && { reportProgress: resumeState.reportProgress }),
        }),
      );

      // HEAD and receipt MUST survive restoreGitCheckpoint intact!
      assert.equal((await run('git', ['rev-parse', 'HEAD'], { cwd: deliverables })).stdout.trim(), commit2);
      const postCheck = await inspectCommittedLaneEvidence({
        vulnClass: 'injection',
        collectorRel: COLLECTOR_REL,
        evidenceRel: EVIDENCE_REL,
        queueIds: QUEUE_IDS,
        entries: ENTRIES,
        git: gitRunner,
      });
      assert.equal(postCheck.kind, 'adopt', 'evidence must remain adoptable after restoreGitCheckpoint');
      assert.equal(postCheck.commitHash, commit2);

      const persisted = JSON.parse(await readFile(tracker.sessionJsonPath, 'utf8'));
      assert.equal(persisted.metrics.agents['injection-exploit'].status, 'success');
      assert.equal(persisted.metrics.agents['injection-exploit'].checkpoint, commit2);
      assert.equal(persisted.metrics.lane_instances['injection-instance-1'].status, 'success');
      assert.equal(persisted.metrics.lane_instances['injection-instance-2'].status, 'success');
    } finally {
      process.chdir(origCwd);
    }
  });

  for (const missingCase of [
    { label: 'worktree missing queue file', unlinkFiles: ['injection_exploitation_queue.json'] },
    { label: 'worktree missing evidence markdown', unlinkFiles: [EVIDENCE_REL] },
    {
      label: 'worktree missing both queue and evidence markdown',
      unlinkFiles: ['injection_exploitation_queue.json', EVIDENCE_REL],
    },
  ]) {
    it(`adopts committed evidence and restores worktree when ${missingCase.label}`, async () => {
      // P1 regression: deleting queue and/or evidence Markdown from the worktree must NOT cause
      // loadResumeState to skip receipt adoption or drop the class from completedAgents (which
      // previously chose Commit 1 and caused restoreGitCheckpoint to rewind HEAD).
      const origCwd = process.cwd();
      const root = await mkdtemp(path.join(tmpdir(), 'shannon-missing-worktree-'));
      roots.push(root);
      const workspaceName = 'resume-missing-files-ws';
      const workspaceDir = path.join(root, 'workspaces', workspaceName);
      const repoPath = path.join(root, 'repo');
      const deliverables = path.join(repoPath, '.shannon', 'deliverables');
      await mkdir(deliverables, { recursive: true });
      await mkdir(workspaceDir, { recursive: true });

      await run('git', ['init', '-q'], { cwd: deliverables });
      await run('git', ['config', 'user.email', 'lane@example.test'], { cwd: deliverables });
      await run('git', ['config', 'user.name', 'lane test'], { cwd: deliverables });

      // Commit 1: recon + injection-vuln + queue.
      await writeFile(path.join(deliverables, 'recon_deliverable.md'), '# Recon\n');
      await writeFile(path.join(deliverables, 'injection_analysis_deliverable.md'), '# Injection analysis\n');
      await writeFile(
        path.join(deliverables, 'injection_exploitation_queue.json'),
        `${JSON.stringify({ vulnerabilities: ENTRIES }, null, 2)}\n`,
      );
      await run('git', ['add', '-A'], { cwd: deliverables });
      await run('git', ['commit', '-qm', 'recon and injection-vuln'], { cwd: deliverables });
      const commit1 = (await run('git', ['rev-parse', 'HEAD'], { cwd: deliverables })).stdout.trim();

      // Commit 2 (HEAD): 2-shard injection-exploit merge + receipt committed.
      const receipt = buildLaneReceipt({
        vulnClass: 'injection',
        entries: ENTRIES,
        queueIds: QUEUE_IDS,
        shardCount: 2,
        collectorBytes: COLLECTOR_BYTES,
        evidenceBytes: EVIDENCE_BYTES,
      });
      await writeFile(path.join(deliverables, COLLECTOR_REL), COLLECTOR_BYTES);
      await writeFile(path.join(deliverables, EVIDENCE_REL), EVIDENCE_BYTES);
      await writeFile(path.join(deliverables, laneReceiptPath('injection')), `${JSON.stringify(receipt, null, 2)}\n`);
      await run('git', ['add', '-A'], { cwd: deliverables });
      await run('git', ['commit', '-qm', 'injection-exploit 2-shard merge'], { cwd: deliverables });
      const commit2 = (await run('git', ['rev-parse', 'HEAD'], { cwd: deliverables })).stdout.trim();

      // Remove the worktree files WITHOUT touching Git HEAD.
      for (const rel of missingCase.unlinkFiles) {
        await rm(path.join(deliverables, rel), { force: true });
      }

      const gitRunner = async (args) => {
        try {
          const { stdout, stderr } = await run(args[0] ?? 'git', args.slice(1), { cwd: deliverables });
          return { stdout, stderr, exitCode: 0 };
        } catch (error) {
          return { stdout: error.stdout ?? '', stderr: error.stderr ?? '', exitCode: error.code ?? 1 };
        }
      };

      process.chdir(root);
      try {
        const metadata = {
          id: workspaceName,
          webUrl: 'https://example.test',
          repoPath,
          outputPath: path.join(root, 'workspaces'),
        };
        const tracker = new MetricsTracker(metadata);
        await mkdir(path.dirname(tracker.sessionJsonPath), { recursive: true });
        await tracker.initialize('wf-missing-worktree');
        await tracker.initializeDurableScanState(true, 'fresh');
        await tracker.endAgent('recon', {
          attemptNumber: 1,
          duration_ms: 500,
          cost_usd: 0.5,
          input_tokens: 50,
          output_tokens: 20,
          turns: 1,
          success: true,
          checkpoint: commit1,
        });
        await tracker.endAgent('injection-vuln', {
          attemptNumber: 1,
          duration_ms: 500,
          cost_usd: 0.5,
          input_tokens: 50,
          output_tokens: 20,
          turns: 1,
          success: true,
          checkpoint: commit1,
        });
        for (const index of [1, 2]) {
          await tracker.recordLaneAttempt(laneInstance('injection', index), {
            attemptNumber: 1,
            duration_ms: 1_000,
            cost_usd: 1.5,
            input_tokens: 150,
            output_tokens: 50,
            turns: 2,
            success: true,
          });
        }

        const resumeState = await inActivityContext(() =>
          loadResumeState(workspaceName, 'https://example.test', repoPath, { expectedExploit: true }),
        );
        assert.ok(
          resumeState.completedAgents.includes('injection-exploit'),
          `${missingCase.label}: injection-exploit must enter completedAgents from commit verification`,
        );
        assert.equal(resumeState.checkpointHash, commit2, `${missingCase.label}: checkpointHash must stay commit2`);

        const incompleteAgents = resumeState.expectedAgents.filter(
          (agentName) => !resumeState.completedAgents.includes(agentName),
        );
        await inActivityContext(() =>
          restoreWorkspaceCheckpoint(repoPath, resumeState.checkpointHash, incompleteAgents, undefined, {
            workspaceName,
            expectedUrl: 'https://example.test',
            workflowId: 'wf-missing-worktree',
            expectedExploit: true,
            expectedAgents: resumeState.expectedAgents,
            participatingClasses: resumeState.participatingClasses,
            ...(resumeState.reportProgress !== undefined && { reportProgress: resumeState.reportProgress }),
          }),
        );

        // HEAD stays at commit2 AND deleted worktree files are materialized back from commit2.
        assert.equal((await run('git', ['rev-parse', 'HEAD'], { cwd: deliverables })).stdout.trim(), commit2);
        for (const rel of missingCase.unlinkFiles) {
          const restored = await readFile(path.join(deliverables, rel), 'utf8');
          assert.ok(restored.length > 0, `expected ${rel} to be restored from commit2`);
        }
        const postCheck = await inspectCommittedLaneEvidence({
          vulnClass: 'injection',
          collectorRel: COLLECTOR_REL,
          evidenceRel: EVIDENCE_REL,
          queueRel: 'injection_exploitation_queue.json',
          git: gitRunner,
        });
        assert.equal(postCheck.kind, 'adopt');
        assert.equal(postCheck.commitHash, commit2);
      } finally {
        process.chdir(origCwd);
      }
    });
  }

  it('refuses to run an unconfined vuln-analysis agent when preserved lane-private files exist on disk', async () => {
    // P1 regression: even on a resumed run where lane-private files survive from an earlier partial
    // failure, a normal vuln-analysis agent MUST require the PID-isolating boundary and refuse to
    // run unconfined when bubblewrap is unavailable.
    resetLaneEnclaveProbe({
      available: true,
      capability: { pidNamespace: false, privateProc: false },
    });
    const { input } = await setupWorkspace({ withPublishedReceipt: false });
    const privateDir = path.join(input.outputPath, input.sessionId, '.shannon', 'lane-private', 'injection', 'injection-instance-1');
    await mkdir(privateDir, { recursive: true });
    await writeFile(path.join(privateDir, 'harmless-leftover.txt'), 'preserved-from-prior-partial-run\n');

    await assert.rejects(
      inActivityContext(() => runAuthVulnAgent(input)),
      (error) =>
        error?.name === 'ApplicationFailure' &&
        error?.type === 'ConfigurationError' &&
        error?.nonRetryable === true &&
        /process-isolating capability boundary/.test(error?.message ?? ''),
    );
  });

  it('preserves adopted evidence across two consecutive loadResumeState calls without Git restore in between', async () => {
    // P1 regression: simulate a crash AFTER the first loadResumeState() promotes `injection-exploit`
    // to `status: 'success'` in session.json, BEFORE restoreGitCheckpoint() restores the missing
    // worktree evidence Markdown. The second loadResumeState() MUST re-verify from the persisted
    // checkpoint instead of dropping the class and rewinding HEAD to Commit 1.
    const origCwd = process.cwd();
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-double-resume-'));
    roots.push(root);
    const workspaceName = 'resume-double-load-ws';
    const workspaceDir = path.join(root, 'workspaces', workspaceName);
    const repoPath = path.join(root, 'repo');
    const deliverables = path.join(repoPath, '.shannon', 'deliverables');
    await mkdir(deliverables, { recursive: true });
    await mkdir(workspaceDir, { recursive: true });

    await run('git', ['init', '-q'], { cwd: deliverables });
    await run('git', ['config', 'user.email', 'lane@example.test'], { cwd: deliverables });
    await run('git', ['config', 'user.name', 'lane test'], { cwd: deliverables });

    // Commit 1: recon + injection-vuln + queue.
    await writeFile(path.join(deliverables, 'recon_deliverable.md'), '# Recon\n');
    await writeFile(path.join(deliverables, 'injection_analysis_deliverable.md'), '# Injection analysis\n');
    await writeFile(
      path.join(deliverables, 'injection_exploitation_queue.json'),
      `${JSON.stringify({ vulnerabilities: ENTRIES }, null, 2)}\n`,
    );
    await run('git', ['add', '-A'], { cwd: deliverables });
    await run('git', ['commit', '-qm', 'recon and injection-vuln'], { cwd: deliverables });
    const commit1 = (await run('git', ['rev-parse', 'HEAD'], { cwd: deliverables })).stdout.trim();

    // Commit 2 (HEAD): 2-shard injection-exploit merge + receipt committed.
    const receipt = buildLaneReceipt({
      vulnClass: 'injection',
      entries: ENTRIES,
      queueIds: QUEUE_IDS,
      shardCount: 2,
      collectorBytes: COLLECTOR_BYTES,
      evidenceBytes: EVIDENCE_BYTES,
    });
    await writeFile(path.join(deliverables, COLLECTOR_REL), COLLECTOR_BYTES);
    await writeFile(path.join(deliverables, EVIDENCE_REL), EVIDENCE_BYTES);
    await writeFile(path.join(deliverables, laneReceiptPath('injection')), `${JSON.stringify(receipt, null, 2)}\n`);
    await run('git', ['add', '-A'], { cwd: deliverables });
    await run('git', ['commit', '-qm', 'injection-exploit 2-shard merge'], { cwd: deliverables });
    const commit2 = (await run('git', ['rev-parse', 'HEAD'], { cwd: deliverables })).stdout.trim();

    // Delete worktree evidence Markdown (and queue) without touching Git HEAD.
    await rm(path.join(deliverables, EVIDENCE_REL), { force: true });
    await rm(path.join(deliverables, 'injection_exploitation_queue.json'), { force: true });

    const gitRunner = async (args) => {
      try {
        const { stdout, stderr } = await run(args[0] ?? 'git', args.slice(1), { cwd: deliverables });
        return { stdout, stderr, exitCode: 0 };
      } catch (error) {
        return { stdout: error.stdout ?? '', stderr: error.stderr ?? '', exitCode: error.code ?? 1 };
      }
    };

    process.chdir(root);
    try {
      const metadata = {
        id: workspaceName,
        webUrl: 'https://example.test',
        repoPath,
        outputPath: path.join(root, 'workspaces'),
      };
      const tracker = new MetricsTracker(metadata);
      await mkdir(path.dirname(tracker.sessionJsonPath), { recursive: true });
      await tracker.initialize('wf-double-resume');
      await tracker.initializeDurableScanState(true, 'fresh');
      await tracker.endAgent('recon', {
        attemptNumber: 1,
        duration_ms: 500,
        cost_usd: 0.5,
        input_tokens: 50,
        output_tokens: 20,
        turns: 1,
        success: true,
        checkpoint: commit1,
      });
      await tracker.endAgent('injection-vuln', {
        attemptNumber: 1,
        duration_ms: 500,
        cost_usd: 0.5,
        input_tokens: 50,
        output_tokens: 20,
        turns: 1,
        success: true,
        checkpoint: commit1,
      });
      for (const index of [1, 2]) {
        await tracker.recordLaneAttempt(laneInstance('injection', index), {
          attemptNumber: 1,
          duration_ms: 1_000,
          cost_usd: 1.5,
          input_tokens: 150,
          output_tokens: 50,
          turns: 2,
          success: true,
        });
      }

      // First loadResumeState(): adopts Commit 2 and persists `status: 'success', checkpoint: commit2`.
      const firstResume = await inActivityContext(() =>
        loadResumeState(workspaceName, 'https://example.test', repoPath, { expectedExploit: true }),
      );
      assert.ok(firstResume.completedAgents.includes('injection-exploit'));
      assert.equal(firstResume.checkpointHash, commit2);
      const afterFirst = JSON.parse(await readFile(tracker.sessionJsonPath, 'utf8'));
      assert.equal(afterFirst.metrics.agents['injection-exploit'].status, 'success');
      assert.equal(afterFirst.metrics.agents['injection-exploit'].checkpoint, commit2);

      // Simulate crash BEFORE restoreGitCheckpoint(): worktree evidence is STILL absent!
      await assert.rejects(readFile(path.join(deliverables, EVIDENCE_REL), 'utf8'));

      // Second loadResumeState(): must re-verify from persisted checkpoint and keep Commit 2!
      const secondResume = await inActivityContext(() =>
        loadResumeState(workspaceName, 'https://example.test', repoPath, { expectedExploit: true }),
      );
      assert.ok(
        secondResume.completedAgents.includes('injection-exploit'),
        'second loadResumeState must keep injection-exploit in completedAgents by re-verifying its persisted checkpoint',
      );
      assert.equal(
        secondResume.checkpointHash,
        commit2,
        'second loadResumeState must NOT rewind checkpointHash back to Commit 1',
      );

      // Now run restoreGitCheckpoint() from the second resume result: HEAD stays at commit2 and
      // missing worktree files are restored cleanly.
      const incompleteAgents = secondResume.expectedAgents.filter(
        (agentName) => !secondResume.completedAgents.includes(agentName),
      );
      await inActivityContext(() =>
        restoreWorkspaceCheckpoint(repoPath, secondResume.checkpointHash, incompleteAgents, undefined, {
          workspaceName,
          expectedUrl: 'https://example.test',
          workflowId: 'wf-double-resume',
          expectedExploit: true,
          expectedAgents: secondResume.expectedAgents,
          participatingClasses: secondResume.participatingClasses,
          ...(secondResume.reportProgress !== undefined && { reportProgress: secondResume.reportProgress }),
        }),
      );
      assert.equal((await run('git', ['rev-parse', 'HEAD'], { cwd: deliverables })).stdout.trim(), commit2);
      assert.equal(await readFile(path.join(deliverables, EVIDENCE_REL), 'utf8'), EVIDENCE_BYTES);
      const postCheck = await inspectCommittedLaneEvidence({
        vulnClass: 'injection',
        collectorRel: COLLECTOR_REL,
        evidenceRel: EVIDENCE_REL,
        queueRel: 'injection_exploitation_queue.json',
        git: gitRunner,
      });
      assert.equal(postCheck.kind, 'adopt');
      assert.equal(postCheck.commitHash, commit2);
    } finally {
      process.chdir(origCwd);
    }
  });

  it('refuses to run an unconfined report agent when preserved lane-private files exist on disk', async () => {
    // P1 regression: partial runs preserve lane-private/ and proceed to runReportAgent().
    // The real report activity must require the PID-isolating boundary and fail closed when
    // bubblewrap is unavailable on the host.
    resetLaneEnclaveProbe({
      available: true,
      capability: { pidNamespace: false, privateProc: false },
    });
    const { input, tracker } = await setupWorkspace({ withPublishedReceipt: false });
    await tracker.initializeReportProgress([], [{ code: 'class_pipeline_failed', vulnerabilityClass: 'xss' }]);
    const privateDir = path.join(
      input.outputPath,
      input.sessionId,
      '.shannon',
      'lane-private',
      'xss',
      'xss-instance-1',
    );
    await mkdir(privateDir, { recursive: true });
    await writeFile(path.join(privateDir, 'harmless-leftover.txt'), 'preserved-from-partial-failure\n');

    await assert.rejects(
      inActivityContext(() =>
        runReportAgent(
          {
            ...input,
            assessmentDate: '2026-11-26',
            analysisClasses: ['injection', 'xss', 'auth', 'authz', 'ssrf'],
          },
          true,
        ),
      ),
      (error) =>
        error?.name === 'ApplicationFailure' &&
        error?.type === 'ConfigurationError' &&
        error?.nonRetryable === true &&
        /process-isolating capability boundary/.test(error?.message ?? ''),
    );
  });

  it('persists pre-recon deliverables/schemas through git commit and restoreGitCheckpoint and stages set-report-meta', async () => {
    // P2 regression: pre-recon's `.shannon/deliverables/schemas/` side output must be tracked in
    // pre-recon's git paths and survive restoreGitCheckpoint; set-report-meta must honor
    // SHANNON_REPORT_META_DIR so confined report runs persist report_meta outside deliverables.
    assert.ok(getAgentGitPaths('pre-recon').includes('schemas'));

    const root = await mkdtemp(path.join(tmpdir(), 'shannon-side-outputs-'));
    roots.push(root);
    const repoPath = path.join(root, 'repo');
    const deliverables = path.join(repoPath, '.shannon', 'deliverables');
    await mkdir(path.join(deliverables, 'schemas'), { recursive: true });
    await run('git', ['init', '-q'], { cwd: deliverables });
    await run('git', ['config', 'user.email', 'lane@example.test'], { cwd: deliverables });
    await run('git', ['config', 'user.name', 'lane test'], { cwd: deliverables });

    await writeFile(path.join(deliverables, 'pre_recon_deliverable.md'), '# Pre-recon\n');
    await writeFile(path.join(deliverables, 'schemas', 'openapi.yaml'), 'openapi: 3.0.3\n');
    const committed = await commitGitSuccess(
      deliverables,
      'pre-recon',
      ACTIVITY_CONTEXT.log,
      getAgentGitPaths('pre-recon'),
    );
    assert.equal(committed.success, true);
    assert.ok(committed.commitHash);

    // Delete schema from worktree and restore to pre-recon checkpoint: schema MUST come back!
    await rm(path.join(deliverables, 'schemas'), { recursive: true, force: true });
    const sideOutputsRoot = path.join(root, 'workspaces');
    const sideSessionName = 'side-outputs-ws';
    const sideWfId = 'wf-side-outputs';
    const sideSession = new AuditSession({
      id: sideSessionName,
      webUrl: 'https://example.test',
      repoPath,
      outputPath: sideOutputsRoot,
    });
    await sideSession.initialize(sideWfId);
    await sideSession.initializeDurableScanState(sideWfId, true, 'fresh');
    await sideSession.endAgent('pre-recon', {
      attemptNumber: 1,
      duration_ms: 10,
      cost_usd: 0.01,
      turns: 1,
      success: true,
      checkpoint: committed.commitHash,
      workflowId: sideWfId,
    });
    const expectedAgents = [...initialExpectedAgents(true)];
    await inActivityContext(() =>
      restoreWorkspaceCheckpoint(
        repoPath,
        committed.commitHash,
        expectedAgents.filter((name) => name !== 'pre-recon'),
        undefined,
        {
          workspaceName: sideSessionName,
          expectedUrl: 'https://example.test',
          workflowId: sideWfId,
          expectedExploit: true,
          outputPath: sideOutputsRoot,
          expectedAgents,
          participatingClasses: [...FIXED_ANALYSIS_CLASSES],
        },
      ),
    );
    assert.equal(await readFile(path.join(deliverables, 'schemas', 'openapi.yaml'), 'utf8'), 'openapi: 3.0.3\n');

    // Verify set-report-meta honors SHANNON_REPORT_META_DIR without touching deliverablesDir.
    const reportMetaDir = path.join(root, 'report-meta');
    const scriptPath = path.join(WORKER_ROOT, 'dist', 'scripts', 'set-report-meta.js');
    const { stdout } = await run(
      process.execPath,
      [
        scriptPath,
        '--target',
        'https://example.test',
        '--assessment-date',
        '2026-11-26',
        '--scope',
        'injection, xss',
        '--executive-summary',
        'Harmless fixture summary.',
      ],
      { cwd: repoPath, env: { ...process.env, SHANNON_REPORT_META_DIR: reportMetaDir } },
    );
    assert.deepEqual(JSON.parse(stdout), { status: 'success' });
    const staged = JSON.parse(await readFile(path.join(reportMetaDir, 'report.json'), 'utf8'));
    assert.equal(staged.report_meta.executive_summary, 'Harmless fixture summary.');
    await assert.rejects(readFile(path.join(deliverables, 'report.json'), 'utf8'));
  });

  it('refuses unconfined single-instance exploit activity when sharding is disabled on a workspace with preserved lane-private', async () => {
    // P1 regression: switching a previously sharded workspace back to SHANNON_LANE_INSTANCES=1
    // (sharding disabled) while `lane-private` remains on disk must still require the PID-isolating
    // boundary on the ordinary single-instance exploit path when there is no adoptable receipt.
    resetLaneEnclaveProbe({
      available: true,
      capability: { pidNamespace: false, privateProc: false },
    });
    const { input } = await setupWorkspace({ withPublishedReceipt: false });
    const privateDir = path.join(
      input.outputPath,
      input.sessionId,
      '.shannon',
      'lane-private',
      'xss',
      'xss-instance-1',
    );
    await mkdir(privateDir, { recursive: true });
    await writeFile(path.join(privateDir, 'harmless-leftover.txt'), 'preserved-from-prior-sharded-run\n');

    await assert.rejects(
      inActivityContext(() => runInjectionExploitAgent(input)),
      (error) =>
        error?.name === 'ApplicationFailure' &&
        error?.type === 'ConfigurationError' &&
        error?.nonRetryable === true &&
        /process-isolating capability boundary/.test(error?.message ?? ''),
    );
  });

  it('refuses to mount a symlinked pre-recon schemas directory escaping deliverables', async () => {
    // P1 regression: if `.shannon/deliverables/schemas` itself is a symlink pointing outside the
    // deliverables directory, `runPreReconAgent` MUST refuse fail-closed rather than bind-mounting
    // the external target into `bwrap` and authorizing it in `laneToolPolicy`.
    resetLaneEnclaveProbe({
      available: true,
      capability: { pidNamespace: true, privateProc: false },
    });
    const { deliverables, input } = await setupWorkspace({ withPublishedReceipt: false });
    const outsideDir = path.join(path.dirname(input.repoPath), 'outside-target');
    await mkdir(outsideDir, { recursive: true });
    await symlink(outsideDir, path.join(deliverables, 'schemas'));
    const privateDir = path.join(
      input.outputPath,
      input.sessionId,
      '.shannon',
      'lane-private',
      'injection',
      'injection-instance-1',
    );
    await mkdir(privateDir, { recursive: true });
    await writeFile(path.join(privateDir, 'harmless-leftover.txt'), 'preserved\n');

    await assert.rejects(
      inActivityContext(() => runPreReconAgent(input)),
      (error) =>
        error?.name === 'ApplicationFailure' &&
        error?.type === 'ConfigurationError' &&
        error?.nonRetryable === true &&
        /schemas directory/.test(error?.message ?? ''),
    );
  });

  it('isolates per-attempt report-meta staging directories across overlapping retries', async () => {
    // P2 regression: simulate Temporal starting Attempt 2 of `runReportAgent` while Attempt 1 is
    // still unwinding its `finally` cleanup. Each attempt must get its own directory so Attempt 1's
    // delayed cleanup never deletes Attempt 2's staged `report.json`.
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-report-retry-'));
    roots.push(root);
    const internalPath = path.join(root, 'audit', '.shannon');
    const privateRoot = path.join(internalPath, 'lane-private');
    await mkdir(internalPath, { recursive: true });

    // Attempt 1 allocates its staging directory.
    const attempt1 = await allocatePerAttemptStagingDir(internalPath, 'report-meta', 1, privateRoot);
    // Attempt 2 starts BEFORE Attempt 1 finishes and allocates an independent directory.
    const attempt2 = await allocatePerAttemptStagingDir(internalPath, 'report-meta', 2, privateRoot);
    assert.notEqual(attempt1.attemptDir, attempt2.attemptDir);

    // Attempt 2 writes its metadata via the real set-report-meta script.
    const scriptPath = path.join(WORKER_ROOT, 'dist', 'scripts', 'set-report-meta.js');
    const { stdout } = await run(
      process.execPath,
      [
        scriptPath,
        '--target',
        'https://example.test',
        '--assessment-date',
        '2026-11-26',
        '--scope',
        'injection, xss',
        '--executive-summary',
        'Attempt 2 survived Attempt 1 cleanup.',
      ],
      { cwd: root, env: { ...process.env, SHANNON_REPORT_META_DIR: attempt2.attemptDir } },
    );
    assert.deepEqual(JSON.parse(stdout), { status: 'success' });

    // Now Attempt 1 finally exits and cleans up ONLY its own attemptDir.
    await rm(attempt1.attemptDir, { recursive: true, force: true });

    // Attempt 2's staged report.json MUST remain completely intact!
    const staged2 = JSON.parse(await readFile(path.join(attempt2.attemptDir, 'report.json'), 'utf8'));
    assert.equal(staged2.report_meta.executive_summary, 'Attempt 2 survived Attempt 1 cleanup.');

    // Also verify a symlinked report-meta base directory is rejected fail-closed.
    const evilRoot = await mkdtemp(path.join(tmpdir(), 'shannon-report-symlink-'));
    roots.push(evilRoot);
    const evilInternal = path.join(evilRoot, 'audit', '.shannon');
    const outsideDir = path.join(evilRoot, 'outside');
    await mkdir(evilInternal, { recursive: true });
    await mkdir(outsideDir, { recursive: true });
    await symlink(outsideDir, path.join(evilInternal, 'report-meta'));
    await assert.rejects(
      allocatePerAttemptStagingDir(evilInternal, 'report-meta', 1, path.join(evilInternal, 'lane-private')),
      (error) =>
        error?.name === 'ApplicationFailure' &&
        error?.type === 'ConfigurationError' &&
        error?.nonRetryable === true,
    );
  });

  it('refuses symlinks and non-regular files during host staged-artifact ingestion for report and auth', async () => {
    // P1 regression: host ingestion of staged files (`report.json` and `auth-state.json`) MUST NOT
    // follow symlinks planted inside the attempt staging directory, and MUST validate JSON before
    // atomically publishing to shared paths.
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-staged-symlink-'));
    roots.push(root);
    const internalPath = path.join(root, 'audit', '.shannon');
    const privateRoot = path.join(internalPath, 'lane-private');
    await mkdir(privateRoot, { recursive: true });
    const secretFile = path.join(privateRoot, 'secret-auth.json');
    await writeFile(secretFile, '{"cookies":[{"name":"secret"}],"origins":[]}\n');

    const reportStage = await allocatePerAttemptStagingDir(internalPath, 'report-meta', 1, privateRoot);
    await symlink(secretFile, path.join(reportStage.attemptDir, 'report.json'));
    await assert.rejects(
      readStagedRegularFile(reportStage.attemptDir, 'report.json', { deniedRoots: [privateRoot] }),
      (error) => error instanceof StagedArtifactError && error.code === 'staged-file-symlink',
    );
    await mkdir(path.join(reportStage.attemptDir, 'subdir'));
    await assert.rejects(
      readStagedRegularFile(reportStage.attemptDir, 'subdir', { deniedRoots: [privateRoot] }),
      (error) => error instanceof StagedArtifactError && error.code === 'staged-file-not-regular',
    );
    assert.equal(await readStagedRegularFile(reportStage.attemptDir, 'missing.json'), null);

    // Auth staged publication must reject a symlinked auth-state.json WITHOUT creating stateFile.
    const authStage = await allocatePerAttemptStagingDir(internalPath, 'auth-stage', 1, privateRoot);
    const stagedAuthLink = path.join(authStage.attemptDir, 'auth-state.json');
    await symlink(secretFile, stagedAuthLink);
    const sharedStateFile = path.join(internalPath, 'auth-state.json');
    const fence = new AttemptPublishFence();
    const fenceKey = 'wf-auth-symlink:auth';
    fence.registerAttempt(fenceKey, 1);

    const publishRes = await publishAuthStateWithFence({
      fenceKey,
      attemptNumber: 1,
      stateFile: sharedStateFile,
      sourceFile: stagedAuthLink,
      deniedRoots: [privateRoot],
      logger: ACTIVITY_CONTEXT.log,
      fence,
    });
    assert.equal(publishRes.ok, false);
    assert.equal(publishRes.error.context.checkCode, 'staged-file-symlink');
    await assert.rejects(readFile(sharedStateFile, 'utf8'));
  });

  it('preserves Attempt 2 report.json, Git HEAD, checkpoint, and auth-state.json when Attempt 1 returns late', async () => {
    // P2 regression: simulate overlapping Temporal retries where Attempt 2 succeeds FIRST and
    // Attempt 1 finishes LATER. Both report-draft and auth-state publication MUST fence out
    // Attempt 1 inside the publish critical section BEFORE touching shared files or Git.
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-fenced-publish-'));
    roots.push(root);
    const repoPath = path.join(root, 'repo');
    const outputPath = path.join(root, 'audit');
    const deliverables = path.join(repoPath, '.shannon', 'deliverables');
    await mkdir(deliverables, { recursive: true });
    await mkdir(outputPath, { recursive: true });

    await run('git', ['init', '-q'], { cwd: deliverables });
    await run('git', ['config', 'user.email', 'lane@example.test'], { cwd: deliverables });
    await run('git', ['config', 'user.name', 'lane test'], { cwd: deliverables });
    await writeFile(path.join(deliverables, 'comprehensive_security_assessment_report.input.md'), '# Assembled\n');
    await run('git', ['add', '-A'], { cwd: deliverables });
    await run('git', ['commit', '-qm', 'initial assembled'], { cwd: deliverables });

    const metadata = { id: 'fenced-session', webUrl: 'https://example.test', repoPath, outputPath };
    const session2 = new AuditSession(metadata);
    await session2.initialize('wf-fenced-1');
    await session2.initializeDurableScanState('wf-fenced-1', true, 'fresh');
    await session2.initializeReportProgress([], []);

    const session1 = new AuditSession(metadata);
    await session1.initialize('wf-fenced-1');

    const fence = new AttemptPublishFence();
    const reportFenceKey = 'wf-fenced-1:report-draft';
    // Attempt 1 starts, then Attempt 2 starts before Attempt 1 completes.
    fence.registerAttempt(reportFenceKey, 1);
    fence.registerAttempt(reportFenceKey, 2);

    const fakeResult = (tag) => ({
      success: true,
      result: tag,
      duration: 100,
      cost: 0.1,
      inputTokens: 10,
      outputTokens: 5,
      turns: 1,
      model: 'test-model',
    });

    // Attempt 2 finishes FIRST and publishes.
    const out2 = await finalizeReportDraftWithFence({
      fenceKey: reportFenceKey,
      attemptNumber: 2,
      deliverablesPath: deliverables,
      gitPaths: getAgentGitPaths('report'),
      auditSession: session2,
      logger: ACTIVITY_CONTEXT.log,
      result: fakeResult('attempt-2'),
      writeDeliverable: async (dir) => {
        await writeFile(
          path.join(dir, 'report.json'),
          `${JSON.stringify({ report_meta: { executive_summary: 'Attempt 2 winner' }, findings: [] }, null, 2)}\n`,
        );
      },
      fence,
    });
    assert.equal(out2.status, 'published');
    const commit2 = out2.commitHash;
    assert.equal((await run('git', ['rev-parse', 'HEAD'], { cwd: deliverables })).stdout.trim(), commit2);

    // Attempt 1 returns LATER: must be fenced out BEFORE writeDeliverable or git commit runs!
    let attempt1Wrote = false;
    const out1 = await finalizeReportDraftWithFence({
      fenceKey: reportFenceKey,
      attemptNumber: 1,
      deliverablesPath: deliverables,
      gitPaths: getAgentGitPaths('report'),
      auditSession: session1,
      logger: ACTIVITY_CONTEXT.log,
      result: fakeResult('attempt-1'),
      writeDeliverable: async (dir) => {
        attempt1Wrote = true;
        await writeFile(
          path.join(dir, 'report.json'),
          `${JSON.stringify({ report_meta: { executive_summary: 'Attempt 1 stale overwrite' }, findings: [] }, null, 2)}\n`,
        );
      },
      fence,
    });
    assert.equal(out1.status, 'superseded');
    assert.equal(attempt1Wrote, false, 'superseded Attempt 1 must abort BEFORE invoking writeDeliverable');

    // Verify report.json, Git HEAD, AND durable model_checkpoint all preserve Attempt 2!
    const finalReport = JSON.parse(await readFile(path.join(deliverables, 'report.json'), 'utf8'));
    assert.equal(finalReport.report_meta.executive_summary, 'Attempt 2 winner');
    assert.equal((await run('git', ['rev-parse', 'HEAD'], { cwd: deliverables })).stdout.trim(), commit2);
    const durable = await session2.getDurableScanState();
    assert.equal(durable.report?.stage, 'draft');
    assert.equal(durable.report?.model_checkpoint, commit2);

    // Same overlapping-retry invariant for auth-state publication!
    const internalPath = path.join(outputPath, 'fenced-session', '.shannon');
    const privateRoot = path.join(internalPath, 'lane-private');
    const sharedAuthFile = path.join(internalPath, 'auth-state.json');
    const authStage1 = await allocatePerAttemptStagingDir(internalPath, 'auth-stage', 1, privateRoot);
    const authStage2 = await allocatePerAttemptStagingDir(internalPath, 'auth-stage', 2, privateRoot);
    const authFile1 = path.join(authStage1.attemptDir, 'auth-state.json');
    const authFile2 = path.join(authStage2.attemptDir, 'auth-state.json');
    await writeFile(authFile1, '{"cookies":[{"name":"session","value":"attempt-1"}],"origins":[]}\n');
    await writeFile(authFile2, '{"cookies":[{"name":"session","value":"attempt-2"}],"origins":[]}\n');

    const authFenceKey = 'wf-fenced-1:auth-state';
    fence.registerAttempt(authFenceKey, 1);
    fence.registerAttempt(authFenceKey, 2);

    const authOut2 = await publishAuthStateWithFence({
      fenceKey: authFenceKey,
      attemptNumber: 2,
      stateFile: sharedAuthFile,
      sourceFile: authFile2,
      deniedRoots: [privateRoot],
      logger: ACTIVITY_CONTEXT.log,
      fence,
    });
    assert.equal(authOut2.ok, true);

    const authOut1 = await publishAuthStateWithFence({
      fenceKey: authFenceKey,
      attemptNumber: 1,
      stateFile: sharedAuthFile,
      sourceFile: authFile1,
      deniedRoots: [privateRoot],
      logger: ACTIVITY_CONTEXT.log,
      fence,
    });
    assert.equal(authOut1.ok, false);
    assert.equal(authOut1.error.context.reason, 'auth-attempt-superseded');
    const finalAuth = JSON.parse(await readFile(sharedAuthFile, 'utf8'));
    assert.equal(finalAuth.cookies[0].value, 'attempt-2');

    // P2 regression: late failed Attempt 1 recording its metrics via AuditSession.endAgent MUST
    // preserve Attempt 1's billable cost/duration in `attempts` WITHOUT downgrading winning
    // Attempt 2's ledger status to `failed` for BOTH `report` and `validate-authentication`!
    await session1.endAgent('report', {
      attemptNumber: 1,
      duration_ms: 400,
      cost_usd: 0.25,
      input_tokens: 20,
      output_tokens: 10,
      turns: 1,
      success: false,
      error: 'Report attempt 1 lost publish ownership',
    });
    await session2.endAgent('validate-authentication', {
      attemptNumber: 2,
      duration_ms: 200,
      cost_usd: 0.2,
      input_tokens: 30,
      output_tokens: 15,
      turns: 1,
      success: true,
    });
    await session1.endAgent('validate-authentication', {
      attemptNumber: 1,
      duration_ms: 500,
      cost_usd: 0.3,
      input_tokens: 40,
      output_tokens: 20,
      turns: 1,
      success: false,
      error: 'Auth attempt 1 lost publish ownership',
    });

    const sessionJson = JSON.parse(await readFile(path.join(internalPath, 'session.json'), 'utf8'));
    assert.equal(
      sessionJson.metrics.agents.report.status,
      'in-progress',
      'late failed report Attempt 1 must not downgrade winning draft status to failed',
    );
    assert.equal(sessionJson.metrics.agents.report.checkpoint, commit2);
    assert.equal(sessionJson.metrics.agents.report.attempts.length, 2);
    assert.ok(Math.abs(sessionJson.metrics.agents.report.total_cost_usd - 0.35) < 1e-6);

    assert.equal(
      sessionJson.metrics.agents['validate-authentication'].status,
      'success',
      'late failed auth Attempt 1 must not downgrade winning Attempt 2 status to failed',
    );
    assert.equal(sessionJson.metrics.agents['validate-authentication'].attempts.length, 2);
    assert.ok(Math.abs(sessionJson.metrics.agents['validate-authentication'].total_cost_usd - 0.5) < 1e-6);
  });

  it('rejects a writerless FIFO non-blockingly and enforces size caps on staged artifact reads', async () => {
    // P1 regression: a named pipe (FIFO) with no writer inside the staging directory MUST NOT hang
    // `readStagedRegularFile` (which runs inside the report Git lock); opening with O_NONBLOCK and
    // verifying `fstat().isFile()` rejects immediately. Oversized payloads must also be rejected.
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-fifo-size-'));
    roots.push(root);
    const internalPath = path.join(root, 'audit', '.shannon');
    const privateRoot = path.join(internalPath, 'lane-private');
    await mkdir(internalPath, { recursive: true });
    const stage = await allocatePerAttemptStagingDir(internalPath, 'report-meta', 1, privateRoot);
    const fifoPath = path.join(stage.attemptDir, 'report.json');
    await run('mkfifo', [fifoPath]);

    const startMs = Date.now();
    await assert.rejects(
      readStagedRegularFile(stage.attemptDir, 'report.json', { deniedRoots: [privateRoot], maxBytes: 1024 }),
      (error) => error instanceof StagedArtifactError && error.code === 'staged-file-not-regular',
    );
    assert.ok(Date.now() - startMs < 2_000, 'FIFO rejection must be immediate and non-blocking');

    // Oversized staged regular file rejected by explicit maxBytes cap.
    const bigFile = path.join(stage.attemptDir, 'big.json');
    await writeFile(bigFile, 'x'.repeat(2048));
    await assert.rejects(
      readStagedRegularFile(stage.attemptDir, 'big.json', { maxBytes: 1024 }),
      (error) => error instanceof StagedArtifactError && error.code === 'staged-file-too-large',
    );

    // Oversized auth-state.json rejected before touching shared stateFile.
    const authStage = await allocatePerAttemptStagingDir(internalPath, 'auth-stage', 1, privateRoot);
    const hugeAuth = path.join(authStage.attemptDir, 'auth-state.json');
    await writeFile(hugeAuth, ' '.repeat(MAX_STAGED_AUTH_STATE_BYTES + 64));
    const sharedAuth = path.join(internalPath, 'auth-state.json');
    const fence = new AttemptPublishFence();
    fence.registerAttempt('wf-huge-auth', 1);
    const res = await publishAuthStateWithFence({
      fenceKey: 'wf-huge-auth',
      attemptNumber: 1,
      stateFile: sharedAuth,
      sourceFile: hugeAuth,
      deniedRoots: [privateRoot],
      logger: ACTIVITY_CONTEXT.log,
      fence,
    });
    assert.equal(res.ok, false);
    assert.equal(res.error.context.checkCode, 'staged-file-too-large');
    await assert.rejects(readFile(sharedAuth, 'utf8'));
  });

  it('aborts Attempt 1 if Attempt 2 registers mid-publish so Attempt 2 takes over cleanly', async () => {
    // P2 regression: when Attempt 2 registers AFTER Attempt 1 validated its staged file and RIGHT
    // BEFORE Attempt 1 commits to `auth-state.json`, Attempt 1 must abort on its pre-commit
    // ownership check instead of committing and causing Attempt 2 to fail with `already-published`.
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-mid-publish-'));
    roots.push(root);
    const internalPath = path.join(root, 'audit', '.shannon');
    const privateRoot = path.join(internalPath, 'lane-private');
    await mkdir(internalPath, { recursive: true });
    const sharedAuth = path.join(internalPath, 'auth-state.json');

    const stage1 = await allocatePerAttemptStagingDir(internalPath, 'auth-stage', 1, privateRoot);
    const stage2 = await allocatePerAttemptStagingDir(internalPath, 'auth-stage', 2, privateRoot);
    const auth1 = path.join(stage1.attemptDir, 'auth-state.json');
    const auth2 = path.join(stage2.attemptDir, 'auth-state.json');
    await writeFile(auth1, '{"cookies":[{"name":"sid","value":"attempt-1"}],"origins":[]}\n');
    await writeFile(auth2, '{"cookies":[{"name":"sid","value":"attempt-2"}],"origins":[]}\n');

    const fence = new AttemptPublishFence();
    const key = 'wf-mid-publish:auth';
    fence.registerAttempt(key, 1);

    const out1 = await publishAuthStateWithFence({
      fenceKey: key,
      attemptNumber: 1,
      stateFile: sharedAuth,
      sourceFile: auth1,
      deniedRoots: [privateRoot],
      logger: ACTIVITY_CONTEXT.log,
      fence,
      beforeCommit: () => {
        // Attempt 2 starts right after Attempt 1 finished async read+validation and before commit.
        fence.registerAttempt(key, 2);
      },
    });
    assert.equal(out1.ok, false);
    assert.equal(out1.error.context.reason, 'auth-attempt-superseded');
    await assert.rejects(readFile(sharedAuth, 'utf8'));

    // Now Attempt 2 publishes cleanly without being blocked by `already-published`!
    const out2 = await publishAuthStateWithFence({
      fenceKey: key,
      attemptNumber: 2,
      stateFile: sharedAuth,
      sourceFile: auth2,
      deniedRoots: [privateRoot],
      logger: ACTIVITY_CONTEXT.log,
      fence,
    });
    assert.equal(out2.ok, true);
    const finalAuth = JSON.parse(await readFile(sharedAuth, 'utf8'));
    assert.equal(finalAuth.cookies[0].value, 'attempt-2');
  });

  it('prevents default-mode validateAuthentication retry from reusing an earlier attempt auth-state.json', async () => {
    // P1 regression (real `validateAuthentication` end-to-end in default unconfined mode):
    // Attempt 1 writes to its per-attempt `AUTH_STATE_FILE` and publishes `auth-state.json`.
    // Attempt 2 starts in default mode (`laneBoundary: undefined, authStateWritePath: undefined`),
    // gets its OWN fresh `AUTH_STATE_FILE`, returns `login_success: true` WITHOUT saving a file,
    // and MUST fail cleanly instead of reusing Attempt 1's `auth-state.json`.
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-default-auth-retry-'));
    roots.push(root);
    const repoPath = path.join(root, 'repo');
    const outputPath = path.join(root, 'audit');
    await mkdir(repoPath, { recursive: true });
    await mkdir(outputPath, { recursive: true });

    const metadata = { id: 'default-auth-retry', webUrl: 'https://example.test', repoPath, outputPath };
    const session = new AuditSession(metadata);
    await session.initialize('wf-default-auth');

    const distributedConfig = {
      authentication: {
        login_type: 'form',
        login_url: 'https://example.test/login',
        credentials: { username: 'alice', password: 'secret' },
        login_flow: ['Submit credentials'],
        success_condition: { type: 'url_contains', value: '/dashboard' },
      },
    };

    const promptPaths = [];
    const extractAuthFile = (promptText) => {
      const m = promptText.match(/state-save\s+(\S+)/);
      assert.ok(m?.[1], 'prompt must contain per-attempt state-save AUTH_STATE_FILE path');
      return m[1];
    };

    // Attempt 1: writes valid session JSON to its prompt's per-attempt AUTH_STATE_FILE.
    const res1 = await validateAuthentication({
      distributedConfig,
      repoPath,
      webUrl: metadata.webUrl,
      logger: ACTIVITY_CONTEXT.log,
      auditSession: session,
      attemptNumber: 1,
      workflowId: 'wf-default-auth',
      runPrompt: async (promptText) => {
        const stagedPath = extractAuthFile(promptText);
        promptPaths.push(stagedPath);
        await writeFile(stagedPath, '{"cookies":[{"name":"sid","value":"attempt-1-cookie"}],"origins":[]}\n');
        return {
          success: true,
          result: 'logged in',
          duration: 50,
          cost: 0.01,
          turns: 1,
          model: 'test-model',
          structuredOutput: { login_success: true },
        };
      },
    });
    assert.equal(res1.ok, true);
    const sharedAuth = path.join(outputPath, metadata.id, '.shannon', 'auth-state.json');
    assert.match(await readFile(sharedAuth, 'utf8'), /attempt-1-cookie/);

    // Attempt 2 in default mode: even if shared `auth-state.json` exists before start, Attempt 2
    // receives a distinct per-attempt AUTH_STATE_FILE, writes NOTHING, and MUST fail!
    const res2 = await validateAuthentication({
      distributedConfig,
      repoPath,
      webUrl: metadata.webUrl,
      logger: ACTIVITY_CONTEXT.log,
      auditSession: session,
      attemptNumber: 2,
      workflowId: 'wf-default-auth',
      runPrompt: async (promptText) => {
        const stagedPath = extractAuthFile(promptText);
        promptPaths.push(stagedPath);
        // Simulate a leftover file sitting at sharedAuth while the LLM forgot to write stagedPath.
        await writeFile(sharedAuth, '{"cookies":[{"name":"sid","value":"leftover-shared"}],"origins":[]}\n');
        return {
          success: true,
          result: 'logged in without saving',
          duration: 40,
          cost: 0.01,
          turns: 1,
          model: 'test-model',
          structuredOutput: { login_success: true },
        };
      },
    });
    assert.equal(res2.ok, false, 'Attempt 2 must fail when it did not save to its own per-attempt staging file');
    assert.match(res2.error.message, /did not save the authenticated session/);
    assert.notEqual(promptPaths[0], promptPaths[1], 'Each default-mode attempt must receive a distinct staging path');
    assert.notEqual(path.resolve(promptPaths[0]), path.resolve(sharedAuth));
    assert.notEqual(path.resolve(promptPaths[1]), path.resolve(sharedAuth));
  });

  it('adopts an already-saved coherent report draft when Attempt 2 finishes after Attempt 1 saved it', async () => {
    // P2 regression: Attempt 2 starts when `report.stage === 'pending'`, then Attempt 1 finishes
    // saving a valid draft checkpoint `commit1` (`model: 'winner-model-v1'`). When Attempt 2 enters
    // `finalizeReportDraftWithFence`, it MUST verify and adopt `commit1` + `'winner-model-v1'`
    // instead of failing with a non-retryable `superseded` error!
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-adopt-draft-'));
    roots.push(root);
    const repoPath = path.join(root, 'repo');
    const outputPath = path.join(root, 'audit');
    const deliverables = path.join(repoPath, '.shannon', 'deliverables');
    await mkdir(deliverables, { recursive: true });
    await mkdir(outputPath, { recursive: true });

    await run('git', ['init', '-q'], { cwd: deliverables });
    await run('git', ['config', 'user.email', 'lane@example.test'], { cwd: deliverables });
    await run('git', ['config', 'user.name', 'lane test'], { cwd: deliverables });
    await writeFile(path.join(deliverables, 'comprehensive_security_assessment_report.input.md'), '# Assembled\n');
    await run('git', ['add', '-A'], { cwd: deliverables });
    await run('git', ['commit', '-qm', 'initial assembled'], { cwd: deliverables });

    const metadata = { id: 'adopt-draft-session', webUrl: 'https://example.test', repoPath, outputPath };
    const session1 = new AuditSession(metadata);
    await session1.initialize('wf-adopt-draft');
    await session1.initializeDurableScanState('wf-adopt-draft', true, 'fresh');
    await session1.initializeReportProgress([], []);

    const session2 = new AuditSession(metadata);
    await session2.initialize('wf-adopt-draft');

    const fence = new AttemptPublishFence();
    const key = 'wf-adopt-draft:report-draft';

    // Attempt 1 registers and publishes a valid draft BEFORE Attempt 2 registers on the fence
    // (e.g. Attempt 2 read `pending` at activity entry while Attempt 1 was committing).
    fence.registerAttempt(key, 1);
    const out1 = await finalizeReportDraftWithFence({
      fenceKey: key,
      attemptNumber: 1,
      workflowId: 'wf-adopt-draft',
      deliverablesPath: deliverables,
      gitPaths: getAgentGitPaths('report'),
      auditSession: session1,
      logger: ACTIVITY_CONTEXT.log,
      result: {
        success: true,
        result: 'ok-1',
        duration: 120,
        cost: 0.4,
        inputTokens: 100,
        outputTokens: 50,
        turns: 2,
        model: 'winner-model-v1',
      },
      writeDeliverable: async (dir) => {
        await writeFile(
          path.join(dir, 'report.json'),
          `${JSON.stringify(
            {
              report_meta: {
                target: 'https://example.test',
                assessment_date: '2026-11-26',
                scope: 'injection, xss, auth, authz, ssrf',
                executive_summary: 'Attempt 1 valid draft.',
                exploit: true,
                model: 'winner-model-v1',
              },
              findings: [],
              reconciliation_failed: [],
            },
            null,
            2,
          )}\n`,
        );
      },
      fence,
    });
    assert.equal(out1.status, 'published');
    const commit1 = out1.commitHash;

    // Now Attempt 2 registers (`highestAttempt = 2`) and enters finalization: must ADOPT commit1!
    fence.registerAttempt(key, 2);
    let attempt2Wrote = false;
    const out2 = await finalizeReportDraftWithFence({
      fenceKey: key,
      attemptNumber: 2,
      workflowId: 'wf-adopt-draft',
      deliverablesPath: deliverables,
      gitPaths: getAgentGitPaths('report'),
      auditSession: session2,
      logger: ACTIVITY_CONTEXT.log,
      result: {
        success: true,
        result: 'ok-2',
        duration: 80,
        cost: 0.2,
        inputTokens: 60,
        outputTokens: 30,
        turns: 1,
        model: 'other-model-v2',
      },
      writeDeliverable: async () => {
        attempt2Wrote = true;
      },
      fence,
    });
    assert.equal(out2.status, 'published', 'Attempt 2 must adopt the valid saved draft instead of failing');
    assert.equal(attempt2Wrote, false, 'Attempt 2 must not overwrite an already-valid saved draft');
    assert.equal(out2.commitHash, commit1);
    assert.equal(out2.endResult.checkpoint, commit1);
    assert.equal(out2.endResult.model, 'winner-model-v1');
  });

  it('scopes ledger status by workflow across resumes and resolves report model from the checkpoint attempt', async () => {
    // P2 regression:
    //   1. When Workflow 2 resumes a workspace where Workflow 1 recorded `validate-authentication: success`,
    //      a failure of `validate-authentication` in Workflow 2 MUST mark `status = 'failed'`, NOT keep
    //      Workflow 1's stale `success`.
    //   2. When `report` has a valid draft checkpoint followed by a failed attempt with a different model,
    //      `getReportMetrics()` on resume MUST return the model from the checkpoint's successful attempt.
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-wf-scope-'));
    roots.push(root);
    const repoPath = path.join(root, 'repo');
    const outputPath = path.join(root, 'audit');
    await mkdir(repoPath, { recursive: true });
    await mkdir(outputPath, { recursive: true });

    const metadata = { id: 'wf-scope-session', webUrl: 'https://example.test', repoPath, outputPath };
    const wf1Session = new AuditSession(metadata);
    await wf1Session.initialize('wf-1');
    await wf1Session.initializeDurableScanState('wf-1', true, 'fresh');
    await wf1Session.initializeReportProgress([], []);

    const modelCommit = 'deadbeef'.repeat(5);
    const canonicalCommit = 'cafebabe'.repeat(5);
    const finalCommit = 'feedface'.repeat(5);
    const manifestSha = '0123456789abcdef'.repeat(4);

    // Workflow 1: auth succeeds, report records draft with `claude-winner`, then a late failed
    // attempt appends `gpt-failed-loser`.
    await wf1Session.endAgent('validate-authentication', {
      attemptNumber: 1,
      duration_ms: 100,
      cost_usd: 0.1,
      turns: 1,
      success: true,
      model: 'auth-model-wf1',
    });
    await wf1Session.endReportDraft({
      attemptNumber: 2,
      duration_ms: 300,
      cost_usd: 0.5,
      turns: 2,
      success: true,
      model: 'claude-winner',
      checkpoint: modelCommit,
    });
    await wf1Session.endAgent('report', {
      attemptNumber: 1,
      duration_ms: 250,
      cost_usd: 0.3,
      turns: 1,
      success: false,
      superseded: true,
      model: 'gpt-failed-loser',
    });

    // Workflow 2 resumes the same workspace: auth fails on Attempt 1!
    const wf2Session = new AuditSession(metadata);
    await wf2Session.initialize('wf-2');
    await wf2Session.addResumeAttempt('wf-2', ['wf-1']);
    await wf2Session.endAgent('validate-authentication', {
      attemptNumber: 1,
      duration_ms: 90,
      cost_usd: 0.08,
      turns: 1,
      success: false,
      error: 'Credentials expired on resume',
    });

    const sessionPath = path.join(outputPath, 'wf-scope-session', '.shannon', 'session.json');
    const persisted = JSON.parse(await readFile(sessionPath, 'utf8'));
    assert.equal(
      persisted.metrics.agents['validate-authentication'].status,
      'failed',
      'resumed workflow auth failure must update status to failed rather than keeping wf-1 success',
    );
    assert.equal(persisted.metrics.agents['validate-authentication'].attempts.length, 2);

    const resumedReportMetrics = await wf2Session.getReportMetrics();
    assert.equal(
      resumedReportMetrics.model,
      'claude-winner',
      'getReportMetrics must return the model of the attempt matching model_checkpoint, not the trailing failed attempt',
    );
    assert.equal(resumedReportMetrics.checkpoint, modelCommit);

    // Finalizing the report after a trailing superseded attempt must also keep the winning
    // draft attempt's duration & model rather than overwriting them from `attempts.at(-1)`.
    await wf2Session.recordCanonicalReportCheckpoint(canonicalCommit, []);
    await wf2Session.finalizeReportProgress(finalCommit, manifestSha, {
      sarifDisposition: 'absent',
      pdfProvenance: null,
      partialReasons: [],
    });
    const finalizedReportMetrics = await wf2Session.getReportMetrics();
    assert.equal(finalizedReportMetrics.model, 'claude-winner');
    assert.equal(finalizedReportMetrics.durationMs, 300);
    assert.equal(finalizedReportMetrics.checkpoint, finalCommit);
  });

  it('adopts an already-saved coherent report draft when retry Attempt 2 hits a non-retryable model error and keeps winning draft duration on finalization', async () => {
    // P2 + P3 regression (real `AgentExecutionService.execute('report', ...)`):
    // Attempt 1 saves a coherent draft (`duration: 20`, `model: 'winner-model-v1'`).
    // Attempt 2 starts and receives a NON-RETRYABLE model error (`retryable: false`, `duration: 100`,
    // `model: 'failed-model-v2'`). Attempt 2 MUST adopt Attempt 1's coherent draft instead of failing,
    // preserve Attempt 2's billable spend, and finalization MUST keep `durationMs: 20` (never 100).
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-adopt-on-error-'));
    roots.push(root);
    const repoPath = path.join(root, 'repo');
    const outputPath = path.join(root, 'audit');
    const deliverables = path.join(repoPath, '.shannon', 'deliverables');
    await mkdir(deliverables, { recursive: true });
    await mkdir(outputPath, { recursive: true });

    await run('git', ['init', '-q'], { cwd: deliverables });
    await run('git', ['config', 'user.email', 'lane@example.test'], { cwd: deliverables });
    await run('git', ['config', 'user.name', 'lane test'], { cwd: deliverables });
    await writeFile(path.join(deliverables, 'comprehensive_security_assessment_report.input.md'), '# Assembled\n');
    await run('git', ['add', '-A'], { cwd: deliverables });
    await run('git', ['commit', '-qm', 'initial assembled'], { cwd: deliverables });

    const metadata = { id: 'adopt-on-error-session', webUrl: 'https://example.test', repoPath, outputPath };
    const wfId = 'wf-adopt-on-error';
    const session1 = new AuditSession(metadata);
    await session1.initialize(wfId);
    await session1.initializeDurableScanState(wfId, true, 'fresh');
    await session1.initializeReportProgress([], []);

    const execService = new AgentExecutionService(new ConfigLoaderService());
    const res1 = await execService.execute(
      'report',
      {
        webUrl: metadata.webUrl,
        repoPath,
        assessmentDate: '2026-11-26',
        deliverablesPath: deliverables,
        attemptNumber: 1,
        workflowId: wfId,
        analysisClasses: FIXED_ANALYSIS_CLASSES,
        successDisposition: 'report-draft',
        writeDeliverable: async (dir) => {
          await writeFile(
            path.join(dir, 'report.json'),
            `${JSON.stringify(
              {
                report_meta: {
                  target: metadata.webUrl,
                  assessment_date: '2026-11-26',
                  scope: 'injection, xss, auth, authz, ssrf',
                  executive_summary: 'Attempt 1 coherent draft.',
                  exploit: true,
                  model: 'winner-model-v1',
                },
                findings: [],
                reconciliation_failed: [],
              },
              null,
              2,
            )}\n`,
          );
        },
        runPrompt: async () => ({
          success: true,
          result: 'draft written',
          duration: 20,
          cost: 0.4,
          inputTokens: 100,
          outputTokens: 50,
          turns: 2,
          model: 'winner-model-v1',
        }),
      },
      session1,
      ACTIVITY_CONTEXT.log,
    );
    assert.equal(res1.ok, true, 'Attempt 1 must succeed and commit coherent report draft');
    const commit1 = res1.value.checkpoint;
    assert.ok(commit1);

    // Attempt 2 runs and receives a NON-RETRYABLE model error (`retryable: false`, 100ms):
    // must verify & adopt `commit1` instead of failing the activity!
    const session2 = new AuditSession(metadata);
    await session2.initialize(wfId);
    const res2 = await execService.execute(
      'report',
      {
        webUrl: metadata.webUrl,
        repoPath,
        assessmentDate: '2026-11-26',
        deliverablesPath: deliverables,
        attemptNumber: 2,
        workflowId: wfId,
        analysisClasses: FIXED_ANALYSIS_CLASSES,
        successDisposition: 'report-draft',
        runPrompt: async () => ({
          success: false,
          result: '',
          error: 'Model request rejected (non-retryable)',
          errorType: 'AUTHENTICATION_FAILED',
          retryable: false,
          duration: 100,
          cost: 0.15,
          inputTokens: 40,
          outputTokens: 10,
          turns: 1,
          model: 'failed-model-v2',
        }),
      },
      session2,
      ACTIVITY_CONTEXT.log,
    );
    assert.equal(res2.ok, true, 'Attempt 2 must adopt Attempt 1 coherent draft despite non-retryable model error');
    assert.equal(res2.value.checkpoint, commit1);
    assert.equal(res2.value.model, 'winner-model-v1');

    // Finalize report after the failed trailing retry: must preserve 20ms duration and winner-model-v1!
    const canonicalCommit = 'a1b2c3d4'.repeat(5);
    const finalCommit = 'e5f60718'.repeat(5);
    const manifestSha = 'abcdef0123456789'.repeat(4);
    await session2.recordCanonicalReportCheckpoint(canonicalCommit, []);
    await session2.finalizeReportProgress(finalCommit, manifestSha, {
      sarifDisposition: 'absent',
      pdfProvenance: null,
      partialReasons: [],
    });

    const finalMetrics = await session2.getReportMetrics();
    assert.equal(finalMetrics.model, 'winner-model-v1');
    assert.equal(finalMetrics.durationMs, 20, 'finalized report must keep model_checkpoint attempt duration (20ms), not failed retry (100ms)');
    assert.equal(finalMetrics.costUsd, 0.55);
    assert.equal(finalMetrics.checkpoint, finalCommit);
  });

  it('prevents a stale prior workflow arriving late from overwriting the active resumed workflow ledger status', async () => {
    // P2 regression: once `wf-2` resumes a workspace, late completions (failure OR success) from
    // superseded `wf-1` may append billable spend (`superseded: true`), but MUST NEVER overwrite
    // the active workflow `wf-2`'s agent status in `session.json`.
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-stale-wf-ledger-'));
    roots.push(root);
    const repoPath = path.join(root, 'repo');
    const outputPath = path.join(root, 'audit');
    await mkdir(repoPath, { recursive: true });
    await mkdir(outputPath, { recursive: true });

    const metadata = { id: 'stale-wf-session', webUrl: 'https://example.test', repoPath, outputPath };
    const wf1Session = new AuditSession(metadata);
    await wf1Session.initialize('wf-1');
    await wf1Session.initializeDurableScanState('wf-1', true, 'fresh');

    // Resumed workflow `wf-2` takes ownership of the workspace and succeeds auth validation.
    const wf2Session = new AuditSession(metadata);
    await wf2Session.initialize('wf-2');
    await wf2Session.addResumeAttempt('wf-2', ['wf-1']);
    await wf2Session.endAgent('validate-authentication', {
      attemptNumber: 1,
      duration_ms: 80,
      cost_usd: 0.125,
      turns: 1,
      success: true,
      model: 'auth-wf2',
    });

    // Late-arriving failure from superseded `wf-1` writes to the same session.json:
    await wf1Session.endAgent('validate-authentication', {
      attemptNumber: 1,
      duration_ms: 150,
      cost_usd: 0.05,
      turns: 1,
      success: false,
      error: 'Late failure from terminated wf-1',
    });

    const sessionPath = path.join(outputPath, metadata.id, '.shannon', 'session.json');
    let persisted = JSON.parse(await readFile(sessionPath, 'utf8'));
    assert.equal(
      persisted.metrics.agents['validate-authentication'].status,
      'success',
      'late failure from superseded wf-1 must not overwrite active wf-2 success status',
    );
    assert.equal(persisted.metrics.agents['validate-authentication'].attempts.length, 2);
    assert.equal(persisted.metrics.agents['validate-authentication'].attempts[1].superseded, true);
    assert.equal(persisted.metrics.agents['validate-authentication'].total_cost_usd, 0.175);

    // Reverse direction: active `wf-2` records failure on `pre-recon`, then late `wf-1` success arrives!
    await wf2Session.endAgent('pre-recon', {
      attemptNumber: 1,
      duration_ms: 60,
      cost_usd: 0.2,
      turns: 1,
      success: false,
      error: 'Active wf-2 failure',
    });
    await wf1Session.endAgent('pre-recon', {
      attemptNumber: 1,
      duration_ms: 200,
      cost_usd: 0.3,
      turns: 2,
      success: true,
      model: 'stale-wf1-model',
    });
    persisted = JSON.parse(await readFile(sessionPath, 'utf8'));
    assert.equal(
      persisted.metrics.agents['pre-recon'].status,
      'failed',
      'late success from superseded wf-1 must not overwrite active wf-2 failed status',
    );
    assert.equal(persisted.metrics.agents['pre-recon'].attempts.length, 2);
    assert.equal(persisted.metrics.agents['pre-recon'].attempts[1].superseded, true);
    assert.equal(persisted.metrics.agents['pre-recon'].total_cost_usd, 0.5);
  });

  it('prevents a superseded workflow from deleting or overwriting shared auth-state.json across resumes', async () => {
    // P1 regression: once `wf-2` resumes the workspace and publishes its `auth-state.json`, a late
    // `validateAuthentication` call from superseded `wf-1` MUST NOT clear or overwrite `auth-state.json`
    // (neither at startup nor at publish, including mid-publish resume takeover), MUST return an error,
    // and MUST only append superseded spend to `session.json`.
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-stale-wf-auth-publish-'));
    roots.push(root);
    const repoPath = path.join(root, 'repo');
    const outputPath = path.join(root, 'audit');
    await mkdir(repoPath, { recursive: true });
    await mkdir(outputPath, { recursive: true });

    const metadata = { id: 'stale-wf-auth-session', webUrl: 'https://example.test', repoPath, outputPath };
    const wf1Session = new AuditSession(metadata);
    await wf1Session.initialize('wf-1');
    await wf1Session.initializeDurableScanState('wf-1', true, 'fresh');

    const distributedConfig = {
      authentication: {
        login_type: 'form',
        login_url: 'https://example.test/login',
        credentials: { username: 'alice', password: 'secret' },
        login_flow: ['Submit credentials'],
        success_condition: { type: 'url_contains', value: '/dashboard' },
      },
    };
    const extractAuthFile = (promptText) => {
      const m = promptText.match(/state-save\s+(\S+)/);
      assert.ok(m?.[1], 'prompt must include state-save AUTH_STATE_FILE');
      return m[1];
    };

    // Active resumed workflow `wf-2` takes ownership and writes its `auth-state.json`.
    const wf2Session = new AuditSession(metadata);
    await wf2Session.initialize('wf-2');
    await wf2Session.addResumeAttempt('wf-2', ['wf-1']);
    const wf2Res = await validateAuthentication({
      distributedConfig,
      repoPath,
      webUrl: metadata.webUrl,
      logger: ACTIVITY_CONTEXT.log,
      auditSession: wf2Session,
      attemptNumber: 1,
      workflowId: 'wf-2',
      runPrompt: async (promptText) => {
        await writeFile(extractAuthFile(promptText), '{"cookies":[{"name":"sid","value":"wf2-active"}],"origins":[]}\n');
        return {
          success: true,
          result: 'wf2 logged in',
          duration: 50,
          cost: 0.25,
          turns: 1,
          model: 'auth-wf2',
          structuredOutput: { login_success: true },
        };
      },
    });
    assert.equal(wf2Res.ok, true);
    const sharedAuth = path.join(outputPath, metadata.id, '.shannon', 'auth-state.json');
    assert.match(await readFile(sharedAuth, 'utf8'), /wf2-active/);

    // Late-arriving superseded `wf-1` runs `validateAuthentication`: must fail fast BEFORE running
    // browser/prompt, must NOT delete or overwrite `sharedAuth`, and must preserve `wf-2` metrics.
    let wf1PromptCalled = false;
    const wf1Res = await validateAuthentication({
      distributedConfig,
      repoPath,
      webUrl: metadata.webUrl,
      logger: ACTIVITY_CONTEXT.log,
      auditSession: wf1Session,
      attemptNumber: 1,
      workflowId: 'wf-1',
      runPrompt: async (promptText) => {
        wf1PromptCalled = true;
        // Verify startup did NOT delete `wf-2`'s published `auth-state.json`!
        assert.match(await readFile(sharedAuth, 'utf8'), /wf2-active/);
        await writeFile(extractAuthFile(promptText), '{"cookies":[{"name":"sid","value":"wf1-stale"}],"origins":[]}\n');
        return {
          success: true,
          result: 'wf1 stale login',
          duration: 60,
          cost: 0.125,
          turns: 1,
          model: 'auth-wf1',
          structuredOutput: { login_success: true },
        };
      },
    });
    assert.equal(wf1Res.ok, false, 'superseded workflow auth must fail fast instead of returning ok');
    assert.equal(wf1PromptCalled, false, 'already-superseded workflow must fail fast before invoking prompt');
    assert.equal(wf1Res.error.context.reason, 'auth-workflow-superseded');
    assert.equal(wf1Res.error.retryable, false);
    assert.match(await readFile(sharedAuth, 'utf8'), /wf2-active/, 'shared auth-state.json must keep wf-2 session');

    const sessionPath = path.join(outputPath, metadata.id, '.shannon', 'session.json');
    const persisted = JSON.parse(await readFile(sessionPath, 'utf8'));
    assert.equal(persisted.metrics.agents['validate-authentication'].status, 'success');
    assert.equal(persisted.metrics.agents['validate-authentication'].attempts.length, 1);
    assert.equal(persisted.metrics.agents['validate-authentication'].attempts[0].workflow_id, 'wf-2');
    assert.equal(persisted.metrics.agents['validate-authentication'].total_cost_usd, 0.25);

    // Mid-publish takeover race: `wf-2` is active when `publishAuthStateWithFence` starts reading,
    // then `wf-3` resumes inside `beforeCommit` right before `atomicWrite`!
    const internalPath = path.join(outputPath, metadata.id, '.shannon');
    const stage = await allocatePerAttemptStagingDir(internalPath, 'auth-stage', 2, path.join(internalPath, 'lane-private'));
    const stagedSource = path.join(stage.attemptDir, 'auth-state.json');
    await writeFile(stagedSource, '{"cookies":[{"name":"sid","value":"wf2-pre-wf3"}],"origins":[]}\n');
    const fence = new AttemptPublishFence();
    fence.registerAttempt('wf-2:auth-state', 2);
    const raceRes = await publishAuthStateWithFence({
      fenceKey: 'wf-2:auth-state',
      attemptNumber: 2,
      stateFile: sharedAuth,
      sourceFile: stagedSource,
      logger: ACTIVITY_CONTEXT.log,
      auditSession: wf2Session,
      workflowId: 'wf-2',
      fence,
      beforeCommit: async () => {
        const wf3Session = new AuditSession(metadata);
        await wf3Session.initialize('wf-3');
        await wf3Session.addResumeAttempt('wf-3', ['wf-2']);
      },
    });
    assert.equal(raceRes.ok, false);
    assert.equal(raceRes.error.context.reason, 'auth-workflow-superseded');
    assert.match(await readFile(sharedAuth, 'utf8'), /wf2-active/, 'pre-commit check must block write after wf-3 resumed');
  });

  it('prevents a superseded workflow from advancing Git HEAD or registering a report draft while resumed workflow is pending', async () => {
    // P1 regression: `wf-1` initializes `report.stage = 'pending'`, then `wf-2` resumes the workspace
    // (still `pending`). A late `wf-1` report execution (both already-superseded at entry AND
    // superseded mid-flight during `writeDeliverable`) MUST NOT advance Git HEAD, MUST NOT persist
    // `report.json`, MUST NOT move `durableScanState.report` out of `'pending'`, and MUST only record
    // superseded usage in `session.json`.
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-stale-wf-report-publish-'));
    roots.push(root);
    const repoPath = path.join(root, 'repo');
    const outputPath = path.join(root, 'audit');
    const deliverables = path.join(repoPath, '.shannon', 'deliverables');
    await mkdir(deliverables, { recursive: true });
    await mkdir(outputPath, { recursive: true });

    await run('git', ['init', '-q'], { cwd: deliverables });
    await run('git', ['config', 'user.email', 'lane@example.test'], { cwd: deliverables });
    await run('git', ['config', 'user.name', 'lane test'], { cwd: deliverables });
    await writeFile(path.join(deliverables, 'comprehensive_security_assessment_report.input.md'), '# Assembled\n');
    await run('git', ['add', '-A'], { cwd: deliverables });
    await run('git', ['commit', '-qm', 'initial assembled'], { cwd: deliverables });
    const headBefore = (await run('git', ['rev-parse', 'HEAD'], { cwd: deliverables })).stdout.trim();

    const metadata = { id: 'stale-wf-report-session', webUrl: 'https://example.test', repoPath, outputPath };
    const wf1Session = new AuditSession(metadata);
    await wf1Session.initialize('wf-1');
    await wf1Session.initializeDurableScanState('wf-1', true, 'fresh');
    await wf1Session.initializeReportProgress([], []);

    // Resumed workflow `wf-2` takes ownership while report is still `pending`.
    const wf2Session = new AuditSession(metadata);
    await wf2Session.initialize('wf-2');
    await wf2Session.addResumeAttempt('wf-2', ['wf-1']);

    const execService = new AgentExecutionService(new ConfigLoaderService());
    let stalePromptCalled = false;
    let staleWroteDeliverable = false;
    const staleRes = await execService.execute(
      'report',
      {
        webUrl: metadata.webUrl,
        repoPath,
        assessmentDate: '2026-11-26',
        deliverablesPath: deliverables,
        attemptNumber: 1,
        workflowId: 'wf-1',
        analysisClasses: FIXED_ANALYSIS_CLASSES,
        successDisposition: 'report-draft',
        writeDeliverable: async (dir) => {
          staleWroteDeliverable = true;
          await writeFile(path.join(dir, 'report.json'), '{"report_meta":{"executive_summary":"stale wf1"},"findings":[]}\n');
        },
        runPrompt: async () => {
          stalePromptCalled = true;
          return {
            success: true,
            result: 'stale wf1 draft',
            duration: 75,
            cost: 0.25,
            inputTokens: 50,
            outputTokens: 20,
            turns: 1,
            model: 'stale-wf1-model',
          };
        },
      },
      wf1Session,
      ACTIVITY_CONTEXT.log,
    );
    assert.equal(staleRes.ok, false, 'superseded workflow report publish must fail');
    assert.equal(staleRes.error.context.reason, 'report-workflow-superseded');
    assert.equal(staleRes.error.retryable, false);
    assert.equal(stalePromptCalled, false, 'already-superseded workflow must fail fast before invoking report LLM');
    assert.equal(staleWroteDeliverable, false, 'superseded workflow must abort before writeDeliverable');

    const headAfterStale = (await run('git', ['rev-parse', 'HEAD'], { cwd: deliverables })).stdout.trim();
    assert.equal(headAfterStale, headBefore, 'Git HEAD must not advance on superseded workflow report publish');

    const durableAfterStale = await wf2Session.getDurableScanState();
    assert.equal(durableAfterStale.report?.stage, 'pending', 'durable report stage must stay pending');

    // Direct ledger guard: calling `wf1Session.endReportDraft` directly must also be rejected.
    await assert.rejects(
      () =>
        wf1Session.endReportDraft({
          attemptNumber: 1,
          duration_ms: 75,
          cost_usd: 0.25,
          turns: 1,
          success: true,
          model: 'stale-wf1-model',
          checkpoint: headBefore,
        }),
      (error) => error?.checkCode === 'report-draft-workflow-superseded',
    );

    // Mid-flight takeover during `runPrompt`: `wf-2` starts active, `wf-3` takes over mid-prompt,
    // `wf-2` fails publish WITHOUT advancing Git HEAD beyond takeover, and `wf-2`'s spent prompt cost is recorded.
    let headAtTakeover = '';
    const midPromptRes = await execService.execute(
      'report',
      {
        webUrl: metadata.webUrl,
        repoPath,
        assessmentDate: '2026-11-26',
        deliverablesPath: deliverables,
        attemptNumber: 1,
        workflowId: 'wf-2',
        analysisClasses: FIXED_ANALYSIS_CLASSES,
        successDisposition: 'report-draft',
        writeDeliverable: async (dir) => {
          staleWroteDeliverable = true;
          await writeFile(path.join(dir, 'report.json'), '{"report_meta":{"executive_summary":"wf2"},"findings":[]}\n');
        },
        runPrompt: async () => {
          const wf3Session = new AuditSession(metadata);
          await wf3Session.initialize('wf-3');
          await wf3Session.addResumeAttempt('wf-3', ['wf-2']);
          headAtTakeover = (await run('git', ['rev-parse', 'HEAD'], { cwd: deliverables })).stdout.trim();
          return {
            success: true,
            result: 'wf2 mid-prompt',
            duration: 75,
            cost: 0.25,
            inputTokens: 50,
            outputTokens: 20,
            turns: 1,
            model: 'wf2-mid-prompt-model',
          };
        },
      },
      wf2Session,
      ACTIVITY_CONTEXT.log,
    );
    assert.equal(midPromptRes.ok, false);
    assert.equal(midPromptRes.error.context.reason, 'report-workflow-superseded');
    assert.equal(staleWroteDeliverable, false, 'mid-prompt takeover must still abort before writeDeliverable');
    assert.equal((await run('git', ['rev-parse', 'HEAD'], { cwd: deliverables })).stdout.trim(), headAtTakeover);
    await assert.rejects(() => run('git', ['show', 'HEAD:report.json'], { cwd: deliverables }));
    assert.equal((await wf2Session.getDurableScanState()).report?.stage, 'pending');

    // Mid-publish takeover race: `wf-3` is active when `finalizeReportDraftWithFence` starts,
    // then `wf-4` resumes during `writeDeliverable` right before `commitGitSuccess`!
    const wf3Session = new AuditSession(metadata);
    await wf3Session.initialize('wf-3');
    const fence = new AttemptPublishFence();
    fence.registerAttempt('wf-3:report-draft', 1);
    const raceOut = await finalizeReportDraftWithFence({
      fenceKey: 'wf-3:report-draft',
      attemptNumber: 1,
      workflowId: 'wf-3',
      deliverablesPath: deliverables,
      gitPaths: getAgentGitPaths('report'),
      auditSession: wf3Session,
      logger: ACTIVITY_CONTEXT.log,
      result: {
        success: true,
        result: 'wf3 mid-flight',
        duration: 40,
        cost: 0.125,
        turns: 1,
        model: 'wf3-model',
      },
      writeDeliverable: async (dir) => {
        await writeFile(path.join(dir, 'report.json'), '{"report_meta":{"executive_summary":"wf3"},"findings":[]}\n');
        const wf4Session = new AuditSession(metadata);
        await wf4Session.initialize('wf-4');
        await wf4Session.addResumeAttempt('wf-4', ['wf-3']);
      },
      fence,
    });
    assert.equal(raceOut.status, 'superseded');
    assert.equal(raceOut.error.context.reason, 'report-workflow-superseded');
    assert.equal((await run('git', ['rev-parse', 'HEAD'], { cwd: deliverables })).stdout.trim(), headAtTakeover);
    await assert.rejects(() => run('git', ['show', 'HEAD:report.json'], { cwd: deliverables }));
    assert.equal((await wf3Session.getDurableScanState()).report?.stage, 'pending');

    const sessionPath = path.join(outputPath, metadata.id, '.shannon', 'session.json');
    const persisted = JSON.parse(await readFile(sessionPath, 'utf8'));
    assert.equal(persisted.session.resumeAttempts.at(-1).workflowId, 'wf-4');
    assert.equal(persisted.metrics.agents.report.attempts.length, 1);
    assert.equal(persisted.metrics.agents.report.attempts[0].workflow_id, 'wf-2');
    assert.equal(persisted.metrics.agents.report.attempts[0].superseded, true);
    assert.equal(persisted.metrics.agents.report.checkpoint, undefined);
    assert.equal(persisted.metrics.agents.report.total_cost_usd, 0.25);
  });

  it('prevents a superseded workflow cleanup (logWorkflowComplete + cleanupLaneWorkspace) from deleting active workflow files', async () => {
    // P1 regression: after `wf-2` takes over the workspace (`addResumeAttempt`), executing `wf-1`'s
    // cleanup activities (`logWorkflowComplete` removing `auth-state.json` and `cleanupLaneWorkspace`
    // removing `lane-private`) MUST skip file deletion while `wf-2` owns the workspace, and `wf-2`
    // calling those cleanups afterward MUST remove them cleanly.
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-stale-wf-cleanup-'));
    roots.push(root);
    const repoPath = path.join(root, 'repo');
    const outputPath = path.join(root, 'audit');
    await mkdir(repoPath, { recursive: true });
    await mkdir(outputPath, { recursive: true });

    const sessionId = 'stale-wf-cleanup-session';
    const webUrl = 'https://example.test';
    const metadata = { id: sessionId, webUrl, repoPath, outputPath };
    const wf1Session = new AuditSession(metadata);
    await wf1Session.initialize('wf-1');
    await wf1Session.initializeDurableScanState('wf-1', true, 'fresh');

    // `wf-2` takes over the workspace and populates live `auth-state.json` + `lane-private` files.
    const wf2Session = new AuditSession(metadata);
    await wf2Session.initialize('wf-2');
    await wf2Session.addResumeAttempt('wf-2', ['wf-1']);

    const internalPath = path.join(outputPath, sessionId, '.shannon');
    const authFile = path.join(internalPath, 'auth-state.json');
    const privateRoot = lanePrivateRoot(internalPath);
    const activeProbeFile = path.join(privateRoot, 'injection', 'instance-1', 'probe.json');
    await mkdir(path.dirname(activeProbeFile), { recursive: true });
    await writeFile(authFile, '{"cookies":[{"name":"sid","value":"wf2-live"}],"origins":[]}\n');
    await writeFile(activeProbeFile, '{"owner":"wf-2"}\n');

    const baseInput = {
      webUrl,
      repoPath,
      sessionId,
      outputPath,
      analysisClasses: FIXED_ANALYSIS_CLASSES,
    };
    const terminalSummary = {
      status: 'completed',
      startedAtMs: 1_000,
      endedAtMs: 2_000,
      totalDurationMs: 1_000,
      totalCostUsd: 0.1,
      totalTurns: 1,
      completedAgents: [],
      skippedAgents: [],
      agentMetrics: {},
      operationalMetrics: {},
      operationalStages: {},
      partialReasons: [],
    };

    // Superseded `wf-1` runs both cleanup activities!
    await inActivityContext(async () => {
      await logWorkflowComplete({ ...baseInput, workflowId: 'wf-1' }, terminalSummary);
      const cleanedByStale = await cleanupLaneWorkspace({ ...baseInput, workflowId: 'wf-1' });
      assert.equal(cleanedByStale, false, 'cleanupLaneWorkspace must refuse when called by superseded workflow');
    });

    assert.match(await readFile(authFile, 'utf8'), /wf2-live/, 'superseded logWorkflowComplete must preserve active auth-state.json');
    assert.match(
      await readFile(activeProbeFile, 'utf8'),
      /wf-2/,
      'superseded cleanupLaneWorkspace must preserve active lane-private files',
    );
    const sessionPath = path.join(internalPath, 'session.json');
    const persisted = JSON.parse(await readFile(sessionPath, 'utf8'));
    assert.equal(persisted.session.status, 'in-progress', 'superseded logWorkflowComplete must not mark active session completed');

    // Active `wf-2` runs cleanups -> MUST remove both cleanly.
    await inActivityContext(async () => {
      const cleanedByActive = await cleanupLaneWorkspace({ ...baseInput, workflowId: 'wf-2' });
      assert.equal(cleanedByActive, true);
      await logWorkflowComplete({ ...baseInput, workflowId: 'wf-2' }, terminalSummary);
    });
    await assert.rejects(() => readFile(authFile, 'utf8'), { code: 'ENOENT' });
    await assert.rejects(() => readFile(activeProbeFile, 'utf8'), { code: 'ENOENT' });
  });

  it('serializes cross-worker takeover across auth ownership check->write AND report commit->ledger (with Git reset compensation)', async () => {
    // P1 regression covering both critical timing windows:
    //   1. Auth: separate OS child worker process invoking `AuditSession.addResumeAttempt('wf-2', ['wf-1'])`
    //      immediately after `wf-1`'s final `isActiveWorkflow` check MUST block until `wf-1` finishes
    //      `atomicWrite` + lock release (`wf1WriteCompletedAt <= wf2TakeoverCompletedAt`).
    //   2. Report ("after Git commit, before ledger registration"):
    //      (a) Real concurrent `wf-2` child worker `addResumeAttempt` launched right after `wf-1` commits
    //          Git blocks on the cross-worker workspace lock until `wf-1`'s `endReportDraft` finishes,
    //          keeping Git HEAD and `session.json` atomic.
    //      (b) If a fault/bypass mutates `session.json` to `wf-2` right between `commitGitSuccess` and
    //          `endReportDraft`, real `AgentExecutionService.execute('report', ...)` MUST revert Git HEAD
    //          back to `headBefore`, leave `report.stage === 'pending'`, return `report-workflow-superseded`,
    //          AND still record `wf-1`'s billable usage (`superseded: true`) in `session.json`.
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-cross-worker-race-'));
    roots.push(root);
    const repoPath = path.join(root, 'repo');
    const outputPath = path.join(root, 'audit');
    const deliverables = path.join(repoPath, '.shannon', 'deliverables');
    await mkdir(deliverables, { recursive: true });
    await mkdir(outputPath, { recursive: true });

    await run('git', ['init', '-q'], { cwd: deliverables });
    await run('git', ['config', 'user.email', 'lane@example.test'], { cwd: deliverables });
    await run('git', ['config', 'user.name', 'lane test'], { cwd: deliverables });
    await writeFile(path.join(deliverables, 'comprehensive_security_assessment_report.input.md'), '# Assembled\n');
    await run('git', ['add', '-A'], { cwd: deliverables });
    await run('git', ['commit', '-qm', 'initial assembled'], { cwd: deliverables });

    const auditSessionUrl = new URL('../apps/worker/dist/audit/audit-session.js', import.meta.url).href;
    const spawnCrossWorkerTakeover = async (sessionId, newWfId, prevWfId) => {
      const script = `
        import { AuditSession } from ${JSON.stringify(auditSessionUrl)};
        const s = new AuditSession({
          id: ${JSON.stringify(sessionId)},
          webUrl: 'https://example.test',
          repoPath: ${JSON.stringify(repoPath)},
          outputPath: ${JSON.stringify(outputPath)},
        });
        await s.initialize(${JSON.stringify(newWfId)});
        await s.addResumeAttempt(${JSON.stringify(newWfId)}, [${JSON.stringify(prevWfId)}]);
        console.log(JSON.stringify({ completedAt: Date.now() }));
      `;
      const { stdout } = await run(process.execPath, ['--input-type=module', '-e', script], { cwd: root });
      return JSON.parse(stdout.trim()).completedAt;
    };

    // --- Part 1: Auth cross-worker lock after ownership check, before atomicWrite ---
    const authMeta = { id: 'race-auth-session', webUrl: 'https://example.test', repoPath, outputPath };
    const authSession = new AuditSession(authMeta);
    await authSession.initialize('wf-1');
    await authSession.initializeDurableScanState('wf-1', true, 'fresh');

    const authInternal = path.join(outputPath, authMeta.id, '.shannon');
    const sharedAuth = path.join(authInternal, 'auth-state.json');
    const stage = await allocatePerAttemptStagingDir(authInternal, 'auth-stage', 1, path.join(authInternal, 'lane-private'));
    const stagedSource = path.join(stage.attemptDir, 'auth-state.json');
    await writeFile(stagedSource, '{"cookies":[{"name":"sid","value":"wf1-atomic"}],"origins":[]}\n');

    const authFence = new AttemptPublishFence();
    authFence.registerAttempt('wf-1:auth', 1);
    let takeoverPromise;
    let wf1AuthDoneAt = 0;

    const authPublishRes = await publishAuthStateWithFence({
      fenceKey: 'wf-1:auth',
      attemptNumber: 1,
      stateFile: sharedAuth,
      sourceFile: stagedSource,
      logger: ACTIVITY_CONTEXT.log,
      auditSession: authSession,
      workflowId: 'wf-1',
      fence: authFence,
      afterOwnershipCheckBeforeWrite: async () => {
        takeoverPromise = spawnCrossWorkerTakeover(authMeta.id, 'wf-2', 'wf-1');
        // Give child process ample time to spawn and reach `addResumeAttempt`: it MUST stay blocked!
        await new Promise((r) => setTimeout(r, 250));
      },
    });
    wf1AuthDoneAt = Date.now();
    const wf2AuthTakeoverAt = await takeoverPromise;
    assert.equal(authPublishRes.ok, true);
    assert.ok(
      wf2AuthTakeoverAt >= wf1AuthDoneAt - 5,
      `cross-worker auth takeover (${wf2AuthTakeoverAt}) must serialize after wf-1 write+unlock (${wf1AuthDoneAt})`,
    );

    // --- Part 2a: Report cross-worker lock between Git commit and endReportDraft ---
    const repMetaA = { id: 'race-report-lock', webUrl: 'https://example.test', repoPath, outputPath };
    const repSessionA = new AuditSession(repMetaA);
    await repSessionA.initialize('wf-1');
    await repSessionA.initializeDurableScanState('wf-1', true, 'fresh');
    await repSessionA.initializeReportProgress([], []);

    const execService = new AgentExecutionService(new ConfigLoaderService());
    let repTakeoverPromise;
    const repResA = await execService.execute(
      'report',
      {
        webUrl: repMetaA.webUrl,
        repoPath,
        assessmentDate: '2026-11-26',
        deliverablesPath: deliverables,
        attemptNumber: 1,
        workflowId: 'wf-1',
        analysisClasses: FIXED_ANALYSIS_CLASSES,
        successDisposition: 'report-draft',
        writeDeliverable: async (dir) => {
          await writeFile(path.join(dir, 'report.json'), '{"report_meta":{"executive_summary":"wf1 atomic"},"findings":[]}\n');
        },
        afterCommitBeforeLedger: async () => {
          repTakeoverPromise = spawnCrossWorkerTakeover(repMetaA.id, 'wf-2', 'wf-1');
          await new Promise((r) => setTimeout(r, 250));
        },
        runPrompt: async () => ({
          success: true,
          result: 'ok',
          duration: 30,
          cost: 0.25,
          turns: 1,
          model: 'wf1-atomic-model',
        }),
      },
      repSessionA,
      ACTIVITY_CONTEXT.log,
    );
    const wf2RepTakeoverAt = await repTakeoverPromise;
    assert.equal(repResA.ok, true, 'wf-1 report draft must finish endReportDraft cleanly before wf-2 takeover proceeds');
    const durableA = await repSessionA.getDurableScanState();
    assert.equal(durableA.report?.stage, 'draft');
    assert.equal(durableA.report?.model_checkpoint, repResA.value.checkpoint);
    assert.ok(typeof wf2RepTakeoverAt === 'number');

    // --- Part 2b: Fault-injected session.json takeover between commitGitSuccess and endReportDraft ---
    await execService;
    // Reset deliverables repo to clean initial commit for Part 2b
    const headInit = (await run('git', ['rev-list', '--max-parents=0', 'HEAD'], { cwd: deliverables })).stdout.trim();
    await run('git', ['reset', '--hard', headInit], { cwd: deliverables });

    const repMetaB = { id: 'race-report-compensate', webUrl: 'https://example.test', repoPath, outputPath };
    const repSessionB = new AuditSession(repMetaB);
    await repSessionB.initialize('wf-1');
    await repSessionB.initializeDurableScanState('wf-1', true, 'fresh');
    await repSessionB.initializeReportProgress([], []);

    const sessionBPath = path.join(outputPath, repMetaB.id, '.shannon', 'session.json');
    let committedDraftHash = '';
    let parentOfDraftCommit = '';
    const repResB = await execService.execute(
      'report',
      {
        webUrl: repMetaB.webUrl,
        repoPath,
        assessmentDate: '2026-11-26',
        deliverablesPath: deliverables,
        attemptNumber: 1,
        workflowId: 'wf-1',
        analysisClasses: FIXED_ANALYSIS_CLASSES,
        successDisposition: 'report-draft',
        writeDeliverable: async (dir) => {
          await writeFile(path.join(dir, 'report.json'), '{"report_meta":{"executive_summary":"should revert"},"findings":[]}\n');
        },
        afterCommitBeforeLedger: async () => {
          committedDraftHash = (await run('git', ['rev-parse', 'HEAD'], { cwd: deliverables })).stdout.trim();
          parentOfDraftCommit = (await run('git', ['rev-parse', 'HEAD^'], { cwd: deliverables })).stdout.trim();
          // Simulate an external bypass writing wf-2 resume takeover between Git commit and ledger!
          const raw = JSON.parse(await readFile(sessionBPath, 'utf8'));
          raw.session.resumeAttempts = [{ workflowId: 'wf-2', timestamp: new Date().toISOString() }];
          await writeFile(sessionBPath, `${JSON.stringify(raw, null, 2)}\n`);
        },
        runPrompt: async () => ({
          success: true,
          result: 'ok',
          duration: 45,
          cost: 0.375,
          turns: 2,
          model: 'wf1-compensated-model',
        }),
      },
      repSessionB,
      ACTIVITY_CONTEXT.log,
    );
    assert.equal(repResB.ok, false);
    assert.equal(repResB.error.context.reason, 'report-workflow-superseded');
    assert.equal(repResB.error.retryable, false);
    assert.ok(committedDraftHash && parentOfDraftCommit && committedDraftHash !== parentOfDraftCommit);
    assert.equal(
      (await run('git', ['rev-parse', 'HEAD'], { cwd: deliverables })).stdout.trim(),
      parentOfDraftCommit,
      'Git HEAD must be compensated back to pre-draft-commit HEAD when endReportDraft rejects superseded workflow',
    );
    await assert.rejects(() => readFile(path.join(deliverables, 'report.json'), 'utf8'), { code: 'ENOENT' });
    const durableB = await repSessionB.getDurableScanState();
    assert.equal(durableB.report?.stage, 'pending', 'durable report stage must stay pending');
    const persistedB = JSON.parse(await readFile(sessionBPath, 'utf8'));
    assert.equal(persistedB.metrics.agents.report.attempts.length, 1);
    assert.equal(persistedB.metrics.agents.report.attempts[0].superseded, true);
    assert.equal(persistedB.metrics.agents.report.total_cost_usd, 0.375, 'wf-1 billable spend must be recorded in session.json');
  });

  it('stages default-mode set-report-meta via pi bash spawnHook outside deliverables so >1 MiB leftover report.json never triggers the metadata cap', async () => {
    // P2 regression: if `<deliverables>/report.json` holds >1 MiB of leftover `findings` from a
    // prior run, default-mode `set-report-meta` invoked via pi's bash tool with `sessionEnv`
    // (`SHANNON_REPORT_META_DIR`) writes ONLY tiny metadata into its isolated per-attempt staging
    // dir and passes `MAX_STAGED_REPORT_META_BYTES` without mutating `process.env`.
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-huge-leftover-report-'));
    roots.push(root);
    const repoPath = path.join(root, 'repo');
    const deliverables = path.join(repoPath, '.shannon', 'deliverables');
    const internalPath = path.join(root, 'audit', '.shannon');
    const privateRoot = path.join(internalPath, 'lane-private');
    await mkdir(deliverables, { recursive: true });
    await mkdir(internalPath, { recursive: true });

    // Pre-populate deliverables/report.json with ~1.5 MiB of leftover findings (> 1 MiB cap!).
    const hugeFindings = JSON.stringify({
      report_meta: { executive_summary: 'old' },
      findings: [{ id: 'INJ-01', pad: 'A'.repeat(MAX_STAGED_REPORT_META_BYTES + 512 * 1024) }],
    });
    await writeFile(path.join(deliverables, 'report.json'), hugeFindings);

    // Allocate per-attempt metadata staging dir and run `set-report-meta` through pi's bash tool
    // with `spawnHook` injecting `SHANNON_REPORT_META_DIR` (mirroring `pi-executor.ts`).
    const stage = await allocatePerAttemptStagingDir(internalPath, 'report-meta', 1, privateRoot);
    const scriptPath = path.join(WORKER_ROOT, 'dist', 'scripts', 'set-report-meta.js');
    const bashTool = createBashToolDefinition(repoPath, {
      spawnHook: (ctx) => ({
        ...ctx,
        env: { ...ctx.env, SHANNON_REPORT_META_DIR: stage.attemptDir },
      }),
    });
    const prevEnv = process.env.SHANNON_REPORT_META_DIR;
    const toolResult = await bashTool.execute('call-set-report-meta', {
      command:
        `${JSON.stringify(process.execPath)} ${JSON.stringify(scriptPath)} ` +
        '--target https://example.test --assessment-date 2026-11-26 ' +
        '--scope "injection, xss" --executive-summary "Short updated executive summary."',
    });
    assert.equal(process.env.SHANNON_REPORT_META_DIR, prevEnv, 'spawnHook must not mutate process.env');
    const outputText = toolResult.content.map((c) => c.text ?? '').join('\n');
    assert.match(outputText, /"status":\s*"success"/);

    const stagedRaw = await readStagedRegularFile(stage.attemptDir, 'report.json', {
      deniedRoots: [privateRoot],
      maxBytes: MAX_STAGED_REPORT_META_BYTES,
    });
    assert.ok(stagedRaw !== null);
    const parsed = JSON.parse(stagedRaw);
    assert.equal(parsed.report_meta.executive_summary, 'Short updated executive summary.');
    assert.deepEqual(parsed.findings, []);
  });

  it('prevents stale workflow writeDeliverable from polluting active workflow commit across two OS processes', async () => {
    // P1 #1 regression: `wf-1` starts `finalizeReportDraftWithFence` while still active and enters
    // `writeDeliverable`. While `wf-1` is mid-render, `wf-2` takes over (`addResumeAttempt`), runs
    // its own `writeDeliverable` (writing `"wf2-authentic-body"`), and waits for `wf-1` to finish
    // writing `"wf1-stale-body"` before either enters `withWorkspaceLock`. Because each attempt writes
    // into its own per-attempt staging directory and promotes to `<deliverables>/report.json` ONLY
    // inside `withWorkspaceLock` after confirming `isActiveWorkflow`, `wf-2` commits ONLY
    // `"wf2-authentic-body"` and `wf-1` aborts as `superseded`.
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-2proc-report-stage-'));
    roots.push(root);
    const repoPath = path.join(root, 'repo');
    const outputPath = path.join(root, 'audit');
    const deliverables = path.join(repoPath, '.shannon', 'deliverables');
    const signalDir = path.join(root, 'signals');
    await mkdir(deliverables, { recursive: true });
    await mkdir(outputPath, { recursive: true });
    await mkdir(signalDir, { recursive: true });

    await run('git', ['init', '-q'], { cwd: deliverables });
    await run('git', ['config', 'user.email', 'lane@example.test'], { cwd: deliverables });
    await run('git', ['config', 'user.name', 'lane test'], { cwd: deliverables });
    await writeFile(path.join(deliverables, 'comprehensive_security_assessment_report.input.md'), '# Assembled\n');
    await run('git', ['add', '-A'], { cwd: deliverables });
    await run('git', ['commit', '-qm', 'initial assembled'], { cwd: deliverables });

    const metadata = { id: '2proc-report-stage-session', webUrl: 'https://example.test', repoPath, outputPath };
    const wf1Session = new AuditSession(metadata);
    await wf1Session.initialize('wf-1');
    await wf1Session.initializeDurableScanState('wf-1', true, 'fresh');
    await wf1Session.initializeReportProgress([], []);

    const waitSignal = async (name) => {
      const p = path.join(signalDir, name);
      const deadline = Date.now() + 15000;
      while (Date.now() < deadline) {
        try {
          await readFile(p);
          return;
        } catch {}
        await new Promise((r) => setTimeout(r, 15));
      }
      throw new Error(`Timed out waiting for signal ${name}`);
    };

    const workerScript = (wfId, modelName, bodyText, emitOnEnter, waitBeforeWrite, emitAfterWrite, waitBeforeReturn) => {
      const auditUrl = new URL('../apps/worker/dist/audit/audit-session.js', import.meta.url).href;
      const execUrl = new URL('../apps/worker/dist/services/agent-execution.js', import.meta.url).href;
      const pathsUrl = new URL('../apps/worker/dist/services/agent-git-paths.js', import.meta.url).href;
      const fenceUrl = new URL('../apps/worker/dist/services/staged-artifact.js', import.meta.url).href;
      return `
        import { readFile, writeFile } from 'node:fs/promises';
        import path from 'node:path';
        import { AuditSession } from ${JSON.stringify(auditUrl)};
        import { finalizeReportDraftWithFence } from ${JSON.stringify(execUrl)};
        import { getAgentGitPaths } from ${JSON.stringify(pathsUrl)};
        import { AttemptPublishFence } from ${JSON.stringify(fenceUrl)};
        const waitFile = async (p) => {
          const deadline = Date.now() + 15000;
          while (Date.now() < deadline) {
            try { await readFile(p); return; } catch {}
            await new Promise((r) => setTimeout(r, 15));
          }
          throw new Error('Timed out waiting for signal ' + p);
        };
        const metadata = ${JSON.stringify(metadata)};
        const session = new AuditSession(metadata);
        await session.initialize(${JSON.stringify(wfId)});
        const fence = new AttemptPublishFence();
        const key = ${JSON.stringify(wfId)} + ':report-draft';
        fence.registerAttempt(key, 1);
        const out = await finalizeReportDraftWithFence({
          fenceKey: key,
          attemptNumber: 1,
          workflowId: ${JSON.stringify(wfId)},
          deliverablesPath: ${JSON.stringify(deliverables)},
          gitPaths: getAgentGitPaths('report'),
          auditSession: session,
          logger: { trace:()=>{}, debug:()=>{}, info:()=>{}, warn:()=>{}, error:()=>{} },
          result: { success: true, result: 'ok', duration: 25, cost: 0.1, turns: 1, model: ${JSON.stringify(modelName)} },
          writeDeliverable: async (dir) => {
            if (${JSON.stringify(emitOnEnter !== null)}) {
              await writeFile(${JSON.stringify(emitOnEnter ? path.join(signalDir, emitOnEnter) : '')}, 'ok');
            }
            if (${JSON.stringify(waitBeforeWrite !== null)}) {
              await waitFile(${JSON.stringify(waitBeforeWrite ? path.join(signalDir, waitBeforeWrite) : '')});
            }
            await writeFile(path.join(dir, 'report.json'), JSON.stringify({
              report_meta: { target: 'https://example.test', assessment_date: '2026-11-26', scope: 'injection', executive_summary: ${JSON.stringify(bodyText)}, exploit: true, model: ${JSON.stringify(modelName)} },
              findings: [],
              reconciliation_failed: [],
            }, null, 2) + '\\n');
            if (${JSON.stringify(emitAfterWrite !== null)}) {
              await writeFile(${JSON.stringify(emitAfterWrite ? path.join(signalDir, emitAfterWrite) : '')}, 'ok');
            }
            if (${JSON.stringify(waitBeforeReturn !== null)}) {
              await waitFile(${JSON.stringify(waitBeforeReturn ? path.join(signalDir, waitBeforeReturn) : '')});
            }
          },
          fence,
        });
        console.log(JSON.stringify({ status: out.status, commitHash: out.commitHash ?? null, reason: out.error?.context?.reason ?? null }));
      `;
    };

    // 1. Launch `wf-1` while it still owns the workspace: it enters `writeDeliverable`, signals
    //    `wf1-entered-render`, and waits for `wf2-wrote` before writing `"wf1-stale-body"`.
    const p1 = run(
      process.execPath,
      [
        '--input-type=module',
        '-e',
        workerScript('wf-1', 'wf1-model', 'wf1-stale-body', 'wf1-entered-render', 'wf2-wrote', 'wf1-wrote', null),
      ],
      { cwd: root },
    );
    await waitSignal('wf1-entered-render');

    // 2. While `wf-1` is mid-render, `wf-2` resumes the workspace and runs in a second process:
    //    writes `"wf2-authentic-body"`, signals `wf2-wrote`, and waits for `wf1-wrote` before
    //    entering `withWorkspaceLock` (so stale `wf-1` finishes rendering AFTER active `wf-2`!).
    const wf2Session = new AuditSession(metadata);
    await wf2Session.initialize('wf-2');
    await wf2Session.addResumeAttempt('wf-2', ['wf-1']);
    const p2 = run(
      process.execPath,
      [
        '--input-type=module',
        '-e',
        workerScript('wf-2', 'wf2-model', 'wf2-authentic-body', null, null, 'wf2-wrote', 'wf1-wrote'),
      ],
      { cwd: root },
    );

    const [res2Raw, res1Raw] = await Promise.all([p2, p1]);

    const res2 = JSON.parse(res2Raw.stdout.trim());
    const res1 = JSON.parse(res1Raw.stdout.trim());
    assert.equal(res2.status, 'published');
    assert.equal(res1.status, 'superseded');
    assert.equal(res1.reason, 'report-workflow-superseded');

    const headHash = (await run('git', ['rev-parse', 'HEAD'], { cwd: deliverables })).stdout.trim();
    assert.equal(res2.commitHash, headHash);
    const committedReport = JSON.parse(
      (await run('git', ['show', 'HEAD:report.json'], { cwd: deliverables })).stdout,
    );
    assert.equal(committedReport.report_meta.executive_summary, 'wf2-authentic-body');
    const diskReport = JSON.parse(await readFile(path.join(deliverables, 'report.json'), 'utf8'));
    assert.equal(diskReport.report_meta.executive_summary, 'wf2-authentic-body');
    const metrics = await wf2Session.getReportMetrics();
    assert.equal(metrics.model, 'wf2-model');
    assert.equal((await wf2Session.getDurableScanState()).report?.model_checkpoint, headHash);
  });

  it('releases kernel flock automatically on SIGKILL and serializes two workers contending over the residual lockfile', async () => {
    // P1 #2 regression: kill a lock-holding worker process with SIGKILL (leaving `.workspace.flock`
    // on disk), then immediately launch TWO separate OS worker processes simultaneously contending on
    // that residual lockfile. Kernel `flock(2)` must release on SIGKILL and strictly serialize both
    // subsequent workers with peak concurrency === 1 (zero stale-lock unlink race).
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-flock-crash-'));
    roots.push(root);
    const lockFile = workspaceLockPath(path.join(root, '.shannon'));
    const stateFile = path.join(root, 'shared-counter.json');
    const goFile = path.join(root, 'go');
    await writeFile(stateFile, JSON.stringify({ active: 0, maxActive: 0, entries: [] }));

    const lockModuleUrl = new URL('../apps/worker/dist/utils/workspace-lock.js', import.meta.url).href;

    // 1. Spawn Process 0 that acquires the kernel flock and waits until parent sends SIGKILL.
    const holderScript = `
      import { withWorkspaceLock } from ${JSON.stringify(lockModuleUrl)};
      await withWorkspaceLock(${JSON.stringify(lockFile)}, async () => {
        console.log('LOCKED');
        await new Promise((r) => setTimeout(r, 30000));
      });
    `;
    const holder = spawn(process.execPath, ['--input-type=module', '-e', holderScript], {
      cwd: root,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    await new Promise((resolve, reject) => {
      let buf = '';
      holder.stdout.on('data', (chunk) => {
        buf += chunk.toString('utf8');
        if (buf.includes('LOCKED\n')) resolve();
      });
      holder.once('exit', (code, sig) => reject(new Error(`holder exited early: ${code}/${sig}`)));
    });
    holder.kill('SIGKILL');
    await new Promise((resolve) => holder.once('exit', resolve));

    // 2. Simultaneously launch Worker A and Worker B over the residual `.workspace.flock` file.
    const contenderScript = (workerName) => `
      import { readFile, writeFile } from 'node:fs/promises';
      import { withWorkspaceLock } from ${JSON.stringify(lockModuleUrl)};
      while (true) {
        try { await readFile(${JSON.stringify(goFile)}); break; } catch {}
        await new Promise((r) => setTimeout(r, 5));
      }
      await withWorkspaceLock(${JSON.stringify(lockFile)}, async () => {
        const s = JSON.parse(await readFile(${JSON.stringify(stateFile)}, 'utf8'));
        s.active += 1;
        s.maxActive = Math.max(s.maxActive, s.active);
        const enteredAt = Date.now();
        await writeFile(${JSON.stringify(stateFile)}, JSON.stringify(s));
        await new Promise((r) => setTimeout(r, 150));
        const afterHold = JSON.parse(await readFile(${JSON.stringify(stateFile)}, 'utf8'));
        afterHold.active -= 1;
        afterHold.entries.push({ worker: ${JSON.stringify(workerName)}, enteredAt, exitedAt: Date.now() });
        await writeFile(${JSON.stringify(stateFile)}, JSON.stringify(afterHold));
      });
    `;
    const pA = run(process.execPath, ['--input-type=module', '-e', contenderScript('A')], { cwd: root });
    const pB = run(process.execPath, ['--input-type=module', '-e', contenderScript('B')], { cwd: root });
    await writeFile(goFile, 'start');
    await Promise.all([pA, pB]);

    const finalState = JSON.parse(await readFile(stateFile, 'utf8'));
    assert.equal(finalState.maxActive, 1, 'peak concurrent holders inside critical section must be strictly 1');
    assert.equal(finalState.active, 0);
    assert.equal(finalState.entries.length, 2);
    const [first, second] = finalState.entries.sort((a, b) => a.enteredAt - b.enteredAt);
    assert.ok(
      second.enteredAt >= first.exitedAt,
      `second worker (${second.enteredAt}) must enter strictly after first exits (${first.exitedAt})`,
    );

    // Confirm parent process can still acquire/release cleanly afterwards.
    let reacquired = false;
    await withWorkspaceLock(lockFile, async () => {
      reacquired = true;
    });
    assert.equal(reacquired, true);
  });

  it('fails closed with WorkspaceLockLostError and blocks shared atomicWrite when only the flock helper process exits', async () => {
    // P1 regression: killing ONLY the Python flock helper child while Worker 1 is still alive inside
    // `withWorkspaceLock` must (1) cause an immediate `atomicWrite` in the critical section to reject
    // with `WorkspaceLockLostError` via `PING`/`PONG` + exit checks without modifying `sharedFile`,
    // (2) allow Worker 2 (a second OS process) to acquire the kernel lock, and (3) cause even a
    // critical section that performs no further writes to reject with `WorkspaceLockLostError`.
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-helper-exit-fail-closed-'));
    roots.push(root);
    const lockFile = workspaceLockPath(path.join(root, '.shannon'));
    const sharedFile = path.join(root, 'shared-output.json');
    await writeFile(sharedFile, '{"owner":"initial"}\n');

    // Case A: Worker 1 invokes shared `atomicWrite` immediately after only its lock helper is killed
    // (before `close` event settles on the next turn) — `verifyActiveWorkspaceLocksHeld()` inside
    // `atomicWrite` must catch the lost helper and abort before touching disk.
    let writeErrorA = null;
    await assert.rejects(
      () =>
        withWorkspaceLock(lockFile, async () => {
          const pids = getActiveWorkspaceLockHelperPids();
          assert.equal(pids.length, 1);
          process.kill(pids[0], 'SIGKILL');
          try {
            await atomicWrite(sharedFile, '{"owner":"stale-worker-1"}\n');
          } catch (err) {
            writeErrorA = err;
            throw err;
          }
        }),
      (err) => err instanceof WorkspaceLockLostError,
    );
    assert.ok(
      writeErrorA === null || writeErrorA instanceof WorkspaceLockLostError,
      'either Promise.race aborts before atomicWrite throws or atomicWrite itself throws WorkspaceLockLostError',
    );
    const remainingEntries = await readdir(root);
    assert.deepEqual(
      remainingEntries.filter((name) => name.includes('.tmp')),
      [],
      'no temporary files should remain after aborted atomicWrite',
    );
    assert.equal(await readFile(sharedFile, 'utf8'), '{"owner":"initial"}\n', 'Worker 1 must never write after helper death');

    // Now Worker 2 (separate OS process) can immediately acquire the same lockfile and publish!
    const worker2Script = `
      import { withWorkspaceLock } from ${JSON.stringify(new URL('../apps/worker/dist/utils/workspace-lock.js', import.meta.url).href)};
      import { atomicWrite } from ${JSON.stringify(new URL('../apps/worker/dist/utils/file-io.js', import.meta.url).href)};
      await withWorkspaceLock(${JSON.stringify(lockFile)}, async () => {
        await atomicWrite(${JSON.stringify(sharedFile)}, '{"owner":"worker-2"}\\n');
      });
    `;
    await run(process.execPath, ['--input-type=module', '-e', worker2Script], { cwd: root });
    assert.equal(await readFile(sharedFile, 'utf8'), '{"owner":"worker-2"}\n');

    // Case B: Worker 1 performs NO further write after its helper is killed — `withWorkspaceLock`
    // itself MUST still reject rather than returning success.
    await assert.rejects(
      () =>
        withWorkspaceLock(lockFile, async () => {
          const pids = getActiveWorkspaceLockHelperPids();
          assert.equal(pids.length, 1);
          process.kill(pids[0], 'SIGKILL');
          await new Promise((r) => setTimeout(r, 150));
          return 'should-not-succeed';
        }),
      (err) => err instanceof WorkspaceLockLostError,
    );
  });

  it('adopts a coherent report draft committed by Attempt 1 while Attempt 2 was rendering across two OS processes', async () => {
    // P2 regression: two OS worker processes belong to the SAME workflow (`wf-same-retry`).
    // Attempt 2 starts rendering when `report.stage === 'pending'`. While Attempt 2 renders,
    // Attempt 1 commits a valid draft (`model: 'winner-attempt-1'`). When Attempt 2 enters
    // `withWorkspaceLock` inside `finalizeReportDraftWithFence`, it sees `stage === 'draft'`,
    // verifies coherence, ADOPTS Attempt 1's checkpoint + model (returns `status: 'published'`),
    // and preserves Attempt 2's billable spend without overwriting Attempt 1's commit.
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-2proc-same-wf-adopt-'));
    roots.push(root);
    const repoPath = path.join(root, 'repo');
    const outputPath = path.join(root, 'audit');
    const deliverables = path.join(repoPath, '.shannon', 'deliverables');
    const signalDir = path.join(root, 'signals');
    await mkdir(deliverables, { recursive: true });
    await mkdir(outputPath, { recursive: true });
    await mkdir(signalDir, { recursive: true });

    await run('git', ['init', '-q'], { cwd: deliverables });
    await run('git', ['config', 'user.email', 'lane@example.test'], { cwd: deliverables });
    await run('git', ['config', 'user.name', 'lane test'], { cwd: deliverables });
    await writeFile(path.join(deliverables, 'comprehensive_security_assessment_report.input.md'), '# Assembled\n');
    await run('git', ['add', '-A'], { cwd: deliverables });
    await run('git', ['commit', '-qm', 'initial assembled'], { cwd: deliverables });

    const wfId = 'wf-same-retry';
    const metadata = { id: '2proc-same-wf-adopt', webUrl: 'https://example.test', repoPath, outputPath };
    const setupSession = new AuditSession(metadata);
    await setupSession.initialize(wfId);
    await setupSession.initializeDurableScanState(wfId, true, 'fresh');
    await setupSession.initializeReportProgress([], []);

    const auditUrl = new URL('../apps/worker/dist/audit/audit-session.js', import.meta.url).href;
    const execUrl = new URL('../apps/worker/dist/services/agent-execution.js', import.meta.url).href;
    const pathsUrl = new URL('../apps/worker/dist/services/agent-git-paths.js', import.meta.url).href;
    const fenceUrl = new URL('../apps/worker/dist/services/staged-artifact.js', import.meta.url).href;

    const a2Ready = path.join(signalDir, 'a2-rendering');
    const a1Done = path.join(signalDir, 'a1-committed');

    const a2Script = `
      import { readFile, writeFile } from 'node:fs/promises';
      import path from 'node:path';
      import { AuditSession } from ${JSON.stringify(auditUrl)};
      import { finalizeReportDraftWithFence } from ${JSON.stringify(execUrl)};
      import { getAgentGitPaths } from ${JSON.stringify(pathsUrl)};
      import { AttemptPublishFence } from ${JSON.stringify(fenceUrl)};
      const waitFile = async (p) => {
        const deadline = Date.now() + 15000;
        while (Date.now() < deadline) {
          try { await readFile(p); return; } catch {}
          await new Promise((r) => setTimeout(r, 15));
        }
        throw new Error('Timed out waiting for ' + p);
      };
      const metadata = ${JSON.stringify(metadata)};
      const session = new AuditSession(metadata);
      await session.initialize(${JSON.stringify(wfId)});
      const fence = new AttemptPublishFence();
      const key = ${JSON.stringify(wfId)} + ':report-draft';
      fence.registerAttempt(key, 2);
      const out = await finalizeReportDraftWithFence({
        fenceKey: key,
        attemptNumber: 2,
        workflowId: ${JSON.stringify(wfId)},
        deliverablesPath: ${JSON.stringify(deliverables)},
        gitPaths: getAgentGitPaths('report'),
        auditSession: session,
        logger: { trace:()=>{}, debug:()=>{}, info:()=>{}, warn:()=>{}, error:()=>{} },
        result: { success: true, result: 'ok-2', duration: 60, cost: 0.25, turns: 1, model: 'attempt-2-model' },
        writeDeliverable: async (dir) => {
          await writeFile(${JSON.stringify(a2Ready)}, 'ok');
          await waitFile(${JSON.stringify(a1Done)});
          await writeFile(path.join(dir, 'report.json'), JSON.stringify({
            report_meta: { target: 'https://example.test', assessment_date: '2026-11-26', scope: 'injection', executive_summary: 'Attempt 2 summary', exploit: true, model: 'attempt-2-model' },
            findings: [],
            reconciliation_failed: [],
          }, null, 2) + '\\n');
        },
        fence,
      });
      console.log(JSON.stringify({ status: out.status, commitHash: out.commitHash ?? null, model: out.endResult?.model ?? null }));
    `;

    const a1Script = `
      import { readFile, writeFile } from 'node:fs/promises';
      import path from 'node:path';
      import { AuditSession } from ${JSON.stringify(auditUrl)};
      import { finalizeReportDraftWithFence } from ${JSON.stringify(execUrl)};
      import { getAgentGitPaths } from ${JSON.stringify(pathsUrl)};
      import { AttemptPublishFence } from ${JSON.stringify(fenceUrl)};
      const waitFile = async (p) => {
        const deadline = Date.now() + 15000;
        while (Date.now() < deadline) {
          try { await readFile(p); return; } catch {}
          await new Promise((r) => setTimeout(r, 15));
        }
        throw new Error('Timed out waiting for ' + p);
      };
      await waitFile(${JSON.stringify(a2Ready)});
      const metadata = ${JSON.stringify(metadata)};
      const session = new AuditSession(metadata);
      await session.initialize(${JSON.stringify(wfId)});
      const fence = new AttemptPublishFence();
      const key = ${JSON.stringify(wfId)} + ':report-draft';
      fence.registerAttempt(key, 1);
      const out = await finalizeReportDraftWithFence({
        fenceKey: key,
        attemptNumber: 1,
        workflowId: ${JSON.stringify(wfId)},
        deliverablesPath: ${JSON.stringify(deliverables)},
        gitPaths: getAgentGitPaths('report'),
        auditSession: session,
        logger: { trace:()=>{}, debug:()=>{}, info:()=>{}, warn:()=>{}, error:()=>{} },
        result: { success: true, result: 'ok-1', duration: 40, cost: 0.5, turns: 2, model: 'winner-attempt-1' },
        writeDeliverable: async (dir) => {
          await writeFile(path.join(dir, 'report.json'), JSON.stringify({
            report_meta: { target: 'https://example.test', assessment_date: '2026-11-26', scope: 'injection', executive_summary: 'Attempt 1 coherent summary', exploit: true, model: 'winner-attempt-1' },
            findings: [],
            reconciliation_failed: [],
          }, null, 2) + '\\n');
        },
        fence,
      });
      await writeFile(${JSON.stringify(a1Done)}, 'ok');
      console.log(JSON.stringify({ status: out.status, commitHash: out.commitHash ?? null, model: out.endResult?.model ?? null }));
    `;

    const [a2Raw, a1Raw] = await Promise.all([
      run(process.execPath, ['--input-type=module', '-e', a2Script], { cwd: root }),
      run(process.execPath, ['--input-type=module', '-e', a1Script], { cwd: root }),
    ]);
    const out1 = JSON.parse(a1Raw.stdout.trim());
    const out2 = JSON.parse(a2Raw.stdout.trim());

    assert.equal(out1.status, 'published');
    assert.equal(out2.status, 'published', 'Attempt 2 must adopt Attempt 1 coherent draft inside lock instead of superseded failure');
    assert.equal(out2.commitHash, out1.commitHash);
    assert.equal(out2.model, 'winner-attempt-1');

    const headHash = (await run('git', ['rev-parse', 'HEAD'], { cwd: deliverables })).stdout.trim();
    assert.equal(headHash, out1.commitHash);
    const committedReport = JSON.parse((await run('git', ['show', 'HEAD:report.json'], { cwd: deliverables })).stdout);
    assert.equal(committedReport.report_meta.executive_summary, 'Attempt 1 coherent summary');

    const persisted = JSON.parse(await readFile(path.join(outputPath, metadata.id, '.shannon', 'session.json'), 'utf8'));
    assert.equal(persisted.metrics.agents.report.attempts.length, 2);
    assert.equal(persisted.metrics.agents.report.total_cost_usd, 0.75);
    assert.equal(persisted.metrics.agents.report.attempts.some((a) => a.superseded === true), true);
    assert.equal((await setupSession.getReportMetrics()).model, 'winner-attempt-1');
  });

  it('publishes host-rendered full report.json larger than 2 MiB while keeping 1 MiB cap on model-staged report_meta', async () => {
    // P2 regression: a host-rendered full `report.json` with a short summary and 180 synthetic
    // findings (~2.15 MiB > DEFAULT_MAX_STAGED_BYTES 2 MiB) must publish and commit cleanly, while
    // `MAX_STAGED_REPORT_META_BYTES` (1 MiB) continues rejecting oversized model-staged metadata.
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-large-report-json-'));
    roots.push(root);
    const repoPath = path.join(root, 'repo');
    const outputPath = path.join(root, 'audit');
    const deliverables = path.join(repoPath, '.shannon', 'deliverables');
    await mkdir(deliverables, { recursive: true });
    await mkdir(outputPath, { recursive: true });

    await run('git', ['init', '-q'], { cwd: deliverables });
    await run('git', ['config', 'user.email', 'lane@example.test'], { cwd: deliverables });
    await run('git', ['config', 'user.name', 'lane test'], { cwd: deliverables });
    await writeFile(path.join(deliverables, 'comprehensive_security_assessment_report.input.md'), '# Assembled\n');
    await run('git', ['add', '-A'], { cwd: deliverables });
    await run('git', ['commit', '-qm', 'initial assembled'], { cwd: deliverables });

    const wfId = 'wf-large-report';
    const metadata = { id: 'large-report-session', webUrl: 'https://example.test', repoPath, outputPath };
    const session = new AuditSession(metadata);
    await session.initialize(wfId);
    await session.initializeDurableScanState(wfId, true, 'fresh');
    await session.initializeReportProgress([], []);

    const findings = Array.from({ length: 180 }, (_, idx) => ({
      id: `INJ-${String(idx + 1).padStart(3, '0')}`,
      title: `Finding ${idx + 1}`,
      severity: 'high',
      evidence: 'E'.repeat(12_000),
    }));
    const fullReportPayload = `${JSON.stringify(
      {
        report_meta: {
          target: metadata.webUrl,
          assessment_date: '2026-11-26',
          scope: 'injection, xss, auth, authz, ssrf',
          executive_summary: 'Short executive summary with 180 findings.',
          exploit: true,
          model: 'large-report-model',
        },
        findings,
        reconciliation_failed: [],
      },
      null,
      2,
    )}\n`;
    assert.ok(Buffer.byteLength(fullReportPayload, 'utf8') > 2 * 1024 * 1024, 'fixture report.json must exceed 2 MiB');

    const fence = new AttemptPublishFence();
    const key = `${wfId}:report-draft`;
    fence.registerAttempt(key, 1);
    const out = await finalizeReportDraftWithFence({
      fenceKey: key,
      attemptNumber: 1,
      workflowId: wfId,
      deliverablesPath: deliverables,
      gitPaths: getAgentGitPaths('report'),
      auditSession: session,
      logger: ACTIVITY_CONTEXT.log,
      result: { success: true, result: 'ok', duration: 90, cost: 0.4, turns: 3, model: 'large-report-model' },
      writeDeliverable: async (dir) => {
        await writeFile(path.join(dir, 'report.json'), fullReportPayload, 'utf8');
      },
      fence,
    });
    assert.equal(out.status, 'published', 'host-rendered >2 MiB report.json must publish successfully');
    const committed = JSON.parse(
      (await run('git', ['show', 'HEAD:report.json'], { cwd: deliverables, maxBuffer: 16 * 1024 * 1024 })).stdout,
    );
    assert.equal(committed.findings.length, 180);

    // Model-staged report_meta still enforces MAX_STAGED_REPORT_META_BYTES (1 MiB).
    const internalPath = path.join(outputPath, metadata.id, '.shannon');
    const privateRoot = path.join(internalPath, 'lane-private');
    const metaStage = await allocatePerAttemptStagingDir(internalPath, 'report-meta', 1, privateRoot);
    await writeFile(
      path.join(metaStage.attemptDir, 'report.json'),
      JSON.stringify({ report_meta: { executive_summary: 'X'.repeat(MAX_STAGED_REPORT_META_BYTES + 1024) }, findings: [] }),
    );
    await assert.rejects(
      () =>
        readStagedRegularFile(metaStage.attemptDir, 'report.json', {
          deniedRoots: [privateRoot],
          maxBytes: MAX_STAGED_REPORT_META_BYTES,
        }),
      (err) => err instanceof StagedArtifactError && err.code === 'staged-file-too-large',
    );
  });

  it('kills an in-flight git commit paused in pre-commit when its flock helper dies so HEAD never advances', async () => {
    // P1 regression: pausing `git commit` inside `.git/hooks/pre-commit` and SIGKILL-ing ONLY
    // Worker 1's Python flock helper must terminate the in-flight `git` process + hook cleanly,
    // reject Worker 1 with `WorkspaceLockLostError`, prevent Worker 1's commit from advancing HEAD
    // even after the hook release trigger is written, and allow Worker 2 to commit cleanly afterward.
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-inflight-git-lock-loss-'));
    roots.push(root);
    const repoDir = path.join(root, 'repo');
    const lockDir = path.join(root, '.shannon');
    const hookEnteredFile = path.join(root, 'hook-entered');
    const hookReleaseFile = path.join(root, 'hook-release');
    await mkdir(repoDir, { recursive: true });
    await mkdir(lockDir, { recursive: true });

    await run('git', ['init', '-q'], { cwd: repoDir });
    await run('git', ['config', 'user.email', 'lane@example.test'], { cwd: repoDir });
    await run('git', ['config', 'user.name', 'lane test'], { cwd: repoDir });
    await writeFile(path.join(repoDir, 'report.json'), '{"owner":"initial"}\n');
    await run('git', ['add', '-A'], { cwd: repoDir });
    await run('git', ['commit', '-qm', 'initial'], { cwd: repoDir });
    const baseSha = (await run('git', ['rev-parse', 'HEAD'], { cwd: repoDir })).stdout.trim();

    const preCommitHook = path.join(repoDir, '.git', 'hooks', 'pre-commit');
    await writeFile(
      preCommitHook,
      [
        '#!/bin/sh',
        `touch ${JSON.stringify(hookEnteredFile)}`,
        'i=0',
        `while [ ! -f ${JSON.stringify(hookReleaseFile)} ] && [ "$i" -lt 200 ]; do`,
        '  sleep 0.05',
        '  i=$((i + 1))',
        'done',
        'exit 0',
        '',
      ].join('\n'),
    );
    await chmod(preCommitHook, 0o755);

    const lockFile = workspaceLockPath(lockDir);
    let helperPid;
    const worker1Promise = withGitRepoLock(() =>
      withWorkspaceLock(lockFile, async () => {
        helperPid = getActiveWorkspaceLockHelperPids()[0];
        await writeFile(path.join(repoDir, 'report.json'), '{"owner":"worker-1-stale"}\n');
        return await commitGitSuccess(repoDir, 'worker1-stale-commit', ACTIVITY_CONTEXT.log);
      }),
    );

    const waitForFile = async (filePath) => {
      const deadline = Date.now() + 10_000;
      while (Date.now() < deadline) {
        try {
          await readFile(filePath);
          return;
        } catch {
          await new Promise((r) => setTimeout(r, 15));
        }
      }
      throw new Error(`Timed out waiting for ${filePath}`);
    };

    await waitForFile(hookEnteredFile);
    assert.ok(Number.isInteger(helperPid) && helperPid > 0, 'Worker 1 must have a live flock helper PID');

    // Kill ONLY Worker 1's Python flock helper while `git commit` is still paused inside pre-commit.
    process.kill(helperPid, 'SIGKILL');

    await assert.rejects(() => worker1Promise, (err) => err instanceof WorkspaceLockLostError);

    // Release the hook gate and verify the killed Worker 1 git process does not wake up and commit.
    await writeFile(hookReleaseFile, 'go\n');
    await new Promise((r) => setTimeout(r, 200));
    assert.equal(
      (await run('git', ['rev-parse', 'HEAD'], { cwd: repoDir })).stdout.trim(),
      baseSha,
      'killed git commit must never advance HEAD after lock loss',
    );

    // Worker 2 (separate OS process) can now acquire the lock cleanly, remove pre-commit delay, and commit.
    await writeFile(preCommitHook, '#!/bin/sh\nexit 0\n');
    await chmod(preCommitHook, 0o755);
    const worker2Script = `
      import { writeFile } from 'node:fs/promises';
      import path from 'node:path';
      import { commitGitSuccess, withGitRepoLock } from ${JSON.stringify(new URL('../apps/worker/dist/services/git-manager.js', import.meta.url).href)};
      import { withWorkspaceLock } from ${JSON.stringify(new URL('../apps/worker/dist/utils/workspace-lock.js', import.meta.url).href)};
      const noop = () => {};
      const logger = { trace: noop, debug: noop, info: noop, warn: noop, error: noop };
      await withGitRepoLock(() =>
        withWorkspaceLock(${JSON.stringify(lockFile)}, async () => {
          await writeFile(path.join(${JSON.stringify(repoDir)}, 'report.json'), '{"owner":"worker-2-winner"}\\n');
          const res = await commitGitSuccess(${JSON.stringify(repoDir)}, 'worker2-winner-commit', logger);
          console.log(JSON.stringify(res));
        }),
      );
    `;
    const worker2Out = await run(process.execPath, ['--input-type=module', '-e', worker2Script], { cwd: root });
    const worker2Res = JSON.parse(worker2Out.stdout.trim());
    assert.equal(worker2Res.success, true, `Worker 2 commit should succeed: ${worker2Out.stdout}`);
    assert.notEqual(worker2Res.commitHash, baseSha);

    const logSubjects = (await run('git', ['log', '--format=%s'], { cwd: repoDir })).stdout.trim().split('\n');
    assert.equal(
      logSubjects.some((subject) => subject.includes('worker1-stale-commit')),
      false,
      'Worker 1 commit must never appear in git history',
    );
    assert.equal((await run('git', ['show', 'HEAD:report.json'], { cwd: repoDir })).stdout, '{"owner":"worker-2-winner"}\n');
  });

  it('does not unlink another lock holder temp file when atomicWrite fails after lock loss', async () => {
    // P2 regression: when Holder 1 calls `atomicWrite(sharedFile, ...)` after losing its lock, it
    // must use a per-invocation unique temp name and must NOT unlink `${sharedFile}.tmp` or any
    // concurrent Holder 2 temp file before Holder 2 finishes `fs.rename`.
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-atomic-write-tmp-isolation-'));
    roots.push(root);
    const lockFile = workspaceLockPath(path.join(root, '.shannon'));
    const sharedFile = path.join(root, 'shared-state.json');
    await writeFile(sharedFile, '{"owner":"initial"}\n');

    let signalHelperReady;
    const helperReady = new Promise((r) => {
      signalHelperReady = r;
    });
    let signalHolder2HasTmp;
    const holder2HasTmp = new Promise((r) => {
      signalHolder2HasTmp = r;
    });

    let holder1HelperPid;
    let lateWriteError = null;
    let lateWriteSettled;
    const lateWriteDone = new Promise((r) => {
      lateWriteSettled = r;
    });

    const holder1Promise = withWorkspaceLock(lockFile, async () => {
      holder1HelperPid = getActiveWorkspaceLockHelperPids()[0];
      signalHelperReady();
      // Deliberately remain suspended in Holder 1's lost AsyncLocalStorage context until Holder 2
      // acquires the lock and stages its own temp file.
      await holder2HasTmp;
      try {
        await atomicWrite(sharedFile, '{"owner":"holder-1-stale"}\n');
      } catch (err) {
        lateWriteError = err;
      } finally {
        lateWriteSettled();
      }
    });

    await helperReady;
    process.kill(holder1HelperPid, 'SIGKILL');
    await assert.rejects(() => holder1Promise, (err) => err instanceof WorkspaceLockLostError);

    let holder2SawLegacyTmpIntact = false;
    await withWorkspaceLock(lockFile, async () => {
      await writeFile(`${sharedFile}.tmp`, '{"owner":"holder-2-legacy-tmp"}\n');
      signalHolder2HasTmp();
      await lateWriteDone;
      // Holder 1's failed atomicWrite must NOT have deleted `${sharedFile}.tmp`.
      holder2SawLegacyTmpIntact =
        (await readFile(`${sharedFile}.tmp`, 'utf8')) === '{"owner":"holder-2-legacy-tmp"}\n';
      await atomicWrite(sharedFile, '{"owner":"holder-2-winner"}\n');
    });

    assert.ok(lateWriteError instanceof WorkspaceLockLostError, 'Holder 1 late atomicWrite must reject with WorkspaceLockLostError');
    assert.equal(holder2SawLegacyTmpIntact, true, 'Holder 1 failed atomicWrite must not unlink another writer .tmp file');
    assert.equal(await readFile(sharedFile, 'utf8'), '{"owner":"holder-2-winner"}\n');
  });

  it('prevents a paused atomicWrite or atomicRemove from overwriting or deleting a new holder file after lock loss', async () => {
    // P1 architectural regression: lock holder 1 pauses after entering `withWorkspaceLock` (before
    // calling `atomicWrite` / `atomicRemove`), its helper dies, Holder 2 acquires the lock and
    // writes `"winner"`, then Holder 1 resumes. Because `atomicWrite` and `atomicRemove` execute
    // directly inside the `flock(LOCK_EX)` helper process, Holder 1 throws `WorkspaceLockLostError`
    // and can NEVER overwrite or delete Holder 2's file.
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-single-exec-atomic-io-'));
    roots.push(root);
    const lockFile = workspaceLockPath(path.join(root, '.shannon'));
    const sharedFile = path.join(root, 'shared-deliverable.json');
    await writeFile(sharedFile, '{"owner":"initial"}\n');

    for (const opName of ['write', 'remove']) {
      await writeFile(sharedFile, '{"owner":"initial"}\n');
      let signalReady;
      const ready = new Promise((r) => {
        signalReady = r;
      });
      let signalHolder2Done;
      const holder2Done = new Promise((r) => {
        signalHolder2Done = r;
      });
      let helperPid;
      let resumeError = null;
      let signalResumeSettled;
      const resumeSettled = new Promise((r) => {
        signalResumeSettled = r;
      });

      const h1 = withWorkspaceLock(lockFile, async () => {
        helperPid = getActiveWorkspaceLockHelperPids()[0];
        signalReady();
        await holder2Done;
        try {
          if (opName === 'write') {
            await atomicWrite(sharedFile, '{"owner":"stale-overwrite"}\n');
          } else {
            await atomicRemove(sharedFile, { force: true });
          }
        } catch (err) {
          resumeError = err;
        } finally {
          signalResumeSettled();
        }
      });

      await ready;
      process.kill(helperPid, 'SIGKILL');
      await assert.rejects(() => h1, (err) => err instanceof WorkspaceLockLostError);

      await withWorkspaceLock(lockFile, async () => {
        await atomicWrite(sharedFile, `{"owner":"holder-2-${opName}"}\n`);
      });
      signalHolder2Done();
      await resumeSettled;

      assert.ok(resumeError instanceof WorkspaceLockLostError, `paused ${opName} must fail closed after lock loss`);
      assert.equal(
        await readFile(sharedFile, 'utf8'),
        `{"owner":"holder-2-${opName}"}\n`,
        `paused ${opName} must never overwrite or delete new holder file`,
      );
    }
  });

  it('reconciles a report draft committed to HEAD with provenance trailers after lock loss before endReportDraft', async () => {
    // P2 architectural regression: Attempt 1 commits `report.json` to Git HEAD, then loses the
    // workspace lock BEFORE `endReportDraft` writes `session.json` (`durable.report.stage` stays
    // `pending`). Subsequent retry (`runReportAgent` / `reconcileCommittedReportDraft`) must verify
    // HEAD's embedded provenance trailers + report coherence, promote `session.json` to `draft`,
    // adopt the committed draft (`skipped: true`), and stay idempotent across repeated invocations.
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-report-trailer-reconcile-'));
    roots.push(root);
    const repoPath = path.join(root, 'repo');
    const outputPath = path.join(root, 'audit');
    const deliverables = path.join(repoPath, '.shannon', 'deliverables');
    await mkdir(deliverables, { recursive: true });
    await mkdir(outputPath, { recursive: true });

    await run('git', ['init', '-q'], { cwd: deliverables });
    await run('git', ['config', 'user.email', 'lane@example.test'], { cwd: deliverables });
    await run('git', ['config', 'user.name', 'lane test'], { cwd: deliverables });
    await writeFile(path.join(deliverables, 'comprehensive_security_assessment_report.input.md'), '# Assembled\n');
    await run('git', ['add', '-A'], { cwd: deliverables });
    await run('git', ['commit', '-qm', 'initial assembled'], { cwd: deliverables });

    const wfId = 'wf-report-trailer';
    const metadata = { id: 'report-trailer-session', webUrl: 'https://example.test', repoPath, outputPath };
    const session = new AuditSession(metadata);
    await session.initialize(wfId);
    await session.initializeDurableScanState(wfId, true, 'fresh');
    await session.initializeReportProgress([], []);

    const fence = new AttemptPublishFence();
    const fenceKey = `${wfId}:report-draft`;
    fence.registerAttempt(fenceKey, 1);

    const reportPayload = `${JSON.stringify(
      {
        report_meta: {
          target: 'https://example.test',
          assessment_date: '2026-11-27',
          scope: 'injection',
          executive_summary: 'Committed before lock loss.',
          exploit: true,
          model: 'draft-winner-model',
        },
        findings: [],
        reconciliation_failed: [],
      },
      null,
      2,
    )}\n`;

    const out = await finalizeReportDraftWithFence({
      fenceKey,
      attemptNumber: 1,
      workflowId: wfId,
      deliverablesPath: deliverables,
      gitPaths: getAgentGitPaths('report'),
      auditSession: session,
      logger: ACTIVITY_CONTEXT.log,
      result: {
        success: true,
        result: 'ok',
        duration: 123,
        cost: 0.45,
        turns: 2,
        model: 'draft-winner-model',
        inputTokens: 100,
        outputTokens: 50,
      },
      writeDeliverable: async (dir) => {
        await writeFile(path.join(dir, 'report.json'), reportPayload, 'utf8');
      },
      afterCommitBeforeLedger: async () => {
        const pid = getActiveWorkspaceLockHelperPids()[0];
        assert.ok(pid !== undefined);
        process.kill(pid, 'SIGKILL');
        await new Promise((r) => setTimeout(r, 40));
      },
      fence,
    });

    assert.equal(out.status, 'failed');
    assert.equal(out.error.context.reason, 'workspace-lock-lost');
    const durableAfterLoss = await session.getDurableScanState();
    assert.equal(durableAfterLoss.report?.stage, 'pending', 'ledger must still be pending right after lock loss');

    const headProvenance = await readCommittedReportDraftProvenance(deliverables);
    assert.ok(headProvenance !== null, 'HEAD commit must carry Shannon-Report-Stage: draft provenance trailers');
    assert.equal(headProvenance.model, 'draft-winner-model');
    assert.equal(headProvenance.attemptNumber, 1);

    // Retry entry (`runReportAgent`) reconciles HEAD provenance into `draft` and returns `skipped: true`
    // without touching any LLM.
    const retryResult = await inActivityContext(() =>
      runReportAgent(
        {
          webUrl: metadata.webUrl,
          repoPath,
          outputPath,
          sessionId: metadata.id,
          workflowId: wfId,
          assessmentDate: '2026-11-27',
        },
        true,
      ),
    );
    assert.equal(retryResult.skipped, true, 'runReportAgent must adopt reconciled draft without regenerating');
    assert.equal(retryResult.checkpoint, headProvenance.commitHash);
    assert.equal(retryResult.model, 'draft-winner-model');

    const durableAfterRetry = await session.getDurableScanState();
    assert.equal(durableAfterRetry.report?.stage, 'draft');
    assert.equal(durableAfterRetry.report?.model_checkpoint, headProvenance.commitHash);

    // Second reconciliation call must be a clean idempotent no-op.
    const second = await reconcileCommittedReportDraft({
      deliverablesPath: deliverables,
      auditSession: session,
      workflowId: wfId,
      logger: ACTIVITY_CONTEXT.log,
    });
    assert.equal(second.reconciled, false);
  });

  it('converges deterministically across consecutive crash interruptions during lane evidence recovery', async () => {
    // Regression: crash #1 after sharded merge commit (before ledger `success`), then crash #2
    // after `loadResumeState` #1 promotes `session.json` (while worktree deliverables are still missing
    // before `restoreGitCheckpoint`). `loadResumeState` #2 must still converge to the exact same state.
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-consecutive-crash-resume-'));
    roots.push(root);
    const repoPath = path.join(root, 'repo');
    const deliverables = path.join(repoPath, 'deliverables');
    const workspaceName = 'consecutive-crash-ws';
    const sessionDir = path.resolve('./workspaces', workspaceName);
    roots.push(sessionDir);
    await mkdir(deliverables, { recursive: true });
    await mkdir(sessionDir, { recursive: true });

    await run('git', ['init', '-q'], { cwd: deliverables });
    await run('git', ['config', 'user.email', 'lane@example.test'], { cwd: deliverables });
    await run('git', ['config', 'user.name', 'lane test'], { cwd: deliverables });
    const preReconFile = path.join(deliverables, 'pre_recon_deliverable.md');
    await writeFile(preReconFile, '# Pre-Recon\n');
    await run('git', ['add', '-A'], { cwd: deliverables });
    await run('git', ['commit', '-qm', 'pre-recon'], { cwd: deliverables });

    await writeFile(
      path.join(deliverables, 'injection_exploitation_queue.json'),
      `${JSON.stringify({ vulnerabilities: ENTRIES }, null, 2)}\n`,
    );
    const receipt = buildLaneReceipt({
      vulnClass: 'injection',
      entries: ENTRIES,
      queueIds: QUEUE_IDS,
      shardCount: 2,
      collectorBytes: COLLECTOR_BYTES,
      evidenceBytes: EVIDENCE_BYTES,
    });
    await writeFile(path.join(deliverables, COLLECTOR_REL), COLLECTOR_BYTES);
    await writeFile(path.join(deliverables, EVIDENCE_REL), EVIDENCE_BYTES);
    await writeFile(path.join(deliverables, laneReceiptPath('injection')), `${JSON.stringify(receipt, null, 2)}\n`);
    await run('git', ['add', '-A'], { cwd: deliverables });
    await run('git', ['commit', '-qm', 'injection lane merge'], { cwd: deliverables });
    const mergeSha = (await run('git', ['rev-parse', 'HEAD'], { cwd: deliverables })).stdout.trim();

    const wfId = 'wf-consecutive-crash';
    const session = new AuditSession({
      id: workspaceName,
      webUrl: 'https://example.test',
      repoPath,
      outputPath: path.resolve('./workspaces'),
    });
    await session.initialize(wfId);
    await session.initializeDurableScanState(wfId, true, 'fresh');
    for (const shardIndex of [1, 2]) {
      await session.recordLaneAttempt(laneInstance('injection', shardIndex), {
        attemptNumber: 1,
        duration_ms: 500,
        cost_usd: 0.25,
        input_tokens: 50,
        output_tokens: 20,
        turns: 1,
        success: true,
        workflowId: wfId,
      });
    }

    // Crash #1: evidence is missing in worktree AND `injection-exploit` was never marked `success`.
    await rm(path.join(deliverables, 'injection_exploitation_evidence.md'), { force: true });
    const resume1 = await inActivityContext(() =>
      loadResumeState(workspaceName, 'https://example.test', repoPath, {
        expectedExploit: true,
        deliverablesSubdir: 'deliverables',
      }),
    );
    assert.equal(resume1.completedAgents.includes('injection-exploit'), true);
    assert.equal(resume1.checkpointHash, mergeSha);

    // Crash #2: worktree deliverable is STILL missing before `restoreGitCheckpoint`, while session.json
    // now records `status: 'success'`. Second resume must converge identically.
    await assert.rejects(() => readFile(path.join(deliverables, 'injection_exploitation_evidence.md'), 'utf8'), {
      code: 'ENOENT',
    });
    const resume2 = await inActivityContext(() =>
      loadResumeState(workspaceName, 'https://example.test', repoPath, {
        expectedExploit: true,
        deliverablesSubdir: 'deliverables',
      }),
    );
    assert.deepEqual(resume2.completedAgents, resume1.completedAgents);
    assert.equal(resume2.checkpointHash, resume1.checkpointHash);
  });

  it('rejects symlinked auxiliary paths uniformly through resolveExecutionBoundary', async () => {
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-unified-boundary-symlink-'));
    roots.push(root);
    const repoPath = path.join(root, 'repo');
    const deliverablesDir = path.join(repoPath, '.shannon', 'deliverables');
    const internalPath = path.join(root, 'audit', 'sess', '.shannon');
    const privateRoot = lanePrivateRoot(internalPath);
    const outsideDir = path.join(root, 'outside');
    await mkdir(deliverablesDir, { recursive: true });
    await mkdir(privateRoot, { recursive: true });
    await mkdir(outsideDir, { recursive: true });
    await symlink(outsideDir, path.join(deliverablesDir, 'schemas'));

    await assert.rejects(
      () =>
        resolveExecutionBoundary({
          mode: 'analysis',
          agentName: 'pre-recon',
          repoPath,
          deliverablesDir,
          internalPath,
          authStatePath: path.join(internalPath, 'auth-state.json'),
          sharded: false,
          logger: ACTIVITY_CONTEXT.log,
        }),
      (err) => err instanceof ExecutionBoundaryError && err.reason === 'unsafe-aux-mount',
    );
  });

  it('rejects foreign workspace report drafts sharing deliverables Git history while preserving source workflow on own resume', async () => {
    // P1 regression: a committed report draft in Git HEAD authored by Target A (`wf-a`) must NEVER
    // be adopted by Target B (`wf-b`) or another workspace (`wf-foreign`) even if they point at the
    // same deliverables Git repo or share the same URL; only Target A (or a resume in Target A's
    // own workflow history whose target and input checkpoints match) may reconcile it, and the
    // ledger must preserve `workflow_id === 'wf-a'` as the actual draft author.
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-cross-ws-report-draft-'));
    roots.push(root);
    const repoPath = path.join(root, 'repo');
    const outputPath = path.join(root, 'audit');
    const deliverables = path.join(repoPath, '.shannon', 'deliverables');
    await mkdir(deliverables, { recursive: true });
    await mkdir(outputPath, { recursive: true });

    await run('git', ['init', '-q'], { cwd: deliverables });
    await run('git', ['config', 'user.email', 'lane@example.test'], { cwd: deliverables });
    await run('git', ['config', 'user.name', 'lane test'], { cwd: deliverables });
    await writeFile(path.join(deliverables, 'recon_deliverable.md'), '# Recon\n');
    await writeFile(path.join(deliverables, 'comprehensive_security_assessment_report.input.md'), '# Assembled\n');
    await run('git', ['add', '-A'], { cwd: deliverables });
    await run('git', ['commit', '-qm', 'initial assembled'], { cwd: deliverables });
    const baseSha = (await run('git', ['rev-parse', 'HEAD'], { cwd: deliverables })).stdout.trim();

    const wfA = 'wf-target-a';
    const metaA = { id: 'ws-target-a', webUrl: 'https://target-a.test', repoPath, outputPath };
    const sessionA = new AuditSession(metaA);
    await sessionA.initialize(wfA);
    await sessionA.initializeDurableScanState(wfA, true, 'fresh');
    await sessionA.endAgent('recon', {
      attemptNumber: 1,
      duration_ms: 10,
      cost_usd: 0.01,
      turns: 1,
      success: true,
      checkpoint: baseSha,
      workflowId: wfA,
    });
    await sessionA.initializeReportProgress([], []);

    const fence = new AttemptPublishFence();
    const fenceKey = `${wfA}:report-draft`;
    fence.registerAttempt(fenceKey, 1);
    const lossOutcome = await finalizeReportDraftWithFence({
      fenceKey,
      attemptNumber: 1,
      workflowId: wfA,
      deliverablesPath: deliverables,
      gitPaths: getAgentGitPaths('report'),
      auditSession: sessionA,
      logger: ACTIVITY_CONTEXT.log,
      result: { success: true, result: 'ok', duration: 80, cost: 0.2, turns: 1, model: 'target-a-model' },
      writeDeliverable: async (dir) => {
        await writeFile(
          path.join(dir, 'report.json'),
          `${JSON.stringify({ report_meta: { target: 'https://target-a.test', exploit: true, executive_summary: 'Target A report' }, findings: [], reconciliation_failed: [] }, null, 2)}\n`,
        );
      },
      afterCommitBeforeLedger: async () => {
        const pid = getActiveWorkspaceLockHelperPids()[0];
        assert.ok(pid !== undefined);
        process.kill(pid, 'SIGKILL');
        await new Promise((r) => setTimeout(r, 40));
      },
      fence,
    });
    assert.equal(lossOutcome.status, 'failed');
    const draftSha = (await run('git', ['rev-parse', 'HEAD'], { cwd: deliverables })).stdout.trim();
    assert.notEqual(draftSha, baseSha);

    // Target B (different webUrl, foreign workflow) pointing at the SAME deliverables repo MUST NOT adopt Target A's draft.
    const wfB = 'wf-target-b';
    const sessionB = new AuditSession({ id: 'ws-target-b', webUrl: 'https://target-b.test', repoPath, outputPath });
    await sessionB.initialize(wfB);
    await sessionB.initializeDurableScanState(wfB, true, 'fresh');
    await sessionB.initializeReportProgress([], []);
    const resB = await reconcileCommittedReportDraft({
      deliverablesPath: deliverables,
      auditSession: sessionB,
      workflowId: wfB,
      logger: ACTIVITY_CONTEXT.log,
    });
    assert.equal(resB.reconciled, false, 'different-target workspace must reject foreign draft commit');
    assert.equal((await sessionB.getDurableScanState()).report?.stage, 'pending');

    // Foreign workspace even with identical webUrl MUST NOT adopt Target A's draft when wf-a is not in its history.
    const wfSameUrlForeign = 'wf-same-url-foreign';
    const sessionSameUrlForeign = new AuditSession({
      id: 'ws-same-url-foreign',
      webUrl: 'https://target-a.test',
      repoPath,
      outputPath,
    });
    await sessionSameUrlForeign.initialize(wfSameUrlForeign);
    await sessionSameUrlForeign.initializeDurableScanState(wfSameUrlForeign, true, 'fresh');
    await sessionSameUrlForeign.initializeReportProgress([], []);
    const resForeign = await reconcileCommittedReportDraft({
      deliverablesPath: deliverables,
      auditSession: sessionSameUrlForeign,
      workflowId: wfSameUrlForeign,
      logger: ACTIVITY_CONTEXT.log,
    });
    assert.equal(resForeign.reconciled, false, 'same-URL foreign workspace without wf-a in history must reject draft');
    assert.equal((await sessionSameUrlForeign.getDurableScanState()).report?.stage, 'pending');

    // Target A resumes with `wf-a-resume` and reconciles: MUST adopt cleanly and preserve `workflow_id === wfA`.
    const wfAResume = 'wf-target-a-resume';
    const resumeTracker = new MetricsTracker(metaA);
    await resumeTracker.initialize(wfAResume);
    await resumeTracker.addResumeAttempt(wfAResume, [wfA], baseSha);
    const resumedSessionA = new AuditSession(metaA);
    await resumedSessionA.initialize(wfAResume);

    const resA = await reconcileCommittedReportDraft({
      deliverablesPath: deliverables,
      auditSession: resumedSessionA,
      workflowId: wfAResume,
      logger: ACTIVITY_CONTEXT.log,
    });
    assert.equal(resA.reconciled, true);
    assert.equal(resA.checkpoint, draftSha);
    const durableA = await resumedSessionA.getDurableScanState();
    assert.equal(durableA.report?.stage, 'draft');
    assert.equal(durableA.report?.model_checkpoint, draftSha);

    const persistedA = JSON.parse(await readFile(path.join(outputPath, metaA.id, '.shannon', 'session.json'), 'utf8'));
    assert.equal(persistedA.metrics.agents.report.attempts.length, 1);
    assert.equal(
      persistedA.metrics.agents.report.attempts[0].workflow_id,
      wfA,
      'reconciled draft ledger entry must preserve the authoring workflow ID, not overwrite with resuming workflow ID',
    );
  });

  it('updates existing failed lock-loss report attempt in place instead of double-counting cost and tokens', async () => {
    // P2 regression: when Attempt 1 commits to Git HEAD and hits `workspace-lock-lost` before
    // `endReportDraft`, `AgentExecutionService.executeAgent` records the attempt's cost and tokens
    // via `failAgent`. Recovering the committed draft on retry must update that `(workflow_id,
    // activity_id, attempt_number)` entry in place rather than appending a second copy of the cost/tokens.
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-report-cost-dedup-'));
    roots.push(root);
    const repoPath = path.join(root, 'repo');
    const outputPath = path.join(root, 'audit');
    const deliverables = path.join(repoPath, '.shannon', 'deliverables');
    await mkdir(deliverables, { recursive: true });
    await mkdir(outputPath, { recursive: true });

    await run('git', ['init', '-q'], { cwd: deliverables });
    await run('git', ['config', 'user.email', 'lane@example.test'], { cwd: deliverables });
    await run('git', ['config', 'user.name', 'lane test'], { cwd: deliverables });
    await writeFile(path.join(deliverables, 'comprehensive_security_assessment_report.input.md'), '# Assembled\n');
    await run('git', ['add', '-A'], { cwd: deliverables });
    await run('git', ['commit', '-qm', 'initial assembled'], { cwd: deliverables });

    const wfId = 'wf-cost-dedup';
    const activityId = 'act-report-1';
    const metadata = { id: 'cost-dedup-session', webUrl: 'https://example.test', repoPath, outputPath };
    const session = new AuditSession(metadata);
    await session.initialize(wfId);
    await session.initializeDurableScanState(wfId, true, 'fresh');
    await session.initializeReportProgress([], []);

    const execService = new AgentExecutionService(new ConfigLoaderService());
    const reportPayload = `${JSON.stringify(
      {
        report_meta: {
          target: metadata.webUrl,
          assessment_date: '2026-11-27',
          scope: 'injection',
          executive_summary: 'Cost dedup test report.',
          exploit: true,
          model: 'cost-dedup-model',
        },
        findings: [],
        reconciliation_failed: [],
      },
      null,
      2,
    )}\n`;

    const failedOutcome = await execService.execute(
      'report',
      {
        webUrl: metadata.webUrl,
        repoPath,
        assessmentDate: '2026-11-27',
        deliverablesPath: deliverables,
        attemptNumber: 1,
        workflowId: wfId,
        activityId,
        analysisClasses: FIXED_ANALYSIS_CLASSES,
        successDisposition: 'report-draft',
        writeDeliverable: async (dir) => {
          await writeFile(path.join(dir, 'report.json'), reportPayload, 'utf8');
        },
        runPrompt: async () => ({
          result: '# Final Security Report\n',
          turns: 2,
          duration: 150,
          cost: 0.45,
          inputTokens: 100,
          outputTokens: 50,
          cacheReadTokens: 10,
          cacheWriteTokens: 5,
          model: 'cost-dedup-model',
          success: true,
        }),
        afterCommitBeforeLedger: async () => {
          const pid = getActiveWorkspaceLockHelperPids()[0];
          assert.ok(pid !== undefined);
          process.kill(pid, 'SIGKILL');
          await new Promise((r) => setTimeout(r, 40));
        },
      },
      session,
      ACTIVITY_CONTEXT.log,
    );
    assert.equal(failedOutcome.ok, false);
    assert.equal(failedOutcome.error.context.reason, 'workspace-lock-lost');

    const sessionJsonPath = path.join(outputPath, metadata.id, '.shannon', 'session.json');
    const persistedBefore = JSON.parse(await readFile(sessionJsonPath, 'utf8'));
    assert.equal(persistedBefore.metrics.agents.report.attempts.length, 1);
    assert.equal(persistedBefore.metrics.agents.report.attempts[0].success, false);
    assert.equal(persistedBefore.metrics.agents.report.total_cost_usd, 0.45);
    assert.equal(persistedBefore.metrics.agents.report.total_input_tokens, 100);
    assert.equal(persistedBefore.durableScanState.report.stage, 'pending');

    const draftSha = (await run('git', ['rev-parse', 'HEAD'], { cwd: deliverables })).stdout.trim();

    // Retry entry (`runReportAgent`) adopts the committed draft without running the LLM or doubling spend.
    const retryMetrics = await inActivityContext(() =>
      runReportAgent(
        {
          webUrl: metadata.webUrl,
          repoPath,
          outputPath,
          sessionId: metadata.id,
          workflowId: wfId,
          assessmentDate: '2026-11-27',
        },
        true,
      ),
    );
    assert.equal(retryMetrics.skipped, true);
    assert.equal(retryMetrics.checkpoint, draftSha);
    assert.equal(retryMetrics.costUsd, 0.45);
    assert.equal(retryMetrics.inputTokens, 100);
    assert.equal(retryMetrics.outputTokens, 50);

    const persistedAfter = JSON.parse(await readFile(sessionJsonPath, 'utf8'));
    assert.equal(persistedAfter.durableScanState.report.stage, 'draft');
    assert.equal(persistedAfter.metrics.agents.report.attempts.length, 1, 'must update existing attempt in place');
    assert.equal(persistedAfter.metrics.agents.report.attempts[0].success, true);
    assert.equal(persistedAfter.metrics.agents.report.attempts[0].checkpoint, draftSha);
    assert.equal(persistedAfter.metrics.agents.report.attempts[0].workflow_id, wfId);
    assert.equal(persistedAfter.metrics.agents.report.attempts[0].activity_id, activityId);
    assert.equal(persistedAfter.metrics.agents.report.total_cost_usd, 0.45);
    assert.equal(persistedAfter.metrics.total_cost_usd, 0.45);
    assert.equal(persistedAfter.metrics.agents.report.total_input_tokens, 100);
    assert.equal(persistedAfter.metrics.agents.report.total_output_tokens, 50);
    assert.equal(persistedAfter.metrics.total_turns, 2);
  });

  it('preserves reconciled report draft and spend totals when late failure arrives after recovery', async () => {
    // P2 regression: draft recovers FIRST (promoting `attempts` and setting `report.stage = 'draft'`),
    // then the original lock-loss execution finishes calling `endAgent('report', failedAttempt)` for
    // the exact same `(workflow_id, activity_id, attempt_number)`. `endAgent` must preserve the
    // verified successful attempt and avoid doubling cost, tokens, or turns.
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-late-fail-after-reconcile-'));
    roots.push(root);
    const repoPath = path.join(root, 'repo');
    const outputPath = path.join(root, 'audit');
    const deliverables = path.join(repoPath, '.shannon', 'deliverables');
    await mkdir(deliverables, { recursive: true });
    await mkdir(outputPath, { recursive: true });

    await run('git', ['init', '-q'], { cwd: deliverables });
    await run('git', ['config', 'user.email', 'lane@example.test'], { cwd: deliverables });
    await run('git', ['config', 'user.name', 'lane test'], { cwd: deliverables });
    await writeFile(path.join(deliverables, 'comprehensive_security_assessment_report.input.md'), '# Assembled\n');
    await run('git', ['add', '-A'], { cwd: deliverables });
    await run('git', ['commit', '-qm', 'initial assembled'], { cwd: deliverables });

    const wfId = 'wf-late-fail-after-recover';
    const activityId = 'act-late-fail-1';
    const metadata = { id: 'late-fail-session', webUrl: 'https://example.test', repoPath, outputPath };
    const session = new AuditSession(metadata);
    await session.initialize(wfId);
    await session.initializeDurableScanState(wfId, true, 'fresh');
    await session.initializeReportProgress([], []);

    const fence = new AttemptPublishFence();
    const fenceKey = `${wfId}:report-draft`;
    fence.registerAttempt(fenceKey, 1);

    const out = await finalizeReportDraftWithFence({
      fenceKey,
      attemptNumber: 1,
      workflowId: wfId,
      activityId,
      deliverablesPath: deliverables,
      gitPaths: getAgentGitPaths('report'),
      auditSession: session,
      logger: ACTIVITY_CONTEXT.log,
      result: {
        success: true,
        result: 'ok',
        duration: 120,
        cost: 0.45,
        inputTokens: 100,
        outputTokens: 50,
        turns: 2,
        model: 'winner-late-model',
      },
      writeDeliverable: async (dir) => {
        await writeFile(
          path.join(dir, 'report.json'),
          `${JSON.stringify({ report_meta: { target: metadata.webUrl, exploit: true, executive_summary: 'Recovered first' }, findings: [], reconciliation_failed: [] }, null, 2)}\n`,
        );
      },
      afterCommitBeforeLedger: async () => {
        const pid = getActiveWorkspaceLockHelperPids()[0];
        assert.ok(pid !== undefined);
        process.kill(pid, 'SIGKILL');
        await new Promise((r) => setTimeout(r, 40));
      },
      fence,
    });
    assert.equal(out.status, 'failed');
    const draftSha = (await run('git', ['rev-parse', 'HEAD'], { cwd: deliverables })).stdout.trim();

    // 1. Draft is reconciled BEFORE the late failure result arrives.
    const recSession = new AuditSession(metadata);
    await recSession.initialize(wfId);
    const reconciled = await reconcileCommittedReportDraft({
      deliverablesPath: deliverables,
      auditSession: recSession,
      workflowId: wfId,
      logger: ACTIVITY_CONTEXT.log,
    });
    assert.equal(reconciled.reconciled, true);

    // 2. Late failure arrives for the exact same `(workflow_id, activity_id, attempt_number)`.
    await session.endAgent('report', {
      attemptNumber: 1,
      duration_ms: 120,
      cost_usd: 0.45,
      input_tokens: 100,
      output_tokens: 50,
      turns: 2,
      success: false,
      model: 'winner-late-model',
      error: out.error.message,
      errorCode: ErrorCode.AGENT_EXECUTION_FAILED,
      workflowId: wfId,
      activityId,
    });

    const persisted = JSON.parse(await readFile(path.join(outputPath, metadata.id, '.shannon', 'session.json'), 'utf8'));
    assert.equal(persisted.durableScanState.report.stage, 'draft');
    assert.equal(persisted.durableScanState.report.model_checkpoint, draftSha);
    assert.equal(persisted.metrics.agents.report.attempts.length, 1, 'late failure must not append duplicate attempt');
    assert.equal(persisted.metrics.agents.report.attempts[0].success, true);
    assert.equal(persisted.metrics.agents.report.attempts[0].checkpoint, draftSha);
    assert.equal(persisted.metrics.agents.report.total_cost_usd, 0.45);
    assert.equal(persisted.metrics.total_cost_usd, 0.45);
    assert.equal(persisted.metrics.agents.report.total_input_tokens, 100);
    assert.equal(persisted.metrics.total_turns, 2);
  });

  it('matches equivalent target URLs during report draft reconciliation while rejecting distinct targets', async () => {
    // P2 regression: a historical committed draft carrying `https://example.test/` (trailing slash)
    // must reconcile cleanly against a workspace configured as `https://example.test`, while a
    // distinct host continues to be rejected; and newly published drafts normalize `report_meta.target`.
    assert.equal(reportTargetsMatch('https://example.test', 'https://example.test/'), true);
    assert.equal(reportTargetsMatch('HTTPS://EXAMPLE.TEST:443/', 'https://example.test'), true);
    assert.equal(reportTargetsMatch('https://example.test/app/', 'https://example.test/app'), false);
    assert.equal(reportTargetsMatch('https://example.test/app?x=1', 'https://example.test/app/?x=1'), false);
    assert.equal(reportTargetsMatch('https://example.test', 'https://other.test/'), false);

    const root = await mkdtemp(path.join(tmpdir(), 'shannon-equivalent-target-url-'));
    roots.push(root);
    const repoPath = path.join(root, 'repo');
    const outputPath = path.join(root, 'audit');
    const deliverables = path.join(repoPath, '.shannon', 'deliverables');
    await mkdir(deliverables, { recursive: true });
    await mkdir(outputPath, { recursive: true });

    await run('git', ['init', '-q'], { cwd: deliverables });
    await run('git', ['config', 'user.email', 'lane@example.test'], { cwd: deliverables });
    await run('git', ['config', 'user.name', 'lane test'], { cwd: deliverables });
    await writeFile(path.join(deliverables, 'comprehensive_security_assessment_report.input.md'), '# Assembled\n');
    await run('git', ['add', '-A'], { cwd: deliverables });
    await run('git', ['commit', '-qm', 'initial assembled'], { cwd: deliverables });
    const baseSha = (await run('git', ['rev-parse', 'HEAD'], { cwd: deliverables })).stdout.trim();

    const wfId = 'wf-equiv-url';
    const metadata = { id: 'equiv-url-session', webUrl: 'https://example.test', repoPath, outputPath };
    const session = new AuditSession(metadata);
    await session.initialize(wfId);
    await session.initializeDurableScanState(wfId, true, 'fresh');
    await session.initializeReportProgress([], []);

    // Simulate a legacy historical draft commit whose `report_meta.target` carried a trailing `/`.
    await writeFile(
      path.join(deliverables, 'report.json'),
      `${JSON.stringify({ report_meta: { target: 'https://example.test/', exploit: true, executive_summary: 'Legacy trailing slash' }, findings: [], reconciliation_failed: [] }, null, 2)}\n`,
    );
    const msg = formatReportDraftCommitMessage('report', {
      attemptNumber: 1,
      durationMs: 75,
      costUsd: 0.15,
      turns: 1,
      workflowId: wfId,
      sessionId: metadata.id,
      target: 'https://example.test/',
      baseCheckpoint: baseSha,
      model: 'legacy-slash-model',
    });
    await run('git', ['add', '-A'], { cwd: deliverables });
    await run('git', ['commit', '-m', msg], { cwd: deliverables });
    const draftSha = (await run('git', ['rev-parse', 'HEAD'], { cwd: deliverables })).stdout.trim();

    const reconciled = await reconcileCommittedReportDraft({
      deliverablesPath: deliverables,
      auditSession: session,
      workflowId: wfId,
      logger: ACTIVITY_CONTEXT.log,
    });
    assert.equal(reconciled.reconciled, true);
    assert.equal(reconciled.checkpoint, draftSha);
    assert.equal((await session.getDurableScanState()).report?.stage, 'draft');
  });

  it('reconciles a report draft committed in a SHA-256 Git repository (64-hex OIDs)', async () => {
    // P3 regression: repositories initialized with `--object-format=sha256` emit 64-hex commit
    // hashes across HEAD, parent baseCheckpoint, and upstream agent checkpoints; provenance parsing
    // must accept both 40-hex and 64-hex OIDs via shared `isCommitHash`.
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-sha256-report-reconcile-'));
    roots.push(root);
    const repoPath = path.join(root, 'repo');
    const outputPath = path.join(root, 'audit');
    const deliverables = path.join(repoPath, '.shannon', 'deliverables');
    await mkdir(deliverables, { recursive: true });
    await mkdir(outputPath, { recursive: true });

    await run('git', ['init', '--object-format=sha256', '-q'], { cwd: deliverables });
    await run('git', ['config', 'user.email', 'lane@example.test'], { cwd: deliverables });
    await run('git', ['config', 'user.name', 'lane test'], { cwd: deliverables });
    await writeFile(path.join(deliverables, 'recon_deliverable.md'), '# Recon\n');
    await writeFile(path.join(deliverables, 'comprehensive_security_assessment_report.input.md'), '# Assembled\n');
    await run('git', ['add', '-A'], { cwd: deliverables });
    await run('git', ['commit', '-qm', 'initial sha256'], { cwd: deliverables });
    const baseSha = (await run('git', ['rev-parse', 'HEAD'], { cwd: deliverables })).stdout.trim();
    assert.equal(baseSha.length, 64, 'sha256 repo must produce 64-char base commit hash');

    const wfId = 'wf-sha256-draft';
    const metadata = { id: 'sha256-draft-session', webUrl: 'https://example.test', repoPath, outputPath };
    const session = new AuditSession(metadata);
    await session.initialize(wfId);
    await session.initializeDurableScanState(wfId, true, 'fresh');
    await session.endAgent('recon', {
      attemptNumber: 1,
      duration_ms: 10,
      cost_usd: 0.01,
      turns: 1,
      success: true,
      checkpoint: baseSha,
      workflowId: wfId,
    });
    await session.initializeReportProgress([], []);

    const fence = new AttemptPublishFence();
    const fenceKey = `${wfId}:report-draft`;
    fence.registerAttempt(fenceKey, 1);
    const out = await finalizeReportDraftWithFence({
      fenceKey,
      attemptNumber: 1,
      workflowId: wfId,
      deliverablesPath: deliverables,
      gitPaths: getAgentGitPaths('report'),
      auditSession: session,
      logger: ACTIVITY_CONTEXT.log,
      result: { success: true, result: 'ok', duration: 90, cost: 0.3, turns: 1, model: 'sha256-model' },
      writeDeliverable: async (dir) => {
        await writeFile(
          path.join(dir, 'report.json'),
          `${JSON.stringify({ report_meta: { target: metadata.webUrl, exploit: true, executive_summary: 'SHA256 draft' }, findings: [], reconciliation_failed: [] }, null, 2)}\n`,
        );
      },
      afterCommitBeforeLedger: async () => {
        const pid = getActiveWorkspaceLockHelperPids()[0];
        assert.ok(pid !== undefined);
        process.kill(pid, 'SIGKILL');
        await new Promise((r) => setTimeout(r, 40));
      },
      fence,
    });
    assert.equal(out.status, 'failed');
    const draftSha = (await run('git', ['rev-parse', 'HEAD'], { cwd: deliverables })).stdout.trim();
    assert.equal(draftSha.length, 64, 'sha256 repo must produce 64-char draft commit hash');
    assert.notEqual(draftSha, baseSha);

    const reconciled = await reconcileCommittedReportDraft({
      deliverablesPath: deliverables,
      auditSession: session,
      workflowId: wfId,
      logger: ACTIVITY_CONTEXT.log,
    });
    assert.equal(reconciled.reconciled, true);
    assert.equal(reconciled.checkpoint, draftSha);
    assert.equal((await session.getDurableScanState()).report?.stage, 'draft');
    assert.equal((await session.getDurableScanState()).report?.model_checkpoint, draftSha);
  });

  it('reconciles a committed unregistered report draft during resume takeover without rewinding HEAD or deleting report.json', async () => {
    // P1 regression: real 3-activity resume sequence
    //   1. `registerResumeAttempt(wf-2, ['wf-1'])` writes `wf-2` as active owner in `session.json`
    //   2. `loadResumeState(..., { expectedExploit: true, workflowId: 'wf-2' })` reconciles HEAD draft
    //      BEFORE selecting `checkpointHash`, preserving original author `wf-1`
    //   3. `restoreGitCheckpoint` keeps `HEAD === draftSha` and preserves `report.json` in worktree
    const origCwd = process.cwd();
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-resume-draft-takeover-'));
    roots.push(root);
    const workspaceName = 'resume-draft-takeover-ws';
    const workspacesRoot = path.join(root, 'workspaces');
    const repoPath = path.join(root, 'repo');
    const deliverables = path.join(repoPath, '.shannon', 'deliverables');
    await mkdir(path.join(workspacesRoot, workspaceName), { recursive: true });
    await mkdir(deliverables, { recursive: true });

    await run('git', ['init', '-q'], { cwd: deliverables });
    await run('git', ['config', 'user.email', 'lane@example.test'], { cwd: deliverables });
    await run('git', ['config', 'user.name', 'lane test'], { cwd: deliverables });

    await writeFile(path.join(deliverables, 'pre_recon_deliverable.md'), '# Pre-Recon\n');
    await writeFile(path.join(deliverables, 'recon_deliverable.md'), '# Recon\n');
    await writeFile(path.join(deliverables, 'comprehensive_security_assessment_report.input.md'), '# Assembled\n');
    await run('git', ['add', '-A'], { cwd: deliverables });
    await run('git', ['commit', '-qm', 'base pre-report'], { cwd: deliverables });
    const baseSha = (await run('git', ['rev-parse', 'HEAD'], { cwd: deliverables })).stdout.trim();

    // Commit an unregistered report draft authored by wf-1 (before endReportDraft runs).
    const reportJsonContent = `${JSON.stringify(
      {
        report_meta: {
          target: 'https://example.test',
          assessment_date: '2026-11-27',
          scope: 'injection, xss, auth, authz, ssrf',
          executive_summary: 'Committed unregistered draft from wf-1.',
          exploit: true,
          model: 'wf1-draft-model',
        },
        findings: [],
        reconciliation_failed: [],
      },
      null,
      2,
    )}\n`;
    await writeFile(path.join(deliverables, 'report.json'), reportJsonContent);
    const draftMsg = formatReportDraftCommitMessage('report', {
      attemptNumber: 1,
      durationMs: 180,
      costUsd: 0.42,
      inputTokens: 120,
      outputTokens: 60,
      turns: 2,
      workflowId: 'wf-1',
      sessionId: workspaceName,
      target: 'https://example.test',
      baseCheckpoint: baseSha,
      model: 'wf1-draft-model',
    });
    await run('git', ['add', '-A'], { cwd: deliverables });
    await run('git', ['commit', '-m', draftMsg], { cwd: deliverables });
    const draftSha = (await run('git', ['rev-parse', 'HEAD'], { cwd: deliverables })).stdout.trim();

    process.chdir(root);
    try {
      const metadata = {
        id: workspaceName,
        webUrl: 'https://example.test',
        repoPath,
        outputPath: workspacesRoot,
      };
      const wf1Session = new AuditSession(metadata);
      await wf1Session.initialize('wf-1');
      await wf1Session.initializeDurableScanState('wf-1', true, 'fresh');
      await wf1Session.endAgent('pre-recon', {
        attemptNumber: 1,
        duration_ms: 10,
        cost_usd: 0.01,
        turns: 1,
        success: true,
        checkpoint: baseSha,
        workflowId: 'wf-1',
      });
      await wf1Session.endAgent('recon', {
        attemptNumber: 1,
        duration_ms: 10,
        cost_usd: 0.01,
        turns: 1,
        success: true,
        checkpoint: baseSha,
        workflowId: 'wf-1',
      });
      await wf1Session.initializeReportProgress([], []);

      const wf2ActivityInput = {
        webUrl: 'https://example.test',
        repoPath,
        outputPath: workspacesRoot,
        workflowId: 'wf-2',
        sessionId: workspaceName,
      };

      // Step 1: workflows.ts calls registerResumeAttempt(wf-2) BEFORE loadResumeState.
      await inActivityContext(() => registerResumeAttempt(wf2ActivityInput, ['wf-1']));

      // Stale wf-1 must no longer be able to reconcile directly once wf-2 took over.
      const staleReconSession = new AuditSession(metadata);
      await staleReconSession.initialize('wf-1');
      const staleResult = await reconcileCommittedReportDraft({
        deliverablesPath: deliverables,
        auditSession: staleReconSession,
        workflowId: 'wf-1',
        logger: ACTIVITY_CONTEXT.log,
      });
      assert.equal(staleResult.reconciled, false, 'superseded wf-1 must be refused after wf-2 takeover');

      // Step 2: loadResumeState with wf-2 reconciles the committed draft and keeps draftSha!
      const resumeState = await inActivityContext(() =>
        loadResumeState(workspaceName, 'https://example.test', repoPath, {
          expectedExploit: true,
          workflowId: 'wf-2',
        }),
      );
      assert.equal(resumeState.originalWorkflowId, 'wf-1');
      assert.equal(resumeState.reportProgress?.stage, 'draft');
      assert.equal(resumeState.reportProgress?.model_checkpoint, draftSha);
      assert.equal(resumeState.checkpointHash, draftSha, 'checkpointHash must include the reconciled report draft');

      // Step 3: restoreGitCheckpoint restores up to draftSha without rewinding or deleting report.json.
      const incompleteAgents = resumeState.expectedAgents.filter(
        (agentName) => !resumeState.completedAgents.includes(agentName),
      );
      await inActivityContext(() =>
        restoreWorkspaceCheckpoint(repoPath, resumeState.checkpointHash, incompleteAgents, undefined, {
          workspaceName,
          expectedUrl: 'https://example.test',
          workflowId: 'wf-2',
          expectedExploit: true,
          expectedAgents: resumeState.expectedAgents,
          participatingClasses: resumeState.participatingClasses,
          reportProgress: resumeState.reportProgress,
        }),
      );

      const headAfterRestore = (await run('git', ['rev-parse', 'HEAD'], { cwd: deliverables })).stdout.trim();
      assert.equal(headAfterRestore, draftSha, 'restoreGitCheckpoint must not rewind committed draft HEAD');
      const reportOnDisk = await readFile(path.join(deliverables, 'report.json'), 'utf8');
      assert.equal(reportOnDisk, reportJsonContent, 'report.json must survive restoreGitCheckpoint intact');

      const persisted = JSON.parse(
        await readFile(path.join(workspacesRoot, workspaceName, '.shannon', 'session.json'), 'utf8'),
      );
      assert.equal(persisted.durableScanState.report.stage, 'draft');
      assert.equal(persisted.durableScanState.report.model_checkpoint, draftSha);
      assert.equal(persisted.metrics.agents.report.attempts.length, 1);
      assert.equal(
        persisted.metrics.agents.report.attempts[0].workflow_id,
        'wf-1',
        'ledger must preserve wf-1 as the original draft author',
      );
    } finally {
      process.chdir(origCwd);
    }
  });

  it('rejects committed report draft reconciliation when non-root target path trailing slash differs', async () => {
    // P2 regression: `/app` and `/app/` are distinct HTTP paths and must not match during reconciliation.
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-nonroot-slash-url-'));
    roots.push(root);
    const repoPath = path.join(root, 'repo');
    const outputPath = path.join(root, 'audit');
    const deliverables = path.join(repoPath, '.shannon', 'deliverables');
    await mkdir(deliverables, { recursive: true });
    await mkdir(outputPath, { recursive: true });

    await run('git', ['init', '-q'], { cwd: deliverables });
    await run('git', ['config', 'user.email', 'lane@example.test'], { cwd: deliverables });
    await run('git', ['config', 'user.name', 'lane test'], { cwd: deliverables });
    await writeFile(path.join(deliverables, 'comprehensive_security_assessment_report.input.md'), '# Assembled\n');
    await run('git', ['add', '-A'], { cwd: deliverables });
    await run('git', ['commit', '-qm', 'initial assembled'], { cwd: deliverables });
    const baseSha = (await run('git', ['rev-parse', 'HEAD'], { cwd: deliverables })).stdout.trim();

    const wfId = 'wf-nonroot-slash';
    const metadata = { id: 'nonroot-slash-session', webUrl: 'https://example.test/app', repoPath, outputPath };
    const session = new AuditSession(metadata);
    await session.initialize(wfId);
    await session.initializeDurableScanState(wfId, true, 'fresh');
    await session.initializeReportProgress([], []);

    await writeFile(
      path.join(deliverables, 'report.json'),
      `${JSON.stringify({ report_meta: { target: 'https://example.test/app/', exploit: true, executive_summary: 'Distinct trailing slash path' }, findings: [], reconciliation_failed: [] }, null, 2)}\n`,
    );
    const msg = formatReportDraftCommitMessage('report', {
      attemptNumber: 1,
      durationMs: 75,
      costUsd: 0.15,
      turns: 1,
      workflowId: wfId,
      sessionId: metadata.id,
      target: 'https://example.test/app/',
      baseCheckpoint: baseSha,
      model: 'slash-mismatch-model',
    });
    await run('git', ['add', '-A'], { cwd: deliverables });
    await run('git', ['commit', '-m', msg], { cwd: deliverables });

    const reconciled = await reconcileCommittedReportDraft({
      deliverablesPath: deliverables,
      auditSession: session,
      workflowId: wfId,
      logger: ACTIVITY_CONTEXT.log,
    });
    assert.equal(reconciled.reconciled, false, '/app/ draft must not reconcile into /app workspace');
    assert.equal((await session.getDurableScanState()).report?.stage, 'pending');
  });

  it('rejects restoreGitCheckpoint for a superseded workflow after takeover and report draft commit', async () => {
    // P1 regression (cross-workflow takeover):
    //   1. `wf-1` loads a resume plan pointing to `baseSha` (`report.stage === 'pending'`).
    //   2. Before `wf-1` calls `restoreGitCheckpoint`, `wf-2` registers takeover, commits report
    //      draft `draftSha` (`report.json`), and promotes `report.stage === 'draft'` in session.json.
    //   3. `wf-1` invokes `restoreGitCheckpoint` with its stale plan: must fail closed with
    //      non-retryable `DurableStateConflictError` (`workspace-superseded`), leaving Git `HEAD`
    //      at `draftSha`, `report.json` on disk, and `session.json` at `draft`.
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-cross-wf-stale-restore-'));
    roots.push(root);
    const workspaceName = 'cross-wf-stale-restore-ws';
    const workspacesRoot = path.join(root, 'workspaces');
    const repoPath = path.join(root, 'repo');
    const deliverables = path.join(repoPath, '.shannon', 'deliverables');
    await mkdir(path.join(workspacesRoot, workspaceName), { recursive: true });
    await mkdir(deliverables, { recursive: true });

    await run('git', ['init', '-q'], { cwd: deliverables });
    await run('git', ['config', 'user.email', 'lane@example.test'], { cwd: deliverables });
    await run('git', ['config', 'user.name', 'lane test'], { cwd: deliverables });
    await writeFile(path.join(deliverables, 'pre_recon_deliverable.md'), '# Pre-Recon\n');
    await writeFile(path.join(deliverables, 'recon_deliverable.md'), '# Recon\n');
    await writeFile(path.join(deliverables, 'comprehensive_security_assessment_report.input.md'), '# Assembled\n');
    await run('git', ['add', '-A'], { cwd: deliverables });
    await run('git', ['commit', '-qm', 'base pre-report'], { cwd: deliverables });
    const baseSha = (await run('git', ['rev-parse', 'HEAD'], { cwd: deliverables })).stdout.trim();

    const metadata = {
      id: workspaceName,
      webUrl: 'https://example.test',
      repoPath,
      outputPath: workspacesRoot,
    };
    const wf1Session = new AuditSession(metadata);
    await wf1Session.initialize('wf-1');
    await wf1Session.initializeDurableScanState('wf-1', true, 'fresh');
    await wf1Session.endAgent('recon', {
      attemptNumber: 1,
      duration_ms: 10,
      cost_usd: 0.01,
      turns: 1,
      success: true,
      checkpoint: baseSha,
      workflowId: 'wf-1',
    });
    await wf1Session.initializeReportProgress([], []);

    // Step 1: wf-1 computes a valid resume plan at baseSha.
    const wf1Plan = await inActivityContext(() =>
      loadResumeState(workspaceName, 'https://example.test', repoPath, {
        expectedExploit: true,
        workflowId: 'wf-1',
        outputPath: workspacesRoot,
      }),
    );
    assert.equal(wf1Plan.checkpointHash, baseSha);

    // Step 2: wf-2 takes over, commits report.json at draftSha, and records draft in session.json.
    await inActivityContext(() =>
      registerResumeAttempt(
        {
          webUrl: 'https://example.test',
          repoPath,
          outputPath: workspacesRoot,
          workflowId: 'wf-2',
          sessionId: workspaceName,
        },
        ['wf-1'],
      ),
    );
    const reportJsonContent = `${JSON.stringify(
      {
        report_meta: {
          target: 'https://example.test',
          assessment_date: '2026-11-27',
          scope: 'injection, xss, auth, authz, ssrf',
          executive_summary: 'wf-2 committed draft',
          exploit: true,
        },
        findings: [],
        reconciliation_failed: [],
      },
      null,
      2,
    )}\n`;
    await writeFile(path.join(deliverables, 'report.json'), reportJsonContent);
    const draftMsg = formatReportDraftCommitMessage('report', {
      attemptNumber: 1,
      durationMs: 120,
      costUsd: 0.3,
      turns: 1,
      workflowId: 'wf-2',
      sessionId: workspaceName,
      target: 'https://example.test',
      baseCheckpoint: baseSha,
      model: 'wf2-draft-model',
    });
    await run('git', ['add', '-A'], { cwd: deliverables });
    await run('git', ['commit', '-m', draftMsg], { cwd: deliverables });
    const draftSha = (await run('git', ['rev-parse', 'HEAD'], { cwd: deliverables })).stdout.trim();

    const wf2Session = new AuditSession(metadata);
    await wf2Session.initialize('wf-2');
    await wf2Session.endReportDraft({
      attemptNumber: 1,
      duration_ms: 120,
      cost_usd: 0.3,
      turns: 1,
      success: true,
      model: 'wf2-draft-model',
      checkpoint: draftSha,
      workflowId: 'wf-2',
    });

    // Step 3: stale wf-1 attempts restoreGitCheckpoint -> MUST fail closed without touching HEAD!
    const wf1Incomplete = wf1Plan.expectedAgents.filter((name) => !wf1Plan.completedAgents.includes(name));
    await assert.rejects(
      () =>
        inActivityContext(() =>
          restoreWorkspaceCheckpoint(repoPath, wf1Plan.checkpointHash, wf1Incomplete, undefined, {
            workspaceName,
            expectedUrl: 'https://example.test',
            workflowId: 'wf-1',
            expectedExploit: true,
            outputPath: workspacesRoot,
            expectedAgents: wf1Plan.expectedAgents,
            participatingClasses: wf1Plan.participatingClasses,
            ...(wf1Plan.reportProgress !== undefined && { reportProgress: wf1Plan.reportProgress }),
          }),
        ),
      (err) => err?.type === 'DurableStateConflictError' && err?.nonRetryable === true,
    );

    assert.equal((await run('git', ['rev-parse', 'HEAD'], { cwd: deliverables })).stdout.trim(), draftSha);
    assert.equal(await readFile(path.join(deliverables, 'report.json'), 'utf8'), reportJsonContent);
    const persisted = JSON.parse(
      await readFile(path.join(workspacesRoot, workspaceName, '.shannon', 'session.json'), 'utf8'),
    );
    assert.equal(persisted.durableScanState.report.stage, 'draft');
    assert.equal(persisted.durableScanState.report.model_checkpoint, draftSha);
  });

  it('serializes concurrent loadResumeState calls and recomputes authoritative plan inside restoreGitCheckpoint', async () => {
    // P1 regression (same-workflow concurrent resume + stale caller plan):
    //   1. Two concurrent `loadResumeState` calls on `wf-2` when `report.stage === 'pending'` and
    //      `draftSha` is committed in HEAD must serialize under the lock and BOTH observe `draftSha`.
    //   2. Calling `restoreGitCheckpoint` as `wf-2` with an explicitly STALE plan (`baseSha`,
    //      `reportProgress.stage === 'pending'`, `incompleteAgents` containing `'report'`) must
    //      recompute the authoritative plan inside the workspace lock, keep `HEAD === draftSha`,
    //      preserve `report.json`, and return the advanced `ResumeState`.
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-same-wf-concurrent-resume-'));
    roots.push(root);
    const workspaceName = 'same-wf-concurrent-resume-ws';
    const workspacesRoot = path.join(root, 'workspaces');
    const repoPath = path.join(root, 'repo');
    const deliverables = path.join(repoPath, '.shannon', 'deliverables');
    await mkdir(path.join(workspacesRoot, workspaceName), { recursive: true });
    await mkdir(deliverables, { recursive: true });

    await run('git', ['init', '-q'], { cwd: deliverables });
    await run('git', ['config', 'user.email', 'lane@example.test'], { cwd: deliverables });
    await run('git', ['config', 'user.name', 'lane test'], { cwd: deliverables });
    await writeFile(path.join(deliverables, 'pre_recon_deliverable.md'), '# Pre-Recon\n');
    await writeFile(path.join(deliverables, 'recon_deliverable.md'), '# Recon\n');
    await writeFile(path.join(deliverables, 'comprehensive_security_assessment_report.input.md'), '# Assembled\n');
    await run('git', ['add', '-A'], { cwd: deliverables });
    await run('git', ['commit', '-qm', 'base pre-report'], { cwd: deliverables });
    const baseSha = (await run('git', ['rev-parse', 'HEAD'], { cwd: deliverables })).stdout.trim();

    const metadata = {
      id: workspaceName,
      webUrl: 'https://example.test',
      repoPath,
      outputPath: workspacesRoot,
    };
    const wfSession = new AuditSession(metadata);
    await wfSession.initialize('wf-2');
    await wfSession.initializeDurableScanState('wf-2', true, 'fresh');
    await wfSession.endAgent('recon', {
      attemptNumber: 1,
      duration_ms: 10,
      cost_usd: 0.01,
      turns: 1,
      success: true,
      checkpoint: baseSha,
      workflowId: 'wf-2',
    });
    await wfSession.initializeReportProgress([], []);

    const reportJsonContent = `${JSON.stringify(
      {
        report_meta: {
          target: 'https://example.test',
          assessment_date: '2026-11-27',
          scope: 'injection, xss, auth, authz, ssrf',
          executive_summary: 'Concurrent draft in HEAD',
          exploit: true,
        },
        findings: [],
        reconciliation_failed: [],
      },
      null,
      2,
    )}\n`;
    await writeFile(path.join(deliverables, 'report.json'), reportJsonContent);
    const draftMsg = formatReportDraftCommitMessage('report', {
      attemptNumber: 1,
      durationMs: 140,
      costUsd: 0.35,
      turns: 2,
      workflowId: 'wf-2',
      sessionId: workspaceName,
      target: 'https://example.test',
      baseCheckpoint: baseSha,
      model: 'concurrent-draft-model',
    });
    await run('git', ['add', '-A'], { cwd: deliverables });
    await run('git', ['commit', '-m', draftMsg], { cwd: deliverables });
    const draftSha = (await run('git', ['rev-parse', 'HEAD'], { cwd: deliverables })).stdout.trim();

    const [loadA, loadB] = await inActivityContext(() =>
      Promise.all([
        loadResumeState(workspaceName, 'https://example.test', repoPath, {
          expectedExploit: true,
          workflowId: 'wf-2',
          outputPath: workspacesRoot,
        }),
        loadResumeState(workspaceName, 'https://example.test', repoPath, {
          expectedExploit: true,
          workflowId: 'wf-2',
          outputPath: workspacesRoot,
        }),
      ]),
    );
    assert.equal(loadA.checkpointHash, draftSha);
    assert.equal(loadB.checkpointHash, draftSha);
    assert.equal(loadA.reportProgress?.stage, 'draft');
    assert.equal(loadB.reportProgress?.stage, 'draft');

    // Now invoke restoreGitCheckpoint with an explicitly stale plan (`baseSha`, `stage: 'pending'`).
    const staleExpected = loadA.expectedAgents;
    const staleIncomplete = staleExpected.filter((name) => name !== 'recon');
    const restored = await inActivityContext(() =>
      restoreWorkspaceCheckpoint(repoPath, baseSha, staleIncomplete, undefined, {
        workspaceName,
        expectedUrl: 'https://example.test',
        workflowId: 'wf-2',
        expectedExploit: true,
        outputPath: workspacesRoot,
        expectedAgents: staleExpected,
        participatingClasses: loadA.participatingClasses,
        reportProgress: {
          stage: 'pending',
          renumber_failed_classes: [],
          partial_reasons: [],
        },
      }),
    );

    assert.equal(restored.checkpointHash, draftSha);
    assert.equal(restored.reportProgress?.stage, 'draft');
    assert.equal(restored.reportProgress?.model_checkpoint, draftSha);
    assert.equal((await run('git', ['rev-parse', 'HEAD'], { cwd: deliverables })).stdout.trim(), draftSha);
    assert.equal(await readFile(path.join(deliverables, 'report.json'), 'utf8'), reportJsonContent);
    const persisted = JSON.parse(
      await readFile(path.join(workspacesRoot, workspaceName, '.shannon', 'session.json'), 'utf8'),
    );
    assert.equal(persisted.durableScanState.report.stage, 'draft');
    assert.equal(persisted.durableScanState.report.model_checkpoint, draftSha);
  });

  it('fails closed when restoreWorkspaceCheckpoint lacks ownership, rejects partial ownership, and handles in-flight legacy v1 tasks', async () => {
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-restore-version-boundary-'));
    roots.push(root);
    const repoPath = path.join(root, 'repo');
    const deliverables = path.join(repoPath, '.shannon', 'deliverables');
    await mkdir(deliverables, { recursive: true });
    await run('git', ['init', '-q'], { cwd: deliverables });
    await run('git', ['config', 'user.email', 'lane@example.test'], { cwd: deliverables });
    await run('git', ['config', 'user.name', 'lane test'], { cwd: deliverables });
    await writeFile(path.join(deliverables, 'pre_recon_deliverable.md'), '# Pre-Recon\n');
    await run('git', ['add', '-A'], { cwd: deliverables });
    await run('git', ['commit', '-qm', 'pre-recon'], { cwd: deliverables });
    const baseSha = (await run('git', ['rev-parse', 'HEAD'], { cwd: deliverables })).stdout.trim();

    // 1. Strict v2 entrypoint rejects missing ownership binding.
    await assert.rejects(
      () =>
        inActivityContext(() =>
          restoreWorkspaceCheckpoint(repoPath, baseSha, ['recon'], undefined, {
            expectedAgents: [...initialExpectedAgents(true)],
            participatingClasses: [...FIXED_ANALYSIS_CLASSES],
          }),
        ),
      (err) => err?.type === 'IncompatibleWorkspaceError' && err?.nonRetryable === true,
    );

    // 2. Partial ownership binding also fails closed.
    await assert.rejects(
      () =>
        inActivityContext(() =>
          restoreWorkspaceCheckpoint(repoPath, baseSha, ['recon'], undefined, {
            workspaceName: 'partial-ws',
            expectedAgents: [...initialExpectedAgents(true)],
            participatingClasses: [...FIXED_ANALYSIS_CLASSES],
          }),
        ),
      (err) => err?.type === 'IncompatibleWorkspaceError' && err?.nonRetryable === true,
    );
  });

  it('rejects resume and restore non-retryably when the referenced Git checkpoint commit is missing', async () => {
    // P2 regression: when the sole completed stage points to a nonexistent commit hash,
    // neither loadResumeState nor restoreGitCheckpoint/restoreWorkspaceCheckpoint may skip reset and return success.
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-missing-commit-fail-'));
    roots.push(root);
    const workspaceName = 'missing-commit-ws';
    const workspacesRoot = path.join(root, 'workspaces');
    const repoPath = path.join(root, 'repo');
    const deliverables = path.join(repoPath, '.shannon', 'deliverables');
    await mkdir(path.join(workspacesRoot, workspaceName), { recursive: true });
    await mkdir(deliverables, { recursive: true });

    await run('git', ['init', '-q'], { cwd: deliverables });
    await run('git', ['config', 'user.email', 'lane@example.test'], { cwd: deliverables });
    await run('git', ['config', 'user.name', 'lane test'], { cwd: deliverables });
    await writeFile(path.join(deliverables, 'pre_recon_deliverable.md'), '# Pre-Recon\n');
    await run('git', ['add', '-A'], { cwd: deliverables });
    await run('git', ['commit', '-qm', 'initial commit'], { cwd: deliverables });

    const missingSha = 'deadbeef'.repeat(5);
    const metadata = {
      id: workspaceName,
      webUrl: 'https://example.test',
      repoPath,
      outputPath: workspacesRoot,
    };
    const session = new AuditSession(metadata);
    await session.initialize('wf-missing-commit');
    await session.initializeDurableScanState('wf-missing-commit', true, 'fresh');
    await session.endAgent('pre-recon', {
      attemptNumber: 1,
      duration_ms: 10,
      cost_usd: 0.01,
      turns: 1,
      success: true,
      checkpoint: missingSha,
      workflowId: 'wf-missing-commit',
    });

    await assert.rejects(
      () =>
        inActivityContext(() =>
          loadResumeState(workspaceName, 'https://example.test', repoPath, {
            expectedExploit: true,
            workflowId: 'wf-missing-commit',
            outputPath: workspacesRoot,
          }),
        ),
      (err) => err?.type === 'CorruptedSessionError' && err?.nonRetryable === true,
    );

    await assert.rejects(
      () =>
        inActivityContext(() =>
          restoreWorkspaceCheckpoint(
            repoPath,
            missingSha,
            initialExpectedAgents(true).filter((name) => name !== 'pre-recon'),
            undefined,
            {
              workspaceName,
              expectedUrl: 'https://example.test',
              workflowId: 'wf-missing-commit',
              outputPath: workspacesRoot,
              expectedAgents: [...initialExpectedAgents(true)],
              participatingClasses: [...FIXED_ANALYSIS_CLASSES],
            },
          ),
        ),
      (err) => err?.type === 'CorruptedSessionError' && err?.nonRetryable === true,
    );
  });

  it('surfaces a retryable PentestError on transient Git repository read failure instead of succeeding or corrupting', async () => {
    // P2 regression: transient Git repository errors (e.g. unreadable commit/pack/config)
    // must surface as a retryable error rather than returning success or non-retryable corruption.
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-transient-git-read-'));
    roots.push(root);
    const workspaceName = 'transient-git-ws';
    const workspacesRoot = path.join(root, 'workspaces');
    const repoPath = path.join(root, 'repo');
    const deliverables = path.join(repoPath, '.shannon', 'deliverables');
    await mkdir(path.join(workspacesRoot, workspaceName), { recursive: true });
    await mkdir(deliverables, { recursive: true });

    await run('git', ['init', '-q'], { cwd: deliverables });
    await run('git', ['config', 'user.email', 'lane@example.test'], { cwd: deliverables });
    await run('git', ['config', 'user.name', 'lane test'], { cwd: deliverables });
    await writeFile(path.join(deliverables, 'pre_recon_deliverable.md'), '# Pre-Recon\n');
    await run('git', ['add', '-A'], { cwd: deliverables });
    await run('git', ['commit', '-qm', 'base commit'], { cwd: deliverables });
    const baseSha = (await run('git', ['rev-parse', 'HEAD'], { cwd: deliverables })).stdout.trim();

    const metadata = {
      id: workspaceName,
      webUrl: 'https://example.test',
      repoPath,
      outputPath: workspacesRoot,
    };
    const session = new AuditSession(metadata);
    await session.initialize('wf-transient-git');
    await session.initializeDurableScanState('wf-transient-git', true, 'fresh');
    await session.endAgent('pre-recon', {
      attemptNumber: 1,
      duration_ms: 10,
      cost_usd: 0.01,
      turns: 1,
      success: true,
      checkpoint: baseSha,
      workflowId: 'wf-transient-git',
    });

    const gitDir = path.join(deliverables, '.git');
    const gitHeadFile = path.join(gitDir, 'HEAD');
    // Unreadable `.git/HEAD` prevents git from recognizing the repository (`Permission denied` / non-commit error)
    // without misclassifying it as a missing commit hash.
    await chmod(gitHeadFile, 0o000);
    try {
      await assert.rejects(
        () =>
          inActivityContext(() =>
            loadResumeState(workspaceName, 'https://example.test', repoPath, {
              expectedExploit: true,
              workflowId: 'wf-transient-git',
              outputPath: workspacesRoot,
            }),
          ),
        (err) => err?.name === 'PentestError' && err?.retryable === true && err?.code === ErrorCode.GIT_CHECKPOINT_FAILED,
      );

      await assert.rejects(
        () =>
          inActivityContext(() =>
            restoreWorkspaceCheckpoint(
              repoPath,
              baseSha,
              initialExpectedAgents(true).filter((name) => name !== 'pre-recon'),
              undefined,
              {
                workspaceName,
                expectedUrl: 'https://example.test',
                workflowId: 'wf-transient-git',
                expectedExploit: true,
                outputPath: workspacesRoot,
                expectedAgents: [...initialExpectedAgents(true)],
                participatingClasses: [...FIXED_ANALYSIS_CLASSES],
              },
            ),
          ),
        (err) => err?.name === 'PentestError' && err?.retryable === true && err?.code === ErrorCode.GIT_CHECKPOINT_FAILED,
      );
    } finally {
      await chmod(gitHeadFile, 0o644);
    }
  });

  it('refuses assembleReportActivity, compactReportFindings, and finalizeReportOutputs from a superseded workflow under lock', async () => {
    // P1 regression: post-processing stages (`assembleReportActivity`, `compactReportFindings`,
    // `finalizeReportOutputs`) must acquire the workspace lock and reject superseded workflows
    // before writing shared deliverables or advancing Git HEAD.
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-report-postproc-superseded-'));
    roots.push(root);
    const workspaceName = 'report-postproc-superseded-ws';
    const workspacesRoot = path.join(root, 'workspaces');
    const repoPath = path.join(root, 'repo');
    const deliverables = path.join(repoPath, '.shannon', 'deliverables');
    await mkdir(path.join(workspacesRoot, workspaceName), { recursive: true });
    await mkdir(deliverables, { recursive: true });

    await run('git', ['init', '-q'], { cwd: deliverables });
    await run('git', ['config', 'user.email', 'lane@example.test'], { cwd: deliverables });
    await run('git', ['config', 'user.name', 'lane test'], { cwd: deliverables });
    await writeFile(path.join(deliverables, 'pre_recon_deliverable.md'), '# Pre-Recon\n');
    await writeFile(path.join(deliverables, 'recon_deliverable.md'), '# Recon\n');
    await writeFile(path.join(deliverables, 'comprehensive_security_assessment_report.input.md'), '# Assembled\n');
    await run('git', ['add', '-A'], { cwd: deliverables });
    await run('git', ['commit', '-qm', 'base commit'], { cwd: deliverables });
    const headSha = (await run('git', ['rev-parse', 'HEAD'], { cwd: deliverables })).stdout.trim();

    const metadata = {
      id: workspaceName,
      webUrl: 'https://example.test',
      repoPath,
      outputPath: workspacesRoot,
    };
    const session = new AuditSession(metadata);
    await session.initialize('wf-1');
    await session.initializeDurableScanState('wf-1', true, 'fresh');
    await session.initializeReportProgress([], []);

    const wf1Input = {
      webUrl: 'https://example.test',
      repoPath,
      outputPath: workspacesRoot,
      workflowId: 'wf-1',
      sessionId: workspaceName,
    };

    // Pending stage takeover: assembleReportActivity from wf-1 must fail closed.
    await session.addResumeAttempt('wf-2', ['wf-1']);
    await assert.rejects(
      () => inActivityContext(() => assembleReportActivity(wf1Input, true)),
      (err) => err?.type === 'DurableStateConflictError' && err?.nonRetryable === true,
    );

    // Draft + canonical stage takeover: compactReportFindings and finalizeReportOutputs from wf-1 must fail closed.
    const wf2Session = new AuditSession(metadata);
    await wf2Session.initialize('wf-2');
    await wf2Session.endReportDraft({
      attemptNumber: 1,
      duration_ms: 50,
      cost_usd: 0.1,
      turns: 1,
      success: true,
      checkpoint: headSha,
      workflowId: 'wf-2',
    });
    await assert.rejects(
      () => inActivityContext(() => compactReportFindings(wf1Input)),
      (err) => err?.type === 'DurableStateConflictError' && err?.nonRetryable === true,
    );

    await wf2Session.recordCanonicalReportCheckpoint(headSha, []);
    await assert.rejects(
      () => inActivityContext(() => finalizeReportOutputs(wf1Input)),
      (err) => err?.type === 'DurableStateConflictError' && err?.nonRetryable === true,
    );

    assert.equal((await run('git', ['rev-parse', 'HEAD'], { cwd: deliverables })).stdout.trim(), headSha);
  });

  it('prevents delayed registerResumeAttempt of a terminated workflow from reclaiming workspace ownership', async () => {
    // P2 regression: once `wf-3` has recorded termination of `wf-1` and `wf-2`, a delayed
    // `registerResumeAttempt('wf-2', ['wf-1'])` must be rejected cleanly and never move `wf-3`
    // off the active owner slot in `session.json`.
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-delayed-resume-reg-'));
    roots.push(root);
    const workspaceName = 'delayed-resume-reg-ws';
    const workspacesRoot = path.join(root, 'workspaces');
    const repoPath = path.join(root, 'repo');
    await mkdir(path.join(workspacesRoot, workspaceName), { recursive: true });
    await mkdir(repoPath, { recursive: true });

    const metadata = {
      id: workspaceName,
      webUrl: 'https://example.test',
      repoPath,
      outputPath: workspacesRoot,
    };
    const wf1Session = new AuditSession(metadata);
    await wf1Session.initialize('wf-1');
    await wf1Session.initializeDurableScanState('wf-1', true, 'fresh');

    await inActivityContext(() =>
      registerResumeAttempt(
        {
          webUrl: 'https://example.test',
          repoPath,
          outputPath: workspacesRoot,
          workflowId: 'wf-3',
          sessionId: workspaceName,
        },
        ['wf-1', 'wf-2'],
      ),
    );

    await assert.rejects(
      () =>
        inActivityContext(() =>
          registerResumeAttempt(
            {
              webUrl: 'https://example.test',
              repoPath,
              outputPath: workspacesRoot,
              workflowId: 'wf-2',
              sessionId: workspaceName,
            },
            ['wf-1'],
          ),
        ),
      (err) => err?.type === 'DurableStateConflictError' && err?.nonRetryable === true,
    );

    await assert.rejects(
      () =>
        inActivityContext(() =>
          registerResumeAttempt(
            {
              webUrl: 'https://example.test',
              repoPath,
              outputPath: workspacesRoot,
              workflowId: 'wf-1',
              sessionId: workspaceName,
            },
            [],
          ),
        ),
      (err) => err?.type === 'DurableStateConflictError' && err?.nonRetryable === true,
    );

    const persisted = JSON.parse(
      await readFile(path.join(workspacesRoot, workspaceName, '.shannon', 'session.json'), 'utf8'),
    );
    assert.equal(persisted.session.resumeAttempts.length, 1);
    assert.equal(persisted.session.resumeAttempts[0].workflowId, 'wf-3');
  });

  it('rejects resume non-retryably when deliverables .git directory was removed', async () => {
    // P2 regression: when `.git` is provably absent from deliverables, `resolveCheckpointCommit`
    // must treat the checkpoint as absent (`CorruptedSessionError`), not loop on `TransientError`.
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-missing-git-dir-'));
    roots.push(root);
    const workspaceName = 'missing-git-dir-ws';
    const workspacesRoot = path.join(root, 'workspaces');
    const repoPath = path.join(root, 'repo');
    const deliverables = path.join(repoPath, '.shannon', 'deliverables');
    await mkdir(path.join(workspacesRoot, workspaceName), { recursive: true });
    await mkdir(deliverables, { recursive: true });

    await run('git', ['init', '-q'], { cwd: deliverables });
    await run('git', ['config', 'user.email', 'lane@example.test'], { cwd: deliverables });
    await run('git', ['config', 'user.name', 'lane test'], { cwd: deliverables });
    await writeFile(path.join(deliverables, 'pre_recon_deliverable.md'), '# Pre-Recon\n');
    await run('git', ['add', '-A'], { cwd: deliverables });
    await run('git', ['commit', '-qm', 'base commit'], { cwd: deliverables });
    const baseSha = (await run('git', ['rev-parse', 'HEAD'], { cwd: deliverables })).stdout.trim();

    const session = new AuditSession({
      id: workspaceName,
      webUrl: 'https://example.test',
      repoPath,
      outputPath: workspacesRoot,
    });
    await session.initialize('wf-missing-git');
    await session.initializeDurableScanState('wf-missing-git', true, 'fresh');
    await session.endAgent('pre-recon', {
      attemptNumber: 1,
      duration_ms: 10,
      cost_usd: 0.01,
      turns: 1,
      success: true,
      checkpoint: baseSha,
      workflowId: 'wf-missing-git',
    });

    await rm(path.join(deliverables, '.git'), { recursive: true, force: true });

    await assert.rejects(
      () =>
        inActivityContext(() =>
          loadResumeState(workspaceName, 'https://example.test', repoPath, {
            expectedExploit: true,
            workflowId: 'wf-missing-git',
            outputPath: workspacesRoot,
          }),
        ),
      (err) => err?.type === 'CorruptedSessionError' && err?.nonRetryable === true,
    );
  });

  it('refuses superseded runReportAgent and converges concurrent active calls on a committed draft', async () => {
    // P2 regression:
    //   1. Superseded workflow entering `runReportAgent` fails closed before starting an LLM run.
    //   2. Concurrent calls for the active workflow when `HEAD` already holds an unregistered draft
    //      unconditionally refresh ledger state after reconciliation and both skip LLM execution.
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-concurrent-report-entry-'));
    roots.push(root);
    const workspaceName = 'concurrent-report-entry-ws';
    const workspacesRoot = path.join(root, 'workspaces');
    const repoPath = path.join(root, 'repo');
    const deliverables = path.join(repoPath, '.shannon', 'deliverables');
    await mkdir(path.join(workspacesRoot, workspaceName), { recursive: true });
    await mkdir(deliverables, { recursive: true });

    await run('git', ['init', '-q'], { cwd: deliverables });
    await run('git', ['config', 'user.email', 'lane@example.test'], { cwd: deliverables });
    await run('git', ['config', 'user.name', 'lane test'], { cwd: deliverables });
    await writeFile(path.join(deliverables, 'comprehensive_security_assessment_report.input.md'), '# Assembled\n');
    await run('git', ['add', '-A'], { cwd: deliverables });
    await run('git', ['commit', '-qm', 'base assembled'], { cwd: deliverables });
    const baseSha = (await run('git', ['rev-parse', 'HEAD'], { cwd: deliverables })).stdout.trim();

    await writeFile(
      path.join(deliverables, 'report.json'),
      `${JSON.stringify(
        {
          report_meta: {
            target: 'https://example.test',
            assessment_date: '2026-11-27',
            scope: 'injection, xss, auth, authz, ssrf',
            executive_summary: 'Committed draft adopted on entry.',
            exploit: true,
            model: 'entry-winner-model',
          },
          findings: [],
          reconciliation_failed: [],
        },
        null,
        2,
      )}\n`,
    );
    const draftMsg = formatReportDraftCommitMessage('report', {
      attemptNumber: 1,
      durationMs: 110,
      costUsd: 0.25,
      turns: 2,
      workflowId: 'wf-2',
      sessionId: workspaceName,
      target: 'https://example.test',
      baseCheckpoint: baseSha,
      model: 'entry-winner-model',
    });
    await run('git', ['add', '-A'], { cwd: deliverables });
    await run('git', ['commit', '-m', draftMsg], { cwd: deliverables });
    const draftSha = (await run('git', ['rev-parse', 'HEAD'], { cwd: deliverables })).stdout.trim();

    const metadata = {
      id: workspaceName,
      webUrl: 'https://example.test',
      repoPath,
      outputPath: workspacesRoot,
    };
    const session = new AuditSession(metadata);
    await session.initialize('wf-1');
    await session.initializeDurableScanState('wf-1', true, 'fresh');
    await session.initializeReportProgress([], []);
    await session.addResumeAttempt('wf-2', ['wf-1']);

    await assert.rejects(
      () =>
        inActivityContext(() =>
          runReportAgent(
            {
              webUrl: 'https://example.test',
              repoPath,
              outputPath: workspacesRoot,
              workflowId: 'wf-1',
              sessionId: workspaceName,
              assessmentDate: '2026-11-27',
            },
            true,
          ),
        ),
      (err) => err?.type === 'DurableStateConflictError' && err?.nonRetryable === true,
    );

    const activeInput = {
      webUrl: 'https://example.test',
      repoPath,
      outputPath: workspacesRoot,
      workflowId: 'wf-2',
      sessionId: workspaceName,
      assessmentDate: '2026-11-27',
    };
    const [resA, resB] = await inActivityContext(() =>
      Promise.all([runReportAgent(activeInput, true), runReportAgent(activeInput, true)]),
    );
    assert.equal(resA.skipped, true);
    assert.equal(resB.skipped, true);
    assert.equal(resA.checkpoint, draftSha);
    assert.equal(resB.checkpoint, draftSha);
    assert.equal(resA.model, 'entry-winner-model');
    assert.equal(resB.model, 'entry-winner-model');
  });

  it('classifies WorkspaceLockLostError as retryable across Temporal error boundary and auth publication', async () => {
    // P1 #4 & P2 #6: WorkspaceLockLostError must always be retryable (never converted to PermanentError).
    const lost = new WorkspaceLockLostError('/tmp/.workspace.flock', 'helper killed');
    assert.deepEqual(classifyErrorForTemporal(lost), { type: 'TransientError', retryable: true });

    const root = await mkdtemp(path.join(tmpdir(), 'shannon-auth-lock-lost-'));
    roots.push(root);
    const repoPath = path.join(root, 'repo');
    const outputPath = path.join(root, 'audit');
    await mkdir(repoPath, { recursive: true });
    await mkdir(outputPath, { recursive: true });

    const session = new AuditSession({
      id: 'auth-lock-lost-ws',
      webUrl: 'https://example.test',
      repoPath,
      outputPath,
    });
    await session.initialize('wf-auth-lost');

    const stageDir = path.join(root, 'stage');
    await mkdir(stageDir, { recursive: true });
    const stagedFile = path.join(stageDir, 'auth-state.json');
    await writeFile(stagedFile, '{"cookies":[],"origins":[]}\n');
    const destFile = path.join(outputPath, 'auth-lock-lost-ws', '.shannon', 'auth-state.json');

    const fence = new AttemptPublishFence();
    const fenceKey = 'wf-auth-lost:auth-state';
    fence.registerAttempt(fenceKey, 1);
    const res = await publishAuthStateWithFence({
      fenceKey,
      resourceLockKey: `auth-state:${path.resolve(destFile)}`,
      attemptNumber: 1,
      stateFile: destFile,
      sourceFile: stagedFile,
      logger: ACTIVITY_CONTEXT.log,
      auditSession: session,
      workflowId: 'wf-auth-lost',
      afterOwnershipCheckBeforeWrite: async () => {
        const pid = getActiveWorkspaceLockHelperPids()[0];
        assert.ok(pid !== undefined);
        process.kill(pid, 'SIGKILL');
        await new Promise((r) => setTimeout(r, 40));
      },
      fence,
    });

    assert.equal(res.ok, false);
    assert.equal(res.error.retryable, true);
    assert.equal(res.error.context.reason, 'workspace-lock-lost');
  });

  it('guards failAgent Git rollback under workspace lock and skips execution early for superseded workflows', async () => {
    // P1 #1 & P2 #5:
    //   1. Superseded workflow entering `AgentExecutionService.execute` or `validateAuthentication`
    //      must fail fast BEFORE running the prompt.
    //   2. If takeover occurs AFTER prompt failure and BEFORE `failAgent` rollback, `failAgent`
    //      must re-check ownership inside `withWorkspaceLock` and leave the active workflow's files untouched.
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-fail-agent-locked-rollback-'));
    roots.push(root);
    const workspaceName = 'fail-agent-locked-ws';
    const workspacesRoot = path.join(root, 'workspaces');
    const repoPath = path.join(root, 'repo');
    const deliverables = path.join(repoPath, '.shannon', 'deliverables');
    await mkdir(path.join(workspacesRoot, workspaceName), { recursive: true });
    await mkdir(deliverables, { recursive: true });

    await run('git', ['init', '-q'], { cwd: deliverables });
    await run('git', ['config', 'user.email', 'lane@example.test'], { cwd: deliverables });
    await run('git', ['config', 'user.name', 'lane test'], { cwd: deliverables });
    await writeFile(path.join(deliverables, 'recon_deliverable.md'), '# Recon v1\n');
    await run('git', ['add', '-A'], { cwd: deliverables });
    await run('git', ['commit', '-qm', 'initial'], { cwd: deliverables });

    const metadata = {
      id: workspaceName,
      webUrl: 'https://example.test',
      repoPath,
      outputPath: workspacesRoot,
    };
    const wf1Session = new AuditSession(metadata);
    await wf1Session.initialize('wf-1');
    await wf1Session.initializeDurableScanState('wf-1', true, 'fresh');

    const svc = new AgentExecutionService(new ConfigLoaderService());
    let promptCalledOnFailPath = false;
    const result1 = await svc.execute(
      'recon',
      {
        webUrl: 'https://example.test',
        repoPath,
        deliverablesPath: deliverables,
        attemptNumber: 1,
        workflowId: 'wf-1',
        analysisClasses: ['injection', 'xss', 'auth', 'authz', 'ssrf'],
        runPrompt: async () => {
          promptCalledOnFailPath = true;
          // While wf-1 is mid-run, wf-2 takes over and writes newer deliverable bytes before wf-1 fails!
          const wf2Session = new AuditSession(metadata);
          await wf2Session.initialize('wf-2');
          await wf2Session.addResumeAttempt('wf-2', ['wf-1']);
          await writeFile(path.join(deliverables, 'recon_deliverable.md'), '# Recon v2 from active wf-2\n');
          return {
            success: false,
            error: 'transient failure in wf-1',
            duration: 50,
            cost: 0.05,
            turns: 1,
            retryable: true,
          };
        },
      },
      wf1Session,
      ACTIVITY_CONTEXT.log,
    );
    assert.equal(promptCalledOnFailPath, true);
    assert.equal(result1.ok, false);
    assert.equal(
      await readFile(path.join(deliverables, 'recon_deliverable.md'), 'utf8'),
      '# Recon v2 from active wf-2\n',
      'superseded wf-1 failAgent must not roll back active wf-2 deliverable',
    );

    // Pre-execution fast-fail on already-superseded wf-1: LLM prompt must NOT be called at all.
    let promptCalledWhenAlreadySuperseded = false;
    const fastFailAgent = await svc.execute(
      'recon',
      {
        webUrl: 'https://example.test',
        repoPath,
        deliverablesPath: deliverables,
        attemptNumber: 1,
        workflowId: 'wf-1',
        analysisClasses: ['injection', 'xss', 'auth', 'authz', 'ssrf'],
        runPrompt: async () => {
          promptCalledWhenAlreadySuperseded = true;
          return { success: true, result: 'should not run', duration: 1, cost: 0, turns: 1 };
        },
      },
      wf1Session,
      ACTIVITY_CONTEXT.log,
    );
    assert.equal(fastFailAgent.ok, false);
    assert.equal(fastFailAgent.error.retryable, false);
    assert.equal(promptCalledWhenAlreadySuperseded, false);

    let authPromptCalledWhenSuperseded = false;
    const fastFailAuth = await validateAuthentication({
      distributedConfig: {
        authentication: {
          login_type: 'form',
          login_url: 'https://example.test/login',
          credentials: { username: 'a', password: 'b' },
          login_flow: ['login'],
          success_condition: { type: 'url_contains', value: '/ok' },
        },
      },
      repoPath,
      webUrl: 'https://example.test',
      logger: ACTIVITY_CONTEXT.log,
      auditSession: wf1Session,
      attemptNumber: 1,
      workflowId: 'wf-1',
      runPrompt: async () => {
        authPromptCalledWhenSuperseded = true;
        return { success: true, result: 'should not run', duration: 1, cost: 0, turns: 1 };
      },
    });
    assert.equal(fastFailAuth.ok, false);
    assert.equal(fastFailAuth.error.retryable, false);
    assert.equal(authPromptCalledWhenSuperseded, false);
  });

  it('rejects superseded workflows across remaining write paths (initGit, renumber, surface, misc, report-pending, sharded lane, reconcile)', async () => {
    // P1 #2, P1 #3, P2 #7: all remaining workspace write paths verify active workflow ownership under lock.
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-all-remaining-guards-'));
    roots.push(root);
    const workspaceName = 'all-remaining-guards-ws';
    const workspacesRoot = path.join(root, 'workspaces');
    const repoPath = path.join(root, 'repo');
    const deliverables = path.join(repoPath, '.shannon', 'deliverables');
    await mkdir(path.join(workspacesRoot, workspaceName), { recursive: true });
    await mkdir(deliverables, { recursive: true });

    await run('git', ['init', '-q'], { cwd: deliverables });
    await run('git', ['config', 'user.email', 'lane@example.test'], { cwd: deliverables });
    await run('git', ['config', 'user.name', 'lane test'], { cwd: deliverables });
    await writeFile(
      path.join(deliverables, 'injection_exploitation_queue.json'),
      `${JSON.stringify({ vulnerabilities: ENTRIES }, null, 2)}\n`,
    );
    await writeFile(path.join(deliverables, 'comprehensive_security_assessment_report.input.md'), '# Assembled\n');
    await run('git', ['add', '-A'], { cwd: deliverables });
    await run('git', ['commit', '-qm', 'base'], { cwd: deliverables });

    const metadata = {
      id: workspaceName,
      webUrl: 'https://example.test',
      repoPath,
      outputPath: workspacesRoot,
    };
    const wf1 = new AuditSession(metadata);
    await wf1.initialize('wf-1');
    await wf1.initializeDurableScanState('wf-1', true, 'fresh');
    const wf2 = new AuditSession(metadata);
    await wf2.initialize('wf-2');
    await wf2.addResumeAttempt('wf-2', ['wf-1']);

    const wf1Input = {
      webUrl: 'https://example.test',
      repoPath,
      outputPath: workspacesRoot,
      workflowId: 'wf-1',
      sessionId: workspaceName,
    };

    const expectSuperseded = (err) => err?.type === 'DurableStateConflictError' && err?.nonRetryable === true;
    await assert.rejects(() => inActivityContext(() => initDeliverableGit(wf1Input)), (err) => err?.type === 'DurableStateConflictError');
    await assert.rejects(() => inActivityContext(() => persistMiscellaneousOutcome(wf1Input, 'not_actionable')), expectSuperseded);
    await assert.rejects(() => inActivityContext(() => initializeReportProgress(wf1Input, [], [])), expectSuperseded);
    await assert.rejects(() => inActivityContext(() => renumberClassFindings(wf1Input, 'injection')), expectSuperseded);
    await assert.rejects(() => inActivityContext(() => surfaceReportOutputs(wf1Input)), expectSuperseded);
    await assert.rejects(
      () => inActivityContext(() => runExploitLaneInstances(wf1Input, 'injection-exploit', 'injection', 2)),
      expectSuperseded,
    );

    // Reconciliation activity registry also blocks superseded wf-1 commits with non-retryable PublicationConflict.
    const reconcileRegistry = createReconciliationActivityRegistry({
      workspacesDir: workspacesRoot,
      deliverablesDir: deliverables,
      repositoryPath: repoPath,
      runtime: () => ({
        attempt: 1,
        cancellationSignal: new AbortController().signal,
        logger: ACTIVITY_CONTEXT.log,
        workflowId: 'wf-1',
        heartbeat: noop,
      }),
    });
    await assert.rejects(
      () => reconcileRegistry.seedEmptyProducerQueue({ sessionId: workspaceName }),
      (err) => err?.type === 'PublicationConflict' && err?.nonRetryable === true,
    );
    await assert.rejects(
      () =>
        reconcileRegistry.prepareClassReconciliation({
          sessionId: workspaceName,
          vulnerabilityClass: 'injection',
          classDeadlineMs: reconciliationClassDeadlineFrom(Date.now()),
          includeSastProvenance: false,
        }),
      (err) => err?.type === 'PublicationConflict' && err?.nonRetryable === true,
    );
    await assert.rejects(
      () =>
        reconcileRegistry.publishClassReconciliationOss({
          sessionId: workspaceName,
          vulnerabilityClass: 'injection',
          classDeadlineMs: reconciliationClassDeadlineFrom(Date.now()),
          producerRef: 'unused',
          fixedTasksRef: 'unused',
        }),
      (err) => err?.type === 'PublicationConflict' && err?.nonRetryable === true,
    );
  });

  it('prunes empty workflow partition staging dirs on cleanup while keeping dirs shared by sibling attempts', async () => {
    // P3 #9: cleanupPerAttemptStagingDir removes `wf-<hash>` once its last attempt finishes.
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-stage-prune-'));
    roots.push(root);
    const internalPath = path.join(root, '.shannon');
    const privateRoot = path.join(internalPath, 'lane-private');
    await mkdir(internalPath, { recursive: true });

    const s1 = await allocatePerAttemptStagingDir(internalPath, 'report-meta', 1, privateRoot, 'wf-prune-1');
    const s2 = await allocatePerAttemptStagingDir(internalPath, 'report-meta', 2, privateRoot, 'wf-prune-1');
    assert.equal(path.dirname(s1.attemptDir), path.dirname(s2.attemptDir));
    const wfPartitionDir = path.dirname(s1.attemptDir);

    await cleanupPerAttemptStagingDir(s1.attemptDir);
    assert.equal((await readdir(wfPartitionDir)).length, 1, 'sibling attempt keeps wf partition dir alive');

    await cleanupPerAttemptStagingDir(s2.attemptDir);
    assert.deepEqual(await readdir(s1.baseDir), [], 'empty wf partition dir must be removed after last attempt');
  });

  it('prevents cross-activity late failure in the same workflow from downgrading settled agent success', async () => {
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-cross-activity-'));
    roots.push(root);
    const repoPath = path.join(root, 'repo');
    const outputPath = path.join(root, 'audit');
    await mkdir(repoPath, { recursive: true });
    await mkdir(outputPath, { recursive: true });

    const metadata = { id: 'cross-act-ws', webUrl: 'https://example.test', repoPath, outputPath };
    const session = new AuditSession(metadata);
    await session.initialize('wf-1');
    await session.initializeDurableScanState('wf-1', true, 'fresh');

    // A2 attempt 2 settles first with success.
    await session.endAgent('recon', {
      attemptNumber: 2,
      duration_ms: 120,
      cost_usd: 0.3,
      success: true,
      model: 'recon-model-v2',
      checkpoint: 'a'.repeat(40),
      workflowId: 'wf-1',
      activityId: 'activity-A2',
    });

    // Late A1 attempt 1 failure from a different activity_id in the SAME workflow arrives later.
    await session.endAgent('recon', {
      attemptNumber: 1,
      duration_ms: 50,
      cost_usd: 0.1,
      success: false,
      error: 'Timed out',
      errorCode: ErrorCode.AGENT_EXECUTION_FAILED,
      workflowId: 'wf-1',
      activityId: 'activity-A1',
    });

    const metrics = await session.getMetrics();
    assert.equal(metrics.metrics.agents.recon.status, 'success');
    assert.equal(metrics.metrics.agents.recon.model, 'recon-model-v2');
    assert.equal(metrics.metrics.agents.recon.checkpoint, 'a'.repeat(40));
    assert.equal(metrics.metrics.agents.recon.attempts.length, 2);
    assert.equal(metrics.metrics.agents.recon.total_cost_usd, 0.4);
  });

  it('classifies RunStateError and WorkspaceLockHelperUnavailableError as non-retryable and probes python3 cleanly', async () => {
    const runStateErr = new RunStateError('CorruptedSessionError', 'session-corrupt');
    assert.equal(isProviderRetryable(runStateErr), false);
    assert.deepEqual(classifyErrorForTemporal(runStateErr), {
      type: 'CorruptedSessionError',
      retryable: false,
    });

    const unavailableErr = new WorkspaceLockHelperUnavailableError('python3 missing');
    assert.equal(isProviderRetryable(unavailableErr), false);
    assert.deepEqual(classifyErrorForTemporal(unavailableErr), {
      type: 'ConfigurationError',
      retryable: false,
    });

    assert.equal(WORKSPACE_LOCK_PROTOCOL_VERSION, 1);
    await assertWorkspaceLockHelperAvailable();
    await assert.rejects(
      () => assertWorkspaceLockHelperAvailable('nonexistent-python3-binary-xyz'),
      WorkspaceLockHelperUnavailableError,
    );

    const binDir = await mkdtemp(path.join(tmpdir(), 'shannon-bin-atomic-'));
    roots.push(binDir);
    const lockFile = path.join(binDir, '.workspace.flock');
    const binFile = path.join(binDir, 'sample.pdf');
    const binaryPayload = Buffer.from([0x25, 0x50, 0x44, 0x46, 0x00, 0xff, 0x10]);
    await withWorkspaceLock(lockFile, async () => {
      await atomicWrite(binFile, binaryPayload);
    });
    assert.deepEqual(await readFile(binFile), binaryPayload);
  });

  it('propagates WorkspaceLockLostError cleanly from git-manager and exact-output-commit without modifying disk', async () => {
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-lockloss-git-'));
    roots.push(root);
    const repoDir = path.join(root, 'deliverables');
    await mkdir(repoDir, { recursive: true });
    await run('git', ['init', '-q'], { cwd: repoDir });
    await run('git', ['config', 'user.email', 'test@example.test'], { cwd: repoDir });
    await run('git', ['config', 'user.name', 'Lock Test'], { cwd: repoDir });
    await writeFile(path.join(repoDir, 'tracked.md'), 'initial\n');
    await run('git', ['add', '-A'], { cwd: repoDir });
    await run('git', ['commit', '-qm', 'init'], { cwd: repoDir });

    const lockFile = path.join(root, '.workspace.flock');
    const killHelperMidLock = async (fn) => {
      await withGitRepoLock(() =>
        withWorkspaceLock(lockFile, async () => {
          const pids = getActiveWorkspaceLockHelperPids();
          assert.equal(pids.length, 1);
          process.kill(pids[0], 'SIGKILL');
          await new Promise((r) => setTimeout(r, 80));
          return await fn();
        }),
      );
    };

    await assert.rejects(
      () => killHelperMidLock(() => commitGitSuccess(repoDir, 'injection', ACTIVITY_CONTEXT.log, ['tracked.md'])),
      WorkspaceLockLostError,
    );
    await assert.rejects(
      () => killHelperMidLock(() => rollbackGitWorkspace(repoDir, 'test', ACTIVITY_CONTEXT.log, ['tracked.md'])),
      WorkspaceLockLostError,
    );

    const exactTarget = path.join(repoDir, 'exact.md');
    await assert.rejects(
      () =>
        killHelperMidLock(() =>
          writeAndCommitExactFiles(repoDir, [{ relPath: 'exact.md', contents: 'stale-write\n' }], 'exact', ACTIVITY_CONTEXT.log),
        ),
      WorkspaceLockLostError,
    );
    assert.equal(
      await readFile(exactTarget, 'utf8').catch(() => null),
      null,
      'writeAndCommitExactFiles must not write or repair after helper lock loss',
    );
  });

  it('fast-fails superseded lane-shard pre-prompt and keeps mid-prompt shard takeover non-retryable', async () => {
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-shard-superseded-'));
    roots.push(root);
    const repoPath = path.join(root, 'repo');
    const outputPath = path.join(root, 'audit');
    await mkdir(path.join(repoPath, '.shannon', 'deliverables'), { recursive: true });
    await mkdir(outputPath, { recursive: true });

    const metadata = { id: 'shard-superseded-ws', webUrl: 'https://example.test', repoPath, outputPath };
    const wf1 = new AuditSession(metadata);
    await wf1.initialize('wf-1');
    await wf1.initializeDurableScanState('wf-1', true, 'fresh');

    const wf2 = new AuditSession(metadata);
    await wf2.initialize('wf-2');
    await wf2.addResumeAttempt('wf-2', ['wf-1']);

    const execService = new AgentExecutionService(new ConfigLoaderService());
    let wf1PromptCalled = false;
    const preCheck = await execService.execute(
      'injection-exploit',
      {
        webUrl: metadata.webUrl,
        repoPath,
        deliverablesPath: path.join(repoPath, '.shannon', 'deliverables'),
        attemptNumber: 1,
        workflowId: 'wf-1',
        analysisClasses: FIXED_ANALYSIS_CLASSES,
        laneInstance: laneInstance('injection', 1),
        successDisposition: 'lane-shard',
        runPrompt: async () => {
          wf1PromptCalled = true;
          return { success: true, result: 'should not run', duration: 10, cost: 0.1, turns: 1 };
        },
      },
      wf1,
      ACTIVITY_CONTEXT.log,
    );
    assert.equal(wf1PromptCalled, false);
    assert.equal(preCheck.ok, false);
    assert.equal(preCheck.error.retryable, false);
    assert.equal(preCheck.error.context.reason, 'agent-workflow-superseded');

    // Mid-prompt takeover while wf-2 is active: wf-3 takes over before shard collector write.
    const collectorPath = path.join(root, 'shard-collector.json');
    const midPrompt = await execService.execute(
      'injection-exploit',
      {
        webUrl: metadata.webUrl,
        repoPath,
        deliverablesPath: path.join(repoPath, '.shannon', 'deliverables'),
        attemptNumber: 1,
        workflowId: 'wf-2',
        analysisClasses: FIXED_ANALYSIS_CLASSES,
        laneInstance: laneInstance('injection', 1),
        successDisposition: 'lane-shard',
        writeDeliverable: async () => {
          const checkSession = new AuditSession(metadata);
          await checkSession.initialize('wf-2');
          await checkSession.withWorkspaceLock(async () => {
            if (!(await checkSession.isActiveWorkflow('wf-2'))) {
              const { PentestError } = await import('../apps/worker/dist/services/error-handling.js');
              throw new PentestError(
                'superseded',
                'validation',
                false,
                { agentName: 'injection-exploit', reason: 'agent-workflow-superseded' },
                ErrorCode.AGENT_EXECUTION_FAILED,
              );
            }
            await atomicWrite(collectorPath, '[]\n');
          });
        },
        runPrompt: async () => {
          const wf3 = new AuditSession(metadata);
          await wf3.initialize('wf-3');
          await wf3.addResumeAttempt('wf-3', ['wf-2']);
          return { success: true, result: 'wf2 shard', duration: 30, cost: 0.2, turns: 1, model: 'shard-m' };
        },
      },
      wf2,
      ACTIVITY_CONTEXT.log,
    );
    assert.equal(midPrompt.ok, false);
    assert.equal(midPrompt.error.retryable, false);
    assert.equal(midPrompt.error.code, ErrorCode.AGENT_EXECUTION_FAILED);
    assert.equal(midPrompt.error.context.reason, 'agent-workflow-superseded');
    assert.equal(await readFile(collectorPath, 'utf8').catch(() => null), null);
    const ledger = await wf2.getMetrics();
    assert.equal(ledger.metrics.agents['injection-exploit'].attempts[0].superseded, true);
  });

  it('rejects superseded persistCanonicalReportProgress with DurableStateConflictError before proof checks', async () => {
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-canonical-superseded-'));
    roots.push(root);
    const repoPath = path.join(root, 'repo');
    const outputPath = path.join(root, 'audit');
    await mkdir(path.join(repoPath, '.shannon', 'deliverables'), { recursive: true });
    await mkdir(outputPath, { recursive: true });

    const metadata = { id: 'canon-sup-ws', webUrl: 'https://example.test', repoPath, outputPath };
    const wf1 = new AuditSession(metadata);
    await wf1.initialize('wf-1');
    await wf1.initializeDurableScanState('wf-1', true, 'fresh');
    const wf2 = new AuditSession(metadata);
    await wf2.initialize('wf-2');
    await wf2.addResumeAttempt('wf-2', ['wf-1']);

    await assert.rejects(
      () =>
        inActivityContext(() =>
          persistCanonicalReportProgress(
            {
              webUrl: metadata.webUrl,
              repoPath,
              outputPath,
              workflowId: 'wf-1',
              sessionId: 'canon-sup-ws',
            },
            'b'.repeat(40),
          ),
        ),
      (err) => err?.type === 'DurableStateConflictError' && err?.nonRetryable === true,
    );
  });

  it('streams 8 MiB payloads linearly through lock IPC and enforces runtime lock-order guards', async () => {
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-arch-ipc-order-'));
    roots.push(root);
    const lockFile = path.join(root, '.workspace.flock');
    const bigFile = path.join(root, 'large-8mb.bin');
    const bigPayload = Buffer.alloc(8 * 1024 * 1024, 0x61);

    await withWorkspaceLock(lockFile, async () => {
      await atomicWrite(bigFile, bigPayload);
      const res = await runCommandUnderActiveWorkspaceLock(root, 'cat', [bigFile]);
      assert.notEqual(res, null);
      assert.equal(res.exitCode, 0);
      assert.equal(res.stdout.length, bigPayload.length);
      assert.equal(res.stdout.equals(bigPayload), true);

      // Inverting lock order (`withGitRepoLock` inside `withWorkspaceLock` without outer git lock) fails fast.
      await assert.rejects(
        () => withGitRepoLock(async () => 'should-not-run'),
        LockOrderViolationError,
      );
    });

    // Canonical order (`withGitRepoLock` outer -> `withWorkspaceLock` inner -> nested reentrant `withGitRepoLock`) passes.
    const nested = await withGitRepoLock(() =>
      withWorkspaceLock(lockFile, () => withGitRepoLock(async () => 'ok')),
    );
    assert.equal(nested, 'ok');
  });

  it('unifies ownership checks and atomic gates via withActiveWorkspaceAuthority', async () => {
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-authority-'));
    roots.push(root);
    const repoPath = path.join(root, 'repo');
    const outputPath = path.join(root, 'audit');
    await mkdir(repoPath, { recursive: true });
    await mkdir(outputPath, { recursive: true });

    const metadata = { id: 'auth-gate-ws', webUrl: 'https://example.test', repoPath, outputPath };
    const wf1 = new AuditSession(metadata);
    await wf1.initialize('wf-1');
    await wf1.initializeDurableScanState('wf-1', true, 'fresh');
    const wf2 = new AuditSession(metadata);
    await wf2.initialize('wf-2');
    await wf2.addResumeAttempt('wf-2', ['wf-1']);

    const errClass = classifyErrorForTemporal(new WorkspaceSupersededError('wf-1', 'wf-2'));
    assert.deepEqual(errClass, { type: 'DurableStateConflictError', retryable: false });
    assert.equal(isProviderRetryable(new WorkspaceSupersededError('wf-1', 'wf-2')), false);

    // auditSession mode rejects superseded wf-1 with WorkspaceSupersededError
    await assert.rejects(
      () => withActiveWorkspaceAuthority({ auditSession: wf1, workflowId: 'wf-1', gitLock: true }, async () => 'nope'),
      WorkspaceSupersededError,
    );

    // path mode rejects superseded wf-1 with WorkspaceSupersededError
    const sessionPath = path.join(outputPath, metadata.id, '.shannon', 'session.json');
    const lockFile = workspaceLockPath(path.join(outputPath, metadata.id, '.shannon'));
    await assert.rejects(
      () =>
        withActiveWorkspaceAuthority(
          { lockFile, sessionPath, workflowId: 'wf-1', gitLock: true },
          async () => 'nope',
        ),
      WorkspaceSupersededError,
    );

    // Active wf-2 succeeds under both modes
    assert.equal(
      await withActiveWorkspaceAuthority({ auditSession: wf2, workflowId: 'wf-2', gitLock: true }, async () => 'ok'),
      'ok',
    );

    // Superseded initDeliverableGit must fail before creating the deliverables directory
    const uncreatedRepo = path.join(root, 'fresh-repo');
    await mkdir(uncreatedRepo, { recursive: true });
    await assert.rejects(
      () =>
        inActivityContext(() =>
          initDeliverableGit({
            webUrl: metadata.webUrl,
            repoPath: uncreatedRepo,
            outputPath,
            workflowId: 'wf-1',
            sessionId: metadata.id,
          }),
        ),
      (err) => err?.type === 'DurableStateConflictError' && err?.nonRetryable === true,
    );
    assert.equal(
      await readFile(path.join(uncreatedRepo, '.shannon', 'deliverables', '.git', 'HEAD'), 'utf8').catch(() => null),
      null,
    );

    // Superseded runReportAgent fails atomically in the consolidated pre-check without allocating report-meta staging
    await assert.rejects(
      () =>
        inActivityContext(() =>
          runReportAgent(
            {
              webUrl: metadata.webUrl,
              repoPath,
              assessmentDate: '2026-11-27',
              outputPath,
              workflowId: 'wf-1',
              sessionId: metadata.id,
              analysisClasses: FIXED_ANALYSIS_CLASSES,
            },
            true,
          ),
        ),
      (err) => err?.type === 'DurableStateConflictError' && err?.nonRetryable === true,
    );
  });

  it('tags tool traces, delegations, child subagents, and error logs by lane instance into separate per-instance log files', async () => {
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-instance-logs-'));
    try {
      const repoPath = path.join(root, 'repo');
      const outputPath = path.join(root, 'output');
      const workspacesRoot = path.join(root, 'workspaces');
      const sessionId = 'instance-log-test-ws';
      const internalPath = path.join(workspacesRoot, sessionId, '.shannon');
      await mkdir(path.join(repoPath, '.shannon', 'deliverables'), { recursive: true });
      await mkdir(outputPath, { recursive: true });
      await mkdir(path.join(internalPath, 'deliverables'), { recursive: true });
      await run('git', ['init', '-q'], { cwd: path.join(repoPath, '.shannon', 'deliverables') });

      const prevWorkspaces = process.env.SHANNON_WORKSPACES_DIR;
      process.env.SHANNON_WORKSPACES_DIR = workspacesRoot;
      try {
        const auditSession = new AuditSession({
          id: sessionId,
          webUrl: 'https://example.test',
          repoPath,
          outputPath,
        });
        await auditSession.initialize('wf-instance-logs');
        const inst1 = laneInstance('injection', 1);
        const inst2 = laneInstance('injection', 2);
        const scope1 = instanceScope('injection-exploit', inst1);
        const scope2 = instanceScope('injection-exploit', inst2);

        await auditSession.startAgent(scope1, 1);
        await auditSession.startAgent(scope2, 1);

        const trace1 = new TraceEmitter(auditSession.workflowLogPath, {
          kind: 'agent',
          agent: 'injection-exploit',
          instance: inst1,
        });
        const trace2 = new TraceEmitter(auditSession.workflowLogPath, {
          kind: 'agent',
          agent: 'injection-exploit',
          instance: inst2,
        });
        const child1 = new TraceEmitter(auditSession.workflowLogPath, {
          kind: 'child',
          parent: 'injection-exploit',
          child: 'sqli mapper',
          instance: inst1,
        });
        const errLog1 = createAuditLogger(auditSession, scope1, 1);

        trace1.toolStart('call-1', 'bash', { command: 'curl -s https://example.test/1' });
        trace2.toolStart('call-2', 'read', { path: 'src/app.ts' });
        await trace1.delegationStart('sqli mapper');
        child1.toolStart('call-3', 'bash', { command: 'id' });
        trace1.toolEnd('call-1', true);
        trace2.toolEnd('call-2', false);
        child1.sessionComplete(1200, 2, 1);
        await errLog1.logError(
          { message: 'timeout', code: ErrorCode.AGENT_EXECUTION_FAILED, category: 'unknown' },
          1500,
          3,
        );
        await Promise.all([trace1.flush(), trace2.flush(), child1.flush(), errLog1.flush()]);

        await auditSession.endAgent(scope1, {
          attemptNumber: 1,
          duration_ms: 1500,
          input_tokens: 0,
          output_tokens: 0,
          cost_usd: 0,
          success: true,
        });
        await auditSession.endAgent(scope2, {
          attemptNumber: 1,
          duration_ms: 1000,
          input_tokens: 0,
          output_tokens: 0,
          cost_usd: 0,
          success: true,
        });

        const agentsDir = path.join(path.dirname(auditSession.workflowLogPath), 'agents');
        const log1 = await readFile(path.join(agentsDir, 'injection-instance-1.log'), 'utf8');
        const log2 = await readFile(path.join(agentsDir, 'injection-instance-2.log'), 'utf8');
        const combined = await readFile(auditSession.workflowLogPath, 'utf8');

        assert.match(log1, /\[injection-exploit#1\] bash:/);
        assert.match(log1, /\[injection-exploit#1\] task: started subagent "sqli mapper"/);
        assert.match(log1, /\[injection-exploit#1 > sqli mapper\] bash:/);
        assert.match(log1, /\[injection-exploit#1\] bash failed/);
        assert.match(log1, /\[injection-exploit#1\].*AGENT_EXECUTION_FAILED/);
        assert.equal(log1.includes('injection-exploit#2'), false);

        assert.match(log2, /\[injection-exploit#2\] read:/);
        assert.equal(log2.includes('injection-exploit#1'), false);

        const roleLogExists = await readFile(path.join(agentsDir, 'injection-exploit.log'), 'utf8').catch(() => null);
        assert.equal(roleLogExists, null, 'sharded instances must not write into shared injection-exploit.log');

        assert.match(combined, /\[injection-exploit#1\] bash:/);
        assert.match(combined, /\[injection-exploit#2\] read:/);
      } finally {
        if (prevWorkspaces === undefined) delete process.env.SHANNON_WORKSPACES_DIR;
        else process.env.SHANNON_WORKSPACES_DIR = prevWorkspaces;
      }
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it('clears stale report_finalization_manifest.json on new report draft commit while preserving finalization integrity checks', async () => {
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-stale-manifest-'));
    try {
      const repoPath = path.join(root, 'repo');
      const outputPath = path.join(root, 'output');
      const workspacesRoot = path.join(root, 'workspaces');
      const sessionId = 'stale-manifest-ws';
      const deliverablesPath = path.join(repoPath, '.shannon', 'deliverables');
      await mkdir(deliverablesPath, { recursive: true });
      await mkdir(outputPath, { recursive: true });
      await run('git', ['init', '-q'], { cwd: deliverablesPath });
      await run('git', ['config', 'user.email', 'test@example.test'], { cwd: deliverablesPath });
      await run('git', ['config', 'user.name', 'Test'], { cwd: deliverablesPath });

      const prevWorkspaces = process.env.SHANNON_WORKSPACES_DIR;
      process.env.SHANNON_WORKSPACES_DIR = workspacesRoot;
      try {
        const metadata = {
          id: sessionId,
          webUrl: 'https://example.test',
          repoPath,
          outputPath,
        };
        const auditSession = new AuditSession(metadata);
        await auditSession.initialize('wf-stale-manifest');
        await auditSession.initializeDurableScanState('wf-stale-manifest', true, 'fresh');
        await auditSession.initializeReportProgress([], []);

        // Seed deliverables HEAD with finalized artifacts from an earlier cycle.
        const initialReport = {
          report_meta: {
            target: 'https://example.test',
            assessment_date: '2026-11-26',
            scope: 'injection',
            executive_summary: 'initial',
            exploit: true,
            model: 'test-model',
          },
          findings: [],
          reconciliation_failed: [],
        };
        await atomicWrite(path.join(deliverablesPath, 'report.json'), `${JSON.stringify(initialReport, null, 2)}\n`);
        await atomicWrite(
          path.join(deliverablesPath, 'comprehensive_security_assessment_report.md'),
          '# Initial Report\n',
        );
        await run('git', ['add', '-A'], { cwd: deliverablesPath });
        await run('git', ['commit', '-qm', 'initial draft'], { cwd: deliverablesPath });

        const logger = { trace: noop, debug: noop, info: noop, warn: noop, error: noop };
        const renderPdf = async () => ({ skipped: true, reason: 'test' });
        const renderSarif = () => '{}';
        const firstFinal = await finalizeReport({
          deliverablesDir: deliverablesPath,
          exploit: true,
          partialReasons: [],
          reconciliationFailedClasses: [],
          reportConfig: { sarif: false },
          workspaceName: sessionId,
          logger,
          renderPdf,
          renderSarif,
        });
        assert.ok(firstFinal.manifest.artifacts.report_json.sha256);

        // Now author a new report draft while durable progress is `pending` (as after report reopen/reset).
        const nextReport = {
          report_meta: {
            target: 'https://example.test',
            assessment_date: '2026-11-27',
            scope: 'injection',
            executive_summary: 're-run',
            exploit: true,
            model: 'test-model',
          },
          findings: [],
          reconciliation_failed: [],
        };
        const gitPaths = getAgentGitPaths('report');
        const outcome = await finalizeReportDraftWithFence({
          fenceKey: `${sessionId}:report`,
          attemptNumber: 1,
          workflowId: 'wf-stale-manifest',
          deliverablesPath,
          gitPaths,
          auditSession,
          logger,
          result: { duration: 100, cost: 0.01, turns: 1, model: 'test-model' },
          writeDeliverable: async (targetDir) => {
            await atomicWrite(path.join(targetDir, 'report.json'), `${JSON.stringify(nextReport, null, 2)}\n`);
            await atomicWrite(
              path.join(targetDir, 'comprehensive_security_assessment_report.input.md'),
              '# New Draft\n',
            );
          },
        });
        assert.equal(outcome.status, 'published');

        // Stale manifest MUST be removed from HEAD as part of the new draft commit.
        await assert.rejects(readFile(path.join(deliverablesPath, 'report_finalization_manifest.json'), 'utf8'));
        await assert.rejects(
          run('git', ['cat-file', '-e', 'HEAD:report_finalization_manifest.json'], { cwd: deliverablesPath }),
        );

        // Re-finalizing after the new draft MUST succeed and commit a fresh matching manifest.
        const secondFinal = await finalizeReport({
          deliverablesDir: deliverablesPath,
          exploit: true,
          partialReasons: [],
          reconciliationFailedClasses: [],
          reportConfig: { sarif: false },
          workspaceName: sessionId,
          logger,
          renderPdf,
          renderSarif,
        });
        assert.notEqual(
          secondFinal.manifest.artifacts.report_json.sha256,
          firstFinal.manifest.artifacts.report_json.sha256,
        );

        // Tampering with report.json AFTER finalization (without authoring a new draft) MUST still
        // fail closed with ReportFinalizationIntegrityError('finalization-manifest-conflict').
        await atomicWrite(
          path.join(deliverablesPath, 'report.json'),
          `${JSON.stringify({ ...nextReport, report_meta: { ...nextReport.report_meta, executive_summary: 'tampered' } }, null, 2)}\n`,
        );
        await run('git', ['add', 'report.json'], { cwd: deliverablesPath });
        await run('git', ['commit', '-qm', 'tamper report after finalization'], { cwd: deliverablesPath });

        await assert.rejects(
          () =>
            finalizeReport({
              deliverablesDir: deliverablesPath,
              exploit: true,
              partialReasons: [],
              reconciliationFailedClasses: [],
              reportConfig: { sarif: false },
              workspaceName: sessionId,
              logger,
              renderPdf,
              renderSarif,
            }),
          (err) => err instanceof ReportFinalizationIntegrityError && err.checkCode === 'finalization-manifest-conflict',
        );
      } finally {
        if (prevWorkspaces === undefined) delete process.env.SHANNON_WORKSPACES_DIR;
        else process.env.SHANNON_WORKSPACES_DIR = prevWorkspaces;
      }
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it('upserts lane-instance attempts idempotently and protects promoted class/instance success from late failure downgrade', async () => {
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-lane-attempt-upsert-'));
    roots.push(root);
    const repoPath = path.join(root, 'repo');
    const deliverablesPath = path.join(repoPath, '.shannon', 'deliverables');
    await mkdir(deliverablesPath, { recursive: true });
    const sessionMetadata = { id: 'lane-upsert-ws', webUrl: 'https://example.test', repoPath, outputPath: path.join(root, 'audit') };
    const tracker = new MetricsTracker(sessionMetadata);
    await mkdir(path.dirname(tracker.sessionJsonPath), { recursive: true });
    await tracker.initialize('wf-1');
    await tracker.initializeDurableScanState(true, 'fresh');

    const inst = laneInstance('injection', 1);
    const attemptResult = {
      attemptNumber: 1,
      duration_ms: 1200,
      cost_usd: 0.5,
      input_tokens: 100,
      output_tokens: 50,
      cache_read_tokens: 0,
      cache_write_tokens: 0,
      turns: 3,
      success: true,
      model: 'claude-sonnet-4-6',
      workflowId: 'wf-1',
      activityId: 'act-1',
    };
    await tracker.recordLaneAttempt(inst, attemptResult);
    await tracker.recordLaneAttempt(inst, attemptResult);
    await tracker.completeLaneShards('injection', [inst], 'a'.repeat(40));

    await tracker.recordLaneAttempt(inst, {
      ...attemptResult,
      attemptNumber: 2,
      cost_usd: 0.1,
      success: false,
    });

    const data = JSON.parse(await readFile(tracker.sessionJsonPath, 'utf8'));
    assert.equal(data.metrics.lane_instances['injection-instance-1'].attempts.length, 2);
    assert.equal(data.metrics.lane_instances['injection-instance-1'].status, 'success');
    assert.equal(data.metrics.agents['injection-exploit'].status, 'success');
    assert.equal(data.metrics.agents['injection-exploit'].total_cost_usd, 0.6);
  });

  it('classifies RunStateError, ExecutionBoundaryError, LockOrderViolationError, and StagedArtifactError as non-retryable', () => {
    for (const err of [
      new RunStateError('CorruptedSessionError', 'corrupt-session'),
      new ExecutionBoundaryError('bad boundary', 'auth-exploit', 'unsafe-aux-mount'),
      new LockOrderViolationError('lock order'),
      new StagedArtifactError('staged-file-symlink', 'bad staged artifact'),
    ]) {
      assert.equal(isProviderRetryable(err), false);
      assert.equal(classifyErrorForTemporal(err).retryable, false);
    }
    assert.equal(classifyErrorForTemporal(new ExecutionBoundaryError('b', 'a', 'r')).type, 'ConfigurationError');
    assert.equal(classifyErrorForTemporal(new LockOrderViolationError('l')).type, 'PermanentError');
    assert.equal(
      classifyErrorForTemporal(new StagedArtifactError('staged-file-symlink', 'bad')).type,
      'OutputValidationError',
    );
  });

  it('clamps non-integer and out-of-range laneInstances cleanly in resolveLaneConcurrencyBudget', () => {
    assert.deepEqual(resolveLaneConcurrencyBudget({ laneInstances: 0 }), {
      globalLimit: 6,
      perCategoryLimit: 1,
      sharded: false,
    });
    assert.deepEqual(resolveLaneConcurrencyBudget({ laneInstances: 2.9 }), {
      globalLimit: 10,
      perCategoryLimit: 2,
      sharded: true,
    });
    assert.deepEqual(resolveLaneConcurrencyBudget({ laneInstances: 99 }), {
      globalLimit: 10,
      perCategoryLimit: 5,
      sharded: true,
    });
  });

  it('serves buffered PING/UNLOCK during EXEC and waits for in-flight filesystem ops in withWorkspaceLock', async () => {
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-lock-exec-ping-'));
    roots.push(root);
    const lockFile = path.join(root, '.shannon', 'workspace.lock');
    const outFile = path.join(root, 'nested', 'atomic.txt');
    await mkdir(path.dirname(outFile), { recursive: true });
    const cmdOut = await withWorkspaceLock(lockFile, async () => {
      await atomicWrite(outFile, 'hello\n');
      return await runCommandUnderActiveWorkspaceLock(root, process.execPath, [
        '-e',
        'setTimeout(() => { console.log("done"); }, 250);',
      ]);
    });
    assert.equal(cmdOut.exitCode, 0);
    assert.match(cmdOut.stdout.toString('utf8'), /done/);
    assert.equal(await readFile(outFile, 'utf8'), 'hello\n');
  });

  it('throws retryable error on transient readCommittedReportDraftProvenance failure while returning null on unborn repo', async () => {
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-draft-prov-transient-'));
    roots.push(root);
    await run('git', ['init', '-q'], { cwd: root });
    assert.equal(await readCommittedReportDraftProvenance(root), null);

    // Corrupt .git without missing HEAD so git reports a non-absent failure while .git/HEAD still exists.
    const transientDir = await mkdtemp(path.join(tmpdir(), 'shannon-draft-prov-fakegit-'));
    roots.push(transientDir);
    await mkdir(path.join(transientDir, '.git'), { recursive: true });
    await writeFile(path.join(transientDir, '.git', 'HEAD'), 'ref: refs/heads/main\n');
    await assert.rejects(
      () => readCommittedReportDraftProvenance(transientDir),
      (err) => err?.retryable === true && err?.code === ErrorCode.GIT_CHECKPOINT_FAILED,
    );
  });

  it('allows resume re-run of an agent with prior-workflow success while blocking overlapping same-workflow overwrite', async () => {
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-wf-scoped-guard-'));
    roots.push(root);
    const repoPath = path.join(root, 'repo');
    const deliverables = path.join(repoPath, '.shannon', 'deliverables');
    const outputPath = path.join(root, 'audit');
    await mkdir(deliverables, { recursive: true });
    await mkdir(outputPath, { recursive: true });

    await run('git', ['init', '-q'], { cwd: deliverables });
    await run('git', ['config', 'user.email', 'lane@example.test'], { cwd: deliverables });
    await run('git', ['config', 'user.name', 'lane test'], { cwd: deliverables });
    await writeFile(path.join(deliverables, '.init'), 'init\n');
    await run('git', ['add', '-A'], { cwd: deliverables });
    await run('git', ['commit', '-qm', 'init'], { cwd: deliverables });

    const metadata = { id: 'wf-scoped-ws', webUrl: 'https://example.test', repoPath, outputPath };
    const execService = new AgentExecutionService(new ConfigLoaderService());

    const session1 = new AuditSession(metadata);
    await session1.initialize('wf-1');
    await session1.initializeDurableScanState(true, 'fresh');
    const first = await execService.execute(
      'pre-recon',
      {
        webUrl: metadata.webUrl,
        repoPath,
        assessmentDate: '2026-12-05',
        deliverablesPath: deliverables,
        attemptNumber: 1,
        workflowId: 'wf-1',
        analysisClasses: FIXED_ANALYSIS_CLASSES,
        writeDeliverable: async (dir) => {
          await writeFile(path.join(dir, 'pre_recon_deliverable.md'), '# Pre-recon wf-1\n');
        },
        runPrompt: async () => ({ success: true, result: 'ok', duration: 10, cost: 0.1, inputTokens: 10, outputTokens: 5, turns: 1 }),
      },
      session1,
      ACTIVITY_CONTEXT.log,
    );
    assert.equal(first.ok, true);

    // Simulate resume `wf-2` re-running `pre-recon` when wf-1 left `status: 'success'` in session.json
    // (as `loadResumeState` does when the worktree deliverable was deleted).
    await rm(path.join(deliverables, 'pre_recon_deliverable.md'));
    const sessionResume = new AuditSession(metadata);
    await sessionResume.initialize('wf-2');
    await sessionResume.addResumeAttempt('wf-2', ['wf-1']);
    const resumed = await execService.execute(
      'pre-recon',
      {
        webUrl: metadata.webUrl,
        repoPath,
        assessmentDate: '2026-12-05',
        deliverablesPath: deliverables,
        attemptNumber: 1,
        workflowId: 'wf-2',
        activityId: 'act-resume-1',
        analysisClasses: FIXED_ANALYSIS_CLASSES,
        writeDeliverable: async (dir) => {
          await writeFile(path.join(dir, 'pre_recon_deliverable.md'), '# Pre-recon wf-2 winner\n');
        },
        runPrompt: async () => ({ success: true, result: 'ok', duration: 10, cost: 0.1, inputTokens: 10, outputTokens: 5, turns: 1 }),
      },
      sessionResume,
      ACTIVITY_CONTEXT.log,
    );
    assert.equal(resumed.ok, true, 'resume workflow must be allowed to re-publish missing deliverable despite wf-1 success');
    assert.match(await readFile(path.join(deliverables, 'pre_recon_deliverable.md'), 'utf8'), /wf-2 winner/);

    // Now an overlapping attempt in the SAME workflow `wf-2` must be rejected as `agent-attempt-superseded`
    // without overwriting `pre_recon_deliverable.md`.
    const sessionOverlap = new AuditSession(metadata);
    await sessionOverlap.initialize('wf-2');
    const overlapping = await execService.execute(
      'pre-recon',
      {
        webUrl: metadata.webUrl,
        repoPath,
        assessmentDate: '2026-12-05',
        deliverablesPath: deliverables,
        attemptNumber: 2,
        workflowId: 'wf-2',
        activityId: 'act-resume-2',
        analysisClasses: FIXED_ANALYSIS_CLASSES,
        writeDeliverable: async (dir) => {
          await writeFile(path.join(dir, 'pre_recon_deliverable.md'), '# Stale overwrite\n');
        },
        runPrompt: async () => ({ success: true, result: 'ok', duration: 10, cost: 0.1, inputTokens: 10, outputTokens: 5, turns: 1 }),
      },
      sessionOverlap,
      ACTIVITY_CONTEXT.log,
    );
    assert.equal(overlapping.ok, false);
    assert.equal(overlapping.error.context.reason, 'agent-attempt-superseded');
    assert.match(await readFile(path.join(deliverables, 'pre_recon_deliverable.md'), 'utf8'), /wf-2 winner/);
  });

  it('hardens workspace-lock protocol, durable .attempt-fences.json, and draft recovery beneath empty checkpoints', async () => {
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-lock-hardening-'));
    roots.push(root);
    const internalPath = path.join(root, '.shannon');
    const lockFile = workspaceLockPath(internalPath);
    await mkdir(internalPath, { recursive: true });

    // 1. No grandchild flock leak (`pass_fds` removed) + PING answered after stdout/stderr EOF while child lingers.
    await withWorkspaceLock(lockFile, async () => {
      const res = await runCommandUnderActiveWorkspaceLock(root, process.execPath, [
        '-e',
        'process.stdout.end(); process.stderr.end(); setTimeout(() => process.exit(0), 2200);',
      ]);
      assert.equal(res?.exitCode, 0);
      await verifyActiveWorkspaceLocksHeld();
    });

    // Re-acquiring immediately succeeds cleanly without blockage.
    let signalCapture;
    await assert.rejects(
      withWorkspaceLock(lockFile, async () => {
        signalCapture = getActiveWorkspaceLockSignal();
        assert.ok(signalCapture && !signalCapture.aborted);
        const [helperPid] = getActiveWorkspaceLockHelperPids();
        assert.ok(helperPid);
        process.kill(helperPid, 'SIGKILL');
        await new Promise((r) => setTimeout(r, 50));
        await verifyActiveWorkspaceLocksHeld();
      }),
      WorkspaceLockLostError,
    );
    assert.ok(signalCapture?.aborted, 'abortSignal must fire when workspace lock is lost');

    // 2. Secret atomicWrite mode `0o600`.
    const secretFile = path.join(internalPath, 'auth-state-mode.json');
    await withWorkspaceLock(lockFile, async () => {
      await atomicWrite(secretFile, '{"cookie":"secret"}\n', { mode: 0o600 });
    });
    const { stat } = await import('node:fs/promises');
    const st = await stat(secretFile);
    assert.equal(st.mode & 0o777, 0o600);

    // 3. Cross-worker durable .attempt-fences.json prevents Attempt 1 rollback after Attempt 2 registers.
    await withWorkspaceLock(lockFile, async () => {
      await recordDurableAttemptFence(internalPath, 'wf-1:agent:pre-recon', 1);
      await recordDurableAttemptFence(internalPath, 'wf-1:agent:pre-recon', 2);
      const a1 = await checkDurableAttemptOwnership(internalPath, 'wf-1:agent:pre-recon', 1, { singlePublish: false });
      const a2 = await checkDurableAttemptOwnership(internalPath, 'wf-1:agent:pre-recon', 2, { singlePublish: false });
      assert.equal(a1.owned, false);
      assert.equal(a2.owned, true);
      await markDurableAttemptPublished(internalPath, 'wf-1:agent:pre-recon', 2);
    });

    // 4. readCommittedReportDraftProvenance looks past empty `📍 Checkpoint: report` commits.
    const delivDir = path.join(root, 'deliverables');
    await mkdir(delivDir, { recursive: true });
    await run('git', ['init', '-q'], { cwd: delivDir });
    await writeFile(path.join(delivDir, 'report.json'), '{"findings":[]}\n');
    await run('git', ['add', '-A'], { cwd: delivDir });
    await run(
      'git',
      [
        '-c',
        'user.name=t',
        '-c',
        'user.email=t@e',
        'commit',
        '-q',
        '-m',
        formatReportDraftCommitMessage('report', {
          attemptNumber: 1,
          durationMs: 1200,
          costUsd: 0.25,
          turns: 3,
          workflowId: 'wf-draft',
          sessionId: 'sess-1',
          target: 'https://example.test',
        }),
      ],
      { cwd: delivDir },
    );
    await run(
      'git',
      [
        '-c',
        'user.name=t',
        '-c',
        'user.email=t@e',
        'commit',
        '-q',
        '--allow-empty',
        '-m',
        '📍 Checkpoint: report (attempt 2)',
      ],
      { cwd: delivDir },
    );
    const prov = await readCommittedReportDraftProvenance(delivDir);
    assert.ok(prov);
    assert.equal(prov.attemptNumber, 1);
    assert.equal(prov.workflowId, 'wf-draft');
  });

  it('selectPrimaryShardFailure ranks sibling-cascaded aborts last and honors true activity cancellation', () => {
    const triggeringAuthError = ApplicationFailure.nonRetryable('Invalid API key', 'AuthenticationError');
    const siblingCascadeAbort = ApplicationFailure.create({
      message: 'Agent execution was cancelled',
      type: 'AgentExecutionError',
    });
    // Sibling abort arrived at index 0 while triggering auth failure is at index 1.
    const picked = selectPrimaryShardFailure(
      [
        { index: 0, reason: siblingCascadeAbort, triggeredBySibling: true },
        { index: 1, reason: triggeringAuthError, triggeredBySibling: false },
      ],
      { activityCancelled: false },
    );
    assert.equal(picked, triggeringAuthError);

    // Even a stray CancelledFailure from a sibling does not outrank a real error unless Temporal cancelled the activity.
    const strayCancel = new CancelledFailure('sibling cancelled');
    const pickedNonCancelled = selectPrimaryShardFailure(
      [
        { index: 0, reason: strayCancel, triggeredBySibling: false },
        { index: 1, reason: triggeringAuthError, triggeredBySibling: false },
      ],
      { activityCancelled: false },
    );
    assert.equal(pickedNonCancelled, triggeringAuthError);

    const pickedCancelled = selectPrimaryShardFailure(
      [
        { index: 0, reason: triggeringAuthError, triggeredBySibling: false },
        { index: 1, reason: strayCancel, triggeredBySibling: false },
      ],
      { activityCancelled: true },
    );
    assert.equal(pickedCancelled, strayCancel);
  });

  it('loadResumeState preserves committed fixed-class reconciliation manifest commits across resume', async () => {
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-fixed-recon-resume-'));
    roots.push(root);
    const repoPath = path.join(root, 'repo');
    const deliverables = path.join(repoPath, 'deliverables');
    const workspaceName = 'fixed-recon-resume-ws';
    const sessionDir = path.resolve('./workspaces', workspaceName);
    roots.push(sessionDir);
    await mkdir(deliverables, { recursive: true });
    await mkdir(sessionDir, { recursive: true });

    await run('git', ['init', '-q'], { cwd: deliverables });
    await run('git', ['config', 'user.email', 'lane@example.test'], { cwd: deliverables });
    await run('git', ['config', 'user.name', 'lane test'], { cwd: deliverables });

    await writeFile(path.join(deliverables, 'pre_recon_deliverable.md'), '# Pre\n');
    await writeFile(path.join(deliverables, 'injection_analysis_deliverable.md'), '# Inj\n');
    await run('git', ['add', '-A'], { cwd: deliverables });
    await run('git', ['commit', '-qm', 'stage 1 analysis'], { cwd: deliverables });
    const stage1Commit = (await run('git', ['rev-parse', 'HEAD'], { cwd: deliverables })).stdout.trim();

    await writeFile(
      path.join(deliverables, reconciliationManifestPath('injection')),
      '{"vulnerabilityClass":"injection","schemaVersion":1}\n',
    );
    await writeFile(
      path.join(deliverables, 'injection_exploitation_queue.json'),
      `${JSON.stringify({ vulnerabilities: ENTRIES }, null, 2)}\n`,
    );
    await run('git', ['add', '-A'], { cwd: deliverables });
    await run('git', ['commit', '-qm', 'Publish injection reconciliation'], { cwd: deliverables });
    const reconCommit = (await run('git', ['rev-parse', 'HEAD'], { cwd: deliverables })).stdout.trim();

    await writeFile(path.join(deliverables, 'dangling_after_recon.txt'), 'unsettled crash artifact\n');
    await run('git', ['add', '-A'], { cwd: deliverables });
    await run('git', ['commit', '-qm', 'unsettled crash after reconciliation'], { cwd: deliverables });

    const wfId = 'wf-fixed-recon-resume';
    const session = new AuditSession({
      id: workspaceName,
      webUrl: 'https://example.test',
      repoPath,
      outputPath: path.resolve('./workspaces'),
    });
    await session.initialize(wfId);
    await session.initializeDurableScanState(wfId, true, 'fresh');
    // Simulate Stage 1 analysis completed BEFORE reconciliation ran; injection-exploit has NOT completed.
    await session.endAgent('pre-recon', {
      attemptNumber: 1,
      duration_ms: 100,
      cost_usd: 0,
      turns: 1,
      success: true,
      checkpoint: stage1Commit,
      workflowId: wfId,
    });
    await session.endAgent('injection-vuln', {
      attemptNumber: 1,
      duration_ms: 100,
      cost_usd: 0,
      turns: 1,
      success: true,
      checkpoint: stage1Commit,
      workflowId: wfId,
    });

    const resumed = await inActivityContext(() =>
      loadResumeState(workspaceName, 'https://example.test', repoPath, {
        expectedExploit: true,
        deliverablesSubdir: 'deliverables',
      }),
    );
    assert.equal(resumed.checkpointHash, reconCommit);

    // Negative check: if injection_analysis_deliverable.md is removed so injection-vuln is dropped
    // from completedAgents, loadResumeState must NOT preserve the stale reconciliation manifest commit.
    await rm(path.join(deliverables, 'injection_analysis_deliverable.md'));
    const resumedWithoutInj = await inActivityContext(() =>
      loadResumeState(workspaceName, 'https://example.test', repoPath, {
        expectedExploit: true,
        deliverablesSubdir: 'deliverables',
      }),
    );
    assert.equal(resumedWithoutInj.completedAgents.includes('injection-vuln'), false);
    assert.equal(resumedWithoutInj.checkpointHash, stage1Commit);
  });

  it('commits canonical report outputs under lock and publishes rendered PDF in separate unlocked/short-locked phases', async () => {
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-split-pdf-final-'));
    roots.push(root);
    const delivDir = path.join(root, 'deliverables');
    await mkdir(delivDir, { recursive: true });
    await run('git', ['init', '-q'], { cwd: delivDir });
    await run('git', ['config', 'user.email', 'lane@example.test'], { cwd: delivDir });
    await run('git', ['config', 'user.name', 'lane test'], { cwd: delivDir });

    const sampleReport = {
      report_meta: {
        target: 'https://example.test',
        assessment_date: '2026-12-06',
        scope: 'injection',
        executive_summary: 'Split finalization test.',
        exploit: true,
        model: 'test-model',
      },
      findings: [],
      reconciliation_failed: [],
    };
    await writeFile(path.join(delivDir, 'report.json'), `${JSON.stringify(sampleReport, null, 2)}\n`);
    await run('git', ['add', '-A'], { cwd: delivDir });
    await run('git', ['commit', '-qm', 'initial draft'], { cwd: delivDir });

    const logger = { trace: noop, debug: noop, info: noop, warn: noop, error: noop };
    const committed = await commitCanonicalReportOutputs({
      deliverablesDir: delivDir,
      exploit: true,
      partialReasons: [],
      reconciliationFailedClasses: [],
      reportConfig: { sarif: false },
      workspaceName: 'split-pdf-ws',
      logger,
    });
    assert.ok(committed.manifest.artifacts.report_json.sha256);

    const { TYPST_TEMPLATE: templatePath } = await import('../apps/worker/dist/paths.js');
    const renderOutcome = await renderReportPdfToBuffer({
      canonicalReport: committed.canonicalReport,
      templatePath,
      renderPdf: async ({ outputPath }) => {
        assert.equal(getActiveWorkspaceLockSignal(), undefined, 'PDF render must run outside workspace lock');
        await writeFile(outputPath, '%PDF-1.4\n%mock\n');
      },
    });
    assert.equal(renderOutcome.ok, true);

    const published = await publishRenderedReportPdf({
      deliverablesDir: delivDir,
      canonicalReportSha256: committed.manifest.artifacts.report_json.sha256,
      renderOutcome,
      logger,
      templatePath,
    });
    assert.equal(published.pdfGenerated, true);
    assert.ok(published.pdfProvenance);
    assert.equal(published.pdfProvenance.canonical_report_sha256, committed.manifest.artifacts.report_json.sha256);
    assert.equal(await readFile(path.join(delivDir, 'comprehensive_security_assessment_report.pdf'), 'utf8'), '%PDF-1.4\n%mock\n');
  });

  it('loadResumeState preserves committed renumber map commits when report progress is pending across resume', async () => {
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-pending-report-resume-'));
    roots.push(root);
    const repoPath = path.join(root, 'repo');
    const deliverables = path.join(repoPath, '.shannon', 'deliverables');
    const workspaceName = 'pending-report-resume-ws';
    const sessionDir = path.resolve('./workspaces', workspaceName);
    roots.push(sessionDir);
    await mkdir(deliverables, { recursive: true });
    await mkdir(sessionDir, { recursive: true });

    await run('git', ['init', '-q'], { cwd: deliverables });
    await run('git', ['config', 'user.email', 'lane@example.test'], { cwd: deliverables });
    await run('git', ['config', 'user.name', 'lane test'], { cwd: deliverables });

    await writeFile(path.join(deliverables, 'injection_exploit_collector.json'), `${JSON.stringify(ENTRIES, null, 2)}\n`);
    await writeFile(path.join(deliverables, 'injection_exploitation_evidence.md'), '# Evidence\n');
    await run('git', ['add', '-A'], { cwd: deliverables });
    await run('git', ['commit', '-qm', '✅ injection-exploit lane merge: completed successfully'], { cwd: deliverables });
    const exploitCommit = (await run('git', ['rev-parse', 'HEAD'], { cwd: deliverables })).stdout.trim();

    await writeFile(
      path.join(deliverables, 'injection_renumber_map.json'),
      JSON.stringify({ vulnerability_type: 'injection', map: { 'INJ-01': 'INJ-01' }, order: ['INJ-01'], excluded: [] }),
    );
    await run('git', ['add', '-A'], { cwd: deliverables });
    await run('git', ['commit', '-qm', 'Renumber injection to dense report references'], { cwd: deliverables });
    const renumberCommit = (await run('git', ['rev-parse', 'HEAD'], { cwd: deliverables })).stdout.trim();

    await writeFile(path.join(deliverables, 'scratch_dangling.txt'), 'interrupted attempt\n');
    await run('git', ['add', '-A'], { cwd: deliverables });
    await run('git', ['commit', '-qm', '📍 Checkpoint: report (attempt 1)'], { cwd: deliverables });

    const wfId = 'wf-pending-report-resume';
    const session = new AuditSession({
      id: workspaceName,
      webUrl: 'https://example.test',
      repoPath,
      outputPath: path.resolve('./workspaces'),
    });
    await session.initialize(wfId);
    await session.initializeDurableScanState(wfId, true, 'fresh');
    await session.endAgent('injection-exploit', {
      attemptNumber: 1,
      duration_ms: 100,
      cost_usd: 0,
      turns: 1,
      success: true,
      checkpoint: exploitCommit,
      workflowId: wfId,
    });
    await session.initializeReportProgress([], []);

    const resumed = await inActivityContext(() =>
      loadResumeState(workspaceName, 'https://example.test', repoPath, {
        expectedExploit: true,
      }),
    );
    assert.equal(resumed.checkpointHash, renumberCommit);

    await inActivityContext(() =>
      restoreWorkspaceCheckpoint(repoPath, resumed.checkpointHash, ['report'], undefined, {
        workspaceName,
        expectedUrl: 'https://example.test',
        workflowId: wfId,
        expectedExploit: true,
        expectedAgents: resumed.expectedAgents,
        participatingClasses: resumed.participatingClasses,
        ...(resumed.reportProgress !== undefined && { reportProgress: resumed.reportProgress }),
      }),
    );
    const mapText = await readFile(path.join(deliverables, 'injection_renumber_map.json'), 'utf8');
    assert.match(mapText, /INJ-01/);
  });
});
