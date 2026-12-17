// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * Non-destructive Git Worktree branch management, stage artifact inspection, and risk-queue
 * assembly for Shannon Studio & targeted subset resumption.
 *
 * Layout inside `<workspaceDir>`:
 *   - `main`: maps to `<workspaceDir>/.shannon/deliverables` (protected; read-only via Studio UI)
 *   - forked branches: stored under `<workspaceDir>/.shannon/branches/<branchId>/`
 *     - `deliverables/` (git worktree checked out at `baseCommit` on `shannon-branch-<branchId>`)
 *     - `branch.json` (`BranchRecord`)
 *     - `runs/` (`<runId>.prompt-snapshot.json`, etc.)
 *   - `<workspaceDir>/.shannon/branches/index.json`
 */

import { execFile } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import fs from 'node:fs';
import { cp, mkdir, open, readdir, readFile, realpath, rename, rm, stat } from 'node:fs/promises';
import path from 'node:path';
import { promisify } from 'node:util';
import type {
  BranchRecord,
  FixtureSourceSummary,
  PipelineLayer,
  PromptRunSnapshot,
  RiskClass,
  RiskQueueManifest,
  StageArtifactNode,
  WorkspaceSummary,
} from '@shannon/contracts';
import { ALL_RISK_CLASSES } from '@shannon/contracts';
import { buildRiskQueueManifest } from '../layers/l2-queue/index.js';
import {
  FINAL_REPORT_MD_FILENAME,
  FINAL_REPORT_PDF_FILENAME,
  INTERNAL_DIR,
  resolveSessionJsonPath,
  SARIF_FILENAME,
} from '../paths.js';

const execFileAsync = promisify(execFile);

const SAFE_BRANCH_ID_RE = /^[a-z0-9][a-z0-9._-]{0,47}$/;
const MAX_ARTIFACT_READ_BYTES = 2 * 1024 * 1024; // 2 MiB safety cap for UI preview

export interface ForkBranchOptions {
  readonly branchId: string;
  readonly fromStage?: PipelineLayer;
  readonly fromCommit?: string;
  readonly parentBranchId?: string;
  readonly notes?: string;
}

export interface BranchRiskStatus {
  readonly status: string;
  readonly severity?: string;
  readonly title?: string;
}

export interface ReadBranchArtifactResult {
  readonly path: string;
  readonly content: string;
  readonly sizeBytes: number;
  readonly truncated: boolean;
}

function assertValidBranchId(branchId: string): void {
  if (branchId === 'main' || !SAFE_BRANCH_ID_RE.test(branchId) || branchId.includes('..')) {
    throw new RangeError(
      `Invalid branchId "${branchId}": must match ${SAFE_BRANCH_ID_RE.source} and not be "main" or contain ".."`,
    );
  }
}

function branchesRootDir(workspaceDir: string): string {
  return path.join(workspaceDir, INTERNAL_DIR, 'branches');
}

function branchDirPath(workspaceDir: string, branchId: string): string {
  assertValidBranchId(branchId);
  return path.join(branchesRootDir(workspaceDir), branchId);
}

function branchIndexPath(workspaceDir: string): string {
  return path.join(branchesRootDir(workspaceDir), 'index.json');
}

function gitBranchRefName(branchId: string): string {
  return `shannon-branch-${branchId}`;
}

async function gitExec(cwd: string, args: readonly string[]): Promise<string> {
  const { stdout } = await execFileAsync('git', [...args], {
    cwd,
    maxBuffer: 4 * 1024 * 1024,
  });
  return stdout.trim();
}

async function tryGitHead(deliverablesDir: string): Promise<string | undefined> {
  if (!fs.existsSync(path.join(deliverablesDir, '.git'))) return undefined;
  try {
    return await gitExec(deliverablesDir, ['rev-parse', '--short=12', 'HEAD']);
  } catch {
    return undefined;
  }
}

async function atomicWriteJson(filePath: string, value: unknown): Promise<void> {
  await mkdir(path.dirname(filePath), { recursive: true });
  const tempPath = path.join(path.dirname(filePath), `.${path.basename(filePath)}.${process.pid}.${randomUUID()}.tmp`);
  let handle: Awaited<ReturnType<typeof open>> | undefined;
  try {
    handle = await open(tempPath, 'wx', 0o644);
    await handle.writeFile(`${JSON.stringify(value, null, 2)}\n`, 'utf8');
    await handle.sync();
    await handle.close();
    handle = undefined;
    await rename(tempPath, filePath);
  } catch (error) {
    await handle?.close().catch(() => undefined);
    await rm(tempPath, { force: true }).catch(() => undefined);
    throw error;
  }
}

function readJsonSafe(filePath: string): unknown {
  try {
    return JSON.parse(fs.readFileSync(filePath, 'utf8'));
  } catch {
    return undefined;
  }
}

function readStoredBranches(workspaceDir: string): BranchRecord[] {
  const idx = readJsonSafe(branchIndexPath(workspaceDir));
  if (idx && typeof idx === 'object' && Array.isArray((idx as { branches?: unknown }).branches)) {
    return ((idx as { branches: unknown[] }).branches.filter(
      (b): b is BranchRecord => Boolean(b && typeof b === 'object' && typeof (b as BranchRecord).branch_id === 'string'),
    ));
  }
  const root = branchesRootDir(workspaceDir);
  if (!fs.existsSync(root)) return [];
  const entries = fs.readdirSync(root, { withFileTypes: true });
  const out: BranchRecord[] = [];
  for (const entry of entries) {
    if (!entry.isDirectory()) continue;
    const meta = readJsonSafe(path.join(root, entry.name, 'branch.json'));
    if (meta && typeof meta === 'object' && typeof (meta as BranchRecord).branch_id === 'string') {
      out.push(meta as BranchRecord);
    }
  }
  return out;
}

/** Enumerate workspaces under `workspacesDir`, newest-first. Read-only. */
export async function listStudioWorkspaces(workspacesDir: string): Promise<WorkspaceSummary[]> {
  if (!fs.existsSync(workspacesDir)) return [];
  const entries = await readdir(workspacesDir, { withFileTypes: true });
  const summaries: Array<WorkspaceSummary & { _sortMs: number }> = [];

  for (const entry of entries) {
    if (!entry.isDirectory() || entry.name.startsWith('.')) continue;
    const wsDir = path.join(workspacesDir, entry.name);
    const sessionPath = resolveSessionJsonPath(wsDir);
    const parsed = readJsonSafe(sessionPath) as
      | {
          readonly session?: {
            readonly webUrl?: string;
            readonly status?: string;
            readonly createdAt?: string;
          };
        }
      | undefined;

    const mainDeliv = path.join(wsDir, INTERNAL_DIR, 'deliverables');
    const legacyDeliv = path.join(wsDir, 'deliverables');
    const delivDir = fs.existsSync(mainDeliv) ? mainDeliv : fs.existsSync(legacyDeliv) ? legacyDeliv : mainDeliv;
    const latestCommit = await tryGitHead(delivDir);
    const branchCount = 1 + readStoredBranches(wsDir).length;
    const createdAt = parsed?.session?.createdAt;
    let sortMs = createdAt ? Date.parse(createdAt) : NaN;
    if (Number.isNaN(sortMs)) {
      try {
        sortMs = (await stat(wsDir)).mtimeMs;
      } catch {
        sortMs = 0;
      }
    }

    summaries.push({
      workspace: entry.name,
      path: wsDir,
      ...(typeof parsed?.session?.webUrl === 'string' && { web_url: parsed.session.webUrl }),
      ...(typeof parsed?.session?.status === 'string' && { status: parsed.session.status }),
      ...(typeof createdAt === 'string' && { created_at: createdAt }),
      branch_count: branchCount,
      ...(latestCommit !== undefined && { latest_commit: latestCommit }),
      ...(!fs.existsSync(path.join(wsDir, INTERNAL_DIR)) && { readonly_legacy: true }),
      _sortMs: sortMs,
    });
  }

  summaries.sort((a, b) => b._sortMs - a._sortMs || a.workspace.localeCompare(b.workspace));
  return summaries.map(({ _sortMs: _omit, ...rest }) => rest);
}

/** Resolve the deliverables directory for `main` or a forked branch. */
export function resolveBranchDeliverablesDir(workspaceDir: string, branchId: string = 'main'): string {
  if (branchId === 'main') {
    const current = path.join(workspaceDir, INTERNAL_DIR, 'deliverables');
    if (fs.existsSync(current)) return current;
    const legacy = path.join(workspaceDir, 'deliverables');
    if (fs.existsSync(legacy)) return legacy;
    return current;
  }
  assertValidBranchId(branchId);
  const deliv = path.join(branchDirPath(workspaceDir, branchId), 'deliverables');
  if (!fs.existsSync(deliv)) {
    throw new Error(`Unknown studio branch "${branchId}" in workspace ${workspaceDir}`);
  }
  return deliv;
}

/** List `main` plus every forked debug branch in `workspaceDir`. Read-only. */
export async function listBranches(workspaceDir: string): Promise<BranchRecord[]> {
  const mainDeliv = resolveBranchDeliverablesDir(workspaceDir, 'main');
  const mainCommit = (await tryGitHead(mainDeliv)) ?? 'uncommitted';
  const session = readJsonSafe(resolveSessionJsonPath(workspaceDir)) as
    | { readonly session?: { readonly createdAt?: string; readonly status?: string } }
    | undefined;

  const mainBranch: BranchRecord = {
    branch_id: 'main',
    workspace: path.basename(workspaceDir),
    worktree_path: mainDeliv,
    git_ref: 'HEAD',
    base_commit: mainCommit,
    head_commit: mainCommit,
    created_at: session?.session?.createdAt ?? new Date(0).toISOString(),
    is_main: true,
    notes: 'Primary workspace deliverables (protected)',
  };

  const forks = readStoredBranches(workspaceDir);
  const refreshedForks: BranchRecord[] = await Promise.all(
    forks.map(async (fork) => {
      const headCommit = (await tryGitHead(fork.worktree_path)) ?? fork.head_commit;
      return { ...fork, head_commit: headCommit };
    }),
  );

  refreshedForks.sort((a, b) => b.created_at.localeCompare(a.created_at) || a.branch_id.localeCompare(b.branch_id));
  return [mainBranch, ...refreshedForks];
}

/**
 * Create a non-destructive isolated debug branch clone from `main` (or an explicit commit hash),
 * leaving `main` deliverables and history untouched. Uses an independent local git clone rather
 * than a linked worktree so Docker container mounts always see a self-contained `.git/`.
 */
export async function forkBranch(workspaceDir: string, options: ForkBranchOptions): Promise<BranchRecord> {
  assertValidBranchId(options.branchId);
  const bDir = branchDirPath(workspaceDir, options.branchId);
  if (fs.existsSync(bDir)) {
    throw new Error(`Branch "${options.branchId}" already exists in ${workspaceDir}`);
  }

  const parentDeliv = resolveBranchDeliverablesDir(workspaceDir, options.parentBranchId ?? 'main');
  const branchDeliv = path.join(bDir, 'deliverables');
  const runsDir = path.join(bDir, 'runs');
  const refName = gitBranchRefName(options.branchId);
  const hasGit = fs.existsSync(path.join(parentDeliv, '.git'));

  let baseCommit = 'snapshot';
  await mkdir(bDir, { recursive: true });
  try {
    if (hasGit) {
      const targetRev = options.fromCommit?.trim() || 'HEAD';
      baseCommit = await gitExec(parentDeliv, ['rev-parse', '--short=12', `${targetRev}^{commit}`]);
      await gitExec(bDir, ['clone', '--quiet', '--no-hardlinks', parentDeliv, branchDeliv]);
      await gitExec(branchDeliv, ['checkout', '-B', refName, baseCommit]);
      await gitExec(branchDeliv, ['config', 'user.email', 'studio@localhost']);
      await gitExec(branchDeliv, ['config', 'user.name', 'Shannon Studio']);
    } else if (fs.existsSync(parentDeliv)) {
      await cp(parentDeliv, branchDeliv, { recursive: true });
    } else {
      await mkdir(branchDeliv, { recursive: true });
    }
    await mkdir(runsDir, { recursive: true });
  } catch (error) {
    await rm(bDir, { recursive: true, force: true }).catch(() => undefined);
    throw error;
  }

  const headCommit = (await tryGitHead(branchDeliv)) ?? baseCommit;
  const record: BranchRecord = {
    branch_id: options.branchId,
    workspace: path.basename(workspaceDir),
    worktree_path: branchDeliv,
    git_ref: hasGit ? `refs/heads/${refName}` : 'copy',
    base_commit: baseCommit,
    head_commit: headCommit,
    parent_branch_id: options.parentBranchId ?? 'main',
    ...(options.fromStage !== undefined && { created_from_stage: options.fromStage }),
    created_at: new Date().toISOString(),
    is_main: false,
    ...(options.notes !== undefined && { notes: options.notes }),
  };

  await atomicWriteJson(path.join(bDir, 'branch.json'), record);
  const existing = readStoredBranches(workspaceDir).filter((b) => b.branch_id !== record.branch_id);
  await atomicWriteJson(branchIndexPath(workspaceDir), { schema_version: 1, branches: [...existing, record] });
  return record;
}

/** Promote an isolated Quick Run deliverables directory into a permanent workspace branch without touching `main`. */
export async function promoteDeliverablesToBranch(
  workspaceDir: string,
  options: ForkBranchOptions & { readonly sourceDeliverablesDir: string },
): Promise<BranchRecord> {
  assertValidBranchId(options.branchId);
  const bDir = branchDirPath(workspaceDir, options.branchId);
  if (fs.existsSync(bDir)) {
    throw new Error(`Branch "${options.branchId}" already exists in ${workspaceDir}`);
  }
  const srcDeliv = path.resolve(options.sourceDeliverablesDir);
  if (!fs.existsSync(srcDeliv)) {
    throw new Error(`Source deliverables directory does not exist: ${srcDeliv}`);
  }

  const branchDeliv = path.join(bDir, 'deliverables');
  const runsDir = path.join(bDir, 'runs');
  const refName = gitBranchRefName(options.branchId);
  await mkdir(bDir, { recursive: true });
  try {
    await cp(srcDeliv, branchDeliv, {
      recursive: true,
      filter: (src) => path.basename(src) !== '.git',
    });
    await mkdir(runsDir, { recursive: true });
    await gitExec(branchDeliv, ['init', '-q']);
    await gitExec(branchDeliv, ['config', 'user.email', 'studio@localhost']);
    await gitExec(branchDeliv, ['config', 'user.name', 'Shannon Studio']);
    await gitExec(branchDeliv, ['checkout', '-B', refName]);
    await gitExec(branchDeliv, ['add', '-A']);
    await gitExec(branchDeliv, ['commit', '--allow-empty', '-qm', `Promote quick run to branch ${options.branchId}`]);
  } catch (error) {
    await rm(bDir, { recursive: true, force: true }).catch(() => undefined);
    throw error;
  }

  const headCommit = (await tryGitHead(branchDeliv)) ?? 'promoted';
  const record: BranchRecord = {
    branch_id: options.branchId,
    workspace: path.basename(workspaceDir),
    worktree_path: branchDeliv,
    git_ref: `refs/heads/${refName}`,
    base_commit: headCommit,
    head_commit: headCommit,
    parent_branch_id: options.parentBranchId ?? 'main',
    ...(options.fromStage !== undefined && { created_from_stage: options.fromStage }),
    created_at: new Date().toISOString(),
    is_main: false,
    ...(options.notes !== undefined && { notes: options.notes }),
  };

  await atomicWriteJson(path.join(bDir, 'branch.json'), record);
  const existing = readStoredBranches(workspaceDir).filter((b) => b.branch_id !== record.branch_id);
  await atomicWriteJson(branchIndexPath(workspaceDir), { schema_version: 1, branches: [...existing, record] });
  return record;
}

/** Delete a forked branch and prune its git worktree/branch ref without touching `main`. */
export async function deleteBranch(workspaceDir: string, branchId: string): Promise<boolean> {
  if (branchId === 'main') {
    throw new RangeError('Cannot delete primary "main" workspace branch');
  }
  assertValidBranchId(branchId);
  const bDir = branchDirPath(workspaceDir, branchId);
  const existed = fs.existsSync(bDir);
  if (!existed) return false;

  const mainDeliv = resolveBranchDeliverablesDir(workspaceDir, 'main');
  const worktreeDeliv = path.join(bDir, 'deliverables');
  if (fs.existsSync(path.join(mainDeliv, '.git'))) {
    await gitExec(mainDeliv, ['worktree', 'remove', '--force', worktreeDeliv]).catch(() => undefined);
    await gitExec(mainDeliv, ['worktree', 'prune']).catch(() => undefined);
    await gitExec(mainDeliv, ['branch', '-D', gitBranchRefName(branchId)]).catch(() => undefined);
  }
  await rm(bDir, { recursive: true, force: true });

  const remaining = readStoredBranches(workspaceDir).filter((b) => b.branch_id !== branchId);
  await atomicWriteJson(branchIndexPath(workspaceDir), { schema_version: 1, branches: remaining });
  return true;
}

function listFilesUnder(dir: string, prefix: string): string[] {
  if (!fs.existsSync(dir)) return [];
  const out: string[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
    if (entry.name === '.git') continue;
    const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
    if (entry.isDirectory()) out.push(...listFilesUnder(path.join(dir, entry.name), rel));
    else if (entry.isFile()) out.push(rel);
  }
  return out;
}

/** Parameterized stage artifact inspection usable by both branches and Quick Runs. Read-only. */
export async function listStageArtifactsFromDirs(options: {
  readonly delivDir: string;
  readonly capellaDir?: string;
  readonly workspaceRootDir?: string;
}): Promise<StageArtifactNode[]> {
  const { delivDir, capellaDir, workspaceRootDir } = options;
  const headCommit = await tryGitHead(delivDir);
  const delivFiles = listFilesUnder(delivDir, 'deliverables');
  const capellaFiles = capellaDir
    ? listFilesUnder(capellaDir, '.shannon/capella').filter(
        (f) => f.endsWith('capella.sarif') || f.endsWith('run.json') || /stages\/[^/]+\.json$/.test(f),
      )
    : [];
  const rootFiles = workspaceRootDir
    ? [FINAL_REPORT_MD_FILENAME, FINAL_REPORT_PDF_FILENAME, SARIF_FILENAME].filter((f) =>
        fs.existsSync(path.join(workspaceRootDir, f)),
      )
    : [];

  const l0Files = delivFiles.filter(
    (f) => f.endsWith('pre_recon_deliverable.md') || f.endsWith('recon_deliverable.md') || f.startsWith('deliverables/schemas/'),
  );
  const l1Files = [
    ...delivFiles.filter((f) => f.endsWith('_analysis_deliverable.md') || f.includes('sast_provenance_')),
    ...capellaFiles,
  ];
  const l2Files = delivFiles.filter(
    (f) => f.endsWith('_exploitation_queue.json') || f.endsWith('_reconciliation_manifest.json') || f.endsWith('risk_queue_manifest.json'),
  );
  const l3Files = delivFiles.filter(
    (f) =>
      f.endsWith('_exploit_collector.json') ||
      f.endsWith('_exploitation_evidence.md') ||
      f.endsWith('_exploit_receipt.json'),
  );
  const l4Files = [
    ...delivFiles.filter(
      (f) =>
        f.endsWith('report.json') ||
        f.endsWith('report_finalization_manifest.json') ||
        f.endsWith('comprehensive_security_assessment_report.md'),
    ),
    ...rootFiles,
  ];

  const statusFor = (files: string[], completeCheck: () => boolean): StageArtifactNode['status'] => {
    if (files.length === 0) return 'pending';
    return completeCheck() ? 'completed' : 'partial';
  };

  return [
    {
      stage: 'L0',
      status: statusFor(l0Files, () => l0Files.some((f) => f.endsWith('recon_deliverable.md'))),
      ...(headCommit !== undefined && { commit: headCommit }),
      files: l0Files,
    },
    {
      stage: 'L1',
      status: statusFor(
        l1Files,
        () => l1Files.some((f) => f.endsWith('_analysis_deliverable.md')) || capellaFiles.some((f) => f.endsWith('capella.sarif')),
      ),
      ...(headCommit !== undefined && { commit: headCommit }),
      files: l1Files,
    },
    {
      stage: 'L2',
      status: statusFor(l2Files, () => l2Files.some((f) => f.endsWith('_exploitation_queue.json'))),
      ...(headCommit !== undefined && { commit: headCommit }),
      files: l2Files,
    },
    {
      stage: 'L3',
      status: statusFor(l3Files, () => l3Files.some((f) => f.endsWith('_exploit_collector.json'))),
      ...(headCommit !== undefined && { commit: headCommit }),
      files: l3Files,
    },
    {
      stage: 'L4',
      status: statusFor(l4Files, () => l4Files.some((f) => f.endsWith('report.json') || f === FINAL_REPORT_MD_FILENAME)),
      ...(headCommit !== undefined && { commit: headCommit }),
      files: l4Files,
    },
  ];
}

/** Summarize L0..L4 stage statuses and viewable relative artifact paths for a workspace branch. Read-only. */
export async function listStageArtifacts(
  workspaceDir: string,
  branchId: string = 'main',
): Promise<StageArtifactNode[]> {
  const delivDir = resolveBranchDeliverablesDir(workspaceDir, branchId);
  const capellaDir = path.join(workspaceDir, INTERNAL_DIR, 'capella');
  return listStageArtifactsFromDirs({
    delivDir,
    capellaDir,
    workspaceRootDir: workspaceDir,
  });
}

function isContained(rootReal: string, targetReal: string): boolean {
  const rel = path.relative(rootReal, targetReal);
  return rel !== '' && !rel.startsWith('..') && !path.isAbsolute(rel);
}

/** Safely read an inspectable artifact across explicit deliverables/internal roots. */
export async function readInspectableArtifact(options: {
  readonly delivDir: string;
  readonly internalDir?: string;
  readonly workspaceRootDir?: string;
  readonly relativePath: string;
}): Promise<ReadBranchArtifactResult> {
  const { delivDir, internalDir, workspaceRootDir, relativePath } = options;
  if (!relativePath || path.isAbsolute(relativePath) || relativePath.includes('\0')) {
    throw new RangeError(`Invalid artifact path: ${relativePath}`);
  }
  const normalized = path.posix.normalize(relativePath.replace(/\\/g, '/'));
  if (normalized.startsWith('..') || normalized === '.') {
    throw new RangeError(`Artifact path traversal rejected: ${relativePath}`);
  }

  let targetRoot: string;
  let relInsideRoot: string;

  if (normalized.startsWith('deliverables/')) {
    targetRoot = delivDir;
    relInsideRoot = normalized.slice('deliverables/'.length);
  } else if (internalDir && normalized.startsWith('.shannon/capella/')) {
    targetRoot = path.join(internalDir, 'capella');
    relInsideRoot = normalized.slice('.shannon/capella/'.length);
  } else if (internalDir && normalized.startsWith('.shannon/agents/')) {
    targetRoot = path.join(internalDir, 'agents');
    relInsideRoot = normalized.slice('.shannon/agents/'.length);
  } else if (internalDir && normalized === '.shannon/workflow.log') {
    targetRoot = internalDir;
    relInsideRoot = 'workflow.log';
  } else if (
    workspaceRootDir &&
    (normalized === FINAL_REPORT_MD_FILENAME ||
      normalized === SARIF_FILENAME ||
      normalized === FINAL_REPORT_PDF_FILENAME)
  ) {
    targetRoot = workspaceRootDir;
    relInsideRoot = normalized;
  } else {
    throw new RangeError(`Artifact path outside inspectable branch roots: ${relativePath}`);
  }

  const candidate = path.resolve(targetRoot, relInsideRoot);
  const rootReal = await realpath(targetRoot);
  const candidateReal = await realpath(candidate);
  if (!isContained(rootReal, candidateReal)) {
    throw new RangeError(`Resolved artifact escapes branch containment root: ${relativePath}`);
  }

  const st = await stat(candidateReal);
  if (!st.isFile()) {
    throw new Error(`Artifact is not a regular file: ${relativePath}`);
  }

  if (normalized.endsWith('.pdf')) {
    return {
      path: normalized,
      content: `[Binary PDF: ${st.size} bytes — download directly from workspace deliverables]`,
      sizeBytes: st.size,
      truncated: false,
    };
  }

  const buf = await readFile(candidateReal);
  const truncated = buf.byteLength > MAX_ARTIFACT_READ_BYTES;
  const content = (truncated ? buf.subarray(0, MAX_ARTIFACT_READ_BYTES) : buf).toString('utf8');
  return {
    path: normalized,
    content,
    sizeBytes: st.size,
    truncated,
  };
}

/**
 * Safely read an inspectable artifact for the given branch with strict root containment + realpath
 * verification (rejects `..` traversal and escaping symlinks).
 */
export async function readBranchArtifact(
  workspaceDir: string,
  branchId: string,
  relativePath: string,
): Promise<ReadBranchArtifactResult> {
  const delivDir = resolveBranchDeliverablesDir(workspaceDir, branchId);
  return readInspectableArtifact({
    delivDir,
    internalDir: path.join(workspaceDir, INTERNAL_DIR),
    workspaceRootDir: workspaceDir,
    relativePath,
  });
}

/** Load deduplicated L2 risk queue items + L3 verification statuses from a deliverables directory. Read-only. */
export async function readDeliverablesRiskQueue(options: {
  readonly delivDir: string;
  readonly workspace: string;
  readonly branchId: string;
}): Promise<{
  readonly manifest: RiskQueueManifest;
  readonly statuses: Readonly<Record<string, BranchRiskStatus>>;
}> {
  const { delivDir, workspace, branchId } = options;
  const queuesByClass: Partial<Record<RiskClass, unknown>> = {};
  const statuses: Record<string, BranchRiskStatus> = {};

  for (const riskClass of ALL_RISK_CLASSES) {
    const queuePath = path.join(delivDir, `${riskClass}_exploitation_queue.json`);
    if (fs.existsSync(queuePath)) {
      const parsed = readJsonSafe(queuePath);
      if (parsed !== undefined) {
        queuesByClass[riskClass] = parsed;
      }
    }

    const sparseCollector = path.join(delivDir, `${riskClass}_exploit_collector.json`);
    const renumberedCollector = path.join(delivDir, `${riskClass}_exploit_collector_renumbered.json`);
    const collectorData = fs.existsSync(sparseCollector)
      ? readJsonSafe(sparseCollector)
      : fs.existsSync(renumberedCollector)
        ? readJsonSafe(renumberedCollector)
        : undefined;
    if (Array.isArray(collectorData)) {
      for (const entry of collectorData) {
        if (!entry || typeof entry !== 'object') continue;
        const rec = entry as Record<string, unknown>;
        const id =
          typeof rec.vulnerability_id === 'string'
            ? rec.vulnerability_id
            : typeof rec.id === 'string'
              ? rec.id
              : undefined;
        if (!id) continue;
        statuses[id] = {
          status: typeof rec.status === 'string' ? rec.status : 'unknown',
          ...(typeof rec.severity === 'string' && { severity: rec.severity }),
          ...(typeof rec.title === 'string' && { title: rec.title }),
        };
      }
    }
  }

  const manifest = buildRiskQueueManifest({
    workspace,
    branchId,
    queuesByClass,
  });

  for (const item of manifest.items) {
    if (!statuses[item.id]) {
      statuses[item.id] = { status: 'pending', title: item.title };
    }
  }

  return { manifest, statuses };
}

/** Load deduplicated L2 risk queue items + L3 verification statuses for a branch. Read-only. */
export async function readBranchRiskQueue(
  workspaceDir: string,
  branchId: string = 'main',
): Promise<{
  readonly manifest: RiskQueueManifest;
  readonly statuses: Readonly<Record<string, BranchRiskStatus>>;
}> {
  const delivDir = resolveBranchDeliverablesDir(workspaceDir, branchId);
  return readDeliverablesRiskQueue({
    delivDir,
    workspace: path.basename(workspaceDir),
    branchId,
  });
}

/** Discover completed workspaces and branches suitable as read-only Zero-LLM mock fixture baselines. */
export async function listFixtureSources(workspacesDir: string): Promise<FixtureSourceSummary[]> {
  const workspaces = await listStudioWorkspaces(workspacesDir);
  const out: FixtureSourceSummary[] = [];
  for (const ws of workspaces) {
    if (ws.workspace.endsWith('.pristine')) continue;
    const wsDir = ws.path;
    const capellaDir = path.join(wsDir, INTERNAL_DIR, 'capella');
    const hasCapellaSarif = fs.existsSync(path.join(capellaDir, 'capella.sarif'));
    const stagesDir = path.join(capellaDir, 'stages');
    const capellaStageCount = fs.existsSync(stagesDir)
      ? fs.readdirSync(stagesDir).filter((f) => f.endsWith('.json')).length
      : 0;

    const branches = await listBranches(wsDir);
    for (const br of branches) {
      const delivDir = br.worktree_path;
      if (!fs.existsSync(delivDir)) continue;
      const files = listFilesUnder(delivDir, '');
      const queueClasses = ALL_RISK_CLASSES.filter((c) => fs.existsSync(path.join(delivDir, `${c}_exploitation_queue.json`)));
      const collectorClasses = ALL_RISK_CLASSES.filter(
        (c) =>
          fs.existsSync(path.join(delivDir, `${c}_exploit_collector.json`)) ||
          fs.existsSync(path.join(delivDir, `${c}_exploit_collector_renumbered.json`)),
      );
      if (files.length === 0 && !hasCapellaSarif && capellaStageCount === 0) continue;
      out.push({
        workspace: ws.workspace,
        branch_id: br.branch_id,
        is_main: br.is_main,
        ...(ws.status !== undefined && { status: ws.status }),
        deliverable_count: files.length,
        has_capella_sarif: hasCapellaSarif,
        capella_stage_count: capellaStageCount,
        queue_classes: queueClasses,
        collector_classes: collectorClasses,
      });
    }
  }
  return out;
}

/**
 * Resolve or assemble a read-only fixture directory (`deliverables/` + `capella/`) suitable for
 * `tools/mock-llm-server.mjs`. For `main` without custom run overrides, returns `<wsDir>/.shannon` directly.
 */
export async function prepareFixtureViewDir(options: {
  readonly workspacesDir: string;
  readonly workspace: string;
  readonly branchId: string;
  readonly sourceDelivOverride?: string;
  readonly sourceCapellaOverride?: string;
  readonly stagingDir: string;
}): Promise<string> {
  const wsDir = path.join(path.resolve(options.workspacesDir), options.workspace);
  if (!fs.existsSync(wsDir)) {
    throw new Error(`Fixture workspace not found: ${options.workspace}`);
  }
  if (
    options.branchId === 'main' &&
    options.sourceDelivOverride === undefined &&
    options.sourceCapellaOverride === undefined &&
    fs.existsSync(path.join(wsDir, INTERNAL_DIR, 'deliverables'))
  ) {
    return path.join(wsDir, INTERNAL_DIR);
  }

  const delivSrc = options.sourceDelivOverride ?? resolveBranchDeliverablesDir(wsDir, options.branchId);
  const capellaSrc = options.sourceCapellaOverride ?? path.join(wsDir, INTERNAL_DIR, 'capella');
  const stageRoot = path.resolve(options.stagingDir);
  await rm(stageRoot, { recursive: true, force: true });
  await mkdir(stageRoot, { recursive: true });
  if (fs.existsSync(delivSrc)) {
    await cp(delivSrc, path.join(stageRoot, 'deliverables'), { recursive: true });
  } else {
    await mkdir(path.join(stageRoot, 'deliverables'), { recursive: true });
  }
  if (fs.existsSync(capellaSrc)) {
    await cp(capellaSrc, path.join(stageRoot, 'capella'), { recursive: true });
  }
  return stageRoot;
}

/** Archive an immutable prompt-override snapshot under a branch (or main workspace internal dir). */
export async function writeBranchPromptSnapshot(
  workspaceDir: string,
  branchId: string,
  runId: string,
  snapshot: PromptRunSnapshot,
): Promise<string> {
  const safeRunId = runId.replace(/[^A-Za-z0-9._-]+/g, '_');
  const outPath =
    branchId === 'main'
      ? path.join(workspaceDir, INTERNAL_DIR, `${safeRunId}.prompt-snapshot.json`)
      : path.join(branchDirPath(workspaceDir, branchId), 'runs', `${safeRunId}.prompt-snapshot.json`);
  await atomicWriteJson(outPath, snapshot);
  return outPath;
}
