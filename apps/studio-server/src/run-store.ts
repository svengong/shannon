// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

import { execFile } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import fs from 'node:fs';
import { appendFile, cp, mkdir, open, readFile, rename, rm } from 'node:fs/promises';
import path from 'node:path';
import { promisify } from 'node:util';
import { existsSync as fsExistsSync, readdirSync as fsReaddirSync, statSync as fsStatSync } from 'node:fs';
import type {
  DiscoveredRepoCandidate,
  PromptRunSnapshot,
  StageArtifactNode,
  StudioRunEvent,
  StudioRunRecord,
  WorkspacePathSource,
  WorkspaceRuntimeSettings,
} from '@shannon/contracts';
import {
  listStageArtifactsFromDirs,
  readDeliverablesRiskQueue,
  readInspectableArtifact,
  type BranchRiskStatus,
  type ReadBranchArtifactResult,
} from '@shannon/worker/services/branch-manager';

const execFileAsync = promisify(execFile);
const SAFE_RUN_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$/;

async function atomicWriteJson(filePath: string, value: unknown): Promise<void> {
  await mkdir(path.dirname(filePath), { recursive: true });
  const tmpPath = `${filePath}.${randomUUID()}.tmp`;
  const handle = await open(tmpPath, 'w', 0o600);
  try {
    await handle.writeFile(`${JSON.stringify(value, null, 2)}\n`, 'utf8');
    await handle.sync();
  } finally {
    await handle.close();
  }
  await rename(tmpPath, filePath);
}

function atomicWriteJsonSync(filePath: string, value: unknown): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const tmpPath = `${filePath}.${randomUUID()}.tmp`;
  const fd = fs.openSync(tmpPath, 'w', 0o600);
  try {
    fs.writeFileSync(fd, `${JSON.stringify(value, null, 2)}\n`, 'utf8');
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  fs.renameSync(tmpPath, filePath);
}

function readJsonSafe<T>(filePath: string): T | undefined {
  if (!fs.existsSync(filePath)) return undefined;
  try {
    return JSON.parse(fs.readFileSync(filePath, 'utf8')) as T;
  } catch {
    return undefined;
  }
}

export class StudioRunStore {
  readonly stateDir: string;
  readonly runsRootDir: string;
  private readonly indexFile: string;
  private readonly settingsFile: string;
  private readonly runs = new Map<string, StudioRunRecord>();
  private readonly events = new Map<string, StudioRunEvent[]>();
  private readonly pendingEventWrites = new Map<string, Promise<void>>();

  constructor(studioStateDir: string) {
    this.stateDir = path.resolve(studioStateDir);
    this.runsRootDir = path.join(this.stateDir, 'runs');
    this.indexFile = path.join(this.runsRootDir, 'index.json');
    this.settingsFile = path.join(this.stateDir, 'workspace-settings.json');
    this.hydrateFromDisk();
  }

  private hydrateFromDisk(): void {
    const stored = readJsonSafe<{ readonly runs?: readonly StudioRunRecord[] }>(this.indexFile);
    if (!stored?.runs || !Array.isArray(stored.runs)) return;
    let recoveredAny = false;
    const recoveredRecords: StudioRunRecord[] = [];
    for (const rec of stored.runs) {
      if (!rec?.run_id || !SAFE_RUN_ID_RE.test(rec.run_id)) continue;
      // Recover interrupted runs from earlier server restarts cleanly as failed.
      const wasActive = rec.status === 'running' || rec.status === 'queued' || rec.status === 'cancelling';
      const normalized: StudioRunRecord = wasActive
        ? {
            ...rec,
            status: 'failed',
            finished_at: rec.finished_at ?? new Date().toISOString(),
            error: rec.error ?? 'Interrupted when Studio server stopped',
          }
        : rec;
      if (wasActive) {
        recoveredAny = true;
        recoveredRecords.push(normalized);
      }
      this.runs.set(normalized.run_id, normalized);
    }
    if (recoveredAny) {
      for (const rec of recoveredRecords) {
        atomicWriteJsonSync(path.join(this.runDir(rec.run_id), 'run.json'), rec);
      }
      atomicWriteJsonSync(this.indexFile, { schema_version: 1, runs: this.listRuns() });
    }
  }

  assertSafeRunId(runId: string): string {
    if (!SAFE_RUN_ID_RE.test(runId) || runId.includes('..')) {
      throw new RangeError(`Invalid runId: ${runId}`);
    }
    return runId;
  }

  runDir(runId: string): string {
    this.assertSafeRunId(runId);
    return path.join(this.runsRootDir, runId);
  }

  runDeliverablesDir(runId: string): string {
    return path.join(this.runDir(runId), 'deliverables');
  }

  runCapellaDir(runId: string): string {
    return path.join(this.runDir(runId), 'capella');
  }

  listRuns(): StudioRunRecord[] {
    return Array.from(this.runs.values()).sort((a, b) => b.started_at.localeCompare(a.started_at));
  }

  getRun(runId: string): StudioRunRecord | undefined {
    return this.runs.get(runId);
  }

  // Atomic renames alone do not order two overlapping status writes.
  private pendingWrites = Promise.resolve();

  private serializeWrite(write: () => Promise<void>): Promise<void> {
    const result = this.pendingWrites.then(write);
    this.pendingWrites = result.catch(() => undefined);
    return result;
  }

  async upsertRun(record: StudioRunRecord): Promise<void> {
    this.assertSafeRunId(record.run_id);
    await this.serializeWrite(async () => {
      await atomicWriteJson(path.join(this.runDir(record.run_id), 'run.json'), record);
      const nextRuns = new Map(this.runs);
      nextRuns.set(record.run_id, record);
      const sortedRuns = Array.from(nextRuns.values()).sort((a, b) => b.started_at.localeCompare(a.started_at));
      await atomicWriteJson(this.indexFile, { schema_version: 1, runs: sortedRuns });
      await this.flushEvents(record.run_id);
      this.runs.set(record.run_id, record);
    });
  }

  async flushEvents(runId: string): Promise<void> {
    while (true) {
      const pending = this.pendingEventWrites.get(runId);
      if (!pending) return;
      await pending;
    }
  }

  async writePromptSnapshot(runId: string, snapshot: PromptRunSnapshot): Promise<string> {
    const outPath = path.join(this.runDir(runId), 'prompt-snapshot.json');
    await atomicWriteJson(outPath, snapshot);
    return outPath;
  }

  getPromptSnapshot(runId: string, workspaceDir?: string): PromptRunSnapshot | undefined {
    this.assertSafeRunId(runId);
    const quickPath = path.join(this.runDir(runId), 'prompt-snapshot.json');
    const quickSnap = readJsonSafe<PromptRunSnapshot>(quickPath);
    if (quickSnap) return quickSnap;

    const run = this.getRun(runId);
    if (run?.run_mode === 'branch' && workspaceDir && /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(run.branch_id)) {
      const branchSnapPath = path.join(
        workspaceDir,
        '.shannon',
        'branches',
        run.branch_id,
        'runs',
        `${runId}.prompt-snapshot.json`,
      );
      return readJsonSafe<PromptRunSnapshot>(branchSnapPath);
    }
    return undefined;
  }

  async appendEvent(runId: string, event: StudioRunEvent): Promise<void> {
    this.assertSafeRunId(runId);
    const list = this.events.get(runId) ?? this.loadEventsFromDisk(runId);
    list.push(event);
    this.events.set(runId, list);
    const prev = this.pendingEventWrites.get(runId) ?? Promise.resolve();
    const next = prev.then(async () => {
      const evPath = path.join(this.runDir(runId), 'events.ndjson');
      await mkdir(path.dirname(evPath), { recursive: true });
      await appendFile(evPath, `${JSON.stringify(event)}\n`, 'utf8');
    });
    const settled = next.catch(() => undefined);
    this.pendingEventWrites.set(runId, settled);
    try {
      await next;
    } finally {
      if (this.pendingEventWrites.get(runId) === settled) {
        this.pendingEventWrites.delete(runId);
      }
    }
  }

  private loadEventsFromDisk(runId: string): StudioRunEvent[] {
    this.assertSafeRunId(runId);
    const evPath = path.join(this.runDir(runId), 'events.ndjson');
    if (!fs.existsSync(evPath)) return [];
    const lines = fs.readFileSync(evPath, 'utf8').split(/\r?\n/);
    const out: StudioRunEvent[] = [];
    for (const line of lines) {
      if (!line.trim()) continue;
      try {
        out.push(JSON.parse(line) as StudioRunEvent);
      } catch {
        // Ignore truncated line on abrupt exit.
      }
    }
    this.events.set(runId, out);
    return out;
  }

  getEvents(runId: string): StudioRunEvent[] {
    const cached = this.events.get(runId);
    if (cached) return [...cached];
    return [...this.loadEventsFromDisk(runId)];
  }

  async seedQuickRunFromDirs(options: {
    readonly runId: string;
    readonly sourceDelivDir: string;
    readonly sourceCapellaDir?: string;
  }): Promise<{ readonly deliverablesDir: string; readonly capellaDir: string }> {
    const destDeliv = this.runDeliverablesDir(options.runId);
    const destCapella = this.runCapellaDir(options.runId);
    await mkdir(path.dirname(destDeliv), { recursive: true });
    await mkdir(destCapella, { recursive: true });

    if (fs.existsSync(path.join(options.sourceDelivDir, '.git'))) {
      await rm(destDeliv, { recursive: true, force: true });
      await execFileAsync('git', ['clone', '--quiet', '--no-hardlinks', options.sourceDelivDir, destDeliv]);
      await execFileAsync('git', ['config', 'user.email', 'studio@localhost'], { cwd: destDeliv });
      await execFileAsync('git', ['config', 'user.name', 'Shannon Studio'], { cwd: destDeliv });
    } else {
      await mkdir(destDeliv, { recursive: true });
      if (fs.existsSync(options.sourceDelivDir)) {
        await cp(options.sourceDelivDir, destDeliv, { recursive: true });
      }
      // Initialize a self-contained git repo so worker reconciliation/exploit activities using
      // git show/HEAD see all pre-seeded baseline deliverables cleanly.
      await execFileAsync('git', ['init', '-q'], { cwd: destDeliv });
      await execFileAsync('git', ['config', 'user.email', 'studio@localhost'], { cwd: destDeliv });
      await execFileAsync('git', ['config', 'user.name', 'Shannon Studio'], { cwd: destDeliv });
      await execFileAsync('git', ['add', '-A'], { cwd: destDeliv });
      await execFileAsync('git', ['commit', '--allow-empty', '-qm', 'Seed quick run baseline'], { cwd: destDeliv });
    }

    if (options.sourceCapellaDir && fs.existsSync(options.sourceCapellaDir)) {
      await cp(options.sourceCapellaDir, destCapella, { recursive: true });
    }

    return { deliverablesDir: destDeliv, capellaDir: destCapella };
  }

  /** Initialize a fresh empty deliverables git repo + capella dir for global L0 -> L4 Zero-LLM verification. */
  async initEmptyQuickRunDirs(
    runId: string,
  ): Promise<{ readonly deliverablesDir: string; readonly capellaDir: string }> {
    const destDeliv = this.runDeliverablesDir(runId);
    const destCapella = this.runCapellaDir(runId);
    await rm(destDeliv, { recursive: true, force: true });
    await rm(destCapella, { recursive: true, force: true });
    await mkdir(destDeliv, { recursive: true });
    await mkdir(destCapella, { recursive: true });
    await execFileAsync('git', ['init', '-q'], { cwd: destDeliv });
    await execFileAsync('git', ['config', 'user.email', 'studio@localhost'], { cwd: destDeliv });
    await execFileAsync('git', ['config', 'user.name', 'Shannon Studio'], { cwd: destDeliv });
    await execFileAsync('git', ['commit', '--allow-empty', '-qm', 'Initialize empty Zero-LLM E2E run'], {
      cwd: destDeliv,
    });
    return { deliverablesDir: destDeliv, capellaDir: destCapella };
  }

  async listRunArtifacts(runId: string, workspaceDir?: string): Promise<StageArtifactNode[]> {
    const run = this.getRun(runId);
    if (!run) throw new Error(`Run not found: ${runId}`);
    if (run.run_mode === 'branch' && workspaceDir) {
      const delivDir = run.deliverables_dir ?? path.join(workspaceDir, '.shannon', 'branches', run.branch_id, 'deliverables');
      return listStageArtifactsFromDirs({
        delivDir,
        capellaDir: path.join(workspaceDir, '.shannon', 'capella'),
        workspaceRootDir: workspaceDir,
      });
    }
    return listStageArtifactsFromDirs({
      delivDir: this.runDeliverablesDir(runId),
      capellaDir: this.runCapellaDir(runId),
    });
  }

  async readRunArtifact(
    runId: string,
    relativePath: string,
    workspaceDir?: string,
  ): Promise<ReadBranchArtifactResult> {
    const run = this.getRun(runId);
    if (!run) throw new Error(`Run not found: ${runId}`);
    if (run.run_mode === 'branch' && workspaceDir && run.deliverables_dir) {
      return readInspectableArtifact({
        delivDir: run.deliverables_dir,
        internalDir: path.join(workspaceDir, '.shannon'),
        workspaceRootDir: workspaceDir,
        relativePath,
      });
    }
    return readInspectableArtifact({
      delivDir: this.runDeliverablesDir(runId),
      internalDir: this.runDir(runId),
      relativePath,
    });
  }

  async readRunRiskQueue(runId: string, workspaceDir?: string): Promise<{
    readonly manifest: Awaited<ReturnType<typeof readDeliverablesRiskQueue>>['manifest'];
    readonly statuses: Readonly<Record<string, BranchRiskStatus>>;
  }> {
    const run = this.getRun(runId);
    if (!run) throw new Error(`Run not found: ${runId}`);
    const delivDir =
      run.run_mode === 'branch' && workspaceDir
        ? (run.deliverables_dir ?? path.join(workspaceDir, '.shannon', 'branches', run.branch_id, 'deliverables'))
        : this.runDeliverablesDir(runId);
    return readDeliverablesRiskQueue({
      delivDir,
      workspace: run.workspace,
      branchId: run.run_mode === 'quick' ? `quick:${run.run_id}` : run.branch_id,
    });
  }

  async deleteRun(runId: string): Promise<boolean> {
    this.assertSafeRunId(runId);
    const existing = this.runs.get(runId);
    if (!existing) return false;
    if (existing.status === 'running' || existing.status === 'queued' || existing.status === 'cancelling') {
      throw new Error(`Cannot delete active run "${runId}"; cancel it first.`);
    }
    this.runs.delete(runId);
    this.events.delete(runId);
    await this.serializeWrite(async () => {
      await rm(this.runDir(runId), { recursive: true, force: true });
      await atomicWriteJson(this.indexFile, { schema_version: 1, runs: this.listRuns() });
    });
    return true;
  }

  getWorkspaceSettings(workspace: string, workspaceDir?: string): WorkspaceRuntimeSettings {
    const stored = readJsonSafe<{
      readonly workspaces?: Readonly<Record<string, WorkspaceRuntimeSettings>>;
    }>(this.settingsFile);
    const saved = stored?.workspaces?.[workspace];
    let sessionWebUrl: string | undefined;
    if (!saved?.web_url && workspaceDir) {
      const sess = readJsonSafe<{ readonly session?: { readonly webUrl?: string } }>(
        path.join(workspaceDir, '.shannon', 'session.json'),
      );
      if (typeof sess?.session?.webUrl === 'string') {
        sessionWebUrl = sess.session.webUrl;
      }
    }
    const webUrl = saved?.web_url ?? sessionWebUrl;

    const launch = workspaceDir
      ? readJsonSafe<{ readonly host_repo_path?: string; readonly host_config_path?: string }>(
          path.join(workspaceDir, '.shannon', 'launch.json'),
        )
      : undefined;
    const launchRepo =
      typeof launch?.host_repo_path === 'string' && isExistingDirectory(launch.host_repo_path)
        ? launch.host_repo_path
        : undefined;
    const launchConfig =
      typeof launch?.host_config_path === 'string' && isExistingFile(launch.host_config_path)
        ? launch.host_config_path
        : undefined;

    const repoRootHint = path.dirname(path.dirname(this.settingsFile));
    const scoredCandidates = scoreWorkspaceRepoCandidates(workspace, workspaceDir, process.env, repoRootHint);
    const discoveredCandidates: DiscoveredRepoCandidate[] = scoredCandidates.map((entry) => entry.candidate);
    const autoTopMatch = pickClearAutoCandidate(scoredCandidates);

    let repoPath = saved?.repo_path?.trim() || undefined;
    let repoPathSource: WorkspacePathSource | undefined = repoPath ? 'saved' : undefined;
    if (!repoPath && launchRepo) {
      repoPath = launchRepo;
      repoPathSource = 'launch';
    }
    if (!repoPath && autoTopMatch) {
      repoPath = autoTopMatch.candidate.repo_path;
      repoPathSource = 'auto';
    }

    let configPath = saved?.config_path?.trim() || undefined;
    let configPathSource: WorkspacePathSource | undefined = configPath ? 'saved' : undefined;
    if (!configPath && launchConfig) {
      configPath = launchConfig;
      configPathSource = 'launch';
    }
    if (!configPath && repoPathSource === 'auto' && autoTopMatch?.candidate.config_path) {
      configPath = autoTopMatch.candidate.config_path;
      configPathSource = 'auto';
    }

    return {
      workspace,
      ...(webUrl !== undefined && { web_url: webUrl }),
      ...(repoPath !== undefined && { repo_path: repoPath }),
      ...(configPath !== undefined && { config_path: configPath }),
      ...(repoPathSource !== undefined && { repo_path_source: repoPathSource }),
      ...(configPathSource !== undefined && { config_path_source: configPathSource }),
      ...(discoveredCandidates.length > 0 && { discovered_repo_candidates: discoveredCandidates }),
      updated_at: saved?.updated_at ?? new Date(0).toISOString(),
    };
  }

  async saveWorkspaceSettings(
    workspace: string,
    patch: { readonly web_url?: string; readonly repo_path?: string; readonly config_path?: string },
  ): Promise<WorkspaceRuntimeSettings> {
    const stored = readJsonSafe<{
      readonly workspaces?: Record<string, WorkspaceRuntimeSettings>;
    }>(this.settingsFile);
    const currentMap: Record<string, WorkspaceRuntimeSettings> = { ...(stored?.workspaces ?? {}) };
    const prev = currentMap[workspace];
    const webUrl = patch.web_url !== undefined ? patch.web_url.trim() || undefined : prev?.web_url;
    const repoPath = patch.repo_path !== undefined ? patch.repo_path.trim() || undefined : prev?.repo_path;
    const configPath = patch.config_path !== undefined ? patch.config_path.trim() || undefined : prev?.config_path;

    const next: WorkspaceRuntimeSettings = {
      workspace,
      ...(webUrl !== undefined && { web_url: webUrl }),
      ...(repoPath !== undefined && { repo_path: repoPath }),
      ...(configPath !== undefined && { config_path: configPath }),
      updated_at: new Date().toISOString(),
    };
    currentMap[workspace] = next;
    await atomicWriteJson(this.settingsFile, {
      schema_version: 1,
      workspaces: currentMap,
    });
    return next;
  }

  async countMockRequestsIfPresent(runId: string): Promise<number | undefined> {
    const logPath = path.join(this.runDir(runId), 'mock-llm.ndjson');
    if (!fs.existsSync(logPath)) return undefined;
    try {
      const content = await readFile(logPath, 'utf8');
      const count = content
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter((l) => l.length > 0).length;
      return count;
    } catch {
      return undefined;
    }
  }
}

interface ScoredRepoCandidate {
  readonly candidate: DiscoveredRepoCandidate;
  readonly score: number;
  readonly rootPriority: number;
}

const WORKSPACE_SUFFIX_RE = /^(?:run\d*|conc\d+|v\d+|test\d*|e2e|quick|smoke|tmp|\d+)$/i;

function isExistingDirectory(targetPath: string): boolean {
  try {
    return fsExistsSync(targetPath) && fsStatSync(targetPath).isDirectory();
  } catch {
    return false;
  }
}

function isExistingFile(targetPath: string): boolean {
  try {
    return fsExistsSync(targetPath) && fsStatSync(targetPath).isFile();
  } catch {
    return false;
  }
}

function extractWorkspaceStem(workspace: string): string {
  const tokens = workspace.trim().toLowerCase().split(/[-_.]+/).filter(Boolean);
  while (tokens.length > 1) {
    const tail = tokens[tokens.length - 1];
    if (tail && WORKSPACE_SUFFIX_RE.test(tail)) {
      tokens.pop();
    } else {
      break;
    }
  }
  return tokens.join('-');
}

function scoreCandidateName(dirName: string, wsLower: string, stem: string): number {
  const dirLower = dirName.trim().toLowerCase();
  if (!dirLower || !wsLower) {
    return 0;
  }
  if (dirLower === wsLower || (stem.length > 0 && dirLower === stem)) {
    return 100;
  }
  if (
    stem.length >= 2 &&
    (dirLower.startsWith(`${stem}-`) ||
      dirLower.startsWith(`${stem}_`) ||
      stem.startsWith(`${dirLower}-`) ||
      stem.startsWith(`${dirLower}_`) ||
      wsLower.startsWith(`${dirLower}-`) ||
      wsLower.startsWith(`${dirLower}_`))
  ) {
    return 80;
  }
  if (stem.length >= 3 && (dirLower.includes(stem) || wsLower.includes(dirLower))) {
    return 40;
  }
  return 0;
}

function findConfigInDir(dirPath: string): string | undefined {
  for (const filename of ['config.yaml', 'config.yml']) {
    const candidate = path.join(dirPath, filename);
    if (isExistingFile(candidate)) {
      return candidate;
    }
  }
  return undefined;
}

function findNamedConfigInParent(parentDir: string, dirName: string): string | undefined {
  for (const ext of ['.yaml', '.yml']) {
    const candidate = path.join(parentDir, `${dirName}${ext}`);
    if (isExistingFile(candidate)) {
      return candidate;
    }
  }
  return undefined;
}

function scoreWorkspaceRepoCandidates(
  workspace: string,
  workspaceDir?: string,
  env: NodeJS.ProcessEnv = process.env,
  repoRootHint?: string,
): ScoredRepoCandidate[] {
  const repoRoot = workspaceDir
    ? path.dirname(path.dirname(path.resolve(workspaceDir)))
    : repoRootHint
      ? path.resolve(repoRootHint)
      : process.cwd();

  const rawRoots: Array<{ readonly root: string; readonly priority: number; readonly isDedicatedReposDir: boolean }> =
    [];
  const envReposRoot = env.SHANNON_REPOS_ROOT?.trim();
  if (envReposRoot) {
    rawRoots.push({ root: path.resolve(envReposRoot), priority: 3, isDedicatedReposDir: true });
  }
  rawRoots.push({ root: path.join(repoRoot, 'repos'), priority: 2, isDedicatedReposDir: true });
  rawRoots.push({ root: path.dirname(repoRoot), priority: 1, isDedicatedReposDir: false });

  const searchRoots = new Map<string, { readonly priority: number; readonly isDedicatedReposDir: boolean }>();
  for (const item of rawRoots) {
    const existing = searchRoots.get(item.root);
    if (!existing || item.priority > existing.priority) {
      searchRoots.set(item.root, { priority: item.priority, isDedicatedReposDir: item.isDedicatedReposDir });
    }
  }

  const wsLower = workspace.trim().toLowerCase();
  const stem = extractWorkspaceStem(workspace);
  const byRepoPath = new Map<string, ScoredRepoCandidate>();

  for (const [root, meta] of searchRoots.entries()) {
    if (!isExistingDirectory(root)) {
      continue;
    }
    let entries: import('node:fs').Dirent[];
    try {
      entries = fsReaddirSync(root, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      if (!entry.isDirectory()) {
        continue;
      }
      const dirName = entry.name;
      if (dirName.startsWith('.') || dirName === 'node_modules') {
        continue;
      }
      const candDir = path.join(root, dirName);
      if (path.resolve(candDir) === path.resolve(repoRoot)) {
        continue;
      }

      const score = scoreCandidateName(dirName, wsLower, stem);
      const nestedRepo = path.join(candDir, 'repo');
      let repoPath: string | undefined;
      let configPath: string | undefined;

      if (isExistingDirectory(nestedRepo)) {
        repoPath = nestedRepo;
        configPath = findConfigInDir(candDir) ?? findConfigInDir(nestedRepo);
      } else if (meta.isDedicatedReposDir || (isExistingDirectory(path.join(candDir, '.git')) && score >= 40)) {
        repoPath = candDir;
        configPath =
          findConfigInDir(candDir) ??
          (meta.isDedicatedReposDir ? findNamedConfigInParent(root, dirName) : undefined);
      }

      if (!repoPath) {
        continue;
      }

      const resolvedRepo = path.resolve(repoPath);
      const candidate: DiscoveredRepoCandidate = {
        label: dirName,
        repo_path: resolvedRepo,
        ...(configPath !== undefined && { config_path: path.resolve(configPath) }),
      };
      const existing = byRepoPath.get(resolvedRepo);
      if (
        !existing ||
        score > existing.score ||
        (score === existing.score && meta.priority > existing.rootPriority)
      ) {
        byRepoPath.set(resolvedRepo, {
          candidate,
          score,
          rootPriority: meta.priority,
        });
      }
    }
  }

  return Array.from(byRepoPath.values()).sort((a, b) => {
    if (b.score !== a.score) return b.score - a.score;
    const configDiff = Number(Boolean(b.candidate.config_path)) - Number(Boolean(a.candidate.config_path));
    if (configDiff !== 0) return configDiff;
    if (b.rootPriority !== a.rootPriority) return b.rootPriority - a.rootPriority;
    return a.candidate.label.localeCompare(b.candidate.label);
  });
}

function pickClearAutoCandidate(scored: readonly ScoredRepoCandidate[]): ScoredRepoCandidate | undefined {
  const top = scored[0];
  if (!top || top.score < 40) {
    return undefined;
  }
  const second = scored[1];
  if (!second || top.score > second.score || top.rootPriority > second.rootPriority) {
    return top;
  }
  if (top.candidate.config_path && !second.candidate.config_path) {
    return top;
  }
  return undefined;
}

/** Discover matching host repository & config candidates for a workspace using deterministic local path rules. */
export function discoverWorkspaceRepoCandidates(
  workspace: string,
  workspaceDir?: string,
  env: NodeJS.ProcessEnv = process.env,
  repoRootHint?: string,
): DiscoveredRepoCandidate[] {
  return scoreWorkspaceRepoCandidates(workspace, workspaceDir, env, repoRootHint).map((entry) => entry.candidate);
}
