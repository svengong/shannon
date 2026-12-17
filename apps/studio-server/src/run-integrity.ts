// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

import { execFile } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { mkdir, open, readFile, readdir, unlink } from 'node:fs/promises';
import path from 'node:path';
import { promisify } from 'node:util';
import type { PromptRunSnapshot, StudioRunRecord } from '@shannon/contracts';
import { capturePromptRunSnapshot, writePromptOverride } from '@shannon/worker/services/prompt-overrides';

const execFileAsync = promisify(execFile);

export type WorkerStatus = Extract<StudioRunRecord['status'], 'completed' | 'partial' | 'failed' | 'cancelled'>;

export async function readWorkerStatus(internalDir: string, workflowId: string): Promise<WorkerStatus> {
  const raw = await readFile(path.join(internalDir, 'session.json'), 'utf8');
  const data = JSON.parse(raw) as {
    session?: {
      id?: string;
      originalWorkflowId?: string;
      activeWorkflowId?: string;
      lastTerminalWorkflowId?: string | null;
      status?: string;
    };
    metrics?: { runs?: Record<string, { status?: string }> };
  };
  const session = data?.session;
  const status = data?.metrics?.runs?.[workflowId]?.status;
  const matchesIdentity =
    session?.activeWorkflowId !== undefined
      ? session.activeWorkflowId === workflowId
      : session?.id === workflowId;
  const originalMatchesWhenSole =
    session?.activeWorkflowId !== undefined ||
    session?.originalWorkflowId === undefined ||
    session.originalWorkflowId === workflowId;
  const terminalOwnerOk =
    session?.lastTerminalWorkflowId === undefined ||
    session.lastTerminalWorkflowId === null ||
    session.lastTerminalWorkflowId === workflowId;
  if (
    !matchesIdentity ||
    !originalMatchesWhenSole ||
    !terminalOwnerOk ||
    session?.status !== status ||
    (status !== 'completed' && status !== 'partial' && status !== 'failed' && status !== 'cancelled')
  ) {
    throw new Error('Missing or inconsistent terminal worker status for this run.');
  }
  return status;
}

// A snapshot is the input to the run. Never re-read mutable global overrides after dispatch.
export async function materializeOverrides(snapshot: PromptRunSnapshot, dir: string): Promise<void> {
  await mkdir(dir, { recursive: true, mode: 0o700 });
  for (const { effective_sha256: _digest, ...record } of snapshot.overrides) {
    await writePromptOverride({ schema_version: 1, ...record }, dir);
  }
  if ((await capturePromptRunSnapshot(dir)).snapshot_sha256 !== snapshot.snapshot_sha256) {
    throw new Error('Stored prompt overrides differ from the run snapshot.');
  }
}

interface BranchWriterLockMetadata {
  readonly version: 1;
  readonly pid: number;
  readonly owner: string;
  readonly branchId: string;
  readonly token: string;
  readonly acquiredAt: string;
  readonly containerName?: string;
}

function isProcessAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    // EPERM means the process exists under another UID; only ESRCH proves it is gone.
    return (error as NodeJS.ErrnoException)?.code !== 'ESRCH';
  }
}

async function defaultIsContainerRunning(containerName: string): Promise<boolean> {
  try {
    const { stdout } = await execFileAsync('docker', ['inspect', '-f', '{{.State.Running}}', containerName], {
      timeout: 5_000,
    });
    return stdout.trim() === 'true';
  } catch (error) {
    const msg = error instanceof Error ? error.message : String(error);
    // Only treat Docker's explicit "No such container/object" as stopped; daemon errors fail closed.
    if (/no such (?:container|object)/iu.test(msg)) return false;
    return true;
  }
}

export interface AcquireBranchWriterOptions {
  readonly containerName?: string;
  readonly isContainerRunning?: (containerName: string) => Promise<boolean>;
}

// The lock lives beside the branch, outside its Git tree and independent of the worker session.
// Reclaim ONLY when structured metadata proves the holding PID (and optional container) is dead;
// active or unparseable locks fail closed.
export async function acquireBranchWriter(
  workspaceDir: string,
  branchId: string,
  owner: string,
  options?: AcquireBranchWriterOptions,
) {
  if (!/^[a-z0-9][a-z0-9._-]{0,47}$/.test(branchId) || branchId.includes('..') || branchId === 'main') {
    throw new Error('Invalid mutable branch.');
  }
  const dir = path.join(workspaceDir, '.shannon', 'branches');
  await mkdir(dir, { recursive: true });
  const file = path.join(dir, '.' + branchId + '.writer.lock');

  const tryCreateLock = async (meta: BranchWriterLockMetadata) => {
    const handle = await open(file, 'wx', 0o600);
    try {
      await handle.writeFile(`${JSON.stringify(meta)}\n`);
    } catch (err) {
      await unlink(file).catch(() => undefined);
      throw err;
    } finally {
      await handle.close();
    }
  };

  const token = randomUUID();
  const metadata: BranchWriterLockMetadata = {
    version: 1,
    pid: process.pid,
    owner,
    branchId,
    token,
    acquiredAt: new Date().toISOString(),
    ...(options?.containerName !== undefined && { containerName: options.containerName }),
  };

  try {
    await tryCreateLock(metadata);
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code !== 'EEXIST') throw err;
    let rawExisting: string;
    try {
      rawExisting = await readFile(file, 'utf8');
    } catch {
      throw err;
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(rawExisting);
    } catch {
      // Unstructured/legacy or partial lock file -> fail closed.
      throw err;
    }
    if (
      !parsed ||
      typeof parsed !== 'object' ||
      Array.isArray(parsed) ||
      typeof (parsed as { pid?: unknown }).pid !== 'number' ||
      !Number.isInteger((parsed as { pid: number }).pid) ||
      (parsed as { pid: number }).pid <= 0
    ) {
      throw err;
    }
    const existingMeta = parsed as Partial<BranchWriterLockMetadata>;
    if (isProcessAlive(existingMeta.pid!)) {
      throw err;
    }
    if (typeof existingMeta.containerName === 'string' && existingMeta.containerName.length > 0) {
      const checkContainer = options?.isContainerRunning ?? defaultIsContainerRunning;
      if (await checkContainer(existingMeta.containerName)) {
        throw err;
      }
    }
    // Re-read immediately before unlinking to minimize TOCTOU against another reclaimer.
    const confirmRaw = await readFile(file, 'utf8').catch(() => '');
    if (confirmRaw !== rawExisting) {
      throw err;
    }
    await unlink(file).catch(() => undefined);
    await tryCreateLock(metadata);
  }

  return async () => {
    try {
      const currentRaw = await readFile(file, 'utf8');
      const parsed = JSON.parse(currentRaw) as { token?: unknown };
      if (parsed?.token !== token) return;
    } catch (error) {
      if ((error as NodeJS.ErrnoException)?.code === 'ENOENT') return;
      throw error;
    }
    await unlink(file).catch((error) => {
      if ((error as NodeJS.ErrnoException)?.code !== 'ENOENT') throw error;
    });
  };
}

// Report only additions or content changes. Git status may be clean after the worker commits.
export async function deliverableDigests(root: string, signal: AbortSignal): Promise<Map<string, string>> {
  const digests = new Map<string, string>();
  async function visit(dir: string, prefix: string): Promise<void> {
    signal.throwIfAborted();
    for (const entry of await readdir(dir, { withFileTypes: true })) {
      if (entry.name === '.git') continue;
      const name = prefix + '/' + entry.name;
      const file = path.join(dir, entry.name);
      if (entry.isDirectory()) await visit(file, name);
      else if (entry.isFile()) {
        const hash = createHash('sha256');
        for await (const chunk of createReadStream(file, { signal })) hash.update(chunk);
        digests.set(name, hash.digest('hex'));
      }
    }
  }
  await visit(root, 'deliverables');
  return digests;
}
