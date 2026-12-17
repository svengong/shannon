// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * Unified host-side contract for staged agent artifacts:
 *   1. Per-attempt staging directory allocation (`allocatePerAttemptStagingDir`) — isolates
 *      concurrent/overlapping Temporal retries on disk and rejects symlinks/escapes.
 *   2. Safe regular-file ingestion (`readStagedRegularFile`) — validates containment inside the
 *      attempt directory, opens with `O_NOFOLLOW`, asserts `fstat().isFile()`, and reads from the
 *      already-opened descriptor before any host validation or atomic publish.
 *   3. Monotonic attempt publish fence (`AttemptPublishFence` / `publishFence`) — serializes
 *      publication critical sections and rejects late-returning superseded attempts BEFORE any
 *      shared file or Git state is mutated.
 */

import { createHash } from 'node:crypto';
import { constants as fsConstants } from 'node:fs';
import fs from 'node:fs/promises';
import path from 'node:path';
import { atomicWrite } from '../utils/file-io.js';
import { resolveSafeContainedPath } from './lane-tool-policy.js';

export type StagedArtifactErrorCode =
  | 'unsafe-staging-dir'
  | 'staged-file-unsafe'
  | 'staged-file-symlink'
  | 'staged-file-not-regular'
  | 'staged-file-too-large'
  | 'corrupted-attempt-fences';

export class StagedArtifactError extends Error {
  readonly code: StagedArtifactErrorCode;

  constructor(code: StagedArtifactErrorCode, message: string) {
    super(message);
    this.name = 'StagedArtifactError';
    this.code = code;
  }
}

/**
 * Allocate an isolated, per-attempt staging directory under
 * `<internalPath>/<subdir>/attempt-<N>-<rand>` so overlapping Temporal retries never delete or
 * corrupt each other's staged files.
 */
export async function allocatePerAttemptStagingDir(
  internalPath: string,
  subdir: string,
  attemptNumber: number,
  privateRoot: string,
  workflowId?: string,
): Promise<{ readonly baseDir: string; readonly attemptDir: string }> {
  const baseDirCandidate = path.join(internalPath, subdir);
  const safeBaseDir = await resolveSafeContainedPath(baseDirCandidate, {
    allowedRoots: [internalPath],
    deniedRoots: [privateRoot],
    strictChild: true,
  });
  if (safeBaseDir === undefined) {
    throw new StagedArtifactError(
      'unsafe-staging-dir',
      `Refused to use unsafe staging base directory for ${subdir}: path is a symlink or escapes session internal root.`,
    );
  }
  await fs.mkdir(safeBaseDir, { recursive: true });
  let attemptParent = safeBaseDir;
  if (workflowId !== undefined && workflowId.trim() !== '') {
    const wfNamespace = `wf-${createHash('sha256').update(workflowId).digest('hex').slice(0, 12)}`;
    const wfCandidate = path.join(safeBaseDir, wfNamespace);
    const safeWfDir = await resolveSafeContainedPath(wfCandidate, {
      allowedRoots: [safeBaseDir],
      deniedRoots: [privateRoot],
      strictChild: true,
    });
    if (safeWfDir === undefined) {
      throw new StagedArtifactError(
        'unsafe-staging-dir',
        `Refused to use unsafe workflow staging namespace for ${subdir}.`,
      );
    }
    await fs.mkdir(safeWfDir, { recursive: true });
    attemptParent = safeWfDir;
  }
  const attemptDir = await fs.mkdtemp(path.join(attemptParent, `attempt-${attemptNumber}-`));
  const safeAttemptDir = await resolveSafeContainedPath(attemptDir, {
    allowedRoots: [safeBaseDir],
    deniedRoots: [privateRoot],
    strictChild: true,
  });
  if (safeAttemptDir === undefined) {
    await fs.rm(attemptDir, { recursive: true, force: true }).catch(() => undefined);
    throw new StagedArtifactError(
      'unsafe-staging-dir',
      `Refused to use unsafe per-attempt staging directory for ${subdir}.`,
    );
  }
  return { baseDir: safeBaseDir, attemptDir: safeAttemptDir };
}

/**
 * Remove one per-attempt staging directory and opportunistically prune its empty `wf-<hash>`
 * partition directory (ignoring ENOTEMPTY/ENOENT when a sibling retry is still active).
 */
export async function cleanupPerAttemptStagingDir(attemptDir: string): Promise<void> {
  await fs.rm(attemptDir, { recursive: true, force: true }).catch(() => undefined);
  const parentDir = path.dirname(attemptDir);
  if (path.basename(parentDir).startsWith('wf-')) {
    await fs.rmdir(parentDir).catch(() => undefined);
  }
}

/** Default size ceiling for untrusted model/agent staged JSON artifacts when callers do not pass a tighter cap. */
const DEFAULT_MAX_STAGED_BYTES = 2 * 1024 * 1024;
/** Explicit ceiling for staged `report_meta` JSON produced by `set-report-meta`. */
export const MAX_STAGED_REPORT_META_BYTES = 1 * 1024 * 1024;
/** Explicit ceiling for staged Playwright `auth-state.json` storage state. */
export const MAX_STAGED_AUTH_STATE_BYTES = 2 * 1024 * 1024;
/**
 * Explicit ceiling for host-rendered canonical deliverables staged per attempt before publish
 * promotion (e.g. full `report.json` with hundreds of joined findings and code locations).
 */
export const MAX_HOST_RENDERED_DELIVERABLE_BYTES = 64 * 1024 * 1024;

/**
 * Read up to `maxBytes` from an already-opened regular-file descriptor without loading an
 * unbounded payload into memory even if the file grows after `fstat()`.
 */
async function readBoundedUtf8(handle: fs.FileHandle, filename: string, maxBytes: number): Promise<string> {
  const chunks: Buffer[] = [];
  let total = 0;
  const chunkSize = Math.min(64 * 1024, Math.max(1024, maxBytes + 1));
  while (true) {
    const remaining = maxBytes - total + 1;
    const buf = Buffer.allocUnsafe(Math.min(chunkSize, remaining));
    const { bytesRead } = await handle.read(buf, 0, buf.length, null);
    if (bytesRead === 0) break;
    total += bytesRead;
    if (total > maxBytes) {
      throw new StagedArtifactError(
        'staged-file-too-large',
        `Refused to read staged artifact ${filename}: payload exceeds limit ${maxBytes} bytes.`,
      );
    }
    chunks.push(bytesRead === buf.length ? buf : buf.subarray(0, bytesRead));
  }
  return Buffer.concat(chunks, total).toString('utf8');
}

/**
 * Safely read a single regular file created inside a host-owned directory (e.g. a per-attempt
 * staging directory) without ever following symlinks or blocking on a FIFO/named pipe.
 *
 * Returns `null` ONLY when the file genuinely does not exist (`ENOENT`). Rejects symlinks
 * (`O_NOFOLLOW` / `ELOOP` + containment check), non-regular files (FIFOs, directories, devices)
 * via `O_NONBLOCK` + `fstat().isFile()`, and oversized payloads by throwing {@link StagedArtifactError}.
 */
export async function readStagedRegularFile(
  parentDir: string,
  filename: string,
  options?: { readonly deniedRoots?: readonly string[]; readonly maxBytes?: number },
): Promise<string | null> {
  if (filename === '' || filename === '.' || filename === '..' || path.basename(filename) !== filename) {
    throw new StagedArtifactError(
      'staged-file-unsafe',
      `Staged artifact name must be a single filename without directory separators: ${filename}`,
    );
  }
  const target = path.join(parentDir, filename);
  const safePath = await resolveSafeContainedPath(target, {
    allowedRoots: [parentDir],
    deniedRoots: options?.deniedRoots ?? [],
    strictChild: true,
  });
  if (safePath === undefined) {
    throw new StagedArtifactError(
      'staged-file-symlink',
      `Refused to read staged artifact ${filename}: path is a symlink or escapes its attempt staging directory.`,
    );
  }

  const maxBytes = options?.maxBytes ?? DEFAULT_MAX_STAGED_BYTES;
  const openFlags = fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW | (fsConstants.O_NONBLOCK ?? 0);
  let handle: fs.FileHandle | undefined;
  try {
    handle = await fs.open(safePath, openFlags);
    const stats = await handle.stat();
    if (!stats.isFile()) {
      throw new StagedArtifactError(
        'staged-file-not-regular',
        `Refused to read staged artifact ${filename}: target is not a regular file.`,
      );
    }
    if (stats.size > maxBytes) {
      throw new StagedArtifactError(
        'staged-file-too-large',
        `Refused to read staged artifact ${filename}: file size ${stats.size} exceeds limit ${maxBytes}.`,
      );
    }
    return await readBoundedUtf8(handle, filename, maxBytes);
  } catch (error) {
    if (error instanceof StagedArtifactError) throw error;
    const errno = error as NodeJS.ErrnoException;
    if (errno.code === 'ENOENT') return null;
    if (errno.code === 'ELOOP') {
      throw new StagedArtifactError(
        'staged-file-symlink',
        `Refused to read staged artifact ${filename}: kernel rejected symlink (ELOOP).`,
      );
    }
    throw error;
  } finally {
    if (handle !== undefined) {
      await handle.close().catch(() => undefined);
    }
  }
}

export type PublishOwnership =
  | { readonly owned: true }
  | {
      readonly owned: false;
      readonly reason: 'superseded' | 'already-published';
      readonly highestAttempt: number;
      readonly publishedAttempt?: number;
    };

interface FenceEntry {
  highestAttempt: number;
  publishedAttempt?: number;
  lockChain: Promise<void>;
}

/**
 * Monotonic per-target attempt fencing and publish serialization.
 *
 * Ensures that when Temporal starts retry attempt N+1 while attempt N is still finishing,
 * attempt N cannot overwrite or roll back attempt N+1's published files or checkpoint.
 */
export class AttemptPublishFence {
  private readonly entries = new Map<string, FenceEntry>();

  private getOrCreate(key: string): FenceEntry {
    let entry = this.entries.get(key);
    if (entry === undefined) {
      entry = { highestAttempt: 0, lockChain: Promise.resolve() };
      this.entries.set(key, entry);
    }
    return entry;
  }

  /** Record that `attemptNumber` has begun for `key`, superseding any lower attempt. */
  registerAttempt(key: string, attemptNumber: number): void {
    const entry = this.getOrCreate(key);
    if (attemptNumber > entry.highestAttempt) {
      entry.highestAttempt = attemptNumber;
    }
  }

  /**
   * Check whether `attemptNumber` still holds exclusive publish ownership for `key`.
   *
   * - `singlePublish` (default `true`, used by `report-draft`): once any attempt has published,
   *   no other attempt may publish a second draft checkpoint.
   * - `singlePublish: false` (used by `auth-state`): a strictly newer retry (`attemptNumber > publishedAttempt`
   *   and `attemptNumber >= highestAttempt`) may still take over and atomically replace `auth-state.json`,
   *   while any older attempt (`attemptNumber < highestAttempt` or `attemptNumber < publishedAttempt`)
   *   is always rejected as `superseded`.
   */
  checkOwnership(key: string, attemptNumber: number, options?: { readonly singlePublish?: boolean }): PublishOwnership {
    return evaluateOwnership(this.entries.get(key), attemptNumber, options);
  }

  /** Record that `attemptNumber` completed publication for `key`. */
  markPublished(key: string, attemptNumber: number): void {
    const entry = this.getOrCreate(key);
    entry.publishedAttempt = attemptNumber;
    if (attemptNumber > entry.highestAttempt) {
      entry.highestAttempt = attemptNumber;
    }
  }

  /** Serialize publish critical sections for `key` in FIFO order. */
  async withPublishLock<T>(key: string, fn: () => Promise<T>): Promise<T> {
    const entry = this.getOrCreate(key);
    const previous = entry.lockChain;
    let release!: () => void;
    entry.lockChain = new Promise<void>((resolve) => {
      release = resolve;
    });
    await previous;
    try {
      return await fn();
    } finally {
      release();
    }
  }
}

/** Process-wide attempt publish fence shared across report and auth-validation publish paths. */
export const publishFence = new AttemptPublishFence();

interface DurableFenceRecord {
  highestAttempt: number;
  publishedAttempt?: number;
}

const ATTEMPT_FENCES_FILENAME = '.attempt-fences.json';

function attemptFencesPath(internalPath: string): string {
  return path.join(path.resolve(internalPath), ATTEMPT_FENCES_FILENAME);
}

async function readDurableFences(internalPath: string): Promise<Record<string, DurableFenceRecord>> {
  const filePath = attemptFencesPath(internalPath);
  let raw: string;
  try {
    raw = await fs.readFile(filePath, 'utf8');
  } catch (error) {
    if ((error as NodeJS.ErrnoException)?.code === 'ENOENT') return {};
    throw error;
  }
  const parsed = JSON.parse(raw) as unknown;
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new StagedArtifactError(
      'corrupted-attempt-fences',
      'Corrupted durable attempt fence state: expected a JSON object.',
    );
  }
  const out: Record<string, DurableFenceRecord> = {};
  for (const [k, v] of Object.entries(parsed)) {
    if (!v || typeof v !== 'object') continue;
    const candidate = v as { highestAttempt?: unknown; publishedAttempt?: unknown };
    if (typeof candidate.highestAttempt !== 'number' || !Number.isInteger(candidate.highestAttempt)) continue;
    out[k] = {
      highestAttempt: candidate.highestAttempt,
      ...(typeof candidate.publishedAttempt === 'number' &&
        Number.isInteger(candidate.publishedAttempt) && { publishedAttempt: candidate.publishedAttempt }),
    };
  }
  return out;
}

async function writeDurableFences(internalPath: string, fences: Record<string, DurableFenceRecord>): Promise<void> {
  const filePath = attemptFencesPath(internalPath);
  await fs.mkdir(path.dirname(filePath), { recursive: true });
  await atomicWrite(filePath, `${JSON.stringify(fences, null, 2)}\n`, { mode: 0o600 });
}

function evaluateOwnership(
  entry: DurableFenceRecord | undefined,
  attemptNumber: number,
  options?: { readonly singlePublish?: boolean },
): PublishOwnership {
  if (entry === undefined) return { owned: true };
  const singlePublish = options?.singlePublish !== false;
  if (attemptNumber < entry.highestAttempt) {
    return {
      owned: false,
      reason: 'superseded',
      highestAttempt: entry.highestAttempt,
      ...(entry.publishedAttempt !== undefined && { publishedAttempt: entry.publishedAttempt }),
    };
  }
  if (entry.publishedAttempt !== undefined && entry.publishedAttempt !== attemptNumber) {
    if (singlePublish || attemptNumber < entry.publishedAttempt) {
      return {
        owned: false,
        reason: attemptNumber < entry.publishedAttempt ? 'superseded' : 'already-published',
        highestAttempt: entry.highestAttempt,
        publishedAttempt: entry.publishedAttempt,
      };
    }
  }
  return { owned: true };
}

/**
 * Record `attemptNumber` in `<internalPath>/.attempt-fences.json` so cross-worker Temporal retry
 * attempts see a single monotonic fence. Must be invoked inside `withWorkspaceLock`.
 */
export async function recordDurableAttemptFence(
  internalPath: string,
  key: string,
  attemptNumber: number,
): Promise<void> {
  const all = await readDurableFences(internalPath);
  const current = all[key];
  if (current !== undefined && attemptNumber <= current.highestAttempt) return;
  all[key] = {
    highestAttempt: Math.max(attemptNumber, current?.highestAttempt ?? 0),
    ...(current?.publishedAttempt !== undefined && { publishedAttempt: current.publishedAttempt }),
  };
  await writeDurableFences(internalPath, all);
}

/**
 * Check whether `attemptNumber` holds publish/rollback ownership across workers for `key`.
 * Must be invoked inside `withWorkspaceLock`.
 */
export async function checkDurableAttemptOwnership(
  internalPath: string,
  key: string,
  attemptNumber: number,
  options?: { readonly singlePublish?: boolean },
): Promise<PublishOwnership> {
  const all = await readDurableFences(internalPath);
  return evaluateOwnership(all[key], attemptNumber, options);
}

/**
 * Mark `attemptNumber` as having completed publication across workers for `key`.
 * Must be invoked inside `withWorkspaceLock`.
 */
export async function markDurableAttemptPublished(
  internalPath: string,
  key: string,
  attemptNumber: number,
): Promise<void> {
  const all = await readDurableFences(internalPath);
  const current = all[key];
  all[key] = {
    highestAttempt: Math.max(attemptNumber, current?.highestAttempt ?? 0),
    publishedAttempt: Math.max(attemptNumber, current?.publishedAttempt ?? 0),
  };
  await writeDurableFences(internalPath, all);
}
