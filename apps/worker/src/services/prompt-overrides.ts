// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * Global hot-editable prompt override persistence and run-snapshot archiving.
 *
 * Precedence:
 *   SHANNON_PROMPT_OVERRIDES_DIR/<safeId>.json (when configured and present) > built-in prompt assets.
 *
 * Keeping one global override store (rather than per-branch overrides) keeps prompt tuning simple
 * and deterministic, while every scan / branch run can archive an immutable PromptRunSnapshot of
 * the exact overrides it ran with.
 */

import { createHash, randomUUID } from 'node:crypto';
import fs from 'node:fs';
import { mkdir, open, readdir, rename, rm } from 'node:fs/promises';
import path from 'node:path';
import type {
  PromptOverrideRecord,
  PromptOverrideSnapshotEntry,
  PromptRunSnapshot,
} from '@shannon/contracts';

export const PROMPT_OVERRIDES_ENV = 'SHANNON_PROMPT_OVERRIDES_DIR';

const SAFE_PROMPT_ID_RE = /^[A-Za-z0-9._:/-]+$/;

/** Compute SHA-256 hex digest for UTF-8 content. */
export function sha256Text(text: string): string {
  return createHash('sha256').update(text, 'utf8').digest('hex');
}

/** Resolve the active global prompt override directory, if configured. */
export function resolvePromptOverridesDir(explicitDir?: string): string | undefined {
  const candidate = explicitDir ?? process.env[PROMPT_OVERRIDES_ENV];
  if (typeof candidate !== 'string') return undefined;
  const trimmed = candidate.trim();
  if (trimmed.length === 0) return undefined;
  return path.isAbsolute(trimmed)
    ? path.normalize(trimmed)
    : path.resolve(process.env.SHANNON_WORKER_ROOT ?? process.cwd(), trimmed);
}

/** Map an arbitrary catalog prompt id (e.g. `sast.capella.review` or `shared/_rules`) to an injective flat filename. */
export function safePromptOverrideFilename(promptId: string): string {
  if (!SAFE_PROMPT_ID_RE.test(promptId) || promptId.startsWith('.') || promptId.includes('..') || promptId.startsWith('/')) {
    throw new RangeError(`Unsafe promptId for override storage: ${promptId}`);
  }
  const encoded = promptId.replace(/%/g, '%25').replace(/\//g, '%2F').replace(/:/g, '%3A');
  return `${encoded}.json`;
}

function readConfinedRegularFileSync(filePath: string): string | undefined {
  let lst;
  try {
    lst = fs.lstatSync(filePath);
  } catch {
    return undefined;
  }
  if (lst.isSymbolicLink() || !lst.isFile()) return undefined;
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0);
  let fd: number | undefined;
  try {
    fd = fs.openSync(filePath, flags);
    return fs.readFileSync(fd, 'utf8');
  } catch {
    return undefined;
  } finally {
    if (fd !== undefined) {
      try {
        fs.closeSync(fd);
      } catch {
        // Ignore close error
      }
    }
  }
}

function assertOwnedFile(rootDir: string, filePath: string): void {
  const root = path.resolve(rootDir);
  const target = path.resolve(filePath);
  const rel = path.relative(root, target);
  if (rel === '' || rel.startsWith('..') || path.isAbsolute(rel)) {
    throw new RangeError(`Prompt override path escapes override directory: ${filePath}`);
  }
}

function isValidOverrideRecord(value: unknown, expectedPromptId?: string): value is PromptOverrideRecord {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const rec = value as Record<string, unknown>;
  if (rec.schema_version !== 1) return false;
  if (typeof rec.prompt_id !== 'string' || rec.prompt_id.length === 0) return false;
  if (expectedPromptId !== undefined && rec.prompt_id !== expectedPromptId) return false;
  if (typeof rec.updated_at !== 'string' || typeof rec.base_sha256 !== 'string') return false;
  if (rec.system_prompt !== undefined && typeof rec.system_prompt !== 'string') return false;
  if (rec.user_template !== undefined && typeof rec.user_template !== 'string') return false;
  return rec.system_prompt !== undefined || rec.user_template !== undefined;
}

/**
 * Synchronous read helper used by template loaders (Capella Handlebars loader runs sync, and async
 * loaders can call it cleanly without duplicating validation logic). Returns undefined on miss or
 * malformed file so callers safely fall back to built-in prompt assets unless strictly parsed.
 */
export function readPromptOverrideSync(promptId: string, explicitDir?: string): PromptOverrideRecord | undefined {
  const dir = resolvePromptOverridesDir(explicitDir);
  if (!dir) return undefined;
  let filename: string;
  try {
    filename = safePromptOverrideFilename(promptId);
  } catch {
    return undefined;
  }
  const targetPath = path.join(dir, filename);
  assertOwnedFile(dir, targetPath);
  const raw = readConfinedRegularFileSync(targetPath);
  if (raw === undefined) return undefined;
  try {
    const parsed: unknown = JSON.parse(raw);
    return isValidOverrideRecord(parsed, promptId) ? parsed : undefined;
  } catch {
    return undefined;
  }
}

export async function readPromptOverride(
  promptId: string,
  explicitDir?: string,
): Promise<PromptOverrideRecord | undefined> {
  return readPromptOverrideSync(promptId, explicitDir);
}

/** Atomically write or update one global prompt override record on disk. */
export async function writePromptOverride(record: PromptOverrideRecord, overrideDir: string): Promise<string> {
  const dir = resolvePromptOverridesDir(overrideDir);
  if (!dir) {
    throw new Error('Prompt override directory is required');
  }
  if (!isValidOverrideRecord(record)) {
    throw new RangeError(`Invalid prompt override record for ${String((record as { prompt_id?: unknown })?.prompt_id)}`);
  }
  const finalPath = path.join(dir, safePromptOverrideFilename(record.prompt_id));
  assertOwnedFile(dir, finalPath);
  await mkdir(dir, { recursive: true });
  const tempPath = path.join(dir, `.${path.basename(finalPath)}.${process.pid}.${randomUUID()}.tmp`);
  let handle: Awaited<ReturnType<typeof open>> | undefined;
  const bytes = `${JSON.stringify(record, null, 2)}\n`;
  try {
    handle = await open(tempPath, 'wx', 0o644);
    await handle.writeFile(bytes, 'utf8');
    await handle.sync();
    await handle.close();
    handle = undefined;
    await rename(tempPath, finalPath);
    return finalPath;
  } catch (error) {
    await handle?.close().catch(() => undefined);
    await rm(tempPath, { force: true }).catch(() => undefined);
    throw error;
  }
}

/** Remove a prompt override so execution falls back to the built-in template. */
export async function deletePromptOverride(promptId: string, overrideDir: string): Promise<boolean> {
  const dir = resolvePromptOverridesDir(overrideDir);
  if (!dir) return false;
  const finalPath = path.join(dir, safePromptOverrideFilename(promptId));
  assertOwnedFile(dir, finalPath);
  const existed = fs.existsSync(finalPath);
  await rm(finalPath, { force: true });
  return existed;
}

/** List all active override records in deterministic prompt_id order. */
export async function listPromptOverrides(explicitDir?: string): Promise<PromptOverrideRecord[]> {
  const dir = resolvePromptOverridesDir(explicitDir);
  if (!dir || !fs.existsSync(dir)) return [];
  const entries = await readdir(dir, { withFileTypes: true });
  const records: PromptOverrideRecord[] = [];
  for (const entry of entries) {
    if (entry.isSymbolicLink() || !entry.isFile() || !entry.name.endsWith('.json') || entry.name.startsWith('.')) {
      continue;
    }
    const fullPath = path.join(dir, entry.name);
    const raw = readConfinedRegularFileSync(fullPath);
    if (raw === undefined) continue;
    try {
      const parsed: unknown = JSON.parse(raw);
      if (isValidOverrideRecord(parsed)) {
        records.push(parsed);
      }
    } catch {
      // Ignore corrupt override artifacts while listing.
    }
  }
  records.sort((a, b) => (a.prompt_id < b.prompt_id ? -1 : a.prompt_id > b.prompt_id ? 1 : 0));
  return records;
}

/** Capture an immutable snapshot of active global overrides at the start of a scan / branch run. */
export async function capturePromptRunSnapshot(explicitDir?: string): Promise<PromptRunSnapshot> {
  const records = await listPromptOverrides(explicitDir);
  const overrides: PromptOverrideSnapshotEntry[] = records.map((rec) => {
    const effectiveSha = sha256Text(
      JSON.stringify({ system_prompt: rec.system_prompt ?? null, user_template: rec.user_template ?? null }),
    );
    return {
      prompt_id: rec.prompt_id,
      updated_at: rec.updated_at,
      base_sha256: rec.base_sha256,
      effective_sha256: effectiveSha,
      ...(rec.system_prompt !== undefined && { system_prompt: rec.system_prompt }),
      ...(rec.user_template !== undefined && { user_template: rec.user_template }),
    };
  });
  const snapshotSha = sha256Text(JSON.stringify(overrides));
  return {
    schema_version: 1,
    captured_at: new Date().toISOString(),
    snapshot_sha256: snapshotSha,
    override_count: overrides.length,
    overrides,
  };
}
