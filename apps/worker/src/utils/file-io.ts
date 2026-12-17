// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * File I/O Utilities
 *
 * Core utility functions for file operations including atomic writes,
 * directory creation, and JSON file handling.
 */

import { randomBytes } from 'node:crypto';
import fs from 'node:fs/promises';
import {
  removePathUnderActiveWorkspaceLock,
  writeAtomicUnderActiveWorkspaceLock,
} from './workspace-lock.js';

/**
 * Ensure directory exists (idempotent, race-safe)
 */
export async function ensureDirectory(dirPath: string): Promise<void> {
  try {
    await fs.mkdir(dirPath, { recursive: true });
  } catch (error) {
    // Ignore EEXIST errors (race condition safe)
    if ((error as NodeJS.ErrnoException).code !== 'EEXIST') {
      throw error;
    }
  }
}

/**
 * Atomic write using temp file + rename pattern
 * Guarantees no partial writes or corruption on crash
 */
export async function atomicWrite(
  filePath: string,
  data: object | string | Uint8Array,
  options?: { readonly mode?: number },
): Promise<void> {
  const payload: string | Uint8Array =
    typeof data === 'string' || data instanceof Uint8Array ? data : JSON.stringify(data, null, 2);

  // When executing inside an OS workspace lock, perform temp-file write + fsync + replace directly
  // inside the `flock(LOCK_EX)`-holding helper process so lock loss can never leave a paused Node
  // caller able to execute `fs.rename` over a newer lock holder's file.
  if (await writeAtomicUnderActiveWorkspaceLock(filePath, payload, options)) {
    return;
  }

  // The temp file must sit next to filePath so the rename below stays on one filesystem;
  // POSIX only guarantees rename() is atomic within a single filesystem, not across mounts.
  // Use a unique per-invocation temp file and only unlink it if this call attempted to create it,
  // so a failed lock check never deletes another caller's in-flight temp file.
  const tempPath = `${filePath}.${process.pid}.${randomBytes(8).toString('hex')}.tmp`;
  let writeAttempted = false;
  const mode = options?.mode;

  try {
    // Write to exclusive per-invocation temp file
    writeAttempted = true;
    await (typeof payload === 'string'
      ? fs.writeFile(tempPath, payload, { encoding: 'utf8', flag: 'wx', ...(mode !== undefined && { mode }) })
      : fs.writeFile(tempPath, payload, { flag: 'wx', ...(mode !== undefined && { mode }) }));

    // Atomic rename (POSIX guarantee: atomic on same filesystem). A reader can only ever
    // observe the old complete file or the new complete file, never a truncated write.
    await fs.rename(tempPath, filePath);
    writeAttempted = false;
  } catch (error) {
    // Clean up temp file only if this invocation actually attempted to create it (and didn't hit EEXIST).
    if (writeAttempted && (error as NodeJS.ErrnoException | null)?.code !== 'EEXIST') {
      try {
        await fs.unlink(tempPath);
      } catch {
        // Ignore cleanup errors
      }
    }
    throw error;
  }
}

/**
 * Remove a file or directory, executing inside the `flock(LOCK_EX)`-holding helper process when an
 * OS workspace lock is active so a stale caller can never delete a newer lock holder's files.
 */
export async function atomicRemove(
  targetPath: string,
  options?: { readonly recursive?: boolean; readonly force?: boolean },
): Promise<void> {
  if (await removePathUnderActiveWorkspaceLock(targetPath, options)) {
    return;
  }
  await fs.rm(targetPath, options);
}

/**
 * Read and parse JSON file
 */
export async function readJson<T = unknown>(filePath: string): Promise<T> {
  const content = await fs.readFile(filePath, 'utf8');
  return JSON.parse(content) as T;
}

/**
 * Check if file exists
 */
export async function fileExists(filePath: string): Promise<boolean> {
  try {
    await fs.access(filePath);
    return true;
  } catch {
    return false;
  }
}
