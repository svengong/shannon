// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * Deterministic repository scale inspection for L0 adaptive fan-out (`pre-recon` / `recon`).
 * Prevents spawning 11 cold sessions on tiny repositories while preserving parallelism on
 * medium/large codebases.
 */

import fs from 'node:fs/promises';
import path from 'node:path';

export const ADAPTIVE_L0_ENV = 'SHANNON_ADAPTIVE_L0';
export type RepoScaleTier = 'tiny' | 'medium' | 'large';

export interface RepoScaleInfo {
  readonly sourceFiles: number;
  readonly totalLoc: number;
  readonly scaleTier: RepoScaleTier;
}

const IGNORED_DIRS = new Set([
  '.git',
  '.shannon',
  '.playwright',
  '.playwright-cli',
  'node_modules',
  'vendor',
  'dist',
  'build',
  'out',
  'coverage',
  '__pycache__',
  '.venv',
  'venv',
  'target',
]);

const MAX_COUNTED_FILE_BYTES = 512 * 1024;
const TINY_MAX_FILES = 30;
const TINY_MAX_LOC = 3_000;
const MEDIUM_MAX_FILES = 250;
const MEDIUM_MAX_LOC = 40_000;

export function classifyRepositoryScale(sourceFiles: number, totalLoc: number): RepoScaleTier {
  if (sourceFiles < TINY_MAX_FILES && totalLoc < TINY_MAX_LOC) return 'tiny';
  if (sourceFiles <= MEDIUM_MAX_FILES && totalLoc <= MEDIUM_MAX_LOC) return 'medium';
  return 'large';
}

export async function inspectRepositoryScale(repoPath: string): Promise<RepoScaleInfo> {
  let sourceFiles = 0;
  let totalLoc = 0;

  async function walk(dir: string): Promise<void> {
    let entries;
    try {
      entries = await fs.readdir(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;
      const fullPath = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (IGNORED_DIRS.has(entry.name)) continue;
        await walk(fullPath);
        continue;
      }
      if (!entry.isFile()) continue;
      let stat;
      try {
        stat = await fs.stat(fullPath);
      } catch {
        continue;
      }
      if (stat.size === 0 || stat.size > MAX_COUNTED_FILE_BYTES) continue;
      let buf: Buffer;
      try {
        buf = await fs.readFile(fullPath);
      } catch {
        continue;
      }
      // Skip binary files (NUL byte heuristic).
      if (buf.includes(0)) continue;
      sourceFiles += 1;
      let lines = 1;
      for (let i = 0; i < buf.length; i++) {
        if (buf[i] === 0x0a) lines += 1;
      }
      totalLoc += lines;
    }
  }

  await walk(repoPath);
  return {
    sourceFiles,
    totalLoc,
    scaleTier: classifyRepositoryScale(sourceFiles, totalLoc),
  };
}

export function resolveAdaptiveL0Concurrency(
  _stage: 'pre-recon' | 'recon',
  requestedConcurrency: number,
  scale: RepoScaleInfo,
): number {
  const normalized = Math.max(1, Math.trunc(requestedConcurrency));
  const raw = process.env[ADAPTIVE_L0_ENV]?.trim().toLowerCase();
  if (raw === '0' || raw === 'false') return normalized;
  if (scale.scaleTier === 'tiny') return 1;
  if (scale.scaleTier === 'medium') return Math.min(normalized, 3);
  return normalized;
}
