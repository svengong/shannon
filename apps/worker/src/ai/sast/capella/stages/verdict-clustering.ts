// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * Deterministic file/module clustering and confined pre-extracted source slices for Capella
 * verdict stages (`review`, `critic`, `confirm`, `calibrate`).
 *
 * Replaces mega round-robin shards (`shardCount <= workers`) with bounded micro-sessions of
 * `<= VERDICT_MAX_CLUSTER_SIZE` findings that share primary source file or parent directory,
 * while keeping clustering completely independent of worker concurrency so checkpoints reuse
 * cleanly across worker-count changes.
 */

import path from 'node:path';
import type { CapellaFinding } from '../finding-types.js';
import { isNormalizedRepositoryPath, parseCodePath } from '../paths.js';
import { RepositoryConfinement } from '../tools/confinement.js';

export const VERDICT_MAX_CLUSTER_SIZE = 3;
export const VERDICT_SLICE_CONTEXT_LINES = 60;
export const VERDICT_SLICE_MAX_TOTAL_BYTES = 16 * 1024;

function compareCodeUnits(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

interface PrimaryAnchor {
  readonly file: string;
  readonly line: number;
}

function primaryAnchorOf(finding: CapellaFinding): PrimaryAnchor {
  const first = finding.code_paths[0] ?? '';
  const parsed = parseCodePath(first);
  if (parsed && isNormalizedRepositoryPath(parsed.file)) {
    return { file: parsed.file, line: parsed.line };
  }
  return { file: '__unlocated__', line: 0 };
}

function chunkOrdered<T>(items: readonly T[], maxSize: number): T[][] {
  const out: T[][] = [];
  for (let i = 0; i < items.length; i += maxSize) {
    out.push(items.slice(i, i + maxSize));
  }
  return out;
}

/**
 * Group findings deterministically into micro-session clusters (`1..maxClusterSize` findings)
 * by primary file first, then packing singleton files sharing a parent directory (`path.posix.dirname`).
 */
export function clusterFindingsForVerdicts(
  findings: readonly CapellaFinding[],
  options: { readonly maxClusterSize?: number | undefined } = {},
): CapellaFinding[][] {
  if (findings.length === 0) return [];
  const maxClusterSize = Math.max(1, Math.trunc(options.maxClusterSize ?? VERDICT_MAX_CLUSTER_SIZE));

  const byFile = new Map<string, Array<{ finding: CapellaFinding; line: number }>>();
  for (const finding of findings) {
    const anchor = primaryAnchorOf(finding);
    const list = byFile.get(anchor.file);
    if (list) {
      list.push({ finding, line: anchor.line });
    } else {
      byFile.set(anchor.file, [{ finding, line: anchor.line }]);
    }
  }

  const sortedFiles = [...byFile.keys()].sort(compareCodeUnits);
  const multiClusters: CapellaFinding[][] = [];
  const singletonsByDir = new Map<string, Array<{ file: string; finding: CapellaFinding }>>();

  for (const file of sortedFiles) {
    const entries = byFile.get(file)!;
    entries.sort((left, right) => {
      if (left.line !== right.line) return left.line - right.line;
      return compareCodeUnits(left.finding.id, right.finding.id);
    });
    const orderedFindings = entries.map((e) => e.finding);
    if (orderedFindings.length > 1 || file === '__unlocated__') {
      multiClusters.push(...chunkOrdered(orderedFindings, maxClusterSize));
    } else {
      const dir = path.posix.dirname(file);
      const bucket = singletonsByDir.get(dir);
      if (bucket) {
        bucket.push({ file, finding: orderedFindings[0]! });
      } else {
        singletonsByDir.set(dir, [{ file, finding: orderedFindings[0]! }]);
      }
    }
  }

  const dirClusters: CapellaFinding[][] = [];
  for (const dir of [...singletonsByDir.keys()].sort(compareCodeUnits)) {
    const entries = singletonsByDir.get(dir)!;
    entries.sort((left, right) => {
      const fileOrder = compareCodeUnits(left.file, right.file);
      return fileOrder !== 0 ? fileOrder : compareCodeUnits(left.finding.id, right.finding.id);
    });
    dirClusters.push(...chunkOrdered(entries.map((e) => e.finding), maxClusterSize));
  }

  const allClusters = [...multiClusters, ...dirClusters];
  allClusters.sort((left, right) => {
    const leftKey = `${primaryAnchorOf(left[0]!).file}\0${left[0]!.id}`;
    const rightKey = `${primaryAnchorOf(right[0]!).file}\0${right[0]!.id}`;
    return compareCodeUnits(leftKey, rightKey);
  });
  return allClusters;
}

interface LineWindow {
  readonly start: number;
  readonly end: number;
}

function mergeLineWindows(windows: readonly LineWindow[]): LineWindow[] {
  if (windows.length === 0) return [];
  const sorted = [...windows].sort((a, b) => (a.start !== b.start ? a.start - b.start : a.end - b.end));
  const merged: LineWindow[] = [sorted[0]!];
  for (let i = 1; i < sorted.length; i++) {
    const prev = merged[merged.length - 1]!;
    const curr = sorted[i]!;
    if (curr.start <= prev.end + 1) {
      merged[merged.length - 1] = { start: prev.start, end: Math.max(prev.end, curr.end) };
    } else {
      merged.push(curr);
    }
  }
  return merged;
}

/**
 * Extract line-numbered `±contextLines` snippets around cited `code_paths` strictly through
 * `RepositoryConfinement`, honoring `codePathAvoids` and `.shannon/**` confinement boundaries.
 */
export async function extractConfinedCodeSlices(options: {
  readonly repoPath: string;
  readonly deniedPaths: readonly string[];
  readonly findings: readonly CapellaFinding[];
  readonly contextLines?: number | undefined;
  readonly maxTotalBytes?: number | undefined;
}): Promise<string> {
  const contextLines = Math.max(5, Math.trunc(options.contextLines ?? VERDICT_SLICE_CONTEXT_LINES));
  const maxTotalBytes = Math.max(1024, Math.trunc(options.maxTotalBytes ?? VERDICT_SLICE_MAX_TOTAL_BYTES));

  const windowsByFile = new Map<string, LineWindow[]>();
  for (const finding of options.findings) {
    for (const rawPath of finding.code_paths) {
      const parsed = parseCodePath(rawPath);
      if (!parsed || !isNormalizedRepositoryPath(parsed.file)) continue;
      const win: LineWindow = {
        start: Math.max(1, parsed.line - contextLines),
        end: parsed.line + contextLines,
      };
      const existing = windowsByFile.get(parsed.file);
      if (existing) existing.push(win);
      else windowsByFile.set(parsed.file, [win]);
    }
  }
  if (windowsByFile.size === 0) return '';

  let confinement: RepositoryConfinement;
  try {
    confinement = await RepositoryConfinement.create({
      repositoryRoot: options.repoPath,
      deniedPaths: [...options.deniedPaths, '.shannon/**', '.playwright/**'],
    });
  } catch {
    return '';
  }

  const parts: string[] = [];
  let usedBytes = 0;

  for (const file of [...windowsByFile.keys()].sort(compareCodeUnits)) {
    if (usedBytes >= maxTotalBytes) break;
    try {
      const budget = confinement.createBudget();
      const resolved = await confinement.resolveExisting(file, false, budget);
      const confined = await confinement.readResolvedFile(resolved, budget);
      confinement.checkBudget(budget);
      if (confined.bytes.includes(0)) continue;

      const lines = confined.bytes.toString('utf8').replace(/\r\n?/gu, '\n').split('\n');
      const windows = mergeLineWindows(windowsByFile.get(file)!);
      for (const win of windows) {
        const clampedStart = Math.max(1, Math.min(win.start, lines.length));
        const clampedEnd = Math.min(lines.length, win.end);
        if (clampedEnd < clampedStart) continue;
        const snippetLines: string[] = [];
        for (let lineNo = clampedStart; lineNo <= clampedEnd; lineNo++) {
          snippetLines.push(`${lineNo}| ${lines[lineNo - 1] ?? ''}`);
        }
        const block = `### ${file} (lines ${clampedStart}-${clampedEnd})\n${snippetLines.join('\n')}`;
        const blockBytes = Buffer.byteLength(block, 'utf8') + 2;
        if (usedBytes + blockBytes > maxTotalBytes && parts.length > 0) {
          break;
        }
        parts.push(block);
        usedBytes += blockBytes;
      }
    } catch {
      // Denied by confinement, missing file, or unreadable: omit silently and let agent fall back.
    }
  }

  if (parts.length === 0) return '';
  return [
    `## Host pre-extracted source slices (±${contextLines} lines)`,
    '',
    'These confined slices cover the cited `code_paths` windows. Call `read(path, offset, limit)` for wider context or the entire file whenever uncertain or following cross-file edges.',
    '',
    '<capella_preextracted_code_slices>',
    parts.join('\n\n'),
    '</capella_preextracted_code_slices>',
  ].join('\n');
}
