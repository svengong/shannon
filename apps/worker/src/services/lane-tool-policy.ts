// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * Which files a lane instance's tools may touch, decided on resolved real paths.
 *
 * This is the inner layer of the lane boundary, and it is deliberately the *weaker* one. The
 * enforced boundary is the kernel's, built in `services/lane-enclave.ts`, which hands a session a
 * filesystem where the class queue, sibling artifacts and the deliverables Git repository are
 * simply absent. This module exists so that the same rules are also applied before a tool call
 * leaves the worker, which
 *
 * - keeps an instance honest when the enclosure is unavailable for a reason the probe could not see;
 * - turns a would-be sibling read into a stated refusal instead of an unexplained missing file;
 * - covers the tools that never spawn a process (read/ls/grep/find/write/edit), which the shell
 *   enclosure alone would not constrain because they run in-process.
 *
 * Rules are evaluated against `realpath`, not against the string the model wrote: a `..` segment, a
 * symlink or a trailing `/.` must not be able to name a denied file while looking like an allowed
 * one, and a path that cannot be resolved is a refusal rather than a pass.
 *
 * Deliberately free of value imports so `node --test` type stripping can load it.
 */

import { lstat, readlink, realpath } from 'node:fs/promises';
import path from 'node:path';

/** The deliverable names every stage may read, relative to the published deliverables directory. */
export const LANE_SHARED_DELIVERABLES = [
  'pre_recon_deliverable.md',
  'recon_deliverable.md',
  'injection_analysis_deliverable.md',
  'xss_analysis_deliverable.md',
  'auth_analysis_deliverable.md',
  'authz_analysis_deliverable.md',
  'ssrf_analysis_deliverable.md',
] as const;

/** Suffixes that make a file class-level publication rather than an instance's own work. */
const PUBLISHED_SUFFIXES = ['_exploit_collector.json', '_exploitation_evidence.md', '_exploit_receipt.json'] as const;

/** Exploitation queues: the class queue and every instance slice, all denied by default. */
const QUEUE_PATTERN = /_exploitation_queue(?:\.shard-\d+)?\.json$/;

export interface LaneToolPolicyInput {
  /** The scanned repository root. */
  readonly repositoryRoot: string;
  /** Directory the class publishes into, inside the repository. */
  readonly deliverablesDir: string;
  /** This instance's private directory, outside the repository. Absent for non-exploit boundaries. */
  readonly privateDir?: string;
  /** This instance's own queue slice (or class queue for confined single-instance exploit). */
  readonly ownQueuePath?: string;
  /**
   * Explicit allowlist of filenames readable directly inside {@link deliverablesDir}.
   * Defaults to {@link LANE_SHARED_DELIVERABLES}. Used by `report` and analysis boundaries so each
   * stage sees only its declared published inputs (e.g. `comprehensive_security_assessment_report.md`
   * for `report`, never exploitation queues, collectors, receipts, or `lane-private`).
   */
  readonly allowedDeliverables?: readonly string[];
  /**
   * Additional directories readable (read-only) by this session, e.g. `.shannon/deliverables/schemas`
   * for downstream analysis agents. Every entry is validated against symlinks and root containment.
   */
  readonly readableDirs?: readonly string[];
  /**
   * Additional directories this session may read AND write, e.g. `.shannon/deliverables/schemas` for
   * `pre-recon`, `.shannon/scratchpad`, or the report agent's dedicated per-attempt staging dir.
   * Every entry is validated against symlinks, root containment, and {@link deniedRoots}.
   */
  readonly writableDirs?: readonly string[];
  /**
   * Explicit non-repository anchor roots allowed to contain {@link writableDirs} / {@link readableDirs}
   * (e.g. the per-session `report-meta` base directory). Entries outside `repositoryRoot` are
   * rejected unless strictly contained in one of these roots (and disjoint from {@link deniedRoots}).
   */
  readonly allowedExternalRoots?: readonly string[];
  /**
   * Explicit files outside {@link allowedDeliverables} that this confined session may read
   * (e.g. `auth-state.json` inside `.shannon/` or the Playwright `SKILL.md`).
   */
  readonly readableFiles?: readonly string[];
  /**
   * Roots that MUST NEVER be reachable through any auxiliary directory or mount (e.g. `lane-private`).
   */
  readonly deniedRoots?: readonly string[];
  /**
   * Subset of {@link deniedRoots} used when validating {@link allowedExternalRoots} and
   * {@link writableDirs}/{@link readableDirs}. Defaults to {@link deniedRoots}. Separate so
   * `report` / `auth-validation` can permit a dedicated staging subdirectory inside `internalPath`
   * while still blocking `internalPath` (`session.json`, `workflow.log`, etc.) elsewhere.
   */
  readonly externalDeniedRoots?: readonly string[];
  /**
   * Roots that MUST NEVER be written by in-process tools (e.g. a per-instance read-only
   * `inputs/` snapshot directory nested inside `privateDir`).
   */
  readonly deniedWriteRoots?: readonly string[];
}

export type LaneToolDecision =
  | { readonly allowed: true; readonly realPath: string }
  | { readonly allowed: false; readonly reason: string };

export interface LaneToolPolicy {
  /** `read`/`grep`/`find`/`ls` style access: the scanned tree, shared inputs, own private files. */
  checkRead(requestedPath: string): Promise<LaneToolDecision>;
  /** `write`/`edit` style access: only this instance's private directory. */
  checkWrite(requestedPath: string): Promise<LaneToolDecision>;
  /** Directory listings: a denied child must not be enumerable through its parent. */
  listableEntries(directory: string, entries: readonly string[]): readonly string[];
}

function isInside(root: string, candidate: string): boolean {
  const relative = path.relative(root, candidate);
  return relative === '' || (!relative.startsWith('..') && !path.isAbsolute(relative));
}

function denied(reason: string): LaneToolDecision {
  return { allowed: false, reason };
}

/**
 * Where a symlink points, resolved as far as it can be.
 *
 * Returns `undefined` when the path is not a link. A link is followed once: chains are followed by
 * recursing through the same resolver until a non-link is reached.
 */
const MAX_SYMLINK_DEPTH = 40;

async function linkTarget(candidate: string, visited: Set<string> = new Set()): Promise<string | undefined> {
  const normalized = path.resolve(candidate);
  if (visited.has(normalized) || visited.size >= MAX_SYMLINK_DEPTH) return undefined;
  visited.add(normalized);
  const stats = await lstat(normalized).catch(() => undefined);
  if (stats === undefined || !stats.isSymbolicLink()) return undefined;
  const target = await readlink(normalized).catch(() => undefined);
  if (target === undefined) return undefined;
  const absolute = path.resolve(path.dirname(normalized), target);
  return (await linkTarget(absolute, visited)) ?? absolute;
}

async function realOrResolved(candidate: string): Promise<string> {
  try {
    return await realpath(candidate);
  } catch {
    return path.resolve(candidate);
  }
}

export interface ContainedPathOptions {
  /** Anchor roots that the target MUST reside inside. */
  readonly allowedRoots: readonly string[];
  /** Forbidden roots (e.g. `lane-private`) that the target MUST NOT overlap. */
  readonly deniedRoots?: readonly string[];
  /** Reject when the target equals an allowed root itself (default: true). */
  readonly strictChild?: boolean;
}

/**
 * Resolve a path ONLY if it stays contained inside one of `allowedRoots`, has NO symlink on itself
 * or any intermediate path component strictly below that anchor root, and does NOT overlap any
 * `deniedRoots`.
 *
 * Returns the resolved real path when safe, or `undefined` when rejected. Shared by both the
 * in-process tool policy (`laneToolPolicy`) and the kernel mount builder (`activities.ts`) so a
 * symlinked auxiliary directory (e.g. `.shannon/deliverables/schemas -> /outside`) can never be
 * authorized for tools OR bind-mounted into `bwrap`.
 */
export async function resolveSafeContainedPath(
  candidate: string,
  options: ContainedPathOptions,
): Promise<string | undefined> {
  const strictChild = options.strictChild !== false;
  const lexicalCandidate = path.resolve(candidate);
  const resolvedDenied = await Promise.all((options.deniedRoots ?? []).map((root) => realOrResolved(root)));

  for (const rawRoot of options.allowedRoots) {
    const lexicalRoot = path.resolve(rawRoot);
    const resolvedRoot = await realOrResolved(rawRoot);

    let matchedBase: string | undefined;
    if (isInside(lexicalRoot, lexicalCandidate)) {
      matchedBase = lexicalRoot;
    } else if (isInside(resolvedRoot, lexicalCandidate)) {
      matchedBase = resolvedRoot;
    }
    if (matchedBase === undefined) continue;

    const rel = path.relative(matchedBase, lexicalCandidate);
    if (rel === '' && strictChild) continue;

    // Inspect every component strictly below the anchor root with `lstat` so neither the target
    // itself nor any intermediate segment can redirect outside the anchor via a symlink.
    if (rel !== '') {
      const segments = rel.split(path.sep);
      let cursor = matchedBase;
      let hasSymlink = false;
      for (const segment of segments) {
        cursor = path.join(cursor, segment);
        const stats = await lstat(cursor).catch(() => undefined);
        if (stats !== undefined && stats.isSymbolicLink()) {
          hasSymlink = true;
          break;
        }
      }
      if (hasSymlink) continue;
    }

    let resolvedCandidate: string;
    try {
      resolvedCandidate = await realpath(lexicalCandidate);
    } catch {
      const linked = await linkTarget(lexicalCandidate);
      if (linked !== undefined) continue;
      try {
        const parentReal = await realpath(path.dirname(lexicalCandidate));
        resolvedCandidate = path.join(parentReal, path.basename(lexicalCandidate));
      } catch {
        resolvedCandidate = rel === '' ? resolvedRoot : path.join(resolvedRoot, rel);
      }
    }

    if (!isInside(resolvedRoot, resolvedCandidate)) continue;
    if (strictChild && resolvedCandidate === resolvedRoot) continue;
    if (resolvedDenied.some((denied) => isInside(denied, resolvedCandidate) || isInside(resolvedCandidate, denied))) {
      continue;
    }
    return resolvedCandidate;
  }

  return undefined;
}

/**
 * Build the policy for one instance.
 *
 * The roots are resolved through `realpath` before any rule is evaluated: a temporary directory on
 * macOS is `/tmp`, which is a symlink to `/private/tmp`, so comparing a resolved candidate against an
 * unresolved root would either deny a legitimate file or, worse, let a resolved denial slip past.
 */
export async function laneToolPolicy(input: LaneToolPolicyInput): Promise<LaneToolPolicy> {
  const repositoryRoot = await realOrResolved(input.repositoryRoot);
  const deliverablesDir = await realOrResolved(input.deliverablesDir);
  const deliverablesLexical = path.resolve(input.deliverablesDir);
  const privateDir = input.privateDir === undefined ? undefined : await realOrResolved(input.privateDir);
  const deniedRoots = await Promise.all((input.deniedRoots ?? []).map((root) => realOrResolved(root)));
  const deniedWriteRoots = await Promise.all((input.deniedWriteRoots ?? []).map((root) => realOrResolved(root)));
  const externalDeniedRoots = await Promise.all(
    (input.externalDeniedRoots ?? input.deniedRoots ?? []).map((root) => realOrResolved(root)),
  );

  // Validate external roots: an external anchor must not itself be a symlink and must not overlap
  // any external-denied root (such as `lane-private` or `internalPath/deliverables`).
  const validExternalRoots: string[] = [];
  for (const rawExternal of input.allowedExternalRoots ?? []) {
    const extStats = await lstat(path.resolve(rawExternal)).catch(() => undefined);
    if (extStats !== undefined && extStats.isSymbolicLink()) continue;
    const resolvedExternal = await realOrResolved(rawExternal);
    if (
      externalDeniedRoots.some((denied) => isInside(denied, resolvedExternal) || isInside(resolvedExternal, denied))
    ) {
      continue;
    }
    validExternalRoots.push(rawExternal);
  }

  const auxAllowedRoots = [input.repositoryRoot, ...validExternalRoots];
  const filterAuxDirs = async (dirs: readonly string[] | undefined): Promise<string[]> => {
    const validated: string[] = [];
    for (const dir of dirs ?? []) {
      const safe = await resolveSafeContainedPath(dir, {
        allowedRoots: auxAllowedRoots,
        deniedRoots: input.externalDeniedRoots ?? input.deniedRoots ?? [],
        strictChild: true,
      });
      // Never authorize deliverablesDir itself as a blanket writable/readable auxiliary directory.
      if (safe !== undefined && safe !== deliverablesDir) {
        validated.push(safe);
      }
    }
    return validated;
  };

  const writableDirs = await filterAuxDirs(input.writableDirs);
  const readableDirs = await filterAuxDirs(input.readableDirs);
  const readableFiles = new Set<string>();
  for (const rawFile of input.readableFiles ?? []) {
    const fileStats = await lstat(path.resolve(rawFile)).catch(() => undefined);
    if (fileStats !== undefined && fileStats.isSymbolicLink()) continue;
    const resolvedFile = await realOrResolved(rawFile);
    if (externalDeniedRoots.some((denied) => isInside(denied, resolvedFile) || isInside(resolvedFile, denied))) {
      continue;
    }
    readableFiles.add(resolvedFile);
  }

  let ownQueue: string | undefined;
  if (input.ownQueuePath !== undefined) {
    if (privateDir !== undefined) {
      ownQueue = path.join(privateDir, path.basename(input.ownQueuePath));
    } else {
      // Confined single-instance exploit session (e.g. sharding disabled on a resumed workspace
      // with leftover `lane-private`): allow reading ONLY this class's own non-symlink queue file
      // directly inside `deliverablesDir`.
      const safeQueue = await resolveSafeContainedPath(input.ownQueuePath, {
        allowedRoots: [input.deliverablesDir],
        deniedRoots: input.deniedRoots ?? [],
        strictChild: true,
      });
      if (safeQueue !== undefined && path.dirname(safeQueue) === deliverablesDir) {
        ownQueue = safeQueue;
      }
    }
  }
  const ownQueueNamer = ownQueue === undefined ? undefined : path.basename(ownQueue);
  const deliverableNames = input.allowedDeliverables ?? LANE_SHARED_DELIVERABLES;
  const allowedDeliverableNameSet = new Set<string>(deliverableNames);
  const sharedInputs = new Set(deliverableNames.map((name) => path.join(deliverablesDir, name)));
  const allowedDeliverableChildDirs = new Set<string>();
  for (const dir of [...writableDirs, ...readableDirs]) {
    const rel = path.relative(deliverablesDir, dir);
    if (rel !== '' && !rel.startsWith('..') && !path.isAbsolute(rel)) {
      const top = rel.split(path.sep)[0];
      if (top) allowedDeliverableChildDirs.add(top);
    }
  }

  /**
   * Resolve a path the way the filesystem will, walking up to the DEEPEST EXISTING ANCESTOR when
   * trailing path components do not exist yet.
   *
   * Why a single parent check is not enough: for `allowed/symlink-to-denied/missing-dir/file.txt`,
   * both the file AND its immediate parent are absent, so falling back to the lexical path would
   * see `allowed/...` and authorize `mkdir -p` + write straight through `symlink-to-denied`.
   * Walking up to the deepest existing ancestor resolves `allowed/symlink-to-denied` to `/denied`
   * and rejoins `missing-dir/file.txt`, so `judge` immediately denies it.
   */
  async function resolveDeepestExisting(absolutePath: string, depth: number = 0): Promise<string | undefined> {
    if (depth > 16) return undefined;
    let cursor = path.resolve(absolutePath);
    const trailing: string[] = [];

    while (true) {
      const stats = await lstat(cursor).catch(() => undefined);
      if (stats !== undefined) {
        try {
          const realBase = await realpath(cursor);
          return trailing.length === 0 ? realBase : path.join(realBase, ...trailing.reverse());
        } catch {
          // Existing entry whose `realpath` failed: dangling symlink (or unreadable target).
          // Judge the symlink's resolved target, never its lexical name.
          const linked = await linkTarget(cursor);
          if (linked === undefined) return undefined;
          const resolvedTarget = await resolveDeepestExisting(linked, depth + 1);
          if (resolvedTarget === undefined) return undefined;
          return trailing.length === 0 ? resolvedTarget : path.join(resolvedTarget, ...trailing.reverse());
        }
      }

      const parent = path.dirname(cursor);
      if (parent === cursor) {
        // Reached filesystem root without finding any existing ancestor (unreachable on POSIX).
        return undefined;
      }
      trailing.push(path.basename(cursor));
      cursor = parent;
    }
  }

  async function resolve(requestedPath: string): Promise<string | undefined> {
    const absolute = path.resolve(repositoryRoot, requestedPath);
    return resolveDeepestExisting(absolute);
  }

  async function judge(candidate: string, mode: 'read' | 'write'): Promise<LaneToolDecision> {
    const isProtectedClassArtifact =
      QUEUE_PATTERN.test(path.basename(candidate)) || PUBLISHED_SUFFIXES.some((suffix) => candidate.endsWith(suffix));

    if (mode === 'write') {
      if (deniedWriteRoots.some((deniedRoot) => isInside(deniedRoot, candidate))) {
        return denied('Path lies inside a read-only input snapshot directory.');
      }
      if (isInside(deliverablesDir, candidate) && isProtectedClassArtifact) {
        return denied(
          'Class queues, collectors, evidence and receipts are managed by the host and may not be written directly.',
        );
      }
      // Writes are confined to an instance's own private directory or explicitly declared writable
      // side-output directories (such as `pre-recon`'s `schemas/` or `report`'s `report-meta`).
      if (
        (privateDir !== undefined && isInside(privateDir, candidate)) ||
        writableDirs.some((dir) => isInside(dir, candidate))
      ) {
        return { allowed: true, realPath: candidate };
      }
      if (deniedRoots.some((deniedRoot) => isInside(deniedRoot, candidate))) {
        return denied('Path lies inside a denied private directory.');
      }
      return denied(
        privateDir === undefined
          ? 'This confined session may only write inside its explicitly allowed output directories.'
          : 'A lane instance may only write inside its own private working directory; class artifacts are published by the merge step.',
      );
    }

    if (privateDir !== undefined && isInside(privateDir, candidate)) return { allowed: true, realPath: candidate };

    if (ownQueue !== undefined && candidate === ownQueue) return { allowed: true, realPath: candidate };

    if (readableFiles.has(candidate)) return { allowed: true, realPath: candidate };

    if (QUEUE_PATTERN.test(path.basename(candidate))) {
      return denied(
        ownQueueNamer === undefined
          ? 'Exploitation queues are not readable in this confined stage.'
          : `Only this instance's assigned queue (${ownQueueNamer}) is readable; other exploitation queues belong to sibling instances.`,
      );
    }

    if (PUBLISHED_SUFFIXES.some((suffix) => candidate.endsWith(suffix))) {
      return denied(
        'Class collectors, evidence and receipts are published by the merge step and are not an instance input.',
      );
    }

    if (writableDirs.some((dir) => isInside(dir, candidate))) return { allowed: true, realPath: candidate };

    if (readableDirs.some((dir) => isInside(dir, candidate))) return { allowed: true, realPath: candidate };

    if (deniedRoots.some((deniedRoot) => isInside(deniedRoot, candidate))) {
      return denied('Path lies inside a denied private directory.');
    }

    // The directory itself is listable but not readable as a file: `listableEntries` filters its
    // entries down to the shared inputs, so a listing says nothing a session cannot already read.
    // Refusing the directory would only turn one clear sentence into a per-file refusal storm.
    if (candidate === deliverablesDir) return { allowed: true, realPath: candidate };

    if (isInside(deliverablesDir, candidate)) {
      if (sharedInputs.has(candidate)) return { allowed: true, realPath: candidate };
      return denied('This deliverables file is not a shared input for this confined session.');
    }

    if (isInside(repositoryRoot, candidate)) return { allowed: true, realPath: candidate };

    return denied('Path is outside the scanned repository and outside this instance’s working directory.');
  }

  return {
    async checkRead(requestedPath: string): Promise<LaneToolDecision> {
      const candidate = await resolve(requestedPath);
      if (candidate === undefined) return denied('Path could not be resolved inside the scanned repository.');
      return judge(candidate, 'read');
    },
    async checkWrite(requestedPath: string): Promise<LaneToolDecision> {
      const candidate = await resolve(requestedPath);
      if (candidate === undefined)
        return denied('Path could not be resolved inside this instance’s working directory.');
      return judge(candidate, 'write');
    },
    listableEntries(directory: string, entries: readonly string[]): readonly string[] {
      const resolvedDirectory = path.resolve(repositoryRoot, directory);
      // Only the published deliverables directory needs filtering: everywhere else in the
      // repository the entry names are already readable, and the enclosure hides the rest.
      // Both spellings are accepted because callers and `realpath` disagree about symlinked roots
      // (`/tmp` and `/private/tmp` on macOS name the same directory).
      if (resolvedDirectory !== deliverablesDir && resolvedDirectory !== deliverablesLexical) return entries;
      return entries.filter((entry) => {
        const candidate = path.join(deliverablesDir, entry);
        if (ownQueue !== undefined && candidate === ownQueue) return true;
        if (QUEUE_PATTERN.test(entry)) return false;
        if (PUBLISHED_SUFFIXES.some((suffix) => entry.endsWith(suffix))) return false;
        return allowedDeliverableNameSet.has(entry) || allowedDeliverableChildDirs.has(entry);
      });
    },
  };
}
