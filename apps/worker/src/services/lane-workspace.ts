// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * Where every lane artifact lives, in three named tiers.
 *
 * The pipeline was built for one execution per role, and `.shannon/deliverables` carried four
 * meanings at once: the bus between stages, the host-rendered evidence the report reads, the
 * source of truth a resume checkpoint restores, and the directory the agent sessions work in.
 * With several executions of one class those meanings collide, and each collision was previously
 * solved where it surfaced — a suffix here, a parking step there — so the same bug returned as a
 * directory that did not exist, then a receipt that did not match, then a copy that was truncated.
 *
 * This module names the tiers instead:
 *
 * - **instance-private** — inputs and results that belong to ONE execution (its queue slice, its
 *   collector). Lives outside the scanned repository entirely: no sibling can read what is not on
 *   its filesystem, and nothing here is ever committed.
 * - **class-published** — what the class as a whole publishes to the worktree and Git: the merged
 *   collector, the evidence markdown, the publication receipt. One writer (the merge), after every
 *   instance settled.
 * - **report-input** — what the report is allowed to read: the class-published files as committed
 *   in Git HEAD. The report reads HEAD, never the worktree, so published evidence is versioned.
 *
 * Paths are computed here and nowhere else, so adding a tier or moving one cannot leave a caller
 * writing an instance's file into the class's namespace.
 *
 * The instance is addressed by its KEY (see `types/lane-instance.ts`), which keeps this module free
 * of value imports so `node --test` type stripping can load it.
 */

import path from 'node:path';

/** Suffix of the per-instance queue slice, which carries the instance key as its stem. */
const INSTANCE_QUEUE_SUFFIX = '_exploitation_queue.json';
/** Suffix of the per-instance collector, merged into the class collector afterwards. */
const INSTANCE_COLLECTOR_SUFFIX = '_exploit_collector.json';
/** Suffix of the class publication receipt committed beside the evidence. */
const PUBLISHED_RECEIPT_SUFFIX = '_exploit_receipt.json';
/** Class-level evidence markdown, rendered by the host from the merged collector. */
const PUBLISHED_EVIDENCE_SUFFIX = '_exploitation_evidence.md';
/** Class-level collector, rendered by the host from every instance's results. */
const PUBLISHED_COLLECTOR_SUFFIX = '_exploit_collector.json';

export interface LaneWorkspaceInput {
  /** The scanned repository root. */
  readonly repositoryRoot: string;
  /** Directory the class publishes into, usually `<repositoryRoot>/.shannon/deliverables`. */
  readonly deliverablesDir: string;
  /** Root for every instance-private file; outside the repository (see `lanePrivateRoot`). */
  readonly privateRoot: string;
  /** Reconciliation class, e.g. `injection`. */
  readonly vulnClass: string;
}

/** Every path a lane touches, grouped by the tier that owns it. */
export interface LaneWorkspace {
  readonly vulnClass: string;
  /** Directory outside the scanned repository that owns all instance-private paths. */
  readonly privateRoot: string;
  /** Directory the class publishes into; the only lane directory inside the repository. */
  readonly publishDir: string;
  /** Instance-private directory for one execution, created by the caller. */
  instanceDir(instanceKey: string): string;
  /** Instance-private queue slice: this execution's assignment, and its only queue file. */
  instanceQueuePath(instanceKey: string): string;
  /** Instance-private collector: this execution's results, merged later. */
  instanceCollectorPath(instanceKey: string): string;
  /** The tier-2 files of this class. */
  publishedPaths(): readonly string[];
  publishedCollectorPath(): string;
  publishedEvidencePath(): string;
  publishedReceiptPath(): string;
}

/**
 * Root for instance-private files.
 *
 * It is derived from the audit directory, which lives outside the scanned repository: the scan
 * mounts the repository read-only and the audit tree separately, and a session's working directory
 * is the repository. Files placed here are therefore not reachable by an ordinary repository read,
 * whatever an instance is asked to open.
 */
export function lanePrivateRoot(auditInternalPath: string): string {
  return path.join(auditInternalPath, 'lane-private');
}

function assertInside(root: string, candidate: string): void {
  const relative = path.relative(root, candidate);
  if (relative === '' || (!relative.startsWith('..') && !path.isAbsolute(relative))) return;
  throw new RangeError(`Lane artifact ${candidate} would be written outside its tier root ${root}`);
}

function assertInstanceKey(instanceKey: string): void {
  if (!/^[a-z]+-instance-[1-9][0-9]*$/.test(instanceKey)) {
    throw new RangeError(`Lane instance key ${instanceKey} is not an instance key`);
  }
}

/** Class-level artifact names, in the order the merge writes them. */
export function lanePublishedNames(vulnClass: string): {
  readonly collector: string;
  readonly evidence: string;
  readonly receipt: string;
} {
  return {
    collector: `${vulnClass}${PUBLISHED_COLLECTOR_SUFFIX}`,
    evidence: `${vulnClass}${PUBLISHED_EVIDENCE_SUFFIX}`,
    receipt: `${vulnClass}${PUBLISHED_RECEIPT_SUFFIX}`,
  };
}

export function laneWorkspace(input: LaneWorkspaceInput): LaneWorkspace {
  const { vulnClass, privateRoot, deliverablesDir } = input;
  const classPrivateRoot = path.join(privateRoot, vulnClass);
  const names = lanePublishedNames(vulnClass);

  const workspace: LaneWorkspace = {
    vulnClass,
    privateRoot,
    publishDir: deliverablesDir,
    instanceDir(instanceKey: string): string {
      assertInstanceKey(instanceKey);
      // Named after the instance key, so a directory's name states which execution owns it and an
      // operator reading a failure can map it back to a log line and a metrics row.
      const dir = path.join(classPrivateRoot, instanceKey);
      assertInside(privateRoot, dir);
      return dir;
    },
    instanceQueuePath(instanceKey: string): string {
      const file = path.join(workspace.instanceDir(instanceKey), `${instanceKey}${INSTANCE_QUEUE_SUFFIX}`);
      assertInside(privateRoot, file);
      return file;
    },
    instanceCollectorPath(instanceKey: string): string {
      const file = path.join(workspace.instanceDir(instanceKey), `${instanceKey}${INSTANCE_COLLECTOR_SUFFIX}`);
      assertInside(privateRoot, file);
      return file;
    },
    publishedPaths(): readonly string[] {
      return [
        path.join(deliverablesDir, names.collector),
        path.join(deliverablesDir, names.evidence),
        path.join(deliverablesDir, names.receipt),
      ];
    },
    publishedCollectorPath(): string {
      return path.join(deliverablesDir, names.collector);
    },
    publishedEvidencePath(): string {
      return path.join(deliverablesDir, names.evidence);
    },
    publishedReceiptPath(): string {
      return path.join(deliverablesDir, names.receipt);
    },
  };
  return workspace;
}
