// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

// Publication receipts for sharded lane evidence.
//
// A lane run splits a class's exploitation queue across concurrent sessions and then merges their
// output into the canonical collector and evidence markdown. That merge is the only moment the
// class's evidence becomes complete, and it is the last thing that happens: the merge commits to
// Git, then session.json is updated with the terminal status. A crash in between leaves committed
// evidence that the durable state does not know about, and a naive retry pays for every shard again.
//
// Recovering from that window is safe only if the commit really answers the CURRENT queue AND the
// evidence beside the receipt is the evidence the receipt describes. Two separate holes:
//
//   * Queue identity. Queue IDs are minted mechanically (`PREFIX-01..PREFIX-NN`), so two runs whose
//     queues differ entirely can still expose identical ID sets — IDs alone cannot tell them apart.
//     And an exploit collector legitimately omits queue items the agent ruled false positives, so
//     "collector IDs == queue IDs" is not the success contract either.
//   * Evidence pairing. The receipt and the evidence are separate files. The ordinary single-session
//     path rewrites the canonical collector and markdown WITHOUT writing a receipt, so checking only
//     that a receipt matches the queue would adopt a receipt from an earlier sharded run glued to
//     evidence some later run produced — a mixed-version class reported as complete.
//
// The receipt therefore pins both: a content hash of the queue it answered, and content digests of
// the exact collector and markdown bytes committed with it. Recovery adopts HEAD only when all three
// still agree.
//
// Kept free of project imports so the receipt rules can be exercised directly by a test.

import { createHash } from 'node:crypto';

/**
 * Maximum shard count a receipt of schema version 1 or 2 may validly declare.
 *
 * Mirrors `LANE_INSTANCE_LIMIT` in `types/run-limits.ts` (kept import-free here so `node --test`
 * type stripping can load this module directly, and pinned equal by `tools/lane-shard.test.mjs`).
 */
export const MAX_RECEIPT_SHARD_COUNT = 5;

const RECEIPT_MAX_SHARDS_BY_VERSION: Readonly<Record<1 | 2, number>> = Object.freeze({
  1: MAX_RECEIPT_SHARD_COUNT,
  2: MAX_RECEIPT_SHARD_COUNT,
});

/** One queue entry, as read from `<class>_exploitation_queue.json`. */
export interface QueueEntryLike {
  readonly ID?: string;
  readonly vulnerability_type?: string;
}

/**
 * Provenance record committed beside the merged evidence.
 *
 * `schemaVersion` 2 added the evidence digests. A version 1 receipt cannot prove its evidence still
 * belongs to it, so it is refused and the class re-runs rather than being adopted unverified.
 */
export interface LaneReceipt {
  readonly schemaVersion: 2;
  readonly vulnClass: string;
  /** Hash of the class queue these shards answered; rejects an equal-length, different-content queue. */
  readonly queueFingerprint: string;
  /** The queue IDs the shard plan assigned. The collector may omit false positives by design. */
  readonly assignedIds: readonly string[];
  readonly shardCount: number;
  /** Digest of the merged collector bytes committed alongside this receipt. */
  readonly collectorSha256: string;
  /** Digest of the merged evidence markdown committed alongside this receipt. */
  readonly evidenceSha256: string;
  /** Digest of the dense renumbered evidence markdown written during report renumber (if run). */
  readonly renumberedEvidenceSha256?: string;
}

/** Serialize with recursively sorted keys so the hash ignores property order. */
function canonicalJson(value: unknown): string {
  const canonicalize = (node: unknown): unknown => {
    if (Array.isArray(node)) return node.map(canonicalize);
    if (node && typeof node === 'object') {
      const output: Record<string, unknown> = {};
      for (const key of Object.keys(node).sort()) {
        const child = (node as Record<string, unknown>)[key];
        if (child !== undefined) output[key] = canonicalize(child);
      }
      return output;
    }
    return node;
  };
  return JSON.stringify(canonicalize(value));
}

/** Lowercase SHA-256 over exact bytes. */
export function digestBytes(bytes: string): string {
  return createHash('sha256').update(bytes, 'utf8').digest('hex');
}

/** Content digest of a queue: entry order-insensitive, entry content-sensitive. */
export function queueFingerprintOf(entries: readonly QueueEntryLike[]): string {
  const canonical = entries
    .map((entry) => ({ id: entry.ID ?? '', content: canonicalJson(entry) }))
    .sort((left, right) => (left.id < right.id ? -1 : left.id > right.id ? 1 : 0));
  return createHash('sha256').update(canonicalJson(canonical)).digest('hex');
}

/** The receipt committed alongside a class's merged evidence. */
export function laneReceiptPath(vulnClass: string): string {
  return `${vulnClass}_exploit_receipt.json`;
}

export type LaneReceiptVerdict =
  /** HEAD's receipt, evidence, and collector all describe this run: adopt it. */
  | 'adopt'
  /** The receipt describes some other state (another queue, another class): ordinary history. */
  | 'reject'
  /** The receipt names THIS queue but cannot vouch for the bytes committed beside it. */
  | 'mismatch'
  /** HEAD holds a receipt that cannot be interpreted: stop instead of guessing. */
  | 'unreadable';

/**
 * Decide what a committed receipt proves about the evidence committed with it.
 *
 * `reject`, `mismatch` and `unreadable` are deliberately distinct, because they call for different
 * actions. Evidence from an earlier, different queue is ordinary history and simply means this class
 * has not run yet — re-running it is correct. But once a receipt is present AND it names this very
 * queue, the run has begun, and evidence that does not match the digests it recorded is a damaged
 * publication: re-running would overwrite a record whose provenance is exactly what is in question.
 * Neither can a receipt that fails to parse be treated as history — something wrote a corrupt
 * provenance record into the branch. Both of those have to surface as failures.
 */
export function laneReceiptVerdict(
  receipt: unknown,
  committed: {
    readonly vulnClass: string;
    readonly queueIds: readonly string[];
    readonly queueFingerprint: string;
    readonly collectorBytes: string;
    readonly evidenceBytes: string;
  },
): LaneReceiptVerdict {
  if (!receipt || typeof receipt !== 'object') return 'unreadable';
  // schemaVersion is read loosely on purpose: the whole point is to judge versions this build does
  // not write, so narrowing it to 2 here would make the older-version branch unreachable.
  const candidate = receipt as Omit<Partial<LaneReceipt>, 'schemaVersion'> & { readonly schemaVersion?: unknown };
  if (candidate.schemaVersion !== 1 && candidate.schemaVersion !== 2) return 'unreadable';
  if (typeof candidate.vulnClass !== 'string') return 'unreadable';
  if (typeof candidate.queueFingerprint !== 'string') return 'unreadable';
  if (!Array.isArray(candidate.assignedIds)) return 'unreadable';
  // Version 1 recorded provenance but no digests. It can still answer "is this my queue?", which is
  // the question that decides history from damage; it just cannot vouch for the bytes.
  const hasDigests = candidate.schemaVersion === 2;
  if (hasDigests && (typeof candidate.collectorSha256 !== 'string' || typeof candidate.evidenceSha256 !== 'string')) {
    return 'unreadable';
  }

  // From here the receipt is well formed: every remaining provenance mismatch means "not this run".
  if (candidate.vulnClass !== committed.vulnClass) return 'reject';
  if (candidate.queueFingerprint !== committed.queueFingerprint) return 'reject';
  if (candidate.assignedIds.length !== committed.queueIds.length) return 'reject';
  const assigned = new Set(candidate.assignedIds.filter((id): id is string => typeof id === 'string'));
  if (assigned.size !== committed.queueIds.length) return 'reject';
  if (!committed.queueIds.every((id) => assigned.has(id))) return 'reject';
  // This receipt is about OUR queue, so a shard count that cannot describe a real plan is damage to
  // our own record rather than someone else's history. It decides which instances a recovery
  // promotes, so it must be a positive whole number within both the receipt schema version's
  // configured worker ceiling (`RECEIPT_MAX_SHARDS_BY_VERSION`) and the queue it was split from
  // (one instance per entry is the widest plan the scheduler can build).
  const versionMaxShards = RECEIPT_MAX_SHARDS_BY_VERSION[candidate.schemaVersion];
  const maxAllowedShards = Math.min(versionMaxShards, Math.max(candidate.assignedIds.length, 1));
  if (
    typeof candidate.shardCount !== 'number' ||
    !Number.isInteger(candidate.shardCount) ||
    candidate.shardCount < 1 ||
    candidate.shardCount > maxAllowedShards
  ) {
    return 'unreadable';
  }
  // This is our queue. Without digests there is nothing to compare, so the publication cannot be
  // adopted — but it is ours, so it must not be overwritten either.
  if (!hasDigests) return 'mismatch';
  // The pairing clause: evidence must match the merged bytes OR the post-renumber evidence bytes
  // recorded by `renumberClassFindings` while preserving raw-evidence SHA provenance.
  if (candidate.collectorSha256 !== digestBytes(committed.collectorBytes)) return 'mismatch';
  const actualEvidenceSha = digestBytes(committed.evidenceBytes);
  const matchesRawEvidence = candidate.evidenceSha256 === actualEvidenceSha;
  const matchesRenumberedEvidence =
    typeof candidate.renumberedEvidenceSha256 === 'string' && candidate.renumberedEvidenceSha256 === actualEvidenceSha;
  if (!matchesRawEvidence && !matchesRenumberedEvidence) return 'mismatch';
  return 'adopt';
}

/** Build the receipt a merge commits for one class run. */
export function buildLaneReceipt(input: {
  readonly vulnClass: string;
  readonly entries: readonly QueueEntryLike[];
  readonly queueIds: readonly string[];
  readonly shardCount: number;
  readonly collectorBytes: string;
  readonly evidenceBytes: string;
}): LaneReceipt {
  return {
    schemaVersion: 2,
    vulnClass: input.vulnClass,
    queueFingerprint: queueFingerprintOf(input.entries),
    assignedIds: [...input.queueIds].sort(),
    shardCount: input.shardCount,
    collectorSha256: digestBytes(input.collectorBytes),
    evidenceSha256: digestBytes(input.evidenceBytes),
  };
}

/**
 * Runs one git command in the repository and reports what git said, including failures.
 *
 * Failures must be observable rather than thrown: recovery has to distinguish "this repository never
 * published anything" (run the class normally) from "the read failed" (stop — re-running would
 * overwrite evidence nobody can vouch for), and a thrown error collapses both into one.
 */
export type LaneGitRunner = (
  args: readonly string[],
  description: string,
) => Promise<{ readonly stdout: string; readonly stderr?: string; readonly exitCode?: number | null }>;

export type CommittedLaneEvidence =
  /**
   * The commit publishes evidence for exactly this queue, and the receipt vouches for its bytes.
   *
   * `shardCount` is the receipt's own record of how many instances took part in the publication. A
   * recovery must promote THOSE instances: the current run's shard configuration describes what we
   * were about to do, not what was actually published, and promoting today's wider plan would mark
   * an instance that only ever failed as a success.
   */
  | { readonly kind: 'adopt'; readonly commitHash: string; readonly shardCount: number }
  /** Nothing was published for this queue: the class has not run, so run it normally. */
  | { readonly kind: 'rerun'; readonly reason: string }
  /** Publication state cannot be established; adopting or overwriting both lie. */
  | { readonly kind: 'unverifiable'; readonly reason: string; readonly retryable?: boolean };

// Git's wording when the directory is not a repository at all: nothing was ever published here.
const NOT_A_REPOSITORY_MARKER = 'not a git repository';

const TRANSIENT_GIT_READ_MARKERS = [
  'eagain',
  'emfile',
  'enfile',
  'enomem',
  'eio',
  'unable to create',
  'cannot fork',
  'resource temporarily unavailable',
  'too many open files',
  'input/output error',
  'cannot allocate memory',
  'interrupted system call',
  'no space left',
  'index.lock',
  'lock file',
  'timed out',
  'killed',
] as const;

export function isTransientGitReadFailure(stderr: string, exitCode: number | null | undefined): boolean {
  const lower = stderr.toLowerCase();
  if (TRANSIENT_GIT_READ_MARKERS.some((marker) => lower.includes(marker))) {
    return true;
  }
  if (exitCode === null || exitCode === undefined) {
    return !lower.includes('fatal:') && !lower.includes('corrupt') && !lower.includes('bad object');
  }
  return false;
}

function isNotARepository(stderr: string): boolean {
  return stderr.toLowerCase().includes(NOT_A_REPOSITORY_MARKER);
}

class TransientGitReadError extends Error {}

/**
 * Read a class's published evidence out of ONE commit and decide what it proves.
 *
 * The commit is resolved once and every subsequent read names that same immutable object id: reading
 * through the `HEAD` ref would let a concurrent commit swap the evidence between the checks, adopting
 * bytes from one commit while reporting another commit's hash.
 *
 * A missing file, absent repository, or empty history is ordinary — nothing was published, so the
 * class runs normally. Damage is reported separately: a receipt that is not JSON, or a schema this
 * build cannot verify, must surface as a failure, because re-running would overwrite evidence whose
 * provenance nobody has established.
 */
export async function inspectCommittedLaneEvidence(options: {
  readonly vulnClass: string;
  readonly collectorRel: string;
  readonly evidenceRel: string;
  /**
   * Either supply `queueIds` + `entries` (when the caller already loaded the active worktree queue)
   * OR supply `queueRel` to read the queue from the EXACT SAME pinned `commitHash` as the receipt,
   * collector, and evidence. Reading all four from one immutable commit makes resume verification
   * immune to missing or deleted worktree files.
   */
  readonly queueIds?: readonly string[];
  readonly entries?: readonly QueueEntryLike[];
  readonly queueRel?: string;
  /**
   * Git ref or commit hash to inspect (defaults to `'HEAD'`). Supplying a persisted checkpoint
   * lets a repeated resume re-verify already-adopted evidence directly from its recorded commit
   * even if an earlier resume crashed before restoring the worktree.
   */
  readonly commitRef?: string;
  readonly git: LaneGitRunner;
}): Promise<CommittedLaneEvidence> {
  const { vulnClass, collectorRel, evidenceRel, queueRel, git } = options;
  const targetRef = options.commitRef ?? 'HEAD';
  const receiptRel = laneReceiptPath(vulnClass);
  const readQueueFromCommit =
    queueRel !== undefined && (options.queueIds === undefined || options.entries === undefined);
  const paths = readQueueFromCommit
    ? [queueRel, collectorRel, evidenceRel, receiptRel]
    : [collectorRel, evidenceRel, receiptRel];
  const failed = (outcome: { readonly exitCode?: number | null; readonly stderr?: string }): boolean =>
    outcome.exitCode !== undefined && outcome.exitCode !== null && outcome.exitCode !== 0;
  // A definite answer, as opposed to "spawn never ran and nobody knows" (exitCode null) — only a
  // definite exit 0 may be read as evidence about the repository's contents.
  const answeredCleanly = (outcome: { readonly exitCode?: number | null }): boolean => outcome.exitCode === 0;

  // Pin the commit first. Only "confirmed never published" is ordinary; every other failure is a
  // damaged or unreadable record, and re-running over it would replace evidence with unknown
  // provenance. Git answers `rev-parse --verify HEAD` with the SAME message ("Needed a single
  // revision") for an empty repository, a corrupt branch ref, and a repository whose only ref was
  // deleted, so that message cannot tell them apart. Neither can `rev-list --all --count`: it counts
  // commits REACHABLE FROM EXISTING REFS, so a deleted ref reports 0 even though the commit and its
  // evidence are still in the object database. Ask the object database instead — a repository that
  // truly never published holds no commit object, whatever its refs happen to look like.
  //
  // Every read below has to be CONFIRMED, not merely "not failed": a git process that never ran or
  // was killed reports `exitCode: null` while its stdout buffer can still hold plausible-looking
  // bytes. Reading those bytes as an answer is how a `rev-parse` that produced a hash and an empty
  // exit code was adopted, so the test is `exitCode === 0` everywhere in this chain.
  const head = await git(['git', 'rev-parse', '--verify', targetRef], `resolve ${vulnClass} lane ${targetRef}`);
  const commitHash = head.stdout.trim();
  if (!answeredCleanly(head) || commitHash === '') {
    const stderr = head.stderr ?? '';
    // "Not a git repository" is a fact only when git SAID so with a non-zero status. A process that
    // never started or was killed reports `exitCode: null` with whatever bytes its buffer caught, so
    // trusting the message alone turned an interrupted read into "nothing was ever published" — and
    // a re-run then overwrote evidence nobody had looked at.
    if (failed(head) && isNotARepository(stderr)) {
      return { kind: 'rerun', reason: 'no commit history to recover from' };
    }
    const objects = await git(
      ['git', 'cat-file', '--batch-all-objects', '--batch-check=%(objecttype)'],
      `inspect objects published for ${vulnClass}`,
    );
    if (answeredCleanly(objects)) {
      const hasCommit = objects.stdout.split('\n').some((line) => line.trim() === 'commit');
      // No commit object anywhere: nothing was ever published, so there is nothing to preserve.
      if (!hasCommit) return { kind: 'rerun', reason: 'no commit history to recover from' };
    }
    // Commit objects exist, or the question never got a definite answer: work may have been published
    // and its refs are damaged or gone. Preserve `kind: 'unverifiable'` while flagging transient
    // spawn/OS failures as retryable so callers can retry without risking an overwrite.
    const detail = (failed(objects) || !answeredCleanly(objects) ? (objects.stderr ?? '') : stderr).trim();
    const transientHead = isTransientGitReadFailure(stderr, head.exitCode);
    const transientObjects =
      !answeredCleanly(objects) && isTransientGitReadFailure(objects.stderr ?? '', objects.exitCode);
    return {
      kind: 'unverifiable',
      reason: `${targetRef} could not be resolved (${detail === '' ? 'no error output' : detail})`,
      ...(transientHead || transientObjects ? { retryable: true } : {}),
    };
  }

  // Every read below names `commitHash`, never `HEAD`, so the bytes verified are the bytes adopted.
  let headReceipt: string;
  let collectorBytes: string;
  let evidenceBytes: string;
  let queueBytes: string | undefined;
  try {
    const listed = await git(
      ['git', 'ls-tree', '-r', '-z', '--name-only', commitHash, '--', ...paths],
      `list published ${vulnClass} lane evidence in ${commitHash.slice(0, 8)}`,
    );
    if (failed(listed) || !answeredCleanly(listed)) {
      const listStderr = listed.stderr ?? '';
      const retryable = isTransientGitReadFailure(listStderr, listed.exitCode);
      if (failed(listed)) {
        return {
          kind: 'unverifiable',
          reason: `published paths could not be listed (${listStderr})`,
          ...(retryable && { retryable: true }),
        };
      }
      return {
        kind: 'unverifiable',
        reason: `published paths may exist but the listing did not complete (${listStderr || 'no error output'})`,
        ...(retryable && { retryable: true }),
      };
    }
    const tracked = new Set(listed.stdout.split('\0').filter((entry) => entry.length > 0));
    // The receipt is the publication marker: it is written by the merge step that also writes the
    // collector and the evidence, in one commit. No receipt means no sharded publication to adopt, so
    // the class runs normally. A receipt WITHOUT both files (or without the committed queue when
    // verifying purely from Git) is a different thing — a publication that started and did not
    // finish — and re-running over it would silently replace a partial record whose provenance is
    // exactly what is in question.
    if (!tracked.has(receiptRel)) {
      return { kind: 'rerun', reason: 'no complete published evidence in HEAD' };
    }
    const requiredRels = readQueueFromCommit ? [queueRel, collectorRel, evidenceRel] : [collectorRel, evidenceRel];
    const absent = requiredRels.filter((rel) => !tracked.has(rel));
    if (absent.length > 0) {
      return {
        kind: 'unverifiable',
        reason: `published receipt ${receiptRel} names evidence missing from ${commitHash.slice(0, 8)}: ${absent.join(', ')}`,
      };
    }
    const read = async (rel: string, what: string): Promise<string> => {
      const outcome = await git(['git', 'show', `${commitHash}:${rel}`], `read published ${vulnClass} ${what}`);
      // Confirmed exit 0 only. An interrupted read still returns its partial stdout, and those bytes
      // would then be verified against the receipt and adopted as evidence.
      if (!answeredCleanly(outcome)) {
        const msg = `${rel}: ${outcome.exitCode === null || outcome.exitCode === undefined ? 'git show did not complete' : (outcome.stderr ?? 'git show failed')}`;
        if (isTransientGitReadFailure(outcome.stderr ?? '', outcome.exitCode)) {
          throw new TransientGitReadError(msg);
        }
        throw new Error(msg);
      }
      return outcome.stdout;
    };
    headReceipt = await read(receiptRel, 'lane receipt');
    collectorBytes = await read(collectorRel, 'lane collector');
    evidenceBytes = await read(evidenceRel, 'lane evidence');
    if (readQueueFromCommit) {
      queueBytes = await read(queueRel, 'exploitation queue');
    }
  } catch (error) {
    if (error instanceof Error && error.name === 'WorkspaceLockLostError') {
      throw error;
    }
    if (error instanceof TransientGitReadError) {
      return {
        kind: 'unverifiable',
        reason: `commit ${commitHash.slice(0, 8)} could not be read transiently: ${error.message}`,
        retryable: true,
      };
    }
    return {
      kind: 'unverifiable',
      reason: `commit ${commitHash.slice(0, 8)} exists but its published bytes could not be read: ${
        error instanceof Error ? error.message : String(error)
      }`,
    };
  }

  let resolvedQueueIds: readonly string[];
  let resolvedEntries: readonly QueueEntryLike[];
  if (readQueueFromCommit) {
    let parsedQueue: unknown;
    try {
      parsedQueue = JSON.parse(queueBytes ?? '');
    } catch {
      return {
        kind: 'unverifiable',
        reason: `committed queue ${queueRel} in ${commitHash.slice(0, 8)} is not valid JSON`,
      };
    }
    if (
      !parsedQueue ||
      typeof parsedQueue !== 'object' ||
      !Array.isArray((parsedQueue as { vulnerabilities?: unknown }).vulnerabilities)
    ) {
      return {
        kind: 'unverifiable',
        reason: `committed queue ${queueRel} in ${commitHash.slice(0, 8)} has no vulnerabilities list`,
      };
    }
    const rawEntries = (parsedQueue as { vulnerabilities: unknown[] }).vulnerabilities;
    const validEntries: QueueEntryLike[] = [];
    const seenIds = new Set<string>();
    for (const item of rawEntries) {
      if (!item || typeof item !== 'object') continue;
      const entry = item as QueueEntryLike;
      if (typeof entry.ID !== 'string' || entry.ID.length === 0) continue;
      seenIds.add(entry.ID);
      validEntries.push(entry);
    }
    if (seenIds.size === 0) {
      return {
        kind: 'unverifiable',
        reason: `committed queue ${queueRel} in ${commitHash.slice(0, 8)} has no valid entries`,
      };
    }
    resolvedQueueIds = [...seenIds];
    resolvedEntries = validEntries;
  } else {
    resolvedQueueIds = options.queueIds ?? [];
    resolvedEntries = options.entries ?? [];
  }

  let receipt: unknown;
  try {
    receipt = JSON.parse(headReceipt);
  } catch {
    return { kind: 'unverifiable', reason: `published receipt ${receiptRel} is not valid JSON` };
  }

  const verdict = laneReceiptVerdict(receipt, {
    vulnClass,
    queueIds: resolvedQueueIds,
    queueFingerprint: queueFingerprintOf(resolvedEntries),
    collectorBytes,
    evidenceBytes,
  });
  if (verdict === 'unreadable') {
    return { kind: 'unverifiable', reason: `published receipt ${receiptRel} cannot be verified` };
  }
  if (verdict === 'mismatch') {
    // The receipt names this queue but does not vouch for the bytes committed with it. The run
    // clearly started, so this is a damaged publication, not an absence of one.
    return {
      kind: 'unverifiable',
      reason: `published receipt ${receiptRel} does not match the evidence committed in ${commitHash.slice(0, 8)}`,
    };
  }
  if (verdict === 'reject') {
    return { kind: 'rerun', reason: 'published evidence in HEAD does not answer this queue' };
  }

  // The reported hash is the commit every read above named: the same object the receipt's digests
  // describe, so a commit that was moved underneath us cannot be adopted as this evidence.
  return { kind: 'adopt', commitHash, shardCount: (receipt as LaneReceipt).shardCount };
}
