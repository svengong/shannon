// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/** Coherence proofs over durable report-stage checkpoints in the deliverables Git repo. */

import { createHash } from 'node:crypto';
import { constants as fsConstants } from 'node:fs';
import { access, stat } from 'node:fs/promises';
import path from 'node:path';
import type { WorkspaceProvenance } from '../audit/metrics-tracker.js';
import {
  ASSEMBLED_REPORT_FILENAME,
  REPORT_FINALIZATION_MANIFEST_FILENAME,
  REPORT_JSON_FILENAME,
  SARIF_FILENAME,
} from '../paths.js';
import type { ActivityLogger } from '../types/activity-logger.js';
import type { AgentEndResult } from '../types/audit.js';
import { ErrorCode } from '../types/errors.js';
import type { ReconciliationClass } from '../types/reconciliation.js';
import { type DurableScanState, isCommitHash, type ReportProgress } from '../types/run-state.js';
import { fileExists } from '../utils/file-io.js';
import { PentestError } from './error-handling.js';
import { classifyHeadReadFailure, readGitBlob, runGitCommandOutcome, withGitRepoLock } from './git-manager.js';
import { isReportFinalizationManifest } from './report-finalization.js';
import type { ReportData } from './report-renderer.js';

function sha256(contents: string): string {
  return createHash('sha256').update(contents, 'utf8').digest('hex');
}

function arraysEqual<T>(left: readonly T[], right: readonly T[]): boolean {
  return left.length === right.length && left.every((value, index) => value === right[index]);
}

function transientCheckpointReadError(operation: string): PentestError {
  return new PentestError(
    'A durable report checkpoint could not be read because of a transient repository error',
    'filesystem',
    true,
    { operation },
    ErrorCode.GIT_CHECKPOINT_FAILED,
  );
}

export type CheckpointReadResult =
  | { readonly state: 'present'; readonly contents: string }
  | { readonly state: 'absent' }
  | { readonly state: 'corrupt' };

/**
 * Read one file at a specific checkpoint, preserving the proven-present, proven-absent,
 * corrupt, and transient outcomes. Transient failures throw so the activity retry policy
 * stays authoritative instead of a Git blip erasing a paid-for draft or masquerading as
 * workspace corruption.
 */
export async function readFileAtCheckpoint(
  deliverablesPath: string,
  checkpoint: string,
  relPath: string,
): Promise<CheckpointReadResult> {
  return withGitRepoLock(async () => {
    const read = await readGitBlob(deliverablesPath, checkpoint, relPath);
    if (read.state !== 'failed') return read;
    const failure = classifyHeadReadFailure(read.stderr);
    if (failure === 'absent') return { state: 'absent' };
    if (failure === 'corrupt') return { state: 'corrupt' };
    throw transientCheckpointReadError('read-report-checkpoint-file');
  });
}

export async function checkpointFileContents(
  deliverablesPath: string,
  checkpoint: string,
  relPath: string,
): Promise<string | null> {
  const read = await readFileAtCheckpoint(deliverablesPath, checkpoint, relPath);
  return read.state === 'present' ? read.contents : null;
}

async function isProvablyMissingGitRepository(deliverablesPath: string): Promise<boolean> {
  const gitEntry = path.join(deliverablesPath, '.git');
  try {
    const info = await stat(gitEntry);
    if (!info.isDirectory()) return false;
  } catch (error) {
    return (error as NodeJS.ErrnoException | null)?.code === 'ENOENT';
  }
  try {
    await access(path.join(gitEntry, 'HEAD'), fsConstants.R_OK);
    return false;
  } catch (error) {
    return (error as NodeJS.ErrnoException | null)?.code === 'ENOENT';
  }
}

/** Resolve a revision to a commit hash; absent/corrupt yields null, transient or lock loss throws. */
export async function resolveCheckpointCommit(deliverablesPath: string, revision: string): Promise<string | null> {
  return withGitRepoLock(async () => {
    const result = await runGitCommandOutcome(
      ['git', 'rev-parse', '--verify', '--quiet', `${revision}^{commit}`],
      deliverablesPath,
      'resolve checkpoint commit',
    );
    if (result.exitCode === 0) return result.stdout.trim();
    // With --quiet, a revision that names no commit exits 1 with no output.
    if (result.exitCode === 1 && result.stderr === '') return null;
    if (result.stderr.toLowerCase().includes('not a git repository')) {
      if (await isProvablyMissingGitRepository(deliverablesPath)) {
        return null;
      }
      throw transientCheckpointReadError('resolve-report-checkpoint');
    }
    const failure = classifyHeadReadFailure(result.stderr);
    if (failure === 'transient') throw transientCheckpointReadError('resolve-report-checkpoint');
    return null;
  });
}

/** Ancestor check that keeps transient Git failures and lock loss retryable instead of proof-invalid. */
export async function checkpointIsAncestor(
  ancestor: string,
  descendant: string,
  deliverablesPath: string,
): Promise<boolean> {
  return withGitRepoLock(async () => {
    const result = await runGitCommandOutcome(
      ['git', 'merge-base', '--is-ancestor', ancestor, descendant],
      deliverablesPath,
      'verify checkpoint ancestry',
    );
    if (result.exitCode === 0) return true;
    if (result.exitCode === 1 && result.stderr === '') return false;
    const failure = classifyHeadReadFailure(result.stderr);
    if (failure === 'transient') throw transientCheckpointReadError('verify-report-checkpoint-ancestry');
    return false;
  });
}

async function checkpointIsReachable(deliverablesPath: string, checkpoint: string): Promise<boolean> {
  const head = await resolveCheckpointCommit(deliverablesPath, 'HEAD');
  return head !== null && (await checkpointIsAncestor(checkpoint, head, deliverablesPath));
}

/**
 * Prove one report checkpoint is trustworthy: its report.json parses with meta and findings,
 * its recorded failed-class set equals the durable `failedClasses` list, and the commit is
 * still reachable from HEAD. Reachability matters because rollback can rewrite the branch;
 * a dangling checkpoint would validate content that publication has since discarded.
 */
export async function reportCheckpointIsCoherent(
  deliverablesPath: string,
  checkpoint: string,
  failedClasses: readonly ReconciliationClass[],
): Promise<boolean> {
  const contents = await checkpointFileContents(deliverablesPath, checkpoint, REPORT_JSON_FILENAME);
  if (contents === null || !(await checkpointIsReachable(deliverablesPath, checkpoint))) return false;
  try {
    const decoded = JSON.parse(contents) as ReportData;
    return (
      decoded !== null &&
      typeof decoded === 'object' &&
      decoded.report_meta !== null &&
      typeof decoded.report_meta === 'object' &&
      Array.isArray(decoded.findings) &&
      arraysEqual(decoded.reconciliation_failed ?? [], failedClasses)
    );
  } catch {
    return false;
  }
}

export type DraftValidation = 'coherent' | 'invalid-model' | 'invalid-canonical';

/**
 * Grade a durable draft for resume. `invalid-model` means the model-authored checkpoint itself
 * cannot be trusted and the report stage must re-run; `invalid-canonical` means the model
 * checkpoint stands but the canonical rebuild on top of it does not, so only that later work
 * repeats. A pending draft is vacuously coherent.
 */
export async function validateDraftProgress(
  deliverablesPath: string,
  progress: ReportProgress,
): Promise<DraftValidation> {
  if (progress.stage === 'pending') return 'coherent';
  if (
    !(await reportCheckpointIsCoherent(deliverablesPath, progress.model_checkpoint, progress.renumber_failed_classes))
  ) {
    return 'invalid-model';
  }
  if (progress.canonical_checkpoint === undefined) return progress.stage === 'draft' ? 'coherent' : 'invalid-canonical';
  if (!(await checkpointIsAncestor(progress.model_checkpoint, progress.canonical_checkpoint, deliverablesPath))) {
    return 'invalid-canonical';
  }
  const canonicalCoherent = await reportCheckpointIsCoherent(
    deliverablesPath,
    progress.canonical_checkpoint,
    progress.renumber_failed_classes,
  );
  return canonicalCoherent ? 'coherent' : 'invalid-canonical';
}

export async function draftProgressIsCoherent(deliverablesPath: string, progress: ReportProgress): Promise<boolean> {
  return (await validateDraftProgress(deliverablesPath, progress)) === 'coherent';
}

export async function finalProgressIsCoherent(deliverablesPath: string, progress: ReportProgress): Promise<boolean> {
  if (progress.stage !== 'finalized' || !(await draftProgressIsCoherent(deliverablesPath, progress))) return false;
  if (!(await checkpointIsAncestor(progress.canonical_checkpoint, progress.final_checkpoint, deliverablesPath))) {
    return false;
  }
  if (!(await checkpointIsReachable(deliverablesPath, progress.final_checkpoint))) return false;

  const manifestContents = await checkpointFileContents(
    deliverablesPath,
    progress.final_checkpoint,
    REPORT_FINALIZATION_MANIFEST_FILENAME,
  );
  if (manifestContents === null || sha256(manifestContents) !== progress.finalization_manifest_sha256) return false;

  let manifest: unknown;
  try {
    manifest = JSON.parse(manifestContents) as unknown;
  } catch {
    return false;
  }
  // The durable digest covers the manifest's exact bytes, so the committed file must also be in
  // canonical serialization; a manifest that parses but is formatted differently is not the one
  // finalization wrote.
  if (!isReportFinalizationManifest(manifest) || manifestContents !== `${JSON.stringify(manifest, null, 2)}\n`) {
    return false;
  }
  if (manifest.artifacts.sarif.disposition !== progress.sarif_disposition) return false;

  const reportJson = await checkpointFileContents(deliverablesPath, progress.final_checkpoint, REPORT_JSON_FILENAME);
  const markdown = await checkpointFileContents(deliverablesPath, progress.final_checkpoint, ASSEMBLED_REPORT_FILENAME);
  if (
    reportJson === null ||
    markdown === null ||
    sha256(reportJson) !== manifest.artifacts.report_json.sha256 ||
    sha256(markdown) !== manifest.artifacts.markdown.sha256
  ) {
    return false;
  }
  try {
    const decodedReport = JSON.parse(reportJson) as ReportData;
    if (!arraysEqual(decodedReport.reconciliation_failed ?? [], progress.renumber_failed_classes)) return false;
  } catch {
    return false;
  }

  const sarif = await checkpointFileContents(deliverablesPath, progress.final_checkpoint, SARIF_FILENAME);
  if (manifest.artifacts.sarif.disposition !== 'committed') {
    // A non-committed disposition also requires the worktree to be clean of SARIF: a stray
    // uncommitted file would otherwise be surfaced to the customer as though it were finalized.
    return sarif === null && !(await fileExists(path.join(deliverablesPath, SARIF_FILENAME)));
  }
  return sarif !== null && sha256(sarif) === manifest.artifacts.sarif.sha256;
}

/** Structured provenance trailers embedded directly in a committed `report` draft commit. */
export interface ReportDraftCommitProvenance {
  readonly commitHash: string;
  readonly attemptNumber: number;
  readonly durationMs: number;
  readonly costUsd: number;
  readonly turns?: number;
  readonly workflowId?: string;
  readonly activityId?: string;
  readonly sessionId?: string;
  readonly target?: string;
  readonly baseCheckpoint?: string;
  readonly model?: string;
  readonly inputTokens?: number;
  readonly outputTokens?: number;
  readonly cacheReadTokens?: number;
  readonly cacheWriteTokens?: number;
}

export interface ReportDraftReconcileSession {
  withWorkspaceLock<T>(operation: () => Promise<T>): Promise<T>;
  isActiveWorkflow(workflowId: string | undefined): Promise<boolean>;
  getDurableScanState(): Promise<DurableScanState>;
  getWorkspaceProvenance(): Promise<WorkspaceProvenance>;
  endReportDraft(
    result: AgentEndResult,
    options?: { readonly reconciledByWorkflowId?: string },
  ): Promise<ReportProgress>;
}

/**
 * Normalize a report target URL using WHATWG URL canonicalization so equivalent origin forms
 * (`https://host` vs `https://host/`, default ports, scheme/host casing) match while distinct
 * non-root paths (`/app` vs `/app/`) remain distinct.
 */
export function normalizeReportTargetUrl(raw: string): string {
  const trimmed = raw.trim();
  try {
    return new URL(trimmed).toString();
  } catch {
    return trimmed;
  }
}

/** Return true when two target URLs identify the same canonical workspace target. */
export function reportTargetsMatch(left: string, right: string): boolean {
  return normalizeReportTargetUrl(left) === normalizeReportTargetUrl(right);
}

function sanitizeTrailerValue(raw: string): string {
  return raw.replace(/[\r\n]+/g, ' ').trim();
}

function parseFiniteIntTrailer(raw: string | undefined): number | undefined {
  if (raw === undefined || raw.trim() === '') return undefined;
  const parsed = Number(raw.trim());
  return Number.isSafeInteger(parsed) && parsed >= 0 ? parsed : undefined;
}

function parseFiniteNumberTrailer(raw: string | undefined): number | undefined {
  if (raw === undefined || raw.trim() === '') return undefined;
  const parsed = Number(raw.trim());
  return Number.isFinite(parsed) && parsed >= 0 ? parsed : undefined;
}

/**
 * Format a report draft commit message embedding atomic provenance trailers inside the Git commit
 * object itself, so crash/lock-loss between `git commit` and `endReportDraft` leaves a verifiable
 * durable publication record in `HEAD`.
 */
export function formatReportDraftCommitMessage(
  description: string,
  provenance: Omit<ReportDraftCommitProvenance, 'commitHash'>,
): string {
  const trailers: string[] = [
    'Shannon-Report-Stage: draft',
    `Shannon-Report-Attempt: ${provenance.attemptNumber}`,
    `Shannon-Report-Duration-Ms: ${provenance.durationMs}`,
    `Shannon-Report-Cost-Usd: ${provenance.costUsd}`,
  ];
  if (provenance.turns !== undefined) {
    trailers.push(`Shannon-Report-Turns: ${provenance.turns}`);
  }
  if (provenance.workflowId !== undefined) {
    trailers.push(`Shannon-Report-Workflow-Id: ${sanitizeTrailerValue(provenance.workflowId)}`);
  }
  if (provenance.activityId !== undefined) {
    trailers.push(`Shannon-Report-Activity-Id: ${sanitizeTrailerValue(provenance.activityId)}`);
  }
  if (provenance.sessionId !== undefined) {
    trailers.push(`Shannon-Report-Session-Id: ${sanitizeTrailerValue(provenance.sessionId)}`);
  }
  if (provenance.target !== undefined) {
    trailers.push(`Shannon-Report-Target: ${sanitizeTrailerValue(provenance.target)}`);
  }
  if (provenance.baseCheckpoint !== undefined) {
    trailers.push(`Shannon-Report-Base-Checkpoint: ${sanitizeTrailerValue(provenance.baseCheckpoint)}`);
  }
  if (provenance.model !== undefined) {
    trailers.push(`Shannon-Report-Model: ${sanitizeTrailerValue(provenance.model)}`);
  }
  if (provenance.inputTokens !== undefined) {
    trailers.push(`Shannon-Report-Input-Tokens: ${provenance.inputTokens}`);
  }
  if (provenance.outputTokens !== undefined) {
    trailers.push(`Shannon-Report-Output-Tokens: ${provenance.outputTokens}`);
  }
  if (provenance.cacheReadTokens !== undefined) {
    trailers.push(`Shannon-Report-Cache-Read-Tokens: ${provenance.cacheReadTokens}`);
  }
  if (provenance.cacheWriteTokens !== undefined) {
    trailers.push(`Shannon-Report-Cache-Write-Tokens: ${provenance.cacheWriteTokens}`);
  }
  return `✅ ${sanitizeTrailerValue(description)}: completed successfully\n\n${trailers.join('\n')}`;
}

/**
 * Read structured report-draft provenance trailers from `HEAD` (walking past up to a few empty
 * `📍 Checkpoint: report` pre-execution commits from overlapping retries), or `null` if absent.
 */
export async function readCommittedReportDraftProvenance(
  deliverablesPath: string,
): Promise<ReportDraftCommitProvenance | null> {
  return withGitRepoLock(async () => {
    const logOutcome = await runGitCommandOutcome(
      ['git', 'log', '-n', '5', '--format=%H%x1f%B%x1e', 'HEAD'],
      deliverablesPath,
      'read report draft provenance from HEAD',
    );
    if (logOutcome.exitCode !== 0) {
      const lowerStderr = logOutcome.stderr.toLowerCase();
      if (lowerStderr.includes('not a git repository')) {
        if (await isProvablyMissingGitRepository(deliverablesPath)) {
          return null;
        }
        throw transientCheckpointReadError('read-report-draft-provenance');
      }
      if (
        lowerStderr.includes('does not have any commits yet') ||
        lowerStderr.includes("ambiguous argument 'head'") ||
        lowerStderr.includes('unknown revision')
      ) {
        return null;
      }
      const failure = classifyHeadReadFailure(logOutcome.stderr);
      if (failure === 'transient') {
        throw transientCheckpointReadError('read-report-draft-provenance');
      }
      return null;
    }
    const records = logOutcome.stdout
      .split('\x1e')
      .map((entry) => entry.trim())
      .filter((entry) => entry.length > 0);
    for (const record of records) {
      const sepIdx = record.indexOf('\x1f');
      if (sepIdx === -1) return null;
      const commitHash = record.slice(0, sepIdx).trim();
      if (!isCommitHash(commitHash)) return null;
      const body = record.slice(sepIdx + 1);
      const bodyLines = body.split(/\r?\n/);
      const subject = bodyLines[0]?.trim() ?? '';
      const trailers = new Map<string, string>();
      for (const line of bodyLines) {
        const colonIdx = line.indexOf(':');
        if (colonIdx <= 0) continue;
        const key = line.slice(0, colonIdx).trim();
        const value = line.slice(colonIdx + 1).trim();
        if (key.startsWith('Shannon-Report-')) {
          trailers.set(key, value);
        }
      }
      if (trailers.get('Shannon-Report-Stage') === 'draft') {
        const attemptNumber = parseFiniteIntTrailer(trailers.get('Shannon-Report-Attempt'));
        const durationMs = parseFiniteNumberTrailer(trailers.get('Shannon-Report-Duration-Ms'));
        const costUsd = parseFiniteNumberTrailer(trailers.get('Shannon-Report-Cost-Usd'));
        const turns = parseFiniteIntTrailer(trailers.get('Shannon-Report-Turns'));
        if (attemptNumber === undefined || attemptNumber < 1 || durationMs === undefined || costUsd === undefined) {
          return null;
        }

        const workflowId = trailers.get('Shannon-Report-Workflow-Id');
        const activityId = trailers.get('Shannon-Report-Activity-Id');
        const sessionId = trailers.get('Shannon-Report-Session-Id');
        const target = trailers.get('Shannon-Report-Target');
        const rawBaseCheckpoint = trailers.get('Shannon-Report-Base-Checkpoint');
        const baseCheckpoint = isCommitHash(rawBaseCheckpoint) ? rawBaseCheckpoint : undefined;
        const model = trailers.get('Shannon-Report-Model');
        const inputTokens = parseFiniteIntTrailer(trailers.get('Shannon-Report-Input-Tokens'));
        const outputTokens = parseFiniteIntTrailer(trailers.get('Shannon-Report-Output-Tokens'));
        const cacheReadTokens = parseFiniteIntTrailer(trailers.get('Shannon-Report-Cache-Read-Tokens'));
        const cacheWriteTokens = parseFiniteIntTrailer(trailers.get('Shannon-Report-Cache-Write-Tokens'));

        return {
          commitHash,
          attemptNumber,
          durationMs,
          costUsd,
          ...(turns !== undefined && { turns }),
          ...(workflowId !== undefined && workflowId !== '' && { workflowId }),
          ...(activityId !== undefined && activityId !== '' && { activityId }),
          ...(sessionId !== undefined && sessionId !== '' && { sessionId }),
          ...(target !== undefined && target !== '' && { target }),
          ...(baseCheckpoint !== undefined && { baseCheckpoint }),
          ...(model !== undefined && model !== '' && { model }),
          ...(inputTokens !== undefined && { inputTokens }),
          ...(outputTokens !== undefined && { outputTokens }),
          ...(cacheReadTokens !== undefined && { cacheReadTokens }),
          ...(cacheWriteTokens !== undefined && { cacheWriteTokens }),
        };
      }
      // Allow skipping only pre-execution empty checkpoint commits created by overlapping retries;
      // stop immediately upon reaching any real deliverable/phase commit.
      if (!subject.startsWith('📍 Checkpoint: report')) {
        return null;
      }
    }
    return null;
  });
}

/**
 * Single idempotent convergence helper for committed-but-unregistered report drafts.
 *
 * When a report draft commit landed in Git `HEAD` with `Shannon-Report-*` provenance trailers and
 * passes full `reportCheckpointIsCoherent` verification, workspace workflow-history, target, and
 * input-checkpoint lineage checks, promote it into `session.json` under
 * `withGitRepoLock` -> `withWorkspaceLock` while preserving the actual source workflow and
 * updating any already-recorded attempt in place so usage is never double-counted.
 */
export async function reconcileCommittedReportDraft(options: {
  readonly deliverablesPath: string;
  readonly auditSession: ReportDraftReconcileSession;
  readonly workflowId?: string;
  readonly logger?: ActivityLogger;
}): Promise<{ readonly reconciled: boolean; readonly checkpoint?: string; readonly model?: string }> {
  return withGitRepoLock(async () => {
    return await options.auditSession.withWorkspaceLock(async () => {
      if (!(await options.auditSession.isActiveWorkflow(options.workflowId))) {
        return { reconciled: false };
      }
      const durable = await options.auditSession.getDurableScanState();
      if (durable.report?.stage !== 'pending') {
        return { reconciled: false };
      }

      const provenance = await readCommittedReportDraftProvenance(options.deliverablesPath);
      if (provenance === null || provenance.workflowId === undefined) {
        return { reconciled: false };
      }

      const workspaceProvenance = await options.auditSession.getWorkspaceProvenance();
      if (!workspaceProvenance.workflowHistory.includes(provenance.workflowId)) {
        options.logger?.warn(
          `Skipped foreign report draft ${provenance.commitHash.slice(0, 8)} authored by ${provenance.workflowId} outside workspace ${workspaceProvenance.sessionId} workflow history`,
        );
        return { reconciled: false };
      }
      if (provenance.sessionId !== undefined && provenance.sessionId !== workspaceProvenance.sessionId) {
        return { reconciled: false };
      }
      if (provenance.target !== undefined && !reportTargetsMatch(provenance.target, workspaceProvenance.webUrl)) {
        return { reconciled: false };
      }

      if (
        !(await reportCheckpointIsCoherent(
          options.deliverablesPath,
          provenance.commitHash,
          durable.report.renumber_failed_classes,
        ))
      ) {
        return { reconciled: false };
      }

      const reportJson = await checkpointFileContents(
        options.deliverablesPath,
        provenance.commitHash,
        REPORT_JSON_FILENAME,
      );
      if (reportJson === null) {
        return { reconciled: false };
      }
      let decoded: ReportData;
      try {
        decoded = JSON.parse(reportJson) as ReportData;
      } catch {
        return { reconciled: false };
      }
      if (
        typeof decoded.report_meta?.target !== 'string' ||
        !reportTargetsMatch(decoded.report_meta.target, workspaceProvenance.webUrl)
      ) {
        return { reconciled: false };
      }
      if (typeof decoded.report_meta?.exploit === 'boolean' && decoded.report_meta.exploit !== durable.exploit) {
        return { reconciled: false };
      }

      if (provenance.baseCheckpoint !== undefined) {
        const parentCommit = await resolveCheckpointCommit(options.deliverablesPath, `${provenance.commitHash}^`);
        if (parentCommit !== provenance.baseCheckpoint) {
          return { reconciled: false };
        }
      }
      const lineageAnchor = provenance.baseCheckpoint ?? provenance.commitHash;
      for (const inputCheckpoint of workspaceProvenance.expectedInputCheckpoints) {
        if (inputCheckpoint === provenance.commitHash) {
          return { reconciled: false };
        }
        if (!(await checkpointIsAncestor(inputCheckpoint, lineageAnchor, options.deliverablesPath))) {
          return { reconciled: false };
        }
      }

      const reconciledByWorkflowId = options.workflowId ?? provenance.workflowId;
      await options.auditSession.endReportDraft(
        {
          attemptNumber: provenance.attemptNumber,
          duration_ms: provenance.durationMs,
          cost_usd: provenance.costUsd,
          ...(provenance.inputTokens !== undefined && { input_tokens: provenance.inputTokens }),
          ...(provenance.outputTokens !== undefined && { output_tokens: provenance.outputTokens }),
          ...(provenance.cacheReadTokens !== undefined && { cache_read_tokens: provenance.cacheReadTokens }),
          ...(provenance.cacheWriteTokens !== undefined && { cache_write_tokens: provenance.cacheWriteTokens }),
          ...(provenance.turns !== undefined && { turns: provenance.turns }),
          success: true,
          ...(provenance.model !== undefined && { model: provenance.model }),
          checkpoint: provenance.commitHash,
          workflowId: provenance.workflowId,
          ...(provenance.activityId !== undefined && { activityId: provenance.activityId }),
        },
        { reconciledByWorkflowId },
      );

      options.logger?.info(
        `Reconciled committed report draft ${provenance.commitHash.slice(0, 8)} (authored by ${provenance.workflowId}) into durable ledger`,
      );
      return {
        reconciled: true,
        checkpoint: provenance.commitHash,
        ...(provenance.model !== undefined && { model: provenance.model }),
      };
    });
  });
}
