// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

import { resolve } from 'node:path';
import { Type } from 'typebox';
import {
  CodemapIntegrityError,
  loadCodemapPromptContext,
  loadVerifiedCodemapManifest,
  readVerifiedCodemapArtifact,
} from '../../../../services/codemap/index.js';
import type { AgenticSastResearchReduction } from '../../types.js';
import {
  addUsage,
  buildFingerprint,
  loadArtifactRef,
  loadCompletedArtifact,
  publishCheckpointArtifact,
  sha256Bytes,
  stableJson,
} from '../artifacts.js';
import { createFindingCollector } from '../collectors.js';
import type { CapellaFinding } from '../finding-types.js';
import { buildCodePathScopeSnippet, buildResearchAssignment, RESEARCH_TOOLS, TRIAGE_TOOLS } from '../prompt-context.js';
import { createCapellaPromptLoader, DEFAULT_CAPELLA_SYSTEM_PROMPTS } from '../prompt-loader.js';
import { type Investigation, TRIAGE_SCHEMA, type TriageResult } from '../schemas.js';
import { createCapellaSessionNamer } from '../session-label.js';
import { shardFailureKind } from '../shard-failures.js';
import {
  CAPELLA_AUDIT_CONCURRENCY,
  CAPELLA_TRIAGE_CONCURRENCY,
  type CapellaStageRuntime,
  type CompletedStage,
  type ResearchAuditCoverage,
  type ResearchCoverage,
  type ResearchStageInput,
  type ResearchValue,
  ZERO_CAPELLA_USAGE,
} from '../types.js';
import { isArchitectureValue, isFindingSetValue, isPlanValue, isResearchValue, isTriageResult } from '../validation.js';
import {
  aggregateShardFailure,
  artifactLineage,
  completeStage,
  effectiveSessionTimeoutMs,
  maybeReuseStage,
  publishRawFindingAssets,
  resolveStageIdentity,
  runCollectorSession,
  withTemporaryFindings,
} from './shared.js';

const AUDIT_MAX_TURNS = 200;
const TRIAGE_MAX_TURNS = 100;
const TRIAGE_REPAIR_POLICY_VERSION = 1;
const TRIAGE_BATCH_SCHEME = 2;
const TRIAGE_MAX_BATCH_FILES = 20;

interface TriageCheckpoint {
  readonly batchId: string;
  readonly files: string[];
  readonly classifications: TriageResult['classifications'];
}

interface AuditCheckpoint {
  readonly investigationId: string;
  readonly title: string;
  readonly findings: CapellaFinding[];
  readonly salvagedTurnLimit: boolean;
}

interface PoolItemResult<T> {
  readonly value: T;
  readonly reused: boolean;
}

interface PoolSuccess<T> {
  readonly status: 'succeeded';
  readonly value: T;
}

export interface PoolFailure {
  readonly status: 'failed';
  readonly error: unknown;
}

type PoolOutcome<T> = PoolSuccess<T> | PoolFailure;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isTriageCheckpoint(value: unknown): value is TriageCheckpoint {
  if (
    !isRecord(value) ||
    typeof value.batchId !== 'string' ||
    !Array.isArray(value.files) ||
    !value.files.every((file) => typeof file === 'string') ||
    !isTriageResult({ classifications: value.classifications })
  ) {
    return false;
  }
  const classifications = value.classifications as TriageResult['classifications'];
  const assigned = new Set(value.files as string[]);
  const classified = classifications.map((classification) => classification.file);
  // Assigned files are unique, and every stored classification names a distinct assigned path.
  // The set may be incomplete (fewer classifications than assigned) but is never inflated by a
  // duplicate path or an unexpected path, so reusing it cannot overstate coverage.
  return (
    assigned.size === value.files.length &&
    new Set(classified).size === classified.length &&
    classified.every((file) => assigned.has(file))
  );
}

function isAuditCheckpoint(value: unknown): value is AuditCheckpoint {
  return (
    isRecord(value) &&
    /^[0-9a-f]{20}$/.test(String(value.investigationId)) &&
    typeof value.title === 'string' &&
    value.title.length > 0 &&
    typeof value.salvagedTurnLimit === 'boolean' &&
    isFindingSetValue({ findings: value.findings })
  );
}

function compareText(left: string, right: string): number {
  if (left < right) return -1;
  if (left > right) return 1;
  return 0;
}

function batchFiles(files: readonly string[]): string[][] {
  if (files.length === 0) return [];
  const sorted = [...files].sort(compareText);
  const batches: string[][] = [];
  for (let index = 0; index < sorted.length; index += TRIAGE_MAX_BATCH_FILES) {
    batches.push(sorted.slice(index, index + TRIAGE_MAX_BATCH_FILES));
  }
  return batches;
}

function missingAssignedFiles(
  assignedFiles: readonly string[],
  classifications: TriageResult['classifications'],
): string[] {
  const classified = new Set(classifications.map((classification) => classification.file));
  return assignedFiles.filter((file) => !classified.has(file));
}

/**
 * Concurrency-independent fingerprint for the research stage so resizing worker pools
 * preserves valid triage and audit checkpoints.
 */
export function buildResearchFingerprint(
  runInputFingerprint: string,
  renderedPromptsSha256: string,
  architectureLineage: Record<string, string>,
  planLineage: Record<string, string>,
  codemapRef?: { readonly dirPath: string; readonly manifestSha256: string },
): string {
  return buildFingerprint({
    stage: 'research',
    runInputFingerprint,
    renderedPromptsSha256,
    architecture: architectureLineage,
    plan: planLineage,
    triageBatchScheme: TRIAGE_BATCH_SCHEME,
    triageMaxBatchFiles: TRIAGE_MAX_BATCH_FILES,
    triageRepairPolicyVersion: TRIAGE_REPAIR_POLICY_VERSION,
    ...(codemapRef !== undefined && { codemap: codemapRef }),
  });
}

const BOILERPLATE_OR_ASSET_RE =
  /(?:^|\/)(?:__tests__|tests?|fixtures?|mocks?|docs?|examples?)\/|\.(?:test|spec)\.[^.]+$|\.(?:css|scss|less|svg|png|jpg|jpeg|gif|ico|woff2?|ttf|md|txt|lock)$/iu;

async function prefilterCodemapBoilerplate(
  codemapDir: string,
  files: readonly string[],
  expectedSha256?: string,
): Promise<{ readonly skippedFiles: readonly string[]; readonly remainingFiles: readonly string[] }> {
  let manifest;
  try {
    manifest = await loadVerifiedCodemapManifest(codemapDir, expectedSha256);
  } catch (error) {
    if (error instanceof CodemapIntegrityError && error.code === 'codemap_absent') {
      return { skippedFiles: [], remainingFiles: files };
    }
    throw error;
  }
  const [sinksDoc, routesDoc] = await Promise.all([
    readVerifiedCodemapArtifact<{ readonly sinks?: readonly { readonly file: string }[] }>(
      codemapDir,
      manifest,
      'sinks.json',
      true,
    ),
    readVerifiedCodemapArtifact<{ readonly routes?: readonly { readonly file: string }[] }>(
      codemapDir,
      manifest,
      'routes_static.json',
      true,
    ),
  ]);
  const activeSet = new Set<string>([
    ...(sinksDoc.sinks ?? []).map((s) => s.file),
    ...(routesDoc.routes ?? []).map((r) => r.file),
  ]);
  const skippedFiles: string[] = [];
  const remainingFiles: string[] = [];
  for (const file of files) {
    if (BOILERPLATE_OR_ASSET_RE.test(file) && !activeSet.has(file)) {
      skippedFiles.push(file);
    } else {
      remainingFiles.push(file);
    }
  }
  return { skippedFiles, remainingFiles };
}

/**
 * Settle every unit and preserve input order. Callers decide which typed failures
 * are tolerable at their own stage boundary.
 */
export async function runSettledPool<T, R>(
  items: readonly T[],
  concurrency: number,
  run: (item: T, index: number) => Promise<R>,
): Promise<Array<PoolOutcome<R>>> {
  const results: Array<PoolOutcome<R>> = [];
  let cursor = 0;
  const workerCount = Math.min(concurrency, items.length);
  const workers = Array.from({ length: workerCount }, async () => {
    while (true) {
      const index = cursor;
      cursor += 1;
      const item = items[index];
      if (item === undefined) return;
      try {
        results[index] = { status: 'succeeded', value: await run(item, index) };
      } catch (error) {
        results[index] = { status: 'failed', error };
      }
    }
  });
  await Promise.all(workers);
  return results;
}

function successfulPoolValues<T>(outcomes: readonly PoolOutcome<T>[]): T[] {
  return outcomes.flatMap((outcome) => (outcome.status === 'succeeded' ? [outcome.value] : []));
}

/**
 * Reduce a triage batch's raw classifications to the usable set: one classification per assigned
 * path, in first-seen order. Unexpected paths and duplicate classifications are dropped, so they
 * can never inflate coverage. A schema-valid batch that omits some assigned files yields fewer
 * usable classifications rather than a failure.
 */
export function usableClassifications(
  assignedFiles: readonly string[],
  classifications: TriageResult['classifications'],
): TriageResult['classifications'] {
  const assigned = new Set(assignedFiles);
  const seen = new Set<string>();
  const usable: TriageResult['classifications'] = [];
  for (const classification of classifications) {
    if (!assigned.has(classification.file) || seen.has(classification.file)) continue;
    seen.add(classification.file);
    usable.push(classification);
  }
  return usable;
}

/**
 * Compute the deterministic triage-coverage result once, from the exact assigned file set and the
 * usable classifications each batch produced. `missingFiles` (sorted) is the private evidence of
 * which assigned paths went unclassified.
 */
export function computeTriageCoverage(checkpoints: readonly TriageCheckpoint[]): ResearchCoverage {
  const consideredFiles = new Set<string>();
  const classifiedFiles = new Set<string>();
  let affectedBatchCount = 0;
  for (const checkpoint of checkpoints) {
    for (const file of checkpoint.files) consideredFiles.add(file);
    for (const classification of checkpoint.classifications) classifiedFiles.add(classification.file);
    if (checkpoint.classifications.length < checkpoint.files.length) affectedBatchCount += 1;
  }
  const consideredCount = consideredFiles.size;
  const classifiedCount = classifiedFiles.size;
  return {
    consideredCount,
    classifiedCount,
    omittedCount: consideredCount - classifiedCount,
    affectedBatchCount,
    missingFiles: [...consideredFiles].filter((file) => !classifiedFiles.has(file)).sort(compareText),
  };
}

/** Counts-only aggregate research reduction; carries no path, id, or model text. */
export function buildResearchReduction(
  triage: ResearchCoverage,
  audit: ResearchAuditCoverage,
): AgenticSastResearchReduction {
  return {
    stage: 'research',
    reason: 'incomplete_research',
    triageConsideredCount: triage.consideredCount,
    triageClassifiedCount: triage.classifiedCount,
    triageOmittedCount: triage.omittedCount,
    affectedTriageBatchCount: triage.affectedBatchCount,
    auditUnitCount: audit.consideredCount,
    salvagedAuditSessionCount: audit.salvagedSessionCount,
    ...(audit.failedCount !== undefined && audit.failedCount > 0 && { failedAuditUnitCount: audit.failedCount }),
  };
}

function investigationId(investigation: Investigation): string {
  return buildFingerprint({ investigation }).slice(0, 20);
}

function combineFindings(checkpoints: readonly AuditCheckpoint[]): CapellaFinding[] {
  // Different investigations can report the same finding id. Ordering by id and then
  // serialized body before first-wins insertion makes the surviving body deterministic.
  const candidates = checkpoints
    .flatMap((checkpoint) => checkpoint.findings)
    .sort((left, right) => compareText(left.id, right.id) || compareText(stableJson(left), stableJson(right)));
  const byId = new Map<string, CapellaFinding>();
  for (const finding of candidates) {
    if (!byId.has(finding.id)) byId.set(finding.id, finding);
  }
  return [...byId.values()].sort((left, right) => compareText(left.id, right.id));
}

export async function runResearchStage(
  input: ResearchStageInput,
  runtime: CapellaStageRuntime,
): Promise<CompletedStage<ResearchValue>> {
  const startedAt = Date.now();
  const architecture = await loadArtifactRef(
    input.artifactRoot,
    input.architectureArtifact,
    'architecture',
    isArchitectureValue,
  );
  const plan = await loadArtifactRef(input.artifactRoot, input.planArtifact, 'plan', isPlanValue);
  const identity = await resolveStageIdentity(input);
  const loader = createCapellaPromptLoader(input.promptDir);
  const scope = buildCodePathScopeSnippet(input.codePathFocus, input.codePathAvoids);
  const triageBasePrompt = loader.render(
    'sast.capella.triage',
    { ...TRIAGE_TOOLS, LANGUAGE_CONTEXT: '', BOUNDARY_CONTEXT: scope, TARGET_FILES: '' },
    { pipelineTestingMode: input.pipelineTestingMode },
  );
  const auditBasePrompt = loader.render(
    'sast.capella.research',
    { ...RESEARCH_TOOLS, LANGUAGE_CONTEXT: '', BOUNDARY_CONTEXT: scope },
    { pipelineTestingMode: input.pipelineTestingMode },
  );
  const triageSystemPrompt = loader.renderSystemPrompt('triage', DEFAULT_CAPELLA_SYSTEM_PROMPTS.triage);
  const triageRepairSystemPrompt = loader.renderSystemPrompt(
    'triage_repair',
    DEFAULT_CAPELLA_SYSTEM_PROMPTS.triage_repair,
  );
  const auditSystemPrompt = loader.renderSystemPrompt('research', DEFAULT_CAPELLA_SYSTEM_PROMPTS.research);
  const hasSystemOverride =
    triageSystemPrompt !== DEFAULT_CAPELLA_SYSTEM_PROMPTS.triage ||
    triageRepairSystemPrompt !== DEFAULT_CAPELLA_SYSTEM_PROMPTS.triage_repair ||
    auditSystemPrompt !== DEFAULT_CAPELLA_SYSTEM_PROMPTS.research;
  const renderedPromptsSha256 = buildFingerprint({
    triageBasePrompt,
    auditBasePrompt,
    ...(hasSystemOverride && {
      triageSystemPromptSha256: sha256Bytes(triageSystemPrompt),
      triageRepairSystemPromptSha256: sha256Bytes(triageRepairSystemPrompt),
      auditSystemPromptSha256: sha256Bytes(auditSystemPrompt),
    }),
  });
  const codemapContext =
    input.codemapRef !== undefined
      ? await loadCodemapPromptContext(input.codemapRef.dirPath, undefined, input.codemapRef.manifestSha256)
      : '';
  const sharedAuditBasePrompt = codemapContext ? `${auditBasePrompt}\n\n${codemapContext}` : auditBasePrompt;

  const triageWorkers = input.triageWorkers ?? CAPELLA_TRIAGE_CONCURRENCY;
  const auditWorkers = input.auditWorkers ?? CAPELLA_AUDIT_CONCURRENCY;
  const fingerprint = buildResearchFingerprint(
    identity.runInputFingerprint,
    renderedPromptsSha256,
    artifactLineage(input.architectureArtifact),
    artifactLineage(input.planArtifact),
    input.codemapRef,
  );
  // Invalidate old aggregate coverage, keeping the per-batch checkpoint keys stable.
  const coverageFingerprint = input.codemapRef === undefined
    ? fingerprint
    : buildFingerprint({ researchFingerprint: fingerprint, coverageVersion: 2 });
  const reused = await maybeReuseStage(input, 'research', coverageFingerprint, isResearchValue, identity, startedAt);
  if (reused) return reused;

  const allFiles = [...new Set(plan.value.investigations.flatMap((investigation) => investigation.target_files))].sort(
    compareText,
  );
  const prefiltered =
    input.codemapRef !== undefined
      ? await prefilterCodemapBoilerplate(input.codemapRef.dirPath, allFiles, input.codemapRef.manifestSha256)
      : { skippedFiles: [], remainingFiles: allFiles };
  const batches = batchFiles(prefiltered.remainingFiles).map((files) => ({
    files,
    batchId: buildFingerprint({ files }).slice(0, 20),
  }));

  const codemapManifest =
    input.codemapRef !== undefined
      ? await loadVerifiedCodemapManifest(input.codemapRef.dirPath, input.codemapRef.manifestSha256).catch(() => undefined)
      : undefined;
  const isTinyRepo = codemapManifest ? codemapManifest.scaleTier === 'tiny' : allFiles.length <= 25;
  const triageMaxTurns = isTinyRepo ? 25 : TRIAGE_MAX_TURNS;
  const auditMaxTurns = isTinyRepo ? 45 : AUDIT_MAX_TURNS;
  const tinyRepoNote = isTinyRepo
    ? '\n\nRepository scale note (`scaleTier=tiny`): inspect the assigned files directly and submit your structured result promptly without redundant directory scans.'
    : '';

  const triageOutcomes = await runSettledPool(batches, triageWorkers, async (batch, index) => {
    // The label is display-only; it is derived from the dispatch index and kept out of the batch
    // and the checkpoint fingerprint, which must stay keyed on the batch content alone.
    const sessionLabel = `triage ${index + 1}`;
    const checkpointPath = resolve(input.artifactRoot, 'research', 'triage', `${batch.batchId}.json`);
    const checkpointFingerprint = buildFingerprint({ researchFingerprint: fingerprint, wave: 'triage', ...batch });
    const cached = await loadCompletedArtifact(
      input.artifactRoot,
      checkpointPath,
      'research',
      checkpointFingerprint,
      isTriageCheckpoint,
    );
    if (cached) return { value: cached.value, usage: cached.usage, reused: true };

    const userPrompt = `${triageBasePrompt}${tinyRepoNote}\n\nAssigned files:\n${batch.files.map((file) => `- ${file}`).join('\n')}`;
    const primaryResponse = await runtime.executor.run<TriageResult>({
      stage: 'research',
      role: 'small',
      cwd: input.repoPath,
      systemPrompt: triageSystemPrompt,
      userPrompt,
      maxTurns: triageMaxTurns,
      timeoutMs: effectiveSessionTimeoutMs(input.timeoutMs, runtime),
      tools: runtime.repositoryTools,
      outputSchema: Type.Unsafe(TRIAGE_SCHEMA),
      signal: runtime.signal,
      sessionLabel,
    });
    let usage = primaryResponse.usage;
    const primaryIsValid = isTriageResult(primaryResponse.output);
    let classifications = primaryIsValid
      ? usableClassifications(batch.files, primaryResponse.output.classifications)
      : [];
    const missingFiles = missingAssignedFiles(batch.files, classifications);
    if (missingFiles.length > 0) {
      const repairPrompt = [
        `${triageBasePrompt}${tinyRepoNote}`,
        'Repair pass: the previous session was invalid or omitted the assigned files below. Classify every listed file.',
        missingFiles.map((file) => `- ${file}`).join('\n'),
      ].join('\n\n');
      const repairResponse = await runtime.executor.run<TriageResult>({
        stage: 'research',
        role: 'small',
        cwd: input.repoPath,
        systemPrompt: triageSystemPrompt,
        userPrompt: repairPrompt,
        maxTurns: triageMaxTurns,
        timeoutMs: effectiveSessionTimeoutMs(input.timeoutMs, runtime),
        tools: runtime.repositoryTools,
        outputSchema: Type.Unsafe(TRIAGE_SCHEMA),
        signal: runtime.signal,
        sessionLabel: `${sessionLabel} repair`,
      });
      if (isTriageResult(repairResponse.output)) {
        const repaired = usableClassifications(missingFiles, repairResponse.output.classifications);
        classifications = usableClassifications(batch.files, [...classifications, ...repaired]);
      }
      usage = addUsage(usage, repairResponse.usage);
    }

    // A primary or repair response can remain invalid or incomplete after the one repair session.
    // Publish only usable classifications and let the deterministic coverage summary disclose the
    // remaining reduction.
    const value: TriageCheckpoint = {
      batchId: batch.batchId,
      files: [...batch.files],
      classifications,
    };
    await publishCheckpointArtifact(
      input.artifactRoot,
      checkpointPath,
      'research',
      checkpointFingerprint,
      usage,
      value,
    );
    return { value, usage, reused: false };
  });

  const triageFailures = triageOutcomes.filter((outcome): outcome is PoolFailure => outcome.status === 'failed');
  const triageResults = successfulPoolValues(triageOutcomes);
  const failedTriagePlaceholders: TriageCheckpoint[] = [];
  if (triageFailures.length > 0) {
    const aggregated = aggregateShardFailure(triageFailures, {
      allowCancellation: runtime.signal.aborted,
      stage: 'research',
    });
    const canSalvageTriage =
      runtime.isFinalAttempt === true &&
      triageResults.length > 0 &&
      shardFailureKind(aggregated, { allowCancellation: runtime.signal.aborted }) === 'transient';
    if (!canSalvageTriage) throw aggregated;
    for (let index = 0; index < batches.length; index++) {
      if (triageOutcomes[index]?.status === 'failed') {
        const failedBatch = batches[index]!;
        failedTriagePlaceholders.push({
          batchId: failedBatch.batchId,
          files: [...failedBatch.files],
          classifications: [],
        });
      }
    }
  }

  const flaggedFiles = [
    ...new Set(
      triageResults.flatMap((result) =>
        result.value.classifications
          .filter((classification) => classification.potentially_flawed)
          .map((classification) => classification.file),
      ),
    ),
  ].sort(compareText);
  const flaggedSet = new Set(flaggedFiles);
  const audits = plan.value.investigations
    .map((investigation) => ({
      investigation,
      investigationId: investigationId(investigation),
      flaggedFiles: investigation.target_files.filter((file) => flaggedSet.has(file)),
    }))
    .filter((audit) => audit.flaggedFiles.length > 0);

  const nameAuditSession = createCapellaSessionNamer('audit');
  const auditOutcomes = await runSettledPool(audits, auditWorkers, async (audit) => {
    // Assign the label synchronously, before any await, so concurrent siblings cannot race.
    const sessionLabel = nameAuditSession(audit.investigation.title);
    const checkpointPath = resolve(input.artifactRoot, 'research', 'audit', `${audit.investigationId}.json`);
    const checkpointFingerprint = buildFingerprint({
      researchFingerprint: fingerprint,
      wave: 'audit',
      investigationId: audit.investigationId,
      flaggedFiles: [...audit.flaggedFiles].sort(compareText),
    });
    const cached = await loadCompletedArtifact(
      input.artifactRoot,
      checkpointPath,
      'research',
      checkpointFingerprint,
      isAuditCheckpoint,
    );
    if (cached) return { value: cached.value, usage: cached.usage, reused: true };

    const value = await withTemporaryFindings(input.artifactRoot, [], async (findingsDir) => {
      const collector = createFindingCollector({ findingsDir });
      const userPrompt = `${sharedAuditBasePrompt}${tinyRepoNote}\n\n${buildResearchAssignment(
        audit.investigation,
        audit.flaggedFiles,
        architecture.value.knowledgeBase,
      )}`;
      const session = await runCollectorSession(
        () =>
          runtime.executor.run<void>({
            stage: 'research',
            role: 'medium',
            cwd: input.repoPath,
            systemPrompt: auditSystemPrompt,
            userPrompt,
            maxTurns: auditMaxTurns,
            timeoutMs: effectiveSessionTimeoutMs(input.timeoutMs, runtime),
            tools: [...runtime.repositoryTools, ...collector.tools],
            signal: runtime.signal,
            sessionLabel,
          }),
        () => collector.getFindings().length,
      );
      const checkpoint: AuditCheckpoint = {
        investigationId: audit.investigationId,
        title: audit.investigation.title,
        findings: collector.getFindings().sort((left, right) => compareText(left.id, right.id)),
        salvagedTurnLimit: session.salvagedTurnLimit,
      };
      return { checkpoint, usage: session.usage };
    });
    await publishCheckpointArtifact(
      input.artifactRoot,
      checkpointPath,
      'research',
      checkpointFingerprint,
      value.usage,
      value.checkpoint,
    );
    return { value: value.checkpoint, usage: value.usage, reused: false };
  });

  const auditFailures = auditOutcomes.filter((outcome): outcome is PoolFailure => outcome.status === 'failed');
  const auditResults = successfulPoolValues(auditOutcomes);
  if (auditFailures.length > 0) {
    const aggregated = aggregateShardFailure(auditFailures, {
      allowCancellation: runtime.signal.aborted,
      stage: 'research',
    });
    const canSalvageAudits =
      runtime.isFinalAttempt === true &&
      auditResults.length > 0 &&
      shardFailureKind(aggregated, { allowCancellation: runtime.signal.aborted }) === 'transient';
    if (!canSalvageAudits) throw aggregated;
  }
  const failedAuditCount = Math.max(0, audits.length - auditResults.length);

  const findings = combineFindings(auditResults.map((result) => result.value));
  // Durable traces of what triage flagged and which investigations actually ran,
  // published for inspection of a finished or resumed scan.
  await publishCheckpointArtifact(
    input.artifactRoot,
    resolve(input.artifactRoot, 'research', 'flagged.json'),
    'research',
    buildFingerprint({ researchFingerprint: fingerprint, flaggedFiles }),
    ZERO_CAPELLA_USAGE,
    { flaggedFiles },
  );
  await publishCheckpointArtifact(
    input.artifactRoot,
    resolve(input.artifactRoot, 'research', 'audited.json'),
    'research',
    buildFingerprint({
      researchFingerprint: fingerprint,
      investigationIds: auditResults.map((result) => result.value.investigationId),
    }),
    ZERO_CAPELLA_USAGE,
    { investigationIds: auditResults.map((result) => result.value.investigationId).sort(compareText) },
  );
  await publishRawFindingAssets(input, findings);

  const allUnits: Array<PoolItemResult<unknown> & { usage: typeof ZERO_CAPELLA_USAGE }> = [
    ...triageResults,
    ...auditResults,
  ];
  const usage = allUnits.reduce((total, result) => addUsage(total, result.usage), ZERO_CAPELLA_USAGE);
  const triageCheckpoints: TriageCheckpoint[] = [
    ...(prefiltered.skippedFiles.length > 0
      ? [
          {
            batchId: 'stage0-prefilter',
            // Deterministic Stage-0 boilerplate/static-asset classification; classified as
            // potentially_flawed=false so it is counted as classified rather than omitted.
            files: [...prefiltered.skippedFiles],
            classifications: prefiltered.skippedFiles.map((file) => ({
              file,
              potentially_flawed: false,
              reason:
                'Deterministically classified as non-security static asset/test/boilerplate by Stage-0 codemap prefilter (no static routes or sinks).',
            })),
          },
        ]
      : []),
    ...triageResults.map((result) => result.value),
    ...failedTriagePlaceholders,
  ];
  const triageCoverage = computeTriageCoverage(triageCheckpoints);
  const auditCoverage: ResearchAuditCoverage = {
    consideredCount: audits.length,
    completedCount: auditResults.length,
    salvagedSessionCount: auditResults.filter((result) => result.value.salvagedTurnLimit).length,
    ...(failedAuditCount > 0 && { failedCount: failedAuditCount }),
  };
  const reduced = triageCoverage.omittedCount > 0 || auditCoverage.salvagedSessionCount > 0 || failedAuditCount > 0;
  const coverage = reduced ? 'reduced' : 'complete';
  const reduction = reduced ? buildResearchReduction(triageCoverage, auditCoverage) : undefined;
  const value: ResearchValue = {
    findings,
    flaggedFiles,
    dispatchedCount: auditResults.filter((result) => !result.reused).length,
    resumedCount: auditResults.filter((result) => result.reused).length,
    coverage,
    triageCoverage,
    auditCoverage,
    ...(reduction !== undefined && { reduction }),
  };
  return completeStage(input, 'research', coverageFingerprint, usage, value, identity, startedAt);
}
