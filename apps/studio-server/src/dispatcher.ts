// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

import { execFile } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import fs from 'node:fs';
import { readdir, readFile } from 'node:fs/promises';
import path from 'node:path';
import { promisify } from 'node:util';
import type {
  ConcurrencyOverrideInput,
  EntryStage,
  ExecutionMode,
  L0Subtask,
  LlmBackendMode,
  MockFixtureSource,
  PromptRunSnapshot,
  RiskClass,
  StageExecutionScope,
  StudioFlowKind,
  StudioRunEvent,
  StudioRunMode,
  StudioRunRecord,
  TargetedDispatchRequest,
  VerificationJobInput,
} from '@shannon/contracts';
import { ALL_RISK_CLASSES, LAYER_ORDER } from '@shannon/contracts';
import { sliceQueueByTargetIds } from '@shannon/worker/layers/l2-queue';
import {
  listBranches,
  readDeliverablesRiskQueue,
  resolveBranchDeliverablesDir,
  writeBranchPromptSnapshot,
} from '@shannon/worker/services/branch-manager';
import { capturePromptRunSnapshot, resolvePromptOverridesDir } from '@shannon/worker/services/prompt-overrides';
import {
  CAPELLA_TRIAGE_CONCURRENCY_LIMIT,
  CAPELLA_VERDICT_DEFAULT_CONCURRENCY,
  CONCURRENCY_FIELD_LIMITS,
  DEFAULT_GLOBAL_LLM_CONCURRENCY,
  DEFAULT_PRE_RECON_CONCURRENCY,
  DEFAULT_RECON_CONCURRENCY,
  DEFAULT_SHARDED_LANE_CONCURRENCY,
  validateLaneCombo,
} from '@shannon/worker/types/run-limits';
import { acquireBranchWriter, deliverableDigests, materializeOverrides, type WorkerStatus } from './run-integrity.js';
import { StudioRunStore } from './run-store.js';
import { executeDockerWorkerRun, stageRangeRequiresSourceRepo } from './runner.js';

const execFileAsync = promisify(execFile);

const VALID_MODES: ReadonlySet<ExecutionMode> = new Set([
  'active-exploit',
  'mock-replay',
  'discovery-only',
]);

const STAGE_RANK: Readonly<Record<EntryStage, number>> = {
  L0: 0,
  L1: 1,
  L2: 2,
  L3: 3,
  L4: 4,
};

export class StudioValidationError extends Error {
  readonly statusCode: number;
  constructor(message: string, statusCode = 400) {
    super(message);
    this.name = 'StudioValidationError';
    this.statusCode = statusCode;
  }
}

export interface ConcurrencyBoundsSpec {
  readonly bounds: typeof CONCURRENCY_FIELD_LIMITS;
  readonly defaults: Required<ConcurrencyOverrideInput>;
}

export function getConcurrencyBoundsSpec(): ConcurrencyBoundsSpec {
  return {
    bounds: CONCURRENCY_FIELD_LIMITS,
    defaults: {
      global_llm: DEFAULT_GLOBAL_LLM_CONCURRENCY,
      pre_recon: DEFAULT_PRE_RECON_CONCURRENCY,
      recon: DEFAULT_RECON_CONCURRENCY,
      capella_triage: CAPELLA_TRIAGE_CONCURRENCY_LIMIT > 8 ? 8 : CAPELLA_TRIAGE_CONCURRENCY_LIMIT,
      capella_audit: CAPELLA_VERDICT_DEFAULT_CONCURRENCY,
      capella_review: CAPELLA_VERDICT_DEFAULT_CONCURRENCY,
      capella_critic: CAPELLA_VERDICT_DEFAULT_CONCURRENCY,
      capella_confirm: CAPELLA_VERDICT_DEFAULT_CONCURRENCY,
      capella_calibrate: CAPELLA_VERDICT_DEFAULT_CONCURRENCY,
      max_lanes: DEFAULT_SHARDED_LANE_CONCURRENCY,
      lane_instances: 1,
    },
  };
}

export function validateConcurrencyOverrides(
  input: ConcurrencyOverrideInput | undefined,
): ConcurrencyOverrideInput | undefined {
  if (input === undefined) return undefined;
  const cleaned: Record<string, number> = {};
  for (const [key, limit] of Object.entries(CONCURRENCY_FIELD_LIMITS)) {
    const rawVal = (input as Record<string, unknown>)[key];
    if (rawVal === undefined) continue;
    if (typeof rawVal !== 'number' || !Number.isInteger(rawVal) || rawVal < 1 || rawVal > limit) {
      throw new StudioValidationError(
        `Invalid concurrency.${key}=${String(rawVal)}: expected whole number from 1 to ${limit}.`,
        400,
      );
    }
    cleaned[key] = rawVal;
  }

  const combo = validateLaneCombo(cleaned['max_lanes'], cleaned['lane_instances'], {
    maxLabel: 'concurrency.max_lanes',
    instancesLabel: 'concurrency.lane_instances',
  });
  if (!combo.ok) {
    throw new StudioValidationError(combo.error, 400);
  }
  return Object.keys(cleaned).length > 0 ? (cleaned as ConcurrencyOverrideInput) : undefined;
}

export interface DispatchPlanSummary {
  readonly workspaceDir: string;
  readonly deliverablesDir: string;
  readonly capellaSourceDir?: string;
  readonly promptSnapshotPath: string;
  readonly promptSnapshot: PromptRunSnapshot;
  readonly targetClasses: readonly RiskClass[];
  readonly selectedIdsByClass: Readonly<Record<string, readonly string[]>>;
  readonly verificationJobs: readonly VerificationJobInput[];
  readonly stopAfterStage: EntryStage;
  readonly stageScope: StageExecutionScope;
  readonly flowKind: StudioFlowKind;
  readonly runMode: StudioRunMode;
  readonly llmBackend: LlmBackendMode;
  readonly llmModel?: string;
  readonly mockFixture?: MockFixtureSource;
  readonly triggerL4After?: boolean;
  readonly l0Subtasks?: readonly L0Subtask[];
  readonly includeCapella?: boolean;
  readonly useCapellaSarif?: boolean;
  readonly webUrl?: string;
  readonly repoPath?: string;
  readonly configPath?: string;
}

export interface StudioExecutorContext {
  readonly run: StudioRunRecord;
  readonly request: TargetedDispatchRequest;
  readonly plan: DispatchPlanSummary;
  readonly runStore: StudioRunStore;
  readonly signal: AbortSignal;
  readonly emit: (level: StudioRunEvent['level'], message: string, stage?: string) => void;
}

interface ExecutionResult {
  readonly workflowId?: string;
  readonly status?: WorkerStatus;
}

export type StudioRunExecutor = (ctx: StudioExecutorContext) => Promise<ExecutionResult | void>;

export interface StudioDispatcherOptions {
  readonly workspacesDir: string;
  readonly overridesDir?: string;
  readonly studioStateDir?: string;
  readonly runStore?: StudioRunStore;
  readonly runExecutor?: StudioRunExecutor;
}

function assertSafeWorkspaceName(workspace: string): string {
  if (!/^[a-zA-Z0-9._-]+$/.test(workspace) || workspace.includes('..')) {
    throw new StudioValidationError(`Invalid workspace name: ${workspace}`, 400);
  }
  return workspace;
}

function isRiskClass(value: string): value is RiskClass {
  return (ALL_RISK_CLASSES as readonly string[]).includes(value);
}

export class StudioDispatcher {
  private readonly workspacesDir: string;
  private readonly overridesDir: string | undefined;
  readonly runStore: StudioRunStore;
  private readonly runExecutor: StudioRunExecutor | undefined;
  private readonly subscribers = new Map<string, Set<(event: StudioRunEvent) => void>>();
  private readonly settledSubscribers = new Map<string, Set<(run: StudioRunRecord) => void>>();
  private readonly abortControllers = new Map<string, AbortController>();

  constructor(options: StudioDispatcherOptions) {
    this.workspacesDir = path.resolve(options.workspacesDir);
    this.overridesDir = resolvePromptOverridesDir(options.overridesDir);
    const stateDir =
      options.studioStateDir ?? path.resolve(this.workspacesDir, '..', '.shannon-studio');
    this.runStore = options.runStore ?? new StudioRunStore(stateDir);
    this.runExecutor = options.runExecutor;
  }

  listRuns(): StudioRunRecord[] {
    return this.runStore.listRuns();
  }

  getRun(runId: string): StudioRunRecord | undefined {
    return this.runStore.getRun(runId);
  }

  getRunEvents(runId: string): StudioRunEvent[] {
    return this.runStore.getEvents(runId);
  }

  subscribe(
    runId: string,
    listener: (event: StudioRunEvent) => void,
    onSettled?: (run: StudioRunRecord) => void,
  ): () => void {
    let set = this.subscribers.get(runId);
    if (!set) {
      set = new Set();
      this.subscribers.set(runId, set);
    }
    set.add(listener);

    let settledSet: Set<(run: StudioRunRecord) => void> | undefined;
    if (onSettled) {
      settledSet = this.settledSubscribers.get(runId);
      if (!settledSet) {
        settledSet = new Set();
        this.settledSubscribers.set(runId, settledSet);
      }
      settledSet.add(onSettled);
    }

    return () => {
      set.delete(listener);
      if (set.size === 0) {
        this.subscribers.delete(runId);
      }
      if (onSettled && settledSet) {
        settledSet.delete(onSettled);
        if (settledSet.size === 0) {
          this.settledSubscribers.delete(runId);
        }
      }
    };
  }

  private notifySettled(run: StudioRunRecord): void {
    const subs = this.settledSubscribers.get(run.run_id);
    if (!subs) return;
    this.settledSubscribers.delete(run.run_id);
    for (const listener of subs) {
      try {
        listener(run);
      } catch {
        // Subscriber failure must never crash settlement notification.
      }
    }
  }

  private emitEvent(
    runId: string,
    level: StudioRunEvent['level'],
    message: string,
    stage?: string,
  ): void {
    const existing = this.runStore.getEvents(runId);
    const ev: StudioRunEvent = {
      seq: existing.length + 1,
      ts: new Date().toISOString(),
      run_id: runId,
      level,
      message,
      ...(stage !== undefined && { stage }),
    };
    this.runStore.appendEvent(runId, ev).catch((error) => {
      console.error(`Failed to persist Studio run event for ${runId}:`, error);
    });
    const subs = this.subscribers.get(runId);
    if (subs) {
      for (const listener of subs) {
        try {
          listener(ev);
        } catch {
          // Listener failure must never crash event dispatch.
        }
      }
    }
  }

  async cancelRun(runId: string): Promise<StudioRunRecord> {
    const existing = this.runStore.getRun(runId);
    if (!existing) {
      throw new StudioValidationError(`Run not found: ${runId}`, 404);
    }
    if (existing.status !== 'running' && existing.status !== 'queued') {
      return existing;
    }
    const ac = this.abortControllers.get(runId);
    if (ac && !ac.signal.aborted) {
      ac.abort(new Error('Cancelled by operator'));
    }
    const updated: StudioRunRecord = {
      ...existing,
      ...(ac ? { status: 'cancelling' as const } : { status: 'cancelled' as const, finished_at: new Date().toISOString() }),
    };
    this.emitEvent(runId, 'warn', 'Run cancellation requested by operator.', existing.entry_stage);
    await this.runStore.upsertRun(updated);
    const saved = this.getRun(runId) ?? updated;
    if (saved.status === 'cancelled') {
      this.notifySettled(saved);
    }
    return saved;
  }

  private async reserveBranch(dir: string, branch: string, owner: string) {
    try {
      return await acquireBranchWriter(dir, branch, owner);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'EEXIST') {
        throw new StudioValidationError('Branch has an active or interrupted writer. Check its run before retrying.', 409);
      }
      if (error instanceof Error && error.message === 'Invalid mutable branch.') {
        throw new StudioValidationError(error.message);
      }
      throw error;
    }
  }

  async withBranchWriter<T>(dir: string, branch: string, owner: string, action: () => Promise<T>): Promise<T> {
    const release = await this.reserveBranch(dir, branch, owner);
    try {
      return await action();
    } finally {
      await release();
    }
  }

  async dispatch(rawRequest: TargetedDispatchRequest): Promise<StudioRunRecord> {
    let release: (() => Promise<void>) | undefined;
    try {
      const { record, request, plan } = await this.prepareRun(rawRequest, async (dir, branch, owner) => {
        release = await this.reserveBranch(dir, branch, owner);
      });
      void this.executeRun(record.run_id, request, plan)
        .finally(() => release?.())
        .catch((error) => console.error('Studio run persistence or lock release failed', record.run_id, error));
      return record;
    } catch (error) {
      await release?.();
      throw error;
    }
  }

  private async prepareRun(
    rawRequest: TargetedDispatchRequest,
    reserve: (dir: string, branch: string, owner: string) => Promise<void>,
  ) {
    assertSafeWorkspaceName(rawRequest.workspace);
    const workspaceDir = path.join(this.workspacesDir, rawRequest.workspace);
    if (!fs.existsSync(workspaceDir)) {
      throw new StudioValidationError(`Workspace not found: ${rawRequest.workspace}`, 404);
    }

    if (!(LAYER_ORDER as readonly string[]).includes(rawRequest.entry_stage)) {
      throw new StudioValidationError(`Unsupported entry_stage: ${String(rawRequest.entry_stage)}`, 400);
    }
    if (!VALID_MODES.has(rawRequest.mode)) {
      throw new StudioValidationError(`Unsupported mode: ${String(rawRequest.mode)}`, 400);
    }

    const flowKind: StudioFlowKind =
      rawRequest.flow_kind ??
      (rawRequest.llm_backend === 'zero_llm'
        ? 'zero_llm_e2e'
        : rawRequest.stage_scope === 'single_stage'
          ? 'single_step'
          : 'multi_step');
    if (flowKind !== 'single_step' && flowKind !== 'multi_step' && flowKind !== 'zero_llm_e2e') {
      throw new StudioValidationError(`Unsupported flow_kind: ${String(flowKind)}`, 400);
    }

    const runMode: StudioRunMode =
      rawRequest.run_mode ?? (flowKind === 'zero_llm_e2e' ? 'quick' : 'branch');
    if (runMode !== 'branch' && runMode !== 'quick') {
      throw new StudioValidationError(`Unsupported run_mode: ${String(runMode)}`, 400);
    }

    let stageScope: StageExecutionScope;
    let stopAfterStage: EntryStage;
    let llmBackend: LlmBackendMode;
    let triggerL4After: boolean | undefined = rawRequest.trigger_l4_after;

    if (flowKind === 'single_step') {
      if (rawRequest.llm_backend === 'zero_llm') {
        throw new StudioValidationError(
          'Single-step debugging uses real LLM only; use flow_kind="zero_llm_e2e" for Zero-LLM verification.',
          400,
        );
      }
      if (
        rawRequest.stage_scope === 'downstream' ||
        (rawRequest.stop_after_stage !== undefined && rawRequest.stop_after_stage !== rawRequest.entry_stage)
      ) {
        throw new StudioValidationError('single_step flow requires stop_after_stage === entry_stage.', 400);
      }
      llmBackend = 'real';
      stageScope = 'single_stage';
      stopAfterStage = rawRequest.entry_stage;
      triggerL4After = rawRequest.entry_stage === 'L4';
    } else if (flowKind === 'multi_step') {
      if (rawRequest.llm_backend === 'zero_llm') {
        throw new StudioValidationError(
          'Multi-step flow uses real LLM only; use flow_kind="zero_llm_e2e" for Zero-LLM verification.',
          400,
        );
      }
      if (
        rawRequest.stage_scope === 'single_stage' ||
        (rawRequest.stop_after_stage !== undefined && rawRequest.stop_after_stage !== 'L4') ||
        rawRequest.trigger_l4_after === false
      ) {
        throw new StudioValidationError('multi_step flow must continue downstream through L4.', 400);
      }
      llmBackend = 'real';
      stageScope = 'downstream';
      stopAfterStage = 'L4';
      triggerL4After = true;
    } else {
      if (rawRequest.llm_backend === 'real') {
        throw new StudioValidationError('zero_llm_e2e flow cannot run with real LLM.', 400);
      }
      if (rawRequest.run_mode === 'branch') {
        throw new StudioValidationError('zero_llm_e2e runs only in isolated quick verification mode.', 400);
      }
      if (rawRequest.stage_scope === 'single_stage') {
        throw new StudioValidationError('zero_llm_e2e validates global L0 -> L4 only (not single-stage).', 400);
      }
      if (rawRequest.entry_stage !== 'L0') {
        throw new StudioValidationError('zero_llm_e2e must enter at L0.', 400);
      }
      if (rawRequest.stop_after_stage !== undefined && rawRequest.stop_after_stage !== 'L4') {
        throw new StudioValidationError('zero_llm_e2e must finish cleanly at L4.', 400);
      }
      llmBackend = 'zero_llm';
      stageScope = 'downstream';
      stopAfterStage = 'L4';
      triggerL4After = true;
    }

    if (STAGE_RANK[stopAfterStage] < STAGE_RANK[rawRequest.entry_stage]) {
      throw new StudioValidationError(
        `Invalid stage range: stop_after_stage (${stopAfterStage}) cannot precede entry_stage (${rawRequest.entry_stage}).`,
        400,
      );
    }

    let mockFixture: MockFixtureSource | undefined;
    if (llmBackend === 'zero_llm') {
      if (!rawRequest.mock_fixture?.workspace || !rawRequest.mock_fixture?.branch_id) {
        throw new StudioValidationError(
          'Zero-LLM mode requires mock_fixture { workspace, branch_id } baseline.',
          400,
        );
      }
      assertSafeWorkspaceName(rawRequest.mock_fixture.workspace);
      const fixWsDir = path.join(this.workspacesDir, rawRequest.mock_fixture.workspace);
      if (!fs.existsSync(fixWsDir)) {
        throw new StudioValidationError(
          `Mock fixture workspace not found: ${rawRequest.mock_fixture.workspace}`,
          404,
        );
      }
      if (!rawRequest.mock_fixture.run_id) {
        try {
          resolveBranchDeliverablesDir(fixWsDir, rawRequest.mock_fixture.branch_id);
        } catch (err) {
          throw new StudioValidationError(
            err instanceof Error ? err.message : `Invalid fixture branch: ${rawRequest.mock_fixture.branch_id}`,
            400,
          );
        }
      }
      mockFixture = {
        workspace: rawRequest.mock_fixture.workspace,
        branch_id: rawRequest.mock_fixture.branch_id,
        ...(rawRequest.mock_fixture.run_id !== undefined && { run_id: rawRequest.mock_fixture.run_id }),
      };
    }

    // Validate & resolve baseline deliverables directory according to runMode
    const runId = `studio-run-${Date.now()}-${randomUUID().slice(0, 8)}`;
    let branchIdForRecord: string;
    let deliverablesDir: string;
    let capellaSourceDir: string | undefined;
    let sourceBranchId: string | undefined;
    let sourceRunId: string | undefined;

    if (runMode === 'branch') {
      const targetBranch = rawRequest.branch_id?.trim() || '';
      if (!targetBranch) {
        throw new StudioValidationError('branch_id is required when run_mode is "branch".', 400);
      }
      if (targetBranch === 'main') {
        throw new StudioValidationError(
          'Refusing to dispatch mutable branch run onto protected branch "main". Fork a debug branch or switch to Quick Test mode.',
          400,
        );
      }
      await reserve(workspaceDir, targetBranch, runId);
      const branches = await listBranches(workspaceDir);
      const branch = branches.find((b) => b.branch_id === targetBranch);
      if (!branch) {
        throw new StudioValidationError(
          `Branch "${targetBranch}" not found in workspace "${rawRequest.workspace}".`,
          404,
        );
      }
      branchIdForRecord = targetBranch;
      deliverablesDir = resolveBranchDeliverablesDir(workspaceDir, targetBranch);
      const wsCapella = path.join(workspaceDir, '.shannon', 'capella');
      if (fs.existsSync(wsCapella)) capellaSourceDir = wsCapella;
    } else if (flowKind === 'zero_llm_e2e') {
      sourceBranchId = mockFixture?.branch_id ?? 'main';
      branchIdForRecord = `e2e:${mockFixture?.workspace ?? rawRequest.workspace}/${sourceBranchId}`;
      const emptyDirs = await this.runStore.initEmptyQuickRunDirs(runId);
      deliverablesDir = emptyDirs.deliverablesDir;
      capellaSourceDir = emptyDirs.capellaDir;
    } else {
      sourceRunId = rawRequest.source_run_id?.trim() || undefined;
      sourceBranchId = rawRequest.source_branch_id?.trim() || rawRequest.branch_id?.trim() || 'main';
      branchIdForRecord = sourceRunId ? `quick:${sourceRunId}` : sourceBranchId;

      let seedDelivDir: string;
      let seedCapellaDir: string | undefined;
      if (sourceRunId) {
        const prevRun = this.runStore.getRun(sourceRunId);
        if (!prevRun) {
          throw new StudioValidationError(`Source quick run not found: ${sourceRunId}`, 404);
        }
        if (prevRun.workspace !== rawRequest.workspace || prevRun.status !== 'completed') {
          throw new StudioValidationError('Source run must be complete and belong to this workspace.', 409);
        }
        seedDelivDir =
          prevRun.run_mode === 'branch' && prevRun.deliverables_dir
            ? prevRun.deliverables_dir
            : this.runStore.runDeliverablesDir(sourceRunId);
        const prevCapella = this.runStore.runCapellaDir(sourceRunId);
        seedCapellaDir = fs.existsSync(prevCapella) ? prevCapella : undefined;
      } else {
        try {
          seedDelivDir = resolveBranchDeliverablesDir(workspaceDir, sourceBranchId);
        } catch (err) {
          throw new StudioValidationError(
            err instanceof Error ? err.message : `Invalid source branch: ${sourceBranchId}`,
            404,
          );
        }
        const wsCapella = path.join(workspaceDir, '.shannon', 'capella');
        if (fs.existsSync(wsCapella)) seedCapellaDir = wsCapella;
      }

      const seeded = await this.runStore.seedQuickRunFromDirs({
        runId,
        sourceDelivDir: seedDelivDir,
        ...(seedCapellaDir !== undefined && { sourceCapellaDir: seedCapellaDir }),
      });
      deliverablesDir = seeded.deliverablesDir;
      capellaSourceDir = seeded.capellaDir;
    }

    const concurrency = validateConcurrencyOverrides(rawRequest.concurrency);

    // Explicit scope only: no implicit derivation from selected_artifacts
    const explicitClasses = (rawRequest.target_classes ?? []).filter(isRiskClass);
    const l0Subtasks: readonly L0Subtask[] | undefined =
      rawRequest.l0_subtasks && rawRequest.l0_subtasks.length > 0
        ? [...rawRequest.l0_subtasks]
        : undefined;
    const useCapellaSarif: boolean | undefined = rawRequest.use_capella_sarif;
    const includeCapella: boolean | undefined = rawRequest.include_capella;

    if (rawRequest.entry_stage === 'L2' && useCapellaSarif === false && explicitClasses.includes('miscellaneous')) {
      throw new StudioValidationError(
        'miscellaneous class requires use_capella_sarif=true because it is derived exclusively from Capella SARIF.',
        400,
      );
    }

    // Validate L2 / L3 / L4 preconditions and item-level target_ids without implicit full-queue expansion
    const requestedIds = new Set(rawRequest.target_ids ?? []);
    const { manifest } = await readDeliverablesRiskQueue({
      delivDir: deliverablesDir,
      workspace: rawRequest.workspace,
      branchId: branchIdForRecord,
    });

    const selectedIdsByClass: Record<string, string[]> = {};
    const verificationJobs: VerificationJobInput[] = [];
    const mergedClassSet = new Set<RiskClass>(explicitClasses);

    if (requestedIds.size > 0) {
      if (rawRequest.entry_stage === 'L3' && manifest.total_items === 0) {
        throw new StudioValidationError('Baseline has no L2 exploitation queues to slice target_ids from.', 400);
      }
      for (const item of manifest.items) {
        if (!requestedIds.has(item.id)) continue;
        if (
          rawRequest.entry_stage === 'L2' &&
          useCapellaSarif === false &&
          item.vulnerability_class === 'miscellaneous'
        ) {
          throw new StudioValidationError(
            `Requested target_id "${item.id}" belongs to miscellaneous and requires use_capella_sarif=true.`,
            400,
          );
        }
        const bucket = selectedIdsByClass[item.vulnerability_class] ?? [];
        bucket.push(item.id);
        selectedIdsByClass[item.vulnerability_class] = bucket;
        mergedClassSet.add(item.vulnerability_class);
      }

      const matchedSet = new Set(Object.values(selectedIdsByClass).flat());
      const missingIds = Array.from(requestedIds).filter((id) => !matchedSet.has(id));
      if (missingIds.length > 0) {
        throw new StudioValidationError(
          `Requested target_ids do not exist in baseline queue: ${missingIds.join(', ')}`,
          400,
        );
      }
    }

    const targetClasses = Array.from(mergedClassSet);

    for (const [vulnClass, ids] of Object.entries(selectedIdsByClass)) {
      if (!isRiskClass(vulnClass) || ids.length === 0) continue;
      const queuePath = path.join(deliverablesDir, `${vulnClass}_exploitation_queue.json`);
      if (fs.existsSync(queuePath)) {
        const rawQueue = JSON.parse(await readFile(queuePath, 'utf8')) as unknown;
        sliceQueueByTargetIds(rawQueue, ids, { strict: false });
      }
      verificationJobs.push({
        schema_version: 1,
        workspace: rawRequest.workspace,
        branch_id: branchIdForRecord,
        mode: rawRequest.mode === 'mock-replay' ? 'mock-replay' : 'active-exploit',
        vulnerability_class: vulnClass,
        target_ids: ids,
        merge_strategy: 'upsert_selected_ids',
        concurrency: {
          lane_instances: concurrency?.lane_instances ?? 1,
          ...(concurrency?.global_llm !== undefined && { global_llm: concurrency.global_llm }),
        },
        ...(this.overridesDir !== undefined && { prompt_overrides_dir: this.overridesDir }),
      });
    }

    const effectiveTargetIds = requestedIds.size > 0 ? Array.from(requestedIds) : [];

    // Archive immutable global prompt snapshot
    const promptSnapshot = await capturePromptRunSnapshot(this.overridesDir);
    const promptSnapshotPath =
      runMode === 'branch'
        ? await writeBranchPromptSnapshot(workspaceDir, branchIdForRecord, runId, promptSnapshot)
        : await this.runStore.writePromptSnapshot(runId, promptSnapshot);

    const savedSettings = this.runStore.getWorkspaceSettings(rawRequest.workspace, workspaceDir);
    const webUrl = rawRequest.web_url?.trim() || savedSettings.web_url;
    const repoPath = rawRequest.repo_path?.trim() || savedSettings.repo_path;
    const configPath = rawRequest.config_path?.trim() || savedSettings.config_path;
    if (!this.runExecutor && configPath && !fs.statSync(configPath, { throwIfNoEntry: false })?.isFile()) {
      throw new StudioValidationError('Configured config_path must be an existing file.');
    }

    if (
      this.runExecutor === undefined &&
      stageRangeRequiresSourceRepo(rawRequest.entry_stage, stopAfterStage, llmBackend)
    ) {
      if (!repoPath) {
        throw new StudioValidationError(
          'Real LLM runs executing L0/L1/L3 require a host source repository path (repo_path). Configure it in 目标环境配置.',
          400,
        );
      }
      if (!fs.existsSync(repoPath)) {
        throw new StudioValidationError(`Configured repo_path does not exist on host: ${repoPath}`, 400);
      }
    }

    const llmModel = llmBackend === 'real' ? rawRequest.llm_model?.trim() || undefined : undefined;
    const containerName = `shannon-studio-${runId.slice(-14)}`;
    const record: StudioRunRecord = {
      run_id: runId,
      workspace: rawRequest.workspace,
      flow_kind: flowKind,
      run_mode: runMode,
      branch_id: branchIdForRecord,
      ...(sourceBranchId !== undefined && { source_branch_id: sourceBranchId }),
      ...(sourceRunId !== undefined && { source_run_id: sourceRunId }),
      entry_stage: rawRequest.entry_stage,
      stage_scope: stageScope,
      stop_after_stage: stopAfterStage,
      mode: rawRequest.mode,
      llm_backend: llmBackend,
      ...(llmModel !== undefined && { llm_model: llmModel }),
      ...(mockFixture !== undefined && { mock_fixture: mockFixture }),
      status: 'queued',
      started_at: new Date().toISOString(),
      target_ids: effectiveTargetIds,
      ...(targetClasses.length > 0 && { target_classes: targetClasses }),
      ...(l0Subtasks !== undefined && { l0_subtasks: l0Subtasks }),
      ...(includeCapella !== undefined && { include_capella: includeCapella }),
      ...(useCapellaSarif !== undefined && { use_capella_sarif: useCapellaSarif }),
      prompt_snapshot_sha256: promptSnapshot.snapshot_sha256,
      deliverables_dir: deliverablesDir,
      container_name: containerName,
      ...(concurrency !== undefined && { concurrency }),
    };

    await this.runStore.upsertRun(record);

    const plan: DispatchPlanSummary = {
      workspaceDir,
      deliverablesDir,
      ...(capellaSourceDir !== undefined && { capellaSourceDir }),
      promptSnapshotPath,
      promptSnapshot,
      targetClasses,
      selectedIdsByClass,
      verificationJobs,
      stopAfterStage,
      stageScope,
      flowKind,
      runMode,
      llmBackend,
      ...(llmModel !== undefined && { llmModel }),
      ...(triggerL4After !== undefined && { triggerL4After }),
      ...(mockFixture !== undefined && { mockFixture }),
      ...(l0Subtasks !== undefined && { l0Subtasks }),
      ...(includeCapella !== undefined && { includeCapella }),
      ...(useCapellaSarif !== undefined && { useCapellaSarif }),
      ...(webUrl !== undefined && { webUrl }),
      ...(repoPath !== undefined && { repoPath }),
      ...(configPath !== undefined && { configPath }),
    };

    const requestWithCleanConcurrency: TargetedDispatchRequest = {
      ...rawRequest,
      ...(concurrency !== undefined && { concurrency }),
    };

    this.emitEvent(
      runId,
      'info',
      `Queued ${runMode} run [${rawRequest.entry_stage} -> ${stopAfterStage}] (${stageScope}, llm=${llmBackend}` +
        `${llmModel ? `, model=${llmModel}` : ''}) ` +
        `on ${branchIdForRecord} [classes=${targetClasses.join(',') || 'all'}, ids=${effectiveTargetIds.length}, ` +
        `snapshot=${promptSnapshot.snapshot_sha256.slice(0, 12)}]`,
      rawRequest.entry_stage,
    );

    return { record, request: requestWithCleanConcurrency, plan };
  }

  private async executeRun(
    runId: string,
    request: TargetedDispatchRequest,
    plan: DispatchPlanSummary,
  ): Promise<void> {
    const current = this.runStore.getRun(runId);
    if (!current || current.status === 'cancelled') return;

    const ac = new AbortController();
    this.abortControllers.set(runId, ac);
    const emit = (level: StudioRunEvent['level'], message: string, stage?: string): void => {
      this.emitEvent(runId, level, message, stage);
    };

    try {
      await this.runStore.upsertRun({ ...current, status: 'running' });
      const before = await deliverableDigests(plan.deliverablesDir, ac.signal);
      ac.signal.throwIfAborted();
      const executor = this.runExecutor ?? this.defaultDispatchExecutor.bind(this);
      const result = await executor({ run: this.getRun(runId) ?? current, request, plan, runStore: this.runStore, signal: ac.signal, emit });
      const after = await deliverableDigests(plan.deliverablesDir, ac.signal);
      const producedFiles = [...after.keys()].filter((file) => before.get(file) !== after.get(file)).sort();
      const mockCount = await this.runStore.countMockRequestsIfPresent(runId);
      ac.signal.throwIfAborted();
      const status = result?.status ?? 'completed';
      emit(status === 'completed' ? 'info' : status === 'failed' ? 'error' : 'warn',
        `Run ${status} (${producedFiles.length} new or changed files).`, plan.stopAfterStage);
      const terminalRecord: StudioRunRecord = {
        ...current,
        status,
        finished_at: new Date().toISOString(),
        produced_files: producedFiles,
        ...(mockCount !== undefined && { mock_llm_requests: mockCount }),
        ...(result?.workflowId !== undefined && { workflow_id: result.workflowId }),
      };
      await this.runStore.upsertRun(terminalRecord);
      this.notifySettled(terminalRecord);
    } catch (error) {
      const mockCount = await this.runStore.countMockRequestsIfPresent(runId).catch(() => undefined);
      const msg = error instanceof Error ? error.message : String(error);
      const cancelled = ac.signal.aborted;
      emit(cancelled ? 'warn' : 'error', cancelled ? 'Run cancelled.' : `Run failed: ${msg}`, request.entry_stage);
      const terminalRecord: StudioRunRecord = {
        ...current,
        status: cancelled ? 'cancelled' : 'failed',
        finished_at: new Date().toISOString(),
        ...(mockCount !== undefined && { mock_llm_requests: mockCount }),
        ...(!cancelled && { error: msg }),
      };
      await this.runStore.upsertRun(terminalRecord);
      this.notifySettled(terminalRecord);
    } finally {
      this.abortControllers.delete(runId);
    }
  }

  private async defaultDispatchExecutor(
    ctx: StudioExecutorContext,
  ): Promise<ExecutionResult> {
    const overridesDir = path.join(ctx.runStore.runDir(ctx.run.run_id), 'prompt-overrides');
    await materializeOverrides(ctx.plan.promptSnapshot, overridesDir);
    ctx.signal.throwIfAborted();
    const cmd = process.env['SHANNON_STUDIO_DISPATCH_CMD']?.trim();
    if (cmd) {
      ctx.emit('info', `Invoking configured dispatch hook (${cmd})...`, ctx.request.entry_stage);
      const env: NodeJS.ProcessEnv = {
        ...process.env,
        SHANNON_STUDIO_REQUEST_JSON: JSON.stringify(ctx.request),
        SHANNON_STUDIO_PLAN_JSON: JSON.stringify({
          deliverablesDir: ctx.plan.deliverablesDir,
          targetClasses: ctx.plan.targetClasses,
          selectedIdsByClass: ctx.plan.selectedIdsByClass,
          stopAfterStage: ctx.plan.stopAfterStage,
          promptSnapshotPath: ctx.plan.promptSnapshotPath,
        }),
        SHANNON_PROMPT_OVERRIDES_DIR: overridesDir,
      };
      const { stdout, stderr } = await execFileAsync(cmd, [], {
        cwd: ctx.plan.workspaceDir,
        signal: ctx.signal,
        env,
        maxBuffer: 8 * 1024 * 1024,
      });
      for (const line of stdout.split(/\r?\n/)) {
        if (line.trim().length > 0) ctx.emit('info', line.trim(), ctx.request.entry_stage);
      }
      for (const line of stderr.split(/\r?\n/)) {
        if (line.trim().length > 0) ctx.emit('warn', line.trim(), ctx.request.entry_stage);
      }
      return { workflowId: `hook:${ctx.run.run_id}` };
    }

    const studioSessionId = `studio_${ctx.run.run_id.replace(/[^A-Za-z0-9_-]/g, '_')}`;
    const containerName = ctx.run.container_name ?? `shannon-studio-${ctx.run.run_id.slice(-12)}`;
    return executeDockerWorkerRun({
      runId: ctx.run.run_id,
      containerName,
      studioSessionId,
      workspacesDir: this.workspacesDir,
      sourceWorkspaceDir: ctx.plan.workspaceDir,
      deliverablesDir: ctx.plan.deliverablesDir,
      entryStage: ctx.request.entry_stage,
      stopAfterStage: ctx.plan.stopAfterStage,
      llmBackend: ctx.plan.llmBackend,
      ...(ctx.plan.llmModel !== undefined && { llmModel: ctx.plan.llmModel }),
      runStore: this.runStore,
      signal: ctx.signal,
      emit: ctx.emit,
      ...(ctx.plan.capellaSourceDir !== undefined && { capellaSourceDir: ctx.plan.capellaSourceDir }),
      overridesDir,
      ...(ctx.plan.webUrl !== undefined && { webUrl: ctx.plan.webUrl }),
      ...(ctx.plan.repoPath !== undefined && { repoPath: ctx.plan.repoPath }),
      ...(ctx.plan.configPath !== undefined && { configPath: ctx.plan.configPath }),
      ...(ctx.plan.targetClasses.length > 0 && { targetClasses: ctx.plan.targetClasses }),
      ...(Object.keys(ctx.plan.selectedIdsByClass).length > 0 && {
        targetIdsByClass: ctx.plan.selectedIdsByClass,
        mergeStrategy: 'upsert_selected_ids',
      }),
      ...(ctx.plan.l0Subtasks !== undefined && { l0Subtasks: ctx.plan.l0Subtasks }),
      ...(ctx.plan.includeCapella !== undefined && { includeCapella: ctx.plan.includeCapella }),
      ...(ctx.plan.useCapellaSarif !== undefined && { useCapellaSarif: ctx.plan.useCapellaSarif }),
      ...(ctx.plan.triggerL4After !== undefined && { triggerL4After: ctx.plan.triggerL4After }),
      ...(ctx.plan.mockFixture !== undefined && { mockFixture: ctx.plan.mockFixture }),
      ...(ctx.request.concurrency !== undefined && {
        concurrency: ctx.request.concurrency as Readonly<Record<string, number>>,
      }),
    });
  }
}

export async function readDirFilesCount(dir: string): Promise<number> {
  if (!fs.existsSync(dir)) return 0;
  const entries = await readdir(dir);
  return entries.length;
}
