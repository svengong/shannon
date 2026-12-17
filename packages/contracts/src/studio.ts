// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

import type { EntryStage, ExecutionMode, PipelineLayer } from './layers.js';

/**
 * Contracts for Studio Control Server, Git branches, Quick Runs, Zero-LLM fixtures,
 * and Web Studio UI.
 */

export type StudioFlowKind = 'single_step' | 'multi_step' | 'zero_llm_e2e';

export type StudioRunMode = 'branch' | 'quick';

export type StageExecutionScope = 'single_stage' | 'downstream';

export type LlmBackendMode = 'real' | 'zero_llm';

export type L0Subtask = 'pre-recon' | 'recon';

export interface MockFixtureSource {
  readonly workspace: string;
  readonly branch_id: string;
  readonly run_id?: string;
}

export interface FixtureSourceSummary {
  readonly workspace: string;
  readonly branch_id: string;
  readonly is_main: boolean;
  readonly status?: string;
  readonly deliverable_count: number;
  readonly has_capella_sarif: boolean;
  readonly capella_stage_count: number;
  readonly queue_classes: readonly string[];
  readonly collector_classes: readonly string[];
}

export interface DiscoveredRepoCandidate {
  readonly label: string;
  readonly repo_path: string;
  readonly config_path?: string;
}

export type WorkspacePathSource = 'saved' | 'launch' | 'auto';

export interface WorkspaceRuntimeSettings {
  readonly workspace: string;
  readonly web_url?: string;
  readonly repo_path?: string;
  readonly config_path?: string;
  readonly repo_path_source?: WorkspacePathSource;
  readonly config_path_source?: WorkspacePathSource;
  readonly discovered_repo_candidates?: readonly DiscoveredRepoCandidate[];
  readonly updated_at: string;
}

export interface WorkspaceSummary {
  readonly workspace: string;
  readonly path: string;
  readonly web_url?: string;
  readonly status?: string;
  readonly created_at?: string;
  readonly branch_count: number;
  readonly latest_commit?: string;
  readonly readonly_legacy?: boolean;
}

export interface BranchRecord {
  readonly branch_id: string;
  readonly workspace: string;
  readonly worktree_path: string;
  readonly git_ref: string;
  readonly base_commit: string;
  readonly head_commit: string;
  readonly parent_branch_id?: string;
  readonly created_from_stage?: PipelineLayer;
  readonly created_at: string;
  readonly is_main: boolean;
  readonly notes?: string;
}

export interface StageArtifactNode {
  readonly stage: PipelineLayer;
  readonly status: 'completed' | 'partial' | 'pending' | 'failed';
  readonly commit?: string;
  readonly files: readonly string[];
}

export interface ConcurrencyOverrideInput {
  readonly global_llm?: number;
  readonly pre_recon?: number;
  readonly recon?: number;
  readonly capella_triage?: number;
  readonly capella_audit?: number;
  readonly capella_review?: number;
  readonly capella_critic?: number;
  readonly capella_confirm?: number;
  readonly capella_calibrate?: number;
  readonly max_lanes?: number;
  readonly lane_instances?: number;
}

export interface StudioLlmModelOption {
  readonly spec: string;
  readonly provider: string;
  readonly model_id: string;
  readonly name: string;
  readonly base_url?: string;
  readonly context_window?: number;
  readonly max_tokens?: number;
  readonly reasoning?: boolean;
  readonly is_default?: boolean;
}

export interface TargetedDispatchRequest {
  readonly workspace: string;
  readonly flow_kind?: StudioFlowKind;
  readonly run_mode?: StudioRunMode;
  readonly branch_id?: string;
  readonly source_branch_id?: string;
  readonly source_run_id?: string;
  readonly entry_stage: EntryStage;
  readonly stage_scope?: StageExecutionScope;
  readonly stop_after_stage?: EntryStage;
  readonly mode: ExecutionMode;
  readonly target_ids?: readonly string[];
  readonly target_classes?: readonly string[];
  readonly l0_subtasks?: readonly L0Subtask[];
  readonly include_capella?: boolean;
  readonly use_capella_sarif?: boolean;
  readonly trigger_l4_after?: boolean;
  readonly llm_backend?: LlmBackendMode;
  readonly llm_model?: string;
  readonly mock_fixture?: MockFixtureSource;
  readonly concurrency?: ConcurrencyOverrideInput;
  readonly web_url?: string;
  readonly repo_path?: string;
  readonly config_path?: string;
  readonly mock_llm_base_url?: string;
}

export interface StudioRunRecord {
  readonly run_id: string;
  readonly workspace: string;
  readonly flow_kind: StudioFlowKind;
  readonly run_mode: StudioRunMode;
  readonly branch_id: string;
  readonly source_branch_id?: string;
  readonly source_run_id?: string;
  readonly entry_stage: EntryStage;
  readonly stage_scope: StageExecutionScope;
  readonly stop_after_stage: EntryStage;
  readonly mode: ExecutionMode;
  readonly llm_backend: LlmBackendMode;
  readonly llm_model?: string;
  readonly mock_fixture?: MockFixtureSource;
  readonly status: 'queued' | 'running' | 'cancelling' | 'completed' | 'partial' | 'failed' | 'cancelled';
  readonly workflow_id?: string;
  readonly started_at: string;
  readonly finished_at?: string;
  readonly target_ids: readonly string[];
  readonly target_classes?: readonly string[];
  readonly l0_subtasks?: readonly L0Subtask[];
  readonly include_capella?: boolean;
  readonly use_capella_sarif?: boolean;
  readonly concurrency?: ConcurrencyOverrideInput;
  readonly prompt_snapshot_sha256?: string;
  readonly deliverables_dir?: string;
  readonly container_name?: string;
  readonly produced_files?: readonly string[];
  readonly mock_llm_requests?: number;
  readonly error?: string;
}

export interface StudioRunEvent {
  readonly seq: number;
  readonly ts: string;
  readonly run_id: string;
  readonly level: 'info' | 'warn' | 'error';
  readonly stage?: string;
  readonly message: string;
}
