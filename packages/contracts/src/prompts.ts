// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * Contracts for unified LLM PromptRegistry, global hot overrides, per-run snapshots,
 * and strictly read-only runtime tool / guardrail metadata.
 */

export type PromptLayer = 'L0' | 'L1' | 'L2' | 'L3' | 'L4' | 'Shared';

export type PromptEngine = 'pi-txt' | 'capella-hbs' | 'capella-system-txt' | 'task-overlay' | 'probe-ts';

export type ToolCategory = 'repo' | 'collector' | 'shell' | 'browser' | 'subagent' | 'structured-output';

export interface ReadOnlyToolDescriptor {
  readonly name: string;
  readonly category: ToolCategory;
  readonly summary: string;
  readonly json_schema: Readonly<Record<string, unknown>>;
}

export interface ReadOnlyGuardrailSpec {
  readonly write_scope: string;
  readonly playwright_policy: string;
  readonly child_tools_policy: string;
  readonly host_directives: readonly string[];
}

export interface PromptCatalogSummary {
  readonly id: string;
  readonly layer: PromptLayer;
  readonly engine: PromptEngine;
  readonly title: string;
  readonly description: string;
  readonly source_path: string;
  readonly supports_system_prompt: boolean;
  readonly supports_user_template: boolean;
  readonly is_overridden: boolean;
  readonly updated_at?: string;
  readonly tool_count: number;
  readonly shared_dependents?: readonly string[];
}

export interface PromptDetail {
  readonly summary: PromptCatalogSummary;
  readonly default_system_prompt: string;
  readonly default_user_template: string;
  readonly active_system_prompt: string;
  readonly active_user_template: string;
  readonly template_variables: readonly string[];
  readonly cache_invalidation_note: string;
  readonly readonly_runtime: {
    readonly guardrails: ReadOnlyGuardrailSpec;
    readonly tools: readonly ReadOnlyToolDescriptor[];
  };
  readonly base_sha256: string;
}

export interface PromptOverrideRecord {
  readonly schema_version: 1;
  readonly prompt_id: string;
  readonly updated_at: string;
  readonly base_sha256: string;
  readonly system_prompt?: string;
  readonly user_template?: string;
}

export interface PromptOverrideSnapshotEntry {
  readonly prompt_id: string;
  readonly updated_at: string;
  readonly base_sha256: string;
  readonly effective_sha256: string;
  readonly system_prompt?: string;
  readonly user_template?: string;
}

export interface PromptRunSnapshot {
  readonly schema_version: 1;
  readonly captured_at: string;
  readonly snapshot_sha256: string;
  readonly override_count: number;
  readonly overrides: readonly PromptOverrideSnapshotEntry[];
}

export interface PromptPreviewResult {
  readonly prompt_id: string;
  readonly is_overridden: boolean;
  readonly rendered_system_prompt: string;
  readonly rendered_user_prompt: string;
  readonly readonly_host_directives: readonly string[];
  readonly warnings: readonly string[];
}
