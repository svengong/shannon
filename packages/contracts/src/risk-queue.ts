// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * Typed data contracts crossing the L2 (Discovery/Queue) -> L3 (Active Verification) seam.
 * Zero external or Node builtin imports.
 */

export const ALL_RISK_CLASSES = ['injection', 'xss', 'auth', 'authz', 'ssrf', 'miscellaneous'] as const;

export type RiskClass = (typeof ALL_RISK_CLASSES)[number];

export type RiskSourceKind = 'vuln-agent' | 'capella' | 'capella+vuln';

export type VerificationMergeStrategy = 'upsert_selected_ids' | 'replace_all';

export interface RiskCodeLocation {
  readonly file: string;
  readonly start_line?: number;
  readonly end_line?: number;
}

export interface RiskQueueItem {
  readonly id: string;
  readonly vulnerability_class: RiskClass;
  readonly title: string;
  readonly source: RiskSourceKind;
  readonly confidence?: string;
  readonly severity?: string;
  readonly location?: string;
  readonly summary?: string;
  readonly code_locations: readonly RiskCodeLocation[];
  readonly content_sha256: string;
  readonly raw: Readonly<Record<string, unknown>>;
}

export interface RiskQueueManifest {
  readonly schema_version: 1;
  readonly workspace: string;
  readonly branch_id: string;
  readonly generated_at: string;
  readonly total_items: number;
  readonly items: readonly RiskQueueItem[];
}

export interface VerificationJobInput {
  readonly schema_version: 1;
  readonly workspace: string;
  readonly branch_id: string;
  readonly mode: 'active-exploit' | 'mock-replay';
  readonly vulnerability_class: RiskClass;
  readonly target_ids: readonly string[];
  readonly merge_strategy: VerificationMergeStrategy;
  readonly concurrency: {
    readonly lane_instances: number;
    readonly global_llm?: number;
  };
  readonly prompt_overrides_dir?: string;
}

export interface VerificationJobOutput {
  readonly schema_version: 1;
  readonly vulnerability_class: RiskClass;
  readonly merge_strategy: VerificationMergeStrategy;
  readonly updated_ids: readonly string[];
  readonly total_result_count: number;
  readonly collector_path: string;
  readonly evidence_path?: string;
  readonly receipt_path?: string;
  readonly cost_usd: number;
}
