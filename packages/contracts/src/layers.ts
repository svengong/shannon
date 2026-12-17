// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * Pure architectural layer descriptors shared across worker, CLI, studio-server, and UI.
 * Must stay dependency-free and free of Node builtins so Temporal workflow bundles can import it.
 */

export const LAYER_ORDER = ['L0', 'L1', 'L2', 'L3', 'L4'] as const;

export type PipelineLayer = (typeof LAYER_ORDER)[number];

export type EntryStage = PipelineLayer;

export type ExecutionMode = 'active-exploit' | 'mock-replay' | 'discovery-only';

export interface LayerSpec {
  readonly id: PipelineLayer;
  readonly name: string;
  readonly summary: string;
  readonly ownerPackageDir: string;
  readonly allowedDependencies: readonly PipelineLayer[];
  readonly primaryOutputs: readonly string[];
}

export const LAYER_SPECS: Readonly<Record<PipelineLayer, LayerSpec>> = {
  L0: {
    id: 'L0',
    name: 'Context & Recon',
    summary: 'Authentication validation, parallel pre-recon source indexing, and live/static recon mapping.',
    ownerPackageDir: 'apps/worker/src/layers/l0-recon',
    allowedDependencies: [],
    primaryOutputs: ['auth-state.json', 'pre_recon_deliverable.md', 'recon_deliverable.md', 'deliverables/schemas/*'],
  },
  L1: {
    id: 'L1',
    name: 'Risk Discovery',
    summary: 'Capella 10-stage agentic SAST and 5 vulnerability class analysis specialists.',
    ownerPackageDir: 'apps/worker/src/layers/l1-discovery',
    allowedDependencies: ['L0'],
    primaryOutputs: ['.shannon/capella/capella.sarif', '<class>_analysis_deliverable.md', '<class>_exploitation_queue.json'],
  },
  L2: {
    id: 'L2',
    name: 'Risk Queue & Dispatch Boundary',
    summary: 'Multi-source enrichment, reconciliation, deduplicated risk queue manifest, and subset slicing.',
    ownerPackageDir: 'apps/worker/src/layers/l2-queue',
    allowedDependencies: ['L0', 'L1'],
    primaryOutputs: ['<class>_reconciliation_manifest.json', 'risk_queue_manifest.json'],
  },
  L3: {
    id: 'L3',
    name: 'Active Verification',
    summary: 'In-repo sharded exploit verification enclosed in bubblewrap/Playwright sandboxes.',
    ownerPackageDir: 'apps/worker/src/layers/l3-verification',
    allowedDependencies: ['L0', 'L2'],
    primaryOutputs: ['<class>_exploit_collector.json', '<class>_exploitation_evidence.md', '<class>_exploit_receipt.json'],
  },
  L4: {
    id: 'L4',
    name: 'Report Synthesis & Finalization',
    summary: 'Deterministic renumbering, assembly, executive summary generation, compaction, Typst PDF & SARIF.',
    ownerPackageDir: 'apps/worker/src/layers/l4-reporting',
    allowedDependencies: ['L0', 'L1', 'L2', 'L3'],
    primaryOutputs: ['deliverables/report.json', 'Security-Assessment-Report.md', 'Security-Assessment-Report.pdf', 'report.sarif'],
  },
};
