// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * L0 (Context & Recon Layer) architectural facade.
 * Boundary invariant: L0 never imports L1, L2, L3, or L4 modules.
 */

export { LAYER_SPECS } from '@shannon/contracts/layers';
export {
  createParallelPhaseRunPrompt,
  getParallelTaskSpecs,
  type ParallelPhaseRunPromptOptions,
  type ParallelPhaseStage,
  type ParallelTaskSpec,
  PRE_RECON_TASK_SPECS,
  RECON_TASK_SPECS,
  selectTaskTools,
  stripConflictingPromptSections,
} from '../../services/recon-parallel-tasks.js';
export { createReconCollector } from '../../collectors/recon-collector.js';
