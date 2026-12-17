// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * L1 (Risk Discovery Layer: Capella 10-stage SAST + vuln analysis) facade.
 * Boundary invariant: L1 may depend on L0 and @shannon/contracts, never L2/L3/L4.
 */

export { LAYER_SPECS } from '@shannon/contracts/layers';
export { createCapellaPromptLoader, CAPELLA_PROMPT_IDS, CAPELLA_SYSTEM_PROMPT_IDS } from '../../ai/sast/capella/prompt-loader.js';
export { runArchitectureStage, runPlanStage, runThreatModelStage } from '../../ai/sast/capella/stages/architecture.js';
export { runResearchStage } from '../../ai/sast/capella/stages/research.js';
export {
  runCalibrateStage,
  runConfirmStage,
  runCriticStage,
  runDedupeStage,
  runReviewStage,
} from '../../ai/sast/capella/stages/verdicts.js';
