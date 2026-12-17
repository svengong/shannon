// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * L4 (Report Synthesis & Finalization Layer) architectural facade.
 */

export { LAYER_SPECS } from '@shannon/contracts/layers';
export { renderReportPdf, type RenderReportPdfOptions } from '../../services/pdf-renderer.js';
export { renumberClassFindings } from '../../services/renumber-core.js';
export {
  publishRenderedReportPdf,
  renderReportPdfToBuffer,
} from '../../services/report-finalization.js';
