// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * Regression guard for the production Temporal workflow bundle.
 *
 * `worker.ts` bundles `apps/worker/dist/temporal/workflows.js` through `bundleWorkflowCode()` at
 * startup, before any workflow executes. Any transitive `node:*` import (such as `node:path` via
 * `services/lane-workspace.ts`) compiles fine under `tsc` and passes activity/stub tests, yet fails
 * webpack bundling in production with `UnhandledSchemeError: Reading from "node:path"`.
 *
 * This test runs the exact same `bundleWorkflowCode()` call against the compiled production entry
 * point so that failure cannot slip past local verification again.
 */

import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const WORKER_ROOT = path.resolve(HERE, '..', 'apps', 'worker');
const WORKFLOWS_DIST = path.join(WORKER_ROOT, 'dist', 'temporal', 'workflows.js');

const workerRequire = createRequire(path.join(WORKER_ROOT, 'package.json'));
const { bundleWorkflowCode } = workerRequire('@temporalio/worker');

test('production workflow entry point bundles cleanly with Temporal bundleWorkflowCode', async () => {
  const bundle = await bundleWorkflowCode({
    workflowsPath: WORKFLOWS_DIST,
  });
  assert.equal(typeof bundle.code, 'string');
  assert.ok(bundle.code.length > 10_000, 'expected non-empty Temporal workflow bundle');
  assert.match(bundle.code, /pentestPipeline/, 'bundle must include pentestPipeline');
  assert.match(bundle.code, /capellaWorkflow/, 'bundle must include capellaWorkflow');
});
