// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * Architectural boundary & contract tests for Phase 3 strict in-repo 5-layer isolation.
 */

import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..');

const { LAYER_ORDER, LAYER_SPECS } = await import('../packages/contracts/dist/index.js');
const { buildRiskQueueManifest, sliceQueueByTargetIds } = await import('../apps/worker/dist/layers/l2-queue/index.js');
const { upsertCollectorByTargetIds } = await import('../apps/worker/dist/layers/l3-verification/index.js');

function listTsFiles(dir) {
  const out = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...listTsFiles(full));
    else if (entry.isFile() && entry.name.endsWith('.ts')) out.push(full);
  }
  return out;
}

function extractImportSpecifiers(source) {
  const specs = [];
  for (const m of source.matchAll(/(?:import|export)\s+(?:type\s+)?[\s\S]*?\s+from\s+['"]([^'"]+)['"]/g)) {
    specs.push(m[1]);
  }
  return specs;
}

describe('Phase 3 architectural layer boundaries', () => {
  it('keeps @shannon/contracts free of Node builtins and worker/app imports', () => {
    const contractFiles = listTsFiles(path.join(ROOT, 'packages', 'contracts', 'src'));
    assert.ok(contractFiles.length >= 4);
    for (const file of contractFiles) {
      const specs = extractImportSpecifiers(readFileSync(file, 'utf8'));
      for (const spec of specs) {
        assert.equal(spec.startsWith('node:'), false, `${file} must not import Node builtin ${spec}`);
        assert.equal(spec.includes('@shannon/worker'), false, `${file} must not import worker ${spec}`);
      }
    }
    assert.deepEqual(LAYER_ORDER, ['L0', 'L1', 'L2', 'L3', 'L4']);
    assert.deepEqual(LAYER_SPECS.L2.allowedDependencies, ['L0', 'L1']);
  });

  it('forbids L0, L1, and L2 layer modules from importing L3 verification or offensive exploit modules', () => {
    const forbiddenTokens = [
      'l3-verification',
      'l4-reporting',
      'lane-enclave',
      'lane-workspace',
      'exploit-renderer',
      'pdf-renderer',
      'report-finalization',
    ];
    for (const layerDir of ['l0-recon', 'l1-discovery', 'l2-queue']) {
      const files = listTsFiles(path.join(ROOT, 'apps', 'worker', 'src', 'layers', layerDir));
      assert.ok(files.length >= 1);
      for (const file of files) {
        const specs = extractImportSpecifiers(readFileSync(file, 'utf8'));
        for (const spec of specs) {
          for (const bad of forbiddenTokens) {
            assert.equal(
              spec.includes(bad),
              false,
              `${layerDir} (${file}) violated one-way dependency boundary by importing ${spec}`,
            );
          }
        }
      }
    }
  });

  it('builds RiskQueueManifest and slices queues by targetIds strictly', () => {
    const injectionQueue = {
      vulnerabilities: [
        { ID: 'INJ-02', vulnerability_type: 'SQLi', confidence: 'high', file_path: 'b.go' },
        { ID: 'INJ-01', vulnerability_type: 'CMDi', confidence: 'high', code_locations: [{ file: 'a.go', start_line: 12 }] },
      ],
    };
    const manifest = buildRiskQueueManifest({
      workspace: 'ws-1',
      branchId: 'main',
      queuesByClass: { injection: injectionQueue },
      generatedAt: '2026-12-07T00:00:00.000Z',
    });
    assert.equal(manifest.total_items, 2);
    assert.deepEqual(
      manifest.items.map((x) => x.id),
      ['INJ-01', 'INJ-02'],
    );
    assert.equal(manifest.items[0].location, 'a.go:12');

    const sliced = sliceQueueByTargetIds(injectionQueue, ['INJ-01'], { strict: true });
    assert.equal(sliced.vulnerabilities.length, 1);
    assert.equal(sliced.vulnerabilities[0].ID, 'INJ-01');

    assert.throws(
      () => sliceQueueByTargetIds(injectionQueue, ['INJ-99'], { strict: true }),
      /not found in class exploitation queue/,
    );
  });

  it('upserts L3 collector results by targetIds while preserving untouched risk entries', () => {
    const existing = [
      { vulnerability_id: 'INJ-01', status: 'blocked', severity: 'high' },
      { vulnerability_id: 'INJ-02', status: 'exploited', severity: 'critical' },
      { vulnerability_id: 'INJ-03', status: 'exploited', severity: 'medium' },
    ];
    const updated = [{ vulnerability_id: 'INJ-01', status: 'exploited', severity: 'high', note: 're-verified' }];

    const merged = upsertCollectorByTargetIds(existing, updated, ['INJ-01']);
    assert.deepEqual(
      merged.map((x) => x.vulnerability_id),
      ['INJ-01', 'INJ-02', 'INJ-03'],
    );
    assert.equal(merged[0].status, 'exploited');
    assert.equal(merged[0].note, 're-verified');
    assert.equal(merged[1].status, 'exploited');
    assert.equal(merged[2].status, 'exploited');
  });
});
