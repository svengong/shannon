// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * Summarizes the Agentic SAST (Capella) run for the customer report.
 *
 * These findings are kept out of the verified finding list and out of `report.sarif`: the published
 * SARIF covers the exploit pipeline, matching the upstream benchmark contract. The report states the
 * static-analysis counts explicitly, because otherwise a scan with static findings would read as a
 * clean result.
 */

import fs from 'node:fs';
import path from 'node:path';

export interface SastSummary {
  /** `finalState` from the Capella run record: succeeded | failed | cancelled | … */
  readonly status: string;
  readonly completedStages: number;
  /** Number of results in `capella.sarif`. */
  readonly findingCount: number;
  /** SARIF level distribution (`error` / `warning` / `note`). */
  readonly severities: Readonly<Record<string, number>>;
  /** Non-fatal warnings recorded by the stage run (reduced coverage, partial usage, …). */
  readonly warnings: readonly string[];
}

interface SarifLike {
  readonly runs?: readonly { readonly results?: readonly { readonly level?: unknown }[] }[];
}

function readJson(file: string): unknown {
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8')) as unknown;
  } catch {
    return undefined;
  }
}

function asRecord(value: unknown): Record<string, unknown> | undefined {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : undefined;
}

/**
 * Build the summary from a workspace `capella/` directory. Returns undefined when neither the run
 * record nor the SARIF exists, so an analysis-only or non-SAST run renders no section at all.
 */
export function buildSastSummary(capellaDir: string): SastSummary | undefined {
  const run = asRecord(readJson(path.join(capellaDir, 'run.json')));
  const sarif = asRecord(readJson(path.join(capellaDir, 'capella.sarif')));
  if (run === undefined && sarif === undefined) return undefined;

  const severities: Record<string, number> = {};
  let findingCount = 0;
  for (const entry of (sarif as SarifLike | undefined)?.runs ?? []) {
    for (const result of entry.results ?? []) {
      findingCount += 1;
      const level = typeof result.level === 'string' ? result.level : 'unknown';
      severities[level] = (severities[level] ?? 0) + 1;
    }
  }

  const stages = Array.isArray(run?.completedStages) ? run.completedStages.length : 0;
  const warnings = Array.isArray(run?.warnings)
    ? run.warnings.filter((warning): warning is string => typeof warning === 'string')
    : [];
  const status = typeof run?.finalState === 'string' ? run.finalState : 'unknown';

  return { status, completedStages: stages, findingCount, severities, warnings };
}

/** Deterministic one-line severity roll-up, e.g. `error 2, warning 9, note 13`. */
export function formatSastSeverities(severities: Readonly<Record<string, number>>): string {
  const order = ['error', 'warning', 'note', 'unknown'];
  const keys = Object.keys(severities).sort((a, b) => {
    const ai = order.indexOf(a);
    const bi = order.indexOf(b);
    return (ai === -1 ? order.length : ai) - (bi === -1 ? order.length : bi) || a.localeCompare(b);
  });
  return keys.map((key) => `${key} ${severities[key]}`).join(', ');
}
