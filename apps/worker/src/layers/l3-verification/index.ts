// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * L3 (In-Repo Active Verification Layer) facade.
 * Consumes `VerificationJobInput` from L2 and executes bubblewrap-enclosed exploit verification,
 * providing incremental collector upsert helpers for targeted subset debugging.
 */

export { LAYER_SPECS } from '@shannon/contracts/layers';
export type { VerificationJobInput, VerificationJobOutput } from '@shannon/contracts/risk-queue';
export { lanePrivateRoot, lanePublishedNames, laneWorkspace } from '../../services/lane-workspace.js';

function isPlainRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function collectorEntryId(entry: Record<string, unknown>): string | undefined {
  if (typeof entry.vulnerability_id === 'string' && entry.vulnerability_id.length > 0) {
    return entry.vulnerability_id;
  }
  if (typeof entry.id === 'string' && entry.id.length > 0) {
    return entry.id;
  }
  return undefined;
}

/**
 * Upsert results for `targetIds` into an existing class collector array while preserving every
 * untouched risk entry verbatim (`upsert_selected_ids` merge semantics).
 */
export function upsertCollectorByTargetIds<T extends Readonly<Record<string, unknown>>>(
  existingEntries: readonly T[],
  updatedEntries: readonly T[],
  targetIds: readonly string[],
): T[] {
  const replacedSet = new Set(targetIds);
  const updatedById = new Map<string, T>();
  for (const item of updatedEntries) {
    if (!isPlainRecord(item)) continue;
    const id = collectorEntryId(item);
    if (id !== undefined) {
      replacedSet.add(id);
      updatedById.set(id, item);
    }
  }

  const kept = existingEntries.filter((item) => {
    const id = isPlainRecord(item) ? collectorEntryId(item) : undefined;
    return id === undefined || !replacedSet.has(id);
  });

  const merged = [...kept, ...updatedById.values()];
  merged.sort((a, b) => {
    const idA = (isPlainRecord(a) ? collectorEntryId(a) : undefined) ?? '';
    const idB = (isPlainRecord(b) ? collectorEntryId(b) : undefined) ?? '';
    return idA < idB ? -1 : idA > idB ? 1 : 0;
  });
  return merged;
}
