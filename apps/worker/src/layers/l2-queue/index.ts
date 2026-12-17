// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * L2 (Risk Queue & Dispatch Boundary) facade and deterministic queue slicing helpers.
 * Boundary invariant: L2 decouples Discovery (L1) from Active Verification (L3) via
 * `RiskQueueManifest` & `VerificationJobInput` and never imports L3 exploitation modules.
 */

import { createHash } from 'node:crypto';
import type {
  RiskClass,
  RiskCodeLocation,
  RiskQueueItem,
  RiskQueueManifest,
  RiskSourceKind,
  VerificationJobInput,
} from '@shannon/contracts';

export { LAYER_SPECS } from '@shannon/contracts/layers';
export { createEnrichClassSastObservations } from '../../ai/reconciliation/enrich.js';
export { formClassExploitTasks } from '../../ai/reconciliation/form.js';

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function extractQueueItemsArray(queueDoc: unknown): readonly Record<string, unknown>[] {
  if (Array.isArray(queueDoc)) {
    return queueDoc.filter(isPlainObject);
  }
  if (!isPlainObject(queueDoc)) return [];
  if (Array.isArray(queueDoc.vulnerabilities)) {
    return queueDoc.vulnerabilities.filter(isPlainObject);
  }
  if (Array.isArray(queueDoc.items)) {
    return queueDoc.items.filter(isPlainObject);
  }
  return [];
}

function itemId(item: Record<string, unknown>): string | undefined {
  if (typeof item.ID === 'string' && item.ID.length > 0) return item.ID;
  if (typeof item.vulnerability_id === 'string' && item.vulnerability_id.length > 0) return item.vulnerability_id;
  if (typeof item.id === 'string' && item.id.length > 0) return item.id;
  return undefined;
}

function inferSourceKind(item: Record<string, unknown>): RiskSourceKind {
  const provenance = item.sast_provenance ?? item.source;
  if (typeof provenance === 'string') {
    if (provenance.includes('capella') && provenance.includes('vuln')) return 'capella+vuln';
    if (provenance.includes('capella') || provenance.includes('sast')) return 'capella';
  }
  if (Array.isArray(item.sast_ids) && item.sast_ids.length > 0) return 'capella+vuln';
  return 'vuln-agent';
}

function normalizeCodeLocations(item: Record<string, unknown>): RiskCodeLocation[] {
  const rawList = Array.isArray(item.code_locations)
    ? item.code_locations
    : Array.isArray(item.code_paths)
      ? item.code_paths
      : [];
  const locs: RiskCodeLocation[] = [];
  for (const entry of rawList) {
    if (typeof entry === 'string') {
      const [file, lineStr] = entry.split(':');
      if (file) {
        const parsedLine = lineStr ? Number.parseInt(lineStr, 10) : NaN;
        locs.push({
          file,
          ...(Number.isSafeInteger(parsedLine) && parsedLine > 0 && { start_line: parsedLine }),
        });
      }
    } else if (isPlainObject(entry)) {
      const file =
        typeof entry.file === 'string'
          ? entry.file
          : typeof entry.workspace_relative_file_path === 'string'
            ? entry.workspace_relative_file_path
            : undefined;
      if (file) {
        const line =
          typeof entry.start_line === 'number'
            ? entry.start_line
            : typeof entry.line_number === 'number'
              ? entry.line_number
              : undefined;
        locs.push({
          file,
          ...(line !== undefined && Number.isSafeInteger(line) && line > 0 && { start_line: line }),
        });
      }
    }
  }
  return locs;
}

/** Assemble a canonical L2 `RiskQueueManifest` from class exploitation queues. */
export function buildRiskQueueManifest(args: {
  readonly workspace: string;
  readonly branchId: string;
  readonly queuesByClass: Partial<Readonly<Record<RiskClass, unknown>>>;
  readonly generatedAt?: string;
}): RiskQueueManifest {
  const items: RiskQueueItem[] = [];
  const classes = Object.keys(args.queuesByClass).sort() as RiskClass[];
  for (const riskClass of classes) {
    const rawItems = extractQueueItemsArray(args.queuesByClass[riskClass]);
    for (const raw of rawItems) {
      const id = itemId(raw);
      if (!id) continue;
      const codeLocations = normalizeCodeLocations(raw);
      const firstLoc = codeLocations[0];
      const locationStr =
        typeof raw.vulnerable_location === 'string'
          ? raw.vulnerable_location
          : firstLoc
            ? `${firstLoc.file}${firstLoc.start_line !== undefined ? `:${firstLoc.start_line}` : ''}`
            : undefined;
      const summary =
        typeof raw.summary === 'string'
          ? raw.summary
          : typeof raw.description === 'string'
            ? raw.description
            : typeof raw.vulnerability_type === 'string'
              ? raw.vulnerability_type
              : undefined;
      const title =
        typeof raw.title === 'string'
          ? raw.title
          : typeof raw.vulnerability_type === 'string'
            ? `${riskClass}: ${raw.vulnerability_type}`
            : id;
      const sha = createHash('sha256').update(JSON.stringify(raw), 'utf8').digest('hex');
      items.push({
        id,
        vulnerability_class: riskClass,
        title,
        source: inferSourceKind(raw),
        ...(typeof raw.confidence === 'string' && { confidence: raw.confidence }),
        ...(typeof raw.severity === 'string' && { severity: raw.severity }),
        ...(locationStr !== undefined && { location: locationStr }),
        ...(summary !== undefined && { summary }),
        code_locations: codeLocations,
        content_sha256: sha,
        raw,
      });
    }
  }
  items.sort((a, b) => a.vulnerability_class.localeCompare(b.vulnerability_class) || a.id.localeCompare(b.id));
  return {
    schema_version: 1,
    workspace: args.workspace,
    branch_id: args.branchId,
    generated_at: args.generatedAt ?? new Date().toISOString(),
    total_items: items.length,
    items,
  };
}

/**
 * Filter a class exploitation queue down to a selected `targetIds` subset while preserving its
 * outer envelope structure.
 */
export function sliceQueueByTargetIds(
  queueDoc: unknown,
  targetIds: readonly string[],
  options: { readonly strict?: boolean } = {},
): unknown {
  const wanted = new Set(targetIds);
  if (wanted.size === 0) return queueDoc;

  const matches = (entry: Record<string, unknown>): boolean => {
    const id = itemId(entry);
    return id !== undefined && wanted.has(id);
  };

  const foundIds = new Set<string>();
  const recordMatches = (entries: readonly Record<string, unknown>[]): Record<string, unknown>[] => {
    const filtered: Record<string, unknown>[] = [];
    for (const entry of entries) {
      if (matches(entry)) {
        const id = itemId(entry);
        if (id) foundIds.add(id);
        filtered.push(entry);
      }
    }
    if (options.strict) {
      for (const id of wanted) {
        if (!foundIds.has(id)) {
          throw new Error(`Requested target id ${id} was not found in class exploitation queue`);
        }
      }
    }
    return filtered;
  };

  if (Array.isArray(queueDoc)) {
    return recordMatches(queueDoc.filter(isPlainObject));
  }
  if (!isPlainObject(queueDoc)) {
    if (options.strict) throw new Error('Invalid queue document');
    return queueDoc;
  }
  if (Array.isArray(queueDoc.vulnerabilities)) {
    return { ...queueDoc, vulnerabilities: recordMatches(queueDoc.vulnerabilities.filter(isPlainObject)) };
  }
  if (Array.isArray(queueDoc.items)) {
    return { ...queueDoc, items: recordMatches(queueDoc.items.filter(isPlainObject)) };
  }
  return queueDoc;
}

export function buildVerificationJobInput(args: VerificationJobInput): VerificationJobInput {
  return args;
}
