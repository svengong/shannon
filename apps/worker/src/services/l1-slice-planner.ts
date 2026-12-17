// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * Host-driven deterministic L1 module-cluster + cross-module seam slice planner.
 *
 * For `tiny` repositories (< 30 files and < 3,000 LOC), returns `mode: 'single'` (zero extra
 * slices). For `medium` / `large` repositories, partitions static routes & class-relevant sinks
 * from `.shannon/deliverables/codemap/` into 2-4 entry clusters (each with its 1-hop
 * Dependency Halo from `graph.json`) plus one dedicated `cross-module-seam` slice, with atomic
 * per-slice checkpointing (v4 provenance-verified) and deterministic collector payload merging.
 */

import { createHash } from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { type TSchema } from 'typebox';
import { Value } from 'typebox/value';
import { REF_PREFIX } from '../ai/reconciliation/refs.js';
import {
  BlindSpotsInputSchema,
  FindingsSummaryInputSchema,
  SafeVectorsInputSchema,
  STRATEGIC_INTEL_SCHEMAS,
  VULN_CLASSES,
  VULN_TOOLS,
  type VulnCallStatus,
  type VulnCollectorData,
} from '../collectors/vuln-collector.js';
import type { VulnClass } from '../types/config.js';
import type { ReconciliationClass } from '../types/reconciliation.js';
import { atomicWrite, readJson } from '../utils/file-io.js';
import {
  CodemapIntegrityError,
  loadVerifiedCodemapManifest,
  readVerifiedCodemapArtifact,
} from './codemap/builder.js';
import type { DependencyGraph, RouteRecord, SinkRecord, SymbolsIndex } from './codemap/types.js';

export const L1_SLICE_POOL_ENV = 'SHANNON_L1_SLICE_POOL';
export const L1_SLICE_CHECKPOINT_SCHEMA_VERSION = 4;
export const L1_SLICE_PLANNER_VERSION = 'v7';

export interface L1SliceSpec {
  readonly sliceKey: string;
  readonly kind: 'module' | 'seam';
  readonly moduleDir: string;
  readonly targetFiles: readonly string[];
  readonly dependencyHaloFiles: readonly string[];
  readonly routes: readonly RouteRecord[];
  readonly sinks: readonly SinkRecord[];
}

export interface L1SlicePlan {
  readonly mode: 'single' | 'sliced';
  readonly codemapHash: string;
  readonly slices: readonly L1SliceSpec[];
}

export interface L1SliceCheckpointProvenance {
  readonly vulnClass: VulnClass;
  readonly sliceKey: string;
  readonly repoCommit: string;
  readonly codemapManifestSha256: string;
  readonly configScopeSha256: string;
  readonly promptSha256: string;
  readonly sliceSpecSha256: string;
  readonly modelSpec: string;
  readonly plannerVersion: string;
  readonly pipelineTestingMode: boolean;
}

export interface L1SliceCheckpointUsage {
  readonly cost: number;
  readonly inputTokens: number;
  readonly outputTokens: number;
  readonly cacheReadTokens: number;
  readonly cacheWriteTokens: number;
  readonly turns: number;
  readonly durationMs: number;
  readonly model?: string;
}

export interface L1SliceCheckpointPayload {
  readonly schemaVersion: 4;
  readonly submitted: true;
  readonly provenance: L1SliceCheckpointProvenance;
  readonly collectorData: VulnCollectorData;
  readonly callStatus: VulnCallStatus;
  readonly vulnerabilities: readonly Record<string, unknown>[];
  readonly usage: L1SliceCheckpointUsage;
  readonly sourceWorkflowId?: string;
}

export function isL1SlicePoolEnabled(): boolean {
  const raw = process.env[L1_SLICE_POOL_ENV]?.trim().toLowerCase();
  return raw !== '0' && raw !== 'false';
}

function compareCodeUnits(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export function computeSliceSpecSha256(slice: L1SliceSpec): string {
  return createHash('sha256')
    .update(
      JSON.stringify({
        sliceKey: slice.sliceKey,
        kind: slice.kind,
        moduleDir: slice.moduleDir,
        targetFiles: slice.targetFiles,
        dependencyHaloFiles: slice.dependencyHaloFiles,
        routes: slice.routes,
        sinks: slice.sinks,
      }),
    )
    .digest('hex');
}

const SINK_CATEGORIES_BY_VULN_CLASS: Readonly<Record<VulnClass, ReadonlySet<string>>> = {
  injection: new Set(['sqli', 'cmdi', 'auth_deser']),
  xss: new Set(['xss_ssti', 'path_traversal']),
  auth: new Set(['auth_deser']),
  ssrf: new Set(['ssrf']),
  authz: new Set(['auth_deser', 'path_traversal', 'sqli']),
};

const SECURITY_BOUNDARY_TOKEN_RE =
  /(?:^|\/|[_-])(?:resolvers?|controllers?|handlers?|routes?|endpoints?|graphql|auth(?:en(?:tication|ticate)?|oriz(?:ed?|ation)|z)?|middleware|permissions?|policies|security|login|logout|sessions?|cookies?|tokens?|oauth2?|jwt|websockets?|ws|uploads?|downloads?|storage|scanners?)(?:[._/-]|$)|\.(?:graphql|gql)$/iu;

// Case-sensitive camelCase check (must NOT carry `/i`, or `[A-Z]` would match lowercase suffixes like `author.go` / `tokenizer.py`).
const SECURITY_BOUNDARY_CAMEL_RE =
  /(?:^|\/|[_-])(?:auth|Auth|login|Login|logout|Logout|session|Session|cookie|Cookie|token|Token|oauth|OAuth|jwt|Jwt|JWT|ws|Ws|WS|upload|Upload|download|Download|scanner|Scanner|resolver|Resolver|controller|Controller|handler|Handler|route|Route|middleware|Middleware|permission|Permission|policy|Policy|security|Security)(?=[A-Z])/;

export function isSecurityBoundaryPath(relPath: string): boolean {
  return SECURITY_BOUNDARY_TOKEN_RE.test(relPath) || SECURITY_BOUNDARY_CAMEL_RE.test(relPath);
}

function compileGlobMatchers(globs: readonly string[]): RegExp[] {
  const matchers: RegExp[] = [];
  for (const raw of globs) {
    const trimmed = raw.trim().replace(/^\.\//u, '').replace(/\/+$/u, '');
    if (!trimmed) continue;
    const escaped = trimmed
      .replace(/[\\^$+?.()|{}[\]*]/gu, (ch) => `\\${ch}`)
      .replace(/\\\*\\\*\//gu, '(?:.*/)?')
      .replace(/\\\*\\\*/gu, '.*')
      .replace(/\\\*/gu, '[^/]*');
    const prefix = trimmed.includes('/') ? '' : '(?:.*/)?';
    matchers.push(new RegExp(`^${prefix}${escaped}(?:/.*)?$`, 'u'));
  }
  return matchers;
}

function topModuleDir(relPath: string): string {
  const clean = relPath.replace(/^\.\//u, '');
  const parts = clean.split('/');
  if (parts.length <= 1) return '.';
  return parts.length >= 3 ? `${parts[0]}/${parts[1]}` : parts[0]!;
}

export async function planL1VulnSlices(options: {
  readonly codemapDir: string;
  readonly vulnClass: VulnClass;
  readonly maxModuleSlices?: number;
  readonly codePathFocus?: readonly string[];
}): Promise<L1SlicePlan> {
  let manifest;
  try {
    manifest = await loadVerifiedCodemapManifest(options.codemapDir);
  } catch (error) {
    if (error instanceof CodemapIntegrityError && error.code === 'codemap_absent') {
      return { mode: 'single', codemapHash: 'none', slices: [] };
    }
    throw error;
  }

  if (manifest.scaleTier === 'tiny') {
    return { mode: 'single', codemapHash: manifest.manifestSha256, slices: [] };
  }

  const [routesDoc, sinksDoc, graphDoc, symbolsDoc] = await Promise.all([
    readVerifiedCodemapArtifact<{ readonly routes?: readonly RouteRecord[] }>(
      options.codemapDir,
      manifest,
      'routes_static.json',
      true,
    ),
    readVerifiedCodemapArtifact<{ readonly sinks?: readonly SinkRecord[] }>(
      options.codemapDir,
      manifest,
      'sinks.json',
      true,
    ),
    readVerifiedCodemapArtifact<DependencyGraph>(options.codemapDir, manifest, 'graph.json', true),
    readVerifiedCodemapArtifact<SymbolsIndex>(options.codemapDir, manifest, 'symbols.json', true),
  ]);

  const relevantCategories = SINK_CATEGORIES_BY_VULN_CLASS[options.vulnClass];
  const routes = routesDoc.routes ?? [];
  const allSinks = sinksDoc.sinks ?? [];
  const classSinks = allSinks.filter((s) => relevantCategories.has(s.category));
  const preferredSinks = classSinks.length > 0 ? classSinks : allSinks;

  const indexedFiles = [
    ...new Set([
      ...(symbolsDoc.symbols ?? []).map((s) => s.file),
      ...(symbolsDoc.unsupportedFiles ?? []),
      ...Object.keys(graphDoc.pageRank ?? {}),
    ]),
  ].sort(compareCodeUnits);

  const focusMatchers = compileGlobMatchers(options.codePathFocus ?? []);
  const focusFiles = focusMatchers.length > 0 ? indexedFiles.filter((f) => focusMatchers.some((re) => re.test(f))) : [];
  const focusSet = new Set(focusFiles);

  const pageRank: Readonly<Record<string, number>> = graphDoc.pageRank ?? {};
  const boundaryFiles = indexedFiles
    .filter((f) => isSecurityBoundaryPath(f))
    .sort((a, b) => {
      const ra = pageRank[a] ?? 0;
      const rb = pageRank[b] ?? 0;
      return rb !== ra ? rb - ra : compareCodeUnits(a, b);
    })
    .slice(0, 36);
  const boundarySet = new Set(boundaryFiles);

  // Group files by top-level module directory.
  const filesByModule = new Map<string, Set<string>>();
  const addFile = (file: string): void => {
    const mod = topModuleDir(file);
    let set = filesByModule.get(mod);
    if (!set) {
      set = new Set<string>();
      filesByModule.set(mod, set);
    }
    set.add(file);
  };

  for (const r of routes) addFile(r.file);
  for (const s of preferredSinks) addFile(s.file);
  for (const f of focusFiles) addFile(f);
  for (const f of boundaryFiles) addFile(f);

  // Also ensure high-PageRank files appear if routes+sinks+focus+boundary yielded < 2 modules
  if (filesByModule.size < 2) {
    const rankedFiles = Object.entries(pageRank)
      .sort((a, b) => (b[1] !== a[1] ? b[1] - a[1] : compareCodeUnits(a[0], b[0])))
      .slice(0, 12);
    for (const [file] of rankedFiles) addFile(file);
  }

  if (filesByModule.size < 2) {
    return { mode: 'single', codemapHash: manifest.manifestSha256, slices: [] };
  }

  // Pack modules deterministically into at most `maxModuleSlices` (default 4) clusters.
  const maxModuleSlices = Math.max(2, Math.min(6, options.maxModuleSlices ?? 4));
  const sortedModules = [...filesByModule.keys()].sort(compareCodeUnits);
  const buckets: Array<{ label: string; files: Set<string> }> = [];
  if (sortedModules.length <= maxModuleSlices) {
    for (const mod of sortedModules) {
      buckets.push({ label: mod, files: new Set(filesByModule.get(mod)!) });
    }
  } else {
    for (let i = 0; i < maxModuleSlices; i++) {
      buckets.push({ label: `cluster-${i + 1}`, files: new Set<string>() });
    }
    sortedModules.forEach((mod, idx) => {
      const target = buckets[idx % maxModuleSlices]!;
      for (const f of filesByModule.get(mod)!) target.files.add(f);
    });
  }

  const edges = graphDoc.edges ?? [];
  const moduleSlices: L1SliceSpec[] = buckets.map((bucket, idx) => {
    const targetFiles = [...bucket.files].sort(compareCodeUnits);
    const targetSet = new Set(targetFiles);
    const halo = new Set<string>();
    for (const edge of edges) {
      if (targetSet.has(edge.from) && !targetSet.has(edge.to)) halo.add(edge.to);
      if (targetSet.has(edge.to) && !targetSet.has(edge.from)) halo.add(edge.from);
    }
    const slug = bucket.label.replace(/[^A-Za-z0-9._-]+/gu, '_').replace(/^_+|_+$/gu, '') || `mod-${idx + 1}`;
    return {
      sliceKey: `mod-${idx + 1}-${slug}`,
      kind: 'module',
      moduleDir: bucket.label,
      targetFiles,
      dependencyHaloFiles: [...halo].sort(compareCodeUnits).slice(0, 16),
      routes: routes.filter((r) => targetSet.has(r.file)),
      sinks: preferredSinks.filter((s) => targetSet.has(s.file)),
    };
  });

  // Dedicated Cross-Module Seam Pass: prioritize codePathFocus, security-boundary files, then PageRank.
  const allTargets = [...new Set(moduleSlices.flatMap((s) => s.targetFiles))];
  const seamFiles = allTargets
    .sort((a, b) => {
      const pa = (focusSet.has(a) ? 2 : 0) + (boundarySet.has(a) ? 1 : 0);
      const pb = (focusSet.has(b) ? 2 : 0) + (boundarySet.has(b) ? 1 : 0);
      if (pa !== pb) return pb - pa;
      const ra = pageRank[a] ?? 0;
      const rb = pageRank[b] ?? 0;
      return rb !== ra ? rb - ra : compareCodeUnits(a, b);
    })
    .slice(0, 40);
  const seamSlice: L1SliceSpec = {
    sliceKey: 'cross-module-seam',
    kind: 'seam',
    moduleDir: '__cross_module_seam__',
    targetFiles: seamFiles,
    dependencyHaloFiles: [...new Set(moduleSlices.flatMap((s) => s.dependencyHaloFiles))].sort(compareCodeUnits).slice(0, 20),
    routes: routes.slice(0, 30),
    sinks: preferredSinks.slice(0, 20),
  };

  return {
    mode: 'sliced',
    codemapHash: manifest.manifestSha256,
    slices: [...moduleSlices, seamSlice],
  };
}

export function l1SliceCheckpointPath(
  internalPath: string,
  vulnClass: string,
  codemapHash: string,
  sliceKey: string,
  scopeDigest?: string,
): string {
  const leaf = scopeDigest ? `${sliceKey}.${scopeDigest.slice(0, 12)}.json` : `${sliceKey}.json`;
  return path.join(internalPath, 'l1-slices', vulnClass, codemapHash, leaf);
}

function isValidUsage(usage: unknown): usage is L1SliceCheckpointUsage {
  if (!isPlainObject(usage)) return false;
  const numericFields = [
    'cost',
    'inputTokens',
    'outputTokens',
    'cacheReadTokens',
    'cacheWriteTokens',
    'turns',
    'durationMs',
  ] as const;
  for (const field of numericFields) {
    const v = usage[field];
    if (typeof v !== 'number' || !Number.isFinite(v) || v < 0) return false;
  }
  if (usage.model !== undefined && (typeof usage.model !== 'string' || usage.model.trim() === '')) {
    return false;
  }
  return true;
}

function isMatchingProvenance(raw: unknown, expected: L1SliceCheckpointProvenance): raw is L1SliceCheckpointProvenance {
  if (!isPlainObject(raw)) return false;
  return (
    raw.vulnClass === expected.vulnClass &&
    VULN_CLASSES.includes(raw.vulnClass as VulnClass) &&
    raw.sliceKey === expected.sliceKey &&
    raw.repoCommit === expected.repoCommit &&
    raw.codemapManifestSha256 === expected.codemapManifestSha256 &&
    raw.configScopeSha256 === expected.configScopeSha256 &&
    raw.promptSha256 === expected.promptSha256 &&
    raw.sliceSpecSha256 === expected.sliceSpecSha256 &&
    raw.modelSpec === expected.modelSpec &&
    raw.plannerVersion === expected.plannerVersion &&
    raw.pipelineTestingMode === expected.pipelineTestingMode
  );
}

function isConsistentCollectorAndStatus(
  vulnClass: VulnClass,
  rawCollector: unknown,
  rawCallStatus: unknown,
): rawCollector is VulnCollectorData {
  if (!isPlainObject(rawCollector) || !isPlainObject(rawCallStatus)) return false;

  const expectedKeys = new Set<string>(VULN_TOOLS);
  const statusKeys = Object.keys(rawCallStatus);
  if (statusKeys.length !== expectedKeys.size || !statusKeys.every((k) => expectedKeys.has(k))) {
    return false;
  }
  for (const toolName of VULN_TOOLS) {
    const val = rawCallStatus[toolName];
    if (val !== 'called' && val !== 'skipped') return false;
  }

  const allowedCollectorKeys = new Set([
    'findings_summary',
    'strategic_intelligence',
    'safe_vectors',
    'blind_spots',
  ]);
  if (!Object.keys(rawCollector).every((k) => allowedCollectorKeys.has(k))) {
    return false;
  }

  const expectCalledMatchesPresence = (
    toolName: keyof VulnCallStatus,
    value: unknown,
    schema: TSchema,
  ): boolean => {
    const status = rawCallStatus[toolName];
    if (status === 'called') {
      return value !== undefined && Value.Check(schema, value);
    }
    return value === undefined;
  };

  return (
    expectCalledMatchesPresence('set_findings_summary', rawCollector.findings_summary, FindingsSummaryInputSchema) &&
    expectCalledMatchesPresence(
      'set_strategic_intelligence',
      rawCollector.strategic_intelligence,
      STRATEGIC_INTEL_SCHEMAS[vulnClass],
    ) &&
    expectCalledMatchesPresence('set_safe_vectors', rawCollector.safe_vectors, SafeVectorsInputSchema) &&
    expectCalledMatchesPresence('set_blind_spots', rawCollector.blind_spots, BlindSpotsInputSchema)
  );
}

export async function loadL1SliceCheckpoint(
  checkpointPath: string,
  expectedProvenance: L1SliceCheckpointProvenance,
): Promise<L1SliceCheckpointPayload | null> {
  let stat;
  try {
    stat = await fs.lstat(checkpointPath);
  } catch {
    return null;
  }
  if (stat.isSymbolicLink() || !stat.isFile()) return null;

  try {
    const parsed = await readJson<unknown>(checkpointPath);
    if (!isPlainObject(parsed)) return null;
    if (parsed.schemaVersion !== L1_SLICE_CHECKPOINT_SCHEMA_VERSION || parsed.submitted !== true) {
      return null;
    }
    if (!isMatchingProvenance(parsed.provenance, expectedProvenance)) {
      return null;
    }
    if (!isValidUsage(parsed.usage)) {
      return null;
    }
    if (!Array.isArray(parsed.vulnerabilities) || !parsed.vulnerabilities.every((v) => isPlainObject(v))) {
      return null;
    }
    if (!isConsistentCollectorAndStatus(expectedProvenance.vulnClass, parsed.collectorData, parsed.callStatus)) {
      return null;
    }
    if (parsed.sourceWorkflowId !== undefined && typeof parsed.sourceWorkflowId !== 'string') {
      return null;
    }
    return parsed as unknown as L1SliceCheckpointPayload;
  } catch {
    return null;
  }
}

export async function saveL1SliceCheckpoint(
  checkpointPath: string,
  payload: L1SliceCheckpointPayload,
): Promise<void> {
  await fs.mkdir(path.dirname(checkpointPath), { recursive: true });
  await atomicWrite(checkpointPath, `${JSON.stringify(payload, null, 2)}\n`);
}

function buildCoverageReminderForClass(vulnClass?: string): string {
  switch (vulnClass) {
    case 'injection':
      return 'Source-to-sink trace check: verify SQL/ORM queries (including GORM `Find`/`First`/`Where`/`Raw` where non-numeric string arguments trigger raw SQL clause building), command execution, template, and deserialization sinks with full taint flow rather than assuming parameter binding.';
    case 'xss':
      return 'Sink & rendering check: verify DOM/template injection sinks, stored file/SVG (`image/svg+xml`) inline previews, missing sandbox/CSP headers, and HTML-unescaped fields in Primary and direct Halo files.';
    case 'ssrf':
      return 'Outbound-request check: trace HTTP clients, URL/webhook fetchers, redirect followers, and remote media/avatar loaders in Primary and direct Halo files for missing scheme, host, or private-IP confinement.';
    case 'auth':
      return 'Coverage-invariant check: for every security-boundary file in scope or halo, explicitly verify all applicable `<coverage_invariants>` (login cookie/session rotation & fixation, WebSocket post-upgrade session re-validation & Origin checks, and share-token password oracle / throttling) instead of stopping at parent route checks.';
    case 'authz':
      return 'Coverage-invariant check: for every security-boundary file in scope or halo, explicitly verify all applicable `<coverage_invariants>` (nested GraphQL/ORM child field resolvers, owner/identity field exposure, role/mutation ownership, and tenant isolation) instead of stopping at top-level query checks.';
    case 'miscellaneous':
      return 'Coverage-invariant check: for every security-boundary file in scope or halo, explicitly verify all applicable `<coverage_invariants>` (filesystem/root-path confinement, raw `os.Stat`/internal error disclosure, and unguarded pointer dereference panics) instead of stopping at superficial checks.';
    default:
      return 'Coverage-invariant check: for every security-boundary file in scope or halo, explicitly verify all applicable `<coverage_invariants>` (login cookie/session rotation & fixation, WebSocket post-upgrade session re-validation, nested child field resolvers & owner/identity field exposure, and filesystem/root-path confinement) instead of stopping at parent route checks.';
  }
}

export function buildL1SlicePromptSuffix(slice: L1SliceSpec, vulnClass?: string): string {
  const navDiscipline =
    'Navigation workflow: start with `get_file_outline` on target files, trace callers/guards with `find_symbol` and `find_references`, and `read(path, offset, limit)` only the relevant line ranges (expanding to full files only when control flow is unclear). Do NOT write or execute bash/python/node fuzzing scripts, payload-array loops, or multi-payload live browser/Playwright probing in L1 — verify source-to-sink paths from code and queue them for L3 exploitation.';
  const coverageReminder = buildCoverageReminderForClass(vulnClass);

  if (slice.kind === 'seam') {
    return [
      `<L1_SLICE slice="${slice.sliceKey}" mode="cross-module-seam">`,
      'Focus ONLY on CROSS-MODULE SEAMS & STATE TRANSITIONS (shared mutable tables/files/tokens across different endpoints, GraphQL/ORM nested object edges, client/server authorization mismatches, middleware order). Avoid re-reporting single-file defects already owned by individual module slices.',
      'Your repository read access remains unrestricted across the full codebase — follow every cross-file call chain via `find_references`, `get_file_outline`, and `read` before concluding.',
      navDiscipline,
      coverageReminder,
      slice.routes.length > 0
        ? `Routes in scope (${slice.routes.length}):\n${slice.routes.map((r) => `- ${r.method} ${r.path} -> ${r.file}:${r.line}`).join('\n')}`
        : '',
      slice.sinks.length > 0
        ? `Relevant static sinks (${slice.sinks.length}):\n${slice.sinks.map((s) => `- ${s.file}:${s.line} [${s.category}] ${s.snippet}`).join('\n')}`
        : '',
      '</L1_SLICE>',
    ]
      .filter(Boolean)
      .join('\n\n');
  }

  return [
    `<L1_SLICE slice="${slice.sliceKey}" module="${slice.moduleDir}">`,
    `**Slice scope & reporting ownership:** Focus your audit on your Primary files and the direct Dependency Halo files called from them, while retaining full unrestricted repository read access to trace imports, middleware, resolvers, ORM/DB helpers, and file-serving boundaries. Submit EVERY verified vulnerability whose sink or missing-control root cause resides in your Primary files OR in a direct Dependency Halo file you traced from them (the host merger deterministically deduplicates cross-slice overlap). Do NOT drop a verified Halo vulnerability expecting another slice to catch it; simply avoid auditing unrelated modules outside your Primary + Halo scope.`,
    navDiscipline,
    coverageReminder,
    `Primary files (${slice.targetFiles.length}):\n${slice.targetFiles.map((f) => `- ${f}`).join('\n')}`,
    slice.dependencyHaloFiles.length > 0
      ? `Dependency Halo files (read directly when called from above):\n${slice.dependencyHaloFiles.map((f) => `- ${f}`).join('\n')}`
      : '',
    slice.routes.length > 0
      ? `Routes (${slice.routes.length}):\n${slice.routes.map((r) => `- ${r.method} ${r.path} -> ${r.file}:${r.line}`).join('\n')}`
      : '',
    slice.sinks.length > 0
      ? `Static sinks (${slice.sinks.length}):\n${slice.sinks.map((s) => `- ${s.file}:${s.line} [${s.category}/${s.engine}] (${s.enclosing_symbol}): ${s.snippet}`).join('\n')}`
      : '',
    '</L1_SLICE>',
  ]
    .filter(Boolean)
    .join('\n\n');
}

function isVulnerableRecord(v: Record<string, unknown>): boolean {
  return v.verdict === 'vulnerable' || v.externally_exploitable === true;
}

function isPlaceholderIntel(val: unknown): boolean {
  return typeof val !== 'string' || val.trim() === '' || /^\s*not\s+applicable\b/iu.test(val);
}

function normalizeRefId(rawId: string): string {
  const upper = rawId.trim().toUpperCase();
  const m = /^(.*?)(\d+)$/u.exec(upper);
  if (!m) return upper;
  const num = Number.parseInt(m[2]!, 10);
  return `${m[1]}${num}`;
}

function normalizeAnchorField(value: unknown): string {
  return typeof value === 'string' ? value.trim() : '';
}

function computeVulnDedupeFingerprint(vuln: Record<string, unknown>): string | null {
  const codeLocations = Array.isArray(vuln.code_locations)
    ? vuln.code_locations.map((loc) => (typeof loc === 'string' ? loc.trim() : String(loc ?? '').trim())).filter(Boolean)
    : [];
  const anchors = {
    code_locations: codeLocations,
    source: normalizeAnchorField(vuln.source),
    sink_call: normalizeAnchorField(vuln.sink_call),
    sink_function: normalizeAnchorField(vuln.sink_function),
    vulnerable_code_location: normalizeAnchorField(vuln.vulnerable_code_location),
    endpoint: normalizeAnchorField(vuln.endpoint),
    source_endpoint: normalizeAnchorField(vuln.source_endpoint),
    vulnerable_parameter: normalizeAnchorField(vuln.vulnerable_parameter),
    path: normalizeAnchorField(vuln.path),
    role_context: normalizeAnchorField(vuln.role_context),
    missing_defense: normalizeAnchorField(vuln.missing_defense),
  };

  const hasConcreteAnchor =
    anchors.code_locations.length > 0 ||
    anchors.source !== '' ||
    anchors.sink_call !== '' ||
    anchors.sink_function !== '' ||
    anchors.vulnerable_code_location !== '' ||
    anchors.endpoint !== '' ||
    anchors.source_endpoint !== '' ||
    anchors.vulnerable_parameter !== '' ||
    anchors.path !== '' ||
    anchors.role_context !== '' ||
    anchors.missing_defense !== '';

  if (!hasConcreteAnchor) {
    return null;
  }

  return JSON.stringify({
    vulnerability_type: vuln.vulnerability_type ?? '',
    ...anchors,
  });
}

function mergeStrategicIntelligence(
  slices: readonly L1SliceCheckpointPayload[],
): VulnCollectorData['strategic_intelligence'] | undefined {
  const entries = slices
    .map((s) => s.collectorData.strategic_intelligence)
    .filter((si): si is NonNullable<VulnCollectorData['strategic_intelligence']> => si !== undefined);
  if (entries.length === 0) return undefined;

  const keys = new Set<string>();
  for (const entry of entries) {
    for (const key of Object.keys(entry)) keys.add(key);
  }

  const merged: Record<string, string> = {};
  for (const key of keys) {
    const rawVals: string[] = [];
    for (const entry of entries) {
      const val = (entry as unknown as Record<string, unknown>)[key];
      if (typeof val === 'string' && val.trim() !== '') rawVals.push(val.trim());
    }
    if (rawVals.length === 0) continue;
    const substantive = [...new Set(rawVals.filter((v) => !isPlaceholderIntel(v)))];
    if (substantive.length > 0) {
      merged[key] = substantive.join(' | ');
    } else {
      merged[key] = rawVals[0]!;
    }
  }
  return merged as unknown as VulnCollectorData['strategic_intelligence'];
}

export function mergeL1SlicePayloads(
  vulnClass: string,
  sliceResults: readonly L1SliceCheckpointPayload[],
): {
  readonly collectorData: VulnCollectorData;
  readonly vulnerabilities: readonly Record<string, unknown>[];
} {
  const keyOutcomes: string[] = [];
  const patternsByName = new Map<string, Record<string, unknown>>();
  const safeVectorByKey = new Map<string, Record<string, unknown>>();
  const blindSpotByKey = new Map<string, Record<string, unknown>>();
  const mergedVulns: Record<string, unknown>[] = [];
  const seenVulnIndexByFp = new Map<string, number>();
  const idRemap = new Map<string, string>();

  const refPrefix = REF_PREFIX[vulnClass as ReconciliationClass] ?? vulnClass.toUpperCase();
  const prefix = `${refPrefix}-VULN-`;

  for (const slice of sliceResults) {
    const data = slice.collectorData;
    const slicePrefix = slice.provenance.sliceKey;
    if (data.findings_summary?.key_outcome) {
      keyOutcomes.push(`[${slicePrefix}] ${data.findings_summary.key_outcome}`);
    } else if (slice.vulnerabilities.length > 0) {
      const vulnCount = slice.vulnerabilities.filter((v) => isVulnerableRecord(v)).length;
      keyOutcomes.push(
        `[${slicePrefix}] Submitted ${slice.vulnerabilities.length} candidate(s) (${vulnCount} vulnerable/exploitable).`,
      );
    }
    for (const v of data.safe_vectors?.vectors ?? []) {
      const k = `${String(v.subject)}\0${String(v.location)}`;
      if (!safeVectorByKey.has(k)) safeVectorByKey.set(k, v as unknown as Record<string, unknown>);
    }
    for (const b of data.blind_spots?.items ?? []) {
      const k = String(b.heading);
      if (!blindSpotByKey.has(k)) blindSpotByKey.set(k, b as unknown as Record<string, unknown>);
    }

    for (const vuln of slice.vulnerabilities) {
      const origId = typeof vuln.ID === 'string' ? vuln.ID.trim() : '';
      const fp = computeVulnDedupeFingerprint(vuln);
      const existingIdx = fp !== null ? seenVulnIndexByFp.get(fp) : undefined;
      if (existingIdx !== undefined) {
        const existingRecord = mergedVulns[existingIdx]!;
        const existingId = String(existingRecord.ID);
        if (!isVulnerableRecord(existingRecord) && isVulnerableRecord(vuln)) {
          mergedVulns[existingIdx] = { ...vuln, ID: existingId };
        }
        if (origId) {
          idRemap.set(`${slicePrefix}:${origId}`, existingId);
          idRemap.set(`${slicePrefix}:${normalizeRefId(origId)}`, existingId);
        }
        continue;
      }
      const nextNum = String(mergedVulns.length + 1).padStart(2, '0');
      const nextId = `${prefix}${nextNum}`;
      if (fp !== null) {
        seenVulnIndexByFp.set(fp, mergedVulns.length);
      }
      if (origId) {
        idRemap.set(`${slicePrefix}:${origId}`, nextId);
        idRemap.set(`${slicePrefix}:${normalizeRefId(origId)}`, nextId);
      }
      mergedVulns.push({ ...vuln, ID: nextId });
    }

    for (const pat of data.findings_summary?.patterns ?? []) {
      const pName = String(pat.name);
      const mappedIds = (pat.representative_finding_ids ?? [])
        .map(
          (id) =>
            idRemap.get(`${slicePrefix}:${id.trim()}`) ??
            idRemap.get(`${slicePrefix}:${normalizeRefId(id)}`),
        )
        .filter((resolved): resolved is string => resolved !== undefined);
      if (mappedIds.length === 0) continue;

      const existing = patternsByName.get(pName);
      if (existing) {
        const mergedIds = new Set([...(existing.representative_finding_ids as string[]), ...mappedIds]);
        existing.representative_finding_ids = [...mergedIds].sort(compareCodeUnits);
      } else {
        patternsByName.set(pName, {
          ...pat,
          representative_finding_ids: [...new Set(mappedIds)].sort(compareCodeUnits),
        });
      }
    }
  }

  const strategicIntelligence = mergeStrategicIntelligence(sliceResults);

  const collectorData: VulnCollectorData = {
    findings_summary: {
      key_outcome:
        keyOutcomes.join(' | ') ||
        `Completed sliced ${vulnClass} vulnerability analysis across ${sliceResults.length} slices.`,
      patterns: [...patternsByName.values()] as unknown as NonNullable<VulnCollectorData['findings_summary']>['patterns'],
    },
    ...(strategicIntelligence !== undefined && { strategic_intelligence: strategicIntelligence }),
    safe_vectors: {
      vectors: [...safeVectorByKey.values()] as unknown as NonNullable<VulnCollectorData['safe_vectors']>['vectors'],
    },
    blind_spots: {
      items: [...blindSpotByKey.values()] as unknown as NonNullable<VulnCollectorData['blind_spots']>['items'],
    },
  };

  return { collectorData, vulnerabilities: mergedVulns };
}
