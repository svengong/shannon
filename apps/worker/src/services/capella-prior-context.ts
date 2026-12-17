// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * Compact prior-context projection from Capella SAST outputs (`run.json`,
 * `stages/architecture.json`, `stages/threat-model.json`, and `capella.sarif`) for L0/L1 agents.
 *
 * Placed on the shared L0/L1 prompt prefix before any per-slice suffix so all L1 slice
 * sessions preserve 100% KV-cache prefix sharing while skipping redundant whole-repo discovery.
 */

import fs from 'node:fs/promises';
import path from 'node:path';
import type { VulnClass } from '../types/config.js';

const DEFAULT_MAX_BYTES = 8_192;
const MAX_SARIF_LEADS = 40;

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

async function readJsonIfExists(filePath: string): Promise<unknown> {
  try {
    const raw = await fs.readFile(filePath, 'utf8');
    return JSON.parse(raw) as unknown;
  } catch {
    return undefined;
  }
}

function unwrapStageValue(raw: unknown): Record<string, unknown> | undefined {
  if (!isRecord(raw)) return undefined;
  if (isRecord(raw.value)) return raw.value;
  return raw;
}

const RULE_PATTERNS_BY_CLASS: Readonly<Record<VulnClass, RegExp>> = {
  injection: /(?:sql|inject|cmd|command|exec|eval|ssti|template|xxe|ldap|nosql|deser|pickle)/i,
  xss: /(?:xss|cross-site|script|html|svg|dom|innerhtml|dangerously|sanitize)/i,
  auth: /(?:auth|jwt|session|token|password|credential|login|cookie|oauth|reset|secret)/i,
  ssrf: /(?:ssrf|request-forgery|redirect|fetch|url|proxy|webhook)/i,
  authz: /(?:authz|idor|access-control|privilege|permission|rbac|tenant|ownership|role)/i,
};

function compactText(value: unknown, maxChars = 160): string {
  if (typeof value !== 'string') return '';
  const clean = value.replace(/\s+/g, ' ').trim();
  if (clean.length <= maxChars) return clean;
  return `${clean.slice(0, maxChars - 1)}…`;
}

function summarizeArchitecture(raw: unknown): string[] {
  const arch = unwrapStageValue(raw);
  if (!arch) return [];
  const lines: string[] = [];

  const summary = compactText(arch.summary ?? arch.overview ?? arch.architecture_summary, 280);
  if (summary) lines.push(`- **Architecture**: ${summary}`);

  const stackFields = ['techStack', 'tech_stack', 'frameworks', 'languages', 'datastores'] as const;
  for (const key of stackFields) {
    const val = arch[key];
    if (Array.isArray(val) && val.length > 0) {
      const items = val
        .map((x) => (typeof x === 'string' ? x : isRecord(x) ? String(x.name ?? x.technology ?? '') : ''))
        .filter(Boolean)
        .slice(0, 12);
      if (items.length > 0) lines.push(`- **${key}**: ${items.join(', ')}`);
    }
  }

  const comps = arch.components ?? arch.modules ?? arch.services;
  if (Array.isArray(comps) && comps.length > 0) {
    const compLines = comps
      .slice(0, 12)
      .map((c) => {
        if (typeof c === 'string') return c;
        if (!isRecord(c)) return '';
        const name = String(c.name ?? c.id ?? c.component ?? '').trim();
        const role = compactText(c.role ?? c.responsibility ?? c.description ?? '', 90);
        const rawFiles = c.paths ?? c.files;
        const files = Array.isArray(rawFiles) ? rawFiles.slice(0, 3).join(', ') : '';
        return [name, role ? `(${role})` : '', files ? `[${files}]` : ''].filter(Boolean).join(' ');
      })
      .filter(Boolean);
    if (compLines.length > 0) {
      lines.push(`- **Components**: ${compLines.join('; ')}`);
    }
  }

  const entrypoints = arch.entryPoints ?? arch.entry_points ?? arch.routes;
  if (Array.isArray(entrypoints) && entrypoints.length > 0) {
    const epItems = entrypoints
      .slice(0, 15)
      .map((e) => (typeof e === 'string' ? e : isRecord(e) ? String(e.path ?? e.route ?? e.file ?? e.name ?? '') : ''))
      .filter(Boolean);
    if (epItems.length > 0) {
      lines.push(`- **Entry Points**: ${epItems.join(', ')}`);
    }
  }

  return lines;
}

function summarizeThreatModel(raw: unknown): string[] {
  const tm = unwrapStageValue(raw);
  if (!tm) return [];
  const lines: string[] = [];

  const boundaries = tm.trustBoundaries ?? tm.trust_boundaries;
  if (Array.isArray(boundaries) && boundaries.length > 0) {
    const bList = boundaries
      .slice(0, 8)
      .map((b) => (typeof b === 'string' ? b : isRecord(b) ? String(b.name ?? b.boundary ?? b.description ?? '') : ''))
      .map((s) => compactText(s, 90))
      .filter(Boolean);
    if (bList.length > 0) lines.push(`- **Trust Boundaries**: ${bList.join('; ')}`);
  }

  const threats = tm.threats ?? tm.scenarios ?? tm.findings ?? tm.threatScenarios;
  if (Array.isArray(threats) && threats.length > 0) {
    const tList = threats
      .slice(0, 10)
      .map((t) => {
        if (typeof t === 'string') return compactText(t, 110);
        if (!isRecord(t)) return '';
        const title = compactText(t.title ?? t.name ?? t.threat ?? t.description ?? '', 90);
        const sev = t.severity ? `[${String(t.severity)}]` : '';
        return [sev, title].filter(Boolean).join(' ');
      })
      .filter(Boolean);
    if (tList.length > 0) lines.push(`- **Threat Scenarios**: ${tList.join('; ')}`);
  }

  return lines;
}

interface SarifLead {
  readonly ruleId: string;
  readonly level: string;
  readonly location: string;
  readonly message: string;
  readonly matchedClass: boolean;
}

function extractSarifLeads(raw: unknown, vulnClass?: VulnClass): SarifLead[] {
  if (!isRecord(raw) || !Array.isArray(raw.runs)) return [];
  const leads: SarifLead[] = [];
  const classRe = vulnClass ? RULE_PATTERNS_BY_CLASS[vulnClass] : undefined;

  for (const run of raw.runs) {
    if (!isRecord(run) || !Array.isArray(run.results)) continue;
    for (const res of run.results) {
      if (!isRecord(res)) continue;
      const ruleId = String(res.ruleId ?? res.rule?.toString() ?? 'sast');
      const level = String(res.level ?? 'warning');
      const messageText = isRecord(res.message) ? String(res.message.text ?? '') : '';
      const firstLoc = Array.isArray(res.locations) ? res.locations[0] : undefined;
      let location = '';
      if (isRecord(firstLoc) && isRecord(firstLoc.physicalLocation)) {
        const uri = isRecord(firstLoc.physicalLocation.artifactLocation)
          ? String(firstLoc.physicalLocation.artifactLocation.uri ?? '')
          : '';
        const startLine = isRecord(firstLoc.physicalLocation.region)
          ? Number(firstLoc.physicalLocation.region.startLine ?? 0)
          : 0;
        if (uri) {
          location = startLine > 0 ? `${uri}:${startLine}` : uri;
        }
      }
      if (!location) continue;
      const matchedClass = classRe ? classRe.test(`${ruleId} ${messageText} ${location}`) : false;
      leads.push({
        ruleId,
        level,
        location,
        message: compactText(messageText, 100),
        matchedClass,
      });
    }
  }

  const levelRank = (lvl: string): number => (lvl === 'error' ? 0 : lvl === 'warning' ? 1 : 2);
  leads.sort((a, b) => {
    if (a.matchedClass !== b.matchedClass) return a.matchedClass ? -1 : 1;
    const lr = levelRank(a.level) - levelRank(b.level);
    if (lr !== 0) return lr;
    return a.location.localeCompare(b.location);
  });

  return leads.slice(0, MAX_SARIF_LEADS);
}

/**
 * Load a bounded markdown summary of completed Capella SAST artifacts for L0/L1 reuse.
 *
 * Looks in `<deliverablesDir>/../capella` (the workspace `.shannon/capella` directory) and, if
 * absent, `<deliverablesDir>/capella`. Returns `undefined` if Capella has no succeeded/degraded run.
 */
export async function loadCapellaPriorContext(
  deliverablesPath: string,
  options?: { readonly maxBytes?: number; readonly vulnClass?: VulnClass },
): Promise<string | undefined> {
  const maxBytes = options?.maxBytes ?? DEFAULT_MAX_BYTES;
  const candidateRoots = [
    path.resolve(deliverablesPath, '..', 'capella'),
    path.resolve(deliverablesPath, 'capella'),
  ];

  let capellaDir: string | undefined;
  let runJson: unknown;
  for (const dir of candidateRoots) {
    const parsed = await readJsonIfExists(path.join(dir, 'run.json'));
    if (isRecord(parsed)) {
      capellaDir = dir;
      runJson = parsed;
      break;
    }
  }
  if (!capellaDir || !isRecord(runJson)) return undefined;

  const finalState = typeof runJson.finalState === 'string' ? runJson.finalState : '';
  if (finalState !== 'succeeded' && finalState !== 'degraded') {
    return undefined;
  }

  const [archJson, tmJson, sarifJson] = await Promise.all([
    readJsonIfExists(path.join(capellaDir, 'stages', 'architecture.json')),
    readJsonIfExists(path.join(capellaDir, 'stages', 'threat-model.json')),
    readJsonIfExists(path.join(capellaDir, 'capella.sarif')),
  ]);

  const archLines = summarizeArchitecture(archJson);
  const tmLines = summarizeThreatModel(tmJson);
  const sarifLeads = extractSarifLeads(sarifJson, options?.vulnClass);

  if (archLines.length === 0 && tmLines.length === 0 && sarifLeads.length === 0) {
    return undefined;
  }

  const sections: string[] = [
    '## Prior Static Analysis Context (Capella SAST)',
    'Capella SAST already analyzed the codebase in this run. Reuse these verified architecture anchors and candidate locations via `get_file_outline` / `read(path, offset, limit)` instead of re-reading the entire repository from scratch. Do NOT treat this list as exhaustive — still audit runtime authz, business logic, uploaded/media XSS, and configuration weaknesses.',
  ];

  if (archLines.length > 0) {
    sections.push('### Capella Architecture', ...archLines);
  }
  if (tmLines.length > 0) {
    sections.push('### Capella Threat Model', ...tmLines);
  }
  if (sarifLeads.length > 0) {
    const leadLines = sarifLeads.map(
      (l) => `- \`${l.location}\` (${l.ruleId}, ${l.level}): ${l.message}`,
    );
    sections.push(`### Capella SAST Candidate Leads (${sarifLeads.length})`, ...leadLines);
  }

  let out = sections.join('\n');
  if (Buffer.byteLength(out, 'utf8') > maxBytes) {
    const buf = Buffer.from(out, 'utf8').subarray(0, maxBytes - 32);
    out = `${buf.toString('utf8')}\n[capella prior context truncated]`;
  }
  return out;
}
