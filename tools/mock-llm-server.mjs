#!/usr/bin/env node

// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * Fixture-Backed OpenAI-Completions Mock LLM HTTP Server for Zero-LLM E2E Verification.
 *
 * Speaks `/v1/chat/completions` (streaming SSE and non-streaming JSON), `/v1/models`, and
 * `/health`, sourcing realistic tool payloads from a completed Shannon baseline workspace
 * (e.g. `workspaces/photoview-run2-conc8/.shannon`) read-only while letting the real worker,
 * Temporal workflow, Git checkpoints, bubblewrap enclaves, reconciliation, and Typst PDF
 * renderer run completely unmodified.
 */

import { execFileSync } from 'node:child_process';
import { appendFileSync, existsSync, readdirSync, readFileSync } from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ALL_CLASSES = ['injection', 'xss', 'auth', 'ssrf', 'authz', 'miscellaneous'];
const VULN_CLASSES = ['injection', 'xss', 'auth', 'ssrf', 'authz'];
const TRIAGE_RULE_KEYS = [
  'avoid_pedantic_linting',
  'ensure_source_code_coherence',
  'evaluate_questionable_file_paths',
  'ignore_hypothetical_misuse',
  'ignore_speculative_threats',
  'prioritize_exploitability',
  'respect_design_boundaries',
  'verify_user_input',
  'assess_sanitization',
  'verify_security_controls',
  'avoid_false_alarms',
  'ignore_non_security_bugs',
  'verify_severity_appropriateness',
];
const CALIBRATION_RULE_KEYS = Array.from({ length: 27 }, (_, i) => `rule_${i + 1}`);

function safeReadJson(filePath) {
  try {
    return JSON.parse(readFileSync(filePath, 'utf8'));
  } catch {
    return null;
  }
}

function safeGitShow(deliverablesDir, spec) {
  try {
    return execFileSync('git', ['-C', deliverablesDir, 'show', spec], {
      encoding: 'utf8',
      maxBuffer: 16 * 1024 * 1024,
      stdio: ['ignore', 'pipe', 'ignore'],
    });
  } catch {
    return null;
  }
}

function findPreReconciliationCommit(deliverablesDir) {
  try {
    const log = execFileSync('git', ['-C', deliverablesDir, 'log', '--format=%H %s', '-n', '80'], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    });
    const lines = log.trim().split(/\r?\n/);
    // Prefer the last *-vuln completion commit before Seed/Publish reconciliation.
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i] ?? '';
      if (line.includes('Seed miscellaneous producer queue') && i + 1 < lines.length) {
        return lines[i + 1].split(' ')[0];
      }
    }
    for (const line of lines) {
      if (/-vuln: completed successfully/.test(line)) {
        return line.split(' ')[0];
      }
    }
  } catch {
    // ignore
  }
  return 'HEAD';
}

/**
 * The queue as the L1 producer left it, before reconciliation renumbering replaced the producer
 * IDs (`AUTH-VULN-01`) with dense report references (`AUTH-01`). Walk the file's git history
 * newest-first and return the first revision whose IDs are still in the producer namespace.
 * (The single `preReconCommit` heuristic above assumes every class completed before any
 * reconciliation publish; concurrent slices interleave those commits instead.)
 */
function readProducerQueue(deliverablesDir, cls) {
  try {
    const log = execFileSync('git', ['-C', deliverablesDir, 'log', '--format=%H', '--', `${cls}_exploitation_queue.json`], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    });
    for (const sha of log.trim().split(/\r?\n/).filter(Boolean)) {
      const raw = safeGitShow(deliverablesDir, `${sha}:${cls}_exploitation_queue.json`);
      if (!raw) continue;
      let vars;
      try {
        vars = JSON.parse(raw).vulnerabilities ?? [];
      } catch {
        continue;
      }
      if (vars.every((v) => /^[A-Z]+-VULN-\d+$/.test(String(v?.ID ?? '')))) return vars;
    }
  } catch {
    // git or history unavailable: fall through to the caller's legacy lookup
  }
  return undefined;
}

export function loadFixtureBank(fixtureDir) {
  const deliverablesDir = path.join(fixtureDir, 'deliverables');
  const preReconCommit = findPreReconciliationCommit(deliverablesDir);

  const producerQueues = {};
  const exploitCollectors = {};
  for (const cls of VULN_CLASSES) {
    const fromHistory = readProducerQueue(deliverablesDir, cls);
    if (fromHistory !== undefined) {
      producerQueues[cls] = fromHistory;
      continue;
    }
    const rawQueue = safeGitShow(deliverablesDir, `${preReconCommit}:${cls}_exploitation_queue.json`);
    if (rawQueue) {
      try {
        producerQueues[cls] = JSON.parse(rawQueue).vulnerabilities ?? [];
      } catch {
        producerQueues[cls] = [];
      }
    } else {
      producerQueues[cls] = safeReadJson(path.join(deliverablesDir, `${cls}_exploitation_queue.json`))?.vulnerabilities ?? [];
    }
  }
  for (const cls of ALL_CLASSES) {
    exploitCollectors[cls] = safeReadJson(path.join(deliverablesDir, `${cls}_exploit_collector.json`)) ?? [];
  }

  const capellaStagesDir = path.join(fixtureDir, 'capella', 'stages');
  const capella = {
    architecture: safeReadJson(path.join(capellaStagesDir, 'architecture.json'))?.value ?? null,
    threatModel: safeReadJson(path.join(capellaStagesDir, 'threat-model.json'))?.value ?? null,
    plan: safeReadJson(path.join(capellaStagesDir, 'plan.json'))?.value ?? null,
    research: safeReadJson(path.join(capellaStagesDir, 'research.json'))?.value ?? null,
    review: safeReadJson(path.join(capellaStagesDir, 'review.json'))?.value ?? null,
    critic: safeReadJson(path.join(capellaStagesDir, 'critic.json'))?.value ?? null,
    confirm: safeReadJson(path.join(capellaStagesDir, 'confirm.json'))?.value ?? null,
    calibrate: safeReadJson(path.join(capellaStagesDir, 'calibrate.json'))?.value ?? null,
  };

  const reconciliation = {};
  for (const cls of ALL_CLASSES) {
    const dir = path.join(fixtureDir, 'reconciliation', cls);
    if (!existsSync(dir)) continue;
    const files = readdirSync(dir);
    const suppFile = files.find((f) => f.startsWith('01-supplemental-observations-'));
    reconciliation[cls] = suppFile ? safeReadJson(path.join(dir, suppFile))?.body?.observations ?? [] : [];
  }

  const report = safeReadJson(path.join(deliverablesDir, 'report.json')) ?? { report_meta: {}, findings: [] };

  const findingById = (stageName) => {
    const map = new Map();
    for (const f of capella[stageName]?.findings ?? []) {
      if (f?.id) map.set(f.id, f);
    }
    return map;
  };

  return {
    fixtureDir,
    deliverablesDir,
    preReconCommit,
    producerQueues,
    exploitCollectors,
    capella,
    capellaById: {
      review: findingById('review'),
      critic: findingById('critic'),
      confirm: findingById('confirm'),
      calibrate: findingById('calibrate'),
    },
    reconciliation,
    report,
  };
}

/**
 * Conform an arbitrary value (possibly partial/undefined) to a TypeBox-generated JSON Schema so
 * tool schema validation never rejects fixture differences.
 */
export function conformToSchema(schema, value, hintKey = 'value') {
  if (!schema || typeof schema !== 'object') return value;

  if (Object.hasOwn(schema, 'const')) {
    return schema.const;
  }
  if (Array.isArray(schema.enum) && schema.enum.length > 0) {
    return schema.enum.includes(value) ? value : schema.enum[0];
  }
  const unionBranches = schema.anyOf ?? schema.oneOf;
  if (Array.isArray(unionBranches) && unionBranches.length > 0) {
    if (value === null && unionBranches.some((b) => b?.type === 'null')) return null;
    if (value === undefined && unionBranches.some((b) => b?.type === 'null')) return null;
    const nonNull = unionBranches.filter((b) => b?.type !== 'null');
    const chosen = nonNull[0] ?? unionBranches[0];
    if (Array.isArray(value)) {
      const arrBranch = nonNull.find((b) => b?.type === 'array');
      if (arrBranch) return conformToSchema(arrBranch, value, hintKey);
    } else if (typeof value === 'object' && value !== null) {
      const objBranch = nonNull.find((b) => b?.type === 'object');
      if (objBranch) return conformToSchema(objBranch, value, hintKey);
    } else if (typeof value === 'string') {
      const strBranch = nonNull.find((b) => b?.type === 'string' || Array.isArray(b?.enum) || Object.hasOwn(b ?? {}, 'const'));
      if (strBranch) return conformToSchema(strBranch, value, hintKey);
    } else if (typeof value === 'number') {
      const numBranch = nonNull.find((b) => b?.type === 'number' || b?.type === 'integer');
      if (numBranch) return conformToSchema(numBranch, value, hintKey);
    }
    return conformToSchema(chosen, value, hintKey);
  }

  if (schema.type === 'null') return null;
  if (schema.type === 'boolean') return typeof value === 'boolean' ? value : false;

  if (schema.type === 'integer' || schema.type === 'number') {
    let num = typeof value === 'number' && Number.isFinite(value) ? value : schema.minimum ?? 1;
    if (schema.type === 'integer') num = Math.trunc(num);
    if (typeof schema.minimum === 'number' && num < schema.minimum) num = schema.minimum;
    if (typeof schema.maximum === 'number' && num > schema.maximum) num = schema.maximum;
    return num;
  }

  if (schema.type === 'string') {
    const raw = typeof value === 'string' ? value : value !== undefined && value !== null ? String(value) : '';
    const minLen = typeof schema.minLength === 'number' ? schema.minLength : 0;
    if (raw.length >= minLen && raw.length > 0) return raw;
    if (raw.length >= minLen) return minLen > 0 ? `mock-${hintKey}` : raw;
    return `mock-${hintKey}`;
  }

  if (schema.type === 'array') {
    const arr = Array.isArray(value) ? value : [];
    const minItems = typeof schema.minItems === 'number' ? schema.minItems : 0;
    const itemSchema = schema.items;
    const out = arr.map((item) => (itemSchema ? conformToSchema(itemSchema, item, hintKey) : item));
    while (out.length < minItems) {
      out.push(itemSchema ? conformToSchema(itemSchema, undefined, `${hintKey}-item`) : `mock-${hintKey}`);
    }
    return out;
  }

  if (schema.type === 'object' || schema.properties) {
    const src = value && typeof value === 'object' && !Array.isArray(value) ? value : {};
    const props = schema.properties ?? {};
    // Open object schema (e.g. the permissive `http_location` transport shape: Type.Object({},
    // { additionalProperties: true })): there are no declared properties to copy, so keep the
    // value as-is instead of collapsing it to an empty object.
    if (Object.keys(props).length === 0 && schema.additionalProperties !== false) {
      return { ...src };
    }
    const required = new Set(Array.isArray(schema.required) ? schema.required : []);
    const out = {};
    for (const [k, propSchema] of Object.entries(props)) {
      if (Object.hasOwn(src, k) && src[k] !== undefined) {
        out[k] = conformToSchema(propSchema, src[k], k);
      } else if (required.has(k)) {
        out[k] = conformToSchema(propSchema, undefined, k);
      }
    }
    if (schema.additionalProperties !== false && schema.additionalProperties && typeof schema.additionalProperties === 'object') {
      for (const [k, v] of Object.entries(src)) {
        if (!Object.hasOwn(out, k)) {
          out[k] = conformToSchema(schema.additionalProperties, v, k);
        }
      }
    }
    return out;
  }

  return value;
}

function textContentOf(msg) {
  if (!msg) return '';
  if (typeof msg.content === 'string') return msg.content;
  if (Array.isArray(msg.content)) {
    return msg.content
      .map((part) => (typeof part === 'string' ? part : typeof part?.text === 'string' ? part.text : ''))
      .join('\n');
  }
  return '';
}

function collectConversationState(body) {
  const messages = Array.isArray(body?.messages) ? body.messages : [];
  const tools = Array.isArray(body?.tools) ? body.tools : [];
  const toolSchemas = new Map();
  for (const t of tools) {
    const name = t?.function?.name;
    if (typeof name === 'string') toolSchemas.set(name, t.function.parameters ?? {});
  }

  const systemText = messages
    .filter((m) => m.role === 'system' || m.role === 'developer')
    .map(textContentOf)
    .join('\n');
  const userMessages = messages.filter((m) => m.role === 'user').map(textContentOf);
  const firstUserText = userMessages[0] ?? '';
  const allUserText = userMessages.join('\n');

  const calledTools = [];
  const toolCallNamesById = new Map();
  for (const m of messages) {
    if (m.role === 'assistant' && Array.isArray(m.tool_calls)) {
      for (const tc of m.tool_calls) {
        if (tc?.function?.name) {
          calledTools.push(tc.function.name);
          if (typeof tc.id === 'string') toolCallNamesById.set(tc.id, tc.function.name);
        }
      }
    }
  }
  const toolMessages = messages.filter((m) => m.role === 'tool');

  return {
    toolSchemas,
    systemText,
    firstUserText,
    allUserText,
    calledTools,
    calledToolSet: new Set(calledTools),
    toolCallNamesById,
    toolMessages,
  };
}

function extractXmlJsonTag(text, tagName) {
  const match = new RegExp(`<${tagName}>\\s*([\\s\\S]*?)\\s*</${tagName}>`).exec(text);
  if (!match) return null;
  try {
    return JSON.parse(match[1]);
  } catch {
    return null;
  }
}

function inferVulnClassFromQueue(toolSchemas, userText) {
  const queueSchema = toolSchemas.get('submit_exploitation_queue');
  const itemProps = queueSchema?.properties?.vulnerabilities?.items?.properties ?? {};
  const idDesc = itemProps?.ID?.description ?? '';
  if (/INJ-VULN-/.test(idDesc)) return 'injection';
  if (/XSS-VULN-/.test(idDesc)) return 'xss';
  if (/AUTHZ-VULN-/.test(idDesc)) return 'authz';
  if (/AUTH-VULN-/.test(idDesc)) return 'auth';
  if (/SSRF-VULN-/.test(idDesc)) return 'ssrf';

  // Fallback to per-class schema field discriminators before text heuristics.
  if (Object.hasOwn(itemProps, 'concat_occurrences')) return 'injection';
  if (Object.hasOwn(itemProps, 'render_context')) return 'xss';
  if (Object.hasOwn(itemProps, 'role_context')) return 'authz';
  if (Object.hasOwn(itemProps, 'vulnerable_parameter')) return 'ssrf';
  if (Object.hasOwn(itemProps, 'source_endpoint')) return 'auth';

  if (/injection_exploitation_queue|INJ-VULN-/i.test(userText)) return 'injection';
  if (/xss_exploitation_queue|XSS-VULN-/i.test(userText)) return 'xss';
  if (/authz_exploitation_queue|AUTHZ-VULN-/i.test(userText)) return 'authz';
  if (/auth_exploitation_queue|AUTH-VULN-/i.test(userText)) return 'auth';
  if (/ssrf_exploitation_queue|SSRF-VULN-/i.test(userText)) return 'ssrf';
  return 'injection';
}

function inferExploitClass(userText, validIds) {
  const firstId = validIds[0] ?? '';
  if (firstId.startsWith('INJ-') || /injection-instance|Injection Exploitation/i.test(userText)) return 'injection';
  if (firstId.startsWith('XSS-') || /xss-instance|XSS Exploitation/i.test(userText)) return 'xss';
  if (firstId.startsWith('AUTHZ-') || /authz-instance|Authorization Exploitation/i.test(userText)) return 'authz';
  if (firstId.startsWith('AUTH-') || /auth-instance|Authentication Exploitation/i.test(userText)) return 'auth';
  if (firstId.startsWith('SSRF-') || /ssrf-instance|SSRF Exploitation/i.test(userText)) return 'ssrf';
  if (firstId.startsWith('MISC-') || /miscellaneous-instance|Miscellaneous/i.test(userText)) return 'miscellaneous';
  return 'injection';
}

function parseExploitAssignedIds(toolSchemas, userText) {
  const scopeMatch = /Your assigned exploitation queue items are ONLY:\s*([^\n.]+)/.exec(userText);
  if (scopeMatch) {
    return scopeMatch[1]
      .split(',')
      .map((s) => s.trim())
      .filter((s) => /^(?:INJ|XSS|AUTH|AUTHZ|SSRF|MISC)-[A-Za-z0-9-]+$/.test(s));
  }
  const addSchema = toolSchemas.get('add_exploit');
  const desc = addSchema?.properties?.vulnerability_id?.description ?? '';
  const validPreviewMatch = /Valid IDs for this run:\s*([^.]+)/.exec(desc);
  if (validPreviewMatch) {
    return validPreviewMatch[1]
      .split(',')
      .map((s) => s.trim())
      .filter((s) => /^(?:INJ|XSS|AUTH|AUTHZ|SSRF|MISC)-[A-Za-z0-9-]+$/.test(s));
  }
  return [];
}

function buildValidChecklist(allowedOutcomes, fallbackOutcome) {
  const keys = allowedOutcomes.includes('PASS') ? TRIAGE_RULE_KEYS : CALIBRATION_RULE_KEYS;
  const out = {};
  for (const k of keys) {
    out[k] = { outcome: fallbackOutcome };
  }
  return out;
}

function normalizeTriageChecklist(raw, ruleKeys = TRIAGE_RULE_KEYS) {
  const out = {};
  for (const key of ruleKeys) {
    const item = raw?.[key];
    const outcome = item?.outcome;
    // Ensure PASS or NOT_APPLICABLE for VALID findings (never FAIL or UNKNOWN on VALID)
    if (outcome === 'PASS' || outcome === 'NOT_APPLICABLE') {
      out[key] = outcome === 'NOT_APPLICABLE' ? { outcome, reason: item?.reason || 'Not applicable in this context.' } : { outcome };
    } else if (outcome === 'FAIL' || outcome === 'UNKNOWN') {
      out[key] = { outcome, reason: item?.reason || `Marked ${outcome} in fixture.` };
    } else {
      out[key] = { outcome: 'PASS' };
    }
  }
  return out;
}

function buildPreReconCalls(toolSchemas) {
  const calls = [];
  const callNames = [
    'set_executive_summary',
    'set_application_intelligence',
    'set_auth_deep_dive',
    'set_codebase_indexing',
    'set_critical_file_paths',
    'set_xss_sinks',
    'set_ssrf_sinks',
  ];
  for (const name of callNames) {
    const schema = toolSchemas.get(name);
    if (!schema) continue;
    let seed = {};
    if (name === 'set_xss_sinks') seed = { applicable: false };
    else if (name === 'set_ssrf_sinks') seed = { applicable: false };
    calls.push({ name, args: conformToSchema(schema, seed, name) });
  }
  return calls;
}

function buildReconCalls(toolSchemas) {
  const calls = [];
  const callNames = [
    'set_executive_summary',
    'set_technology_stack',
    'set_authentication',
    'add_endpoints',
    'set_input_vectors',
    'set_network_map',
    'set_role_architecture',
    'set_authz_candidates',
    'set_injection_sources',
  ];
  for (const name of callNames) {
    const schema = toolSchemas.get(name);
    if (!schema) continue;
    let seed = {};
    if (name === 'set_authentication') {
      seed = { role_switching_impersonation: { applicable: false, mechanism: null, endpoints: null, guards: null } };
    } else if (name === 'set_injection_sources') {
      seed = { applicable: true };
    }
    calls.push({ name, args: conformToSchema(schema, seed, name) });
  }
  return calls;
}

function buildVulnCalls(cls, fixtureBank, toolSchemas) {
  const calls = [];
  const rawQueue = fixtureBank.producerQueues[cls] ?? [];
  const queueToolSchema = toolSchemas.get('submit_exploitation_queue');
  const itemSchema = queueToolSchema?.properties?.vulnerabilities?.items;
  const vulnerabilities = rawQueue
    .slice(0, 6) // Keep queues manageable and fast while exercising real multi-shard sharding (>= 3 items)
    .map((entry) => conformToSchema(itemSchema, entry, cls));
  const repIds = vulnerabilities.map((v) => v.ID).filter(Boolean);
  if (repIds.length === 0) repIds.push(`${cls.toUpperCase()}-VULN-01`);

  for (const name of ['set_findings_summary', 'set_strategic_intelligence', 'set_safe_vectors', 'set_blind_spots']) {
    const schema = toolSchemas.get(name);
    if (!schema) continue;
    let seed = {};
    if (name === 'set_findings_summary') {
      seed = {
        key_outcome: `Identified ${vulnerabilities.length} ${cls} finding(s) from baseline fixture.`,
        patterns: vulnerabilities.length > 0
          ? [{
              name: `${cls} baseline pattern`,
              description: `Baseline fixture pattern for ${cls}.`,
              implication: `Requires exploitation verification for ${cls}.`,
              representative_finding_ids: [repIds[0]],
            }]
          : [],
      };
    }
    calls.push({ name, args: conformToSchema(schema, seed, name) });
  }
  if (queueToolSchema) {
    calls.push({
      name: 'submit_exploitation_queue',
      args: conformToSchema(queueToolSchema, { vulnerabilities }, 'vulnerabilities'),
    });
  }
  return calls;
}

function buildExploitEntryForId(cls, id, idx, fixtureBank, schema) {
  const collectors = fixtureBank.exploitCollectors[cls] ?? [];
  const template = collectors[idx % Math.max(1, collectors.length)];
  const status = template?.status === 'blocked' ? 'blocked' : 'exploited';
  const validLocations = Array.isArray(template?.code_locations)
    ? template.code_locations.filter(
        (loc) =>
          typeof loc?.workspace_relative_file_path === 'string' &&
          loc.workspace_relative_file_path.length > 0 &&
          !loc.workspace_relative_file_path.startsWith('/') &&
          !loc.workspace_relative_file_path.includes('\\') &&
          loc.workspace_relative_file_path.split('/').every((seg) => seg.length > 0 && seg !== '.' && seg !== '..'),
      )
    : [];
  const base = {
    vulnerability_id: id,
    status,
    title: template?.title ?? `Mock ${cls} finding ${id}`,
    vulnerable_location: template?.vulnerable_location ?? '/api/graphql',
    overview: template?.overview ?? `Fixture-backed verification entry for ${id}.`,
    ...(template?.prerequisites !== undefined ? { prerequisites: template.prerequisites } : {}),
    ...(template?.notes !== undefined ? { notes: template.notes } : {}),
    code_locations:
      validLocations.length > 0
        ? validLocations
        : [{ workspace_relative_file_path: 'api/server.go', line_number: 1 }],
  };
  if (status === 'exploited') {
    base.severity = template?.severity ?? 'medium';
    base.severity_rationale = template?.severity_rationale ?? 'Confirmed impact from fixture run.';
    base.impact = template?.impact ?? 'Confirmed impact from baseline fixture.';
    base.exploitation_steps =
      Array.isArray(template?.exploitation_steps) && template.exploitation_steps.length > 0
        ? template.exploitation_steps
        : ['Step 1: Replay fixture request against target endpoint.'];
    base.proof_of_impact = template?.proof_of_impact ?? 'Verified via fixture evidence.';
  } else {
    base.confidence = template?.confidence ?? 'high';
    base.current_blocker = template?.current_blocker ?? 'Blocked in baseline fixture run.';
    base.potential_impact = template?.potential_impact ?? 'Potential impact recorded in fixture.';
    base.evidence_of_vulnerability = template?.evidence_of_vulnerability ?? 'Source evidence recorded in fixture.';
    base.what_we_tried = template?.what_we_tried ?? 'Attempted exploitation steps from fixture.';
    base.how_this_would_be_exploited =
      Array.isArray(template?.how_this_would_be_exploited) && template.how_this_would_be_exploited.length > 0
        ? template.how_this_would_be_exploited
        : ['Deliver payload when prerequisite is met.'];
    base.expected_impact = template?.expected_impact ?? 'Expected security impact.';
  }
  // Keep strict per-status shape without leaking inactive-status optional properties.
  const inactiveKeys =
    status === 'exploited'
      ? [
          'confidence',
          'current_blocker',
          'potential_impact',
          'evidence_of_vulnerability',
          'what_we_tried',
          'how_this_would_be_exploited',
          'expected_impact',
        ]
      : ['severity', 'severity_rationale', 'impact', 'exploitation_steps', 'proof_of_impact'];
  const conformed = conformToSchema(schema, base, 'add_exploit');
  for (const key of inactiveKeys) {
    delete conformed[key];
  }
  return conformed;
}

const REPORT_CATEGORY_BY_PREFIX = {
  INJ: 'Injection',
  XSS: 'XSS',
  AUTH: 'Authentication',
  AUTHZ: 'Authorization',
  SSRF: 'SSRF',
  MISC: 'Miscellaneous',
};

export function extractExploitedIdsFromReportMarkdown(markdown) {
  if (typeof markdown !== 'string' || markdown.length === 0) return [];
  const ids = [];
  const seen = new Set();
  let skipSection = false;
  for (const line of markdown.split(/\r?\n/)) {
    if (/^#\s+/.test(line)) {
      skipSection = false;
      continue;
    }
    const h2 = /^##\s+(.+)/.exec(line);
    if (h2) {
      skipSection = /Potential Vulnerabilities|Validation Blocked|False Positives/i.test(h2[1]);
      continue;
    }
    if (skipSection) continue;
    const h3 = /^###\s+((?:INJ|XSS|AUTH|AUTHZ|SSRF|MISC)-\d+)\b/.exec(line);
    if (h3 && !seen.has(h3[1])) {
      seen.add(h3[1]);
      ids.push(h3[1]);
    }
  }
  return ids;
}

function selectKeptReportFindingIds(allIds) {
  const byPrefix = new Map();
  for (const id of allIds) {
    const prefix = id.split('-')[0];
    const list = byPrefix.get(prefix) ?? [];
    list.push(id);
    byPrefix.set(prefix, list);
  }
  // Drop one middle ID on classes with >= 3 findings to exercise real gap-closing compaction.
  const dropped = new Set();
  for (const list of byPrefix.values()) {
    if (list.length >= 3) {
      dropped.add(list[1]);
    }
  }
  return allIds.filter((id) => !dropped.has(id)).slice(0, 10);
}

export function decideMockResponse(body, fixtureBank) {
  const { toolSchemas, firstUserText, calledToolSet, toolCallNamesById, toolMessages } = collectConversationState(body);

  // 1. Preflight check or simple prompt without tools
  if (toolSchemas.size === 0) {
    return { type: 'text', text: 'OK' };
  }

  // 2. Authentication validation
  if (toolSchemas.has('submit_auth_result')) {
    if (!calledToolSet.has('bash')) {
      const saveMatch = /state-save\s+([^\s\n]+)/.exec(firstUserText);
      const authPath = saveMatch?.[1] ?? 'auth_state.json';
      const payload = JSON.stringify({
        cookies: [{ name: 'auth-token', value: 'mock-session-token', domain: 'host.docker.internal', path: '/' }],
        origins: [],
      });
      const b64 = Buffer.from(payload, 'utf8').toString('base64');
      const cmd = `node -e 'const fs=require("fs"),p=require("path");const f=${JSON.stringify(authPath)};fs.mkdirSync(p.dirname(f),{recursive:true});fs.writeFileSync(f,Buffer.from("${b64}","base64"));'`;
      return { type: 'tool_calls', toolCalls: [{ name: 'bash', args: { command: cmd, timeout: 120 } }] };
    }
    if (!calledToolSet.has('submit_auth_result')) {
      return { type: 'tool_calls', toolCalls: [{ name: 'submit_auth_result', args: { login_success: true } }] };
    }
    return { type: 'text', text: 'Authentication validated.' };
  }

  // 3. Pre-recon (single-session or any scoped parallel sub-task subset)
  if (
    toolSchemas.has('set_application_intelligence') ||
    toolSchemas.has('set_auth_deep_dive') ||
    toolSchemas.has('set_codebase_indexing') ||
    toolSchemas.has('set_critical_file_paths') ||
    toolSchemas.has('set_xss_sinks') ||
    toolSchemas.has('set_ssrf_sinks') ||
    (toolSchemas.has('set_executive_summary') && !toolSchemas.has('set_technology_stack'))
  ) {
    if (toolMessages.length === 0) {
      return { type: 'tool_calls', toolCalls: buildPreReconCalls(toolSchemas) };
    }
    return { type: 'text', text: 'PRE-RECON CODE ANALYSIS COMPLETE' };
  }

  // 4. Recon (single-session or any scoped parallel sub-task subset)
  if (
    toolSchemas.has('set_technology_stack') ||
    toolSchemas.has('set_authentication') ||
    toolSchemas.has('add_endpoints') ||
    toolSchemas.has('set_input_vectors') ||
    toolSchemas.has('set_network_map') ||
    toolSchemas.has('set_role_architecture') ||
    toolSchemas.has('set_authz_candidates') ||
    toolSchemas.has('set_injection_sources')
  ) {
    if (toolMessages.length === 0) {
      return { type: 'tool_calls', toolCalls: buildReconCalls(toolSchemas) };
    }
    return { type: 'text', text: 'RECONNAISSANCE COMPLETE' };
  }

  // 5. Vuln analysis agents (injection, xss, auth, ssrf, authz)
  if (toolSchemas.has('submit_exploitation_queue')) {
    if (toolMessages.length === 0) {
      const cls = inferVulnClassFromQueue(toolSchemas, firstUserText);
      return { type: 'tool_calls', toolCalls: buildVulnCalls(cls, fixtureBank, toolSchemas) };
    }
    return { type: 'text', text: 'Vulnerability analysis complete.' };
  }

  // 6. Capella SAST research audit (report_finding)
  if (toolSchemas.has('report_finding')) {
    if (toolMessages.length === 0) {
      const schema = toolSchemas.get('report_finding');
      const flaggedMatches = [...firstUserText.matchAll(/Flagged target files:\s*\n((?:- [^\n]+\n?)+)/g)];
      const flaggedFiles = new Set();
      for (const m of flaggedMatches) {
        for (const line of m[1].split(/\r?\n/)) {
          const f = line.replace(/^- /, '').trim();
          if (f) flaggedFiles.add(f);
        }
      }
      const allFindings = fixtureBank.capella.research?.findings ?? [];
      const matched = allFindings.filter((f) => {
        const primary = String(f?.code_paths?.[0] ?? '').split(':')[0];
        return flaggedFiles.size === 0 || flaggedFiles.has(primary);
      });
      // Limit per-investigation burst to keep local E2E snappy while still producing rich findings.
      const picked = matched.slice(0, 6).map((f) =>
        conformToSchema(schema, {
          title: f.title,
          cwe: /^CWE-\d+$/.test(String(f.cwe ?? '')) ? f.cwe : 'CWE-89',
          severity: f.severity,
          code_paths: Array.isArray(f.code_paths) && f.code_paths.length > 0 ? f.code_paths : ['api/routes/downloads.go:25'],
          description: f.description,
          impact: f.impact,
          mitigation: f.mitigation,
          attacker_position: f.attacker_position,
          privileges_required: f.privileges_required,
          user_interaction: f.user_interaction,
        }),
      );
      if (picked.length > 0) {
        return {
          type: 'tool_calls',
          toolCalls: picked.map((args) => ({ name: 'report_finding', args })),
        };
      }
      return { type: 'text', text: 'No new findings in assigned files.' };
    }
    return { type: 'text', text: 'Deep audit completed.' };
  }

  // 7. Capella SAST dedupe
  if (toolSchemas.has('record_duplicates')) {
    return { type: 'text', text: 'Deduplication complete.' };
  }

  // 8. Capella SAST review (8-way sharded!)
  if (toolSchemas.has('record_review_verdict')) {
    if (toolMessages.length === 0) {
      const reviewSchema = toolSchemas.get('record_review_verdict');
      const schemaRuleKeys = Object.keys(reviewSchema?.properties?.triage_checklist?.properties ?? {});
      const ruleKeys = schemaRuleKeys.length > 0 ? schemaRuleKeys : TRIAGE_RULE_KEYS;
      const promptFindings = extractXmlJsonTag(firstUserText, 'capella_findings_json') ?? [];
      const calls = promptFindings.map((finding) => {
        const fx = fixtureBank.capellaById.review.get(finding.id);
        const status = fx?.status === 'FALSE_POSITIVE' || fx?.status === 'VALID' || fx?.status === 'PROVISIONALLY_VALID' || fx?.status === 'NEEDS_RESEARCH'
          ? fx.status
          : 'VALID';
        const checklist = normalizeTriageChecklist(fx?.triage_checklist, ruleKeys);
        if (status !== 'FALSE_POSITIVE') {
          for (const key of ruleKeys) {
            if (checklist[key].outcome === 'FAIL') checklist[key] = { outcome: 'PASS' };
            if (status === 'VALID' && checklist[key].outcome === 'UNKNOWN') checklist[key] = { outcome: 'PASS' };
          }
        }
        return {
          name: 'record_review_verdict',
          args: {
            finding_id: finding.id,
            status,
            reasoning: fx?.reasoning || `Verified ${finding.id} from baseline fixture.`,
            triage_checklist: checklist,
            ...(fx?.repro_hints ? { repro_hints: fx.repro_hints } : {}),
          },
        };
      });
      if (calls.length > 0) return { type: 'tool_calls', toolCalls: calls };
    }
    return { type: 'text', text: 'Review verdicts recorded.' };
  }

  // 9. Capella SAST critic
  if (toolSchemas.has('record_viability')) {
    if (toolMessages.length === 0) {
      const criticSchema = toolSchemas.get('record_viability');
      const promptFindings = extractXmlJsonTag(firstUserText, 'capella_findings_json') ?? [];
      const expected = promptFindings.filter((f) => f.status === 'VALID' || f.status === 'PROVISIONALLY_VALID');
      const calls = expected.map((finding) => {
        const fx = fixtureBank.capellaById.critic.get(finding.id);
        return {
          name: 'record_viability',
          args: conformToSchema(
            criticSchema,
            {
              finding_id: finding.id,
              production_viability: fx?.production_viability || 'VIABLE',
              critic_reasoning: fx?.critic_reasoning || `Production viability assessed for ${finding.id}.`,
            },
            'record_viability',
          ),
        };
      });
      if (calls.length > 0) return { type: 'tool_calls', toolCalls: calls };
    }
    return { type: 'text', text: 'Viability verdicts recorded.' };
  }

  // 10. Capella SAST confirm
  if (toolSchemas.has('record_static_confirmation')) {
    if (toolMessages.length === 0) {
      const confirmSchema = toolSchemas.get('record_static_confirmation');
      const promptFindings = extractXmlJsonTag(firstUserText, 'capella_findings_json') ?? [];
      const expected = promptFindings.filter((f) => f.status === 'VALID' || f.status === 'PROVISIONALLY_VALID');
      const calls = expected.map((finding) => {
        const fx = fixtureBank.capellaById.confirm.get(finding.id);
        return {
          name: 'record_static_confirmation',
          args: conformToSchema(
            confirmSchema,
            {
              finding_id: finding.id,
              repro_status: fx?.repro_status === 'not_attempted' ? 'not_attempted' : 'statically_confirmed',
              repro_hints: fx?.repro_hints || `Static sink confirmation for ${finding.id}.`,
            },
            'record_static_confirmation',
          ),
        };
      });
      if (calls.length > 0) return { type: 'tool_calls', toolCalls: calls };
    }
    return { type: 'text', text: 'Static confirmations recorded.' };
  }

  // 11. Capella SAST calibrate
  if (toolSchemas.has('record_calibration')) {
    if (toolMessages.length === 0) {
      const promptFindings = extractXmlJsonTag(firstUserText, 'capella_findings_json') ?? [];
      const expected = promptFindings.filter(
        (f) =>
          (f.status === 'VALID' || f.status === 'PROVISIONALLY_VALID') &&
          f.production_viability !== 'NON_VIABLE',
      );
      const calls = expected.map((finding) => {
        const fx = fixtureBank.capellaById.calibrate.get(finding.id);
        const schema = toolSchemas.get('record_calibration');
        const checklistProps = schema?.properties?.calibration_checklist?.properties ?? {};
        const calChecklist = {};
        for (const ruleKey of Object.keys(checklistProps)) {
          const item = fx?.calibration_checklist?.[ruleKey];
          const outcome = item?.outcome === 'APPLIES' || item?.outcome === 'DOES_NOT_APPLY' ? item.outcome : 'DOES_NOT_APPLY';
          calChecklist[ruleKey] = outcome === 'APPLIES' ? { outcome, reason: item?.reason || 'Applies per fixture.' } : { outcome };
        }
        return {
          name: 'record_calibration',
          args: {
            finding_id: finding.id,
            impact_score: typeof fx?.impact_score === 'number' ? Math.min(5, Math.max(1, fx.impact_score)) : 4,
            likelihood_score: typeof fx?.likelihood_score === 'number' ? Math.min(5, Math.max(1, fx.likelihood_score)) : 3,
            mantis_risk_score: typeof fx?.mantis_risk_score === 'number' ? Math.min(10, Math.max(0.1, fx.mantis_risk_score)) : 6.5,
            priority: fx?.priority || finding.severity || 'medium',
            sanity_triage_applied: fx?.sanity_triage_applied ?? '',
            calibration_checklist: calChecklist,
          },
        };
      });
      if (calls.length > 0) return { type: 'tool_calls', toolCalls: calls };
    }
    return { type: 'text', text: 'Calibrations recorded.' };
  }

  // 12. Exploit agents (single & sharded, all 6 classes)
  if (toolSchemas.has('add_exploit')) {
    if (!calledToolSet.has('bash')) {
      // Exercise the real bubblewrap persistent enclave shell + writable /tmp cleanly.
      return {
        type: 'tool_calls',
        toolCalls: [{ name: 'bash', args: { command: 'test -w /tmp && echo enclave-ok', timeout: 120 } }],
      };
    }
    if (!calledToolSet.has('add_exploit')) {
      const assignedIds = parseExploitAssignedIds(toolSchemas, firstUserText);
      const cls = inferExploitClass(firstUserText, assignedIds);
      const schema = toolSchemas.get('add_exploit');
      const calls = assignedIds.map((id, idx) => ({
        name: 'add_exploit',
        args: buildExploitEntryForId(cls, id, idx, fixtureBank, schema),
      }));
      if (calls.length > 0) return { type: 'tool_calls', toolCalls: calls };
    }
    return { type: 'text', text: 'Exploitation verification complete.' };
  }

  // 13. Report agent (read comprehensive report -> set-report-meta -> add_finding)
  if (toolSchemas.has('add_finding')) {
    if (!calledToolSet.has('read') && toolSchemas.has('read')) {
      const readProps = toolSchemas.get('read')?.properties ?? {};
      const pathKey = Object.hasOwn(readProps, 'path') ? 'path' : Object.hasOwn(readProps, 'file_path') ? 'file_path' : 'path';
      const args = { [pathKey]: '.shannon/deliverables/comprehensive_security_assessment_report.input.md' };
      if (Object.hasOwn(readProps, 'limit')) args.limit = 10000;
      return {
        type: 'tool_calls',
        toolCalls: [{ name: 'read', args }],
      };
    }
    if (!calledToolSet.has('bash')) {
      const targetMatch = /Target URL:\s*([^\n]+)/.exec(firstUserText);
      const dateMatch = /assessment_date[^\d]*(\d{4}-\d{2}-\d{2})/.exec(firstUserText);
      const scopeMatch = /Vulnerability classes tested:\s*([^\n]+)/.exec(firstUserText);
      const target = (targetMatch?.[1] ?? 'http://host.docker.internal:4800').trim();
      const assessmentDate = dateMatch?.[1] ?? new Date().toISOString().slice(0, 10);
      const scope = (scopeMatch?.[1] ?? 'injection, xss, auth, ssrf, authz').trim();
      const summary =
        fixtureBank.report?.report_meta?.executive_summary ||
        `Security assessment of ${target} completed on ${assessmentDate}.`;
      const cmd = `set-report-meta --target ${JSON.stringify(target)} --assessment-date ${JSON.stringify(assessmentDate)} --scope ${JSON.stringify(scope)} --executive-summary ${JSON.stringify(summary)}`;
      return { type: 'tool_calls', toolCalls: [{ name: 'bash', args: { command: cmd, timeout: 120 } }] };
    }
    if (!calledToolSet.has('add_finding')) {
      const schema = toolSchemas.get('add_finding');
      const readResultText = toolMessages
        .filter((m) => toolCallNamesById.get(m.tool_call_id) === 'read' || m.name === 'read')
        .map(textContentOf)
        .join('\n');
      let discoveredIds = extractExploitedIdsFromReportMarkdown(readResultText);
      if (discoveredIds.length === 0) {
        discoveredIds = extractExploitedIdsFromReportMarkdown(toolMessages.map(textContentOf).join('\n'));
      }
      const fixtureFindings = fixtureBank.report?.findings ?? [];
      const calls = [];
      if (discoveredIds.length > 0) {
        const keptIds = selectKeptReportFindingIds(discoveredIds);
        for (const findingId of keptIds) {
          const prefix = findingId.split('-')[0];
          const category = REPORT_CATEGORY_BY_PREFIX[prefix] ?? 'Injection';
          const template =
            fixtureFindings.find((f) => f.finding_id === findingId) ??
            fixtureFindings.find((f) => f.category === category) ??
            fixtureFindings[0] ??
            {};
          calls.push({
            name: 'add_finding',
            args: conformToSchema(schema, { ...template, finding_id: findingId, category }, 'finding'),
          });
        }
      } else {
        for (const f of fixtureFindings.slice(0, 8)) {
          calls.push({
            name: 'add_finding',
            args: conformToSchema(schema, f, 'finding'),
          });
        }
      }
      if (calls.length > 0) return { type: 'tool_calls', toolCalls: calls };
    }
    return { type: 'text', text: 'Report assembly complete.' };
  }

  // 14. Structured submit_result calls (Capella docs/triage + Reconciliation enrich/form)
  if (toolSchemas.has('submit_result')) {
    const schema = toolSchemas.get('submit_result');
    const props = schema?.properties ?? {};

    // Capella architecture
    if (Object.hasOwn(props, 'architecture') && Object.hasOwn(props, 'entities')) {
      const kb = fixtureBank.capella.architecture?.knowledgeBase ?? {};
      return { type: 'tool_calls', toolCalls: [{ name: 'submit_result', args: conformToSchema(schema, kb, 'architecture') }] };
    }
    // Capella threat-model
    if (Object.hasOwn(props, 'threatModel') && Object.hasOwn(props, 'intent')) {
      const tm = fixtureBank.capella.threatModel ?? { threatModel: '# THREAT_MODEL.md\n\nIntent: PRODUCTION\n', intent: 'PRODUCTION' };
      return { type: 'tool_calls', toolCalls: [{ name: 'submit_result', args: conformToSchema(schema, tm, 'threatModel') }] };
    }
    // Capella plan
    if (Object.hasOwn(props, 'investigations')) {
      const plan = fixtureBank.capella.plan ?? { investigations: [] };
      const picked = { investigations: (plan.investigations ?? []).slice(0, 4) };
      return { type: 'tool_calls', toolCalls: [{ name: 'submit_result', args: conformToSchema(schema, picked, 'plan') }] };
    }
    // Capella triage
    if (Object.hasOwn(props, 'classifications')) {
      const assignedMatch = /Assigned files:\s*\n([\s\S]+)$/.exec(firstUserText);
      const files = assignedMatch
        ? assignedMatch[1]
            .split(/\r?\n/)
            .map((l) => l.replace(/^- /, '').trim())
            .filter(Boolean)
        : [];
      const researchFiles = new Set(
        (fixtureBank.capella.research?.findings ?? []).map((f) => String(f?.code_paths?.[0] ?? '').split(':')[0]),
      );
      const classifications = files.map((file, idx) => ({
        file,
        potentially_flawed: researchFiles.has(file) || idx === 0,
        reason: researchFiles.has(file) ? 'Contains baseline fixture finding.' : 'Triage clean.',
      }));
      return { type: 'tool_calls', toolCalls: [{ name: 'submit_result', args: { classifications } }] };
    }
    // Reconciliation SAST enrichment
    if (Object.hasOwn(props, 'vulnerabilities')) {
      let inputArray = [];
      const jsonIdx = firstUserText.lastIndexOf('[');
      if (jsonIdx !== -1) {
        try {
          const parsed = JSON.parse(firstUserText.slice(jsonIdx));
          if (Array.isArray(parsed)) inputArray = parsed;
        } catch {
          inputArray = [];
        }
      }
      const itemSchema = props.vulnerabilities?.items;
      const itemProps = itemSchema?.properties ?? {};
      const vulns = inputArray.map((item, idx) => {
        const out = {};
        for (const [field, fieldSchema] of Object.entries(itemProps)) {
          if (field === '_sastId') out._sastId = typeof item?._sastId === 'number' ? item._sastId : idx;
          else if (field === 'ID') out.ID = `SAST-${String(idx + 1).padStart(2, '0')}`;
          else if (field === 'externally_exploitable') out.externally_exploitable = true;
          else if (field === 'confidence') out.confidence = 'high';
          else if (field === 'vulnerability_type') out.vulnerability_type = item?.ruleId || item?.title || 'SAST finding';
          else if (field === 'notes') out.notes = item?.message || 'Enriched from SAST fixture.';
          else if (fieldSchema?.type === 'string') out[field] = `mock-${field}`;
        }
        return out;
      });
      return { type: 'tool_calls', toolCalls: [{ name: 'submit_result', args: { vulnerabilities: vulns } }] };
    }
    // Reconciliation task-formation
    if (Object.hasOwn(props, 'groups')) {
      return { type: 'tool_calls', toolCalls: [{ name: 'submit_result', args: { groups: [] } }] };
    }
    // Generic fallback for any other submit_result schema
    return { type: 'tool_calls', toolCalls: [{ name: 'submit_result', args: conformToSchema(schema, {}, 'submit_result') }] };
  }

  return { type: 'text', text: 'OK' };
}

let nextToolCallSeq = 1;

function makeCompletionId() {
  return `chatcmpl-mock-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`;
}

function makeToolCallId() {
  return `call_mock_${nextToolCallSeq++}`;
}

function sendJsonCompletion(res, modelId, decision) {
  const id = makeCompletionId();
  const created = Math.floor(Date.now() / 1000);
  const message =
    decision.type === 'tool_calls'
      ? {
          role: 'assistant',
          content: null,
          tool_calls: decision.toolCalls.map((tc) => ({
            id: makeToolCallId(),
            type: 'function',
            function: { name: tc.name, arguments: JSON.stringify(tc.args) },
          })),
        }
      : { role: 'assistant', content: decision.text };
  const payload = {
    id,
    object: 'chat.completion',
    created,
    model: modelId,
    choices: [
      {
        index: 0,
        message,
        finish_reason: decision.type === 'tool_calls' ? 'tool_calls' : 'stop',
      },
    ],
    usage: { prompt_tokens: 100, completion_tokens: 50, total_tokens: 150 },
  };
  res.writeHead(200, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(payload));
}

function sendSseCompletion(res, modelId, decision) {
  const id = makeCompletionId();
  const created = Math.floor(Date.now() / 1000);
  res.writeHead(200, {
    'Content-Type': 'text/event-stream; charset=utf-8',
    'Cache-Control': 'no-cache',
    Connection: 'keep-alive',
  });

  const emitChunk = (chunk) => {
    res.write(`data: ${JSON.stringify({ id, object: 'chat.completion.chunk', created, model: modelId, ...chunk })}\n\n`);
  };

  if (decision.type === 'tool_calls') {
    emitChunk({
      choices: [{ index: 0, delta: { role: 'assistant', content: null }, finish_reason: null }],
    });
    decision.toolCalls.forEach((tc, index) => {
      emitChunk({
        choices: [
          {
            index: 0,
            delta: {
              tool_calls: [
                {
                  index,
                  id: makeToolCallId(),
                  type: 'function',
                  function: { name: tc.name, arguments: JSON.stringify(tc.args) },
                },
              ],
            },
            finish_reason: null,
          },
        ],
      });
    });
    emitChunk({
      choices: [{ index: 0, delta: {}, finish_reason: 'tool_calls' }],
      usage: { prompt_tokens: 100, completion_tokens: 50, total_tokens: 150 },
    });
  } else {
    emitChunk({
      choices: [{ index: 0, delta: { role: 'assistant', content: decision.text }, finish_reason: null }],
    });
    emitChunk({
      choices: [{ index: 0, delta: {}, finish_reason: 'stop' }],
      usage: { prompt_tokens: 100, completion_tokens: 20, total_tokens: 120 },
    });
  }
  res.write('data: [DONE]\n\n');
  res.end();
}

export function createMockRequestHandler(options) {
  const fixtureBank = loadFixtureBank(options.fixtureDir);
  const exploitDelayMs = Number.isFinite(options.exploitDelayMs) && options.exploitDelayMs > 0 ? options.exploitDelayMs : 0;
  const reportDelayMs = Number.isFinite(options.reportDelayMs) && options.reportDelayMs > 0 ? options.reportDelayMs : 0;
  let requestCount = 0;

  const handler = async (req, res) => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    if (req.method === 'GET' && url.pathname === '/health') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, requests: requestCount, preReconCommit: fixtureBank.preReconCommit }));
      return;
    }
    if (req.method === 'GET' && url.pathname === '/v1/models') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ object: 'list', data: [{ id: 'mock-model', object: 'model', owned_by: 'mock' }] }));
      return;
    }
    if (req.method === 'POST' && url.pathname === '/v1/chat/completions') {
      requestCount += 1;
      const chunks = [];
      for await (const c of req) chunks.push(typeof c === 'string' ? Buffer.from(c) : c);
      const rawBody = Buffer.concat(chunks).toString('utf8');
      let body = {};
      try {
        body = JSON.parse(rawBody);
      } catch {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: { message: 'Invalid JSON request body' } }));
        return;
      }
      const decision = decideMockResponse(body, fixtureBank);
      const hasExploitTool = Array.isArray(body.tools) && body.tools.some((t) => t?.function?.name === 'add_exploit');
      const isExploitTurn1Bash =
        hasExploitTool && decision.type === 'tool_calls' && decision.toolCalls.some((tc) => tc.name === 'bash');
      const hasFindingTool = Array.isArray(body.tools) && body.tools.some((t) => t?.function?.name === 'add_finding');
      const isReportTurn1Read =
        hasFindingTool && decision.type === 'tool_calls' && decision.toolCalls.some((tc) => tc.name === 'read');
      if (exploitDelayMs > 0 && isExploitTurn1Bash) {
        await new Promise((resolve) => setTimeout(resolve, exploitDelayMs));
      } else if (reportDelayMs > 0 && isReportTurn1Read) {
        await new Promise((resolve) => setTimeout(resolve, reportDelayMs));
      }
      const modelId = typeof body.model === 'string' && body.model.length > 0 ? body.model : 'mock-model';
      if (options.logFile) {
        const tools = Array.isArray(body.tools) ? body.tools.map((t) => t?.function?.name).filter(Boolean) : [];
        const toolResults = (Array.isArray(body.messages) ? body.messages : [])
          .filter((m) => m.role === 'tool')
          .map((m) => (typeof m.content === 'string' ? m.content.slice(0, 300) : JSON.stringify(m.content).slice(0, 300)));
        const logEntry = {
          ts: new Date().toISOString(),
          requestCount,
          model: modelId,
          stream: Boolean(body.stream),
          tools: tools.slice(0, 10),
          decisionType: decision.type,
          called: decision.type === 'tool_calls' ? decision.toolCalls.map((c) => c.name) : undefined,
          ...(toolResults.length > 0 && { lastToolResult: toolResults[toolResults.length - 1] }),
        };
        appendFileSync(options.logFile, `${JSON.stringify(logEntry)}\n`);
      }
      if (body.stream) {
        sendSseCompletion(res, modelId, decision);
      } else {
        sendJsonCompletion(res, modelId, decision);
      }
      return;
    }
    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: { message: `Unhandled route: ${req.method} ${url.pathname}` } }));
  };

  return {
    handler,
    fixtureBank,
    getRequestCount: () => requestCount,
  };
}

export function createMockLlmServer(options) {
  const { handler, fixtureBank, getRequestCount } = createMockRequestHandler(options);
  const server = http.createServer(handler);
  return {
    server,
    handler,
    fixtureBank,
    getRequestCount,
  };
}

function parseCliArgs(argv) {
  const args = {
    fixtureDir: path.resolve(process.cwd(), 'workspaces/photoview-run2-conc8/.shannon'),
    port: Number(process.env.MOCK_LLM_PORT || 13425),
    host: process.env.MOCK_LLM_HOST || '0.0.0.0',
    logFile: process.env.MOCK_LLM_LOG_FILE || undefined,
    exploitDelayMs: Number(process.env.MOCK_LLM_EXPLOIT_DELAY_MS || 0),
    reportDelayMs: Number(process.env.MOCK_LLM_REPORT_DELAY_MS || 0),
  };
  for (let i = 2; i < argv.length; i += 1) {
    if (argv[i] === '--fixture-dir' && argv[i + 1]) args.fixtureDir = path.resolve(argv[++i]);
    else if (argv[i] === '--port' && argv[i + 1]) args.port = Number(argv[++i]);
    else if (argv[i] === '--host' && argv[i + 1]) args.host = argv[++i];
    else if (argv[i] === '--log-file' && argv[i + 1]) args.logFile = path.resolve(argv[++i]);
    else if (argv[i] === '--exploit-delay-ms' && argv[i + 1]) args.exploitDelayMs = Number(argv[++i]);
    else if (argv[i] === '--report-delay-ms' && argv[i + 1]) args.reportDelayMs = Number(argv[++i]);
  }
  return args;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const opts = parseCliArgs(process.argv);
  const { server, fixtureBank } = createMockLlmServer(opts);
  server.listen(opts.port, opts.host, () => {
    const addr = server.address();
    const actualPort = typeof addr === 'object' && addr !== null ? addr.port : opts.port;
    console.log(
      JSON.stringify({
        status: 'listening',
        host: opts.host,
        port: actualPort,
        fixtureDir: fixtureBank.fixtureDir,
        preReconCommit: fixtureBank.preReconCommit,
        exploitDelayMs: opts.exploitDelayMs,
        reportDelayMs: opts.reportDelayMs,
      }),
    );
  });
}
