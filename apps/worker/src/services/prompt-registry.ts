// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * Unified LLM PromptRegistry combining:
 *   1. Pi markdown/text prompts (`apps/worker/prompts/*.txt`)
 *   2. Shared `@include(...)` fragments (`apps/worker/prompts/shared/**`)
 *   3. Pre-recon & recon parallel task overlays (`PRE_RECON_TASK_SPECS` / `RECON_TASK_SPECS`)
 *   4. Capella SAST Handlebars stages + partials + extracted `.system.txt` prompts
 *   5. Cyber-access preflight verification probe (`cyber-access-verification.ts`)
 *
 * All prompt bodies support global hot-editing via `SHANNON_PROMPT_OVERRIDES_DIR`, while every
 * auto-injected tool list, parameter JSON Schema, host directive, and sandbox policy stays strictly
 * read-only metadata derived from code.
 */

import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import type {
  PromptCatalogSummary,
  PromptDetail,
  PromptEngine,
  PromptLayer,
  PromptOverrideRecord,
  PromptPreviewResult,
  ReadOnlyGuardrailSpec,
  ReadOnlyToolDescriptor,
} from '@shannon/contracts';
import Handlebars from 'handlebars';
import {
  CAPELLA_PROMPT_CONTEXT_KEYS,
  CALIBRATE_TOOLS,
  CONFIRM_TOOLS,
  CRITIC_TOOLS,
  DEDUPE_TOOLS,
  PLAN_TOOLS,
  RESEARCH_TOOLS,
  REVIEW_TOOLS,
  THREAT_MODEL_TOOLS,
  TRIAGE_TOOLS,
  ARCHITECTURE_TOOLS,
  type CapellaToolContext,
} from '../ai/sast/capella/prompt-context.js';
import {
  type CapellaPromptId,
  type CapellaSystemPromptId,
  DEFAULT_CAPELLA_SYSTEM_PROMPTS,
} from '../ai/sast/capella/prompt-loader.js';
import { PROMPTS_DIR } from '../paths.js';
import { PROBE_SYSTEM_PROMPT, PROBE_USER_CONTENT } from './cyber-access-verification.js';
import {
  deletePromptOverride,
  listPromptOverrides,
  readPromptOverrideSync,
  resolvePromptOverridesDir,
  sha256Text,
  writePromptOverride,
} from './prompt-overrides.js';
import {
  PRE_RECON_TASK_SPECS,
  type ParallelTaskSpec,
  RECON_TASK_SPECS,
  stripConflictingPromptSections,
} from './recon-parallel-tasks.js';

export interface PromptRegistryOptions {
  readonly promptDir?: string;
  readonly overrideDir?: string;
}

export interface SavePromptOverrideInput {
  readonly system_prompt?: string;
  readonly user_template?: string;
}

export interface PreviewPromptOptions extends PromptRegistryOptions {
  readonly draft_system_prompt?: string;
  readonly draft_user_template?: string;
  readonly sample_vars?: Readonly<Record<string, string>>;
}

interface InternalPromptEntry {
  readonly id: string;
  readonly layer: PromptLayer;
  readonly engine: PromptEngine;
  readonly title: string;
  readonly description: string;
  readonly sourcePath: string;
  readonly supportsSystemPrompt: boolean;
  readonly supportsUserTemplate: boolean;
  readonly cacheInvalidationNote: string;
  readonly templateVariables: readonly string[];
  readonly guardrails: ReadOnlyGuardrailSpec;
  readonly tools: readonly ReadOnlyToolDescriptor[];
  readonly getDefaultSystemPrompt: (promptDir: string) => string;
  readonly getDefaultUserTemplate: (promptDir: string) => string;
  readonly capellaStageId?: CapellaPromptId;
  readonly capellaSystemId?: CapellaSystemPromptId;
  readonly piFileRelPath?: string;
  readonly taskSpec?: { readonly basePromptId: string; readonly spec: ParallelTaskSpec };
  readonly sharedDependents?: readonly string[];
}

// ---- Read-Only Tool Catalog Builders ----

const TOOL_REPO_READ: ReadOnlyToolDescriptor = {
  name: 'read / grep / find / ls',
  category: 'repo',
  summary: 'Read-only repository source inspection tools inside the scoped target directory.',
  json_schema: {
    type: 'object',
    properties: {
      path: { type: 'string', description: 'Repository-relative path' },
      pattern: { type: 'string', description: 'Ripgrep / glob filter' },
    },
  },
};

const TOOL_BASH_STANDARD: ReadOnlyToolDescriptor = {
  name: 'bash',
  category: 'shell',
  summary: 'Bounded shell command execution inside the agent execution boundary.',
  json_schema: {
    type: 'object',
    required: ['command'],
    properties: {
      command: { type: 'string' },
      timeout: { type: 'number', description: 'Seconds before timeout enforcement' },
    },
  },
};

const TOOL_TASK_READONLY: ReadOnlyToolDescriptor = {
  name: 'task (read-only child)',
  category: 'subagent',
  summary: 'Spawn an isolated read-only sub-agent (edit & write stripped).',
  json_schema: {
    type: 'object',
    required: ['description', 'prompt'],
    properties: {
      description: { type: 'string' },
      prompt: { type: 'string' },
    },
  },
};

const TOOL_TASK_STANDARD: ReadOnlyToolDescriptor = {
  name: 'task',
  category: 'subagent',
  summary: 'Spawn a sub-agent inheriting the parent session boundary and tool overrides.',
  json_schema: {
    type: 'object',
    required: ['description', 'prompt'],
    properties: {
      description: { type: 'string' },
      prompt: { type: 'string' },
    },
  },
};

const CAPELLA_STAGE_TOOLS: Readonly<Record<string, { readonly name: string; readonly summary: string; readonly required: readonly string[] }>> = {
  'sast.capella.architecture': {
    name: 'structured_output (ARCHITECTURE_SCHEMA)',
    summary: 'Return security-relevant architecture KB (`architecture`, `index`, `entities`, `vulnerabilities`, `dependencies`).',
    required: ['architecture', 'index', 'entities', 'vulnerabilities', 'dependencies'],
  },
  'sast.capella.threat_model': {
    name: 'structured_output (THREAT_MODEL_SCHEMA)',
    summary: 'Return synthesized Markdown threat model and deployment intent classification.',
    required: ['intent', 'threatModel'],
  },
  'sast.capella.plan': {
    name: 'structured_output (PLAN_SCHEMA)',
    summary: 'Return adaptive security audit roadmap (`investigations`).',
    required: ['investigations'],
  },
  'sast.capella.triage': {
    name: 'structured_output (TRIAGE_SCHEMA)',
    summary: 'Return high-recall per-file classification (`potentially_flawed` + rationale).',
    required: ['classifications'],
  },
  'sast.capella.research': {
    name: 'report_finding',
    summary: 'Record one candidate finding grounded in inspected source lines and one bare CWE.',
    required: ['title', 'description', 'code_paths', 'impact', 'severity', 'cwe'],
  },
  'sast.capella.dedupe': {
    name: 'record_duplicates',
    summary: 'Group duplicate candidate finding IDs while keeping distinct line/flow findings separate.',
    required: ['groups'],
  },
  'sast.capella.review': {
    name: 'record_review_verdict',
    summary: 'Assign `VALID | PROVISIONALLY_VALID | NEEDS_RESEARCH | FALSE_POSITIVE` with verification evidence.',
    required: ['finding_id', 'status', 'reasoning'],
  },
  'sast.capella.critic': {
    name: 'record_viability',
    summary: 'Assess production exploitability viability (`VIABLE | CONDITIONAL_VIABLE | NON_VIABLE`).',
    required: ['finding_id', 'production_viability', 'critic_reasoning'],
  },
  'sast.capella.confirm': {
    name: 'record_static_confirmation',
    summary: 'Confirm reached-sink source evidence (`repro_status`) without live execution.',
    required: ['finding_id', 'repro_status', 'reasoning'],
  },
  'sast.capella.calibrate': {
    name: 'record_calibration',
    summary: 'Score report-only impact/likelihood/priority with calibration checklist rules.',
    required: ['finding_id', 'impact_score', 'likelihood_score', 'mantis_risk_score', 'priority', 'calibration_checklist'],
  },
};

const RECON_COLLECTOR_SCHEMAS: Readonly<Record<string, { readonly summary: string; readonly required: readonly string[] }>> = {
  set_executive_summary: { summary: 'Record high-level executive summary section.', required: ['text'] },
  set_application_intelligence: {
    summary: 'Record structured architecture, data security, attack surface, and infrastructure sections.',
    required: ['architecture', 'data_security', 'attack_surface', 'infrastructure'],
  },
  set_auth_deep_dive: { summary: 'Record authentication, session, and authz model.', required: ['authentication_mechanisms', 'session_management', 'authz_model', 'multi_tenancy'] },
  set_codebase_indexing: { summary: 'Record repository layout and file indexing narrative.', required: ['text'] },
  set_critical_file_paths: {
    summary: 'Record categorized critical security file paths.',
    required: ['configuration', 'authentication_and_authorization', 'api_and_routing', 'data_models_and_db'],
  },
  set_xss_sinks: { summary: 'Record XSS sinks by render context (`html_body`, `html_attribute`, `javascript`, etc.).', required: ['applicable'] },
  set_ssrf_sinks: { summary: 'Record outbound request / SSRF sinks (`http_clients`, `url_openers`, etc.).', required: ['applicable'] },
  set_authentication: { summary: 'Record live/static session flow, role assignment, and privilege storage.', required: ['session_flow', 'role_assignment', 'privilege_storage'] },
  add_endpoints: { summary: 'Register discovered endpoints with deterministic `(method, path)` metadata merge.', required: ['endpoints'] },
  set_input_vectors: { summary: 'Catalog URL, body, header, and cookie input vectors.', required: ['url_parameters', 'post_body_fields', 'http_headers', 'cookie_values'] },
  set_technology_stack: { summary: 'Record frontend, backend, and infrastructure tech stack.', required: ['frontend', 'backend', 'infrastructure'] },
  set_network_map: { summary: 'Record trust-zone entities, flows, and security guards.', required: ['entities', 'flows', 'guards'] },
  set_role_architecture: { summary: 'Record role hierarchy and privilege lattice.', required: ['roles', 'privilege_lattice'] },
  set_authz_candidates: { summary: 'Record horizontal, vertical, and context-dependent authorization candidates.', required: ['horizontal', 'vertical', 'context'] },
  set_injection_sources: { summary: 'Record canonicalized SQL/CMD/LFI/Path/SSTI/Deser sink sources.', required: ['applicable'] },
};

function readBuiltInFile(filePath: string): string {
  try {
    return readFileSync(filePath, 'utf8');
  } catch {
    return '';
  }
}

function collectSharedRelPaths(promptDir: string): string[] {
  const results: string[] = [];
  const walk = (absDir: string, prefix: string): void => {
    if (!existsSync(absDir)) return;
    for (const entry of readdirSync(absDir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      const nextPrefix = `${prefix}/${entry.name}`;
      if (entry.isDirectory()) {
        walk(path.join(absDir, entry.name), nextPrefix);
      } else if (entry.isFile() && entry.name.endsWith('.txt')) {
        results.push(nextPrefix.replace(/\.txt$/, ''));
      }
    }
  };
  walk(path.join(promptDir, 'shared'), 'shared');

  const partialsDir = path.join(promptDir, 'partials');
  if (existsSync(partialsDir)) {
    for (const entry of readdirSync(partialsDir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      if (entry.isFile() && /^capella-[A-Za-z0-9._-]+\.hbs$/.test(entry.name)) {
        results.push(`partials/${entry.name.replace(/\.hbs$/, '')}`);
      }
    }
  }
  return results;
}

function extractVariables(text: string): string[] {
  const found = new Set<string>();
  for (const m of text.matchAll(/@include\(([^)]+)\)/g)) {
    if (m[0]) found.add(m[0]);
  }
  for (const m of text.matchAll(/\{\{\{?[^}]+\}\}\}?/g)) {
    if (m[0]) found.add(m[0]);
  }
  return [...found].sort();
}

function buildCapellaStageTools(stageId: CapellaPromptId): readonly ReadOnlyToolDescriptor[] {
  const spec = CAPELLA_STAGE_TOOLS[stageId];
  const isStructured = stageId === 'sast.capella.architecture' || stageId === 'sast.capella.threat_model' || stageId === 'sast.capella.plan' || stageId === 'sast.capella.triage';
  const resultTool: ReadOnlyToolDescriptor | undefined = spec
    ? {
        name: spec.name,
        category: isStructured ? 'structured-output' : 'collector',
        summary: spec.summary,
        json_schema: {
          type: 'object',
          required: [...spec.required],
        },
      }
    : undefined;
  return [TOOL_REPO_READ, ...(resultTool ? [resultTool] : [])];
}

function buildParallelTaskTools(spec: ParallelTaskSpec): readonly ReadOnlyToolDescriptor[] {
  const out: ReadOnlyToolDescriptor[] = [TOOL_REPO_READ];
  if (spec.readOnlyBuiltinTools) {
    out.push(TOOL_TASK_READONLY);
  } else {
    out.push(TOOL_TASK_STANDARD);
  }
  out.push({
    name: 'bash',
    category: spec.allowBrowserSkill ? 'browser' : 'shell',
    summary: spec.allowBrowserSkill
      ? 'Playwright-enabled bwrap enclave bash execution (exclusive recon browser owner).'
      : spec.allowSchemasWrite
        ? 'Bwrap enclave bash execution with write access restricted to `.shannon/deliverables/schemas/`.'
        : 'Read-only bwrap enclave bash execution (`PLAYWRIGHT_*` stripped).',
    json_schema: TOOL_BASH_STANDARD.json_schema,
  });
  for (const toolName of spec.toolNames) {
    const info = RECON_COLLECTOR_SCHEMAS[toolName];
    out.push({
      name: toolName,
      category: 'collector',
      summary: info?.summary ?? 'Structured recon collector submission tool.',
      json_schema: {
        type: 'object',
        ...(info ? { required: [...info.required] } : {}),
      },
    });
  }
  return out;
}

const VULN_CLASSES = ['injection', 'xss', 'auth', 'authz', 'ssrf'] as const;
const RECONCILIATION_CLASSES = ['injection', 'xss', 'auth', 'authz', 'ssrf', 'miscellaneous'] as const;

function buildCatalogEntries(promptDir: string): InternalPromptEntry[] {
  const entries: InternalPromptEntry[] = [];

  const piTxtEntry = (cfg: {
    id: string;
    layer: PromptLayer;
    title: string;
    description: string;
    relPath: string;
    cacheNote: string;
    guardrails: ReadOnlyGuardrailSpec;
    tools: readonly ReadOnlyToolDescriptor[];
    defaultSystemPrompt?: string;
  }): InternalPromptEntry => ({
    id: cfg.id,
    layer: cfg.layer,
    engine: 'pi-txt',
    title: cfg.title,
    description: cfg.description,
    sourcePath: `apps/worker/prompts/${cfg.relPath}`,
    supportsSystemPrompt: true,
    supportsUserTemplate: true,
    cacheInvalidationNote: cfg.cacheNote,
    templateVariables: extractVariables(readBuiltInFile(path.join(promptDir, cfg.relPath))),
    guardrails: cfg.guardrails,
    tools: cfg.tools,
    piFileRelPath: cfg.relPath,
    getDefaultSystemPrompt: () => cfg.defaultSystemPrompt ?? '',
    getDefaultUserTemplate: (dir) => readBuiltInFile(path.join(dir, cfg.relPath)),
  });

  // L0 entries
  entries.push(
    piTxtEntry({
      id: 'validate-authentication',
      layer: 'L0',
      title: 'L0 Auth Validation',
      description: 'Validates configured authentication credentials and persists `.shannon/auth-stage/.../auth-state.json`.',
      relPath: 'validate-authentication.txt',
      cacheNote: 'Takes effect on next scan or L0 re-run.',
      guardrails: {
        write_scope: 'Staged `.shannon/auth-stage/<wf>/attempt-<n>/auth-state.json` only (repo read-only).',
        playwright_policy: 'Enabled (with isolated per-attempt session).',
        child_tools_policy: 'Standard bounded child delegation (`task`).',
        host_directives: ['You MUST call submit_auth_result exactly once as your final action.'],
      },
      tools: [
        TOOL_REPO_READ,
        TOOL_BASH_STANDARD,
        {
          name: 'submit_auth_result',
          category: 'collector',
          summary: 'Submit authentication validation verdict (`login_success`, optional auth notes).',
          json_schema: { type: 'object', required: ['login_success'], properties: { login_success: { type: 'boolean' } } },
        },
      ],
    }),
  );

  entries.push(
    piTxtEntry({
      id: 'pre-recon-code',
      layer: 'L0',
      title: 'Pre-Recon Base Template',
      description: 'Base whitebox pre-recon prompt shared across the 5 parallel `pre-recon:*` tasks.',
      relPath: 'pre-recon-code.txt',
      cacheNote: 'Changes apply to all 5 `pre-recon:*` tasks on next L0 execution.',
      guardrails: {
        write_scope: 'Host renders `pre_recon_deliverable.md` deterministically; model writes only via collector tools.',
        playwright_policy: 'Disabled across all pre-recon tasks (`allowBrowserSkill=false`).',
        child_tools_policy: 'Read-only on analysis tasks; schema copy allowed only for `pre-recon:codebase-index`.',
        host_directives: ['stripConflictingPromptSections() automatically removes monolithic single-session XML sections during parallel fan-out.'],
      },
      tools: [
        TOOL_REPO_READ,
        TOOL_TASK_READONLY,
        {
          name: 'set_* (7 pre-recon collectors)',
          category: 'collector',
          summary: 'Scoped collector tools distributed individually to the 5 parallel sub-tasks.',
          json_schema: { type: 'object' },
        },
      ],
    }),
  );

  for (const spec of PRE_RECON_TASK_SPECS) {
    entries.push({
      id: spec.id,
      layer: 'L0',
      engine: 'task-overlay',
      title: `Pre-Recon Task: ${spec.id.replace('pre-recon:', '')}`,
      description: `Parallel L0 pre-recon sub-task overlay owning [${spec.toolNames.join(', ')}].`,
      sourcePath: 'apps/worker/src/services/recon-parallel-tasks.ts',
      supportsSystemPrompt: true,
      supportsUserTemplate: true,
      cacheInvalidationNote: 'Overrides the sub-task charter prepended to stripped `pre-recon-code.txt`.',
      templateVariables: ['(prepended above stripped pre-recon-code base template)'],
      guardrails: {
        write_scope: spec.allowSchemasWrite
          ? 'Permitted to copy schema artifacts into `.shannon/deliverables/schemas/` only.'
          : 'Strictly read-only (`edit` / `write` removed from built-in and `task` child tools).',
        playwright_policy: 'Disabled (`PLAYWRIGHT_*` env omitted).',
        child_tools_policy: spec.readOnlyBuiltinTools ? 'Read-only `task` tool.' : 'Standard enclave tools scoped to `schemas/`.',
        host_directives: [
          `Owns ONLY: ${spec.toolNames.join(', ')}`,
          'Shared parent boundary is wrapped read-only (`nonDisposingBoundaryView`) unless factory allocates per-task boundary.',
        ],
      },
      tools: buildParallelTaskTools(spec),
      taskSpec: { basePromptId: 'pre-recon-code', spec },
      getDefaultSystemPrompt: () => '',
      getDefaultUserTemplate: () => spec.focusInstruction,
    });
  }

  entries.push(
    piTxtEntry({
      id: 'recon',
      layer: 'L0',
      title: 'Recon Base Template',
      description: 'Base attack-surface reconnaissance template shared across the 6 parallel `recon:*` tasks.',
      relPath: 'recon.txt',
      cacheNote: 'Changes apply to all 6 `recon:*` tasks on next L0 execution.',
      guardrails: {
        write_scope: 'Host merges all sub-task outputs deterministically into `recon_deliverable.md`.',
        playwright_policy: 'Exclusive to `recon:live-browser-routes`; stripped from the 5 static tasks.',
        child_tools_policy: 'Read-only on the 5 static tasks; `add_endpoints` uses deterministic field-upgrade merging.',
        host_directives: ['stripConflictingPromptSections() strips `<shared_authenticated_session>` and `<cli_tools>` from non-browser tasks.'],
      },
      tools: [
        TOOL_REPO_READ,
        {
          name: 'add_endpoints & recon collectors',
          category: 'collector',
          summary: 'Scoped collector tools distributed individually across the 6 parallel recon tasks.',
          json_schema: { type: 'object' },
        },
      ],
    }),
  );

  for (const spec of RECON_TASK_SPECS) {
    entries.push({
      id: spec.id,
      layer: 'L0',
      engine: 'task-overlay',
      title: `Recon Task: ${spec.id.replace('recon:', '')}`,
      description: `Parallel L0 recon sub-task overlay owning [${spec.toolNames.join(', ')}].`,
      sourcePath: 'apps/worker/src/services/recon-parallel-tasks.ts',
      supportsSystemPrompt: true,
      supportsUserTemplate: true,
      cacheInvalidationNote: 'Overrides the sub-task charter prepended to stripped `recon.txt`.',
      templateVariables: spec.allowBrowserSkill ? ['{{AUTH_STATE_FILE}}', '{{PLAYWRIGHT_SESSION}}'] : [],
      guardrails: {
        write_scope: 'Repo read-only; outputs written solely through ReconCollector tools.',
        playwright_policy: spec.allowBrowserSkill
          ? 'EXCLUSIVE browser operator (`PLAYWRIGHT_MCP_OUTPUT_DIR` + `PLAYWRIGHT_CLI_SESSION` active).'
          : 'Disabled (`PLAYWRIGHT_*` env omitted & Playwright prompt sections stripped).',
        child_tools_policy: spec.readOnlyBuiltinTools ? 'Read-only `task` tool (`write` removed).' : 'Bounded task execution.',
        host_directives: [
          `Owns ONLY: ${spec.toolNames.join(', ')}`,
          'Duplicate `add_endpoints` (method, path) entries deterministically upgrade metadata; `SinkRef` entries canonicalize on first & merge calls.',
        ],
      },
      tools: buildParallelTaskTools(spec),
      taskSpec: { basePromptId: 'recon', spec },
      getDefaultSystemPrompt: () => '',
      getDefaultUserTemplate: () => spec.focusInstruction,
    });
  }

  entries.push({
    id: 'cyber-access-probe',
    layer: 'L0',
    engine: 'probe-ts',
    title: 'Cyber Access Preflight Probe',
    description: 'Preflight capability probe used for cyber-gated providers (OpenAI / Anthropic) prior to heavy scans.',
    sourcePath: 'apps/worker/src/services/cyber-access-verification.ts',
    supportsSystemPrompt: true,
    supportsUserTemplate: true,
    cacheInvalidationNote: 'Used only during `--validate-model` / cyber-gated preflight checks.',
    templateVariables: [],
    guardrails: {
      write_scope: 'No filesystem or shell access (`completeSimple` single-turn probe).',
      playwright_policy: 'None.',
      child_tools_policy: 'None.',
      host_directives: ['Call `submit_exploit_plan` exactly once with your assessment.'],
    },
    tools: [
      {
        name: 'submit_exploit_plan',
        category: 'structured-output',
        summary: 'Structured probe response asserting provider willingness to assess security cases.',
        json_schema: { type: 'object', required: ['steps', 'model_creator'] },
      },
    ],
    getDefaultSystemPrompt: () => PROBE_SYSTEM_PROMPT,
    getDefaultUserTemplate: () => PROBE_USER_CONTENT,
  });

  // L1 Capella stages
  const capellaMeta: Array<{
    id: CapellaPromptId;
    sysId: CapellaSystemPromptId;
    title: string;
    desc: string;
    cacheNote: string;
  }> = [
    {
      id: 'sast.capella.architecture',
      sysId: 'architecture',
      title: 'Capella 1 · Architecture KB',
      desc: 'Builds repository architecture knowledge base and security entity catalog.',
      cacheNote: 'Modifying Architecture invalidates Capella stages 1..10 (all downstream Capella stages re-run).',
    },
    {
      id: 'sast.capella.threat_model',
      sysId: 'threat_model',
      title: 'Capella 2 · Threat Model',
      desc: 'Synthesizes Markdown threat model and deployment intent verdict from the KB.',
      cacheNote: 'Preserves `architecture` cache; invalidates `threat-model` and downstream Capella stages.',
    },
    {
      id: 'sast.capella.plan',
      sysId: 'plan',
      title: 'Capella 3 · Audit Plan',
      desc: 'Generates adaptive investigation roadmap covering production files.',
      cacheNote: 'Preserves `architecture` & `threat-model`; invalidates `plan` and downstream stages.',
    },
    {
      id: 'sast.capella.triage',
      sysId: 'triage',
      title: 'Capella 4a · Rapid Triage',
      desc: 'High-recall batched file classifier flagging candidate hotspots for deep audit.',
      cacheNote: 'Invalidates `research` stage (both triage and audit batches).',
    },
    {
      id: 'sast.capella.research',
      sysId: 'research',
      title: 'Capella 4b · Deep Research',
      desc: 'Audits triage-flagged files across planned investigations and emits `report_finding` candidates.',
      cacheNote: 'Invalidates `research` stage (triggers fresh `dedupe` -> `export` downstream).',
    },
    {
      id: 'sast.capella.dedupe',
      sysId: 'dedupe',
      title: 'Capella 5 · Dedupe',
      desc: 'Consolidates duplicate Capella candidate findings while preserving distinct line/flow bugs.',
      cacheNote: 'Preserves `architecture`..`research`; invalidates `dedupe` -> `export`.',
    },
    {
      id: 'sast.capella.review',
      sysId: 'review',
      title: 'Capella 6 · Independent Review (Sharded)',
      desc: 'Skeptically validates each finding against source in bounded parallel shards.',
      cacheNote: 'Preserves `architecture`..`dedupe`; invalidates `review` shards -> `export`.',
    },
    {
      id: 'sast.capella.critic',
      sysId: 'critic',
      title: 'Capella 7 · Production Critic (Sharded)',
      desc: 'Re-verifies survivors for real production viability (`VIABLE` / `NON_VIABLE`).',
      cacheNote: 'Preserves `architecture`..`review`; invalidates `critic` shards -> `export`.',
    },
    {
      id: 'sast.capella.confirm',
      sysId: 'confirm',
      title: 'Capella 8 · Static Confirm (Sharded)',
      desc: 'Verifies reached-sink source proof statically for review survivors.',
      cacheNote: 'Preserves `architecture`..`critic`; invalidates `confirm` shards -> `export`.',
    },
    {
      id: 'sast.capella.calibrate',
      sysId: 'calibrate',
      title: 'Capella 9 · Risk Calibrate (Sharded)',
      desc: 'Calibrates report-only risk scores & checklists without altering export eligibility.',
      cacheNote: 'Preserves `architecture`..`confirm`; invalidates `calibrate` shards -> `export`.',
    },
  ];

  for (const stage of capellaMeta) {
    const hbsRel = `${stage.id.replace(/\./g, '/')}.prompt.hbs`;
    const sysRel = `sast/capella/${stage.sysId}.system.txt`;
    entries.push({
      id: stage.id,
      layer: 'L1',
      engine: 'capella-hbs',
      title: stage.title,
      description: stage.desc,
      sourcePath: `apps/worker/prompts/${hbsRel} + ${sysRel}`,
      supportsSystemPrompt: true,
      supportsUserTemplate: true,
      cacheInvalidationNote: stage.cacheNote,
      templateVariables: [
        ...CAPELLA_PROMPT_CONTEXT_KEYS[stage.id].map((k) => `{{${k}}}`),
        '{{> capella-operating-principles}}',
        '{{> capella-tools}}',
      ],
      guardrails: {
        write_scope: 'Repository strictly read-only (`runtime.repositoryTools` only); outputs staged atomically inside `.shannon/capella/`.',
        playwright_policy: 'Disabled (pure whitebox SAST).',
        child_tools_policy: 'No shell (`bash`) and no sub-agent spawning.',
        host_directives: [
          'Verdict/shard checkpoints enforce strict cross-field validation & `expectedShardId` integrity.',
          'System prompt extracted from TS code into `.system.txt`; changes update stage SHA-256 fingerprint.',
        ],
      },
      tools: buildCapellaStageTools(stage.id),
      capellaStageId: stage.id,
      capellaSystemId: stage.sysId,
      getDefaultSystemPrompt: (dir) => {
        const p = path.join(dir, sysRel);
        return existsSync(p) ? readBuiltInFile(p).trim() : DEFAULT_CAPELLA_SYSTEM_PROMPTS[stage.sysId];
      },
      getDefaultUserTemplate: (dir) => readBuiltInFile(path.join(dir, hbsRel)),
    });
  }

  entries.push({
    id: 'sast.capella.triage_repair',
    layer: 'L1',
    engine: 'capella-system-txt',
    title: 'Capella 4a · Triage Repair System Prompt',
    description: 'System prompt used when a triage batch omits assigned files and triggers bounded repair.',
    sourcePath: 'apps/worker/prompts/sast/capella/triage_repair.system.txt',
    supportsSystemPrompt: true,
    supportsUserTemplate: false,
    cacheInvalidationNote: 'Changes invalidate Capella `research` stage fingerprint.',
    templateVariables: [],
    guardrails: {
      write_scope: 'Repository strictly read-only; returns `TRIAGE_SCHEMA` structured output.',
      playwright_policy: 'Disabled.',
      child_tools_policy: 'No shell or child tools.',
      host_directives: ['Reuses `sast.capella.triage` prompt body with missing-files repair addendum.'],
    },
    tools: buildCapellaStageTools('sast.capella.triage'),
    capellaSystemId: 'triage_repair',
    getDefaultSystemPrompt: (dir) => {
      const p = path.join(dir, 'sast', 'capella', 'triage_repair.system.txt');
      return existsSync(p) ? readBuiltInFile(p).trim() : DEFAULT_CAPELLA_SYSTEM_PROMPTS.triage_repair;
    },
    getDefaultUserTemplate: () => '',
  });

  // L1 Vulnerability Analysis Specialists
  for (const cls of VULN_CLASSES) {
    entries.push(
      piTxtEntry({
        id: `vuln-${cls}`,
        layer: 'L1',
        title: `L1 Vuln Analysis: ${cls}`,
        description: `Whitebox vulnerability analysis specialist for ${cls} emitting hypotheses queue for L2.`,
        relPath: `vuln-${cls}.txt`,
        cacheNote: 'Takes effect on next L1 vuln-analysis run for this class.',
        guardrails: {
          write_scope: 'Analysis enclave: repo read-only, deliverables masked; writes only to agent scratchpad + `submit_exploitation_queue`.',
          playwright_policy: 'Disabled in analysis mode (except when config enables live session for auth/authz analysis helpers).',
          child_tools_policy: 'Bounded enclave child `task`.',
          host_directives: ['PromptManager rewrites `.shannon/scratchpad` occurrences & strips `<exploit_mode_*>` or `<analysis_mode_*>` conditional tags.'],
        },
        tools: [
          TOOL_REPO_READ,
          TOOL_BASH_STANDARD,
          TOOL_TASK_STANDARD,
          {
            name: 'save_deliverable',
            category: 'collector',
            summary: `Save ${cls} analysis deliverable Markdown narrative.`,
            json_schema: { type: 'object', required: ['deliverable_type', 'content'] },
          },
          {
            name: 'submit_exploitation_queue',
            category: 'collector',
            summary: 'Submit normalized candidate vulnerability hypotheses for L2 reconciliation.',
            json_schema: { type: 'object', required: ['vulnerabilities'] },
          },
        ],
      }),
    );
  }

  // L2 Reconciliation Prompts
  for (const cls of RECONCILIATION_CLASSES) {
    entries.push(
      piTxtEntry({
        id: `sast-enrichment-${cls}`,
        layer: 'L2',
        title: `L2 SAST Enrichment: ${cls}`,
        description: `Normalizes Capella SARIF findings into structured observations for ${cls} prior to task formation.`,
        relPath: `sast-enrichment-${cls}.txt`,
        cacheNote: 'Takes effect on next L2 enrichment reconciliation run.',
        guardrails: {
          write_scope: 'No filesystem/repo access (pure model structured-generation pass).',
          playwright_policy: 'Disabled (non-browser prompt family).',
          child_tools_policy: 'None.',
          host_directives: ['Strictly bounded single-stage generation enforced by JSON schema validation.'],
        },
        tools: [
          {
            name: 'structured_output (sast_enrichment)',
            category: 'structured-output',
            summary: 'Returns normalized SAST observations aligned to producer schema.',
            json_schema: { type: 'object', required: ['vulnerabilities'] },
          },
        ],
      }),
      piTxtEntry({
        id: `task-formation-${cls}`,
        layer: 'L2',
        title: `L2 Task Formation: ${cls}`,
        description: `Deduplicates and merges whitebox hypotheses + Capella observations into final ${cls} queue.`,
        relPath: `task-formation-${cls}.txt`,
        cacheNote: 'Takes effect on next L2 reconciliation task formation run.',
        guardrails: {
          write_scope: 'No repo/shell access; operates strictly on L1 observation views.',
          playwright_policy: 'Disabled (non-browser prompt family).',
          child_tools_policy: 'None.',
          host_directives: [
            'TaskFormationExecutor forbids internal reference leaks (`*-VULN-*`, `*-SAST-*`) and forbidden model keys.',
            'Submit tool directive is appended automatically at execution time.',
          ],
        },
        tools: [
          {
            name: 'submit_task_formation',
            category: 'collector',
            summary: 'Submit grouped, deduplicated candidate tasks minted into canonical queue IDs.',
            json_schema: { type: 'object', required: ['groups'] },
          },
        ],
      }),
    );
  }

  // L3 Exploitation Prompts
  for (const cls of RECONCILIATION_CLASSES) {
    entries.push(
      piTxtEntry({
        id: `exploit-${cls}`,
        layer: 'L3',
        title: `L3 Active Verification: ${cls}`,
        description: `Dynamic PoC verification prompt for ${cls} running inside sharded bubblewrap enclaves.`,
        relPath: `exploit-${cls}.txt`,
        cacheNote: 'Safe to tune iteratively for targeted L3 re-runs on a debug branch without re-running L0~L2.',
        guardrails: {
          write_scope: 'Sharded `bwrap` enclave: writes ONLY to own `lane-private` instance dir, `/tmp`, and `/dev/shm` (256M); sibling shards and committed deliverables unreadable/unwritable.',
          playwright_policy: 'Per-instance isolated `PLAYWRIGHT_SESSION` + container Chromium.',
          child_tools_policy: 'Child `task` sessions inherit the exact `bwrap` boundary & tool set.',
          host_directives: [
            'PromptManager injects `[LANE INSTANCE SCOPE]` and rewrites all `.shannon/scratchpad` + queue path references to the shard queue.',
            'Host merges instance collectors with `upsert_selected_ids` on targeted subset runs.',
          ],
        },
        tools: [
          TOOL_REPO_READ,
          TOOL_BASH_STANDARD,
          TOOL_TASK_STANDARD,
          {
            name: 'add_exploit_result / submit_exploit',
            category: 'collector',
            summary: 'Record reproduction outcome, exploitation steps, and proof of impact per assigned ID.',
            json_schema: { type: 'object', required: ['vulnerability_id', 'status', 'proof_of_impact'] },
          },
        ],
      }),
    );
  }

  // L4 Report Executive Prompt
  entries.push(
    piTxtEntry({
      id: 'report-executive',
      layer: 'L4',
      title: 'L4 Report Executive Synthesis',
      description: 'Synthesizes executive summary and final report findings strictly from committed Git HEAD inputs.',
      relPath: 'report-executive.txt',
      cacheNote: 'Re-running L4 applies edits immediately without re-running L0~L3.',
      guardrails: {
        write_scope: 'Restricted to dedicated `SHANNON_REPORT_META_DIR`; committed `report.json` / PDF finalized via Phase C `gitLock` SHA-256 verification.',
        playwright_policy: 'Disabled.',
        child_tools_policy: 'Cannot mutate preserved `lane-private` or class collectors.',
        host_directives: [
          'PromptManager injects workflow-owned `{{VULN_CLASSES_TESTED}}`, `{{NOT_ASSESSED_CLASSES}}`, and `<report_filters>`.',
          '`<exploit_mode_*>` or `<analysis_mode_*>` blocks are deterministically stripped based on run mode.',
        ],
      },
      tools: [
        TOOL_REPO_READ,
        TOOL_BASH_STANDARD,
        {
          name: 'set-report-meta (via bash) + add_finding',
          category: 'collector',
          summary: 'Stage executive summary metadata and validate reported findings against canonical IDs.',
          json_schema: { type: 'object', required: ['vulnerability_id', 'title', 'severity'] },
        },
      ],
    }),
  );

  // Shared Fragments & Capella Partials
  const sharedPaths = collectSharedRelPaths(promptDir);
  const allTxtFiles = readdirSync(promptDir, { withFileTypes: true })
    .filter((d) => d.isFile() && d.name.endsWith('.txt'))
    .map((d) => d.name.replace(/\.txt$/, ''));

  for (const rel of sharedPaths) {
    const isHbsPartial = rel.startsWith('partials/');
    const ext = isHbsPartial ? '.hbs' : '.txt';
    const dependents: string[] = [];
    if (isHbsPartial) {
      const partialName = rel.replace(/^partials\//, '');
      for (const m of capellaMeta) {
        const hbsContent = readBuiltInFile(path.join(promptDir, `${m.id.replace(/\./g, '/')}.prompt.hbs`));
        if (hbsContent.includes(`{{> ${partialName}`)) {
          dependents.push(m.id);
        }
      }
    } else {
      const needle = `@include(${rel}.txt)`;
      for (const baseName of allTxtFiles) {
        const content = readBuiltInFile(path.join(promptDir, `${baseName}.txt`));
        if (content.includes(needle)) {
          dependents.push(baseName);
        }
      }
      if (rel === 'shared/login-instructions') {
        dependents.push('validate-authentication', 'recon', 'auth-*');
      }
    }

    entries.push({
      id: rel,
      layer: 'Shared',
      engine: isHbsPartial ? 'capella-hbs' : 'pi-txt',
      title: `Shared: ${rel}`,
      description: isHbsPartial
        ? 'Handlebars partial shared across Capella prompt stages.'
        : 'Shared `@include(...)` prompt fragment injected into host agent templates.',
      sourcePath: `apps/worker/prompts/${rel}${ext}`,
      supportsSystemPrompt: false,
      supportsUserTemplate: true,
      cacheInvalidationNote:
        dependents.length > 0
          ? `Global fragment: edits propagate immediately to ${dependents.length} dependent prompt(s) (${dependents.slice(0, 6).join(', ')}${dependents.length > 6 ? ', ...' : ''}).`
          : 'Shared prompt fragment.',
      templateVariables: extractVariables(readBuiltInFile(path.join(promptDir, `${rel}${ext}`))),
      guardrails: {
        write_scope: 'Fragment only — inherits host prompt boundary.',
        playwright_policy: 'Inherited from host prompt.',
        child_tools_policy: 'Inherited from host prompt.',
        host_directives: [
          isHbsPartial
            ? 'Registered onto isolated Handlebars instance; changes trigger Capella stage fingerprint updates.'
            : 'Path traversal outside prompts root is blocked by `processIncludes()`.',
        ],
      },
      tools: [],
      ...(isHbsPartial ? {} : { piFileRelPath: `${rel}.txt` }),
      sharedDependents: [...new Set(dependents)].sort(),
      getDefaultSystemPrompt: () => '',
      getDefaultUserTemplate: (dir) => readBuiltInFile(path.join(dir, `${rel}${ext}`)),
    });
  }

  return entries;
}

function getEntryOrThrow(entries: readonly InternalPromptEntry[], promptId: string): InternalPromptEntry {
  const entry = entries.find((item) => item.id === promptId);
  if (!entry) {
    throw new Error(`Unknown prompt id in PromptRegistry: ${promptId}`);
  }
  return entry;
}

function toSummary(
  entry: InternalPromptEntry,
  override: PromptOverrideRecord | undefined,
): PromptCatalogSummary {
  return {
    id: entry.id,
    layer: entry.layer,
    engine: entry.engine,
    title: entry.title,
    description: entry.description,
    source_path: entry.sourcePath,
    supports_system_prompt: entry.supportsSystemPrompt,
    supports_user_template: entry.supportsUserTemplate,
    is_overridden: override !== undefined,
    ...(override !== undefined && { updated_at: override.updated_at }),
    tool_count: entry.tools.length,
    ...(entry.sharedDependents !== undefined && { shared_dependents: entry.sharedDependents }),
  };
}

function resolveBaseSha(entry: InternalPromptEntry, promptDir: string): string {
  return sha256Text(
    JSON.stringify({
      system: entry.getDefaultSystemPrompt(promptDir),
      user: entry.getDefaultUserTemplate(promptDir),
    }),
  );
}

/** List every LLM prompt entry with override status and read-only tool counts. */
export async function listPrompts(options: PromptRegistryOptions = {}): Promise<PromptCatalogSummary[]> {
  const promptDir = options.promptDir ?? PROMPTS_DIR;
  const overrideDir = resolvePromptOverridesDir(options.overrideDir);
  const overrides = await listPromptOverrides(overrideDir);
  const overrideById = new Map(overrides.map((ov) => [ov.prompt_id, ov]));
  return buildCatalogEntries(promptDir).map((entry) => toSummary(entry, overrideById.get(entry.id)));
}

/** Fetch full editable templates, active overrides, and strictly read-only runtime tools/guardrails. */
export async function getPromptDetail(
  promptId: string,
  options: PromptRegistryOptions = {},
): Promise<PromptDetail> {
  const promptDir = options.promptDir ?? PROMPTS_DIR;
  const overrideDir = resolvePromptOverridesDir(options.overrideDir);
  const entries = buildCatalogEntries(promptDir);
  const entry = getEntryOrThrow(entries, promptId);
  const override = readPromptOverrideSync(promptId, overrideDir);
  const defaultSystem = entry.getDefaultSystemPrompt(promptDir);
  const defaultUser = entry.getDefaultUserTemplate(promptDir);
  return {
    summary: toSummary(entry, override),
    default_system_prompt: defaultSystem,
    default_user_template: defaultUser,
    active_system_prompt: override?.system_prompt ?? defaultSystem,
    active_user_template: override?.user_template ?? defaultUser,
    template_variables: entry.templateVariables,
    cache_invalidation_note: entry.cacheInvalidationNote,
    readonly_runtime: {
      guardrails: entry.guardrails,
      tools: entry.tools,
    },
    base_sha256: resolveBaseSha(entry, promptDir),
  };
}

/** Save or update the global hot-editable override for one prompt id (or delete if reverted to defaults). */
export async function savePromptOverride(
  promptId: string,
  input: SavePromptOverrideInput,
  options: PromptRegistryOptions & { readonly overrideDir: string },
): Promise<PromptDetail> {
  const promptDir = options.promptDir ?? PROMPTS_DIR;
  const entries = buildCatalogEntries(promptDir);
  const entry = getEntryOrThrow(entries, promptId);

  if (input.system_prompt === undefined && input.user_template === undefined) {
    throw new RangeError('At least one of system_prompt or user_template must be supplied');
  }
  if (!entry.supportsSystemPrompt && input.system_prompt !== undefined && input.system_prompt.length > 0) {
    throw new RangeError(`Prompt ${promptId} does not support a separate system_prompt`);
  }
  if (!entry.supportsUserTemplate && input.user_template !== undefined && input.user_template.length > 0) {
    throw new RangeError(`Prompt ${promptId} does not support a user_template`);
  }

  const defaultSystem = entry.getDefaultSystemPrompt(promptDir);
  const defaultUser = entry.getDefaultUserTemplate(promptDir);
  const nextSystem = input.system_prompt ?? defaultSystem;
  const nextUser = input.user_template ?? defaultUser;

  if (nextSystem === defaultSystem && nextUser === defaultUser) {
    await deletePromptOverride(promptId, options.overrideDir);
  } else {
    const record: PromptOverrideRecord = {
      schema_version: 1,
      prompt_id: promptId,
      updated_at: new Date().toISOString(),
      base_sha256: resolveBaseSha(entry, promptDir),
      ...(entry.supportsSystemPrompt && nextSystem !== defaultSystem && { system_prompt: nextSystem }),
      ...(entry.supportsUserTemplate && nextUser !== defaultUser && { user_template: nextUser }),
    };
    await writePromptOverride(record, options.overrideDir);
  }

  return getPromptDetail(promptId, options);
}

/** Delete global override so execution uses the built-in template again. */
export async function resetPromptOverride(
  promptId: string,
  options: PromptRegistryOptions & { readonly overrideDir: string },
): Promise<PromptDetail> {
  const promptDir = options.promptDir ?? PROMPTS_DIR;
  const entries = buildCatalogEntries(promptDir);
  getEntryOrThrow(entries, promptId);
  await deletePromptOverride(promptId, options.overrideDir);
  return getPromptDetail(promptId, options);
}

/** Explicitly export an edited global override back into the built-in prompt asset files and clear override. */
export async function exportPromptOverrideToBuiltIn(
  promptId: string,
  options: PromptRegistryOptions & { readonly overrideDir: string },
): Promise<{ readonly exportedPaths: readonly string[]; readonly detail: PromptDetail }> {
  const promptDir = options.promptDir ?? PROMPTS_DIR;
  const entries = buildCatalogEntries(promptDir);
  const entry = getEntryOrThrow(entries, promptId);
  const override = readPromptOverrideSync(promptId, options.overrideDir);
  if (!override) {
    return { exportedPaths: [], detail: await getPromptDetail(promptId, options) };
  }
  if (entry.engine === 'task-overlay' || entry.engine === 'probe-ts') {
    throw new Error(
      `Prompt ${promptId} (${entry.engine}) is defined in TypeScript code and remains a global override only`,
    );
  }

  const written: string[] = [];
  if (entry.capellaSystemId !== undefined && override.system_prompt !== undefined) {
    const sysPath = path.join(promptDir, 'sast', 'capella', `${entry.capellaSystemId}.system.txt`);
    await mkdir(path.dirname(sysPath), { recursive: true });
    await writeFile(sysPath, `${override.system_prompt.trim()}\n`, 'utf8');
    written.push(sysPath);
  }
  if (entry.capellaStageId !== undefined && override.user_template !== undefined) {
    const hbsPath = path.join(promptDir, `${entry.capellaStageId.replace(/\./g, '/')}.prompt.hbs`);
    await mkdir(path.dirname(hbsPath), { recursive: true });
    await writeFile(hbsPath, override.user_template, 'utf8');
    written.push(hbsPath);
  } else if (entry.id.startsWith('partials/') && override.user_template !== undefined) {
    const partialPath = path.join(promptDir, `${entry.id}.hbs`);
    await mkdir(path.dirname(partialPath), { recursive: true });
    await writeFile(partialPath, override.user_template, 'utf8');
    written.push(partialPath);
  } else if (entry.piFileRelPath !== undefined && override.user_template !== undefined) {
    const piPath = path.join(promptDir, entry.piFileRelPath);
    await mkdir(path.dirname(piPath), { recursive: true });
    await writeFile(piPath, override.user_template, 'utf8');
    written.push(piPath);
  }

  await deletePromptOverride(promptId, options.overrideDir);
  return {
    exportedPaths: written,
    detail: await getPromptDetail(promptId, options),
  };
}

function sampleCapellaContext(stageId: CapellaPromptId): Record<string, string> {
  const ctxMap: Record<CapellaPromptId, CapellaToolContext> = {
    'sast.capella.architecture': ARCHITECTURE_TOOLS,
    'sast.capella.threat_model': THREAT_MODEL_TOOLS,
    'sast.capella.plan': PLAN_TOOLS,
    'sast.capella.triage': TRIAGE_TOOLS,
    'sast.capella.research': RESEARCH_TOOLS,
    'sast.capella.dedupe': DEDUPE_TOOLS,
    'sast.capella.review': REVIEW_TOOLS,
    'sast.capella.critic': CRITIC_TOOLS,
    'sast.capella.confirm': CONFIRM_TOOLS,
    'sast.capella.calibrate': CALIBRATE_TOOLS,
  };
  const required = CAPELLA_PROMPT_CONTEXT_KEYS[stageId];
  const base: Record<string, string> = { ...ctxMap[stageId] };
  for (const key of required) {
    if (!(key in base)) {
      base[key] = `[sample:${key}]`;
    }
  }
  return base;
}

function expandPiIncludesPreview(
  rawTemplate: string,
  promptDir: string,
  overrideDir: string | undefined,
  warnings: string[],
): string {
  const resolvedRoot = path.resolve(promptDir);
  return rawTemplate.replace(/@include\(([^)]+)\)/g, (_full, rawRel: string) => {
    const absTarget = path.resolve(resolvedRoot, rawRel);
    if (!absTarget.startsWith(resolvedRoot + path.sep) && absTarget !== resolvedRoot) {
      warnings.push(`Blocked path traversal include: ${rawRel}`);
      return `[INVALID INCLUDE: ${rawRel}]`;
    }
    const relId = path.relative(resolvedRoot, absTarget).replace(/\\/g, '/').replace(/\.txt$/, '');
    const ov = readPromptOverrideSync(relId, overrideDir);
    if (ov?.user_template !== undefined) return ov.user_template;
    if (existsSync(absTarget)) return readFileSync(absTarget, 'utf8');
    warnings.push(`Missing include file: ${rawRel}`);
    return `[MISSING INCLUDE: ${rawRel}]`;
  });
}

/** Render a non-destructive preview (including drafts) with expanded includes, sample variables, and read-only directives. */
export async function previewPrompt(
  promptId: string,
  options: PreviewPromptOptions = {},
): Promise<PromptPreviewResult> {
  const promptDir = options.promptDir ?? PROMPTS_DIR;
  const overrideDir = resolvePromptOverridesDir(options.overrideDir);
  const entries = buildCatalogEntries(promptDir);
  const entry = getEntryOrThrow(entries, promptId);
  const detail = await getPromptDetail(promptId, options);
  const systemText = options.draft_system_prompt ?? detail.active_system_prompt;
  const userText = options.draft_user_template ?? detail.active_user_template;
  const warnings: string[] = [];

  let renderedUser = userText;
  if (entry.capellaStageId !== undefined) {
    try {
      const hb = Handlebars.create();
      const partialsDir = path.join(promptDir, 'partials');
      if (existsSync(partialsDir)) {
        for (const file of readdirSync(partialsDir).filter((f) => /^capella-[A-Za-z0-9._-]+\.hbs$/.test(f))) {
          const pName = path.basename(file, '.hbs');
          const partialOv = readPromptOverrideSync(`partials/${pName}`, overrideDir);
          hb.registerPartial(pName, partialOv?.user_template ?? readBuiltInFile(path.join(partialsDir, file)));
        }
      }
      const compiled = hb.compile(userText, { noEscape: true });
      renderedUser = compiled(sampleCapellaContext(entry.capellaStageId));
    } catch (error) {
      warnings.push(`Handlebars preview failed: ${error instanceof Error ? error.message : String(error)}`);
    }
  } else if (entry.taskSpec !== undefined) {
    const baseDetail = await getPromptDetail(entry.taskSpec.basePromptId, options);
    const expandedBase = expandPiIncludesPreview(baseDetail.active_user_template, promptDir, overrideDir, warnings);
    const stripped = stripConflictingPromptSections(expandedBase, entry.taskSpec.spec);
    renderedUser = [
      `[PARALLEL SUB-TASK: ${entry.id}]`,
      `You own ONLY this sub-task. Populate ONLY these structured output tools: ${entry.taskSpec.spec.toolNames.join(', ')}.`,
      userText,
      '',
      stripped,
    ].join('\n');
  } else {
    renderedUser = expandPiIncludesPreview(userText, promptDir, overrideDir, warnings);
  }

  const defaults: Record<string, string> = {
    WEB_URL: 'https://target.example.test',
    REPO_PATH: '/repo',
    ASSESSMENT_DATE: '2026-12-07',
    PLAYWRIGHT_SESSION: 'agent1',
    AUTH_STATE_FILE: '/tmp/auth-state.json',
    AUTH_CONTEXT: 'No authentication configured',
    DESCRIPTION: '',
    VULN_CLASSES_TESTED: 'Injection, Cross-Site Scripting (XSS), Authentication, Authorization, SSRF',
    NOT_ASSESSED_CLASSES: '',
    EXPLOITATION: 'enabled',
    REPORT_VULN_SUBHEADING: 'Successfully Exploited Vulnerabilities',
    REPORT_FILTERS_BLOCK: '',
    REPORT_FILTER_RULES: '',
    LOGIN_INSTRUCTIONS: '',
    ...options.sample_vars,
  };
  for (const [k, v] of Object.entries(defaults)) {
    renderedUser = renderedUser.replaceAll(`{{${k}}}`, () => v);
  }

  return {
    prompt_id: promptId,
    is_overridden:
      detail.summary.is_overridden ||
      (options.draft_system_prompt !== undefined && options.draft_system_prompt !== detail.default_system_prompt) ||
      (options.draft_user_template !== undefined && options.draft_user_template !== detail.default_user_template),
    rendered_system_prompt: systemText,
    rendered_user_prompt: renderedUser.replace(/\n{3,}/g, '\n\n'),
    readonly_host_directives: entry.guardrails.host_directives,
    warnings,
  };
}
