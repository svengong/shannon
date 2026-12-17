// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * Finding Collector tools
 *
 * Collects structured findings from the report agent via a pi tool. The agent
 * calls `add_finding` once per finding with TypeBox-validated parameters. After
 * the agent finishes, the caller retrieves collected findings via `getAll()`
 * for downstream rendering (markdown, PDF, DB).
 *
 * The tool schema is mode-dependent: fields describing a demonstrated attack have no source in
 * an analysis-only run, and offering them would only make the agent invent them.
 */

import { defineTool, type InlineExtension, type ToolDefinition } from '@earendil-works/pi-coding-agent';
import { type Static, type TSchema, Type } from 'typebox';
import { Value } from 'typebox/value';
import {
  type EvidenceRefInput,
  EvidenceRefInputSchema,
  type EvidenceRefResolver,
  exploitStepsToStructuredSteps,
  markdownToStepItems,
  type ResolvedEvidenceRef,
  ResolvedEvidenceRefSchema,
  type UpstreamExploitEntry,
  type UpstreamExploitIndex,
} from '../services/evidence-ref-resolver.js';
import { cleanInput, stringEnum } from './schema.js';

// ============================================================================
// SCHEMA
// ============================================================================

const CATEGORY_VALUES = ['Injection', 'XSS', 'Authentication', 'SSRF', 'Authorization', 'Miscellaneous'] as const;

const OWASP_CATEGORY_VALUES = [
  'A01:2025 — Broken Access Control',
  'A02:2025 — Security Misconfiguration',
  'A03:2025 — Software Supply Chain Failures',
  'A04:2025 — Cryptographic Failures',
  'A05:2025 — Injection',
  'A06:2025 — Insecure Design',
  'A07:2025 — Authentication Failures',
  'A08:2025 — Software or Data Integrity Failures',
  'A09:2025 — Security Logging and Alerting Failures',
  'A10:2025 — Mishandling of Exceptional Conditions',
] as const;

const SEVERITY_VALUES = ['critical', 'high', 'medium', 'low'] as const;
const STATUS_VALUES = ['exploited', 'out_of_scope', 'blocked_by_constraints', 'false_positive'] as const;
const CONFIDENCE_VALUES = ['high', 'medium', 'low'] as const;

const StepItemSchema = Type.Union([
  Type.Object({
    kind: Type.Literal('prose'),
    text: Type.String({ minLength: 1, description: 'Narrative prose for this item.' }),
  }),
  Type.Object({
    kind: Type.Literal('code'),
    block: Type.Object({
      language: Type.String({
        description: 'Language identifier for syntax highlighting (e.g., "bash", "http", "json").',
      }),
      content: Type.String({ minLength: 1, description: 'The code content.' }),
    }),
  }),
]);

const StructuredStepSchema = Type.Object({
  title: Type.Optional(
    Type.Union([Type.String(), Type.Null()], {
      description: 'Optional title for this step (e.g., "Send malicious payload").',
    }),
  ),
  items: Type.Array(StepItemSchema, {
    minItems: 1,
    description: 'Ordered list of prose and code items that make up this step.',
  }),
});

const CodeLocationSchema = Type.Object({
  file: Type.String({
    minLength: 1,
    description: 'Repository-relative path, no leading slash (e.g., "routes/search.ts").',
  }),
  start_line: Type.Optional(
    Type.Union([Type.Integer({ minimum: 1 }), Type.Null()], {
      description: '1-indexed line number. Omit when the deliverable gives only a file.',
    }),
  ),
  end_line: Type.Optional(
    Type.Union([Type.Integer({ minimum: 1 }), Type.Null()], {
      description: 'End of the range, when the finding spans multiple lines.',
    }),
  ),
  role: stringEnum(['sink', 'source', 'guard'], {
    description:
      'What this location is in the data flow. `sink` is where the vulnerability manifests, `source` ' +
      'where untrusted input enters, `guard` a check that is missing or misplaced.',
  }),
  symbol: Type.Optional(
    Type.Union([Type.String(), Type.Null()], {
      description: 'Enclosing function or method name, when known.',
    }),
  ),
});

const HttpLocationSchema = Type.Object({
  method: Type.String({ minLength: 1, description: 'HTTP method (e.g., "GET", "POST").' }),
  url: Type.String({ minLength: 1, description: 'Full URL of the affected endpoint.' }),
  parameter: Type.Optional(
    Type.Union([Type.String(), Type.Null()], {
      description: 'The specific parameter carrying the payload, when the finding names one.',
    }),
  ),
});

const AdditionalSectionSchema = Type.Object({
  heading: Type.String({
    minLength: 1,
    description: 'Section heading (e.g., "Real-World Attack Scenario").',
  }),
  items: Type.Array(StepItemSchema, {
    minItems: 1,
    description: 'Ordered prose and code items for this section.',
  }),
});

const SASTSourceLocationSchema = Type.Object({
  file: Type.String({ minLength: 1, description: 'Source file path relative to the repository root.' }),
  line: Type.Integer({ minimum: 1, description: 'One-based source line.' }),
  column: Type.Integer({ minimum: 0, description: 'Zero-based source column.' }),
  rule_id: Type.String({ minLength: 1, description: 'Validated SAST rule or CWE identifier.' }),
});

/**
 * `severity` is recorded in both modes, but it does not mean the same thing in each: an exploit
 * run measures it from what the exploit demonstrated, an analysis run assesses it from the class
 * of flaw. The description says which, so the agent never presents an assessment as a measurement.
 */
function identityFields(exploit: boolean) {
  const severityDescription = exploit
    ? 'Severity of the finding, based on the impact the exploit demonstrated.'
    : 'Severity of the finding, assessed from the vulnerability class and the impact it would have.';

  return {
    severity: stringEnum(SEVERITY_VALUES, { description: severityDescription }),
    finding_id: Type.String({
      minLength: 1,
      description: 'Stable finding identifier (e.g., "AUTH-07", "INJ-03", "MISC-01"). Must be unique per report.',
    }),
    title: Type.String({
      minLength: 1,
      description:
        'Descriptive name (e.g., "SQL Injection — User Search", "IDOR — Unauthorized Access to User Orders").',
    }),
    category: stringEnum(CATEGORY_VALUES, {
      description:
        'From the finding_id prefix: INJ-* Injection, XSS-* XSS, AUTH-* Authentication, ' +
        'AUTHZ-* Authorization, SSRF-* SSRF, MISC-* Miscellaneous.',
    }),
    owasp_category: stringEnum(OWASP_CATEGORY_VALUES, {
      description: 'OWASP Top Ten 2025 category.',
    }),
  };
}

function locationFields() {
  return {
    vulnerable_location: Type.String({
      minLength: 1,
      description: 'Endpoint or code location where the vulnerability exists.',
    }),
    http_location: Type.Optional(
      Type.Union([HttpLocationSchema, Type.Null()], {
        description:
          'The HTTP request the finding is reached through, when the deliverable names one. Omit for ' +
          'findings with no network entry point.',
      }),
    ),
  };
}

/** `impact` is described per mode: an analysis run demonstrated nothing, and implying otherwise invites fabrication. */
function narrativeFields(exploit: boolean) {
  const impactDescription = exploit
    ? 'What the exploit demonstrably achieved.'
    : 'What an attacker could achieve if this were exploited. State it as assessed, not demonstrated.';

  return {
    overview: Type.String({
      minLength: 1,
      description: 'What the vulnerability is and why it matters. 2-3 sentences of professional prose.',
    }),
    impact: Type.String({ minLength: 1, description: impactDescription }),
    remediation: Type.String({
      minLength: 1,
      description: 'Specific, actionable fix guidance. Code-level or configuration-level.',
    }),
  };
}

/** Fields that only mean something once an exploit has run. Absent from the analysis schema. */
function exploitOnlyFields() {
  return {
    auth_state: Type.String({
      minLength: 1,
      description: 'Authentication state during testing (e.g., "Unauthenticated", "Any authenticated user").',
    }),
    prerequisites: Type.String({
      minLength: 1,
      description: 'What is needed to exploit the vulnerability (or "None").',
    }),
    exploitation_steps: Type.Array(StructuredStepSchema, {
      minItems: 1,
      description: 'Ordered exploitation steps. Each step has an optional title and prose/code items.',
    }),
    proof_of_impact: Type.Array(StepItemSchema, {
      minItems: 1,
      description: 'Evidence of what the exploit achieved — prose and code items.',
    }),
    status: Type.Optional(
      Type.Union([stringEnum(STATUS_VALUES), Type.Null()], {
        description: 'Finding status. Use "exploited" for confirmed exploits.',
      }),
    ),
  };
}

/** Accompanies `severity` when nothing was exploited — the rating the analysis deliverable itself carries. */
function analysisOnlyFields() {
  return {
    confidence: stringEnum(CONFIDENCE_VALUES, {
      description:
        'Confidence that this is a real, reachable vulnerability. Carry it over from the analysis ' +
        'deliverable rather than reassessing.',
    }),
  };
}

function sharedOptionalFields() {
  return {
    notes: Type.Optional(
      Type.Union([Type.Array(StepItemSchema), Type.Null()], {
        description: 'Additional context as prose/code items.',
      }),
    ),
    additional_sections: Type.Optional(
      Type.Union([Type.Array(AdditionalSectionSchema), Type.Null()], {
        description: 'Extra report sections that do not fit into other fields (e.g., "Real-World Attack Scenario").',
      }),
    ),
    source_finding_id: Type.Optional(
      Type.Union([Type.String(), Type.Null()], {
        description:
          'Optional upstream exploit ID to inherit evidence from (defaults to finding_id). ' +
          'Useful when a finding was renumbered or merges upstream evidence.',
      }),
    ),
    inherit_evidence: Type.Optional(
      Type.Union([Type.Boolean(), Type.Null()], {
        description:
          'When true (or omitted whenever an upstream exploit collector entry matches finding_id), ' +
          'automatically copies exploitation_steps, proof_of_impact, prerequisites, vulnerable_location, ' +
          'and resolved_evidence_refs from upstream without regenerating them. Set false only when overriding.',
      }),
    ),
    evidence_refs: Type.Optional(
      Type.Union([Type.Array(EvidenceRefInputSchema), Type.Null()], {
        description:
          'Optional copy-by-reference evidence pointers (branch/ref + path + start_line..end_line or workspace path). ' +
          'Resolved deterministically into proof_of_impact (or notes in analysis mode) and code_locations.',
      }),
    ),
  };
}

export function buildAddFindingSchema(exploit: boolean) {
  return Type.Object({
    ...identityFields(exploit),
    ...(exploit ? exploitOnlyFields() : analysisOnlyFields()),
    ...locationFields(),
    ...narrativeFields(exploit),
    ...sharedOptionalFields(),
  });
}

/**
 * Superset of both modes, for typing only. Consumers must check presence rather than assume:
 * `report.json` from an analysis run has no `exploitation_steps` key at all. `severity` is the
 * exception — both modes record it, so it is required here too.
 */
const AddFindingSupersetSchema = Type.Object({
  ...identityFields(true),
  code_locations: Type.Optional(Type.Array(CodeLocationSchema)),
  // Join-only, like code_locations: set by attachQueueCodeLocations from Capella's committed
  // output. Absent from buildAddFindingSchema so the report agent cannot author (fabricate) it.
  sast_source_location: Type.Optional(Type.Union([SASTSourceLocationSchema, Type.Null()])),
  resolved_evidence_refs: Type.Optional(Type.Array(ResolvedEvidenceRefSchema)),
  auth_state: Type.Optional(Type.String()),
  prerequisites: Type.Optional(Type.String()),
  exploitation_steps: Type.Optional(Type.Array(StructuredStepSchema)),
  proof_of_impact: Type.Optional(Type.Array(StepItemSchema)),
  status: Type.Optional(Type.Union([stringEnum(STATUS_VALUES), Type.Null()])),
  confidence: Type.Optional(Type.Union([stringEnum(CONFIDENCE_VALUES), Type.Null()])),
  ...locationFields(),
  ...narrativeFields(true),
  ...sharedOptionalFields(),
});

export type AddFindingInput = Static<typeof AddFindingSupersetSchema>;

// Re-export schema types for downstream consumers
export type CodeLocation = Static<typeof CodeLocationSchema>;
export type HttpLocation = Static<typeof HttpLocationSchema>;
export type StepItem = Static<typeof StepItemSchema>;
export type StructuredStep = Static<typeof StructuredStepSchema>;
export type AdditionalSection = Static<typeof AdditionalSectionSchema>;
export type SASTSourceLocation = Static<typeof SASTSourceLocationSchema>;

// ============================================================================
// RESPONSE HELPERS
// ============================================================================

function toolResult(payload: Record<string, unknown>) {
  return {
    content: [{ type: 'text' as const, text: JSON.stringify(payload, null, 2) }],
    details: undefined,
  };
}

function successResult(data: Record<string, unknown>) {
  return toolResult({ status: 'success', ...data });
}

function errorResult(
  message: string,
  errorType = 'ValidationError',
  retryable = true,
  extra: Record<string, unknown> = {},
) {
  return toolResult({ status: 'error', message, errorType, retryable, ...extra });
}

// ============================================================================
// PERMISSIVE TOOL PARAMETERS + FIELD-LEVEL VALIDATION & PLACEHOLDER GUARD
// ============================================================================

const PLACEHOLDER_TOKEN_RE =
  /^(?:test|testing|todo|tbd|placeholder|xxx|n\/a|none|sample|dummy|foo|bar|asdf|tmp|temp)(?:[\s\-_:!.,]*(?:step|finding|with quotes|value|data|text|output|proof|[0-9]+))?[\W_]*$/i;

const NESTED_FIELD_HINTS: Readonly<Record<string, string>> = {
  exploitation_steps:
    'Array<{ title?: string, items: Array<{ kind: "prose", text: string } | { kind: "code", block: { language: string, content: string } }> }>',
  proof_of_impact:
    'Array<{ kind: "prose", text: string } | { kind: "code", block: { language: string, content: string } }>',
  notes: 'Array<{ kind: "prose", text: string } | { kind: "code", block: { language: string, content: string } }>',
  additional_sections:
    'Array<{ heading: string, items: Array<{ kind: "prose", text: string } | { kind: "code", block: { language: string, content: string } }> }>',
  evidence_refs:
    'Array<{ ref?: string, path?: string, source?: string, start_line?: number, end_line?: number, label?: string }>',
  http_location: '{ method: string, url: string, parameter?: string }',
};

const ENUM_EXPECTED_BY_FIELD: Readonly<Record<string, readonly string[]>> = {
  severity: SEVERITY_VALUES,
  category: CATEGORY_VALUES,
  owasp_category: OWASP_CATEGORY_VALUES,
  status: STATUS_VALUES,
  confidence: CONFIDENCE_VALUES,
};

const JSON_ARRAY_FIELDS = new Set(['exploitation_steps', 'proof_of_impact', 'notes', 'additional_sections', 'evidence_refs']);
const JSON_OBJECT_FIELDS = new Set(['http_location']);
const OPTIONAL_NULLABLE_JSON_FIELDS = new Set(['notes', 'additional_sections', 'http_location', 'evidence_refs']);
const CASE_INSENSITIVE_ENUM_FIELDS = ['severity', 'status', 'confidence'] as const;

const INHERITABLE_EXPLOIT_FIELDS = new Set([
  'prerequisites',
  'vulnerable_location',
  'exploitation_steps',
  'proof_of_impact',
]);

function buildAddFindingToolParameters(
  strictSchema: ReturnType<typeof buildAddFindingSchema>,
  hasUpstreamIndex: boolean,
) {
  const requiredSet = new Set<string>(Array.isArray(strictSchema.required) ? strictSchema.required : []);
  const permissiveProps: Record<string, TSchema> = {};

  for (const [key, propSchema] of Object.entries(strictSchema.properties)) {
    const rawDesc =
      propSchema && typeof propSchema === 'object' && 'description' in propSchema && typeof propSchema.description === 'string'
        ? propSchema.description
        : '';
    const autoInherited = hasUpstreamIndex && INHERITABLE_EXPLOIT_FIELDS.has(key);
    const tag = autoInherited
      ? '[OPTIONAL — auto-inherited from upstream exploit collector by finding_id; OMIT unless overriding]'
      : requiredSet.has(key)
        ? '[REQUIRED]'
        : '[OPTIONAL]';
    const enumVals = ENUM_EXPECTED_BY_FIELD[key];
    const shapeHint = NESTED_FIELD_HINTS[key];
    const parts = [tag, rawDesc].filter(Boolean);
    if (enumVals) {
      parts.push(`Allowed values: ${enumVals.map((v) => JSON.stringify(v)).join(', ')}.`);
    }
    if (shapeHint) {
      parts.push(`Expected shape (pass native JSON, not an escaped string): ${shapeHint}`);
    }
    const description = parts.join(' ');

    // Advertise the primary native JSON type first so OpenAI/llama.cpp callers emit arrays/objects
    // directly, while still permitting String/Null at the transport boundary so stringified JSON or
    // malformed values reach execute() for normalization and field-level diagnostics instead of
    // failing opaquely in pi-schema.
    if (JSON_ARRAY_FIELDS.has(key)) {
      permissiveProps[key] = Type.Optional(Type.Union([Type.Array(Type.Unknown()), Type.String(), Type.Null()], { description }));
    } else if (JSON_OBJECT_FIELDS.has(key)) {
      permissiveProps[key] = Type.Optional(
        Type.Union([Type.Object({}, { additionalProperties: true }), Type.String(), Type.Null()], { description }),
      );
    } else if (key === 'inherit_evidence') {
      permissiveProps[key] = Type.Optional(Type.Union([Type.Boolean(), Type.String(), Type.Null()], { description }));
    } else {
      permissiveProps[key] = Type.Optional(Type.Union([Type.String(), Type.Null()], { description }));
    }
  }

  return Type.Object(permissiveProps, { additionalProperties: true });
}

function tryParseJsonString(
  field: string,
  raw: string,
): { ok: true; value: unknown } | { ok: false; error: string } {
  let current: unknown = raw;
  for (let depth = 0; depth < 2 && typeof current === 'string'; depth++) {
    const trimmed = current.trim();
    if (OPTIONAL_NULLABLE_JSON_FIELDS.has(field) && (trimmed === '' || trimmed.toLowerCase() === 'null')) {
      return { ok: true, value: null };
    }
    if (!(trimmed.startsWith('[') || trimmed.startsWith('{') || (trimmed.startsWith('"') && trimmed.endsWith('"')))) {
      return { ok: true, value: current };
    }
    try {
      current = JSON.parse(trimmed);
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error);
      return { ok: false, error: `Could not parse JSON string for "${field}": ${msg}` };
    }
  }
  return { ok: true, value: current };
}

function normalizeStepItemValue(rawItem: unknown): unknown {
  if (typeof rawItem === 'string') {
    const trimmed = rawItem.trim();
    return trimmed ? { kind: 'prose', text: trimmed } : rawItem;
  }
  if (!rawItem || typeof rawItem !== 'object' || Array.isArray(rawItem)) {
    return rawItem;
  }
  const obj = rawItem as Record<string, unknown>;
  const rawKind = typeof obj.kind === 'string' ? obj.kind.trim().toLowerCase() : '';
  if (rawKind === 'prose') {
    if (typeof obj.text !== 'string' && typeof obj.content === 'string') {
      return { kind: 'prose', text: obj.content };
    }
    return obj;
  }
  if (rawKind === 'code') {
    if (
      (!obj.block || typeof obj.block !== 'object' || Array.isArray(obj.block)) &&
      (typeof obj.content === 'string' || typeof obj.text === 'string' || typeof obj.code === 'string')
    ) {
      const content =
        typeof obj.content === 'string'
          ? obj.content
          : typeof obj.text === 'string'
            ? obj.text
            : (obj.code as string);
      const language = typeof obj.language === 'string' && obj.language.trim() ? obj.language.trim().toLowerCase() : 'text';
      return { kind: 'code', block: { language, content } };
    }
    return obj;
  }
  if (rawKind && rawKind !== 'prose' && rawKind !== 'code') {
    const nestedBlock =
      obj.block && typeof obj.block === 'object' && !Array.isArray(obj.block)
        ? (obj.block as Record<string, unknown>)
        : undefined;
    const content =
      typeof nestedBlock?.content === 'string'
        ? nestedBlock.content
        : typeof obj.content === 'string'
          ? obj.content
          : typeof obj.text === 'string'
            ? obj.text
            : typeof obj.code === 'string'
              ? obj.code
              : typeof obj.body === 'string'
                ? obj.body
                : typeof obj.command === 'string'
                  ? obj.command
                  : undefined;
    if (content !== undefined) {
      const language =
        typeof nestedBlock?.language === 'string' && nestedBlock.language.trim()
          ? nestedBlock.language.trim().toLowerCase()
          : typeof obj.language === 'string' && obj.language.trim()
            ? obj.language.trim().toLowerCase()
            : rawKind;
      return { kind: 'code', block: { language, content } };
    }
  }
  if (!rawKind && typeof obj.text === 'string' && obj.text.trim()) {
    return { kind: 'prose', text: obj.text };
  }
  if (!rawKind && obj.block && typeof obj.block === 'object' && !Array.isArray(obj.block)) {
    return { kind: 'code', block: obj.block };
  }
  return obj;
}

function normalizeStepItemArray(value: unknown): unknown {
  if (!Array.isArray(value)) return value;
  return value.map(normalizeStepItemValue);
}

function normalizeStructuredStepArray(value: unknown): unknown {
  if (!Array.isArray(value)) return value;
  return value.map((step) => {
    if (typeof step === 'string') {
      const trimmed = step.trim();
      return trimmed ? { items: [{ kind: 'prose', text: trimmed }] } : step;
    }
    if (!step || typeof step !== 'object' || Array.isArray(step)) return step;
    const rec = step as Record<string, unknown>;
    if (Array.isArray(rec.items)) {
      return { ...rec, items: normalizeStepItemArray(rec.items) };
    }
    const text =
      typeof rec.text === 'string'
        ? rec.text
        : typeof rec.description === 'string'
          ? rec.description
          : typeof rec.content === 'string'
            ? rec.content
            : undefined;
    if (text !== undefined && text.trim()) {
      return {
        ...(typeof rec.title === 'string' || rec.title === null ? { title: rec.title } : {}),
        items: [{ kind: 'prose', text: text.trim() }],
      };
    }
    return rec;
  });
}

function normalizeAddFindingInput(rawRecord: Record<string, unknown>): {
  normalized: Record<string, unknown>;
  parseErrors: Array<{ field: string; message: string; expected?: unknown }>;
} {
  const normalized: Record<string, unknown> = { ...rawRecord };
  const parseErrors: Array<{ field: string; message: string; expected?: unknown }> = [];

  for (const field of JSON_ARRAY_FIELDS) {
    const val = normalized[field];
    if (typeof val === 'string') {
      const parsed = tryParseJsonString(field, val);
      if (!parsed.ok) {
        parseErrors.push({
          field,
          message: parsed.error,
          expected: NESTED_FIELD_HINTS[field],
        });
        continue;
      }
      normalized[field] = parsed.value;
    }
    const resolved = normalized[field];
    if (resolved !== null && resolved !== undefined && typeof resolved === 'object' && !Array.isArray(resolved)) {
      normalized[field] = [resolved];
    }
  }

  if (Array.isArray(normalized.evidence_refs) && normalized.evidence_refs.length === 0) {
    delete normalized.evidence_refs;
  }
  if (normalized.exploitation_steps !== undefined) {
    normalized.exploitation_steps = normalizeStructuredStepArray(normalized.exploitation_steps);
  }
  if (normalized.proof_of_impact !== undefined) {
    normalized.proof_of_impact = normalizeStepItemArray(normalized.proof_of_impact);
  }
  if (normalized.notes !== undefined) {
    normalized.notes = normalizeStepItemArray(normalized.notes);
  }
  if (Array.isArray(normalized.additional_sections)) {
    normalized.additional_sections = normalized.additional_sections.map((sec) => {
      if (!sec || typeof sec !== 'object' || Array.isArray(sec)) return sec;
      const secObj = sec as Record<string, unknown>;
      return Array.isArray(secObj.items) ? { ...secObj, items: normalizeStepItemArray(secObj.items) } : secObj;
    });
  }

  for (const field of JSON_OBJECT_FIELDS) {
    const val = normalized[field];
    if (typeof val === 'string') {
      const parsed = tryParseJsonString(field, val);
      if (!parsed.ok) {
        parseErrors.push({
          field,
          message: parsed.error,
          expected: NESTED_FIELD_HINTS[field],
        });
        continue;
      }
      normalized[field] = parsed.value;
    }
  }

  for (const field of CASE_INSENSITIVE_ENUM_FIELDS) {
    const val = normalized[field];
    if (typeof val === 'string') {
      const trimmed = val.trim();
      if (field === 'status' && (trimmed === '' || trimmed.toLowerCase() === 'null')) {
        normalized[field] = null;
      } else {
        normalized[field] = trimmed.toLowerCase();
      }
    }
  }

  if (typeof normalized.inherit_evidence === 'string') {
    const rawBool = normalized.inherit_evidence.trim().toLowerCase();
    if (rawBool === 'true') normalized.inherit_evidence = true;
    else if (rawBool === 'false') normalized.inherit_evidence = false;
    else if (rawBool === '' || rawBool === 'null') normalized.inherit_evidence = null;
  }

  return { normalized, parseErrors };
}

function topLevelFieldFromInstancePath(instancePath: string): string {
  if (!instancePath) return 'root';
  const trimmed = instancePath.startsWith('/') ? instancePath.slice(1) : instancePath;
  const first = trimmed.split('/')[0];
  return first || 'root';
}

function collectInvalidFieldErrors(
  strictSchema: ReturnType<typeof buildAddFindingSchema>,
  rawInput: Record<string, unknown>,
): {
  missingRequired: string[];
  invalidFields: Array<{ field: string; message: string; expected?: unknown }>;
} {
  const requiredFields = Array.isArray(strictSchema.required) ? strictSchema.required : [];
  const missingRequired: string[] = [];
  for (const reqField of requiredFields) {
    if (rawInput[reqField] === undefined || rawInput[reqField] === null) {
      missingRequired.push(reqField);
    }
  }

  const invalidByPath = new Map<string, { field: string; message: string; expected?: unknown }>();
  for (const err of Value.Errors(strictSchema, rawInput)) {
    if (err.keyword === 'required' && err.instancePath === '') {
      continue;
    }
    const field = err.instancePath ? err.instancePath.slice(1).replace(/\//g, '.') : 'root';
    const topField = topLevelFieldFromInstancePath(err.instancePath);
    if (missingRequired.includes(topField) && rawInput[topField] === undefined) {
      continue;
    }
    if (invalidByPath.has(field)) continue;
    const expected = ENUM_EXPECTED_BY_FIELD[topField] ?? NESTED_FIELD_HINTS[topField];
    invalidByPath.set(field, {
      field,
      message: err.message,
      ...(expected !== undefined && { expected }),
    });
  }

  return {
    missingRequired,
    invalidFields: [...invalidByPath.values()],
  };
}

function extractStepItemTexts(items: readonly StepItem[]): string[] {
  const texts: string[] = [];
  for (const item of items) {
    if (item.kind === 'prose') {
      texts.push(item.text.trim());
    } else if (item.kind === 'code') {
      texts.push(item.block.content.trim());
    }
  }
  return texts;
}

function detectPlaceholderReasons(finding: AddFindingInput, exploit: boolean): string[] {
  const reasons: string[] = [];

  // Note: `prerequisites: "None"` is valid when no preconditions exist, so it is excluded from placeholder-word rejection.
  const tokenCheckedFields: Array<[string, string | undefined]> = [
    ['title', finding.title],
    ['overview', finding.overview],
    ['impact', finding.impact],
    ['remediation', finding.remediation],
    ['vulnerable_location', finding.vulnerable_location],
    ...(exploit ? ([['auth_state', finding.auth_state]] as Array<[string, string | undefined]>) : []),
  ];

  for (const [name, value] of tokenCheckedFields) {
    if (typeof value === 'string' && PLACEHOLDER_TOKEN_RE.test(value.trim())) {
      reasons.push(`Field "${name}" contains placeholder/probe value (${JSON.stringify(value.trim())}).`);
    }
  }

  // Thresholds are deliberately low: their job is to catch an empty or single-word field, not to
  // police writing style. A terse but specific finding ("Full DB read." / "Bind the ID.") is valid,
  // and rejecting it costs a full retry of the report stage.
  const minLengths: Array<[string, string | undefined, number]> = [
    ['title', finding.title, 6],
    ['overview', finding.overview, 12],
    ['impact', finding.impact, 10],
    ['remediation', finding.remediation, 10],
    ['vulnerable_location', finding.vulnerable_location, 3],
  ];
  for (const [name, value, minLen] of minLengths) {
    if (typeof value === 'string' && value.trim().length < minLen) {
      reasons.push(`Field "${name}" is too short (${value.trim().length} chars; minimum ${minLen} chars required).`);
    }
  }

  const narrativeValues = [finding.title, finding.overview, finding.impact, finding.remediation]
    .filter((v): v is string => typeof v === 'string')
    .map((v) => v.trim().toLowerCase());
  if (narrativeValues.length >= 2 && new Set(narrativeValues).size < narrativeValues.length) {
    reasons.push('Fields "title", "overview", "impact", and "remediation" must contain distinct substantive descriptions.');
  }

  if (exploit) {
    const stepTexts = (finding.exploitation_steps ?? []).flatMap((step) => [
      ...(typeof step.title === 'string' ? [step.title.trim()] : []),
      ...extractStepItemTexts(step.items),
    ]);
    const stepItemBodyTexts = (finding.exploitation_steps ?? []).flatMap((step) => extractStepItemTexts(step.items));
    const stepBodyChars = stepItemBodyTexts.reduce((acc, s) => acc + s.length, 0);
    if (stepBodyChars < 15) {
      reasons.push(`Field "exploitation_steps" lacks substantive evidence (${stepBodyChars} chars; minimum 15 required).`);
    } else if (stepTexts.length > 0 && stepTexts.every((t) => PLACEHOLDER_TOKEN_RE.test(t))) {
      reasons.push('Field "exploitation_steps" contains only placeholder/probe text.');
    }

    const proofTexts = extractStepItemTexts(finding.proof_of_impact ?? []);
    const proofChars = proofTexts.reduce((acc, s) => acc + s.length, 0);
    if (proofChars < 15) {
      reasons.push(`Field "proof_of_impact" lacks substantive evidence (${proofChars} chars; minimum 15 required).`);
    } else if (proofTexts.length > 0 && proofTexts.every((t) => PLACEHOLDER_TOKEN_RE.test(t))) {
      reasons.push('Field "proof_of_impact" contains only placeholder/probe text.');
    }
  }

  return reasons;
}

// ============================================================================
// COLLECTOR FACTORY
// ============================================================================

export interface FindingCollectorOptions {
  readonly allowPlaceholders?: boolean;
  readonly upstreamEvidenceIndex?: UpstreamExploitIndex | ReadonlyMap<string, UpstreamExploitEntry>;
  readonly evidenceResolver?: EvidenceRefResolver;
}

export interface DroppedRestatementRecord {
  readonly finding_id: string;
  readonly canonical_finding_id: string;
  readonly reason: string;
}

export interface FindingCollector {
  tools: ToolDefinition[];
  getAll(): AddFindingInput[];
  getDroppedRestatements(): DroppedRestatementRecord[];
  getUnaccountedUpstreamIds(): string[];
  createCompletenessExtension(maxNudges?: number): InlineExtension;
  getStats(): { readonly acceptedCount: number; readonly rejectedCount: number };
}

function isMissingOrInheritMarker(val: unknown): boolean {
  if (val === undefined || val === null) return true;
  if (typeof val === 'string') {
    const trimmed = val.trim();
    return trimmed === '' || trimmed === '@inherit';
  }
  if (Array.isArray(val)) return val.length === 0;
  return false;
}

function dedupeResolvedRefs(refs: readonly ResolvedEvidenceRef[]): ResolvedEvidenceRef[] {
  const seen = new Set<string>();
  const out: ResolvedEvidenceRef[] = [];
  for (const r of refs) {
    const key = `${r.kind}|${r.ref ?? ''}|${r.path ?? ''}|${r.source_id ?? ''}|${r.start_line}:${r.end_line}|${r.sha256}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(r);
  }
  return out;
}

function dedupeCodeLocations(locations: readonly CodeLocation[]): CodeLocation[] {
  const byKey = new Map<string, CodeLocation>();
  const concreteRoles = new Set<string>();
  for (const loc of locations) {
    if (loc.start_line !== undefined && loc.start_line !== null) {
      concreteRoles.add(`${loc.file}:${loc.role}`);
    }
  }
  for (const loc of locations) {
    if ((loc.start_line === undefined || loc.start_line === null) && concreteRoles.has(`${loc.file}:${loc.role}`)) {
      continue;
    }
    const key = `${loc.file}:${loc.start_line ?? ''}:${loc.role}`;
    const existing = byKey.get(key);
    if (!existing) {
      byKey.set(key, { ...loc });
      continue;
    }
    const existingEnd = existing.end_line ?? null;
    const nextEnd = loc.end_line ?? null;
    const mergedEnd =
      existingEnd !== null && nextEnd !== null
        ? Math.max(existingEnd, nextEnd)
        : (nextEnd ?? existingEnd ?? undefined);
    const mergedSymbol =
      typeof existing.symbol === 'string' && existing.symbol.trim()
        ? existing.symbol
        : typeof loc.symbol === 'string' && loc.symbol.trim()
          ? loc.symbol
          : existing.symbol;
    byKey.set(key, {
      file: existing.file,
      ...(existing.start_line !== undefined && { start_line: existing.start_line }),
      ...(mergedEnd !== undefined && { end_line: mergedEnd }),
      role: existing.role,
      ...(mergedSymbol !== undefined && { symbol: mergedSymbol }),
    });
  }
  return [...byKey.values()];
}

export function createFindingCollector(exploit: boolean, options: FindingCollectorOptions = {}): FindingCollector {
  const findings: AddFindingInput[] = [];
  const revisions = new Map<string, number>();
  const droppedRestatements = new Map<string, DroppedRestatementRecord>();
  const accountedUpstreamIds = new Set<string>();
  let acceptedCount = 0;
  let rejectedCount = 0;
  const upstreamEvidenceIndex = options.upstreamEvidenceIndex;
  const evidenceResolver = options.evidenceResolver;
  const hasUpstreamIndex = Boolean(upstreamEvidenceIndex && upstreamEvidenceIndex.size > 0);
  const strictSchema = buildAddFindingSchema(exploit);
  const toolParameters = buildAddFindingToolParameters(strictSchema, hasUpstreamIndex);
  const requiredFields = Array.isArray(strictSchema.required) ? [...strictSchema.required] : [];
  const allowPlaceholders = options.allowPlaceholders === true;

  const getUnaccountedUpstreamIds = (): string[] => {
    if (!exploit || !upstreamEvidenceIndex || upstreamEvidenceIndex.size === 0) return [];
    const upstreamKeys = [...new Set(upstreamEvidenceIndex.keys())];
    return upstreamKeys.filter((id) => !accountedUpstreamIds.has(id));
  };

  const computeUpstreamProgress = (): {
    recorded_count?: number;
    dropped_restatements_count?: number;
    upstream_total_count?: number;
    unrecorded_upstream_ids?: string[];
  } => {
    if (!exploit || !upstreamEvidenceIndex || upstreamEvidenceIndex.size === 0) return {};
    const upstreamKeys = [...new Set(upstreamEvidenceIndex.keys())];
    if (upstreamKeys.length === 0) return {};
    return {
      recorded_count: findings.length,
      dropped_restatements_count: droppedRestatements.size,
      upstream_total_count: upstreamKeys.length,
      unrecorded_upstream_ids: getUnaccountedUpstreamIds(),
    };
  };

  const DropRestatementSchema = Type.Object({
    finding_id: Type.String({
      minLength: 1,
      description: 'Upstream finding ID being dropped as a duplicate/restatement of an already selected finding.',
    }),
    canonical_finding_id: Type.String({
      minLength: 1,
      description: 'Canonical finding_id that already covers this same defect.',
    }),
    reason: Type.String({
      minLength: 1,
      description: 'Concise explanation of why finding_id restates canonical_finding_id.',
    }),
  });

  const enumValues: Record<string, readonly string[]> = {
    severity: SEVERITY_VALUES,
    category: CATEGORY_VALUES,
    owasp_category: OWASP_CATEGORY_VALUES,
    ...(exploit ? { status: STATUS_VALUES } : { confidence: CONFIDENCE_VALUES }),
  };

  const addFindingTool = defineTool({
    name: 'add_finding',
    label: 'Add Finding',
    description:
      'Record or update a single finding as structured data for report rendering and DB persistence. ' +
      'Calling again with an existing finding_id updates that finding in place (upsert). ' +
      'Validation failures return field-level errors directly; never submit placeholder/test payloads.',
    parameters: toolParameters,
    async execute(_toolCallId, rawInput) {
      if (!rawInput || typeof rawInput !== 'object' || Array.isArray(rawInput)) {
        rejectedCount++;
        return errorResult(
          'add_finding expects a JSON object argument containing all required finding fields.',
          'ValidationError',
          true,
          {
            missing_required_fields: requiredFields,
            invalid_fields: [{ field: 'root', message: 'Expected a JSON object.' }],
            required_fields: requiredFields,
            enum_values: enumValues,
          },
        );
      }

      const { normalized, parseErrors } = normalizeAddFindingInput(rawInput as Record<string, unknown>);

      // Hydrate from committed upstream *_exploit_collector.json and/or confined `evidence_refs`
      // BEFORE validation so the report agent never regurgitates PoC transcripts or source blocks.
      const hydratedRefs: ResolvedEvidenceRef[] = [];
      const hydratedLocations: CodeLocation[] = [];
      const shouldInherit = normalized.inherit_evidence !== false;
      if (exploit && shouldInherit && upstreamEvidenceIndex && parseErrors.length === 0) {
        const findingId = typeof normalized.finding_id === 'string' ? normalized.finding_id.trim() : '';
        const sourceFindingId =
          typeof normalized.source_finding_id === 'string' && normalized.source_finding_id.trim()
            ? normalized.source_finding_id.trim()
            : undefined;
        const upstream =
          'lookup' in upstreamEvidenceIndex && typeof upstreamEvidenceIndex.lookup === 'function'
            ? upstreamEvidenceIndex.lookup(findingId, sourceFindingId)
            : sourceFindingId
              ? upstreamEvidenceIndex.get(sourceFindingId)
              : findingId
                ? upstreamEvidenceIndex.get(findingId)
                : undefined;
        if (upstream) {
          if (isMissingOrInheritMarker(normalized.exploitation_steps)) {
            const steps = exploitStepsToStructuredSteps(upstream.exploitation_steps);
            if (steps.length > 0) normalized.exploitation_steps = steps;
          }
          if (isMissingOrInheritMarker(normalized.proof_of_impact)) {
            const items = markdownToStepItems(upstream.proof_of_impact);
            if (items.length > 0) normalized.proof_of_impact = items;
          }
          if (isMissingOrInheritMarker(normalized.prerequisites)) {
            normalized.prerequisites = upstream.prerequisites?.trim() || 'None';
          }
          if (isMissingOrInheritMarker(normalized.vulnerable_location) && upstream.vulnerable_location.trim()) {
            normalized.vulnerable_location = upstream.vulnerable_location.trim();
          }
          if (upstream.resolved_evidence_refs) {
            for (const r of upstream.resolved_evidence_refs) {
              hydratedRefs.push(r);
              if (r.kind === 'repo' && r.path) {
                hydratedLocations.push({
                  file: r.path,
                  start_line: r.start_line,
                  ...(r.end_line >= r.start_line ? { end_line: r.end_line } : {}),
                  role: 'sink',
                });
              }
            }
          }
          if (upstream.code_locations) {
            for (const loc of upstream.code_locations) {
              hydratedLocations.push({
                file: loc.workspace_relative_file_path,
                ...(loc.line_number !== null ? { start_line: loc.line_number } : {}),
                role: 'sink',
              });
            }
          }
        }
      }

      if (normalized.evidence_refs !== undefined && normalized.evidence_refs !== null && parseErrors.length === 0) {
        const rawRefs = normalized.evidence_refs;
        if (!Array.isArray(rawRefs)) {
          parseErrors.push({
            field: 'evidence_refs',
            message: 'evidence_refs must be an array of reference objects.',
            expected: NESTED_FIELD_HINTS.evidence_refs,
          });
        } else if (rawRefs.length > 0) {
          const validRefInputs: EvidenceRefInput[] = [];
          for (let i = 0; i < rawRefs.length; i += 1) {
            if (!Value.Check(EvidenceRefInputSchema, rawRefs[i])) {
              parseErrors.push({
                field: `evidence_refs.${i}`,
                message: 'Invalid evidence_refs item shape.',
                expected: NESTED_FIELD_HINTS.evidence_refs,
              });
            } else {
              validRefInputs.push(rawRefs[i] as EvidenceRefInput);
            }
          }
          if (parseErrors.length === 0 && validRefInputs.length > 0) {
            if (!evidenceResolver) {
              rejectedCount++;
              return errorResult(
                'evidence_refs cannot be resolved because no confined evidenceResolver is configured.',
                'ValidationError',
                true,
              );
            }
            const resolvedOutcome = await evidenceResolver.resolveAll(validRefInputs, 'proof_of_impact');
            if (!resolvedOutcome.ok) {
              rejectedCount++;
              return errorResult(
                `Failed to resolve evidence_refs:\n- ${resolvedOutcome.errors.join('\n- ')}`,
                'ValidationError',
                true,
              );
            }
            const appendedItems: StepItem[] = [];
            for (const item of resolvedOutcome.items) {
              hydratedRefs.push(item.resolved);
              appendedItems.push(...item.stepItems);
              if (item.codeLocation) {
                hydratedLocations.push(item.codeLocation);
              }
            }
            if (exploit) {
              const existingProof = Array.isArray(normalized.proof_of_impact)
                ? (normalized.proof_of_impact as StepItem[])
                : [];
              normalized.proof_of_impact = [...existingProof, ...appendedItems];
            } else {
              const existingNotes = Array.isArray(normalized.notes) ? (normalized.notes as StepItem[]) : [];
              normalized.notes = [...existingNotes, ...appendedItems];
            }
          }
        }
      }

      const { missingRequired, invalidFields } = collectInvalidFieldErrors(strictSchema, normalized);
      const parseErrorFields = new Set(parseErrors.map((e) => e.field));
      const mergedInvalidFields = [
        ...parseErrors,
        ...invalidFields.filter((e) => !parseErrorFields.has(topLevelFieldFromInstancePath(`/${e.field}`))),
      ];

      if (missingRequired.length > 0 || mergedInvalidFields.length > 0) {
        rejectedCount++;
        const availableUpstream =
          upstreamEvidenceIndex && upstreamEvidenceIndex.size > 0
            ? [...new Set(upstreamEvidenceIndex.keys())].slice(0, 12)
            : undefined;
        return errorResult(
          'add_finding validation failed: fix missing_required_fields / invalid_fields and retry directly (do not inspect source code).',
          'ValidationError',
          true,
          {
            missing_required_fields: missingRequired,
            invalid_fields: mergedInvalidFields,
            required_fields: requiredFields,
            enum_values: enumValues,
            ...(availableUpstream !== undefined && { available_upstream_finding_ids: availableUpstream }),
          },
        );
      }

      const cleaned = cleanInput(strictSchema, normalized as Static<typeof strictSchema>) as Record<string, unknown>;
      // Strip transport-only reference helper fields and reattach verified provenance/locations.
      delete cleaned.source_finding_id;
      delete cleaned.inherit_evidence;
      delete cleaned.evidence_refs;
      const typed = cleaned as AddFindingInput;
      const mergedRefs = dedupeResolvedRefs(hydratedRefs);
      if (mergedRefs.length > 0) {
        typed.resolved_evidence_refs = mergedRefs;
      }
      const mergedLocs = dedupeCodeLocations(hydratedLocations);
      if (mergedLocs.length > 0) {
        typed.code_locations = mergedLocs;
      }

      if (!allowPlaceholders) {
        const placeholderReasons = detectPlaceholderReasons(typed, exploit);
        if (placeholderReasons.length > 0) {
          rejectedCount++;
          return errorResult(
            'Placeholder or probe content is not allowed in add_finding. Provide complete real evidence from the deliverables.',
            'PlaceholderContentError',
            true,
            { reasons: placeholderReasons },
          );
        }
      }

      acceptedCount++;
      accountedUpstreamIds.add(typed.finding_id);
      if (typeof normalized.source_finding_id === 'string' && normalized.source_finding_id.trim().length > 0) {
        accountedUpstreamIds.add(normalized.source_finding_id.trim());
      }
      droppedRestatements.delete(typed.finding_id);

      const existingIdx = findings.findIndex((f) => f.finding_id === typed.finding_id);
      let revision = 1;
      let isUpdate = false;
      if (existingIdx >= 0) {
        findings[existingIdx] = typed;
        revision = (revisions.get(typed.finding_id) ?? 1) + 1;
        revisions.set(typed.finding_id, revision);
        isUpdate = true;
      } else {
        findings.push(typed);
        revisions.set(typed.finding_id, 1);
      }

      return successResult({
        ...(isUpdate ? { updated: [typed.finding_id] } : { added: [typed.finding_id] }),
        revision,
        ...computeUpstreamProgress(),
      });
    },
  });

  const dropRestatementTool = defineTool({
    name: 'drop_restatement',
    label: 'Drop Restatement',
    description:
      'Explicitly mark an upstream finding ID as a restatement/duplicate of an earlier canonical finding_id per the DROP rule, so it is tracked as intentionally excluded.',
    parameters: DropRestatementSchema,
    async execute(_toolCallId, rawInput) {
      if (!rawInput || typeof rawInput !== 'object' || Array.isArray(rawInput)) {
        return errorResult(
          'drop_restatement expects { finding_id, canonical_finding_id, reason }.',
          'ValidationError',
          true,
        );
      }
      const inputObj = rawInput as Record<string, unknown>;
      const findingId = typeof inputObj.finding_id === 'string' ? inputObj.finding_id.trim() : '';
      const canonicalId =
        typeof inputObj.canonical_finding_id === 'string' ? inputObj.canonical_finding_id.trim() : '';
      const reason = typeof inputObj.reason === 'string' ? inputObj.reason.trim() : '';
      if (!findingId || !canonicalId || !reason) {
        return errorResult(
          'drop_restatement requires non-empty finding_id, canonical_finding_id, and reason.',
          'ValidationError',
          true,
        );
      }
      if (findingId === canonicalId) {
        return errorResult(
          'finding_id and canonical_finding_id must be distinct.',
          'ValidationError',
          true,
        );
      }
      droppedRestatements.set(findingId, {
        finding_id: findingId,
        canonical_finding_id: canonicalId,
        reason,
      });
      accountedUpstreamIds.add(findingId);
      return successResult({
        dropped: findingId,
        canonical_finding_id: canonicalId,
        ...computeUpstreamProgress(),
      });
    },
  });

  const createCompletenessExtension = (maxNudges = 2): InlineExtension => {
    let nudgesUsed = 0;
    return {
      name: 'shannon-report-completeness',
      hidden: true,
      factory(pi) {
        pi.on('turn_end', (event) => {
          const msg = event.message as { role?: string; stopReason?: string } | undefined;
          if (
            msg?.role !== 'assistant' ||
            msg.stopReason === 'toolUse' ||
            msg.stopReason === 'error' ||
            msg.stopReason === 'aborted'
          ) {
            return undefined;
          }
          if (nudgesUsed >= maxNudges) {
            return undefined;
          }
          const unaccounted = getUnaccountedUpstreamIds();
          if (unaccounted.length === 0) {
            return undefined;
          }
          nudgesUsed += 1;
          return {
            entries: [
              {
                type: 'custom_message' as const,
                customType: 'shannon_report_completeness_nudge',
                content:
                  `[REPORT_COMPLETENESS_CHECK] ${unaccounted.length} upstream finding ID(s) have not yet been recorded or explicitly dropped as restatements: ${unaccounted.join(', ')}. ` +
                  'Before finishing, either call `add_finding` (with `inherit_evidence: true` to auto-copy upstream evidence) for each missed finding OR call `drop_restatement({ finding_id, canonical_finding_id, reason })` if it restates an already-recorded defect.',
                display: false,
              },
            ],
            continue: true,
          };
        });
      },
    };
  };

  return {
    tools: [addFindingTool, dropRestatementTool],
    getAll: (): AddFindingInput[] => [...findings],
    getDroppedRestatements: (): DroppedRestatementRecord[] => [...droppedRestatements.values()],
    getUnaccountedUpstreamIds,
    createCompletenessExtension,
    getStats: () => ({ acceptedCount, rejectedCount }),
  };
}
