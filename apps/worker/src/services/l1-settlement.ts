// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * L1 claim-settlement contract.
 *
 * The L1 vulnerability analysis is not a report that happens to mention caveats; every statement
 * it makes about a file, field, predicate or flow is a claim that has to be settled before the
 * agent may stop: `finding` (with evidence), `safe` (why it is safe AND which "not safe"
 * possibilities were ruled out), or `open` (no conclusion yet: the files and the question).
 *
 * Two host-side consequences, implemented around these pure helpers:
 *  1. A slice session that skipped any of the four deliverable tools has not settled anything —
 *     it is incomplete and is retried instead of being counted as submitted.
 *  2. Blind spots are open claims, not an ending: when in-scope open claims remain after the slice
 *     pool, the host runs ONE bounded settlement pass per class that receives the open claims and
 *     the asserted-safe vectors, and must settle them (finding, reasoned safe, or unresolved).
 */

/** The four collector tools every L1 slice must have called before its output counts as settled. */
export const L1_SETTLEMENT_REQUIRED_TOOLS = [
  'set_findings_summary',
  'set_strategic_intelligence',
  'set_safe_vectors',
  'set_blind_spots',
] as const;

export type L1SettlementRequiredTool = (typeof L1_SETTLEMENT_REQUIRED_TOOLS)[number];

/**
 * Returns the deliverable tools a slice session never called. `callStatus` comes straight from
 * `VulnCollector.getCallStatus()`; anything other than `'called'` (e.g. `'skipped'`, missing)
 * counts as not settled.
 */
export function missingL1DeliverableTools(callStatus: Readonly<Record<string, string>> | undefined): string[] {
  if (callStatus === undefined) return [...L1_SETTLEMENT_REQUIRED_TOOLS];
  return L1_SETTLEMENT_REQUIRED_TOOLS.filter((tool) => callStatus[tool] !== 'called');
}

export interface L1OpenClaim {
  readonly heading: string;
  readonly description: string;
}

export interface L1SafeClaim {
  readonly subject: string;
  readonly location: string;
  readonly defense_mechanism: string;
}

export interface L1SettlementInputs {
  readonly openClaims: readonly L1OpenClaim[];
  readonly safeClaims: readonly L1SafeClaim[];
}

interface CollectorDataLike {
  readonly blind_spots?: {
    readonly items?: readonly { readonly heading?: unknown; readonly description?: unknown }[];
  };
  readonly safe_vectors?: {
    readonly vectors?: readonly {
      readonly subject?: unknown;
      readonly location?: unknown;
      readonly defense_mechanism?: unknown;
    }[];
  };
}

function asText(value: unknown): string {
  return typeof value === 'string' ? value.trim() : value === undefined || value === null ? '' : String(value);
}

/** Extract the claims a settlement pass has to settle from merged collector data. */
export function collectL1SettlementInputs(collectorData: CollectorDataLike): L1SettlementInputs {
  const openClaims: L1OpenClaim[] = [];
  for (const item of collectorData.blind_spots?.items ?? []) {
    const heading = asText(item.heading);
    const description = asText(item.description);
    if (heading === '' && description === '') continue;
    openClaims.push({ heading: heading || description.slice(0, 80), description });
  }
  const safeClaims: L1SafeClaim[] = [];
  for (const vector of collectorData.safe_vectors?.vectors ?? []) {
    const subject = asText(vector.subject);
    const location = asText(vector.location);
    const defense = asText(vector.defense_mechanism);
    if (subject === '' && location === '' && defense === '') continue;
    safeClaims.push({ subject, location, defense_mechanism: defense });
  }
  return { openClaims, safeClaims };
}

/**
 * One bounded settlement session per class. The prompt is deliberately generic: it does not name
 * the target, a file, a symbol or a vulnerability class — it only restates the claim contract.
 */
export function buildL1SettlementPrompt(vulnClass: string, inputs: L1SettlementInputs): string {
  const openLines =
    inputs.openClaims.length === 0
      ? '(none)'
      : inputs.openClaims.map((claim, i) => `${i + 1}. ${claim.heading} — ${claim.description}`).join('\n');
  const safeLines =
    inputs.safeClaims.length === 0
      ? '(none)'
      : inputs.safeClaims
          .map((claim, i) => `${i + 1}. ${claim.subject} @ ${claim.location} — ${claim.defense_mechanism}`)
          .join('\n');
  return [
    `# Claim settlement pass — ${vulnClass}`,
    '',
    'A previous analysis pass left the claims below. Settle them; do not repeat the full audit.',
    '',
    '## Open claims (blind spots — no conclusion yet)',
    openLines,
    '',
    '## Safe claims asserted by the previous pass (treat each as unproven until the reasoning rules out the alternatives)',
    safeLines,
    '',
    'For each open claim and each safe claim:',
    '- If it is a genuine vulnerability, submit it as a finding through `submit_exploitation_queue`.',
    '- If it is safe, record it in `set_safe_vectors` and state WHY it is safe and which "not safe" possibilities you ruled out. Read the cited code first — a bare assertion is not a settlement.',
    '- If it cannot be settled within a few reads (or is only a scope disclaimer such as "no live exploitation in L1"), keep it as a blind spot in `set_blind_spots`.',
    '',
    'Finish by calling `submit_exploitation_queue` once (an empty list is allowed), `set_safe_vectors`, `set_blind_spots` and `set_findings_summary`. Keep this pass short.',
  ].join('\n');
}

export interface L1SettlementSummary {
  /** Open claims (blind spots) handed to the settlement pass. */
  readonly openClaims: number;
  /** Safe claims handed to the settlement pass for a second look. */
  readonly safeClaims: number;
  /** Whether a settlement pass completed and its output is in the merged result. */
  readonly settled: boolean;
  /** New findings the settlement pass submitted. */
  readonly findingsFromSettlement: number;
  /** Safe claims the settlement pass still vouches for. */
  readonly safeClaimsAfterSettlement: number;
  /** Blind spots left unresolved after the settlement pass. */
  readonly unresolvedBlindSpots: number;
}
