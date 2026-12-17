// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * Per-scan limits for slow model servers. Pure, so safe in workflow code.
 * Mirrored by apps/cli/src/run-limits.ts; keep the two in sync.
 */

export const MAX_CONCURRENCY_ENV = 'SHANNON_MAX_CONCURRENCY';
export const AGENT_TIMEOUT_ENV = 'SHANNON_AGENT_TIMEOUT_HOURS';
export const GLOBAL_LLM_CONCURRENCY_ENV = 'SHANNON_GLOBAL_LLM_CONCURRENCY';
export const PRE_RECON_CONCURRENCY_ENV = 'SHANNON_PRE_RECON_CONCURRENCY';
export const RECON_CONCURRENCY_ENV = 'SHANNON_RECON_CONCURRENCY';
export const CAPELLA_TRIAGE_CONCURRENCY_ENV = 'SHANNON_CAPELLA_TRIAGE_CONCURRENCY';
export const CAPELLA_AUDIT_CONCURRENCY_ENV = 'SHANNON_CAPELLA_AUDIT_CONCURRENCY';
export const CAPELLA_REVIEW_CONCURRENCY_ENV = 'SHANNON_CAPELLA_REVIEW_CONCURRENCY';
export const CAPELLA_CRITIC_CONCURRENCY_ENV = 'SHANNON_CAPELLA_CRITIC_CONCURRENCY';
export const CAPELLA_CONFIRM_CONCURRENCY_ENV = 'SHANNON_CAPELLA_CONFIRM_CONCURRENCY';
export const CAPELLA_CALIBRATE_CONCURRENCY_ENV = 'SHANNON_CAPELLA_CALIBRATE_CONCURRENCY';

/** Upper bound accepted for Capella triage. */
export const CAPELLA_TRIAGE_CONCURRENCY_LIMIT = 12;
/** Upper bound accepted for Capella sharded verdict/audit stages (audit/review/critic/confirm/calibrate). */
export const CAPELLA_VERDICT_CONCURRENCY_LIMIT = 12;
/** Alias kept for backward compatibility with existing callers/tests. */
export const CAPELLA_REVIEW_CONCURRENCY_LIMIT = CAPELLA_VERDICT_CONCURRENCY_LIMIT;
/** Default concurrency for Capella critic/confirm/calibrate when unconfigured. */
export const CAPELLA_VERDICT_DEFAULT_CONCURRENCY = 4;

/** Process-wide turn-level LLM request concurrency limit & default. */
export const GLOBAL_LLM_CONCURRENCY_LIMIT = 64;
export const DEFAULT_GLOBAL_LLM_CONCURRENCY = 10;

/** Host-driven parallel task pool bounds & defaults for pre-recon / recon. */
export const PRE_RECON_CONCURRENCY_LIMIT = 5;
export const DEFAULT_PRE_RECON_CONCURRENCY = 5;
export const RECON_CONCURRENCY_LIMIT = 6;
export const DEFAULT_RECON_CONCURRENCY = 6;

export const LANE_INSTANCE_ENV = 'SHANNON_LANE_INSTANCES';
/** Upper bound for per-class lane instances (SHANNON_LANE_INSTANCES). */
export const LANE_INSTANCE_LIMIT = 5;
/** Default global lane session budget when sharded runs do not specify maxConcurrency. */
export const DEFAULT_SHARDED_LANE_CONCURRENCY = 10;
/**
 * Upper bound accepted for SHANNON_MAX_CONCURRENCY / concurrency.max_lanes when lane instances
 * are enabled. Instances across all classes plus the miscellaneous lane share this budget.
 */
export const GLOBAL_LANE_CONCURRENCY_LIMIT = 12;

/** The five class lanes plus the miscellaneous lane. */
export const PIPELINE_LANE_COUNT = 6;
/**
 * The maximum accepted for SHANNON_MAX_CONCURRENCY. Lane sharding raises the lane budget to
 * GLOBAL_LANE_CONCURRENCY_LIMIT in the workflow, so accept up to that same bound here; without
 * sharding the classic six-lane limit applies.
 */
export const MAX_CONCURRENCY_LIMIT = GLOBAL_LANE_CONCURRENCY_LIMIT;

/** Upper bounds keyed by config.yaml `concurrency.*` field name. */
export const CONCURRENCY_FIELD_LIMITS = {
  global_llm: GLOBAL_LLM_CONCURRENCY_LIMIT,
  max_lanes: MAX_CONCURRENCY_LIMIT,
  lane_instances: LANE_INSTANCE_LIMIT,
  pre_recon: PRE_RECON_CONCURRENCY_LIMIT,
  recon: RECON_CONCURRENCY_LIMIT,
  capella_triage: CAPELLA_TRIAGE_CONCURRENCY_LIMIT,
  capella_audit: CAPELLA_VERDICT_CONCURRENCY_LIMIT,
  capella_review: CAPELLA_VERDICT_CONCURRENCY_LIMIT,
  capella_critic: CAPELLA_VERDICT_CONCURRENCY_LIMIT,
  capella_confirm: CAPELLA_VERDICT_CONCURRENCY_LIMIT,
  capella_calibrate: CAPELLA_VERDICT_CONCURRENCY_LIMIT,
} as const;

export const DEFAULT_AGENT_TIMEOUT_MS = 2 * 60 * 60 * 1000;
const MAX_AGENT_TIMEOUT_HOURS = 12;

export type RunLimitParse<T> =
  | { readonly ok: true; readonly value: T | undefined }
  | { readonly ok: false; readonly error: string };

function parseWholeNumber(raw: string | undefined, envName: string, max: number): RunLimitParse<number> {
  const value = raw?.trim() ?? '';
  if (value === '') return { ok: true, value: undefined };
  const parsed = Number(value);
  if (!Number.isInteger(parsed) || parsed < 1 || parsed > max) {
    return { ok: false, error: `${envName} must be a whole number from 1 to ${max}.` };
  }
  return { ok: true, value: parsed };
}

export function parseMaxConcurrency(raw: string | undefined): RunLimitParse<number> {
  return parseWholeNumber(raw, MAX_CONCURRENCY_ENV, MAX_CONCURRENCY_LIMIT);
}

/** Process-wide turn-level LLM request concurrency cap. */
export function parseGlobalLlmConcurrency(raw: string | undefined): RunLimitParse<number> {
  return parseWholeNumber(raw, GLOBAL_LLM_CONCURRENCY_ENV, GLOBAL_LLM_CONCURRENCY_LIMIT);
}

/** Host-driven parallel task pool cap for pre-recon. */
export function parsePreReconConcurrency(raw: string | undefined): RunLimitParse<number> {
  return parseWholeNumber(raw, PRE_RECON_CONCURRENCY_ENV, PRE_RECON_CONCURRENCY_LIMIT);
}

/** Host-driven parallel task pool cap for recon. */
export function parseReconConcurrency(raw: string | undefined): RunLimitParse<number> {
  return parseWholeNumber(raw, RECON_CONCURRENCY_ENV, RECON_CONCURRENCY_LIMIT);
}

/** Cap on concurrent Capella triage sessions. */
export function parseCapellaTriageConcurrency(raw: string | undefined): RunLimitParse<number> {
  return parseWholeNumber(raw, CAPELLA_TRIAGE_CONCURRENCY_ENV, CAPELLA_TRIAGE_CONCURRENCY_LIMIT);
}

/** Cap on concurrent Capella audit sessions. */
export function parseCapellaAuditConcurrency(raw: string | undefined): RunLimitParse<number> {
  return parseWholeNumber(raw, CAPELLA_AUDIT_CONCURRENCY_ENV, CAPELLA_VERDICT_CONCURRENCY_LIMIT);
}

/** Instances per vulnerability-class lane (exploit-stage queue-ID sharding). */
export function parseLaneInstances(raw: string | undefined): RunLimitParse<number> {
  return parseWholeNumber(raw, LANE_INSTANCE_ENV, LANE_INSTANCE_LIMIT);
}

/** Cap on concurrent Capella review sessions (default CAPELLA_REVIEW_CONCURRENCY when unset). */
export function parseCapellaReviewConcurrency(raw: string | undefined): RunLimitParse<number> {
  return parseWholeNumber(raw, CAPELLA_REVIEW_CONCURRENCY_ENV, CAPELLA_VERDICT_CONCURRENCY_LIMIT);
}

/** Cap on concurrent Capella critic shards. */
export function parseCapellaCriticConcurrency(raw: string | undefined): RunLimitParse<number> {
  return parseWholeNumber(raw, CAPELLA_CRITIC_CONCURRENCY_ENV, CAPELLA_VERDICT_CONCURRENCY_LIMIT);
}

/** Cap on concurrent Capella confirm shards. */
export function parseCapellaConfirmConcurrency(raw: string | undefined): RunLimitParse<number> {
  return parseWholeNumber(raw, CAPELLA_CONFIRM_CONCURRENCY_ENV, CAPELLA_VERDICT_CONCURRENCY_LIMIT);
}

/** Cap on concurrent Capella calibrate shards. */
export function parseCapellaCalibrateConcurrency(raw: string | undefined): RunLimitParse<number> {
  return parseWholeNumber(raw, CAPELLA_CALIBRATE_CONCURRENCY_ENV, CAPELLA_VERDICT_CONCURRENCY_LIMIT);
}

/** Returns milliseconds. */
export function parseAgentTimeout(raw: string | undefined): RunLimitParse<number> {
  const hours = parseWholeNumber(raw, AGENT_TIMEOUT_ENV, MAX_AGENT_TIMEOUT_HOURS);
  if (!hours.ok || hours.value === undefined) return hours;
  return { ok: true, value: hours.value * 60 * 60 * 1000 };
}

export function limitedWorkers(poolDefault: number, maxConcurrency: number | undefined): number {
  if (maxConcurrency === undefined) return poolDefault;
  return Math.min(poolDefault, maxConcurrency);
}

/**
 * Cross-validates SHANNON_MAX_CONCURRENCY against SHANNON_LANE_INSTANCES. Lanes share one global
 * session budget (`maxConcurrency`, or `GLOBAL_LANE_CONCURRENCY_LIMIT` when unset) and each
 * category can claim up to `laneInstances` concurrent exploit sessions from it. Reject the
 * combination up front when an explicit `maxConcurrency` is below `laneInstances`, because a
 * single full-width category could never reach the per-category width the caller asked for.
 */
export function validateLaneCombo(
  maxConcurrency: number | undefined,
  laneInstances: number | undefined,
  labels: { readonly maxLabel?: string; readonly instancesLabel?: string } = {},
): RunLimitParse<true> {
  if (maxConcurrency === undefined || laneInstances === undefined || laneInstances <= 1) {
    return { ok: true, value: true };
  }
  const maxLabel = labels.maxLabel ?? MAX_CONCURRENCY_ENV;
  const instancesLabel = labels.instancesLabel ?? LANE_INSTANCE_ENV;
  if (maxConcurrency < laneInstances) {
    return {
      ok: false,
      error:
        `${maxLabel}=${maxConcurrency} is too small for ${instancesLabel}=${laneInstances}: ` +
        `one sharded lane alone needs ${laneInstances} concurrent sessions, which would exceed the ` +
        `caller's limit. Raise ${maxLabel} to at least ${laneInstances} or lower ` +
        `${instancesLabel}.`,
    };
  }
  return { ok: true, value: true };
}

export const CONCURRENCY_PROFILE_ENV = 'SHANNON_CONCURRENCY_PROFILE';
export type ConcurrencyProfileMode = 'auto' | 'cloud' | 'local-gpu';
export type ResolvedConcurrencyProfile = 'cloud' | 'local-gpu';

export const LOCAL_GPU_CONCURRENCY_DEFAULTS = Object.freeze({
  globalLlmConcurrency: 2,
  maxConcurrency: 2,
  preReconConcurrency: 2,
  reconConcurrency: 2,
  laneInstances: 2,
  capellaTriageWorkers: 2,
  capellaAuditWorkers: 2,
  capellaReviewWorkers: 2,
  capellaCriticWorkers: 2,
  capellaConfirmWorkers: 2,
  capellaCalibrateWorkers: 2,
});

function isRfc1918Ipv4(host: string): boolean {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (!m) return false;
  const a = Number(m[1]);
  const b = Number(m[2]);
  if (a === 10 || a === 127) return true;
  if (a === 192 && b === 168) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  return false;
}

/**
 * True when an LLM baseUrl targets a local / LAN inference server (llama.cpp, vLLM, Splash, Ollama)
 * where a single GPU's KV VRAM cache will thrash under default cloud concurrency.
 */
export function isLocalLlmBaseUrl(baseUrl?: string): boolean {
  const raw = baseUrl?.trim();
  if (!raw) return false;
  try {
    const parsed = new URL(raw);
    const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
    return (
      host === 'localhost' ||
      host === '::1' ||
      host === 'host.docker.internal' ||
      host.endsWith('.local') ||
      isRfc1918Ipv4(host)
    );
  } catch {
    return false;
  }
}

export function resolveConcurrencyProfile(
  rawProfile?: string,
  baseUrl?: string,
): ResolvedConcurrencyProfile {
  const normalized = rawProfile?.trim().toLowerCase();
  if (normalized === 'local-gpu' || normalized === 'local') return 'local-gpu';
  if (normalized === 'cloud') return 'cloud';
  return isLocalLlmBaseUrl(baseUrl) ? 'local-gpu' : 'cloud';
}
