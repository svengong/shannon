// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/** Launch-time check of the run limits. Mirrors apps/worker/src/types/run-limits.ts; keep the two in sync. */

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

export const LANE_INSTANCE_ENV = 'SHANNON_LANE_INSTANCES';

const MAX_CONCURRENCY_LIMIT = 12;
const MAX_AGENT_TIMEOUT_HOURS = 12;
const GLOBAL_LLM_CONCURRENCY_LIMIT = 64;
const PRE_RECON_CONCURRENCY_LIMIT = 5;
const RECON_CONCURRENCY_LIMIT = 6;
const CAPELLA_TRIAGE_CONCURRENCY_LIMIT = 12;
const CAPELLA_VERDICT_CONCURRENCY_LIMIT = 12;
const LANE_INSTANCE_LIMIT = 5;

function wholeNumberError(envName: string, max: number): string | undefined {
  const value = process.env[envName]?.trim() ?? '';
  if (value === '') return undefined;
  const parsed = Number(value);
  if (Number.isInteger(parsed) && parsed >= 1 && parsed <= max) return undefined;
  return `${envName} must be a whole number from 1 to ${max}.`;
}

/** The first invalid run limit's message, or undefined when all are valid. */
export function runLimitsError(): string | undefined {
  return (
    wholeNumberError(MAX_CONCURRENCY_ENV, MAX_CONCURRENCY_LIMIT) ??
    wholeNumberError(AGENT_TIMEOUT_ENV, MAX_AGENT_TIMEOUT_HOURS) ??
    wholeNumberError(GLOBAL_LLM_CONCURRENCY_ENV, GLOBAL_LLM_CONCURRENCY_LIMIT) ??
    wholeNumberError(PRE_RECON_CONCURRENCY_ENV, PRE_RECON_CONCURRENCY_LIMIT) ??
    wholeNumberError(RECON_CONCURRENCY_ENV, RECON_CONCURRENCY_LIMIT) ??
    wholeNumberError(CAPELLA_TRIAGE_CONCURRENCY_ENV, CAPELLA_TRIAGE_CONCURRENCY_LIMIT) ??
    wholeNumberError(CAPELLA_AUDIT_CONCURRENCY_ENV, CAPELLA_VERDICT_CONCURRENCY_LIMIT) ??
    wholeNumberError(CAPELLA_REVIEW_CONCURRENCY_ENV, CAPELLA_VERDICT_CONCURRENCY_LIMIT) ??
    wholeNumberError(CAPELLA_CRITIC_CONCURRENCY_ENV, CAPELLA_VERDICT_CONCURRENCY_LIMIT) ??
    wholeNumberError(CAPELLA_CONFIRM_CONCURRENCY_ENV, CAPELLA_VERDICT_CONCURRENCY_LIMIT) ??
    wholeNumberError(CAPELLA_CALIBRATE_CONCURRENCY_ENV, CAPELLA_VERDICT_CONCURRENCY_LIMIT) ??
    wholeNumberError(LANE_INSTANCE_ENV, LANE_INSTANCE_LIMIT) ??
    laneComboError()
  );
}

/**
 * Mirrors the worker's validateLaneCombo: lanes share one global session budget (`maxConcurrency`)
 * with up to `laneInstances` exploit sessions per category, so an explicit SHANNON_MAX_CONCURRENCY
 * below SHANNON_LANE_INSTANCES cannot honor the requested per-category width.
 */
function laneComboError(): string | undefined {
  const maxRaw = process.env[MAX_CONCURRENCY_ENV]?.trim() ?? '';
  const instancesRaw = process.env[LANE_INSTANCE_ENV]?.trim() ?? '';
  if (maxRaw === '' || instancesRaw === '') return undefined;
  const maxConcurrency = Number(maxRaw);
  const laneInstances = Number(instancesRaw);
  if (!Number.isInteger(maxConcurrency) || !Number.isInteger(laneInstances)) return undefined;
  if (laneInstances <= 1) return undefined;
  if (maxConcurrency >= laneInstances) return undefined;
  return (
    `${MAX_CONCURRENCY_ENV}=${maxRaw} is too small for ${LANE_INSTANCE_ENV}=${instancesRaw}: ` +
    `one sharded lane alone needs ${laneInstances} concurrent sessions, which would exceed the ` +
    `caller's limit. Raise ${MAX_CONCURRENCY_ENV} to at least ${laneInstances} or lower ` +
    `${LANE_INSTANCE_ENV}.`
  );
}
