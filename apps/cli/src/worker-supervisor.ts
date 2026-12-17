// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * Keeps a followed scan alive when its worker container disappears.
 *
 * Temporal keeps the workflow and its pending activities after the worker dies, but nothing can
 * make progress until a worker polls the task queue again. The CLI is the only actor still running
 * at that point, so it probes the container and re-attaches it (`docker start`, or a respawn when
 * the container was removed outright). Restarts are bounded: a worker that dies twice for the same
 * reason is an operator problem, not something to loop on.
 *
 * Pure logic with injected effects so the failure paths are testable without Docker or Temporal.
 */

/** What the container probe saw. `unknown` is "could not tell", never "guess and act". */
export type WorkerProbe = 'running' | 'stopped' | 'gone' | 'unknown';

export type SupervisorLogLevel = 'info' | 'warn' | 'error';

export interface WorkerSupervisorDeps {
  readonly probeWorker: () => WorkerProbe | Promise<WorkerProbe>;
  /** Whether the scan workflow is still open (running/paused). Errors must resolve to "assume open". */
  readonly isWorkflowOpen: () => boolean | Promise<boolean>;
  /** Re-attach the worker. Returns true when a worker is polling again. */
  readonly restartWorker: () => boolean | Promise<boolean>;
  readonly log: (message: string, level?: SupervisorLogLevel) => void;
}

export interface WorkerSupervisorOptions {
  readonly intervalMs?: number;
  /** Ignore misses this soon after launch: the container is still pulling/starting up. */
  readonly graceMs?: number;
  readonly maxRestarts?: number;
  readonly now?: () => number;
  readonly setIntervalFn?: (callback: () => void, ms: number) => unknown;
  readonly clearIntervalFn?: (handle: unknown) => void;
}

export interface WorkerSupervisorStats {
  /** Successful recoveries. */
  readonly restarts: number;
  /** Restart attempts that returned no worker. */
  readonly failures: number;
  /** Attempts spent against the restart budget (successes + failures). */
  readonly attempts: number;
  readonly stopped: boolean;
  readonly reason?: string;
}

export interface WorkerSupervisor {
  /** Run one supervision pass. Exposed for tests and for callers that already poll on a timer. */
  readonly tick: () => Promise<void>;
  readonly stop: () => void;
  readonly stats: () => WorkerSupervisorStats;
}

export const DEFAULT_SUPERVISOR_INTERVAL_MS = 5_000;
export const DEFAULT_SUPERVISOR_GRACE_MS = 20_000;
export const DEFAULT_SUPERVISOR_MAX_RESTARTS = 3;

export function startWorkerSupervisor(
  deps: WorkerSupervisorDeps,
  options: WorkerSupervisorOptions = {},
): WorkerSupervisor {
  const intervalMs = options.intervalMs ?? DEFAULT_SUPERVISOR_INTERVAL_MS;
  const graceMs = options.graceMs ?? DEFAULT_SUPERVISOR_GRACE_MS;
  const maxRestarts = options.maxRestarts ?? DEFAULT_SUPERVISOR_MAX_RESTARTS;
  const now = options.now ?? Date.now;
  const setIntervalFn =
    options.setIntervalFn ?? ((callback: () => void, ms: number) => setInterval(callback, ms));
  const clearIntervalFn =
    options.clearIntervalFn ?? ((handle: unknown) => clearInterval(handle as NodeJS.Timeout));

  const startedAt = now();
  let restarts = 0;
  let failures = 0;
  // The budget caps attempts, not successes: a recovery that keeps failing must stop too,
  // otherwise a permanently broken container would be retried forever.
  let attempts = 0;
  let stopped = false;
  let reason: string | undefined;
  let busy = false;
  let handle: unknown;

  const stop = (why: string): void => {
    if (stopped) return;
    stopped = true;
    reason = why;
    if (handle !== undefined) clearIntervalFn(handle);
  };

  async function tick(): Promise<void> {
    if (stopped || busy) return;
    busy = true;
    try {
      const probe = await deps.probeWorker();
      // `running` is the steady state; `unknown` means the probe itself failed, so a missing worker
      // is not proven and restarting could duplicate a healthy one.
      if (probe === 'running' || probe === 'unknown') return;
      if (now() - startedAt < graceMs) return;

      if (!(await deps.isWorkflowOpen())) {
        deps.log('worker supervisor: scan is no longer running; not restarting the worker', 'info');
        stop('workflow-closed');
        return;
      }

      if (attempts >= maxRestarts) {
        deps.log(
          `worker supervisor: restart budget exhausted (${attempts}/${maxRestarts} attempts, ${restarts} recovered); the scan is parked — restart it manually`,
          'error',
        );
        stop('restart-budget-exhausted');
        return;
      }

      attempts += 1;
      const resumed = await deps.restartWorker();
      if (resumed) {
        restarts += 1;
        deps.log(
          `worker supervisor: worker was ${probe}; recovered (attempt ${attempts}/${maxRestarts}) — the workflow resumes from its last checkpoint`,
          'warn',
        );
      } else {
        failures += 1;
        deps.log(
          `worker supervisor: recovery attempt failed (attempt ${attempts}/${maxRestarts}, ${restarts} recovered)`,
          'error',
        );
      }
    } catch (error) {
      failures += 1;
      const detail = error instanceof Error ? error.message : String(error);
      deps.log(`worker supervisor: supervision pass failed: ${detail}`, 'error');
    } finally {
      busy = false;
    }
  }

  handle = setIntervalFn(() => {
    void tick();
  }, intervalMs);
  if (typeof handle === 'object' && handle !== null && 'unref' in handle) {
    (handle as { unref?: () => void }).unref?.();
  }

  return {
    tick,
    stop: () => stop('stopped-by-caller'),
    stats: () => ({ restarts, failures, attempts, stopped, ...(reason !== undefined && { reason }) }),
  };
}

/** Map `docker inspect -f '{{.State.Running}}'` output onto a probe result. */
export function classifyDockerInspect(exitCode: number, stdout: string): WorkerProbe {
  if (exitCode !== 0) return 'gone';
  const value = stdout.trim();
  if (value === 'true') return 'running';
  if (value === 'false') return 'stopped';
  return 'unknown';
}
