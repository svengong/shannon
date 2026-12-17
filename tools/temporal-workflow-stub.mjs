// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * A simulated Temporal workflow runtime, just large enough to run the real `pentestPipeline`
 * function against simulated activities.
 *
 * The point is not to re-implement Temporal. It is to keep the workflow source in the test: the
 * sequencing that decides whether a scan reaches the report phase — and which activities it must
 * therefore have registered — is only visible by executing it. Mocking at the activity boundary
 * preserves that; mocking the workflow would not.
 *
 * Every proxied activity call is recorded, and each name is answered from the response table the
 * test installs, so a test can assert both the ORDER (`class phase ended, report phase began`) and
 * the ABSENCE of a call (`a default run never asks for lane cleanup`).
 */

const runtime = {
  calls: [],
  responses: new Map(),
  patches: new Map(),
  info: {
    workflowId: 'simulated-workflow',
    runId: 'simulated-run',
    taskQueue: 'simulated-queue',
    workflowType: 'pentestPipeline',
    namespace: 'default',
    attempt: 1,
    historyLength: 0,
    unsafe: { isReplaying: false },
  },
};

/** Install a fresh response table and clear the recorded call list. */
export function resetSimulation(responses = {}, options = {}) {
  runtime.calls = [];
  runtime.responses = new Map(Object.entries(responses));
  runtime.patches = new Map(Object.entries(options.patches ?? {}));
}

export function patched(patchId) {
  return runtime.patches.has(patchId) ? Boolean(runtime.patches.get(patchId)) : true;
}

/** The activity names dispatched so far, in order. */
export function recordedCalls() {
  return [...runtime.calls];
}

export const ActivityCancellationType = Object.freeze({
  TRY_CANCEL: 'TRY_CANCEL',
  WAIT_CANCELLATION_COMPLETED: 'WAIT_CANCELLATION_COMPLETED',
  ABANDON: 'ABANDON',
});

export const ChildWorkflowCancellationType = Object.freeze({
  TRY_CANCEL: 'TRY_CANCEL',
  WAIT_CANCELLATION_COMPLETED: 'WAIT_CANCELLATION_COMPLETED',
  ABANDON: 'ABANDON',
});

export class ApplicationFailure extends Error {
  constructor(message, type = 'UnknownError', nonRetryable = false, details) {
    super(message);
    this.name = 'ApplicationFailure';
    this.type = type;
    this.nonRetryable = nonRetryable;
    this.details = details;
  }

  static nonRetryable(message, type, details) {
    return new ApplicationFailure(message, type, true, details);
  }

  static retryable(message, type, details) {
    return new ApplicationFailure(message, type, false, details);
  }

  static create({ message, type, nonRetryable, details }) {
    return new ApplicationFailure(message, type, nonRetryable ?? false, details);
  }
}

export const CancellationScope = {
  current: () => ({ cancelled: false }),
  cancellable: (fn) => fn(),
  nonCancellable: { run: (fn) => fn() },
};

const noop = () => {};

export const log = { debug: noop, info: noop, warn: noop, error: noop, trace: noop };

export const setHandler = noop;

export const workflowInfo = () => runtime.info;

export const isCancellation = () => false;

export async function executeChild(source, options) {
  runtime.calls.push('executeChild');
  const handler = runtime.responses.get('__child');
  if (handler === undefined) throw new Error('simulation has no child-workflow response installed');
  return handler(source, options);
}

export const getExternalWorkflowHandle = () => ({
  cancel: async () => {},
  signal: async () => {},
  query: async () => undefined,
});

export function proxyActivities() {
  return new Proxy(
    {},
    {
      get(_target, property) {
        return async (...args) => {
          const name = String(property);
          runtime.calls.push(name);
          const handler = runtime.responses.get(name);
          return handler === undefined ? undefined : handler(...args);
        };
      },
    },
  );
}

export const condition = async () => true;
export const sleep = async () => {};
export const defineQuery = () => ({ type: 'query', name: 'query' });
export const defineSignal = () => ({ type: 'signal', name: 'signal' });
