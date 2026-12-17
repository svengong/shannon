import assert from 'node:assert/strict';
import test from 'node:test';

import { createAssistantMessageEventStream } from '../apps/worker/node_modules/@earendil-works/pi-ai/dist/utils/event-stream.js';
import { GlobalLlmGate, wrapModelRuntimeWithLlmGate } from '../apps/worker/dist/ai/llm-concurrency-gate.js';

function fakeModel(id = 'mock-model') {
  return {
    id,
    name: id,
    api: 'anthropic-messages',
    provider: 'anthropic',
    baseUrl: 'http://127.0.0.1:0',
    reasoning: false,
    input: ['text'],
    cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
    contextWindow: 128000,
    maxTokens: 4096,
  };
}

function okMessage(model, text = 'ok') {
  return {
    role: 'assistant',
    content: [{ type: 'text', text }],
    api: model.api,
    provider: model.provider,
    model: model.id,
    usage: {
      input: 1,
      output: 1,
      cacheRead: 0,
      cacheWrite: 0,
      totalTokens: 2,
      cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0 },
    },
    stopReason: 'stop',
    timestamp: Date.now(),
  };
}

test('GlobalLlmGate enforces peak concurrency <= limit across parallel turns', async () => {
  const gate = new GlobalLlmGate(3);
  let active = 0;
  let peak = 0;

  const runtime = wrapModelRuntimeWithLlmGate(
    {
      stream(model) {
        const s = createAssistantMessageEventStream();
        active += 1;
        peak = Math.max(peak, active);
        setTimeout(() => {
          active -= 1;
          const msg = okMessage(model);
          s.push({ type: 'done', reason: 'stop', message: msg });
          s.end(msg);
        }, 20);
        return s;
      },
      streamSimple(model) {
        return this.stream(model, { messages: [] });
      },
    },
    gate,
  );

  const m = fakeModel();
  const calls = Array.from({ length: 10 }, () => runtime.stream(m, { messages: [] }).result());
  const results = await Promise.all(calls);
  assert.equal(results.length, 10);
  assert.ok(peak <= 3, `expected peak <= 3, got ${peak}`);
  assert.equal(gate.snapshot().inFlight, 0);
  assert.equal(gate.snapshot().totalAcquired, 10);
});

test('GlobalLlmGate releases permit after HTTP turn so nested task-style calls do not deadlock at limit=1', async () => {
  const gate = new GlobalLlmGate(1);
  const runtime = wrapModelRuntimeWithLlmGate(
    {
      stream(model, context) {
        const s = createAssistantMessageEventStream();
        setTimeout(() => {
          const msg = okMessage(model, `reply:${context.messages.length}`);
          s.push({ type: 'done', reason: 'stop', message: msg });
          s.end(msg);
        }, 5);
        return s;
      },
      streamSimple(model, context) {
        const s = createAssistantMessageEventStream();
        setTimeout(() => {
          const msg = okMessage(model, `simple:${context.messages.length}`);
          s.push({ type: 'done', reason: 'stop', message: msg });
          s.end(msg);
        }, 5);
        return s;
      },
    },
    gate,
  );

  const m = fakeModel();
  // Parent turn 1 (requests a tool call) -> waits on child turns -> Parent turn 2
  const firstTurn = await runtime.streamSimple(m, { messages: [] }).result();
  assert.equal(firstTurn.stopReason, 'stop');
  assert.equal(gate.snapshot().inFlight, 0);

  // Now simulate 3 child turns running while parent session waits (turn 1 already released its permit!)
  const childResults = await Promise.all([
    runtime.streamSimple(m, { messages: [{ role: 'user', content: 'c1', timestamp: 1 }] }).result(),
    runtime.streamSimple(m, { messages: [{ role: 'user', content: 'c2', timestamp: 2 }] }).result(),
    runtime.streamSimple(m, { messages: [{ role: 'user', content: 'c3', timestamp: 3 }] }).result(),
  ]);
  assert.equal(childResults.length, 3);
  const secondTurn = await runtime.streamSimple(m, { messages: [] }).result();
  assert.equal(secondTurn.stopReason, 'stop');
  assert.equal(gate.snapshot().inFlight, 0);
  assert.equal(gate.snapshot().peakInFlight, 1);
});

test('GlobalLlmGate reuses permit on recursive streamSimple (virtual model routing) even at limit=1', async () => {
  const gate = new GlobalLlmGate(1);
  const runtime = wrapModelRuntimeWithLlmGate(
    {
      stream(model) {
        const s = createAssistantMessageEventStream();
        setTimeout(() => {
          const msg = okMessage(model);
          s.push({ type: 'done', reason: 'stop', message: msg });
          s.end(msg);
        }, 5);
        return s;
      },
      streamSimple(model, context, options) {
        if (model.id === 'virtual-router') {
          return this.streamSimple(fakeModel('physical-model'), context, options);
        }
        const s = createAssistantMessageEventStream();
        setTimeout(() => {
          const msg = okMessage(model);
          s.push({ type: 'done', reason: 'stop', message: msg });
          s.end(msg);
        }, 5);
        return s;
      },
    },
    gate,
  );

  const msg = await runtime.streamSimple(fakeModel('virtual-router'), { messages: [] }).result();
  assert.equal(msg.model, 'physical-model');
  assert.equal(gate.snapshot().totalAcquired, 1);
  assert.equal(gate.snapshot().inFlight, 0);
});

test('GlobalLlmGate cleans up aborted waiters without leaking permits', async () => {
  const gate = new GlobalLlmGate(1);
  let releaseFirst;
  const firstBlocked = new Promise((resolve) => {
    releaseFirst = resolve;
  });

  const runtime = wrapModelRuntimeWithLlmGate(
    {
      stream(model) {
        const s = createAssistantMessageEventStream();
        void firstBlocked.then(() => {
          const msg = okMessage(model);
          s.push({ type: 'done', reason: 'stop', message: msg });
          s.end(msg);
        });
        return s;
      },
      streamSimple(model, context, options) {
        return this.stream(model, context, options);
      },
    },
    gate,
  );

  const m = fakeModel();
  const p1 = runtime.stream(m, { messages: [] }).result();
  await new Promise((r) => setTimeout(r, 10));

  const ac = new AbortController();
  const p2 = runtime.stream(m, { messages: [] }, { signal: ac.signal }).result();
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(gate.snapshot().queued, 1);

  ac.abort(new Error('cancelled-by-test'));
  const abortedMsg = await p2;
  assert.equal(abortedMsg.stopReason, 'aborted');
  assert.equal(gate.snapshot().queued, 0);

  releaseFirst();
  const msg1 = await p1;
  assert.equal(msg1.stopReason, 'stop');
  assert.equal(gate.snapshot().inFlight, 0);
});

test('GlobalLlmGate does not leak permits when innerStream calls end() without a result or terminal event', async () => {
  const gate = new GlobalLlmGate(1);
  const runtime = wrapModelRuntimeWithLlmGate(
    {
      stream() {
        const s = createAssistantMessageEventStream();
        setTimeout(() => {
          s.end(); // Intentionally no done event and no result passed!
        }, 5);
        return s;
      },
      streamSimple(model, context, options) {
        return this.stream(model, context, options);
      },
    },
    gate,
  );

  const m = fakeModel();
  const msg = await runtime.stream(m, { messages: [] }).result();
  assert.equal(msg.stopReason, 'error');
  assert.match(msg.errorMessage ?? '', /without a terminal event or result/);
  assert.equal(gate.snapshot().inFlight, 0);
});

test('GlobalLlmGate supports dynamic setLimit, multi-gate ALS isolation, and pre-aborted signals', async () => {
  const gateA = new GlobalLlmGate(1);
  const gateB = new GlobalLlmGate(1);
  const m = fakeModel();

  // Gate B inside Gate A must still acquire its own slot cleanly (ALS scoped per instance).
  let gateBInFlightInsideA = -1;
  const runtimeB = wrapModelRuntimeWithLlmGate(
    {
      stream(model) {
        const s = createAssistantMessageEventStream();
        setTimeout(() => {
          gateBInFlightInsideA = gateB.snapshot().inFlight;
          const msg = okMessage(model);
          s.push({ type: 'done', reason: 'stop', message: msg });
          s.end(msg);
        }, 5);
        return s;
      },
      streamSimple(model, context, options) {
        return this.stream(model, context, options);
      },
    },
    gateB,
  );

  const runtimeA = wrapModelRuntimeWithLlmGate(
    {
      stream() {
        return runtimeB.stream(m, { messages: [] });
      },
      streamSimple(model, context, options) {
        return this.stream(model, context, options);
      },
    },
    gateA,
  );

  const nestedRes = await runtimeA.stream(m, { messages: [] }).result();
  assert.equal(nestedRes.stopReason, 'stop');
  assert.equal(gateBInFlightInsideA, 1);
  assert.equal(gateA.snapshot().inFlight, 0);
  assert.equal(gateB.snapshot().inFlight, 0);

  // Dynamic setLimit wakes queued waiters when raised.
  let releaseBlocker;
  const blocker = new Promise((resolve) => {
    releaseBlocker = resolve;
  });
  const gatedRuntime = wrapModelRuntimeWithLlmGate(
    {
      stream(model) {
        const s = createAssistantMessageEventStream();
        void blocker.then(() => {
          const msg = okMessage(model);
          s.push({ type: 'done', reason: 'stop', message: msg });
          s.end(msg);
        });
        return s;
      },
      streamSimple(model, context, options) {
        return this.stream(model, context, options);
      },
    },
    gateA,
  );
  const p1 = gatedRuntime.stream(m, { messages: [] }).result();
  const p2 = gatedRuntime.stream(m, { messages: [] }).result();
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(gateA.snapshot().inFlight, 1);
  assert.equal(gateA.snapshot().queued, 1);
  gateA.setLimit(2);
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(gateA.snapshot().inFlight, 2);
  assert.equal(gateA.snapshot().queued, 0);
  releaseBlocker();
  await Promise.all([p1, p2]);

  // Pre-aborted signal fails immediately without acquiring.
  const preAborted = new AbortController();
  preAborted.abort(new Error('pre-aborted'));
  const preRes = await gatedRuntime.stream(m, { messages: [] }, { signal: preAborted.signal }).result();
  assert.equal(preRes.stopReason, 'aborted');
  assert.equal(gateA.snapshot().inFlight, 0);
});
