import assert from 'node:assert/strict';
import { test } from 'node:test';

import {
  exploitAgentNameFor,
  isLaneInstanceKey,
  LANE_INSTANCE_CLASSES,
  laneInstance,
  laneInstanceCollectorName,
  laneInstanceKey,
  laneInstanceLogSlug,
  laneInstanceQueueName,
  parseLaneInstanceKey,
  playwrightSessionFor,
} from '../apps/worker/src/types/lane-instance.ts';

test('an instance key round-trips and rejects everything that is not one', () => {
  for (const vulnClass of LANE_INSTANCE_CLASSES) {
    const instance = laneInstance(vulnClass, 3);
    const key = laneInstanceKey(instance);
    assert.equal(key, `${vulnClass}-instance-3`);
    assert.equal(isLaneInstanceKey(key), true);
    assert.deepEqual(parseLaneInstanceKey(key), { vulnClass, index: 3 });
  }

  // A role name must never be mistaken for an instance, or a shard would resolve to the class row.
  for (const notAnInstance of [
    'injection-exploit',
    'injection-vuln',
    'report',
    'injection-instance-0',
    'injection-instance-01',
    'injection-instance-',
    'injection-instance-1x',
    'unknown-instance-1',
    'injection-instance-1 ',
  ]) {
    assert.equal(isLaneInstanceKey(notAnInstance), false, notAnInstance);
  }
});

test('an instance index must be a positive whole number', () => {
  assert.throws(() => laneInstance('injection', 0), /whole number from 1/);
  assert.throws(() => laneInstance('injection', -1), /whole number from 1/);
  assert.throws(() => laneInstance('injection', 1.5), /whole number from 1/);
  assert.throws(() => laneInstance('injection', Number.NaN), /whole number from 1/);
  assert.equal(laneInstance('injection', 1).index, 1);
});

test('concurrent instances of one class never share a browser session', () => {
  const sessions = LANE_INSTANCE_CLASSES.flatMap((vulnClass) =>
    [1, 2, 3, 4, 5].map((index) => playwrightSessionFor(laneInstance(vulnClass, index))),
  );
  assert.equal(new Set(sessions).size, sessions.length, 'every instance needs its own session');
  assert.equal(playwrightSessionFor(laneInstance('injection', 2)), 'agent-injection-2');
  // The miscellaneous class keeps the mapping's existing abbreviation.
  assert.equal(playwrightSessionFor(laneInstance('miscellaneous', 1)), 'agent-misc-1');
});

test('per-instance artifacts are named after the instance, not the class', () => {
  const injection1 = laneInstance('injection', 1);
  const injection2 = laneInstance('injection', 2);
  const xss1 = laneInstance('xss', 1);

  const names = [
    laneInstanceCollectorName(injection1),
    laneInstanceCollectorName(injection2),
    laneInstanceCollectorName(xss1),
    laneInstanceQueueName(injection1),
    laneInstanceQueueName(injection2),
    laneInstanceQueueName(xss1),
  ];
  assert.equal(new Set(names).size, names.length);

  // The class-level names are produced by the merge, so no instance may claim one.
  const classLevel = [
    'injection_exploit_collector.json',
    'injection_exploitation_queue.json',
    'injection_exploitation_evidence.md',
    'injection_exploit_receipt.json',
  ];
  for (const name of names) {
    assert.equal(classLevel.includes(name), false, `${name} looks like a class artifact`);
  }
  assert.equal(laneInstanceCollectorName(injection1), 'injection-instance-1_exploit_collector.json');
  assert.equal(laneInstanceQueueName(injection2), 'injection-instance-2_exploitation_queue.json');
});

test('the log slug is the instance key, so two shards never share a log file', () => {
  const slugs = LANE_INSTANCE_CLASSES.flatMap((vulnClass) =>
    [1, 2].map((index) => laneInstanceLogSlug(laneInstance(vulnClass, index))),
  );
  assert.equal(new Set(slugs).size, slugs.length);
  assert.equal(laneInstanceLogSlug(laneInstance('injection', 2)), 'injection-instance-2');
});

test('the role is derived from the class and carries no instance detail', () => {
  // Only the role reaches durable state, so it must be identical for every instance of a class.
  assert.equal(exploitAgentNameFor(laneInstance('injection', 1)), 'injection-exploit');
  assert.equal(exploitAgentNameFor(laneInstance('injection', 5)), 'injection-exploit');
  assert.equal(exploitAgentNameFor(laneInstance('miscellaneous', 2)), 'miscellaneous-exploit');
});
