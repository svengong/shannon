import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

const {
  buildL1SettlementPrompt,
  collectL1SettlementInputs,
  missingL1DeliverableTools,
  L1_SETTLEMENT_REQUIRED_TOOLS,
} = await import('../apps/worker/dist/services/l1-settlement.js');

describe('L1 claim settlement contract (host helpers)', () => {
  it('treats a slice that skipped any deliverable tool as incomplete', () => {
    assert.deepEqual(missingL1DeliverableTools(undefined), [...L1_SETTLEMENT_REQUIRED_TOOLS]);
    const allCalled = Object.fromEntries(L1_SETTLEMENT_REQUIRED_TOOLS.map((t) => [t, 'called']));
    assert.deepEqual(missingL1DeliverableTools(allCalled), []);
    assert.deepEqual(missingL1DeliverableTools({ ...allCalled, set_blind_spots: 'skipped' }), ['set_blind_spots']);
    assert.deepEqual(missingL1DeliverableTools({ ...allCalled, set_safe_vectors: 'skipped', set_blind_spots: 'skipped' }), [
      'set_safe_vectors',
      'set_blind_spots',
    ]);
  });

  it('collects open claims (blind spots) and asserted-safe claims from merged collector data', () => {
    const inputs = collectL1SettlementInputs({
      blind_spots: {
        items: [
          { heading: 'WebSocket transport unverified', description: 'gqlgen internals not inspected' },
          { heading: '   ', description: '' },
        ],
      },
      safe_vectors: {
        vectors: [
          { subject: 'query X', location: 'a.go:10', defense_mechanism: 'owner filter' },
          { subject: '', location: '', defense_mechanism: '' },
        ],
      },
    });
    assert.equal(inputs.openClaims.length, 1);
    assert.equal(inputs.openClaims[0].heading, 'WebSocket transport unverified');
    assert.equal(inputs.safeClaims.length, 1);
    assert.equal(inputs.safeClaims[0].location, 'a.go:10');
  });

  it('builds a generic settlement prompt that restates the contract and lists every claim', () => {
    const prompt = buildL1SettlementPrompt('authz', {
      openClaims: [{ heading: 'open one', description: 'question one' }],
      safeClaims: [{ subject: 'subject one', location: 'x.go:1', defense_mechanism: 'because reasons' }],
    });
    assert.match(prompt, /Claim settlement pass — authz/);
    assert.match(prompt, /open one — question one/);
    assert.match(prompt, /subject one @ x\.go:1 — because reasons/);
    assert.match(prompt, /why it is safe/i);
    assert.match(prompt, /ruled out/i);
    assert.match(prompt, /submit_exploitation_queue/);
    assert.match(prompt, /set_safe_vectors/);
    assert.match(prompt, /set_blind_spots/);
    // Empty lists are explicit, not omitted, so a session never has to guess.
    const empty = buildL1SettlementPrompt('xss', { openClaims: [], safeClaims: [] });
    assert.match(empty, /\(none\)/);
    assert.equal((empty.match(/\(none\)/g) ?? []).length, 2);
  });

  it('does not special-case a target, file, symbol or vulnerability type in the settlement prompt', () => {
    const prompt = buildL1SettlementPrompt('authz', { openClaims: [], safeClaims: [] });
    assert.doesNotMatch(prompt, /photoview|Album\.shares|ShareToken|Owner\.admin|AuthWebsocketInit/i);
  });
});
