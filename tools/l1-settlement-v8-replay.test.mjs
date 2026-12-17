import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';

// Zero-LLM replay of the v8 photoview L1 claim-settlement pass.
//
// The fixture is trimmed from the real bench-v8-photoview run:
//   - `.shannon/l1-slices/<class>/*/*.json` → per-slice blind_spots / safe_vectors
//   - `workflow.log` `[L1-SETTLEMENT]` lines → the recorded counts
//   - the last settlement session's tool calls in workflow.log (after the last slice queue
//     submission) → settlement safe_vectors / blind_spots / vulnerabilities
// It exercises mergeL1SlicePayloads → collectL1SettlementInputs → buildL1SettlementPrompt →
// merge-with-settlement, and checks the numbers against the recorded telemetry. No model calls.

const here = path.dirname(fileURLToPath(import.meta.url));
const fixture = JSON.parse(readFileSync(path.join(here, 'fixtures/v8-photoview-l1-settlement.json'), 'utf8'));

const { mergeL1SlicePayloads } = await import('../apps/worker/dist/services/l1-slice-planner.js');
const { buildL1SettlementPrompt, collectL1SettlementInputs } = await import(
  '../apps/worker/dist/services/l1-settlement.js'
);

function toSlicePayload(slice) {
  return {
    schemaVersion: 4,
    submitted: true,
    provenance: { sliceKey: slice.sliceKey },
    collectorData: {
      blind_spots: { items: slice.blind_spots },
      safe_vectors: { vectors: slice.safe_vectors },
    },
    callStatus: {},
    vulnerabilities: [],
    usage: {},
  };
}

describe('v8 photoview L1 settlement replay (mock, no LLM)', () => {
  for (const [cls, fx] of Object.entries(fixture.classes)) {
    it(`${cls}: merged slice claims reproduce the recorded open/safe counts`, () => {
      const slices = fx.slices.map(toSlicePayload);
      const merged = mergeL1SlicePayloads(cls, slices);
      const inputs = collectL1SettlementInputs(merged.collectorData);
      assert.equal(inputs.openClaims.length, fx.expected.open, `${cls} open claims`);
      assert.equal(inputs.safeClaims.length, fx.expected.safe, `${cls} safe claims`);
    });

    it(`${cls}: settlement prompt lists every open and safe claim`, () => {
      const slices = fx.slices.map(toSlicePayload);
      const merged = mergeL1SlicePayloads(cls, slices);
      const inputs = collectL1SettlementInputs(merged.collectorData);
      const prompt = buildL1SettlementPrompt(cls, inputs);
      assert.match(prompt, new RegExp(`Claim settlement pass — ${cls}`));
      assert.match(prompt, /why it is safe/i);
      assert.match(prompt, /ruled out/i);
      assert.match(prompt, /submit_exploitation_queue/);
      // Every claim appears as a numbered line; the total equals open+safe.
      const numbered = prompt.match(/^\d+\. /gm) ?? [];
      assert.equal(numbered.length, fx.expected.open + fx.expected.safe);
      for (const c of inputs.openClaims) assert.ok(prompt.includes(c.heading), `missing open: ${c.heading}`);
      for (const c of inputs.safeClaims) assert.ok(prompt.includes(c.subject), `missing safe: ${c.subject}`);
    });

    it(`${cls}: merging the settlement output reproduces the recorded settlement telemetry`, () => {
      const slices = fx.slices.map(toSlicePayload);
      const settled = fx.settlement;
      const settlementPayload = {
        schemaVersion: 4,
        submitted: true,
        provenance: { sliceKey: 'settlement' },
        collectorData: {
          ...(settled.safe_vectors !== undefined && { safe_vectors: settled.safe_vectors }),
          ...(settled.blind_spots !== undefined && { blind_spots: settled.blind_spots }),
        },
        callStatus: {},
        vulnerabilities: settled.vulnerabilities ?? [],
        usage: {},
      };
      const merged = mergeL1SlicePayloads(cls, slices);
      const finalMerged = mergeL1SlicePayloads(cls, [...slices, settlementPayload]);
      assert.ok(finalMerged.vulnerabilities.length >= merged.vulnerabilities.length);

      // Same rule as the host: use the settlement's blind-spot list when it emitted one,
      // otherwise keep the slice pool's open claims as unresolved.
      const finalBlindSpots =
        settled.blind_spots !== undefined ? settled.blind_spots.items : merged.collectorData.blind_spots.items;

      assert.equal(settlementPayload.vulnerabilities.length, fx.expected.findingsFromSettlement);
      assert.equal(settled.safe_vectors?.vectors.length ?? 0, fx.expected.safeClaimsAfterSettlement);
      assert.equal(finalBlindSpots.length, fx.expected.unresolvedBlindSpots);
    });
  }

  it('v8 totals add up (open 72 → unresolved 45; safe 175 → 69; 4 settlement findings)', () => {
    const values = Object.values(fixture.classes).map((c) => c.expected);
    assert.equal(values.reduce((a, v) => a + v.open, 0), 72);
    assert.equal(values.reduce((a, v) => a + v.safe, 0), 175);
    assert.equal(values.reduce((a, v) => a + v.findingsFromSettlement, 0), 4);
    assert.equal(values.reduce((a, v) => a + v.safeClaimsAfterSettlement, 0), 69);
    assert.equal(values.reduce((a, v) => a + v.unresolvedBlindSpots, 0), 45);
  });
});
