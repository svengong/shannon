// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * Unit tests for Step D (`pre-recon` & `recon` host-driven parallel task execution):
 *   1. `pre-recon` partitions all 7 collector tools into 5 tasks; only `pre-recon:codebase-index` owns `.shannon/deliverables/schemas/` writes.
 *   2. `recon` partitions all 9 collector tools into 6 tasks where ONLY `recon:live-browser-routes` receives `allowBrowserSkill=true`.
 *   3. `set_injection_sources` merges additively & canonicalizes SinkRef dedup (key order / notes:null / applicable promotion).
 *   4. `add_endpoints` deterministically upgrades weaker role/authz/code_pointer fields when `mergeEndpoints: true`.
 *   5. Per-task boundary isolation (disposing task 1 never tears down task 2) & non-disposing wrapper safety.
 *   6. Prompt section stripping omits contradictory monolithic/browser tags.
 *   7. Fail-fast sibling abort preserves root `primaryFailure` (`errorType`, `retryable`) and accumulated spend even if aborted siblings throw.
 */

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

const { createPreReconCollector, PRE_RECON_ONE_SHOT_TOOLS } = await import(
  '../apps/worker/dist/collectors/pre-recon-collector.js'
);
const { createReconCollector } = await import('../apps/worker/dist/collectors/recon-collector.js');
const {
  createParallelPhaseRunPrompt,
  getParallelTaskSpecs,
  stripConflictingPromptSections,
} = await import('../apps/worker/dist/services/recon-parallel-tasks.js');

function noopLogger() {
  return {
    info() {},
    warn() {},
    error() {},
    debug() {},
  };
}

describe('Step D: pre-recon & recon parallel tasks', () => {
  it('covers all pre-recon tools in 5 tasks, gives only codebase-index schemas writes, and bounds concurrency', async () => {
    const collector = createPreReconCollector();
    const specs = getParallelTaskSpecs('pre-recon');
    assert.equal(specs.length, 5);
    for (const spec of specs) {
      assert.equal(spec.allowBrowserSkill, false);
      if (spec.id === 'pre-recon:codebase-index') {
        assert.equal(spec.allowSchemasWrite, true);
        assert.equal(spec.readOnlyBuiltinTools, false);
      } else {
        assert.equal(spec.allowSchemasWrite, false);
        assert.equal(spec.readOnlyBuiltinTools, true);
      }
    }

    const coveredTools = new Set(specs.flatMap((s) => s.toolNames));
    for (const name of PRE_RECON_ONE_SHOT_TOOLS) {
      assert.ok(coveredTools.has(name), `missing pre-recon tool ${name}`);
    }

    let inFlight = 0;
    let peak = 0;
    const seenTasks = [];
    const runPrompt = createParallelPhaseRunPrompt({
      stage: 'pre-recon',
      concurrency: 3,
      async executePrompt(prompt, _cwd, _ctx, description, _agent, _audit, _logger, tools, _sub, _sig, _subTool, _att, _lb, _env, _li, execOpts) {
        inFlight += 1;
        peak = Math.max(peak, inFlight);
        seenTasks.push({ description, toolCount: tools.length, execOpts });
        await new Promise((r) => setTimeout(r, 15));
        inFlight -= 1;
        return {
          result: `done ${description}`,
          success: true,
          duration: 15,
          turns: 2,
          cost: 0.01,
          inputTokens: 50,
          outputTokens: 10,
          cacheReadTokens: 0,
          cacheWriteTokens: 0,
          model: 'mock-model',
        };
      },
    });

    const summary = await runPrompt(
      'Base pre-recon prompt\n<task_agent_strategy>\nlaunch 6 subagents\n</task_agent_strategy>\n<deliverable_tools>\ncall all 7\n</deliverable_tools>',
      '/tmp/repo',
      '',
      'pre-recon',
      'pre-recon',
      null,
      noopLogger(),
      collector.tools,
    );
    assert.equal(summary.success, true);
    assert.equal(seenTasks.length, 5);
    assert.ok(peak <= 3 && peak >= 2, `expected bounded concurrency 2..3, got ${peak}`);
    assert.equal(summary.turns, 10);
    assert.equal(summary.inputTokens, 250);
  });

  it('grants allowBrowserSkill ONLY to recon:live-browser-routes, strips browser prompts from read-only tasks, and isolates boundaries', async () => {
    const collector = createReconCollector({ mergeInjectionSources: true, mergeEndpoints: true });
    const specs = getParallelTaskSpecs('recon');
    assert.equal(specs.length, 6);
    assert.deepEqual(
      specs.filter((s) => s.allowBrowserSkill).map((s) => s.id),
      ['recon:live-browser-routes'],
    );
    for (const spec of specs.filter((s) => !s.allowBrowserSkill)) {
      assert.equal(spec.readOnlyBuiltinTools, true);
      assert.equal(spec.allowSchemasWrite, false);
    }

    const baseReconPrompt = [
      '<role>Recon</role>',
      '<shared_authenticated_session>playwright-cli -s=agent2 state-load</shared_authenticated_session>',
      '<login_instructions>Run playwright open</login_instructions>',
      '<cli_tools>playwright-cli</cli_tools>',
      '<systematic_approach>Step 1..5</systematic_approach>',
      '<deliverable_tools>Call all 9</deliverable_tools>',
      '<conclusion_trigger>Only conclude when all 9 called</conclusion_trigger>',
    ].join('\n');

    const strippedReadOnly = stripConflictingPromptSections(baseReconPrompt, specs[1]);
    assert.match(strippedReadOnly, /<role>Recon<\/role>/);
    assert.doesNotMatch(strippedReadOnly, /playwright-cli|login_instructions|deliverable_tools|conclusion_trigger/);

    const strippedBrowser = stripConflictingPromptSections(baseReconPrompt, specs[0]);
    assert.match(strippedBrowser, /shared_authenticated_session/);
    assert.doesNotMatch(strippedBrowser, /deliverable_tools|conclusion_trigger/);

    // Verify per-task boundary isolation (each task gets & disposes only its own boundary)
    const disposedIds = [];
    const browserFlags = [];
    const runPrompt = createParallelPhaseRunPrompt({
      stage: 'recon',
      concurrency: 6,
      resolveTaskBoundary: async (task) => ({
        tools: [],
        enclosure: {},
        async dispose() {
          disposedIds.push(task.id);
        },
        withSessionEnv() {
          return this;
        },
      }),
      async executePrompt(_prompt, _cwd, _ctx, description, _agent, _audit, _logger, tools, _sub, _sig, _subTool, _att, laneBoundary, _env, _li, execOpts) {
        browserFlags.push({ description, allowBrowserSkill: execOpts.allowBrowserSkill, suppress: execOpts.suppressErrorLogOnAbort });
        const injTool = tools.find((t) => t.name === 'set_injection_sources');
        if (injTool && description === 'recon:injection-exec-sql') {
          await injTool.execute('call-sql', {
            applicable: false, // Even if false, non-empty arrays promote applicable=true
            command_injection: [],
            sql_injection: [
              { location: 'src/db.ts:12', sink_function: 'db.query', notes: null },
              { sink_function: 'db.query', location: ' src/db.ts:12 ' }, // key-order & whitespace duplicate collapsed!
            ],
            lfi_rfi: [],
            path_traversal: [],
            ssti: [],
            deserialization: [],
          });
        }
        if (injTool && description === 'recon:injection-path-template') {
          await injTool.execute('call-path', {
            applicable: false,
            command_injection: [],
            sql_injection: [{ sink_function: 'db.query', location: 'src/db.ts:12' }], // duplicate across tasks collapsed!
            lfi_rfi: [],
            path_traversal: [{ location: 'src/files.ts:34', sink_function: 'fs.readFile', notes: 'user file read' }],
            ssti: [],
            deserialization: [],
          });
        }
        const addEpTool = tools.find((t) => t.name === 'add_endpoints');
        if (addEpTool && description === 'recon:live-browser-routes') {
          await addEpTool.execute('ep-browser', {
            endpoints: [
              {
                method: 'GET',
                path: '/api/users/{id}',
                required_role: 'unknown',
                object_id_parameters: ['id'],
                authorization_mechanism: 'none',
                description: 'Users',
                code_pointer: 'unverified',
              },
            ],
          });
        }
        if (addEpTool && description === 'recon:role-architecture') {
          await new Promise((r) => setTimeout(r, 10));
          await addEpTool.execute('ep-code', {
            endpoints: [
              {
                method: 'GET',
                path: '/api/users/{id}',
                required_role: 'user',
                object_id_parameters: ['id', 'org_id'],
                authorization_mechanism: 'requireAuth() + checkOwner',
                description: 'Fetch user profile by ID with ownership check.',
                code_pointer: 'src/routes/users.ts:42',
              },
            ],
          });
        }
        await laneBoundary.dispose?.();
        return {
          result: `done ${description}`,
          success: true,
          duration: 5,
          turns: 1,
          cost: 0.01,
          inputTokens: 10,
          outputTokens: 5,
          cacheReadTokens: 0,
          cacheWriteTokens: 0,
          model: 'mock-model',
        };
      },
    });

    const parentBoundaryDisposed = { value: false };
    const sharedParentBoundary = {
      tools: [],
      enclosure: {},
      async dispose() {
        parentBoundaryDisposed.value = true;
      },
    };
    const res = await runPrompt('Base recon prompt', '/tmp/repo', '', 'recon', 'recon', null, noopLogger(), collector.tools, undefined, undefined, undefined, 1, sharedParentBoundary);
    assert.equal(res.success, true);
    assert.equal(parentBoundaryDisposed.value, false, 'shared parent boundary must never be disposed by child tasks');
    assert.equal(disposedIds.length, 6);
    assert.deepEqual(
      browserFlags.filter((b) => b.allowBrowserSkill).map((b) => b.description),
      ['recon:live-browser-routes'],
    );
    assert.ok(browserFlags.every((b) => b.suppress === true));

    const data = collector.getAll();
    assert.equal(data.injection_sources?.applicable, true);
    assert.equal(data.injection_sources?.sql_injection?.length, 1);
    assert.equal(data.injection_sources?.sql_injection?.[0].location, 'src/db.ts:12');
    assert.equal(data.injection_sources?.sql_injection?.[0].sink_function, 'db.query');
    assert.equal(data.injection_sources?.path_traversal?.length, 1);
    assert.equal(data.injection_sources?.path_traversal?.[0].location, 'src/files.ts:34');

    // Stronger metadata from code-backed task upgraded browser-only endpoint entry
    const mergedEp = data.endpoints?.find((e) => e.path === '/api/users/{id}');
    assert.equal(mergedEp?.required_role, 'user');
    assert.equal(mergedEp?.authorization_mechanism, 'requireAuth() + checkOwner');
    assert.equal(mergedEp?.code_pointer, 'src/routes/users.ts:42');
    assert.deepEqual(mergedEp?.object_id_parameters, ['id', 'org_id']);
  });

  it('aborts siblings fail-fast preserving root errorType and accumulated spend even when aborted siblings throw', async () => {
    const collector = createPreReconCollector();
    let abortedSiblings = 0;

    const runPrompt = createParallelPhaseRunPrompt({
      stage: 'pre-recon',
      concurrency: 5,
      async executePrompt(_prompt, _cwd, _ctx, description, _agent, _audit, _logger, _tools, _sub, signal) {
        if (description === 'pre-recon:architecture') {
          return {
            result: 'arch ok',
            success: true,
            duration: 5,
            turns: 2,
            cost: 0.03,
            inputTokens: 100,
            outputTokens: 20,
            cacheReadTokens: 0,
            cacheWriteTokens: 0,
            model: 'mock-model',
          };
        }
        if (description === 'pre-recon:xss-sinks') {
          await new Promise((r) => setTimeout(r, 15));
          return {
            result: null,
            success: false,
            duration: 15,
            turns: 1,
            cost: 0.02,
            inputTokens: 40,
            outputTokens: 5,
            cacheReadTokens: 0,
            cacheWriteTokens: 0,
            error: 'boom in xss-sinks',
            errorType: 'PROVIDER_ERROR',
            retryable: false,
          };
        }
        await new Promise((_resolve, reject) => {
          const onAbort = () => {
            abortedSiblings += 1;
            reject(new Error('Sibling threw on abort'));
          };
          if (signal?.aborted) onAbort();
          else signal?.addEventListener('abort', onAbort, { once: true });
        });
        return {
          result: null,
          success: false,
          duration: 0,
          turns: 0,
          cost: 0,
          inputTokens: 0,
          outputTokens: 0,
          cacheReadTokens: 0,
          cacheWriteTokens: 0,
          error: 'unreachable',
        };
      },
    });

    const res = await runPrompt('Base', '/tmp/repo', '', 'pre-recon', 'pre-recon', null, noopLogger(), collector.tools);
    assert.equal(res.success, false);
    assert.match(res.error ?? '', /boom in xss-sinks/);
    assert.equal(res.errorType, 'PROVIDER_ERROR');
    assert.equal(res.retryable, false);
    assert.ok(res.cost >= 0.05, `expected preserved billable cost >= 0.05, got ${res.cost}`);
    assert.ok(abortedSiblings >= 1, 'expected sibling tasks to receive abort signal');
  });
});
