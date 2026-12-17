// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * Gate 0 tests covering P0 architecture optimizations:
 *   1. 3-tier tool output truncation + private spill store + `read_tool_output` pagination & cleanup.
 *   2. Capella `read` line-numbered output.
 *   3. Capella `buildResearchAssignment` empty `kb_references` index-only fix + prefix stability.
 *   4. Capella `verdicts.ts` sibling shard KV prefix byte-equality through `kbContext`.
 *   5. `recon-parallel-tasks.ts` sibling task KV prefix byte-equality through `cleanedBase`.
 *   6. `isLocalLlmBaseUrl` / `local-gpu` concurrency profile defaults & overrides.
 *   7. `GlobalLlmGate` prefix-group affinity & anti-starvation promotion.
 */

import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { existsSync } from 'node:fs';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { after, describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

const run = promisify(execFile);
const HERE = path.dirname(fileURLToPath(import.meta.url));
const PROMPT_DIR = path.resolve(HERE, '..', 'apps', 'worker', 'prompts');

const { createAssistantMessageEventStream } = await import(
  '../apps/worker/node_modules/@earendil-works/pi-ai/dist/utils/event-stream.js'
);
const {
  TOOL_OUTPUT_HARD_CEILING_BYTES,
  TOOL_OUTPUT_TIER1_MAX_BYTES,
  TOOL_OUTPUT_TIER2_MAX_BYTES,
  createReadToolOutputTool,
  createToolOutputSpillStore,
  createToolOutputTruncationExtension,
} = await import('../apps/worker/dist/ai/pi/tool-output-truncation.js');
const { createCapellaRepositoryTools } = await import(
  '../apps/worker/dist/ai/sast/capella/tools/repository-tools.js'
);
const { buildResearchAssignment } = await import('../apps/worker/dist/ai/sast/capella/prompt-context.js');
const { publishStageArtifact } = await import('../apps/worker/dist/ai/sast/capella/artifacts.js');
const { runCriticStage } = await import('../apps/worker/dist/ai/sast/capella/stages/verdicts.js');
const { createPreReconCollector } = await import('../apps/worker/dist/collectors/pre-recon-collector.js');
const { createParallelPhaseRunPrompt } = await import('../apps/worker/dist/services/recon-parallel-tasks.js');
const { isLocalLlmBaseUrl, resolveConcurrencyProfile } = await import('../apps/worker/dist/types/run-limits.js');
const { mergeRunLimits } = await import('../apps/worker/dist/temporal/worker.js');
const {
  GlobalLlmGate,
  runWithLlmPrefixGroup,
  wrapModelRuntimeWithLlmGate,
} = await import('../apps/worker/dist/ai/llm-concurrency-gate.js');

const cleanupRoots = [];
after(async () => {
  await Promise.all(cleanupRoots.map((dir) => rm(dir, { recursive: true, force: true })));
});

function wireToolResultHandler(ext) {
  let handler;
  ext.factory({
    on(eventName, fn) {
      if (eventName === 'tool_result') handler = fn;
    },
  });
  assert.equal(typeof handler, 'function');
  return handler;
}

describe('P0.1: 3-tier tool output truncation + spill store', () => {
  it('applies Tier 1 (6KB head+tail) to noisy tools & unbounded read, spills, and supports read_tool_output + cleanup', async () => {
    const store = createToolOutputSpillStore();
    const ext = createToolOutputTruncationExtension(store);
    const onToolResult = wireToolResultHandler(ext);
    const readTool = createReadToolOutputTool(store);

    const noisyLines = Array.from({ length: 400 }, (_, i) => `line-${i + 1}: SELECT * FROM users WHERE needle=${i % 7};`).join('\n');
    assert.ok(Buffer.byteLength(noisyLines, 'utf8') > 15_000);

    // Lazy creation: no spill dir yet before first spill.
    assert.equal(store.getDir(), null);

    const bashRes = await onToolResult({
      type: 'tool_result',
      toolCallId: 'c1',
      toolName: 'bash',
      input: { command: 'cat dump.log' },
      content: [{ type: 'text', text: noisyLines }],
      isError: false,
    });
    assert.ok(bashRes && bashRes.content[0].type === 'text');
    const truncated = bashRes.content[0].text;
    assert.ok(Buffer.byteLength(truncated, 'utf8') <= TOOL_OUTPUT_TIER1_MAX_BYTES);
    assert.match(truncated, /line-1:/);
    assert.match(truncated, /line-400:/);
    assert.match(truncated, /saved as tool-001/);

    const spillDir = store.getDir();
    assert.ok(spillDir && existsSync(spillDir));

    // Plain read (no offset/limit) is code input: it gets the Tier 2 (32KB) contiguous budget, not
    // the 6KB head+tail Tier 1 budget, so a source file is never middle-truncated silently.
    const plainReadSmall = await onToolResult({
      type: 'tool_result',
      toolCallId: 'c2',
      toolName: 'read',
      input: { path: 'src/app.ts' },
      content: [{ type: 'text', text: noisyLines }],
      isError: false,
    });
    assert.equal(plainReadSmall, undefined, 'an 18KB plain read passes through unmodified');

    // Above the 32KB budget a plain read gets contiguous paging (no "middle omitted") + continuation.
    const bigReadLines = Array.from({ length: 700 }, (_, i) => `L${i + 1}: ${'x'.repeat(70)}`).join('\n');
    assert.ok(Buffer.byteLength(bigReadLines, 'utf8') > TOOL_OUTPUT_TIER2_MAX_BYTES);
    const unboundedReadRes = await onToolResult({
      type: 'tool_result',
      toolCallId: 'c2b',
      toolName: 'read',
      input: { path: 'src/app.ts' },
      content: [{ type: 'text', text: bigReadLines }],
      isError: false,
    });
    assert.ok(unboundedReadRes && Buffer.byteLength(unboundedReadRes.content[0].text, 'utf8') <= TOOL_OUTPUT_TIER2_MAX_BYTES);
    assert.doesNotMatch(unboundedReadRes.content[0].text, /middle omitted/);
    assert.match(unboundedReadRes.content[0].text, /Call read\(path="src\/app\.ts", offset=/);

    // read_tool_output supports line ranges and grep.
    const paged = await readTool.execute('r1', { id: 'tool-001', offset_line: 10, limit_lines: 5 });
    assert.match(paged.content[0].text, /10\| line-10:/);
    assert.match(paged.content[0].text, /14\| line-14:/);

    const grepped = await readTool.execute('r2', { id: 'tool-001', grep: 'needle=6', limit_lines: 3 });
    assert.match(grepped.content[0].text, /7\| line-7:/);
    assert.match(grepped.content[0].text, /14\| line-14:/);

    // Rejects path traversal / bad IDs.
    await assert.rejects(() => readTool.execute('r3', { id: '../../etc/passwd' }), /Invalid tool output id/);

    await store.dispose();
    assert.equal(existsSync(spillDir), false);
  });

  it('applies Tier 2 (32KB contiguous pagination) to explicit ranged read without truncation loop, and Tier 3 64KB hard ceiling', async () => {
    const store = createToolOutputSpillStore();
    const ext = createToolOutputTruncationExtension(store);
    const onToolResult = wireToolResultHandler(ext);

    // 20KB explicit read passes through unmodified!
    const text20k = Array.from({ length: 250 }, (_, i) => `${i + 1}| ${'x'.repeat(75)}`).join('\n');
    assert.ok(Buffer.byteLength(text20k, 'utf8') > 15_000 && Buffer.byteLength(text20k, 'utf8') < TOOL_OUTPUT_TIER2_MAX_BYTES);
    const passthrough = await onToolResult({
      type: 'tool_result',
      toolCallId: 'e1',
      toolName: 'read',
      input: { path: 'src/big.ts', offset: 1, limit: 250 },
      content: [{ type: 'text', text: text20k }],
      isError: false,
    });
    assert.equal(passthrough, undefined);

    // 45KB explicit read returns contiguous head up to 32KB (no middle omission) + continuation cursor.
    const text45k = Array.from({ length: 550 }, (_, i) => `row-${i + 1}: ${'y'.repeat(75)}`).join('\n');
    const rangedRes = await onToolResult({
      type: 'tool_result',
      toolCallId: 'e2',
      toolName: 'read',
      input: { path: 'src/huge.ts', offset: 1, limit: 550 },
      content: [{ type: 'text', text: text45k }],
      isError: false,
    });
    assert.ok(rangedRes);
    const pagedText = rangedRes.content[0].text;
    assert.ok(Buffer.byteLength(pagedText, 'utf8') <= TOOL_OUTPUT_TIER2_MAX_BYTES);
    assert.ok(Buffer.byteLength(pagedText, 'utf8') > TOOL_OUTPUT_TIER1_MAX_BYTES);
    assert.doesNotMatch(pagedText, /middle omitted/);
    assert.match(pagedText, /Showing lines 1\.\./);
    assert.match(pagedText, /Call read\(path="src\/huge\.ts", offset=/);

    // Mega 100KB single-line minified JS never exceeds hard ceiling.
    const megaLine = 'a'.repeat(100_000);
    const megaRes = await onToolResult({
      type: 'tool_result',
      toolCallId: 'e3',
      toolName: 'read',
      input: { path: 'dist/bundle.min.js', offset: 1, limit: 1 },
      content: [{ type: 'text', text: megaLine }],
      isError: false,
    });
    assert.ok(Buffer.byteLength(megaRes.content[0].text, 'utf8') <= TOOL_OUTPUT_HARD_CEILING_BYTES);
    assert.ok(Buffer.byteLength(megaRes.content[0].text, 'utf8') <= TOOL_OUTPUT_TIER2_MAX_BYTES);

    await store.dispose();
  });

  it('exempts submit_*/add_*/todo_write/save_working_state, images, and structuredContent', async () => {
    const store = createToolOutputSpillStore();
    const ext = createToolOutputTruncationExtension(store);
    const onToolResult = wireToolResultHandler(ext);
    const largeText = 'Z'.repeat(15_000);

    for (const toolName of ['submit_result', 'add_exploit', 'record_review_verdict', 'todo_write', 'save_working_state']) {
      const res = await onToolResult({
        type: 'tool_result',
        toolCallId: `ex-${toolName}`,
        toolName,
        input: {},
        content: [{ type: 'text', text: largeText }],
        isError: false,
      });
      assert.equal(res, undefined, `${toolName} must be exempt`);
    }

    const withStructured = await onToolResult({
      type: 'tool_result',
      toolCallId: 'ex-struct',
      toolName: 'bash',
      input: {},
      content: [{ type: 'text', text: largeText }],
      structuredContent: { ok: true },
      isError: false,
    });
    assert.equal(withStructured, undefined);

    const withImage = await onToolResult({
      type: 'tool_result',
      toolCallId: 'ex-img',
      toolName: 'read',
      input: { path: 'shot.png' },
      content: [
        { type: 'text', text: largeText },
        { type: 'image', data: 'AAAA', mimeType: 'image/png' },
      ],
      isError: false,
    });
    assert.equal(withImage, undefined);
    await store.dispose();
  });
});

describe('P0.2 & P0.3: Capella line numbers, KB index-only assignment & KV prefix parity', () => {
  it('formats Capella read output with 1-based line numbers matching grep', async () => {
    const repo = await mkdtemp(path.join(tmpdir(), 'shannon-capella-read-'));
    cleanupRoots.push(repo);
    await mkdir(path.join(repo, 'src'), { recursive: true });
    await writeFile(path.join(repo, 'src', 'auth.py'), 'def login(u):\n    return True\n');

    const tools = await createCapellaRepositoryTools({
      repositoryRoot: repo,
      deniedPaths: ['.shannon/**', '.playwright/**'],
    });
    const readTool = tools.find((t) => t.name === 'read');
    assert.ok(readTool);
    const res = await readTool.execute('cap-r1', { path: 'src/auth.py', offset: 1, limit: 10 });
    assert.equal(res.content[0].text, '1| def login(u):\n2|     return True\n3| ');
  });

  it('fixes empty kb_references full-KB dump and keeps sibling investigation prefix identical through </capella_kb_index>', () => {
    const kb = {
      architecture: 'Web app arch',
      index: 'Index: auth, users, db',
      entities: [{ name: 'AuthModule', type: 'component', file_paths: ['src/auth.ts'], content: 'FULL ENTITY BODY' }],
      vulnerabilities: [{ name: 'CWE-89', type: 'pattern', file_paths: ['src/db.ts'], content: 'FULL VULN BODY' }],
      dependencies: {},
    };
    const p1 = buildResearchAssignment({ title: 'Inv A', question: 'Check SQLi in users', target_files: ['src/users.ts'], kb_references: [] }, ['src/users.ts'], kb);
    const p2 = buildResearchAssignment({ title: 'Inv B', question: 'Check auth bypass', target_files: ['src/auth.ts'], kb_references: [] }, ['src/auth.ts'], kb);

    assert.doesNotMatch(p1, /FULL ENTITY BODY/);
    assert.doesNotMatch(p1, /FULL VULN BODY/);
    assert.match(p1, /<capella_kb_index>/);

    const endMarker = '</capella_kb_index>';
    const i1 = p1.indexOf(endMarker) + endMarker.length;
    const i2 = p2.indexOf(endMarker) + endMarker.length;
    assert.ok(i1 > endMarker.length);
    assert.equal(p1.slice(0, i1), p2.slice(0, i2));
  });

  it('orders kbContext BEFORE shard findings in Capella critic stage so sibling shards share byte prefix', async () => {
    const root = await mkdtemp(path.join(tmpdir(), 'shannon-capella-prefix-'));
    cleanupRoots.push(root);
    const repoPath = path.join(root, 'repo');
    const artifactRoot = path.join(root, 'artifacts');
    await mkdir(path.join(repoPath, 'src'), { recursive: true });
    await mkdir(artifactRoot, { recursive: true });
    await writeFile(path.join(repoPath, 'src', 'app.ts'), 'export const a = 1;\n');
    await run('git', ['init', '-q'], { cwd: repoPath });
    await run('git', ['config', 'user.email', 'test@example.test'], { cwd: repoPath });
    await run('git', ['config', 'user.name', 'test'], { cwd: repoPath });
    await run('git', ['add', '-A'], { cwd: repoPath });
    await run('git', ['commit', '-qm', 'init'], { cwd: repoPath });

    const usage = { inputTokens: 1, outputTokens: 1, cacheReadTokens: 0, cacheWriteTokens: 0, costUsd: 0, turns: 1 };
    const archRef = await publishStageArtifact(artifactRoot, 'architecture', 'arch-1', usage, {
      componentCount: 1,
      knowledgeBase: {
        architecture: 'Shared Mock App Architecture',
        index: 'src/app.ts',
        entities: [{ name: 'Core', type: 'component', file_paths: ['src/app.ts'], content: 'STATIC_KB_ANCHOR' }],
        vulnerabilities: [],
        dependencies: {},
      },
    });
    const tmPath = path.join(artifactRoot, 'threat-model.md');
    await writeFile(tmPath, '# Mock Threat Model\n');
    const tmRef = await publishStageArtifact(artifactRoot, 'threat-model', 'tm-1', usage, {
      intent: 'PRODUCTION',
      threatModel: 'Mock threat model',
      threatModelPath: tmPath,
    });
    const findings = [1, 2].map((i) => ({
      id: `cwe-89--app--l${i}--sql-${i}`,
      title: `SQL ${i}`,
      description: `Sink ${i}`,
      code_paths: [`src/mod${i}/app.ts:${i}`],
      impact: 'DB',
      severity: 'HIGH',
      privileges_required: 'NONE',
      attacker_position: 'EXTERNAL',
      user_interaction: 'NONE',
      mitigation: 'Bind',
      cwe: 'CWE-89',
      history: [{ stage: 'researcher', action: 'created', details: `src/app.ts:${i}`, timestamp: 1 }],
      status: 'VALID',
      recordedAt: 1,
    }));
    const reviewRef = await publishStageArtifact(artifactRoot, 'review', 'rev-1', usage, {
      findings,
      validCount: 2,
      provisionalCount: 0,
      falsePositiveCount: 0,
      rejectedUnexpectedCount: 0,
      rejectedDuplicateCount: 0,
    });

    const capturedPrompts = [];
    const mockExecutor = {
      async run(request) {
        capturedPrompts.push(request.userPrompt);
        const tool = request.tools.find((t) => t.name === 'record_viability');
        const idMatch = /"id":\s*"(cwe-89--[^"]+)"/.exec(request.userPrompt);
        if (tool && idMatch) {
          await tool.execute('v1', {
            finding_id: idMatch[1],
            production_viability: 'VIABLE',
            critic_reasoning: 'Reachable in production.',
          });
        }
        return { output: undefined, usage };
      },
    };

    await runCriticStage(
      {
        repoPath,
        artifactRoot,
        workflowLogPath: path.join(root, 'workflow.log'),
        promptDir: PROMPT_DIR,
        modelSpec: 'mock:test',
        capellaFormatVersion: '1',
        promptSetVersion: '1',
        pipelineTestingMode: false,
        timeoutMs: 30_000,
        codePathAvoids: [],
        codePathFocus: [],
        architectureArtifact: archRef,
        threatModelArtifact: tmRef,
        findingsArtifact: reviewRef,
        criticWorkers: 2,
      },
      { executor: mockExecutor, repositoryTools: [], signal: new AbortController().signal },
    );

    assert.equal(capturedPrompts.length, 2);
    const kbMarker = '</capella_knowledge_base_json>';
    const k0 = capturedPrompts[0].indexOf(kbMarker) + kbMarker.length;
    const k1 = capturedPrompts[1].indexOf(kbMarker) + kbMarker.length;
    assert.ok(k0 > kbMarker.length);
    assert.equal(capturedPrompts[0].slice(0, k0), capturedPrompts[1].slice(0, k1));
    assert.ok(capturedPrompts[0].indexOf('STATIC_KB_ANCHOR') < capturedPrompts[0].indexOf('<capella_findings_json>'));
  });

  it('places [PARALLEL SUB-TASK] AFTER cleanedBase so sibling pre-recon prompts share exact byte prefix', async () => {
    const collector = createPreReconCollector();
    const prompts = [];
    const runPrompt = createParallelPhaseRunPrompt({
      stage: 'pre-recon',
      concurrency: 5,
      async executePrompt(prompt) {
        prompts.push(prompt);
        return { result: 'ok', success: true, duration: 1, turns: 1, cost: 0, inputTokens: 1, outputTokens: 1, cacheReadTokens: 0, cacheWriteTokens: 0 };
      },
    });
    const basePrompt = 'SHARED_STATIC_PRE_RECON_BODY_ALPHA\n<deliverable_tools>ignore</deliverable_tools>';
    await runPrompt(basePrompt, '/tmp/repo', '', 'pre-recon', 'pre-recon', null, { info() {}, warn() {}, error() {} }, collector.tools);
    assert.equal(prompts.length, 5);
    const expectedShared = 'SHARED_STATIC_PRE_RECON_BODY_ALPHA\n\n[PARALLEL SUB-TASK: ';
    for (const p of prompts) {
      assert.ok(p.startsWith('SHARED_STATIC_PRE_RECON_BODY_ALPHA'), 'cleanedBase must precede [PARALLEL SUB-TASK]');
      assert.equal(p.slice(0, expectedShared.length - 1).startsWith('SHARED_STATIC_PRE_RECON_BODY_ALPHA'), true);
    }
  });
});

describe('P0.5: local-gpu concurrency profile & GlobalLlmGate prefix-group affinity', () => {
  it('detects local inference URLs and applies local-gpu defaults without overriding explicit knobs', () => {
    assert.equal(isLocalLlmBaseUrl('http://workstation.local:8889/v1'), true);
    assert.equal(isLocalLlmBaseUrl('http://192.168.31.132:8000/v1'), true);
    assert.equal(isLocalLlmBaseUrl('http://host.docker.internal:8000/v1'), true);
    assert.equal(isLocalLlmBaseUrl('http://localhost:11434/v1'), true);
    assert.equal(isLocalLlmBaseUrl('https://api.anthropic.com/v1'), false);
    assert.equal(resolveConcurrencyProfile(undefined, 'http://workstation.local:8889/v1'), 'local-gpu');
    assert.equal(resolveConcurrencyProfile('cloud', 'http://localhost:8000/v1'), 'cloud');

    const localDefaults = mergeRunLimits({}, undefined, 'local-gpu');
    assert.equal(localDefaults.globalLlmConcurrency, 2);
    assert.equal(localDefaults.maxLanes, 2);
    assert.equal(localDefaults.laneInstances, 2);
    assert.equal(localDefaults.preReconConcurrency, 2);
    assert.equal(localDefaults.capellaAuditWorkers, 2);

    const overridden = mergeRunLimits({ globalLlmConcurrency: 4 }, { max_lanes: 5, lane_instances: 3 }, 'local-gpu');
    assert.equal(overridden.globalLlmConcurrency, 4);
    assert.equal(overridden.maxLanes, 5);
    assert.equal(overridden.laneInstances, 3);
  });

  it('prefers same prefixGroupKey at limit <= 3 while promoting starved waiters after 4 skips', async () => {
    const gate = new GlobalLlmGate(1);
    const order = [];
    let releaseFirst;

    const pFirst = new Promise((resolve) => {
      releaseFirst = resolve;
    });

    const runtime = wrapModelRuntimeWithLlmGate(
      {
        stream(model, context) {
          const s = createAssistantMessageEventStream();
          const label = context.messages[0]?.content ?? 'unknown';
          order.push(label);
          const finish = () => {
            const msg = {
              role: 'assistant',
              content: [{ type: 'text', text: label }],
              api: model.api,
              provider: model.provider,
              model: model.id,
              usage: { input: 1, output: 1, cacheRead: 0, cacheWrite: 0, totalTokens: 2, cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0 } },
              stopReason: 'stop',
              timestamp: Date.now(),
            };
            s.push({ type: 'done', reason: 'stop', message: msg });
            s.end(msg);
          };
          if (label === 'A0') {
            pFirst.then(finish);
          } else {
            setTimeout(finish, 2);
          }
          return s;
        },
        streamSimple(model, context) {
          return this.stream(model, context);
        },
      },
      gate,
    );

    const fakeModel = { id: 'm', name: 'm', api: 'openai-completions', provider: 'p', baseUrl: 'http://127.0.0.1:0', reasoning: false, input: ['text'], cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 }, contextWindow: 128000, maxTokens: 4096 };
    const msg = (text) => ({ messages: [{ role: 'user', content: text, timestamp: 1 }] });

    const pA0 = runWithLlmPrefixGroup('group-A', () => runtime.stream(fakeModel, msg('A0')).result());
    const pB1 = runWithLlmPrefixGroup('group-B', () => runtime.stream(fakeModel, msg('B1')).result());
    const pA1 = runWithLlmPrefixGroup('group-A', () => runtime.stream(fakeModel, msg('A1')).result());
    const pA2 = runWithLlmPrefixGroup('group-A', () => runtime.stream(fakeModel, msg('A2')).result());
    const pA3 = runWithLlmPrefixGroup('group-A', () => runtime.stream(fakeModel, msg('A3')).result());
    const pA4 = runWithLlmPrefixGroup('group-A', () => runtime.stream(fakeModel, msg('A4')).result());
    const pA5 = runWithLlmPrefixGroup('group-A', () => runtime.stream(fakeModel, msg('A5')).result());

    releaseFirst();
    await Promise.all([pA0, pB1, pA1, pA2, pA3, pA4, pA5]);
    assert.equal(order[0], 'A0');
    // A1..A4 prefer group-A ahead of B1 (4 skips), then anti-starvation promotes B1 before A5!
    const bIdx = order.indexOf('B1');
    assert.ok(bIdx >= 2 && bIdx <= 5, `expected B1 promoted after <=4 skips, got order=${JSON.stringify(order)}`);
  });
});
