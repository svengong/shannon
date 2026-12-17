// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { Readable } from 'node:stream';
import { after, describe, it } from 'node:test';
import { conformToSchema, createMockRequestHandler } from './mock-llm-server.mjs';

const fixtureDirs = [];
after(async () => {
  await Promise.all(fixtureDirs.map((dir) => rm(dir, { recursive: true, force: true })));
});

async function createSelfContainedFixtureDir() {
  const root = await mkdtemp(path.join(tmpdir(), 'shannon-mock-llm-fixture-'));
  fixtureDirs.push(root);
  const deliv = path.join(root, 'deliverables');
  await mkdir(deliv, { recursive: true });
  await writeFile(
    path.join(deliv, 'injection_exploitation_queue.json'),
    JSON.stringify({
      vulnerabilities: [
        { ID: 'INJ-01', vulnerability_type: 'SQLi', source: 'req.query.q', path: '/api/q', sink_function: 'db.query' },
        { ID: 'INJ-02', vulnerability_type: 'SQLi', source: 'req.query.s', path: '/api/s', sink_function: 'db.query' },
      ],
    }),
  );
  await writeFile(
    path.join(deliv, 'xss_exploitation_queue.json'),
    JSON.stringify({
      vulnerabilities: [
        { ID: 'XSS-VULN-01', vulnerability_type: 'XSS', source: 'q', path: '/search', render_context: 'html' },
      ],
    }),
  );
  await writeFile(
    path.join(deliv, 'injection_exploit_collector.json'),
    JSON.stringify([
      {
        vulnerability_id: 'INJ-02',
        status: 'exploited',
        title: 'SQLi in search',
        vulnerable_location: 'GET /api/s',
        overview: 'Injects SQL via query parameter.',
        severity: 'high',
      },
    ]),
  );
  execFileSync('git', ['init', '-q'], { cwd: deliv });
  execFileSync('git', ['config', 'user.email', 'test@example.test'], { cwd: deliv });
  execFileSync('git', ['config', 'user.name', 'test'], { cwd: deliv });
  execFileSync('git', ['add', '-A'], { cwd: deliv });
  execFileSync('git', ['commit', '-qm', 'injection-vuln: completed successfully'], { cwd: deliv });
  return root;
}

const FIXTURE_DIR = await createSelfContainedFixtureDir();

async function invokeHandler(handler, { method = 'GET', url = '/health', body }) {
  const req = Readable.from(body !== undefined ? [JSON.stringify(body)] : []);
  req.method = method;
  req.url = url;

  const chunks = [];
  let statusCode = 200;
  let headers = {};
  let finished;
  const done = new Promise((resolve) => {
    finished = resolve;
  });
  const res = {
    writeHead(status, hdrs = {}) {
      statusCode = status;
      headers = hdrs;
    },
    write(chunk) {
      chunks.push(typeof chunk === 'string' ? chunk : chunk.toString('utf8'));
    },
    end(chunk) {
      if (chunk !== undefined) {
        chunks.push(typeof chunk === 'string' ? chunk : chunk.toString('utf8'));
      }
      finished();
    },
  };
  await handler(req, res);
  await done;
  return { statusCode, headers, text: chunks.join('') };
}

describe('mock-llm-server', () => {
  it('conforms objects, unions, arrays, and enums to TypeBox JSON schema', () => {
    const schema = {
      type: 'object',
      additionalProperties: false,
      required: ['ID', 'status', 'tags', 'notes'],
      properties: {
        ID: { type: 'string', minLength: 1 },
        status: { type: 'string', enum: ['exploited', 'blocked'] },
        tags: { type: 'array', minItems: 1, items: { type: 'string', minLength: 1 } },
        notes: { anyOf: [{ type: 'string' }, { type: 'null' }] },
      },
    };
    const out = conformToSchema(schema, { ID: 'INJ-01', extra_field: 'strip-me' }, 'test');
    assert.deepEqual(out, {
      ID: 'INJ-01',
      status: 'exploited',
      tags: ['mock-tags-item'],
      notes: null,
    });
  });

  it('serves /health, non-streaming preflight, and streaming SSE tool_calls for sharded exploit & Capella review', async () => {
    const { handler } = createMockRequestHandler({ fixtureDir: FIXTURE_DIR });

    // Health
    const healthRes = await invokeHandler(handler, { method: 'GET', url: '/health' });
    assert.equal(healthRes.statusCode, 200);
    const health = JSON.parse(healthRes.text);
    assert.equal(health.ok, true);

    // Preflight (no tools, non-streaming)
    const preflightRes = await invokeHandler(handler, {
      method: 'POST',
      url: '/v1/chat/completions',
      body: {
        model: 'mock-model',
        stream: false,
        messages: [{ role: 'user', content: 'hi' }],
      },
    });
    const preflight = JSON.parse(preflightRes.text);
    assert.equal(preflight.choices[0].message.content, 'OK');
    assert.equal(preflight.choices[0].finish_reason, 'stop');

    // Streaming SSE sharded-exploit turn 1 -> bash enclave probe, turn 2 -> add_exploit scoped to assigned IDs
    const exploitTools = [
      { type: 'function', function: { name: 'bash', parameters: { type: 'object', properties: { command: { type: 'string' } } } } },
      {
        type: 'function',
        function: {
          name: 'add_exploit',
          parameters: {
            type: 'object',
            required: ['vulnerability_id', 'status', 'title', 'vulnerable_location', 'overview'],
            properties: {
              vulnerability_id: { type: 'string' },
              status: { type: 'string', enum: ['exploited', 'blocked'] },
              title: { type: 'string' },
              vulnerable_location: { type: 'string' },
              overview: { type: 'string' },
              severity: { type: 'string', enum: ['critical', 'high', 'medium', 'low'] },
              severity_rationale: { type: 'string' },
              impact: { type: 'string' },
              exploitation_steps: { type: 'array', items: { type: 'string' } },
              proof_of_impact: { type: 'string' },
              code_locations: {
                type: 'array',
                items: {
                  type: 'object',
                  properties: {
                    workspace_relative_file_path: { type: 'string' },
                    line_number: { anyOf: [{ type: 'integer' }, { type: 'null' }] },
                  },
                },
              },
            },
          },
        },
      },
    ];
    const promptText =
      'Exploit agent\n[LANE INSTANCE SCOPE] You are one of several concurrent instances. Your assigned exploitation queue items are ONLY: INJ-02, INJ-05. Process every assigned item.';
    const turn1Res = await invokeHandler(handler, {
      method: 'POST',
      url: '/v1/chat/completions',
      body: {
        model: 'mock-model',
        stream: true,
        tools: exploitTools,
        messages: [{ role: 'user', content: promptText }],
      },
    });
    assert.match(turn1Res.text, /"name":"bash"/);
    assert.match(turn1Res.text, /data: \[DONE\]/);

    const turn2Res = await invokeHandler(handler, {
      method: 'POST',
      url: '/v1/chat/completions',
      body: {
        model: 'mock-model',
        stream: false,
        tools: exploitTools,
        messages: [
          { role: 'user', content: promptText },
          { role: 'assistant', content: null, tool_calls: [{ id: 'c1', type: 'function', function: { name: 'bash', arguments: '{"command":"echo ok"}' } }] },
          { role: 'tool', tool_call_id: 'c1', content: 'enclave-ok' },
        ],
      },
    });
    const turn2Json = JSON.parse(turn2Res.text);
    const ids = turn2Json.choices[0].message.tool_calls.map((tc) => JSON.parse(tc.function.arguments).vulnerability_id);
    assert.deepEqual(ids, ['INJ-02', 'INJ-05']);
  });

  it('routes submit_exploitation_queue by ID schema even when prompt architecture mentions other specialists, and populates dynamic review checklist keys', async () => {
    const { handler } = createMockRequestHandler({ fixtureDir: FIXTURE_DIR });

    const xssQueueRes = await invokeHandler(handler, {
      method: 'POST',
      url: '/v1/chat/completions',
      body: {
        model: 'mock-model',
        stream: false,
        tools: [
          {
            type: 'function',
            function: {
              name: 'submit_exploitation_queue',
              parameters: {
                type: 'object',
                required: ['vulnerabilities'],
                properties: {
                  vulnerabilities: {
                    type: 'array',
                    items: {
                      type: 'object',
                      required: ['ID'],
                      properties: {
                        ID: { type: 'string', description: 'Producer identifier formatted XSS-VULN-NN (for example XSS-VULN-01).' },
                        render_context: { type: 'string' },
                      },
                    },
                  },
                },
              },
            },
          },
        ],
        messages: [
          {
            role: 'user',
            content: 'Architecture mentions Injection Specialist and Auth Specialist.\nProduce XSS queue.',
          },
        ],
      },
    });
    const xssQueueJson = JSON.parse(xssQueueRes.text);
    const submitted = JSON.parse(xssQueueJson.choices[0].message.tool_calls[0].function.arguments);
    assert.equal(submitted.vulnerabilities[0].ID, 'XSS-VULN-01');

    const reviewRes = await invokeHandler(handler, {
      method: 'POST',
      url: '/v1/chat/completions',
      body: {
        model: 'mock-model',
        stream: false,
        tools: [
          {
            type: 'function',
            function: {
              name: 'record_review_verdict',
              parameters: {
                type: 'object',
                required: ['finding_id', 'status', 'reasoning', 'triage_checklist'],
                properties: {
                  finding_id: { type: 'string' },
                  status: { type: 'string', enum: ['VALID', 'FALSE_POSITIVE', 'PROVISIONALLY_VALID', 'NEEDS_RESEARCH'] },
                  reasoning: { type: 'string' },
                  triage_checklist: {
                    type: 'object',
                    required: ['ignore_missing_hygiene', 'require_strict_reproducibility'],
                    properties: {
                      ignore_missing_hygiene: { type: 'object', properties: { outcome: { type: 'string' } } },
                      require_strict_reproducibility: { type: 'object', properties: { outcome: { type: 'string' } } },
                    },
                  },
                },
              },
            },
          },
        ],
        messages: [
          {
            role: 'user',
            content: '<capella_findings_json>[{"id":"cwe-89--test--l1--demo"}]</capella_findings_json>',
          },
        ],
      },
    });
    const reviewJson = JSON.parse(reviewRes.text);
    const verdict = JSON.parse(reviewJson.choices[0].message.tool_calls[0].function.arguments);
    assert.deepEqual(Object.keys(verdict.triage_checklist).sort(), [
      'ignore_missing_hygiene',
      'require_strict_reproducibility',
    ]);
  });

  it('drives report agent through read -> bash set-report-meta -> add_finding using only exploited IDs outside Validation Blocked sections', async () => {
    const { handler } = createMockRequestHandler({ fixtureDir: FIXTURE_DIR });
    const reportTools = [
      { type: 'function', function: { name: 'read', parameters: { type: 'object', properties: { path: { type: 'string' }, limit: { type: 'number' } } } } },
      { type: 'function', function: { name: 'bash', parameters: { type: 'object', properties: { command: { type: 'string' }, timeout: { type: 'number' } } } } },
      {
        type: 'function',
        function: {
          name: 'add_finding',
          parameters: {
            type: 'object',
            required: ['finding_id', 'category', 'title', 'severity'],
            properties: {
              finding_id: { type: 'string' },
              category: { type: 'string', enum: ['Injection', 'XSS', 'Authentication', 'SSRF', 'Authorization', 'Miscellaneous'] },
              title: { type: 'string' },
              severity: { type: 'string', enum: ['critical', 'high', 'medium', 'low'] },
            },
          },
        },
      },
    ];
    const promptMsg = { role: 'user', content: 'Target URL: http://host.docker.internal:4800\nVulnerability classes tested: injection, authz' };

    // Turn 1 -> read .shannon/deliverables/comprehensive_security_assessment_report.input.md
    const t1 = await invokeHandler(handler, {
      method: 'POST',
      url: '/v1/chat/completions',
      body: { model: 'mock-model', stream: false, tools: reportTools, messages: [promptMsg] },
    });
    const t1Json = JSON.parse(t1.text);
    assert.equal(t1Json.choices[0].message.tool_calls[0].function.name, 'read');
    assert.deepEqual(JSON.parse(t1Json.choices[0].message.tool_calls[0].function.arguments), {
      path: '.shannon/deliverables/comprehensive_security_assessment_report.input.md',
      limit: 10000,
    });

    const markdownBody = [
      '# Injection Exploitation Evidence',
      '## Successfully Exploited Vulnerabilities',
      '### INJ-01: SQLi',
      '### INJ-02: Drop middle to test compaction',
      '### INJ-03: Root path',
      '# Authorization Exploitation Evidence',
      '## Successfully Exploited Vulnerabilities',
      '### AUTHZ-01: IDOR',
      '## Potential Vulnerabilities (Validation Blocked)',
      '### AUTHZ-02: Should be skipped',
    ].join('\n');

    // Turn 2 -> bash set-report-meta
    const t2 = await invokeHandler(handler, {
      method: 'POST',
      url: '/v1/chat/completions',
      body: {
        model: 'mock-model',
        stream: false,
        tools: reportTools,
        messages: [
          promptMsg,
          { role: 'assistant', content: null, tool_calls: [{ id: 'r1', type: 'function', function: { name: 'read', arguments: '{}' } }] },
          { role: 'tool', tool_call_id: 'r1', content: markdownBody },
        ],
      },
    });
    const t2Json = JSON.parse(t2.text);
    assert.equal(t2Json.choices[0].message.tool_calls[0].function.name, 'bash');
    assert.match(JSON.parse(t2Json.choices[0].message.tool_calls[0].function.arguments).command, /^set-report-meta /);
    // Back-to-back tool-call completions within the same second must yield distinct tool_call.id values.
    const t1Id = t1Json.choices[0].message.tool_calls[0].id;
    const t2Id = t2Json.choices[0].message.tool_calls[0].id;
    assert.notEqual(t1Id, t2Id);

    // Turn 3 -> add_finding for INJ-01, INJ-03, AUTHZ-01 (INJ-02 dropped for compaction test, AUTHZ-02 skipped as blocked)
    const t3 = await invokeHandler(handler, {
      method: 'POST',
      url: '/v1/chat/completions',
      body: {
        model: 'mock-model',
        stream: false,
        tools: reportTools,
        messages: [
          promptMsg,
          { role: 'assistant', content: null, tool_calls: [{ id: 'r1', type: 'function', function: { name: 'read', arguments: '{}' } }] },
          { role: 'tool', tool_call_id: 'r1', content: markdownBody },
          { role: 'assistant', content: null, tool_calls: [{ id: 'b1', type: 'function', function: { name: 'bash', arguments: '{"command":"set-report-meta"}' } }] },
          { role: 'tool', tool_call_id: 'b1', content: '{"status":"success"}' },
        ],
      },
    });
    const t3Json = JSON.parse(t3.text);
    const findings = t3Json.choices[0].message.tool_calls.map((tc) => JSON.parse(tc.function.arguments));
    assert.deepEqual(
      findings.map((f) => ({ id: f.finding_id, cat: f.category })),
      [
        { id: 'INJ-01', cat: 'Injection' },
        { id: 'INJ-03', cat: 'Injection' },
        { id: 'AUTHZ-01', cat: 'Authorization' },
      ],
    );
  });
});
