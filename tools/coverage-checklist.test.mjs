// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

// R7 coverage regressions: the checklists that carry real-project bug classes the prompts used to
// miss, and the semgrep sinks that surface candidates for them.
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const PROMPTS = path.join(ROOT, 'apps/worker/prompts');
const RULES = path.join(ROOT, 'apps/worker/rules/semgrep/security-sinks.yaml');

function read(relative) {
  return readFileSync(path.join(PROMPTS, relative), 'utf8');
}

/** `yaml` is a pnpm-only dependency, so resolve its real path instead of assuming hoisting. */
async function loadYaml() {
  try {
    return await import('yaml');
  } catch {
    const require = createRequire(import.meta.url);
    const store = path.join(ROOT, 'node_modules/.pnpm');
    const dir = readdirSync(store).find((entry) => entry.startsWith('yaml@'));
    assert.ok(dir, 'yaml package not found under node_modules/.pnpm');
    return require(path.join(store, dir, 'node_modules/yaml'));
  }
}

const COVERAGE = [
  {
    partial: 'shared/_coverage-auth.txt',
    includesIn: ['vuln-auth.txt'],
    anchors: ['session fixation', 'Rotation on logout', 'enumeration', 'Password policy', 'WebSocket', 'Origin'],
  },
  {
    partial: 'shared/_coverage-authz.txt',
    includesIn: ['vuln-authz.txt'],
    anchors: ['child resolver', 'Mutations that take an object ID', 'Admin', 'tenant', 'expose identity'],
  },
  {
    partial: 'shared/_coverage-misc.txt',
    includesIn: ['sast-enrichment-miscellaneous.txt'],
    anchors: ['Panics in a request path', 'filesystem stat errors', 'X-Frame-Options', 'Root-path', 'blocking-broadcast'],
  },
];

for (const entry of COVERAGE) {
  test(`${entry.partial} covers its documented gap classes`, () => {
    const body = read(entry.partial);
    for (const anchor of entry.anchors) {
      assert.ok(body.includes(anchor), `${entry.partial} lost the "${anchor}" invariant`);
    }
    assert.match(body, /<coverage_invariants>/, 'checklists must stay in the coverage_invariants block');
  });

  test(`${entry.partial} is wired into ${entry.includesIn.join(', ')}`, () => {
    for (const prompt of entry.includesIn) {
      const includeName = entry.partial.replace(/^shared\//, 'shared/');
      assert.ok(
        read(prompt).includes(`@include(${includeName})`),
        `${prompt} no longer includes ${includeName}`,
      );
    }
  });
}

test('security-sinks rules parse, stay unique, and carry the gap-class sinks', async () => {
  const YAML = await loadYaml();
  const doc = YAML.parse(readFileSync(RULES, 'utf8'));
  assert.ok(Array.isArray(doc.rules) && doc.rules.length > 0);

  const ids = doc.rules.map((rule) => rule.id);
  assert.equal(new Set(ids).size, ids.length, 'semgrep rule ids must be unique');

  for (const rule of doc.rules) {
    assert.ok(Array.isArray(rule.languages) && rule.languages.length > 0, `${rule.id}: languages`);
    assert.ok(rule.message, `${rule.id}: message`);
    assert.ok(
      Object.keys(rule).some((key) => key.startsWith('pattern')),
      `${rule.id}: needs a pattern* key`,
    );
    assert.ok(rule.metadata?.category, `${rule.id}: metadata.category`);
  }

  const expected = new Map([
    ['shannon.auth.websocket-upgrade', 'go'],
    ['shannon.auth.js-cookie-write', 'javascript'],
    ['shannon.misc.go-error-disclosure', 'go'],
    ['shannon.misc.go-user-controlled-path', 'go'],
  ]);
  for (const [id, language] of expected) {
    const rule = doc.rules.find((candidate) => candidate.id === id);
    assert.ok(rule, `missing rule ${id}`);
    assert.ok(rule.languages.includes(language), `${id} must target ${language}`);
    assert.ok(['auth', 'authz', 'misc'].includes(rule.metadata.category), `${id}: category`);
  }
});
