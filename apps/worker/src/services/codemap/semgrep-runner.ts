// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import type { SemgrepFallbackReason, SinkConfidence, SinkRecord } from './types.js';

const execFileAsync = promisify(execFile);

const DEFAULT_TIMEOUT_MS = 45_000;
const ALWAYS_EXCLUDED_GLOBS = [
  '.git',
  '.shannon',
  '.playwright',
  '.playwright-cli',
  'node_modules',
  'vendor',
  'dist',
  'build',
  'out',
  'coverage',
  '__pycache__',
  '.venv',
  'venv',
  'target',
];

function defaultBundledRulesDir(): string {
  const here = path.dirname(fileURLToPath(import.meta.url));
  return path.resolve(here, '..', '..', '..', 'rules', 'semgrep');
}

export interface SemgrepRunResult {
  readonly engine: 'semgrep' | 'tree-sitter-fallback';
  readonly fallbackReason?: SemgrepFallbackReason;
  readonly rulesetSha256: string;
  readonly sinks: readonly SinkRecord[];
}

interface RawSemgrepResult {
  readonly check_id?: string;
  readonly path?: string;
  readonly start?: { readonly line?: number; readonly col?: number };
  readonly extra?: {
    readonly message?: string;
    readonly lines?: string;
    readonly metadata?: Readonly<Record<string, unknown>>;
  };
}

function normalizeConfidence(raw: unknown): SinkConfidence {
  const s = typeof raw === 'string' ? raw.toLowerCase() : '';
  if (s === 'high') return 'high';
  if (s === 'low') return 'low';
  return 'medium';
}

async function computeRulesetSha256(rulesDir: string): Promise<string> {
  const hash = createHash('sha256');
  try {
    const entries = await fs.readdir(rulesDir, { withFileTypes: true });
    const files = entries
      .filter((e) => e.isFile() && /\.(?:yaml|yml)$/iu.test(e.name))
      .map((e) => e.name)
      .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    if (files.length === 0) return hash.update('empty').digest('hex').slice(0, 24);
    for (const file of files) {
      hash.update(file);
      hash.update('\0');
      hash.update(await fs.readFile(path.join(rulesDir, file)));
      hash.update('\0');
    }
    return hash.digest('hex').slice(0, 24);
  } catch {
    return hash.update('missing').digest('hex').slice(0, 24);
  }
}

function makeSinkId(file: string, line: number, category: string, ruleId: string): string {
  return createHash('sha256').update(`${file}:${line}:${category}:${ruleId}`).digest('hex').slice(0, 12);
}

export async function runOfflineSemgrep(options: {
  readonly repoPath: string;
  readonly rulesDir?: string | undefined;
  readonly codePathAvoids?: readonly string[] | undefined;
  readonly timeoutMs?: number | undefined;
}): Promise<SemgrepRunResult> {
  const rulesDir = options.rulesDir ?? process.env.SHANNON_SEMGREP_RULES_DIR ?? defaultBundledRulesDir();
  const rulesetSha256 = await computeRulesetSha256(rulesDir);

  if (process.env.SHANNON_DISABLE_SEMGREP === '1') {
    return { engine: 'tree-sitter-fallback', fallbackReason: 'disabled', rulesetSha256, sinks: [] };
  }

  try {
    const stat = await fs.stat(rulesDir);
    if (!stat.isDirectory()) {
      return { engine: 'tree-sitter-fallback', fallbackReason: 'rules_missing', rulesetSha256, sinks: [] };
    }
  } catch {
    return { engine: 'tree-sitter-fallback', fallbackReason: 'rules_missing', rulesetSha256, sinks: [] };
  }

  const args: string[] = [
    '--config',
    rulesDir,
    '--json',
    '--metrics=off',
    '--disable-version-check',
    '--no-git-ignore',
    '--quiet',
    '--timeout',
    '15',
    '--max-target-bytes',
    '524288',
  ];
  for (const excl of ALWAYS_EXCLUDED_GLOBS) {
    args.push('--exclude', excl);
  }
  for (const avoid of options.codePathAvoids ?? []) {
    const trimmed = avoid.trim();
    if (trimmed) args.push('--exclude', trimmed);
  }
  args.push('.');

  let stdout = '';
  try {
    const execResult = await execFileAsync('semgrep', args, {
      cwd: options.repoPath,
      timeout: options.timeoutMs ?? DEFAULT_TIMEOUT_MS,
      maxBuffer: 16 * 1024 * 1024,
      env: {
        ...process.env,
        SEMGREP_SEND_METRICS: 'off',
        SEMGREP_ENABLE_VERSION_CHECK: '0',
      },
    });
    stdout = execResult.stdout;
  } catch (error) {
    const err = error as { code?: unknown; killed?: unknown; signal?: unknown };
    let fallbackReason: SemgrepFallbackReason = 'exec_error';
    if (err?.code === 'ENOENT') fallbackReason = 'binary_missing';
    else if (err?.killed === true || err?.signal === 'SIGTERM' || err?.code === 'ETIMEDOUT') {
      fallbackReason = 'timeout';
    }
    return { engine: 'tree-sitter-fallback', fallbackReason, rulesetSha256, sinks: [] };
  }

  let parsed: { readonly results?: readonly RawSemgrepResult[] };
  try {
    parsed = JSON.parse(stdout || '{}') as { readonly results?: readonly RawSemgrepResult[] };
  } catch {
    return { engine: 'tree-sitter-fallback', fallbackReason: 'invalid_json', rulesetSha256, sinks: [] };
  }

  const results = Array.isArray(parsed.results) ? parsed.results : [];
  const sinks: SinkRecord[] = [];
  const repoRootResolved = path.resolve(options.repoPath);

  for (const item of results) {
    if (typeof item.path !== 'string' || !item.path) continue;
    const rel = item.path.split(path.sep).join('/').replace(/^\.\//u, '');
    if (!rel || rel.startsWith('..') || path.isAbsolute(rel)) continue;
    if (rel.startsWith('.shannon/') || rel === '.shannon' || rel.startsWith('.playwright/') || rel === '.playwright') {
      continue;
    }
    const absCandidate = path.resolve(repoRootResolved, rel);
    if (!absCandidate.startsWith(`${repoRootResolved}${path.sep}`)) continue;

    const line = typeof item.start?.line === 'number' && item.start.line > 0 ? Math.trunc(item.start.line) : 1;
    const col = typeof item.start?.col === 'number' && item.start.col > 0 ? Math.trunc(item.start.col) : 1;
    const ruleId =
      typeof item.check_id === 'string' && item.check_id
        ? item.check_id.replace(/^.*\./u, '') === item.check_id
          ? item.check_id
          : item.check_id.split('.').slice(-2).join('.')
        : 'semgrep.sink';
    const meta = item.extra?.metadata;
    const category = typeof meta?.category === 'string' && meta.category ? meta.category : 'generic';
    const confidence = normalizeConfidence(meta?.confidence);
    const snippet = typeof item.extra?.lines === 'string' ? item.extra.lines.trim().slice(0, 180) : '';

    sinks.push({
      id: makeSinkId(rel, line, category, ruleId),
      file: rel,
      line,
      col,
      enclosing_symbol: '<module>',
      category,
      engine: 'semgrep',
      rule_id: ruleId,
      confidence,
      snippet,
    });
  }
  return { engine: 'semgrep', rulesetSha256, sinks };
}
