// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

import path from 'node:path';
import type { DependencyGraph, GraphEdge, ParsedSourceSignals, SinkRecord } from './types.js';
import { TREE_SITTER_SCHEMA_VERSION } from './types.js';

function compareCodeUnits(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

const RESOLVE_CANDIDATE_EXTS = ['', '.ts', '.tsx', '.js', '.mjs', '.py', '.go', '.java', '.php', '.rb', '/index.ts', '/index.js', '/__init__.py'];

function resolveRelativeImport(fromFile: string, imp: string, knownFiles: ReadonlySet<string>): string | null {
  if (!imp.startsWith('.')) return null;
  const fromDir = path.posix.dirname(fromFile);
  const rawBase = path.posix.normalize(path.posix.join(fromDir, imp));
  // Strip `.js` ESM specifier back to `.ts`/`.tsx` when scanning TypeScript repos.
  const stripped = rawBase.replace(/\.(?:mjs|cjs|js)$/u, '');
  const bases = stripped !== rawBase ? [rawBase, stripped] : [rawBase];
  for (const base of bases) {
    for (const ext of RESOLVE_CANDIDATE_EXTS) {
      const candidate = `${base}${ext}`;
      if (knownFiles.has(candidate)) return candidate;
    }
  }
  return null;
}

export function buildDependencyGraph(
  parsedFiles: readonly ParsedSourceSignals[],
  sinks: readonly SinkRecord[],
): DependencyGraph {
  const knownFiles = new Set(parsedFiles.map((f) => f.file));

  // Symbol name -> defining file(s). Only resolve non-trivial symbol names (>= 4 chars) to limit noise.
  const filesBySymbol = new Map<string, string[]>();
  for (const parsed of parsedFiles) {
    for (const sym of parsed.symbols) {
      if (sym.name.length < 4) continue;
      const list = filesBySymbol.get(sym.name);
      if (list) {
        if (!list.includes(parsed.file)) list.push(parsed.file);
      } else {
        filesBySymbol.set(sym.name, [parsed.file]);
      }
    }
  }

  const edgeMap = new Map<string, { from: string; to: string; weight: number; symbols: Set<string> }>();
  const addEdge = (from: string, to: string, weight: number, symLabel: string): void => {
    if (from === to) return;
    const key = `${from}\0${to}`;
    const existing = edgeMap.get(key);
    if (existing) {
      existing.weight += weight;
      existing.symbols.add(symLabel);
    } else {
      edgeMap.set(key, { from, to, weight, symbols: new Set([symLabel]) });
    }
  };

  for (const parsed of parsedFiles) {
    for (const imp of parsed.imports) {
      const target = resolveRelativeImport(parsed.file, imp, knownFiles);
      if (target) {
        addEdge(parsed.file, target, 2.0, `import:${path.posix.basename(target)}`);
      }
    }
    for (const ref of parsed.referencedNames) {
      const owners = filesBySymbol.get(ref);
      if (!owners || owners.length === 0 || owners.length > 4) continue;
      const share = 1.0 / owners.length;
      for (const owner of owners) {
        addEdge(parsed.file, owner, share, ref);
      }
    }
  }

  const edges: GraphEdge[] = [...edgeMap.values()]
    .map((e) => ({
      from: e.from,
      to: e.to,
      weight: Number(e.weight.toFixed(3)),
      symbols: [...e.symbols].sort(compareCodeUnits).slice(0, 12),
    }))
    .sort((a, b) => {
      const fromCmp = compareCodeUnits(a.from, b.from);
      return fromCmp !== 0 ? fromCmp : compareCodeUnits(a.to, b.to);
    });

  // Personalization prior: boost files with routes, auth/middleware terms, or detected sinks.
  const sinkCountByFile = new Map<string, number>();
  for (const sink of sinks) {
    sinkCountByFile.set(sink.file, (sinkCountByFile.get(sink.file) ?? 0) + 1);
  }

  const sortedFiles = parsedFiles.map((f) => f.file).sort(compareCodeUnits);
  const n = sortedFiles.length;
  const pageRank: Record<string, number> = {};
  if (n === 0) {
    return { schemaVersion: TREE_SITTER_SCHEMA_VERSION, edges, pageRank };
  }

  const priors = new Map<string, number>();
  let priorSum = 0;
  for (const parsed of parsedFiles) {
    let boost = 1.0;
    if (parsed.routes.length > 0) boost += 2.5;
    if (/(auth|jwt|session|token|middleware|guard|rbac|acl|login|oauth|admin)/iu.test(parsed.file)) boost += 2.0;
    const fileSinks = sinkCountByFile.get(parsed.file) ?? 0;
    if (fileSinks > 0) boost += Math.min(4.0, fileSinks * 1.2);
    priors.set(parsed.file, boost);
    priorSum += boost;
  }
  for (const file of sortedFiles) {
    priors.set(file, (priors.get(file) ?? 1.0) / priorSum);
  }

  // Adjacency outgoing weights
  const outgoing = new Map<string, Array<{ to: string; weight: number }>>();
  const outSum = new Map<string, number>();
  for (const edge of edges) {
    const list = outgoing.get(edge.from);
    if (list) list.push({ to: edge.to, weight: edge.weight });
    else outgoing.set(edge.from, [{ to: edge.to, weight: edge.weight }]);
    outSum.set(edge.from, (outSum.get(edge.from) ?? 0) + edge.weight);
  }

  let ranks = new Map<string, number>();
  for (const file of sortedFiles) ranks.set(file, priors.get(file) ?? 1 / n);

  const damping = 0.85;
  for (let iter = 0; iter < 20; iter++) {
    const next = new Map<string, number>();
    let danglingMass = 0;
    for (const file of sortedFiles) {
      if ((outSum.get(file) ?? 0) === 0) danglingMass += ranks.get(file) ?? 0;
      next.set(file, (1 - damping) * (priors.get(file) ?? 1 / n));
    }
    for (const file of sortedFiles) {
      const prior = priors.get(file) ?? 1 / n;
      next.set(file, (next.get(file) ?? 0) + damping * danglingMass * prior);
      const outs = outgoing.get(file);
      const total = outSum.get(file) ?? 0;
      if (!outs || total <= 0) continue;
      const r = ranks.get(file) ?? 0;
      for (const edge of outs) {
        next.set(edge.to, (next.get(edge.to) ?? 0) + damping * r * (edge.weight / total));
      }
    }
    ranks = next;
  }

  for (const file of sortedFiles) {
    pageRank[file] = Number((ranks.get(file) ?? 0).toFixed(6));
  }

  return {
    schemaVersion: TREE_SITTER_SCHEMA_VERSION,
    edges,
    pageRank,
  };
}

/**
 * Render Aider-style PageRank repository skeleton within a fixed token budget (~4 chars/token).
 */
export function renderAiderRepoMap(
  parsedFiles: readonly ParsedSourceSignals[],
  pageRank: Readonly<Record<string, number>>,
  maxTokens = 3072,
): string {
  const maxBytes = Math.max(1024, Math.trunc(maxTokens * 4));
  const ranked = [...parsedFiles]
    .filter((f) => f.supported || f.routes.length > 0 || f.sinks.length > 0)
    .sort((a, b) => {
      const ra = pageRank[a.file] ?? 0;
      const rb = pageRank[b.file] ?? 0;
      if (rb !== ra) return rb - ra;
      return compareCodeUnits(a.file, b.file);
    });

  const header = '# Repository Skeleton Map (PageRank-ordered AST signatures, 0-LLM)\n';
  let out = header;
  let truncatedCount = 0;

  for (const file of ranked) {
    const score = (pageRank[file.file] ?? 0).toFixed(4);
    const sectionLines = [`\n## ${file.file} (rank=${score}, lines=${file.lines})`];
    if (file.symbols.length === 0) {
      if (file.routes.length > 0) {
        for (const r of file.routes.slice(0, 6)) {
          sectionLines.push(`- route ${r.method} ${r.path} [L${r.line}]`);
        }
      } else {
        sectionLines.push('- (module-level script)');
      }
    } else {
      for (const sym of file.symbols.slice(0, 40)) {
        const prefix = sym.parent ? `  ${sym.parent}.` : '';
        const decs = sym.decorators && sym.decorators.length > 0 ? `${sym.decorators.join(' ')} ` : '';
        sectionLines.push(`- [L${sym.startLine}-${sym.endLine}] ${sym.kind} ${prefix}${sym.name}: ${decs}${sym.signature}`);
      }
      if (file.symbols.length > 40) {
        sectionLines.push(`- ... (${file.symbols.length - 40} more symbols; use get_file_outline)`);
      }
    }
    const block = `${sectionLines.join('\n')}\n`;
    if (Buffer.byteLength(out, 'utf8') + Buffer.byteLength(block, 'utf8') > maxBytes) {
      truncatedCount += 1;
      continue;
    }
    out += block;
  }

  if (truncatedCount > 0) {
    out += `\n(${truncatedCount} lower-ranked files omitted by ${maxTokens}-token budget; query with get_file_outline / find_symbol.)\n`;
  }
  return out;
}
