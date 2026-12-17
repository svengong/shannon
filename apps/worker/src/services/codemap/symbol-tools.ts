// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

import { constants as fsConstants } from 'node:fs';
import fs from 'node:fs/promises';
import path from 'node:path';
import { defineTool, type ToolDefinition } from '@earendil-works/pi-coding-agent';
import { Type } from 'typebox';
import {
  CodemapIntegrityError,
  loadVerifiedCodemapManifest,
  readVerifiedCodemapArtifact,
} from './builder.js';
import { grammarForFile, parseFileSymbolsAndSignals } from './parser.js';
import type { CodemapManifest, DependencyGraph, SymbolsIndex } from './types.js';

export const SYMBOL_NAVIGATION_TOOL_NAMES = ['get_file_outline', 'find_symbol', 'find_references'] as const;

const MAX_FIND_SYMBOL_MATCHES = 50;
const MAX_FIND_REFERENCE_MATCHES = 80;
const MAX_FIND_REFERENCE_CANDIDATE_FILES = 150;
const MAX_SYMBOL_FILE_BYTES = 2 * 1024 * 1024;

export interface SymbolNavigationToolOptions {
  readonly repoPath: string;
  readonly codemapDir?: string | undefined;
  /** Must validate path confinement and return a normalized repo-relative POSIX path, or throw. */
  readonly checkPathAllowed: (requestedPath: string) => Promise<string>;
  readonly readConfinedFile?: ((normalizedRelPath: string) => Promise<string>) | undefined;
}

function compareCodeUnits(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&');
}

function compileFileGlob(glob?: string): RegExp | null {
  if (!glob || !glob.trim()) return null;
  const trimmed = glob.trim().replace(/^\.\//u, '');
  if (trimmed.length > 256) {
    throw new Error('File glob filter exceeds maximum length (256 chars).');
  }
  const collapsed = trimmed.replace(/(?:\*\*\/)+/gu, '**/').replace(/\*\*+/gu, '**');
  const globstarCount = (collapsed.match(/\*\*/gu) ?? []).length;
  if (globstarCount > 3) {
    throw new Error('File glob filter exceeds maximum ** segments (3).');
  }
  const escaped = collapsed
    .replace(/[\\^$+?.()|{}[\]*]/gu, (ch) => `\\${ch}`)
    .replace(/\\\*\\\*\//gu, '(?:.*/)?')
    .replace(/\\\*\\\*/gu, '.*')
    .replace(/\\\*/gu, '[^/]*');
  return new RegExp(`^${escaped}$`, 'u');
}

export function createSymbolNavigationTools(options: SymbolNavigationToolOptions): ToolDefinition[] {
  const defaultReadConfined = async (relPath: string): Promise<string> => {
    const abs = path.resolve(options.repoPath, relPath);
    const handle = await fs.open(abs, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW | (fsConstants.O_NONBLOCK ?? 0));
    try {
      const stats = await handle.stat();
      if (!stats.isFile()) {
        throw new Error(`Refused to read non-regular file: ${relPath}`);
      }
      if (stats.size > MAX_SYMBOL_FILE_BYTES) {
        throw new Error(`File exceeds symbol navigation size limit (${MAX_SYMBOL_FILE_BYTES} bytes): ${relPath}`);
      }
      return await handle.readFile({ encoding: 'utf8' });
    } finally {
      await handle.close();
    }
  };
  const readConfined = options.readConfinedFile ?? defaultReadConfined;

  let cachedManifestSha: string | null = null;
  let cachedSymbols: SymbolsIndex | null = null;
  let cachedGraph: DependencyGraph | null = null;

  async function loadVerifiedManifest(): Promise<CodemapManifest | null> {
    if (!options.codemapDir) return null;
    try {
      const manifest = await loadVerifiedCodemapManifest(options.codemapDir);
      if (cachedManifestSha !== manifest.manifestSha256) {
        cachedManifestSha = manifest.manifestSha256;
        cachedSymbols = null;
        cachedGraph = null;
      }
      return manifest;
    } catch (error) {
      if (error instanceof CodemapIntegrityError && error.code === 'codemap_absent') {
        return null;
      }
      throw error;
    }
  }

  async function loadSymbolsIndex(): Promise<SymbolsIndex | null> {
    const manifest = await loadVerifiedManifest();
    if (!manifest || !options.codemapDir) return null;
    if (cachedSymbols) return cachedSymbols;
    const loaded = await readVerifiedCodemapArtifact<SymbolsIndex>(options.codemapDir, manifest, 'symbols.json', true);
    cachedSymbols = loaded;
    return loaded;
  }

  async function loadGraph(): Promise<DependencyGraph | null> {
    const manifest = await loadVerifiedManifest();
    if (!manifest || !options.codemapDir) return null;
    if (cachedGraph) return cachedGraph;
    const loaded = await readVerifiedCodemapArtifact<DependencyGraph>(options.codemapDir, manifest, 'graph.json', true);
    cachedGraph = loaded;
    return loaded;
  }

  const getFileOutlineTool = defineTool({
    name: 'get_file_outline',
    label: 'Get file symbol outline',
    description:
      'Return AST class/function/method signatures and exact [startLine..endLine] ranges for one repository file. Prefer checking this before reading large files in full.',
    promptSnippet: 'get_file_outline: view AST symbols and line ranges of a file',
    parameters: Type.Object(
      {
        path: Type.String({ minLength: 1, description: 'Repository-relative path to inspect' }),
      },
      { additionalProperties: false },
    ),
    async execute(_toolCallId, params) {
      const relPath = await options.checkPathAllowed(params.path);
      if (grammarForFile(relPath) === null) {
        return {
          content: [
            {
              type: 'text' as const,
              text: JSON.stringify({
                status: 'unsupported_language',
                path: relPath,
                fallback: 'use grep and read',
              }),
            },
          ],
          details: undefined,
        };
      }

      const index = await loadSymbolsIndex();
      let fileSymbols = index?.symbols.filter((sym) => sym.file === relPath) ?? [];

      if (fileSymbols.length === 0) {
        const content = await readConfined(relPath);
        const parsed = await parseFileSymbolsAndSignals(relPath, content);
        if (!parsed.supported) {
          return {
            content: [
              {
                type: 'text' as const,
                text: JSON.stringify({
                  status: 'unsupported_language',
                  path: relPath,
                  fallback: 'use grep and read',
                }),
              },
            ],
            details: undefined,
          };
        }
        fileSymbols = [...parsed.symbols];
      }

      if (fileSymbols.length === 0) {
        return {
          content: [
            {
              type: 'text' as const,
              text: `${relPath}: (no top-level classes/functions/methods found; call read(path) directly if inspecting module-level code)`,
            },
          ],
          details: undefined,
        };
      }

      const lines = fileSymbols.map((sym) => {
        const prefix = sym.parent ? `${sym.parent}.` : '';
        const decs = sym.decorators && sym.decorators.length > 0 ? `${sym.decorators.join(' ')} ` : '';
        return `[L${sym.startLine}-${sym.endLine}] ${sym.kind} ${prefix}${sym.name}: ${decs}${sym.signature}`;
      });
      return {
        content: [
          {
            type: 'text' as const,
            text: `# Symbol outline: ${relPath} (${fileSymbols.length} symbols)\n${lines.join('\n')}`,
          },
        ],
        details: undefined,
      };
    },
  });

  const findSymbolTool = defineTool({
    name: 'find_symbol',
    label: 'Find symbol definition',
    description:
      'Locate symbol definitions (function, method, class, struct, interface, type) across the indexed codebase without running full-repo text grep.',
    promptSnippet: 'find_symbol: look up symbol definition file and line range',
    parameters: Type.Object(
      {
        name: Type.String({ minLength: 1, description: 'Exact or partial symbol name (case-insensitive)' }),
        kind: Type.Optional(
          Type.String({ description: 'Optional symbol kind filter: function, method, class, interface, struct, type' }),
        ),
        file_glob: Type.Optional(Type.String({ description: 'Optional path glob filter (e.g. "src/auth/**")' })),
      },
      { additionalProperties: false },
    ),
    async execute(_toolCallId, params) {
      const index = await loadSymbolsIndex();
      if (!index) {
        return {
          content: [
            {
              type: 'text' as const,
              text: JSON.stringify({
                status: 'codemap_unavailable',
                fallback: 'use grep and read',
              }),
            },
          ],
          details: undefined,
        };
      }

      const needle = params.name.trim().toLowerCase();
      const kindFilter = params.kind?.trim().toLowerCase();
      const globRe = compileFileGlob(params.file_glob);
      const allowanceCache = new Map<string, boolean>();
      const matches: string[] = [];

      const candidates = [...index.symbols]
        .filter((sym) => {
          if (kindFilter && sym.kind.toLowerCase() !== kindFilter) return false;
          if (globRe && !globRe.test(sym.file)) return false;
          const qualified = sym.parent ? `${sym.parent}.${sym.name}` : sym.name;
          return qualified.toLowerCase().includes(needle);
        })
        .sort((a, b) => {
          const aExact = a.name.toLowerCase() === needle ? 0 : 1;
          const bExact = b.name.toLowerCase() === needle ? 0 : 1;
          if (aExact !== bExact) return aExact - bExact;
          const fCmp = compareCodeUnits(a.file, b.file);
          return fCmp !== 0 ? fCmp : a.startLine - b.startLine;
        });

      for (const sym of candidates) {
        if (matches.length >= MAX_FIND_SYMBOL_MATCHES) break;
        let allowed = allowanceCache.get(sym.file);
        if (allowed === undefined) {
          try {
            await options.checkPathAllowed(sym.file);
            allowed = true;
          } catch {
            allowed = false;
          }
          allowanceCache.set(sym.file, allowed);
        }
        if (!allowed) continue;
        const prefix = sym.parent ? `${sym.parent}.` : '';
        matches.push(`${sym.file}:${sym.startLine}-${sym.endLine} [${sym.kind}] ${prefix}${sym.name} :: ${sym.signature}`);
      }

      if (matches.length === 0) {
        return {
          content: [{ type: 'text' as const, text: `No indexed symbols matching "${params.name}". Fallback: use grep or find.` }],
          details: undefined,
        };
      }
      return {
        content: [
          {
            type: 'text' as const,
            text: `# Symbols matching "${params.name}" (${matches.length} shown)\n${matches.join('\n')}`,
          },
        ],
        details: undefined,
      };
    },
  });

  const findReferencesTool = defineTool({
    name: 'find_references',
    label: 'Find symbol references across files',
    description:
      'Find cross-file call sites and references to a symbol using the pre-built dependency graph and confined source verification.',
    promptSnippet: 'find_references: trace callers and references of a symbol',
    parameters: Type.Object(
      {
        symbol: Type.String({ minLength: 2, description: 'Symbol or function/class name to trace' }),
        scope_file: Type.Optional(Type.String({ description: 'Optional file path to search or filter references in' })),
      },
      { additionalProperties: false },
    ),
    async execute(_toolCallId, params) {
      const symbolName = params.symbol.trim();
      const index = await loadSymbolsIndex();
      const graph = await loadGraph();

      const candidateFiles = new Set<string>();
      if (params.scope_file) {
        const checkedScope = await options.checkPathAllowed(params.scope_file);
        candidateFiles.add(checkedScope);
      } else {
        // Seed candidate caller files from dependency edges + symbol definitions
        if (graph) {
          const defFiles = new Set(
            (index?.symbols ?? []).filter((s) => s.name === symbolName).map((s) => s.file),
          );
          for (const edge of graph.edges) {
            if (edge.symbols.includes(symbolName) || defFiles.has(edge.to)) {
              candidateFiles.add(edge.from);
              if (candidateFiles.size >= MAX_FIND_REFERENCE_CANDIDATE_FILES) break;
            }
          }
          for (const f of defFiles) {
            if (candidateFiles.size >= MAX_FIND_REFERENCE_CANDIDATE_FILES) break;
            candidateFiles.add(f);
          }
        }
        // Fallback: also include files known in symbols index (capped) when graph had no direct hits
        if (candidateFiles.size === 0 && index) {
          for (const sym of index.symbols) {
            candidateFiles.add(sym.file);
            if (candidateFiles.size >= MAX_FIND_REFERENCE_CANDIDATE_FILES) break;
          }
        }
      }

      const wordRe = new RegExp(`\\b${escapeRegExp(symbolName)}\\b`, 'u');
      const references: string[] = [];

      for (const file of [...candidateFiles].sort(compareCodeUnits)) {
        if (references.length >= MAX_FIND_REFERENCE_MATCHES) break;
        let checkedFile: string;
        try {
          checkedFile = await options.checkPathAllowed(file);
        } catch {
          continue;
        }
        let content: string;
        try {
          content = await readConfined(checkedFile);
        } catch {
          continue;
        }
        const fileSymbols = index?.symbols.filter((s) => s.file === checkedFile) ?? [];
        const lines = content.replace(/\r\n?/gu, '\n').split('\n');
        for (let i = 0; i < lines.length; i++) {
          if (references.length >= MAX_FIND_REFERENCE_MATCHES) break;
          const text = lines[i] ?? '';
          if (!wordRe.test(text)) continue;
          const lineNo = i + 1;
          let enclosing = '<module>';
          for (const sym of fileSymbols) {
            if (lineNo >= sym.startLine && lineNo <= sym.endLine) {
              enclosing = sym.parent ? `${sym.parent}.${sym.name}` : sym.name;
            }
          }
          references.push(`${checkedFile}:${lineNo} (${enclosing}): ${text.trim().slice(0, 160)}`);
        }
      }

      if (references.length === 0) {
        return {
          content: [
            {
              type: 'text' as const,
              text: `No indexed references found for "${symbolName}". Fallback: call grep("${symbolName}") if targeting unindexed configs/templates.`,
            },
          ],
          details: undefined,
        };
      }

      return {
        content: [
          {
            type: 'text' as const,
            text: `# References to "${symbolName}" (${references.length} hits)\n${references.join('\n')}`,
          },
        ],
        details: undefined,
      };
    },
  });

  return [getFileOutlineTool, findSymbolTool, findReferencesTool] as unknown as ToolDefinition[];
}
