// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

import type { RepoScaleTier } from '../repo-scale.js';

export const TREE_SITTER_SCHEMA_VERSION = 2;

export type CodemapArtifactName =
  | 'repo_map.md'
  | 'symbols.json'
  | 'graph.json'
  | 'sinks.json'
  | 'routes_static.json';

export const CODEMAP_ARTIFACT_NAMES: readonly CodemapArtifactName[] = [
  'repo_map.md',
  'symbols.json',
  'graph.json',
  'sinks.json',
  'routes_static.json',
] as const;

export interface CodemapArtifactEntry {
  readonly path: string;
  readonly sha256: string;
  readonly bytes: number;
}

export interface CodemapSkipCounters {
  readonly ignoredDirs: number;
  readonly avoided: number;
  readonly symlinks: number;
  readonly outsideRoot: number;
  readonly emptyFiles: number;
  readonly oversizedFiles: number;
  readonly maxFilesTruncated: number;
  readonly binaryFiles: number;
  readonly unreadableFiles: number;
}

export type ParseStatus = 'parsed' | 'partial' | 'unsupported' | 'grammar_failed' | 'read_failed';

export interface LanguageParseStats {
  readonly parsed: number;
  readonly partial: number;
  readonly unsupported: number;
  readonly grammarFailed: number;
  readonly readFailed: number;
}

export type SemgrepFallbackReason =
  | 'disabled'
  | 'rules_missing'
  | 'binary_missing'
  | 'timeout'
  | 'exec_error'
  | 'invalid_json';

export interface CodemapRef {
  readonly dirPath: string;
  readonly manifestSha256: string;
  readonly scaleTier?: RepoScaleTier;
}

export type SymbolKind = 'function' | 'method' | 'class' | 'interface' | 'struct' | 'type' | 'module';

export interface SymbolEntry {
  readonly name: string;
  readonly kind: SymbolKind;
  readonly file: string;
  readonly signature: string;
  readonly startLine: number;
  readonly endLine: number;
  readonly decorators?: readonly string[];
  readonly parent?: string;
}

export interface FileReferenceIndex {
  readonly file: string;
  readonly imports: readonly string[];
  readonly referencedNames: readonly string[];
}

export interface GraphEdge {
  readonly from: string;
  readonly to: string;
  readonly weight: number;
  readonly symbols: readonly string[];
}

export interface DependencyGraph {
  readonly schemaVersion: number;
  readonly edges: readonly GraphEdge[];
  readonly pageRank: Readonly<Record<string, number>>;
}

export type SinkConfidence = 'high' | 'medium' | 'low';

export interface SinkRecord {
  readonly id: string;
  readonly file: string;
  readonly line: number;
  readonly col: number;
  readonly enclosing_symbol: string;
  readonly category: string;
  readonly engine: 'semgrep' | 'tree-sitter';
  readonly rule_id: string;
  readonly confidence: SinkConfidence;
  readonly snippet: string;
}

export interface RouteRecord {
  readonly file: string;
  readonly line: number;
  readonly method: string;
  readonly path: string;
  readonly handler: string;
  readonly framework: string;
}

export interface SymbolsIndex {
  readonly schemaVersion: number;
  readonly symbols: readonly SymbolEntry[];
  readonly unsupportedFiles: readonly string[];
}

export interface CodemapManifest {
  readonly treeSitterSchemaVersion: number;
  readonly published: true;
  readonly generationId: string;
  readonly truncated: boolean;
  readonly discoveredFiles: number;
  readonly sourceFiles: number;
  readonly totalLoc: number;
  readonly scaleTier: RepoScaleTier;
  readonly languages: Readonly<Record<string, number>>;
  readonly languageStats: Readonly<Record<string, LanguageParseStats>>;
  readonly skips: CodemapSkipCounters;
  readonly symbolCount: number;
  readonly sinkCount: number;
  readonly routeCount: number;
  readonly semgrepEngine: 'semgrep' | 'tree-sitter-fallback';
  readonly semgrepFallbackReason?: SemgrepFallbackReason;
  readonly semgrepRulesetSha256: string;
  readonly artifacts: Readonly<Record<CodemapArtifactName, CodemapArtifactEntry>>;
  readonly manifestSha256: string;
}

export interface ParsedSourceSignals {
  readonly file: string;
  readonly language: string;
  readonly lines: number;
  readonly supported: boolean;
  readonly parseStatus: ParseStatus;
  readonly syntaxError: boolean;
  readonly symbols: readonly SymbolEntry[];
  readonly imports: readonly string[];
  readonly referencedNames: readonly string[];
  readonly routes: readonly RouteRecord[];
  readonly sinks: readonly SinkRecord[];
}
