// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

import { createHash } from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { atomicWrite, ensureDirectory } from '../../utils/file-io.js';
import { classifyRepositoryScale } from '../repo-scale.js';
import { buildDependencyGraph, renderAiderRepoMap } from './pagerank.js';
import { grammarForFile, parseFileSymbolsAndSignals } from './parser.js';
import { runOfflineSemgrep } from './semgrep-runner.js';
import type {
  CodemapArtifactEntry,
  CodemapArtifactName,
  CodemapManifest,
  CodemapRef,
  CodemapSkipCounters,
  DependencyGraph,
  LanguageParseStats,
  ParsedSourceSignals,
  ParseStatus,
  RouteRecord,
  SinkRecord,
  SymbolEntry,
  SymbolsIndex,
} from './types.js';
import { CODEMAP_ARTIFACT_NAMES, TREE_SITTER_SCHEMA_VERSION } from './types.js';

const IGNORED_DIRS = new Set([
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
  '.next',
  '.nuxt',
  '.turbo',
]);

const MAX_SOURCE_FILES = 5_000;
const MAX_TRUNCATION_PROBE_FILES = 50_000;
const MAX_FILE_BYTES = 512 * 1024;
const BINARY_PEEK_BYTES = 8 * 1024;
const PARSE_CONCURRENCY = 8;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/u;
const SAFE_GENERATION_ID_RE = /^[A-Za-z0-9_-]{8,64}$/u;

export class CodemapIntegrityError extends Error {
  constructor(
    message: string,
    readonly code: 'codemap_absent' | 'codemap_corrupt',
  ) {
    super(message);
    this.name = 'CodemapIntegrityError';
  }
}

function compareCodeUnits(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function sha256Hex(content: string | Buffer): string {
  return createHash('sha256').update(content).digest('hex');
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function compileAvoidMatchers(avoids: readonly string[]): RegExp[] {
  const matchers: RegExp[] = [];
  for (const raw of avoids) {
    const trimmed = raw.trim().replace(/^\.\//u, '').replace(/\/+$/u, '');
    if (!trimmed) continue;
    const escaped = trimmed
      .replace(/[\\^$+?.()|{}[\]*]/gu, (ch) => `\\${ch}`)
      .replace(/\\\*\\\*\//gu, '(?:.*/)?')
      .replace(/\\\*\\\*/gu, '.*')
      .replace(/\\\*/gu, '[^/]*');
    const prefix = trimmed.includes('/') ? '' : '(?:.*/)?';
    matchers.push(new RegExp(`^${prefix}${escaped}(?:/.*)?$`, 'u'));
  }
  return matchers;
}

async function isBinaryPrefix(absPath: string, size: number): Promise<boolean> {
  const toRead = Math.min(size, BINARY_PEEK_BYTES);
  const fh = await fs.open(absPath, 'r');
  try {
    const buf = Buffer.allocUnsafe(toRead);
    let offset = 0;
    while (offset < toRead) {
      const { bytesRead } = await fh.read(buf, offset, toRead - offset, offset);
      if (bytesRead <= 0) break;
      offset += bytesRead;
    }
    return buf.subarray(0, offset).includes(0);
  } finally {
    await fh.close();
  }
}

interface CollectedRepoFiles {
  readonly files: readonly string[];
  readonly discoveredFiles: number;
  readonly skips: CodemapSkipCounters;
}

async function collectRepoFiles(repoPath: string, codePathAvoids: readonly string[]): Promise<CollectedRepoFiles> {
  const realRoot = await fs.realpath(repoPath);
  const avoids = compileAvoidMatchers(codePathAvoids);
  const files: string[] = [];
  let discoveredFiles = 0;

  let ignoredDirs = 0;
  let avoided = 0;
  let symlinks = 0;
  let outsideRoot = 0;
  let emptyFiles = 0;
  let oversizedFiles = 0;
  let maxFilesTruncated = 0;
  let binaryFiles = 0;
  let unreadableFiles = 0;

  const isDenied = (relPosix: string): boolean => avoids.some((re) => re.test(relPosix));

  async function walk(absDir: string, relDir: string): Promise<void> {
    if (files.length >= MAX_SOURCE_FILES && maxFilesTruncated >= MAX_TRUNCATION_PROBE_FILES) return;
    let entries;
    try {
      entries = await fs.readdir(absDir, { withFileTypes: true });
    } catch {
      unreadableFiles += 1;
      return;
    }
    entries.sort((a, b) => compareCodeUnits(a.name, b.name));

    for (const entry of entries) {
      if (files.length >= MAX_SOURCE_FILES && maxFilesTruncated >= MAX_TRUNCATION_PROBE_FILES) break;
      if (entry.isSymbolicLink()) {
        symlinks += 1;
        continue;
      }
      const relPosix = relDir ? `${relDir}/${entry.name}` : entry.name;
      const absPath = path.join(absDir, entry.name);
      if (entry.isDirectory()) {
        if (IGNORED_DIRS.has(entry.name)) {
          ignoredDirs += 1;
          continue;
        }
        if (isDenied(relPosix)) {
          avoided += 1;
          continue;
        }
        await walk(absPath, relPosix);
        continue;
      }
      if (!entry.isFile()) continue;
      if (isDenied(relPosix)) {
        avoided += 1;
        continue;
      }

      discoveredFiles += 1;

      let stat;
      try {
        const realFile = await fs.realpath(absPath);
        if (!realFile.startsWith(`${realRoot}${path.sep}`) && realFile !== realRoot) {
          outsideRoot += 1;
          continue;
        }
        stat = await fs.stat(absPath);
      } catch {
        unreadableFiles += 1;
        continue;
      }

      if (stat.size === 0) {
        emptyFiles += 1;
        continue;
      }
      if (stat.size > MAX_FILE_BYTES) {
        oversizedFiles += 1;
        continue;
      }

      try {
        if (await isBinaryPrefix(absPath, stat.size)) {
          binaryFiles += 1;
          continue;
        }
      } catch {
        unreadableFiles += 1;
        continue;
      }

      if (files.length >= MAX_SOURCE_FILES) {
        maxFilesTruncated += 1;
        continue;
      }
      files.push(relPosix);
    }
  }

  await walk(realRoot, '');
  return {
    files: files.sort(compareCodeUnits),
    discoveredFiles,
    skips: {
      ignoredDirs,
      avoided,
      symlinks,
      outsideRoot,
      emptyFiles,
      oversizedFiles,
      maxFilesTruncated,
      binaryFiles,
      unreadableFiles,
    },
  };
}

function enclosingSymbolFor(symbols: readonly SymbolEntry[] | undefined, line: number): string {
  if (!symbols || symbols.length === 0) return '<module>';
  let best: SymbolEntry | undefined;
  for (const sym of symbols) {
    if (line >= sym.startLine && line <= sym.endLine) {
      if (!best || sym.endLine - sym.startLine <= best.endLine - best.startLine) {
        best = sym;
      }
    }
  }
  return best ? (best.parent ? `${best.parent}.${best.name}` : best.name) : '<module>';
}

function mergeSinks(
  semgrepSinks: readonly SinkRecord[],
  tsSinks: readonly SinkRecord[],
  symbolsByFile: ReadonlyMap<string, readonly SymbolEntry[]>,
): SinkRecord[] {
  const byKey = new Map<string, SinkRecord>();
  const add = (sink: SinkRecord, overwrite: boolean): void => {
    const key = `${sink.file}:${sink.line}:${sink.category}`;
    if (!overwrite && byKey.has(key)) return;
    const enriched: SinkRecord =
      sink.enclosing_symbol === '<module>'
        ? { ...sink, enclosing_symbol: enclosingSymbolFor(symbolsByFile.get(sink.file), sink.line) }
        : sink;
    byKey.set(key, enriched);
  };

  for (const sink of semgrepSinks) add(sink, true);
  for (const sink of tsSinks) add(sink, false);

  return [...byKey.values()].sort((a, b) => {
    const fCmp = compareCodeUnits(a.file, b.file);
    if (fCmp !== 0) return fCmp;
    if (a.line !== b.line) return a.line - b.line;
    return compareCodeUnits(a.rule_id, b.rule_id);
  });
}

async function runPool<T, R>(items: readonly T[], limit: number, fn: (item: T) => Promise<R>): Promise<R[]> {
  if (items.length === 0) return [];
  const results: R[] = new Array(items.length);
  let cursor = 0;
  const workerCount = Math.max(1, Math.min(limit, items.length));
  await Promise.all(
    Array.from({ length: workerCount }, async () => {
      while (true) {
        const index = cursor;
        cursor += 1;
        if (index >= items.length) return;
        results[index] = await fn(items[index]!);
      }
    }),
  );
  return results;
}

interface MutableLanguageStats {
  parsed: number;
  partial: number;
  unsupported: number;
  grammarFailed: number;
  readFailed: number;
}

function bumpLanguageStat(
  map: Record<string, MutableLanguageStats>,
  language: string,
  status: ParseStatus,
): void {
  const existing =
    map[language] ??
    (map[language] = { parsed: 0, partial: 0, unsupported: 0, grammarFailed: 0, readFailed: 0 });
  switch (status) {
    case 'parsed':
      existing.parsed += 1;
      break;
    case 'partial':
      existing.partial += 1;
      break;
    case 'unsupported':
      existing.unsupported += 1;
      break;
    case 'grammar_failed':
      existing.grammarFailed += 1;
      break;
    case 'read_failed':
      existing.readFailed += 1;
      break;
  }
}

export function computeCodemapManifestSha256(input: {
  readonly artifacts: Readonly<Record<CodemapArtifactName, CodemapArtifactEntry>>;
  readonly skips: CodemapSkipCounters;
  readonly semgrepEngine: 'semgrep' | 'tree-sitter-fallback';
  readonly semgrepFallbackReason?: string | undefined;
  readonly semgrepRulesetSha256: string;
}): string {
  const hash = createHash('sha256');
  hash.update(String(TREE_SITTER_SCHEMA_VERSION));
  hash.update('\0');
  for (const name of [...CODEMAP_ARTIFACT_NAMES].sort(compareCodeUnits)) {
    const entry = input.artifacts[name];
    hash.update(`${name}:${entry.sha256}:${entry.bytes}`);
    hash.update('\0');
  }
  hash.update(JSON.stringify(input.skips));
  hash.update('\0');
  hash.update(`${input.semgrepEngine}:${input.semgrepFallbackReason ?? ''}:${input.semgrepRulesetSha256}`);
  return hash.digest('hex');
}

export async function buildStaticCodemapArtifacts(options: {
  readonly repoPath: string;
  readonly outputDir: string;
  readonly codePathAvoids?: readonly string[] | undefined;
  readonly rulesDir?: string | undefined;
}): Promise<{ readonly ref: CodemapRef; readonly manifest: CodemapManifest }> {
  const codePathAvoids = options.codePathAvoids ?? [];
  const collected = await collectRepoFiles(options.repoPath, codePathAvoids);
  const { files } = collected;

  const semgrepPromise = runOfflineSemgrep({
    repoPath: options.repoPath,
    rulesDir: options.rulesDir,
    codePathAvoids,
  });

  const parseTargetFiles = files.filter(
    (rel) => grammarForFile(rel) !== null || /\.(?:html|jinja|j2|sql|graphql|gql|yml|yaml|json)$/iu.test(rel),
  );

  let totalLoc = 0;
  let countedSourceFiles = 0;
  let runtimeBinaryFiles = 0;
  let runtimeUnreadableFiles = 0;
  const languages: Record<string, number> = {};
  const languageStatsMutable: Record<string, MutableLanguageStats> = {};

  type ParseTaskOutcome =
    | { readonly kind: 'parsed'; readonly signals: ParsedSourceSignals }
    | { readonly kind: 'binary' }
    | { readonly kind: 'read_failed'; readonly language: string };

  const parsedOutcomes = await runPool(
    parseTargetFiles,
    PARSE_CONCURRENCY,
    async (rel): Promise<ParseTaskOutcome> => {
      const langFallback = grammarForFile(rel) ?? (path.posix.extname(rel).replace(/^\./u, '').toLowerCase() || 'unknown');
      try {
        const buf = await fs.readFile(path.join(options.repoPath, rel));
        if (buf.includes(0)) return { kind: 'binary' };
        const content = buf.toString('utf8');
        const signals = await parseFileSymbolsAndSignals(rel, content);
        return { kind: 'parsed', signals };
      } catch {
        return { kind: 'read_failed', language: langFallback };
      }
    },
  );

  const parsedFiles: ParsedSourceSignals[] = [];
  for (const outcome of parsedOutcomes) {
    if (outcome.kind === 'binary') {
      runtimeBinaryFiles += 1;
      continue;
    }
    if (outcome.kind === 'read_failed') {
      runtimeUnreadableFiles += 1;
      bumpLanguageStat(languageStatsMutable, outcome.language, 'read_failed');
      continue;
    }
    const { signals } = outcome;
    countedSourceFiles += 1;
    totalLoc += signals.lines;
    languages[signals.language] = (languages[signals.language] ?? 0) + 1;
    bumpLanguageStat(languageStatsMutable, signals.language, signals.parseStatus);
    parsedFiles.push(signals);
  }

  // Count remaining non-binary files not in parseTargetFiles for accurate scaleTier metrics.
  const parsedSet = new Set(parseTargetFiles);
  for (const rel of files) {
    if (parsedSet.has(rel)) continue;
    const extLang = path.posix.extname(rel).replace(/^\./u, '').toLowerCase() || 'text';
    try {
      const buf = await fs.readFile(path.join(options.repoPath, rel));
      if (buf.includes(0)) {
        runtimeBinaryFiles += 1;
        continue;
      }
      countedSourceFiles += 1;
      let lines = 1;
      for (let i = 0; i < buf.length; i++) {
        if (buf[i] === 0x0a) lines += 1;
      }
      totalLoc += lines;
      languages[extLang] = (languages[extLang] ?? 0) + 1;
      bumpLanguageStat(languageStatsMutable, extLang, 'unsupported');
    } catch {
      runtimeUnreadableFiles += 1;
      bumpLanguageStat(languageStatsMutable, extLang, 'read_failed');
    }
  }

  const skips: CodemapSkipCounters = {
    ...collected.skips,
    binaryFiles: collected.skips.binaryFiles + runtimeBinaryFiles,
    unreadableFiles: collected.skips.unreadableFiles + runtimeUnreadableFiles,
  };

  const semgrepResult = await semgrepPromise;

  const symbolsByFile = new Map<string, readonly SymbolEntry[]>();
  const allSymbols: SymbolEntry[] = [];
  const unsupportedFiles: string[] = [];
  const allRoutes: RouteRecord[] = [];
  const tsSinks: SinkRecord[] = [];

  for (const parsed of parsedFiles) {
    if (parsed.supported) {
      symbolsByFile.set(parsed.file, parsed.symbols);
      allSymbols.push(...parsed.symbols);
    } else {
      unsupportedFiles.push(parsed.file);
    }
    allRoutes.push(...parsed.routes);
    tsSinks.push(...parsed.sinks);
  }

  allSymbols.sort((a, b) => {
    const fCmp = compareCodeUnits(a.file, b.file);
    if (fCmp !== 0) return fCmp;
    if (a.startLine !== b.startLine) return a.startLine - b.startLine;
    return compareCodeUnits(a.name, b.name);
  });
  unsupportedFiles.sort(compareCodeUnits);
  allRoutes.sort((a, b) => {
    const fCmp = compareCodeUnits(a.file, b.file);
    return fCmp !== 0 ? fCmp : a.line - b.line;
  });

  const mergedSinks = mergeSinks(semgrepResult.sinks, tsSinks, symbolsByFile);
  const graph: DependencyGraph = buildDependencyGraph(parsedFiles, mergedSinks);
  const repoMapMd = renderAiderRepoMap(parsedFiles, graph.pageRank);

  const symbolsIndex: SymbolsIndex = {
    schemaVersion: TREE_SITTER_SCHEMA_VERSION,
    symbols: allSymbols,
    unsupportedFiles,
  };

  const artifactContents: Record<CodemapArtifactName, string> = {
    'repo_map.md': repoMapMd,
    'symbols.json': `${JSON.stringify(symbolsIndex, null, 2)}\n`,
    'graph.json': `${JSON.stringify(graph, null, 2)}\n`,
    'sinks.json': `${JSON.stringify({ schemaVersion: TREE_SITTER_SCHEMA_VERSION, sinks: mergedSinks }, null, 2)}\n`,
    'routes_static.json': `${JSON.stringify({ schemaVersion: TREE_SITTER_SCHEMA_VERSION, routes: allRoutes }, null, 2)}\n`,
  };

  const artifactDigests: Record<string, { sha256: string; bytes: number }> = {};
  const genSeedHash = createHash('sha256').update(String(TREE_SITTER_SCHEMA_VERSION)).update('\0');
  for (const name of [...CODEMAP_ARTIFACT_NAMES].sort(compareCodeUnits)) {
    const buf = Buffer.from(artifactContents[name], 'utf8');
    const digest = sha256Hex(buf);
    artifactDigests[name] = { sha256: digest, bytes: buf.byteLength };
    genSeedHash.update(`${name}:${digest}:${buf.byteLength}\0`);
  }
  const generationId = genSeedHash.digest('hex').slice(0, 16);

  const artifacts = Object.fromEntries(
    CODEMAP_ARTIFACT_NAMES.map((name) => [
      name,
      {
        path: `generations/${generationId}/${name}`,
        sha256: artifactDigests[name]!.sha256,
        bytes: artifactDigests[name]!.bytes,
      },
    ]),
  ) as unknown as Readonly<Record<CodemapArtifactName, CodemapArtifactEntry>>;

  const sortedLanguages = Object.fromEntries(
    Object.entries(languages).sort(([a], [b]) => compareCodeUnits(a, b)),
  );
  const sortedLanguageStats = Object.fromEntries(
    Object.entries(languageStatsMutable)
      .sort(([a], [b]) => compareCodeUnits(a, b))
      .map(([k, v]) => [k, { ...v } satisfies LanguageParseStats]),
  );
  const scaleTier = classifyRepositoryScale(countedSourceFiles, totalLoc);
  const manifestSha256 = computeCodemapManifestSha256({
    artifacts,
    skips,
    semgrepEngine: semgrepResult.engine,
    semgrepFallbackReason: semgrepResult.fallbackReason,
    semgrepRulesetSha256: semgrepResult.rulesetSha256,
  });

  const manifest: CodemapManifest = {
    treeSitterSchemaVersion: TREE_SITTER_SCHEMA_VERSION,
    published: true,
    generationId,
    truncated: skips.maxFilesTruncated > 0,
    discoveredFiles: collected.discoveredFiles,
    sourceFiles: countedSourceFiles,
    totalLoc,
    scaleTier,
    languages: sortedLanguages,
    languageStats: sortedLanguageStats,
    skips,
    symbolCount: allSymbols.length,
    sinkCount: mergedSinks.length,
    routeCount: allRoutes.length,
    semgrepEngine: semgrepResult.engine,
    ...(semgrepResult.fallbackReason !== undefined && { semgrepFallbackReason: semgrepResult.fallbackReason }),
    semgrepRulesetSha256: semgrepResult.rulesetSha256,
    artifacts,
    manifestSha256,
  };

  // Publish all immutable generation artifacts BEFORE updating manifest.json as the single commit point.
  const generationsDir = path.join(options.outputDir, 'generations');
  const genDir = path.join(generationsDir, generationId);
  await ensureDirectory(genDir);
  await Promise.all(
    CODEMAP_ARTIFACT_NAMES.map((name) => atomicWrite(path.join(genDir, name), artifactContents[name])),
  );
  await atomicWrite(path.join(options.outputDir, 'manifest.json'), `${JSON.stringify(manifest, null, 2)}\n`);

  // Prune stale older generations best-effort after commit.
  try {
    const entries = await fs.readdir(generationsDir, { withFileTypes: true });
    await Promise.all(
      entries
        .filter((e) => e.name !== generationId)
        .map((e) => fs.rm(path.join(generationsDir, e.name), { recursive: true, force: true }).catch(() => undefined)),
    );
  } catch {
    // Non-fatal cleanup
  }

  return {
    ref: {
      dirPath: options.outputDir,
      manifestSha256,
      scaleTier,
    },
    manifest,
  };
}

async function resolveVerifiedArtifactFilePath(codemapDir: string, relArtifactPath: string): Promise<string> {
  if (!relArtifactPath || path.posix.isAbsolute(relArtifactPath) || path.win32.isAbsolute(relArtifactPath) || relArtifactPath.includes('\\')) {
    throw new CodemapIntegrityError(`Invalid codemap artifact path "${relArtifactPath}".`, 'codemap_corrupt');
  }
  const normalized = path.posix.normalize(relArtifactPath);
  if (normalized === '.' || normalized === '..' || normalized.startsWith('../')) {
    throw new CodemapIntegrityError(`Escaping codemap artifact path "${relArtifactPath}".`, 'codemap_corrupt');
  }
  const realRoot = await fs.realpath(codemapDir).catch(() => {
    throw new CodemapIntegrityError(`Codemap directory unreadable: ${codemapDir}`, 'codemap_corrupt');
  });
  const segments = normalized.split('/');
  let cursor = realRoot;
  for (const segment of segments) {
    if (!segment || segment === '.' || segment === '..') {
      throw new CodemapIntegrityError(`Unsafe codemap artifact segment in "${relArtifactPath}".`, 'codemap_corrupt');
    }
    cursor = path.join(cursor, segment);
    let lst;
    try {
      lst = await fs.lstat(cursor);
    } catch {
      throw new CodemapIntegrityError(`Missing codemap artifact "${relArtifactPath}".`, 'codemap_corrupt');
    }
    if (lst.isSymbolicLink()) {
      throw new CodemapIntegrityError(`Refused symlink inside codemap directory: "${relArtifactPath}".`, 'codemap_corrupt');
    }
  }
  const finalStat = await fs.lstat(cursor);
  if (!finalStat.isFile()) {
    throw new CodemapIntegrityError(`Codemap artifact "${relArtifactPath}" is not a regular file.`, 'codemap_corrupt');
  }
  return cursor;
}

function isValidSkipCounters(raw: unknown): raw is CodemapSkipCounters {
  if (!isPlainRecord(raw)) return false;
  const keys: readonly (keyof CodemapSkipCounters)[] = [
    'ignoredDirs',
    'avoided',
    'symlinks',
    'outsideRoot',
    'emptyFiles',
    'oversizedFiles',
    'maxFilesTruncated',
    'binaryFiles',
    'unreadableFiles',
  ];
  return keys.every((k) => typeof raw[k] === 'number' && Number.isInteger(raw[k]) && (raw[k] as number) >= 0);
}

/**
 * Load and cryptographically verify a Stage-0 Codemap v2 publication.
 * Distinguishes `codemap_absent` (manifest.json does not exist yet) from `codemap_corrupt`
 * (unsupported version, unpublished flag, missing companion file, or digest mismatch).
 */
export async function loadVerifiedCodemapManifest(
  codemapDir: string,
  expectedSha256?: string,
): Promise<CodemapManifest> {
  const manifestPath = path.join(codemapDir, 'manifest.json');
  let stat;
  try {
    stat = await fs.lstat(manifestPath);
  } catch (error) {
    if ((error as { code?: unknown })?.code === 'ENOENT') {
      throw new CodemapIntegrityError(`Codemap manifest does not exist at ${manifestPath}`, 'codemap_absent');
    }
    throw new CodemapIntegrityError(`Codemap manifest could not be stated at ${manifestPath}`, 'codemap_corrupt');
  }
  if (stat.isSymbolicLink() || !stat.isFile()) {
    throw new CodemapIntegrityError(`Codemap manifest at ${manifestPath} is not a regular file.`, 'codemap_corrupt');
  }

  let rawManifest: unknown;
  try {
    rawManifest = JSON.parse(await fs.readFile(manifestPath, 'utf8'));
  } catch {
    throw new CodemapIntegrityError(`Malformed JSON in codemap manifest at ${manifestPath}.`, 'codemap_corrupt');
  }

  if (!isPlainRecord(rawManifest)) {
    throw new CodemapIntegrityError('Codemap manifest must be a JSON object.', 'codemap_corrupt');
  }
  if (rawManifest.treeSitterSchemaVersion !== TREE_SITTER_SCHEMA_VERSION) {
    throw new CodemapIntegrityError(
      `Unsupported codemap schema version: ${String(rawManifest.treeSitterSchemaVersion)} (expected ${TREE_SITTER_SCHEMA_VERSION}).`,
      'codemap_corrupt',
    );
  }
  if (rawManifest.published !== true) {
    throw new CodemapIntegrityError('Codemap manifest is not marked published=true.', 'codemap_corrupt');
  }
  if (typeof rawManifest.generationId !== 'string' || !SAFE_GENERATION_ID_RE.test(rawManifest.generationId)) {
    throw new CodemapIntegrityError('Codemap manifest has invalid generationId.', 'codemap_corrupt');
  }
  if (typeof rawManifest.manifestSha256 !== 'string' || !SHA256_HEX_RE.test(rawManifest.manifestSha256)) {
    throw new CodemapIntegrityError('Codemap manifest has invalid manifestSha256.', 'codemap_corrupt');
  }
  if (expectedSha256 !== undefined && rawManifest.manifestSha256 !== expectedSha256) {
    throw new CodemapIntegrityError(
      `Codemap manifest digest mismatch: expected ${expectedSha256}, got ${rawManifest.manifestSha256}.`,
      'codemap_corrupt',
    );
  }
  if (!isValidSkipCounters(rawManifest.skips)) {
    throw new CodemapIntegrityError('Codemap manifest missing valid skip counters.', 'codemap_corrupt');
  }
  if (rawManifest.semgrepEngine !== 'semgrep' && rawManifest.semgrepEngine !== 'tree-sitter-fallback') {
    throw new CodemapIntegrityError('Codemap manifest has invalid semgrepEngine.', 'codemap_corrupt');
  }
  if (typeof rawManifest.semgrepRulesetSha256 !== 'string') {
    throw new CodemapIntegrityError('Codemap manifest missing semgrepRulesetSha256.', 'codemap_corrupt');
  }
  if (!isPlainRecord(rawManifest.artifacts)) {
    throw new CodemapIntegrityError('Codemap manifest missing artifacts map.', 'codemap_corrupt');
  }

  for (const name of CODEMAP_ARTIFACT_NAMES) {
    const entry = rawManifest.artifacts[name];
    if (
      !isPlainRecord(entry) ||
      typeof entry.path !== 'string' ||
      typeof entry.sha256 !== 'string' ||
      !SHA256_HEX_RE.test(entry.sha256) ||
      typeof entry.bytes !== 'number' ||
      !Number.isInteger(entry.bytes) ||
      entry.bytes < 0
    ) {
      throw new CodemapIntegrityError(`Codemap manifest has invalid artifact entry "${name}".`, 'codemap_corrupt');
    }
    const resolvedFile = await resolveVerifiedArtifactFilePath(codemapDir, entry.path);
    const bytes = await fs.readFile(resolvedFile);
    if (bytes.byteLength !== entry.bytes || sha256Hex(bytes) !== entry.sha256) {
      throw new CodemapIntegrityError(
        `Codemap companion artifact "${name}" failed integrity verification.`,
        'codemap_corrupt',
      );
    }
  }

  const manifest = rawManifest as unknown as CodemapManifest;
  const expectedComputed = computeCodemapManifestSha256({
    artifacts: manifest.artifacts,
    skips: manifest.skips,
    semgrepEngine: manifest.semgrepEngine,
    semgrepFallbackReason: manifest.semgrepFallbackReason,
    semgrepRulesetSha256: manifest.semgrepRulesetSha256,
  });
  if (manifest.manifestSha256 !== expectedComputed) {
    throw new CodemapIntegrityError('Codemap manifestSha256 verification failed.', 'codemap_corrupt');
  }
  return manifest;
}

export async function readVerifiedCodemapArtifact<T = string>(
  codemapDir: string,
  manifest: CodemapManifest,
  name: CodemapArtifactName,
  parseAsJson = false,
): Promise<T> {
  const entry = manifest.artifacts[name];
  if (!entry) {
    throw new CodemapIntegrityError(`Codemap artifact "${name}" missing from manifest.`, 'codemap_corrupt');
  }
  const absPath = await resolveVerifiedArtifactFilePath(codemapDir, entry.path);
  const buf = await fs.readFile(absPath);
  if (buf.byteLength !== entry.bytes || sha256Hex(buf) !== entry.sha256) {
    throw new CodemapIntegrityError(`Codemap artifact "${name}" failed digest verification.`, 'codemap_corrupt');
  }
  const text = buf.toString('utf8');
  if (!parseAsJson) return text as unknown as T;
  try {
    return JSON.parse(text) as T;
  } catch {
    throw new CodemapIntegrityError(`Codemap artifact "${name}" contains malformed JSON.`, 'codemap_corrupt');
  }
}

/**
 * Load bounded host-provided codemap summary for Capella `architecture` & `plan` prompts.
 */
export async function loadCodemapPromptContext(
  codemapDir: string,
  maxBytes = 14_000,
  expectedSha256?: string,
): Promise<string> {
  let manifest: CodemapManifest;
  try {
    manifest = await loadVerifiedCodemapManifest(codemapDir, expectedSha256);
  } catch (error) {
    if (error instanceof CodemapIntegrityError && error.code === 'codemap_absent') {
      return '';
    }
    throw error;
  }

  const [repoMap, sinksDoc, routesDoc] = await Promise.all([
    readVerifiedCodemapArtifact<string>(codemapDir, manifest, 'repo_map.md', false),
    readVerifiedCodemapArtifact<{ readonly sinks?: readonly SinkRecord[] }>(codemapDir, manifest, 'sinks.json', true),
    readVerifiedCodemapArtifact<{ readonly routes?: readonly RouteRecord[] }>(
      codemapDir,
      manifest,
      'routes_static.json',
      true,
    ),
  ]);

  let sinkSection = '';
  const topSinks = (sinksDoc.sinks ?? []).slice(0, 40);
  if (topSinks.length > 0) {
    sinkSection = [
      '### Static Security Sinks (`sinks.json`, top hits)',
      ...topSinks.map((s) => `- ${s.file}:${s.line} [${s.category}/${s.engine}] (${s.enclosing_symbol}): ${s.snippet}`),
    ].join('\n');
  }

  let routeSection = '';
  const topRoutes = (routesDoc.routes ?? []).slice(0, 40);
  if (topRoutes.length > 0) {
    routeSection = [
      '### Static HTTP/API Routes (`routes_static.json`)',
      ...topRoutes.map((r) => `- ${r.method} ${r.path} -> ${r.file}:${r.line} (${r.handler})`),
    ].join('\n');
  }

  const body = [repoMap.trimEnd(), routeSection, sinkSection].filter(Boolean).join('\n\n');
  const truncated =
    Buffer.byteLength(body, 'utf8') > maxBytes
      ? `${Buffer.from(body, 'utf8').subarray(0, maxBytes).toString('utf8')}\n[codemap truncated]`
      : body;

  return [
    '## Shannon host-provided static codemap (Stage-0 AST + Sink Index)',
    '',
    'Use `get_file_outline`, `find_symbol`, and `find_references` (or `read` with exact lines) to inspect relevant modules directly instead of blindly traversing the whole repository.',
    '',
    '<shannon_codemap>',
    truncated,
    '</shannon_codemap>',
  ].join('\n');
}
