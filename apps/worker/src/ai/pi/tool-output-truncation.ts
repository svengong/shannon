// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * Shared 3-tier tool output truncation + ephemeral spill store + `read_tool_output` tool.
 *
 * Designed for both the main Pi executor and Capella's confined SAST executor:
 *   - Exempts structured collectors (`submit_*`, `set_*`, `add_*`, `record_*`, `report_*`),
 *     `todo_write`, `save_working_state`, image blocks, and `structuredContent` results.
 *   - Tier 1 (6 KB default): line-safe & mega-line-safe head+tail truncation for noisy tools.
 *   - Tier 2 (32 KB paged): contiguous truncation with `offset_line` and `offset_byte` cursors
 *     for lossless mega-line / single-line paging.
 *   - Tier 3 (64 KB ceiling): hard safety cap against single-line minified bundles.
 */

import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {
  defineTool,
  type InlineExtension,
  type ToolDefinition,
} from '@earendil-works/pi-coding-agent';
import { Type } from 'typebox';

export const TOOL_OUTPUT_TRUNCATION_ENV = 'SHANNON_TOOL_OUTPUT_TRUNCATION';
export const TOOL_OUTPUT_TIER1_MAX_BYTES = 6 * 1024;
export const TOOL_OUTPUT_TIER2_MAX_BYTES = 32 * 1024;
export const TOOL_OUTPUT_HARD_CEILING_BYTES = 64 * 1024;
const DEFAULT_SPILL_READ_LINES = 250;
const MAX_SINGLE_SPILL_BYTES = 16 * 1024 * 1024;
const MAX_SESSION_SPILL_BYTES = 64 * 1024 * 1024;
const MAX_GREP_REGEX_LENGTH = 256;
const SPILL_ID_RE = /^tool-\d{3,}$/;
const EXEMPT_PREFIXES = ['submit_', 'set_', 'add_', 'record_', 'report_'] as const;
const EXEMPT_NAMES = new Set(['todo_write', 'save_working_state']);

export interface SpillRecord {
  readonly id: string;
  readonly bytes: number;
  readonly lines: number;
  readonly underlyingContinuation?: string | undefined;
}

export interface SpillMetadata {
  readonly sourcePath?: string | undefined;
  readonly underlyingContinuation?: string | undefined;
}

export interface ReadSpillOptions {
  readonly offsetLine?: number | undefined;
  readonly limitLines?: number | undefined;
  readonly offsetByte?: number | undefined;
  readonly grep?: string | undefined;
  readonly maxBytes?: number | undefined;
}

export interface SpillReadLinesResult {
  readonly ok: true;
  readonly id: string;
  readonly toolName: string;
  readonly text: string;
  readonly startLine: number;
  readonly endLine: number;
  readonly totalLines: number;
  readonly truncated: boolean;
}

export interface SpillReadLinesError {
  readonly ok: false;
  readonly error: string;
}

export interface ToolOutputSpillStore {
  spill(toolName: string, text: string, meta?: SpillMetadata): Promise<SpillRecord>;
  read(id: string, opts?: ReadSpillOptions): Promise<string>;
  readLines(
    id: string,
    startLine?: number,
    endLine?: number,
    maxBytes?: number,
  ): Promise<SpillReadLinesResult | SpillReadLinesError>;
  dispose(): Promise<void>;
  /** Exposed for tests/observability. Null until first spill occurs or after dispose. */
  getDir(): string | null;
}

export interface TruncationPolicy {
  readonly tier1MaxBytes?: number | undefined;
  readonly tier2MaxBytes?: number | undefined;
  readonly hardCeilingBytes?: number | undefined;
  readonly enabled?: boolean | undefined;
}

function isExemptToolName(toolName: string): boolean {
  if (EXEMPT_NAMES.has(toolName)) return true;
  return EXEMPT_PREFIXES.some((prefix) => toolName.startsWith(prefix));
}

function isExplicitRangedRead(toolName: string, input: Record<string, unknown> | undefined): boolean {
  if (toolName === 'read_tool_output') return true;
  if (toolName !== 'read' || !input) return false;
  return input.offset !== undefined || input.limit !== undefined || input.full_file === true;
}

function normalizeByteBudget(maxBytes: number): number {
  if (!Number.isFinite(maxBytes) || maxBytes <= 0) return 0;
  return Math.trunc(maxBytes);
}

function clampUtf8Head(text: string, rawMaxBytes: number): string {
  const maxBytes = normalizeByteBudget(rawMaxBytes);
  if (maxBytes <= 0) return '';
  const buf = Buffer.from(text, 'utf8');
  if (buf.byteLength <= maxBytes) return text;
  let end = maxBytes;
  while (end > 0 && (buf[end]! & 0xc0) === 0x80) end -= 1;
  return buf.subarray(0, end).toString('utf8');
}

function clampUtf8Tail(text: string, rawMaxBytes: number): string {
  const maxBytes = normalizeByteBudget(rawMaxBytes);
  if (maxBytes <= 0) return '';
  const buf = Buffer.from(text, 'utf8');
  if (buf.byteLength <= maxBytes) return text;
  let start = buf.byteLength - maxBytes;
  while (start < buf.byteLength && (buf[start]! & 0xc0) === 0x80) start += 1;
  return buf.subarray(start).toString('utf8');
}

/**
 * Slice a UTF-8 buffer strictly along codepoint boundaries starting at/after `offsetByte`
 * and consuming at most `maxBytes`. Guarantees forward progress for any non-empty budget >= 4.
 */
function sliceUtf8ByteRange(
  text: string,
  offsetByte: number,
  rawMaxBytes: number,
): { readonly text: string; readonly startByte: number; readonly endByte: number; readonly totalBytes: number } {
  const buf = Buffer.from(text, 'utf8');
  const totalBytes = buf.byteLength;
  let start = Math.max(0, Math.min(totalBytes, Math.trunc(Number.isFinite(offsetByte) ? offsetByte : 0)));
  // Snap forward off UTF-8 continuation bytes so we never start mid-rune.
  while (start < totalBytes && (buf[start]! & 0xc0) === 0x80) start += 1;

  const maxBytes = normalizeByteBudget(rawMaxBytes);
  if (start >= totalBytes || maxBytes <= 0) {
    return { text: '', startByte: start, endByte: start, totalBytes };
  }
  if (totalBytes - start <= maxBytes) {
    return {
      text: buf.subarray(start).toString('utf8'),
      startByte: start,
      endByte: totalBytes,
      totalBytes,
    };
  }
  let end = start + maxBytes;
  while (end > start && (buf[end]! & 0xc0) === 0x80) end -= 1;
  if (end === start) {
    // Budget smaller than one multi-byte character: consume at least 1 UTF-8 char if <=4 bytes exist.
    end = start + 1;
    while (end < totalBytes && (buf[end]! & 0xc0) === 0x80) end += 1;
  }
  return {
    text: buf.subarray(start, end).toString('utf8'),
    startByte: start,
    endByte: end,
    totalBytes,
  };
}

interface LineSliceResult {
  readonly text: string;
  readonly fullLines: number;
  readonly partialLine: boolean;
}

function takeLineSafeHead(lines: readonly string[], rawMaxBytes: number): LineSliceResult {
  const maxBytes = normalizeByteBudget(rawMaxBytes);
  if (lines.length === 0 || maxBytes <= 0) return { text: '', fullLines: 0, partialLine: false };
  const picked: string[] = [];
  let usedBytes = 0;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    const sepBytes = picked.length > 0 ? 1 : 0;
    const lineBytes = Buffer.byteLength(line, 'utf8');
    if (usedBytes + sepBytes + lineBytes <= maxBytes) {
      picked.push(line);
      usedBytes += sepBytes + lineBytes;
      continue;
    }
    if (picked.length === 0) {
      return { text: clampUtf8Head(line, maxBytes), fullLines: 0, partialLine: true };
    }
    break;
  }
  return { text: picked.join('\n'), fullLines: picked.length, partialLine: false };
}

function takeLineSafeTail(lines: readonly string[], rawMaxBytes: number): LineSliceResult {
  const maxBytes = normalizeByteBudget(rawMaxBytes);
  if (lines.length === 0 || maxBytes <= 0) return { text: '', fullLines: 0, partialLine: false };
  const picked: string[] = [];
  let usedBytes = 0;
  for (let i = lines.length - 1; i >= 0; i--) {
    const line = lines[i]!;
    const sepBytes = picked.length > 0 ? 1 : 0;
    const lineBytes = Buffer.byteLength(line, 'utf8');
    if (usedBytes + sepBytes + lineBytes <= maxBytes) {
      picked.push(line);
      usedBytes += sepBytes + lineBytes;
      continue;
    }
    if (picked.length === 0) {
      return { text: clampUtf8Tail(line, maxBytes), fullLines: 0, partialLine: true };
    }
    break;
  }
  picked.reverse();
  return { text: picked.join('\n'), fullLines: picked.length, partialLine: false };
}

function extractUnderlyingReadContinuation(
  toolName: string,
  fullText: string,
  filePath?: string,
): string | undefined {
  if (toolName !== 'read') return undefined;
  const tailText = fullText
    .replace(/\r\n?/gu, '\n')
    .split('\n')
    .filter((line) => line.trim().length > 0)
    .slice(-8)
    .join('\n');
  const pathArg = filePath ? `path=${JSON.stringify(filePath)}, ` : '';
  const showingMatch =
    /\[Showing lines (\d+)-(\d+) of (\d+)[^\]]*?\.\s*Use offset=(\d+) to continue\.\]/u.exec(tailText);
  if (showingMatch) {
    const [, startLine, endLine, totalLines, nextOffset] = showingMatch;
    return `UNDERLYING FILE TRUNCATED BY read() AT LINE ${endLine} OF ${totalLines}: this spill ONLY contains lines ${startLine}..${endLine}. To inspect the rest of the file, call read(${pathArg}offset=${nextOffset}, limit=400).`;
  }
  const moreMatch = /\[(\d+) more lines in file\.\s*Use offset=(\d+) to continue\.\]/u.exec(tailText);
  if (moreMatch) {
    const [, remainingLines, nextOffset] = moreMatch;
    return `UNDERLYING FILE CONTINUES (${remainingLines} more lines after this chunk): call read(${pathArg}offset=${nextOffset}, limit=400) to read the remainder.`;
  }
  return undefined;
}

function formatHeadTailTruncation(
  fullText: string,
  toolName: string,
  input: Record<string, unknown> | undefined,
  rec: SpillRecord,
  maxBytes: number,
): string {
  const lines = fullText.replace(/\r\n?/gu, '\n').split('\n');
  const readPathHint =
    toolName === 'read' && typeof input?.path === 'string' && input.path.length > 0
      ? ` or read(path="${input.path}", offset=..., limit=...) for larger contiguous ranges`
      : '';
  const continuationWarning = rec.underlyingContinuation ? ` IMPORTANT: ${rec.underlyingContinuation}` : '';
  const footer = `\n\n[Output truncated: ${rec.bytes} bytes, ${rec.lines} lines saved as ${rec.id}. Use read_tool_output(id="${rec.id}", offset_line=..., offset_byte=..., limit_lines=..., grep=...)${readPathHint}.${continuationWarning}]`;
  const footerBytes = Buffer.byteLength(footer, 'utf8');

  if (lines.length === 1) {
    const line = lines[0] ?? '';
    const sampleMarker = `\n\n... [${rec.bytes} bytes omitted from single line 1] ...\n\n`;
    const budget = Math.max(256, maxBytes - footerBytes - Buffer.byteLength(sampleMarker, 'utf8'));
    const headBudget = Math.floor(budget * 0.6);
    const tailBudget = Math.max(128, budget - headBudget);
    const headText = clampUtf8Head(line, headBudget);
    const tailText = clampUtf8Tail(line, tailBudget);
    const omittedBytes = Math.max(0, rec.bytes - Buffer.byteLength(headText, 'utf8') - Buffer.byteLength(tailText, 'utf8'));
    const marker = `\n\n... [${omittedBytes} bytes omitted from single line 1] ...\n\n`;
    const combined = `${headText}${marker}${tailText}${footer}`;
    return Buffer.byteLength(combined, 'utf8') <= maxBytes
      ? combined
      : `${clampUtf8Head(combined, Math.max(256, maxBytes - footerBytes))}${footer}`;
  }

  const marker = `\n\n... [${rec.lines} lines / ${rec.bytes} bytes total — middle omitted] ...\n\n`;
  const overheadBytes = Buffer.byteLength(marker, 'utf8') + footerBytes;
  const contentBudget = Math.max(256, maxBytes - overheadBytes);
  const headBudget = Math.floor(contentBudget * 0.6);
  const tailBudget = Math.max(128, contentBudget - headBudget);

  const head = takeLineSafeHead(lines, headBudget);
  const tailSlice = head.partialLine ? lines.slice(1) : lines.slice(head.fullLines);
  const tail = takeLineSafeTail(tailSlice, tailBudget);

  // Short-circuit ONLY when all lines were included completely (never on partial-line clips).
  if (!head.partialLine && !tail.partialLine && head.fullLines + tail.fullLines >= lines.length) {
    return `${clampUtf8Head(fullText, Math.max(128, maxBytes - footerBytes))}${footer}`;
  }

  const combined = tail.text
    ? `${head.text}${marker}${tail.text}${footer}`
    : `${head.text}${footer}`;
  return Buffer.byteLength(combined, 'utf8') <= maxBytes
    ? combined
    : `${clampUtf8Head(head.text, Math.max(128, maxBytes - footerBytes))}${footer}`;
}

function formatContiguousPagedTruncation(
  fullText: string,
  input: Record<string, unknown> | undefined,
  rec: SpillRecord,
  maxBytes: number,
): string {
  const lines = fullText.replace(/\r\n?/gu, '\n').split('\n');
  const baseLine =
    typeof input?.offset === 'number' && Number.isFinite(input.offset)
      ? Math.max(1, Math.trunc(input.offset))
      : 1;
  const filePath = typeof input?.path === 'string' && input.path.length > 0 ? input.path : undefined;

  const buildFooter = (head: LineSliceResult, endByte?: number): string => {
    const linesShown = head.partialLine ? 1 : head.fullLines;
    const endLine = baseLine + Math.max(1, linesShown) - 1;
    if (head.partialLine && endByte !== undefined) {
      return `\n\n[Showing partial line ${baseLine} (bytes 0..${endByte}; page cap ${maxBytes}B, total ${rec.bytes}B as ${rec.id}). Call read_tool_output(id="${rec.id}", offset_line=1, offset_byte=${endByte}) to read remaining bytes of this line.]`;
    }
    const nextOffset = baseLine + head.fullLines;
    const nextSpillLine = head.fullLines + 1;
    const nextReadHint = filePath
      ? `Call read(path="${filePath}", offset=${nextOffset}, limit=400) or `
      : 'Call ';
    const continuationWarning = rec.underlyingContinuation ? ` IMPORTANT: ${rec.underlyingContinuation}` : '';
    return `\n\n[Showing lines ${baseLine}..${endLine} (page cap ${maxBytes}B; total spilled ${rec.bytes}B / ${rec.lines} lines as ${rec.id}). ${nextReadHint}read_tool_output(id="${rec.id}", offset_line=${nextSpillLine}) to continue.${continuationWarning}]`;
  };

  // Reserve dynamically using a worst-case footer probe so long paths never overflow `maxBytes`.
  const worstFooterBytes = Buffer.byteLength(buildFooter({ text: '', fullLines: 999999, partialLine: false }, 999999999), 'utf8');
  const contentBudget = Math.max(256, maxBytes - worstFooterBytes);
  const head = takeLineSafeHead(lines, contentBudget);
  const endByte = head.partialLine ? Buffer.byteLength(head.text, 'utf8') : undefined;
  const footer = buildFooter(head, endByte);
  const combined = `${head.text}${footer}`;
  if (Buffer.byteLength(combined, 'utf8') <= maxBytes) {
    return combined;
  }
  const tightBudget = Math.max(256, maxBytes - Buffer.byteLength(footer, 'utf8') - 32);
  const shrunk = takeLineSafeHead(lines, tightBudget);
  const shrunkEndByte = shrunk.partialLine ? Buffer.byteLength(shrunk.text, 'utf8') : undefined;
  return `${shrunk.text}${buildFooter(shrunk, shrunkEndByte)}`;
}

/** Reject nested-quantifier / catastrophic-backtracking patterns before compiling user regex. */
function isSafeSearchRegex(pattern: string): boolean {
  if (pattern.length === 0 || pattern.length > MAX_GREP_REGEX_LENGTH) return false;
  // Detect nested quantifiers inside groups like (a+)+, (a|b)*+, ([a-z]+){2,}
  if (/\((?:[^()\\]|\\.)*[+*?}\)](?:[^()\\]|\\.)*\)[+*{]/u.test(pattern)) return false;
  // Detect consecutive quantifiers like ++, *+, **, {1,5}+
  if (/(?:\+|\*|\})\s*(?:\+|\*|\{)/u.test(pattern)) return false;
  return true;
}

function buildLineMatcher(pattern: string): (line: string) => boolean {
  if (isSafeSearchRegex(pattern)) {
    try {
      const regex = new RegExp(pattern, 'i');
      return (line) => regex.test(line);
    } catch {
      // fall back to literal substring search below
    }
  }
  const lower = pattern.toLowerCase();
  return (line) => line.toLowerCase().includes(lower);
}

export function createToolOutputSpillStore(): ToolOutputSpillStore {
  let spillDir: string | null = null;
  let spillDirPromise: Promise<string> | null = null;
  let disposed = false;
  let counter = 0;
  let totalSpilledBytes = 0;
  const records = new Map<
    string,
    {
      filePath: string;
      bytes: number;
      lines: number;
      toolName: string;
      sourcePath?: string | undefined;
      underlyingContinuation?: string | undefined;
    }
  >();

  async function ensureDir(): Promise<string> {
    if (disposed) {
      throw new Error('Tool output spill store has been disposed.');
    }
    if (spillDir !== null) return spillDir;
    if (spillDirPromise === null) {
      spillDirPromise = fs
        .mkdtemp(path.join(os.tmpdir(), 'shannon-tool-out-'))
        .then(async (dir) => {
          if (disposed) {
            await fs.rm(dir, { recursive: true, force: true }).catch(() => undefined);
            throw new Error('Tool output spill store was disposed during initialization.');
          }
          spillDir = dir;
          return dir;
        })
        .catch((err) => {
          spillDirPromise = null;
          throw err;
        });
    }
    return spillDirPromise;
  }

  return {
    getDir() {
      return spillDir;
    },

    async spill(toolName: string, text: string, meta?: SpillMetadata): Promise<SpillRecord> {
      if (disposed) {
        throw new Error('Cannot spill output after store disposal.');
      }
      const bytes = Buffer.byteLength(text, 'utf8');
      if (bytes > MAX_SINGLE_SPILL_BYTES || totalSpilledBytes + bytes > MAX_SESSION_SPILL_BYTES) {
        throw new Error(`Spill byte limit exceeded (single=${bytes}, total=${totalSpilledBytes}).`);
      }
      const dir = await ensureDir();
      if (disposed) {
        throw new Error('Cannot spill output after store disposal.');
      }
      counter += 1;
      const id = `tool-${String(counter).padStart(3, '0')}`;
      const filePath = path.join(dir, `${id}.txt`);
      const lines = text.length === 0 ? 0 : text.replace(/\r\n?/gu, '\n').split('\n').length;
      await fs.writeFile(filePath, text, 'utf8');
      totalSpilledBytes += bytes;
      const underlyingContinuation =
        meta?.underlyingContinuation ?? extractUnderlyingReadContinuation(toolName, text, meta?.sourcePath);
      records.set(id, {
        filePath,
        bytes,
        lines,
        toolName,
        ...(meta?.sourcePath !== undefined && { sourcePath: meta.sourcePath }),
        ...(underlyingContinuation !== undefined && { underlyingContinuation }),
      });
      return {
        id,
        bytes,
        lines,
        ...(underlyingContinuation !== undefined && { underlyingContinuation }),
      };
    },

    async read(id: string, opts: ReadSpillOptions = {}): Promise<string> {
      const normalizedId = id.trim();
      if (!SPILL_ID_RE.test(normalizedId)) {
        throw new Error(`Invalid tool output id "${id}". Expected an ID like tool-001.`);
      }
      const entry = records.get(normalizedId);
      if (!entry) {
        throw new Error(`Unknown tool output id "${normalizedId}".`);
      }
      const raw = await fs.readFile(entry.filePath, 'utf8');
      const normalizedLines = raw.replace(/\r\n?/gu, '\n').split('\n');
      const hasGrep = opts.grep !== undefined && opts.grep.length > 0;
      const grepSuffix = hasGrep ? `, grep=${JSON.stringify(opts.grep)}` : '';
      const modeLabel = hasGrep ? `matching lines for "${opts.grep}"` : 'lines';

      const filtered: Array<{ readonly lineNo: number; readonly text: string }> = [];
      if (hasGrep) {
        const matches = buildLineMatcher(opts.grep!);
        for (let i = 0; i < normalizedLines.length; i++) {
          const line = normalizedLines[i]!;
          if (matches(line)) filtered.push({ lineNo: i + 1, text: line });
        }
      } else {
        for (let i = 0; i < normalizedLines.length; i++) {
          filtered.push({ lineNo: i + 1, text: normalizedLines[i]! });
        }
      }

      const startIndex =
        opts.offsetLine !== undefined && Number.isFinite(opts.offsetLine)
          ? Math.max(0, Math.trunc(opts.offsetLine) - 1)
          : 0;
      const limit =
        opts.limitLines !== undefined && Number.isFinite(opts.limitLines)
          ? Math.min(2_000, Math.max(1, Math.trunc(opts.limitLines)))
          : DEFAULT_SPILL_READ_LINES;
      const windowSlice = filtered.slice(startIndex, startIndex + limit);
      if (windowSlice.length === 0) {
        return `[${normalizedId}: 0 ${modeLabel} matched in requested range (matched=${filtered.length}, total=${entry.lines} lines, ${entry.bytes} bytes).]`;
      }

      const maxBytes = Math.min(
        TOOL_OUTPUT_HARD_CEILING_BYTES,
        Math.max(1024, opts.maxBytes ?? TOOL_OUTPUT_TIER2_MAX_BYTES),
      );

      const firstItem = windowSlice[0]!;
      const firstLinePrefix = `${firstItem.lineNo}| `;
      const firstLineTotalBytes = Buffer.byteLength(firstItem.text, 'utf8');
      const requestedOffsetByte =
        opts.offsetByte !== undefined && Number.isFinite(opts.offsetByte)
          ? Math.max(0, Math.trunc(opts.offsetByte))
          : 0;

      // Measure worst-case footer dynamically so grep patterns or big indices can never get clamped off.
      const buildFooter = (note: string): string => `\n\n[${note}]`;
      const sampleContinue = buildFooter(
        `Showing partial line ${firstItem.lineNo} (bytes 9999999..9999999 of 9999999B from ${normalizedId}). Call read_tool_output(id="${normalizedId}", offset_line=${startIndex + 1}, offset_byte=9999999${grepSuffix}) for more.`,
      );
      const dynamicReserve = Math.max(220, Buffer.byteLength(sampleContinue, 'utf8') + 16);
      const contentBudget = Math.max(256, maxBytes - dynamicReserve);

      // Mega-line / intra-line byte-range paging path: triggers when offset_byte is specified OR
      // when the very first line exceeds remaining contentBudget.
      if (requestedOffsetByte > 0 || Buffer.byteLength(firstLinePrefix, 'utf8') + firstLineTotalBytes > contentBudget) {
        const lineBudget = Math.max(128, contentBudget - Buffer.byteLength(firstLinePrefix, 'utf8'));
        const slice = sliceUtf8ByteRange(firstItem.text, requestedOffsetByte, lineBudget);
        const lineHasMore = slice.endByte < slice.totalBytes;
        const nextLineExists = startIndex + 1 < filtered.length;

        let tailNote: string;
        if (lineHasMore) {
          tailNote = buildFooter(
            `Showing partial line ${firstItem.lineNo} (bytes ${slice.startByte}..${slice.endByte} of ${slice.totalBytes}B; ${filtered.length} total ${modeLabel} in ${normalizedId}). Call read_tool_output(id="${normalizedId}", offset_line=${startIndex + 1}, offset_byte=${slice.endByte}${grepSuffix}) for more.`,
          );
        } else if (nextLineExists) {
          tailNote = buildFooter(
            `Finished line ${firstItem.lineNo} (bytes ${slice.startByte}..${slice.endByte} of ${slice.totalBytes}B; ${filtered.length} total ${modeLabel}). Call read_tool_output(id="${normalizedId}", offset_line=${startIndex + 2}${grepSuffix}) for more.`,
          );
        } else {
          tailNote = buildFooter(
            `Showing remainder of line ${firstItem.lineNo} (bytes ${slice.startByte}..${slice.endByte} of ${slice.totalBytes}B; end of ${filtered.length} total ${modeLabel} from ${normalizedId}).`,
          );
        }
        return `${firstLinePrefix}${slice.text}${tailNote}`;
      }

      const formattedLines = windowSlice.map((item) => `${item.lineNo}| ${item.text}`);
      const picked = takeLineSafeHead(formattedLines, contentBudget);
      const shownCount = picked.fullLines;
      const hasMore = startIndex + shownCount < filtered.length;
      const rangeStart = windowSlice[0]?.lineNo ?? 0;
      const rangeEnd = windowSlice[Math.max(0, shownCount - 1)]?.lineNo ?? 0;
      const eofWarning =
        !hasMore && entry.underlyingContinuation ? ` WARNING: ${entry.underlyingContinuation}` : '';
      const tailNote = hasMore
        ? buildFooter(
            `Showing ${shownCount} ${modeLabel} (${rangeStart}..${rangeEnd}; ${filtered.length} total). Call read_tool_output(id="${normalizedId}", offset_line=${startIndex + shownCount + 1}${grepSuffix}) for more.`,
          )
        : buildFooter(
            `Showing ${shownCount} ${modeLabel} (${rangeStart}..${rangeEnd}; end of ${filtered.length} total ${modeLabel} from ${normalizedId}).${eofWarning}`,
          );
      return `${picked.text}${tailNote}`;
    },

    async readLines(
      id: string,
      rawStartLine = 1,
      rawEndLine?: number,
      rawMaxBytes = 8_192,
    ): Promise<SpillReadLinesResult | SpillReadLinesError> {
      const normalizedId = id.trim();
      if (!SPILL_ID_RE.test(normalizedId)) {
        return {
          ok: false,
          error: `Invalid spill ID "${id}". Expected an ID like tool-001 returned in a truncated tool output footer.`,
        };
      }
      if (disposed) {
        return { ok: false, error: `Spill store has been disposed; cannot read "${normalizedId}".` };
      }
      const record = records.get(normalizedId);
      if (!record) {
        const known = [...records.keys()];
        const hint = known.length > 0 ? ` Known IDs: ${known.slice(-10).join(', ')}.` : '';
        return { ok: false, error: `Unknown spill ID "${normalizedId}".${hint}` };
      }
      const raw = await fs.readFile(record.filePath, 'utf8');
      const allLines = raw.length === 0 ? [] : raw.replace(/\r\n?/gu, '\n').split('\n');
      const totalLines = allLines.length;
      if (totalLines === 0) {
        return {
          ok: true,
          id: normalizedId,
          toolName: record.toolName,
          text: '',
          startLine: 1,
          endLine: 0,
          totalLines: 0,
          truncated: false,
        };
      }
      const startLine = Math.max(1, Math.trunc(rawStartLine));
      if (startLine > totalLines) {
        return {
          ok: false,
          error: `Requested start_line=${startLine} exceeds ${normalizedId} length (${totalLines} lines).`,
        };
      }
      const requestedEnd =
        rawEndLine !== undefined && Number.isFinite(rawEndLine) ? Math.trunc(rawEndLine) : Math.min(totalLines, startLine + 199);
      if (requestedEnd < startLine) {
        return {
          ok: false,
          error: `Requested end_line (${requestedEnd}) is before start_line (${startLine}) for ${normalizedId}.`,
        };
      }
      const maxEnd = Math.min(totalLines, requestedEnd, startLine + 199);
      const byteCap = Math.max(256, Math.trunc(rawMaxBytes));
      const selected: string[] = [];
      let usedBytes = 0;
      let actualEnd = startLine - 1;
      let truncated = maxEnd < requestedEnd && requestedEnd <= totalLines;
      for (let lineNo = startLine; lineNo <= maxEnd; lineNo += 1) {
        const lineText = allLines[lineNo - 1] ?? '';
        const nextBytes = Buffer.byteLength((selected.length > 0 ? '\n' : '') + lineText, 'utf8');
        if (selected.length > 0 && usedBytes + nextBytes > byteCap) {
          truncated = true;
          break;
        }
        const safeLine = selected.length === 0 && nextBytes > byteCap ? clampUtf8Head(lineText, byteCap) : lineText;
        if (safeLine.length < lineText.length) truncated = true;
        selected.push(safeLine);
        usedBytes += Buffer.byteLength((selected.length > 1 ? '\n' : '') + safeLine, 'utf8');
        actualEnd = lineNo;
      }
      return {
        ok: true,
        id: normalizedId,
        toolName: record.toolName,
        text: selected.join('\n'),
        startLine,
        endLine: actualEnd,
        totalLines,
        truncated,
      };
    },

    async dispose(): Promise<void> {
      disposed = true;
      records.clear();
      const target = spillDir ?? (spillDirPromise ? await spillDirPromise.catch(() => null) : null);
      spillDir = null;
      spillDirPromise = null;
      if (target) {
        await fs.rm(target, { recursive: true, force: true }).catch(() => undefined);
      }
    },
  };
}

function parseOptionalPositiveInt(value: number | string | undefined): number | undefined {
  if (typeof value === 'number') return Number.isFinite(value) && value >= 1 ? Math.trunc(value) : undefined;
  if (typeof value === 'string') {
    const parsed = Number(value.trim());
    return Number.isInteger(parsed) && parsed >= 1 ? parsed : undefined;
  }
  return undefined;
}

function parseOptionalNonNegativeInt(value: number | string | undefined): number | undefined {
  if (typeof value === 'number') return Number.isFinite(value) && value >= 0 ? Math.trunc(value) : undefined;
  if (typeof value === 'string') {
    const parsed = Number(value.trim());
    return Number.isInteger(parsed) && parsed >= 0 ? parsed : undefined;
  }
  return undefined;
}

function isToolOutputTruncationEnvEnabled(): boolean {
  const raw = process.env[TOOL_OUTPUT_TRUNCATION_ENV]?.trim().toLowerCase();
  return raw !== '0' && raw !== 'false';
}

export function createReadToolOutputTool(store: ToolOutputSpillStore): ToolDefinition {
  return defineTool({
    name: 'read_tool_output',
    label: 'Read spilled tool output',
    description:
      'Read line-numbered slices, byte offsets of long lines, or grep matches inside a previously truncated tool output saved under tool-XXX.',
    promptSnippet: 'read_tool_output: inspect spilled tool-XXX output by line range, byte offset, or grep',
    promptGuidelines: [
      'Pass the exact tool-XXX ID reported in a truncated tool output footer.',
      'Use offset_line/limit_lines (or offset_byte for very long single lines) and pass grep again when paging filtered results.',
    ],
    parameters: Type.Object(
      {
        id: Type.String({
          minLength: 8,
          maxLength: 32,
          description: 'Opaque spill ID such as tool-001 from a truncated tool result.',
        }),
        offset_line: Type.Optional(
          Type.Union(
            [
              Type.Integer({ minimum: 1 }),
              Type.String({ pattern: '^[1-9][0-9]*$' }),
            ],
            { description: '1-based line (or match index when grep is set) to start reading from.' },
          ),
        ),
        offset: Type.Optional(
          Type.Union(
            [
              Type.Integer({ minimum: 1 }),
              Type.String({ pattern: '^[1-9][0-9]*$' }),
            ],
            { description: 'Alias for offset_line.' },
          ),
        ),
        offset_byte: Type.Optional(
          Type.Union(
            [
              Type.Integer({ minimum: 0 }),
              Type.String({ pattern: '^[0-9]+$' }),
            ],
            { description: '0-based UTF-8 byte offset within offset_line when paging a very long single line.' },
          ),
        ),
        limit_lines: Type.Optional(
          Type.Union(
            [
              Type.Integer({ minimum: 1, maximum: 2_000 }),
              Type.String({ pattern: '^[1-9][0-9]*$' }),
            ],
            { description: 'Maximum number of lines to return (clamped to <=2000 lines and <=32KB per call).' },
          ),
        ),
        limit: Type.Optional(
          Type.Union(
            [
              Type.Integer({ minimum: 1, maximum: 2_000 }),
              Type.String({ pattern: '^[1-9][0-9]*$' }),
            ],
            { description: 'Alias for limit_lines.' },
          ),
        ),
        grep: Type.Optional(
          Type.String({
            minLength: 1,
            maxLength: 256,
            description: 'Optional regex or case-insensitive substring filter applied before slicing.',
          }),
        ),
      },
      { additionalProperties: false },
    ),
    async execute(_toolCallId, params) {
      const offsetLine = parseOptionalPositiveInt(params.offset_line ?? params.offset);
      const offsetByte = parseOptionalNonNegativeInt(params.offset_byte);
      const rawLimit = parseOptionalPositiveInt(params.limit_lines ?? params.limit);
      const limitLines = rawLimit !== undefined ? Math.min(2_000, rawLimit) : undefined;
      const text = await store.read(params.id, {
        offsetLine,
        offsetByte,
        limitLines,
        grep: params.grep,
      });
      return {
        content: [{ type: 'text' as const, text }],
        details: { id: params.id },
      };
    },
  });
}

export function createToolOutputTruncationExtension(
  store: ToolOutputSpillStore,
  policy: TruncationPolicy = {},
): InlineExtension {
  const tier1MaxBytes = policy.tier1MaxBytes ?? TOOL_OUTPUT_TIER1_MAX_BYTES;
  const tier2MaxBytes = policy.tier2MaxBytes ?? TOOL_OUTPUT_TIER2_MAX_BYTES;
  const hardCeilingBytes = policy.hardCeilingBytes ?? TOOL_OUTPUT_HARD_CEILING_BYTES;

  return {
    name: 'shannon-tool-output-truncation',
    hidden: true,
    factory(pi) {
      pi.on('tool_result', async (event) => {
        if (policy.enabled === false) return undefined;
        if (policy.enabled === undefined && !isToolOutputTruncationEnvEnabled()) {
          return undefined;
        }
        if (isExemptToolName(event.toolName)) return undefined;
        if (event.structuredContent !== undefined) return undefined;
        if (event.content.length === 0) return undefined;
        if (event.content.some((block) => block.type !== 'text')) return undefined;

        const fullText = event.content
          .map((block) => (block.type === 'text' ? block.text : ''))
          .join('\n');
        const fullBytes = Buffer.byteLength(fullText, 'utf8');

        if (event.toolName === 'read_tool_output') {
          if (fullBytes <= Math.min(tier2MaxBytes, hardCeilingBytes)) return undefined;
          const clamped = clampUtf8Head(fullText, Math.min(tier2MaxBytes, hardCeilingBytes) - 64);
          return {
            content: [{ type: 'text' as const, text: `${clamped}\n[Page clamped at safety limit.]` }],
          };
        }

        const rangedRead = isExplicitRangedRead(event.toolName, event.input);
        // A plain `read` (whole file, no offset/limit) is code input, not noisy command output: it
        // gets the same 32KB contiguous budget as an explicit ranged read. Truncating it at the
        // 6KB Tier-1 budget used to drop the middle of a source file silently (head+tail), which
        // hides the very lines an analysis needs.
        const pagedRead = rangedRead || event.toolName === 'read';
        const targetBudget = Math.min(hardCeilingBytes, pagedRead ? tier2MaxBytes : tier1MaxBytes);
        if (fullBytes <= targetBudget) return undefined;

        let truncatedText: string;
        try {
          const sourcePath =
            typeof event.input?.path === 'string' && event.input.path.length > 0 ? event.input.path : undefined;
          const rec = await store.spill(event.toolName, fullText, {
            ...(sourcePath !== undefined && { sourcePath }),
          });
          truncatedText = pagedRead
            ? formatContiguousPagedTruncation(fullText, event.input, rec, targetBudget)
            : formatHeadTailTruncation(fullText, event.toolName, event.input, rec, targetBudget);
        } catch {
          // Spill failed (e.g. ENOSPC or size cap): degrade safely to inline head truncation.
          const note = `\n\n[Output truncated inline (${fullBytes} bytes > ${targetBudget}B; spill unavailable).]`;
          const head = clampUtf8Head(fullText, Math.max(256, targetBudget - Buffer.byteLength(note, 'utf8')));
          truncatedText = `${head}${note}`;
        }

        const finalText =
          Buffer.byteLength(truncatedText, 'utf8') > hardCeilingBytes
            ? clampUtf8Head(truncatedText, hardCeilingBytes)
            : truncatedText;

        return {
          content: [{ type: 'text' as const, text: finalText }],
        };
      });
    },
  };
}
