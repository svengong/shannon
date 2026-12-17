// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * Confined tool-backed copy-by-reference evidence resolver & upstream collector loader.
 *
 * Allows L3 (`add_exploit`) and L4 (`add_finding`) agents to cite branch/ref + path + line ranges,
 * spilled `tool-XXX` outputs, or confined scratchpad files without reading multi-kilobyte snippets
 * into model output and regurgitating them verbatim.
 */

import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import { constants as fsConstants } from 'node:fs';
import nodeFs from 'node:fs/promises';
import path from 'node:path';
import { promisify } from 'node:util';
import { type Static, Type } from 'typebox';
import { isPathDeniedByPermissionConfig } from '../ai/pi/permission-system.js';
import type { ToolOutputSpillStore } from '../ai/pi/tool-output-truncation.js';
import type { StepItem, StructuredStep } from '../collectors/finding-collector.js';
import { REF_PREFIX } from '../ai/reconciliation/refs.js';
import type { ReconciliationClass } from '../types/reconciliation.js';
import { readCommittedFile } from './git-manager.js';
import { renumberMapPath } from './renumber-core.js';

const execFileAsync = promisify(execFile);

const DEFAULT_MAX_BYTES_PER_REF = 8_192;
const DEFAULT_MAX_TOTAL_BYTES = 24_576;
const DEFAULT_MAX_LINES_PER_REF = 200;
const MAX_READ_BYTES = 4 * 1024 * 1024;
const VALID_GIT_REF_RE = /^[A-Za-z0-9._/@~^{}-]{1,128}$/;
const SPILL_ID_RE = /^tool-\d{3,}$/;

export const EvidenceTargetFieldSchema = Type.Union([
  Type.Literal('proof_of_impact'),
  Type.Literal('exploitation_steps'),
  Type.Literal('evidence_of_vulnerability'),
  Type.Literal('what_we_tried'),
]);

export const EvidenceRefInputSchema = Type.Object(
  {
    kind: Type.Optional(Type.Union([Type.Literal('repo'), Type.Literal('spill'), Type.Literal('workspace')])),
    ref: Type.Optional(
      Type.String({
        minLength: 1,
        maxLength: 128,
        description: 'Optional Git branch, tag, or commit SHA (e.g. "HEAD", "main"). Defaults to current HEAD/working tree.',
      }),
    ),
    path: Type.Optional(
      Type.String({
        minLength: 1,
        description: 'Repository-relative or confined workspace POSIX file path (e.g. "api/routes/downloads.go").',
      }),
    ),
    source: Type.Optional(
      Type.String({
        minLength: 1,
        description: 'Shorthand source: a spill ID like "tool-014" or a workspace/repo relative path like "scratchpad/poc.py".',
      }),
    ),
    start_line: Type.Optional(
      Type.Integer({ minimum: 1, description: '1-based inclusive starting line number (defaults to 1).' }),
    ),
    end_line: Type.Optional(
      Type.Integer({ minimum: 1, description: '1-based inclusive ending line number (defaults to bounded slice).' }),
    ),
    label: Type.Optional(Type.String({ minLength: 1, description: 'Short caption describing what this excerpt proves.' })),
    language: Type.Optional(Type.String({ minLength: 1, description: 'Optional code fence language override.' })),
    target: Type.Optional(EvidenceTargetFieldSchema),
  },
  { additionalProperties: false },
);

export const ResolvedEvidenceRefSchema = Type.Object(
  {
    kind: Type.Union([Type.Literal('repo'), Type.Literal('spill'), Type.Literal('workspace')]),
    ref: Type.Optional(Type.String()),
    branch: Type.Optional(Type.String()),
    commit: Type.Optional(Type.String()),
    path: Type.Optional(Type.String()),
    source_id: Type.Optional(Type.String()),
    start_line: Type.Integer({ minimum: 1 }),
    end_line: Type.Integer({ minimum: 0 }),
    label: Type.Optional(Type.String()),
    sha256: Type.String({ minLength: 64, maxLength: 64 }),
  },
  { additionalProperties: false },
);

export type EvidenceRefInput = Static<typeof EvidenceRefInputSchema>;
export type ResolvedEvidenceRef = Static<typeof ResolvedEvidenceRefSchema>;

export interface ResolvedEvidenceItem {
  readonly resolved: ResolvedEvidenceRef;
  readonly citation: string;
  readonly markdownBlock: string;
  readonly stepItems: StepItem[];
  readonly target: 'proof_of_impact' | 'exploitation_steps' | 'evidence_of_vulnerability' | 'what_we_tried';
  readonly codeLocation?: {
    readonly file: string;
    readonly start_line: number;
    readonly end_line: number;
    readonly role: 'sink';
  };
}

export interface EvidenceRefResolveOutcome {
  readonly ok: true;
  readonly items: readonly ResolvedEvidenceItem[];
}

export interface EvidenceRefResolveFailure {
  readonly ok: false;
  readonly errors: readonly string[];
}

export interface EvidenceRefResolver {
  resolveAll(
    refs: readonly EvidenceRefInput[],
    defaultTarget?: 'proof_of_impact' | 'evidence_of_vulnerability',
  ): Promise<EvidenceRefResolveOutcome | EvidenceRefResolveFailure>;
}

export interface EvidenceRefResolverOptions {
  readonly repoPath: string;
  readonly spillStore?: ToolOutputSpillStore | undefined;
  readonly workspaceDirs?: readonly string[] | undefined;
  readonly checkReadAllowed?: ((absPath: string) => Promise<boolean>) | undefined;
  readonly maxBytesPerRef?: number | undefined;
  readonly maxTotalBytes?: number | undefined;
  readonly maxLinesPerRef?: number | undefined;
}

function isProtectedInternalRelPath(relPosix: string): boolean {
  return (
    relPosix === '.git' ||
    relPosix.startsWith('.git/') ||
    relPosix === '.shannon' ||
    relPosix.startsWith('.shannon/') ||
    relPosix === '.playwright' ||
    relPosix.startsWith('.playwright/')
  );
}

export function isValidConfinedPosixPath(value: string): boolean {
  if (!value || value.includes('\0') || value.includes('\\') || value.startsWith('/')) return false;
  if (/^[A-Za-z]:\//.test(value)) return false;
  const cleaned = value.replace(/^\.\//u, '');
  const segments = cleaned.split('/');
  if (!segments.every((s) => s.length > 0 && s !== '.' && s !== '..')) return false;
  return !isProtectedInternalRelPath(cleaned);
}

function inferLanguageFromPath(filePath: string | undefined, explicit?: string): string {
  if (explicit && explicit.trim()) return explicit.trim();
  if (!filePath) return 'text';
  const ext = path.posix.extname(filePath).toLowerCase();
  switch (ext) {
    case '.go':
      return 'go';
    case '.py':
      return 'python';
    case '.ts':
    case '.mts':
    case '.cts':
    case '.tsx':
      return 'typescript';
    case '.js':
    case '.mjs':
    case '.cjs':
    case '.jsx':
      return 'javascript';
    case '.java':
      return 'java';
    case '.rb':
      return 'ruby';
    case '.php':
      return 'php';
    case '.sql':
      return 'sql';
    case '.sh':
    case '.bash':
    case '.zsh':
      return 'bash';
    case '.json':
      return 'json';
    case '.yml':
    case '.yaml':
      return 'yaml';
    case '.html':
    case '.htm':
    case '.svg':
      return 'html';
    case '.xml':
      return 'xml';
    case '.rs':
      return 'rust';
    default:
      return 'text';
  }
}

function clampUtf8(text: string, maxBytes: number): { readonly text: string; readonly truncated: boolean } {
  const buf = Buffer.from(text, 'utf8');
  if (buf.byteLength <= maxBytes) return { text, truncated: false };
  let end = maxBytes;
  while (end > 0 && (buf[end]! & 0xc0) === 0x80) end -= 1;
  return { text: buf.subarray(0, end).toString('utf8'), truncated: true };
}

function sliceLinesBounded(
  fullText: string,
  rawStartLine: number | undefined,
  rawEndLine: number | undefined,
  maxLines: number,
  maxBytes: number,
):
  | {
      readonly ok: true;
      readonly text: string;
      readonly startLine: number;
      readonly endLine: number;
      readonly totalLines: number;
      readonly truncated: boolean;
    }
  | { readonly ok: false; readonly error: string } {
  const normalized = fullText.replace(/\r\n?/gu, '\n');
  const lines = normalized.length === 0 ? [] : normalized.split('\n');
  const totalLines = lines.length;
  if (totalLines === 0) {
    return { ok: true, text: '', startLine: 1, endLine: 0, totalLines: 0, truncated: false };
  }
  const startLine = rawStartLine !== undefined ? Math.trunc(rawStartLine) : 1;
  if (startLine < 1 || startLine > totalLines) {
    return {
      ok: false,
      error: `start_line (${startLine}) out of bounds (file has ${totalLines} lines).`,
    };
  }
  const requestedEnd =
    rawEndLine !== undefined ? Math.trunc(rawEndLine) : Math.min(totalLines, startLine + maxLines - 1);
  if (requestedEnd < startLine) {
    return { ok: false, error: `end_line (${requestedEnd}) is before start_line (${startLine}).` };
  }
  const clampedEnd = Math.min(totalLines, requestedEnd, startLine + maxLines - 1);
  const picked: string[] = [];
  let bytesUsed = 0;
  let actualEnd = startLine - 1;
  let truncated = clampedEnd < requestedEnd && requestedEnd <= totalLines;
  for (let ln = startLine; ln <= clampedEnd; ln += 1) {
    const line = lines[ln - 1] ?? '';
    const lineBytes = Buffer.byteLength((picked.length > 0 ? '\n' : '') + line, 'utf8');
    if (picked.length > 0 && bytesUsed + lineBytes > maxBytes) {
      truncated = true;
      break;
    }
    if (picked.length === 0 && lineBytes > maxBytes) {
      const clamped = clampUtf8(line, maxBytes);
      picked.push(clamped.text);
      truncated = clamped.truncated;
      actualEnd = ln;
      break;
    }
    picked.push(line);
    bytesUsed += lineBytes;
    actualEnd = ln;
  }
  return {
    ok: true,
    text: picked.join('\n'),
    startLine,
    endLine: actualEnd,
    totalLines,
    truncated,
  };
}

function sha256Hex(text: string): string {
  return createHash('sha256').update(text, 'utf8').digest('hex');
}

function safeFence(language: string, content: string): string {
  // Choose a backtick fence longer than any backtick run inside the copied snippet so
  // nested ``` in source files or terminal output never break Markdown structure.
  let maxRun = 2;
  const matches = content.match(/`+/g);
  if (matches) {
    for (const m of matches) {
      if (m.length > maxRun) maxRun = m.length;
    }
  }
  const fence = '`'.repeat(maxRun + 1);
  return `${fence}${language}\n${content}\n${fence}`;
}

async function readRegularNoFollow(absPath: string, realRoot: string): Promise<string> {
  const realTarget = await nodeFs.realpath(absPath);
  const rel = path.relative(realRoot, realTarget);
  if (!rel || rel.startsWith('..') || path.isAbsolute(rel)) {
    throw new Error(`Path escapes confined root: ${absPath}`);
  }
  const relPosix = rel.split(path.sep).join('/');
  if (isProtectedInternalRelPath(relPosix) || isPathDeniedByPermissionConfig(relPosix)) {
    throw new Error(`Protected or denied path: ${relPosix}`);
  }
  const handle = await nodeFs.open(
    absPath,
    fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW | (fsConstants.O_NONBLOCK ?? 0),
  );
  try {
    const stats = await handle.stat();
    if (!stats.isFile()) {
      throw new Error(`Not a regular file: ${relPosix}`);
    }
    if (stats.size > MAX_READ_BYTES) {
      throw new Error(`File exceeds ${MAX_READ_BYTES} byte cap: ${relPosix}`);
    }
    return await handle.readFile({ encoding: 'utf8' });
  } finally {
    await handle.close();
  }
}

interface RepoGitMeta {
  readonly realRepoPath: string;
  readonly isGitRepo: boolean;
  readonly branch?: string;
  readonly commit?: string;
}

export function createEvidenceRefResolver(options: EvidenceRefResolverOptions): EvidenceRefResolver {
  const maxBytesPerRef = options.maxBytesPerRef ?? DEFAULT_MAX_BYTES_PER_REF;
  const maxTotalBytes = options.maxTotalBytes ?? DEFAULT_MAX_TOTAL_BYTES;
  const maxLinesPerRef = options.maxLinesPerRef ?? DEFAULT_MAX_LINES_PER_REF;
  let gitMetaPromise: Promise<RepoGitMeta> | undefined;

  async function getGitMeta(): Promise<RepoGitMeta> {
    if (!gitMetaPromise) {
      gitMetaPromise = (async () => {
        const realRepoPath = await nodeFs.realpath(options.repoPath);
        try {
          const [{ stdout: commitOut }, { stdout: branchOut }] = await Promise.all([
            execFileAsync('git', ['-C', realRepoPath, 'rev-parse', '--short=12', 'HEAD'], { encoding: 'utf8' }),
            execFileAsync('git', ['-C', realRepoPath, 'rev-parse', '--abbrev-ref', 'HEAD'], { encoding: 'utf8' }).catch(
              () => ({ stdout: '' }),
            ),
          ]);
          const commit = commitOut.trim();
          const branch = branchOut.trim();
          return {
            realRepoPath,
            isGitRepo: /^[0-9a-f]{7,64}$/i.test(commit),
            ...(branch && branch !== 'HEAD' ? { branch } : {}),
            ...(commit ? { commit } : {}),
          };
        } catch {
          return { realRepoPath, isGitRepo: false };
        }
      })();
    }
    return gitMetaPromise;
  }

  async function resolveRepoOrWorkspacePath(
    rawPath: string,
    rawRef: string | undefined,
    kindHint: 'repo' | 'workspace' | undefined,
    meta: RepoGitMeta,
  ): Promise<
    | {
        readonly ok: true;
        readonly kind: 'repo' | 'workspace';
        readonly relPosix: string;
        readonly text: string;
        readonly effectiveRef?: string;
        readonly branch?: string;
        readonly commit?: string;
      }
    | { readonly ok: false; readonly error: string }
  > {
    const cleanRel = rawPath.trim().replace(/^\.\//u, '');
    if (!isValidConfinedPosixPath(cleanRel)) {
      return {
        ok: false,
        error: `Invalid evidence path "${rawPath}": must be a non-empty relative POSIX path without "..", ".git", or ".shannon".`,
      };
    }
    if (isPathDeniedByPermissionConfig(cleanRel)) {
      return { ok: false, error: `Evidence path denied by code_path avoid rules: "${cleanRel}".` };
    }

    if (rawRef !== undefined) {
      const refClean = rawRef.trim();
      if (!refClean || refClean.startsWith('-') || !VALID_GIT_REF_RE.test(refClean)) {
        return { ok: false, error: `Invalid git ref "${rawRef}".` };
      }
      if (!meta.isGitRepo && refClean !== 'HEAD') {
        return {
          ok: false,
          error: `Repository is not a git checkout, so ref "${refClean}" cannot be resolved (omit ref or use "HEAD").`,
        };
      }
      if (meta.isGitRepo && kindHint !== 'workspace') {
        const candidateAbs = path.resolve(meta.realRepoPath, ...cleanRel.split('/'));
        if (options.checkReadAllowed && !(await options.checkReadAllowed(candidateAbs))) {
          return { ok: false, error: `Blocked by lane isolation: "${cleanRel}".` };
        }
        try {
          const { stdout } = await execFileAsync('git', ['-C', meta.realRepoPath, 'show', `${refClean}:${cleanRel}`], {
            encoding: 'utf8',
            maxBuffer: MAX_READ_BYTES,
          });
          let resolvedCommit = meta.commit;
          if (refClean !== 'HEAD') {
            resolvedCommit = await execFileAsync('git', ['-C', meta.realRepoPath, 'rev-parse', '--short=12', refClean], {
              encoding: 'utf8',
            })
              .then((r) => r.stdout.trim())
              .catch(() => meta.commit);
          }
          return {
            ok: true,
            kind: 'repo',
            relPosix: cleanRel,
            text: stdout,
            effectiveRef: refClean,
            ...(meta.branch && refClean === 'HEAD' ? { branch: meta.branch } : {}),
            ...(refClean !== 'HEAD' ? { branch: refClean } : {}),
            ...(resolvedCommit ? { commit: resolvedCommit } : {}),
          };
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          return { ok: false, error: `Could not read "${cleanRel}" at git ref "${refClean}": ${msg}` };
        }
      }
    }

    // Try candidate workspace dirs first when explicitly workspace-hinted or non-repo path, otherwise repoPath.
    const rootsToTry: Array<{ readonly kind: 'repo' | 'workspace'; readonly root: string }> =
      kindHint === 'workspace'
        ? [
            ...(options.workspaceDirs ?? []).map((root) => ({ kind: 'workspace' as const, root })),
            { kind: 'repo' as const, root: meta.realRepoPath },
          ]
        : [
            { kind: 'repo' as const, root: meta.realRepoPath },
            ...(options.workspaceDirs ?? []).map((root) => ({ kind: 'workspace' as const, root })),
          ];

    for (const candidateRoot of rootsToTry) {
      let realRoot: string;
      try {
        realRoot = await nodeFs.realpath(candidateRoot.root);
      } catch {
        continue;
      }
      const absPath = path.resolve(realRoot, ...cleanRel.split('/'));
      try {
        const lstats = await nodeFs.lstat(absPath);
        if (lstats.isSymbolicLink()) {
          return { ok: false, error: `Refused symlink evidence path "${cleanRel}".` };
        }
        if (options.checkReadAllowed && !(await options.checkReadAllowed(absPath))) {
          return { ok: false, error: `Blocked by lane isolation: "${cleanRel}".` };
        }
        const text = await readRegularNoFollow(absPath, realRoot);
        return {
          ok: true,
          kind: candidateRoot.kind,
          relPosix: cleanRel,
          text,
          ...(candidateRoot.kind === 'repo'
            ? {
                effectiveRef: meta.isGitRepo ? 'HEAD' : 'working-tree',
                ...(meta.branch ? { branch: meta.branch } : {}),
                ...(meta.commit ? { commit: meta.commit } : {}),
              }
            : {}),
        };
      } catch (err) {
        const code = (err as NodeJS.ErrnoException | undefined)?.code;
        if (code === 'ENOENT' || code === 'ENOTDIR') {
          continue;
        }
        return { ok: false, error: err instanceof Error ? err.message : String(err) };
      }
    }

    return { ok: false, error: `Evidence file not found in repository or workspace: "${cleanRel}".` };
  }

  return {
    async resolveAll(
      refs: readonly EvidenceRefInput[],
      defaultTarget: 'proof_of_impact' | 'evidence_of_vulnerability' = 'proof_of_impact',
    ): Promise<EvidenceRefResolveOutcome | EvidenceRefResolveFailure> {
      const errors: string[] = [];
      const items: ResolvedEvidenceItem[] = [];
      let totalBytes = 0;
      const meta = await getGitMeta();

      for (let idx = 0; idx < refs.length; idx += 1) {
        const ref = refs[idx]!;
        const target = ref.target ?? defaultTarget;
        const sourceStr = ref.source?.trim();
        const pathStr = ref.path?.trim();
        const isSpill =
          ref.kind === 'spill' || (sourceStr !== undefined && SPILL_ID_RE.test(sourceStr) && pathStr === undefined);

        if (isSpill) {
          const spillId = sourceStr ?? pathStr ?? '';
          if (!options.spillStore) {
            errors.push(`evidence_refs[${idx}]: spill reference "${spillId}" unavailable in this stage.`);
            continue;
          }
          const remaining = Math.max(0, maxTotalBytes - totalBytes);
          const perCap = Math.min(maxBytesPerRef, remaining);
          if (perCap < 128) {
            errors.push(`evidence_refs[${idx}]: total evidence budget (${maxTotalBytes} bytes) exhausted.`);
            continue;
          }
          const res = await options.spillStore.readLines(spillId, ref.start_line ?? 1, ref.end_line, perCap);
          if (!res.ok) {
            errors.push(`evidence_refs[${idx}]: ${res.error}`);
            continue;
          }
          totalBytes += Buffer.byteLength(res.text, 'utf8');
          const lang = inferLanguageFromPath(undefined, ref.language ?? 'text');
          const citation = `${res.id}:L${res.startLine}-L${res.endLine}`;
          const caption = ref.label ? `**${ref.label}** (\`${citation}\`)` : `**Spilled tool output** (\`${citation}\`)`;
          const suffix = res.truncated ? '\n[excerpt truncated by byte/line cap]' : '';
          const body = `${res.text}${suffix}`;
          const resolved: ResolvedEvidenceRef = {
            kind: 'spill',
            source_id: res.id,
            start_line: res.startLine,
            end_line: res.endLine,
            ...(ref.label ? { label: ref.label } : {}),
            sha256: sha256Hex(res.text),
          };
          items.push({
            resolved,
            citation,
            markdownBlock: `${caption}\n${safeFence(lang, body)}`,
            stepItems: [
              { kind: 'prose', text: caption },
              { kind: 'code', block: { language: lang, content: body } },
            ],
            target,
          });
          continue;
        }

        const fileCandidate = pathStr ?? sourceStr;
        if (!fileCandidate) {
          errors.push(`evidence_refs[${idx}]: must provide either "path" (repo/workspace file) or "source" ("tool-XXX" or file path).`);
          continue;
        }
        const readRes = await resolveRepoOrWorkspacePath(
          fileCandidate,
          ref.ref,
          ref.kind === 'workspace' ? 'workspace' : ref.kind === 'repo' ? 'repo' : undefined,
          meta,
        );
        if (!readRes.ok) {
          errors.push(`evidence_refs[${idx}]: ${readRes.error}`);
          continue;
        }

        const remaining = Math.max(0, maxTotalBytes - totalBytes);
        const perCap = Math.min(maxBytesPerRef, remaining);
        if (perCap < 128) {
          errors.push(`evidence_refs[${idx}]: total evidence budget (${maxTotalBytes} bytes) exhausted.`);
          continue;
        }
        const sliced = sliceLinesBounded(
          readRes.text,
          ref.start_line,
          ref.end_line,
          maxLinesPerRef,
          perCap,
        );
        if (!sliced.ok) {
          errors.push(`evidence_refs[${idx}] (${readRes.relPosix}): ${sliced.error}`);
          continue;
        }
        totalBytes += Buffer.byteLength(sliced.text, 'utf8');
        const lang = inferLanguageFromPath(readRes.relPosix, ref.language);
        const refTag = readRes.branch && readRes.commit
          ? `${readRes.branch}@${readRes.commit}`
          : readRes.branch ?? readRes.commit ?? readRes.effectiveRef;
        const locSpan = `${readRes.relPosix}:L${sliced.startLine}-L${sliced.endLine}`;
        const citation = refTag ? `${refTag} ${locSpan}` : locSpan;
        const caption = ref.label ? `**${ref.label}** (\`${citation}\`)` : `**Source reference** (\`${citation}\`)`;
        const suffix = sliced.truncated ? '\n[excerpt truncated by byte/line cap]' : '';
        const body = `${sliced.text}${suffix}`;
        const resolved: ResolvedEvidenceRef = {
          kind: readRes.kind,
          ...(readRes.effectiveRef ? { ref: readRes.effectiveRef } : {}),
          ...(readRes.branch ? { branch: readRes.branch } : {}),
          ...(readRes.commit ? { commit: readRes.commit } : {}),
          path: readRes.relPosix,
          start_line: sliced.startLine,
          end_line: sliced.endLine,
          ...(ref.label ? { label: ref.label } : {}),
          sha256: sha256Hex(sliced.text),
        };
        items.push({
          resolved,
          citation,
          markdownBlock: `${caption}\n${safeFence(lang, body)}`,
          stepItems: [
            { kind: 'prose', text: caption },
            { kind: 'code', block: { language: lang, content: body } },
          ],
          target,
          ...(readRes.kind === 'repo' && sliced.endLine >= sliced.startLine
            ? {
                codeLocation: {
                  file: readRes.relPosix,
                  start_line: sliced.startLine,
                  end_line: sliced.endLine,
                  role: 'sink' as const,
                },
              }
            : {}),
        });
      }

      if (errors.length > 0) {
        return { ok: false, errors };
      }
      return { ok: true, items };
    },
  };
}

/**
 * Deterministically convert an upstream Markdown blob (prose interleaved with fenced code blocks)
 * into structured `StepItem[]` for `finding-collector` / `report-renderer` with zero LLM tokens.
 */
export function markdownToStepItems(markdown: string): StepItem[] {
  const items: StepItem[] = [];
  const normalized = markdown.replace(/\r\n?/gu, '\n').trim();
  if (!normalized) return items;

  const lines = normalized.split('\n');
  let proseBuf: string[] = [];
  let inFence = false;
  let fenceTicks = '';
  let fenceLang = '';
  let codeBuf: string[] = [];

  const flushProse = (): void => {
    const text = proseBuf.join('\n').trim();
    if (text.length > 0) {
      items.push({ kind: 'prose', text });
    }
    proseBuf = [];
  };

  for (const line of lines) {
    if (!inFence) {
      const openMatch = /^(`{3,})([^\n]*)$/u.exec(line.trim());
      if (openMatch) {
        flushProse();
        inFence = true;
        fenceTicks = openMatch[1]!;
        fenceLang = openMatch[2]!.trim() || 'text';
        codeBuf = [];
        continue;
      }
      proseBuf.push(line);
    } else {
      const trimmed = line.trim();
      if (trimmed.startsWith(fenceTicks) && /^`+$/u.test(trimmed) && trimmed.length >= fenceTicks.length) {
        const content = codeBuf.join('\n').trimEnd();
        if (content.length > 0) {
          items.push({ kind: 'code', block: { language: fenceLang, content } });
        }
        inFence = false;
        fenceTicks = '';
        fenceLang = '';
        codeBuf = [];
      } else {
        codeBuf.push(line);
      }
    }
  }

  if (inFence) {
    const content = codeBuf.join('\n').trimEnd();
    if (content.length > 0) {
      items.push({ kind: 'code', block: { language: fenceLang || 'text', content } });
    }
  } else {
    flushProse();
  }

  return items;
}

export function exploitStepsToStructuredSteps(steps: readonly string[]): StructuredStep[] {
  const out: StructuredStep[] = [];
  for (let i = 0; i < steps.length; i += 1) {
    const stepText = steps[i] ?? '';
    const items = markdownToStepItems(stepText);
    if (items.length === 0) continue;
    const firstProse = items.find((item) => item.kind === 'prose');
    let title: string = `Step ${out.length + 1}`;
    if (firstProse && firstProse.kind === 'prose') {
      const firstLine = firstProse.text.split('\n')[0]?.trim() ?? '';
      if (firstLine.length > 0) {
        title = firstLine.length > 88 ? `${firstLine.slice(0, 85)}...` : firstLine;
      }
    }
    out.push({ title, items });
  }
  return out;
}

export interface UpstreamExploitEntry {
  readonly vulnerability_id: string;
  readonly vulnerable_location: string;
  readonly prerequisites?: string | null | undefined;
  readonly exploitation_steps: readonly string[];
  readonly proof_of_impact: string;
  readonly code_locations?:
    | readonly {
        readonly workspace_relative_file_path: string;
        readonly line_number: number | null;
      }[]
    | undefined;
  readonly resolved_evidence_refs?: readonly ResolvedEvidenceRef[] | undefined;
}

export interface UpstreamExploitIndex {
  readonly byCurrentRef: ReadonlyMap<string, UpstreamExploitEntry>;
  readonly byStableRef: ReadonlyMap<string, UpstreamExploitEntry>;
  readonly renumberedClasses: ReadonlySet<ReconciliationClass>;
  readonly size: number;
  get(id: string): UpstreamExploitEntry | undefined;
  lookup(findingId: string, sourceFindingId?: string): UpstreamExploitEntry | undefined;
  keys(): string[];
}

function classFromRefId(id: string): ReconciliationClass | undefined {
  const upper = id.trim().toUpperCase();
  for (const [cls, prefix] of Object.entries(REF_PREFIX) as Array<[ReconciliationClass, string]>) {
    if (upper.startsWith(`${prefix}-`)) return cls;
  }
  return undefined;
}

export async function loadUpstreamExploitIndex(
  deliverablesPath: string,
  participatingClasses: readonly ReconciliationClass[],
): Promise<UpstreamExploitIndex> {
  const byCurrentRef = new Map<string, UpstreamExploitEntry>();
  const byStableRef = new Map<string, UpstreamExploitEntry>();
  const renumberedClasses = new Set<ReconciliationClass>();

  for (const vulnClass of participatingClasses) {
    const collectorRead = await readCommittedFile(deliverablesPath, `${vulnClass}_exploit_collector.json`);
    if (collectorRead.state !== 'present') continue;

    let decoded: unknown;
    try {
      decoded = JSON.parse(collectorRead.contents) as unknown;
    } catch {
      continue;
    }
    if (!Array.isArray(decoded)) continue;

    let renumberMap: Readonly<Record<string, string>> = {};
    const mapRead = await readCommittedFile(deliverablesPath, renumberMapPath(vulnClass));
    if (mapRead.state === 'present') {
      try {
        const parsedMap = JSON.parse(mapRead.contents) as { readonly map?: unknown };
        if (parsedMap && typeof parsedMap === 'object' && parsedMap.map && typeof parsedMap.map === 'object') {
          renumberMap = parsedMap.map as Readonly<Record<string, string>>;
        }
      } catch {
        // Ignore optional map parse errors; direct vulnerability_id key still works.
      }
    }

    const hasRenumberedEntries = Object.values(renumberMap).some((v) => typeof v === 'string' && v.trim() !== '');
    if (hasRenumberedEntries) {
      renumberedClasses.add(vulnClass);
    }

    for (const raw of decoded) {
      if (!raw || typeof raw !== 'object' || Array.isArray(raw)) continue;
      const entry = raw as Record<string, unknown>;
      if (entry.status !== 'exploited' || typeof entry.vulnerability_id !== 'string') continue;
      if (!Array.isArray(entry.exploitation_steps) || typeof entry.proof_of_impact !== 'string') continue;
      const typed: UpstreamExploitEntry = {
        vulnerability_id: entry.vulnerability_id,
        vulnerable_location: typeof entry.vulnerable_location === 'string' ? entry.vulnerable_location : '',
        ...(entry.prerequisites !== undefined && {
          prerequisites: typeof entry.prerequisites === 'string' || entry.prerequisites === null ? entry.prerequisites : null,
        }),
        exploitation_steps: entry.exploitation_steps.filter((s): s is string => typeof s === 'string'),
        proof_of_impact: entry.proof_of_impact,
        ...(Array.isArray(entry.code_locations) && {
          code_locations: entry.code_locations as UpstreamExploitEntry['code_locations'],
        }),
        ...(Array.isArray(entry.resolved_evidence_refs) && {
          resolved_evidence_refs: entry.resolved_evidence_refs as readonly ResolvedEvidenceRef[],
        }),
      };
      byStableRef.set(typed.vulnerability_id, typed);
      if (hasRenumberedEntries) {
        const renumberedId = renumberMap[typed.vulnerability_id];
        if (typeof renumberedId === 'string' && renumberedId.trim()) {
          byCurrentRef.set(renumberedId.trim(), typed);
        }
      } else {
        byCurrentRef.set(typed.vulnerability_id, typed);
      }
    }
  }

  const get = (id: string): UpstreamExploitEntry | undefined => {
    const trimmed = id.trim();
    if (!trimmed) return undefined;
    const currentHit = byCurrentRef.get(trimmed);
    if (currentHit !== undefined) return currentHit;
    const cls = classFromRefId(trimmed);
    if (cls !== undefined && renumberedClasses.has(cls)) {
      return undefined;
    }
    return byStableRef.get(trimmed);
  };

  const lookup = (findingId: string, sourceFindingId?: string): UpstreamExploitEntry | undefined => {
    if (typeof sourceFindingId === 'string' && sourceFindingId.trim() !== '') {
      const src = sourceFindingId.trim();
      return byCurrentRef.get(src) ?? byStableRef.get(src);
    }
    return get(findingId);
  };

  const keys = (): string[] => [...byCurrentRef.keys()];

  return {
    byCurrentRef,
    byStableRef,
    renumberedClasses,
    get size() {
      return byCurrentRef.size;
    },
    get,
    lookup,
    keys,
  };
}

export function formatEvidenceRefCitation(ref: ResolvedEvidenceRef): string {
  if (ref.kind === 'spill') {
    const id = ref.source_id ?? 'spill';
    return ref.end_line > 0 ? `${id}:L${ref.start_line}-L${ref.end_line}` : id;
  }
  const tag =
    ref.branch && ref.commit ? `${ref.branch}@${ref.commit}` : (ref.branch ?? ref.commit ?? ref.ref ?? '');
  const span = ref.path
    ? ref.end_line > 0
      ? `${ref.path}:L${ref.start_line}-L${ref.end_line}`
      : ref.path
    : `L${ref.start_line}-L${ref.end_line}`;
  return tag ? `${tag} ${span}` : span;
}
