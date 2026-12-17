// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * The tool set a lane instance runs with.
 *
 * Two layers meet here, and they are deliberately different in kind:
 *
 * - the **shell** tools (`bash`) run inside the kernel boundary from `services/lane-enclave.ts`, so
 *   `cat`, `grep`, `git show` and anything else a model invents are confined by the mount table
 *   rather than by inspecting the command;
 * - the **in-process** tools (`read`, `ls`, `grep`, `find`, `write`, `edit`) never spawn a process,
 *   so the enclosure cannot help them; each is rebuilt here over `services/lane-tool-policy.ts`,
 *   which judges resolved real paths.
 *
 * `grep` is rebuilt rather than reconfigured on purpose: pi's grep delegates to a spawned
 * `ripgrep`, and its `GrepOperations` seam only supplies `isDirectory`/`readFile` — the search
 * itself still walks whatever the process can see. A lane cannot rely on that, so this tool walks
 * the tree through the policy instead and never spawns.
 *
 * Every refusal is a thrown error whose message states the rule, so a model gets an answer it can
 * act on instead of a missing-file mystery.
 */

import { constants as fsConstants } from 'node:fs';
import { lstat, mkdir, open, readlink, stat } from 'node:fs/promises';
import path from 'node:path';
import {
  type BashSpawnContext,
  createBashToolDefinition,
  defineTool,
  type ToolDefinition,
  truncateHead,
  truncateLine,
} from '@earendil-works/pi-coding-agent';
import { Type } from 'typebox';
import { glob } from 'zx';
import {
  createPersistentLaneEnclave,
  type LaneEnclaveOptions,
  type PersistentLaneEnclave,
} from '../../services/lane-enclave.js';
import type { LaneToolPolicy } from '../../services/lane-tool-policy.js';

/** Matches a `.gitignore`-free walk bound: enough files for a source scan, bounded for a refusal. */
const MAX_GREP_FILES = 20_000;
const MAX_GREP_MATCHES = 200;
const MAX_LINE_LENGTH = 2_000;
const MAX_FILE_READ_BYTES = 16 * 1024 * 1024;
/** Directories never worth walking in a lane instance. */
const WALK_SKIP = new Set(['.git', 'node_modules', 'dist', 'build', '.next', 'coverage']);

function detectImageMimeType(bytes: Buffer): string | undefined {
  if (
    bytes.length >= 8 &&
    bytes[0] === 0x89 &&
    bytes[1] === 0x50 &&
    bytes[2] === 0x4e &&
    bytes[3] === 0x47 &&
    bytes[4] === 0x0d &&
    bytes[5] === 0x0a &&
    bytes[6] === 0x1a &&
    bytes[7] === 0x0a
  ) {
    return 'image/png';
  }
  if (bytes.length >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) {
    return 'image/jpeg';
  }
  if (bytes.length >= 4 && bytes.subarray(0, 4).toString('ascii') === 'GIF8') {
    return 'image/gif';
  }
  if (
    bytes.length >= 12 &&
    bytes.subarray(0, 4).toString('ascii') === 'RIFF' &&
    bytes.subarray(8, 12).toString('ascii') === 'WEBP'
  ) {
    return 'image/webp';
  }
  return undefined;
}

export interface LaneToolSetOptions {
  readonly cwd: string;
  readonly policy: LaneToolPolicy;
}

async function refuseIfDenied(policy: LaneToolPolicy, requested: string, mode: 'read' | 'write'): Promise<string> {
  const decision = mode === 'read' ? await policy.checkRead(requested) : await policy.checkWrite(requested);
  if (!decision.allowed) throw new Error(`Blocked by lane isolation: ${decision.reason}`);
  return decision.realPath;
}

function assertSafeGlobPattern(pattern: string): void {
  if (path.isAbsolute(pattern) || pattern.startsWith('/') || /(?:^|[\\/])\.\.(?:[\\/]|$)/.test(pattern)) {
    throw new Error(
      `Blocked by lane isolation: glob pattern "${pattern}" cannot traverse parents or use absolute paths.`,
    );
  }
}

async function assertFdConfined(
  fd: number,
  mode: 'read' | 'write',
  policy: LaneToolPolicy,
  fallbackName: string,
): Promise<void> {
  if (process.platform !== 'linux') return;
  const fdPath = await readlink(`/proc/self/fd/${fd}`).catch(() => undefined);
  if (fdPath === undefined) return;
  const decision = mode === 'read' ? await policy.checkRead(fdPath) : await policy.checkWrite(fdPath);
  if (!decision.allowed) {
    throw new Error(`Blocked by lane isolation: ${fallbackName} (${decision.reason})`);
  }
}

/**
 * Open a resolved file path without following a symlink at the leaf (`O_NOFOLLOW`), verify it is
 * a regular file and that the opened fd resolves within policy on Linux, and read its bytes from
 * the opened descriptor so a TOCTOU swap cannot redirect the read.
 */
async function readNoFollowFile(policy: LaneToolPolicy, resolvedPath: string): Promise<Buffer> {
  const handle = await open(
    resolvedPath,
    fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW | (fsConstants.O_NONBLOCK ?? 0),
  );
  try {
    const stats = await handle.stat();
    if (!stats.isFile()) {
      throw new Error(`Blocked by lane isolation: ${path.basename(resolvedPath)} is not a regular file.`);
    }
    if (stats.size > MAX_FILE_READ_BYTES) {
      throw new Error(
        `Blocked by lane isolation: ${path.basename(resolvedPath)} exceeds the ${MAX_FILE_READ_BYTES} byte read cap.`,
      );
    }
    await assertFdConfined(handle.fd, 'read', policy, resolvedPath);
    return await handle.readFile();
  } finally {
    await handle.close();
  }
}

/**
 * Create missing directory levels one segment at a time AFTER verifying every existing ancestor
 * is a real non-symlink directory and every created segment passes `policy.checkWrite`.
 */
async function ensureConfinedParentDirs(policy: LaneToolPolicy, targetFile: string): Promise<void> {
  const targetDir = path.dirname(targetFile);
  const missing: string[] = [];
  let cursor = targetDir;
  while (true) {
    const stats = await lstat(cursor).catch(() => undefined);
    if (stats !== undefined) {
      if (stats.isSymbolicLink() || !stats.isDirectory()) {
        throw new Error(`Blocked by lane isolation: parent ${path.basename(cursor)} is not a real directory.`);
      }
      break;
    }
    const parent = path.dirname(cursor);
    if (parent === cursor) {
      throw new Error('Blocked by lane isolation: parent directory could not be resolved.');
    }
    missing.push(cursor);
    cursor = parent;
  }

  for (const dirToCreate of missing.reverse()) {
    await refuseIfDenied(policy, dirToCreate, 'write');
    await mkdir(dirToCreate, { recursive: false }).catch(async (error: NodeJS.ErrnoException) => {
      if (error.code !== 'EEXIST') throw error;
      const existing = await lstat(dirToCreate);
      if (existing.isSymbolicLink() || !existing.isDirectory()) {
        throw new Error(`Blocked by lane isolation: ${path.basename(dirToCreate)} is not a real directory.`);
      }
    });
  }
}

/**
 * Write a file inside an authorized directory without following symlinks (`O_NOFOLLOW`).
 */
async function writeNoFollowFile(policy: LaneToolPolicy, resolvedPath: string, content: string): Promise<void> {
  await ensureConfinedParentDirs(policy, resolvedPath);
  const flags = fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_NOFOLLOW | (fsConstants.O_NONBLOCK ?? 0);
  const handle = await open(resolvedPath, flags, 0o644);
  try {
    const stats = await handle.stat();
    if (!stats.isFile()) {
      throw new Error(`Blocked by lane isolation: ${path.basename(resolvedPath)} is not a regular file.`);
    }
    await assertFdConfined(handle.fd, 'write', policy, resolvedPath);
    await handle.truncate(0);
    await handle.writeFile(content, 'utf8');
  } finally {
    await handle.close();
  }
}

/** `read` over the policy: file bytes come from an allowed path only. */
function createLaneReadTool(options: LaneToolSetOptions): ToolDefinition {
  return defineTool({
    name: 'read',
    label: 'Read',
    description: 'Read a file from the scanned repository or from this instance’s working directory.',
    promptSnippet: 'read: read a file',
    parameters: Type.Object({
      path: Type.String({ description: 'File to read, relative to the repository root or absolute.' }),
      offset: Type.Optional(Type.Number({ description: 'First line to read (1-based).' })),
      limit: Type.Optional(Type.Number({ description: 'Maximum number of lines to read.' })),
    }),
    async execute(_toolCallId, params) {
      const allowed = await refuseIfDenied(options.policy, params.path, 'read');
      const bytes = await readNoFollowFile(options.policy, allowed);
      const imageMimeType = detectImageMimeType(bytes);
      if (imageMimeType !== undefined) {
        return {
          content: [{ type: 'image' as const, data: bytes.toString('base64'), mimeType: imageMimeType }],
          details: undefined,
        };
      }
      const text = bytes.toString('utf8');
      const lines = text.split('\n');
      const offset = params.offset !== undefined && params.offset > 1 ? params.offset - 1 : 0;
      const limit = params.limit !== undefined && params.limit > 0 ? params.limit : lines.length;
      const slice = lines.slice(offset, offset + limit).map((line) => truncateLine(line, MAX_LINE_LENGTH).text);
      return {
        content: [{ type: 'text' as const, text: truncateHead(slice.join('\n'), {}).content }],
        details: undefined,
      };
    },
  });
}

/** `ls` over the policy: a denied child is not enumerated through its parent. */
function createLaneLsTool(options: LaneToolSetOptions): ToolDefinition {
  return defineTool({
    name: 'ls',
    label: 'List',
    description: 'List the entries of a directory in the scanned repository or this instance’s working directory.',
    promptSnippet: 'ls: list a directory',
    parameters: Type.Object({
      path: Type.Optional(Type.String({ description: 'Directory to list. Defaults to the repository root.' })),
      limit: Type.Optional(Type.Number({ description: 'Maximum number of entries.' })),
    }),
    async execute(_toolCallId, params) {
      const target = params.path ?? options.cwd;
      const allowed = await refuseIfDenied(options.policy, target, 'read');
      const stats = await stat(allowed);
      if (!stats.isDirectory()) {
        return { content: [{ type: 'text' as const, text: path.basename(allowed) }], details: undefined };
      }
      const { readdir } = await import('node:fs/promises');
      const entries = (await readdir(allowed)).sort();
      const visible = options.policy.listableEntries(allowed, entries);
      const limit = params.limit !== undefined && params.limit > 0 ? params.limit : visible.length;
      const shown = visible.slice(0, limit);
      return {
        content: [{ type: 'text' as const, text: shown.join('\n') }],
        details: undefined,
      };
    },
  });
}

/** `find` over the policy: the walk itself is confined, so a match never leaks a denied name. */
function createLaneFindTool(options: LaneToolSetOptions): ToolDefinition {
  return defineTool({
    name: 'find',
    label: 'Find',
    description: 'Find files by glob pattern in the scanned repository or this instance’s working directory.',
    promptSnippet: 'find: find files by name pattern',
    parameters: Type.Object({
      pattern: Type.String({ description: 'Glob pattern, for example "**/*.ts".' }),
      path: Type.Optional(Type.String({ description: 'Directory to search. Defaults to the repository root.' })),
      limit: Type.Optional(Type.Number({ description: 'Maximum number of results.' })),
    }),
    async execute(_toolCallId, params) {
      assertSafeGlobPattern(params.pattern);
      const root = await refuseIfDenied(options.policy, params.path ?? options.cwd, 'read');
      const limit = params.limit !== undefined && params.limit > 0 ? params.limit : 200;
      const matches = await glob.globby(params.pattern, {
        cwd: root,
        absolute: true,
        dot: true,
        onlyFiles: true,
        followSymbolicLinks: false,
        ignore: [...WALK_SKIP].map((name) => `**/${name}/**`),
      });
      const allowedMatches: string[] = [];
      for (const match of matches) {
        if (allowedMatches.length >= limit) break;
        const decision = await options.policy.checkRead(match);
        if (decision.allowed) allowedMatches.push(path.relative(root, match) || path.basename(match));
      }
      return {
        content: [{ type: 'text' as const, text: allowedMatches.join('\n') }],
        details: undefined,
      };
    },
  });
}

/** `glob` over the policy: the generic glob tool walks the whole tree; a lane filters every match. */
function createLaneGlobTool(options: LaneToolSetOptions): ToolDefinition {
  return defineTool({
    name: 'glob',
    label: 'Glob',
    description: 'Find files by glob pattern, most recently modified first.',
    promptSnippet: 'glob: find files by name pattern',
    parameters: Type.Object({
      pattern: Type.String({ description: 'The glob pattern to match files against.' }),
      path: Type.Optional(Type.String({ description: 'Directory to search in. Omit for the repository root.' })),
    }),
    async execute(_toolCallId, params) {
      assertSafeGlobPattern(params.pattern);
      const root = await refuseIfDenied(options.policy, params.path ?? options.cwd, 'read');
      const matches = await glob.globby(params.pattern, {
        cwd: root,
        absolute: true,
        dot: true,
        onlyFiles: true,
        followSymbolicLinks: false,
        ignore: [...WALK_SKIP].map((name) => `**/${name}/**`),
      });
      const allowedMatches: { file: string; mtime: number }[] = [];
      for (const match of matches) {
        if (!(await options.policy.checkRead(match)).allowed) continue;
        const stats = await stat(match).catch(() => undefined);
        allowedMatches.push({ file: match, mtime: stats?.mtimeMs ?? 0 });
      }
      if (allowedMatches.length === 0) {
        return { content: [{ type: 'text' as const, text: 'No files found' }], details: undefined };
      }
      allowedMatches.sort((a, b) => b.mtime - a.mtime);
      return {
        content: [{ type: 'text' as const, text: allowedMatches.map((match) => match.file).join('\n') }],
        details: undefined,
      };
    },
  });
}

/** `write` over the policy: an instance writes inside its own directory, never the shared tree. */
function createLaneWriteTool(options: LaneToolSetOptions): ToolDefinition {
  return defineTool({
    name: 'write',
    label: 'Write',
    description:
      'Write a file inside this instance’s working directory. Shared artifacts are published by the merge step.',
    promptSnippet: 'write: write a file in your working directory',
    parameters: Type.Object({
      path: Type.String({ description: 'File to write.' }),
      content: Type.String({ description: 'Full file contents.' }),
    }),
    async execute(_toolCallId, params) {
      const allowed = await refuseIfDenied(options.policy, params.path, 'write');
      await writeNoFollowFile(options.policy, allowed, params.content);
      return {
        content: [{ type: 'text' as const, text: `Wrote ${path.basename(allowed)}` }],
        details: undefined,
      };
    },
  });
}

/** `edit` over the policy: replacement only inside the instance's directory. */
function createLaneEditTool(options: LaneToolSetOptions): ToolDefinition {
  return defineTool({
    name: 'edit',
    label: 'Edit',
    description: 'Replace an exact string in a file inside this instance’s working directory.',
    promptSnippet: 'edit: replace text in your own working files',
    parameters: Type.Object({
      path: Type.String({ description: 'File to edit.' }),
      old_string: Type.String({ description: 'Exact text to replace; must occur exactly once.' }),
      new_string: Type.String({ description: 'Replacement text.' }),
    }),
    async execute(_toolCallId, params) {
      if (params.old_string.length === 0) {
        throw new Error('edit requires non-empty old_string');
      }
      const allowed = await refuseIfDenied(options.policy, params.path, 'write');
      const current = (await readNoFollowFile(options.policy, allowed)).toString('utf8');
      const occurrences = current.split(params.old_string).length - 1;
      if (occurrences !== 1) {
        throw new Error(`edit requires exactly one occurrence; found ${occurrences}`);
      }
      await writeNoFollowFile(options.policy, allowed, current.replace(params.old_string, () => params.new_string));
      return {
        content: [{ type: 'text' as const, text: `Edited ${path.basename(allowed)}` }],
        details: undefined,
      };
    },
  });
}

/** `grep` over the policy: walks and reads through the policy; never spawns a search process. */
function createLaneGrepTool(options: LaneToolSetOptions): ToolDefinition {
  return defineTool({
    name: 'grep',
    label: 'Grep',
    description: 'Search file contents in the scanned repository or this instance’s working directory.',
    promptSnippet: 'grep: search file contents',
    parameters: Type.Object({
      pattern: Type.String({ description: 'Regular expression, or literal text with literal=true.' }),
      path: Type.Optional(
        Type.String({ description: 'File or directory to search. Defaults to the repository root.' }),
      ),
      glob: Type.Optional(Type.String({ description: 'Only search files matching this glob.' })),
      ignoreCase: Type.Optional(Type.Boolean({ description: 'Case-insensitive matching.' })),
      literal: Type.Optional(Type.Boolean({ description: 'Treat the pattern as literal text.' })),
      limit: Type.Optional(Type.Number({ description: 'Maximum number of matching lines.' })),
    }),
    async execute(_toolCallId, params) {
      if (params.glob !== undefined) assertSafeGlobPattern(params.glob);
      const root = await refuseIfDenied(options.policy, params.path ?? options.cwd, 'read');
      const limit = params.limit !== undefined && params.limit > 0 ? params.limit : MAX_GREP_MATCHES;
      const matcher = buildMatcher(params.pattern, params.ignoreCase === true, params.literal === true);

      const stats = await stat(root);
      const files = stats.isDirectory()
        ? await glob.globby(params.glob ?? '**/*', {
            cwd: root,
            absolute: true,
            dot: true,
            onlyFiles: true,
            followSymbolicLinks: false,
            ignore: [...WALK_SKIP].map((name) => `**/${name}/**`),
            deep: 32,
          })
        : [root];

      const output: string[] = [];
      let scanned = 0;
      for (const file of files.slice(0, MAX_GREP_FILES)) {
        if (output.length >= limit) break;
        const decision = await options.policy.checkRead(file);
        if (!decision.allowed) continue;
        scanned += 1;
        const raw = await readNoFollowFile(options.policy, decision.realPath).catch(() => undefined);
        if (raw === undefined || raw.subarray(0, 8192).includes(0)) continue;
        const text = raw.toString('utf8');
        const lines = text.split('\n');
        for (const [index, line] of lines.entries()) {
          if (output.length >= limit) break;
          if (!matcher(line)) continue;
          const relative = path.relative(options.cwd, decision.realPath) || path.basename(decision.realPath);
          output.push(`${relative}:${index + 1}:${truncateLine(line, MAX_LINE_LENGTH).text}`);
        }
      }

      const body =
        output.length === 0
          ? `No matches in ${scanned} readable file(s).`
          : truncateHead(output.join('\n'), {}).content;
      return { content: [{ type: 'text' as const, text: body }], details: undefined };
    },
  });
}

function buildMatcher(pattern: string, ignoreCase: boolean, literal: boolean): (line: string) => boolean {
  if (literal) {
    const needle = ignoreCase ? pattern.toLowerCase() : pattern;
    return (line) => (ignoreCase ? line.toLowerCase() : line).includes(needle);
  }
  const expression = new RegExp(pattern, ignoreCase ? 'i' : undefined);
  return (line) => expression.test(line);
}

/**
 * The tools that replace pi's built-ins for a lane instance.
 *
 * `bash` is built separately via {@link createLaneBashTool} with the persistent kernel enclosure,
 * because a shell cannot be confined by judging its command text.
 */
export function createLaneToolOverrides(options: LaneToolSetOptions): ToolDefinition[] {
  return [
    createLaneReadTool(options),
    createLaneLsTool(options),
    createLaneFindTool(options),
    createLaneGrepTool(options),
    createLaneGlobTool(options),
    createLaneWriteTool(options),
    createLaneEditTool(options),
  ];
}

/**
 * `bash` with every command executed inside the session-scoped persistent kernel boundary.
 *
 * pi's own bash tool interface is kept (`BashOperations`) so timeouts, abort signals and output
 * truncation work natively while running inside one persistent `bwrap` supervisor per session.
 */
function createLaneBashTool(
  options: LaneToolSetOptions & {
    readonly enclave: PersistentLaneEnclave;
    readonly enclosureEnv?: Readonly<Record<string, string>> | undefined;
    readonly sessionEnv?: Readonly<Record<string, string>> | undefined;
  },
): ToolDefinition {
  // pi types this tool with its own details/render generics; the session only needs the common
  // shape, and the assertion keeps the wrapper's schema exactly pi's (no re-declaration drift).
  return createBashToolDefinition(options.cwd, {
    operations: options.enclave.operations,
    spawnHook: (context: BashSpawnContext) => ({
      ...context,
      ...(options.sessionEnv !== undefined || options.enclosureEnv !== undefined
        ? { env: { ...context.env, ...options.sessionEnv, ...options.enclosureEnv } }
        : {}),
    }),
  }) as unknown as ToolDefinition;
}

/**
 * Everything a lane session needs to be confined.
 *
 * `tools` shadow pi's built-ins by name, and `task` child sessions receive the same list (see
 * `task-tool.ts`), because a child runs in this same process: confinement that stops at the parent
 * would be a suggestion, not a boundary.
 */
export interface LaneSessionBoundary {
  /** Replacement `read`/`ls`/`find`/`grep`/`write`/`edit`/`bash`, judged by path and by mount table. */
  readonly tools: ToolDefinition[];
  /** The enclave options the bash wrapper was built from, so callers can log/verify them. */
  readonly enclosure: Omit<LaneEnclaveOptions, 'command'>;
  /** Pure read-permission check backed by `LaneToolPolicy` (does not open or read the target file). */
  readonly checkReadAllowed?: ((requestedPath: string) => Promise<boolean>) | undefined;
  /** Rebuild this boundary's confined tools with additional per-session env vars merged into `bash`. */
  readonly withSessionEnv?: ((sessionEnv: Readonly<Record<string, string>>) => LaneSessionBoundary) | undefined;
  /** Stop the persistent enclave and remove any ephemeral runtime directory created for it. */
  readonly dispose?: (() => Promise<void>) | undefined;
}

/**
 * Assemble the boundary for one instance.
 *
 * Both layers are built from the same facts about the instance, so they cannot drift: `policy`
 * decides in-process path access, `enclosure` decides what the kernel shows a spawned command.
 */
export function createLaneSessionBoundary(options: {
  readonly cwd: string;
  readonly policy: LaneToolPolicy;
  readonly enclosure: Omit<LaneEnclaveOptions, 'command'>;
  readonly sessionEnv?: Readonly<Record<string, string>> | undefined;
  readonly onDispose?: (() => Promise<void> | void) | undefined;
}): LaneSessionBoundary {
  const toolset: LaneToolSetOptions = { cwd: options.cwd, policy: options.policy };
  const enclosure = options.enclosure;
  const enclave = createPersistentLaneEnclave(enclosure);
  const overrides = createLaneToolOverrides(toolset);
  let disposePromise: Promise<void> | undefined;
  const dispose = (): Promise<void> => {
    disposePromise ??= (async () => {
      try {
        await enclave.dispose();
      } finally {
        await options.onDispose?.();
      }
    })();
    return disposePromise;
  };
  const build = (sessionEnv?: Readonly<Record<string, string>>): LaneSessionBoundary => ({
    enclosure,
    tools: [...overrides, createLaneBashTool({ ...toolset, enclave, enclosureEnv: enclosure.env, sessionEnv })],
    checkReadAllowed: async (requestedPath: string) => (await options.policy.checkRead(requestedPath)).allowed,
    withSessionEnv: (nextEnv) => build({ ...(sessionEnv ?? {}), ...nextEnv }),
    dispose,
  });
  return build(options.sessionEnv);
}
