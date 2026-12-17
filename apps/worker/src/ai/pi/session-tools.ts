// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * Per-session custom tools registered for every agent: `todo_write` and `glob`.
 *
 * These replace harness built-ins that pi does not ship. `todo_write` is a
 * full-state-replace planning scratchpad; `glob` is fast-glob file matching
 * (pi has no `Glob` built-in).
 */

import { defineTool, type ToolDefinition } from '@earendil-works/pi-coding-agent';
import { Type } from 'typebox';
import { fs, glob, path } from 'zx';
import { isPathDeniedByPermissionConfig } from './permission-system.js';

export interface TodoItem {
  content: string;
  status: 'pending' | 'in_progress' | 'completed';
  activeForm: string;
}

export function createTodoWriteTool(): ToolDefinition {
  let current: TodoItem[] = [];

  return defineTool({
    name: 'todo_write',
    label: 'Todo Write',
    description:
      'Use this tool to create and manage a structured task list for your current session. ' +
      'Pass the complete todo list on every call; it replaces the stored list entirely. Each ' +
      'todo has a status of pending, in_progress, or completed.',
    promptSnippet: 'todo_write: create and manage a structured task list',
    parameters: Type.Object({
      todos: Type.Array(
        Type.Object({
          content: Type.String({ description: 'Imperative task description, e.g. "Map SSRF sinks".' }),
          status: Type.Union([Type.Literal('pending'), Type.Literal('in_progress'), Type.Literal('completed')]),
          activeForm: Type.String({ description: 'Present-continuous form, e.g. "Mapping SSRF sinks".' }),
        }),
      ),
    }),
    async execute(_toolCallId, params) {
      current = params.todos as TodoItem[];
      const completed = current.filter((todo) => todo.status === 'completed').length;
      return {
        content: [
          {
            type: 'text' as const,
            text: `Todos updated (${current.length} items, ${completed} completed).`,
          },
        ],
        details: undefined,
      };
    },
  });
}

function assertSafeGlobPattern(pattern: string): void {
  const trimmed = pattern.trim();
  if (path.isAbsolute(trimmed) || trimmed.startsWith('/') || /(?:^|[\\/])\.\.(?:[\\/]|$)/.test(trimmed)) {
    throw new Error(`Glob pattern cannot traverse parent directories or use absolute paths: "${pattern}"`);
  }
}

export function createGlobTool(
  cwd: string,
  options?: { readonly isPathDenied?: (candidatePath: string) => boolean },
): ToolDefinition {
  const isDenied = options?.isPathDenied ?? ((candidate: string) => isPathDeniedByPermissionConfig(candidate));
  return defineTool({
    name: 'glob',
    label: 'Glob',
    description:
      'Fast file pattern matching. Supports glob patterns like "**/*.ts" or "src/**/*.{js,ts}". ' +
      'Returns matching file paths sorted by modification time, most recent first.',
    promptSnippet: 'glob: find files by name pattern',
    parameters: Type.Object({
      pattern: Type.String({ description: 'The glob pattern to match files against.' }),
      path: Type.Optional(Type.String({ description: 'Directory to search in. Omit for the repository root.' })),
    }),
    async execute(_toolCallId, params) {
      assertSafeGlobPattern(params.pattern);
      const realRoot = await fs.realpath(cwd);
      const searchRoot = params.path ? path.resolve(realRoot, params.path) : realRoot;
      const rootRel = path.relative(realRoot, searchRoot);
      if (rootRel.startsWith('..') || path.isAbsolute(rootRel)) {
        throw new Error(`Glob path escapes repository root: "${params.path}"`);
      }
      const realSearchRoot = await fs.realpath(searchRoot).catch(() => undefined);
      if (
        realSearchRoot === undefined ||
        (realSearchRoot !== realRoot && !realSearchRoot.startsWith(`${realRoot}${path.sep}`))
      ) {
        throw new Error(`Glob path escapes repository root via symlink: "${params.path}"`);
      }
      if (rootRel !== '' && isDenied(rootRel)) {
        throw new Error(`Glob path is denied by code_path avoid rules: "${params.path}"`);
      }
      const matches = await glob.globby(params.pattern, {
        cwd: realSearchRoot,
        absolute: true,
        dot: true,
        onlyFiles: true,
        followSymbolicLinks: false,
      });

      const confinedMatches: string[] = [];
      for (const file of matches) {
        const realFile = await fs.realpath(file).catch(() => undefined);
        if (!realFile || !realFile.startsWith(`${realRoot}${path.sep}`)) continue;
        const relPosix = path.relative(realRoot, realFile).split(path.sep).join('/');
        if (relPosix === '.git' || relPosix.startsWith('.git/') || relPosix === '.shannon' || relPosix.startsWith('.shannon/')) {
          continue;
        }
        if (isDenied(relPosix) || isDenied(realFile)) continue;
        confinedMatches.push(realFile);
      }

      if (confinedMatches.length === 0) {
        return { content: [{ type: 'text' as const, text: 'No files found' }], details: undefined };
      }

      const withMtime = await Promise.all(
        confinedMatches.map(async (file) => {
          try {
            return { file, mtime: (await fs.stat(file)).mtimeMs };
          } catch {
            return { file, mtime: 0 };
          }
        }),
      );
      withMtime.sort((a, b) => b.mtime - a.mtime);

      return {
        content: [{ type: 'text' as const, text: withMtime.map((match) => match.file).join('\n') }],
        details: undefined,
      };
    },
  });
}
