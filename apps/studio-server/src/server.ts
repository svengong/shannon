// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import { readFile, stat } from 'node:fs/promises';
import http, { type IncomingMessage, type ServerResponse } from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type {
  ConcurrencyOverrideInput,
  L0Subtask,
  LlmBackendMode,
  MockFixtureSource,
  PipelineLayer,
  StageExecutionScope,
  StudioFlowKind,
  StudioRunMode,
  TargetedDispatchRequest,
} from '@shannon/contracts';
import { LAYER_ORDER, LAYER_SPECS } from '@shannon/contracts';
import {
  deleteBranch,
  forkBranch,
  listBranches,
  listFixtureSources,
  listStageArtifacts,
  listStudioWorkspaces,
  promoteDeliverablesToBranch,
  readBranchArtifact,
  readBranchRiskQueue,
} from '@shannon/worker/services/branch-manager';
import { capturePromptRunSnapshot, resolvePromptOverridesDir } from '@shannon/worker/services/prompt-overrides';
import {
  exportPromptOverrideToBuiltIn,
  getPromptDetail,
  listPrompts,
  previewPrompt,
  resetPromptOverride,
  savePromptOverride,
} from '@shannon/worker/services/prompt-registry';
import {
  getConcurrencyBoundsSpec,
  StudioDispatcher,
  StudioValidationError,
  type StudioRunExecutor,
} from './dispatcher.js';
import { StudioRunStore } from './run-store.js';
import { listConfiguredLlmModels } from './runner.js';

const MAX_JSON_BODY_BYTES = 2 * 1024 * 1024;
const LOOPBACK_ORIGIN_RE = /^https?:\/\/(localhost|127\.0\.0\.1|\[::1\])(?::\d+)?$/i;

const MIME_TYPES: Readonly<Record<string, string>> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.txt': 'text/plain; charset=utf-8',
  '.woff2': 'font/woff2',
};

export interface StudioServerOptions {
  readonly workspacesDir: string;
  readonly overridesDir?: string;
  readonly studioStateDir?: string;
  readonly promptDir?: string;
  readonly staticDir?: string;
  readonly dispatcher?: StudioDispatcher;
  readonly runExecutor?: StudioRunExecutor;
}

class PayloadTooLargeError extends Error {}

function sendJson(res: ServerResponse, status: number, payload: unknown): void {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

function sendError(res: ServerResponse, status: number, error: string): void {
  sendJson(res, status, { ok: false, error });
}

function applyLoopbackCors(req: IncomingMessage, res: ServerResponse): boolean {
  const origin = req.headers.origin;
  if (typeof origin === 'string' && origin.length > 0) {
    if (!LOOPBACK_ORIGIN_RE.test(origin)) {
      return false;
    }
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Vary', 'Origin');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
  }
  return true;
}

async function readJsonBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (total > MAX_JSON_BODY_BYTES) {
      throw new PayloadTooLargeError(`Request body exceeded ${MAX_JSON_BODY_BYTES} bytes`);
    }
    chunks.push(buf);
  }
  const raw = Buffer.concat(chunks).toString('utf8').trim();
  if (raw.length === 0) return {};
  const parsed = JSON.parse(raw) as unknown;
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new StudioValidationError('JSON request body must be an object', 400);
  }
  return parsed as Record<string, unknown>;
}

function resolveWorkspaceDirOrThrow(workspacesDir: string, rawWorkspace: string): string {
  const workspace = decodeURIComponent(rawWorkspace);
  if (!/^[a-zA-Z0-9._-]+$/.test(workspace) || workspace.includes('..')) {
    throw new StudioValidationError(`Invalid workspace name: ${workspace}`, 400);
  }
  const root = path.resolve(workspacesDir);
  const candidate = path.resolve(root, workspace);
  if (!candidate.startsWith(root + path.sep)) {
    throw new StudioValidationError(`Invalid workspace path: ${workspace}`, 400);
  }
  if (!fs.existsSync(candidate)) {
    throw new StudioValidationError(`Workspace not found: ${workspace}`, 404);
  }
  return candidate;
}

function resolveStatusForError(error: unknown): { status: number; message: string } {
  if (error instanceof PayloadTooLargeError) {
    return { status: 413, message: error.message };
  }
  if (error instanceof StudioValidationError) {
    return { status: error.statusCode, message: error.message };
  }
  if (error instanceof SyntaxError) {
    return { status: 400, message: `Invalid JSON: ${error.message}` };
  }
  if (error instanceof RangeError) {
    return { status: 400, message: error.message };
  }
  if (error instanceof Error) {
    const code = (error as NodeJS.ErrnoException).code;
    const msg = error.message;
    if (code === 'ENOENT' || /not found|Unknown prompt id/i.test(msg)) {
      return { status: 404, message: msg };
    }
    if (/already exists|active run/i.test(msg)) {
      return { status: 409, message: msg };
    }
    if (/Invalid |Refusing|traversal|outside|protected|exceeds|must be|does not support|requires/i.test(msg)) {
      return { status: 400, message: msg };
    }
    return { status: 500, message: msg };
  }
  return { status: 500, message: String(error) };
}

async function serveStaticFile(
  staticDir: string,
  pathname: string,
  res: ServerResponse,
): Promise<boolean> {
  const root = path.resolve(staticDir);
  if (!fs.existsSync(root)) return false;

  const rel = decodeURIComponent(pathname).replace(/^\/+/, '');
  const candidate = path.resolve(root, rel === '' ? 'index.html' : rel);
  const inside = candidate === root || candidate.startsWith(root + path.sep);
  if (!inside) {
    sendError(res, 400, 'Invalid static path');
    return true;
  }

  let fileToServe = candidate;
  try {
    const st = await stat(fileToServe);
    if (st.isDirectory()) {
      fileToServe = path.join(fileToServe, 'index.html');
    }
  } catch {
    fileToServe = path.join(root, 'index.html');
  }

  if (!fs.existsSync(fileToServe)) {
    return false;
  }

  const ext = path.extname(fileToServe).toLowerCase();
  const contentType = MIME_TYPES[ext] ?? 'application/octet-stream';
  const bytes = await readFile(fileToServe);
  res.writeHead(200, {
    'Content-Type': contentType,
    'Cache-Control': ext === '.html' ? 'no-store' : 'public, max-age=3600',
  });
  res.end(bytes);
  return true;
}

export function handleSseRunEvents(
  dispatcher: StudioDispatcher,
  runId: string,
  req: IncomingMessage,
  res: ServerResponse,
): void {
  const run = dispatcher.getRun(runId);
  if (!run) {
    sendError(res, 404, `Run not found: ${runId}`);
    return;
  }

  res.writeHead(200, {
    'Content-Type': 'text/event-stream; charset=utf-8',
    'Cache-Control': 'no-cache, no-transform',
    Connection: 'keep-alive',
  });

  const isTerminal = (status: string): boolean =>
    status === 'completed' || status === 'partial' || status === 'failed' || status === 'cancelled';

  let closed = false;
  let replaying = true;
  const cursor = Number(req.headers['last-event-id']);
  let lastSeq = Number.isSafeInteger(cursor) && cursor > 0 ? cursor : 0;
  const buffered: ReturnType<StudioDispatcher['getRunEvents']>[number][] = [];
  let settledRecord: ReturnType<StudioDispatcher['getRun']> | undefined;
  let pingTimer: NodeJS.Timeout | undefined;
  let unsubscribe: (() => void) | undefined;

  const cleanup = (): void => {
    if (closed) return;
    closed = true;
    if (pingTimer) clearInterval(pingTimer);
    if (unsubscribe) unsubscribe();
    if (!res.writableEnded) res.end();
  };

  const finishStream = (record: NonNullable<ReturnType<StudioDispatcher['getRun']>>): void => {
    if (closed) return;
    if (!res.writableEnded) {
      res.write(`event: run-end\ndata: ${JSON.stringify(record)}\n\n`);
    }
    cleanup();
  };

  // Subscribe BEFORE replaying stored events so any live events or terminal settlement
  // happening concurrently with replay are buffered and never lost.
  unsubscribe = dispatcher.subscribe(
    runId,
    (ev) => {
      if (closed) return;
      if (replaying) {
        buffered.push(ev);
        return;
      }
      if (ev.seq <= lastSeq) return;
      lastSeq = ev.seq;
      if (!res.writableEnded) {
        res.write(`id: ${ev.seq}\nevent: run-event\ndata: ${JSON.stringify(ev)}\n\n`);
      }
    },
    (terminal) => {
      if (closed) return;
      if (replaying) {
        settledRecord = terminal;
        return;
      }
      finishStream(terminal);
    },
  );

  for (const ev of dispatcher.getRunEvents(runId)) {
    if (closed) return;
    if (ev.seq <= lastSeq) continue;
    res.write(`id: ${ev.seq}\nevent: run-event\ndata: ${JSON.stringify(ev)}\n\n`);
    lastSeq = ev.seq;
  }

  for (const ev of buffered) {
    if (closed) return;
    if (ev.seq <= lastSeq) continue;
    res.write(`id: ${ev.seq}\nevent: run-event\ndata: ${JSON.stringify(ev)}\n\n`);
    lastSeq = ev.seq;
  }
  buffered.length = 0;
  replaying = false;

  const current = settledRecord ?? dispatcher.getRun(runId);
  if (current && isTerminal(current.status)) {
    finishStream(current);
    return;
  }

  if (!closed) {
    pingTimer = setInterval(() => {
      // A lost notification must not turn a terminal run into an infinite heartbeat.
      const latest = dispatcher.getRun(runId);
      if (latest && isTerminal(latest.status)) {
        finishStream(latest);
        return;
      }
      if (!res.writableEnded) {
        res.write(': ping\n\n');
      }
    }, 15_000);
  }

  req.on('close', cleanup);
  res.on('close', cleanup);
}

export function createStudioServer(options: StudioServerOptions): http.Server {
  const workspacesDir = path.resolve(options.workspacesDir);
  const studioStateDir = options.studioStateDir
    ? path.resolve(options.studioStateDir)
    : path.resolve(workspacesDir, '..', '.shannon-studio');
  const overridesDir =
    resolvePromptOverridesDir(options.overridesDir) ??
    path.join(studioStateDir, 'prompt-overrides');
  const promptDir = options.promptDir ? path.resolve(options.promptDir) : undefined;
  const staticDir = options.staticDir ? path.resolve(options.staticDir) : undefined;
  const runStore = options.dispatcher?.runStore ?? new StudioRunStore(studioStateDir);
  const dispatcher =
    options.dispatcher ??
    new StudioDispatcher({
      workspacesDir,
      overridesDir,
      studioStateDir,
      runStore,
      ...(options.runExecutor !== undefined && { runExecutor: options.runExecutor }),
    });

  const promptOpts = {
    overrideDir: overridesDir,
    ...(promptDir !== undefined && { promptDir }),
  };

  const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');
  let engineGitBranch = 'local';
  try {
    engineGitBranch =
      execFileSync('git', ['rev-parse', '--abbrev-ref', 'HEAD'], {
        cwd: repoRoot,
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'ignore'],
      }).trim() || 'local';
  } catch {
    engineGitBranch = 'local';
  }

  return http.createServer((req, res) => {
    void (async () => {
      if (!applyLoopbackCors(req, res)) {
        sendError(res, 403, 'Forbidden non-loopback Origin');
        return;
      }
      if (req.method === 'OPTIONS') {
        res.writeHead(204);
        res.end();
        return;
      }

      const method = req.method ?? 'GET';
      const parsedUrl = new URL(req.url ?? '/', 'http://127.0.0.1');
      const pathname = parsedUrl.pathname;

      try {
        // 1. Metadata & Health
        if (method === 'GET' && pathname === '/api/health') {
          sendJson(res, 200, {
            ok: true,
            service: '@shannon/studio-server',
            workspaces_dir: workspacesDir,
            overrides_dir: overridesDir,
            studio_state_dir: studioStateDir,
            engine_git_branch: engineGitBranch,
          });
          return;
        }
        if (method === 'GET' && pathname === '/api/layers') {
          sendJson(res, 200, { order: LAYER_ORDER, specs: LAYER_SPECS });
          return;
        }
        if (method === 'GET' && pathname === '/api/concurrency/bounds') {
          sendJson(res, 200, getConcurrencyBoundsSpec());
          return;
        }
        if (method === 'GET' && pathname === '/api/fixtures') {
          const fixtures = await listFixtureSources(workspacesDir);
          sendJson(res, 200, { fixtures });
          return;
        }
        if (method === 'GET' && pathname === '/api/models') {
          sendJson(res, 200, listConfiguredLlmModels(repoRoot));
          return;
        }

        // 2. Runs, Cancel, Delete, Promote, Run Artifacts & SSE Events
        if (method === 'GET' && pathname === '/api/runs') {
          sendJson(res, 200, { runs: dispatcher.listRuns() });
          return;
        }

        const runCancelMatch = pathname.match(/^\/api\/runs\/([^/]+)\/cancel$/);
        if (method === 'POST' && runCancelMatch?.[1]) {
          const runId = decodeURIComponent(runCancelMatch[1]);
          const run = await dispatcher.cancelRun(runId);
          sendJson(res, 200, { run });
          return;
        }

        const runPromoteMatch = pathname.match(/^\/api\/runs\/([^/]+)\/promote$/);
        if (method === 'POST' && runPromoteMatch?.[1]) {
          const runId = decodeURIComponent(runPromoteMatch[1]);
          const run = dispatcher.getRun(runId);
          if (!run) {
            sendError(res, 404, `Run not found: ${runId}`);
            return;
          }
          const body = await readJsonBody(req);
          const branchId = typeof body['branch_id'] === 'string' ? body['branch_id'].trim() : '';
          if (!branchId) {
            sendError(res, 400, 'Missing required field: branch_id');
            return;
          }
          const wsDir = resolveWorkspaceDirOrThrow(workspacesDir, run.workspace);
          if (run.status !== 'completed') {
            sendError(res, 409, 'Only a completed run can be promoted.');
            return;
          }
          const sourceDeliverablesDir = run.deliverables_dir ?? runStore.runDeliverablesDir(runId);
          const branch = await promoteDeliverablesToBranch(wsDir, {
            branchId,
            sourceDeliverablesDir,
            fromStage: run.stop_after_stage,
            ...(run.source_branch_id !== undefined && { parentBranchId: run.source_branch_id }),
            ...(typeof body['notes'] === 'string' && { notes: body['notes'] }),
          });
          sendJson(res, 201, { branch });
          return;
        }

        const runArtifactsMatch = pathname.match(/^\/api\/runs\/([^/]+)\/(artifacts|artifact|risks)$/);
        if (method === 'GET' && runArtifactsMatch?.[1] && runArtifactsMatch[2]) {
          const runId = decodeURIComponent(runArtifactsMatch[1]);
          const run = dispatcher.getRun(runId);
          if (!run) {
            sendError(res, 404, `Run not found: ${runId}`);
            return;
          }
          const wsDir = resolveWorkspaceDirOrThrow(workspacesDir, run.workspace);
          const kind = runArtifactsMatch[2];
          if (kind === 'artifacts') {
            const stages = await runStore.listRunArtifacts(runId, wsDir);
            sendJson(res, 200, { run_id: runId, workspace: run.workspace, stages });
            return;
          }
          if (kind === 'artifact') {
            const relPath = parsedUrl.searchParams.get('path') ?? '';
            if (!relPath) {
              sendError(res, 400, 'Missing required query parameter: path');
              return;
            }
            const file = await runStore.readRunArtifact(runId, relPath, wsDir);
            sendJson(res, 200, file);
            return;
          }
          const queueData = await runStore.readRunRiskQueue(runId, wsDir);
          sendJson(res, 200, queueData);
          return;
        }

        const runEventsMatch = pathname.match(/^\/api\/runs\/([^/]+)\/events$/);
        if (method === 'GET' && runEventsMatch?.[1]) {
          handleSseRunEvents(dispatcher, decodeURIComponent(runEventsMatch[1]), req, res);
          return;
        }

        const runDetailMatch = pathname.match(/^\/api\/runs\/([^/]+)$/);
        if (runDetailMatch?.[1]) {
          const runId = decodeURIComponent(runDetailMatch[1]);
          if (method === 'GET') {
            const run = dispatcher.getRun(runId);
            if (!run) {
              sendError(res, 404, `Run not found: ${runId}`);
              return;
            }
            let wsDir: string | undefined;
            try {
              wsDir = resolveWorkspaceDirOrThrow(workspacesDir, run.workspace);
            } catch {
              wsDir = undefined;
            }
            sendJson(res, 200, {
              run,
              events: dispatcher.getRunEvents(runId),
              prompt_snapshot: runStore.getPromptSnapshot(runId, wsDir) ?? null,
            });
            return;
          }
          if (method === 'DELETE') {
            const deleted = await runStore.deleteRun(runId);
            if (!deleted) {
              sendError(res, 404, `Run not found: ${runId}`);
              return;
            }
            sendJson(res, 200, { deleted: true, run_id: runId });
            return;
          }
        }

        // 3. Global Prompt Workbench
        if (method === 'GET' && pathname === '/api/prompts') {
          const prompts = await listPrompts(promptOpts);
          sendJson(res, 200, { prompts, overrides_dir: overridesDir });
          return;
        }
        if (method === 'GET' && pathname === '/api/prompts/snapshot') {
          const snapshot = await capturePromptRunSnapshot(overridesDir);
          sendJson(res, 200, { snapshot });
          return;
        }
        if (pathname.startsWith('/api/prompts/')) {
          const tail = pathname.slice('/api/prompts/'.length);
          const actionSuffixes = ['/override', '/reset', '/preview', '/export-to-repo'] as const;
          let matchedAction: (typeof actionSuffixes)[number] | undefined;
          let rawPromptId = tail;
          for (const suffix of actionSuffixes) {
            if (tail.endsWith(suffix)) {
              matchedAction = suffix;
              rawPromptId = tail.slice(0, tail.length - suffix.length);
              break;
            }
          }
          const promptId = decodeURIComponent(rawPromptId);

          if (!matchedAction && method === 'GET' && promptId.length > 0) {
            const detail = await getPromptDetail(promptId, promptOpts);
            sendJson(res, 200, { detail });
            return;
          }
          if (matchedAction === '/override' && method === 'PUT') {
            const body = await readJsonBody(req);
            const detail = await savePromptOverride(
              promptId,
              {
                ...(typeof body['system_prompt'] === 'string' && { system_prompt: body['system_prompt'] }),
                ...(typeof body['user_template'] === 'string' && { user_template: body['user_template'] }),
              },
              promptOpts,
            );
            sendJson(res, 200, { detail });
            return;
          }
          if (
            (matchedAction === '/override' && method === 'DELETE') ||
            (matchedAction === '/reset' && method === 'POST')
          ) {
            const detail = await resetPromptOverride(promptId, promptOpts);
            sendJson(res, 200, { detail });
            return;
          }
          if (matchedAction === '/preview' && method === 'POST') {
            const body = await readJsonBody(req);
            const sampleVars =
              body['sample_vars'] && typeof body['sample_vars'] === 'object' && !Array.isArray(body['sample_vars'])
                ? (body['sample_vars'] as Readonly<Record<string, string>>)
                : undefined;
            const preview = await previewPrompt(promptId, {
              ...promptOpts,
              ...(typeof body['draft_system_prompt'] === 'string' && {
                draft_system_prompt: body['draft_system_prompt'],
              }),
              ...(typeof body['draft_user_template'] === 'string' && {
                draft_user_template: body['draft_user_template'],
              }),
              ...(sampleVars !== undefined && { sample_vars: sampleVars }),
            });
            sendJson(res, 200, { preview });
            return;
          }
          if (matchedAction === '/export-to-repo' && method === 'POST') {
            const result = await exportPromptOverrideToBuiltIn(promptId, promptOpts);
            sendJson(res, 200, result);
            return;
          }
        }

        // 4. Workspaces, Settings, Branches, Stage Artifacts, Risk Queues & Dispatch
        if (method === 'GET' && pathname === '/api/workspaces') {
          const workspaces = await listStudioWorkspaces(workspacesDir);
          sendJson(res, 200, { workspaces });
          return;
        }

        const wsSettingsMatch = pathname.match(/^\/api\/workspaces\/([^/]+)\/settings$/);
        if (wsSettingsMatch?.[1]) {
          const wsDir = resolveWorkspaceDirOrThrow(workspacesDir, wsSettingsMatch[1]);
          const workspace = decodeURIComponent(wsSettingsMatch[1]);
          if (method === 'GET') {
            const settings = runStore.getWorkspaceSettings(workspace, wsDir);
            sendJson(res, 200, { settings });
            return;
          }
          if (method === 'PUT') {
            const body = await readJsonBody(req);
            const settings = await runStore.saveWorkspaceSettings(workspace, {
              ...(typeof body['web_url'] === 'string' && { web_url: body['web_url'] }),
              ...(typeof body['repo_path'] === 'string' && { repo_path: body['repo_path'] }),
              ...(typeof body['config_path'] === 'string' && { config_path: body['config_path'] }),
            });
            sendJson(res, 200, { settings });
            return;
          }
        }

        const wsBranchDeleteMatch = pathname.match(/^\/api\/workspaces\/([^/]+)\/branches\/([^/]+)$/);
        if (method === 'DELETE' && wsBranchDeleteMatch?.[1] && wsBranchDeleteMatch[2]) {
          const wsDir = resolveWorkspaceDirOrThrow(workspacesDir, wsBranchDeleteMatch[1]);
          const branchId = decodeURIComponent(wsBranchDeleteMatch[2]);
          const deleted = await dispatcher.withBranchWriter(wsDir, branchId, 'delete', () => deleteBranch(wsDir, branchId));
          if (!deleted) {
            sendError(res, 404, `Branch not found: ${branchId}`);
            return;
          }
          sendJson(res, 200, { deleted: true, branch_id: branchId });
          return;
        }

        const wsBranchArtifactMatch = pathname.match(
          /^\/api\/workspaces\/([^/]+)\/branches\/([^/]+)\/(artifacts|artifact|risks)$/,
        );
        if (method === 'GET' && wsBranchArtifactMatch?.[1] && wsBranchArtifactMatch[2] && wsBranchArtifactMatch[3]) {
          const wsDir = resolveWorkspaceDirOrThrow(workspacesDir, wsBranchArtifactMatch[1]);
          const workspace = decodeURIComponent(wsBranchArtifactMatch[1]);
          const branchId = decodeURIComponent(wsBranchArtifactMatch[2]);
          const kind = wsBranchArtifactMatch[3];
          if (kind === 'artifacts') {
            const stages = await listStageArtifacts(wsDir, branchId);
            sendJson(res, 200, { workspace, branch_id: branchId, stages });
            return;
          }
          if (kind === 'artifact') {
            const relPath = parsedUrl.searchParams.get('path') ?? '';
            if (!relPath) {
              sendError(res, 400, 'Missing required query parameter: path');
              return;
            }
            const file = await readBranchArtifact(wsDir, branchId, relPath);
            sendJson(res, 200, file);
            return;
          }
          const queueData = await readBranchRiskQueue(wsDir, branchId);
          sendJson(res, 200, queueData);
          return;
        }

        const wsBranchesMatch = pathname.match(/^\/api\/workspaces\/([^/]+)\/branches$/);
        if (wsBranchesMatch?.[1]) {
          const wsDir = resolveWorkspaceDirOrThrow(workspacesDir, wsBranchesMatch[1]);
          const workspace = decodeURIComponent(wsBranchesMatch[1]);
          if (method === 'GET') {
            const branches = await listBranches(wsDir);
            sendJson(res, 200, { workspace, branches });
            return;
          }
          if (method === 'POST') {
            const body = await readJsonBody(req);
            const branchId = typeof body['branch_id'] === 'string' ? body['branch_id'].trim() : '';
            if (!branchId) {
              sendError(res, 400, 'Missing required field: branch_id');
              return;
            }
            const branch = await forkBranch(wsDir, {
              branchId,
              ...(typeof body['from_stage'] === 'string' && {
                fromStage: body['from_stage'] as PipelineLayer,
              }),
              ...(typeof body['from_commit'] === 'string' && { fromCommit: body['from_commit'] }),
              ...(typeof body['parent_branch_id'] === 'string' && {
                parentBranchId: body['parent_branch_id'],
              }),
              ...(typeof body['notes'] === 'string' && { notes: body['notes'] }),
            });
            sendJson(res, 201, { branch });
            return;
          }
        }

        const wsQueryMatch = pathname.match(/^\/api\/workspaces\/([^/]+)\/(artifacts|artifact|risks)$/);
        if (method === 'GET' && wsQueryMatch?.[1] && wsQueryMatch[2]) {
          const wsDir = resolveWorkspaceDirOrThrow(workspacesDir, wsQueryMatch[1]);
          const workspace = decodeURIComponent(wsQueryMatch[1]);
          const branchId = parsedUrl.searchParams.get('branch') ?? 'main';
          const kind = wsQueryMatch[2];
          if (kind === 'artifacts') {
            const stages = await listStageArtifacts(wsDir, branchId);
            sendJson(res, 200, { workspace, branch_id: branchId, stages });
            return;
          }
          if (kind === 'artifact') {
            const relPath = parsedUrl.searchParams.get('path') ?? '';
            if (!relPath) {
              sendError(res, 400, 'Missing required query parameter: path');
              return;
            }
            const file = await readBranchArtifact(wsDir, branchId, relPath);
            sendJson(res, 200, file);
            return;
          }
          const queueData = await readBranchRiskQueue(wsDir, branchId);
          sendJson(res, 200, queueData);
          return;
        }

        const wsDispatchMatch = pathname.match(/^\/api\/workspaces\/([^/]+)\/dispatch$/);
        if (method === 'POST' && wsDispatchMatch?.[1]) {
          const workspace = decodeURIComponent(wsDispatchMatch[1]);
          resolveWorkspaceDirOrThrow(workspacesDir, wsDispatchMatch[1]);
          const body = await readJsonBody(req);
          const flowKind =
            typeof body['flow_kind'] === 'string'
              ? (body['flow_kind'].trim() as StudioFlowKind)
              : undefined;
          const runMode =
            typeof body['run_mode'] === 'string' ? (body['run_mode'].trim() as StudioRunMode) : undefined;
          const branchId = typeof body['branch_id'] === 'string' ? body['branch_id'].trim() : undefined;
          const entryStage =
            typeof body['entry_stage'] === 'string' ? body['entry_stage'].trim() : 'L3';
          const stageScope =
            typeof body['stage_scope'] === 'string'
              ? (body['stage_scope'].trim() as StageExecutionScope)
              : undefined;
          const stopAfterStage =
            typeof body['stop_after_stage'] === 'string' ? body['stop_after_stage'].trim() : undefined;
          const mode = typeof body['mode'] === 'string' ? body['mode'].trim() : 'active-exploit';
          const llmBackend =
            typeof body['llm_backend'] === 'string'
              ? (body['llm_backend'].trim() as LlmBackendMode)
              : undefined;
          const llmModel =
            typeof body['llm_model'] === 'string' && body['llm_model'].trim()
              ? body['llm_model'].trim()
              : undefined;
          const targetIds = Array.isArray(body['target_ids'])
            ? body['target_ids'].filter((v): v is string => typeof v === 'string')
            : undefined;
          const targetClasses = Array.isArray(body['target_classes'])
            ? body['target_classes'].filter((v): v is string => typeof v === 'string')
            : undefined;
          const l0Subtasks = Array.isArray(body['l0_subtasks'])
            ? body['l0_subtasks'].filter((v): v is L0Subtask => v === 'pre-recon' || v === 'recon')
            : undefined;
          const concurrency =
            body['concurrency'] && typeof body['concurrency'] === 'object' && !Array.isArray(body['concurrency'])
              ? (body['concurrency'] as ConcurrencyOverrideInput)
              : undefined;
          const rawMockFix = body['mock_fixture'];
          const mockFixture =
            rawMockFix && typeof rawMockFix === 'object' && !Array.isArray(rawMockFix)
              ? ({
                  workspace: String((rawMockFix as Record<string, unknown>)['workspace'] ?? ''),
                  branch_id: String((rawMockFix as Record<string, unknown>)['branch_id'] ?? 'main'),
                  ...(typeof (rawMockFix as Record<string, unknown>)['run_id'] === 'string' && {
                    run_id: (rawMockFix as Record<string, unknown>)['run_id'] as string,
                  }),
                } satisfies MockFixtureSource)
              : undefined;

          const reqPayload: TargetedDispatchRequest = {
            workspace,
            entry_stage: entryStage as PipelineLayer,
            mode: mode as TargetedDispatchRequest['mode'],
            ...(flowKind !== undefined && { flow_kind: flowKind }),
            ...(runMode !== undefined && { run_mode: runMode }),
            ...(branchId !== undefined && { branch_id: branchId }),
            ...(typeof body['source_branch_id'] === 'string' && {
              source_branch_id: body['source_branch_id'].trim(),
            }),
            ...(typeof body['source_run_id'] === 'string' && {
              source_run_id: body['source_run_id'].trim(),
            }),
            ...(stageScope !== undefined && { stage_scope: stageScope }),
            ...(stopAfterStage !== undefined && { stop_after_stage: stopAfterStage as PipelineLayer }),
            ...(targetIds !== undefined && { target_ids: targetIds }),
            ...(targetClasses !== undefined && { target_classes: targetClasses }),
            ...(l0Subtasks !== undefined && { l0_subtasks: l0Subtasks }),
            ...(typeof body['include_capella'] === 'boolean' && { include_capella: body['include_capella'] }),
            ...(typeof body['use_capella_sarif'] === 'boolean' && {
              use_capella_sarif: body['use_capella_sarif'],
            }),
            ...(typeof body['trigger_l4_after'] === 'boolean' && {
              trigger_l4_after: body['trigger_l4_after'],
            }),
            ...(llmBackend !== undefined && { llm_backend: llmBackend }),
            ...(llmModel !== undefined && { llm_model: llmModel }),
            ...(mockFixture !== undefined && { mock_fixture: mockFixture }),
            ...(concurrency !== undefined && { concurrency }),
            ...(typeof body['web_url'] === 'string' && { web_url: body['web_url'] }),
            ...(typeof body['repo_path'] === 'string' && { repo_path: body['repo_path'] }),
            ...(typeof body['config_path'] === 'string' && { config_path: body['config_path'] }),
            ...(typeof body['mock_llm_base_url'] === 'string' && {
              mock_llm_base_url: body['mock_llm_base_url'],
            }),
          };

          const run = await dispatcher.dispatch(reqPayload);
          sendJson(res, 202, { run });
          return;
        }

        if (pathname.startsWith('/api/')) {
          sendError(res, 404, `API endpoint not found: ${method} ${pathname}`);
          return;
        }

        // 5. Static Studio UI assets (SPA fallback)
        if (method === 'GET' && staticDir) {
          const served = await serveStaticFile(staticDir, pathname, res);
          if (served) return;
        }

        sendError(res, 404, `Not found: ${pathname}`);
      } catch (error) {
        const { status, message } = resolveStatusForError(error);
        if (!res.headersSent) {
          sendError(res, status, message);
        } else if (!res.writableEnded) {
          res.end();
        }
      }
    })();
  });
}
