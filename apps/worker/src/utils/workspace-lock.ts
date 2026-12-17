// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * Cross-worker workspace lock backed by OS kernel `flock(2)`.
 *
 * Serializes workspace ownership takeovers (`addResumeAttempt`), durable ledger mutations
 * (`session.json`), shared artifact commits (`auth-state.json`, Git HEAD + report draft),
 * and end-of-workflow shared cleanups (`auth-state.json`, `lane-private`) across BOTH
 * concurrent tasks in one worker AND separate OS worker processes.
 *
 * Because kernel `flock(LOCK_EX)` is bound to the open file description of a persistent lock
 * file (`.workspace.flock`, never unlinked), crashing or `SIGKILL`-ing a worker causes the OS
 * kernel to release the lock automatically with zero stale-lock delete races.
 *
 * If ONLY the lock-holding helper exits unexpectedly while an operation is inside the critical
 * section, `lockLostPromise` immediately aborts the operation and `verifyActiveWorkspaceLocksHeld`
 * (checked immediately before shared writes, Git commands, cleanups, and before `withWorkspaceLock`
 * returns) fails closed with {@link WorkspaceLockLostError}.
 *
 * Lock-ordering invariant across the codebase: whenever a critical section needs both
 * `withGitRepoLock` and `withWorkspaceLock`, ALWAYS acquire `withGitRepoLock` OUTER and
 * `withWorkspaceLock` INNER.
 */

import { AsyncLocalStorage } from 'node:async_hooks';
import { type ChildProcessWithoutNullStreams, spawn } from 'node:child_process';
import { mkdir } from 'node:fs/promises';
import path from 'node:path';
import { SessionMutex } from './concurrency.js';

const DEFAULT_LOCK_TIMEOUT_MS = 60_000;
const DEFAULT_EXEC_TIMEOUT_MS = 120_000;
const RELEASE_GRACE_MS = 2_000;
const PING_TIMEOUT_MS = 2_000;
const EXEC_KILL_WAIT_MS = 300;
const HELPER_PROBE_TIMEOUT_MS = 5_000;
const LOCK_DRAIN_WAIT_MS = 500;

/** Wire protocol version spoken between Node and the spawned OS `flock(2)` helper process. */
export const WORKSPACE_LOCK_PROTOCOL_VERSION = 1;

const FLOCK_HELPER_SCRIPT = [
  'import base64, ctypes, errno, fcntl, json, os, secrets, selectors, shutil, signal, subprocess, sys, time',
  `PROTOCOL_VERSION = ${WORKSPACE_LOCK_PROTOCOL_VERSION}`,
  'def write_all(out_fd, data):',
  '    view = memoryview(data)',
  '    while view:',
  '        n = os.write(out_fd, view)',
  '        view = view[n:]',
  'def kill_pg(proc):',
  '    try:',
  '        os.killpg(proc.pid, signal.SIGKILL)',
  '    except ProcessLookupError:',
  '        pass',
  '    except OSError:',
  '        proc.kill()',
  'def make_child_preexec(parent_pid):',
  '    def _preexec():',
  '        os.setsid()',
  '        if _LIBC is not None:',
  '            try:',
  '                _LIBC.prctl(1, signal.SIGKILL, 0, 0, 0)',
  '            except Exception:',
  '                pass',
  '            if os.getppid() != parent_pid:',
  '                os._exit(1)',
  '    return _preexec',
  'def _load_linux_libc():',
  '    if not sys.platform.startswith("linux"):',
  '        return None',
  '    try:',
  '        lib = ctypes.CDLL("libc.so.6")',
  '    except OSError:',
  '        try:',
  '            lib = ctypes.CDLL(None)',
  '        except OSError:',
  '            return None',
  '    try:',
  '        lib.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]',
  '    except Exception:',
  '        pass',
  '    return lib',
  '_LIBC = _load_linux_libc()',
  'flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)',
  'fd = os.open(sys.argv[1], flags, 0o600)',
  'fcntl.flock(fd, fcntl.LOCK_EX)',
  'write_all(1, f"LOCKED v{PROTOCOL_VERSION}\\n".encode("utf-8"))',
  'stdin_buf = bytearray()',
  'pending_lines = []',
  'stdin_eof = False',
  'def drain_stdin_lines(search_start=0):',
  '    pos = search_start',
  '    while True:',
  '        nl = stdin_buf.find(b"\\n", pos)',
  '        if nl == -1:',
  '            break',
  '        raw = bytes(stdin_buf[:nl])',
  '        del stdin_buf[:nl + 1]',
  '        pending_lines.append(raw.decode("utf-8").strip())',
  '        pos = 0',
  'def handle_exec_control_lines(proc, sel):',
  '    kept = []',
  '    for sub in pending_lines:',
  '        if sub == "PING":',
  '            write_all(1, b"PONG\\n")',
  '        elif sub == "UNLOCK":',
  '            kill_pg(proc)',
  '            proc.wait()',
  '            sel.close()',
  '            sys.exit(0)',
  '        else:',
  '            kept.append(sub)',
  '    pending_lines[:] = kept',
  'def next_line():',
  '    global stdin_eof',
  '    while not pending_lines and not stdin_eof:',
  '        chunk = os.read(0, 65536)',
  '        if not chunk:',
  '            stdin_eof = True',
  '            if stdin_buf:',
  '                raw = bytes(stdin_buf)',
  '                stdin_buf.clear()',
  '                pending_lines.append(raw.decode("utf-8").strip())',
  '            break',
  '        prev_len = len(stdin_buf)',
  '        stdin_buf.extend(chunk)',
  '        drain_stdin_lines(prev_len)',
  '    return pending_lines.pop(0) if pending_lines else None',
  'while True:',
  '    cmd = next_line()',
  '    if cmd is None:',
  '        break',
  '    if cmd == "PING":',
  '        write_all(1, b"PONG\\n")',
  '    elif cmd == "UNLOCK":',
  '        break',
  '    elif cmd.startswith("WRITE_ATOMIC "):',
  '        spec = json.loads(cmd[13:])',
  '        target = spec["path"]',
  '        data = base64.b64decode(spec["contentB64"])',
  '        mode = int(spec.get("mode", 0o644))',
  '        tmp = f"{target}.{os.getpid()}.{secrets.token_hex(8)}.tmp"',
  '        tmp_fd = None',
  '        tmp_created = False',
  '        try:',
  '            tmp_fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, mode)',
  '            tmp_created = True',
  '            if mode != 0o644:',
  '                os.chmod(tmp, mode)',
  '            write_all(tmp_fd, data)',
  '            os.fsync(tmp_fd)',
  '            os.close(tmp_fd)',
  '            tmp_fd = None',
  '            os.replace(tmp, target)',
  '            tmp_created = False',
  '            write_all(1, b"FS_RESULT {\\"ok\\":true}\\n")',
  '        except OSError as exc:',
  '            if tmp_fd is not None:',
  '                try:',
  '                    os.close(tmp_fd)',
  '                except OSError:',
  '                    pass',
  '            if tmp_created:',
  '                try:',
  '                    os.unlink(tmp)',
  '                except OSError:',
  '                    pass',
  '            code = errno.errorcode.get(exc.errno, "ERR")',
  '            res = json.dumps({"ok": False, "code": code, "message": str(exc)})',
  '            write_all(1, f"FS_RESULT {res}\\n".encode("utf-8"))',
  '    elif cmd.startswith("RM_PATH "):',
  '        spec = json.loads(cmd[8:])',
  '        target = spec["path"]',
  '        recursive = bool(spec.get("recursive", False))',
  '        force = bool(spec.get("force", False))',
  '        try:',
  '            if recursive:',
  '                if os.path.lexists(target):',
  '                    if os.path.isdir(target) and not os.path.islink(target):',
  '                        shutil.rmtree(target)',
  '                    else:',
  '                        os.unlink(target)',
  '                elif not force:',
  '                    raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), target)',
  '            else:',
  '                try:',
  '                    os.unlink(target)',
  '                except FileNotFoundError:',
  '                    if not force:',
  '                        raise',
  '            write_all(1, b"FS_RESULT {\\"ok\\":true}\\n")',
  '        except OSError as exc:',
  '            code = errno.errorcode.get(exc.errno, "ERR")',
  '            res = json.dumps({"ok": False, "code": code, "message": str(exc)})',
  '            write_all(1, f"FS_RESULT {res}\\n".encode("utf-8"))',
  '    elif cmd.startswith("EXEC "):',
  '        spec = json.loads(cmd[5:])',
  '        try:',
  '            proc = subprocess.Popen(',
  '                [spec["cmd"], *spec["args"]],',
  '                cwd=spec["cwd"],',
  '                env=spec.get("env"),',
  '                stdin=subprocess.DEVNULL,',
  '                stdout=subprocess.PIPE,',
  '                stderr=subprocess.PIPE,',
  '                bufsize=0,',
  '                close_fds=True,',
  '                preexec_fn=make_child_preexec(os.getpid()),',
  '            )',
  '        except OSError as exc:',
  '            err_payload = json.dumps({"exitCode": None, "stdoutB64": "", "stderrB64": base64.b64encode(str(exc).encode("utf-8")).decode("ascii")})',
  '            write_all(1, f"EXEC_RESULT {err_payload}\\n".encode("utf-8"))',
  '            continue',
  '        write_all(1, f"EXEC_PID {proc.pid}\\n".encode("utf-8"))',
  '        sel = selectors.DefaultSelector()',
  '        sel.register(proc.stdout, selectors.EVENT_READ, "stdout")',
  '        sel.register(proc.stderr, selectors.EVENT_READ, "stderr")',
  '        sel.register(0, selectors.EVENT_READ, "stdin")',
  '        # Drain any PING/UNLOCK lines already read into `pending_lines` by `next_line()` before',
  '        # blocking on `sel.select()` so buffered pings never starve behind kernel fd emptiness.',
  '        handle_exec_control_lines(proc, sel)',
  '        out_chunks = []',
  '        err_chunks = []',
  '        open_streams = 2',
  '        timeout_ms = spec.get("timeoutMs")',
  '        deadline = (time.monotonic() + timeout_ms / 1000.0) if timeout_ms else None',
  '        timed_out = False',
  '        while True:',
  '            if open_streams == 0 and proc.poll() is not None:',
  '                break',
  '            sel_timeout = 0.05 if (open_streams == 0 or deadline is not None) else None',
  '            for key, _ in sel.select(timeout=sel_timeout):',
  '                tag = key.data',
  '                if tag in ("stdout", "stderr"):',
  '                    chunk = os.read(key.fileobj.fileno(), 65536)',
  '                    if chunk:',
  '                        (out_chunks if tag == "stdout" else err_chunks).append(chunk)',
  '                    else:',
  '                        sel.unregister(key.fileobj)',
  '                        key.fileobj.close()',
  '                        open_streams -= 1',
  '                elif tag == "stdin":',
  '                    chunk = os.read(0, 65536)',
  '                    if not chunk:',
  '                        kill_pg(proc)',
  '                        proc.wait()',
  '                        sel.close()',
  '                        sys.exit(1)',
  '                    prev_len = len(stdin_buf)',
  '                    stdin_buf.extend(chunk)',
  '                    drain_stdin_lines(prev_len)',
  '                    handle_exec_control_lines(proc, sel)',
  '            if deadline is not None and not timed_out and time.monotonic() >= deadline and proc.poll() is None:',
  '                timed_out = True',
  '                kill_pg(proc)',
  '        sel.close()',
  '        exit_code = 124 if timed_out else proc.wait()',
  '        if timed_out:',
  '            err_chunks.append(b"\\nWorkspace lock EXEC timed out\\n")',
  '        res_payload = json.dumps({"exitCode": exit_code, "stdoutB64": base64.b64encode(b"".join(out_chunks)).decode("ascii"), "stderrB64": base64.b64encode(b"".join(err_chunks)).decode("ascii")})',
  '        write_all(1, f"EXEC_RESULT {res_payload}\\n".encode("utf-8"))',
].join('\n');

/** Result of executing an OS command inside the active workspace lock helper. */
export interface WorkspaceLockCommandResult {
  readonly exitCode: number | null;
  readonly stdout: Buffer;
  readonly stderr: string;
}

/** Raised when an active OS `flock(2)` helper process dies or disconnects before lock release. */
export class WorkspaceLockLostError extends Error {
  readonly lockFile: string;

  constructor(lockFile: string, detail: string) {
    super(`Workspace kernel lock lost for ${lockFile}: ${detail}`);
    this.name = 'WorkspaceLockLostError';
    this.lockFile = lockFile;
  }
}

/** Raised when the `python3` OS `flock(2)` helper binary or required stdlib modules are unavailable. */
export class WorkspaceLockHelperUnavailableError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'WorkspaceLockHelperUnavailableError';
  }
}

/** Raised when an operation executes on behalf of a workflow superseded by a newer resume owner. */
export class WorkspaceSupersededError extends Error {
  readonly workflowId?: string;
  readonly activeWorkflowId?: string;
  readonly checkCode = 'workspace-superseded' as const;

  constructor(workflowId?: string, activeWorkflowId?: string, message?: string) {
    super(message ?? 'This workflow is no longer the active owner of the workspace.');
    this.name = 'WorkspaceSupersededError';
    if (workflowId !== undefined) this.workflowId = workflowId;
    if (activeWorkflowId !== undefined) this.activeWorkflowId = activeWorkflowId;
  }
}

/** Minimal session.json ownership slice used to resolve the active workspace owner. */
export interface WorkspaceOwnerSessionShape {
  readonly session?: {
    readonly activeWorkflowId?: string;
    readonly originalWorkflowId?: string;
    readonly resumeAttempts?: ReadonlyArray<{ readonly workflowId?: string }>;
  };
}

/** Canonical single source of truth resolving the workspace's active workflow ID from session data. */
export function resolveActiveWorkspaceWorkflowId(
  session: WorkspaceOwnerSessionShape | null | undefined,
): string | undefined {
  if (!session?.session) return undefined;
  return (
    session.session.resumeAttempts?.at(-1)?.workflowId ??
    session.session.activeWorkflowId ??
    session.session.originalWorkflowId
  );
}

/** Return true if this async execution context currently holds at least one active workspace lock. */
export function hasActiveWorkspaceLocks(): boolean {
  return (activeLocks.getStore()?.size ?? 0) > 0;
}

interface WorkspaceLockLease {
  readonly lockFile: string;
  readonly helperPid: number | undefined;
  readonly lockLostPromise: Promise<never>;
  readonly abortSignal: AbortSignal;
  verifyAlive(): Promise<void>;
  execCommand(
    cwd: string,
    cmd: string,
    args: readonly string[],
    timeoutMs?: number,
  ): Promise<WorkspaceLockCommandResult>;
  writeAtomic(filePath: string, content: string | Uint8Array, options?: { readonly mode?: number }): Promise<void>;
  removePath(targetPath: string, options?: { readonly recursive?: boolean; readonly force?: boolean }): Promise<void>;
  release(): Promise<void>;
}

const inProcessMutex = new SessionMutex();
const activeLocks = new AsyncLocalStorage<ReadonlyMap<string, WorkspaceLockLease>>();

/**
 * Probe at worker startup that `python3` and all stdlib modules required by the OS `flock(2)`
 * helper can be spawned cleanly, failing closed with a configuration error rather than failing
 * every lock acquisition later with transient `ENOENT` retries.
 */
export async function assertWorkspaceLockHelperAvailable(pythonBin: string = 'python3'): Promise<void> {
  await new Promise<void>((resolve, reject) => {
    let child: ReturnType<typeof spawn>;
    try {
      child = spawn(
        pythonBin,
        [
          '-c',
          'import base64, ctypes, errno, fcntl, json, os, secrets, selectors, shutil, signal, subprocess, sys, time',
        ],
        { stdio: ['ignore', 'ignore', 'pipe'] },
      );
    } catch (error) {
      const code = (error as NodeJS.ErrnoException | null)?.code ?? (error instanceof Error ? error.name : 'ERR');
      const message = error instanceof Error ? error.message : String(error);
      reject(
        new WorkspaceLockHelperUnavailableError(
          `Workspace flock helper (${pythonBin}) is unavailable (${code}): ${message}. Ensure python3 is installed and on PATH.`,
        ),
      );
      return;
    }
    let settled = false;
    let stderrBuf = '';

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      try {
        child.kill('SIGKILL');
      } catch {
        // Ignore cleanup failures.
      }
      reject(
        new WorkspaceLockHelperUnavailableError(
          `Workspace flock helper check timed out after ${HELPER_PROBE_TIMEOUT_MS}ms while verifying ${pythonBin}.`,
        ),
      );
    }, HELPER_PROBE_TIMEOUT_MS);
    timer.unref();

    child.stderr?.on('data', (chunk: Buffer) => {
      if (stderrBuf.length < 2048) {
        stderrBuf += chunk.toString('utf8');
      }
    });

    child.once('error', (error) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(
        new WorkspaceLockHelperUnavailableError(
          `Workspace flock helper (${pythonBin}) is unavailable (${(error as NodeJS.ErrnoException | null)?.code ?? error.name}): ${error.message}. Ensure python3 is installed and on PATH.`,
        ),
      );
    });

    child.once('close', (code, signal) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (code === 0) {
        resolve();
        return;
      }
      const detail = stderrBuf.trim() || `exit code=${code ?? 'null'}, signal=${signal ?? 'null'}`;
      reject(new WorkspaceLockHelperUnavailableError(`Workspace flock helper (${pythonBin}) probe failed: ${detail}`));
    });
  });
}

/** Canonical cross-worker kernel lockfile path for one workspace's `.shannon` audit directory. */
export function workspaceLockPath(internalPath: string): string {
  return path.join(path.resolve(internalPath), '.workspace.flock');
}

/** Return the OS PIDs of active lock-helper child processes for the current async execution chain. */
export function getActiveWorkspaceLockHelperPids(): readonly number[] {
  const held = activeLocks.getStore();
  if (!held) return [];
  const pids: number[] = [];
  for (const lease of held.values()) {
    if (lease.helperPid !== undefined) {
      pids.push(lease.helperPid);
    }
  }
  return pids;
}

/** Return an AbortSignal for the innermost active workspace lock, aborted when that lock is lost. */
export function getActiveWorkspaceLockSignal(): AbortSignal | undefined {
  return getInnermostActiveLease()?.abortSignal;
}

/**
 * Verify that every workspace lock currently held by this async execution chain is still actively
 * held by a live kernel `flock(2)` helper. No-op when no workspace lock is held.
 */
export async function verifyActiveWorkspaceLocksHeld(): Promise<void> {
  const held = activeLocks.getStore();
  if (!held || held.size === 0) return;
  for (const lease of held.values()) {
    await lease.verifyAlive();
  }
}

/**
 * Execute an external command inside the active OS `flock(2)` helper so the spawned child inherits
 * the locked open file description and is immediately killed (`SIGKILL`) if lock ownership is lost.
 * Returns `null` when invoked outside `withWorkspaceLock`.
 */
export async function runCommandUnderActiveWorkspaceLock(
  cwd: string,
  cmd: string,
  args: readonly string[],
): Promise<WorkspaceLockCommandResult | null> {
  const targetLease = getInnermostActiveLease();
  if (targetLease === undefined) return null;

  await verifyActiveWorkspaceLocksHeld();
  return await targetLease.execCommand(cwd, cmd, args);
}

/**
 * Write and atomically replace `filePath` directly inside the OS `flock(2)` helper process.
 * Returns `false` when invoked outside `withWorkspaceLock`.
 */
export async function writeAtomicUnderActiveWorkspaceLock(
  filePath: string,
  content: string | Uint8Array,
  options?: { readonly mode?: number },
): Promise<boolean> {
  const targetLease = getInnermostActiveLease();
  if (targetLease === undefined) return false;

  await verifyActiveWorkspaceLocksHeld();
  await targetLease.writeAtomic(filePath, content, options);
  return true;
}

/**
 * Remove a file or directory directly inside the OS `flock(2)` helper process.
 * Returns `false` when invoked outside `withWorkspaceLock`.
 */
export async function removePathUnderActiveWorkspaceLock(
  targetPath: string,
  options?: { readonly recursive?: boolean; readonly force?: boolean },
): Promise<boolean> {
  const targetLease = getInnermostActiveLease();
  if (targetLease === undefined) return false;

  await verifyActiveWorkspaceLocksHeld();
  await targetLease.removePath(targetPath, options);
  return true;
}

function getInnermostActiveLease(): WorkspaceLockLease | undefined {
  const held = activeLocks.getStore();
  if (!held || held.size === 0) return undefined;
  let targetLease: WorkspaceLockLease | undefined;
  for (const lease of held.values()) {
    targetLease = lease;
  }
  return targetLease;
}

function killProcessGroup(pgid: number): void {
  if (!Number.isInteger(pgid) || pgid <= 0) return;
  try {
    process.kill(-pgid, 'SIGKILL');
  } catch (error) {
    if ((error as NodeJS.ErrnoException | null)?.code === 'ESRCH') return;
    try {
      process.kill(pgid, 'SIGKILL');
    } catch {
      // Child already exited.
    }
  }
}

async function waitForProcessGroupsGone(pgids: Iterable<number>, timeoutMs: number): Promise<void> {
  const remaining = new Set<number>();
  for (const pgid of pgids) {
    if (Number.isInteger(pgid) && pgid > 0) remaining.add(pgid);
  }
  if (remaining.size === 0) return;

  const deadline = Date.now() + timeoutMs;
  while (remaining.size > 0 && Date.now() < deadline) {
    for (const pgid of Array.from(remaining)) {
      try {
        process.kill(-pgid, 0);
      } catch (error) {
        if ((error as NodeJS.ErrnoException | null)?.code === 'ESRCH') {
          remaining.delete(pgid);
        }
      }
    }
    if (remaining.size > 0) {
      await new Promise((resolve) => setTimeout(resolve, 10));
    }
  }
}

async function acquireOsFlock(lockFile: string, timeoutMs: number): Promise<WorkspaceLockLease> {
  await mkdir(path.dirname(lockFile), { recursive: true });

  return await new Promise<WorkspaceLockLease>((resolveAcquire, rejectAcquire) => {
    let child: ChildProcessWithoutNullStreams;
    try {
      child = spawn('python3', ['-u', '-c', FLOCK_HELPER_SCRIPT, lockFile], {
        stdio: ['pipe', 'pipe', 'pipe'],
      });
    } catch (error) {
      const code = (error as NodeJS.ErrnoException | null)?.code;
      const message = error instanceof Error ? error.message : String(error);
      if (code === 'ENOENT' || code === 'EACCES' || code === 'EPERM') {
        rejectAcquire(
          new WorkspaceLockHelperUnavailableError(
            `Workspace flock helper (python3) is unavailable for ${lockFile} (${code}): ${message}`,
          ),
        );
      } else {
        rejectAcquire(new Error(`Failed to spawn workspace flock helper for ${lockFile}: ${message}`));
      }
      return;
    }

    let settled = false;
    let exited = false;
    let releasedByOwner = false;
    let lostError: WorkspaceLockLostError | null = null;
    let stdoutChunks: Buffer[] = [];
    let stderrBuf = '';
    let exitFallbackTimer: NodeJS.Timeout | undefined;
    const pongWaiters: Array<{ resolve: () => void; reject: (err: Error) => void }> = [];
    const execWaiters: Array<{
      pgid?: number;
      resolve: (res: WorkspaceLockCommandResult) => void;
      reject: (err: Error) => void;
    }> = [];
    const fsWaiters: Array<{ resolve: () => void; reject: (err: Error) => void }> = [];
    const activeExecPgids = new Set<number>();
    let releasePgidsToKill: Set<number> | undefined;
    let fsQueueTail: Promise<void> = Promise.resolve();
    let inFlightFsOps = 0;
    const lockAbortController = new AbortController();

    let rejectLost!: (err: WorkspaceLockLostError) => void;
    const lockLostPromise = new Promise<never>((_resolve, reject) => {
      rejectLost = reject;
    });
    // Prevent spurious UnhandledPromiseRejection if `operation()` fails before racing against loss.
    lockLostPromise.catch(() => undefined);

    const markLost = (detail: string): void => {
      if (releasedByOwner || lostError !== null) return;
      lostError = new WorkspaceLockLostError(lockFile, detail);
      lockAbortController.abort(lostError);
      if (exitFallbackTimer !== undefined) {
        clearTimeout(exitFallbackTimer);
        exitFallbackTimer = undefined;
      }
      // Kill the helper itself immediately so an in-flight FS/EXEC op cannot finish after lock loss.
      try {
        child.kill('SIGKILL');
      } catch {
        // Best-effort cleanup if helper already exited.
      }
      for (const pgid of activeExecPgids) {
        killProcessGroup(pgid);
      }
      while (pongWaiters.length > 0) {
        pongWaiters.shift()?.reject(lostError);
      }
      while (execWaiters.length > 0) {
        const waiter = execWaiters.shift();
        if (waiter?.pgid !== undefined) killProcessGroup(waiter.pgid);
        waiter?.reject(lostError);
      }
      while (fsWaiters.length > 0) {
        fsWaiters.shift()?.reject(lostError);
      }
      rejectLost(lostError);
    };

    const failEarly = (reason: Error | string): void => {
      if (settled) return;
      settled = true;
      clearTimeout(acquireTimer);
      if (exitFallbackTimer !== undefined) {
        clearTimeout(exitFallbackTimer);
        exitFallbackTimer = undefined;
      }
      try {
        child.kill('SIGKILL');
      } catch {
        // Best-effort cleanup if child never spawned.
      }
      rejectAcquire(typeof reason === 'string' ? new Error(reason) : reason);
    };

    const exitPromise = new Promise<void>((resolveExit) => {
      child.once('close', (code, signal) => {
        exited = true;
        if (acquireTimer !== undefined) clearTimeout(acquireTimer);
        if (exitFallbackTimer !== undefined) {
          clearTimeout(exitFallbackTimer);
          exitFallbackTimer = undefined;
        }
        if (!settled) {
          const detail = stderrBuf.trim() || `exit code=${code ?? 'null'}, signal=${signal ?? 'null'}`;
          failEarly(`Workspace flock helper exited before acquiring lock ${lockFile}: ${detail}`);
        } else if (!releasedByOwner) {
          markLost(
            `helper process exited unexpectedly (code=${code ?? 'null'}, signal=${signal ?? 'null'}${stderrBuf.trim() ? `, stderr=${stderrBuf.trim()}` : ''})`,
          );
        }
        resolveExit();
      });
    });

    const acquireTimer: NodeJS.Timeout | undefined = setTimeout(() => {
      if (settled) return;
      settled = true;
      child.kill('SIGKILL');
      rejectAcquire(new Error(`Timed out after ${timeoutMs}ms waiting for kernel workspace lock ${lockFile}`));
    }, timeoutMs);
    acquireTimer.unref();

    const FS_DRAIN_TIMEOUT_MS = 30_000;
    let verifyQueue: Promise<void> = Promise.resolve();
    const verifyAlive = (): Promise<void> => {
      const next = verifyQueue.then(async () => {
        // If a synchronous helper filesystem op is already queued/active, its `FS_RESULT`
        // proves helper liveness; wait up to FS_DRAIN_TIMEOUT_MS for that queue to drain before
        // starting a 2s PING timer.
        if (inFlightFsOps > 0) {
          let drainTimer: NodeJS.Timeout | undefined;
          const timedOut = await Promise.race([
            fsQueueTail.then(
              () => false,
              () => false,
            ),
            lockLostPromise.then(
              () => false,
              () => false,
            ),
            new Promise<boolean>((resolveTimeout) => {
              drainTimer = setTimeout(() => resolveTimeout(true), FS_DRAIN_TIMEOUT_MS);
              drainTimer.unref();
            }),
          ]).finally(() => {
            if (drainTimer !== undefined) clearTimeout(drainTimer);
          });
          if (timedOut) {
            markLost(`helper failed to finish in-flight filesystem op within ${FS_DRAIN_TIMEOUT_MS}ms`);
            throw lostError ?? new WorkspaceLockLostError(lockFile, 'FS drain timeout');
          }
        }
        await new Promise<void>((resolvePing, rejectPing) => {
          if (lostError !== null) {
            rejectPing(lostError);
            return;
          }
          if (exited || !child.stdin.writable || child.stdin.destroyed) {
            markLost('helper process pipe closed');
            rejectPing(lostError ?? new WorkspaceLockLostError(lockFile, 'helper process pipe closed'));
            return;
          }
          let finished = false;
          const pingTimer = setTimeout(() => {
            if (finished) return;
            finished = true;
            markLost(`helper failed to respond to PING within ${PING_TIMEOUT_MS}ms`);
            rejectPing(lostError ?? new WorkspaceLockLostError(lockFile, 'PING timeout'));
          }, PING_TIMEOUT_MS);
          pingTimer.unref();

          const waiter = {
            resolve: () => {
              if (finished) return;
              finished = true;
              clearTimeout(pingTimer);
              resolvePing();
            },
            reject: (err: Error) => {
              if (finished) return;
              finished = true;
              clearTimeout(pingTimer);
              rejectPing(err);
            },
          };
          pongWaiters.push(waiter);
          child.stdin.write('PING\n', (writeErr) => {
            if (writeErr) {
              markLost(`helper stdin write failed: ${writeErr.message}`);
            }
          });
        });
      });
      verifyQueue = next.catch(() => undefined);
      return next;
    };

    let opQueue: Promise<unknown> = Promise.resolve();
    const enqueueHelperOp = <T>(fn: () => Promise<T>, isFsOp = false): Promise<T> => {
      // Increment synchronously before scheduling `.then` so a concurrent `verifyAlive()` sees
      // the queued FS operation immediately instead of entering a 2s PING race.
      if (isFsOp) inFlightFsOps += 1;
      const next = opQueue.then(async () => {
        try {
          return await fn();
        } finally {
          if (isFsOp) inFlightFsOps -= 1;
        }
      });
      opQueue = next.catch(() => undefined);
      if (isFsOp) fsQueueTail = opQueue as Promise<void>;
      return next;
    };

    const execCommand = (
      cwd: string,
      cmd: string,
      args: readonly string[],
      timeoutMs: number = DEFAULT_EXEC_TIMEOUT_MS,
    ): Promise<WorkspaceLockCommandResult> =>
      enqueueHelperOp(
        () =>
          new Promise<WorkspaceLockCommandResult>((resolveExec, rejectExec) => {
            if (lostError !== null) {
              rejectExec(lostError);
              return;
            }
            if (exited || !child.stdin.writable || child.stdin.destroyed) {
              markLost('helper process pipe closed before exec');
              rejectExec(lostError ?? new WorkspaceLockLostError(lockFile, 'helper process pipe closed'));
              return;
            }
            const env: Record<string, string> = {};
            for (const [k, v] of Object.entries(process.env)) {
              if (v !== undefined) env[k] = v;
            }
            const waiter: {
              pgid?: number;
              resolve: (res: WorkspaceLockCommandResult) => void;
              reject: (err: Error) => void;
            } = {
              resolve: resolveExec,
              reject: rejectExec,
            };
            execWaiters.push(waiter);
            const payload = JSON.stringify({ cmd, args: [...args], cwd, env, timeoutMs });
            child.stdin.write(`EXEC ${payload}\n`, (writeErr) => {
              if (writeErr) {
                markLost(`helper stdin exec write failed: ${writeErr.message}`);
              }
            });
          }),
      );

    const writeAtomic = (
      filePath: string,
      content: string | Uint8Array,
      writeOptions?: { readonly mode?: number },
    ): Promise<void> =>
      enqueueHelperOp(
        () =>
          new Promise<void>((resolveWrite, rejectWrite) => {
            if (lostError !== null) {
              rejectWrite(lostError);
              return;
            }
            if (exited || !child.stdin.writable || child.stdin.destroyed) {
              markLost('helper process pipe closed before writeAtomic');
              rejectWrite(lostError ?? new WorkspaceLockLostError(lockFile, 'helper process pipe closed'));
              return;
            }
            fsWaiters.push({ resolve: resolveWrite, reject: rejectWrite });
            const contentBuf =
              typeof content === 'string'
                ? Buffer.from(content, 'utf8')
                : Buffer.isBuffer(content)
                  ? content
                  : Buffer.from(content.buffer, content.byteOffset, content.byteLength);
            const payload = JSON.stringify({
              path: filePath,
              contentB64: contentBuf.toString('base64'),
              ...(writeOptions?.mode !== undefined && { mode: writeOptions.mode }),
            });
            child.stdin.write(`WRITE_ATOMIC ${payload}\n`, (writeErr) => {
              if (writeErr) {
                markLost(`helper stdin writeAtomic write failed: ${writeErr.message}`);
              }
            });
          }),
        true,
      );

    const removePath = (
      targetPath: string,
      options?: { readonly recursive?: boolean; readonly force?: boolean },
    ): Promise<void> =>
      enqueueHelperOp(
        () =>
          new Promise<void>((resolveRm, rejectRm) => {
            if (lostError !== null) {
              rejectRm(lostError);
              return;
            }
            if (exited || !child.stdin.writable || child.stdin.destroyed) {
              markLost('helper process pipe closed before removePath');
              rejectRm(lostError ?? new WorkspaceLockLostError(lockFile, 'helper process pipe closed'));
              return;
            }
            fsWaiters.push({ resolve: resolveRm, reject: rejectRm });
            const payload = JSON.stringify({
              path: targetPath,
              recursive: options?.recursive === true,
              force: options?.force === true,
            });
            child.stdin.write(`RM_PATH ${payload}\n`, (writeErr) => {
              if (writeErr) {
                markLost(`helper stdin removePath write failed: ${writeErr.message}`);
              }
            });
          }),
        true,
      );

    const release = async (): Promise<void> => {
      releasedByOwner = true;
      const pgidsToKill = new Set<number>(activeExecPgids);
      releasePgidsToKill = pgidsToKill;
      for (const waiter of execWaiters) {
        if (waiter.pgid !== undefined) pgidsToKill.add(waiter.pgid);
      }
      for (const pgid of pgidsToKill) {
        killProcessGroup(pgid);
      }
      while (execWaiters.length > 0) {
        execWaiters
          .shift()
          ?.reject(lostError ?? new WorkspaceLockLostError(lockFile, 'workspace lock released while command active'));
      }
      while (fsWaiters.length > 0) {
        fsWaiters
          .shift()
          ?.reject(lostError ?? new WorkspaceLockLostError(lockFile, 'workspace lock released while I/O active'));
      }
      while (pongWaiters.length > 0) {
        pongWaiters.shift()?.reject(lostError ?? new WorkspaceLockLostError(lockFile, 'workspace lock released'));
      }
      if (!exited) {
        const killTimer = setTimeout(() => {
          if (!exited) {
            try {
              child.kill('SIGKILL');
            } catch {
              // Process already exited.
            }
          }
        }, RELEASE_GRACE_MS);
        killTimer.unref();
        try {
          if (child.stdin.writable && !child.stdin.destroyed) {
            child.stdin.end('UNLOCK\n');
          } else {
            try {
              child.kill('SIGKILL');
            } catch {
              // Process already exited.
            }
          }
          await exitPromise;
        } finally {
          clearTimeout(killTimer);
        }
      }
      await waitForProcessGroupsGone(pgidsToKill, EXEC_KILL_WAIT_MS);
    };

    const handleStdoutLine = (line: string): void => {
      if (!settled && line.startsWith('LOCKED')) {
        if (line === `LOCKED v${WORKSPACE_LOCK_PROTOCOL_VERSION}`) {
          settled = true;
          clearTimeout(acquireTimer);
          resolveAcquire({
            lockFile,
            helperPid: child.pid,
            lockLostPromise,
            abortSignal: lockAbortController.signal,
            verifyAlive,
            execCommand,
            writeAtomic,
            removePath,
            release,
          });
        } else {
          failEarly(
            `Workspace flock helper protocol mismatch for ${lockFile}: expected LOCKED v${WORKSPACE_LOCK_PROTOCOL_VERSION}, got ${line}`,
          );
        }
      } else if (line === 'PONG') {
        pongWaiters.shift()?.resolve();
      } else if (line.startsWith('EXEC_PID ')) {
        const pgid = Number.parseInt(line.slice(9), 10);
        if (Number.isInteger(pgid) && pgid > 0) {
          if (lostError !== null || releasedByOwner) {
            releasePgidsToKill?.add(pgid);
            killProcessGroup(pgid);
          } else {
            activeExecPgids.add(pgid);
            const waiter = execWaiters[0];
            if (waiter !== undefined) waiter.pgid = pgid;
          }
        }
      } else if (line.startsWith('EXEC_RESULT ')) {
        const waiter = execWaiters.shift();
        if (waiter?.pgid !== undefined) {
          activeExecPgids.delete(waiter.pgid);
        }
        if (waiter !== undefined) {
          try {
            const parsed = JSON.parse(line.slice(12)) as {
              exitCode: number | null;
              stdoutB64: string;
              stderrB64: string;
            };
            waiter.resolve({
              exitCode: parsed.exitCode,
              stdout: Buffer.from(parsed.stdoutB64, 'base64'),
              stderr: Buffer.from(parsed.stderrB64, 'base64').toString('utf8'),
            });
          } catch (parseErr) {
            waiter.reject(parseErr instanceof Error ? parseErr : new Error(String(parseErr)));
          }
        }
      } else if (line.startsWith('FS_RESULT ')) {
        const waiter = fsWaiters.shift();
        if (waiter !== undefined) {
          try {
            const parsed = JSON.parse(line.slice(10)) as {
              ok: boolean;
              code?: string;
              message?: string;
            };
            if (parsed.ok) {
              waiter.resolve();
            } else {
              const err = new Error(parsed.message ?? 'Helper filesystem operation failed') as NodeJS.ErrnoException;
              if (parsed.code !== undefined) err.code = parsed.code;
              waiter.reject(err);
            }
          } catch (parseErr) {
            waiter.reject(parseErr instanceof Error ? parseErr : new Error(String(parseErr)));
          }
        }
      }
    };

    child.stdout.on('data', (chunk: Buffer) => {
      let offset = 0;
      while (offset < chunk.length) {
        const nlIdx = chunk.indexOf(0x0a, offset);
        if (nlIdx === -1) {
          stdoutChunks.push(offset === 0 ? chunk : chunk.subarray(offset));
          break;
        }
        const segment = chunk.subarray(offset, nlIdx);
        const line = (stdoutChunks.length > 0 ? Buffer.concat([...stdoutChunks, segment]) : segment)
          .toString('utf8')
          .trim();
        stdoutChunks = [];
        handleStdoutLine(line);
        offset = nlIdx + 1;
      }
    });

    child.stderr.on('data', (chunk: Buffer) => {
      if (stderrBuf.length < 4096) {
        stderrBuf += chunk.toString('utf8');
      }
    });

    child.stdin.on('error', (error) => {
      if (settled && !releasedByOwner) {
        markLost(`helper stdin error: ${error.message}`);
      }
    });

    child.once('error', (error) => {
      if (!settled) {
        const code = (error as NodeJS.ErrnoException | null)?.code;
        if (code === 'ENOENT' || code === 'EACCES' || code === 'EPERM') {
          failEarly(
            new WorkspaceLockHelperUnavailableError(
              `Workspace flock helper (python3) is unavailable for ${lockFile} (${code}): ${error.message}`,
            ),
          );
        } else {
          failEarly(`Failed to spawn workspace flock helper for ${lockFile}: ${error.message}`);
        }
      } else if (!releasedByOwner) {
        markLost(`helper error: ${error.message}`);
      }
    });

    child.once('exit', (code, signal) => {
      exited = true;
      // Wait briefly for `'close'` so `stderrBuf` finishes draining before reporting failure;
      // fall back after 50ms in case an inherited fd keeps stdio open.
      if (exitFallbackTimer === undefined && (!settled || !releasedByOwner)) {
        exitFallbackTimer = setTimeout(() => {
          exitFallbackTimer = undefined;
          if (!settled) {
            const detail = stderrBuf.trim() || `exit code=${code ?? 'null'}, signal=${signal ?? 'null'}`;
            failEarly(`Workspace flock helper exited before acquiring lock ${lockFile}: ${detail}`);
          } else if (!releasedByOwner) {
            markLost(
              `helper exited unexpectedly (code=${code ?? 'null'}, signal=${signal ?? 'null'}${stderrBuf.trim() ? `, stderr=${stderrBuf.trim()}` : ''})`,
            );
          }
        }, 50);
        exitFallbackTimer.unref();
      }
    });
  });
}

/**
 * Execute `operation` while holding both the in-process FIFO mutex and the OS kernel `flock(2)`
 * on `lockFile`. Reentrant within the same async execution context. Fails closed with
 * {@link WorkspaceLockLostError} if the lock-holding helper exits unexpectedly before completion.
 */
export async function withWorkspaceLock<T>(
  lockFile: string,
  operation: () => Promise<T>,
  options?: { readonly timeoutMs?: number },
): Promise<T> {
  const resolved = path.resolve(lockFile);
  const held = activeLocks.getStore();
  const existingLease = held?.get(resolved);
  if (existingLease !== undefined) {
    await existingLease.verifyAlive();
    const innerOp = operation();
    // Prevent spurious UnhandledPromiseRejection if `lockLostPromise` wins the race first.
    innerOp.catch(() => undefined);
    const innerResult = await Promise.race([innerOp, existingLease.lockLostPromise]);
    await existingLease.verifyAlive();
    return innerResult;
  }

  const timeoutMs = options?.timeoutMs ?? DEFAULT_LOCK_TIMEOUT_MS;
  const deadline = Date.now() + timeoutMs;
  const unlockInProcess = await inProcessMutex.lock(resolved, timeoutMs);
  let lease: WorkspaceLockLease | undefined;
  let opPromise: Promise<T> | undefined;

  try {
    const remainingMs = deadline - Date.now();
    if (remainingMs <= 0) {
      throw new Error(`Timed out after ${timeoutMs}ms waiting for workspace lock ${resolved}`);
    }
    lease = await acquireOsFlock(resolved, remainingMs);
    const nextHeld = new Map(held ?? []);
    nextHeld.set(resolved, lease);
    opPromise = activeLocks.run(nextHeld, operation);
    // Prevent spurious UnhandledPromiseRejection if `lockLostPromise` wins the race first.
    opPromise.catch(() => undefined);
    const result = await Promise.race([opPromise, lease.lockLostPromise]);
    await lease.verifyAlive();
    return result;
  } finally {
    if (lease !== undefined) {
      await lease.release().catch(() => undefined);
    }
    if (opPromise !== undefined) {
      let drainTimer: NodeJS.Timeout | undefined;
      await Promise.race([
        opPromise.then(
          () => undefined,
          () => undefined,
        ),
        new Promise<void>((res) => {
          drainTimer = setTimeout(res, LOCK_DRAIN_WAIT_MS);
          drainTimer.unref();
        }),
      ]);
      if (drainTimer !== undefined) clearTimeout(drainTimer);
    }
    unlockInProcess();
  }
}
