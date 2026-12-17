// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * The capability boundary for a lane instance's child processes.
 *
 * Every other lane defence so far has been a filter over something the worker was told: the textual
 * `tool_call` guard reads tool names and arguments, the placement tier decides which directory a
 * file is written to. Neither is a permission. A session runs as the same OS user in the same
 * container, so whatever it can name it can open — an absolute path, a shell pipeline, a
 * `git show` of a committed blob. Filters decide what a cooperative session sees; only the kernel
 * decides what it may touch.
 *
 * This module builds that kernel boundary with bubblewrap, which the worker's container already
 * supports (it runs `--security-opt seccomp=unconfined`, so unprivileged user namespaces work):
 *
 * - the whole filesystem is bound **read-only**, so no session can write outside its own directory;
 * - the scanned repository's `.shannon/deliverables` — where the class publishes, and where the
 *   deliverables Git repository lives — is masked with an empty tmpfs, so the canonical queue,
 *   sibling instances' artifacts, and every committed object are simply absent. `git show` has
 *   nothing to show;
 * - the instance's own private directory is bound at its real path, so the queue slice and the
 *   collector it is meant to write stay reachable and writable;
 * - the shared inputs it legitimately reads (pre-recon, recon, the class analysis) are bound
 *   read-only over their published paths;
 * - the network is left alone: exploitation needs `curl` and a browser, so this is a filesystem
 *   boundary, not a network one;
 * - `--new-session` drops the controlling terminal (TIOCSTI), `--die-with-parent` binds lifetime to
 *   the worker.
 *
 * Two capabilities decide how much of the process boundary a host can give, and they are asked for
 * as two, because they fail independently in containers:
 *
 * - `pidNamespace` (`--unshare-pid`) hides every other process from the instance: a sibling's shell
 *   cannot be signalled, inspected through `/proc`, or waited on. This is the difference between
 *   "cannot read a sibling's file" and "cannot touch a sibling at all";
 * - `privateProc` (`--proc /proc`) mounts a fresh procfs inside that namespace, so `/proc` lists
 *   only what the namespace contains. Mounting a procfs from a nested user namespace is refused by
 *   the kernel even where namespaces themselves are allowed, so this is the first thing to go.
 *
 * A namespace without a fresh procfs still removes the ability to address other processes; a
 * procfs without the namespace would list the host's processes, so `privateProc` is never used
 * alone. The probe reports which pair the host supports and the caller records it, so a narrower
 * boundary can never be mistaken for the full one.
 *
 * Fail-closed: callers ask {@link laneEnclaveRequirement} before starting any instance. When
 * sharding is requested and the probe fails, the answer is a non-retryable refusal — never a
 * silent fall back to unconfined sessions, because that would make the security property depend on
 * the host.
 *
 * Deliberately free of value imports so `node --test` type stripping can load it.
 */

import { type ChildProcess, execFile, spawn } from 'node:child_process';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

/** Timeout for the capability probe; a hung sandbox is treated as unavailable. */
const PROBE_TIMEOUT_MS = 10_000;

/**
 * What a host's kernel lets the boundary do beyond the filesystem tier.
 *
 * The filesystem tier is not an option: read-only `/` plus the masked tiers are what make one
 * instance unable to read a sibling's files or a committed blob, and a host that cannot build it
 * refuses the fan-out. These two flags describe the process boundary layered on top.
 */
export interface LaneEnclaveCapability {
  /** `--unshare-pid`: the instance gets a process namespace of its own. */
  readonly pidNamespace: boolean;
  /** `--proc /proc`: that namespace gets its own procfs, so `/proc` lists only it. */
  readonly privateProc: boolean;
}

/** Everything this host can do; used where no probe result is available (tests, unit assertions). */
export const LANE_ENCLAVE_FULL_CAPABILITY: LaneEnclaveCapability = { pidNamespace: true, privateProc: true };
/** A process namespace without its own procfs — the most a non-privileged container usually allows. */
export const LANE_ENCLAVE_PID_CAPABILITY: LaneEnclaveCapability = { pidNamespace: true, privateProc: false };
/** Only the filesystem tier; the instance shares the worker's process namespace. */
export const LANE_ENCLAVE_FILESYSTEM_CAPABILITY: LaneEnclaveCapability = { pidNamespace: false, privateProc: false };

/** Strongest first: the probe takes the first one this host actually runs. */
const CAPABILITY_LADDER: readonly LaneEnclaveCapability[] = [
  LANE_ENCLAVE_FULL_CAPABILITY,
  LANE_ENCLAVE_PID_CAPABILITY,
  LANE_ENCLAVE_FILESYSTEM_CAPABILITY,
];

export interface LaneEnclaveProbe {
  /** True only when a real command ran under the boundary and exited 0. */
  readonly available: boolean;
  /** Which process boundary this host supports. Only meaningful when `available` is true. */
  readonly capability?: LaneEnclaveCapability;
  /** Why the boundary is unavailable; fed to the refusal message. Never contains host paths. */
  readonly reason?: string;
}

let cachedProbe: Promise<LaneEnclaveProbe> | undefined;

/**
 * Build the boundary once, with the real argv, and report which capabilities this host has.
 *
 * The probe deliberately runs the SAME construction the sessions run — read-only `/`, the tmpfs
 * masks, the private bind, the shell payload — rather than a `--help` or a minimal
 * `bwrap --ro-bind / / true`. A host can create namespaces and still fail on the first mount the
 * boundary needs, and a probe that answered that question with a simpler command would report a
 * boundary the sessions cannot actually build. That is not hypothetical: a Docker container with
 * `--security-opt seccomp=unconfined` creates user namespaces fine and then refuses to mount a
 * fresh procfs, so the two capabilities are probed separately and the ladder is walked downwards
 * until one runs.
 *
 * The result is cached for the process, because it cannot change without a restart and a
 * per-instance probe would be a per-instance cost for one global fact.
 */
export function probeLaneEnclave(): Promise<LaneEnclaveProbe> {
  cachedProbe ??= runProbe();
  return cachedProbe;
}

/** Replace the cached probe. Tests use this; production never calls it. */
export function resetLaneEnclaveProbe(probe?: LaneEnclaveProbe): void {
  cachedProbe = probe === undefined ? undefined : Promise.resolve(probe);
}

async function runProbe(): Promise<LaneEnclaveProbe> {
  let scratch: string | undefined;
  let lastFailure = 'bubblewrap probe failed';
  try {
    scratch = await mkdtemp(path.join(tmpdir(), 'shannon-lane-probe-'));
    const repository = path.join(scratch, 'repo');
    const masked = path.join(repository, 'published');
    const privateDir = path.join(scratch, 'private');
    const readable = path.join(repository, 'shared.md');
    await mkdir(masked, { recursive: true });
    await mkdir(privateDir, { recursive: true });
    await writeFile(readable, 'probe\n');
    for (const capability of CAPABILITY_LADDER) {
      try {
        const { file, args } = confineLaneCommand({
          repositoryRoot: repository,
          maskedDirs: [masked],
          privateDir,
          readablePaths: [readable],
          capability,
          command: 'true',
        });
        await execFileAsync(file, args, { timeout: PROBE_TIMEOUT_MS });
        return { available: true, capability };
      } catch (error) {
        lastFailure = describeProbeFailure(error);
      }
    }
    return { available: false, reason: lastFailure };
  } finally {
    if (scratch !== undefined) await rm(scratch, { recursive: true, force: true }).catch(() => undefined);
  }
}

function describeProbeFailure(error: unknown): string {
  if (typeof error !== 'object' || error === null) return 'bubblewrap probe failed';
  const code = (error as { code?: unknown }).code;
  if (code === 'ENOENT') return 'bubblewrap is not installed';
  if (code === 'EACCES' || code === 'EPERM') return 'this host does not permit unprivileged namespaces';
  const signal = (error as { signal?: unknown }).signal;
  if (typeof signal === 'string') return `bubblewrap probe was killed by ${signal}`;
  const stderr = (error as { stderr?: unknown }).stderr;
  if (typeof stderr === 'string' && stderr.trim() !== '') return firstLine(stderr);
  const status = (error as { code?: unknown }).code;
  if (typeof status === 'number') return `bubblewrap probe exited ${status}`;
  return 'bubblewrap probe failed';
}

function firstLine(value: string): string {
  const [line] = value.trim().split('\n');
  return (line ?? '').trim().slice(0, 200);
}

export interface LaneEnclaveGate {
  readonly required: boolean;
  /** Set when sharding was requested and the boundary is unavailable. */
  readonly refusal?: string;
}

/**
 * Whether sharding may proceed.
 *
 * Sharding a class means several executions of one role run at once against inputs they must not
 * share. Without a capability boundary that is unsafe by construction, so the gate refuses rather
 * than degrades: a caller that asked for instances gets instances with a boundary, or an error.
 */
export function laneEnclaveRequirement(options: {
  readonly instances: number;
  readonly probe: LaneEnclaveProbe;
  /**
   * True whenever the scan enabled lane sharding (`SHANNON_LANE_INSTANCES > 1`), even if this
   * specific class was granted only 1 slot from the shared global pool or has a 1-entry queue.
   * A sharded scan must never degrade a 1-slot class to an unconfined session alongside confined
   * sibling classes.
   */
  readonly sharded?: boolean;
}): LaneEnclaveGate {
  if (options.sharded !== true && options.instances <= 1) return { required: false };
  // A filesystem tier alone is NOT a boundary between concurrent executions: instances would still
  // share the worker's PID namespace, so one could signal, inspect or ptrace a sibling — and the
  // acceptance harness would have to skip exactly the checks that make the isolation real. The
  // process namespace is therefore the minimum rung, not an optional upgrade.
  if (options.probe.available && options.probe.capability?.pidNamespace === true) return { required: true };
  const reason = options.probe.available
    ? 'this host builds a filesystem boundary but no process namespace, so instances would share the worker PID namespace'
    : (options.probe.reason ?? 'unavailable');
  return {
    required: true,
    refusal:
      `Lane sharding requires a process-isolating capability boundary and it is unavailable on this host (${reason}). ` +
      'Run the worker in its Linux container, where bubblewrap is available, or set SHANNON_LANE_INSTANCES=1.',
  };
}

export interface LaneEnclaveOptions {
  /** The scanned repository root, as seen by the worker. */
  readonly repositoryRoot: string;
  /**
   * Every directory the enclosure must make INVISIBLE, as absolute paths.
   *
   * Two things have to disappear, and they are not the same directory:
   *
   * - the class's published-deliverables directory (`laneWorkspace().publishDir`), which holds the
   *   canonical queue, the sibling instances' published artifacts and the deliverables Git
   *   repository; and
   * - the root every instance's private directory lives under
   *   (`laneWorkspace().privateRoot`), because read-only `/` still lets a session open a sibling's
   *   private queue or collector by absolute path if the directory exists in the mount table.
   *
   * Both are passed in rather than derived from a default constant on purpose: the deliverables
   * location is configurable (`deliverablesSubdir`), and a mask computed from a constant would
   * silently point somewhere else whenever that configuration is not the default — leaving the real
   * publish directory and its Git objects fully readable. The single source of truth is
   * `laneWorkspace()`.
   *
   * Masking a directory that contains {@link privateDir} is expected: the instance's own directory is
   * bound back read-write immediately after, so it reappears while its siblings stay invisible.
   */
  readonly maskedDirs: readonly string[];
  /**
   * The instance's private directory, outside the repository, bound read-write.
   *
   * Optional: non-exploit confined sessions (analysis and report agents) omit `privateDir` so
   * `privateRoot` stays masked by an empty tmpfs and nothing under `lane-private` is reachable.
   */
  readonly privateDir?: string;
  /**
   * Additional directories explicitly bound read-write AFTER {@link maskedDirs}.
   *
   * Used for declared persisted side outputs that must survive shell exit without exposing sibling
   * or private directories — for example `pre-recon`'s `.shannon/deliverables/schemas/`, the shared
   * `.shannon/scratchpad/`, or the report agent's dedicated `report-meta` staging directory.
   */
  readonly writableDirs?: readonly string[];
  /** Files or directories this instance may read, as absolute paths. Bound read-only. */
  readonly readablePaths: readonly string[];
  /**
   * Optional explicit source->target mounts applied after masks/privateDir/writableDirs/readablePaths.
   * Defaults to read-only (`--ro-bind`), used to overlay immutable copied input snapshots at their
   * canonical deliverable paths.
   */
  readonly bindMounts?: ReadonlyArray<{
    readonly source: string;
    readonly target: string;
    readonly readOnly?: boolean;
  }>;
  /**
   * Persistent private host directory bound to `/tmp` inside the enclave instead of an ephemeral
   * `--tmpfs /tmp`. Preserves `/tmp` Unix sockets and browser daemon caches across bash calls within
   * one agent session.
   */
  readonly runtimeTmpDir?: string;
  /** Per-command environment variables injected via `--setenv` without mutating worker `process.env`. */
  readonly env?: Readonly<Record<string, string>>;
  /** The command the session asked to run. */
  readonly command: string;
  /** Shell the caller would have used unconfined. */
  readonly shellPath?: string;
  /**
   * The process boundary this host supports, as reported by {@link probeLaneEnclave}.
   *
   * Defaults to the full boundary so that an argument-only assertion describes the strongest case;
   * a caller that builds a real enclosure passes what the probe measured, and the activity logs it.
   */
  readonly capability?: LaneEnclaveCapability;
}

function isEqualOrAncestor(ancestor: string, descendant: string): boolean {
  const rel = path.relative(path.resolve(ancestor), path.resolve(descendant));
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

/**
 * Canonicalize, deduplicate, and collapse nested mask paths parent-first so bubblewrap applies
 * each `--tmpfs` cleanly without re-masking directories covered by a shallower mask.
 */
export function normalizeMaskedDirs(maskedDirs: readonly string[]): string[] {
  const unique = Array.from(new Set(maskedDirs.map((dir) => path.resolve(dir))));
  unique.sort((a, b) => a.length - b.length || a.localeCompare(b));
  const kept: string[] = [];
  for (const candidate of unique) {
    const coveredByParent = kept.some((parent) => {
      const rel = path.relative(parent, candidate);
      return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
    });
    if (!coveredByParent) kept.push(candidate);
  }
  return kept;
}

export const ENCLAVE_DEV_SHM_SIZE_BYTES = 256 * 1024 * 1024;

function buildEnclaveMountArgs(options: Omit<LaneEnclaveOptions, 'command'>): string[] {
  const capability = options.capability ?? LANE_ENCLAVE_FULL_CAPABILITY;
  const args: string[] = [
    // The worker's container carries no setuid `bwrap` and runs as an unprivileged user, so the
    // boundary is always built through an unprivileged user namespace. Without this the very first
    // `unshare` fails on any host that is not already root with CAP_SYS_ADMIN — and the failure
    // reads as "Creating new namespace failed", which looks like a host restriction rather than a
    // missing flag. Inside the namespace the process is root, which is what makes the mounts below
    // possible without any host capability.
    'bwrap',
    '--unshare-user',
    '--uid',
    '0',
    '--gid',
    '0',
    '--ro-bind',
    '/',
    '/',
    '--dev-bind',
    '/dev',
    '/dev',
    // Isolate and cap `/dev/shm` per enclave so 5-10 concurrent Chromium shards cannot exhaust
    // container memory (default tmpfs would be up to 50% of RAM per enclave).
    '--size',
    String(ENCLAVE_DEV_SHM_SIZE_BYTES),
    '--tmpfs',
    '/dev/shm',
  ];
  // A fresh procfs only makes sense inside a process namespace of its own: mounted without one it
  // would simply show the worker's processes, which is the illusion this boundary exists to remove.
  if (capability.privateProc && capability.pidNamespace) {
    args.push('--proc', '/proc');
  }
  if (options.runtimeTmpDir !== undefined) {
    args.push('--bind', options.runtimeTmpDir, '/tmp');
  } else {
    args.push('--tmpfs', '/tmp');
  }
  const resolvedRepoRoot = path.resolve(options.repositoryRoot);
  if (isEqualOrAncestor('/tmp', resolvedRepoRoot) || isEqualOrAncestor('/private/tmp', resolvedRepoRoot)) {
    args.push('--ro-bind', options.repositoryRoot, options.repositoryRoot);
  }
  // Masking the published deliverables removes the class queue, every sibling instance's published
  // artifact, and the deliverables Git repository in one step — a committed blob is as absent as a
  // worktree file, which is what closes the `git show` hole that placement alone could not. Masking
  // the private root and workspace alias mounts hides sibling queues and host-side bind-mount aliases
  // (`/app/workspaces/<ws>/.shannon/deliverables`, `session.json`, etc.) behind empty tmpfs trees.
  for (const masked of normalizeMaskedDirs(options.maskedDirs)) {
    args.push('--tmpfs', masked);
  }
  // Bound AFTER the masks, so an exploit instance's own private directory (and any explicitly
  // declared side-output directory such as `pre-recon`'s `schemas/` or `report`'s `report-meta`)
  // survives its parent being masked while every sibling and `lane-private` file stays invisible.
  if (options.privateDir !== undefined) {
    args.push('--bind', options.privateDir, options.privateDir);
  }
  for (const writable of options.writableDirs ?? []) {
    args.push('--bind', writable, writable);
  }
  for (const readable of options.readablePaths) {
    args.push('--ro-bind', readable, readable);
  }
  for (const mount of options.bindMounts ?? []) {
    args.push(mount.readOnly === false ? '--bind' : '--ro-bind', mount.source, mount.target);
  }
  for (const [key, value] of Object.entries(options.env ?? {})) {
    args.push('--setenv', key, value);
  }
  args.push(
    '--die-with-parent',
    '--new-session',
    ...(capability.pidNamespace ? ['--unshare-pid'] : []),
    '--chdir',
    options.repositoryRoot,
  );
  return args;
}

/**
 * The bubblewrap argv for one confined shell invocation.
 *
 * Everything not named here is either read-only (`/`) or absent (the masked directories). Order
 * matters to bubblewrap: every mask is applied after the read-only bind of `/`, and the private
 * directory plus the readable files are bound after all the masks so they win over them.
 */
export function laneEnclaveArgs(options: LaneEnclaveOptions): string[] {
  const shell = options.shellPath ?? '/bin/bash';
  return [...buildEnclaveMountArgs(options), shell, '-c', options.command];
}

/** Bubblewrap argv hosting a persistent session-scoped enclave command supervisor. */
export function lanePersistentEnclaveArgs(
  options: Omit<LaneEnclaveOptions, 'command'>,
  runnerScript: string,
): string[] {
  return [...buildEnclaveMountArgs(options), 'python3', '-u', '-c', runnerScript];
}

/**
 * Rewrite a command so it runs inside the boundary.
 *
 * The caller's shell invocation becomes the payload of bubblewrap's own shell, passed as a single
 * argument and never interpolated, so a command containing quotes or `$(...)` reaches the confined
 * shell exactly as the caller wrote it.
 */
export function confineLaneCommand(options: LaneEnclaveOptions): { readonly file: string; readonly args: string[] } {
  const [file, ...args] = laneEnclaveArgs(options);
  if (file === undefined) throw new RangeError('Lane enclave produced no command');
  return { file, args };
}

export interface PersistentLaneBashOperations {
  exec(
    command: string,
    cwd: string,
    options: {
      onData: (data: Buffer) => void;
      signal?: AbortSignal;
      timeout?: number;
      env?: NodeJS.ProcessEnv;
    },
  ): Promise<{ exitCode: number | null }>;
}

export interface PersistentLaneEnclave {
  readonly operations: PersistentLaneBashOperations;
  dispose(): Promise<void>;
}

const PERSISTENT_ENCLAVE_RUNNER = [
  'import base64, errno, json, os, selectors, signal, subprocess, sys',
  'DEFAULT_SHELL = sys.argv[1]',
  'for d in ("/tmp/.cache", "/tmp/.config"):',
  '    try:',
  '        os.makedirs(d, exist_ok=True)',
  '    except OSError:',
  '        pass',
  'def write_msg(obj):',
  '    raw = (json.dumps(obj, separators=(",", ":")) + "\\n").encode("utf-8")',
  '    view = memoryview(raw)',
  '    while view:',
  '        try:',
  '            n = os.write(1, view)',
  '            view = view[n:]',
  '        except InterruptedError:',
  '            continue',
  'def kill_job(job):',
  '    proc = job["proc"]',
  '    try:',
  '        os.killpg(proc.pid, signal.SIGKILL)',
  '    except ProcessLookupError:',
  '        pass',
  '    except OSError:',
  '        try:',
  '            proc.kill()',
  '        except OSError:',
  '            pass',
  'def cleanup_script(job):',
  '    sp = job.get("script")',
  '    if sp:',
  '        try:',
  '            os.unlink(sp)',
  '        except OSError:',
  '            pass',
  '        job["script"] = None',
  'sel = selectors.DefaultSelector()',
  'os.set_blocking(0, False)',
  'sel.register(0, selectors.EVENT_READ, ("stdin", None))',
  'stdin_buf = bytearray()',
  'stdin_eof = False',
  'jobs = {}',
  'def finish_pipe(fd_obj, job, attr):',
  '    try:',
  '        sel.unregister(fd_obj)',
  '    except Exception:',
  '        pass',
  '    try:',
  '        fd_obj.close()',
  '    except OSError:',
  '        pass',
  '    job[attr] = None',
  'def drain_pipe(fd_obj, job_id, job, attr, drain_all=False):',
  '    if fd_obj is None:',
  '        return',
  '    fno = fd_obj.fileno()',
  '    reads = 0',
  '    while drain_all or reads < 64:',
  '        reads += 1',
  '        try:',
  '            chunk = os.read(fno, 65536)',
  '        except BlockingIOError:',
  '            break',
  '        except OSError:',
  '            finish_pipe(fd_obj, job, attr)',
  '            break',
  '        if not chunk:',
  '            finish_pipe(fd_obj, job, attr)',
  '            break',
  '        write_msg({"type": "data", "id": job_id, "b64": base64.b64encode(chunk).decode("ascii")})',
  'def start_job(msg):',
  '    job_id = msg["id"]',
  '    cwd = msg["cwd"]',
  '    cmd = msg["cmd"]',
  '    env = msg.get("env")',
  '    script_path = f"/tmp/.shannon-cmd-{os.getpid()}-{job_id}.sh"',
  '    try:',
  '        sfd = os.open(script_path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)',
  '        try:',
  '            raw = cmd.encode("utf-8")',
  '            view = memoryview(raw)',
  '            while view:',
  '                view = view[os.write(sfd, view):]',
  '        finally:',
  '            os.close(sfd)',
  '        proc = subprocess.Popen(',
  '            [DEFAULT_SHELL, script_path],',
  '            cwd=cwd,',
  '            env=env,',
  '            stdin=subprocess.DEVNULL,',
  '            stdout=subprocess.PIPE,',
  '            stderr=subprocess.PIPE,',
  '            bufsize=0,',
  '            start_new_session=True,',
  '        )',
  '    except Exception as exc:',
  '        try:',
  '            os.unlink(script_path)',
  '        except OSError:',
  '            pass',
  '        err = str(exc).encode("utf-8")',
  '        if err:',
  '            write_msg({"type": "data", "id": job_id, "b64": base64.b64encode(err).decode("ascii")})',
  '        write_msg({"type": "exit", "id": job_id, "exitCode": 1})',
  '        return',
  '    os.set_blocking(proc.stdout.fileno(), False)',
  '    os.set_blocking(proc.stderr.fileno(), False)',
  '    job = {"proc": proc, "stdout": proc.stdout, "stderr": proc.stderr, "script": script_path}',
  '    jobs[job_id] = job',
  '    sel.register(proc.stdout, selectors.EVENT_READ, ("stdout", job_id))',
  '    sel.register(proc.stderr, selectors.EVENT_READ, ("stderr", job_id))',
  'write_msg({"type": "ready"})',
  'shutdown_requested = False',
  'while not shutdown_requested:',
  '    events = sel.select(timeout=0.05 if jobs else None)',
  '    for key, _ in events:',
  '        kind, ref = key.data',
  '        if kind == "stdin":',
  '            while True:',
  '                try:',
  '                    chunk = os.read(0, 65536)',
  '                except BlockingIOError:',
  '                    break',
  '                except OSError:',
  '                    chunk = b""',
  '                if not chunk:',
  '                    stdin_eof = True',
  '                    break',
  '                stdin_buf.extend(chunk)',
  '            while True:',
  '                nl = stdin_buf.find(b"\\n")',
  '                if nl == -1:',
  '                    break',
  '                line = bytes(stdin_buf[:nl]).decode("utf-8").strip()',
  '                del stdin_buf[:nl + 1]',
  '                if not line:',
  '                    continue',
  '                msg = json.loads(line)',
  '                mtype = msg.get("type")',
  '                if mtype == "run":',
  '                    start_job(msg)',
  '                elif mtype == "cancel":',
  '                    job = jobs.get(msg.get("id"))',
  '                    if job is not None:',
  '                        kill_job(job)',
  '                elif mtype == "shutdown":',
  '                    shutdown_requested = True',
  '                    break',
  '            if stdin_eof:',
  '                shutdown_requested = True',
  '                break',
  '        else:',
  '            job = jobs.get(ref)',
  '            if job is not None:',
  '                drain_pipe(key.fileobj, ref, job, kind)',
  '    if shutdown_requested:',
  '        break',
  '    finished = []',
  '    for job_id, job in list(jobs.items()):',
  '        rc = job["proc"].poll()',
  '        if rc is not None:',
  '            drain_pipe(job["stdout"], job_id, job, "stdout", drain_all=True)',
  '            drain_pipe(job["stderr"], job_id, job, "stderr", drain_all=True)',
  '            if job["stdout"] is not None:',
  '                finish_pipe(job["stdout"], job, "stdout")',
  '            if job["stderr"] is not None:',
  '                finish_pipe(job["stderr"], job, "stderr")',
  '            cleanup_script(job)',
  '            code = (128 + (-rc)) if rc < 0 else rc',
  '            finished.append((job_id, code))',
  '    for job_id, code in finished:',
  '        jobs.pop(job_id, None)',
  '        write_msg({"type": "exit", "id": job_id, "exitCode": code})',
  'for job in list(jobs.values()):',
  '    kill_job(job)',
  '    cleanup_script(job)',
  'try:',
  '    sel.close()',
  'except Exception:',
  '    pass',
  'sys.exit(0)',
].join('\n');

const ENCLAVE_START_TIMEOUT_MS = 10_000;
const ENCLAVE_DISPOSE_GRACE_MS = 500;
const MAX_BASH_TIMEOUT_MS = 2_147_483_647;

function buildCleanEnv(
  baseEnv: Readonly<Record<string, string>> | undefined,
  callEnv: NodeJS.ProcessEnv | undefined,
): Record<string, string> {
  const merged: Record<string, string> = {};
  for (const [k, v] of Object.entries(callEnv ?? process.env)) {
    if (v !== undefined) merged[k] = v;
  }
  for (const [k, v] of Object.entries(baseEnv ?? {})) {
    merged[k] = v;
  }
  return merged;
}

/**
 * Create a session-scoped persistent `bwrap` enclave executing bash commands through a long-lived
 * in-sandbox supervisor so stateful daemons (such as `playwright-cli` + Chromium) survive across
 * bash tool calls while remaining isolated inside one private PID namespace and `/tmp`, and are
 * atomically reaped by the kernel when `dispose()` stops the enclave.
 */
export function createPersistentLaneEnclave(options: Omit<LaneEnclaveOptions, 'command'>): PersistentLaneEnclave {
  const { env: enclaveEnv, ...bwrapBaseOptions } = options;
  const shellPath = options.shellPath ?? '/bin/bash';
  const argv = lanePersistentEnclaveArgs(bwrapBaseOptions, PERSISTENT_ENCLAVE_RUNNER);
  const [program, ...args] = argv;
  if (program === undefined) throw new RangeError('Persistent lane enclave produced no command');
  args.push(shellPath);

  interface ActiveJob {
    readonly onData: (data: Buffer) => void;
    readonly resolve: (res: { exitCode: number | null }) => void;
    readonly reject: (err: Error) => void;
    settled: boolean;
    pendingError?: Error;
    cleanup?: () => void;
  }

  let child: ChildProcess | undefined;
  let spawningProc: ChildProcess | undefined;
  let failSpawning: ((err: Error) => void) | undefined;
  let exitPromise: Promise<void> | undefined;
  let startPromise: Promise<ChildProcess> | undefined;
  let disposed = false;
  let nextJobId = 1;
  const activeJobs = new Map<string, ActiveJob>();

  const rejectAllJobs = (err: Error): void => {
    for (const [id, job] of activeJobs.entries()) {
      activeJobs.delete(id);
      if (!job.settled) {
        job.settled = true;
        job.cleanup?.();
        job.reject(err);
      }
    }
  };

  const ensureStarted = async (signal?: AbortSignal): Promise<ChildProcess> => {
    if (disposed || signal?.aborted) {
      throw new Error('aborted');
    }
    if (child !== undefined && child.exitCode === null && !child.killed) {
      return child;
    }
    if (startPromise === undefined) {
      startPromise = new Promise<ChildProcess>((resolveStart, rejectStart) => {
        const proc = spawn(program, args, {
          stdio: ['pipe', 'pipe', 'pipe'],
          env: buildCleanEnv(enclaveEnv, process.env),
        });
        spawningProc = proc;

        let startSettled = false;
        let stdoutChunks: Buffer[] = [];
        let stderrBuf = '';
        let resolveExit!: () => void;
        exitPromise = new Promise<void>((res) => {
          resolveExit = res;
        });

        const failStart = (err: Error): void => {
          if (startSettled) return;
          startSettled = true;
          clearTimeout(startTimer);
          if (spawningProc === proc) spawningProc = undefined;
          failSpawning = undefined;
          if (child === proc) child = undefined;
          startPromise = undefined;
          try {
            proc.kill('SIGKILL');
          } catch {
            // Best-effort cleanup if not spawned.
          }
          rejectStart(err);
        };
        failSpawning = failStart;

        const startTimer = setTimeout(() => {
          failStart(
            new Error(
              `Persistent lane enclave failed to start within ${ENCLAVE_START_TIMEOUT_MS}ms${stderrBuf.trim() ? `: ${stderrBuf.trim()}` : ''}`,
            ),
          );
        }, ENCLAVE_START_TIMEOUT_MS);
        startTimer.unref();

        const handleLine = (line: string): void => {
          if (!line) return;
          let parsed: { type?: string; id?: string; b64?: string; exitCode?: number | null };
          try {
            parsed = JSON.parse(line) as { type?: string; id?: string; b64?: string; exitCode?: number | null };
          } catch {
            return;
          }
          if (parsed.type === 'ready') {
            if (!startSettled) {
              startSettled = true;
              clearTimeout(startTimer);
              if (spawningProc === proc) spawningProc = undefined;
              failSpawning = undefined;
              child = proc;
              resolveStart(proc);
            }
            return;
          }
          if (parsed.type === 'data' && parsed.id !== undefined && parsed.b64 !== undefined) {
            const job = activeJobs.get(parsed.id);
            if (job !== undefined && !job.settled) {
              job.onData(Buffer.from(parsed.b64, 'base64'));
            }
            return;
          }
          if (parsed.type === 'exit' && parsed.id !== undefined) {
            const job = activeJobs.get(parsed.id);
            if (job !== undefined) {
              activeJobs.delete(idSafe(parsed.id));
              if (!job.settled) {
                job.settled = true;
                job.cleanup?.();
                if (job.pendingError !== undefined) {
                  job.reject(job.pendingError);
                } else {
                  job.resolve({ exitCode: parsed.exitCode ?? null });
                }
              }
            }
          }
        };

        const idSafe = (id: string): string => id;

        proc.stdout.on('data', (chunk: Buffer) => {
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
            handleLine(line);
            offset = nlIdx + 1;
          }
        });

        proc.stderr.on('data', (chunk: Buffer) => {
          if (stderrBuf.length < 4096) {
            stderrBuf += chunk.toString('utf8');
          }
        });

        proc.stdin.on('error', () => {
          // Handled via proc close/exit.
        });

        proc.once('error', (error) => {
          if (!startSettled) {
            failStart(error);
          } else {
            if (child === proc) child = undefined;
            startPromise = undefined;
            rejectAllJobs(error);
          }
        });

        proc.once('close', (code, signal) => {
          clearTimeout(startTimer);
          if (spawningProc === proc) spawningProc = undefined;
          failSpawning = undefined;
          if (child === proc) child = undefined;
          startPromise = undefined;
          if (!startSettled) {
            const detail = stderrBuf.trim() || `code=${code ?? 'null'}, signal=${signal ?? 'null'}`;
            failStart(new Error(`Persistent lane enclave exited before ready: ${detail}`));
          } else {
            rejectAllJobs(
              disposed
                ? new Error('aborted')
                : new Error(
                    `Persistent lane enclave exited unexpectedly (code=${code ?? 'null'}, signal=${signal ?? 'null'}${stderrBuf.trim() ? `: ${stderrBuf.trim()}` : ''})`,
                  ),
            );
          }
          resolveExit();
        });
      });
    }

    if (signal === undefined) return startPromise;
    let onStartAbort: (() => void) | undefined;
    try {
      return await Promise.race([
        startPromise,
        new Promise<never>((_, rejectAbort) => {
          onStartAbort = () => rejectAbort(new Error('aborted'));
          if (signal.aborted) {
            onStartAbort();
            return;
          }
          signal.addEventListener('abort', onStartAbort, { once: true });
        }),
      ]);
    } finally {
      if (onStartAbort !== undefined) {
        signal.removeEventListener('abort', onStartAbort);
      }
    }
  };

  return {
    operations: {
      async exec(command, cwd, execOpts) {
        if (execOpts.signal?.aborted || disposed) {
          throw new Error('aborted');
        }
        const proc = await ensureStarted(execOpts.signal);
        if (execOpts.signal?.aborted || disposed) {
          throw new Error('aborted');
        }
        const procStdin = proc.stdin;
        if (!procStdin || procStdin.destroyed || !procStdin.writable) {
          throw new Error('Persistent lane enclave stdin is closed');
        }

        const id = String(nextJobId++);
        return await new Promise<{ exitCode: number | null }>((resolve, reject) => {
          let timeoutTimer: NodeJS.Timeout | undefined;
          let settleFallbackTimer: NodeJS.Timeout | undefined;
          let cancelSent = false;
          const cleanup = (): void => {
            if (timeoutTimer !== undefined) clearTimeout(timeoutTimer);
            if (settleFallbackTimer !== undefined) clearTimeout(settleFallbackTimer);
            execOpts.signal?.removeEventListener('abort', onAbort);
          };

          const job: ActiveJob = {
            onData: execOpts.onData,
            resolve,
            reject,
            settled: false,
            cleanup,
          };

          const sendCancel = (): void => {
            try {
              if (procStdin.writable && !procStdin.destroyed) {
                procStdin.write(`${JSON.stringify({ type: 'cancel', id })}\n`);
              }
            } catch {
              // Best-effort cancel.
            }
          };

          const terminateWith = (err: Error): void => {
            if (job.settled) return;
            job.pendingError ??= err;
            if (!cancelSent) {
              cancelSent = true;
              sendCancel();
            }
            if (settleFallbackTimer !== undefined) return;
            // Wait briefly for the Python runner to killpg the command and flush any final output.
            settleFallbackTimer = setTimeout(() => {
              if (job.settled) return;
              job.settled = true;
              activeJobs.delete(id);
              cleanup();
              reject(job.pendingError ?? err);
            }, 250);
            settleFallbackTimer.unref();
          };

          const onAbort = (): void => {
            terminateWith(new Error('aborted'));
          };

          if (execOpts.signal !== undefined) {
            if (execOpts.signal.aborted) {
              reject(new Error('aborted'));
              return;
            }
            execOpts.signal.addEventListener('abort', onAbort, { once: true });
          }

          if (execOpts.timeout !== undefined) {
            const timeoutMs = Math.min(execOpts.timeout * 1000, MAX_BASH_TIMEOUT_MS);
            if (Number.isFinite(timeoutMs) && timeoutMs > 0) {
              const timeoutSecs = execOpts.timeout;
              timeoutTimer = setTimeout(() => {
                terminateWith(new Error(`timeout:${timeoutSecs}`));
              }, timeoutMs);
              timeoutTimer.unref();
            }
          }

          activeJobs.set(id, job);
          const payload = JSON.stringify({
            type: 'run',
            id,
            cmd: command,
            cwd,
            env: buildCleanEnv(enclaveEnv, execOpts.env),
          });
          procStdin.write(`${payload}\n`);
        });
      },
    },
    async dispose(): Promise<void> {
      if (disposed) {
        if (exitPromise !== undefined) await exitPromise.catch(() => undefined);
        return;
      }
      disposed = true;
      rejectAllJobs(new Error('aborted'));

      if (child === undefined && spawningProc !== undefined) {
        failSpawning?.(new Error('aborted'));
      }
      const proc = child;
      if (proc === undefined) {
        if (exitPromise !== undefined) await exitPromise.catch(() => undefined);
        return;
      }

      const killTimer = setTimeout(() => {
        try {
          proc.kill('SIGKILL');
        } catch {
          // Process already exited.
        }
      }, ENCLAVE_DISPOSE_GRACE_MS);
      killTimer.unref();

      try {
        if (proc.stdin?.writable && !proc.stdin.destroyed) {
          proc.stdin.end('{"type":"shutdown"}\n');
        } else {
          try {
            proc.kill('SIGKILL');
          } catch {
            // Process already exited.
          }
        }
        await (exitPromise ?? Promise.resolve());
      } finally {
        clearTimeout(killTimer);
      }
    },
  };
}
