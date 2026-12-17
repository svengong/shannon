// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * Single source of truth for agent execution confinement boundaries (`laneToolPolicy` + Linux
 * `bubblewrap` mount specification).
 *
 * Replaces per-activity ad-hoc boundary builders so every execution role passes through one
 * declarative policy pipeline:
 *   1. confinement gate (`sharded` or preserved `lane-private` residue on disk);
 *   2. kernel boundary probe (`probeLaneEnclave` + fail-closed `laneEnclaveRequirement`);
 *   3. real-path / symlink / private-root containment validation (`resolveSafeContainedPath`);
 *   4. paired construction of in-process `laneToolPolicy` and `bwrap` mounts from the exact same
 *      validated paths.
 */

import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { createLaneSessionBoundary, type LaneSessionBoundary } from '../ai/pi/lane-tools.js';
import { writePrivatePlaywrightStealthConfig } from '../ai/playwright-config-writer.js';
import { REPORT_EVIDENCE_INPUT_FILENAME } from '../paths.js';
import type { ActivityLogger } from '../types/activity-logger.js';
import type { AgentName } from '../types/agents.js';
import { fileExists } from '../utils/file-io.js';
import {
  type LaneEnclaveCapability,
  laneEnclaveRequirement,
  normalizeMaskedDirs,
  probeLaneEnclave,
} from './lane-enclave.js';
import { LANE_SHARED_DELIVERABLES, laneToolPolicy, resolveSafeContainedPath } from './lane-tool-policy.js';
import { lanePrivateRoot } from './lane-workspace.js';

const PRE_RECON_SCHEMAS_DIRNAME = 'schemas';
const PRE_RECON_CODEMAP_DIRNAME = 'codemap';

const REPORT_ALLOWED_DELIVERABLES = [
  REPORT_EVIDENCE_INPUT_FILENAME,
  'pre_recon_deliverable.md',
  'recon_deliverable.md',
] as const;

export class ExecutionBoundaryError extends Error {
  readonly agentName: string;
  readonly reason: string;

  constructor(message: string, agentName: string, reason: string) {
    super(message);
    this.name = 'ExecutionBoundaryError';
    this.agentName = agentName;
    this.reason = reason;
  }
}

export type ExecutionBoundaryRequest =
  | {
      readonly mode: 'analysis';
      readonly agentName: AgentName;
      readonly repoPath: string;
      readonly deliverablesDir: string;
      readonly internalPath: string;
      readonly authStatePath: string;
      readonly sharded: boolean;
      readonly allowPlaywright?: boolean;
      readonly allowSchemasWrite?: boolean;
      readonly logger: ActivityLogger;
    }
  | {
      readonly mode: 'single-exploit';
      readonly agentName: AgentName;
      readonly repoPath: string;
      readonly deliverablesDir: string;
      readonly internalPath: string;
      readonly authStatePath: string;
      readonly queuePath: string;
      readonly sharded: boolean;
      readonly logger: ActivityLogger;
    }
  | {
      readonly mode: 'sharded-exploit';
      readonly agentName: AgentName;
      readonly repoPath: string;
      readonly deliverablesDir: string;
      readonly internalPath: string;
      readonly authStatePath: string;
      readonly privateRoot: string;
      readonly instanceDir: string;
      readonly instanceQueue: string;
      readonly capability?: LaneEnclaveCapability;
      readonly logger: ActivityLogger;
    }
  | {
      readonly mode: 'report';
      readonly repoPath: string;
      readonly deliverablesDir: string;
      readonly internalPath: string;
      readonly reportMetaBaseDir: string;
      readonly reportMetaDir: string;
      readonly sharded: boolean;
      readonly capability?: LaneEnclaveCapability;
      readonly logger: ActivityLogger;
    }
  | {
      readonly mode: 'auth-validation';
      readonly repoPath: string;
      readonly deliverablesDir: string;
      readonly internalPath: string;
      readonly authStageBaseDir: string;
      readonly authStageDir: string;
      readonly sharded: boolean;
      readonly capability?: LaneEnclaveCapability;
      readonly logger: ActivityLogger;
    };

export interface ResolvedExecutionBoundary {
  readonly boundary: LaneSessionBoundary;
  readonly cleanupEmptyDir?: string;
}

/** Probe host kernel confinement capability once for a sharded lane activity. */
export async function probeShardedLaneCapability(
  vulnClass: string,
  shardCount: number,
  logger: ActivityLogger,
): Promise<LaneEnclaveCapability> {
  const probe = await probeLaneEnclave();
  const gate = laneEnclaveRequirement({ instances: shardCount, sharded: true, probe });
  if (gate.refusal !== undefined || !probe.available || probe.capability === undefined) {
    throw new ExecutionBoundaryError(
      gate.refusal ?? 'Lane boundary probe failed.',
      `${vulnClass}-exploit`,
      'sharded-lane-boundary-unavailable',
    );
  }
  const { capability } = probe;
  logger.info('lane enclosure capability', {
    vulnClass,
    pidNamespace: capability.pidNamespace,
    privateProc: capability.privateProc,
  });
  return capability;
}

async function tryEnsureSafeWritableDir(
  target: string,
  allowedRoot: string,
  deniedRoots: readonly string[],
): Promise<string | undefined> {
  const preCheck = await resolveSafeContainedPath(target, {
    allowedRoots: [allowedRoot],
    deniedRoots,
    strictChild: true,
  });
  if (preCheck === undefined) return undefined;
  if (!(await fileExists(target))) {
    try {
      await fs.mkdir(target, { recursive: true });
    } catch {
      return undefined;
    }
  }
  return resolveSafeContainedPath(target, {
    allowedRoots: [allowedRoot],
    deniedRoots,
    strictChild: true,
  });
}

async function collectSafeReadableFiles(
  names: readonly string[],
  rootDir: string,
  deniedRoots: readonly string[],
): Promise<string[]> {
  const safePaths: string[] = [];
  for (const name of names) {
    const candidate = path.join(rootDir, name);
    if (await fileExists(candidate)) {
      const safeReadable = await resolveSafeContainedPath(candidate, {
        allowedRoots: [rootDir],
        deniedRoots,
        strictChild: true,
      });
      if (safeReadable !== undefined) safePaths.push(safeReadable);
    }
  }
  return safePaths;
}

async function resolvePlaywrightSkillReadable(): Promise<
  { readonly skillFile: string; readonly skillDir: string } | undefined
> {
  const envPath = process.env.PLAYWRIGHT_CLI_SKILL_PATH?.trim();
  const candidates = [
    ...(envPath ? [envPath] : []),
    path.join(os.homedir(), '.claude/skills/playwright-cli/SKILL.md'),
    '/app/.claude/skills/playwright-cli/SKILL.md',
  ];
  for (const candidate of candidates) {
    if (!(await fileExists(candidate))) continue;
    const skillFile = await realOrResolvedPath(candidate);
    return { skillFile, skillDir: path.dirname(skillFile) };
  }
  return undefined;
}

async function copyDirRegularFiles(sourceDir: string, targetDir: string): Promise<void> {
  await fs.mkdir(targetDir, { recursive: true, mode: 0o700 });
  const entries = await fs.readdir(sourceDir, { withFileTypes: true });
  for (const entry of entries) {
    if (entry.isSymbolicLink()) continue;
    const src = path.join(sourceDir, entry.name);
    const dst = path.join(targetDir, entry.name);
    if (entry.isDirectory()) {
      await copyDirRegularFiles(src, dst);
    } else if (entry.isFile()) {
      await fs.copyFile(src, dst);
      await fs.chmod(dst, 0o444).catch(() => undefined);
    }
  }
}

async function appendPlaywrightSkillReadables(
  readablePaths: string[],
  readableDirs: string[],
  readableFiles: string[],
  allowedExternalRoots: string[],
): Promise<void> {
  const playwrightSkill = await resolvePlaywrightSkillReadable();
  if (playwrightSkill === undefined) return;
  readablePaths.push(playwrightSkill.skillDir);
  readableDirs.push(playwrightSkill.skillDir);
  readableFiles.push(playwrightSkill.skillFile);
  allowedExternalRoots.push(path.dirname(playwrightSkill.skillDir));
}

async function resolveSafeDeliverablesSubdir(
  deliverablesDir: string,
  subdirName: string,
  deniedRoots: readonly string[],
): Promise<string | undefined> {
  const subdir = path.join(deliverablesDir, subdirName);
  if (!(await fileExists(subdir))) return undefined;
  return resolveSafeContainedPath(subdir, {
    allowedRoots: [deliverablesDir],
    deniedRoots,
    strictChild: true,
  });
}

async function resolveTwoLevelStageDir(options: {
  readonly baseDir: string;
  readonly stageDir: string;
  readonly internalPath: string;
  readonly strictDeniedRoots: readonly string[];
  readonly agentName: string;
  readonly errorMessage: string;
}): Promise<{ readonly safeBaseDir: string; readonly safeStageDir: string }> {
  const safeBaseDir = await resolveSafeContainedPath(options.baseDir, {
    allowedRoots: [options.internalPath],
    deniedRoots: options.strictDeniedRoots,
    strictChild: true,
  });
  const safeStageDir =
    safeBaseDir === undefined
      ? undefined
      : await resolveSafeContainedPath(options.stageDir, {
          allowedRoots: [safeBaseDir],
          deniedRoots: options.strictDeniedRoots,
          strictChild: true,
        });
  if (safeBaseDir === undefined || safeStageDir === undefined) {
    throw new ExecutionBoundaryError(options.errorMessage, options.agentName, 'unsafe-staging-dir');
  }
  return { safeBaseDir, safeStageDir };
}

async function allocateRuntimeTmpDir(): Promise<{
  readonly runtimeTmpDir: string;
  readonly onDispose: () => Promise<void>;
}> {
  const runtimeTmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'shannon-enclave-tmp-'));
  await fs.mkdir(path.join(runtimeTmpDir, '.cache'), { recursive: true, mode: 0o700 });
  await fs.mkdir(path.join(runtimeTmpDir, '.config'), { recursive: true, mode: 0o700 });
  await fs.chmod(runtimeTmpDir, 0o700).catch(() => undefined);
  return {
    runtimeTmpDir,
    onDispose: async () => {
      await fs.rm(runtimeTmpDir, { recursive: true, force: true }).catch(() => undefined);
    },
  };
}

async function createEnclavePlaywrightConfig(parentTmpDir: string): Promise<{
  readonly configDir: string;
  readonly configPath: string;
  readonly bindMount: { readonly source: string; readonly target: string; readonly readOnly: true };
  readonly env: Record<string, string>;
}> {
  const { configDir, configPath } = await writePrivatePlaywrightStealthConfig(parentTmpDir);
  return {
    configDir,
    configPath,
    bindMount: { source: configDir, target: configDir, readOnly: true },
    env: {
      PLAYWRIGHT_MCP_CONFIG: configPath,
      PLAYWRIGHT_CLI_CONFIG: configPath,
      PLAYWRIGHT_CHROMIUM_SANDBOX: 'false',
    },
  };
}

function runtimeTmpEnv(baseEnv?: Readonly<Record<string, string>>): Record<string, string> {
  return {
    HOME: '/tmp',
    TMPDIR: '/tmp',
    XDG_CACHE_HOME: '/tmp/.cache',
    XDG_CONFIG_HOME: '/tmp/.config',
    ...baseEnv,
  };
}

async function resolveSafeAuthStateReadable(
  authStatePath: string,
  internalPath: string,
  deniedRoots: readonly string[],
): Promise<string | undefined> {
  if (!(await fileExists(authStatePath))) return undefined;
  return resolveSafeContainedPath(authStatePath, {
    allowedRoots: [internalPath],
    deniedRoots,
    strictChild: true,
  });
}

async function collectCommonAuxWritableDirs(
  deliverablesPath: string,
  repoPath: string,
  deniedRoots: readonly string[],
  includeScratchpad: boolean,
  includePlaywright: boolean,
): Promise<string[]> {
  const writableDirs: string[] = [];
  const shannonRoot = path.dirname(path.resolve(deliverablesPath));
  if (shannonRoot === path.resolve(repoPath)) return writableDirs;

  if (includeScratchpad) {
    const safeScratchpad = await tryEnsureSafeWritableDir(path.join(shannonRoot, 'scratchpad'), repoPath, deniedRoots);
    if (safeScratchpad !== undefined) writableDirs.push(safeScratchpad);
  }
  if (includePlaywright) {
    const safePlaywright = await tryEnsureSafeWritableDir(
      path.join(shannonRoot, '.playwright-cli'),
      repoPath,
      deniedRoots,
    );
    if (safePlaywright !== undefined) writableDirs.push(safePlaywright);
  }
  return writableDirs;
}

function boundaryAgentName(request: ExecutionBoundaryRequest): string {
  switch (request.mode) {
    case 'report':
      return 'report';
    case 'auth-validation':
      return 'validate-authentication';
    case 'analysis':
    case 'single-exploit':
    case 'sharded-exploit':
      return request.agentName;
  }
}

function unavailableReasonForMode(mode: ExecutionBoundaryRequest['mode']): string {
  switch (mode) {
    case 'analysis':
      return 'analysis-lane-boundary-unavailable';
    case 'single-exploit':
      return 'exploit-lane-boundary-unavailable';
    case 'sharded-exploit':
      return 'sharded-lane-boundary-unavailable';
    case 'report':
      return 'report-lane-boundary-unavailable';
    case 'auth-validation':
      return 'auth-validation-lane-boundary-unavailable';
  }
}

const RESERVED_MASK_ROOTS = new Set([
  '/',
  '/app',
  '/tmp',
  '/private',
  '/private/tmp',
  '/var',
  '/etc',
  '/usr',
  '/bin',
  '/sbin',
  '/lib',
  '/lib64',
  '/opt',
  '/home',
  '/Users',
  '/root',
  '/srv',
  '/repos',
]);

async function realOrResolvedPath(target: string): Promise<string> {
  try {
    return await fs.realpath(target);
  } catch {
    return path.resolve(target);
  }
}

function isEqualOrAncestor(ancestor: string, descendant: string): boolean {
  const rel = path.relative(path.resolve(ancestor), path.resolve(descendant));
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

function safeToMaskDir(candidate: string, protectedRoots: readonly string[]): boolean {
  const resolved = path.resolve(candidate);
  if (resolved === path.parse(resolved).root) return false;
  if (RESERVED_MASK_ROOTS.has(resolved)) return false;
  return !protectedRoots.some((root) => isEqualOrAncestor(resolved, root));
}

/**
 * Collect every directory tree that `bwrap` must mask with an empty tmpfs:
 *   1. the repository's `.shannon/deliverables` mount;
 *   2. `lane-private` when active or preserved on disk;
 *   3. the host-side `internalPath` (`/app/workspaces/<ws>/.shannon`) — plus its workspace and
 *      workspaces container roots when disjoint from `repoPath`/cwd/home/tmp — so an instance's
 *      shell cannot read `deliverables`, `session.json`, or sibling workspaces through the second
 *      bind-mount alias (`/app/workspaces/<ws>/.shannon/deliverables`).
 */
async function collectMaskedDirs(
  request: ExecutionBoundaryRequest,
  privateRoot: string,
  includePrivateRoot: boolean,
): Promise<string[]> {
  const [resolvedRepo, realRepo, resolvedCwd, realCwd, resolvedHome, realHome, resolvedTmp, realTmp] =
    await Promise.all([
      path.resolve(request.repoPath),
      realOrResolvedPath(request.repoPath),
      path.resolve(process.cwd()),
      realOrResolvedPath(process.cwd()),
      path.resolve(os.homedir()),
      realOrResolvedPath(os.homedir()),
      path.resolve(os.tmpdir()),
      realOrResolvedPath(os.tmpdir()),
    ]);
  const protectedRoots = Array.from(
    new Set([resolvedRepo, realRepo, resolvedCwd, realCwd, resolvedHome, realHome, resolvedTmp, realTmp]),
  );

  const candidates: string[] = [];
  for (const dirCandidate of new Set([
    path.resolve(request.deliverablesDir),
    await realOrResolvedPath(request.deliverablesDir),
  ])) {
    if (await fileExists(dirCandidate)) candidates.push(dirCandidate);
  }
  if (includePrivateRoot) {
    for (const privCandidate of new Set([path.resolve(privateRoot), await realOrResolvedPath(privateRoot)])) {
      if (await fileExists(privCandidate)) candidates.push(privCandidate);
    }
  }

  const internalVariants = Array.from(
    new Set([path.resolve(request.internalPath), await realOrResolvedPath(request.internalPath)]),
  );
  for (const internalDir of internalVariants) {
    if ((await fileExists(internalDir)) && safeToMaskDir(internalDir, protectedRoots)) {
      candidates.push(internalDir);
    }
    if (path.basename(internalDir) === '.shannon') {
      const workspaceDir = path.dirname(internalDir);
      if ((await fileExists(workspaceDir)) && safeToMaskDir(workspaceDir, protectedRoots)) {
        candidates.push(workspaceDir);
      }
      const workspacesRoot = path.dirname(workspaceDir);
      if ((await fileExists(workspacesRoot)) && safeToMaskDir(workspacesRoot, protectedRoots)) {
        candidates.push(workspacesRoot);
      }
    }
  }

  return normalizeMaskedDirs(candidates);
}

/**
 * Resolve both the kernel `bwrap` mount specification and the in-process tool policy for a task
 * from a single validated real-path manifest. Returns `undefined` when confinement is unnecessary
 * (unsharded run with no leftover `lane-private` directory).
 */
export async function resolveExecutionBoundary(
  request: ExecutionBoundaryRequest,
): Promise<ResolvedExecutionBoundary | undefined> {
  const privateRoot = request.mode === 'sharded-exploit' ? request.privateRoot : lanePrivateRoot(request.internalPath);
  const privateExists = await fileExists(privateRoot);

  if (request.mode !== 'sharded-exploit' && !request.sharded && !privateExists) {
    return undefined;
  }

  let capability: LaneEnclaveCapability;
  if ('capability' in request && request.capability !== undefined) {
    capability = request.capability;
  } else {
    const probe = await probeLaneEnclave();
    const gate = laneEnclaveRequirement({ instances: 1, sharded: true, probe });
    if (gate.refusal !== undefined || !probe.available || probe.capability === undefined) {
      throw new ExecutionBoundaryError(
        gate.refusal ?? 'Lane boundary probe failed.',
        boundaryAgentName(request),
        unavailableReasonForMode(request.mode),
      );
    }
    capability = probe.capability;
    request.logger.info(`${request.mode} lane enclosure capability`, {
      agentName: boundaryAgentName(request),
      privateExists,
      pidNamespace: capability.pidNamespace,
      privateProc: capability.privateProc,
    });
  }

  const internalDeliverablesDir = path.join(path.resolve(request.internalPath), 'deliverables');
  const strictDeniedRoots = [privateRoot, internalDeliverablesDir];
  const deniedRoots = [request.internalPath, privateRoot, internalDeliverablesDir];
  const maskedDirs = await collectMaskedDirs(request, privateRoot, request.mode === 'sharded-exploit' || privateExists);

  if (request.mode === 'sharded-exploit') {
    const safeInstanceDir = await resolveSafeContainedPath(request.instanceDir, {
      allowedRoots: [privateRoot],
      strictChild: true,
    });
    if (safeInstanceDir === undefined) {
      throw new ExecutionBoundaryError(
        'Refused to mount sharded instance directory: path is a symlink or escapes lane-private root.',
        request.agentName,
        'unsafe-instance-dir',
      );
    }
    const safeInstanceQueue = await resolveSafeContainedPath(request.instanceQueue, {
      allowedRoots: [safeInstanceDir],
      strictChild: true,
    });
    if (safeInstanceQueue === undefined) {
      throw new ExecutionBoundaryError(
        'Refused to mount sharded instance queue: path is a symlink or escapes its private instance directory.',
        request.agentName,
        'unsafe-queue-mount',
      );
    }

    const bindMounts: { readonly source: string; readonly target: string; readonly readOnly?: boolean }[] = [];
    const readablePaths: string[] = [];
    const readableFiles: string[] = [];
    const readableDirs: string[] = [];
    const allowedExternalRoots: string[] = [];

    // Snapshot read-only deliverable/auth inputs in a fresh container-local temp dir (never
    // inside host-mounted `safeInstanceDir`) so VirtioFS stays fast and overlapping `TRY_CANCEL`
    // attempts never collide on `inputs/`.
    const inputsDir = await fs.mkdtemp(path.join(os.tmpdir(), 'shannon-enclave-inputs-'));
    const deliverableInputsDir = path.join(inputsDir, 'deliverables');
    let onDispose: (() => Promise<void>) | undefined = async () => {
      await fs.rm(inputsDir, { recursive: true, force: true }).catch(() => undefined);
    };
    try {
      await fs.mkdir(deliverableInputsDir, { recursive: true, mode: 0o700 });

      const instanceScratchpadDir = path.join(safeInstanceDir, 'scratchpad');
      const safeScratchpadDir = await tryEnsureSafeWritableDir(instanceScratchpadDir, safeInstanceDir, []);
      if (safeScratchpadDir === undefined) {
        throw new ExecutionBoundaryError(
          'Refused to mount instance scratchpad directory: path is a symlink or escapes instance private root.',
          request.agentName,
          'unsafe-aux-mount',
        );
      }

      const safeDeliverableFiles = await collectSafeReadableFiles(
        LANE_SHARED_DELIVERABLES,
        request.deliverablesDir,
        deniedRoots,
      );
      for (const srcFile of safeDeliverableFiles) {
        const dstFile = path.join(deliverableInputsDir, path.basename(srcFile));
        await fs.copyFile(srcFile, dstFile);
        await fs.chmod(dstFile, 0o444).catch(() => undefined);
        bindMounts.push({ source: dstFile, target: srcFile, readOnly: true });
      }

      for (const subdirName of [PRE_RECON_SCHEMAS_DIRNAME, PRE_RECON_CODEMAP_DIRNAME]) {
        const safeSubdir = await resolveSafeDeliverablesSubdir(request.deliverablesDir, subdirName, deniedRoots);
        if (safeSubdir !== undefined) {
          readableDirs.push(safeSubdir);
          const dstSubdir = path.join(deliverableInputsDir, subdirName);
          await copyDirRegularFiles(safeSubdir, dstSubdir);
          bindMounts.push({ source: dstSubdir, target: safeSubdir, readOnly: true });
        }
      }
      const safeAuth = await resolveSafeAuthStateReadable(request.authStatePath, request.internalPath, strictDeniedRoots);
      if (safeAuth !== undefined) {
        readableFiles.push(safeAuth);
        const dstAuth = path.join(inputsDir, path.basename(safeAuth));
        await fs.copyFile(safeAuth, dstAuth);
        await fs.chmod(dstAuth, 0o400).catch(() => undefined);
        bindMounts.push({ source: dstAuth, target: safeAuth, readOnly: true });
      }
      await appendPlaywrightSkillReadables(readablePaths, readableDirs, readableFiles, allowedExternalRoots);
      const instancePlaywrightDir = path.join(safeInstanceDir, '.playwright-cli');
      const safeInstancePlaywrightDir = await tryEnsureSafeWritableDir(instancePlaywrightDir, safeInstanceDir, []);
      if (safeInstancePlaywrightDir === undefined) {
        throw new ExecutionBoundaryError(
          'Refused to mount instance Playwright output directory: path is a symlink or escapes instance private root.',
          request.agentName,
          'unsafe-aux-mount',
        );
      }
      const enclavePlaywright = await createEnclavePlaywrightConfig(inputsDir);
      readableDirs.push(enclavePlaywright.configDir);
      bindMounts.push(enclavePlaywright.bindMount);
      const { runtimeTmpDir, onDispose: disposeRuntimeTmp } = await allocateRuntimeTmpDir();
      onDispose = async () => {
        await disposeRuntimeTmp();
        await fs.rm(inputsDir, { recursive: true, force: true }).catch(() => undefined);
      };

      const policy = await laneToolPolicy({
        repositoryRoot: request.repoPath,
        deliverablesDir: request.deliverablesDir,
        privateDir: safeInstanceDir,
        ownQueuePath: safeInstanceQueue,
        readableFiles,
        readableDirs,
        allowedExternalRoots,
        deniedRoots,
        externalDeniedRoots: strictDeniedRoots,
        deniedWriteRoots: [inputsDir],
      });
      return {
        boundary: createLaneSessionBoundary({
          cwd: request.repoPath,
          policy,
          enclosure: {
            repositoryRoot: request.repoPath,
            maskedDirs,
            privateDir: safeInstanceDir,
            readablePaths,
            bindMounts,
            runtimeTmpDir,
            env: runtimeTmpEnv({
              PLAYWRIGHT_MCP_OUTPUT_DIR: safeInstancePlaywrightDir,
              ...enclavePlaywright.env,
            }),
            capability,
          },
          onDispose,
        }),
      };
    } catch (error) {
      await onDispose?.().catch(() => undefined);
      throw error;
    }
  }

  if (request.mode === 'analysis') {
    const allowedDeliverables: readonly string[] =
      request.agentName === 'pre-recon'
        ? []
        : request.agentName === 'recon'
          ? ['pre_recon_deliverable.md']
          : ['pre_recon_deliverable.md', 'recon_deliverable.md'];

    const readablePaths = await collectSafeReadableFiles(allowedDeliverables, request.deliverablesDir, deniedRoots);
    const readableFiles: string[] = [];
    const readableDirs: string[] = [];
    const allowedExternalRoots: string[] = [];
    const safeAuth = await resolveSafeAuthStateReadable(request.authStatePath, request.internalPath, strictDeniedRoots);
    if (safeAuth !== undefined) {
      readablePaths.push(safeAuth);
      readableFiles.push(safeAuth);
    }
    const allowPlaywright = request.allowPlaywright ?? request.agentName !== 'pre-recon';
    const allowSchemasWrite = request.allowSchemasWrite ?? request.agentName === 'pre-recon';

    if (allowPlaywright) {
      await appendPlaywrightSkillReadables(readablePaths, readableDirs, readableFiles, allowedExternalRoots);
    }

    const writableDirs: string[] = [];
    const schemasDir = path.join(request.deliverablesDir, PRE_RECON_SCHEMAS_DIRNAME);
    let cleanupEmptyDir: string | undefined;

    if (allowSchemasWrite) {
      const schemasExisted = await fileExists(schemasDir);
      const safeSchemasDir = await tryEnsureSafeWritableDir(schemasDir, request.deliverablesDir, deniedRoots);
      if (safeSchemasDir === undefined) {
        throw new ExecutionBoundaryError(
          'Refused to mount pre-recon schemas directory: path is a symlink or escapes the deliverables directory.',
          request.agentName,
          'unsafe-aux-mount',
        );
      }
      writableDirs.push(safeSchemasDir);
      if (!schemasExisted) cleanupEmptyDir = safeSchemasDir;
    } else if (request.agentName !== 'pre-recon') {
      const safeSchemasDir = await resolveSafeDeliverablesSubdir(
        request.deliverablesDir,
        PRE_RECON_SCHEMAS_DIRNAME,
        deniedRoots,
      );
      if (safeSchemasDir !== undefined) {
        readableDirs.push(safeSchemasDir);
        readablePaths.push(safeSchemasDir);
      }
    }
    const safeCodemapDir = await resolveSafeDeliverablesSubdir(
      request.deliverablesDir,
      PRE_RECON_CODEMAP_DIRNAME,
      deniedRoots,
    );
    if (safeCodemapDir !== undefined) {
      readableDirs.push(safeCodemapDir);
      readablePaths.push(safeCodemapDir);
    }

    const auxWritableDirs = await collectCommonAuxWritableDirs(
      request.deliverablesDir,
      request.repoPath,
      deniedRoots,
      true,
      allowPlaywright,
    );
    writableDirs.push(...auxWritableDirs);
    const { runtimeTmpDir, onDispose: disposeRuntimeTmp } = await allocateRuntimeTmpDir();
    let enclaveConfigTmpDir: string | undefined;
    const onDispose = async () => {
      await disposeRuntimeTmp();
      if (enclaveConfigTmpDir !== undefined) {
        await fs.rm(enclaveConfigTmpDir, { recursive: true, force: true }).catch(() => undefined);
      }
    };
    try {
      const bindMounts: { readonly source: string; readonly target: string; readonly readOnly?: boolean }[] = [];
      const envOverrides: Record<string, string> = {};
      if (allowPlaywright) {
        enclaveConfigTmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'shannon-enclave-pw-'));
        const enclavePlaywright = await createEnclavePlaywrightConfig(enclaveConfigTmpDir);
        readableDirs.push(enclavePlaywright.configDir);
        bindMounts.push(enclavePlaywright.bindMount);
        Object.assign(envOverrides, enclavePlaywright.env);
        const pwOut = auxWritableDirs.find((dir) => path.basename(dir) === '.playwright-cli');
        if (pwOut !== undefined) envOverrides.PLAYWRIGHT_MCP_OUTPUT_DIR = pwOut;
      }
      const policy = await laneToolPolicy({
        repositoryRoot: request.repoPath,
        deliverablesDir: request.deliverablesDir,
        allowedDeliverables,
        readableFiles,
        readableDirs,
        writableDirs,
        allowedExternalRoots,
        deniedRoots,
        externalDeniedRoots: strictDeniedRoots,
        ...(enclaveConfigTmpDir !== undefined && { deniedWriteRoots: [enclaveConfigTmpDir] }),
      });
      const boundary = createLaneSessionBoundary({
        cwd: request.repoPath,
        policy,
        enclosure: {
          repositoryRoot: request.repoPath,
          maskedDirs,
          writableDirs,
          readablePaths,
          ...(bindMounts.length > 0 && { bindMounts }),
          runtimeTmpDir,
          env: runtimeTmpEnv(envOverrides),
          capability,
        },
        onDispose,
      });
      return cleanupEmptyDir === undefined ? { boundary } : { boundary, cleanupEmptyDir };
    } catch (error) {
      await onDispose().catch(() => undefined);
      throw error;
    }
  }

  if (request.mode === 'single-exploit') {
    const safeQueuePath = await resolveSafeContainedPath(request.queuePath, {
      allowedRoots: [request.deliverablesDir],
      deniedRoots,
      strictChild: true,
    });
    if (safeQueuePath === undefined) {
      throw new ExecutionBoundaryError(
        'Refused to mount exploitation queue: path is a symlink or escapes the deliverables directory.',
        request.agentName,
        'unsafe-queue-mount',
      );
    }

    const readablePaths: string[] = [
      safeQueuePath,
      ...(await collectSafeReadableFiles(LANE_SHARED_DELIVERABLES, request.deliverablesDir, deniedRoots)),
    ];
    const readableDirs: string[] = [];
    const allowedExternalRoots: string[] = [];
    for (const subdirName of [PRE_RECON_SCHEMAS_DIRNAME, PRE_RECON_CODEMAP_DIRNAME]) {
      const safeSubdir = await resolveSafeDeliverablesSubdir(request.deliverablesDir, subdirName, deniedRoots);
      if (safeSubdir !== undefined) {
        readableDirs.push(safeSubdir);
        readablePaths.push(safeSubdir);
      }
    }
    const readableFiles: string[] = [];
    const safeAuth = await resolveSafeAuthStateReadable(request.authStatePath, request.internalPath, strictDeniedRoots);
    if (safeAuth !== undefined) {
      readablePaths.push(safeAuth);
      readableFiles.push(safeAuth);
    }
    await appendPlaywrightSkillReadables(readablePaths, readableDirs, readableFiles, allowedExternalRoots);

    const writableDirs = await collectCommonAuxWritableDirs(
      request.deliverablesDir,
      request.repoPath,
      deniedRoots,
      true,
      true,
    );
    const { runtimeTmpDir, onDispose: disposeRuntimeTmp } = await allocateRuntimeTmpDir();
    let enclaveConfigTmpDir: string | undefined;
    const onDispose = async () => {
      await disposeRuntimeTmp();
      if (enclaveConfigTmpDir !== undefined) {
        await fs.rm(enclaveConfigTmpDir, { recursive: true, force: true }).catch(() => undefined);
      }
    };
    try {
      enclaveConfigTmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'shannon-enclave-pw-'));
      const enclavePlaywright = await createEnclavePlaywrightConfig(enclaveConfigTmpDir);
      readableDirs.push(enclavePlaywright.configDir);
      const bindMounts = [enclavePlaywright.bindMount];
      const pwOut = writableDirs.find((dir) => path.basename(dir) === '.playwright-cli');
      const policy = await laneToolPolicy({
        repositoryRoot: request.repoPath,
        deliverablesDir: request.deliverablesDir,
        ownQueuePath: safeQueuePath,
        readableFiles,
        readableDirs,
        writableDirs,
        allowedExternalRoots,
        deniedRoots,
        externalDeniedRoots: strictDeniedRoots,
        deniedWriteRoots: [enclaveConfigTmpDir],
      });
      return {
        boundary: createLaneSessionBoundary({
          cwd: request.repoPath,
          policy,
          enclosure: {
            repositoryRoot: request.repoPath,
            maskedDirs,
            writableDirs,
            readablePaths,
            bindMounts,
            runtimeTmpDir,
            env: runtimeTmpEnv({
              ...enclavePlaywright.env,
              ...(pwOut !== undefined && { PLAYWRIGHT_MCP_OUTPUT_DIR: pwOut }),
            }),
            capability,
          },
          onDispose,
        }),
      };
    } catch (error) {
      await onDispose().catch(() => undefined);
      throw error;
    }
  }

  if (request.mode === 'report') {
    const { safeBaseDir: safeMetaBaseDir, safeStageDir: safeMetaDir } = await resolveTwoLevelStageDir({
      baseDir: request.reportMetaBaseDir,
      stageDir: request.reportMetaDir,
      internalPath: request.internalPath,
      strictDeniedRoots,
      agentName: 'report',
      errorMessage: 'Refused to mount report staging directory: path is a symlink or escapes session internal root.',
    });

    const readablePaths = await collectSafeReadableFiles(
      REPORT_ALLOWED_DELIVERABLES,
      request.deliverablesDir,
      deniedRoots,
    );
    const readableDirs: string[] = [];
    const safeCodemapDir = await resolveSafeDeliverablesSubdir(
      request.deliverablesDir,
      PRE_RECON_CODEMAP_DIRNAME,
      deniedRoots,
    );
    if (safeCodemapDir !== undefined) {
      readableDirs.push(safeCodemapDir);
      readablePaths.push(safeCodemapDir);
    }
    const { runtimeTmpDir, onDispose } = await allocateRuntimeTmpDir();
    try {
      const policy = await laneToolPolicy({
        repositoryRoot: request.repoPath,
        deliverablesDir: request.deliverablesDir,
        allowedDeliverables: REPORT_ALLOWED_DELIVERABLES,
        readableDirs,
        writableDirs: [safeMetaDir],
        allowedExternalRoots: [safeMetaBaseDir],
        deniedRoots,
        externalDeniedRoots: strictDeniedRoots,
      });
      return {
        boundary: createLaneSessionBoundary({
          cwd: request.repoPath,
          policy,
          enclosure: {
            repositoryRoot: request.repoPath,
            maskedDirs,
            writableDirs: [safeMetaDir],
            readablePaths,
            runtimeTmpDir,
            env: runtimeTmpEnv({ SHANNON_REPORT_META_DIR: safeMetaDir }),
            capability,
          },
          onDispose,
        }),
      };
    } catch (error) {
      await onDispose().catch(() => undefined);
      throw error;
    }
  }

  // mode === 'auth-validation'
  const { safeBaseDir: safeAuthBaseDir, safeStageDir: safeAuthStageDir } = await resolveTwoLevelStageDir({
    baseDir: request.authStageBaseDir,
    stageDir: request.authStageDir,
    internalPath: request.internalPath,
    strictDeniedRoots,
    agentName: 'validate-authentication',
    errorMessage:
      'Refused to mount authentication staging directory: path is a symlink or escapes session internal root.',
  });

  const writableDirs: string[] = [
    safeAuthStageDir,
    ...(await collectCommonAuxWritableDirs(request.deliverablesDir, request.repoPath, deniedRoots, false, true)),
  ];
  const readablePaths: string[] = [];
  const readableFiles: string[] = [];
  const readableDirs: string[] = [];
  const allowedExternalRoots: string[] = [safeAuthBaseDir];
  await appendPlaywrightSkillReadables(readablePaths, readableDirs, readableFiles, allowedExternalRoots);
  const { runtimeTmpDir, onDispose: disposeRuntimeTmp } = await allocateRuntimeTmpDir();
  let enclaveConfigTmpDir: string | undefined;
  const onDispose = async () => {
    await disposeRuntimeTmp();
    if (enclaveConfigTmpDir !== undefined) {
      await fs.rm(enclaveConfigTmpDir, { recursive: true, force: true }).catch(() => undefined);
    }
  };
  try {
    enclaveConfigTmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'shannon-enclave-pw-'));
    const enclavePlaywright = await createEnclavePlaywrightConfig(enclaveConfigTmpDir);
    readableDirs.push(enclavePlaywright.configDir);
    const bindMounts = [enclavePlaywright.bindMount];
    const pwOut = writableDirs.find((dir) => path.basename(dir) === '.playwright-cli');
    const policy = await laneToolPolicy({
      repositoryRoot: request.repoPath,
      deliverablesDir: request.deliverablesDir,
      allowedDeliverables: [],
      readableFiles,
      readableDirs,
      writableDirs,
      allowedExternalRoots,
      deniedRoots,
      externalDeniedRoots: strictDeniedRoots,
      deniedWriteRoots: [enclaveConfigTmpDir],
    });
    return {
      boundary: createLaneSessionBoundary({
        cwd: request.repoPath,
        policy,
        enclosure: {
          repositoryRoot: request.repoPath,
          maskedDirs,
          writableDirs,
          readablePaths,
          bindMounts,
          runtimeTmpDir,
          env: runtimeTmpEnv({
            ...enclavePlaywright.env,
            ...(pwOut !== undefined && { PLAYWRIGHT_MCP_OUTPUT_DIR: pwOut }),
          }),
          capability,
        },
        onDispose,
      }),
    };
  } catch (error) {
    await onDispose().catch(() => undefined);
    throw error;
  }
}
