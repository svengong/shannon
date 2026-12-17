// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

import { createHash } from 'node:crypto';
import { execFile, spawn, type ChildProcess } from 'node:child_process';
import fs from 'node:fs';
import { cp, mkdir, rm, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import type { MockFixtureSource, StudioLlmModelOption, StudioRunEvent } from '@shannon/contracts';
import { sliceQueueByTargetIds } from '@shannon/worker/layers/l2-queue';
import { prepareFixtureViewDir } from '@shannon/worker/services/branch-manager';
import { readWorkerStatus, type WorkerStatus } from './run-integrity.js';
import type { StudioRunStore } from './run-store.js';

const execFileAsync = promisify(execFile);

export interface ManagedMockLlmHandle {
  readonly port: number;
  readonly modelsConfigPath: string;
  readonly fixtureDir: string;
  readonly logFilePath: string;
  readonly stop: () => Promise<void>;
}

function findRepoRoot(): string {
  const fromHere = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');
  if (fs.existsSync(path.join(fromHere, 'pnpm-workspace.yaml'))) return fromHere;
  return process.cwd();
}

function loadDotEnvPairs(repoRoot: string): Record<string, string> {
  const envPath = path.join(repoRoot, '.env');
  if (!fs.existsSync(envPath)) return {};
  const out: Record<string, string> = {};
  for (const rawLine of fs.readFileSync(envPath, 'utf8').split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const eq = line.indexOf('=');
    if (eq <= 0) continue;
    const key = line.slice(0, eq).trim();
    let val = line.slice(eq + 1).trim();
    if (
      (val.startsWith('"') && val.endsWith('"') && val.length >= 2) ||
      (val.startsWith("'") && val.endsWith("'") && val.length >= 2)
    ) {
      val = val.slice(1, -1);
    }
    out[key] = val;
  }
  return out;
}

/** Start a scoped `tools/mock-llm-server.mjs` process bound to an ephemeral port and write a Docker-reachable models.json. */
export async function startManagedMockLlm(options: {
  readonly repoRoot?: string;
  readonly workspacesDir: string;
  readonly runStore: StudioRunStore;
  readonly runId: string;
  readonly fixture: MockFixtureSource;
  readonly emit: (level: StudioRunEvent['level'], message: string, stage?: string) => void;
}): Promise<ManagedMockLlmHandle> {
  const repoRoot = options.repoRoot ?? findRepoRoot();
  const mockScript = path.join(repoRoot, 'tools', 'mock-llm-server.mjs');
  if (!fs.existsSync(mockScript)) {
    throw new Error(`Zero-LLM mock server script not found: ${mockScript}`);
  }

  const runDir = options.runStore.runDir(options.runId);
  await mkdir(runDir, { recursive: true });
  const fixtureStageDir = path.join(runDir, 'fixture-view');

  const sourceDelivOverride = options.fixture.run_id
    ? options.runStore.runDeliverablesDir(options.fixture.run_id)
    : undefined;
  const sourceCapellaOverride = options.fixture.run_id
    ? options.runStore.runCapellaDir(options.fixture.run_id)
    : undefined;

  const fixtureDir = await prepareFixtureViewDir({
    workspacesDir: options.workspacesDir,
    workspace: options.fixture.workspace,
    branchId: options.fixture.branch_id,
    stagingDir: fixtureStageDir,
    ...(sourceDelivOverride !== undefined && { sourceDelivOverride }),
    ...(sourceCapellaOverride !== undefined && { sourceCapellaOverride }),
  });

  const logFilePath = path.join(runDir, 'mock-llm.ndjson');
  const child = spawn(
    process.execPath,
    [mockScript, '--fixture-dir', fixtureDir, '--host', '0.0.0.0', '--port', '0', '--log-file', logFilePath],
    { cwd: repoRoot, stdio: ['ignore', 'pipe', 'pipe'] },
  );

  let stderr = '';
  child.stderr.on('data', (chunk) => {
    stderr += chunk.toString();
  });

  const port = await new Promise<number>((resolve, reject) => {
    const timer = setTimeout(
      () => reject(new Error(`Mock LLM server startup timeout: ${stderr}`)),
      15_000,
    );
    let buf = '';
    child.stdout.on('data', (chunk) => {
      buf += chunk.toString();
      for (const line of buf.split(/\r?\n/)) {
        if (!line.trim()) continue;
        try {
          const parsed = JSON.parse(line) as { status?: string; port?: number };
          if (parsed.status === 'listening' && typeof parsed.port === 'number') {
            clearTimeout(timer);
            resolve(parsed.port);
            return;
          }
        } catch {
          // Ignore non-JSON lines.
        }
      }
    });
    child.once('exit', (code) => {
      clearTimeout(timer);
      reject(new Error(`Mock LLM server exited early (${code}): ${stderr}`));
    });
  });

  const modelsConfigPath = path.join(runDir, 'mock-models.json');
  await writeFile(
    modelsConfigPath,
    JSON.stringify(
      {
        providers: {
          'mock-openai': {
            api: 'openai-completions',
            baseUrl: `http://host.docker.internal:${port}/v1`,
            apiKey: 'mock-key',
            models: [
              {
                id: 'mock-model',
                name: 'Studio Zero-LLM Mock Model',
                reasoning: true,
                input: ['text'],
                thinkingLevelMap: { off: 'none', minimal: null, low: 'low', medium: null, high: 'high', xhigh: null, max: 'max' },
                contextWindow: 200000,
                maxTokens: 32768,
                compat: {
                  supportsDeveloperRole: false,
                  supportsReasoningEffort: true,
                  maxTokensField: 'max_tokens',
                },
              },
            ],
          },
        },
      },
      null,
      2,
    ),
    'utf8',
  );

  options.emit(
    'info',
    `Zero-LLM mock server started on port ${port} (fixture=${options.fixture.workspace}/${options.fixture.branch_id})`,
    'setup',
  );

  const stop = async (): Promise<void> => {
    if (!child.killed && child.exitCode === null) {
      child.kill('SIGTERM');
      await new Promise<void>((resolve) => {
        const t = setTimeout(() => {
          try {
            child.kill('SIGKILL');
          } catch {
            // ignore
          }
          resolve();
        }, 3_000);
        child.once('exit', () => {
          clearTimeout(t);
          resolve();
        });
      });
    }
    await rm(fixtureStageDir, { recursive: true, force: true }).catch(() => undefined);
  };

  return { port, modelsConfigPath, fixtureDir, logFilePath, stop };
}

async function ensureDockerAndTemporal(
  repoRoot: string,
  emit: (level: StudioRunEvent['level'], message: string, stage?: string) => void,
  signal: AbortSignal,
): Promise<void> {
  await execFileAsync('docker', ['info'], { signal, timeout: 10_000 });
  try {
    const { stdout } = await execFileAsync(
      'docker',
      ['exec', 'shannon-temporal', 'temporal', 'operator', 'cluster', 'health', '--address', 'localhost:7233'],
      { signal, timeout: 10_000 },
    );
    if (stdout.includes('SERVING')) return;
  } catch {
    signal.throwIfAborted();
    // Fall through to compose up.
  }

  emit('info', 'Starting shannon-temporal via docker compose...', 'setup');
  const composeFile = path.join(repoRoot, 'docker-compose.yml');
  await execFileAsync('docker', ['compose', '-f', composeFile, 'up', '-d'], { cwd: repoRoot, signal, timeout: 60_000 });
  for (let i = 0; i < 20; i++) {
    try {
      const { stdout } = await execFileAsync(
        'docker',
        ['exec', 'shannon-temporal', 'temporal', 'operator', 'cluster', 'health', '--address', 'localhost:7233'],
        { signal, timeout: 5_000 },
      );
      if (stdout.includes('SERVING')) return;
    } catch {
      // keep polling
    }
    await sleep(1_500, undefined, { signal });
  }
  throw new Error('shannon-temporal did not become SERVING in time');
}

export interface DockerRunnerExecutionInput {
  readonly runId: string;
  readonly containerName: string;
  readonly studioSessionId: string;
  readonly workspacesDir: string;
  readonly sourceWorkspaceDir: string;
  readonly deliverablesDir: string;
  readonly capellaSourceDir?: string;
  readonly overridesDir?: string;
  readonly webUrl?: string;
  readonly repoPath?: string;
  readonly configPath?: string;
  readonly entryStage: string;
  readonly stopAfterStage: string;
  readonly targetClasses?: readonly string[];
  readonly targetIdsByClass?: Readonly<Record<string, readonly string[]>>;
  readonly mergeStrategy?: string;
  readonly l0Subtasks?: readonly string[];
  readonly includeCapella?: boolean;
  readonly useCapellaSarif?: boolean;
  readonly triggerL4After?: boolean;
  readonly llmBackend: 'real' | 'zero_llm';
  readonly llmModel?: string;
  readonly mockFixture?: MockFixtureSource;
  readonly concurrency?: Readonly<Record<string, number>>;
  readonly runStore: StudioRunStore;
  readonly signal: AbortSignal;
  readonly emit: (level: StudioRunEvent['level'], message: string, stage?: string) => void;
}

const EXTRA_PROVIDER_KEY_ENVS = [
  'ANTHROPIC_API_KEY',
  'OPENAI_API_KEY',
  'OPENROUTER_API_KEY',
  'GEMINI_API_KEY',
  'DEEPSEEK_API_KEY',
] as const;

interface RawModelsJsonModel {
  readonly id?: unknown;
  readonly name?: unknown;
  readonly reasoning?: unknown;
  readonly contextWindow?: unknown;
  readonly maxTokens?: unknown;
}

interface RawModelsJsonProvider {
  readonly baseUrl?: unknown;
  readonly apiKey?: unknown;
  readonly models?: readonly RawModelsJsonModel[];
}

interface RawModelsJson {
  readonly providers?: Readonly<Record<string, RawModelsJsonProvider>>;
}

function readModelsConfigJson(repoRoot: string): RawModelsJson | undefined {
  const modelsPath = path.join(repoRoot, 'models.json');
  if (!fs.existsSync(modelsPath)) return undefined;
  try {
    return JSON.parse(fs.readFileSync(modelsPath, 'utf8')) as RawModelsJson;
  } catch {
    return undefined;
  }
}

function splitModelProvider(spec?: string): string | undefined {
  if (!spec) return undefined;
  const idx = spec.indexOf(':');
  if (idx <= 0) return undefined;
  return spec.slice(0, idx).trim() || undefined;
}

/** Rewrite host-loopback LLM endpoint URLs so they resolve from inside the worker container. */
export function rewriteLocalhostForDocker(rawUrl: string): string {
  const trimmed = rawUrl.trim();
  if (!trimmed) return trimmed;
  try {
    const parsed = new URL(trimmed);
    const host = parsed.hostname.toLowerCase();
    if (host === '127.0.0.1' || host === 'localhost' || host === '::1' || host === '[::1]') {
      parsed.hostname = 'host.docker.internal';
      const formatted = parsed.toString();
      return !trimmed.endsWith('/') && formatted.endsWith('/') ? formatted.slice(0, -1) : formatted;
    }
    return trimmed;
  } catch {
    return trimmed;
  }
}

/** List configured LLM models from `<repoRoot>/models.json` and identify the active default spec. */
export function listConfiguredLlmModels(
  repoRoot: string = findRepoRoot(),
  processEnv: NodeJS.ProcessEnv = process.env,
): {
  readonly models: StudioLlmModelOption[];
  readonly default_model?: string;
} {
  const modelsJson = readModelsConfigJson(repoRoot);
  const dotEnv = loadDotEnvPairs(repoRoot);
  const configuredDefault = processEnv['SHANNON_AI_MODEL']?.trim() || dotEnv['SHANNON_AI_MODEL']?.trim();

  const rawOptions: Omit<StudioLlmModelOption, 'is_default'>[] = [];
  if (modelsJson?.providers && typeof modelsJson.providers === 'object') {
    for (const [providerId, provider] of Object.entries(modelsJson.providers)) {
      if (!provider || typeof provider !== 'object' || !Array.isArray(provider.models)) continue;
      const baseUrl = typeof provider.baseUrl === 'string' && provider.baseUrl.trim() ? provider.baseUrl.trim() : undefined;
      for (const model of provider.models) {
        if (!model || typeof model !== 'object' || typeof model.id !== 'string' || !model.id.trim()) continue;
        const modelId = model.id.trim();
        const spec = `${providerId}:${modelId}`;
        const name = typeof model.name === 'string' && model.name.trim() ? model.name.trim() : modelId;
        rawOptions.push({
          spec,
          provider: providerId,
          model_id: modelId,
          name,
          ...(baseUrl !== undefined && { base_url: baseUrl }),
          ...(typeof model.contextWindow === 'number' && { context_window: model.contextWindow }),
          ...(typeof model.maxTokens === 'number' && { max_tokens: model.maxTokens }),
          ...(typeof model.reasoning === 'boolean' && { reasoning: model.reasoning }),
        });
      }
    }
  }

  const defaultModel = configuredDefault || rawOptions[0]?.spec;
  const models: StudioLlmModelOption[] = rawOptions.map((item) => ({
    ...item,
    ...(defaultModel !== undefined && item.spec === defaultModel && { is_default: true }),
  }));

  if (configuredDefault && !models.some((m) => m.spec === configuredDefault)) {
    const provider = splitModelProvider(configuredDefault) ?? 'custom';
    const modelId = configuredDefault.slice(provider.length + 1);
    const envBase = processEnv['SHANNON_AI_BASE_URL']?.trim() || dotEnv['SHANNON_AI_BASE_URL']?.trim();
    models.unshift({
      spec: configuredDefault,
      provider,
      model_id: modelId,
      name: `${modelId} (.env)`,
      ...(envBase !== undefined && { base_url: envBase }),
      is_default: true,
    });
  }

  return {
    models,
    ...(defaultModel !== undefined && { default_model: defaultModel }),
  };
}

/**
 * Resolve worker LLM env vars (`SHANNON_AI_MODEL`, `SHANNON_AI_BASE_URL`, `SHANNON_AI_API_KEY`, etc.).
 * Prevents `.env` default provider base URL / API key from clobbering a differently selected provider in `models.json`.
 */
export function resolveConfiguredLlmEnv(
  repoRoot: string,
  requestedSpec?: string,
  processEnv: NodeJS.ProcessEnv = process.env,
): Record<string, string> {
  const dotEnv = loadDotEnvPairs(repoRoot);
  const modelsJson = readModelsConfigJson(repoRoot);
  const defaultSpec = processEnv['SHANNON_AI_MODEL']?.trim() || dotEnv['SHANNON_AI_MODEL']?.trim();
  const effectiveSpec = requestedSpec?.trim() || defaultSpec;

  const effectiveProvider = splitModelProvider(effectiveSpec);
  const defaultProvider = splitModelProvider(defaultSpec);
  const providerCfg = effectiveProvider ? modelsJson?.providers?.[effectiveProvider] : undefined;

  const envOut: Record<string, string> = {};
  for (const key of EXTRA_PROVIDER_KEY_ENVS) {
    const val = processEnv[key]?.trim() || dotEnv[key]?.trim();
    if (val) envOut[key] = val;
  }

  if (effectiveSpec) {
    envOut['SHANNON_AI_MODEL'] = effectiveSpec;
  }

  const crossProvider = Boolean(effectiveProvider && effectiveProvider !== defaultProvider);
  const cfgBaseUrl =
    typeof providerCfg?.baseUrl === 'string' && providerCfg.baseUrl.trim() ? providerCfg.baseUrl.trim() : undefined;
  const cfgApiKey =
    typeof providerCfg?.apiKey === 'string' &&
    providerCfg.apiKey.trim() &&
    providerCfg.apiKey.trim() !== 'YOUR_API_KEY'
      ? providerCfg.apiKey.trim()
      : undefined;

  if (crossProvider) {
    if (cfgBaseUrl) {
      envOut['SHANNON_AI_BASE_URL'] = rewriteLocalhostForDocker(cfgBaseUrl);
    }
    const resolvedKey = cfgApiKey ?? (providerCfg ? undefined : processEnv['SHANNON_AI_API_KEY']?.trim() || dotEnv['SHANNON_AI_API_KEY']?.trim());
    if (resolvedKey) {
      envOut['SHANNON_AI_API_KEY'] = resolvedKey;
    } else if (providerCfg) {
      const fallbackKey = processEnv['SHANNON_AI_API_KEY']?.trim() || dotEnv['SHANNON_AI_API_KEY']?.trim();
      if (fallbackKey) envOut['SHANNON_AI_API_KEY'] = fallbackKey;
    }
  } else {
    const baseUrl = processEnv['SHANNON_AI_BASE_URL']?.trim() || dotEnv['SHANNON_AI_BASE_URL']?.trim() || cfgBaseUrl;
    if (baseUrl) {
      envOut['SHANNON_AI_BASE_URL'] = rewriteLocalhostForDocker(baseUrl);
    }
    const apiKey = processEnv['SHANNON_AI_API_KEY']?.trim() || dotEnv['SHANNON_AI_API_KEY']?.trim() || cfgApiKey;
    if (apiKey) {
      envOut['SHANNON_AI_API_KEY'] = apiKey;
    }
  }

  return envOut;
}

const NORMALIZED_TASK_ID_RE = /^(?:INJ|XSS|AUTH|AUTHZ|SSRF|MISC)-\d+$/;

function isNormalizedProducerQueue(rawJson: string): boolean {
  try {
    const parsed = JSON.parse(rawJson) as { readonly vulnerabilities?: unknown };
    if (!parsed || !Array.isArray(parsed.vulnerabilities)) return false;
    return parsed.vulnerabilities.some((entry) => {
      if (!entry || typeof entry !== 'object') return false;
      const rec = entry as Record<string, unknown>;
      if (Array.isArray(rec['merged_from'])) return true;
      return typeof rec['ID'] === 'string' && NORMALIZED_TASK_ID_RE.test(rec['ID']);
    });
  } catch {
    return false;
  }
}

async function restorePreReconciliationProducerQueue(
  delivDir: string,
  cls: string,
  emit: (level: StudioRunEvent['level'], message: string, stage?: string) => void,
): Promise<boolean> {
  const queueRel = `${cls}_exploitation_queue.json`;
  const queuePath = path.join(delivDir, queueRel);
  const manifestPath = path.join(delivDir, `${cls}_reconciliation_manifest.json`);
  const provPath = path.join(delivDir, `sast_provenance_${cls}.json`);

  let changed = false;
  if (fs.existsSync(manifestPath)) {
    await rm(manifestPath, { force: true });
    changed = true;
  }
  if (fs.existsSync(provPath)) {
    await rm(provPath, { force: true });
    changed = true;
  }

  if (cls === 'miscellaneous') {
    if (fs.existsSync(queuePath)) {
      await rm(queuePath, { force: true });
      changed = true;
    }
    return changed;
  }

  if (!fs.existsSync(queuePath)) return changed;
  const currentRaw = fs.readFileSync(queuePath, 'utf8');
  if (!isNormalizedProducerQueue(currentRaw)) return changed;

  if (!fs.existsSync(path.join(delivDir, '.git'))) return changed;

  try {
    const { stdout } = await execFileAsync('git', ['log', '--format=%H', '-n', '30', '--', queueRel], {
      cwd: delivDir,
      maxBuffer: 4 * 1024 * 1024,
    });
    const commits = stdout
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.length > 0);
    for (const sha of commits) {
      try {
        const { stdout: fileAtCommit } = await execFileAsync('git', ['show', `${sha}:${queueRel}`], {
          cwd: delivDir,
          maxBuffer: 16 * 1024 * 1024,
        });
        if (!isNormalizedProducerQueue(fileAtCommit)) {
          await writeFile(queuePath, fileAtCommit, 'utf8');
          emit(
            'info',
            `Restored pre-reconciliation L1 producer queue ${queueRel} from commit ${sha.slice(0, 8)}.`,
            'L2',
          );
          return true;
        }
      } catch {
        // Keep walking history.
      }
    }
  } catch {
    // Ignore git log failures; let worker check naturally.
  }
  return changed;
}

interface SastLocationHint {
  readonly file: string;
  readonly line?: number;
  readonly ruleId?: string;
}

function isPlainRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function readQueueEntries(rawQueue: unknown): Record<string, unknown>[] {
  if (Array.isArray(rawQueue)) return rawQueue.filter(isPlainRecord);
  if (!isPlainRecord(rawQueue)) return [];
  if (Array.isArray(rawQueue['vulnerabilities'])) return rawQueue['vulnerabilities'].filter(isPlainRecord);
  if (Array.isArray(rawQueue['items'])) return rawQueue['items'].filter(isPlainRecord);
  return [];
}

function queueEntryId(entry: Record<string, unknown>): string | undefined {
  if (typeof entry['ID'] === 'string' && entry['ID'].length > 0) return entry['ID'];
  if (typeof entry['vulnerability_id'] === 'string' && entry['vulnerability_id'].length > 0) {
    return entry['vulnerability_id'];
  }
  if (typeof entry['id'] === 'string' && entry['id'].length > 0) return entry['id'];
  return undefined;
}

function queueEntryCount(rawQueue: unknown): number {
  return readQueueEntries(rawQueue).length;
}

function extractL2SelectionHints(
  delivDir: string,
  cls: string,
  selectedIds: readonly string[],
): {
  readonly producerIds: readonly string[];
  readonly sastLocations: readonly SastLocationHint[];
} {
  const producerIdSet = new Set<string>(selectedIds);
  const manifestPath = path.join(delivDir, `${cls}_reconciliation_manifest.json`);
  if (fs.existsSync(manifestPath)) {
    try {
      const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8')) as {
        readonly lineage?: Readonly<Record<string, { readonly primary?: string; readonly absorbed?: readonly string[] }>>;
      };
      if (manifest.lineage) {
        for (const selId of selectedIds) {
          const lin = manifest.lineage[selId];
          if (!lin) continue;
          if (typeof lin.primary === 'string' && lin.primary.length > 0) {
            producerIdSet.add(lin.primary);
          }
          for (const abs of lin.absorbed ?? []) {
            if (typeof abs === 'string' && abs.length > 0) producerIdSet.add(abs);
          }
        }
      }
    } catch {
      // Ignore malformed manifest when extracting lineage hints.
    }
  }

  const sastLocations: SastLocationHint[] = [];
  const queuePath = path.join(delivDir, `${cls}_exploitation_queue.json`);
  if (fs.existsSync(queuePath)) {
    try {
      const entries = readQueueEntries(JSON.parse(fs.readFileSync(queuePath, 'utf8')) as unknown);
      for (const entry of entries) {
        const id = queueEntryId(entry);
        if (!id || (!producerIdSet.has(id) && !selectedIds.includes(id))) continue;
        const loc = isPlainRecord(entry['sast_source_location']) ? entry['sast_source_location'] : undefined;
        if (loc && typeof loc['file'] === 'string' && loc['file'].length > 0) {
          sastLocations.push({
            file: loc['file'],
            ...(typeof loc['line'] === 'number' && { line: loc['line'] }),
            ...(typeof loc['rule_id'] === 'string' && { ruleId: loc['rule_id'] }),
          });
        }
      }
    } catch {
      // Ignore malformed queue when extracting SAST location hints.
    }
  }

  return {
    producerIds: Array.from(producerIdSet),
    sastLocations,
  };
}

function normalizePosixPath(p: string): string {
  return p.replace(/\\/g, '/').replace(/^\/+/, '');
}

function sarifResultMatchesHint(result: Record<string, unknown>, hint: SastLocationHint): boolean {
  const hintFile = normalizePosixPath(hint.file);
  const ruleId = typeof result['ruleId'] === 'string' ? result['ruleId'] : undefined;
  if (hint.ruleId && ruleId && hint.ruleId !== ruleId) return false;

  const locations = Array.isArray(result['locations']) ? result['locations'].filter(isPlainRecord) : [];
  for (const loc of locations) {
    const phys = isPlainRecord(loc['physicalLocation']) ? loc['physicalLocation'] : undefined;
    const art = phys && isPlainRecord(phys['artifactLocation']) ? phys['artifactLocation'] : undefined;
    const uri = art && typeof art['uri'] === 'string' ? normalizePosixPath(art['uri']) : undefined;
    if (!uri) continue;
    const fileMatch = uri === hintFile || uri.endsWith(`/${hintFile}`) || hintFile.endsWith(`/${uri}`);
    if (!fileMatch) continue;
    const region = phys && isPlainRecord(phys['region']) ? phys['region'] : undefined;
    const startLine = region && typeof region['startLine'] === 'number' ? region['startLine'] : undefined;
    if (hint.line !== undefined && startLine !== undefined && hint.line !== startLine) continue;
    return true;
  }
  return false;
}

/**
 * Restore L1 producer queues and optionally slice queues + copied `capella.sarif` down to
 * explicitly selected L2 `targetIdsByClass`.
 */
export async function prepareTargetedL2Inputs(options: {
  readonly deliverablesDir: string;
  readonly capellaDir?: string;
  readonly runId?: string;
  readonly targetClasses?: readonly string[];
  readonly targetIdsByClass?: Readonly<Record<string, readonly string[]>>;
  readonly useCapellaSarif?: boolean;
  readonly emit: (level: StudioRunEvent['level'], message: string, stage?: string) => void;
}): Promise<void> {
  const classesToReset =
    options.targetClasses && options.targetClasses.length > 0
      ? options.targetClasses
      : options.targetIdsByClass && Object.keys(options.targetIdsByClass).length > 0
        ? Object.keys(options.targetIdsByClass)
        : ['injection', 'xss', 'auth', 'authz', 'ssrf', 'miscellaneous'];

  const allAllowedSastLocations: SastLocationHint[] = [];
  let hasAnyTargetIdFilter = false;
  const allClassesRestrictedById = classesToReset.every(
    (cls) => (options.targetIdsByClass?.[cls]?.length ?? 0) > 0,
  );

  let clearedAny = false;
  for (const cls of classesToReset) {
    const selectedIds = options.targetIdsByClass?.[cls] ?? [];
    const hints =
      selectedIds.length > 0 ? extractL2SelectionHints(options.deliverablesDir, cls, selectedIds) : undefined;
    if (hints) {
      hasAnyTargetIdFilter = true;
      allAllowedSastLocations.push(...hints.sastLocations);
    }

    if (await restorePreReconciliationProducerQueue(options.deliverablesDir, cls, options.emit)) {
      clearedAny = true;
    }

    if (hints && cls !== 'miscellaneous') {
      const queuePath = path.join(options.deliverablesDir, `${cls}_exploitation_queue.json`);
      if (fs.existsSync(queuePath)) {
        const rawQueue = JSON.parse(fs.readFileSync(queuePath, 'utf8')) as unknown;
        const sliced = sliceQueueByTargetIds(rawQueue, hints.producerIds, { strict: false });
        await writeFile(queuePath, `${JSON.stringify(sliced, null, 2)}\n`, 'utf8');
        clearedAny = true;
        options.emit(
          'info',
          `Sliced L2 producer queue ${cls}_exploitation_queue.json to ${queueEntryCount(sliced)} selected item(s).`,
          'L2',
        );
      }
    }
  }

  if (clearedAny && fs.existsSync(path.join(options.deliverablesDir, '.git'))) {
    await execFileAsync('git', ['add', '-A'], { cwd: options.deliverablesDir });
    await execFileAsync(
      'git',
      ['commit', '--allow-empty', '-qm', 'Prepare L1 producer queue for targeted L2 run'],
      { cwd: options.deliverablesDir },
    );
  }

  if (options.useCapellaSarif !== false && hasAnyTargetIdFilter && allClassesRestrictedById && options.capellaDir) {
    const sarifPath = path.join(options.capellaDir, 'capella.sarif');
    if (fs.existsSync(sarifPath)) {
      const rawText = fs.readFileSync(sarifPath, 'utf8');
      const sourceSha256 = createHash('sha256').update(rawText).digest('hex');
      const sarif = JSON.parse(rawText) as Record<string, unknown>;
      if (Array.isArray(sarif['runs'])) {
        let totalBefore = 0;
        let totalAfter = 0;
        const filteredRuns = sarif['runs'].map((run) => {
          if (!isPlainRecord(run) || !Array.isArray(run['results'])) return run;
          const origResults = run['results'].filter(isPlainRecord);
          totalBefore += origResults.length;
          const kept = origResults.filter((res) =>
            allAllowedSastLocations.some((hint) => sarifResultMatchesHint(res, hint)),
          );
          totalAfter += kept.length;
          const nextProps = isPlainRecord(run['properties'])
            ? { ...run['properties'], totalFindings: kept.length }
            : run['properties'];
          return {
            ...run,
            results: kept,
            ...(nextProps !== undefined && { properties: nextProps }),
          };
        });
        const filteredText = `${JSON.stringify({ ...sarif, runs: filteredRuns }, null, 2)}\n`;
        const filteredSha256 = createHash('sha256').update(filteredText).digest('hex');
        await writeFile(sarifPath, filteredText, 'utf8');
        await writeFile(
          path.join(options.capellaDir, 'filter-manifest.json'),
          `${JSON.stringify(
            {
              schemaVersion: 1,
              sourceSha256,
              filteredSha256,
              ...(options.runId !== undefined && { runId: options.runId }),
              filteredAt: new Date().toISOString(),
            },
            null,
            2,
          )}\n`,
          'utf8',
        );
        options.emit(
          'info',
          `Filtered isolated capella.sarif for targeted L2 run: kept ${totalAfter}/${totalBefore} SAST finding(s).`,
          'L2',
        );
      }
    }
  }
}

export function stageRangeRequiresSourceRepo(
  entryStage: string,
  stopAfterStage: string,
  llmBackend: 'real' | 'zero_llm',
): boolean {
  if (llmBackend === 'zero_llm') return false;
  // L2-only (reconciliation) and L4-only (report synthesis) consume deliverables/SARIF only.
  if (entryStage === 'L2' && stopAfterStage === 'L2') return false;
  if (entryStage === 'L4' && stopAfterStage === 'L4') return false;
  return true;
}

export async function executeDockerWorkerRun(input: DockerRunnerExecutionInput): Promise<{
  readonly workflowId: string;
  readonly status: WorkerStatus;
}> {
  input.signal.throwIfAborted();
  const configPath = input.configPath ? path.resolve(input.configPath) : undefined;
  if (configPath && !fs.statSync(configPath, { throwIfNoEntry: false })?.isFile()) {
    throw new Error('Configured config_path must be an existing file.');
  }
  const repoRoot = findRepoRoot();
  const runDir = input.runStore.runDir(input.runId);
  await mkdir(runDir, { recursive: true });

  input.signal.throwIfAborted();
  await ensureDockerAndTemporal(repoRoot, input.emit, input.signal);
  input.signal.throwIfAborted();

  let mockHandle: ManagedMockLlmHandle | undefined;
  let runningChild: ChildProcess | undefined;
  let verified = false;
  let stopTimer: NodeJS.Timeout | undefined;

  // Wait for the attached Docker client to close. Killing only the client can leave
  // a container writing after the dispatcher has released the branch.
  const onAbort = (): void => {
    if (!runningChild || runningChild.exitCode !== null || runningChild.signalCode !== null) return;
    execFile('docker', ['rm', '-f', input.containerName], { timeout: 10_000 }, (error) => {
      if (error && runningChild && runningChild.exitCode === null && runningChild.signalCode === null) {
        stopTimer = setTimeout(onAbort, 500);
      }
    });
  };
  input.signal.addEventListener('abort', onAbort, { once: true });

  try {
    if (input.llmBackend === 'zero_llm') {
      if (!input.mockFixture) {
        throw new Error('Zero-LLM execution requires mock_fixture { workspace, branch_id }');
      }
      mockHandle = await startManagedMockLlm({
        repoRoot,
        workspacesDir: input.workspacesDir,
        runStore: input.runStore,
        runId: input.runId,
        fixture: input.mockFixture,
        emit: input.emit,
      });
    }

    input.signal.throwIfAborted();
    let effectiveRepoPath = input.repoPath?.trim();
    if (!effectiveRepoPath) {
      if (!stageRangeRequiresSourceRepo(input.entryStage, input.stopAfterStage, input.llmBackend)) {
        effectiveRepoPath = path.join(runDir, 'placeholder-repo');
        await mkdir(path.join(effectiveRepoPath, '.shannon', 'deliverables'), { recursive: true });
        await mkdir(path.join(effectiveRepoPath, '.shannon', 'scratchpad'), { recursive: true });
        await mkdir(path.join(effectiveRepoPath, '.shannon', '.playwright-cli'), { recursive: true });
        await mkdir(path.join(effectiveRepoPath, '.playwright'), { recursive: true });
        if (input.llmBackend === 'real') {
          input.emit(
            'info',
            `Using isolated placeholder repo for deliverables-only ${input.entryStage}->${input.stopAfterStage} run (no repo_path required).`,
            input.entryStage,
          );
        }
      } else {
        throw new Error(
          `Real LLM run executing ${input.entryStage}->${input.stopAfterStage} requires repository path (repo_path). Configure it in 目标环境配置.`,
        );
      }
    } else if (!fs.existsSync(effectiveRepoPath)) {
      throw new Error(`Configured repo_path does not exist on host: ${effectiveRepoPath}`);
    }

    const effectiveWebUrl = input.webUrl?.trim() || 'http://host.docker.internal:4800';

    // Prepare isolated container workspace root so host source workspaces are never mutated
    const containerWorkspacesRoot = path.join(runDir, 'worker-workspaces');
    const sessionInternalDir = path.join(containerWorkspacesRoot, input.studioSessionId, '.shannon');
    await mkdir(path.join(sessionInternalDir, 'scratchpad'), { recursive: true });
    await mkdir(path.join(sessionInternalDir, '.playwright-cli'), { recursive: true });
    await mkdir(path.join(sessionInternalDir, '.playwright'), { recursive: true });
    const sessionCapellaDir = path.join(sessionInternalDir, 'capella');
    if (input.capellaSourceDir && fs.existsSync(input.capellaSourceDir)) {
      await cp(input.capellaSourceDir, sessionCapellaDir, { recursive: true });
    }

    input.signal.throwIfAborted();
    if (input.entryStage === 'L2') {
      await prepareTargetedL2Inputs({
        deliverablesDir: input.deliverablesDir,
        runId: input.runId,
        ...(fs.existsSync(sessionCapellaDir) && { capellaDir: sessionCapellaDir }),
        ...(input.targetClasses !== undefined && { targetClasses: input.targetClasses }),
        ...(input.targetIdsByClass !== undefined && { targetIdsByClass: input.targetIdsByClass }),
        ...(input.useCapellaSarif !== undefined && { useCapellaSarif: input.useCapellaSarif }),
        emit: input.emit,
      });
    }

    const args: string[] = [
      'run',
      '--rm',
      '--init',
      '--name',
      input.containerName,
      '--network',
      'shannon-net',
      '--add-host=host.docker.internal:host-gateway',
      '--shm-size',
      '2gb',
      '--security-opt',
      'seccomp=unconfined',
      '-e',
      'TEMPORAL_ADDRESS=shannon-temporal:7233',
      '-v',
      `${containerWorkspacesRoot}:/app/workspaces`,
      '-v',
      `${effectiveRepoPath}:/repos/repo:ro`,
      '-v',
      `${input.deliverablesDir}:/repos/repo/.shannon/deliverables`,
      '-v',
      `${path.join(sessionInternalDir, 'scratchpad')}:/repos/repo/.shannon/scratchpad`,
      '-v',
      `${path.join(sessionInternalDir, '.playwright-cli')}:/repos/repo/.shannon/.playwright-cli`,
      '-v',
      `${path.join(sessionInternalDir, '.playwright')}:/repos/repo/.playwright`,
    ];

    if (fs.existsSync(path.join(repoRoot, 'apps', 'worker', 'prompts'))) {
      args.push('-v', `${path.join(repoRoot, 'apps', 'worker', 'prompts')}:/app/apps/worker/prompts:ro`);
    }
    if (input.overridesDir) {
      if (!fs.statSync(input.overridesDir, { throwIfNoEntry: false })?.isDirectory()) {
        throw new Error('Run prompt snapshot directory is missing.');
      }
      args.push('-v', `${input.overridesDir}:/app/prompt-overrides:ro`);
      args.push('-e', 'SHANNON_PROMPT_OVERRIDES_DIR=/app/prompt-overrides');
    }
    if (configPath) {
      // --mount fails on a vanished source. -v would create a directory in its place.
      const source = ('source=' + configPath).replaceAll('"', '""');
      args.push('--mount', `type=bind,"${source}",target=/app/config.yaml,readonly`);
    }

    if (mockHandle) {
      args.push('-v', `${mockHandle.modelsConfigPath}:/app/models.json:ro`);
      args.push('-e', 'SHANNON_AI_MODEL=mock-openai:mock-model');
      args.push('-e', `SHANNON_AI_BASE_URL=http://host.docker.internal:${mockHandle.port}/v1`);
      args.push('-e', 'SHANNON_AI_API_KEY=mock-key');
    } else {
      const repoModels = path.join(repoRoot, 'models.json');
      if (fs.existsSync(repoModels)) {
        args.push('-v', `${repoModels}:/app/models.json:ro`);
      }
      const llmEnv = resolveConfiguredLlmEnv(repoRoot, input.llmModel, process.env);
      for (const [key, val] of Object.entries(llmEnv)) {
        args.push('-e', `${key}=${val}`);
      }
    }

    const envMap: Readonly<Record<string, string>> = {
      global_llm: 'SHANNON_GLOBAL_LLM_CONCURRENCY',
      max_lanes: 'SHANNON_MAX_CONCURRENCY',
      lane_instances: 'SHANNON_LANE_INSTANCES',
      pre_recon: 'SHANNON_PRE_RECON_CONCURRENCY',
      recon: 'SHANNON_RECON_CONCURRENCY',
      capella_triage: 'SHANNON_CAPELLA_TRIAGE_CONCURRENCY',
      capella_audit: 'SHANNON_CAPELLA_AUDIT_CONCURRENCY',
      capella_review: 'SHANNON_CAPELLA_REVIEW_CONCURRENCY',
      capella_critic: 'SHANNON_CAPELLA_CRITIC_CONCURRENCY',
      capella_confirm: 'SHANNON_CAPELLA_CONFIRM_CONCURRENCY',
      capella_calibrate: 'SHANNON_CAPELLA_CALIBRATE_CONCURRENCY',
    };
    if (input.concurrency) {
      for (const [field, envName] of Object.entries(envMap)) {
        const val = input.concurrency[field];
        if (typeof val === 'number') {
          args.push('-e', `${envName}=${val}`);
        }
      }
    }

    const image = process.env['SHANNON_WORKER_IMAGE']?.trim() || 'shannon-worker:latest';
    const taskQueue = `studio-${input.runId}`;
    const hasSubsetArgs =
      (input.targetClasses !== undefined && input.targetClasses.length > 0) ||
      (input.targetIdsByClass !== undefined && Object.keys(input.targetIdsByClass).length > 0) ||
      (input.l0Subtasks !== undefined && input.l0Subtasks.length > 0);
    const isFullL0ToL4 = input.entryStage === 'L0' && input.stopAfterStage === 'L4' && !hasSubsetArgs;

    args.push(
      image,
      'node',
      'apps/worker/dist/temporal/worker.js',
      effectiveWebUrl,
      '/repos/repo',
      '--task-queue',
      taskQueue,
      '--workflow-id',
      input.studioSessionId,
      '--skip-preflight',
    );
    if (!isFullL0ToL4) {
      args.push('--entry-stage', input.entryStage, '--stop-after-stage', input.stopAfterStage);
    } else {
      // Allow Studio workflow ID validation while running full classic L0 -> L4 path
      args.push('--entry-stage', 'L0', '--stop-after-stage', 'L4');
    }
    if (configPath) {
      args.push('--config', '/app/config.yaml');
    }
    if (input.targetClasses && input.targetClasses.length > 0) {
      args.push('--target-classes', input.targetClasses.join(','));
    }
    if (input.targetIdsByClass && Object.keys(input.targetIdsByClass).length > 0) {
      args.push('--target-ids-json', JSON.stringify(input.targetIdsByClass));
      args.push('--merge-strategy', input.mergeStrategy ?? 'upsert_selected_ids');
    }
    if (input.l0Subtasks && input.l0Subtasks.length > 0) {
      args.push('--l0-subtasks', input.l0Subtasks.join(','));
    }
    if (input.includeCapella !== undefined) {
      args.push('--include-capella', String(input.includeCapella));
    }
    if (input.useCapellaSarif !== undefined) {
      args.push('--use-capella-sarif', String(input.useCapellaSarif));
    }
    if (input.triggerL4After !== undefined) {
      args.push('--trigger-l4-after', String(input.triggerL4After));
    }
    if (input.llmBackend === 'zero_llm') {
      args.push('--pipeline-testing');
    }

    input.emit(
      'info',
      `Launching Docker worker ${input.containerName} [${input.entryStage}->${input.stopAfterStage}, backend=${input.llmBackend}]`,
      input.entryStage,
    );

    await new Promise<void>((resolve, reject) => {
      input.signal.throwIfAborted();
      const child = spawn('docker', args, { cwd: repoRoot, stdio: ['ignore', 'pipe', 'pipe'] });
      runningChild = child;
      let currentStage = input.entryStage;
      let lastFailureSummary: string | undefined;

      const inferStageFromLine = (line: string): string => {
        if (/runPreReconAgent|runReconAgent|pre-recon|recon:live-browser/i.test(line)) return 'L0';
        if (/runCapella|runVulnAgent|agenticSast/i.test(line)) return 'L1';
        if (/prepareClassReconciliation|seedEmptyProducerQueue|runReconciliationStage/i.test(line)) return 'L2';
        if (/runExploitLane|exploitation-pipeline/i.test(line)) return 'L3';
        if (/runReportAgent|finalizeReport|deliverables\/report\.json/i.test(line)) return 'L4';
        return currentStage;
      };

      const captureFailureSummary = (line: string): void => {
        const appFail = line.match(/error:\s*ApplicationFailure:\s*(.+)$/i);
        if (appFail?.[1]) {
          const msg = appFail[1].trim();
          if (!lastFailureSummary || /WORKFLOW_FAILED|The scan could not be completed/i.test(lastFailureSummary)) {
            lastFailureSummary = msg;
          }
          return;
        }
        if (/PublicationConflict|Fatal error/i.test(line) && !lastFailureSummary) {
          lastFailureSummary = line.trim();
        }
      };

      const forwardLines = (level: 'info' | 'warn', stream: NodeJS.ReadableStream): void => {
        let buf = '';
        stream.on('data', (chunk) => {
          buf += chunk.toString();
          const lines = buf.split(/\r?\n/);
          buf = lines.pop() ?? '';
          for (const line of lines) {
            const trimmed = line.trim();
            if (trimmed.length > 0) {
              if (input.entryStage !== input.stopAfterStage) {
                currentStage = inferStageFromLine(trimmed);
              }
              captureFailureSummary(trimmed);
              input.emit(level, trimmed, currentStage);
            }
          }
        });
        stream.on('end', () => {
          const trimmed = buf.trim();
          if (trimmed.length > 0) {
            if (input.entryStage !== input.stopAfterStage) {
              currentStage = inferStageFromLine(trimmed);
            }
            captureFailureSummary(trimmed);
            input.emit(level, trimmed, currentStage);
          }
        });
      };

      forwardLines('info', child.stdout);
      forwardLines('warn', child.stderr);

      child.on('error', reject);
      child.on('close', (code) => {
        if (input.signal.aborted) {
          reject(new Error('Run cancelled by operator'));
        } else if (code === 0) {
          resolve();
        } else {
          reject(
            new Error(
              lastFailureSummary
                ? `Worker container exited with status ${code} (${lastFailureSummary})`
                : `Worker container exited with status ${code}`,
            ),
          );
        }
      });
    });

    input.signal.throwIfAborted();
    const status = await readWorkerStatus(sessionInternalDir, input.studioSessionId);
    if (fs.existsSync(sessionCapellaDir)) {
      await cp(sessionCapellaDir, input.runStore.runCapellaDir(input.runId), { recursive: true });
    }
    verified = status === 'completed';
    return { workflowId: input.studioSessionId, status };
  } finally {
    input.signal.removeEventListener('abort', onAbort);
    runningChild = undefined;
    clearTimeout(stopTimer);
    await rm(path.join(runDir, 'placeholder-repo'), { recursive: true, force: true }).catch(() => undefined);
    if (verified && !input.signal.aborted) {
      await rm(path.join(runDir, 'worker-workspaces'), { recursive: true, force: true }).catch(() => undefined);
    } else {
      input.emit('warn', 'Worker workspace retained for inspection after an incomplete run.', input.entryStage);
    }
    if (mockHandle) {
      await mockHandle.stop();
    }
  }
}
