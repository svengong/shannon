#!/usr/bin/env node

// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * Combined Temporal worker + client for Shannon pentest pipeline.
 *
 * Starts a worker on a per-invocation task queue, submits a workflow,
 * waits for the result, and exits. Designed to run as a single ephemeral
 * container per scan.
 *
 * Usage:
 *   node dist/temporal/worker.js <webUrl> <repoPath> [options]
 *
 * Options:
 *   --task-queue <name>    Task queue name (required, unique per scan)
 *   --workflow-id <id>     Workflow ID selected by the Shannon CLI
 *   --config <path>        Configuration file path
 *   --output <path>        Stable mounted path for final customer report copies
 *   --workspace <name>     Resume from existing workspace
 *   --pipeline-testing     Use minimal prompts for fast testing
 *
 * Environment:
 *   TEMPORAL_ADDRESS - Temporal server address (default: localhost:7233)
 */

import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { EntryStage, L0Subtask, VerificationMergeStrategy } from '@shannon/contracts';
import { fileURLToPath } from 'node:url';
import { Client, Connection, type WorkflowHandle, WorkflowNotFoundError } from '@temporalio/client';
import { bundleWorkflowCode, NativeConnection, Worker } from '@temporalio/worker';
import dotenv from 'dotenv';
import { configureGlobalLlmGate } from '../ai/llm-concurrency-gate.js';
import { DEFAULT_MODEL_SPEC, modelsConfigPath, resolveModelSpec } from '../ai/models.js';
import { capellaTerminalStageLabel, isCapellaSafeFailureMessage } from '../ai/sast/capella/safe-failures.js';
import { capellaActivities, mergeActivityRegistries } from '../ai/sast/capella/temporal/registry.js';
import { CAPELLA_FORMAT_VERSION, CAPELLA_PROMPT_SET_VERSION } from '../ai/sast/capella/types.js';
import { summarizeOperationalMetrics } from '../audit/operational-summary.js';
import { generateInternalPath, sanitizeHostname } from '../audit/utils.js';
import { distributeConfig, parseConfig } from '../config-parser.js';
import { deliverablesDir, INTERNAL_DIR, resolveSessionJsonPath, STARTUP_ERROR_FILENAME, WORKSPACES_DIR } from '../paths.js';
import { PentestError } from '../services/error-handling.js';
import {
  capturePromptRunSnapshot,
  PROMPT_OVERRIDES_ENV,
  resolvePromptOverridesDir,
  writePromptOverride,
} from '../services/prompt-overrides.js';
import { writeBranchPromptSnapshot } from '../services/branch-manager.js';
import { laneEnclaveRequirement, probeLaneEnclave } from '../services/lane-enclave.js';
import { lanePrivateRoot } from '../services/lane-workspace.js';
import type { DistributedConcurrencyConfig } from '../types/config.js';
import { ALL_RECONCILIATION_CLASSES, type ReconciliationClass } from '../types/reconciliation.js';
import { ErrorCode, isProviderFailureCategory } from '../types/errors.js';
import {
  AGENT_TIMEOUT_ENV,
  CAPELLA_AUDIT_CONCURRENCY_ENV,
  CAPELLA_CALIBRATE_CONCURRENCY_ENV,
  CAPELLA_CONFIRM_CONCURRENCY_ENV,
  CAPELLA_CRITIC_CONCURRENCY_ENV,
  CAPELLA_REVIEW_CONCURRENCY_ENV,
  CAPELLA_TRIAGE_CONCURRENCY_ENV,
  CONCURRENCY_PROFILE_ENV,
  DEFAULT_GLOBAL_LLM_CONCURRENCY,
  GLOBAL_LLM_CONCURRENCY_ENV,
  LANE_INSTANCE_ENV,
  LOCAL_GPU_CONCURRENCY_DEFAULTS,
  MAX_CONCURRENCY_ENV,
  PRE_RECON_CONCURRENCY_ENV,
  parseAgentTimeout,
  parseCapellaAuditConcurrency,
  parseCapellaCalibrateConcurrency,
  parseCapellaConfirmConcurrency,
  parseCapellaCriticConcurrency,
  parseCapellaReviewConcurrency,
  parseCapellaTriageConcurrency,
  parseGlobalLlmConcurrency,
  parseLaneInstances,
  parseMaxConcurrency,
  parsePreReconConcurrency,
  parseReconConcurrency,
  RECON_CONCURRENCY_ENV,
  type ResolvedConcurrencyProfile,
  resolveConcurrencyProfile,
  validateLaneCombo,
} from '../types/run-limits.js';
import {
  ACCEPTED_CAPELLA_FAILURE_STAGES,
  isPartialReason,
  projectPartialReasons,
  SAFE_RUN_STATE_MESSAGES,
  workspaceExploitMismatchMessage,
} from '../types/run-state.js';
import { fileExists, readJson } from '../utils/file-io.js';
import { assertWorkspaceLockHelperAvailable } from '../utils/workspace-lock.js';
import {
  assembleReportActivity,
  buildStaticCodemap,
  checkExploitationQueue,
  cleanupLaneWorkspace,
  compactReportFindings,
  finalizeReportOutputs,
  initDeliverableGit,
  initializeDurableScanState,
  initializeReportProgress,
  loadResumeState,
  logPhaseTransition,
  logWorkflowComplete,
  persistCanonicalReportProgress,
  persistFinalizedReportProgress,
  persistMiscellaneousOutcome,
  recordResumeAttempt,
  recordSkippedAgent,
  registerResumeAttempt,
  renumberClassFindings,
  restoreWorkspaceCheckpoint,
  runAuthExploitAgent,
  runAuthenticationValidation,
  runAuthVulnAgent,
  runAuthzExploitAgent,
  runAuthzVulnAgent,
  runCyberAccessVerification,
  runExploitLaneInstances,
  runInjectionExploitAgent,
  runInjectionVulnAgent,
  runMiscellaneousExploitAgent,
  runPreflightValidation,
  runPreReconAgent,
  runReconAgent,
  runReportAgent,
  runSsrfExploitAgent,
  runSsrfVulnAgent,
  runXssExploitAgent,
  runXssVulnAgent,
  saveCheckpoint,
  surfaceReportOutputs,
  syncCodePathDenyRules,
  syncPlaywrightStealthConfig,
} from './activities.js';
import { createReconciliationActivityRegistry } from './reconcile-activities.js';
import type { AgenticSastInput, PipelineInput, PipelineProgress, PipelineState } from './shared.js';

dotenv.config();

const __dirname = path.dirname(fileURLToPath(import.meta.url));

const PROGRESS_QUERY = 'getProgress';

/** Accept only a code shaped like a stable error code, or a known provider-failure category; anything else is treated as absent rather than printed. */
function safeFailureCode(value: string | undefined): string | undefined {
  if (value !== undefined && (/^[A-Z][A-Z0-9_]{0,63}$/u.test(value) || isProviderFailureCategory(value))) {
    return value;
  }
  return undefined;
}

/** Re-derive a printable line from the closed partial-reason projection instead of trusting the workflow-returned view directly, so a malformed reason prints nothing rather than something wrong. */
function safePartialReasonMessage(reason: PipelineState['partialReasons'][number]): string | undefined {
  if (reason.code === 'agentic_sast_reduced') return 'Agentic SAST completed with reduced coverage.';
  const candidate = {
    code: reason.code,
    ...(reason.vulnerabilityClass !== undefined && { vulnerabilityClass: reason.vulnerabilityClass }),
    ...(reason.stage !== undefined && { stage: reason.stage }),
    ...(reason.reductionReason !== undefined && { reductionReason: reason.reductionReason }),
    ...(reason.omittedCount !== undefined && { omittedCount: reason.omittedCount }),
    ...(reason.consideredCount !== undefined && { consideredCount: reason.consideredCount }),
    ...(reason.classifiedCount !== undefined && { classifiedCount: reason.classifiedCount }),
    ...(reason.affectedBatchCount !== undefined && { affectedBatchCount: reason.affectedBatchCount }),
  };
  if (!isPartialReason(candidate)) return undefined;
  return projectPartialReasons([candidate])[0]?.message;
}

// The ordinary activity names. This frozen list is one of three that together form the
// registered activity set the CLI status reader mirrors: the Capella names in
// ai/sast/capella/temporal/activity-types.ts and the reconciliation names in
// reconcile-activity-types.ts are the other two. Adding or removing an activity means
// updating both this list and the `pentestActivities` object below, or the load-time check
// throws.
export const PENTEST_ACTIVITY_NAMES = Object.freeze([
  'runPreReconAgent',
  'runReconAgent',
  'runInjectionVulnAgent',
  'runXssVulnAgent',
  'runAuthVulnAgent',
  'runAuthzVulnAgent',
  'runSsrfVulnAgent',
  'runInjectionExploitAgent',
  'runXssExploitAgent',
  'runAuthExploitAgent',
  'runAuthzExploitAgent',
  'runSsrfExploitAgent',
  'runMiscellaneousExploitAgent',
  'runExploitLaneInstances',
  'runReportAgent',
  'runPreflightValidation',
  'runCyberAccessVerification',
  'runAuthenticationValidation',
  'initDeliverableGit',
  'buildStaticCodemap',
  'syncPlaywrightStealthConfig',
  'syncCodePathDenyRules',
  'initializeDurableScanState',
  'persistMiscellaneousOutcome',
  'initializeReportProgress',
  'renumberClassFindings',
  'assembleReportActivity',
  'compactReportFindings',
  'persistCanonicalReportProgress',
  'finalizeReportOutputs',
  'persistFinalizedReportProgress',
  'surfaceReportOutputs',
  'checkExploitationQueue',
  'cleanupLaneWorkspace',
  'loadResumeState',
  'restoreWorkspaceCheckpoint',
  'registerResumeAttempt',
  'recordResumeAttempt',
  'recordSkippedAgent',
  'logPhaseTransition',
  'logWorkflowComplete',
  'saveCheckpoint',
] as const);

export const pentestActivities = Object.freeze({
  runPreReconAgent,
  runReconAgent,
  runInjectionVulnAgent,
  runXssVulnAgent,
  runAuthVulnAgent,
  runAuthzVulnAgent,
  runSsrfVulnAgent,
  runInjectionExploitAgent,
  runXssExploitAgent,
  runAuthExploitAgent,
  runAuthzExploitAgent,
  runSsrfExploitAgent,
  runMiscellaneousExploitAgent,
  runExploitLaneInstances,
  runReportAgent,
  runPreflightValidation,
  runCyberAccessVerification,
  runAuthenticationValidation,
  initDeliverableGit,
  buildStaticCodemap,
  syncPlaywrightStealthConfig,
  syncCodePathDenyRules,
  initializeDurableScanState,
  persistMiscellaneousOutcome,
  initializeReportProgress,
  renumberClassFindings,
  assembleReportActivity,
  compactReportFindings,
  persistCanonicalReportProgress,
  finalizeReportOutputs,
  persistFinalizedReportProgress,
  surfaceReportOutputs,
  checkExploitationQueue,
  cleanupLaneWorkspace,
  loadResumeState,
  restoreWorkspaceCheckpoint,
  registerResumeAttempt,
  recordResumeAttempt,
  recordSkippedAgent,
  logPhaseTransition,
  logWorkflowComplete,
  saveCheckpoint,
});

const registeredPentestNames = Object.keys(pentestActivities).sort();
const expectedPentestNames = [...PENTEST_ACTIVITY_NAMES].sort();
if (
  registeredPentestNames.length !== expectedPentestNames.length ||
  registeredPentestNames.some((name, index) => name !== expectedPentestNames[index])
) {
  throw new Error('Pentest activity registry does not match its frozen ordinary activity contract');
}

export interface ProductionActivityBindings {
  readonly repositoryPath: string;
  readonly webUrl: string;
  readonly workspacesDir: string;
}

/** Compose the frozen ordinary, Capella, and reconciliation activity namespaces. */
export function createProductionActivityRegistry(bindings: ProductionActivityBindings): Readonly<object> {
  const reconciliationActivities = createReconciliationActivityRegistry({
    repositoryPath: bindings.repositoryPath,
    deliverablesDir: deliverablesDir(bindings.repositoryPath),
    workspacesDir: bindings.workspacesDir,
    webUrl: bindings.webUrl,
  });
  return mergeActivityRegistries(pentestActivities, capellaActivities, reconciliationActivities);
}

// === CLI Argument Parsing ===

interface CliArgs {
  webUrl: string;
  repoPath: string;
  taskQueue: string;
  workflowId?: string;
  configPath?: string;
  customerOutputPath?: string;
  pipelineTestingMode: boolean;
  authOnly: boolean;
  validateModel: boolean;
  resumeFromWorkspace?: string;
  entryStage?: EntryStage;
  stopAfterStage?: EntryStage;
  branchId?: string;
  targetClasses?: readonly ReconciliationClass[];
  targetIdsByClass?: Partial<Record<ReconciliationClass, readonly string[]>>;
  mergeStrategy?: VerificationMergeStrategy;
  l0Subtasks?: readonly L0Subtask[];
  includeCapella?: boolean;
  useCapellaSarif?: boolean;
  skipPreflight?: boolean;
  triggerL4After?: boolean;
}

function showUsage(): void {
  console.log('\nShannon Worker');
  console.log('Combined worker + client for pentest pipeline\n');
  console.log('Usage:');
  console.log('  node dist/temporal/worker.js <webUrl> <repoPath> --task-queue <name> [options]\n');
  console.log('Options:');
  console.log('  --task-queue <name>    Task queue name (required)');
  console.log('  --workflow-id <id>     Workflow ID selected by the Shannon CLI');
  console.log('  --config <path>        Configuration file path');
  console.log('  --workspace <name>     Resume from existing workspace');
  console.log('  --output <path>        Stable mounted path for final customer report copies');
  console.log('  --pipeline-testing     Use minimal prompts for fast testing');
  console.log('  --validate-auth        Validate authentication only, then stop');
  console.log('  --validate-model       Validate the AI model only, then stop\n');
}

function parseCliArgs(argv: string[]): CliArgs {
  if (argv.includes('--help') || argv.includes('-h') || argv.length === 0) {
    showUsage();
    process.exit(0);
  }

  let webUrl: string | undefined;
  let repoPath: string | undefined;
  let taskQueue: string | undefined;
  let workflowId: string | undefined;
  let configPath: string | undefined;
  let customerOutputPath: string | undefined;
  let pipelineTestingMode = false;
  let authOnly = false;
  let validateModel = false;
  let resumeFromWorkspace: string | undefined;
  let entryStage: EntryStage | undefined;
  let stopAfterStage: EntryStage | undefined;
  let branchId: string | undefined;
  let targetClasses: ReconciliationClass[] | undefined;
  let targetIdsByClass: Partial<Record<ReconciliationClass, readonly string[]>> | undefined;
  let mergeStrategy: VerificationMergeStrategy | undefined;
  let l0Subtasks: L0Subtask[] | undefined;
  let includeCapella: boolean | undefined;
  let useCapellaSarif: boolean | undefined;
  let skipPreflight: boolean | undefined;
  let triggerL4After: boolean | undefined;

  const parseOptBool = (raw: string | undefined): boolean | undefined => {
    if (raw === 'true' || raw === '1') return true;
    if (raw === 'false' || raw === '0') return false;
    return undefined;
  };
  const validStage = (raw: string | undefined): raw is EntryStage =>
    raw === 'L0' || raw === 'L1' || raw === 'L2' || raw === 'L3' || raw === 'L4';

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--task-queue') {
      const nextArg = argv[i + 1];
      if (nextArg && !nextArg.startsWith('-')) {
        taskQueue = nextArg;
        i++;
      }
    } else if (arg === '--workflow-id') {
      const nextArg = argv[i + 1];
      if (nextArg && !nextArg.startsWith('-')) {
        workflowId = nextArg;
        i++;
      }
    } else if (arg === '--config') {
      const nextArg = argv[i + 1];
      if (nextArg && !nextArg.startsWith('-')) {
        configPath = nextArg;
        i++;
      }
    } else if (arg === '--output') {
      const nextArg = argv[i + 1];
      if (nextArg && !nextArg.startsWith('-')) {
        customerOutputPath = nextArg;
        i++;
      }
    } else if (arg === '--workspace') {
      const nextArg = argv[i + 1];
      if (nextArg && !nextArg.startsWith('-')) {
        resumeFromWorkspace = nextArg;
        i++;
      }
    } else if (arg === '--entry-stage') {
      const nextArg = argv[i + 1];
      if (validStage(nextArg)) {
        entryStage = nextArg;
        i++;
      }
    } else if (arg === '--stop-after-stage') {
      const nextArg = argv[i + 1];
      if (validStage(nextArg)) {
        stopAfterStage = nextArg;
        i++;
      }
    } else if (arg === '--branch-id') {
      const nextArg = argv[i + 1];
      if (nextArg && !nextArg.startsWith('-')) {
        branchId = nextArg;
        i++;
      }
    } else if (arg === '--target-classes') {
      const nextArg = argv[i + 1];
      if (nextArg !== undefined) {
        targetClasses = nextArg
          .split(',')
          .map((s) => s.trim())
          .filter((s): s is ReconciliationClass =>
            (ALL_RECONCILIATION_CLASSES as readonly string[]).includes(s),
          );
        i++;
      }
    } else if (arg === '--target-ids-json') {
      const nextArg = argv[i + 1];
      if (nextArg !== undefined) {
        const parsed = JSON.parse(nextArg) as Partial<Record<ReconciliationClass, readonly string[]>>;
        if (parsed && typeof parsed === 'object') {
          targetIdsByClass = parsed;
        }
        i++;
      }
    } else if (arg === '--merge-strategy') {
      const nextArg = argv[i + 1];
      if (nextArg === 'upsert_selected_ids' || nextArg === 'replace_all') {
        mergeStrategy = nextArg;
        i++;
      }
    } else if (arg === '--l0-subtasks') {
      const nextArg = argv[i + 1];
      if (nextArg !== undefined) {
        l0Subtasks = nextArg
          .split(',')
          .map((s) => s.trim())
          .filter((s): s is L0Subtask => s === 'pre-recon' || s === 'recon');
        i++;
      }
    } else if (arg === '--include-capella') {
      includeCapella = parseOptBool(argv[i + 1]);
      i++;
    } else if (arg === '--use-capella-sarif') {
      useCapellaSarif = parseOptBool(argv[i + 1]);
      i++;
    } else if (arg === '--skip-preflight') {
      skipPreflight = true;
    } else if (arg === '--trigger-l4-after') {
      triggerL4After = parseOptBool(argv[i + 1]);
      i++;
    } else if (arg === '--pipeline-testing') {
      pipelineTestingMode = true;
    } else if (arg === '--validate-auth') {
      authOnly = true;
    } else if (arg === '--validate-model') {
      validateModel = true;
    } else if (arg && !arg.startsWith('-')) {
      if (!webUrl) {
        webUrl = arg;
      } else if (!repoPath) {
        repoPath = arg;
      }
    }
  }

  if (!webUrl || !repoPath) {
    console.error('Error: webUrl and repoPath are required');
    showUsage();
    process.exit(1);
  }

  if (!taskQueue) {
    console.error('Error: --task-queue is required');
    showUsage();
    process.exit(1);
  }

  return {
    webUrl,
    repoPath,
    taskQueue,
    ...(workflowId && { workflowId }),
    pipelineTestingMode,
    authOnly,
    validateModel,
    ...(configPath && { configPath }),
    ...(customerOutputPath && { customerOutputPath }),
    ...(resumeFromWorkspace && { resumeFromWorkspace }),
    ...(entryStage !== undefined && { entryStage }),
    ...(stopAfterStage !== undefined && { stopAfterStage }),
    ...(branchId !== undefined && { branchId }),
    ...(targetClasses !== undefined && { targetClasses }),
    ...(targetIdsByClass !== undefined && { targetIdsByClass }),
    ...(mergeStrategy !== undefined && { mergeStrategy }),
    ...(l0Subtasks !== undefined && { l0Subtasks }),
    ...(includeCapella !== undefined && { includeCapella }),
    ...(useCapellaSarif !== undefined && { useCapellaSarif }),
    ...(skipPreflight !== undefined && { skipPreflight }),
    ...(triggerL4After !== undefined && { triggerL4After }),
  };
}

// === Workspace Resolution ===

interface SessionJson {
  session: {
    id: string;
    webUrl: string;
    originalWorkflowId?: string;
    resumeAttempts?: Array<{ workflowId: string }>;
    status?: 'in-progress' | 'completed' | 'failed' | 'cancelled' | 'partial';
  };
  metrics: {
    total_cost_usd: number;
  };
  durableScanState?: {
    schema_version?: unknown;
    exploit?: unknown;
  };
}

function isValidWorkspaceName(name: string): boolean {
  return /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}$/.test(name);
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/** Accept a CLI-owned ID only when it preserves this launch branch's public naming contract. */
function selectWorkflowId(requested: string | undefined, fallback: string, expected: RegExp): string {
  if (requested === undefined) return fallback;
  if (!expected.test(requested)) throw new Error('Invalid workflow identity supplied by the Shannon CLI');
  return requested;
}

interface WorkspaceResolution {
  workflowId: string;
  sessionId: string;
  isResume: boolean;
  terminatedWorkflows: string[];
}

async function terminateExistingWorkflows(client: Client, workspaceName: string): Promise<string[]> {
  const sessionPath = resolveSessionJsonPath(path.join('./workspaces', workspaceName));

  if (!(await fileExists(sessionPath))) {
    throw new Error(`Workspace not found: ${workspaceName}\n` + `Expected path: ${sessionPath}`);
  }

  const session = await readJson<SessionJson>(sessionPath);

  const workflowIds = [
    session.session.originalWorkflowId || session.session.id,
    ...(session.session.resumeAttempts?.map((r) => r.workflowId) || []),
  ].filter((id): id is string => id != null);

  const terminated: string[] = [];

  for (const wfId of workflowIds) {
    try {
      const handle = client.workflow.getHandle(wfId);
      const description = await handle.describe();

      if (description.status.name === 'RUNNING') {
        console.log(`Terminating running scan: ${wfId}`);
        await handle.terminate('Superseded by resume workflow');
        terminated.push(wfId);
        console.log(`Terminated: ${wfId}`);
      } else {
        console.log(`Scan already ${description.status.name}: ${wfId}`);
      }
    } catch (error) {
      if (error instanceof WorkflowNotFoundError) {
        console.log(`Scan not found (already cleaned up): ${wfId}`);
      } else {
        console.log(`Failed to terminate ${wfId}: ${error}`);
      }
    }
  }

  return terminated;
}

async function resolveWorkspace(client: Client, args: CliArgs, expectedExploit: boolean): Promise<WorkspaceResolution> {
  if (!args.resumeFromWorkspace) {
    const hostname = sanitizeHostname(args.webUrl);
    const fallback = `${hostname}_shannon-${Date.now()}`;
    const isTargetedStageRun = args.entryStage !== undefined || args.stopAfterStage !== undefined;
    const expectedPattern = isTargetedStageRun
      ? /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$/
      : new RegExp(`^${escapeRegExp(hostname)}_shannon-\\d+$`);
    const workflowId = selectWorkflowId(args.workflowId, fallback, expectedPattern);
    return {
      workflowId,
      sessionId: workflowId,
      isResume: false,
      terminatedWorkflows: [],
    };
  }

  const workspace = args.resumeFromWorkspace;
  const sessionPath = resolveSessionJsonPath(path.join('./workspaces', workspace));
  const workspaceExists = await fileExists(sessionPath);

  if (workspaceExists) {
    const session = await readJson<SessionJson>(sessionPath);
    if (session.session.webUrl !== args.webUrl) {
      throw new Error(
        'This workspace was created for a different target URL, so it cannot be resumed against this one. Check -u, or start a new scan with a different -w name.',
      );
    }
    if (session.durableScanState?.schema_version !== 1 || typeof session.durableScanState.exploit !== 'boolean') {
      throw new Error(SAFE_RUN_STATE_MESSAGES.CorruptedSessionError);
    }
    if (session.durableScanState.exploit !== expectedExploit) {
      throw new Error(workspaceExploitMismatchMessage(session.durableScanState.exploit));
    }

    console.log('=== RESUME MODE ===');
    console.log(`Workspace: ${workspace}\n`);

    const terminatedWorkflows = await terminateExistingWorkflows(client, workspace);
    if (terminatedWorkflows.length > 0) {
      console.log(`Terminated ${terminatedWorkflows.length} previous scan(s)\n`);
    }

    const fallback = `${workspace}_resume_${Date.now()}`;
    return {
      workflowId: selectWorkflowId(args.workflowId, fallback, new RegExp(`^${escapeRegExp(workspace)}_resume_\\d+$`)),
      sessionId: workspace,
      isResume: true,
      terminatedWorkflows,
    };
  }

  if (!isValidWorkspaceName(workspace)) {
    console.error('ERROR: Invalid workspace name.');
    console.error('  Must be 1-128 characters, alphanumeric/hyphens/underscores, starting with alphanumeric');
    process.exit(1);
  }

  console.log('=== NEW NAMED WORKSPACE ===');
  console.log(`Workspace: ${workspace}\n`);

  // If the workspace name already looks like a CLI-generated ID
  // (ends with _shannon-<digits>), use it directly to avoid double _shannon- suffixes
  const fallback = /_shannon-\d+$/.test(workspace) ? workspace : `${workspace}_shannon-${Date.now()}`;
  const expected =
    fallback === workspace
      ? new RegExp(`^${escapeRegExp(workspace)}$`)
      : new RegExp(`^${escapeRegExp(workspace)}_shannon-\\d+$`);
  const workflowId = selectWorkflowId(args.workflowId, fallback, expected);

  return {
    workflowId,
    sessionId: workspace,
    isResume: false,
    terminatedWorkflows: [],
  };
}

// === Pipeline Input Construction ===

interface OrchestrationConfig {
  agenticSast?: AgenticSastInput;
  exploit?: boolean;
  concurrency?: DistributedConcurrencyConfig;
}

/**
 * Parse the scan config into orchestration values, or throw on a broken config. Failing (rather
 * than falling back to defaults that quietly change scope) lets the caller persist parseConfig's
 * error for the CLI instead of running a misconfigured scan.
 */
async function loadOrchestrationConfig(
  configPath: string | undefined,
  includeCapella?: boolean,
): Promise<OrchestrationConfig> {
  if (!configPath) return {};
  const config = await parseConfig(configPath);
  const distributed = distributeConfig(config);
  const codePathAvoids = distributed.avoid.filter((rule) => rule.type === 'code_path').map((rule) => rule.value);
  const codePathFocus = distributed.focus.filter((rule) => rule.type === 'code_path').map((rule) => rule.value);

  return {
    ...((includeCapella ?? distributed.agenticSast) && {
      agenticSast: {
        codePathAvoids,
        codePathFocus,
        modelSpec: process.env.SHANNON_AI_MODEL?.trim() || DEFAULT_MODEL_SPEC,
        capellaFormatVersion: CAPELLA_FORMAT_VERSION,
        promptSetVersion: CAPELLA_PROMPT_SET_VERSION,
      },
    }),
    exploit: distributed.exploit,
    ...(distributed.concurrency && { concurrency: distributed.concurrency }),
  };
}

// === Startup Failure Persistence ===

/** Reason for a failure that happens before the workflow is created. */
interface StartupErrorRecord {
  phase: string;
  code?: string;
  message: string;
}

/**
 * Persist a pre-workflow failure to the bind-mounted workspace so the CLI can surface it. The
 * worker exits before the workflow exists, so Temporal has no record and `--rm` removes the
 * container; the file under INTERNAL_DIR outlives it on the host mount. `workspace` is the CLI's
 * `--workspace` name (the run directory); absent only when the worker is run off the CLI path.
 * Best-effort — a persist failure must not mask the original error.
 */
function persistStartupError(workspace: string | undefined, error: unknown, phase: string): void {
  if (!workspace) return;
  const record: StartupErrorRecord = {
    phase,
    ...(error instanceof PentestError && error.code !== undefined && { code: error.code }),
    message: error instanceof Error ? error.message : String(error),
  };
  try {
    const dir = path.join('./workspaces', workspace, INTERNAL_DIR);
    mkdirSync(dir, { recursive: true });
    writeFileSync(path.join(dir, STARTUP_ERROR_FILENAME), JSON.stringify(record, null, 2), 'utf8');
  } catch {
    // A broken bind mount must not compound the failure; the caller's console.error still fires.
  }
}

export interface RunLimits {
  globalLlmConcurrency?: number;
  maxConcurrency?: number;
  maxLanes?: number;
  agentTimeoutMs?: number;
  preReconConcurrency?: number;
  reconConcurrency?: number;
  capellaTriageWorkers?: number;
  capellaAuditWorkers?: number;
  capellaReviewWorkers?: number;
  capellaCriticWorkers?: number;
  capellaConfirmWorkers?: number;
  capellaCalibrateWorkers?: number;
  laneInstances?: number;
}

function configLimitError(message: string): PentestError {
  return new PentestError(message, 'config', false, {}, ErrorCode.CONFIG_VALIDATION_FAILED);
}

export function readRunLimits(): RunLimits {
  const globalLlm = parseGlobalLlmConcurrency(process.env[GLOBAL_LLM_CONCURRENCY_ENV]);
  if (!globalLlm.ok) throw configLimitError(globalLlm.error);
  const maxConcurrency = parseMaxConcurrency(process.env[MAX_CONCURRENCY_ENV]);
  if (!maxConcurrency.ok) throw configLimitError(maxConcurrency.error);
  const agentTimeout = parseAgentTimeout(process.env[AGENT_TIMEOUT_ENV]);
  if (!agentTimeout.ok) throw configLimitError(agentTimeout.error);
  const preRecon = parsePreReconConcurrency(process.env[PRE_RECON_CONCURRENCY_ENV]);
  if (!preRecon.ok) throw configLimitError(preRecon.error);
  const recon = parseReconConcurrency(process.env[RECON_CONCURRENCY_ENV]);
  if (!recon.ok) throw configLimitError(recon.error);
  const triage = parseCapellaTriageConcurrency(process.env[CAPELLA_TRIAGE_CONCURRENCY_ENV]);
  if (!triage.ok) throw configLimitError(triage.error);
  const audit = parseCapellaAuditConcurrency(process.env[CAPELLA_AUDIT_CONCURRENCY_ENV]);
  if (!audit.ok) throw configLimitError(audit.error);
  const reviewConcurrency = parseCapellaReviewConcurrency(process.env[CAPELLA_REVIEW_CONCURRENCY_ENV]);
  if (!reviewConcurrency.ok) throw configLimitError(reviewConcurrency.error);
  const critic = parseCapellaCriticConcurrency(process.env[CAPELLA_CRITIC_CONCURRENCY_ENV]);
  if (!critic.ok) throw configLimitError(critic.error);
  const confirm = parseCapellaConfirmConcurrency(process.env[CAPELLA_CONFIRM_CONCURRENCY_ENV]);
  if (!confirm.ok) throw configLimitError(confirm.error);
  const calibrate = parseCapellaCalibrateConcurrency(process.env[CAPELLA_CALIBRATE_CONCURRENCY_ENV]);
  if (!calibrate.ok) throw configLimitError(calibrate.error);
  const laneInstances = parseLaneInstances(process.env[LANE_INSTANCE_ENV]);
  if (!laneInstances.ok) throw configLimitError(laneInstances.error);
  const laneCombo = validateLaneCombo(maxConcurrency.value, laneInstances.value);
  if (!laneCombo.ok) throw configLimitError(laneCombo.error);
  return {
    ...(globalLlm.value !== undefined && { globalLlmConcurrency: globalLlm.value }),
    ...(maxConcurrency.value !== undefined && { maxConcurrency: maxConcurrency.value }),
    ...(agentTimeout.value !== undefined && { agentTimeoutMs: agentTimeout.value }),
    ...(preRecon.value !== undefined && { preReconConcurrency: preRecon.value }),
    ...(recon.value !== undefined && { reconConcurrency: recon.value }),
    ...(triage.value !== undefined && { capellaTriageWorkers: triage.value }),
    ...(audit.value !== undefined && { capellaAuditWorkers: audit.value }),
    ...(reviewConcurrency.value !== undefined && { capellaReviewWorkers: reviewConcurrency.value }),
    ...(critic.value !== undefined && { capellaCriticWorkers: critic.value }),
    ...(confirm.value !== undefined && { capellaConfirmWorkers: confirm.value }),
    ...(calibrate.value !== undefined && { capellaCalibrateWorkers: calibrate.value }),
    ...(laneInstances.value !== undefined && { laneInstances: laneInstances.value }),
  };
}

function resolveConfiguredBaseUrl(): string | undefined {
  const envUrl = process.env.SHANNON_AI_BASE_URL?.trim();
  if (envUrl) return envUrl;
  const modelsPath = modelsConfigPath();
  if (!modelsPath) return undefined;
  try {
    const { providerId } = resolveModelSpec();
    const parsed = JSON.parse(readFileSync(modelsPath, 'utf8')) as {
      providers?: Record<string, { baseUrl?: unknown }>;
    };
    const raw = parsed?.providers?.[providerId]?.baseUrl;
    return typeof raw === 'string' && raw.trim() ? raw.trim() : undefined;
  } catch {
    return undefined;
  }
}

export function mergeRunLimits(
  envLimits: RunLimits,
  cfg?: DistributedConcurrencyConfig,
  profile: ResolvedConcurrencyProfile = 'cloud',
): RunLimits {
  const local = profile === 'local-gpu' ? LOCAL_GPU_CONCURRENCY_DEFAULTS : undefined;
  const globalLlmConcurrency =
    envLimits.globalLlmConcurrency ?? cfg?.global_llm ?? local?.globalLlmConcurrency ?? DEFAULT_GLOBAL_LLM_CONCURRENCY;
  const explicitLaneInstances = envLimits.laneInstances ?? cfg?.lane_instances;
  const localMaxConcurrency =
    local !== undefined
      ? Math.max(local.maxConcurrency, explicitLaneInstances ?? local.maxConcurrency)
      : undefined;
  const maxConcurrency = envLimits.maxConcurrency ?? (cfg?.max_lanes === undefined ? localMaxConcurrency : undefined);
  const maxLanes = maxConcurrency ?? cfg?.max_lanes;
  const laneInstances = explicitLaneInstances ?? local?.laneInstances;
  const preReconConcurrency = envLimits.preReconConcurrency ?? cfg?.pre_recon ?? local?.preReconConcurrency;
  const reconConcurrency = envLimits.reconConcurrency ?? cfg?.recon ?? local?.reconConcurrency;
  const capellaTriageWorkers =
    envLimits.capellaTriageWorkers ?? cfg?.capella_triage ?? local?.capellaTriageWorkers;
  const capellaAuditWorkers =
    envLimits.capellaAuditWorkers ?? cfg?.capella_audit ?? local?.capellaAuditWorkers;
  const capellaReviewWorkers =
    envLimits.capellaReviewWorkers ?? cfg?.capella_review ?? local?.capellaReviewWorkers;
  const capellaCriticWorkers =
    envLimits.capellaCriticWorkers ?? cfg?.capella_critic ?? local?.capellaCriticWorkers;
  const capellaConfirmWorkers =
    envLimits.capellaConfirmWorkers ?? cfg?.capella_confirm ?? local?.capellaConfirmWorkers;
  const capellaCalibrateWorkers =
    envLimits.capellaCalibrateWorkers ?? cfg?.capella_calibrate ?? local?.capellaCalibrateWorkers;

  const combo = validateLaneCombo(maxLanes, laneInstances, {
    maxLabel: envLimits.maxConcurrency !== undefined ? MAX_CONCURRENCY_ENV : 'concurrency.max_lanes',
    instancesLabel: envLimits.laneInstances !== undefined ? LANE_INSTANCE_ENV : 'concurrency.lane_instances',
  });
  if (!combo.ok) throw configLimitError(combo.error);

  return {
    globalLlmConcurrency,
    ...(maxConcurrency !== undefined && { maxConcurrency }),
    ...(maxLanes !== undefined && { maxLanes }),
    ...(envLimits.agentTimeoutMs !== undefined && { agentTimeoutMs: envLimits.agentTimeoutMs }),
    ...(preReconConcurrency !== undefined && { preReconConcurrency }),
    ...(reconConcurrency !== undefined && { reconConcurrency }),
    ...(capellaTriageWorkers !== undefined && { capellaTriageWorkers }),
    ...(capellaAuditWorkers !== undefined && { capellaAuditWorkers }),
    ...(capellaReviewWorkers !== undefined && { capellaReviewWorkers }),
    ...(capellaCriticWorkers !== undefined && { capellaCriticWorkers }),
    ...(capellaConfirmWorkers !== undefined && { capellaConfirmWorkers }),
    ...(capellaCalibrateWorkers !== undefined && { capellaCalibrateWorkers }),
    ...(laneInstances !== undefined && { laneInstances }),
  };
}

function buildPipelineInput(
  args: CliArgs,
  workspace: WorkspaceResolution,
  orchestration: OrchestrationConfig,
  limits: RunLimits,
): PipelineInput {
  const effectiveAgenticSast: AgenticSastInput | undefined =
    args.includeCapella === false
      ? undefined
      : (orchestration.agenticSast ??
        (args.includeCapella === true
          ? {
              codePathAvoids: [],
              codePathFocus: [],
              modelSpec: process.env.SHANNON_AI_MODEL?.trim() || DEFAULT_MODEL_SPEC,
              capellaFormatVersion: CAPELLA_FORMAT_VERSION,
              promptSetVersion: CAPELLA_PROMPT_SET_VERSION,
            }
          : undefined));

  let existingCapellaSarif: PipelineInput['existingCapellaSarif'];
  const capellaDir = path.join(WORKSPACES_DIR, workspace.sessionId, INTERNAL_DIR, 'capella');
  const capellaSarifPath = path.join(capellaDir, 'capella.sarif');
  // A new L1 must never fall back to bytes left behind by an earlier run; L2 must verify
  // provenance against either Capella's succeeded `run.json` or Studio's `filter-manifest.json`.
  if (args.entryStage === 'L2' && args.useCapellaSarif !== false && existsSync(capellaSarifPath)) {
    const sarifBytes = readFileSync(capellaSarifPath);
    const sha256 = createHash('sha256').update(sarifBytes).digest('hex');
    const filterManifestPath = path.join(capellaDir, 'filter-manifest.json');
    if (existsSync(filterManifestPath)) {
      const fm = JSON.parse(readFileSync(filterManifestPath, 'utf8')) as {
        schemaVersion?: unknown;
        sourceSha256?: unknown;
        filteredSha256?: unknown;
        runId?: unknown;
        filteredAt?: unknown;
      };
      if (
        fm.schemaVersion !== 1 ||
        fm.filteredSha256 !== sha256 ||
        typeof fm.sourceSha256 !== 'string' ||
        !/^[0-9a-f]{64}$/.test(fm.sourceSha256)
      ) {
        throw new Error(`Invalid SAST filter manifest provenance at ${filterManifestPath}`);
      }
      existingCapellaSarif = {
        path: capellaSarifPath,
        sha256,
        source: {
          kind: 'studio_filtered',
          sourceSha256: fm.sourceSha256,
          ...(typeof fm.runId === 'string' && { runId: fm.runId }),
          filteredAt: typeof fm.filteredAt === 'string' ? fm.filteredAt : new Date().toISOString(),
        },
      };
    } else {
      const runJsonPath = path.join(capellaDir, 'run.json');
      if (!existsSync(runJsonPath)) {
        throw new Error(`Unprovenanced pre-existing Capella SARIF at ${capellaSarifPath}: missing run.json`);
      }
      const runRecord = JSON.parse(readFileSync(runJsonPath, 'utf8')) as {
        finalState?: unknown;
        sarif?: { sha256?: unknown };
        inputFingerprint?: unknown;
        capellaFormatVersion?: unknown;
        promptSetVersion?: unknown;
      };
      if (
        runRecord.finalState !== 'succeeded' ||
        runRecord.sarif?.sha256 !== sha256 ||
        typeof runRecord.inputFingerprint !== 'string' ||
        typeof runRecord.capellaFormatVersion !== 'string' ||
        typeof runRecord.promptSetVersion !== 'string'
      ) {
        throw new Error(`Pre-existing Capella SARIF digest/state failed provenance verification in ${runJsonPath}`);
      }
      existingCapellaSarif = {
        path: capellaSarifPath,
        sha256,
        source: {
          kind: 'capella',
          inputFingerprint: runRecord.inputFingerprint,
          capellaFormatVersion: runRecord.capellaFormatVersion,
          promptSetVersion: runRecord.promptSetVersion,
        },
      };
    }
  }

  let existingExploitClasses: ReconciliationClass[] | undefined;
  if (args.entryStage === 'L4' || args.entryStage === 'L3') {
    const deliv = deliverablesDir(args.repoPath);
    const detected = ALL_RECONCILIATION_CLASSES.filter((cls) =>
      existsSync(path.join(deliv, `${cls}_exploit_collector.json`)),
    );
    if (detected.length > 0) {
      existingExploitClasses = detected;
    }
  }

  return {
    ...limits,
    webUrl: args.webUrl,
    repoPath: args.repoPath,
    workflowId: workspace.workflowId,
    sessionId: workspace.sessionId,
    ...(args.configPath && { configPath: args.configPath }),
    ...(args.pipelineTestingMode && { pipelineTestingMode: args.pipelineTestingMode }),
    ...(workspace.isResume && args.resumeFromWorkspace && { resumeFromWorkspace: args.resumeFromWorkspace }),
    ...(workspace.terminatedWorkflows.length > 0 && { terminatedWorkflows: workspace.terminatedWorkflows }),
    ...(args.customerOutputPath !== undefined && { customerOutputPath: args.customerOutputPath }),
    ...(effectiveAgenticSast !== undefined && { agenticSast: effectiveAgenticSast }),
    ...(orchestration.exploit !== undefined && { exploit: orchestration.exploit }),
    ...(args.authOnly && { authOnly: true }),
    ...(args.validateModel && { validateModel: true }),
    ...(args.entryStage !== undefined && { entryStage: args.entryStage }),
    ...(args.stopAfterStage !== undefined && { stopAfterStage: args.stopAfterStage }),
    ...(args.branchId !== undefined && { branchId: args.branchId }),
    ...(args.targetClasses !== undefined && { targetClasses: args.targetClasses }),
    ...(args.targetIdsByClass !== undefined && { targetIdsByClass: args.targetIdsByClass }),
    ...(args.mergeStrategy !== undefined && { mergeStrategy: args.mergeStrategy }),
    ...(args.l0Subtasks !== undefined && { l0Subtasks: args.l0Subtasks }),
    ...(args.includeCapella !== undefined && { includeCapella: args.includeCapella }),
    ...(args.useCapellaSarif !== undefined && { useCapellaSarif: args.useCapellaSarif }),
    ...(existingCapellaSarif !== undefined && { existingCapellaSarif }),
    ...(existingExploitClasses !== undefined && { existingExploitClasses }),
    ...(args.skipPreflight && { skipPreflight: true }),
    ...(args.triggerL4After !== undefined && { triggerL4After: args.triggerL4After }),
  };
}

// === Workflow Result Handling ===

async function waitForWorkflowResult(
  handle: WorkflowHandle<(input: PipelineInput) => Promise<PipelineState>>,
  workspace: WorkspaceResolution,
  workerDone: Promise<void>,
  signalAbortPromise: Promise<never>,
): Promise<void> {
  const progressInterval = setInterval(async () => {
    try {
      const progress = await handle.query<PipelineProgress>(PROGRESS_QUERY);
      const elapsed = Math.floor(progress.elapsedMs / 1000);
      const expectedCount = progress.expectedAgents.length;
      // Agentic SAST runs alongside the phase above, so the line names it while it is working.
      const agenticSast = progress.agenticSast.status === 'running' ? ' | Agentic SAST: running' : '';
      console.log(
        `[${elapsed}s] Phase: ${progress.currentPhase || 'unknown'} | Agent: ${progress.currentAgent || 'none'} | Completed: ${progress.completedAgents.length + progress.skippedAgents.length}/${expectedCount}${agenticSast}`,
      );
    } catch {
      // Workflow may have completed
    }
  }, 30000);

  // Prevent unhandled rejection if workerDone rejects before/outside race.
  const workerGuard: Promise<never> = workerDone.then(
    () => {
      throw new Error('Temporal worker exited unexpectedly before workflow completion.');
    },
    (err: unknown) => {
      throw err instanceof Error ? err : new Error(String(err));
    },
  );
  workerGuard.catch(() => undefined);

  try {
    const result = await Promise.race([handle.result(), workerGuard, signalAbortPromise]);
    clearInterval(progressInterval);

    // The returned workflow state distinguishes completed, partial, and cancelled runs;
    // each prints its own terminal line so degradation is never labelled as full success.
    if (result.status === 'partial') {
      console.log('\nScan completed with gaps (partial). The reasons are listed below.');
      for (const reason of result.partialReasons) {
        const message = safePartialReasonMessage(reason);
        if (message !== undefined) console.log(`  - ${message}`);
      }
      // The reason above says a class of coverage degraded; these three name the sanitized
      // agentic-SAST failure behind it, under the same labels every other surface uses.
      if (result.agenticSast.status === 'failed') {
        const stage = ACCEPTED_CAPELLA_FAILURE_STAGES.includes(result.agenticSast.failedStage)
          ? capellaTerminalStageLabel(result.agenticSast.failedStage)
          : 'orchestration';
        const message = isCapellaSafeFailureMessage(result.agenticSast.error)
          ? result.agenticSast.error
          : 'An agentic SAST step failed.';
        console.log(`    Agentic SAST stopped at: ${stage}`);
        console.log(`    What happened: ${message}`);
        const code = safeFailureCode(result.agenticSast.errorCode);
        if (code !== undefined) {
          console.log(`    Reference code (for a bug report): ${code}`);
        }
      }
    } else if (result.status === 'cancelled') {
      console.log('\nScan cancelled before it finished.');
    } else if (result.authOnly) {
      console.log('\nAuthentication validated. No pentest was run (--validate-auth).');
    } else if (result.validateModel) {
      console.log('\nModel validated. No pentest was run (--validate-model).');
    } else {
      console.log('\nScan completed.');
    }
    if (result.summary) {
      console.log(`Duration: ${Math.floor(result.summary.totalDurationMs / 1000)}s`);
      console.log(`Agents resolved: ${result.summary.agentCount}`);
      // Agentic SAST is not an agent, so it is absent from the count above; name it so its spend in
      // Run cost is accounted for. The failure detail, if any, already printed above.
      if (result.agenticSast.status === 'succeeded') {
        const sastGroup = summarizeOperationalMetrics(result.operationalMetrics).find(
          (group) => group.key === 'agentic-sast',
        );
        const cost = sastGroup === undefined || sastGroup.costUsd === null ? 'N/A' : `$${sastGroup.costUsd.toFixed(4)}`;
        const duration = sastGroup === undefined ? '0s' : `${Math.floor(sastGroup.durationMs / 1000)}s`;
        const coverage = result.agenticSast.coverage === 'reduced' ? ' — reduced coverage' : '';
        console.log(`Agentic SAST: completed (${duration}, ${cost})${coverage}`);
      } else if (result.agenticSast.status === 'failed') {
        console.log('Agentic SAST: failed');
      }
      console.log(`Total turns: ${result.summary.totalTurns}`);
      console.log(`Run cost: $${result.summary.totalCostUsd.toFixed(4)}`);
      if (result.summary.usageAccountingComplete === false) {
        console.log('Cost is incomplete — some background work is not included in this total.');
      }

      if (workspace.isResume) {
        try {
          const session = await readJson<SessionJson>(
            resolveSessionJsonPath(path.join(WORKSPACES_DIR, workspace.sessionId)),
          );
          console.log(`Cumulative cost: $${session.metrics.total_cost_usd.toFixed(4)}`);
        } catch {
          // Non-fatal
        }
      }
    }
  } catch (error) {
    clearInterval(progressInterval);
    console.error('\nScan failed. Reference code: WORKFLOW_FAILED');
    throw error;
  }
}

// === Main Entry Point ===

/** A scan whose workflow is durably submitted, with the handles run() needs to await it. */
interface StartedScan {
  handle: WorkflowHandle<(input: PipelineInput) => Promise<PipelineState>>;
  workspace: WorkspaceResolution;
  worker: Worker;
  workerDone: Promise<void>;
  cleanupTempDirs: () => void;
}

/**
 * Run every step that precedes the durable creation of the workflow: config parsing, workspace
 * resolution, worker setup, and workflow submission. A failure anywhere here is a startup failure
 * — Temporal holds no record yet — so the reason is persisted for the CLI before it propagates.
 */
const WORKER_ATTACH_ENV = 'SHANNON_WORKER_ATTACH';

/**
 * Poll-only attach for a workflow that is already executing.
 *
 * The CLI supervisor restarts the worker container when it disappears; the workflow itself is
 * durable, so all that is missing is a process polling its task queue. Anything that creates or
 * resumes a workflow would instead terminate the live execution, so this path never calls
 * `workflow.start`, never terminates previous runs, and never writes startup state.
 */
async function attachToRunningScan(
  client: Client,
  connection: NativeConnection,
  args: CliArgs,
): Promise<StartedScan> {
  if (args.workflowId === undefined || args.workflowId.trim() === '') {
    throw new Error(`${WORKER_ATTACH_ENV}=1 requires --workflow-id <id> of the running scan.`);
  }
  const workflowId = args.workflowId;
  // `--workspace` is parsed into resumeFromWorkspace; attach mode needs it only for the session id.
  const workspaceName = args.resumeFromWorkspace;
  if (workspaceName === undefined) {
    throw new Error(`${WORKER_ATTACH_ENV}=1 requires the workspace name (--workspace).`);
  }

  const handle = client.workflow.getHandle(workflowId);
  const description = await handle.describe();
  const status = description.status.name;
  if (status !== 'RUNNING' && status !== 'PAUSED') {
    throw new Error(
      `Refusing to attach: workflow ${workflowId} is ${status}, not running. Re-run the scan instead.`,
    );
  }

  const workflowBundle = await bundleWorkflowCode({
    workflowsPath: path.join(__dirname, 'workflows.js'),
  });
  const productionActivities = createProductionActivityRegistry({
    repositoryPath: args.repoPath,
    webUrl: args.webUrl,
    workspacesDir: WORKSPACES_DIR,
  });
  const worker = await Worker.create({
    connection,
    namespace: 'default',
    workflowBundle,
    activities: productionActivities,
    taskQueue: args.taskQueue,
    maxConcurrentActivityTaskExecutions: 25,
  });
  const workerDone = worker.run();
  console.log(
    `Attached to running scan ${workflowId} on task queue ${args.taskQueue}; polling only (no workflow was started or resumed).`,
  );

  const workspace: WorkspaceResolution = {
    workflowId,
    sessionId: workspaceName,
    isResume: true,
    terminatedWorkflows: [],
  };
  return { handle, workspace, worker, workerDone, cleanupTempDirs: () => undefined };
}

async function startScan(client: Client, connection: NativeConnection, args: CliArgs): Promise<StartedScan> {
  // Supervisor recovery: re-attach a poller to an execution that is already running. Starting or
  // resuming here would terminate that execution (`Superseded by resume workflow`), which is the
  // opposite of recovery — so this path deliberately touches no workflow lifecycle API.
  if (process.env[WORKER_ATTACH_ENV] === '1') {
    return await attachToRunningScan(client, connection, args);
  }

  let worker: Worker | undefined;
  let workerDone: Promise<void> | undefined;
  try {
    // 1. Fail fast if the OS kernel flock helper (`python3`) is missing before workflow creation.
    await assertWorkspaceLockHelperAvailable();

    // 2. Validate env limits and scan config BEFORE terminating any live workflow or running
    // pre-recon/recon, then check lane boundary capability using the resolved laneInstances.
    const envLimits = readRunLimits();
    const orchestration = await loadOrchestrationConfig(args.configPath, args.includeCapella);
    const concurrencyProfile = resolveConcurrencyProfile(
      process.env[CONCURRENCY_PROFILE_ENV],
      resolveConfiguredBaseUrl(),
    );
    const limits = mergeRunLimits(envLimits, orchestration.concurrency, concurrencyProfile);
    if (concurrencyProfile === 'local-gpu') {
      console.log(
        `Applying local-gpu concurrency profile (global_llm=${limits.globalLlmConcurrency}, max_lanes=${limits.maxLanes ?? 'unset'}, lane_instances=${limits.laneInstances ?? 'unset'})`,
      );
    }
    configureGlobalLlmGate(limits.globalLlmConcurrency ?? DEFAULT_GLOBAL_LLM_CONCURRENCY);
    const resumeLanePrivateExists =
      args.resumeFromWorkspace !== undefined &&
      isValidWorkspaceName(args.resumeFromWorkspace) &&
      (await fileExists(
        lanePrivateRoot(
          generateInternalPath({
            id: args.resumeFromWorkspace,
            webUrl: args.webUrl,
            repoPath: args.repoPath,
          }),
        ),
      ));
    if ((limits.laneInstances ?? 1) > 1 || resumeLanePrivateExists) {
      const probe = await probeLaneEnclave();
      const gate = laneEnclaveRequirement({
        instances: limits.laneInstances ?? 1,
        sharded: true,
        probe,
      });
      if (gate.refusal !== undefined) {
        throw new PentestError(gate.refusal, 'config', false, {
          reason: 'startup-lane-boundary-unavailable',
        });
      }
    }

    // 3. Resolve workspace state cleanly after config & enclave checks pass.
    const workspace = await resolveWorkspace(client, args, orchestration.exploit ?? true);
    let materializedOverridesDir: string | undefined;
    const prevOverridesEnv = process.env[PROMPT_OVERRIDES_ENV];
    const activeOverridesDir = resolvePromptOverridesDir();
    if (activeOverridesDir !== undefined) {
      try {
        const snapshot = await capturePromptRunSnapshot(activeOverridesDir);
        const wsDir = path.join(WORKSPACES_DIR, workspace.sessionId);
        await writeBranchPromptSnapshot(wsDir, 'main', workspace.workflowId, snapshot);
        if (snapshot.overrides.length > 0) {
          materializedOverridesDir = mkdtempSync(path.join(os.tmpdir(), 'shannon-prompt-overrides-'));
          for (const { effective_sha256: _digest, ...record } of snapshot.overrides) {
            await writePromptOverride({ schema_version: 1, ...record }, materializedOverridesDir);
          }
          process.env[PROMPT_OVERRIDES_ENV] = materializedOverridesDir;
        }
      } catch {
        if (materializedOverridesDir !== undefined) {
          rmSync(materializedOverridesDir, { recursive: true, force: true });
          materializedOverridesDir = undefined;
        }
        // Prompt snapshot archiving is best-effort traceability; never block scan startup.
      }
    }
    const cleanupTempDirs = (): void => {
      if (materializedOverridesDir !== undefined) {
        rmSync(materializedOverridesDir, { recursive: true, force: true });
        materializedOverridesDir = undefined;
      }
      if (prevOverridesEnv === undefined) delete process.env[PROMPT_OVERRIDES_ENV];
      else process.env[PROMPT_OVERRIDES_ENV] = prevOverridesEnv;
    };

    // 4. Bundle workflows and create the worker with the collision-checked activity registry.
    console.log('Preparing scan...');
    const workflowBundle = await bundleWorkflowCode({
      workflowsPath: path.join(__dirname, 'workflows.js'),
    });

    const productionActivities = createProductionActivityRegistry({
      repositoryPath: args.repoPath,
      webUrl: args.webUrl,
      workspacesDir: WORKSPACES_DIR,
    });
    // args.taskQueue is generated fresh per scan (see resolveWorkspace), so Temporal can only
    // ever route this worker's activities to this scan's own container: an activity task from
    // an older or unrelated scan can never execute against the repo mounted here.
    worker = await Worker.create({
      connection,
      namespace: 'default',
      workflowBundle,
      activities: productionActivities,
      taskQueue: args.taskQueue,
      maxConcurrentActivityTaskExecutions: 25,
    });

    // 5. Build the fixed-scope pipeline input and start worker polling in the background.
    const input = buildPipelineInput(args, workspace, orchestration, limits);
    workerDone = worker.run();

    // 6. Submit workflow to the same task queue. Past this point the run exists in Temporal.
    const handle = await client.workflow.start<(input: PipelineInput) => Promise<PipelineState>>(
      'pentestPipelineWorkflow',
      {
        taskQueue: args.taskQueue,
        workflowId: workspace.workflowId,
        args: [input],
      },
    );

    return { handle, workspace, worker, workerDone, cleanupTempDirs };
  } catch (startupError) {
    if (worker !== undefined && workerDone !== undefined) {
      try {
        worker.shutdown();
      } catch {
        // Ignore shutdown errors on startup abort.
      }
      await workerDone.catch(() => undefined);
    }
    persistStartupError(args.resumeFromWorkspace, startupError, 'startup');
    throw startupError;
  }
}

async function run(): Promise<void> {
  // 1. Parse CLI args
  const args = parseCliArgs(process.argv.slice(2));

  // One scan per worker process, so an auth-only or model-validation run is a process-wide fact.
  // The log writers read these to frame the log as a validation rather than a pentest.
  if (args.authOnly) process.env.SHANNON_AUTH_ONLY = '1';
  if (args.validateModel) process.env.SHANNON_VALIDATE_MODEL = '1';

  // 2. Connect to Temporal server
  const address = process.env.TEMPORAL_ADDRESS || 'localhost:7233';
  console.log(`Connecting to Temporal at ${address}...`);

  const connection = await NativeConnection.connect({ address });
  const clientConnection = await Connection.connect({ address });
  const client = new Client({ connection: clientConnection });

  let activeWorker: Worker | undefined;
  let activeWorkerDone: Promise<void> | undefined;
  let cleanupScanTempDirs: (() => void) | undefined;
  let rejectOnSignal: ((err: Error) => void) | undefined;
  const signalAbortPromise = new Promise<never>((_resolve, reject) => {
    rejectOnSignal = reject;
  });
  signalAbortPromise.catch(() => undefined);

  const onSignal = (signal: NodeJS.Signals): void => {
    console.error(`\nReceived ${signal}; shutting down worker gracefully...`);
    try {
      activeWorker?.shutdown();
    } catch {
      // Ignore duplicate shutdown
    }
    rejectOnSignal?.(new Error(`Worker interrupted by ${signal}`));
  };
  process.on('SIGINT', onSignal);
  process.on('SIGTERM', onSignal);

  try {
    // 3. Start the scan: parse config, resolve the workspace, and submit the workflow.
    const started = await startScan(client, connection, args);
    activeWorker = started.worker;
    activeWorkerDone = started.workerDone;
    cleanupScanTempDirs = started.cleanupTempDirs;

    // 4. Wait for workflow result (racing worker crash & SIGINT/SIGTERM).
    await waitForWorkflowResult(started.handle, started.workspace, started.workerDone, signalAbortPromise);
  } finally {
    process.off('SIGINT', onSignal);
    process.off('SIGTERM', onSignal);
    if (activeWorker !== undefined) {
      try {
        activeWorker.shutdown();
      } catch {
        // Worker may already be shutting down or stopped.
      }
    }
    if (activeWorkerDone !== undefined) {
      await activeWorkerDone.catch(() => undefined);
    }
    cleanupScanTempDirs?.();
    await connection.close();
    await clientConnection.close();
  }
}

const invokedPath = process.argv[1] ? path.resolve(process.argv[1]) : undefined;
if (invokedPath === fileURLToPath(import.meta.url)) {
  run().catch((error) => {
    // startScan persists pre-workflow failures for the CLI; this also logs them in the container.
    const message = error instanceof Error ? error.message : String(error);
    console.error(`Worker failed: ${message}`);
    process.exit(1);
  });
}
