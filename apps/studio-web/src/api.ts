import type {
  BranchRecord,
  ConcurrencyOverrideInput,
  FixtureSourceSummary,
  PromptCatalogSummary,
  PromptDetail,
  PromptPreviewResult,
  PromptRunSnapshot,
  RiskQueueManifest,
  StageArtifactNode,
  StudioLlmModelOption,
  StudioRunEvent,
  StudioRunRecord,
  TargetedDispatchRequest,
  WorkspaceRuntimeSettings,
  WorkspaceSummary,
} from '@shannon/contracts';

export interface HealthResponse {
  readonly ok: boolean;
  readonly service: string;
  readonly workspaces_dir: string;
  readonly overrides_dir: string;
  readonly studio_state_dir?: string;
  readonly engine_git_branch?: string;
}

export interface ConcurrencyBoundsResponse {
  readonly bounds: Readonly<Record<keyof ConcurrencyOverrideInput, number>>;
  readonly defaults: Required<ConcurrencyOverrideInput>;
}

export interface BranchRiskStatus {
  readonly status: string;
  readonly severity?: string;
  readonly title?: string;
}

export interface BranchRiskQueueResponse {
  readonly manifest: RiskQueueManifest;
  readonly statuses: Readonly<Record<string, BranchRiskStatus>>;
}

async function fetchJson<T>(url: string, init?: RequestInit): Promise<T> {
  const response = await fetch(url, {
    ...init,
    headers: {
      'Content-Type': 'application/json',
      ...(init?.headers ?? {}),
    },
  });
  const text = await response.text();
  let parsed: unknown = {};
  if (text.length > 0) {
    parsed = JSON.parse(text) as unknown;
  }
  if (!response.ok) {
    const errMsg =
      parsed && typeof parsed === 'object' && 'error' in parsed
        ? String((parsed as { error: unknown }).error)
        : `HTTP ${response.status}`;
    throw new Error(errMsg);
  }
  return parsed as T;
}

export const studioApi = {
  getHealth: () => fetchJson<HealthResponse>('/api/health'),
  getConcurrencyBounds: () => fetchJson<ConcurrencyBoundsResponse>('/api/concurrency/bounds'),
  listFixtures: () => fetchJson<{ readonly fixtures: FixtureSourceSummary[] }>('/api/fixtures'),
  listModels: () =>
    fetchJson<{ readonly models: StudioLlmModelOption[]; readonly default_model?: string }>('/api/models'),

  listWorkspaces: () => fetchJson<{ readonly workspaces: WorkspaceSummary[] }>('/api/workspaces'),
  getWorkspaceSettings: (ws: string) =>
    fetchJson<{ readonly settings: WorkspaceRuntimeSettings }>(
      `/api/workspaces/${encodeURIComponent(ws)}/settings`,
    ),
  saveWorkspaceSettings: (
    ws: string,
    payload: { readonly web_url?: string; readonly repo_path?: string; readonly config_path?: string },
  ) =>
    fetchJson<{ readonly settings: WorkspaceRuntimeSettings }>(
      `/api/workspaces/${encodeURIComponent(ws)}/settings`,
      { method: 'PUT', body: JSON.stringify(payload) },
    ),

  listBranches: (ws: string) =>
    fetchJson<{ readonly workspace: string; readonly branches: BranchRecord[] }>(
      `/api/workspaces/${encodeURIComponent(ws)}/branches`,
    ),
  forkBranch: (
    ws: string,
    payload: {
      readonly branch_id: string;
      readonly from_stage?: 'L0' | 'L1' | 'L2' | 'L3' | 'L4';
      readonly notes?: string;
    },
  ) =>
    fetchJson<{ readonly branch: BranchRecord }>(`/api/workspaces/${encodeURIComponent(ws)}/branches`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  deleteBranch: (ws: string, branchId: string) =>
    fetchJson<{ readonly deleted: boolean }>(
      `/api/workspaces/${encodeURIComponent(ws)}/branches/${encodeURIComponent(branchId)}`,
      { method: 'DELETE' },
    ),

  getStageArtifacts: (ws: string, branchId: string) =>
    fetchJson<{ readonly workspace: string; readonly branch_id: string; readonly stages: StageArtifactNode[] }>(
      `/api/workspaces/${encodeURIComponent(ws)}/artifacts?branch=${encodeURIComponent(branchId)}`,
    ),
  readArtifact: (ws: string, branchId: string, relPath: string) =>
    fetchJson<{ readonly path: string; readonly content: string; readonly sizeBytes: number; readonly truncated: boolean }>(
      `/api/workspaces/${encodeURIComponent(ws)}/artifact?branch=${encodeURIComponent(branchId)}&path=${encodeURIComponent(relPath)}`,
    ),
  getRiskQueue: (ws: string, branchId: string) =>
    fetchJson<BranchRiskQueueResponse>(
      `/api/workspaces/${encodeURIComponent(ws)}/risks?branch=${encodeURIComponent(branchId)}`,
    ),

  dispatchRun: (ws: string, payload: Omit<TargetedDispatchRequest, 'workspace'>) =>
    fetchJson<{ readonly run: StudioRunRecord }>(`/api/workspaces/${encodeURIComponent(ws)}/dispatch`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  listRuns: () => fetchJson<{ readonly runs: StudioRunRecord[] }>('/api/runs'),
  getRun: (runId: string) =>
    fetchJson<{
      readonly run: StudioRunRecord;
      readonly events: StudioRunEvent[];
      readonly prompt_snapshot?: PromptRunSnapshot | null;
    }>(`/api/runs/${encodeURIComponent(runId)}`),
  cancelRun: (runId: string) =>
    fetchJson<{ readonly run: StudioRunRecord }>(`/api/runs/${encodeURIComponent(runId)}/cancel`, {
      method: 'POST',
      body: '{}',
    }),
  deleteRun: (runId: string) =>
    fetchJson<{ readonly deleted: boolean }>(`/api/runs/${encodeURIComponent(runId)}`, {
      method: 'DELETE',
    }),
  promoteRun: (runId: string, payload: { readonly branch_id: string; readonly notes?: string }) =>
    fetchJson<{ readonly branch: BranchRecord }>(`/api/runs/${encodeURIComponent(runId)}/promote`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  getRunArtifacts: (runId: string) =>
    fetchJson<{ readonly run_id: string; readonly workspace: string; readonly stages: StageArtifactNode[] }>(
      `/api/runs/${encodeURIComponent(runId)}/artifacts`,
    ),
  readRunArtifact: (runId: string, relPath: string) =>
    fetchJson<{ readonly path: string; readonly content: string; readonly sizeBytes: number; readonly truncated: boolean }>(
      `/api/runs/${encodeURIComponent(runId)}/artifact?path=${encodeURIComponent(relPath)}`,
    ),
  getRunRiskQueue: (runId: string) =>
    fetchJson<BranchRiskQueueResponse>(`/api/runs/${encodeURIComponent(runId)}/risks`),

  subscribeRunEvents: (
    runId: string,
    onEvent: (ev: StudioRunEvent) => void,
    onEnd: (run: StudioRunRecord) => void,
    onError: (err: string) => void,
  ): (() => void) => {
    const es = new EventSource(`/api/runs/${encodeURIComponent(runId)}/events`);
    es.addEventListener('run-event', (raw) => {
      const msg = raw as MessageEvent<string>;
      onEvent(JSON.parse(msg.data) as StudioRunEvent);
    });
    es.addEventListener('run-end', (raw) => {
      const msg = raw as MessageEvent<string>;
      onEnd(JSON.parse(msg.data) as StudioRunRecord);
      es.close();
    });
    es.onerror = () => {
      onError('SSE stream disconnected');
      es.close();
    };
    return () => es.close();
  },

  listPrompts: () =>
    fetchJson<{ readonly prompts: PromptCatalogSummary[]; readonly overrides_dir: string }>('/api/prompts'),
  getPromptDetail: (promptId: string) =>
    fetchJson<{ readonly detail: PromptDetail }>(`/api/prompts/${encodeURIComponent(promptId)}`),
  savePromptOverride: (
    promptId: string,
    payload: { readonly system_prompt?: string; readonly user_template?: string },
  ) =>
    fetchJson<{ readonly detail: PromptDetail }>(`/api/prompts/${encodeURIComponent(promptId)}/override`, {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),
  resetPromptOverride: (promptId: string) =>
    fetchJson<{ readonly detail: PromptDetail }>(`/api/prompts/${encodeURIComponent(promptId)}/override`, {
      method: 'DELETE',
    }),
  previewPrompt: (
    promptId: string,
    payload: { readonly draft_system_prompt?: string; readonly draft_user_template?: string },
  ) =>
    fetchJson<{ readonly preview: PromptPreviewResult }>(
      `/api/prompts/${encodeURIComponent(promptId)}/preview`,
      { method: 'POST', body: JSON.stringify(payload) },
    ),
  exportPromptToRepo: (promptId: string) =>
    fetchJson<{ readonly exportedPaths: readonly string[]; readonly detail: PromptDetail }>(
      `/api/prompts/${encodeURIComponent(promptId)}/export-to-repo`,
      { method: 'POST', body: '{}' },
    ),
  getPromptSnapshot: () => fetchJson<{ readonly snapshot: PromptRunSnapshot }>('/api/prompts/snapshot'),
};
