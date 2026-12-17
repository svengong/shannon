import { useCallback, useEffect, useState } from 'react';
import type {
  BranchRecord,
  ConcurrencyOverrideInput,
  FixtureSourceSummary,
  StageArtifactNode,
  StudioLlmModelOption,
  StudioRunMode,
  StudioRunRecord,
  WorkspaceRuntimeSettings,
  WorkspaceSummary,
} from '@shannon/contracts';
import {
  studioApi,
  type BranchRiskQueueResponse,
  type ConcurrencyBoundsResponse,
} from '../api.js';
import { defaultConcurrencyValues } from './studio-shared.js';

export interface StudioControllerState {
  workspaces: WorkspaceSummary[];
  selectedWs: string;
  setSelectedWs: (ws: string) => void;
  branches: BranchRecord[];
  selectedBranchId: string;
  setSelectedBranchId: (branchId: string) => void;
  sourceRunId: string | null;
  setSourceRunId: (runId: string | null) => void;
  runMode: StudioRunMode;
  setRunMode: (mode: StudioRunMode) => void;
  forkName: string;
  setForkName: (name: string) => void;
  wsSettings: WorkspaceRuntimeSettings | null;
  settingsForm: { web_url: string; repo_path: string; config_path: string };
  setSettingsForm: (next: { web_url: string; repo_path: string; config_path: string }) => void;
  savingSettings: boolean;
  stageArtifacts: StageArtifactNode[];
  riskQueue: BranchRiskQueueResponse | null;
  bounds: ConcurrencyBoundsResponse | null;
  concurrency: ConcurrencyOverrideInput;
  setConcurrency: (next: ConcurrencyOverrideInput) => void;
  fixtures: FixtureSourceSummary[];
  llmModels: StudioLlmModelOption[];
  selectedLlmModel: string;
  setSelectedLlmModel: (spec: string) => void;
  runs: StudioRunRecord[];
  setRuns: React.Dispatch<React.SetStateAction<StudioRunRecord[]>>;
  errorMsg: string | null;
  setErrorMsg: (msg: string | null) => void;
  refreshAll: () => Promise<void>;
  refreshBranchesAndArtifacts: (ws: string, branchId: string, explicitSourceRunId?: string | null) => Promise<void>;
  handleForkBranch: () => Promise<void>;
  handleDeleteBranch: (branchId: string) => Promise<void>;
  handleSaveSettings: () => Promise<void>;
  handleDeleteRun: (runId: string) => Promise<void>;
  upsertRunRecord: (run: StudioRunRecord) => void;
}

export function useStudioController(): StudioControllerState {
  const [workspaces, setWorkspaces] = useState<WorkspaceSummary[]>([]);
  const [selectedWs, setSelectedWs] = useState('');
  const [branches, setBranches] = useState<BranchRecord[]>([]);
  const [selectedBranchId, setSelectedBranchId] = useState('main');
  const [sourceRunId, setSourceRunId] = useState<string | null>(null);
  const [runMode, setRunMode] = useState<StudioRunMode>('quick');
  const [forkName, setForkName] = useState('');

  const [wsSettings, setWsSettings] = useState<WorkspaceRuntimeSettings | null>(null);
  const [settingsForm, setSettingsForm] = useState({ web_url: '', repo_path: '', config_path: '' });
  const [savingSettings, setSavingSettings] = useState(false);

  const [stageArtifacts, setStageArtifacts] = useState<StageArtifactNode[]>([]);
  const [riskQueue, setRiskQueue] = useState<BranchRiskQueueResponse | null>(null);
  const [bounds, setBounds] = useState<ConcurrencyBoundsResponse | null>(null);
  const [concurrency, setConcurrency] = useState<ConcurrencyOverrideInput>(() => defaultConcurrencyValues(null));
  const [fixtures, setFixtures] = useState<FixtureSourceSummary[]>([]);
  const [llmModels, setLlmModels] = useState<StudioLlmModelOption[]>([]);
  const [selectedLlmModel, setSelectedLlmModel] = useState('');
  const [runs, setRuns] = useState<StudioRunRecord[]>([]);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const refreshBranchesAndArtifacts = useCallback(
    async (ws: string, branchId: string, explicitSourceRunId: string | null = sourceRunId) => {
      if (!ws) return;
      try {
        const [branchRes, settingsRes] = await Promise.all([
          studioApi.listBranches(ws),
          studioApi.getWorkspaceSettings(ws),
        ]);
        setBranches(branchRes.branches);
        setWsSettings(settingsRes.settings);
        setSettingsForm({
          web_url: settingsRes.settings.web_url ?? '',
          repo_path: settingsRes.settings.repo_path ?? '',
          config_path: settingsRes.settings.config_path ?? '',
        });

        const resolvedBranch =
          branchRes.branches.find((b) => b.branch_id === branchId)?.branch_id ??
          branchRes.branches[0]?.branch_id ??
          'main';
        if (resolvedBranch !== branchId) {
          setSelectedBranchId(resolvedBranch);
        }

        const [artRes, riskRes] = explicitSourceRunId
          ? await Promise.all([
              studioApi.getRunArtifacts(explicitSourceRunId).catch(() => ({
                run_id: explicitSourceRunId,
                workspace: ws,
                stages: [] as StageArtifactNode[],
              })),
              studioApi.getRunRiskQueue(explicitSourceRunId).catch(() => null),
            ])
          : await Promise.all([
              studioApi.getStageArtifacts(ws, resolvedBranch).catch(() => ({
                workspace: ws,
                branch_id: resolvedBranch,
                stages: [] as StageArtifactNode[],
              })),
              studioApi.getRiskQueue(ws, resolvedBranch).catch(() => null),
            ]);
        setStageArtifacts(artRes.stages);
        setRiskQueue(riskRes);
      } catch (err) {
        setErrorMsg(err instanceof Error ? err.message : String(err));
      }
    },
    [sourceRunId],
  );

  const refreshAll = useCallback(async () => {
    try {
      const [wsRes, boundsRes, fixturesRes, runsRes, modelsRes] = await Promise.all([
        studioApi.listWorkspaces(),
        studioApi.getConcurrencyBounds(),
        studioApi.listFixtures(),
        studioApi.listRuns(),
        studioApi.listModels().catch(() => ({ models: [] as StudioLlmModelOption[], default_model: undefined })),
      ]);
      setWorkspaces(wsRes.workspaces);
      setBounds(boundsRes);
      setConcurrency((prev) => ({
        ...defaultConcurrencyValues(boundsRes),
        ...prev,
      }));
      setFixtures(fixturesRes.fixtures);
      setLlmModels(modelsRes.models);
      setSelectedLlmModel((prev) => {
        if (prev && modelsRes.models.some((m) => m.spec === prev)) return prev;
        return modelsRes.default_model ?? modelsRes.models[0]?.spec ?? '';
      });
      setRuns(runsRes.runs);
      setSelectedWs((prev) => {
        if (prev && wsRes.workspaces.some((w) => w.workspace === prev)) return prev;
        return wsRes.workspaces[0]?.workspace ?? '';
      });
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    }
  }, []);

  useEffect(() => {
    void refreshAll();
  }, [refreshAll]);

  useEffect(() => {
    if (!selectedWs) return;
    void refreshBranchesAndArtifacts(selectedWs, selectedBranchId, sourceRunId);
  }, [selectedWs, selectedBranchId, sourceRunId, refreshBranchesAndArtifacts]);

  const handleForkBranch = useCallback(async () => {
    if (!selectedWs || !forkName.trim()) return;
    setErrorMsg(null);
    try {
      const res = await studioApi.forkBranch(selectedWs, {
        branch_id: forkName.trim(),
      });
      setForkName('');
      setSourceRunId(null);
      setRunMode('branch');
      setSelectedBranchId(res.branch.branch_id);
      await refreshBranchesAndArtifacts(selectedWs, res.branch.branch_id, null);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    }
  }, [selectedWs, forkName, refreshBranchesAndArtifacts]);

  const handleDeleteBranch = useCallback(
    async (branchId: string) => {
      if (!selectedWs) return;
      setErrorMsg(null);
      try {
        await studioApi.deleteBranch(selectedWs, branchId);
        const fallback = selectedBranchId === branchId ? 'main' : selectedBranchId;
        setSelectedBranchId(fallback);
        await refreshBranchesAndArtifacts(selectedWs, fallback, sourceRunId);
      } catch (err) {
        setErrorMsg(err instanceof Error ? err.message : String(err));
      }
    },
    [selectedWs, selectedBranchId, sourceRunId, refreshBranchesAndArtifacts],
  );

  const handleSaveSettings = useCallback(async () => {
    if (!selectedWs) return;
    setSavingSettings(true);
    setErrorMsg(null);
    try {
      const payload = {
        ...(settingsForm.web_url.trim() ? { web_url: settingsForm.web_url.trim() } : {}),
        ...(settingsForm.repo_path.trim() ? { repo_path: settingsForm.repo_path.trim() } : {}),
        ...(settingsForm.config_path.trim() ? { config_path: settingsForm.config_path.trim() } : {}),
      };
      const res = await studioApi.saveWorkspaceSettings(selectedWs, payload);
      setWsSettings(res.settings);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setSavingSettings(false);
    }
  }, [selectedWs, settingsForm]);

  const handleDeleteRun = useCallback(async (runId: string) => {
    setErrorMsg(null);
    try {
      await studioApi.deleteRun(runId);
      setRuns((prev) => prev.filter((r) => r.run_id !== runId));
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    }
  }, []);

  const upsertRunRecord = useCallback((updated: StudioRunRecord) => {
    setRuns((prev) => {
      const exists = prev.some((r) => r.run_id === updated.run_id);
      return exists ? prev.map((r) => (r.run_id === updated.run_id ? updated : r)) : [updated, ...prev];
    });
  }, []);

  return {
    workspaces,
    selectedWs,
    setSelectedWs,
    branches,
    selectedBranchId,
    setSelectedBranchId,
    sourceRunId,
    setSourceRunId,
    runMode,
    setRunMode,
    forkName,
    setForkName,
    wsSettings,
    settingsForm,
    setSettingsForm,
    savingSettings,
    stageArtifacts,
    riskQueue,
    bounds,
    concurrency,
    setConcurrency,
    fixtures,
    llmModels,
    selectedLlmModel,
    setSelectedLlmModel,
    runs,
    setRuns,
    errorMsg,
    setErrorMsg,
    refreshAll,
    refreshBranchesAndArtifacts,
    handleForkBranch,
    handleDeleteBranch,
    handleSaveSettings,
    handleDeleteRun,
    upsertRunRecord,
  };
}
