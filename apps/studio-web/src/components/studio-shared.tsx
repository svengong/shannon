import React, { useEffect, useState } from 'react';
import {
  ALL_RISK_CLASSES,
  type BranchRecord,
  type ConcurrencyOverrideInput,
  type PipelineLayer,
  type StageArtifactNode,
  type StudioFlowKind,
  type StudioRunMode,
  type WorkspaceRuntimeSettings,
  type WorkspaceSummary,
} from '@shannon/contracts';
import {
  studioApi,
  type BranchRiskQueueResponse,
  type ConcurrencyBoundsResponse,
} from '../api.js';

export const STAGES: readonly PipelineLayer[] = ['L0', 'L1', 'L2', 'L3', 'L4'];

export interface StageMeta {
  readonly id: PipelineLayer;
  readonly name: string;
  readonly shortName: string;
  readonly summary: string;
}

export const STAGE_META: Record<PipelineLayer, StageMeta> = {
  L0: {
    id: 'L0',
    name: 'Context & Recon',
    shortName: 'Pre-Recon & Recon',
    summary: '鉴权探活、源码并行测绘与攻击面侦察',
  },
  L1: {
    id: 'L1',
    name: 'Risk Discovery',
    shortName: 'Capella SAST & Vuln Agents',
    summary: 'Capella 静态审计分诊与五类漏洞专家分析',
  },
  L2: {
    id: 'L2',
    name: 'Risk Queue & Planning',
    shortName: 'Reconciliation & Risk Queue',
    summary: '多源线索对账、去重合并并构建攻击验证队列',
  },
  L3: {
    id: 'L3',
    name: 'Active Verification',
    shortName: 'Exploitation Lanes',
    summary: '按漏洞分片在隔离沙盒中并发执行利用链验证',
  },
  L4: {
    id: 'L4',
    name: 'Reporting & Archive',
    shortName: 'Report Synthesis',
    summary: '重编号、汇总已确认漏洞证据并生成最终报告',
  },
};

export const STAGE_CONCURRENCY_KEYS: Record<PipelineLayer, readonly (keyof ConcurrencyOverrideInput)[]> = {
  L0: ['global_llm', 'pre_recon', 'recon'],
  L1: [
    'global_llm',
    'capella_triage',
    'capella_audit',
    'capella_review',
    'capella_critic',
    'capella_confirm',
    'capella_calibrate',
  ],
  L2: ['global_llm'],
  L3: ['global_llm', 'max_lanes', 'lane_instances'],
  L4: ['global_llm'],
};

export const ALL_CONCURRENCY_KEYS: readonly (keyof ConcurrencyOverrideInput)[] = [
  'global_llm',
  'pre_recon',
  'recon',
  'capella_triage',
  'capella_audit',
  'capella_review',
  'capella_critic',
  'capella_confirm',
  'capella_calibrate',
  'max_lanes',
  'lane_instances',
];

export const FLOW_KIND_LABEL: Record<StudioFlowKind, string> = {
  single_step: '单步执行 · 真实 LLM',
  multi_step: '多步流程 · 真实 LLM',
  zero_llm_e2e: '零 LLM 验证 · 全局全流程',
};

export const FLOW_KIND_SHORT: Record<StudioFlowKind, string> = {
  single_step: '单步执行',
  multi_step: '多步流程',
  zero_llm_e2e: '零 LLM 验证',
};

export function getStagesInFlow(entryStage: PipelineLayer, stopAfterStage: PipelineLayer): readonly PipelineLayer[] {
  const startIdx = STAGES.indexOf(entryStage);
  const stopIdx = STAGES.indexOf(stopAfterStage);
  if (startIdx < 0 || stopIdx < startIdx) return [entryStage];
  return STAGES.slice(startIdx, stopIdx + 1);
}

export function formatBranchDisplay(branchId: string, isMain?: boolean): string {
  if (isMain || branchId === 'main') {
    return '原始扫描基线（只读）';
  }
  return branchId;
}

export function runStatusBadgeClass(status: string): string {
  if (status === 'completed') return 'badge badge-green';
  if (status === 'failed') return 'badge badge-rose';
  if (status === 'cancelled' || status === 'partial' || status === 'cancelling') return 'badge badge-amber';
  if (status === 'running') return 'badge badge-accent';
  return 'badge';
}

export function defaultConcurrencyValues(bounds: ConcurrencyBoundsResponse | null): ConcurrencyOverrideInput {
  if (!bounds) {
    return {
      global_llm: 8,
      pre_recon: 6,
      recon: 6,
      capella_triage: 12,
      capella_audit: 5,
      capella_review: 5,
      capella_critic: 5,
      capella_confirm: 5,
      capella_calibrate: 5,
      max_lanes: 12,
      lane_instances: 4,
    };
  }
  return { ...bounds.defaults };
}

export interface WorkspaceBaselineCardProps {
  stepNum?: string;
  title?: string;
  workspaces: readonly WorkspaceSummary[];
  selectedWs: string;
  onSelectWs: (ws: string) => void;
  branches: readonly BranchRecord[];
  runMode: StudioRunMode;
  onChangeRunMode?: (mode: StudioRunMode) => void;
  lockQuickMode?: boolean;
  selectedBranchId: string;
  onSelectBranchId: (branchId: string) => void;
  sourceRunId?: string | null;
  onClearSourceRun?: () => void;
  forkName: string;
  onChangeForkName: (name: string) => void;
  onForkBranch: () => void;
  onDeleteBranch: (branchId: string) => void;
  wsSettings: WorkspaceRuntimeSettings | null;
  settingsForm: { web_url: string; repo_path: string; config_path: string };
  onChangeSettingsForm: (next: { web_url: string; repo_path: string; config_path: string }) => void;
  onSaveSettings: () => void;
  savingSettings?: boolean;
  hideEnvironment?: boolean;
  requiresRepoPath?: boolean;
}

function formatPathSourceLabel(source?: 'saved' | 'launch' | 'auto'): { text: string; className: string } | null {
  if (source === 'saved') return { text: '已保存', className: 'badge badge-accent' };
  if (source === 'launch') return { text: 'CLI 记录', className: 'badge badge-accent' };
  if (source === 'auto') return { text: '规则自动识别', className: 'badge' };
  return null;
}

export const WorkspaceBaselineCard: React.FC<WorkspaceBaselineCardProps> = ({
  stepNum = '01',
  title = '被测项目与执行载体',
  workspaces,
  selectedWs,
  onSelectWs,
  branches,
  runMode,
  onChangeRunMode,
  lockQuickMode = false,
  selectedBranchId,
  onSelectBranchId,
  sourceRunId = null,
  onClearSourceRun,
  forkName,
  onChangeForkName,
  onForkBranch,
  onDeleteBranch,
  wsSettings,
  settingsForm,
  onChangeSettingsForm,
  onSaveSettings,
  savingSettings = false,
  hideEnvironment = false,
  requiresRepoPath = false,
}) => {
  const [showSettings, setShowSettings] = useState(false);
  const currentWs = workspaces.find((w) => w.workspace === selectedWs) ?? null;
  const forkBranches = branches.filter((b) => !b.is_main && b.branch_id !== 'main');

  useEffect(() => {
    if (requiresRepoPath && !settingsForm.repo_path.trim()) {
      setShowSettings(true);
    }
  }, [requiresRepoPath, settingsForm.repo_path]);

  return (
    <section className="step-card">
      <div className="step-head">
        <div className="step-head-left">
          <span className="step-num-badge">{stepNum}</span>
          <div>
            <div className="step-title">{title}</div>
            <div className="step-sub">
              选择本测试流作用的被测项目与产物载体（与顶部 Shannon 引擎代码分支相互独立）
            </div>
          </div>
        </div>
        {!hideEnvironment && (
          <button className="btn" type="button" onClick={() => setShowSettings((v) => !v)}>
            {showSettings ? '收起目标配置' : '目标环境配置'}
          </button>
        )}
      </div>

      {sourceRunId && (
        <div className="banner banner-ok row" style={{ justifyContent: 'space-between' }}>
          <span>
            当前测试流已衔接上游测试流产物：<span className="mono">{sourceRunId}</span>
          </span>
          {onClearSourceRun && (
            <button type="button" className="chip" onClick={onClearSourceRun}>
              切换为分支产物读取
            </button>
          )}
        </div>
      )}

      <div className="field-grid" style={{ gridTemplateColumns: lockQuickMode ? '1.25fr 1fr' : '1.05fr 1.35fr' }}>
        <div className="form-col">
          <label className="field-label">被测项目 (Workspace)</label>
          <select
            className="select"
            value={selectedWs}
            onChange={(e) => onSelectWs(e.target.value)}
            disabled={workspaces.length === 0}
          >
            {workspaces.length === 0 ? (
              <option value="">暂无可用被测项目</option>
            ) : (
              workspaces.map((ws) => (
                <option key={ws.workspace} value={ws.workspace}>
                  {ws.workspace}
                </option>
              ))
            )}
          </select>
          {currentWs && (
            <span className="muted" style={{ fontSize: '11px' }}>
              分支数: {currentWs.branch_count}
              {currentWs.web_url ? ` · ${currentWs.web_url}` : ''}
              {currentWs.readonly_legacy ? ' · 历史只读产物' : ''}
            </span>
          )}
        </div>

        <div className="form-col">
          <label className="field-label">执行载体</label>
          {lockQuickMode ? (
            <div className="sub-block" style={{ padding: '7px 10px' }}>
              <span className="badge badge-accent">临时单次运行 · 隔离空工作区</span>
              <div className="muted" style={{ fontSize: '11px', marginTop: 3 }}>
                从空白 Git 产物仓重跑全流程，保留完整测试流记录且绝不污染项目产物分支
              </div>
            </div>
          ) : (
            <div className="seg-control" style={{ alignSelf: 'flex-start' }}>
              <button
                type="button"
                className={`seg-btn ${runMode === 'quick' ? 'active' : ''}`}
                onClick={() => onChangeRunMode?.('quick')}
              >
                临时单次运行（不建分支 · 保留记录）
              </button>
              <button
                type="button"
                className={`seg-btn ${runMode === 'branch' ? 'active' : ''}`}
                onClick={() => onChangeRunMode?.('branch')}
              >
                项目产物分支（写入分支）
              </button>
            </div>
          )}
        </div>
      </div>

      {!lockQuickMode && (
        <div className="sub-block">
          <div className="panel-header" style={{ marginBottom: 7 }}>
            <span className="field-label">
              {runMode === 'quick'
                ? '读取起点产物来源（只读拷贝至本测试流临时目录）'
                : '写入目标 · 项目产物分支（原始扫描基线只读，不可直接写入）'}
            </span>
            <span className="muted" style={{ fontSize: '11px' }}>
              共 {branches.length} 个参考/分支节点
            </span>
          </div>

          <div className="branch-strip">
            {branches.map((b) => {
              const isBaseline = b.is_main || b.branch_id === 'main';
              const disabledForWrite = runMode === 'branch' && isBaseline;
              const isSelected = !sourceRunId && selectedBranchId === b.branch_id;
              return (
                <div key={b.branch_id} className="row" style={{ gap: 4 }}>
                  <button
                    type="button"
                    className={`branch-pill ${isSelected ? 'active' : ''}`}
                    disabled={disabledForWrite}
                    onClick={() => {
                      if (!disabledForWrite) {
                        onClearSourceRun?.();
                        onSelectBranchId(b.branch_id);
                      }
                    }}
                    title={
                      disabledForWrite
                        ? '原始扫描基线为只读参考，请先创建或选择一个项目产物分支'
                        : undefined
                    }
                  >
                    <span>{formatBranchDisplay(b.branch_id, b.is_main)}</span>
                    <span className="badge" style={{ fontSize: '10px', padding: '1px 6px' }}>
                      {isBaseline
                        ? '只读基线'
                        : `项目分支${b.created_from_stage ? ` · ${b.created_from_stage}` : ''}`}
                    </span>
                  </button>
                  {!isBaseline && (
                    <button
                      type="button"
                      className="chip"
                      title={`删除项目产物分支 ${b.branch_id}`}
                      onClick={() => onDeleteBranch(b.branch_id)}
                    >
                      ✕
                    </button>
                  )}
                </div>
              );
            })}
          </div>

          {runMode === 'branch' && !sourceRunId && (selectedBranchId === 'main' || forkBranches.length === 0) && (
            <div className="banner banner-warn" style={{ marginTop: 8 }}>
              当前为“项目产物分支”写入模式：请先分叉创建一个项目产物分支，或切换到已有项目产物分支。
            </div>
          )}

          <div className="row" style={{ marginTop: 9 }}>
            <input
              className="input"
              style={{ flex: '1 1 220px' }}
              placeholder="新建项目产物分支名称（例如 exp-l2-tune）"
              value={forkName}
              onChange={(e) => onChangeForkName(e.target.value)}
            />
            <button
              type="button"
              className="btn"
              disabled={!forkName.trim() || !selectedWs}
              onClick={onForkBranch}
            >
              + 从原始基线分叉产物分支
            </button>
          </div>
        </div>
      )}

      {!hideEnvironment && showSettings && (
        <div className="sub-block">
          <div className="panel-header" style={{ marginBottom: 7 }}>
            <span className="field-label">被测目标运行时参数（覆盖当前项目默认配置）</span>
            {wsSettings?.updated_at && (
              <span className="muted" style={{ fontSize: '11px' }}>
                最近保存: {wsSettings.updated_at}
              </span>
            )}
          </div>
          {requiresRepoPath && !settingsForm.repo_path.trim() && (
            <div className="banner banner-warn" style={{ marginBottom: 8 }}>
              当前真实 LLM 流程包含 L0/L1/L3 源码或利用阶段，请填写宿主机源码目录路径 (repo_path) 并保存。
            </div>
          )}
          <div className="field-grid">
            <div className="form-col">
              <label className="field-label">被测 Web URL</label>
              <input
                className="input"
                placeholder="http://host.docker.internal:8000"
                value={settingsForm.web_url}
                onChange={(e) => onChangeSettingsForm({ ...settingsForm, web_url: e.target.value })}
              />
            </div>
            <div className="form-col">
              <label className="field-label">
                源码仓库路径 (repo_path)
                {requiresRepoPath && (
                  <span className="badge badge-amber" style={{ marginLeft: 5, fontSize: '10px', padding: '0 5px' }}>
                    必填
                  </span>
                )}
                {(() => {
                  const badge =
                    wsSettings?.repo_path && settingsForm.repo_path.trim() === wsSettings.repo_path.trim()
                      ? formatPathSourceLabel(wsSettings.repo_path_source)
                      : null;
                  return badge ? (
                    <span className={badge.className} style={{ marginLeft: 5, fontSize: '10px', padding: '0 5px' }}>
                      {badge.text}
                    </span>
                  ) : null;
                })()}
              </label>
              <input
                className="input"
                placeholder="/repos/target-app"
                value={settingsForm.repo_path}
                onChange={(e) => onChangeSettingsForm({ ...settingsForm, repo_path: e.target.value })}
              />
            </div>
            <div className="form-col">
              <label className="field-label">
                YAML 配置文件 (config_path)
                {(() => {
                  const badge =
                    wsSettings?.config_path && settingsForm.config_path.trim() === wsSettings.config_path.trim()
                      ? formatPathSourceLabel(wsSettings.config_path_source)
                      : null;
                  return badge ? (
                    <span className={badge.className} style={{ marginLeft: 5, fontSize: '10px', padding: '0 5px' }}>
                      {badge.text}
                    </span>
                  ) : null;
                })()}
              </label>
              <input
                className="input"
                placeholder="configs/photoview.yaml"
                value={settingsForm.config_path}
                onChange={(e) => onChangeSettingsForm({ ...settingsForm, config_path: e.target.value })}
              />
            </div>
          </div>
          {wsSettings?.discovered_repo_candidates && wsSettings.discovered_repo_candidates.length > 0 && (
            <div className="row" style={{ marginTop: 8, gap: 6, flexWrap: 'wrap', alignItems: 'center' }}>
              <span className="muted" style={{ fontSize: '11px' }}>
                自动探测候选:
              </span>
              {wsSettings.discovered_repo_candidates.map((cand) => {
                const isCurrent = settingsForm.repo_path.trim() === cand.repo_path;
                return (
                  <button
                    key={cand.repo_path}
                    type="button"
                    className={`chip ${isCurrent ? 'active' : ''}`}
                    title={`${cand.repo_path}${cand.config_path ? ` · ${cand.config_path}` : ''}`}
                    onClick={() =>
                      onChangeSettingsForm({
                        ...settingsForm,
                        repo_path: cand.repo_path,
                        config_path: cand.config_path ?? settingsForm.config_path,
                      })
                    }
                  >
                    {cand.label}
                    {cand.config_path ? ' (+config)' : ''}
                  </button>
                );
              })}
            </div>
          )}
          <div className="row" style={{ marginTop: 9, justifyContent: 'flex-end' }}>
            <button type="button" className="btn btn-primary" disabled={savingSettings} onClick={onSaveSettings}>
              {savingSettings ? '保存中...' : '保存目标环境配置'}
            </button>
          </div>
        </div>
      )}
    </section>
  );
};

export interface StageArtifactViewerProps {
  workspace: string;
  branchId: string;
  sourceRunId?: string | null;
  stages: readonly StageArtifactNode[];
  title?: string;
}

export const StageArtifactViewer: React.FC<StageArtifactViewerProps> = ({
  workspace,
  branchId,
  sourceRunId = null,
  stages,
  title = '上游产物只读预览（仅供查看，不影响运行范围）',
}) => {
  const [previewPath, setPreviewPath] = useState<string | null>(null);
  const [previewText, setPreviewText] = useState<string>('');
  const [loadingPreview, setLoadingPreview] = useState(false);

  const flatArtifacts = stages.flatMap((node) =>
    node.files.map((filePath) => ({ stage: node.stage, path: filePath })),
  );

  useEffect(() => {
    setPreviewPath(null);
    setPreviewText('');
  }, [workspace, branchId, sourceRunId]);

  const handlePreview = async (relPath: string) => {
    if (!workspace) return;
    if (previewPath === relPath) {
      setPreviewPath(null);
      return;
    }
    setPreviewPath(relPath);
    setLoadingPreview(true);
    try {
      const res = sourceRunId
        ? await studioApi.readRunArtifact(sourceRunId, relPath)
        : await studioApi.readArtifact(workspace, branchId, relPath);
      setPreviewText(res.truncated ? `${res.content}\n\n... [已截断，总大小 ${res.sizeBytes} bytes]` : res.content);
    } catch (err) {
      setPreviewText(`读取产物失败: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setLoadingPreview(false);
    }
  };

  return (
    <div className="sub-block">
      <div className="panel-header" style={{ marginBottom: 7 }}>
        <span className="field-label">{title} ({flatArtifacts.length})</span>
        <span className="badge">只读参考</span>
      </div>

      {flatArtifacts.length === 0 ? (
        <div className="muted" style={{ fontSize: '12px' }}>
          当前来源节点暂无上游产物文件可供预览。
        </div>
      ) : (
        <div className="list-scroll" style={{ maxHeight: 210 }}>
          {flatArtifacts.map((art) => (
            <div
              key={`${art.stage}:${art.path}`}
              className={`item-card ${previewPath === art.path ? 'selected' : ''}`}
              style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}
              onClick={() => void handlePreview(art.path)}
            >
              <span className="mono" style={{ fontSize: '11.5px', overflow: 'hidden', textOverflow: 'ellipsis' }}>
                {art.path}
              </span>
              <div className="row" style={{ flexShrink: 0 }}>
                <span className="badge">{art.stage}</span>
                <span className={`chip ${previewPath === art.path ? 'active' : ''}`}>
                  {previewPath === art.path ? '收起' : '预览'}
                </span>
              </div>
            </div>
          ))}
        </div>
      )}

      {previewPath && (
        <div className="artifact-preview-drawer" style={{ marginTop: 9 }}>
          <div className="panel-header" style={{ marginBottom: 0 }}>
            <span className="mono" style={{ fontSize: '11.5px', fontWeight: 600 }}>
              {previewPath}
            </span>
            <button type="button" className="chip" onClick={() => setPreviewPath(null)}>
              关闭预览
            </button>
          </div>
          <pre className="code-viewer" style={{ maxHeight: 240 }}>
            {loadingPreview ? '加载中...' : previewText}
          </pre>
        </div>
      )}
    </div>
  );
};

export interface RiskScopeSelectorProps {
  stage: 'L2' | 'L3';
  riskQueue: BranchRiskQueueResponse | null;
  stageArtifacts: readonly StageArtifactNode[];
  targetClasses: readonly string[];
  onChangeTargetClasses: (next: string[]) => void;
  targetIds: readonly string[];
  onChangeTargetIds: (next: string[]) => void;
  disableMiscellaneous?: boolean;
}

export const RiskScopeSelector: React.FC<RiskScopeSelectorProps> = ({
  stage,
  riskQueue,
  stageArtifacts,
  targetClasses,
  onChangeTargetClasses,
  targetIds,
  onChangeTargetIds,
  disableMiscellaneous = false,
}) => {
  const candidates = riskQueue?.manifest.items ?? [];
  const allFilePaths = new Set(stageArtifacts.flatMap((n) => n.files));
  const [expandedClass, setExpandedClass] = useState<string | null>(null);

  const itemsByClass = ALL_RISK_CLASSES.reduce<Record<string, typeof candidates>>((acc, cls) => {
    acc[cls] = candidates.filter((item) => item.vulnerability_class === cls);
    return acc;
  }, {});

  useEffect(() => {
    if (expandedClass && disableMiscellaneous && expandedClass === 'miscellaneous') {
      setExpandedClass(null);
    }
  }, [disableMiscellaneous, expandedClass]);

  const toggleClass = (cls: string) => {
    if (disableMiscellaneous && cls === 'miscellaneous') return;
    if (targetClasses.includes(cls)) {
      const nextClasses = targetClasses.filter((c) => c !== cls);
      const classItemIds = new Set((itemsByClass[cls] ?? []).map((i) => i.id));
      const nextIds = targetIds.filter((id) => !classItemIds.has(id));
      onChangeTargetClasses(nextClasses);
      onChangeTargetIds(nextIds);
      if (expandedClass === cls) setExpandedClass(null);
    } else {
      onChangeTargetClasses([...targetClasses, cls]);
      if ((itemsByClass[cls]?.length ?? 0) > 0) {
        setExpandedClass(cls);
      }
    }
  };

  const toggleItemId = (cls: string, id: string) => {
    if (disableMiscellaneous && cls === 'miscellaneous') return;
    const isSelected = targetIds.includes(id);
    const nextIds = isSelected ? targetIds.filter((x) => x !== id) : [...targetIds, id];
    onChangeTargetIds(nextIds);
    if (!isSelected && !targetClasses.includes(cls)) {
      onChangeTargetClasses([...targetClasses, cls]);
    }
  };

  const clearClassItemIds = (cls: string) => {
    const classItemIds = new Set((itemsByClass[cls] ?? []).map((i) => i.id));
    onChangeTargetIds(targetIds.filter((id) => !classItemIds.has(id)));
  };

  const selectAllClassItemIds = (cls: string) => {
    if (disableMiscellaneous && cls === 'miscellaneous') return;
    const classIds = (itemsByClass[cls] ?? []).map((i) => i.id);
    const merged = Array.from(new Set([...targetIds, ...classIds]));
    onChangeTargetIds(merged);
    if (!targetClasses.includes(cls)) {
      onChangeTargetClasses([...targetClasses, cls]);
    }
  };

  const activeItems = expandedClass ? (itemsByClass[expandedClass] ?? []) : [];

  return (
    <div className="sub-block" style={{ display: 'flex', flexDirection: 'column', gap: 9 }}>
      <div className="panel-header" style={{ marginBottom: 0 }}>
        <div>
          <div className="field-label">
            {stage === 'L2'
              ? 'L2 漏洞类别与候选条目筛选（可先选类别再点开仅保留 1~N 条）'
              : 'L3 攻击验证范围（按漏洞类别勾选整类，或下钻到具体 target_ids）'}
          </div>
          <div className="muted" style={{ fontSize: '11px' }}>
            {targetClasses.length === 0 && targetIds.length === 0
              ? '当前未限定子集：默认按全量类别与全队列执行'
              : `已限定 ${targetClasses.length} 个类别${targetIds.length > 0 ? `，精确保留 ${targetIds.length} 个具体条目` : '（所选类别下按整类全量执行）'}`}
          </div>
        </div>
        {(targetClasses.length > 0 || targetIds.length > 0) && (
          <button
            type="button"
            className="chip"
            onClick={() => {
              onChangeTargetClasses([]);
              onChangeTargetIds([]);
              setExpandedClass(null);
            }}
          >
            重置全部筛选
          </button>
        )}
      </div>

      {/* Level 1: Class Chips */}
      <div className="branch-strip">
        {ALL_RISK_CLASSES.map((cls) => {
          const isMiscDisabled = disableMiscellaneous && cls === 'miscellaneous';
          const clsItems = itemsByClass[cls] ?? [];
          const selectedCount = clsItems.filter((i) => targetIds.includes(i.id)).length;
          const isClassSelected = targetClasses.includes(cls);
          const hasQueueFile = allFilePaths.has(`deliverables/${cls}_exploitation_queue.json`);
          const isExpanded = expandedClass === cls;

          return (
            <div key={cls} className="row" style={{ gap: 3 }}>
              <button
                type="button"
                disabled={isMiscDisabled}
                className={`branch-pill ${isClassSelected ? 'active' : ''}`}
                title={
                  isMiscDisabled
                    ? '关闭读取 Capella SARIF 后已禁用 miscellaneous（该类别仅由 SARIF 派生）'
                    : undefined
                }
                onClick={() => toggleClass(cls)}
              >
                <span className="mono">{cls}</span>
                {stage === 'L2' && (
                  <span className="badge" style={{ fontSize: '10px', padding: '0 5px' }}>
                    {hasQueueFile ? '有L1队列' : cls === 'miscellaneous' ? 'SARIF派生' : '无队列'}
                  </span>
                )}
                <span className="muted" style={{ fontSize: '11px' }}>
                  {selectedCount > 0 ? `${selectedCount}/${clsItems.length}条` : `${clsItems.length}条`}
                </span>
              </button>
              {!isMiscDisabled && clsItems.length > 0 && (
                <button
                  type="button"
                  className={`chip ${isExpanded ? 'active' : ''}`}
                  title={`展开/收起 ${cls} 候选漏洞条目`}
                  onClick={() => setExpandedClass(isExpanded ? null : cls)}
                >
                  {isExpanded ? '收起▴' : '条目▾'}
                </button>
              )}
            </div>
          );
        })}
      </div>

      {/* Level 2: Item Drilldown */}
      {expandedClass && (
        <div
          className="artifact-preview-drawer"
          style={{ marginTop: 2, padding: '10px 11px' }}
        >
          <div className="panel-header" style={{ marginBottom: 4 }}>
            <span className="field-label">
              <span className="mono">{expandedClass}</span> 候选漏洞条目 ({activeItems.length})
            </span>
            <div className="row" style={{ gap: 5 }}>
              <button
                type="button"
                className="chip"
                onClick={() => selectAllClassItemIds(expandedClass)}
                disabled={activeItems.length === 0}
              >
                全选该类条目
              </button>
              <button
                type="button"
                className="chip"
                onClick={() => clearClassItemIds(expandedClass)}
              >
                按整类（清空条目勾选）
              </button>
              <button type="button" className="chip" onClick={() => setExpandedClass(null)}>
                收起
              </button>
            </div>
          </div>

          {activeItems.length === 0 ? (
            <div className="muted" style={{ fontSize: '12px' }}>
              当前基线暂无 <span className="mono">{expandedClass}</span> 候选条目；勾选整类即可按类触发。
            </div>
          ) : (
            <div className="list-scroll" style={{ maxHeight: 210 }}>
              {activeItems.map((cand) => {
                const checked = targetIds.includes(cand.id);
                const statusInfo = riskQueue?.statuses[cand.id];
                return (
                  <label
                    key={cand.id}
                    className={`item-card ${checked ? 'selected' : ''}`}
                    style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}
                  >
                    <span className="checkbox-row" style={{ flex: 1, minWidth: 0 }}>
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => toggleItemId(expandedClass, cand.id)}
                      />
                      <span className="mono" style={{ fontSize: '11.5px', fontWeight: 650 }}>
                        {cand.id}
                      </span>
                      <span className="muted" style={{ fontSize: '11px', overflow: 'hidden', textOverflow: 'ellipsis' }}>
                        {cand.title || cand.summary || cand.location || ''}
                      </span>
                    </span>
                    <div className="row" style={{ flexShrink: 0 }}>
                      <span className="badge">{cand.source}</span>
                      {stage === 'L3' && statusInfo && (
                        <span className="badge badge-accent">{statusInfo.status}</span>
                      )}
                    </div>
                  </label>
                );
              })}
            </div>
          )}
        </div>
      )}
    </div>
  );
};

export interface ConcurrencyCardProps {
  stepNum?: string;
  title?: string;
  subtitle?: string;
  bounds: ConcurrencyBoundsResponse | null;
  value: ConcurrencyOverrideInput;
  onChange: (next: ConcurrencyOverrideInput) => void;
  visibleKeys: readonly (keyof ConcurrencyOverrideInput)[];
}

const CONCURRENCY_LABELS: Record<keyof ConcurrencyOverrideInput, { label: string; hint: string }> = {
  global_llm: { label: '全局 LLM 并发上限', hint: '全流程统一 LLM 信号量槽位' },
  pre_recon: { label: 'L0 Pre-Recon 并发数', hint: '并行源码分析任务数' },
  recon: { label: 'L0 Recon 并发数', hint: '动态与静态侦察并发度' },
  capella_triage: { label: 'L1 Capella Triage 并发数', hint: '静态线索分诊并发工作槽（上限 12）' },
  capella_audit: { label: 'L1 Capella Audit 并发数', hint: '源码深审阶段并发数' },
  capella_review: { label: 'L1 Capella Review 并发数', hint: '误报复核阶段并发数' },
  capella_critic: { label: 'L1 Capella Critic 并发数', hint: '对抗批判检验并发数' },
  capella_confirm: { label: 'L1 Capella Confirm 并发数', hint: '漏洞定级确认并发数' },
  capella_calibrate: { label: 'L1 Capella Calibrate 并发数', hint: '评分与输出校准并发数' },
  max_lanes: { label: 'L3 最大并发 Lane', hint: '并行利用链沙盒容器上限（上限 12）' },
  lane_instances: { label: 'L3 单 Lane 实例并发', hint: '单个利用链分片内部并发实例数' },
};

export const ConcurrencyCard: React.FC<ConcurrencyCardProps> = ({
  stepNum = '03',
  title = '并发调度参数',
  subtitle = 'L1 Triage 与 L3 最大并发 Lane 均支持最高 12 路',
  bounds,
  value,
  onChange,
  visibleKeys,
}) => {
  return (
    <section className="step-card">
      <div className="step-head">
        <div className="step-head-left">
          <span className="step-num-badge">{stepNum}</span>
          <div>
            <div className="step-title">{title}</div>
            <div className="step-sub">{subtitle}</div>
          </div>
        </div>
      </div>

      {visibleKeys.length === 0 ? (
        <div className="sub-block muted" style={{ fontSize: '12px' }}>
          当前所选阶段无需调整并发通道参数。
        </div>
      ) : (
        <div className="slider-grid">
          {visibleKeys.map((key) => {
            const maxBound = bounds?.bounds[key] ?? 12;
            const defaultVal = bounds?.defaults[key] ?? Math.min(5, maxBound);
            const currentVal = value[key] ?? defaultVal;
            const meta = CONCURRENCY_LABELS[key];
            return (
              <div key={key} className="slider-item">
                <div className="slider-label">
                  <span>{meta.label}</span>
                  <span className="mono badge badge-accent">{currentVal} / {maxBound}</span>
                </div>
                <input
                  type="range"
                  style={{ width: '100%' }}
                  min={1}
                  max={maxBound}
                  value={currentVal}
                  onChange={(e) =>
                    onChange({
                      ...value,
                      [key]: Number(e.target.value),
                    })
                  }
                />
                <div className="muted" style={{ fontSize: '10.5px' }}>
                  {meta.hint}
                </div>
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
};

export interface RunLaunchSummaryCardProps {
  flowTitle: string;
  summaryItems: ReadonlyArray<{ label: string; value: string }>;
  promptOverrideCount: number;
  onJumpToPrompts: () => void;
  dispatching: boolean;
  canDispatch: boolean;
  disabledReason?: string | null;
  errorMsg?: string | null;
  onDispatch: () => void;
  launchLabel?: string;
}

export const RunLaunchSummaryCard: React.FC<RunLaunchSummaryCardProps> = ({
  flowTitle,
  summaryItems,
  promptOverrideCount,
  onJumpToPrompts,
  dispatching,
  canDispatch,
  disabledReason = null,
  errorMsg = null,
  onDispatch,
  launchLabel = '发起测试流运行',
}) => {
  return (
    <section className="step-card">
      <div className="step-head">
        <div className="step-head-left">
          <span className="step-num-badge">GO</span>
          <div>
            <div className="step-title">测试流运行摘要</div>
            <div className="step-sub">{flowTitle}</div>
          </div>
        </div>
        <button type="button" className="chip" onClick={onJumpToPrompts}>
          热修改 Prompt ({promptOverrideCount} 已覆盖)
        </button>
      </div>

      <div className="summary-kv">
        {summaryItems.map((item) => (
          <div key={item.label} className="summary-kv-cell">
            <div className="summary-kv-k">{item.label}</div>
            <div className="summary-kv-v">{item.value}</div>
          </div>
        ))}
      </div>

      {disabledReason && <div className="banner banner-warn">{disabledReason}</div>}
      {errorMsg && <div className="banner banner-err">{errorMsg}</div>}

      <button
        type="button"
        className="btn btn-primary"
        style={{ width: '100%', padding: '9px 14px', fontSize: '13px' }}
        disabled={!canDispatch || dispatching}
        onClick={onDispatch}
      >
        {dispatching ? '正在下发并初始化容器...' : launchLabel}
      </button>
    </section>
  );
};
