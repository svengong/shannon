import React, { useEffect, useMemo, useState } from 'react';
import type {
  PipelineLayer,
  PromptCatalogSummary,
  PromptDetail,
  PromptRunSnapshot,
  StageArtifactNode,
  StudioRunEvent,
  StudioRunRecord,
} from '@shannon/contracts';
import { studioApi, type BranchRiskQueueResponse } from '../api.js';
import {
  FLOW_KIND_LABEL,
  STAGE_META,
  STAGES,
  formatBranchDisplay,
  getStagesInFlow,
  runStatusBadgeClass,
} from './studio-shared.js';

type DetailTab = 'overview' | 'io' | 'prompts' | 'logs';

export interface TestFlowDetailProps {
  run: StudioRunRecord;
  onRunUpdated: (run: StudioRunRecord) => void;
  onPromoted: (workspace: string, branchId: string) => void;
  onCloneFlow: (run: StudioRunRecord) => void;
  onContinueNextStage: (run: StudioRunRecord) => void;
  onEditPrompt: (promptId: string) => void;
  initialSubTab?: DetailTab;
}

function formatDuration(startedAt: string, finishedAt?: string): string {
  const startMs = Date.parse(startedAt);
  const endMs = finishedAt ? Date.parse(finishedAt) : Date.now();
  if (Number.isNaN(startMs) || Number.isNaN(endMs) || endMs < startMs) return '-';
  const secs = Math.round((endMs - startMs) / 1000);
  if (secs < 60) return `${secs}s`;
  const mins = Math.floor(secs / 60);
  return `${mins}m ${secs % 60}s`;
}

export const TestFlowDetail: React.FC<TestFlowDetailProps> = ({
  run: propRun,
  onRunUpdated,
  onPromoted,
  onCloneFlow,
  onContinueNextStage,
  onEditPrompt,
  initialSubTab = 'overview',
}) => {
  const [run, setRun] = useState<StudioRunRecord>(propRun);
  const [subTab, setSubTab] = useState<DetailTab>(initialSubTab);
  const [events, setEvents] = useState<StudioRunEvent[]>([]);
  const [promptSnapshot, setPromptSnapshot] = useState<PromptRunSnapshot | null>(null);
  const [runStages, setRunStages] = useState<StageArtifactNode[]>([]);
  const [riskQueue, setRiskQueue] = useState<BranchRiskQueueResponse | null>(null);

  // I/O tab state
  const [ioStage, setIoStage] = useState<PipelineLayer>(propRun.entry_stage);
  const [previewPath, setPreviewPath] = useState<string | null>(null);
  const [previewText, setPreviewText] = useState<string>('');
  const [loadingPreview, setLoadingPreview] = useState<boolean>(false);

  // Prompts tab state
  const [catalog, setCatalog] = useState<PromptCatalogSummary[]>([]);
  const [onlyFlowPrompts, setOnlyFlowPrompts] = useState<boolean>(true);
  const [selectedPromptId, setSelectedPromptId] = useState<string>('');
  const [selectedPromptDetail, setSelectedPromptDetail] = useState<PromptDetail | null>(null);

  // Logs tab state
  const [logLevelFilter, setLogLevelFilter] = useState<'all' | 'info' | 'warn' | 'error'>('all');
  const [logKeyword, setLogKeyword] = useState<string>('');

  // Promote inline state
  const [showPromote, setShowPromote] = useState<boolean>(false);
  const [promoteName, setPromoteName] = useState<string>('');
  const [promoting, setPromoting] = useState<boolean>(false);
  const [actionMsg, setActionMsg] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null);

  useEffect(() => {
    setRun(propRun);
    setIoStage(propRun.entry_stage);
    setPreviewPath(null);
    setPreviewText('');
    setActionMsg(null);
    setShowPromote(false);
    setSubTab(initialSubTab);
  }, [propRun.run_id, initialSubTab]);

  // Hydrate run detail, frozen prompt snapshot, run artifacts, risk queue, and prompt catalog
  useEffect(() => {
    let active = true;
    const load = async () => {
      try {
        const [detailRes, artRes, riskRes, promptRes] = await Promise.all([
          studioApi.getRun(propRun.run_id),
          studioApi.getRunArtifacts(propRun.run_id).catch(() => null),
          studioApi.getRunRiskQueue(propRun.run_id).catch(() => null),
          studioApi.listPrompts().catch(() => null),
        ]);
        if (!active) return;
        setRun(detailRes.run);
        setEvents(detailRes.events);
        setPromptSnapshot(detailRes.prompt_snapshot ?? null);
        if (artRes) setRunStages(artRes.stages);
        if (riskRes) setRiskQueue(riskRes);
        if (promptRes) setCatalog(promptRes.prompts);
      } catch {
        // Ignore transient hydrate failure; SSE or next refresh covers it.
      }
    };
    void load();
    return () => {
      active = false;
    };
  }, [propRun.run_id, propRun.status]);

  // Live SSE streaming when queued or running
  useEffect(() => {
    if (run.status !== 'queued' && run.status !== 'running' && run.status !== 'cancelling') return;
    const unsubscribe = studioApi.subscribeRunEvents(
      run.run_id,
      (ev) => {
        setEvents((prev) => {
          if (prev.some((p) => p.seq === ev.seq)) return prev;
          return [...prev, ev];
        });
      },
      (endedRun) => {
        setRun(endedRun);
        onRunUpdated(endedRun);
        void studioApi.getRunArtifacts(endedRun.run_id).then((res) => setRunStages(res.stages)).catch(() => {});
        void studioApi.getRunRiskQueue(endedRun.run_id).then((res) => setRiskQueue(res)).catch(() => {});
      },
      () => {},
    );
    return () => {
      unsubscribe();
    };
  }, [run.run_id, run.status]);

  const stagesInFlow = useMemo(
    () => getStagesInFlow(run.entry_stage, run.stop_after_stage),
    [run.entry_stage, run.stop_after_stage],
  );

  const visiblePrompts = useMemo(() => {
    if (!onlyFlowPrompts) return catalog;
    return catalog.filter((p) => p.layer === 'Shared' || stagesInFlow.includes(p.layer));
  }, [catalog, onlyFlowPrompts, stagesInFlow]);

  useEffect(() => {
    if (visiblePrompts.length > 0 && !visiblePrompts.some((p) => p.id === selectedPromptId)) {
      const firstId = visiblePrompts[0]?.id;
      if (firstId) setSelectedPromptId(firstId);
    }
  }, [visiblePrompts, selectedPromptId]);

  useEffect(() => {
    if (!selectedPromptId) {
      setSelectedPromptDetail(null);
      return;
    }
    let active = true;
    void studioApi
      .getPromptDetail(selectedPromptId)
      .then((res) => {
        if (active) setSelectedPromptDetail(res.detail);
      })
      .catch(() => {
        if (active) setSelectedPromptDetail(null);
      });
    return () => {
      active = false;
    };
  }, [selectedPromptId]);

  const snapshotOverrideById = useMemo(() => {
    const map = new Map<string, NonNullable<PromptRunSnapshot['overrides'][number]>>();
    for (const ov of promptSnapshot?.overrides ?? []) {
      map.set(ov.prompt_id, ov);
    }
    return map;
  }, [promptSnapshot]);

  const handleCancel = async () => {
    setActionMsg(null);
    try {
      const res = await studioApi.cancelRun(run.run_id);
      setRun(res.run);
      onRunUpdated(res.run);
    } catch (err) {
      setActionMsg({ kind: 'err', text: `终止失败: ${err instanceof Error ? err.message : String(err)}` });
    }
  };

  const handlePromote = async () => {
    if (!promoteName.trim()) return;
    setPromoting(true);
    setActionMsg(null);
    try {
      const res = await studioApi.promoteRun(run.run_id, { branch_id: promoteName.trim() });
      setActionMsg({ kind: 'ok', text: `已将本次产出归档为项目产物分支: ${res.branch.branch_id}` });
      setShowPromote(false);
      setPromoteName('');
      onPromoted(run.workspace, res.branch.branch_id);
    } catch (err) {
      setActionMsg({ kind: 'err', text: `归档失败: ${err instanceof Error ? err.message : String(err)}` });
    } finally {
      setPromoting(false);
    }
  };

  const handleReadRunArtifact = async (relPath: string) => {
    if (previewPath === relPath) {
      setPreviewPath(null);
      return;
    }
    setPreviewPath(relPath);
    setLoadingPreview(true);
    try {
      const res = await studioApi.readRunArtifact(run.run_id, relPath);
      setPreviewText(res.truncated ? `${res.content}\n\n... [已截断，总大小 ${res.sizeBytes} bytes]` : res.content);
    } catch (err) {
      setPreviewText(`读取文件失败: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setLoadingPreview(false);
    }
  };

  const totalRunArtifactFiles = useMemo(
    () => runStages.reduce((acc, s) => acc + s.files.length, 0),
    [runStages],
  );

  const stageIdx = STAGES.indexOf(ioStage);
  const currentStageNode = runStages.find((n) => n.stage === ioStage);
  const upstreamStages = runStages.filter((n) => STAGES.indexOf(n.stage) < stageIdx && n.files.length > 0);

  const filteredEvents = useMemo(() => {
    const q = logKeyword.trim().toLowerCase();
    return events.filter((ev) => {
      if (logLevelFilter !== 'all' && ev.level !== logLevelFilter) return false;
      if (!q) return true;
      return ev.message.toLowerCase().includes(q) || (ev.stage ?? '').toLowerCase().includes(q);
    });
  }, [events, logLevelFilter, logKeyword]);

  const activeOverrideEntry = selectedPromptId ? snapshotOverrideById.get(selectedPromptId) : undefined;
  const concurrencyPairs = Object.entries(run.concurrency ?? {}).filter(([, v]) => v !== undefined);

  return (
    <div className="left-stack">
      {/* Header under Test Flow */}
      <section className="flow-detail-header">
        <div className="panel-header" style={{ marginBottom: 0 }}>
          <div className="row" style={{ gap: 9 }}>
            <span className="mono" style={{ fontSize: '15px', fontWeight: 700 }}>
              {run.workspace} · {run.entry_stage}→{run.stop_after_stage}
            </span>
            <span className="badge badge-accent">{FLOW_KIND_LABEL[run.flow_kind]}</span>
            <span className={runStatusBadgeClass(run.status)}>{run.status}</span>
          </div>

          <div className="row">
            {(run.status === 'queued' || run.status === 'running') && (
              <button type="button" className="btn btn-danger" onClick={() => void handleCancel()}>
                终止测试流
              </button>
            )}
            <button type="button" className="btn" onClick={() => onCloneFlow(run)}>
              基于此配置新建
            </button>
            {run.status === 'completed' && run.stop_after_stage !== 'L4' && (
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => onContinueNextStage(run)}
              >
                用本流产物继续下一步 →
              </button>
            )}
            {run.status === 'completed' && run.run_mode === 'quick' && (
              <button
                type="button"
                className="btn"
                onClick={() => setShowPromote((v) => !v)}
              >
                晋升为产物分支
              </button>
            )}
          </div>
        </div>

        <div className="row muted" style={{ fontSize: '11.5px' }}>
          <span className="mono">{run.run_id}</span>
          <span>·</span>
          <span>
            载体: {run.run_mode === 'quick' ? '临时单次运行' : `项目产物分支 (${formatBranchDisplay(run.branch_id)})`}
          </span>
          {run.source_branch_id && (
            <>
              <span>·</span>
              <span>来源基线: {formatBranchDisplay(run.source_branch_id)}</span>
            </>
          )}
          {run.source_run_id && (
            <>
              <span>·</span>
              <span>接续上游测试流: {run.source_run_id}</span>
            </>
          )}
          <span>·</span>
          <span>耗时: {formatDuration(run.started_at, run.finished_at)}</span>
        </div>

        {showPromote && (
          <div className="sub-block row">
            <input
              className="input"
              style={{ flex: '1 1 220px' }}
              placeholder="输入要创建的项目产物分支名称"
              value={promoteName}
              onChange={(e) => setPromoteName(e.target.value)}
            />
            <button
              type="button"
              className="btn btn-primary"
              disabled={promoting || !promoteName.trim()}
              onClick={() => void handlePromote()}
            >
              {promoting ? '归档中...' : '确认晋升归档'}
            </button>
          </div>
        )}

        {actionMsg && (
          <div className={`banner ${actionMsg.kind === 'ok' ? 'banner-ok' : 'banner-err'}`}>
            {actionMsg.text}
          </div>
        )}

        {/* Sub-tabs for everything inside this Test Flow */}
        <div className="flow-subtabs">
          {(
            [
              { id: 'overview', label: '总览与结果' },
              { id: 'io', label: `步骤输入与输出 (${totalRunArtifactFiles})` },
              { id: 'prompts', label: `使用的 Prompt (${promptSnapshot?.override_count ?? 0} 覆盖)` },
              { id: 'logs', label: `运行日志 (${events.length})` },
            ] as const
          ).map((tab) => (
            <button
              key={tab.id}
              type="button"
              className={`seg-btn ${subTab === tab.id ? 'active' : ''}`}
              onClick={() => setSubTab(tab.id)}
            >
              {tab.label}
            </button>
          ))}
        </div>
      </section>

      {/* Sub-tab 1: Overview & Results */}
      {subTab === 'overview' && (
        <div className="left-stack">
          <div className="kpi-strip">
            <div className="kpi-card">
              <div className="kpi-label">运行状态</div>
              <div className="kpi-value">{run.status}</div>
            </div>
            <div className="kpi-card">
              <div className="kpi-label">运行耗时</div>
              <div className="kpi-value">{formatDuration(run.started_at, run.finished_at)}</div>
            </div>
            <div className="kpi-card">
              <div className="kpi-label">产出 / 可见文件</div>
              <div className="kpi-value">
                {run.produced_files?.length ?? 0} 新增或变更 / {totalRunArtifactFiles} 总产物
              </div>
            </div>
            <div className="kpi-card">
              <div className="kpi-label">
                {run.llm_backend === 'zero_llm' ? 'Mock LLM 请求次数' : '冻结 Prompt 覆盖数'}
              </div>
              <div className="kpi-value">
                {run.llm_backend === 'zero_llm'
                  ? `${run.mock_llm_requests ?? 0} 次`
                  : `${promptSnapshot?.override_count ?? 0} 条`}
              </div>
            </div>
          </div>

          {run.status === 'partial' && (
            <div className="banner banner-err">本次测试仅部分完成。请查看运行日志中的缺失项。</div>
          )}
          {run.error && <div className="banner banner-err">错误摘要: {run.error}</div>}

          <section className="step-card">
            <div className="step-head">
              <div className="step-head-left">
                <span className="step-num-badge">DAG</span>
                <div>
                  <div className="step-title">L0–L4 阶段状态总览</div>
                  <div className="step-sub">点击任一阶段可直接下钻查看该步的输入与输出产物</div>
                </div>
              </div>
            </div>

            <div className="pipeline-track">
              {STAGES.map((st, idx) => {
                const node = runStages.find((s) => s.stage === st);
                const inFlow = stagesInFlow.includes(st);
                const meta = STAGE_META[st];
                return (
                  <React.Fragment key={st}>
                    {idx > 0 && <div className="track-arrow">→</div>}
                    <button
                      type="button"
                      className={`track-node ${inFlow ? 'in-flow' : 'reused'}`}
                      onClick={() => {
                        setIoStage(st);
                        setSubTab('io');
                      }}
                    >
                      <div className="row" style={{ justifyContent: 'space-between', marginBottom: 4 }}>
                        <span className="stage-id">{st}</span>
                        <span className="badge" style={{ fontSize: '10px', padding: '1px 6px' }}>
                          {node?.status ?? (inFlow ? 'queued' : 'reused')}
                        </span>
                      </div>
                      <div style={{ fontWeight: 650, fontSize: '12px', marginBottom: 2 }}>{meta.name}</div>
                      <div className="muted" style={{ fontSize: '10.5px' }}>
                        产物文件: {node?.files.length ?? 0}
                      </div>
                    </button>
                  </React.Fragment>
                );
              })}
            </div>
          </section>

          <section className="step-card">
            <div className="step-head">
              <div className="step-head-left">
                <span className="step-num-badge">CFG</span>
                <div>
                  <div className="step-title">本测试流运行配置快照</div>
                  <div className="step-sub">记录此次测试流创建时的完整输入范围与并发调度配额</div>
                </div>
              </div>
            </div>

            <div className="summary-kv">
              <div className="summary-kv-cell">
                <div className="summary-kv-k">被测项目 (Workspace)</div>
                <div className="summary-kv-v">{run.workspace}</div>
              </div>
              <div className="summary-kv-cell">
                <div className="summary-kv-k">阶段范围与模式</div>
                <div className="summary-kv-v">
                  {run.entry_stage} → {run.stop_after_stage} · {run.stage_scope} · {run.mode}
                </div>
              </div>
              <div className="summary-kv-cell">
                <div className="summary-kv-k">LLM 后端</div>
                <div className="summary-kv-v">
                  {run.llm_backend === 'zero_llm' && run.mock_fixture
                    ? `Zero-LLM (${run.mock_fixture.workspace}/${formatBranchDisplay(run.mock_fixture.branch_id)})`
                    : run.llm_model
                      ? `Real LLM (${run.llm_model})`
                      : 'Real LLM'}
                </div>
              </div>
              <div className="summary-kv-cell">
                <div className="summary-kv-k">Prompt 快照摘要</div>
                <div className="summary-kv-v mono">
                  {run.prompt_snapshot_sha256
                    ? `${run.prompt_snapshot_sha256.slice(0, 12)} (${promptSnapshot?.override_count ?? 0} 覆盖)`
                    : '默认全内置'}
                </div>
              </div>
              <div className="summary-kv-cell">
                <div className="summary-kv-k">筛选条件</div>
                <div className="summary-kv-v">
                  {[
                    run.l0_subtasks?.length ? `L0=${run.l0_subtasks.join(',')}` : null,
                    run.target_classes?.length ? `类别=${run.target_classes.join(',')}` : null,
                    run.target_ids.length ? `精确条目=${run.target_ids.join(',')}` : null,
                  ]
                    .filter(Boolean)
                    .join(' · ') || '全量默认（未筛选子集）'}
                </div>
              </div>
              <div className="summary-kv-cell">
                <div className="summary-kv-k">并发配额覆盖</div>
                <div className="summary-kv-v mono">
                  {concurrencyPairs.length > 0
                    ? concurrencyPairs.map(([k, v]) => `${k}=${v}`).join(', ')
                    : '沿用引擎默认并发'}
                </div>
              </div>
            </div>
          </section>
        </div>
      )}

      {/* Sub-tab 2: Step Inputs & Outputs */}
      {subTab === 'io' && (
        <div className="left-stack">
          <div className="row">
            {STAGES.map((st) => {
              const node = runStages.find((s) => s.stage === st);
              const inFlow = stagesInFlow.includes(st);
              return (
                <button
                  key={st}
                  type="button"
                  className={`branch-pill ${ioStage === st ? 'active' : ''}`}
                  onClick={() => {
                    setIoStage(st);
                    setPreviewPath(null);
                  }}
                >
                  <span className="mono">{st}</span>
                  <span>{STAGE_META[st].shortName}</span>
                  <span className="badge" style={{ fontSize: '10px', padding: '0 6px' }}>
                    {inFlow ? '执行' : '上游'} · {node?.files.length ?? 0}
                  </span>
                </button>
              );
            })}
          </div>

          <div className="io-split">
            {/* Inputs column */}
            <section className="step-card">
              <div className="step-head">
                <div className="step-head-left">
                  <span className="step-num-badge">IN</span>
                  <div>
                    <div className="step-title">{ioStage} 输入参数与上游产物</div>
                    <div className="step-sub">{STAGE_META[ioStage].summary}</div>
                  </div>
                </div>
              </div>

              <div className="sub-block" style={{ display: 'flex', flexDirection: 'column', gap: 5 }}>
                <div className="field-label">显式下发输入</div>
                {ioStage === 'L0' && (
                  <div className="muted" style={{ fontSize: '12px' }}>
                    L0 子任务: {run.l0_subtasks?.join(', ') || 'pre-recon, recon'}
                    {run.mock_fixture
                      ? ` · Fixture=${run.mock_fixture.workspace}/${formatBranchDisplay(run.mock_fixture.branch_id)}`
                      : ''}
                  </div>
                )}
                {ioStage === 'L1' && (
                  <div className="muted" style={{ fontSize: '12px' }}>
                    包含 Capella: {run.include_capella === false ? '否' : '是'} · 漏洞类别:{' '}
                    {run.target_classes?.join(', ') || '全部'}
                  </div>
                )}
                {ioStage === 'L2' && (
                  <div className="muted" style={{ fontSize: '12px' }}>
                    读取 Capella SARIF: {run.use_capella_sarif === false ? '否' : '是'} · 类别筛选:{' '}
                    {run.target_classes?.join(', ') || '全部'} · 精确条目:{' '}
                    {run.target_ids.length > 0 ? run.target_ids.join(', ') : '整类全量'}
                  </div>
                )}
                {ioStage === 'L3' && (
                  <div className="muted" style={{ fontSize: '12px' }}>
                    执行模式: {run.mode} · 目标队列 ID:{' '}
                    {run.target_ids.length > 0 ? run.target_ids.join(', ') : '整类全量'}
                  </div>
                )}
                {ioStage === 'L4' && (
                  <div className="muted" style={{ fontSize: '12px' }}>
                    汇总 L0–L3 已确认漏洞收集器与证据文件生成最终报告
                  </div>
                )}
              </div>

              <div className="sub-block">
                <div className="field-label" style={{ marginBottom: 6 }}>
                  上游可消费产物（点击预览）
                </div>
                {upstreamStages.length === 0 ? (
                  <div className="muted" style={{ fontSize: '12px' }}>
                    {ioStage === 'L0' ? 'L0 为首阶段，无前置 stage 产物。' : '当前无可读上游产物文件。'}
                  </div>
                ) : (
                  <div className="list-scroll" style={{ maxHeight: 260 }}>
                    {upstreamStages.flatMap((stNode) =>
                      stNode.files.map((fp) => (
                        <button
                          key={`${stNode.stage}:${fp}`}
                          type="button"
                          className={`item-card ${previewPath === fp ? 'selected' : ''}`}
                          style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}
                          onClick={() => void handleReadRunArtifact(fp)}
                        >
                          <span className="mono" style={{ fontSize: '11.5px' }}>{fp}</span>
                          <span className="badge">{stNode.stage}</span>
                        </button>
                      )),
                    )}
                  </div>
                )}
              </div>
            </section>

            {/* Outputs column */}
            <section className="step-card">
              <div className="step-head">
                <div className="step-head-left">
                  <span className="step-num-badge">OUT</span>
                  <div>
                    <div className="step-title">{ioStage} 输出产物</div>
                    <div className="step-sub">
                      状态: {currentStageNode?.status ?? 'pending'} · 文件数:{' '}
                      {currentStageNode?.files.length ?? 0}
                    </div>
                  </div>
                </div>
              </div>

              {(!currentStageNode || currentStageNode.files.length === 0) ? (
                <div className="sub-block muted" style={{ fontSize: '12px' }}>
                  该阶段尚未产生可展示的输出文件。
                </div>
              ) : (
                <div className="list-scroll" style={{ maxHeight: 280 }}>
                  {currentStageNode.files.map((fp) => {
                    const isNewOutput = run.produced_files?.includes(fp) ?? false;
                    return (
                      <div
                        key={fp}
                        className={`item-card ${previewPath === fp ? 'selected' : ''}`}
                        style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}
                        onClick={() => void handleReadRunArtifact(fp)}
                      >
                        <span className="mono" style={{ fontSize: '11.5px', overflow: 'hidden', textOverflow: 'ellipsis' }}>
                          {fp}
                        </span>
                        <div className="row" style={{ flexShrink: 0 }}>
                          {isNewOutput && <span className="badge badge-green">本次新增或变更</span>}
                          <span className="chip">{previewPath === fp ? '收起' : '查看'}</span>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}

              {(ioStage === 'L2' || ioStage === 'L3') && riskQueue && riskQueue.manifest.items.length > 0 && (
                <div className="sub-block">
                  <div className="field-label" style={{ marginBottom: 6 }}>
                    Risk Queue 状态 ({riskQueue.manifest.items.length} 条)
                  </div>
                  <div className="list-scroll" style={{ maxHeight: 190 }}>
                    {riskQueue.manifest.items.map((item) => {
                      const st = riskQueue.statuses[item.id];
                      return (
                        <div
                          key={item.id}
                          className="item-card"
                          style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', cursor: 'default' }}
                        >
                          <span className="mono" style={{ fontSize: '11px' }}>
                            {item.id} · {item.title}
                          </span>
                          <div className="row" style={{ gap: 4 }}>
                            <span className="badge">{st?.status ?? 'pending'}</span>
                            <span className="badge badge-accent">{item.vulnerability_class}</span>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>
              )}
            </section>
          </div>

          {previewPath && (
            <section className="artifact-preview-drawer">
              <div className="panel-header" style={{ marginBottom: 0 }}>
                <span className="mono" style={{ fontWeight: 650 }}>{previewPath}</span>
                <button type="button" className="chip" onClick={() => setPreviewPath(null)}>
                  关闭预览
                </button>
              </div>
              <pre className="code-viewer" style={{ maxHeight: 360 }}>
                {loadingPreview ? '加载中...' : previewText}
              </pre>
            </section>
          )}
        </div>
      )}

      {/* Sub-tab 3: Exact Prompts Used */}
      {subTab === 'prompts' && (
        <div className="two-col-layout" style={{ gridTemplateColumns: '320px minmax(0, 1fr)' }}>
          <section className="step-card">
            <div className="step-head">
              <div className="step-head-left">
                <span className="step-num-badge">PRM</span>
                <div>
                  <div className="step-title">本测试流使用的 Prompt</div>
                  <div className="step-sub">
                    快照 SHA: {promptSnapshot?.snapshot_sha256.slice(0, 10) ?? '无'} · 覆盖{' '}
                    {promptSnapshot?.override_count ?? 0} 项
                  </div>
                </div>
              </div>
            </div>

            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={onlyFlowPrompts}
                onChange={(e) => setOnlyFlowPrompts(e.target.checked)}
              />
              <span>仅看本测试流阶段 ({stagesInFlow.join(', ')}, Shared)</span>
            </label>

            <div className="list-scroll" style={{ maxHeight: 460 }}>
              {visiblePrompts.map((item) => {
                const isOverridden = snapshotOverrideById.has(item.id);
                return (
                  <button
                    key={item.id}
                    type="button"
                    className={`item-card ${selectedPromptId === item.id ? 'selected' : ''}`}
                    onClick={() => setSelectedPromptId(item.id)}
                  >
                    <div className="panel-header" style={{ marginBottom: 3 }}>
                      <span style={{ fontWeight: 650, fontSize: '12px' }}>{item.title}</span>
                      <span className={`badge ${isOverridden ? 'badge-amber' : ''}`}>
                        {isOverridden ? '本流已热覆盖' : '内置默认'}
                      </span>
                    </div>
                    <div className="row muted" style={{ fontSize: '11px' }}>
                      <span>{item.layer}</span>
                      <span>·</span>
                      <span className="mono">{item.id}</span>
                    </div>
                  </button>
                );
              })}
            </div>
          </section>

          <section className="step-card">
            {!selectedPromptDetail ? (
              <div className="muted">选择左侧一条 Prompt 查看该测试流运行时刻冻结的提示词与只读工具定义。</div>
            ) : (
              <div className="left-stack">
                <div className="panel-header" style={{ marginBottom: 0 }}>
                  <div>
                    <div style={{ fontWeight: 700, fontSize: '14px' }}>{selectedPromptDetail.summary.title}</div>
                    <div className="muted" style={{ fontSize: '11.5px' }}>
                      {selectedPromptDetail.summary.source_path} · {selectedPromptDetail.summary.engine}
                    </div>
                  </div>
                  <button
                    type="button"
                    className="btn btn-primary"
                    onClick={() => onEditPrompt(selectedPromptDetail.summary.id)}
                  >
                    前往全局工作台热编辑 →
                  </button>
                </div>

                {activeOverrideEntry && (
                  <div className="banner banner-warn">
                    本测试流发起时刻使用了全局热覆盖版本（更新时间: {activeOverrideEntry.updated_at}，Effective SHA256:{' '}
                    <span className="mono">{activeOverrideEntry.effective_sha256.slice(0, 12)}</span>）
                  </div>
                )}

                {selectedPromptDetail.summary.supports_system_prompt && (
                  <div className="sub-block">
                    <div className="field-label" style={{ marginBottom: 6 }}>
                      System Prompt {activeOverrideEntry?.system_prompt !== undefined ? '（本流热覆盖版本）' : '（内置默认）'}
                    </div>
                    <pre className="code-viewer" style={{ maxHeight: 200 }}>
                      {activeOverrideEntry?.system_prompt ?? selectedPromptDetail.default_system_prompt}
                    </pre>
                  </div>
                )}

                {selectedPromptDetail.summary.supports_user_template && (
                  <div className="sub-block">
                    <div className="field-label" style={{ marginBottom: 6 }}>
                      User Prompt Template{' '}
                      {activeOverrideEntry?.user_template !== undefined ? '（本流热覆盖版本）' : '（内置默认）'}
                    </div>
                    <pre className="code-viewer" style={{ maxHeight: 240 }}>
                      {activeOverrideEntry?.user_template ?? selectedPromptDetail.default_user_template}
                    </pre>
                  </div>
                )}

                <div className="sub-block">
                  <div className="field-label" style={{ marginBottom: 6 }}>
                    自动拼接注入的 Tools 与 Guardrails（只读 · 不可在此修改）
                  </div>
                  <div className="muted" style={{ fontSize: '11.5px', marginBottom: 6 }}>
                    Write Scope: {selectedPromptDetail.readonly_runtime.guardrails.write_scope} · Playwright:{' '}
                    {selectedPromptDetail.readonly_runtime.guardrails.playwright_policy}
                  </div>
                  <div className="row">
                    {selectedPromptDetail.readonly_runtime.tools.map((tool) => (
                      <span key={tool.name} className="badge mono" title={tool.summary}>
                        {tool.name} ({tool.category})
                      </span>
                    ))}
                  </div>
                </div>
              </div>
            )}
          </section>
        </div>
      )}

      {/* Sub-tab 4: Logs */}
      {subTab === 'logs' && (
        <section className="step-card">
          <div className="step-head">
            <div className="step-head-left">
              <span className="step-num-badge">LOG</span>
              <div>
                <div className="step-title">实时与归档运行日志 ({filteredEvents.length})</div>
                <div className="step-sub">按日志级别或关键字过滤本测试流的 SSE 与 NDJSON 落盘事件</div>
              </div>
            </div>
            <div className="row">
              {(['all', 'info', 'warn', 'error'] as const).map((lvl) => (
                <button
                  key={lvl}
                  type="button"
                  className={`chip ${logLevelFilter === lvl ? 'active' : ''}`}
                  onClick={() => setLogLevelFilter(lvl)}
                >
                  {lvl}
                </button>
              ))}
              <input
                className="input"
                style={{ width: 180 }}
                placeholder="过滤阶段或关键词..."
                value={logKeyword}
                onChange={(e) => setLogKeyword(e.target.value)}
              />
            </div>
          </div>

          <div className="code-viewer" style={{ maxHeight: 540, minHeight: 300 }}>
            {filteredEvents.length === 0 ? (
              <span className="muted">当前条件下暂无日志事件。</span>
            ) : (
              filteredEvents.map((ev) => (
                <div key={ev.seq} style={{ marginBottom: 3 }}>
                  <span className="muted">[{ev.ts.slice(11, 19)}]</span>{' '}
                  <span
                    className={`badge ${
                      ev.level === 'error'
                        ? 'badge-rose'
                        : ev.level === 'warn'
                          ? 'badge-amber'
                          : 'badge-accent'
                    }`}
                    style={{ fontSize: '10px', padding: '0 5px' }}
                  >
                    {ev.level}
                  </span>{' '}
                  {ev.stage && (
                    <>
                      <span className="badge" style={{ fontSize: '10px', padding: '0 5px' }}>
                        {ev.stage}
                      </span>{' '}
                    </>
                  )}
                  <span>{ev.message}</span>
                </div>
              ))
            )}
          </div>
        </section>
      )}
    </div>
  );
};
