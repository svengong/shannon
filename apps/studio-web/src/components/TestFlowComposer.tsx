import React, { useEffect, useMemo, useState } from 'react';
import {
  ALL_RISK_CLASSES,
  type ConcurrencyOverrideInput,
  type EntryStage,
  type ExecutionMode,
  type L0Subtask,
  type MockFixtureSource,
  type PipelineLayer,
  type StudioFlowKind,
  type StudioRunMode,
  type StudioRunRecord,
} from '@shannon/contracts';
import { studioApi } from '../api.js';
import {
  ALL_CONCURRENCY_KEYS,
  ConcurrencyCard,
  FLOW_KIND_LABEL,
  RiskScopeSelector,
  RunLaunchSummaryCard,
  STAGE_CONCURRENCY_KEYS,
  STAGE_META,
  STAGES,
  StageArtifactViewer,
  WorkspaceBaselineCard,
  formatBranchDisplay,
} from './studio-shared.js';
import type { StudioControllerState } from './useStudioController.js';

export interface FlowComposerPreset {
  readonly flowKind: StudioFlowKind;
  readonly workspace?: string;
  readonly runMode?: StudioRunMode;
  readonly branchId?: string;
  readonly sourceRunId?: string;
  readonly entryStage?: EntryStage;
  readonly mode?: ExecutionMode;
  readonly l0Subtasks?: readonly L0Subtask[];
  readonly targetClasses?: readonly string[];
  readonly targetIds?: readonly string[];
  readonly includeCapella?: boolean;
  readonly useCapellaSarif?: boolean;
  readonly concurrency?: ConcurrencyOverrideInput;
  readonly mockFixture?: MockFixtureSource;
}

export interface TestFlowComposerProps {
  controller: StudioControllerState;
  promptOverrideCount: number;
  initialPreset?: FlowComposerPreset | null;
  onClearPreset?: () => void;
  onJumpToPrompts: () => void;
  onFlowCreated: (run: StudioRunRecord) => void;
}

export const TestFlowComposer: React.FC<TestFlowComposerProps> = ({
  controller,
  promptOverrideCount,
  initialPreset = null,
  onClearPreset,
  onJumpToPrompts,
  onFlowCreated,
}) => {
  const [flowKind, setFlowKind] = useState<StudioFlowKind>('single_step');
  const [entryStage, setEntryStage] = useState<EntryStage>('L2');
  const [execMode, setExecMode] = useState<ExecutionMode>('active-exploit');
  const [l0Subtasks, setL0Subtasks] = useState<L0Subtask[]>(['pre-recon', 'recon']);
  const [targetClasses, setTargetClasses] = useState<string[]>([]);
  const [targetIds, setTargetIds] = useState<string[]>([]);
  const [includeCapella, setIncludeCapella] = useState<boolean>(true);
  const [useCapellaSarif, setUseCapellaSarif] = useState<boolean>(true);
  const [selectedFixture, setSelectedFixture] = useState<MockFixtureSource | null>(null);
  const [dispatching, setDispatching] = useState<boolean>(false);

  // Apply clone / handoff preset when provided
  useEffect(() => {
    if (!initialPreset) return;
    setFlowKind(initialPreset.flowKind);
    if (initialPreset.workspace) controller.setSelectedWs(initialPreset.workspace);
    if (initialPreset.runMode) controller.setRunMode(initialPreset.runMode);
    if (initialPreset.branchId) controller.setSelectedBranchId(initialPreset.branchId);
    controller.setSourceRunId(initialPreset.sourceRunId ?? null);
    if (initialPreset.entryStage) setEntryStage(initialPreset.entryStage);
    if (initialPreset.mode) setExecMode(initialPreset.mode);
    if (initialPreset.l0Subtasks && initialPreset.l0Subtasks.length > 0) {
      setL0Subtasks([...initialPreset.l0Subtasks]);
    }
    setTargetClasses([...(initialPreset.targetClasses ?? [])]);
    setTargetIds([...(initialPreset.targetIds ?? [])]);
    if (initialPreset.includeCapella !== undefined) setIncludeCapella(initialPreset.includeCapella);
    if (initialPreset.useCapellaSarif !== undefined) setUseCapellaSarif(initialPreset.useCapellaSarif);
    if (initialPreset.concurrency) {
      controller.setConcurrency({ ...controller.concurrency, ...initialPreset.concurrency });
    }
    if (initialPreset.mockFixture) {
      setSelectedFixture(initialPreset.mockFixture);
    }
    onClearPreset?.();
  }, [initialPreset]);

  // Enforce invariants per flowKind
  useEffect(() => {
    if (flowKind === 'zero_llm_e2e') {
      setEntryStage('L0');
      if (controller.runMode !== 'quick') controller.setRunMode('quick');
      controller.setSourceRunId(null);
      if (!selectedFixture && controller.fixtures.length > 0) {
        const first = controller.fixtures[0];
        if (first) {
          setSelectedFixture({ workspace: first.workspace, branch_id: first.branch_id });
        }
      }
    }
  }, [flowKind, controller.fixtures.length]);

  const effectiveStopStage: EntryStage = flowKind === 'single_step' ? entryStage : 'L4';
  const activeStages: readonly PipelineLayer[] = useMemo(() => {
    const start = STAGES.indexOf(flowKind === 'zero_llm_e2e' ? 'L0' : entryStage);
    const stop = STAGES.indexOf(effectiveStopStage);
    if (start < 0 || stop < start) return [entryStage];
    return STAGES.slice(start, stop + 1);
  }, [flowKind, entryStage, effectiveStopStage]);

  const visibleConcurrencyKeys = useMemo(() => {
    const set = new Set<keyof ConcurrencyOverrideInput>();
    for (const st of activeStages) {
      for (const k of STAGE_CONCURRENCY_KEYS[st]) set.add(k);
    }
    return ALL_CONCURRENCY_KEYS.filter((k) => set.has(k));
  }, [activeStages]);

  const relevantInputStages = useMemo(() => {
    if (entryStage === 'L0') return [];
    const entryIdx = STAGES.indexOf(entryStage);
    return controller.stageArtifacts.filter((node) => {
      const idx = STAGES.indexOf(node.stage);
      return idx >= 0 && idx < entryIdx;
    });
  }, [controller.stageArtifacts, entryStage]);

  const toggleClass = (cls: string) => {
    setTargetClasses((prev) => (prev.includes(cls) ? prev.filter((x) => x !== cls) : [...prev, cls]));
  };

  const toggleL0Subtask = (sub: L0Subtask) => {
    setL0Subtasks((prev) => {
      if (prev.includes(sub)) {
        return prev.length === 1 ? prev : prev.filter((x) => x !== sub);
      }
      return [...prev, sub];
    });
  };

  const handleToggleCapellaSarif = (checked: boolean) => {
    setUseCapellaSarif(checked);
    if (!checked) {
      const miscIds = new Set(
        (controller.riskQueue?.manifest.items ?? [])
          .filter((item) => item.vulnerability_class === 'miscellaneous')
          .map((item) => item.id),
      );
      setTargetClasses((prev) => prev.filter((c) => c !== 'miscellaneous'));
      setTargetIds((prev) => prev.filter((id) => !miscIds.has(id)));
    }
  };

  const requiresRepoPath =
    flowKind !== 'zero_llm_e2e' &&
    !(flowKind === 'single_step' && (entryStage === 'L2' || entryStage === 'L4'));

  const disabledReason = useMemo(() => {
    if (!controller.selectedWs) return '请先选择一个被测项目 (Workspace)';
    if (flowKind === 'zero_llm_e2e') {
      if (!selectedFixture) return '零 LLM 全流程验证必须选择一个只读已完成样本来源 (Fixture)';
      return null;
    }
    if (requiresRepoPath && !controller.settingsForm.repo_path.trim()) {
      return '当前真实 LLM 流程包含 L0/L1/L3 阶段，请先在「01 目标环境配置」填写宿主机源码路径 (repo_path)';
    }
    if (controller.runMode === 'branch' && !controller.sourceRunId) {
      if (!controller.selectedBranchId || controller.selectedBranchId === 'main') {
        return '写入分支模式下不可直接修改原始扫描基线，请先分叉或选择项目产物分支';
      }
    }
    return null;
  }, [
    controller.selectedWs,
    controller.runMode,
    controller.sourceRunId,
    controller.selectedBranchId,
    controller.settingsForm.repo_path,
    flowKind,
    requiresRepoPath,
    selectedFixture,
  ]);

  const handleDispatch = async () => {
    if (!controller.selectedWs || disabledReason) return;
    setDispatching(true);
    controller.setErrorMsg(null);
    try {
      const scopedConcurrency: Partial<Record<keyof ConcurrencyOverrideInput, number>> = {};
      for (const k of visibleConcurrencyKeys) {
        const val = controller.concurrency[k];
        if (val !== undefined) scopedConcurrency[k] = val;
      }

      const payload =
        flowKind === 'zero_llm_e2e'
          ? {
              flow_kind: 'zero_llm_e2e' as const,
              run_mode: 'quick' as const,
              entry_stage: 'L0' as const,
              stage_scope: 'downstream' as const,
              stop_after_stage: 'L4' as const,
              mode: 'mock-replay' as const,
              llm_backend: 'zero_llm' as const,
              include_capella: includeCapella,
              trigger_l4_after: true,
              ...(selectedFixture && { mock_fixture: selectedFixture }),
              ...(Object.keys(scopedConcurrency).length > 0 && { concurrency: scopedConcurrency }),
              ...(controller.settingsForm.web_url.trim() && {
                web_url: controller.settingsForm.web_url.trim(),
              }),
              ...(controller.settingsForm.repo_path.trim() && {
                repo_path: controller.settingsForm.repo_path.trim(),
              }),
              ...(controller.settingsForm.config_path.trim() && {
                config_path: controller.settingsForm.config_path.trim(),
              }),
            }
          : {
              flow_kind: flowKind,
              run_mode: controller.runMode,
              ...(controller.runMode === 'branch'
                ? { branch_id: controller.selectedBranchId }
                : controller.sourceRunId
                  ? { source_run_id: controller.sourceRunId }
                  : { source_branch_id: controller.selectedBranchId }),
              entry_stage: entryStage,
              stage_scope: flowKind === 'single_step' ? ('single_stage' as const) : ('downstream' as const),
              stop_after_stage: flowKind === 'single_step' ? entryStage : ('L4' as const),
              mode: entryStage === 'L3' ? execMode : ('active-exploit' as const),
              llm_backend: 'real' as const,
              ...(controller.selectedLlmModel.trim() && { llm_model: controller.selectedLlmModel.trim() }),
              trigger_l4_after: flowKind === 'multi_step',
              ...(activeStages.includes('L0') && l0Subtasks.length > 0 && { l0_subtasks: l0Subtasks }),
              ...(activeStages.includes('L1') && { include_capella: includeCapella }),
              ...(entryStage === 'L2' && { use_capella_sarif: useCapellaSarif }),
              ...(targetClasses.length > 0 && { target_classes: targetClasses }),
              ...(targetIds.length > 0 && { target_ids: targetIds }),
              ...(Object.keys(scopedConcurrency).length > 0 && { concurrency: scopedConcurrency }),
              ...(controller.settingsForm.web_url.trim() && {
                web_url: controller.settingsForm.web_url.trim(),
              }),
              ...(controller.settingsForm.repo_path.trim() && {
                repo_path: controller.settingsForm.repo_path.trim(),
              }),
              ...(controller.settingsForm.config_path.trim() && {
                config_path: controller.settingsForm.config_path.trim(),
              }),
            };

      const res = await studioApi.dispatchRun(controller.selectedWs, payload);
      controller.upsertRunRecord(res.run);
      onFlowCreated(res.run);
    } catch (err) {
      controller.setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setDispatching(false);
    }
  };

  const carrierLabel =
    flowKind === 'zero_llm_e2e'
      ? '隔离空白临时运行（零 LLM · 保留记录）'
      : controller.runMode === 'quick'
        ? controller.sourceRunId
          ? `临时运行（接续 ${controller.sourceRunId}）`
          : `临时运行（拷贝自 ${formatBranchDisplay(controller.selectedBranchId)}）`
        : `项目产物分支（写入 ${formatBranchDisplay(controller.selectedBranchId)}）`;

  const scopeSummaryLabel =
    flowKind === 'zero_llm_e2e'
      ? `全流程重放${includeCapella ? '（含 Capella）' : '（无 Capella）'}`
      : targetClasses.length === 0 && targetIds.length === 0
        ? '全量默认（不限定子集）'
        : `${targetClasses.length > 0 ? `类别: ${targetClasses.join(',')}` : ''}${
            targetIds.length > 0 ? ` · 条目: ${targetIds.slice(0, 3).join(',')}${targetIds.length > 3 ? ` 等 ${targetIds.length} 项` : ''}` : ''
          }`.trim();

  return (
    <div className="two-col-layout">
      <div className="left-stack">
        {/* 00 Flow Type */}
        <section className="step-card">
          <div className="step-head">
            <div className="step-head-left">
              <span className="step-num-badge">00</span>
              <div>
                <div className="step-title">新建测试流类型</div>
                <div className="step-sub">
                  在测试流创建之初明确执行拓扑，后续产物、并发与结果均收敛在此测试流之下
                </div>
              </div>
            </div>
          </div>

          <div className="flow-type-grid">
            <button
              type="button"
              className={`flow-type-card ${flowKind === 'single_step' ? 'active' : ''}`}
              onClick={() => setFlowKind('single_step')}
            >
              <div className="row" style={{ justifyContent: 'space-between' }}>
                <span style={{ fontWeight: 700, fontSize: '13px' }}>单步执行</span>
                <span className="badge badge-accent">真实 LLM</span>
              </div>
              <div className="muted" style={{ fontSize: '11.5px' }}>
                选定 L0–L4 中的某一步及类别/条目范围，执行完该单阶段即停止，便于逐段检查产出再推进。
              </div>
            </button>

            <button
              type="button"
              className={`flow-type-card ${flowKind === 'multi_step' ? 'active' : ''}`}
              onClick={() => setFlowKind('multi_step')}
            >
              <div className="row" style={{ justifyContent: 'space-between' }}>
                <span style={{ fontWeight: 700, fontSize: '13px' }}>多步流程</span>
                <span className="badge badge-accent">真实 LLM</span>
              </div>
              <div className="muted" style={{ fontSize: '11.5px' }}>
                选定起始阶段与漏洞范围并自动向后透传，连续贯穿执行直到 L4 报告生成完毕。
              </div>
            </button>

            <button
              type="button"
              className={`flow-type-card ${flowKind === 'zero_llm_e2e' ? 'active' : ''}`}
              onClick={() => setFlowKind('zero_llm_e2e')}
            >
              <div className="row" style={{ justifyContent: 'space-between' }}>
                <span style={{ fontWeight: 700, fontSize: '13px' }}>零 LLM 验证</span>
                <span className="badge badge-green">全局 L0→L4</span>
              </div>
              <div className="muted" style={{ fontSize: '11.5px' }}>
                基于只读已完成样本从 L0 到 L4 全流程重放，零 Token 消耗验证编排与 12 路并发链路。
              </div>
            </button>
          </div>
        </section>

        {/* 01 Workspace & Carrier (+ Fixture picker for Zero-LLM E2E) */}
        <WorkspaceBaselineCard
          stepNum="01"
          workspaces={controller.workspaces}
          selectedWs={controller.selectedWs}
          onSelectWs={controller.setSelectedWs}
          branches={controller.branches}
          runMode={controller.runMode}
          onChangeRunMode={controller.setRunMode}
          lockQuickMode={flowKind === 'zero_llm_e2e'}
          selectedBranchId={controller.selectedBranchId}
          onSelectBranchId={controller.setSelectedBranchId}
          sourceRunId={controller.sourceRunId}
          onClearSourceRun={() => controller.setSourceRunId(null)}
          forkName={controller.forkName}
          onChangeForkName={controller.setForkName}
          onForkBranch={() => void controller.handleForkBranch()}
          onDeleteBranch={(bid) => void controller.handleDeleteBranch(bid)}
          wsSettings={controller.wsSettings}
          settingsForm={controller.settingsForm}
          onChangeSettingsForm={controller.setSettingsForm}
          onSaveSettings={() => void controller.handleSaveSettings()}
          savingSettings={controller.savingSettings}
          requiresRepoPath={requiresRepoPath}
        />

        {flowKind === 'zero_llm_e2e' && (
          <section className="step-card">
            <div className="step-head">
              <div className="step-head-left">
                <span className="step-num-badge">FX</span>
                <div>
                  <div className="step-title">只读 Mock Fixture 样本来源</div>
                  <div className="step-sub">
                    仅用于 Mock-LLM 响应重放；容器执行仍从空白 deliverables 仓库从零走完 L0→L4
                  </div>
                </div>
              </div>
            </div>

            {controller.fixtures.length === 0 ? (
              <div className="banner banner-warn">
                未扫描到可用已完成样本 Fixture，请确认 workspaces 目录下存在完整扫描基线。
              </div>
            ) : (
              <div className="fixture-grid">
                {controller.fixtures.map((fix) => {
                  const isSel =
                    selectedFixture?.workspace === fix.workspace &&
                    selectedFixture?.branch_id === fix.branch_id;
                  return (
                    <button
                      key={`${fix.workspace}/${fix.branch_id}`}
                      type="button"
                      className={`item-card ${isSel ? 'selected' : ''}`}
                      onClick={() =>
                        setSelectedFixture({ workspace: fix.workspace, branch_id: fix.branch_id })
                      }
                    >
                      <div className="panel-header" style={{ marginBottom: 4 }}>
                        <span style={{ fontWeight: 700, fontSize: '12.5px' }}>{fix.workspace}</span>
                        <span className="badge badge-accent">
                          {formatBranchDisplay(fix.branch_id, fix.is_main)}
                        </span>
                      </div>
                      <div className="row muted" style={{ fontSize: '11px' }}>
                        <span>产物数: {fix.deliverable_count}</span>
                        <span>·</span>
                        <span>Capella SARIF: {fix.has_capella_sarif ? '有' : '无'}</span>
                      </div>
                      {fix.queue_classes.length > 0 && (
                        <div className="muted" style={{ fontSize: '11px', marginTop: 3 }}>
                          漏洞类别: {fix.queue_classes.join(', ')}
                        </div>
                      )}
                    </button>
                  );
                })}
              </div>
            )}
          </section>
        )}

        {/* 02 Stage & Input Selection */}
        <section className="step-card">
          <div className="step-head">
            <div className="step-head-left">
              <span className="step-num-badge">02</span>
              <div>
                <div className="step-title">L0–L4 阶段选择、范围控制与上游预览</div>
                <div className="step-sub">
                  {flowKind === 'single_step'
                    ? '选择需要执行的单个阶段与精确范围；上游产物仅供只读参考，不参与运行范围推导'
                    : flowKind === 'multi_step'
                      ? '选择起始阶段并向下自动透传类别与条目筛选，直达 L4 报告合成'
                      : '零 LLM 验证锁定完整 L0 → L4 全链路拓扑'}
                </div>
              </div>
            </div>
          </div>

          <div className="pipeline-track">
            {STAGES.map((st, idx) => {
              const meta = STAGE_META[st];
              const isEntry = st === (flowKind === 'zero_llm_e2e' ? 'L0' : entryStage);
              const inFlow = activeStages.includes(st);
              const isReused = !inFlow && idx < STAGES.indexOf(entryStage);
              return (
                <React.Fragment key={st}>
                  {idx > 0 && <div className="track-arrow">→</div>}
                  <button
                    type="button"
                    className={`track-node ${isEntry ? 'active' : inFlow ? 'in-flow' : isReused ? 'reused' : ''} ${flowKind === 'zero_llm_e2e' ? 'locked' : ''}`}
                    onClick={() => {
                      if (flowKind !== 'zero_llm_e2e') {
                        setEntryStage(st);
                        setTargetIds([]);
                        setTargetClasses([]);
                      }
                    }}
                  >
                    <div className="row" style={{ justifyContent: 'space-between', marginBottom: 4 }}>
                      <span className="stage-id">{st}</span>
                      <span className="badge" style={{ fontSize: '10px', padding: '1px 6px' }}>
                        {isEntry
                          ? flowKind === 'single_step'
                            ? '单步执行'
                            : '流程起点'
                          : inFlow
                            ? '纳入本流'
                            : isReused
                              ? '复用上游'
                              : '本次跳过'}
                      </span>
                    </div>
                    <div style={{ fontWeight: 650, fontSize: '12px', marginBottom: 2 }}>{meta.name}</div>
                    <div className="muted" style={{ fontSize: '10.5px' }}>{meta.shortName}</div>
                  </button>
                </React.Fragment>
              );
            })}
          </div>

          {/* Stage-specific two-level scope selector */}
          {flowKind === 'zero_llm_e2e' ? (
            <div className="sub-block row" style={{ justifyContent: 'space-between' }}>
              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={includeCapella}
                  onChange={(e) => setIncludeCapella(e.target.checked)}
                />
                <span>L1 阶段包含 Capella 静态分析 (agenticSast) 模拟链路</span>
              </label>
              <span className="badge badge-green">全局重放 L0 → L4</span>
            </div>
          ) : (
            <div className="left-stack" style={{ gap: 10 }}>
              {entryStage === 'L0' && (
                <>
                  <div className="sub-block">
                    <div className="field-label" style={{ marginBottom: 6 }}>L0 侦察子任务选择</div>
                    <div className="row">
                      {(['pre-recon', 'recon'] as const).map((sub) => (
                        <label key={sub} className="checkbox-row">
                          <input
                            type="checkbox"
                            checked={l0Subtasks.includes(sub)}
                            onChange={() => toggleL0Subtask(sub)}
                          />
                          <span className="mono">{sub}</span>
                        </label>
                      ))}
                    </div>
                  </div>
                  {activeStages.includes('L1') && (
                    <div className="sub-block">
                      <label className="checkbox-row">
                        <input
                          type="checkbox"
                          checked={includeCapella}
                          onChange={(e) => setIncludeCapella(e.target.checked)}
                        />
                        <span>下游 L1 阶段启用 Capella 静态审计与分诊 (include_capella)</span>
                      </label>
                    </div>
                  )}
                </>
              )}

              {entryStage === 'L1' && (
                <div className="sub-block" style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                  <label className="checkbox-row">
                    <input
                      type="checkbox"
                      checked={includeCapella}
                      onChange={(e) => setIncludeCapella(e.target.checked)}
                    />
                    <span>启用 Capella 静态审计与分诊阶段 (include_capella)</span>
                  </label>
                  <div>
                    <div className="field-label" style={{ marginBottom: 5 }}>
                      漏洞分析类别筛选（不选则默认运行全部类别）
                    </div>
                    <div className="row">
                      {ALL_RISK_CLASSES.map((cls) => (
                        <button
                          key={cls}
                          type="button"
                          className={`chip ${targetClasses.includes(cls) ? 'active' : ''}`}
                          onClick={() => toggleClass(cls)}
                        >
                          {cls}
                        </button>
                      ))}
                    </div>
                  </div>
                </div>
              )}

              {entryStage === 'L2' && (
                <>
                  <div className="sub-block" style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                    <label className="checkbox-row">
                      <input
                        type="checkbox"
                        checked={useCapellaSarif}
                        onChange={(e) => handleToggleCapellaSarif(e.target.checked)}
                      />
                      <span>读取 Capella SARIF 产物参与 L2 线索对账 (use_capella_sarif)</span>
                    </label>
                    {!useCapellaSarif && (
                      <div className="banner banner-warn">
                        已关闭读取 Capella SARIF：仅由 SARIF 派生的 <span className="mono">miscellaneous</span> 类别已自动禁用。
                      </div>
                    )}
                    {flowKind === 'multi_step' && (
                      <div className="muted" style={{ fontSize: '11.5px' }}>
                        多步流程提示：下方勾选的类别与具体漏洞条目将在 L2 裁剪对账后自动透传至 L3 验证。
                      </div>
                    )}
                  </div>

                  <RiskScopeSelector
                    stage="L2"
                    riskQueue={controller.riskQueue}
                    stageArtifacts={controller.stageArtifacts}
                    targetClasses={targetClasses}
                    onChangeTargetClasses={setTargetClasses}
                    targetIds={targetIds}
                    onChangeTargetIds={setTargetIds}
                    disableMiscellaneous={!useCapellaSarif}
                  />
                </>
              )}

              {entryStage === 'L3' && (
                <>
                  <div className="sub-block row" style={{ justifyContent: 'space-between' }}>
                    <span className="field-label">L3 执行模式</span>
                    <div className="seg-control">
                      {(['active-exploit', 'mock-replay', 'discovery-only'] as const).map((m) => (
                        <button
                          key={m}
                          type="button"
                          className={`seg-btn ${execMode === m ? 'active' : ''}`}
                          onClick={() => setExecMode(m)}
                        >
                          {m}
                        </button>
                      ))}
                    </div>
                  </div>

                  <RiskScopeSelector
                    stage="L3"
                    riskQueue={controller.riskQueue}
                    stageArtifacts={controller.stageArtifacts}
                    targetClasses={targetClasses}
                    onChangeTargetClasses={setTargetClasses}
                    targetIds={targetIds}
                    onChangeTargetIds={setTargetIds}
                  />
                </>
              )}

              {entryStage === 'L4' && (
                <div className="sub-block muted" style={{ fontSize: '12px' }}>
                  L4 将直接聚合当前基线分支下全部已确认漏洞收集器与证据文件生成最终报告（可在下方预览上游 L3 产物）。
                </div>
              )}

              {entryStage !== 'L0' && (
                <StageArtifactViewer
                  workspace={controller.selectedWs}
                  branchId={controller.selectedBranchId}
                  sourceRunId={controller.sourceRunId}
                  stages={relevantInputStages}
                />
              )}
            </div>
          )}
        </section>

        {/* 03 LLM Model (Real LLM only) & Concurrency */}
        {flowKind !== 'zero_llm_e2e' && controller.llmModels.length > 0 && (() => {
          const activeModel = controller.llmModels.find((m) => m.spec === controller.selectedLlmModel) ?? controller.llmModels[0];
          return (
            <section className="step-card">
              <div className="step-head">
                <div className="step-head-left">
                  <span className="step-num-badge">LLM</span>
                  <div>
                    <div className="step-title">LLM 模型配置</div>
                    <div className="step-sub">选择本次测试流使用的模型（读取根目录 models.json 与 .env）</div>
                  </div>
                </div>
              </div>
              <div className="form-col">
                <label className="field-label">运行模型 (&lt;provider&gt;:&lt;model-id&gt;)</label>
                <select
                  className="select"
                  value={controller.selectedLlmModel}
                  onChange={(e) => controller.setSelectedLlmModel(e.target.value)}
                >
                  {controller.llmModels.map((m) => {
                    const ctx = m.context_window ? `${Math.round(m.context_window / 1000)}K ctx` : '';
                    const out = m.max_tokens ? `${Math.round(m.max_tokens / 1000)}K out` : '';
                    const dims = [ctx, out].filter(Boolean).join(' / ');
                    return (
                      <option key={m.spec} value={m.spec}>
                        {m.name}
                        {dims ? ` (${dims})` : ''}
                        {m.is_default ? ' [默认]' : ''}
                      </option>
                    );
                  })}
                </select>
                {activeModel && (
                  <span className="muted mono" style={{ fontSize: '11px', marginTop: 4 }}>
                    {activeModel.spec}
                    {activeModel.base_url ? ` · ${activeModel.base_url}` : ''}
                  </span>
                )}
              </div>
            </section>
          );
        })()}

        {/* 03 Concurrency */}
        <ConcurrencyCard
          stepNum="03"
          bounds={controller.bounds}
          value={controller.concurrency}
          onChange={controller.setConcurrency}
          visibleKeys={visibleConcurrencyKeys}
        />
      </div>

      {/* Sticky Right Launch Rail */}
      <aside className="sticky-rail">
        <RunLaunchSummaryCard
          flowTitle={FLOW_KIND_LABEL[flowKind]}
          summaryItems={[
            { label: '被测项目', value: controller.selectedWs || '未选择' },
            { label: '执行载体', value: carrierLabel },
            { label: '阶段拓扑', value: activeStages.join(' → ') },
            {
              label: 'LLM 后端',
              value:
                flowKind === 'zero_llm_e2e'
                  ? `Zero-LLM (${selectedFixture ? `${selectedFixture.workspace}/${formatBranchDisplay(selectedFixture.branch_id)}` : '未选样本'})`
                  : controller.selectedLlmModel
                    ? `真实 LLM · ${controller.selectedLlmModel}`
                    : '真实 LLM (全局 Prompt 热配置生效)',
            },
            {
              label: '范围控制',
              value: scopeSummaryLabel,
            },
            {
              label: '并发关键配额',
              value: `Triage=${controller.concurrency.capella_triage ?? 12} · Lanes=${controller.concurrency.max_lanes ?? 12}`,
            },
          ]}
          promptOverrideCount={promptOverrideCount}
          onJumpToPrompts={onJumpToPrompts}
          dispatching={dispatching}
          canDispatch={!disabledReason}
          disabledReason={disabledReason}
          errorMsg={controller.errorMsg}
          onDispatch={() => void handleDispatch()}
        />
      </aside>
    </div>
  );
};
