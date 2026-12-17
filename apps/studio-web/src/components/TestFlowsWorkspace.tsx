import React, { useEffect, useMemo, useState } from 'react';
import type { StudioFlowKind, StudioRunRecord } from '@shannon/contracts';
import {
  FLOW_KIND_SHORT,
  STAGES,
  formatBranchDisplay,
  runStatusBadgeClass,
} from './studio-shared.js';
import { TestFlowComposer, type FlowComposerPreset } from './TestFlowComposer.js';
import { TestFlowDetail } from './TestFlowDetail.js';
import { useStudioController } from './useStudioController.js';

export interface TestFlowsWorkspaceProps {
  promptOverrideCount: number;
  onJumpToPrompts: (promptId?: string) => void;
}

export const TestFlowsWorkspace: React.FC<TestFlowsWorkspaceProps> = ({
  promptOverrideCount,
  onJumpToPrompts,
}) => {
  const controller = useStudioController();
  const [flowFilter, setFlowFilter] = useState<StudioFlowKind | 'all'>('all');
  const [mode, setMode] = useState<'compose' | 'detail'>('detail');
  const [selectedRunId, setSelectedRunId] = useState<string | null>(null);
  const [detailInitialTab, setDetailInitialTab] = useState<'overview' | 'io' | 'prompts' | 'logs'>('overview');
  const [composerPreset, setComposerPreset] = useState<FlowComposerPreset | null>(null);
  const [initialized, setInitialized] = useState<boolean>(false);

  // Pick initial view once runs load
  useEffect(() => {
    if (initialized) return;
    if (controller.runs.length > 0) {
      const first = controller.runs[0];
      if (first) {
        setSelectedRunId(first.run_id);
        setMode('detail');
      }
      setInitialized(true);
    } else if (controller.workspaces.length > 0) {
      setMode('compose');
      setInitialized(true);
    }
  }, [initialized, controller.runs.length, controller.workspaces.length]);

  const filteredRuns = useMemo(() => {
    if (flowFilter === 'all') return controller.runs;
    return controller.runs.filter((r) => r.flow_kind === flowFilter);
  }, [controller.runs, flowFilter]);

  const selectedRun = useMemo(
    () => controller.runs.find((r) => r.run_id === selectedRunId) ?? null,
    [controller.runs, selectedRunId],
  );

  const handleOpenComposer = (preset: FlowComposerPreset | null = null) => {
    setComposerPreset(preset);
    setMode('compose');
  };

  const handleCloneFlow = (run: StudioRunRecord) => {
    handleOpenComposer({
      flowKind: run.flow_kind,
      workspace: run.workspace,
      runMode: run.run_mode,
      ...(run.run_mode === 'branch'
        ? { branchId: run.branch_id }
        : run.source_branch_id !== undefined
          ? { branchId: run.source_branch_id }
          : {}),
      ...(run.source_run_id !== undefined && { sourceRunId: run.source_run_id }),
      entryStage: run.entry_stage,
      mode: run.mode,
      ...(run.l0_subtasks !== undefined && { l0Subtasks: run.l0_subtasks }),
      ...(run.target_classes !== undefined && { targetClasses: run.target_classes }),
      ...(run.target_ids.length > 0 && { targetIds: run.target_ids }),
      ...(run.include_capella !== undefined && { includeCapella: run.include_capella }),
      ...(run.use_capella_sarif !== undefined && { useCapellaSarif: run.use_capella_sarif }),
      ...(run.concurrency !== undefined && { concurrency: run.concurrency }),
      ...(run.mock_fixture !== undefined && { mockFixture: run.mock_fixture }),
    });
  };

  const handleContinueNextStage = (run: StudioRunRecord) => {
    const idx = STAGES.indexOf(run.stop_after_stage);
    const nextStage = idx >= 0 && idx + 1 < STAGES.length ? STAGES[idx + 1] : undefined;
    if (!nextStage) return;
    handleOpenComposer({
      flowKind: nextStage === 'L4' ? 'single_step' : 'single_step',
      workspace: run.workspace,
      runMode: run.run_mode === 'branch' ? 'branch' : 'quick',
      ...(run.run_mode === 'branch' ? { branchId: run.branch_id } : { sourceRunId: run.run_id }),
      entryStage: nextStage,
      ...(run.concurrency !== undefined && { concurrency: run.concurrency }),
    });
  };

  return (
    <div className="flow-shell">
      {/* Left Test Flow Navigator */}
      <aside className="flow-sidebar">
        <button
          type="button"
          className="btn btn-primary"
          style={{ width: '100%' }}
          onClick={() => handleOpenComposer(null)}
        >
          + 新建测试流
        </button>

        <div className="row" style={{ gap: 4 }}>
          {(
            [
              { id: 'all', label: '全部' },
              { id: 'single_step', label: '单步' },
              { id: 'multi_step', label: '多步' },
              { id: 'zero_llm_e2e', label: '零 LLM' },
            ] as const
          ).map((f) => (
            <button
              key={f.id}
              type="button"
              className={`chip ${flowFilter === f.id ? 'active' : ''}`}
              onClick={() => setFlowFilter(f.id)}
            >
              {f.label}
            </button>
          ))}
        </div>

        <div className="panel-header" style={{ marginBottom: 0 }}>
          <span className="field-label">测试流列表 ({filteredRuns.length})</span>
          <button type="button" className="chip" onClick={() => void controller.refreshAll()}>
            刷新
          </button>
        </div>

        <div className="flow-list">
          {filteredRuns.length === 0 ? (
            <div className="muted" style={{ fontSize: '12px', padding: '12px 4px' }}>
              暂无匹配的测试流记录，点击上方“+ 新建测试流”发起第一次运行。
            </div>
          ) : (
            filteredRuns.map((run) => {
              const isSelected = mode === 'detail' && selectedRunId === run.run_id;
              return (
                <div
                  key={run.run_id}
                  className={`flow-list-item ${isSelected ? 'active' : ''}`}
                  onClick={() => {
                    setSelectedRunId(run.run_id);
                    setDetailInitialTab('overview');
                    setMode('detail');
                  }}
                >
                  <div className="panel-header" style={{ marginBottom: 4 }}>
                    <span className="mono" style={{ fontSize: '12px', fontWeight: 700 }}>
                      {run.workspace} · {run.entry_stage}→{run.stop_after_stage}
                    </span>
                    <div className="row" style={{ gap: 4 }}>
                      <span className={runStatusBadgeClass(run.status)}>{run.status}</span>
                      {run.status !== 'running' && run.status !== 'queued' && run.status !== 'cancelling' && (
                        <button
                          type="button"
                          className="chip"
                          title="删除测试流记录"
                          onClick={(e) => {
                            e.stopPropagation();
                            void controller.handleDeleteRun(run.run_id);
                            if (selectedRunId === run.run_id) {
                              setSelectedRunId(null);
                              setMode('compose');
                            }
                          }}
                        >
                          ✕
                        </button>
                      )}
                    </div>
                  </div>
                  <div className="row muted" style={{ fontSize: '11px' }}>
                    <span>{FLOW_KIND_SHORT[run.flow_kind]}</span>
                    <span>·</span>
                    <span>
                      {run.run_mode === 'quick'
                        ? '临时单次'
                        : formatBranchDisplay(run.branch_id)}
                    </span>
                  </div>
                  <div className="muted" style={{ fontSize: '10.5px', marginTop: 2 }}>
                    {run.started_at.slice(0, 19).replace('T', ' ')}
                  </div>
                </div>
              );
            })
          )}
        </div>
      </aside>

      {/* Main Content Area: Either Compose a Test Flow OR Inspect a Selected Test Flow */}
      <div style={{ minWidth: 0 }}>
        {mode === 'detail' && selectedRun ? (
          <TestFlowDetail
            run={selectedRun}
            initialSubTab={detailInitialTab}
            onRunUpdated={controller.upsertRunRecord}
            onPromoted={(ws, branchId) => {
              void controller.refreshBranchesAndArtifacts(ws, branchId, null);
            }}
            onCloneFlow={handleCloneFlow}
            onContinueNextStage={handleContinueNextStage}
            onEditPrompt={(promptId) => onJumpToPrompts(promptId)}
          />
        ) : (
          <TestFlowComposer
            controller={controller}
            promptOverrideCount={promptOverrideCount}
            initialPreset={composerPreset}
            onClearPreset={() => setComposerPreset(null)}
            onJumpToPrompts={() => onJumpToPrompts()}
            onFlowCreated={(run) => {
              setSelectedRunId(run.run_id);
              setDetailInitialTab('logs');
              setMode('detail');
            }}
          />
        )}
      </div>
    </div>
  );
};
