import { useCallback, useEffect, useState } from 'react';
import { studioApi, type HealthResponse } from './api';
import { PromptWorkbench } from './components/PromptWorkbench';
import { TestFlowsWorkspace } from './components/TestFlowsWorkspace';

type MainTab = 'flows' | 'prompts';

export function App() {
  const [tab, setTab] = useState<MainTab>('flows');
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [overrideCount, setOverrideCount] = useState<number>(0);
  const [focusedPromptId, setFocusedPromptId] = useState<string | null>(null);

  const refreshGlobalMeta = useCallback(() => {
    void studioApi.getHealth().then(setHealth).catch(() => setHealth(null));
    void studioApi
      .getPromptSnapshot()
      .then((res) => setOverrideCount(res.snapshot.override_count))
      .catch(() => {});
  }, []);

  useEffect(() => {
    refreshGlobalMeta();
  }, [refreshGlobalMeta]);

  const handleJumpToPrompts = (promptId?: string) => {
    setFocusedPromptId(promptId ?? null);
    setTab('prompts');
  };

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand">
          <div className="brand-mark">S</div>
          <div>
            <div className="brand-title">Shannon Studio</div>
            <div className="brand-sub">测试流驱动调试台 · 单步 / 多步 / 零 LLM 验证与 Prompt 热配置</div>
          </div>
        </div>

        <nav className="nav-tabs">
          <button
            type="button"
            className={`tab-btn ${tab === 'flows' ? 'active' : ''}`}
            onClick={() => setTab('flows')}
          >
            测试流
          </button>
          <button
            type="button"
            className={`tab-btn ${tab === 'prompts' ? 'active' : ''}`}
            onClick={() => setTab('prompts')}
          >
            Prompt 工作台
          </button>
        </nav>

        <div className="row" style={{ gap: 8 }}>
          <span
            className="engine-branch-pill"
            title="当前 Shannon Studio 后端与引擎运行所处的 Git 代码分支"
          >
            <span>引擎代码:</span>
            <span className="mono">{health?.engine_git_branch ?? '...'}</span>
          </span>

          <button
            type="button"
            className="health-pill"
            style={{ cursor: 'pointer' }}
            onClick={() => handleJumpToPrompts()}
          >
            <span>Prompt 热覆盖: {overrideCount}</span>
          </button>

          <div className="health-pill">
            <span className={`dot ${health?.ok ? '' : 'warn'}`} />
            <span>{health?.ok ? 'Studio 在线' : '连接检查中...'}</span>
          </div>
        </div>
      </header>

      <main className="main-body">
        {tab === 'flows' && (
          <TestFlowsWorkspace
            promptOverrideCount={overrideCount}
            onJumpToPrompts={handleJumpToPrompts}
          />
        )}
        {tab === 'prompts' && (
          <PromptWorkbench
            initialPromptId={focusedPromptId}
            onOverridesChanged={refreshGlobalMeta}
          />
        )}
      </main>
    </div>
  );
}
