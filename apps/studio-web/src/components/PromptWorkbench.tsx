import { useEffect, useMemo, useState } from 'react';
import type {
  PromptCatalogSummary,
  PromptDetail,
  PromptLayer,
  PromptPreviewResult,
  PromptRunSnapshot,
} from '@shannon/contracts';
import { studioApi } from '../api';

interface DiffRow {
  readonly kind: 'add' | 'del' | 'ctx';
  readonly text: string;
}

function computeSimpleLineDiff(beforeText: string, afterText: string): DiffRow[] {
  const a = beforeText.split('\n');
  const b = afterText.split('\n');
  const rows: DiffRow[] = [];
  const maxLen = Math.max(a.length, b.length);
  for (let i = 0; i < maxLen; i++) {
    const left = a[i];
    const right = b[i];
    if (left === right && left !== undefined) {
      rows.push({ kind: 'ctx', text: `  ${left}` });
    } else {
      if (left !== undefined) rows.push({ kind: 'del', text: `- ${left}` });
      if (right !== undefined) rows.push({ kind: 'add', text: `+ ${right}` });
    }
  }
  return rows;
}

function estimateTokens(text: string): number {
  return text.length === 0 ? 0 : Math.ceil(text.length / 4);
}

export interface PromptWorkbenchProps {
  readonly initialPromptId?: string | null;
  readonly onOverridesChanged?: () => void;
}

export function PromptWorkbench({ initialPromptId = null, onOverridesChanged }: PromptWorkbenchProps = {}) {
  const [catalog, setCatalog] = useState<PromptCatalogSummary[]>([]);
  const [overridesDir, setOverridesDir] = useState<string>('');
  const [search, setSearch] = useState<string>('');
  const [layerFilter, setLayerFilter] = useState<PromptLayer | 'ALL'>('ALL');
  const [selectedId, setSelectedId] = useState<string>('');
  const [detail, setDetail] = useState<PromptDetail | null>(null);
  const [draftSystem, setDraftSystem] = useState<string>('');
  const [draftUser, setDraftUser] = useState<string>('');
  const [centerMode, setCenterMode] = useState<'edit' | 'preview' | 'diff'>('edit');
  const [preview, setPreview] = useState<PromptPreviewResult | null>(null);
  const [snapshot, setSnapshot] = useState<PromptRunSnapshot | null>(null);
  const [showSnapshot, setShowSnapshot] = useState<boolean>(false);
  const [expandedTools, setExpandedTools] = useState<Set<string>>(new Set());
  const [banner, setBanner] = useState<{ kind: 'ok' | 'err' | 'warn'; text: string } | null>(null);
  const [busy, setBusy] = useState<boolean>(false);

  async function refreshCatalog(keepSelection = true): Promise<void> {
    const res = await studioApi.listPrompts();
    setCatalog(res.prompts);
    setOverridesDir(res.overrides_dir);
    onOverridesChanged?.();
    if (!keepSelection || !selectedId) {
      const firstId = res.prompts[0]?.id ?? '';
      if (firstId) setSelectedId(firstId);
    }
  }

  useEffect(() => {
    void refreshCatalog(false).catch((e: unknown) =>
      setBanner({ kind: 'err', text: e instanceof Error ? e.message : String(e) }),
    );
  }, []);

  useEffect(() => {
    if (initialPromptId && catalog.some((item) => item.id === initialPromptId)) {
      setSelectedId(initialPromptId);
    }
  }, [initialPromptId, catalog]);

  useEffect(() => {
    if (!selectedId) return;
    setPreview(null);
    void studioApi
      .getPromptDetail(selectedId)
      .then((res) => {
        setDetail(res.detail);
        setDraftSystem(res.detail.active_system_prompt);
        setDraftUser(res.detail.active_user_template);
      })
      .catch((e: unknown) =>
        setBanner({ kind: 'err', text: e instanceof Error ? e.message : String(e) }),
      );
  }, [selectedId]);

  const filteredCatalog = useMemo(() => {
    const q = search.trim().toLowerCase();
    return catalog.filter((item) => {
      if (layerFilter !== 'ALL' && item.layer !== layerFilter) return false;
      if (!q) return true;
      return (
        item.id.toLowerCase().includes(q) ||
        item.title.toLowerCase().includes(q) ||
        item.source_path.toLowerCase().includes(q)
      );
    });
  }, [catalog, search, layerFilter]);

  const overrideCount = useMemo(() => catalog.filter((c) => c.is_overridden).length, [catalog]);

  const dirty = useMemo(() => {
    if (!detail) return false;
    return draftSystem !== detail.active_system_prompt || draftUser !== detail.active_user_template;
  }, [detail, draftSystem, draftUser]);

  async function handleSaveOverride(): Promise<void> {
    if (!detail) return;
    setBusy(true);
    setBanner(null);
    try {
      const payload: { system_prompt?: string; user_template?: string } = {};
      if (detail.summary.supports_system_prompt) payload.system_prompt = draftSystem;
      if (detail.summary.supports_user_template) payload.user_template = draftUser;
      const res = await studioApi.savePromptOverride(detail.summary.id, payload);
      setDetail(res.detail);
      setDraftSystem(res.detail.active_system_prompt);
      setDraftUser(res.detail.active_user_template);
      await refreshCatalog(true);
      setBanner({
        kind: 'ok',
        text: res.detail.summary.is_overridden
          ? `已保存全局热覆盖 (${detail.summary.id})，下次 Worker 运行即刻生效。`
          : `内容与内置默认一致，已自动清理覆盖文件。`,
      });
    } catch (e: unknown) {
      setBanner({ kind: 'err', text: e instanceof Error ? e.message : String(e) });
    } finally {
      setBusy(false);
    }
  }

  async function handleResetOverride(): Promise<void> {
    if (!detail) return;
    setBusy(true);
    setBanner(null);
    try {
      const res = await studioApi.resetPromptOverride(detail.summary.id);
      setDetail(res.detail);
      setDraftSystem(res.detail.active_system_prompt);
      setDraftUser(res.detail.active_user_template);
      await refreshCatalog(true);
      setBanner({ kind: 'ok', text: `已恢复 "${detail.summary.id}" 为源码内置默认提示词。` });
    } catch (e: unknown) {
      setBanner({ kind: 'err', text: e instanceof Error ? e.message : String(e) });
    } finally {
      setBusy(false);
    }
  }

  async function handlePreview(): Promise<void> {
    if (!detail) return;
    setBusy(true);
    try {
      const res = await studioApi.previewPrompt(detail.summary.id, {
        ...(detail.summary.supports_system_prompt && { draft_system_prompt: draftSystem }),
        ...(detail.summary.supports_user_template && { draft_user_template: draftUser }),
      });
      setPreview(res.preview);
      setCenterMode('preview');
    } catch (e: unknown) {
      setBanner({ kind: 'err', text: e instanceof Error ? e.message : String(e) });
    } finally {
      setBusy(false);
    }
  }

  async function handleExportToRepo(): Promise<void> {
    if (!detail) return;
    setBusy(true);
    setBanner(null);
    try {
      const res = await studioApi.exportPromptToRepo(detail.summary.id);
      setDetail(res.detail);
      await refreshCatalog(true);
      setBanner({
        kind: 'ok',
        text:
          res.exportedPaths.length > 0
            ? `已将覆盖写回内置资产并清空全局覆盖: ${res.exportedPaths.join(', ')}`
            : '当前无有效覆盖可写回仓库。',
      });
    } catch (e: unknown) {
      setBanner({ kind: 'err', text: e instanceof Error ? e.message : String(e) });
    } finally {
      setBusy(false);
    }
  }

  async function handleLoadSnapshot(): Promise<void> {
    try {
      const res = await studioApi.getPromptSnapshot();
      setSnapshot(res.snapshot);
      setShowSnapshot((v) => !v);
    } catch (e: unknown) {
      setBanner({ kind: 'err', text: e instanceof Error ? e.message : String(e) });
    }
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
      {banner && (
        <div className={`banner ${banner.kind === 'ok' ? 'banner-ok' : banner.kind === 'warn' ? 'banner-warn' : 'banner-err'}`}>
          {banner.text}
        </div>
      )}

      {/* Global Scope Header */}
      <div className="panel">
        <div className="row" style={{ justifyContent: 'space-between' }}>
          <div className="row">
            <span className="badge badge-accent">全局热编辑作用域</span>
            <span className="mono" style={{ fontSize: 11, color: 'var(--muted)' }}>
              {overridesDir || '.shannon-studio/prompt-overrides'}
            </span>
            <span className={`badge ${overrideCount > 0 ? 'badge-amber' : 'badge-green'}`}>
              已覆盖: {overrideCount} / {catalog.length}
            </span>
          </div>
          <div className="row">
            <button type="button" className="btn" onClick={() => void handleLoadSnapshot()}>
              {showSnapshot ? '隐藏运行快照' : '查看当前运行快照 (prompt-snapshot.json)'}
            </button>
            <button type="button" className="btn" onClick={() => void refreshCatalog(true)}>
              刷新目录
            </button>
          </div>
        </div>
        {showSnapshot && snapshot && (
          <pre className="code-viewer" style={{ marginTop: 10, maxHeight: 180 }}>
            {JSON.stringify(snapshot, null, 2)}
          </pre>
        )}
      </div>

      {/* 3-Pane Prompt Workbench */}
      <div className="workbench-grid">
        {/* Left: Search + Layer Filter + Catalog */}
        <div className="panel">
          <div className="panel-header">
            <span className="panel-title">LLM 提示词目录</span>
            <span className="badge">{filteredCatalog.length}</span>
          </div>
          <input
            className="input"
            style={{ width: '100%', marginBottom: 8 }}
            placeholder="搜索 ID / 标题 / 源码路径..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
          <div className="row" style={{ marginBottom: 8, gap: 4 }}>
            {(['ALL', 'L0', 'L1', 'L2', 'L3', 'L4', 'Shared'] as const).map((layer) => (
              <button
                key={layer}
                type="button"
                className={`chip ${layerFilter === layer ? 'btn-primary' : ''}`}
                onClick={() => setLayerFilter(layer)}
              >
                {layer}
              </button>
            ))}
          </div>
          <div className="list-scroll">
            {filteredCatalog.map((item) => (
              <button
                key={item.id}
                type="button"
                className={`item-card ${selectedId === item.id ? 'selected' : ''}`}
                onClick={() => setSelectedId(item.id)}
              >
                <div className="row" style={{ justifyContent: 'space-between' }}>
                  <span className="mono" style={{ fontSize: 11.5, fontWeight: 600 }}>
                    {item.id}
                  </span>
                  {item.is_overridden && <span className="badge badge-amber">已覆盖</span>}
                </div>
                <div style={{ fontSize: 12, marginTop: 2 }}>{item.title}</div>
                <div className="row" style={{ marginTop: 4, gap: 4 }}>
                  <span className="badge">{item.layer}</span>
                  <span className="badge">{item.engine}</span>
                  <span className="badge">Tools: {item.tool_count}</span>
                </div>
              </button>
            ))}
          </div>
        </div>

        {/* Center: Editor / Preview / Diff */}
        <div className="panel">
          {!detail ? (
            <div style={{ color: 'var(--muted)' }}>从左侧选择一个提示词模板开始查看或热编辑。</div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              <div className="panel-header" style={{ marginBottom: 0 }}>
                <div>
                  <div className="panel-title">
                    <span className="mono">{detail.summary.id}</span>
                    {detail.summary.is_overridden && <span className="badge badge-amber">全局热覆盖生效中</span>}
                    {dirty && <span className="badge badge-rose">未保存草稿</span>}
                  </div>
                  <div className="mono" style={{ fontSize: 11, color: 'var(--muted)' }}>
                    {detail.summary.source_path} · base_sha={detail.base_sha256.slice(0, 10)}
                  </div>
                </div>
                <div className="nav-tabs">
                  <button
                    type="button"
                    className={`tab-btn ${centerMode === 'edit' ? 'active' : ''}`}
                    onClick={() => setCenterMode('edit')}
                  >
                    编辑模板
                  </button>
                  <button
                    type="button"
                    className={`tab-btn ${centerMode === 'preview' ? 'active' : ''}`}
                    onClick={() => void handlePreview()}
                  >
                    展开预览
                  </button>
                  <button
                    type="button"
                    className={`tab-btn ${centerMode === 'diff' ? 'active' : ''}`}
                    onClick={() => setCenterMode('diff')}
                  >
                    Diff vs 默认
                  </button>
                </div>
              </div>

              <div className="banner" style={{ background: 'var(--glass-sub)', color: 'var(--muted)' }}>
                缓存说明: {detail.cache_invalidation_note}
              </div>

              {detail.summary.shared_dependents && detail.summary.shared_dependents.length > 0 && (
                <div className="banner banner-warn">
                  注意: 修改该共享片段会同步影响 {detail.summary.shared_dependents.join(', ')}
                </div>
              )}

              {detail.template_variables.length > 0 && (
                <div className="row" style={{ gap: 5 }}>
                  <span style={{ fontSize: 11, color: 'var(--muted)' }}>模板变量 (点击插入):</span>
                  {detail.template_variables.map((v) => (
                    <button
                      key={v}
                      type="button"
                      className="chip"
                      onClick={() => {
                        if (detail.summary.supports_user_template) {
                          setDraftUser((prev) => `${prev}{{${v}}}`);
                        }
                      }}
                    >
                      {`{{${v}}}`}
                    </button>
                  ))}
                </div>
              )}

              {centerMode === 'edit' && (
                <>
                  {detail.summary.supports_system_prompt && (
                    <div>
                      <div className="row" style={{ justifyContent: 'space-between', marginBottom: 4 }}>
                        <span style={{ fontWeight: 600 }}>System Prompt</span>
                        <span className="mono" style={{ fontSize: 11, color: 'var(--muted)' }}>
                          {draftSystem.length} chars · ~{estimateTokens(draftSystem)} tok
                        </span>
                      </div>
                      <textarea
                        className="code-editor"
                        style={{ minHeight: 140 }}
                        value={draftSystem}
                        onChange={(e) => setDraftSystem(e.target.value)}
                      />
                    </div>
                  )}

                  {detail.summary.supports_user_template && (
                    <div>
                      <div className="row" style={{ justifyContent: 'space-between', marginBottom: 4 }}>
                        <span style={{ fontWeight: 600 }}>User / Template Body</span>
                        <span className="mono" style={{ fontSize: 11, color: 'var(--muted)' }}>
                          {draftUser.length} chars · ~{estimateTokens(draftUser)} tok
                        </span>
                      </div>
                      <textarea
                        className="code-editor"
                        style={{ minHeight: 280 }}
                        value={draftUser}
                        onChange={(e) => setDraftUser(e.target.value)}
                      />
                    </div>
                  )}
                </>
              )}

              {centerMode === 'preview' && preview && (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                  {preview.warnings.length > 0 && (
                    <div className="banner banner-warn">{preview.warnings.join(' | ')}</div>
                  )}
                  {preview.rendered_system_prompt && (
                    <div>
                      <div style={{ fontWeight: 600, marginBottom: 4 }}>渲染后 System Prompt:</div>
                      <pre className="code-viewer" style={{ maxHeight: 160 }}>
                        {preview.rendered_system_prompt}
                      </pre>
                    </div>
                  )}
                  <div>
                    <div style={{ fontWeight: 600, marginBottom: 4 }}>展开 @include / Partials 后 User Prompt:</div>
                    <pre className="code-viewer">{preview.rendered_user_prompt}</pre>
                  </div>
                </div>
              )}

              {centerMode === 'diff' && (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                  {detail.summary.supports_system_prompt && (
                    <div>
                      <div style={{ fontWeight: 600, marginBottom: 4 }}>System Prompt Diff (vs 内置默认):</div>
                      <div className="diff-box">
                        {computeSimpleLineDiff(detail.default_system_prompt, draftSystem).map((row, i) => (
                          <div key={i} className={`diff-line diff-${row.kind}`}>
                            {row.text}
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                  {detail.summary.supports_user_template && (
                    <div>
                      <div style={{ fontWeight: 600, marginBottom: 4 }}>User Template Diff (vs 内置默认):</div>
                      <div className="diff-box">
                        {computeSimpleLineDiff(detail.default_user_template, draftUser).map((row, i) => (
                          <div key={i} className={`diff-line diff-${row.kind}`}>
                            {row.text}
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              )}

              {/* Action Bar */}
              <div className="row" style={{ justifyContent: 'space-between', paddingTop: 6 }}>
                <div className="row">
                  <button
                    type="button"
                    className="btn btn-primary"
                    disabled={busy}
                    onClick={() => void handleSaveOverride()}
                  >
                    保存全局覆盖
                  </button>
                  <button type="button" className="btn" disabled={busy} onClick={() => void handlePreview()}>
                    预览展开效果
                  </button>
                </div>
                <div className="row">
                  <button
                    type="button"
                    className="btn btn-amber"
                    disabled={
                      busy ||
                      !detail.summary.is_overridden ||
                      detail.summary.engine === 'task-overlay' ||
                      detail.summary.engine === 'probe-ts'
                    }
                    title={
                      detail.summary.engine === 'task-overlay' || detail.summary.engine === 'probe-ts'
                        ? 'TS 代码内定义的 Prompt 仅支持全局热覆盖'
                        : '将当前覆盖写回 apps/worker/prompts 并清除全局覆盖'
                    }
                    onClick={() => void handleExportToRepo()}
                  >
                    写回源码仓库
                  </button>
                  <button
                    type="button"
                    className="btn btn-danger"
                    disabled={busy || !detail.summary.is_overridden}
                    onClick={() => void handleResetOverride()}
                  >
                    恢复内置默认
                  </button>
                </div>
              </div>
            </div>
          )}
        </div>

        {/* Right: Strictly Read-Only Injected Tools & Guardrails */}
        <div className="panel">
          <div className="panel-header">
            <span className="panel-title">🔒 只读运行时注入与 Tools</span>
          </div>
          <div className="banner" style={{ background: 'var(--glass-sub)', color: 'var(--muted)', marginBottom: 10 }}>
            以下工具契约、参数 JSON Schema 与沙盒 Guardrails 由运行引擎在宿主侧自动注入，Web 端仅只读展示。
          </div>

          {!detail ? (
            <div style={{ color: 'var(--muted)' }}>未选择模板。</div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              <div className="panel" style={{ background: 'var(--glass-sub)' }}>
                <div style={{ fontWeight: 600, marginBottom: 6 }}>Sandbox & Guardrails</div>
                <div style={{ fontSize: 11.5, display: 'flex', flexDirection: 'column', gap: 4 }}>
                  <div>
                    <strong>Write Scope:</strong> {detail.readonly_runtime.guardrails.write_scope}
                  </div>
                  <div>
                    <strong>Playwright:</strong> {detail.readonly_runtime.guardrails.playwright_policy}
                  </div>
                  <div>
                    <strong>Child Tools:</strong> {detail.readonly_runtime.guardrails.child_tools_policy}
                  </div>
                </div>
                {detail.readonly_runtime.guardrails.host_directives.length > 0 && (
                  <ul style={{ margin: '8px 0 0', paddingLeft: 16, fontSize: 11.5, color: 'var(--muted)' }}>
                    {detail.readonly_runtime.guardrails.host_directives.map((d, i) => (
                      <li key={i}>{d}</li>
                    ))}
                  </ul>
                )}
              </div>

              <div>
                <div style={{ fontWeight: 600, marginBottom: 6 }}>
                  自动拼接工具 ({detail.readonly_runtime.tools.length})
                </div>
                <div className="list-scroll" style={{ maxHeight: 380 }}>
                  {detail.readonly_runtime.tools.length === 0 ? (
                    <div style={{ color: 'var(--muted)', fontSize: 12 }}>当前步骤无额外注入工具或为共享片段。</div>
                  ) : (
                    detail.readonly_runtime.tools.map((tool) => {
                      const open = expandedTools.has(tool.name);
                      return (
                        <div key={tool.name} className="item-card">
                          <div
                            className="row"
                            style={{ justifyContent: 'space-between', cursor: 'pointer' }}
                            onClick={() => {
                              const next = new Set(expandedTools);
                              if (open) next.delete(tool.name);
                              else next.add(tool.name);
                              setExpandedTools(next);
                            }}
                          >
                            <span className="mono" style={{ fontWeight: 600, fontSize: 11.5 }}>
                              🔒 {tool.name}
                            </span>
                            <span className="badge">{tool.category}</span>
                          </div>
                          <div style={{ fontSize: 11.5, color: 'var(--muted)', marginTop: 3 }}>{tool.summary}</div>
                          {open && (
                            <pre className="code-viewer" style={{ marginTop: 6, maxHeight: 180 }}>
                              {JSON.stringify(tool.json_schema, null, 2)}
                            </pre>
                          )}
                        </div>
                      );
                    })
                  )}
                </div>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
