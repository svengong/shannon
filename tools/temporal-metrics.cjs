// Read-only projection shared by local progress logs and scorecards.
// The workflow owns status and timing. Session totals describe the whole workspace.
const { spawnSync } = require('node:child_process');
const path = require('node:path');
const root = path.resolve(__dirname, '..');

function snapshot(id) {
  const proc = spawnSync(process.execPath, [path.join(root, 'shannon'), 'status', id, '--json'], {
    cwd: root, encoding: 'utf8', timeout: 15_000, killSignal: 'SIGKILL',
    stdio: ['ignore', 'pipe', 'ignore'], maxBuffer: 2 * 1024 * 1024,
  });
  // A failed run exits 1, a degraded run exits 2. Both may carry valid JSON.
  if (proc.error || proc.signal) return null;
  return JSON.parse(proc.stdout);
}

function readMetrics(workspace, record, query = snapshot) {
  const s = record?.session ?? {};
  const workflowId = s.activeWorkflowId || s.resumeAttempts?.at(-1)?.workflowId || s.originalWorkflowId || null;
  const archived = workflowId ? record?.metrics?.runs?.[workflowId] : undefined;
  let current;
  if (workflowId && /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(workflowId)) {
    try {
      const data = query(workflowId);
      if (data?.workspace === workspace && data.workflowId === workflowId && data.temporalStatus && data.status) {
        current = data;
      }
    } catch { /* Missing CLI build, transport error, or unreadable response. */ }
  }
  const archiveValid = archived && ['completed', 'partial', 'failed', 'cancelled', 'timed_out', 'stopped'].includes(archived.status);
  const pending = current?.pendingActivities ?? [];
  const timings = (current?.phases ?? []).flatMap(p => p.agents ?? [])
    .filter(a => Number.isFinite(a.durationMs))
    .map(a => ({ name: a.name, status: a.state, elapsedMs: a.durationMs }));
  return {
    workflowId,
    status: current?.status ?? (archiveValid ? archived.status : 'unknown'),
    statusSource: current ? 'temporal' : archiveValid ? 'workflow-archive' : 'unavailable',
    temporalStatus: current?.temporalStatus ?? null,
    workerStatus: current?.workerStatus ?? null,
    workerPollerCount: current?.workerPollerCount ?? null,
    phase: current?.currentPhase ?? null,
    completedAgents: current?.completedAgents ?? null,
    expectedAgents: current?.expectedAgents ?? null,
    elapsedMs: current ? (current.elapsedMs ?? null) : archiveValid ? (archived.wall_duration_ms ?? null) : null,
    pendingActivities: pending,
    runningAgents: pending.filter(a => a.elapsedMs != null).map(a => a.name),
    timings,
    usageAccountingComplete: current?.usageAccountingComplete ?? (archiveValid ? archived.usage_accounting_complete : null) ?? null,
    tokenScope: 'workspace',
  };
}

function statusLines(view) {
  const rows = [
    '- Workflow ID: ' + (view.workflowId ?? 'unknown'),
    '- Status source: ' + view.statusSource,
    '- Workflow status: ' + view.status + ' (' + (view.temporalStatus ?? 'no live response') + ')',
    '- Worker: ' + (view.workerStatus ?? 'not measured'),
    '- Completed agents: ' + (view.completedAgents ?? '?') + '/' + (view.expectedAgents ?? '?'),
    '- Workflow elapsed: ' + (view.elapsedMs == null ? 'unknown' : Math.round(view.elapsedMs) + ' ms'),
    '- Usage accounting complete: ' + (view.usageAccountingComplete ?? 'unknown'),
    '',
  ];
  if (view.pendingActivities.length || view.timings.length) {
    rows.push('| Activity | State | Attempt | Elapsed (ms) |', '|---|---|---:|---:|');
    for (const a of [...view.pendingActivities, ...view.timings]) {
      rows.push('| ' + a.name + ' | ' + (a.status ?? (a.elapsedMs == null ? 'pending' : 'running')) +
        ' | ' + (a.attempt ?? '—') + ' | ' + (a.elapsedMs == null ? '—' : Math.round(a.elapsedMs)) + ' |');
    }
    rows.push('');
  }
  return rows;
}
module.exports = { readMetrics, statusLines };
