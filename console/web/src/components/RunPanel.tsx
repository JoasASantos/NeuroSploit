import { useCan } from '@/lib/store';
import { TextReviser } from './Revise';
import clsx from 'clsx';
import { Bot, ChartNoAxesGantt, Code2, FolderOpen, Check, ChevronRight, Copy, Download, FileText, Globe, ListTree, Loader2, Square, Terminal, SquareTerminal, Coins, X, Hand, KanbanSquare, ListChecks, Pencil, ShieldAlert, Route } from 'lucide-react';
import { BoardTab } from './BoardTab';
import { TraceTab } from './TraceTab';
import { useEffect, useMemo, useState, type ReactNode } from 'react';
import { bundleHtml, extractHtml } from '@shared/reducer.ts';
import type { ContractItem } from '@shared/contract.ts';
import { CodeTab, useRunFiles } from './code/CodeTab';
import { api } from '@/lib/api';
import { fmtDuration, fmtNum, fmtTokens, stepError } from '@/lib/format';
import type { Graph, GraphNode, NodeRunState, RunState } from '@/lib/types';
import { NODE_META } from '@/canvas/meta';
import { BrowserPreview } from './BrowserPreview';
import { FilesTab } from './FilesTab';
import { FindingsBadge, FindingsTab, useRunFindings } from './FindingsTab';
import { AttackPathTab } from './AttackPathTab';
import { ToolCalls } from './ToolCalls';
import { DeliveryTab } from './Contract';
import { TerminalTab } from './TerminalTab';
import { AppPreview, looksLikePage, useDevServers } from './AppPreview';
import { useArtifacts } from './code/MediaPanel';
import { Button, Markdown, StatusBadge, UsageLimitChip, UsageLimitNote, runStatus, toast } from './ui';

export type RunTab = 'output' | 'delivery' | 'findings' | 'attack' | 'preview' | 'files' | 'code' | 'agents' | 'board' | 'logs' | 'trace' | 'tokens' | 'terminal';

/** What the run is doing to a step that is not the step running. */
const BUSY_LABEL: Record<string, string> = {
  checking: 'checking delivery…',
  repairing: 'repairing…',
  merging: 'merging files…',
  retrying: 'waiting to retry…',
};

export function useNow(active: boolean) {
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    if (!active) return;
    const t = setInterval(() => setNow(Date.now()), 250);
    return () => clearInterval(t);
  }, [active]);
  return now;
}

/** Live HTML for the preview: finished artifact, or the html-agent currently streaming. */
export function useLiveHtml(graph: Graph | null, run: RunState | null) {
  return useMemo(() => {
    if (!graph || !run) return { html: undefined as string | undefined, streaming: false, nodeId: undefined as string | undefined };
    let best: { html?: string; streaming: boolean; nodeId?: string } = { html: run.html, streaming: false };
    for (const n of graph.nodes) {
      const st = run.nodes[n.id];
      if (!st) continue;
      const isHtml = n.data?.outputFormat === 'html' || /```html/i.test(st.text || '');
      if (!isHtml) continue;
      if (st.status === 'running') {
        const h = extractHtml(st.text);
        if (h) return { html: h, streaming: true, nodeId: n.id };
        best = { ...best, streaming: true, nodeId: n.id };
      } else if (st.html && !run.html) best = { html: st.html, streaming: best.streaming, nodeId: n.id };
    }
    return { html: best.html, streaming: best.streaming, nodeId: best.nodeId };
  }, [graph, run]);
}

export function RunHeader({ run, runId, title, extra }: { run: RunState; runId: string; title?: ReactNode; extra?: ReactNode }) {
  const live = run.status === 'running' || run.status === 'waiting';
  const now = useNow(live);
  const dur = (run.finishedAt || now) - run.startedAt;
  return (
    <div className="flex items-center gap-3 min-w-0 overflow-hidden whitespace-nowrap">
      {title}
      <StatusBadge status={runStatus(run.status, run.error)} />
      {run.retryAt && runStatus(run.status, run.error) === 'paused' && <UsageLimitChip at={run.retryAt} />}
      <span className="font-mono text-[11px] text-ink-300">{fmtDuration(dur)}</span>
      <span className="font-mono text-[11px] text-ink-300" title="Input / output tokens">
        <span className="text-ink-500">in</span> {fmtNum(run.usage.input)}
        {!!run.usage.cached && <span className="text-ink-500" title="Input served from the provider's prompt cache, billed at a fraction of fresh input"> ({Math.round((run.usage.cached / Math.max(1, run.usage.input)) * 100)}% cached)</span>}
        <span className="text-ink-500 ms-1">out</span> {fmtNum(run.usage.output)}
      </span>
      {run.costUsd ? (
        <span className="font-mono text-[11px] text-ink-300" title={`Estimated at API list prices${run.unpriced?.length ? ` — not counted (no price): ${run.unpriced.join(', ')}` : ''}`}>
          ≈ {fmtUsd(run.costUsd)}{run.unpriced?.length ? '+' : ''}
        </span>
      ) : null}
      <div className="ms-auto flex items-center gap-2 shrink-0 sticky right-0">
        {extra}
        {(live || (run.status === 'failed' && /resumes this run by itself/.test(run.error || ''))) && (
          <Button size="sm" variant="danger" icon={<Square className="size-3" />} onClick={() => api.post(`/runs/${runId}/cancel`).catch((e) => toast(e.message, 'error'))} title={live ? undefined : 'Call off the automatic resume'}>
            Stop
          </Button>
        )}
      </div>
    </div>
  );
}

export function RunPanel({
  run,
  graph,
  runId,
  tab,
  onTab,
  onApprove,
}: {
  run: RunState | null;
  graph: Graph | null;
  runId: string | null;
  tab: RunTab;
  onTab: (t: RunTab) => void;
  onApprove?: (nodeId: string, ok: boolean, reply?: string) => void;
}) {
  const live = useLiveHtml(graph, run);
  const rf = useRunFiles(runId, run, graph);
  // Once the user has edited files, the preview renders their version (multi-file sites are inlined).
  const previewHtml = (rf.hasEdits || rf.hasBase) && !live.streaming ? bundleHtml(rf.files) || live.html : live.html;
  // HTML files the run wrote to its folders (diagrams, pages) can be previewed too, next to the step output.
  const media = useArtifacts(runId, !!run && ['running', 'waiting'].includes(run.status));
  const htmlFiles = media.list.filter((a) => a.siteUrl && a.exists);
  const servers = useDevServers(runId);
  const hasPreview = !!htmlFiles.length || servers.servers.length > 0 || looksLikePage(live.html) || live.streaming || graph?.nodes.some((n) => n.data?.outputFormat === 'html' || n.data?.kind === 'preview');
  const waiting = run && graph ? graph.nodes.filter((n) => run.nodes[n.id]?.status === 'waiting') : [];
  /*
   * The boundary this run was authorized under, taken from its trigger — the same place the server reads it,
   * so a resumed or retried run shows the path of the engagement it actually ran under.
   */
  /*
   * The engagement this run's findings and attack path belong to.
   *
   * Normally the one the graph's engagement step authorized. When the instance does not require an
   * engagement, the run opens one of its own on first use, named after the run — without this the
   * tabs said "This run has no engagement" while the findings sat in the store.
   */
  const engagementId: string =
    (graph?.nodes.find((n) => n.type === 'trigger')?.data?.engagementId as string) || `eng_run_${runId}`;
  const running = !!run && ['running', 'waiting'].includes(run.status);
  /*
   * Read here rather than inside the tab, so the badge and the list are the same numbers.
   *
   * Polled while the run goes, so a vulnerability shows up on the tab the moment a step reports it;
   * and re-read by the tab itself after you validate or discard one, which is the case the badge
   * used to miss.
   */
  const findings = useRunFindings(runId, running);

  const tabs: { key: RunTab; label: string; icon: any; hidden?: boolean; badge?: ReactNode }[] = [
    { key: 'output', label: 'Output', icon: FileText },
    { key: 'findings', label: 'Findings', icon: ShieldAlert, badge: findings.data ? <FindingsBadge tally={findings.data.tally} /> : null },
    { key: 'attack', label: 'Attack path', icon: Route },
    { key: 'delivery', label: 'Delivery', icon: ListChecks, hidden: !run?.contract?.length, badge: run?.contract?.length ? <DeliveryBadge items={run.contract} /> : null },
    { key: 'preview', label: 'Preview', icon: Globe, hidden: !hasPreview, badge: live.streaming ? <span className="size-1.5 rounded-full bg-acc-400 animate-pulse" /> : null },
    { key: 'files', label: 'Files', icon: FolderOpen },
    {
      key: 'code',
      label: 'Code',
      icon: Code2,
      // Also shown for agents that can produce media (the media pipeline, MCP tools): renders are listed there.
      hidden: !rf.files.length && !media.list.some((a) => a.kind === 'doc' || a.kind === 'text') && !graph?.nodes.some((n) => n.data?.outputFormat === 'code' || n.data?.outputFormat === 'html' || (n.data?.tools || []).some((t: string) => t === 'run_media_pipeline' || t.startsWith('mcp__'))),
      badge: rf.files.length ? <span className="text-[10px] text-ink-400 tabular-nums">{rf.files.length}</span> : null,
    },
    { key: 'agents', label: 'Steps', icon: ListTree },
    { key: 'board', label: 'Board', icon: KanbanSquare, hidden: !run?.board, badge: run?.board?.tasks.length ? <span className="text-[10px] text-ink-400 tabular-nums">{run.board.tasks.length}</span> : null },
    { key: 'logs', label: 'Logs', icon: Terminal },
    { key: 'trace', label: 'Trace', icon: ChartNoAxesGantt, hidden: !runId },
    { key: 'tokens', label: 'Tokens', icon: Coins },
    { key: 'terminal', label: 'Terminal', icon: SquareTerminal, hidden: !runId },
  ];
  // The terminal stays open in the background once started, so switching tabs keeps its shell and history.
  const [termOpened, setTermOpened] = useState<string | null>(null);
  useEffect(() => {
    if (tab === 'terminal' && runId) setTermOpened(runId);
  }, [tab, runId]);

  return (
    <div className="flex flex-col h-full min-h-0">
      <div className="flex items-center gap-1 px-2 h-10 border-b border-edge/[0.06] shrink-0 overflow-x-auto [scrollbar-width:none]">
        {tabs
          .filter((t) => !t.hidden)
          .map((t) => (
            <button
              key={t.key}
              onClick={() => onTab(t.key)}
              className={clsx('h-7 px-2.5 shrink-0 rounded-md text-[12.5px] font-medium inline-flex items-center gap-1.5 transition', tab === t.key ? 'bg-edge/[0.08] text-ink-50' : 'text-ink-300 hover:text-ink-100')}
            >
              <t.icon className="size-3.5" />
              {t.label}
              {t.badge}
            </button>
          ))}
      </div>

      {waiting.length > 0 && onApprove && (
        <ApprovalPrompt key={waiting[0].id + (run!.nodes[waiting[0].id].question || '')} question={run!.nodes[waiting[0].id].question || ''} choices={run!.nodes[waiting[0].id].choices} onDecide={(ok, reply) => onApprove(waiting[0].id, ok, reply)} />
      )}

      {runId && termOpened === runId && (
        <div className={clsx('flex-1 min-h-0', tab !== 'terminal' && 'hidden')}>
          <TerminalTab runId={runId} visible={tab === 'terminal'} />
        </div>
      )}
      <div className={clsx('flex-1 min-h-0', tab === 'code' || tab === 'files' ? 'overflow-hidden' : 'overflow-auto', tab === 'terminal' && 'hidden')}>
        {tab === 'terminal' ? null : !run || !graph ? (
          <div className="h-full grid place-items-center text-[13px] text-ink-400">No run selected</div>
        ) : tab === 'output' ? (
          <OutputTab run={run} graph={graph} runId={runId} />
        ) : tab === 'findings' ? (
          <FindingsTab runId={runId} engagementId={engagementId} data={findings.data} error={findings.error} reload={findings.reload} />
        ) : tab === 'attack' ? (
          <AttackPathTab engagementId={engagementId} live={running} />
        ) : tab === 'delivery' ? (
          <DeliveryTab run={run} graph={graph} onOpenFiles={() => onTab('files')} />
        ) : tab === 'preview' ? (
          <div className="h-full p-3">
            <AppPreview
              runId={runId}
              servers={servers}
              htmlFiles={htmlFiles}
              stepHtml={previewHtml}
              streaming={live.streaming}
              renderOutput={() => <BrowserPreview html={previewHtml} streaming={live.streaming} title={graph.nodes.find((n) => n.type === 'output')?.data?.title || 'preview'} />}
            />
          </div>
        ) : tab === 'files' ? (
          <FilesTab runId={runId} run={run} />
        ) : tab === 'code' ? (
          <CodeTab runId={runId} run={run} graph={graph} rf={rf} />
        ) : tab === 'agents' ? (
          <StepsTab run={run} graph={graph} />
        ) : tab === 'trace' && runId ? (
          <TraceTab runId={runId} live={['running', 'waiting'].includes(run.status)} />
        ) : tab === 'board' && run.board ? (
          <BoardTab board={run.board} live={run.status === 'running'} />
        ) : tab === 'logs' ? (
          <LogsTab run={run} graph={graph} />
        ) : (
          <TokensTab run={run} graph={graph} />
        )}
      </div>
      {runId && run && <div className="hidden">{runId}</div>}
    </div>
  );
}

/** "3/4" on the Delivery tab, coloured by the worst item. */
export function DeliveryBadge({ items }: { items: ContractItem[] }) {
  const met = items.filter((i) => i.status === 'met').length;
  const bad = items.some((i) => i.status === 'not_met' && !i.optional);
  return <span className={clsx('text-[10px] tabular-nums', bad ? 'text-bad' : met === items.length ? 'text-ok' : 'text-ink-400')}>{met}/{items.length}</span>;
}

function OutputTab({ run, graph, runId }: { run: RunState; graph: Graph; runId: string | null }) {
  const [editing, setEditing] = useState(false);
  const [edited, setEdited] = useState<string | null>(null);
  useEffect(() => (setEditing(false), setEdited(null)), [runId, run.output]);
  const live = run.status === 'running' || run.status === 'waiting';
  // While running show the most recent active text.
  const current = useMemo(() => {
    if (run.output) return { text: edited ?? run.output, from: 'Final output', streaming: false };
    const running = graph.nodes.filter((n) => run.nodes[n.id]?.status === 'running' && n.type === 'agent');
    if (running.length) {
      const n = running[running.length - 1];
      const st = run.nodes[n.id];
      const wtext = Object.values(st.workers).filter((w) => w.status === 'running').map((w) => `#### ${w.name}\n${w.text}`).join('\n\n');
      return { text: st.text || wtext, from: `${n.data.agentName || n.data.label} is writing…`, streaming: true };
    }
    const done = [...graph.nodes].reverse().find((n) => run.nodes[n.id]?.output && n.type !== 'trigger');
    return done ? { text: run.nodes[done.id].output!, from: done.data.label, streaming: false } : { text: '', from: '', streaming: live };
  }, [run, graph, live, edited]);

  const copy = () => {
    navigator.clipboard.writeText(current.text);
    toast('Copied to clipboard', 'ok');
  };
  const download = () => {
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([current.text], { type: 'text/markdown' }));
    a.download = `neurosploit-run-${run.id}.md`;
    a.click();
  };
  if (editing && runId)
    return (
      <TextReviser name="Final output" text={current.text} onClose={() => setEditing(false)}
        onSave={async (content) => {
          await api.put(`/runs/${runId}/output`, { content });
          setEdited(content);
        }}
      />
    );
  return (
    <div className="p-5">
      <div className="flex items-center gap-2 mb-3">
        <span className="text-[11px] uppercase tracking-wider text-ink-400">{current.from}</span>
        {current.streaming && <Loader2 className="size-3 animate-spin text-acc-300" />}
        {current.text && (
          <div className="ms-auto flex gap-1">
            {!live && run.output && (
              <Button size="sm" variant="ghost" icon={<Pencil className="size-3.5" />} onClick={() => setEditing(true)}>
                Edit
              </Button>
            )}
            <Button size="sm" variant="ghost" icon={<Copy className="size-3.5" />} onClick={copy}>
              Copy
            </Button>
            <Button size="sm" variant="ghost" icon={<Download className="size-3.5" />} onClick={download}>
              .md
            </Button>
          </div>
        )}
      </div>
      {/* A pause is not a failure: the time it lifts goes above the red box, where it is read first. */}
      {run.retryAt && runStatus(run.status, run.error) === 'paused' && <UsageLimitNote at={run.retryAt} className="mb-3" />}
      {run.error && (
        <div className="mb-3 text-[12.5px] text-bad bg-bad/10 border border-bad/20 rounded-lg px-3 py-2">
          {run.error}
          {/* Which step failed and why — not just a count. Steps set to continue on error are listed too. */}
          {graph.nodes
            .filter((n) => run.nodes[n.id]?.status === 'error')
            .map((n) => (
              <div key={n.id} className="mt-1.5 text-ink-200">
                <span className="font-medium text-bad">{n.data.label}</span>
                {n.data.continueOnError ? <span className="text-ink-400"> (set to continue on error)</span> : null}: {run.nodes[n.id].error || 'failed'}
              </div>
            ))}
        </div>
      )}
      {!live && run.status === 'failed' && current.text && <div className="mb-2 text-[11px] uppercase tracking-wider text-ink-400">Last result before it stopped · {current.from}</div>}
      {current.text ? (
        <Markdown className={current.streaming ? 'caret' : undefined}>{current.text.replace(/```html[\s\S]*?(```|$)/i, '_[HTML document — see the **Preview** tab]_')}</Markdown>
      ) : (
        <div className="text-[13px] text-ink-400 py-10 text-center">{live ? 'Waiting for the first agent…' : 'No output.'}</div>
      )}
    </div>
  );
}

function StepsTab({ run, graph }: { run: RunState; graph: Graph }) {
  const ordered = [...graph.nodes].sort((a, b) => (run.nodes[a.id]?.startedAt || 9e15) - (run.nodes[b.id]?.startedAt || 9e15) || a.position.x - b.position.x);
  const [open, setOpen] = useState<string | null>(null);
  return (
    <div className="p-3 space-y-1.5">
      {ordered.map((n) => (
        <StepRow key={n.id} node={n} st={run.nodes[n.id]} open={open === n.id} onToggle={() => setOpen(open === n.id ? null : n.id)} />
      ))}
    </div>
  );
}

function StepRow({ node, st, open, onToggle }: { node: GraphNode; st?: NodeRunState; open: boolean; onToggle: () => void }) {
  const meta = NODE_META[node.type];
  const Icon = meta.icon;
  const now = useNow(st?.status === 'running');
  return (
    <div className="rounded-xl border border-edge/[0.06] bg-ink-800/60">
      <button onClick={onToggle} className="w-full flex items-center gap-3 px-3 py-2.5 text-start">
        <ChevronRight className={clsx('size-3.5 text-ink-400 transition', open && 'rotate-90')} />
        <Icon className="size-4 shrink-0" style={{ color: meta.color }} />
        <div className="min-w-0 flex-1">
          <div className="text-[13px] text-ink-50 truncate">
            {node.data.label}
            {node.data.agentName && <span className="text-ink-400"> · {node.data.agentName}</span>}
          </div>
          {st?.model && <div className="text-[11px] font-mono text-ink-400 truncate">{st.provider} / {st.model}</div>}
        </div>
        {st && (st.usage.input > 0 || st.usage.output > 0) && <span className="font-mono text-[10.5px] text-ink-400">↑{fmtTokens(st.usage.input)} ↓{fmtTokens(st.usage.output)}</span>}
        {st?.startedAt && <span className="font-mono text-[10.5px] text-ink-400 w-12 text-end">{fmtDuration((st.finishedAt || now) - st.startedAt)}</span>}
        {/* The step's own status is true and not the whole truth while the run is still working on it. */}
        {st?.busy && <span className="text-[10.5px] text-acc-300 shrink-0">{BUSY_LABEL[st.busy]}</span>}
        <StatusBadge status={st?.status || 'idle'} />
      </button>
      {open && st && (
        <div className="px-4 pb-4 space-y-3 border-t border-edge/[0.05] pt-3">
          {Object.entries(st.workers).length > 0 && (
            <div className="space-y-2">
              <div className="label">Workers</div>
              {Object.entries(st.workers).map(([wid, w]) => (
                <details key={wid} className="rounded-lg bg-ink-750 border border-edge/[0.05]">
                  <summary className="cursor-pointer px-3 py-2 text-[12.5px] flex items-center gap-2">
                    <Bot className="size-3.5 text-acc-300" />
                    {w.name}
                    <span className="font-mono text-[10.5px] text-ink-400">{w.model}</span>
                    <span className="ms-auto font-mono text-[10.5px] text-ink-400">↑{fmtTokens(w.usage.input)} ↓{fmtTokens(w.usage.output)}</span>
                    <StatusBadge status={w.status} />
                  </summary>
                  <div className="px-3 pb-3">
                    <Markdown>{w.text || '_no output_'}</Markdown>
                  </div>
                </details>
              ))}
            </div>
          )}
          {st.tools.length > 0 && (
            <div className="space-y-2">
              <div className="label">Tool calls</div>
              <ToolCalls tools={st.tools} nameOf={(w) => st.workers[w]?.name} />
            </div>
          )}
          {st.error && <div className="text-[12.5px] text-bad">{stepError(st)}</div>}
          {(st.output || st.text) && (
            <div>
              <div className="label mb-1.5">Output</div>
              <Markdown>{(st.output || st.text).replace(/```html[\s\S]*?(```|$)/i, '_[HTML document — see Preview]_')}</Markdown>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

function LogsTab({ run, graph }: { run: RunState; graph: Graph }) {
  const label = (id?: string) => graph.nodes.find((n) => n.id === id)?.data.label;
  return (
    <div className="p-3 font-mono text-[11.5px] space-y-0.5">
      {run.logs.map((l, i) => (
        <div key={i} className="flex gap-3 px-2 py-1 rounded hover:bg-edge/[0.03]">
          <span className="text-ink-500 shrink-0">{new Date(l.ts).toLocaleTimeString(undefined, { hour12: false })}</span>
          <span className={clsx('shrink-0 w-10', l.level === 'error' ? 'text-bad' : l.level === 'warn' ? 'text-warn' : 'text-ink-400')}>{l.level}</span>
          {l.nodeId && <span className="text-acc-300 shrink-0">[{label(l.nodeId)}]</span>}
          <span className="text-ink-200 break-all">{l.message}</span>
        </div>
      ))}
      {!run.logs.length && <div className="text-ink-400 p-4 text-center">No logs yet</div>}
    </div>
  );
}

/** Dollars with cents, or tenths of a cent for small amounts. */
const fmtUsd = (n: number) => (n >= 0.1 ? `$${n.toFixed(2)}` : `$${n.toFixed(3)}`);

function TokensTab({ run, graph }: { run: RunState; graph: Graph }) {
  const rows = graph.nodes
    .map((n) => ({ n, st: run.nodes[n.id] }))
    .filter((r) => r.st && (r.st.usage.input || r.st.usage.output));
  const max = Math.max(1, ...rows.map((r) => r.st!.usage.input + r.st!.usage.output));
  return (
    <div className="p-5">
      <div className="grid grid-cols-3 xl:grid-cols-6 gap-3 mb-5">
        <Stat label="Estimated cost" value={run.costUsd ? fmtUsd(run.costUsd) : '—'} />
        <Stat label="Input tokens" value={fmtNum(run.usage.input)} />
        <Stat label="of which cached" value={run.usage.cached ? `${fmtNum(run.usage.cached)} · ${Math.round((run.usage.cached / Math.max(1, run.usage.input)) * 100)}%` : '—'} />
        <Stat label="Not sent (shortened)" value={run.usage.saved ? `≈ ${fmtNum(run.usage.saved)}` : '—'} />
        <Stat label="Output tokens" value={fmtNum(run.usage.output)} />
        <Stat label="Total" value={fmtNum(run.usage.input + run.usage.output)} />
      </div>
      {!!run.unpriced?.length && (
        <div className="mb-4 text-[11.5px] text-ink-400">
          Not counted in the cost (no price): <span className="font-mono">{run.unpriced.join(', ')}</span> — add prices in Settings → Run limits.
        </div>
      )}
      <div className="space-y-3">
        {rows.map(({ n, st }) => (
          <div key={n.id}>
            <div className="flex items-center justify-between text-[12.5px] mb-1">
              <span className="text-ink-100">
                {n.data.label} <span className="text-ink-400 font-mono text-[11px]">{st!.model}</span>
              </span>
              <span className="font-mono text-[11px] text-ink-300">
                ↑{fmtNum(st!.usage.input)} ↓{fmtNum(st!.usage.output)}
                {st!.costUsd ? <span className="text-ink-100 ms-2">{fmtUsd(st!.costUsd)}</span> : null}
              </span>
            </div>
            <div className="h-2 rounded-full bg-edge/[0.04] overflow-hidden flex">
              <div className="h-full bg-acc-500/70" style={{ width: `${(st!.usage.input / max) * 100}%` }} />
              <div className="h-full bg-acc-300" style={{ width: `${(st!.usage.output / max) * 100}%` }} />
            </div>
            {Object.values(st!.workers).map((w) => (
              <div key={w.name} className="flex justify-between text-[11px] text-ink-400 ps-3 mt-1">
                <span>↳ {w.name} <span className="font-mono">{w.model}</span></span>
                <span className="font-mono">↑{fmtNum(w.usage.input)} ↓{fmtNum(w.usage.output)}</span>
              </div>
            ))}
          </div>
        ))}
        {!rows.length && <div className="text-[13px] text-ink-400 text-center py-8">No tokens used yet</div>}
      </div>
      <div className="flex gap-4 mt-5 text-[11px] text-ink-400">
        <span className="flex items-center gap-1.5"><span className="size-2 rounded-sm bg-acc-500/70" /> input</span>
        <span className="flex items-center gap-1.5"><span className="size-2 rounded-sm bg-acc-300" /> output</span>
      </div>
    </div>
  );
}

export function Stat({ label, value, sub }: { label: string; value: ReactNode; sub?: ReactNode }) {
  return (
    <div className="rounded-xl bg-ink-800 border border-edge/[0.06] px-4 py-3">
      <div className="text-[11px] text-ink-400">{label}</div>
      <div className="text-[20px] font-semibold tracking-tight text-ink-50 mt-0.5 tabular-nums">{value}</div>
      {sub && <div className="text-[11px] text-ink-400 mt-0.5">{sub}</div>}
    </div>
  );
}

/** An approval step waiting for the person: its choices, a typed answer, Approve / Reject. */
export function ApprovalPrompt({ question, choices, onDecide, compact }: { question: string; choices?: string[]; onDecide: (ok: boolean, reply?: string) => void; compact?: boolean }) {
  const [reply, setReply] = useState('');
  const [sent, setSent] = useState(false);
  const canAnswer = useCan('member');
  const decide = (ok: boolean, r = reply) => {
    if (sent) return;
    setSent(true);
    onDecide(ok, r.trim() || undefined);
  };
  return (
    <div className={clsx('rounded-xl border border-warn/25 bg-warn/[0.06] space-y-2.5', compact ? 'p-2.5' : 'mx-3 mt-3 p-3')}>
      <div className="flex items-start gap-3">
        <Hand className="size-4 text-warn shrink-0 mt-0.5" />
        <div className="text-[13px] text-ink-50 flex-1 whitespace-pre-wrap">{question}</div>
      </div>
      {!canAnswer ? <div className={clsx('text-[12px] text-ink-300', !compact && 'pl-7')}>Waiting for a member to answer.</div> : <>
      {!!choices?.length && (
        <div className={clsx('flex flex-wrap gap-1.5', !compact && 'pl-7')}>
          {choices.map((c) => (
            <button key={c} disabled={sent} onClick={() => decide(true, c)} className="rounded-full border border-edge/[0.1] bg-edge/[0.04] px-3 py-1.5 text-[12.5px] text-ink-100 hover:bg-acc-400/15 hover:border-acc-400/40 disabled:opacity-50">
              {c}
            </button>
          ))}
        </div>
      )}
      <div className={clsx('flex items-center gap-2', compact ? 'flex-wrap' : 'pl-7')}>
        <input
          className={clsx('field flex-1 !py-1.5 !text-[12.5px]', compact && 'basis-full')}
          value={reply}
          disabled={sent}
          onChange={(e) => setReply(e.target.value)}
          onKeyDown={(e) => e.key === 'Enter' && reply.trim() && decide(true)}
          placeholder={choices?.length ? 'Or type your own answer… (Enter sends it)' : 'Answer or add instructions (optional) — Enter approves with it'}
        />
        <Button size="sm" variant="danger" disabled={sent} onClick={() => decide(false)} icon={<X className="size-3.5" />}>
          Reject
        </Button>
        <Button size="sm" variant="accent" disabled={sent} onClick={() => decide(true)} icon={<Check className="size-3.5" />}>
          {reply.trim() ? 'Send' : 'Approve'}
        </Button>
      </div>
      </>}
    </div>
  );
}
