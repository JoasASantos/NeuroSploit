import clsx from 'clsx';
import { AlertTriangle, Check, Circle, Loader2, Pencil, Plus, Trash2, X } from 'lucide-react';
import { useEffect, useState } from 'react';
import { DELIVERABLE_KINDS, type ContractItem, type Deliverable, type DeliverableKind } from '@shared/contract.ts';
import { api } from '@/lib/api';
import type { Graph, RunState } from '@/lib/types';
import { Button, Modal, toast } from './ui';

const KIND_LABEL: Record<DeliverableKind, string> = { file: 'File', code: 'Code', research: 'Research', data: 'Data', document: 'Document', action: 'Action', other: 'Result' };
const KIND_HINT: Record<DeliverableKind, string> = {
  file: 'The file exists, opens and has the length, size or format asked for',
  code: 'It builds, its tests pass, and it works in a browser if it has a screen',
  research: 'Every claim has a source, and the source says it',
  data: 'Totals and counts are recomputed from the source data',
  document: 'It covers every point, in the format and language asked for',
  action: 'The change is read back from the other system',
  other: 'The result answers what was asked, completely',
};

export function StatusMark({ status }: { status: ContractItem['status'] }) {
  if (status === 'met') return <Check className="size-3.5 text-ok" aria-label="Approved" />;
  if (status === 'not_met') return <X className="size-3.5 text-bad" aria-label="Failed" />;
  if (status === 'unverified') return <AlertTriangle className="size-3.5 text-warn" aria-label="Not verified" />;
  if (status === 'checking') return <Loader2 className="size-3.5 animate-spin text-acc-300" aria-label="Checking" />;
  return <Circle className="size-3.5 text-ink-500" aria-label="Not checked yet" />;
}

const GROUPS = [
  { key: 'not_met', label: 'Failed', cls: 'text-bad' },
  { key: 'unverified', label: 'Not verified', cls: 'text-warn' },
  { key: 'met', label: 'Approved', cls: 'text-ok' },
  { key: 'open', label: 'To check', cls: 'text-ink-300' },
] as const;
type Group = (typeof GROUPS)[number]['key'];
const groupOf = (i: ContractItem): Group => (i.status === 'pending' || i.status === 'checking' ? 'open' : i.status);
const PROOF_TEXT = { test: 'Proved by a test written before the code', browser: 'Proved by using it in a real browser', build: 'Proved by building it and running its checks', inspection: 'Proved by an independent look at the result' };

/** Tests written before the code: did they fail without it, and what happened at the end. */
function testsLine(t: NonNullable<RunState['tests']>): string {
  const before = t.before === 'failed' ? 'They failed without the code, as they should.' : t.before === 'passed' ? 'They passed without the code, so they prove nothing.' : '';
  const after = t.after === 'passed' ? 'They pass now.' : t.after === 'failed' ? 'Some fail now.' : t.after === 'not_run' || t.before === 'not_run' ? `They were not run${t.why ? `: ${t.why}` : ''}.` : 'They run again at the end.';
  return [before, after].filter(Boolean).join(' ');
}

interface Picture { id: string; name: string; url: string; exists: boolean }

/** The pictures taken while the app was tried, with links that work now. */
function useShots(run: RunState): Map<string, Picture> {
  const [shots, setShots] = useState<Map<string, Picture>>(new Map());
  const wanted = run.app?.shots.map((s) => s.id).join() || '';
  useEffect(() => {
    let live = true;
    if (wanted) api.get<Picture[]>(`/runs/${run.id}/shots`).then((l) => live && setShots(new Map(l.filter((s) => s.exists).map((s) => [s.id, s]))), () => {});
    return () => { live = false; };
  }, [run.id, wanted]);
  return shots;
}

function Shots({ ids, shots, onOpen }: { ids: string[]; shots: Map<string, Picture>; onOpen: (p: Picture) => void }) {
  const list = ids.flatMap((i) => shots.get(i) || []);
  if (!list.length) return null;
  return (
    <div className="mt-2 flex flex-wrap gap-2">
      {list.map((p) => {
        const label = p.name.replace(/\.png$/, '').replace(/-/g, ' ');
        return (
          <button key={p.id} type="button" onClick={() => onOpen(p)} aria-label={`Open the screenshot: ${label}`} className="group w-28 text-left">
            <img src={p.url} alt="" loading="lazy" className="h-[70px] w-28 rounded-md border border-white/[0.1] bg-white object-cover object-top group-hover:border-acc-300" />
            <span className="mt-1 block truncate text-[11px] text-ink-400">{label}</span>
          </button>
        );
      })}
    </div>
  );
}

const APP_LINE = {
  opened: 'The app was opened in a real browser, at desktop and phone size.',
  not_opened: 'The app was not opened in a browser.',
  failed: 'The app was started and did not work.',
  no_page: 'The app was started and answers. It has no page to look at.',
};

/** What happened when the app was opened. */
function AppPanel({ app, shots, onOpen }: { app: NonNullable<RunState['app']>; shots: Map<string, Picture>; onOpen: (p: Picture) => void }) {
  return (
    <div className="mt-3 rounded-lg border border-white/[0.07] px-3 py-2 text-[12.5px] text-ink-300">
      <span className={app.status === 'failed' ? 'text-bad' : 'text-ink-100'}>{APP_LINE[app.status]}</span>
      {app.status === 'opened' && !app.errors.length && ' No errors on the page.'}
      {app.why && <pre className="mt-1.5 max-h-40 overflow-auto whitespace-pre-wrap break-words font-mono text-[11.5px] text-ink-300">{app.why}</pre>}
      {app.errors.length > 0 && (
        <details className="mt-1">
          <summary className="cursor-pointer text-warn">{app.errors.length === 1 ? '1 error on the page' : `${app.errors.length} errors on the page`}</summary>
          <ul className="mt-1 space-y-1 font-mono text-[11.5px] break-words">{app.errors.map((e) => <li key={e}>{e}</li>)}</ul>
        </details>
      )}
      <Shots ids={app.shots.map((s) => s.id)} shots={shots} onOpen={onOpen} />
    </div>
  );
}

/** The Delivery tab: what was asked next to what was delivered, item by item, with the evidence. */
export function DeliveryTab({ run, graph, onOpenFiles }: { run: RunState; graph: Graph; onOpenFiles: () => void }) {
  const items = run.contract || [];
  const [only, setOnly] = useState<Group | null>(null);
  const [asked, setAsked] = useState(false);
  const shots = useShots(run);
  const [open, setOpen] = useState<Picture | null>(null);
  const count = (g: Group) => items.filter((i) => groupOf(i) === g).length;
  const filter = only && count(only) ? only : null;
  // What needs attention comes first; the order asked for is kept within each group.
  const rows = GROUPS.flatMap((g) => (filter && filter !== g.key ? [] : items.filter((i) => groupOf(i) === g.key)));
  return (
    <div className="p-5 max-w-[1080px]">
      <h2 className="text-[15px] font-semibold text-ink-50">Asked and delivered</h2>
      <p className="mt-1 text-[12px] text-ink-400">An independent check looks at the real files, sources and numbers, not at what the agents say.</p>
      {run.input?.trim() && (
        <div className="mt-3 text-[12.5px] text-ink-300">
          <button type="button" onClick={() => setAsked(!asked)} aria-expanded={asked} className="text-acc-300 hover:underline">{asked ? 'Hide the request' : 'Show the request'}</button>
          {asked && <div className="mt-1.5 max-h-60 overflow-auto rounded-lg bg-ink-800/60 px-3 py-2 whitespace-pre-wrap break-words">{run.input}</div>}
        </div>
      )}
      {run.tests && <div className="mt-3 rounded-lg border border-white/[0.07] px-3 py-2 text-[12.5px] text-ink-300"><span className="text-ink-100">Tests written before the code. </span>{testsLine(run.tests)}</div>}
      {run.app && <AppPanel app={run.app} shots={shots} onOpen={setOpen} />}
      <div className="mt-4 flex flex-wrap gap-1.5" role="group" aria-label="Filter by result">
        {GROUPS.filter((g) => count(g.key)).map((g) => (
          <button key={g.key} type="button" aria-pressed={filter === g.key} onClick={() => setOnly(filter === g.key ? null : g.key)} className={clsx('h-8 px-3 rounded-lg border text-[12.5px]', filter === g.key ? 'border-white/20 bg-white/[0.08]' : 'border-white/[0.07] hover:bg-white/[0.04]')}>
            <span className={clsx('font-semibold tabular-nums mr-1.5', g.cls)}>{count(g.key)}</span><span className="text-ink-200">{g.label}</span>
          </button>
        ))}
      </div>
      <div className="mt-3 rounded-xl border border-white/[0.07] overflow-hidden">
        <div className="hidden md:grid grid-cols-2 bg-white/[0.02] border-b border-white/[0.06] text-[11.5px] text-ink-400">
          <div className="px-4 py-2">Asked</div>
          <div className="px-4 py-2 border-l border-white/[0.06]">Delivered</div>
        </div>
        <ul className="divide-y divide-white/[0.06]">
          {rows.map((i) => {
            const g = GROUPS.find((x) => x.key === groupOf(i))!;
            return (
              <li key={i.id} className="grid md:grid-cols-2">
                <div className="min-w-0 px-4 py-3">
                  <div className="text-[13.5px] text-ink-50 break-words">{i.requirement && <span className="mr-2 font-mono text-[11px] text-ink-400">{i.requirement}</span>}{i.title}</div>
                  <div className="text-[11.5px] text-ink-400 mt-0.5">{KIND_LABEL[i.kind]}{i.optional ? ' · optional' : ''}</div>
                  {i.criteria.length > 0 && <ul className="mt-1.5 list-disc pl-4 text-[12px] text-ink-300 space-y-0.5">{i.criteria.map((c, k) => <li key={k}>{c}</li>)}</ul>}
                </div>
                <div className="min-w-0 px-4 py-3 md:border-l border-white/[0.06]">
                  <div className={clsx('flex items-center gap-1.5 text-[13px] font-medium', g.cls)}><StatusMark status={i.status} />{i.status === 'checking' ? 'Checking…' : i.status === 'pending' ? 'Checked at the end' : g.label}</div>
                  {i.status === 'met' && i.proof && <div className="mt-1 text-[12px] text-ink-300">{PROOF_TEXT[i.proof]}</div>}
                  {i.missing && <div className="mt-1 text-[12.5px] text-bad break-words">{i.missing}</div>}
                  {i.evidence && i.evidence !== i.missing && <div className="mt-1 text-[12.5px] text-ink-300 break-words">{i.evidence}</div>}
                  {i.shots && <Shots ids={i.shots} shots={shots} onOpen={setOpen} />}
                  <div className="mt-1.5 flex flex-wrap gap-x-3 gap-y-0.5 text-[11.5px] text-ink-400">
                    {(i.files?.length ? i.files : i.path ? [i.path] : []).map((f) => (
                      <button key={f} onClick={onOpenFiles} className="font-mono hover:text-ink-100 break-all text-left">{f}</button>
                    ))}
                    {i.step && <span>made by {graph.nodes.find((n) => n.id === i.step)?.data.label || 'a removed step'}</span>}
                  </div>
                </div>
              </li>
            );
          })}
        </ul>
      </div>
      {open && (
        <Modal open onClose={() => setOpen(null)} title={open.name.replace(/\.png$/, '').replace(/-/g, ' ')} width={960}>
          <img src={open.url} alt={`Screenshot of the app: ${open.name}`} className="mx-auto max-w-full rounded-lg border border-white/[0.08]" />
        </Modal>
      )}
    </div>
  );
}

/** The contract on a plan in the chat: what will be delivered, before the work is done. */
export function ContractPreview({ workflowId, initial, graph, items }: { workflowId?: string; initial: Deliverable[]; graph: Graph; items?: ContractItem[] }) {
  const [saved, setSaved] = useState<Deliverable[] | null>(null);
  const [editing, setEditing] = useState(false);
  const list = saved || initial;
  if (!list.length && !workflowId) return null;
  if (!list.length) return null;
  const status = new Map((items || []).map((i) => [i.id, i.status]));
  return (
    <div className="mt-3 border-t border-white/[0.06] pt-2.5">
      <div className="flex items-center text-[11px] text-ink-400">
        You will get
        {workflowId && (
          <button onClick={() => setEditing(true)} className="ml-auto inline-flex items-center gap-1 rounded px-1.5 py-0.5 hover:text-ink-100 hover:bg-white/[0.05]">
            <Pencil className="size-3" /> Edit
          </button>
        )}
      </div>
      <ul className="mt-1 space-y-1">
        {list.map((d) => (
          <li key={d.id} title={d.criteria.join('\n') || KIND_HINT[d.kind]} className="flex items-start gap-2 text-[12.5px] text-ink-100">
            <span className="mt-[3px] shrink-0"><StatusMark status={status.get(d.id) || 'pending'} /></span>
            <span className="min-w-0">{d.requirement && <span className="mr-1.5 font-mono text-[11px] text-ink-400">{d.requirement}</span>}{d.title}{d.optional && <span className="text-ink-500"> (optional)</span>}</span>
          </li>
        ))}
      </ul>
      {editing && workflowId && <ContractDialog workflowId={workflowId} items={list} graph={graph} onClose={() => setEditing(false)} onSaved={setSaved} />}
    </div>
  );
}

function ContractDialog({ workflowId, items, graph, onClose, onSaved }: { workflowId: string; items: Deliverable[]; graph: Graph; onClose: () => void; onSaved: (d: Deliverable[]) => void }) {
  const [draft, setDraft] = useState(items);
  const [busy, setBusy] = useState(false);
  const save = async () => {
    setBusy(true);
    try {
      const r = await api.put<{ items: Deliverable[] }>(`/workflows/${workflowId}/contract`, { items: draft.filter((d) => d.title.trim()) });
      onSaved(r.items);
      toast('Delivery contract saved', 'ok');
      onClose();
    } catch (e: any) {
      toast(e.message, 'error');
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal open onClose={onClose} title="What this workflow must deliver" width={680} footer={<><Button variant="ghost" onClick={onClose}>Cancel</Button><Button variant="primary" loading={busy} onClick={save}>Save</Button></>}>
      <ContractEditor items={draft} onChange={setDraft} graph={graph} />
    </Modal>
  );
}

export function ContractEditor({ items, onChange, graph }: { items: Deliverable[]; onChange: (d: Deliverable[]) => void; graph: Graph }) {
  const set = (id: string, patch: Partial<Deliverable>) => onChange(items.map((d) => (d.id === id ? { ...d, ...patch } : d)));
  const makers = graph.nodes.filter((n) => n.type === 'agent' || n.type === 'tool');
  return (
    <div className="space-y-3">
      <p className="text-[12px] text-ink-400">Each item is checked at the end of the run. If one is missing, its step gets another try; if it still is, the run is not marked as completed.</p>
      {items.map((d) => (
        <div key={d.id} className="rounded-xl border border-white/[0.07] bg-ink-800/40 p-3 space-y-2">
          <div className="flex gap-2">
            <input className="field flex-1 min-w-0" value={d.title} placeholder="What you will receive" aria-label="Deliverable" onChange={(e) => set(d.id, { title: e.target.value })} />
            <button title="Remove this item" onClick={() => onChange(items.filter((x) => x.id !== d.id))} className="size-9 grid place-items-center rounded-lg text-ink-400 hover:text-bad hover:bg-white/[0.05] shrink-0"><Trash2 className="size-3.5" /></button>
          </div>
          <div className="grid grid-cols-2 gap-2">
            <label className="block text-[11px] text-ink-400">
              How it is checked
              <select className="field mt-1" value={d.kind} title={KIND_HINT[d.kind]} onChange={(e) => set(d.id, { kind: e.target.value as DeliverableKind })}>
                {DELIVERABLE_KINDS.map((k) => <option key={k} value={k}>{KIND_LABEL[k]}</option>)}
              </select>
            </label>
            <label className="block text-[11px] text-ink-400">
              Made by
              <select className="field mt-1" value={d.step || ''} onChange={(e) => set(d.id, { step: e.target.value || undefined })}>
                <option value="">Any step</option>
                {makers.map((n) => <option key={n.id} value={n.id}>{n.data.agentName || n.data.label}</option>)}
              </select>
            </label>
          </div>
          <div className="text-[11.5px] text-ink-400">{KIND_HINT[d.kind]}.</div>
          <label className="block text-[11px] text-ink-400">
            File or pattern (when it is a file)
            <input className="field mt-1 font-mono !text-[12px]" value={d.path || ''} placeholder="reports/*.pdf" spellCheck={false} onChange={(e) => set(d.id, { path: e.target.value || undefined })} />
          </label>
          <label className="block text-[11px] text-ink-400">
            What makes it right, one check per line
            <textarea className="field mt-1 !text-[12.5px]" rows={2} value={d.criteria.join('\n')} placeholder="Covers the prices of the five competitors" onChange={(e) => set(d.id, { criteria: e.target.value.split('\n') })} />
          </label>
          <label className="flex items-center gap-2 text-[12px] text-ink-300 cursor-pointer">
            <input type="checkbox" checked={!!d.optional} onChange={(e) => set(d.id, { optional: e.target.checked || undefined })} /> Optional: a run without it still completes
          </label>
        </div>
      ))}
      <Button size="sm" variant="secondary" icon={<Plus className="size-3.5" />} onClick={() => onChange([...items, { id: `d_${Math.random().toString(36).slice(2, 10)}`, title: '', kind: 'other', criteria: [] }])}>Add an item</Button>
    </div>
  );
}
