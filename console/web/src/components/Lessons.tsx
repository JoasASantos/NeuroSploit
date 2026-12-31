import clsx from 'clsx';
import { Check, ChevronLeft, ChevronRight, Globe, Lightbulb, Pencil, Plus, Search, Trash2, X } from 'lucide-react';
import { useCallback, useEffect, useMemo, useState } from 'react';
import { api } from '@/lib/api';
import { timeAgo } from '@/lib/format';
import { Button, Modal, Segmented, Select, toast } from './ui';

export interface Lesson { id: string; scope: 'user' | 'project' | 'workflow'; scopeId?: string | null; scopeName?: string; text: string; why: string; runId: string | null; status: 'active' | 'proposed'; createdAt: number; /** On, but over what an agent reads. */ leftOut?: boolean }

const where = (l: Lesson) => (l.scope === 'user' ? 'Everywhere' : l.scope === 'project' ? `Project ${l.scopeName || ''}` : `Workflow ${l.scopeName || ''}`);

export function useLessons() {
  const [list, setList] = useState<Lesson[] | null>(null);
  const load = useCallback(() => api.get<Lesson[]>('/lessons').then(setList).catch(() => setList([])), []);
  useEffect(() => void load(), [load]);
  const act = async (fn: () => Promise<unknown>, done?: string): Promise<boolean> => {
    let ok = true;
    try {
      await fn();
      if (done) toast(done, 'ok');
    } catch (e: any) {
      ok = false;
      toast(e.message, 'error');
    }
    await load();
    return ok;
  };
  return {
    list,
    accept: (id: string) => act(() => api.patch(`/lessons/${id}`, { status: 'active' }), 'Rule added'),
    remove: (id: string, msg = 'Rule removed') => act(() => api.del(`/lessons/${id}`), msg),
    edit: (id: string, text: string) => act(() => api.patch(`/lessons/${id}`, { text }), 'Rule saved'),
    add: (text: string) => act(() => api.post('/lessons', { text }), 'Rule added'),
    everywhere: (id: string) => act(() => api.patch(`/lessons/${id}`, { scope: 'user' }), 'Applies everywhere now'),
    bulk: (ids: string[], action: 'keep' | 'everywhere' | 'remove') => act(() => api.post('/lessons/bulk', { ids, action }), `${ids.length} rule${ids.length === 1 ? '' : 's'} ${action === 'keep' ? 'kept' : action === 'remove' ? 'removed' : 'apply everywhere now'}`),
  };
}

/** In the chat: the rule a message taught ("learned"), or the ones a troubled run suggests. */
export function LessonNotice({ ids, learned }: { ids: string[]; learned?: boolean }) {
  const { list, accept, remove } = useLessons();
  if (!list) return null;
  const mine = ids.map((id) => list.find((l) => l.id === id)).filter((l): l is Lesson => !!l);
  if (!mine.length) return learned ? null : <div className="text-[12px] text-ink-500">Suggestion dismissed.</div>;
  return (
    <ul className="space-y-1.5">
      {mine.map((l) => (
        <li key={l.id} className="flex items-start gap-2 rounded-xl border border-white/[0.07] bg-ink-800/60 px-3 py-2.5 text-[12.5px]">
          <Lightbulb className="size-3.5 mt-0.5 shrink-0 text-warn" />
          <div className="min-w-0 flex-1">
            <div className="text-ink-50">{learned ? 'From now on: ' : ''}{l.text}</div>
            <div className="text-[11px] text-ink-400 mt-0.5">{where(l)}{!learned && l.why ? ` · ${l.why}` : ''}</div>
          </div>
          {l.status === 'proposed' ? (
            <div className="flex gap-1 shrink-0">
              <Button size="sm" variant="secondary" onClick={() => accept(l.id)}>Keep as a rule</Button>
              <Button size="sm" variant="ghost" onClick={() => remove(l.id, 'Dismissed')}>Dismiss</Button>
            </div>
          ) : learned ? (
            <Button size="sm" variant="ghost" onClick={() => remove(l.id, 'Undone')}>Undo</Button>
          ) : (
            <span className="text-[11px] text-ok inline-flex items-center gap-1 shrink-0"><Check className="size-3" /> Kept</span>
          )}
        </li>
      ))}
    </ul>
  );
}

const PAGE = 20;
const placeOf = (l: Lesson) => (l.scope === 'user' ? 'user' : `${l.scope}:${l.scopeId || ''}`);
const plain = (s: string) => s.normalize('NFD').replace(/\p{M}/gu, '').toLowerCase();

/** All rules: made for a handful as well as for a thousand (tabs, search, place filter, pages, bulk actions). */
export function LessonManager() {
  const { list, accept, remove, edit, add, everywhere, bulk } = useLessons();
  const [tab, setTab] = useState<'proposed' | 'active' | null>(null);
  const [q, setQ] = useState('');
  const [place, setPlace] = useState('');
  const [page, setPage] = useState(0);
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const [open, setOpen] = useState<string | null>(null);
  const [form, setForm] = useState<{ id?: string; text: string } | null>(null);
  const [removing, setRemoving] = useState(false);
  const [busy, setBusy] = useState(false);

  const waiting = list?.filter((l) => l.status === 'proposed').length || 0;
  const view = tab ?? (waiting ? 'proposed' : 'active');
  const inTab = useMemo(() => (list || []).filter((l) => l.status === view), [list, view]);
  const places = useMemo(() => {
    const m = new Map<string, { label: string; n: number }>();
    for (const l of inTab) m.set(placeOf(l), { label: where(l), n: (m.get(placeOf(l))?.n || 0) + 1 });
    return [...m].sort((a, b) => (a[0] === 'user' ? -1 : b[0] === 'user' ? 1 : a[1].label.localeCompare(b[1].label)));
  }, [inTab]);
  const at = places.some(([k]) => k === place) ? place : '';
  const found = useMemo(() => {
    const words = plain(q).split(/\s+/).filter(Boolean);
    return inTab.filter((l) => (!at || placeOf(l) === at) && (!words.length || words.every((w) => plain(`${l.text} ${l.why} ${where(l)}`).includes(w))));
  }, [inTab, q, at]);
  const pages = Math.max(1, Math.ceil(found.length / PAGE));
  const cur = Math.min(page, pages - 1);
  const rows = found.slice(cur * PAGE, (cur + 1) * PAGE);
  // Only what the filters show can be acted on.
  const chosen = found.filter((l) => picked.has(l.id));
  const unread = inTab.filter((l) => l.leftOut).length;

  if (!list) return <div className="text-[12.5px] text-ink-400">Loading…</div>;
  const go = (fn: () => void) => (fn(), setPage(0), setPicked(new Set()), setOpen(null));
  const toggle = (id: string) => setPicked((p) => { const n = new Set(p); n.has(id) ? n.delete(id) : n.add(id); return n; });
  const allHere = rows.length > 0 && rows.every((l) => picked.has(l.id));
  const run = async (action: 'keep' | 'everywhere' | 'remove') => {
    setBusy(true);
    await bulk(chosen.map((l) => l.id), action);
    setBusy(false);
    setRemoving(false);
    setPicked(new Set());
  };
  const save = async () => {
    const text = form!.text.trim();
    if (text.length < 3 || busy) return;
    setBusy(true);
    const ok = await (form!.id ? edit(form!.id, text) : add(text));
    setBusy(false);
    if (!ok) return;
    if (!form!.id) go(() => (setTab('active'), setQ(''), setPlace('')));
    setForm(null);
  };

  return (
    <div className="space-y-3">
      <div className="flex items-center gap-2">
        <Segmented value={view} onChange={(v) => go(() => setTab(v))} options={[{ value: 'proposed', label: <>Suggested <Count n={waiting} hot /></> }, { value: 'active', label: <>Rules <Count n={list.length - waiting} /></> }]} />
        <span className="flex-1" />
        <Button size="sm" variant="secondary" icon={<Plus className="size-3.5" />} onClick={() => setForm({ text: '' })}>Add rule</Button>
      </div>

      {inTab.length > 5 && (
        <div className="flex gap-2">
          <div className="relative flex-1 min-w-0">
            <Search className="size-3.5 text-ink-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input className="field !pl-9" value={q} onChange={(e) => go(() => setQ(e.target.value))} placeholder="Search rules" aria-label="Search rules" />
          </div>
          {places.length > 1 && <Select className="w-52 shrink-0" value={at} onChange={(v) => go(() => setPlace(v))} options={[{ value: '', label: 'All places' }, ...places.map(([k, p]) => ({ value: k, label: `${p.label} (${p.n})` }))]} />}
        </div>
      )}

      {view === 'active' && unread > 0 && (
        <div className="rounded-lg border border-warn/20 bg-warn/[0.06] px-3 py-2 text-[12px] text-ink-200">
          {unread} rule{unread === 1 ? ' is' : 's are'} not being read. An agent reads up to 60 rules or about 6,000 characters: the workflow's first, then the project's, then the newest. Remove or shorten some to make room.
        </div>
      )}

      {!found.length ? (
        <div className="rounded-xl border border-white/[0.06] px-4 py-8 text-center text-[12.5px] text-ink-400">
          {q || at ? 'No rule matches.' : view === 'proposed' ? 'No suggestions waiting.' : 'No rules yet. Correct an agent in the chat ("from now on…") and the rule appears here.'}
        </div>
      ) : (
        <div className="rounded-xl border border-white/[0.07] overflow-hidden">
          <div className="min-h-10 px-3 py-1.5 flex items-center gap-2 bg-white/[0.02] border-b border-white/[0.06] text-[12px] text-ink-400">
            <input type="checkbox" className="size-3.5 accent-lav-400 cursor-pointer" checked={allHere} aria-label="Select this page" onChange={() => setPicked((p) => { const n = new Set(p); rows.forEach((l) => (allHere ? n.delete(l.id) : n.add(l.id))); return n; })} />
            {chosen.length ? (
              <>
                <span className="text-ink-100">{chosen.length} selected</span>
                {allHere && chosen.length < found.length && <button className="text-lav-300 hover:underline" onClick={() => setPicked(new Set(found.map((l) => l.id)))}>Select all {found.length}</button>}
                <span className="flex-1" />
                {view === 'proposed' && <Button size="sm" variant="ghost" disabled={busy} onClick={() => run('keep')}>Keep</Button>}
                {chosen.some((l) => l.scope !== 'user') && <Button size="sm" variant="ghost" disabled={busy} onClick={() => run('everywhere')}>Apply everywhere</Button>}
                <Button size="sm" variant="ghost" disabled={busy} onClick={() => setRemoving(true)}>{view === 'proposed' ? 'Dismiss' : 'Remove'}</Button>
              </>
            ) : <span>{found.length} rule{found.length === 1 ? '' : 's'}</span>}
          </div>
          <ul className="divide-y divide-white/[0.05]">
            {rows.map((l) => {
              const full = open === l.id;
              return (
                <li key={l.id} className={clsx('group flex items-start gap-3 px-3 py-2.5', picked.has(l.id) ? 'bg-lav-400/[0.06]' : 'hover:bg-white/[0.02]')}>
                  <input type="checkbox" className="size-3.5 mt-[3px] accent-lav-400 cursor-pointer shrink-0" checked={picked.has(l.id)} aria-label={`Select: ${l.text}`} onChange={() => toggle(l.id)} />
                  <button type="button" aria-expanded={full} onClick={() => setOpen(full ? null : l.id)} className="min-w-0 flex-1 text-left">
                    <div className={clsx('text-[13px] text-ink-50 leading-snug break-words', !full && 'line-clamp-2')}>{l.text}</div>
                    <div className={clsx('text-[11.5px] text-ink-400 mt-1', !full && 'truncate')}>
                      {l.leftOut && <span className="text-warn">Not being read · </span>}{where(l)}{full && ` · ${timeAgo(l.createdAt)}`}
                    </div>
                    {full && l.why && <div className="text-[12px] text-ink-300 mt-1.5 break-words">{l.why}</div>}
                  </button>
                  <div className="flex shrink-0 -my-1">
                    {l.status === 'proposed' && <IconBtn title="Keep as a rule" onClick={() => accept(l.id)}><Check className="size-3.5" /></IconBtn>}
                    {l.scope !== 'user' && <IconBtn title="Apply everywhere" onClick={() => everywhere(l.id)}><Globe className="size-3.5" /></IconBtn>}
                    <IconBtn title="Edit" onClick={() => setForm({ id: l.id, text: l.text })}><Pencil className="size-3.5" /></IconBtn>
                    <IconBtn title={l.status === 'proposed' ? 'Dismiss' : 'Remove'} onClick={() => remove(l.id)}>{l.status === 'proposed' ? <X className="size-3.5" /> : <Trash2 className="size-3.5" />}</IconBtn>
                  </div>
                </li>
              );
            })}
          </ul>
          {pages > 1 && (
            <div className="h-10 px-3 flex items-center gap-1 border-t border-white/[0.06] bg-white/[0.02] text-[12px] text-ink-400">
              <span className="flex-1">{cur * PAGE + 1}–{cur * PAGE + rows.length} of {found.length}</span>
              <IconBtn title="Previous page" disabled={!cur} onClick={() => setPage(cur - 1)}><ChevronLeft className="size-3.5" /></IconBtn>
              <span className="px-1 tabular-nums">{cur + 1} / {pages}</span>
              <IconBtn title="Next page" disabled={cur >= pages - 1} onClick={() => setPage(cur + 1)}><ChevronRight className="size-3.5" /></IconBtn>
            </div>
          )}
        </div>
      )}

      <Modal open={!!form} onClose={() => setForm(null)} title={form?.id ? 'Edit rule' : 'Add rule'} width={520} footer={<><Button variant="ghost" onClick={() => setForm(null)}>Cancel</Button><Button variant="accent" disabled={busy || (form?.text.trim().length || 0) < 3} onClick={save}>Save</Button></>}>
        <textarea autoFocus rows={4} maxLength={500} className="field" value={form?.text || ''} onChange={(e) => setForm((f) => f && { ...f, text: e.target.value })} onKeyDown={(e) => (e.metaKey || e.ctrlKey) && e.key === 'Enter' && save()} placeholder="Always cite the source of every number" aria-label="Rule" />
        <div className="text-[11.5px] text-ink-400 mt-2 flex justify-between"><span>{form?.id ? 'Short and specific works best.' : 'Applies everywhere. For one project or workflow, say it in its chat.'}</span><span className="tabular-nums">{form?.text.length || 0} / 500</span></div>
      </Modal>
      <Modal open={removing} onClose={() => setRemoving(false)} title={`${view === 'proposed' ? 'Dismiss' : 'Remove'} ${chosen.length} rule${chosen.length === 1 ? '' : 's'}?`} width={420} footer={<><Button variant="ghost" onClick={() => setRemoving(false)}>Cancel</Button><Button variant="danger" disabled={busy} onClick={() => run('remove')}>{view === 'proposed' ? 'Dismiss' : 'Remove'}</Button></>}>
        <div className="text-[13px] text-ink-200">This cannot be undone.</div>
      </Modal>
    </div>
  );
}

const Count = ({ n, hot }: { n: number; hot?: boolean }) => <span className={clsx('tabular-nums text-[11px]', hot && n ? 'text-warn' : 'text-ink-400')}>{n.toLocaleString('en')}</span>;

const IconBtn = ({ title, onClick, disabled, children }: { title: string; onClick: () => void; disabled?: boolean; children: React.ReactNode }) => (
  <button type="button" title={title} aria-label={title} disabled={disabled} onClick={onClick} className="size-7 grid place-items-center rounded-md text-ink-400 hover:text-ink-50 hover:bg-white/[0.06] shrink-0 disabled:opacity-30 disabled:pointer-events-none">{children}</button>
);
