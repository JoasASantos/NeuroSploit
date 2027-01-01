import clsx from 'clsx';
import { AlertTriangle, Check, ExternalLink, GitPullRequest, Loader2, RefreshCw, X } from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import { api } from '@/lib/api';
import { timeAgo } from '@/lib/format';
import { Button, Markdown, Modal, toast } from '@/components/ui';

interface Pull { number: number; title: string; url: string; author: string; draft: boolean; state: string; head: string; base: string; sha: string; updatedAt: number }
interface Finding { path: string; line: number | null; severity: 'high' | 'medium' | 'low'; problem: string; fix: string }
interface Review { id: string; sha: string; status: 'running' | 'done' | 'failed'; postedUrl: string | null; createdAt: number; summary: string; findings: Finding[]; unread: string[]; model?: string; error?: string }
interface PullDetail extends Pull {
  body: string; mergeable: boolean | null; blocked: boolean; review: Review | null;
  files: { path: string; status: string; add: number; del: number; patch: string | null }[];
  checks: { name: string; result: 'running' | 'passed' | 'failed'; url: string }[] | null;
}
interface Preview { files: { path: string; status: string; add: number; del: number }[]; conflicts: string[]; secrets: string[]; tree: string; title: string; body: string; branch: string; base: string }

/** Pull requests of the project's GitHub repository: propose the project's changes, review and merge. */
export function PullRequests({ projectId, remoteUrl, branch, hasToken }: { projectId: string; remoteUrl: string; branch: string; hasToken: boolean }) {
  const [list, setList] = useState<Pull[] | null>(null);
  const [error, setError] = useState('');
  const [creating, setCreating] = useState(false);
  const [open, setOpen] = useState<number | null>(null);
  const isGithub = /github/i.test(remoteUrl);
  const load = useCallback(() => {
    if (!isGithub) return;
    setError('');
    api.get<Pull[]>(`/projects/${projectId}/pulls`).then(setList).catch((e) => setError(e.message));
  }, [projectId, isGithub]);
  useEffect(load, [load]);
  return (
    <div className="mb-8">
      <div className="flex items-center gap-2 mb-3">
        <GitPullRequest className="size-4 text-acc-300" />
        <h2 className="text-[14px] font-semibold text-ink-50">Pull requests</h2>
        <div className="flex-1" />
        {isGithub && <button type="button" aria-label="Refresh pull requests" onClick={load} className="size-8 grid place-items-center rounded-lg text-ink-400 hover:bg-white/[0.05]"><RefreshCw className="size-3.5" /></button>}
        <Button variant="primary" disabled={!isGithub || !hasToken} onClick={() => setCreating(true)}>New pull request</Button>
      </div>
      {!isGithub ? <Note>Set this project's GitHub repository under <b>Push to a remote</b> to propose its changes as a pull request.</Note>
        : error ? <Note bad>{error}</Note>
        : !list ? <Note>Loading…</Note>
        : !list.length ? <Note>{hasToken ? 'No open pull requests.' : 'No open pull requests. To open one, save an access token under Push to a remote.'}</Note>
        : (
          <ul className="rounded-xl border border-white/[0.06] divide-y divide-white/[0.05] bg-ink-850">
            {list.map((p) => (
              <li key={p.number}>
                <button type="button" onClick={() => setOpen(p.number)} className="w-full text-left flex items-center gap-3 px-3.5 py-2.5 hover:bg-white/[0.03]">
                  <span className="font-mono text-[11px] text-acc-300 shrink-0">#{p.number}</span>
                  <span className="text-[12.5px] text-ink-100 truncate flex-1">{p.title}{p.draft && <span className="ml-2 text-ink-400">Draft</span>}</span>
                  <span className="text-[11px] text-ink-400 truncate max-w-[220px]">{p.head} → {p.base}</span>
                  <span className="text-[10.5px] text-ink-500 shrink-0 w-16 text-right">{timeAgo(p.updatedAt)}</span>
                </button>
              </li>
            ))}
          </ul>
        )}
      {creating && <CreatePull projectId={projectId} branch={branch} pulls={list || []} onClose={() => setCreating(false)} onDone={(n) => { setCreating(false); load(); setOpen(n); }} />}
      {open !== null && <PullDialog projectId={projectId} number={open} canWrite={hasToken} onClose={() => setOpen(null)} onChanged={load} />}
    </div>
  );
}

const Note = ({ children, bad }: { children: React.ReactNode; bad?: boolean }) => (
  <div className={clsx('rounded-xl border px-4 py-3 text-[12.5px] break-words', bad ? 'border-bad/30 text-bad' : 'border-white/[0.06] text-ink-300')}>{children}</div>
);
const Counts = ({ add, del }: { add: number; del: number }) => <span className="font-mono text-[11px] shrink-0"><span className="text-ok">+{add}</span> <span className="text-bad">-{del}</span></span>;

function CreatePull({ projectId, branch, pulls, onClose, onDone }: { projectId: string; branch: string; pulls: Pull[]; onClose: () => void; onDone: (n: number) => void }) {
  const [base, setBase] = useState(branch);
  const [into, setInto] = useState<number | null>(null);
  const [keepMine, setKeepMine] = useState(false);
  const [pv, setPv] = useState<Preview | null>(null);
  const [error, setError] = useState('');
  const [text, setText] = useState<{ title: string; body: string; branch: string } | null>(null);
  const [draft, setDraft] = useState(false);
  const [sending, setSending] = useState(false);
  const [round, setRound] = useState(0);
  useEffect(() => {
    let gone = false;
    setPv(null);
    setError('');
    const t = setTimeout(() => {
      api.post<Preview>(`/projects/${projectId}/pulls/preview`, { base, keepMine, ...(into ? { number: into } : {}) })
        .then((x) => { if (!gone) { setPv(x); setText((old) => old || { title: x.title, body: x.body, branch: x.branch }); } })
        .catch((e) => !gone && setError(e.message));
    }, 500);
    return () => { gone = true; clearTimeout(t); };
  }, [projectId, base, keepMine, into, round]);
  const send = async () => {
    if (!pv || !text) return;
    setSending(true);
    try {
      const p = await api.post<Pull>(`/projects/${projectId}/pulls`, { ...text, base, keepMine, draft, tree: pv.tree, ...(into ? { number: into } : {}) });
      toast(into ? `Added to #${p.number}` : `Opened #${p.number}`, 'ok');
      onDone(p.number);
    } catch (e: any) {
      toast(e.message, 'error');
      setRound((n) => n + 1);
    } finally {
      setSending(false);
    }
  };
  const ready = !!pv && !!text?.title.trim() && !!text.branch.trim() && pv.files.length > 0 && !pv.conflicts.length;
  return (
    <Modal open onClose={onClose} title="New pull request" width={720} footer={<><Button variant="ghost" onClick={onClose}>Cancel</Button><Button variant="primary" loading={sending} disabled={!ready} onClick={send}>{into ? `Add to #${into}` : 'Open pull request'}</Button></>}>
      <div className="space-y-4 text-[13px]">
        {pulls.length > 0 && (
          <label className="block"><span className="label">Send to</span>
            <select className="field" value={into ?? ''} onChange={(e) => setInto(Number(e.target.value) || null)}>
              <option value="">A new pull request</option>
              {pulls.map((p) => <option key={p.number} value={p.number}>#{p.number} {p.title}</option>)}
            </select>
          </label>
        )}
        <label className="block"><span className="label">{into ? 'Commit message' : 'Title'}</span><input className="field" value={text?.title || ''} onChange={(e) => text && setText({ ...text, title: e.target.value })} /></label>
        {!into && <>
          <label className="block"><span className="label">Description</span><textarea className="field !h-32 py-2 resize-y" value={text?.body || ''} onChange={(e) => text && setText({ ...text, body: e.target.value })} /></label>
          <div className="grid grid-cols-2 gap-3">
            <label className="block"><span className="label">New branch</span><input className="field font-mono" value={text?.branch || ''} onChange={(e) => text && setText({ ...text, branch: e.target.value })} /></label>
            <label className="block"><span className="label">Into</span><input className="field font-mono" value={base} onChange={(e) => setBase(e.target.value)} /></label>
          </div>
          <label className="flex items-center gap-2 text-ink-200"><input type="checkbox" checked={draft} onChange={(e) => setDraft(e.target.checked)} /> Open as a draft</label>
        </>}
        <div>
          <div className="label">Changes</div>
          {error ? <Note bad>{error}</Note> : !pv ? <Note>Comparing the project with the repository…</Note> : (
            <>
              {pv.files.length ? (
                <ul className="max-h-52 overflow-auto rounded-lg border border-white/[0.07] divide-y divide-white/[0.05]">
                  {pv.files.map((f) => <li key={f.path} className="flex items-center gap-3 px-3 py-1.5"><span className="font-mono text-[12px] text-ink-100 truncate flex-1">{f.path}</span><span className="text-[11px] text-ink-400">{f.status}</span><Counts add={f.add} del={f.del} /></li>)}
                </ul>
              ) : !pv.conflicts.length && <Note>Nothing to propose: the repository already has these files.</Note>}
              {pv.conflicts.length > 0 && <div className="mt-2"><Note bad>The repository changed the same lines of these files: <span className="font-mono">{pv.conflicts.join(', ')}</span></Note></div>}
              {(pv.conflicts.length > 0 || keepMine) && <label className="mt-2 flex items-start gap-2 text-ink-200"><input type="checkbox" className="mt-0.5" checked={keepMine} onChange={(e) => setKeepMine(e.target.checked)} /> Use the project's version of those files. What changed in them in the repository is replaced.</label>}
              {pv.secrets.length > 0 && <p className="mt-2 text-[12px] text-warn">Left out because they look like secrets: <span className="font-mono">{pv.secrets.join(', ')}</span></p>}
            </>
          )}
        </div>
      </div>
    </Modal>
  );
}

const SEVERITY = { high: 'text-bad', medium: 'text-warn', low: 'text-ink-300' } as const;

function PullDialog({ projectId, number, canWrite, onClose, onChanged }: { projectId: string; number: number; canWrite: boolean; onClose: () => void; onChanged: () => void }) {
  const [p, setP] = useState<PullDetail | null>(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState('');
  const [skip, setSkip] = useState<Set<number>>(new Set());
  const [ask, setAsk] = useState<'merge' | 'close' | null>(null);
  const [method, setMethod] = useState<'merge' | 'squash' | 'rebase'>('merge');
  const at = `/projects/${projectId}/pulls/${number}`;
  const load = useCallback(() => api.get<PullDetail>(at).then((x) => { setP(x); setError(''); }).catch((e) => setError(e.message)), [at]);
  useEffect(() => { void load(); }, [load]);
  const waiting = p?.review?.status === 'running' || p?.checks?.some((c) => c.result === 'running');
  useEffect(() => {
    if (!waiting) return;
    const t = setInterval(() => void load(), 5000);
    return () => clearInterval(t);
  }, [waiting, load]);
  const act = async (name: string, work: () => Promise<unknown>, said?: string, end?: boolean) => {
    setBusy(name);
    try {
      await work();
      if (said) toast(said, 'ok');
      if (end) { onChanged(); onClose(); } else await load();
    } catch (e: any) {
      toast(e.message, 'error');
      setAsk(null);
      void load();
    } finally {
      setBusy('');
    }
  };
  const v = p?.review;
  const chosen = (v?.findings || []).map((_, i) => i).filter((i) => !skip.has(i));
  const failing = p?.checks?.filter((c) => c.result === 'failed').length || 0;
  return (
    <Modal open onClose={onClose} width={960} title={p ? <span className="flex items-center gap-2 min-w-0"><span className="text-ink-400 font-normal">#{number}</span><span className="truncate">{p.title}</span></span> : `#${number}`}>
      {error && !p ? <Note bad>{error}</Note> : !p ? <Note>Loading…</Note> : (
        <div className="space-y-5 text-[13px]">
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[12px] text-ink-300">
            <span>{p.author}</span><span className="font-mono">{p.head} → {p.base}</span>
            <a href={p.url} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-acc-300 hover:underline">Open on GitHub <ExternalLink className="size-3" /></a>
          </div>
          {p.body && <div className="max-h-60 overflow-auto rounded-lg bg-ink-800/50 px-4 py-3"><Markdown>{p.body}</Markdown></div>}
          <section>
            <h3 className="text-[13px] font-semibold text-ink-50 mb-1.5">Checks</h3>
            {!p.checks ? <p className="text-ink-400">The token cannot read them. See them on GitHub.</p> : !p.checks.length ? <p className="text-ink-400">This repository runs none on this commit.</p> : (
              <ul className="space-y-1">{p.checks.map((c, i) => (
                <li key={i} className="flex items-center gap-2 text-ink-200">{c.result === 'passed' ? <Check className="size-3.5 text-ok" aria-label="Passed" /> : c.result === 'failed' ? <X className="size-3.5 text-bad" aria-label="Failed" /> : <Loader2 className="size-3.5 animate-spin text-ink-400" aria-label="Running" />}{c.name}</li>
              ))}</ul>
            )}
          </section>
          <section>
            <div className="flex items-center gap-3 mb-1.5">
              <h3 className="text-[13px] font-semibold text-ink-50 flex-1">Review</h3>
              <Button loading={busy === 'review' || v?.status === 'running'} onClick={() => { setSkip(new Set()); void act('review', () => api.post(`${at}/review`)); }}>{v?.status === 'running' ? 'Reviewing' : v ? 'Review again' : 'Review with AI'}</Button>
            </div>
            {!v ? <p className="text-ink-400">Your default model reads the changes and lists what could go wrong. Nothing is posted until you say so.</p>
              : v.status === 'running' ? <p className="text-ink-300">Reading the changes. You can close this; the review will be here when you come back.</p>
              : v.status === 'failed' ? <Note bad>{v.error}</Note> : (
                <div className="space-y-3">
                  {v.sha !== p.sha && <p className="flex items-center gap-1.5 text-warn"><AlertTriangle className="size-3.5" /> The pull request changed after this review.</p>}
                  <p className="text-ink-200">{v.summary}</p>
                  {!v.findings.length ? <p className="text-ink-300">No problems found. That does not prove there are none.</p> : (
                    <ul className="rounded-lg border border-white/[0.07] divide-y divide-white/[0.05]">
                      {v.findings.map((f, i) => (
                        <li key={i} className="flex gap-3 px-3 py-2.5">
                          {!v.postedUrl && <input type="checkbox" className="mt-1 self-start" aria-label={`Post: ${f.problem.slice(0, 60)}`} checked={!skip.has(i)} onChange={() => setSkip((s) => { const n = new Set(s); n.has(i) ? n.delete(i) : n.add(i); return n; })} />}
                          <div className="min-w-0">
                            <div className="text-[12px]"><span className={clsx('font-medium capitalize', SEVERITY[f.severity])}>{f.severity}</span> <span className="font-mono text-ink-400 break-all">{f.path}{f.line ? `:${f.line}` : ''}</span></div>
                            <p className="mt-0.5 text-ink-100 break-words">{f.problem}</p>
                            {f.fix && <p className="mt-0.5 text-ink-300 break-words">{f.fix}</p>}
                          </div>
                        </li>
                      ))}
                    </ul>
                  )}
                  {v.unread.length > 0 && <p className="text-[12px] text-warn">Not reviewed (too large or binary): <span className="font-mono">{v.unread.join(', ')}</span></p>}
                  {v.postedUrl ? <p className="text-ok">Posted on GitHub.</p> : canWrite && <Button loading={busy === 'post'} onClick={() => act('post', () => api.post(`${at}/review/post`, { reviewId: v.id, findings: chosen }), 'Review posted on GitHub')}>{v.findings.length ? `Post ${chosen.length} comment${chosen.length === 1 ? '' : 's'} on GitHub` : 'Post the summary on GitHub'}</Button>}
                </div>
              )}
          </section>
          <section>
            <h3 className="text-[13px] font-semibold text-ink-50 mb-1.5">Files changed ({p.files.length})</h3>
            <div className="rounded-lg border border-white/[0.07] divide-y divide-white/[0.05]">{p.files.map((f) => (
              <details key={f.path}>
                <summary className="flex items-center gap-3 px-3 py-2 cursor-pointer hover:bg-white/[0.03]"><span className="font-mono text-[12px] text-ink-100 truncate flex-1">{f.path}</span><span className="text-[11px] text-ink-400">{f.status}</span><Counts add={f.add} del={f.del} /></summary>
                {f.patch ? <pre className="overflow-auto max-h-96 bg-ink-950/60 py-2 text-[11.5px] leading-[1.6] font-mono">{f.patch.split('\n').map((l, i) => <div key={i} className={clsx('px-3 whitespace-pre', l.startsWith('+') ? 'bg-ok/10 text-ok' : l.startsWith('-') ? 'bg-bad/10 text-bad' : l.startsWith('@@') ? 'text-acc-300' : 'text-ink-300')}>{l || ' '}</div>)}</pre> : <p className="px-3 pb-2 text-ink-400">Binary or too large to show here.</p>}
              </details>
            ))}</div>
          </section>
          {canWrite && p.state === 'open' && (
            <section className="border-t border-white/[0.07] pt-4">
              {ask === null ? (
                <div className="flex flex-wrap items-center gap-2">
                  <Button variant="ghost" onClick={() => setAsk('close')}>Close without merging</Button>
                  <span className="flex-1 text-right text-[12px] text-ink-400">{p.draft ? 'This is a draft.' : p.mergeable === false ? 'It has conflicts with the base branch.' : p.blocked ? 'The repository\'s rules do not allow merging yet.' : ''}</span>
                  <Button variant="primary" disabled={p.draft || p.mergeable === false} onClick={() => setAsk('merge')}>Merge…</Button>
                </div>
              ) : ask === 'close' ? (
                <div className="flex flex-wrap items-center gap-2"><span className="flex-1 text-ink-100">Close #{number}? Its branch stays, and it can be opened again on GitHub.</span><Button variant="ghost" onClick={() => setAsk(null)}>Cancel</Button><Button variant="danger" loading={busy === 'close'} onClick={() => act('close', () => api.post(`${at}/close`), `Closed #${number}`, true)}>Close it</Button></div>
              ) : (
                <div className="space-y-3">
                  <p className="text-ink-100">Merge #{number} into <span className="font-mono">{p.base}</span>? This changes the repository for everyone who uses it.</p>
                  {failing > 0 && <p className="text-bad">{failing} check{failing === 1 ? '' : 's'} failed.</p>}
                  {p.checks?.some((c) => c.result === 'running') && <p className="text-warn">Some checks are still running.</p>}
                  <div className="flex flex-wrap items-center gap-2">
                    <select className="field !w-auto" aria-label="How to merge" value={method} onChange={(e) => setMethod(e.target.value as typeof method)}><option value="merge">Merge commit</option><option value="squash">Squash into one commit</option><option value="rebase">Rebase</option></select>
                    <span className="flex-1" /><Button variant="ghost" onClick={() => setAsk(null)}>Cancel</Button>
                    <Button variant="primary" loading={busy === 'merge'} onClick={() => act('merge', () => api.post(`${at}/merge`, { sha: p.sha, method }), `Merged #${number}`, true)}>Merge into {p.base}</Button>
                  </div>
                </div>
              )}
            </section>
          )}
        </div>
      )}
    </Modal>
  );
}
