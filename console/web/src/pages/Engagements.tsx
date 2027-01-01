import clsx from 'clsx';
import { CheckCircle2, CircleSlash, Download, FileCheck2, FileText, Lock, Plus, ScrollText, ShieldAlert, Trash2, Upload, X } from 'lucide-react';
import { useEffect, useRef, useState } from 'react';
import { api, auth } from '@/lib/api';
import { timeAgo } from '@/lib/format';
import { PageHeader } from '@/components/Shell';
import { Button, Empty, Modal, Spinner, toast } from '@/components/ui';

interface Scope {
  inScope: string[];
  outOfScope: string[];
}
interface Authorization {
  id: string;
  ref: string;
  authorizedBy: string;
  evidence?: string;
  fromAt: number;
  untilAt: number;
  actor?: string;
  createdAt?: number;
  revokedAt?: number | null;
  revokedBy?: string | null;
}
interface Engagement {
  id: string;
  name: string;
  objective: string;
  grant: Scope;
  scope: Scope;
  state: 'draft' | 'active' | 'closed';
  createdAt: number;
  closedAt: number | null;
  /** The document held on this machine, if one was attached. Never its contents. */
  letter: { name: string; sha256: string; size: number; at: number } | null;
  authorization: Authorization | null;
  /** Why it may not run right now, in the server's own words. Null when it may. */
  blocked: string | null;
  authorizations?: Authorization[];
}
interface Link {
  seq: number;
  step: string;
  kind: string;
  tool: string;
  target: string;
  decision: string;
  outcome: string;
  detail: string;
  createdAt: number;
}

const lines = (s: string) => s.split(/[\n,]/).map((x) => x.trim()).filter(Boolean);
const day = (ms: number) => new Date(ms).toISOString().slice(0, 10);
/** The date input wants YYYY-MM-DD; a month from now is the common case, so it is the default. */
const inAMonth = () => day(Date.now() + 30 * 86400_000);

function StateChip({ e }: { e: Engagement }) {
  const [icon, text, cls] =
    e.state === 'closed'
      ? [CircleSlash, 'Closed', 'text-ink-400 bg-ink-700/60']
      : e.blocked
        ? [ShieldAlert, 'Not authorized', 'text-warn bg-warn/10']
        : [CheckCircle2, 'Authorized', 'text-ok bg-ok/10'];
  const I = icon as any;
  return (
    <span className={clsx('inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-[11.5px] font-medium', cls)}>
      <I className="size-3.5" /> {text}
    </span>
  );
}

const RuleList = ({ title, rules, tone }: { title: string; rules: string[]; tone: 'in' | 'out' }) => (
  <div>
    <div className="text-[11px] uppercase tracking-[0.14em] text-ink-400 mb-1.5">{title}</div>
    {rules.length ? (
      <div className="flex flex-wrap gap-1.5">
        {rules.map((r) => (
          <span key={r} className={clsx('rounded-lg px-2 py-1 text-[12px] font-mono break-all max-w-full', tone === 'in' ? 'bg-acc-400/10 text-acc-200' : 'bg-bad/10 text-bad')}>
            {r}
          </span>
        ))}
      </div>
    ) : (
      <div className="text-[12.5px] text-ink-400">{tone === 'in' ? 'Nothing — so it may touch nothing.' : 'Nothing excluded.'}</div>
    )}
  </div>
);

export function EngagementsPage() {
  const [list, setList] = useState<Engagement[] | null>(null);
  const [creating, setCreating] = useState(false);
  const [open, setOpen] = useState<Engagement | null>(null);

  const load = () => api.get<Engagement[]>('/engagements').then(setList).catch((e) => toast(e.message, 'error'));
  useEffect(() => void load(), []);

  return (
    <div className="h-full overflow-auto">
      <div className="max-w-[1040px] mx-auto px-8 py-9">
      <PageHeader
        title="Engagements"
        sub="What each piece of work may touch, and who said so. A run outside one of these reaches nothing."
        actions={
          <Button onClick={() => setCreating(true)}>
            <Plus className="size-4" /> New engagement
          </Button>
        }
      />
      {!list ? (
        <div className="flex justify-center py-16">
          <Spinner className="size-5" />
        </div>
      ) : !list.length ? (
        <Empty
          icon={<ScrollText className="size-7" />}
          title="No engagements yet"
          action={<Button onClick={() => setCreating(true)}>New engagement</Button>}
        >
          An engagement is the boundary a run works inside: the hosts it may reach, the ones it may never
          reach, and the document that authorizes it. Nothing active runs without one.
        </Empty>
      ) : (
        <div className="grid gap-3">
          {list.map((e) => (
            <button
              key={e.id}
              onClick={() => api.get<Engagement>(`/engagements/${e.id}`).then(setOpen).catch((x) => toast(x.message, 'error'))}
              className="text-start rounded-xl border border-edge/[0.07] bg-ink-800/60 hover:bg-ink-800 p-4 transition"
            >
              <div className="flex items-start justify-between gap-4">
                <div className="min-w-0">
                  <div className="text-[15px] font-medium text-ink-50 truncate">{e.name}</div>
                  {e.objective && <div className="text-[13px] text-ink-300 mt-0.5 line-clamp-1">{e.objective}</div>}
                </div>
                <StateChip e={e} />
              </div>
              <div className="flex flex-wrap items-center gap-x-4 gap-y-1 mt-3 text-[12px] text-ink-400 min-w-0">
                <span className="font-mono text-acc-200 break-all">{e.scope.inScope.join(', ')}</span>
                {e.scope.outOfScope.length > 0 && <span className="font-mono text-bad/80 break-all">except {e.scope.outOfScope.join(', ')}</span>}
                {e.authorization && <span>{e.authorization.ref} · until {day(e.authorization.untilAt)}</span>}
                <span>opened {timeAgo(e.createdAt)}</span>
              </div>
              {e.blocked && e.state !== 'closed' && <div className="mt-2.5 text-[12.5px] text-warn">{e.blocked}</div>}
            </button>
          ))}
        </div>
      )}

      <NewEngagementModal open={creating} onClose={() => setCreating(false)} onDone={() => (setCreating(false), load())} />
      {open && <EngagementModal e={open} onClose={() => setOpen(null)} onChange={(x) => (setOpen(x), load())} />}
      </div>
    </div>
  );
}

function NewEngagementModal({ open, onClose, onDone }: { open: boolean; onClose: () => void; onDone: () => void }) {
  const [name, setName] = useState('');
  const [objective, setObjective] = useState('');
  const [inScope, setInScope] = useState('');
  const [outOfScope, setOutOfScope] = useState('');
  const [letter, setLetter] = useState<File | null>(null);
  const [busy, setBusy] = useState(false);
  const letterInput = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (open) (setName(''), setObjective(''), setInScope(''), setOutOfScope(''), setLetter(null));
  }, [open]);

  const submit = async () => {
    setBusy(true);
    try {
      const e = await api.post<Engagement>('/engagements', { name, objective, grant: { inScope: lines(inScope), outOfScope: lines(outOfScope) } });
      if (letter) {
        // The engagement exists either way. A letter that fails to upload is said out loud rather than
        // rolling back the boundary the operator just wrote.
        const res = await fetch(`/api/engagements/${e.id}/letter?name=${encodeURIComponent(letter.name)}`, {
          method: 'POST',
          headers: { 'content-type': 'application/octet-stream', ...(auth.token ? { authorization: `Bearer ${auth.token}` } : {}) },
          body: letter,
        });
        if (!res.ok) {
          const why = await res.json().catch(() => ({}));
          toast(`The engagement is open, but the letter did not upload: ${why.error || res.statusText}`, 'error');
          onDone();
          return;
        }
      }
      toast('Engagement opened. Record who authorized it before it can run.', 'ok');
      onDone();
    } catch (e: any) {
      toast(e.message, 'error');
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal open={open} onClose={onClose} title="New engagement" width={560} footer={
      <>
        <Button variant="ghost" onClick={onClose}>Cancel</Button>
        <Button onClick={submit} disabled={busy || !name.trim() || !lines(inScope).length}>{busy ? <Spinner /> : 'Open in draft'}</Button>
      </>
    }>
      <div className="grid gap-4">
        <Field label="Name">
          <input className="field" value={name} onChange={(e) => setName(e.target.value)} placeholder="Checkout review" />
        </Field>
        <Field label="Objective" hint="What this work is for, in your own words.">
          <textarea className="field min-h-[68px]" value={objective} onChange={(e) => setObjective(e.target.value)} placeholder="Prove any path to unauthorized order access." />
        </Field>
        <Field label="In scope" hint="One per line. A host, *.a.wildcard.com, or a network like 10.0.0.0/8.">
          <textarea className="field min-h-[68px] font-mono text-[12.5px]" value={inScope} onChange={(e) => setInScope(e.target.value)} placeholder={'*.example.com'} />
        </Field>
        <Field label="Out of scope" hint="An exclusion always wins. Nobody can approve past one, not even you.">
          <textarea className="field min-h-[56px] font-mono text-[12.5px]" value={outOfScope} onChange={(e) => setOutOfScope(e.target.value)} placeholder={'payments.example.com'} />
        </Field>
        <Field label="Authorization letter (optional)" hint="The signed statement of work, order or permission-to-test, if you have the file. It cannot be replaced later — a letter that can be swapped is not evidence.">
          <input ref={letterInput} type="file" hidden onChange={(e) => setLetter(e.target.files?.[0] ?? null)} />
          {letter ? (
            <div className="flex items-center gap-2 rounded-lg border border-edge/[0.08] bg-edge/[0.02] px-3 py-2">
              <FileText className="size-4 shrink-0 text-acc-300" />
              <span className="min-w-0 flex-1 truncate text-[12.5px] text-ink-100">{letter.name}</span>
              <span className="shrink-0 font-mono text-[11px] text-ink-500">{Math.max(1, Math.round(letter.size / 1024))} KB</span>
              <button onClick={() => setLetter(null)} className="shrink-0 text-ink-400 hover:text-ink-100" title="Remove">
                <X className="size-3.5" />
              </button>
            </div>
          ) : (
            <button
              onClick={() => letterInput.current?.click()}
              className="flex w-full items-center justify-center gap-2 rounded-lg border border-dashed border-edge/[0.12] bg-edge/[0.02] px-3 py-3 text-[12.5px] text-ink-300 transition hover:border-acc-400/40 hover:text-ink-50"
            >
              <Upload className="size-3.5" /> Choose a file
            </button>
          )}
        </Field>
        <p className="text-[12.5px] text-ink-300 leading-relaxed">
          This is the boundary you authorize. A workflow can narrow it and can never widen it — the server
          refuses anything outside, before anyone is asked to approve.
        </p>
      </div>
    </Modal>
  );
}

/**
 * The authorization letter on an engagement: attach one, or see the one on file with its hash.
 *
 * The hash is shown because that is what makes the document evidence rather than a copy — months later
 * the record says which bytes were on file when the work was authorized, and nothing here can swap them.
 */
function LetterRow({ e, onAttached }: { e: Engagement; onAttached: (e: Engagement) => void }) {
  const input = useRef<HTMLInputElement>(null);
  const [busy, setBusy] = useState(false);

  const send = async (file: File) => {
    setBusy(true);
    try {
      const res = await fetch(`/api/engagements/${e.id}/letter?name=${encodeURIComponent(file.name)}`, {
        method: 'POST',
        headers: { 'content-type': 'application/octet-stream', ...(auth.token ? { authorization: `Bearer ${auth.token}` } : {}) },
        body: file,
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || res.statusText);
      toast('Letter attached.', 'ok');
      onAttached(data);
    } catch (x: any) {
      toast(x.message, 'error');
    } finally {
      setBusy(false);
    }
  };

  const download = async () => {
    try {
      const res = await fetch(`/api/engagements/${e.id}/letter`, { headers: auth.token ? { authorization: `Bearer ${auth.token}` } : {} });
      if (!res.ok) throw new Error(((await res.json().catch(() => ({}))) as any).error || res.statusText);
      const url = URL.createObjectURL(await res.blob());
      const a = document.createElement('a');
      a.href = url;
      a.download = e.letter?.name || 'letter';
      a.click();
      URL.revokeObjectURL(url);
    } catch (x: any) {
      toast(x.message, 'error');
    }
  };

  return (
    <div>
      <div className="label mb-1.5">Authorization letter</div>
      {e.letter ? (
        <div className="flex items-center gap-2 rounded-lg border border-edge/[0.08] bg-edge/[0.02] px-3 py-2.5">
          <FileText className="size-4 shrink-0 text-acc-300" />
          <div className="min-w-0 flex-1">
            <div className="truncate text-[12.5px] text-ink-100">{e.letter.name}</div>
            <div className="truncate font-mono text-[11px] text-ink-500">
              sha256 {e.letter.sha256.slice(0, 24)}… · {Math.max(1, Math.round(e.letter.size / 1024))} KB · attached {timeAgo(e.letter.at)}
            </div>
          </div>
          <button onClick={download} title="Download" className="shrink-0 rounded-md p-1.5 text-ink-400 transition hover:bg-edge/[0.06] hover:text-ink-100">
            <Download className="size-4" />
          </button>
        </div>
      ) : e.state === 'closed' ? (
        <div className="text-[12.5px] text-ink-400">No letter was attached, and this engagement is closed.</div>
      ) : (
        <>
          <input ref={input} type="file" hidden onChange={(ev) => ev.target.files?.[0] && send(ev.target.files[0])} />
          <button
            disabled={busy}
            onClick={() => input.current?.click()}
            className="flex w-full items-center justify-center gap-2 rounded-lg border border-dashed border-edge/[0.12] bg-edge/[0.02] px-3 py-2.5 text-[12.5px] text-ink-300 transition hover:border-acc-400/40 hover:text-ink-50 disabled:opacity-60"
          >
            <Upload className="size-3.5" /> {busy ? 'Uploading…' : 'Attach the signed document'}
          </button>
          <div className="mt-1 text-[11.5px] leading-snug text-ink-400">Optional, and it cannot be replaced once attached: a letter that can be swapped is not evidence.</div>
        </>
      )}
    </div>
  );
}

function EngagementModal({ e, onClose, onChange }: { e: Engagement; onClose: () => void; onChange: (e: Engagement) => void }) {
  const [tab, setTab] = useState<'scope' | 'record'>('scope');
  const [audit, setAudit] = useState<{ links: Link[]; chain: { ok: boolean; why?: string; length?: number } } | null>(null);
  const [authorizing, setAuthorizing] = useState(false);

  useEffect(() => {
    if (tab === 'record') api.get<any>(`/engagements/${e.id}/audit`).then(setAudit).catch((x) => toast(x.message, 'error'));
  }, [tab, e.id]);

  const reload = () => api.get<Engagement>(`/engagements/${e.id}`).then(onChange).catch((x) => toast(x.message, 'error'));
  const act = (path: string, ok: string) =>
    api.post(`/engagements/${e.id}/${path}`).then(() => (toast(ok, 'ok'), reload())).catch((x) => toast(x.message, 'error'));

  return (
    <Modal open onClose={onClose} width={680} title={
      <div className="flex items-center gap-3">
        <span>{e.name}</span>
        <StateChip e={e} />
      </div>
    }>
      <div className="flex gap-1 mb-5">
        {(['scope', 'record'] as const).map((t) => (
          <button key={t} onClick={() => setTab(t)} className={clsx('rounded-lg px-3 py-1.5 text-[12.5px] font-medium', tab === t ? 'bg-ink-700 text-ink-50' : 'text-ink-300 hover:text-ink-100')}>
            {t === 'scope' ? 'Scope & authorization' : 'What was done'}
          </button>
        ))}
      </div>

      {tab === 'scope' ? (
        <div className="grid gap-5">
          {e.objective && <p className="text-[13.5px] text-ink-200 leading-relaxed">{e.objective}</p>}
          {e.blocked && e.state !== 'closed' && (
            <div className="rounded-xl bg-warn/10 text-warn text-[12.5px] px-3 py-2.5 leading-relaxed">{e.blocked}</div>
          )}
          <RuleList title="In scope" rules={e.scope.inScope} tone="in" />
          <RuleList title="Out of scope" rules={e.scope.outOfScope} tone="out" />
          <LetterRow e={e} onAttached={onChange} />
          <div>
            <div className="text-[11px] uppercase tracking-[0.14em] text-ink-400 mb-1.5">Authorized by</div>
            {e.authorization ? (
              <div className="rounded-xl border border-edge/[0.07] bg-ink-800/60 p-3 text-[13px] text-ink-100">
                <div className="flex items-center gap-2">
                  <FileCheck2 className="size-4 text-ok" /> {e.authorization.authorizedBy}
                </div>
                <div className="text-[12.5px] text-ink-300 mt-1">
                  Under {e.authorization.ref}, from {day(e.authorization.fromAt)} to {day(e.authorization.untilAt)}.
                </div>
                {e.authorization.evidence && <div className="text-[12.5px] text-ink-400 mt-1.5 break-words">{e.authorization.evidence}</div>}
              </div>
            ) : (
              <div className="text-[12.5px] text-ink-400">Nothing on record, so this engagement cannot run.</div>
            )}
          </div>
          {e.state !== 'closed' && (
            <div className="flex flex-wrap gap-2 pt-1">
              {e.authorization && !e.blocked ? (
                <Button variant="ghost" onClick={() => act('revoke', 'Authorization withdrawn. The engagement stops now.')}>
                  <Lock className="size-4" /> Withdraw authorization
                </Button>
              ) : (
                <Button onClick={() => setAuthorizing(true)}>
                  <FileCheck2 className="size-4" /> Record authorization
                </Button>
              )}
              <Button variant="ghost" onClick={() => act('close', 'Engagement closed. Its evidence stays readable.')}>
                <Trash2 className="size-4" /> Close
              </Button>
            </div>
          )}
          {e.authorizations && e.authorizations.length > 1 && (
            <div>
              <div className="text-[11px] uppercase tracking-[0.14em] text-ink-400 mb-1.5">Earlier records</div>
              <div className="grid gap-1.5">
                {e.authorizations.slice(1).map((a) => (
                  <div key={a.id} className="text-[12.5px] text-ink-400">
                    {a.ref} · {a.authorizedBy} · until {day(a.untilAt)}
                    {a.revokedAt ? ` · withdrawn by ${a.revokedBy}` : ''}
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      ) : (
        <div>
          {!audit ? (
            <div className="flex justify-center py-10"><Spinner className="size-5" /></div>
          ) : (
            <>
              {(!audit.chain.ok || !!audit.chain.length) && (
                <div className={clsx('rounded-xl px-3 py-2.5 text-[12.5px] mb-4', audit.chain.ok ? 'bg-ok/10 text-ok' : 'bg-bad/10 text-bad')}>
                  {audit.chain.ok
                    ? `The record holds: ${audit.chain.length} links across this instance, none changed since they were written.`
                    : audit.chain.why}
                </div>
              )}
              {!audit.links.length ? (
                <div className="text-[13px] text-ink-400 py-6 text-center">Nothing has been done under this engagement yet.</div>
              ) : (
                <div className="grid gap-1.5">
                  {audit.links.map((l) => (
                    <div key={l.seq} className="rounded-xl border border-edge/[0.06] bg-ink-800/50 px-3 py-2">
                      <div className="flex items-center justify-between gap-3 text-[12.5px]">
                        <span className="text-ink-100 truncate">
                          <span className="font-mono text-acc-200">{l.tool}</span>
                          {l.target && <span className="text-ink-300"> → {l.target}</span>}
                        </span>
                        <span className={clsx('shrink-0 font-medium', l.decision === 'blocked' ? 'text-bad' : l.decision === 'declined' ? 'text-warn' : 'text-ok')}>{l.decision}</span>
                      </div>
                      <div className="text-[11.5px] text-ink-400 mt-0.5">
                        {l.step ? `${l.step} · ` : ''}{timeAgo(l.createdAt)}
                        {l.detail ? ` · ${l.detail}` : ''}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </>
          )}
        </div>
      )}

      <AuthorizeModal e={e} open={authorizing} onClose={() => setAuthorizing(false)} onDone={() => (setAuthorizing(false), reload())} />
    </Modal>
  );
}

function AuthorizeModal({ e, open, onClose, onDone }: { e: Engagement; open: boolean; onClose: () => void; onDone: () => void }) {
  const [ref, setRef] = useState('');
  const [by, setBy] = useState('');
  const [evidence, setEvidence] = useState('');
  const [until, setUntil] = useState(inAMonth());
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (open) (setRef(''), setBy(''), setEvidence(''), setUntil(inAMonth()));
  }, [open]);

  const submit = () => {
    setBusy(true);
    api
      .post(`/engagements/${e.id}/authorize`, { ref, authorizedBy: by, evidence, untilAt: new Date(`${until}T23:59:59Z`).getTime() })
      .then(() => (toast('Recorded. The engagement can run until it expires.', 'ok'), onDone()))
      .catch((x) => toast(x.message, 'error'))
      .finally(() => setBusy(false));
  };

  return (
    <Modal open={open} onClose={onClose} title="Record authorization" width={540} footer={
      <>
        <Button variant="ghost" onClick={onClose}>Cancel</Button>
        <Button onClick={submit} disabled={busy || !ref.trim() || !by.trim()}>{busy ? <Spinner /> : 'Record it'}</Button>
      </>
    }>
      <div className="grid gap-4">
        <Field label="Document" hint="What authorizes this work: a statement of work, a ticket, a programme page.">
          <input className="field" value={ref} onChange={(x) => setRef(x.target.value)} placeholder="SOW-2026-114" />
        </Field>
        <Field label="Authorized by" hint="Who at the client said yes, and their role.">
          <input className="field" value={by} onChange={(x) => setBy(x.target.value)} placeholder="Ana Pereira, CISO" />
        </Field>
        <Field label="Until">
          <input type="date" className="field" value={until} onChange={(x) => setUntil(x.target.value)} min={day(Date.now())} />
        </Field>
        <Field label="Notes" hint="Optional: a link to the signed document, the thread it was agreed in.">
          <textarea className="field min-h-[56px]" value={evidence} onChange={(x) => setEvidence(x.target.value)} />
        </Field>
        <p className="text-[12.5px] text-ink-300 leading-relaxed">
          You are recording that someone authorized this work, not asking anyone. When the date passes the
          engagement stops on its own and its findings stay readable.
        </p>
      </div>
    </Modal>
  );
}

const Field = ({ label, hint, children }: { label: string; hint?: string; children: React.ReactNode }) => (
  <label className="grid gap-1.5">
    <span className="text-[12px] font-medium text-ink-200">{label}</span>
    {children}
    {hint && <span className="text-[11.5px] text-ink-400">{hint}</span>}
  </label>
);
