import { ArrowUp, Check, Loader2, Undo2, WandSparkles, X } from 'lucide-react';
import { useEffect, useRef, useState } from 'react';
import { api } from '@/lib/api';
import { Button, toast } from './ui';

export interface Selection { start: number; end: number }

/**
 * "Change just this": shows for a selection, asks what to change, and proposes the new text for that part only.
 * Nothing is written until it is accepted.
 */
export function ReviseBar({ name, content, sel, onApply, workflowId }: { name: string; content: string; sel: Selection | null; onApply: (next: string, was: string) => Promise<void> | void; workflowId?: string | null }) {
  const [ask, setAsk] = useState('');
  const [held, setHeld] = useState<{ sel: Selection; content: string } | null>(null);
  const [proposal, setProposal] = useState<string | null>(null);
  const [undo, setUndo] = useState<{ before: string; after: string } | null>(null);
  const [saving, setSaving] = useState(false);
  const ctl = useRef<AbortController | null>(null);
  useEffect(() => () => ctl.current?.abort(), []);
  const busy = !!held && proposal === null;
  const target = held?.sel || sel;
  const has = !!target && target.end > target.start && !!content.slice(target.start, target.end).trim();
  const close = () => {
    ctl.current?.abort();
    setHeld(null);
    setProposal(null);
  };
  const send = async () => {
    if (!has || !target || ask.trim().length < 2) return;
    const at = { sel: target, content };
    setHeld(at);
    setProposal(null);
    const c = new AbortController();
    ctl.current = c;
    try {
      const r = await api.post<{ replacement: string }>('/revise', { name, content, start: target.start, end: target.end, instruction: ask.trim(), workflowId });
      if (!c.signal.aborted) setProposal(r.replacement);
    } catch (e: any) {
      if (c.signal.aborted) return;
      toast(e.message, 'error');
      setHeld(null);
    }
  };
  const save = async (next: string, was: string, after: () => void) => {
    setSaving(true);
    try {
      await onApply(next, was);
      after();
    } catch (e: any) {
      toast(e.message, 'error');
    } finally {
      setSaving(false);
    }
  };
  if (!has && !undo) return null;
  if (!has && undo)
    return (
      <Bar>
        <Check className="size-3.5 text-ok shrink-0" />
        <span className="text-[12.5px] text-ink-200 flex-1">Changed.</span>
        <Button size="sm" variant="ghost" loading={saving} icon={<Undo2 className="size-3.5" />} onClick={() => void save(undo.before, undo.after, () => setUndo(null))}>Undo</Button>
        <X className="size-3.5 text-ink-400 hover:text-ink-100 cursor-pointer" onClick={() => setUndo(null)} aria-label="Close" />
      </Bar>
    );
  const old = (held?.content ?? content).slice(target!.start, target!.end);
  const lines = old.split('\n').length;
  return (
    <div className="border-t border-white/[0.08] bg-ink-850 shrink-0">
      {proposal !== null && held && (
        <div className="grid grid-cols-2 gap-px bg-white/[0.06] max-h-[38vh] overflow-auto">
          {([['Now', old, 'text-ink-300'], ['Proposed', proposal, 'text-ink-50']] as const).map(([t, v, c]) => (
            <div key={t} className="bg-ink-900 p-3 min-w-0">
              <div className="text-[11px] text-ink-500 mb-1">{t}</div>
              <pre className={`text-[12px] leading-relaxed whitespace-pre-wrap break-words font-mono ${c}`}>{v}</pre>
            </div>
          ))}
        </div>
      )}
      <Bar>
        {proposal !== null && held ? (
          <>
            <span className="text-[12.5px] text-ink-200 flex-1">Only the selected part changes.</span>
            <Button size="sm" variant="ghost" onClick={close}>Discard</Button>
            <Button size="sm" variant="ghost" onClick={() => void send()}>Try again</Button>
            <Button size="sm" variant="accent" loading={saving} disabled={content !== held.content} title={content !== held.content ? 'The text changed since you asked' : undefined}
              onClick={() => {
                const next = held.content.slice(0, held.sel.start) + proposal + held.content.slice(held.sel.end);
                void save(next, held.content, () => (setUndo({ before: held.content, after: next }), setAsk(''), close()));
              }}
            >
              Accept
            </Button>
          </>
        ) : (
          <>
            <WandSparkles className="size-3.5 text-lav-300 shrink-0" />
            <span className="text-[11.5px] text-ink-400 shrink-0 tabular-nums">{lines} line{lines === 1 ? '' : 's'}</span>
            <input className="field flex-1 !h-8 !text-[12.5px]" value={ask} disabled={busy} maxLength={4000} onChange={(e) => setAsk(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && void send()} placeholder="Change just this part: what should be different?" aria-label="What should change in the selection" />
            {busy ? <Button size="sm" variant="ghost" onClick={close}><Loader2 className="size-3.5 animate-spin" /> Cancel</Button> : <Button size="sm" variant="secondary" disabled={ask.trim().length < 2} onClick={() => void send()} icon={<ArrowUp className="size-3.5" />}>Ask</Button>}
          </>
        )}
      </Bar>
    </div>
  );
}
const Bar = ({ children }: { children: React.ReactNode }) => <div className="flex items-center gap-2 px-3 py-2 border-t border-white/[0.06] bg-ink-850">{children}</div>;

/** A plain text editor with the bar: for documents and the final output. */
export function TextReviser({ name, text, onSave, onClose, workflowId }: { name: string; text: string; onSave: (next: string, was: string) => Promise<void>; onClose: () => void; workflowId?: string | null }) {
  const [draft, setDraft] = useState(text);
  const [saved, setSaved] = useState(text);
  const [sel, setSel] = useState<Selection | null>(null);
  const [busy, setBusy] = useState(false);
  const commit = async (next: string) => {
    await onSave(next, saved);
    setSaved(next);
    setDraft(next);
    setSel(null);
  };
  return (
    <div className="h-full flex flex-col min-h-0">
      <div className="h-9 flex items-center gap-2 px-3 border-b border-white/[0.06] shrink-0 text-[12px] text-ink-400">
        <span className="truncate">Edit it here, or select a part and say what to change.</span>
        <div className="ml-auto flex gap-1.5">
          <Button size="sm" variant="ghost" onClick={onClose}>Done</Button>
          <Button size="sm" variant={draft !== saved ? 'accent' : 'secondary'} disabled={draft === saved} loading={busy}
            onClick={async () => {
              setBusy(true);
              await commit(draft).then(() => toast('Saved', 'ok'), (e) => toast(e.message, 'error'));
              setBusy(false);
            }}
          >
            Save
          </Button>
        </div>
      </div>
      <textarea
        className="flex-1 min-h-0 w-full resize-none bg-transparent p-4 outline-none font-mono text-[12.5px] leading-relaxed text-ink-100 selection:bg-lav-400/30"
        value={draft}
        spellCheck={false}
        aria-label={name}
        onChange={(e) => setDraft(e.target.value)}
        onSelect={(e) => setSel({ start: e.currentTarget.selectionStart, end: e.currentTarget.selectionEnd })}
      />
      <ReviseBar name={name} content={draft} sel={sel} onApply={commit} workflowId={workflowId} />
    </div>
  );
}
