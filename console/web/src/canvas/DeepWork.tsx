import clsx from 'clsx';
import { ChevronDown, ChevronRight } from 'lucide-react';
import { useState } from 'react';
import type { DeepFinding, DeepState } from '@shared/deep';
import { api } from '@/lib/api';
import { Markdown, toast } from '@/components/ui';

const LOOK: Record<DeepFinding['status'], { label: string; cls: string }> = {
  confirmed: { label: 'Confirmed', cls: 'text-ok' },
  new: { label: 'To check', cls: 'text-lav-300' },
  unproven: { label: 'Unproven', cls: 'text-warn' },
  rejected: { label: 'Rejected', cls: 'text-ink-400' },
};
const ORDER: DeepFinding['status'][] = ['confirmed', 'new', 'unproven', 'rejected'];

/** The rounds of a deep step: how far it is, and what it found so far. */
export function DeepWork({ deep, live, runId, nodeId }: { deep: DeepState; live: boolean; runId?: string | null; nodeId: string }) {
  const [asked, setAsked] = useState(false);
  const open = deep.leads.filter((l) => l.open).length;
  const finish = () =>
    api.post(`/runs/${runId}/nodes/${nodeId}/finish`, {}).then(() => {
      setAsked(true);
      toast('It will finish after this round and write the result', 'ok');
    }).catch((e) => toast(e.message, 'error'));
  return (
    <section className="space-y-2">
      <div className="flex items-center gap-2 text-[10.5px] uppercase tracking-[0.12em] text-ink-400">
        Deep work · round {deep.round} of {deep.rounds}
        {live && !deep.ended && runId && (
          <button disabled={asked} onClick={finish} className="ml-auto h-6 px-2 rounded-md text-[11px] normal-case tracking-normal text-ink-200 border border-white/[0.08] hover:bg-white/[0.06] disabled:opacity-60">
            {asked ? 'Finishing after this round' : 'Finish after this round'}
          </button>
        )}
      </div>
      <div className="text-[12px] text-ink-300">
        {deep.ended ? `Rounds ended: ${deep.ended}.` : deep.phase === 'check' ? 'Checking the findings of this round.' : 'Looking for something new.'} {deep.tried.length} thing(s) examined, {open} open lead(s).
      </div>
      <div className="space-y-1.5">
        {[...deep.findings].sort((a, b) => ORDER.indexOf(a.status) - ORDER.indexOf(b.status)).map((f) => <Finding key={f.id} f={f} />)}
      </div>
    </section>
  );
}

function Finding({ f }: { f: DeepFinding }) {
  const [open, setOpen] = useState(false);
  return (
    <div className="rounded-xl border border-white/[0.06] bg-ink-800/50">
      <button onClick={() => setOpen(!open)} className="w-full flex items-start gap-2 px-3 py-2 text-left hover:bg-white/[0.02]">
        {open ? <ChevronDown className="size-3 mt-1 text-ink-400 shrink-0" /> : <ChevronRight className="size-3 mt-1 text-ink-400 shrink-0" />}
        <span className={clsx('text-[12.5px] min-w-0 break-words flex-1', f.status === 'rejected' ? 'text-ink-400' : 'text-ink-100')}>{f.title}</span>
        <span className={clsx('text-[11px] shrink-0 mt-px', LOOK[f.status].cls)}>{LOOK[f.status].label}</span>
      </button>
      {open && (
        <div className="px-3 pb-3 pt-1 border-t border-white/[0.04] space-y-2 text-[12px] text-ink-300 break-words">
          {f.where && <div className="font-mono text-[11px]">{f.where}</div>}
          {f.detail && <Markdown className="!text-[12px]">{f.detail}</Markdown>}
          <pre className="whitespace-pre-wrap break-words font-mono text-[11px] rounded-lg bg-ink-900 p-2">{f.evidence}</pre>
          <div>Round {f.round}{f.why ? ` · Check: ${f.why}` : ''}</div>
        </div>
      )}
    </div>
  );
}
