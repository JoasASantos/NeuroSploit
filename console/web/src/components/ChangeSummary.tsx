import clsx from 'clsx';
import { RotateCw, Zap } from 'lucide-react';
import { useState } from 'react';

/** What a follow-up changed in the workflow, what happens to the run, and Undo. */
export function ChangeSummary({ changes, followUp, versionId, undo, onUndo, onApplyNow }: {
  onApplyNow?: () => void;
  changes: { added: { label: string }[]; removed: { label: string }[]; changed: { label: string; fields: string[] }[]; rewired: { label: string }[] };
  followUp?: { done?: string[]; applied?: string[]; later?: boolean; kept?: number; redo?: number; runId?: string };
  versionId?: string;
  undo?: boolean;
  onUndo: (versionId: string) => void;
}) {
  const [undone, setUndone] = useState(false);
  const rows: { tag: string; cls: string; text: string }[] = [
    ...(followUp?.done || []).map((text) => ({ tag: 'ready', cls: 'text-ok bg-ok/10', text: `${text} · not made again` })),
    ...changes.changed.map((c) => ({ tag: 'changed', cls: 'text-acc-300 bg-acc-400/10', text: `${c.label}${c.fields.length ? ` · ${c.fields.join(', ')}` : ''}` })),
    ...changes.added.map((c) => ({ tag: 'added', cls: 'text-ok bg-ok/10', text: c.label })),
    ...changes.removed.map((c) => ({ tag: 'removed', cls: 'text-bad bg-bad/10', text: c.label })),
    ...changes.rewired.filter((r) => !changes.added.some((a) => a.label === r.label)).map((c) => ({ tag: 'rewired', cls: 'text-warn bg-warn/10', text: c.label })),
  ];
  const note = followUp?.runId
    ? `Running only what changed: kept ${followUp.kept} finished step(s), running ${followUp.redo}.`
    : followUp?.applied?.length && !followUp.later
      ? `The run in progress picks this up (${followUp.applied.join(', ')} had not started yet).`
      : followUp?.done?.length && followUp.later
        ? 'The run stops here and goes on with only what is missing.'
        : followUp?.later
        ? `${followUp.applied?.length ? `The run in progress picks up ${followUp.applied.join(', ')}; ` : ''}the rest runs again when the current run ends, reusing every step that did not change.`
        : '';
  return (
    <div className="rounded-xl border border-white/[0.07] bg-ink-800/70 p-3 space-y-2">
      <div className="flex items-center gap-2">
        <span className="text-[11px] uppercase tracking-[0.1em] text-ink-400">{undo ? 'Undone' : 'Workflow changes'}</span>
        <span className="flex-1" />
        {versionId && !undone && (
          <button onClick={() => { setUndone(true); onUndo(versionId); }} className="text-[11.5px] text-ink-400 hover:text-ink-50 inline-flex items-center gap-1">
            <RotateCw className="size-3 -scale-x-100" /> Undo
          </button>
        )}
      </div>
      <div className="space-y-1">
        {rows.map((r, i) => (
          <div key={i} className="flex items-center gap-2 text-[12.5px]">
            <span className={clsx('rounded px-1.5 py-0.5 text-[10px] uppercase tracking-wide shrink-0', r.cls)}>{r.tag}</span>
            <span className="text-ink-100 truncate" title={r.text}>{r.text}</span>
          </div>
        ))}
      </div>
      {note && <div className="text-[11.5px] text-ink-400">{note}</div>}
      {onApplyNow && followUp?.later && !followUp.done?.length && !followUp.runId && (
        <button onClick={onApplyNow} title="Stop the run now and apply these changes — finished steps are kept" className="h-7 px-2.5 rounded-lg bg-acc-400/10 text-acc-200 text-[12px] font-medium hover:bg-acc-400/20 inline-flex items-center gap-1">
          <Zap className="size-3" /> Apply now — don't wait for the run
        </button>
      )}
    </div>
  );
}
