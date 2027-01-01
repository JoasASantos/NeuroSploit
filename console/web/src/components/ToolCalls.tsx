import clsx from 'clsx';
import { Check, ChevronDown, ChevronRight, Loader2, X } from 'lucide-react';
import { useMemo, useState } from 'react';
import { toolIcon } from '@/canvas/meta';
import type { ToolTrace } from '@/lib/types';

const PAGE = 50;

/** What a call is about, in a few words (its arguments, without the bulky ones). */
function summary(t: ToolTrace): string {
  if (t.name === 'run_script') return String(t.args.title || '');
  if (t.name === 'run_media_pipeline') return [t.args.program, t.args.script || t.args.path || (Array.isArray(t.args.args) ? t.args.args.join(' ') : '')].filter(Boolean).join(' ');
  return JSON.stringify(t.args);
}

/** A step's tool calls. The calls a script made are folded inside it. */
export function ToolCalls({ tools, nameOf }: { tools: ToolTrace[]; nameOf?: (workerId: string) => string | undefined }) {
  const { top, inside } = useMemo(() => {
    const ids = new Set(tools.map((t) => t.id));
    const inside = new Map<string, ToolTrace[]>();
    const top: ToolTrace[] = [];
    for (const t of tools) {
      if (t.parentId && ids.has(t.parentId)) (inside.get(t.parentId) || inside.set(t.parentId, []).get(t.parentId)!).push(t);
      else top.push(t);
    }
    return { top, inside };
  }, [tools]);
  return (
    <div className="space-y-1.5">
      {top.map((t) => (
        <Call key={t.id} t={t} calls={inside.get(t.id)} who={t.workerId ? nameOf?.(t.workerId) : undefined} />
      ))}
    </div>
  );
}

function Call({ t, calls, who, nested }: { t: ToolTrace; calls?: ToolTrace[]; who?: string; nested?: boolean }) {
  const [open, setOpen] = useState(false);
  const Icon = toolIcon(t.name);
  const script = t.name === 'run_script';
  const failed = calls?.filter((c) => c.status === 'error').length || 0;
  return (
    <div className={clsx('rounded-xl border border-white/[0.06] overflow-hidden', nested ? 'bg-ink-900/40' : 'bg-ink-800/50')}>
      <button onClick={() => setOpen(!open)} aria-expanded={open} className={clsx('w-full flex items-center gap-2 px-3 text-left hover:bg-white/[0.02]', nested ? 'py-1.5' : 'py-2')}>
        {open ? <ChevronDown className="size-3 shrink-0 text-ink-400" /> : <ChevronRight className="size-3 shrink-0 text-ink-400" />}
        <Icon className="size-3.5 shrink-0 text-cyan-300" />
        <span className="text-[12.5px] text-ink-100 shrink-0 max-w-[45%] truncate">{script ? 'Script' : t.name}</span>
        <span className={clsx('min-w-0 truncate text-[11px] text-ink-400', !script && 'font-mono')}>{summary(t)}</span>
        <span className="ml-auto flex items-center gap-2 shrink-0 font-mono text-[10.5px] text-ink-400">
          {who}
          {script && <span>{calls?.length || 0} call{calls?.length === 1 ? '' : 's'}{failed ? <span className="text-bad"> · {failed} failed</span> : ''}</span>}
          {t.status === 'running' ? <Loader2 className="size-3 animate-spin text-acc-300" /> : t.status === 'error' ? <X className="size-3 text-bad" /> : <Check className="size-3 text-ok" />}
        </span>
      </button>
      {open && (
        <div className="px-3 pb-3 pt-1 border-t border-white/[0.04]">
          <Label>{script ? 'Program' : 'Arguments'}</Label>
          <Block max="max-h-64">{script ? String(t.args.code || '') : JSON.stringify(t.args, null, 2)}</Block>
          {!!calls?.length && (
            <>
              <Label>Calls it made · {calls.length}</Label>
              <CallList calls={calls} />
            </>
          )}
          <Label>{t.error ? 'Error' : 'Result'}</Label>
          <Block bad={!!t.error} max="max-h-72">{t.error || t.result || '…'}</Block>
        </div>
      )}
    </div>
  );
}

/** Scripts can make hundreds of calls: show them a page at a time. */
function CallList({ calls }: { calls: ToolTrace[] }) {
  const [shown, setShown] = useState(PAGE);
  return (
    <div className="space-y-1">
      {calls.slice(0, shown).map((c) => <Call key={c.id} t={c} nested />)}
      {calls.length > shown && (
        <button onClick={() => setShown((n) => n + PAGE)} className="text-[11.5px] text-acc-300 hover:underline">Show {Math.min(PAGE, calls.length - shown)} more</button>
      )}
    </div>
  );
}

const Label = ({ children }: { children: React.ReactNode }) => <div className="text-[10.5px] uppercase tracking-wider text-ink-400 mt-2 mb-1">{children}</div>;
const Block = ({ children, bad, max }: { children: string; bad?: boolean; max: string }) => (
  <pre className={clsx('text-[11px] font-mono bg-ink-950/60 rounded-lg p-2 overflow-auto whitespace-pre-wrap break-words', max, bad ? 'text-bad' : 'text-ink-200')}>{children}</pre>
);
