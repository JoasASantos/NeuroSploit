import clsx from 'clsx';
import { Check, ChevronDown, Copy, Loader2, Play, Square, TerminalSquare, TriangleAlert } from 'lucide-react';
import { useEffect, useRef, useState } from 'react';

const fmtMs = (ms: number) => (ms < 1000 ? `${ms} ms` : ms < 60_000 ? `${(ms / 1000).toFixed(1)} s` : `${Math.floor(ms / 60_000)} min ${Math.round((ms % 60_000) / 1000)} s`);
const short = (p?: string) => (p || '').replace(/^\/Users\/[^/]+/, '~');

/** A shell command run from the chat: its output (live while it runs), folder, time and exit code. */
export function ShellOutput({ command, cwd, output, code, ms, stopped, truncated, live, onStop, onRunAgain }: {
  command: string;
  cwd?: string;
  output: string;
  code?: number | null;
  ms?: number;
  stopped?: boolean;
  truncated?: boolean;
  live?: boolean;
  onStop?: () => void;
  onRunAgain?: () => void;
}) {
  const lines = output ? output.split('\n').length : 0;
  const [open, setOpen] = useState(live || lines <= 30);
  const [copied, setCopied] = useState(false);
  const pre = useRef<HTMLPreElement>(null);
  useEffect(() => {
    if (live && pre.current) pre.current.scrollTop = pre.current.scrollHeight;
  }, [output, live]);
  const ok = !live && !stopped && code === 0;
  return (
    <div className="rounded-xl border border-white/[0.07] bg-[#0b0b0f] overflow-hidden">
      <div className="flex items-center gap-2 px-3 py-2 border-b border-white/[0.05]">
        <TerminalSquare className="size-3.5 text-ink-400 shrink-0" />
        <code className="text-[12px] text-ink-50 truncate flex-1" title={command}>
          <span className="text-acc-300">$</span> {command}
        </code>
        {live ? (
          <>
            <Loader2 className="size-3.5 animate-spin text-acc-300" />
            {onStop && (
              <button onClick={onStop} title="Stop the command" className="h-6 px-2 rounded-md text-[11px] text-ink-300 hover:text-bad hover:bg-white/[0.05] inline-flex items-center gap-1">
                <Square className="size-3" /> Stop
              </button>
            )}
          </>
        ) : (
          <>
            <span className={clsx('text-[10.5px] font-mono shrink-0', ok ? 'text-ok' : stopped ? 'text-warn' : 'text-bad')}>
              {stopped ? 'stopped' : `exit ${code ?? '?'}`}
              {ms !== undefined && ` · ${fmtMs(ms)}`}
            </span>
            <button
              onClick={() => {
                navigator.clipboard.writeText(output);
                setCopied(true);
                setTimeout(() => setCopied(false), 1200);
              }}
              title="Copy the output"
              className="text-ink-400 hover:text-ink-100"
            >
              {copied ? <Check className="size-3.5 text-ok" /> : <Copy className="size-3.5" />}
            </button>
            {onRunAgain && (
              <button onClick={onRunAgain} title="Run it again" className="text-ink-400 hover:text-ink-100">
                <Play className="size-3.5" />
              </button>
            )}
          </>
        )}
      </div>
      {(output || live) && (
        <>
          {open ? (
            <pre ref={pre} className="max-h-[360px] overflow-auto px-3 py-2 text-[11.5px] leading-[1.5] font-mono text-ink-200 whitespace-pre-wrap break-words">
              {output || (live ? ' ' : '')}
            </pre>
          ) : (
            <button onClick={() => setOpen(true)} className="w-full px-3 py-2 text-left text-[11.5px] text-ink-400 hover:text-ink-100 inline-flex items-center gap-1">
              <ChevronDown className="size-3.5" /> Show output ({lines} lines)
            </button>
          )}
        </>
      )}
      {(cwd || truncated) && (
        <div className="px-3 py-1.5 border-t border-white/[0.04] text-[10.5px] text-ink-500 font-mono truncate" title={cwd}>
          {short(cwd)}
          {truncated && ' · output cut at 200 KB'}
        </div>
      )}
    </div>
  );
}

/** A command the planner proposed: risky ones wait for a click. */
export function SuggestedCommand({ command, confirm, onRun }: { command: string; confirm?: boolean; onRun: () => void }) {
  const [ran, setRan] = useState(false);
  return (
    <div className={clsx('rounded-xl border p-3 space-y-2', confirm ? 'border-warn/30 bg-warn/[0.05]' : 'border-white/[0.07] bg-ink-800/70')}>
      <code className="block text-[12px] text-ink-50 whitespace-pre-wrap break-words">
        <span className="text-acc-300">$</span> {command}
      </code>
      {confirm && !ran && (
        <div className="flex items-center gap-2">
          <TriangleAlert className="size-3.5 text-warn shrink-0" />
          <span className="text-[11.5px] text-ink-300 flex-1">This can delete or overwrite things, so it waits for you.</span>
          <button
            onClick={() => {
              setRan(true);
              onRun();
            }}
            className="h-7 px-2.5 rounded-lg bg-warn/15 text-warn text-[12px] font-medium hover:bg-warn/25 inline-flex items-center gap-1"
          >
            <Play className="size-3" /> Run
          </button>
        </div>
      )}
    </div>
  );
}
