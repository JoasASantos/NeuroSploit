import clsx from 'clsx';
import { Check, Circle, Loader2, MessageSquare } from 'lucide-react';
import type { Board, BoardTask } from '@shared/board.ts';

const COLUMNS: { state: BoardTask['state']; label: string; empty: string }[] = [
  { state: 'working', label: 'In progress', empty: 'Nobody is on a shared task' },
  { state: 'done', label: 'Done', empty: 'Nothing finished yet' },
  { state: 'free', label: 'Up for grabs', empty: 'Nothing left behind' },
];

/** Who does what, and what agents told each other, while they work at the same time. */
export function BoardTab({ board, live }: { board: Board; live: boolean }) {
  return (
    <div className="p-5 space-y-5">
      <div className="text-[12.5px] text-ink-300">
        Agents that work at the same time divide the work here.
        {board.avoided > 0 && <> Duplicates avoided: <span className="text-ink-50 font-medium">{board.avoided}</span>.</>}
        {board.reused > 0 && <> Pages not downloaded again: <span className="text-ink-50 font-medium">{board.reused}</span>.</>}
      </div>
      {board.tasks.length > 0 && (
        <div className="grid md:grid-cols-3 gap-4">
          {COLUMNS.map((c) => {
            const list = board.tasks.filter((t) => t.state === c.state);
            return (
              <section key={c.state} className="min-w-0">
                <h3 className="text-[12px] font-medium text-ink-300 mb-2">{c.label} <span className="text-ink-500 tabular-nums">{list.length}</span></h3>
                <ul className="max-h-[420px] overflow-auto divide-y divide-white/[0.05] border-y border-white/[0.05]">
                  {list.map((t) => (
                    <li key={t.id} className="flex gap-2 py-2">
                      <span className="mt-0.5 shrink-0">
                        {t.state === 'done' ? <Check className="size-3.5 text-ok" /> : t.state === 'working' ? <Loader2 className={clsx('size-3.5 text-acc-300', live && 'animate-spin')} /> : <Circle className="size-3.5 text-ink-500" />}
                      </span>
                      <div className="min-w-0">
                        <div className="text-[12.5px] text-ink-100 break-words">{t.title}</div>
                        <div className="text-[11.5px] text-ink-400 break-words">{t.by.name}{t.result ? `: ${t.result}` : ''}</div>
                      </div>
                    </li>
                  ))}
                  {!list.length && <li className="py-2 text-[12px] text-ink-500">{c.empty}</li>}
                </ul>
              </section>
            );
          })}
        </div>
      )}
      {board.notes.length > 0 && (
        <section>
          <h3 className="text-[12px] font-medium text-ink-300 mb-2">Findings and messages <span className="text-ink-500 tabular-nums">{board.notes.length}</span></h3>
          <ul className="space-y-2.5">
            {board.notes.map((n) => (
              <li key={n.id} className="flex gap-2 text-[12.5px]">
                <MessageSquare className="size-3.5 mt-0.5 shrink-0 text-ink-500" />
                <div className="min-w-0">
                  <div className="text-[11.5px] text-ink-400">{n.by.name}{n.to ? ` to ${n.to}` : ''}</div>
                  <div className="text-ink-100 whitespace-pre-wrap break-words">{n.text}</div>
                </div>
              </li>
            ))}
          </ul>
        </section>
      )}
    </div>
  );
}
