import clsx from 'clsx';
import { describeSchedule, nextRun, weekDays, WEEK, type Every, type Schedule } from '@shared/schedule.ts';
import { Select } from './ui';
import { fmtDay } from '@/lib/format';

const OPTIONS: { value: Every; label: string }[] = [
  { value: 'once', label: 'Once' },
  { value: 'interval', label: 'Every N minutes' },
  { value: 'hourly', label: 'Hourly' },
  { value: 'daily', label: 'Daily' },
  { value: 'weekdays', label: 'Weekdays (Mon–Fri)' },
  { value: 'weekly', label: 'Weekly' },
  { value: 'monthly', label: 'Monthly' },
];

const pad = (n: number) => String(n).padStart(2, '0');
const localInput = (t: number) => {
  const d = new Date(t);
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
};

export function fmtWhen(t: number | null | undefined): string {
  if (!t) return '—';
  return fmtDay(t, { weekday: 'short', day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit', hour12: false });
}

/** "in 3h 20m", "in 2 days", "overdue". */
export function fmtIn(t: number | null | undefined, now = Date.now()): string {
  if (!t) return '';
  const s = Math.round((t - now) / 1000);
  if (s <= 30) return 'any moment';
  const m = Math.round(s / 60);
  if (m < 60) return `in ${m} min`;
  const h = Math.floor(m / 60);
  if (h < 24) return `in ${h}h${m % 60 ? ` ${m % 60}m` : ''}`;
  const d = Math.round(h / 24);
  return `in ${d} day${d === 1 ? '' : 's'}`;
}

/** Edits a schedule; `compact` drops the summary line (the caller shows its own). */
export function ScheduleEditor({ value, onChange, compact }: { value: Schedule | undefined; onChange: (s: Schedule) => void; compact?: boolean }) {
  const s: Schedule = value || { every: 'daily', time: '09:00' };
  const every = s.every || 'daily';
  const set = (patch: Partial<Schedule>) => onChange({ ...s, ...patch });
  const switchTo = (e: Every) => {
    const next: Schedule = { every: e, time: s.time || '09:00' };
    if (e === 'once') next.at = s.at || localInput(Date.now() + 60 * 60_000);
    if (e === 'interval') next.minutes = s.minutes || 60;
    if (e === 'weekly') next.days = weekDays(s);
    if (e === 'monthly') next.dayOfMonth = s.dayOfMonth || 1;
    onChange(next);
  };
  const days = weekDays(s);
  const next = nextRun(s);

  return (
    <div className="space-y-2.5">
      <div className="grid grid-cols-2 gap-2">
        <Select value={every} onChange={(v) => switchTo(v as Every)} options={OPTIONS} />
        {every === 'once' ? (
          <input type="datetime-local" className="field" value={s.at || ''} onChange={(e) => set({ at: e.target.value })} />
        ) : every === 'interval' ? (
          <div className="relative">
            <input type="number" min={1} max={10080} className="field pe-12" value={s.minutes || 60} onChange={(e) => set({ minutes: Math.max(1, Number(e.target.value) || 1) })} />
            <span className="absolute right-3 top-1/2 -translate-y-1/2 text-[11.5px] text-ink-400">min</span>
          </div>
        ) : every === 'hourly' ? (
          <div className="relative">
            <input type="number" min={0} max={59} className="field ps-7" value={Number((s.time || '00:00').split(':')[1]) || 0} onChange={(e) => set({ time: `00:${pad(Math.min(59, Math.max(0, Number(e.target.value) || 0)))}` })} />
            <span className="absolute left-3 top-1/2 -translate-y-1/2 text-[12px] text-ink-400">:</span>
          </div>
        ) : (
          <input type="time" className="field" value={s.time || '09:00'} onChange={(e) => set({ time: e.target.value })} />
        )}
      </div>
      {every === 'weekly' && (
        <div className="flex gap-1">
          {WEEK.map((d) => {
            const on = days.includes(d);
            return (
              <button
                key={d}
                type="button"
                onClick={() => {
                  const nextDays = on ? days.filter((x) => x !== d) : [...days, d];
                  if (nextDays.length) set({ days: nextDays, day: undefined });
                }}
                className={clsx('flex-1 h-7 rounded-md text-[11px] font-medium transition', on ? 'bg-acc-400 text-ink-950' : 'bg-ink-750 text-ink-300 hover:text-ink-100')}
              >
                {d}
              </button>
            );
          })}
        </div>
      )}
      {every === 'monthly' && (
        <div className="flex items-center gap-2 text-[12px] text-ink-300">
          On day
          <input type="number" min={1} max={31} className="field !w-20" value={s.dayOfMonth || 1} onChange={(e) => set({ dayOfMonth: Math.min(31, Math.max(1, Number(e.target.value) || 1)) })} />
          of every month
        </div>
      )}
      {!compact && (
        <div className="text-[11.5px] text-ink-400 leading-relaxed">
          {describeSchedule(s)} ·{' '}
          {next ? (
            <>
              next run <span className="text-ink-200">{fmtWhen(next)}</span> ({fmtIn(next)})
            </>
          ) : (
            <span className="text-warn">{every === 'once' ? 'that time has passed' : 'never'}</span>
          )}
        </div>
      )}
    </div>
  );
}
