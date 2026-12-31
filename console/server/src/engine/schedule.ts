/**
 * Schedule maths, shared by the server scheduler and the web UI (imported there as @shared/schedule.ts).
 * Times are wall-clock times in the server's local time zone.
 */

export type Every = 'once' | 'interval' | 'hourly' | 'daily' | 'weekdays' | 'weekly' | 'monthly';

export interface Schedule {
  every?: Every;
  /** "HH:MM" for daily, weekdays, weekly and monthly; for hourly only the minutes count. */
  time?: string;
  /** weekly: the days it runs on ("Mon"…"Sun"). */
  days?: string[];
  /** Older single-day weekly schedules. */
  day?: string;
  /** interval: minutes between runs. */
  minutes?: number;
  /** once: local date and time, "YYYY-MM-DDTHH:MM". */
  at?: string;
  /** monthly: day of the month, 1–31 (clamped to the month's length). */
  dayOfMonth?: number;
}

export const DAYS = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'] as const;
export const WEEK = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'] as const;
const WORKDAYS = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri'];

const hm = (time?: string): [number, number] => {
  const [h, m] = String(time || '09:00').split(':').map(Number);
  return [Number.isFinite(h) ? h : 9, Number.isFinite(m) ? m : 0];
};

export function weekDays(s: Schedule): string[] {
  if (s.every === 'weekdays') return WORKDAYS;
  const days = (s.days?.length ? s.days : [s.day || 'Mon']).filter((d) => (DAYS as readonly string[]).includes(d));
  return days.length ? days : ['Mon'];
}

/** Parse "YYYY-MM-DDTHH:MM" (or any Date-parsable string) as local time. */
export function parseAt(at?: string): number | null {
  if (!at) return null;
  const m = at.match(/^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2})/);
  const t = m ? new Date(+m[1], +m[2] - 1, +m[3], +m[4], +m[5]).getTime() : new Date(at).getTime();
  return Number.isFinite(t) ? t : null;
}

/** Next time the schedule fires strictly after `from`, or null if it never will again. */
export function nextRun(schedule: Schedule | undefined | null, from = Date.now()): number | null {
  if (!schedule) return null;
  const every = schedule.every || 'daily';
  if (every === 'once') {
    const t = parseAt(schedule.at);
    return t !== null && t > from ? t : null;
  }
  if (every === 'interval') return from + Math.max(1, Number(schedule.minutes) || 60) * 60_000;
  const [h, m] = hm(schedule.time);
  const d = new Date(from);
  if (every === 'hourly') {
    d.setMinutes(m, 0, 0);
    if (d.getTime() <= from) d.setHours(d.getHours() + 1);
    return d.getTime();
  }
  if (every === 'monthly') {
    const want = Math.min(31, Math.max(1, Number(schedule.dayOfMonth) || 1));
    for (let i = 0; i < 3; i++) {
      const y = d.getFullYear();
      const mo = d.getMonth() + i;
      const last = new Date(y, mo + 1, 0).getDate();
      const t = new Date(y, mo, Math.min(want, last), h, m, 0, 0).getTime();
      if (t > from) return t;
    }
    return null;
  }
  d.setHours(h, m, 0, 0);
  if (every === 'daily') {
    if (d.getTime() <= from) d.setDate(d.getDate() + 1);
    return d.getTime();
  }
  // weekly / weekdays: the first matching day within the next 8 days
  const days = new Set(weekDays(schedule));
  for (let i = 0; i < 8; i++) {
    const c = new Date(d);
    c.setDate(d.getDate() + i);
    if (days.has(DAYS[c.getDay()]) && c.getTime() > from) return c.getTime();
  }
  return null;
}

const pad = (n: number) => String(n).padStart(2, '0');
const ord = (n: number) => `${n}${n % 10 === 1 && n !== 11 ? 'st' : n % 10 === 2 && n !== 12 ? 'nd' : n % 10 === 3 && n !== 13 ? 'rd' : 'th'}`;

/** Human description, e.g. "Every weekday at 08:00". */
export function describeSchedule(s: Schedule | undefined | null): string {
  if (!s) return 'Not scheduled';
  const [h, m] = hm(s.time);
  const at = `${pad(h)}:${pad(m)}`;
  switch (s.every || 'daily') {
    case 'once': {
      const t = parseAt(s.at);
      return t ? `Once, ${new Date(t).toLocaleString('en-GB', { weekday: 'short', day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit', hour12: false })}` : 'Once (no date set)';
    }
    case 'interval': {
      const n = Math.max(1, Number(s.minutes) || 60);
      return n % 60 === 0 ? `Every ${n / 60 === 1 ? 'hour' : `${n / 60} hours`}` : `Every ${n} min`;
    }
    case 'hourly':
      return `Every hour at :${pad(m)}`;
    case 'daily':
      return `Every day at ${at}`;
    case 'weekdays':
      return `Every weekday at ${at}`;
    case 'monthly':
      return `Monthly on the ${ord(Math.min(31, Math.max(1, Number(s.dayOfMonth) || 1)))} at ${at}`;
    default: {
      const days = weekDays(s);
      const sorted = WEEK.filter((d) => days.includes(d));
      return `Every ${sorted.length === 7 ? 'day' : sorted.join(', ')} at ${at}`;
    }
  }
}
