import { describeSchedule, nextRun, type Schedule } from '@shared/schedule.ts';

export { nextRun, describeSchedule };

/** "Every weekday at 08:00 · next Mon 9 Dec, 08:00" for trigger cards. */
export function nextRunPreview(schedule: Schedule | undefined): string {
  const t = nextRun(schedule);
  if (!t) return '—';
  return new Date(t).toLocaleString(undefined, { weekday: 'short', day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit', hour12: false });
}
