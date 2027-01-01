/** What a workflow watches (trigger mode "event"). Shared with the web app: no Node imports. */
export interface EventTrigger {
  /** web = a feed, a JSON list or a page; folder = files on this machine; tool = any reading tool (mail, issues, a database…). */
  source: 'web' | 'folder' | 'tool';
  url?: string;
  path?: string;
  /** Files to react to, e.g. *.pdf (all when empty). */
  pattern?: string;
  tool?: string;
  args?: Record<string, unknown>;
  everyMinutes?: number;
  /** Most runs in 24 hours; what comes after waits for the next day. */
  maxPerDay?: number;
}
export const EVENT_DEFAULTS = { everyMinutes: 10, maxPerDay: 24 };
export const eventEvery = (e?: EventTrigger | null) => Math.min(1440, Math.max(1, Math.round(Number(e?.everyMinutes)) || EVENT_DEFAULTS.everyMinutes));
export const eventCap = (e?: EventTrigger | null) => Math.min(500, Math.max(1, Math.round(Number(e?.maxPerDay)) || EVENT_DEFAULTS.maxPerDay));

export function cleanEvent(raw: any): EventTrigger | null {
  if (!raw || !['web', 'folder', 'tool'].includes(raw.source)) return null;
  const s = (v: unknown, max: number) => (typeof v === 'string' && v.trim() ? v.trim().slice(0, max) : undefined);
  const e: EventTrigger = { source: raw.source, everyMinutes: eventEvery(raw), maxPerDay: eventCap(raw) };
  if (e.source === 'web') e.url = s(raw.url, 2000);
  if (e.source === 'folder') Object.assign(e, { path: s(raw.path, 1000), pattern: s(raw.pattern, 200) });
  if (e.source === 'tool') Object.assign(e, { tool: s(raw.tool, 120), args: raw.args && typeof raw.args === 'object' && !Array.isArray(raw.args) ? raw.args : {} });
  return e;
}

export function describeEvent(e?: EventTrigger | null): string {
  if (!e) return 'Nothing to watch yet';
  const every = eventEvery(e);
  const often = every % 60 === 0 ? (every === 60 ? 'every hour' : every === 1440 ? 'once a day' : `every ${every / 60} hours`) : every === 1 ? 'every minute' : `every ${every} minutes`;
  const what = e.source === 'web' ? `something new at ${(e.url || '…').replace(/^https?:\/\//, '')}`
    : e.source === 'folder' ? `new or changed ${e.pattern || 'files'} in ${e.path || '…'}`
    : `something new from ${(e.tool || '…').replace(/^mcp__([a-z0-9_]+)__/, '$1 · ')}`;
  return `When there is ${what} (checked ${often})`;
}
