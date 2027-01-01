import { EVENT_DEFAULTS, type EventTrigger } from '@shared/event-trigger.ts';
import { useEffect, useState } from 'react';
import { useApp } from '@/lib/store';
import { Segmented } from './ui';

const HINT = {
  web: 'A feed (RSS or Atom), an address that answers with a JSON list, or any page: a run starts for each new entry, or when the page text changes.',
  folder: 'Files on the computer NeuroSploit runs on. A run starts when a file appears or changes, once it is completely written.',
  tool: 'Any tool that lists or searches: your mail, issues, a database. A run starts for each new thing it returns. Tools that change things cannot be watched.',
};

/** What a workflow watches, and how often. */
export function EventEditor({ value, onChange }: { value?: EventTrigger | null; onChange: (e: EventTrigger) => void }) {
  const e: EventTrigger = value || { source: 'web' };
  const set = (p: Partial<EventTrigger>) => onChange({ ...e, ...p });
  const tools = useApp((s) => s.tools);
  const [args, setArgs] = useState(() => JSON.stringify(e.args || {}, null, 2));
  const [bad, setBad] = useState(false);
  useEffect(() => setArgs(JSON.stringify(e.args || {}, null, 2)), [e.tool]);
  return (
    <div className="space-y-3">
      <Segmented value={e.source} onChange={(source) => set({ source })} options={[{ value: 'web', label: 'Web' }, { value: 'folder', label: 'Folder' }, { value: 'tool', label: 'Tool' }]} />
      <div className="text-[11.5px] text-ink-400">{HINT[e.source]}</div>
      {e.source === 'web' && <L label="Address"><input className="field mt-1" value={e.url || ''} onChange={(x) => set({ url: x.target.value })} placeholder="https://example.com/feed.xml" spellCheck={false} /></L>}
      {e.source === 'folder' && (
        <div className="grid grid-cols-[1fr_110px] gap-2">
          <L label="Folder"><input className="field mt-1 font-mono !text-[12px]" value={e.path || ''} onChange={(x) => set({ path: x.target.value })} placeholder="~/Documents/Invoices" spellCheck={false} /></L>
          <L label="Files"><input className="field mt-1 font-mono !text-[12px]" value={e.pattern || ''} onChange={(x) => set({ pattern: x.target.value || undefined })} placeholder="*.pdf" spellCheck={false} /></L>
        </div>
      )}
      {e.source === 'tool' && (
        <>
          <L label="Tool">
            <select className="field mt-1" value={e.tool || ''} onChange={(x) => set({ tool: x.target.value })}>
              <option value="">Choose a tool…</option>
              {tools.map((t) => <option key={t.name} value={t.name}>{t.server ? `${t.server.name} · ${t.label}` : t.label}</option>)}
            </select>
          </L>
          <L label="What to ask it (JSON)">
            <textarea className="field mt-1 font-mono !text-[12px]" rows={3} value={args} spellCheck={false}
              onChange={(x) => {
                setArgs(x.target.value);
                try {
                  set({ args: JSON.parse(x.target.value || '{}') });
                  setBad(false);
                } catch {
                  setBad(true);
                }
              }}
            />
          </L>
          {bad && <div className="text-[11.5px] text-bad">This is not valid JSON yet; the last valid version is kept.</div>}
        </>
      )}
      <div className="grid grid-cols-2 gap-2">
        <L label="Check every (minutes)"><input className="field mt-1" type="number" min={1} max={1440} placeholder={String(EVENT_DEFAULTS.everyMinutes)} value={e.everyMinutes ?? ''} onChange={(x) => set({ everyMinutes: x.target.value ? Number(x.target.value) : undefined })} /></L>
        <L label="Most runs a day"><input className="field mt-1" type="number" min={1} max={500} placeholder={String(EVENT_DEFAULTS.maxPerDay)} value={e.maxPerDay ?? ''} onChange={(x) => set({ maxPerDay: x.target.value ? Number(x.target.value) : undefined })} /></L>
      </div>
      <div className="text-[11.5px] text-ink-500">The first check only learns what is already there.</div>
    </div>
  );
}
const L = ({ label, children }: { label: string; children: React.ReactNode }) => <label className="block text-[11px] text-ink-400">{label}{children}</label>;
