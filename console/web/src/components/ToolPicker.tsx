import clsx from 'clsx';
import { Blocks, ChevronDown, ChevronRight, Search, X } from 'lucide-react';
import { useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { useApp } from '@/lib/store';
import type { ToolInfo } from '@/lib/types';
import { toolChipLabel, toolIcon } from '@/canvas/meta';

/**
 * Pick an agent's (or a skill's) tools: built-in tools as a grid, MCP servers as groups that can be enabled
 * whole ("mcp__<server>__*", which also covers tools the server adds later) or tool by tool.
 */
export function ToolPicker({ value, onChange, accent = 'cyan' }: { value: string[]; onChange: (v: string[]) => void; accent?: 'cyan' | 'lav' }) {
  const tools = useApp((s) => s.tools);
  const builtin = tools.filter((t) => !t.server);
  const servers = useMemo(() => {
    const m = new Map<string, { slug: string; name: string; tools: ToolInfo[] }>();
    for (const t of tools) if (t.server) (m.get(t.server.slug) || m.set(t.server.slug, { slug: t.server.slug, name: t.server.name, tools: [] }).get(t.server.slug)!).tools.push(t);
    return [...m.values()];
  }, [tools]);
  const known = new Set([...tools.map((t) => t.name), ...servers.map((s) => `mcp__${s.slug}__*`)]);
  const stale = value.filter((v) => !known.has(v));
  const on = (n: string) => value.includes(n);
  const toggle = (n: string) => onChange(on(n) ? value.filter((x) => x !== n) : [...value, n]);
  const onCls = accent === 'cyan' ? 'border-cyan-400/30 bg-cyan-400/[0.07] text-cyan-100' : 'border-lav-400/50 bg-lav-400/10 text-ink-50';

  return (
    <div className="space-y-2.5">
      <div className="grid grid-cols-2 gap-1.5">
        {builtin.map((t) => {
          const TI = toolIcon(t.name);
          return (
            <button key={t.name} title={t.description} onClick={() => toggle(t.name)} className={clsx('flex items-center gap-2 rounded-lg border px-2.5 py-2 text-[12px] text-left transition', on(t.name) ? onCls : 'border-white/[0.06] text-ink-300 hover:text-ink-100')}>
              <TI className="size-3.5 shrink-0" />
              <span className="truncate">{t.label}</span>
              {t.category === 'security' && <span className="ml-auto text-[9px] uppercase text-ink-400">sec</span>}
              {t.category === 'host' && <span className="ml-auto text-[9px] uppercase text-warn/80">host</span>}
            </button>
          );
        })}
      </div>

      {servers.map((s) => (
        <ServerGroup key={s.slug} server={s} value={value} onChange={onChange} onCls={onCls} />
      ))}
      {!servers.length && (
        <Link to="/mcp" className="flex items-center gap-2 rounded-lg border border-dashed border-white/[0.08] px-2.5 py-2 text-[11.5px] text-ink-400 hover:text-ink-100">
          <Blocks className="size-3.5" /> Connect MCP servers (HeyGen, GitHub, Notion, local tools…) to give agents more tools
        </Link>
      )}
      {stale.length > 0 && (
        <div className="flex flex-wrap gap-1">
          {stale.map((n) => (
            <span key={n} title="Not available right now (server disabled, disconnected or removed)" className="inline-flex items-center gap-1 rounded-md border border-warn/20 bg-warn/[0.06] px-1.5 py-0.5 text-[10.5px] text-warn/90">
              {toolChipLabel(n)}
              <button onClick={() => onChange(value.filter((x) => x !== n))}>
                <X className="size-3" />
              </button>
            </span>
          ))}
        </div>
      )}
    </div>
  );
}

function ServerGroup({ server, value, onChange, onCls }: { server: { slug: string; name: string; tools: ToolInfo[] }; value: string[]; onChange: (v: string[]) => void; onCls: string }) {
  const [open, setOpen] = useState(false);
  const [q, setQ] = useState('');
  const wild = `mcp__${server.slug}__*`;
  const all = value.includes(wild);
  const picked = server.tools.filter((t) => value.includes(t.name)).length;
  const prefix = `mcp__${server.slug}__`;
  const setAll = (v: boolean) => onChange(v ? [...value.filter((x) => !x.startsWith(prefix)), wild] : value.filter((x) => x !== wild));
  const shown = server.tools.filter((t) => !q || `${t.label} ${t.description}`.toLowerCase().includes(q.toLowerCase())).slice(0, 200);
  return (
    <div className={clsx('rounded-lg border', all || picked ? onCls.split(' ').filter((c) => c.startsWith('border')).join(' ') : 'border-white/[0.06]')}>
      <div className="flex items-center gap-2 px-2.5 py-2">
        <button onClick={() => setOpen((o) => !o)} className="flex items-center gap-1.5 min-w-0 flex-1 text-left">
          {open ? <ChevronDown className="size-3 text-ink-400" /> : <ChevronRight className="size-3 text-ink-400" />}
          <Blocks className="size-3.5 text-lav-300 shrink-0" />
          <span className="text-[12px] text-ink-100 truncate">{server.name}</span>
          <span className="text-[10.5px] text-ink-400 shrink-0">{all ? `all ${server.tools.length}` : picked ? `${picked}/${server.tools.length}` : `${server.tools.length} tools`}</span>
        </button>
        <button onClick={() => setAll(!all)} className={clsx('h-6 px-2 rounded-md text-[11px] border transition', all ? onCls : 'border-white/[0.08] text-ink-300 hover:text-ink-100')}>
          {all ? 'All tools on' : 'Use all'}
        </button>
      </div>
      {open && (
        <div className="border-t border-white/[0.05] p-2 space-y-1.5">
          <div className="flex items-center gap-1.5 rounded-md bg-white/[0.04] border border-white/[0.05] px-2 h-7">
            <Search className="size-3 text-ink-400" />
            <input value={q} onChange={(e) => setQ(e.target.value)} placeholder={`Filter ${server.tools.length} tools`} className="bg-transparent outline-none text-[12px] flex-1 min-w-0" />
          </div>
          <div className="max-h-56 overflow-auto space-y-0.5">
            {shown.map((t) => {
              const checked = all || value.includes(t.name);
              return (
                <label key={t.name} title={t.description} className={clsx('flex items-start gap-2 rounded px-1.5 py-1 text-[11.5px]', all ? 'opacity-60' : 'hover:bg-white/[0.03] cursor-pointer')}>
                  <input type="checkbox" className="mt-0.5 accent-[#b79cff]" disabled={all} checked={checked} onChange={() => onChange(value.includes(t.name) ? value.filter((x) => x !== t.name) : [...value, t.name])} />
                  <span className="min-w-0">
                    <span className="block font-mono text-ink-100 truncate">{t.label}</span>
                    <span className="block text-ink-400 line-clamp-1">{t.description.replace(/^\[[^\]]*\]\s*/, '')}</span>
                  </span>
                </label>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}
