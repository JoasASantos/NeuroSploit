import clsx from 'clsx';
import { AlertTriangle, Check, ChevronDown, ChevronRight, ExternalLink, KeyRound, Loader2, LogIn, LogOut, Pencil, Plus, RefreshCw, Search, Trash2 } from 'lucide-react';
import { useCallback, useEffect, useRef, useState } from 'react';
import { api } from '@/lib/api';
import { useApp } from '@/lib/store';
import type { McpAuth, McpConfig, McpPreset, McpServer, McpTransport, PresetGroup } from '@/lib/types';
import { PageHeader } from '@/components/Shell';
import { McpLogo } from '@/components/logos';
import { McpGenerator } from '@/components/McpGenerator';
import { Button, Modal, Segmented, Toggle, toast } from '@/components/ui';

const TRANSPORT_LABEL: Record<McpTransport, string> = { stdio: 'stdio', http: 'Streamable HTTP', sse: 'HTTP + SSE' };
const AUTH_LABEL: Record<McpAuth, string> = { none: 'No auth', bearer: 'Token', oauth: 'OAuth' };

export function McpServersPage() {
  const [servers, setServers] = useState<McpServer[] | null>(null);
  const [presets, setPresets] = useState<McpPreset[]>([]);
  const [groups, setGroups] = useState<PresetGroup[]>([]);
  const [hostExec, setHostExec] = useState(false);
  /*
   * What this machine already has.
   *
   * A catalogue of forty servers is forty guesses until something looks. The answer only marks a card and
   * never changes one: an operator who wants Burp configured before Burp is running should be able to
   * say so, and a detector that decided for them would be wrong the first time they set one up.
   */
  const [detected, setDetected] = useState<Record<string, { where?: string }>>({});
  const [editing, setEditing] = useState<{ preset?: McpPreset; server?: McpServer } | null>(null);
  const [making, setMaking] = useState(false);
  const refreshTools = useApp((s) => s.refreshTools);

  const load = useCallback(async () => {
    const [list, meta] = await Promise.all([api.get<McpServer[]>('/mcp/servers'), api.get<{ presets: McpPreset[]; groups: PresetGroup[]; hostExec: boolean }>('/mcp/presets')]);
    setServers(list);
    setPresets(meta.presets);
    setGroups(meta.groups || []);
    setHostExec(meta.hostExec);
    void api
      .get<{ detected: Record<string, { where?: string }> }>('/mcp/presets/detect')
      .then((d) => setDetected(d.detected || {}))
      .catch(() => setDetected({}));
  }, []);
  useEffect(() => {
    load().catch((e) => toast(e.message, 'error'));
  }, [load]);
  // The OAuth popup reports back when the sign-in finished.
  useEffect(() => {
    const onMsg = (e: MessageEvent) => {
      if (e.origin !== location.origin || e.data?.type !== 'neurosploit-mcp-oauth') return;
      if (e.data.ok) toast('Server connected', 'ok');
      load().then(refreshTools);
    };
    window.addEventListener('message', onMsg);
    return () => window.removeEventListener('message', onMsg);
  }, [load, refreshTools]);

  const replace = (s: McpServer) => {
    setServers((l) => (l || []).map((x) => (x.id === s.id ? s : x)));
    refreshTools();
  };

  return (
    <div className="h-full overflow-auto">
      <div className="max-w-[1040px] mx-auto px-8 py-9">
        <PageHeader
          title="MCP servers"
          sub="Give agents the tools of Model Context Protocol servers — remote (Streamable HTTP or SSE, with OAuth or a token) or local programs over stdio. API models call them through native tool calling; CLI models through NeuroSploit’s tool protocol, and Claude Code runs them with its own MCP client."
        />

        {servers === null ? (
          <div className="py-16 grid place-items-center">
            <Loader2 className="size-5 animate-spin text-acc-400" />
          </div>
        ) : (
          servers.length > 0 && (
            <div className="space-y-2.5 mb-10">
              {servers.map((s) => (
                <ServerCard key={s.id} s={s} preset={presets.find((p) => p.key === s.preset)} onChange={replace} onEdit={() => setEditing({ server: s })} onDelete={async () => {
                  await api.del(`/mcp/servers/${s.id}`);
                  setServers((l) => (l || []).filter((x) => x.id !== s.id));
                  refreshTools();
                  toast(`${s.name} removed`, 'ok');
                }} />
              ))}
            </div>
          )
        )}

        <div className="text-[11px] uppercase tracking-[0.14em] text-ink-400">Ready-made servers</div>
        <div className="text-[12px] text-ink-400 mt-1 mb-3">Servers NeuroSploit already knows how to connect: pick one, then sign in or paste its key.</div>
        {groups.map((g) => {
          const items = presets.filter((p) => !p.custom && (p.group ?? 'tools') === g.key);
          if (!items.length) return null;
          return (
            <div key={g.key} className="mb-6">
              <div className="text-[12.5px] font-medium text-ink-100">{g.label}</div>
              <div className="text-[12px] text-ink-400 mt-0.5 mb-2.5">{g.blurb}</div>
              <div className="grid grid-cols-3 gap-2.5">
                {items.map((p) => <PresetCard key={p.key} p={p} hostExec={hostExec} found={detected[p.key]} onPick={() => setEditing({ preset: p })} />)}
              </div>
            </div>
          );
        })}
        <div className="mt-8 rounded-xl border border-edge/[0.07] bg-ink-800/60 p-4 flex items-center gap-4">
          <div className="flex-1">
            <div className="text-[13.5px] font-medium text-ink-50">Make a server from an API <span className="text-[11px] font-normal text-ink-400 ms-1">Beta</span></div>
            <div className="text-[12px] text-ink-300 mt-1">From an OpenAPI file, documentation or the code of a project. Every tool is tested before you use it.</div>
          </div>
          <Button icon={<Plus className="size-3.5" />} onClick={() => setMaking(true)}>Make a server</Button>
        </div>
        <div className="mt-8 rounded-xl border border-dashed border-edge/[0.1] p-4">
          <div className="text-[11px] uppercase tracking-[0.14em] text-ink-400">Add your own server</div>
          <div className="text-[12px] text-ink-400 mt-1 mb-3">Any other MCP server: paste its URL, or the command that starts it on this machine. You can give it a logo too.</div>
          <div className="grid grid-cols-3 gap-2.5">
            {presets.filter((p) => p.custom).map((p) => <PresetCard key={p.key} p={p} hostExec={hostExec} onPick={() => setEditing({ preset: p })} />)}
          </div>
        </div>
      </div>
      {making && (
        <McpGenerator
          hostExec={hostExec}
          onClose={() => setMaking(false)}
          onAdded={async (s, warning) => {
            setMaking(false);
            await load();
            refreshTools();
            toast(warning ? `Added, but connecting failed: ${warning}` : `${s.name}: ${s.tools.length} tools available`, warning ? 'error' : 'ok');
          }}
        />
      )}
      {editing && (
        <ServerForm
          preset={editing.preset}
          server={editing.server}
          hostExec={hostExec}
          onClose={() => setEditing(null)}
          onSaved={async (s, warning) => {
            setEditing(null);
            await load();
            refreshTools();
            if (s.auth === 'oauth' && !s.connectedWithOAuth) toast(`${s.name} saved — click Sign in to connect it`, 'info');
            else toast(warning ? `Saved, but connecting failed: ${warning}` : `${s.name}: ${s.tools.length} tools available`, warning ? 'error' : 'ok');
          }}
        />
      )}
    </div>
  );
}

function PresetCard({ p, hostExec, found, onPick }: { p: McpPreset; hostExec: boolean; found?: { where?: string }; onPick: () => void }) {
  const blocked = p.transport === 'stdio' && !hostExec;
  return (
    <button
      disabled={blocked}
      onClick={onPick}
      title={blocked ? 'Local (stdio) servers run programs on the NeuroSploit host: only the instance owner can add them' : found?.where}
      className={clsx(
        'text-left rounded-xl border p-3.5 transition',
        blocked ? 'border-edge/[0.04] opacity-50 cursor-not-allowed' : found ? 'border-ok/25 bg-ok/[0.04] hover:border-ok/40' : 'border-edge/[0.07] bg-ink-800/60 hover:border-edge/[0.14]',
      )}
    >
      <div className="flex items-center gap-2">
        <McpLogo icon={p.logo} glyph={p.icon} name={p.custom ? p.label.replace(/^Custom\s*/, '') || 'MCP' : p.label} color={p.color} />
        <span className="text-[13.5px] font-medium text-ink-50">{p.label}</span>
        {found && (
          <span className="ms-auto inline-flex shrink-0 items-center gap-1 rounded bg-ok/10 px-1.5 py-0.5 text-[10px] uppercase tracking-[0.08em] text-ok">
            <Check className="size-2.5" /> here
          </span>
        )}
      </div>
      <div className="text-[11.5px] text-ink-300 mt-2 leading-snug line-clamp-2 min-h-[30px]">{p.blurb}</div>
      <div className="mt-2 flex gap-1">
        <Tag>{TRANSPORT_LABEL[p.transport]}</Tag>
        {p.auth !== 'none' && <Tag>{AUTH_LABEL[p.auth]}</Tag>}
      </div>
    </button>
  );
}

/** Shrink an uploaded image to a 128 px PNG data URL (logos stay small in the database). */
function logoFromFile(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const url = URL.createObjectURL(file);
    const img = new Image();
    img.onload = () => {
      const scale = Math.min(1, 128 / Math.max(img.width, img.height));
      const c = document.createElement('canvas');
      c.width = Math.max(1, Math.round(img.width * scale));
      c.height = Math.max(1, Math.round(img.height * scale));
      c.getContext('2d')!.drawImage(img, 0, 0, c.width, c.height);
      URL.revokeObjectURL(url);
      resolve(c.toDataURL('image/png'));
    };
    img.onerror = () => {
      URL.revokeObjectURL(url);
      reject(new Error('That file is not an image NeuroSploit can read'));
    };
    img.src = url;
  });
}

const Tag = ({ children, className }: { children: React.ReactNode; className?: string }) => (
  <span className={clsx('inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[10.5px] bg-edge/[0.05] text-ink-300', className)}>{children}</span>
);

function ServerCard({ s, preset, onChange, onEdit, onDelete }: { s: McpServer; preset?: McpPreset; onChange: (s: McpServer) => void; onEdit: () => void; onDelete: () => void }) {
  const [busy, setBusy] = useState<string | null>(null);
  const [open, setOpen] = useState(false);
  const [q, setQ] = useState('');
  const [confirm, setConfirm] = useState(false);

  const act = async (key: string, fn: () => Promise<void>) => {
    setBusy(key);
    try {
      await fn();
    } catch (e: any) {
      toast(e.message, 'error');
    } finally {
      setBusy(null);
    }
  };
  const refresh = () => act('refresh', async () => {
    const r = await api.post<McpServer>(`/mcp/servers/${s.id}/refresh`);
    onChange(r);
    if (r.status === 'ok') toast(`${r.name}: ${r.tools.length} tools`, 'ok');
    else toast(r.error || 'Could not connect', 'error');
  });
  const signIn = () => act('oauth', async () => {
    // Open the window now (in the click) so popup blockers allow it; point it at the sign-in page once known.
    const w = window.open('about:blank', 'neurosploit-mcp-oauth', 'width=560,height=720');
    try {
      const r = await api.post<{ url?: string; authorized?: boolean }>(`/mcp/servers/${s.id}/oauth/start`, { origin: location.origin });
      if (r.authorized) {
        w?.close();
        const fresh = await api.post<McpServer>(`/mcp/servers/${s.id}/refresh`);
        onChange(fresh);
        toast(`${s.name} connected`, 'ok');
      } else if (r.url) {
        if (w) w.location.href = r.url;
        else window.location.href = r.url;
        toast('Finish signing in in the window that opened', 'info');
      }
    } catch (e) {
      w?.close();
      throw e;
    }
  });
  const signOut = () => act('signout', async () => onChange(await api.post<McpServer>(`/mcp/servers/${s.id}/oauth/disconnect`)));
  const patch = (body: Partial<McpServer>) => act('patch', async () => onChange(await api.patch<McpServer>(`/mcp/servers/${s.id}`, body)));

  const status = {
    ok: { cls: 'text-ok bg-ok/10', icon: <Check className="size-3" />, text: `${s.tools.length - s.disabledTools.filter((d) => s.tools.some((t) => t.name === d)).length} tools` },
    needs_auth: { cls: 'text-warn bg-warn/10', icon: <LogIn className="size-3" />, text: 'Sign-in needed' },
    error: { cls: 'text-bad bg-bad/10', icon: <AlertTriangle className="size-3" />, text: 'Error' },
    unknown: { cls: 'text-ink-400 bg-edge/[0.04]', icon: null, text: s.tools.length ? `${s.tools.length} tools (cached)` : 'Not connected' },
  }[s.auth === 'oauth' && !s.connectedWithOAuth && s.status !== 'ok' ? 'needs_auth' : s.status];
  const shown = s.tools.filter((t) => !q || `${t.name} ${t.description}`.toLowerCase().includes(q.toLowerCase()));
  const where = s.transport === 'stdio' ? [s.config.command, ...(s.config.args || [])].join(' ') : s.config.url;

  return (
    <div className={clsx('rounded-xl border bg-ink-800/50', s.enabled ? 'border-edge/[0.07]' : 'border-edge/[0.04] opacity-70')}>
      <div className="flex items-center gap-3 p-3.5">
        <div className="size-10 rounded-xl grid place-items-center border border-edge/[0.06] bg-edge/[0.04] shrink-0">
          <McpLogo logo={s.logo} icon={preset?.logo} glyph={preset?.icon} name={s.name} color={preset?.color} size={40} />
        </div>
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-2 flex-wrap">
            <span className="text-[14px] font-medium text-ink-50">{s.name}</span>
            <span className={clsx('inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[10.5px] font-medium', status.cls)}>
              {status.icon} {status.text}
            </span>
            <Tag>{TRANSPORT_LABEL[s.transport]}</Tag>
            {s.auth !== 'none' && <Tag><KeyRound className="size-3" /> {AUTH_LABEL[s.auth]}</Tag>}
            <span className="font-mono text-[10.5px] text-ink-500">mcp__{s.slug}__*</span>
          </div>
          <div className="text-[11.5px] text-ink-400 font-mono truncate mt-0.5" title={where}>{where}</div>
          {s.error && s.status !== 'ok' && <div className="text-[11.5px] text-bad/90 mt-1 line-clamp-2">{s.error}</div>}
        </div>
        <div className="flex items-center gap-1.5 shrink-0">
          {s.auth === 'oauth' &&
            (s.connectedWithOAuth ? (
              <Button size="sm" variant="ghost" loading={busy === 'signout'} icon={<LogOut className="size-3.5" />} onClick={signOut}>
                Sign out
              </Button>
            ) : (
              <Button size="sm" variant="accent" loading={busy === 'oauth'} icon={<LogIn className="size-3.5" />} onClick={signIn}>
                Sign in
              </Button>
            ))}
          <Button size="sm" variant="ghost" loading={busy === 'refresh'} icon={<RefreshCw className="size-3.5" />} onClick={refresh}>
            {s.tools.length ? 'Reload' : 'Connect'}
          </Button>
          <button title="Edit" onClick={onEdit} className="size-7 grid place-items-center rounded-lg text-ink-400 hover:text-ink-50 hover:bg-edge/[0.05]">
            <Pencil className="size-3.5" />
          </button>
          {confirm ? (
            <button onClick={onDelete} onMouseLeave={() => setConfirm(false)} className="h-7 px-2 rounded-lg text-[11.5px] text-bad bg-bad/10">
              Remove?
            </button>
          ) : (
            <button title="Remove" onClick={() => setConfirm(true)} className="size-7 grid place-items-center rounded-lg text-ink-400 hover:text-bad hover:bg-edge/[0.05]">
              <Trash2 className="size-3.5" />
            </button>
          )}
          <Toggle checked={s.enabled} onChange={(v) => patch({ enabled: v })} />
        </div>
      </div>
      {s.tools.length > 0 && (
        <div className="border-t border-edge/[0.05]">
          <button onClick={() => setOpen((o) => !o)} className="w-full flex items-center gap-1.5 px-4 h-8 text-[11.5px] text-ink-300 hover:text-ink-100">
            {open ? <ChevronDown className="size-3" /> : <ChevronRight className="size-3" />} Tools {s.disabledTools.length ? `· ${s.disabledTools.length} turned off` : ''}
          </button>
          {open && (
            <div className="px-4 pb-3 space-y-2">
              <div className="flex items-center gap-2">
                <div className="flex items-center gap-1.5 rounded-md bg-edge/[0.04] border border-edge/[0.05] px-2 h-7 flex-1">
                  <Search className="size-3 text-ink-400" />
                  <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Filter tools" className="bg-transparent outline-none text-[12px] flex-1 min-w-0" />
                </div>
                <button onClick={() => patch({ disabledTools: [] })} className="text-[11px] text-ink-400 hover:text-ink-100">All on</button>
                <button onClick={() => patch({ disabledTools: s.tools.map((t) => t.name) })} className="text-[11px] text-ink-400 hover:text-ink-100">All off</button>
              </div>
              <div className="grid grid-cols-2 gap-x-4 gap-y-0.5 max-h-72 overflow-auto">
                {shown.map((t) => {
                  const off = s.disabledTools.includes(t.name);
                  return (
                    <label key={t.name} title={t.description} className="flex items-start gap-2 rounded px-1.5 py-1 hover:bg-edge/[0.03] cursor-pointer text-[11.5px]">
                      <input type="checkbox" className="mt-0.5 accent-[#45b4ff]" checked={!off} onChange={() => patch({ disabledTools: off ? s.disabledTools.filter((x) => x !== t.name) : [...s.disabledTools, t.name] })} />
                      <span className="min-w-0">
                        <span className={clsx('block font-mono truncate', off ? 'text-ink-500 line-through' : 'text-ink-100')}>{t.name}</span>
                        <span className="block text-ink-400 line-clamp-1">{t.description}</span>
                      </span>
                    </label>
                  );
                })}
              </div>
              <div className="text-[11px] text-ink-500">Turned-off tools are hidden from every agent. Fewer tools also means smaller prompts.</div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

// ---------------------------------------------------------------- add / edit

const toLines = (o?: Record<string, string>, sep = '=') => Object.entries(o || {}).map(([k, v]) => `${k}${sep}${v}`).join('\n');
function fromLines(text: string, sep: '=' | ':'): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of text.split('\n')) {
    const i = line.indexOf(sep);
    if (i <= 0) continue;
    const k = line.slice(0, i).trim();
    if (k) out[k] = line.slice(i + 1).trim();
  }
  return out;
}

function ServerForm({ preset, server, hostExec, onClose, onSaved }: { preset?: McpPreset; server?: McpServer; hostExec: boolean; onClose: () => void; onSaved: (s: McpServer, warning?: string) => void }) {
  const base: McpConfig = server?.config || preset?.config || {};
  const [name, setName] = useState(server?.name || (preset && !preset.key.startsWith('custom') ? preset.label : ''));
  const [transport, setTransport] = useState<McpTransport>(server?.transport || preset?.transport || 'http');
  const [authMode, setAuthMode] = useState<McpAuth>(server?.auth || preset?.auth || 'none');
  const [command, setCommand] = useState(base.command || '');
  const [args, setArgs] = useState((base.args || []).join('\n'));
  const [env, setEnv] = useState(toLines(base.env));
  const [cwd, setCwd] = useState(base.cwd || '');
  const [url, setUrl] = useState(base.url || '');
  const [token, setToken] = useState(base.token || '');
  const [headers, setHeaders] = useState(toLines(base.headers, ': '));
  const [timeout, setTimeoutSec] = useState(String(base.timeoutSec || ''));
  const [needs, setNeeds] = useState<Record<string, string>>({});
  const [logo, setLogo] = useState(server?.logo || '');
  const logoInput = useRef<HTMLInputElement>(null);
  const [saving, setSaving] = useState(false);

  const save = async () => {
    const envObj = fromLines(env, '=');
    let tok = token;
    const argList = args.split('\n').map((a) => a.trim()).filter(Boolean);
    for (const n of server ? [] : preset?.needs || []) {
      const v = needs[n.key]?.trim();
      if (!v) return toast(`${n.label} is required`, 'error');
      if (n.target === 'env') envObj[n.key] = v;
      else if (n.target === 'token') tok = v;
      else argList.push(v);
    }
    const config: McpConfig =
      transport === 'stdio'
        ? { command: command.trim(), args: argList, env: envObj, cwd: cwd.trim() || undefined }
        : { url: url.trim(), headers: fromLines(headers, ':'), token: authMode === 'bearer' ? tok : undefined };
    if (Number(timeout) > 0) config.timeoutSec = Math.round(Number(timeout));
    setSaving(true);
    try {
      if (server) onSaved(await api.patch<McpServer>(`/mcp/servers/${server.id}`, { name: name.trim(), transport, auth: transport === 'stdio' ? 'none' : authMode, config, logo: logo || null }));
      else {
        const r = await api.post<{ server: McpServer; warning?: string }>('/mcp/servers', { name: name.trim(), preset: preset?.key, transport, auth: transport === 'stdio' ? 'none' : authMode, config, logo: logo || undefined });
        onSaved(r.server, r.server.auth === 'oauth' ? undefined : r.warning);
      }
    } catch (e: any) {
      toast(e.message, 'error');
    } finally {
      setSaving(false);
    }
  };

  return (
    <Modal
      open
      onClose={onClose}
      width={600}
      title={server ? `Edit ${server.name}` : `Add ${preset?.label || 'MCP server'}`}
      footer={
        <>
          {preset?.docs && (
            <a href={preset.docs} target="_blank" rel="noreferrer" className="me-auto self-center text-[12px] text-ink-400 hover:text-ink-100 inline-flex items-center gap-1">
              Docs <ExternalLink className="size-3" />
            </a>
          )}
          <Button variant="ghost" onClick={onClose}>Cancel</Button>
          <Button variant="primary" loading={saving} icon={<Plus className="size-3.5" />} onClick={save}>
            {server ? 'Save' : 'Add server'}
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        {preset?.blurb && !server && <div className="text-[12.5px] text-ink-300">{preset.blurb}</div>}
        <div>
          <label className="label">Name</label>
          <input className="field mt-1.5" value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. HeyGen" autoFocus />
        </div>
        <div>
          <label className="label">Logo <span className="text-ink-500 normal-case tracking-normal">(optional)</span></label>
          <div className="mt-1.5 flex items-center gap-2.5">
            <McpLogo logo={logo} icon={preset?.logo} glyph={preset?.icon} name={name || preset?.label || 'MCP'} color={preset?.color} size={36} />
            <Button size="sm" onClick={() => logoInput.current?.click()}>Upload image</Button>
            <input
              className="field flex-1 !text-[12px]"
              value={logo.startsWith('data:') ? '' : logo}
              onChange={(e) => setLogo(e.target.value.trim())}
              placeholder={logo.startsWith('data:') ? 'Uploaded image' : 'or paste an https:// image URL'}
            />
            {logo && <Button size="sm" variant="ghost" onClick={() => setLogo('')}>Remove</Button>}
            <input
              ref={logoInput}
              type="file"
              accept="image/png,image/jpeg,image/webp,image/gif,image/svg+xml"
              className="hidden"
              onChange={async (e) => {
                const f = e.target.files?.[0];
                e.target.value = '';
                if (f) logoFromFile(f).then(setLogo).catch((err) => toast(err.message, 'error'));
              }}
            />
          </div>
        </div>
        {!server &&
          preset?.needs?.map((n) => (
            <div key={n.key}>
              <label className="label">{n.label}</label>
              <input className="field mt-1.5" type={n.secret ? 'password' : 'text'} autoComplete="off" value={needs[n.key] || ''} onChange={(e) => setNeeds({ ...needs, [n.key]: e.target.value })} />
            </div>
          ))}
        <div>
          <label className="label">Transport</label>
          <div className="mt-1.5">
            <Segmented
              value={transport}
              onChange={setTransport}
              options={[
                { value: 'http', label: 'Streamable HTTP' },
                { value: 'sse', label: 'HTTP + SSE (legacy)' },
                ...(hostExec || transport === 'stdio' ? [{ value: 'stdio' as const, label: 'stdio (local)' }] : []),
              ]}
            />
          </div>
        </div>
        {transport === 'stdio' ? (
          <>
            <div className="grid grid-cols-[1fr_1fr] gap-3">
              <div>
                <label className="label">Command</label>
                <input className="field mt-1.5 font-mono" value={command} onChange={(e) => setCommand(e.target.value)} placeholder="npx · uvx · docker · /path/to/bin" />
              </div>
              <div>
                <label className="label">Working folder</label>
                <input className="field mt-1.5 font-mono" value={cwd} onChange={(e) => setCwd(e.target.value)} placeholder="~ (default)" />
              </div>
            </div>
            <div>
              <label className="label">Arguments (one per line)</label>
              <textarea className="field mt-1.5 font-mono !text-[12px]" rows={3} value={args} onChange={(e) => setArgs(e.target.value)} placeholder={'-y\n@modelcontextprotocol/server-filesystem\n~/Videos'} />
            </div>
            <div>
              <label className="label">Environment (KEY=value per line)</label>
              <textarea className="field mt-1.5 font-mono !text-[12px]" rows={2} value={env} onChange={(e) => setEnv(e.target.value)} placeholder="API_KEY=…" />
            </div>
            <div className="text-[11.5px] text-warn/90 bg-warn/[0.06] border border-warn/15 rounded-lg px-3 py-2">This program runs on the NeuroSploit host with your user’s permissions whenever an agent uses one of its tools. Only add servers you trust.</div>
          </>
        ) : (
          <>
            <div>
              <label className="label">Server URL</label>
              <input className="field mt-1.5 font-mono" value={url} onChange={(e) => setUrl(e.target.value)} placeholder={transport === 'sse' ? 'https://example.com/sse' : 'https://example.com/mcp'} />
            </div>
            <div>
              <label className="label">Authentication</label>
              <div className="mt-1.5">
                <Segmented value={authMode} onChange={setAuthMode} options={[{ value: 'none', label: 'None' }, { value: 'bearer', label: 'Bearer token' }, { value: 'oauth', label: 'OAuth (sign in)' }]} />
              </div>
              {authMode === 'oauth' && <div className="text-[11.5px] text-ink-400 mt-1.5">After saving, click <b>Sign in</b>: NeuroSploit registers itself with the server, you approve access in your browser, and tokens are stored encrypted and refreshed automatically.</div>}
            </div>
            {authMode === 'bearer' && !preset?.needs?.some((n) => n.target === 'token' && !server) && (
              <div>
                <label className="label">Token</label>
                <input className="field mt-1.5" type="password" autoComplete="off" value={token} onChange={(e) => setToken(e.target.value)} placeholder="sent as Authorization: Bearer …" />
              </div>
            )}
            <div>
              <label className="label">Extra headers (Name: value per line)</label>
              <textarea className="field mt-1.5 font-mono !text-[12px]" rows={2} value={headers} onChange={(e) => setHeaders(e.target.value)} placeholder="X-Api-Key: …" />
            </div>
          </>
        )}
        <div className="w-56">
          <label className="label">Tool call timeout (seconds)</label>
          <input className="field mt-1.5" type="number" min={10} max={21600} value={timeout} onChange={(e) => setTimeoutSec(e.target.value)} placeholder="300" />
          <div className="text-[11px] text-ink-500 mt-1">Restarts whenever the server reports progress.</div>
        </div>
      </div>
    </Modal>
  );
}

