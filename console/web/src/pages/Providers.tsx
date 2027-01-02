import { ProviderKeys } from '@/components/ProviderKeys';
import clsx from 'clsx';
import { motion } from 'motion/react';
import { Check, Copy, ExternalLink, KeyRound, LogIn, Plug, Plus, RefreshCw, Search, Trash2, Loader2, AlertTriangle, Terminal, CircleDashed, FlaskConical } from 'lucide-react';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { CircleCheck, CircleX, CircleHelp } from 'lucide-react';
import { api, streamNdjson } from '@/lib/api';
import { useCan, useApp } from '@/lib/store';
import type { ClaudeProfile, CliStatus, ModelInfo, Preset, Provider } from '@/lib/types';
import { PageHeader } from '@/components/Shell';
import { Button, IconButton, Modal, ProviderGlyph, Select, Toggle, toast } from '@/components/ui';
import { modelLogo } from '@/components/logos';

export function ProvidersPage() {
  const { providers, presets, refreshProviders, user, setUser } = useApp();
  const [adding, setAdding] = useState<Preset | true | false>(false);
  const [open, setOpen] = useState<string | null>(null);
  const def = user?.settings.defaultModel;
  const org = user?.org; // a subscription is one person's login: not offered to an organization
  const admin = useCan('admin');
  const presetByKind = useMemo(() => Object.fromEntries(presets.map((p) => [p.kind, p])), [presets]);

  const setDefault = async (providerId: string, model: string) => {
    const u = await api.patch<any>('/me', { settings: { defaultModel: { providerId, model } } });
    setUser(u);
    toast('Default model updated', 'ok');
  };

  const connected = providers.filter((p) => p.protocol !== 'cli' || !presetByKind[p.kind] || presetByKind[p.kind].group !== 'subscription');
  const cliConnected = providers.filter((p) => presetByKind[p.kind]?.group === 'subscription');

  return (
    <div className="h-full overflow-auto">
      <div className="max-w-[1080px] mx-auto px-8 py-9">
        <PageHeader
          title="Providers & models"
          sub={(org ? 'Connect any API with a key. Everyone in the organization uses these providers. ' : 'Use your own subscriptions through their official CLIs, or connect any API. ') + 'Keys are encrypted at rest (AES-256-GCM) and never sent back to the browser.'}
          actions={
            admin && <Button variant="primary" icon={<Plus className="size-4" />} onClick={() => setAdding(true)}>
              Add provider
            </Button>
          }
        />

        {!org && <Subscriptions presets={presets.filter((p) => p.group === 'subscription')} connected={cliConnected} onChange={refreshProviders} />}

        <SectionTitle>Connected providers</SectionTitle>
        <div className="space-y-2.5">
          {[...cliConnected, ...connected].map((p) => (
            <ProviderCard key={p.id} p={p} open={open === p.id} onToggle={() => setOpen(open === p.id ? null : p.id)} def={def} onDefault={setDefault} onChange={refreshProviders} />
          ))}
        </div>

        <SectionTitle>Popular APIs</SectionTitle>
        <div className="grid grid-cols-2 md:grid-cols-4 gap-2">
          {presets
            .filter((p) => p.group === 'api')
            .slice(0, 12)
            .map((p) => (
              <PresetTile key={p.kind} p={p} onClick={() => setAdding(p)} added={providers.some((x) => x.kind === p.kind)} />
            ))}
        </div>
        <button onClick={() => setAdding(true)} className="mt-3 text-[12.5px] text-acc-300 hover:text-acc-200">
          Browse all {presets.filter((p) => p.kind !== 'sandbox' && !p.hidden).length} providers →
        </button>
      </div>
      <AddProvider
        open={!!adding}
        initial={typeof adding === 'object' ? adding : null}
        onClose={() => setAdding(false)}
        presets={presets.filter((p) => p.kind !== 'sandbox' && !p.hidden)}
        onAdded={refreshProviders}
        providers={providers}
      />
    </div>
  );
}

function SectionTitle({ children, right }: { children: React.ReactNode; right?: React.ReactNode }) {
  return (
    <div className="flex items-center gap-3 mt-9 mb-3">
      <h2 className="text-[11px] uppercase tracking-[0.14em] text-ink-400 font-medium">{children}</h2>
      <div className="h-px flex-1 bg-edge/[0.05]" />
      {right}
    </div>
  );
}

function PresetTile({ p, onClick, added }: { p: Preset; onClick: () => void; added?: boolean }) {
  return (
    <button
      onClick={onClick}
      className="group relative flex items-center gap-2.5 rounded-xl border border-edge/[0.06] bg-ink-800/60 hover:bg-ink-750 hover:border-edge/[0.14] px-3 py-2.5 text-start transition"
    >
      <span className="size-8 rounded-lg grid place-items-center bg-edge/[0.04] border border-edge/[0.05] group-hover:scale-105 transition-transform">
        <ProviderGlyph color={p.color} logo={p.logo} className="!size-4.5" />
      </span>
      <span className="text-[12.5px] text-ink-100 leading-tight min-w-0 truncate">{p.label}</span>
      {added && <Check className="size-3.5 text-ok ms-auto shrink-0" />}
    </button>
  );
}

// ---------------------------------------------------------------- subscriptions (CLIs)

function Subscriptions({ presets, connected, onChange }: { presets: Preset[]; connected: Provider[]; onChange: () => Promise<void> }) {
  const [status, setStatus] = useState<Record<string, CliStatus>>({});
  const [loading, setLoading] = useState(true);
  const load = useCallback(async () => {
    setLoading(true);
    try {
      const list = await api.get<CliStatus[]>('/cli/status');
      setStatus(Object.fromEntries(list.map((s) => [s.kind, s])));
    } finally {
      setLoading(false);
    }
  }, []);
  // Switching the Claude login changes whose plan the card shows.
  const claudeProfile = connected.find((p) => p.kind === 'cli-claude')?.options?.claudeProfile;
  useEffect(() => {
    load();
  }, [load, claudeProfile]);

  const ready = presets.filter((p) => status[p.kind]?.installed).length;
  return (
    <>
      <SectionTitle
        right={
          <button onClick={load} className="text-[11.5px] text-ink-400 hover:text-ink-100 inline-flex items-center gap-1.5">
            <RefreshCw className={clsx('size-3', loading && 'animate-spin')} /> Re-scan
          </button>
        }
      >
        Bring your own subscription
      </SectionTitle>
      <p className="text-[12.5px] text-ink-300 -mt-1 mb-3.5 max-w-[720px]">
        NeuroSploit can drive the official CLIs you already pay for — Claude Code, Codex, Gemini CLI and more — so agents run on your plan instead of an API key.
        Built-in CLI tools stay disabled or read-only; NeuroSploit’s own tools are bridged in. {!loading && <span className="text-ink-400">{ready} of {presets.length} found on this machine.</span>}
      </p>
      <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
        {presets.map((p, i) => (
          <motion.div key={p.kind} initial={{ opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }} transition={{ delay: i * 0.03 }}>
            <CliCard preset={p} st={status[p.kind]} loading={loading && !status[p.kind]} provider={connected.find((c) => c.kind === p.kind)} onRecheck={load} onChange={onChange} />
          </motion.div>
        ))}
      </div>
    </>
  );
}

function CliCard({ preset, st, loading, provider, onRecheck, onChange }: { preset: Preset; st?: CliStatus; loading: boolean; provider?: Provider; onRecheck: () => Promise<void>; onChange: () => Promise<void> }) {
  const [busy, setBusy] = useState<'connect' | 'login' | null>(null);
  const poll = useRef<number | null>(null);
  useEffect(() => () => void (poll.current && clearInterval(poll.current)), []);

  const state: 'loading' | 'missing' | 'signin' | 'ready' | 'connected' = loading
    ? 'loading'
    : !st?.installed
      ? 'missing'
      : provider
        ? 'connected'
        : st.auth.ok === false
          ? 'signin'
          : 'ready';

  // Signed in through a profile folder only: the card can connect with that one.
  const [profiles, setProfiles] = useState<ClaudeProfile[]>([]);
  useEffect(() => {
    if (preset.kind !== 'cli-claude' || state !== 'signin') return;
    api.get<{ profiles: ClaudeProfile[] }>('/cli/claude-profiles').then((r) => setProfiles(r.profiles.filter((x) => x.name && x.auth.ok)), () => {});
  }, [preset.kind, state]);

  const connect = async (claudeProfile?: string) => {
    setBusy('connect');
    try {
      const r = await api.post<{ warning?: string }>('/providers', { name: preset.label, kind: preset.kind, baseUrl: st?.path || preset.baseUrl, ...(claudeProfile ? { options: { claudeProfile } } : {}) });
      await onChange();
      toast(r.warning || `${preset.label} connected — its models are ready to use`, r.warning ? 'error' : 'ok');
    } catch (e: any) {
      toast(e.message, 'error');
    } finally {
      setBusy(null);
    }
  };
  const login = async () => {
    setBusy('login');
    try {
      const r = await api.post<{ started: boolean; hint: string }>(`/cli/${preset.kind}/login`);
      if (!r.started) {
        toast(`Run \`${r.hint}\` in a terminal to sign in`, 'info');
        setBusy(null);
        return;
      }
      toast('Finish signing in in the browser window that just opened', 'ok');
      let n = 0;
      poll.current = window.setInterval(async () => {
        n++;
        const s = await api.get<CliStatus>(`/cli/${preset.kind}/status`).catch(() => null);
        if (s?.auth.ok || n > 60) {
          clearInterval(poll.current!);
          poll.current = null;
          setBusy(null);
          await onRecheck();
        }
      }, 3000);
    } catch (e: any) {
      toast(e.message, 'error');
      setBusy(null);
    }
  };
  const copy = (txt: string) => {
    navigator.clipboard.writeText(txt);
    toast('Copied to clipboard', 'ok');
  };

  const chip = {
    loading: { cls: 'text-ink-400 bg-edge/[0.03]', icon: <Loader2 className="size-3 animate-spin" />, text: 'Checking…' },
    missing: { cls: 'text-ink-400 bg-edge/[0.03]', icon: <CircleDashed className="size-3" />, text: 'Not installed' },
    signin: { cls: 'text-warn bg-warn/10', icon: <LogIn className="size-3" />, text: 'Sign-in needed' },
    ready: { cls: 'text-acc-300 bg-acc-400/10', icon: <Check className="size-3" />, text: 'Ready' },
    connected: { cls: 'text-ok bg-ok/10', icon: <Check className="size-3" />, text: 'Connected' },
  }[state];

  return (
    <div
      className={clsx(
        'relative h-full rounded-xl border p-3.5 flex gap-3 transition overflow-hidden',
        state === 'connected' ? 'border-ok/20 bg-ok/[0.025]' : state === 'missing' ? 'border-edge/[0.05] bg-ink-850/40' : 'border-edge/[0.07] bg-ink-800/60',
      )}
    >
      {state === 'connected' && <div className="pointer-events-none absolute -right-10 -top-10 size-32 rounded-full blur-3xl opacity-25" style={{ background: preset.color }} />}
      <div className={clsx('size-11 shrink-0 rounded-xl grid place-items-center border border-edge/[0.06] bg-edge/[0.04]', state === 'missing' && 'grayscale opacity-60')}>
        <ProviderGlyph color={preset.color} logo={preset.logo} className="!size-6" />
      </div>
      <div className="min-w-0 flex-1">
        <div className="flex items-center gap-2">
          <span className="text-[14px] font-medium text-ink-50">{preset.label}</span>
          <span className={clsx('inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[10.5px] font-medium', chip.cls)}>
            {chip.icon} {chip.text}
          </span>
        </div>
        <div className="text-[12px] text-ink-300 mt-0.5 leading-snug">{preset.blurb}</div>
        {st?.installed && (
          <div className="mt-1.5 text-[11px] text-ink-400 truncate font-mono" title={st.path}>
            {st.version} · {st.auth.detail}
          </div>
        )}
        {provider?.kind === 'cli-claude' && st?.installed && <ClaudeLogin p={provider} onChange={onChange} compact />}
        <div className="mt-2.5 flex items-center gap-1.5 flex-wrap">
          {state === 'missing' && st?.install && (
            <button onClick={() => copy(st.install)} className="group inline-flex items-center gap-1.5 rounded-lg bg-ink-900/70 border border-edge/[0.06] px-2 py-1 font-mono text-[11px] text-ink-200 hover:border-edge/[0.14] max-w-full">
              <Terminal className="size-3 text-ink-400 shrink-0" />
              <span className="truncate">{st.install}</span>
              <Copy className="size-3 text-ink-400 group-hover:text-ink-100 shrink-0" />
            </button>
          )}
          {state === 'signin' &&
            (st?.canLogin ? (
              <Button size="sm" variant="accent" loading={busy === 'login'} icon={<LogIn className="size-3.5" />} onClick={login}>
                {busy === 'login' ? 'Waiting for sign-in…' : 'Sign in'}
              </Button>
            ) : (
              <button onClick={() => copy(st!.loginHint.split('  ')[0])} className="inline-flex items-center gap-1.5 rounded-lg bg-ink-900/70 border border-edge/[0.06] px-2 py-1 font-mono text-[11px] text-ink-200 hover:border-edge/[0.14]">
                <Terminal className="size-3 text-ink-400" /> {st?.loginHint} <Copy className="size-3 text-ink-400" />
              </button>
            ))}
          {state === 'signin' && profiles.map((x) => (
            <Button key={x.name} size="sm" disabled={!!busy} icon={<Plug className="size-3.5" />} title={x.auth.account || x.auth.detail} onClick={() => connect(x.name)}>
              Use {x.name}
            </Button>
          ))}
          {state === 'ready' && (
            <Button size="sm" variant="primary" loading={busy === 'connect'} icon={<Plug className="size-3.5" />} onClick={() => connect()}>
              Connect
            </Button>
          )}
          {state === 'connected' && <span className="text-[11.5px] text-ink-300">{provider!.models.length} models available in every model picker</span>}
          {preset.docs && (
            <a href={preset.docs} target="_blank" rel="noreferrer" className="ms-auto text-[11px] text-ink-400 hover:text-ink-100 inline-flex items-center gap-1">
              Docs <ExternalLink className="size-3" />
            </a>
          )}
        </div>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------- connected providers

/** Which Claude account this provider runs on: the default login, or one of the profile folders. */
function ClaudeLogin({ p, onChange, compact }: { p: Provider; onChange: () => void; compact?: boolean }) {
  const [data, setData] = useState<{ dir: string; profiles: ClaudeProfile[] } | null>(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const current = p.options?.claudeProfile || '';
  useEffect(() => {
    api.get<{ dir: string; profiles: ClaudeProfile[] }>('/cli/claude-profiles').then(setData, (e) => setError(e.message));
  }, []);
  const choices = (data?.profiles || []).map((x) => ({ value: x.name, label: `${x.name || 'Default login'} — ${x.auth.account || x.auth.detail}` }));
  // The chosen folder may have been deleted since; keep showing it rather than another account.
  if (!choices.some((c) => c.value === current)) choices.unshift({ value: current, label: `${current || 'Default login'}${data ? ' — not found' : ''}` });
  const pick = async (name: string) => {
    if (busy || name === current) return;
    setBusy(true);
    try {
      await api.patch(`/providers/${p.id}`, { options: { claudeProfile: name } });
      await onChange();
      toast(`Claude Code now uses ${name ? `the ${name} profile` : 'the default login'}`, 'ok');
    } catch (e: any) {
      toast(e.message, 'error');
    } finally {
      setBusy(false);
    }
  };
  if (compact)
    return (
      <div className="mt-2.5">
        <div className="flex items-center gap-1.5 text-[11.5px] text-ink-300 mb-1">
          Claude login {(busy || (!data && !error)) && <Loader2 className="size-3 animate-spin text-ink-400" />}
          {error && <span className="text-warn">{error}</span>}
        </div>
        <Select value={current} onChange={pick} options={choices} />
      </div>
    );
  return (
    <div className="flex items-center justify-between gap-4 rounded-lg border border-edge/[0.06] bg-ink-800/50 px-3 py-2.5 mb-3">
      <span>
        <span className="flex items-center gap-1.5 text-[13px] text-ink-100">
          Claude login {(busy || (!data && !error)) && <Loader2 className="size-3 animate-spin text-ink-400" />}
        </span>
        <span className="block text-[11.5px] text-ink-400 mt-0.5">
          {error || <>Each folder in <span className="font-mono">{data?.dir || '~/.claude-profiles'}</span> is a separate account. Steps already running finish on the login they started with.</>}
        </span>
      </span>
      <Select className="w-80 shrink-0" value={current} onChange={pick} options={choices} />
    </div>
  );
}

function ProviderCard({ p, open, onToggle, def, onDefault, onChange }: { p: Provider; open: boolean; onToggle: () => void; def?: { providerId?: string; model?: string }; onDefault: (pid: string, m: string) => void; onChange: () => void }) {
  const [busy, setBusy] = useState(false);
  const [q, setQ] = useState('');
  const [manual, setManual] = useState('');
  const [testing, setTesting] = useState<{ done: number; total: number; ok: number; unavailable: number; errors: number } | null>(null);
  const [live, setLive] = useState<Record<string, { status: string; note: string }>>({});
  const models = p.models.filter((m) => !q || (m.id + m.name).toLowerCase().includes(q.toLowerCase()));
  const counts = { ok: p.models.filter((m) => m.status === 'ok').length, unavailable: p.models.filter((m) => m.status === 'unavailable').length };
  const testModels = async () => {
    const total = p.models.filter((m) => m.id !== 'default').length;
    setTesting({ done: 0, total, ok: 0, unavailable: 0, errors: 0 });
    setLive({});
    try {
      await streamNdjson(`/providers/${p.id}/models/test`, {
        method: 'POST',
        body: {},
        onLine: (o: any) => {
          if (!o.model) return;
          setLive((l) => ({ ...l, [o.model]: { status: o.status, note: o.note } }));
          setTesting((t) => t && { ...t, done: t.done + 1, ok: t.ok + (o.status === 'ok' ? 1 : 0), unavailable: t.unavailable + (o.status === 'unavailable' ? 1 : 0), errors: t.errors + (o.status === 'error' ? 1 : 0) });
        },
      });
      await onChange();
    } catch (e: any) {
      toast(e.message, 'error');
    } finally {
      setTesting((t) => t && { ...t, done: t.total });
    }
  };
  const isCli = p.protocol === 'cli';
  const refresh = async () => {
    setBusy(true);
    try {
      await api.post(`/providers/${p.id}/refresh`);
      await onChange();
      toast(`Models refreshed for ${p.name}`, 'ok');
    } catch (e: any) {
      toast(e.message, 'error');
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="panel overflow-hidden">
      <div className="flex items-center gap-3 px-4 py-3 cursor-pointer hover:bg-edge/[0.015]" onClick={onToggle}>
        <div className="size-9 rounded-xl grid place-items-center border border-edge/[0.06] bg-edge/[0.04]">
          <ProviderGlyph color={p.color} logo={p.logo} className="!size-5" />
        </div>
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-2">
            <span className="text-[14px] font-medium text-ink-50">{p.name}</span>
            {p.builtin && <span className="text-[10px] uppercase tracking-wider text-acc-300 bg-acc-400/10 rounded px-1.5 py-0.5">Simulated</span>}
            {p.options?.claudeProfile && <span className="text-[11px] font-mono text-ink-300 bg-edge/[0.05] rounded px-1.5 py-0.5" title="Claude login profile">{p.options.claudeProfile}</span>}
            {isCli && <span className="text-[10px] uppercase tracking-wider text-ok bg-ok/10 rounded px-1.5 py-0.5">Subscription</span>}
          </div>
          <div className="text-[11.5px] text-ink-400 truncate">
            {p.builtin ? 'Built-in simulator — explore the platform without any API key.' : <span className="font-mono">{isCli ? `$ ${p.baseUrl}` : p.baseUrl}</span>}
            {p.hasKey && (
              <span className="ms-2 inline-flex items-center gap-1">
                <KeyRound className="size-3" /> {(p.keys?.length || 0) > 1 ? `${p.keys!.length} keys` : p.keyPreview}
              </span>
            )}
          </div>
        </div>
        <span className="text-[12px] text-ink-300 tabular-nums">
          {p.models.length - counts.unavailable} models
          {counts.unavailable > 0 && <span className="text-ink-500" title="Models this account or plan can't use — hidden from pickers"> · {counts.unavailable} unavailable</span>}
        </span>
        {!p.builtin && (
          <div className="flex" onClick={(e) => e.stopPropagation()}>
            <IconButton title="Refresh models" onClick={refresh}>
              <RefreshCw className={clsx('size-3.5', busy && 'animate-spin')} />
            </IconButton>
            <IconButton
              title="Remove"
              className="hover:!text-bad"
              onClick={async () => {
                await api.del(`/providers/${p.id}`);
                onChange();
              }}
            >
              <Trash2 className="size-3.5" />
            </IconButton>
          </div>
        )}
      </div>
      {open && (
        <div className="border-t border-edge/[0.05] p-4">
          {p.kind === 'cli-claude' && <ClaudeLogin p={p} onChange={onChange} />}
          {p.kind === 'cli-claude' && (
            <label className="flex items-start justify-between gap-4 rounded-lg border border-edge/[0.06] bg-ink-800/50 px-3 py-2.5 mb-3 cursor-pointer">
              <span>
                <span className="block text-[13px] text-ink-100">Load my Claude Code settings and skills</span>
                <span className="block text-[11.5px] text-ink-400 mt-0.5">
                  Runs with <span className="font-mono">--setting-sources user</span> and the Skill tool, so skills in <span className="font-mono">~/.claude/skills</span> are available to agents. Your user settings (permissions, hooks) apply too. Off: a clean, isolated Claude Code.
                </span>
              </span>
              <Toggle
                checked={!!p.options?.userSettings}
                onChange={async (v) => {
                  try {
                    await api.patch(`/providers/${p.id}`, { options: { userSettings: v } });
                    await onChange();
                    toast(v ? 'Claude Code will load ~/.claude settings and skills' : 'Claude Code runs isolated again', 'ok');
                  } catch (e: any) {
                    toast(e.message, 'error');
                  }
                }}
              />
            </label>
          )}
          {p.pooling && p.hasKey && <ProviderKeys p={p} onChange={async () => { await onChange(); }} />}
          <div className="flex gap-2 mb-3">
            <div className="flex-1 flex items-center gap-2 field !py-0">
              <Search className="size-3.5 text-ink-400" />
              <input className="bg-transparent outline-none flex-1 py-2" placeholder="Filter models" value={q} onChange={(e) => setQ(e.target.value)} />
            </div>
            {!p.builtin && (
              <Button onClick={testModels} disabled={!!testing && testing.done < testing.total} icon={<FlaskConical className="size-3.5" />}>
                {testing && testing.done < testing.total ? `Testing ${testing.done}/${testing.total}…` : 'Test models'}
              </Button>
            )}
            {!p.builtin && (
              <>
                <input className="field !w-56 font-mono !text-[12px]" placeholder="Add model id manually" value={manual} onChange={(e) => setManual(e.target.value)} />
                <Button
                  onClick={async () => {
                    if (!manual.trim()) return;
                    await api.post(`/providers/${p.id}/models`, { id: manual.trim() });
                    setManual('');
                    onChange();
                  }}
                >
                  Add
                </Button>
              </>
            )}
          </div>
          {testing && (
            <div className="mb-3 rounded-lg border border-edge/[0.06] bg-ink-800/60 px-3 py-2 text-[12px] text-ink-300 flex items-center gap-3">
              <span>{testing.done < testing.total ? `Sending a one-line prompt to each model… ${testing.done}/${testing.total}` : `Tested ${testing.total} models`}</span>
              <span className="text-ok">{testing.ok} work</span>
              <span className="text-ink-400">{testing.unavailable} not on this plan (hidden)</span>
              {testing.errors > 0 && <span className="text-warn">{testing.errors} failed for another reason (kept)</span>}
            </div>
          )}
          <div className="grid grid-cols-2 gap-1.5 max-h-[360px] overflow-auto">
            {models.map((m) => {
              const isDef = def?.providerId === p.id && def?.model === m.id;
              const st = live[m.id]?.status || m.status;
              const note = live[m.id]?.note || m.note;
              return (
                <div key={m.id} title={note || undefined} className={clsx('group flex items-center gap-2.5 rounded-lg border px-3 py-2', isDef ? 'border-acc-400/40 bg-acc-400/[0.06]' : 'border-edge/[0.05] bg-ink-800/50', st === 'unavailable' && 'opacity-45')}>
                  <ProviderGlyph color={p.color} logo={modelLogo(m.id) || p.logo} className="!size-4" />
                  <div className="min-w-0 flex-1">
                    <div className="text-[12.5px] text-ink-50 truncate flex items-center gap-1.5">
                      {st === 'ok' && <span className="size-1.5 rounded-full bg-ok shrink-0" title="Verified: answers for this account" />}
                      {st === 'error' && <span className="size-1.5 rounded-full bg-warn shrink-0" title={note} />}
                      <span className="truncate">{m.name}</span>
                      {st === 'unavailable' && <span className="text-[10px] text-ink-400 shrink-0">not on this plan</span>}
                    </div>
                    <div className="text-[10.5px] font-mono text-ink-400 truncate">
                      {m.id}
                      {m.contextWindow ? ` · ${Math.round(m.contextWindow / 1000)}k ctx` : ''}
                    </div>
                  </div>
                  {isDef ? (
                    <span className="text-[10.5px] text-acc-300 inline-flex items-center gap-1">
                      <Check className="size-3" /> default
                    </span>
                  ) : (
                    <button onClick={() => onDefault(p.id, m.id)} className="opacity-0 group-hover:opacity-100 text-[10.5px] text-ink-300 hover:text-ink-50">
                      Set default
                    </button>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}

// ---------------------------------------------------------------- add modal

const GROUPS: { key: Preset['group']; label: string }[] = [
  { key: 'subscription', label: 'Your subscriptions (CLI)' },
  { key: 'api', label: 'Hosted APIs' },
  { key: 'local', label: 'Local runtimes' },
  { key: 'custom', label: 'Custom' },
];

function AddProvider({ open, initial, onClose, presets, onAdded, providers }: { open: boolean; initial: Preset | null; onClose: () => void; presets: Preset[]; onAdded: () => Promise<void>; providers: Provider[] }) {
  const [preset, setPreset] = useState<Preset | null>(null);
  const [name, setName] = useState('');
  const [baseUrl, setBaseUrl] = useState('');
  const [apiKey, setApiKey] = useState('');
  const [headers, setHeaders] = useState('');
  const [filter, setFilter] = useState('');
  const [test, setTest] = useState<{ ok: boolean; models?: ModelInfo[]; error?: string; detected?: string } | null>(null);
  const [cliSt, setCliSt] = useState<CliStatus | null>(null);
  const isSub = preset?.group === 'subscription';
  const loadCli = useCallback(async () => {
    if (!preset || preset.group !== 'subscription') return;
    setCliSt(null);
    setCliSt(await api.get<CliStatus>(`/cli/${preset.kind}/status`).catch(() => null));
  }, [preset]);
  useEffect(() => {
    loadCli();
  }, [loadCli]);
  const [busy, setBusy] = useState<'test' | 'save' | null>(null);

  const pick = (p: Preset) => {
    setPreset(p);
    setName(p.label.replace(/ \(.*\)$/, ''));
    setBaseUrl(p.baseUrl);
    setApiKey('');
    setTest(null);
  };
  useEffect(() => {
    if (open && initial) pick(initial);
  }, [open, initial]);
  const reset = () => {
    setPreset(null);
    setTest(null);
    setFilter('');
    onClose();
  };
  const parsedHeaders = useMemo(() => {
    const h: Record<string, string> = {};
    for (const line of headers.split('\n')) {
      const i = line.indexOf(':');
      if (i > 0) h[line.slice(0, i).trim()] = line.slice(i + 1).trim();
    }
    return h;
  }, [headers]);
  const body = () => ({ name, kind: preset!.kind, baseUrl, apiKey: apiKey || undefined, headers: parsedHeaders });
  const isCli = preset?.protocol === 'cli';

  const runTest = async () => {
    setBusy('test');
    try {
      setTest(await api.post('/providers/test', body()));
    } finally {
      setBusy(null);
    }
  };
  const save = async () => {
    setBusy('save');
    try {
      const r = await api.post<{ warning?: string }>('/providers', body());
      await onAdded();
      toast(r.warning || `${name} connected`, r.warning ? 'error' : 'ok');
      reset();
    } catch (e: any) {
      toast(e.message, 'error');
    } finally {
      setBusy(null);
    }
  };
  const shown = presets.filter((p) => !filter || p.label.toLowerCase().includes(filter.toLowerCase()));

  return (
    <Modal
      open={open}
      onClose={reset}
      title={preset ? `Connect ${preset.label}` : 'Add a provider'}
      width={preset ? 540 : 760}
      footer={
        preset && isSub ? (
          <Button variant="ghost" onClick={() => setPreset(null)}>
            Back
          </Button>
        ) : (
          preset && (
          <>
            <Button variant="ghost" onClick={() => setPreset(null)}>
              Back
            </Button>
            <Button onClick={runTest} loading={busy === 'test'} icon={<Plug className="size-3.5" />}>
              Test & fetch models
            </Button>
            <Button variant="primary" onClick={save} loading={busy === 'save'}>
              Save
            </Button>
          </>
          )
        )
      }
    >
      {!preset ? (
        <div>
          <div className="flex items-center gap-2 field !py-0 mb-4">
            <Search className="size-3.5 text-ink-400" />
            <input autoFocus className="bg-transparent outline-none flex-1 py-2" placeholder={`Search ${presets.length} providers…`} value={filter} onChange={(e) => setFilter(e.target.value)} />
          </div>
          <div className="max-h-[56vh] overflow-auto -me-2 pe-2 space-y-4">
            {GROUPS.map((g) => {
              const list = shown.filter((p) => p.group === g.key);
              if (!list.length) return null;
              return (
                <div key={g.key}>
                  <div className="text-[10.5px] uppercase tracking-[0.14em] text-ink-400 mb-2">{g.label}</div>
                  <div className="grid grid-cols-3 gap-2">
                    {list.map((p) => (
                      <PresetTile key={p.kind} p={p} onClick={() => pick(p)} />
                    ))}
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      ) : isSub ? (
        <div className="space-y-3">
          <CliCard
            preset={preset}
            st={cliSt || undefined}
            loading={!cliSt}
            provider={providers.find((p) => p.kind === preset.kind)}
            onRecheck={loadCli}
            onChange={async () => {
              await onAdded();
              await loadCli();
            }}
          />
          {cliSt && <SubscriptionChecklist st={cliSt} connected={providers.some((p) => p.kind === preset.kind)} />}
        </div>
      ) : (
        <div className="space-y-3.5">
          <div className="flex items-center gap-3 rounded-xl border border-edge/[0.06] bg-edge/[0.02] px-3 py-2.5">
            <span className="size-9 rounded-lg grid place-items-center bg-edge/[0.04] border border-edge/[0.05]">
              <ProviderGlyph color={preset.color} logo={preset.logo} className="!size-5" />
            </span>
            <div className="text-[12px] text-ink-300 leading-snug">
              {preset.blurb ||
                (preset.group === 'local'
                  ? 'Runs on your machine — no key needed. Make sure the server is running.'
                  : preset.group === 'custom'
                    ? 'Any endpoint that speaks this protocol.'
                    : 'Paste an API key; NeuroSploit fetches the model list automatically.')}
            </div>
          </div>
          <div>
            <label className="label">Display name</label>
            <input className="field mt-1.5" value={name} onChange={(e) => setName(e.target.value)} />
          </div>
          <div>
            <label className="label">
              {isCli ? 'Command' : preset.kind === 'bedrock' ? 'AWS region' : 'Base URL'}{' '}
              {preset.kind === 'bedrock' && <span className="normal-case tracking-normal text-ink-400">(or the URL of a VPC endpoint)</span>}
              {preset.kind === 'custom' ? (
                <span className="normal-case tracking-normal text-ink-400">(OpenAI- or Anthropic-style — detected automatically)</span>
              ) : (
                preset.protocol === 'openai' && <span className="normal-case tracking-normal text-ink-400">(OpenAI-compatible, usually ends in /v1)</span>
              )}
              {preset.kind === 'custom-cli' && <span className="normal-case tracking-normal text-ink-400">(prompt is sent on stdin, answer read from stdout)</span>}
            </label>
            <input
              className="field mt-1.5 font-mono !text-[12px]"
              value={baseUrl}
              onChange={(e) => setBaseUrl(e.target.value)}
              placeholder={isCli ? 'llm -m gpt-4o' : preset.kind === 'bedrock' ? 'us-east-1' : 'https://api.example.com/v1'}
            />
          </div>
          {!isCli && (
            <>
              <div>
                <div className="flex items-center justify-between">
                  <label className="label">API key {!preset.keyRequired && <span className="normal-case tracking-normal text-ink-400">(optional)</span>}</label>
                  {preset.docs && (
                    <a href={preset.docs} target="_blank" rel="noreferrer" className="text-[11px] text-acc-300 inline-flex items-center gap-1">
                      Get a key <ExternalLink className="size-3" />
                    </a>
                  )}
                </div>
                <input className="field mt-1.5 font-mono !text-[12px]" type="password" autoComplete="off" value={apiKey} onChange={(e) => setApiKey(e.target.value)} placeholder={preset.kind === 'bedrock' ? 'Bedrock API key, or ACCESS_KEY_ID:SECRET_ACCESS_KEY' : 'sk-…'} />
                {preset.kind === 'bedrock' && <p className="mt-1.5 text-[11.5px] text-ink-400">A Bedrock API key works only in the region where it was made, and short-term ones last up to 12 hours. For work that runs by itself, use an IAM access key limited to Bedrock. For temporary credentials add <span className="font-mono">:SESSION_TOKEN</span>.</p>}
              </div>
              <details>
                <summary className="text-[12px] text-ink-300 cursor-pointer">Custom headers</summary>
                <textarea className="field mt-2 font-mono !text-[12px]" rows={3} value={headers} onChange={(e) => setHeaders(e.target.value)} placeholder={'X-Org-Id: 123\nX-Project: abc'} />
              </details>
            </>
          )}
          {test && (
            <div className={clsx('rounded-xl border px-3 py-2.5 text-[12.5px]', test.ok ? 'border-ok/25 bg-ok/[0.06]' : 'border-bad/25 bg-bad/[0.06] text-bad')}>
              {test.ok ? (
                <>
                  <div className="flex items-center gap-1.5 text-ok font-medium">
                    <Check className="size-3.5" /> Connected — {test.models?.length} models found
                  </div>
                  {test.detected && <div className="mt-1 text-[11.5px] text-ink-300">Detected: {test.detected}</div>}
                  <div className="mt-1.5 text-[11px] font-mono text-ink-300 line-clamp-3">{test.models?.slice(0, 30).map((m) => m.id).join(', ')}</div>
                </>
              ) : (
                <div className="flex gap-1.5">
                  <AlertTriangle className="size-3.5 shrink-0 mt-0.5" /> {test.error}
                </div>
              )}
            </div>
          )}
          {busy === 'test' && (
            <div className="text-[12px] text-ink-400 inline-flex items-center gap-1.5">
              <Loader2 className="size-3 animate-spin" /> Contacting provider…
            </div>
          )}
        </div>
      )}
    </Modal>
  );
}

/** Step-by-step health check shown when a subscription is opened from the Add provider modal. */
function SubscriptionChecklist({ st, connected }: { st: CliStatus; connected: boolean }) {
  const rows: { ok: boolean | null; label: string; detail?: string }[] = [
    { ok: st.installed, label: 'CLI installed', detail: st.installed ? `${st.version || st.bin} · ${st.path}` : `Install: ${st.install}` },
    { ok: st.installed ? st.auth.ok : false, label: 'Signed in with your account', detail: st.installed ? st.auth.detail : 'Install the CLI first' },
    { ok: connected, label: 'Connected to NeuroSploit', detail: connected ? 'Its models appear in every model picker' : 'Press Connect above' },
  ];
  return (
    <div className="rounded-xl border border-edge/[0.06] bg-edge/[0.02] divide-y divide-edge/[0.05]">
      {rows.map((r) => (
        <div key={r.label} className="flex items-start gap-2.5 px-3 py-2.5">
          {r.ok === true ? <CircleCheck className="size-4 text-ok shrink-0 mt-px" /> : r.ok === false ? <CircleX className="size-4 text-bad/80 shrink-0 mt-px" /> : <CircleHelp className="size-4 text-ink-400 shrink-0 mt-px" />}
          <div className="min-w-0">
            <div className="text-[12.5px] text-ink-100">{r.label}</div>
            {r.detail && <div className="text-[11px] text-ink-400 font-mono break-all">{r.detail}</div>}
          </div>
        </div>
      ))}
    </div>
  );
}
