import clsx from 'clsx';
import { ArrowRight, ExternalLink, FileCode2, Loader2, Play, RotateCw, ScrollText, Server, Square } from 'lucide-react';
import { useCallback, useEffect, useMemo, useState, type ReactNode } from 'react';
import { api } from '@/lib/api';
import type { Artifact } from '@/lib/types';
import { HtmlFilePreview } from './HtmlFilePreview';
import { toast } from './ui';

export interface DevServer {
  name: string;
  command: string;
  cwd?: string;
  port: number | null;
  url: string | null;
  status: 'stopped' | 'starting' | 'running' | 'exited';
  exitCode: number | null;
}
interface ServersInfo {
  allowed: boolean;
  dir?: string;
  why?: string;
  source?: 'neurosploit' | 'claude' | 'detected' | 'none';
  file?: string | null;
  servers: DevServer[];
}

/** The run's dev servers (from .neurosploit/launch.json or detected), refreshed while one is starting or running. */
export function useDevServers(runId: string | null) {
  const [info, setInfo] = useState<ServersInfo>({ allowed: false, servers: [] });
  const load = useCallback(() => {
    if (!runId) return Promise.resolve();
    return api.get<ServersInfo>(`/runs/${runId}/servers`).then(setInfo).catch(() => {});
  }, [runId]);
  useEffect(() => {
    setInfo({ allowed: false, servers: [] });
    void load();
  }, [load]);
  const busy = info.servers.some((s) => s.status === 'starting' || s.status === 'running');
  useEffect(() => {
    if (!busy) return;
    const t = window.setInterval(load, info.servers.some((s) => s.status === 'starting') ? 1200 : 5000);
    return () => clearInterval(t);
  }, [busy, load, info.servers]);
  return { ...info, reload: load };
}

/** Does the step's HTML look like a page (not just a sentence the agent wrote, like a "blocked" note)? */
export const looksLikePage = (html?: string) => !!html && /<(body|div|main|section|header|svg|canvas|style|script|table|form|nav|article)\b/i.test(html);

type Target = { kind: 'output' } | { kind: 'file'; id: string } | { kind: 'url'; url: string } | { kind: 'servers' };

/**
 * The Preview tab: the step's page, an HTML file of the run, or a running app (frontend, backend…) with a URL bar —
 * plus the launch list to start the project's servers when they're needed, like an IDE's preview browser.
 */
export function AppPreview({
  runId,
  servers,
  htmlFiles,
  stepHtml,
  streaming,
  renderOutput,
}: {
  runId: string | null;
  servers: ReturnType<typeof useDevServers>;
  htmlFiles: Artifact[];
  stepHtml?: string;
  streaming: boolean;
  renderOutput: () => ReactNode;
}) {
  const [chosen, setChosen] = useState<Target | null>(null);
  const [address, setAddress] = useState('');
  const [nonce, setNonce] = useState(0);
  const [logsOf, setLogsOf] = useState<string | null>(null);
  const running = servers.servers.filter((s) => s.status === 'running' && s.url);
  const hasPage = looksLikePage(stepHtml) || streaming;

  // Without a choice: a running app, else the step's page, else the first HTML file, else the launch list.
  const target: Target = chosen
    ?? (running[0]?.url ? { kind: 'url', url: running[0].url } : hasPage ? { kind: 'output' } : htmlFiles[0] ? { kind: 'file', id: htmlFiles[0].id } : { kind: 'servers' });
  const file = target.kind === 'file' ? htmlFiles.find((a) => a.id === target.id) : undefined;
  useEffect(() => {
    setAddress(target.kind === 'url' ? target.url : '');
  }, [target.kind, target.kind === 'url' ? target.url : '']);

  const go = (raw: string) => {
    const v = raw.trim();
    if (!v) return;
    const url = /^https?:\/\//i.test(v) ? v : /^(localhost|127\.0\.0\.1|\[::1\])(:\d+)?/i.test(v) || /^:\d+/.test(v) ? `http://${v.startsWith(':') ? `localhost${v}` : v}` : `https://${v}`;
    setChosen({ kind: 'url', url });
  };

  const start = async (s: DevServer) => {
    try {
      await api.post(`/runs/${runId}/servers/${encodeURIComponent(s.name)}/start`);
      await servers.reload();
      setLogsOf(s.name);
      // Open it as soon as it answers.
      for (let i = 0; i < 120; i++) {
        await new Promise((r) => setTimeout(r, 1000));
        const info = await api.get<ServersInfo>(`/runs/${runId}/servers`).catch(() => null);
        const cur = info?.servers.find((x) => x.name === s.name);
        if (!cur || cur.status === 'exited') {
          toast(`${s.name} stopped — see its log`, 'error');
          break;
        }
        if (cur.status === 'running' && cur.url) {
          setChosen({ kind: 'url', url: cur.url });
          setLogsOf(null);
          break;
        }
      }
      await servers.reload();
    } catch (e: any) {
      toast(e.message, 'error');
    }
  };
  const stop = async (s: DevServer) => {
    await api.post(`/runs/${runId}/servers/${encodeURIComponent(s.name)}/stop`).catch((e) => toast(e.message, 'error'));
    await servers.reload();
    if (target.kind === 'url' && s.url && target.url.startsWith(s.url)) setChosen({ kind: 'servers' });
  };
  const editList = async () => {
    try {
      const r = await api.post<{ file: string; path: string }>(`/runs/${runId}/servers/config`);
      await navigator.clipboard.writeText(r.path).catch(() => {});
      toast(`${r.file} is ready to edit — path copied`, 'ok');
      await servers.reload();
    } catch (e: any) {
      toast(e.message, 'error');
    }
  };

  const sources = useMemo(() => {
    const out: { key: string; label: string; t: Target }[] = [];
    if (stepHtml || streaming) out.push({ key: 'output', label: `Step output${streaming ? ' (live)' : ''}`, t: { kind: 'output' } });
    for (const a of htmlFiles) out.push({ key: `file:${a.id}`, label: a.name, t: { kind: 'file', id: a.id } });
    for (const s of running) out.push({ key: `url:${s.url}`, label: `${s.name} · ${s.url}`, t: { kind: 'url', url: s.url! } });
    return out;
  }, [stepHtml, streaming, htmlFiles, running]);
  const curKey = target.kind === 'output' ? 'output' : target.kind === 'file' ? `file:${target.id}` : target.kind === 'url' ? (sources.find((s) => s.t.kind === 'url' && s.t.url === target.url)?.key ?? '') : '';
  const runningCount = servers.servers.filter((s) => s.status === 'running' || s.status === 'starting').length;

  return (
    <div className="h-full flex flex-col gap-2 min-h-0">
      <div className="flex items-center gap-1.5 shrink-0">
        {sources.length > 0 && (
          <select
            value={curKey}
            onChange={(e) => {
              const s = sources.find((x) => x.key === e.target.value);
              if (s) setChosen(s.t);
            }}
            className="h-7 max-w-[38%] rounded-md bg-ink-800 border border-white/[0.08] px-2 text-[12px] text-ink-100 outline-none"
            title="What to show"
          >
            {!curKey && <option value="">{target.kind === 'servers' ? 'Servers' : 'URL'}</option>}
            {sources.map((s) => (
              <option key={s.key} value={s.key}>{s.label}</option>
            ))}
          </select>
        )}
        <form
          className="flex-1 min-w-0 flex items-center gap-1 h-7 rounded-md bg-ink-800 border border-white/[0.08] px-2"
          onSubmit={(e) => {
            e.preventDefault();
            go(address);
          }}
        >
          <input value={address} onChange={(e) => setAddress(e.target.value)} placeholder="Enter a URL (localhost:5173)" className="flex-1 min-w-0 bg-transparent outline-none text-[12px] font-mono text-ink-100" />
          <button type="submit" className="text-ink-400 hover:text-ink-50" title="Open">
            <ArrowRight className="size-3.5" />
          </button>
        </form>
        {target.kind === 'url' && (
          <>
            <IconBtn title="Reload" onClick={() => setNonce((n) => n + 1)}><RotateCw className="size-3.5" /></IconBtn>
            <a href={target.url} target="_blank" rel="noreferrer" title="Open in a new tab" className="size-7 grid place-items-center rounded-md text-ink-300 hover:text-ink-50 hover:bg-white/[0.06]">
              <ExternalLink className="size-3.5" />
            </a>
          </>
        )}
        {servers.allowed && (
          <button
            onClick={() => setChosen(target.kind === 'servers' ? null : { kind: 'servers' })}
            title="The project's servers"
            className={clsx('h-7 px-2 rounded-md inline-flex items-center gap-1.5 text-[12px]', target.kind === 'servers' ? 'bg-white/[0.08] text-ink-50' : 'text-ink-300 hover:bg-white/[0.06]')}
          >
            <Server className="size-3.5" /> Servers
            {runningCount > 0 && <span className="size-1.5 rounded-full bg-ok" />}
          </button>
        )}
      </div>

      <div className="flex-1 min-h-0">
        {target.kind === 'servers' ? (
          <ServerList info={servers} onStart={start} onStop={stop} onOpen={(s) => s.url && setChosen({ kind: 'url', url: s.url })} logsOf={logsOf} setLogsOf={setLogsOf} runId={runId} onEdit={editList} />
        ) : target.kind === 'url' ? (
          <div className="h-full rounded-lg border border-white/[0.06] overflow-hidden bg-white">
            <iframe
              key={`${target.url}#${nonce}`}
              src={target.url}
              title="App preview"
              sandbox="allow-scripts allow-same-origin allow-forms allow-popups allow-modals allow-downloads"
              className="w-full h-full border-0"
            />
          </div>
        ) : file?.siteUrl ? (
          <div className="h-full rounded-lg border border-white/[0.06] overflow-hidden">
            <HtmlFilePreview key={file.id} src={file.siteUrl} />
          </div>
        ) : (
          renderOutput()
        )}
      </div>
    </div>
  );
}

function ServerList({
  info,
  onStart,
  onStop,
  onOpen,
  logsOf,
  setLogsOf,
  runId,
  onEdit,
}: {
  info: ReturnType<typeof useDevServers>;
  onStart: (s: DevServer) => void;
  onStop: (s: DevServer) => void;
  onOpen: (s: DevServer) => void;
  logsOf: string | null;
  setLogsOf: (n: string | null) => void;
  runId: string | null;
  onEdit: () => void;
}) {
  const [logs, setLogs] = useState<string[]>([]);
  const watched = info.servers.find((s) => s.name === logsOf);
  useEffect(() => {
    setLogs([]);
    if (!logsOf || !runId) return;
    let alive = true;
    const load = () => api.get<{ lines: string[] }>(`/runs/${runId}/servers/${encodeURIComponent(logsOf)}/logs`).then((r) => alive && setLogs(r.lines)).catch(() => {});
    void load();
    const t = window.setInterval(load, 1500);
    return () => {
      alive = false;
      clearInterval(t);
    };
  }, [logsOf, runId]);

  if (!info.allowed)
    return <div className="h-full grid place-items-center text-center text-[12.5px] text-ink-400 px-8">Starting servers runs programs on this machine: open NeuroSploit on this computer with Host access on (Settings → Code Execution).</div>;

  return (
    <div className="h-full flex flex-col min-h-0 rounded-lg border border-white/[0.06] bg-ink-900">
      <div className="flex-1 min-h-0 overflow-auto grid place-items-center p-6">
        <div className="w-full max-w-[460px]">
          {info.servers.length ? (
            <div className="rounded-xl border border-white/[0.08] divide-y divide-white/[0.06] bg-white/[0.02]">
              {info.servers.map((s) => {
                const up = s.status === 'running';
                const busy = s.status === 'starting';
                return (
                  <div key={s.name} className="flex items-center gap-3 px-4 h-14">
                    <Server className={clsx('size-4 shrink-0', up ? 'text-ok' : s.status === 'exited' && s.exitCode ? 'text-bad' : 'text-ink-400')} />
                    <div className="min-w-0 flex-1">
                      <div className="text-[13.5px] text-ink-100 truncate">{s.name}</div>
                      <div className="text-[11px] text-ink-500 font-mono truncate" title={s.command}>{s.cwd ? `${s.cwd} · ` : ''}{s.command}</div>
                    </div>
                    {s.port && <span className="text-[12px] text-ink-400 font-mono">:{s.port}</span>}
                    <IconBtn title="Log" onClick={() => setLogsOf(logsOf === s.name ? null : s.name)}><ScrollText className="size-3.5" /></IconBtn>
                    {up && <IconBtn title="Open in the preview" onClick={() => onOpen(s)}><ArrowRight className="size-3.5" /></IconBtn>}
                    {up || busy ? (
                      <button title="Stop" onClick={() => onStop(s)} className="size-8 grid place-items-center rounded-lg bg-white/[0.06] hover:bg-white/[0.1] text-ink-100">
                        {busy ? <Loader2 className="size-4 animate-spin" /> : <Square className="size-3.5" />}
                      </button>
                    ) : (
                      <button title="Start" onClick={() => onStart(s)} className="size-8 grid place-items-center rounded-lg bg-white/[0.08] hover:bg-white/[0.14] text-ink-50">
                        <Play className="size-4" />
                      </button>
                    )}
                  </div>
                );
              })}
            </div>
          ) : (
            <div className="text-center text-[12.5px] text-ink-400">
              <FileCode2 className="size-7 mx-auto mb-2 text-ink-500" />
              No servers found in {info.dir || "the run's folder"}.
            </div>
          )}
          <div className="mt-5 text-center text-[11.5px] text-ink-400 leading-relaxed">
            Start a server to preview your app, or enter a URL.
            <br />
            {info.source === 'detected' ? 'Detected from the project — ' : ''}
            <button onClick={onEdit} className="text-acc-300 hover:underline">{info.file ? `Edit this list in ${info.file}` : 'Edit this list in .neurosploit/launch.json'}</button>
          </div>
        </div>
      </div>
      {logsOf && (
        <div className="h-44 shrink-0 border-t border-white/[0.06] flex flex-col min-h-0">
          <div className="h-7 flex items-center px-3 text-[11px] text-ink-400 shrink-0">
            {logsOf} · {watched?.status || 'stopped'}
            <button onClick={() => setLogsOf(null)} className="ml-auto hover:text-ink-100">Hide</button>
          </div>
          <pre className="flex-1 min-h-0 overflow-auto px-3 pb-2 text-[11px] leading-relaxed font-mono text-ink-200 whitespace-pre-wrap">{logs.join('\n') || 'No output yet.'}</pre>
        </div>
      )}
    </div>
  );
}

function IconBtn({ title, onClick, children }: { title: string; onClick: () => void; children: ReactNode }) {
  return (
    <button title={title} onClick={onClick} className="size-7 grid place-items-center rounded-md text-ink-300 hover:text-ink-50 hover:bg-white/[0.06]">
      {children}
    </button>
  );
}
