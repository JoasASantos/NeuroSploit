import clsx from 'clsx';
import { Copy, ExternalLink, Radio, ShieldCheck, TriangleAlert } from 'lucide-react';
import { useEffect, useState } from 'react';
import { api } from '@/lib/api';
import { Button, Modal, Toggle, toast } from '@/components/ui';

type Kind = 'tailscale' | 'cloudflare' | 'ngrok';
interface Status {
  kind: Kind | null;
  status: 'off' | 'starting' | 'on' | 'error';
  url: string | null;
  error: string | null;
  log: string[];
  port: number;
  autoStart: boolean;
  preferred: Kind | null;
  local: boolean;
  tools: { kind: Kind; installed: boolean; install: string; docs: string; hasSecret: boolean; url: string }[];
}

const INFO: Record<Kind, { name: string; who: string; text: string; secret?: string; urlLabel?: string }> = {
  tailscale: { name: 'Tailscale', who: 'Private — only your devices', text: 'Reachable only from devices signed in to your tailnet (your phone, laptop). Nothing is exposed to the internet. Needs the Tailscale app on this Mac and on the device you use.' },
  cloudflare: { name: 'Cloudflare Tunnel', who: 'Public link', text: 'A public https address. Without a token you get a quick random *.trycloudflare.com link; with a named-tunnel token, your own hostname.', secret: 'Named tunnel token (optional)', urlLabel: 'Its hostname (with a token)' },
  ngrok: { name: 'ngrok', who: 'Public link', text: 'A public https address from ngrok. Needs your ngrok authtoken; a reserved domain keeps the same address.', secret: 'ngrok authtoken', urlLabel: 'Reserved domain (optional)' },
};

/** Settings → Remote access: open NeuroSploit from outside this network through a tunnel. */
export function RemoteAccess() {
  const [s, setS] = useState<Status | null>(null);
  const [setup, setSetup] = useState<Kind | null>(null);
  const [busy, setBusy] = useState(false);
  const load = () => api.get<Status>('/remote').then(setS).catch((e) => toast(e.message, 'error'));
  useEffect(() => {
    load();
    const t = setInterval(load, 3000);
    return () => clearInterval(t);
  }, []);
  if (!s) return <div className="text-[13px] text-ink-400">Loading…</div>;
  const stop = async () => {
    setBusy(true);
    try {
      setS(await api.post<Status>('/remote/stop', {}));
      toast('Remote access off', 'ok');
    } catch (e: any) {
      toast(e.message, 'error');
    } finally {
      setBusy(false);
    }
  };
  const on = s.status === 'on' || s.status === 'starting';
  return (
    <div className="space-y-6">
      <div>
        <div className="text-[15px] font-semibold text-ink-50">Remote access</div>
        <div className="text-[12.5px] text-ink-400 mt-1 max-w-[640px]">
          Open NeuroSploit — chats, runs, approvals — from your phone or another network. A tunnel forwards to a separate port ({s.port}); requests that come through it are never treated as this machine, so the terminal and opening folders stay local only. Sign-in is always required.
        </div>
      </div>

      {s.kind && (
        <div className={clsx('rounded-2xl border p-4', s.status === 'error' ? 'border-bad/30 bg-bad/[0.05]' : 'border-lav-400/30 bg-lav-400/[0.05]')}>
          <div className="flex items-center gap-3">
            <Radio className={clsx('size-5', s.status === 'on' ? 'text-ok' : s.status === 'error' ? 'text-bad' : 'text-lav-300 animate-pulse')} />
            <div className="min-w-0 flex-1">
              <div className="text-[13.5px] text-ink-50 font-medium">{INFO[s.kind].name} · {s.status === 'on' ? 'on' : s.status === 'starting' ? 'connecting…' : 'stopped'}</div>
              {s.url ? (
                <div className="flex items-center gap-2 mt-0.5">
                  <a href={s.url} target="_blank" rel="noreferrer" className="font-mono text-[12.5px] text-lav-200 hover:underline truncate">{s.url}</a>
                  <button title="Copy" onClick={() => navigator.clipboard.writeText(s.url!).then(() => toast('Copied', 'ok'))} className="text-ink-400 hover:text-ink-100"><Copy className="size-3.5" /></button>
                </div>
              ) : s.error ? <div className="text-[12px] text-bad mt-0.5">{s.error}</div> : null}
              {s.status === 'on' && <div className="text-[11.5px] text-ink-400 mt-1">Notification links and remote approvals use this address while the tunnel is on.</div>}
            </div>
            <label className="flex items-center gap-1.5 text-[11.5px] text-ink-400" title="Start this tunnel again when NeuroSploit starts">
              Keep on <Toggle checked={s.autoStart} onChange={(v) => s.kind && api.post('/remote/start', { kind: s.kind, autoStart: v }).then(load).catch((e) => toast(e.message, 'error'))} />
            </label>
            {on && <Button size="sm" variant="danger" loading={busy} onClick={stop}>Stop</Button>}
          </div>
          {!!s.log.length && s.status !== 'on' && (
            <pre className="mt-3 max-h-32 overflow-auto text-[10.5px] text-ink-400 bg-black/30 rounded-lg p-2 whitespace-pre-wrap">{s.log.join('\n')}</pre>
          )}
        </div>
      )}

      {!s.local && (
        <div className="text-[12px] text-warn bg-warn/[0.06] border border-warn/15 rounded-lg px-3 py-2">You are connected remotely: you can stop the tunnel here, but start one from the machine NeuroSploit runs on.</div>
      )}

      <div className="grid grid-cols-3 gap-3">
        {s.tools.map((t) => (
          <div key={t.kind} className={clsx('rounded-2xl border p-4 flex flex-col', s.kind === t.kind && on ? 'border-lav-400/40' : 'border-white/[0.07] bg-ink-800/50')}>
            <div className="flex items-center gap-2">
              {t.kind === 'tailscale' ? <ShieldCheck className="size-4 text-ok" /> : <ExternalLink className="size-4 text-warn" />}
              <span className="text-[14px] font-medium text-ink-50">{INFO[t.kind].name}</span>
            </div>
            <div className={clsx('text-[11px] mt-1', t.kind === 'tailscale' ? 'text-ok' : 'text-warn')}>{INFO[t.kind].who}</div>
            <div className="text-[12px] text-ink-300 mt-2 leading-relaxed flex-1">{INFO[t.kind].text}</div>
            <div className="mt-3">
              {t.installed ? (
                <Button size="sm" variant="secondary" disabled={!s.local} onClick={() => setSetup(t.kind)}>{s.kind === t.kind && on ? 'Settings' : 'Turn on'}</Button>
              ) : (
                <div className="text-[11.5px] text-ink-400">Not installed: <span className="font-mono text-ink-200 select-all">{t.install}</span></div>
              )}
            </div>
          </div>
        ))}
      </div>

      <SetupModal kind={setup} status={s} onClose={() => setSetup(null)} onStarted={(x) => { setS(x); setSetup(null); }} />
    </div>
  );
}

function SetupModal({ kind, status, onClose, onStarted }: { kind: Kind | null; status: Status; onClose: () => void; onStarted: (s: Status) => void }) {
  const tool = status.tools.find((t) => t.kind === kind);
  const [secret, setSecret] = useState('');
  const [url, setUrl] = useState('');
  const [keep, setKeep] = useState(true);
  const [ok, setOk] = useState(false);
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    setSecret('');
    setUrl(tool?.url || '');
    setOk(false);
  }, [kind]);
  if (!kind || !tool) return null;
  const info = INFO[kind];
  const publicLink = kind !== 'tailscale';
  const start = async () => {
    setBusy(true);
    try {
      const r = await api.post<Status>('/remote/start', { kind, ...(secret ? { secret } : {}), ...(info.urlLabel ? { url } : {}), autoStart: keep });
      if (r.status === 'error') toast(r.error || 'The tunnel did not start', 'error');
      else toast(r.url ? `Remote access on: ${r.url}` : 'Tunnel starting…', 'ok');
      onStarted(r);
    } catch (e: any) {
      toast(e.message, 'error');
    } finally {
      setBusy(false);
    }
  };
  const needsSecret = kind === 'ngrok' && !tool.hasSecret && !secret;
  return (
    <Modal
      open
      onClose={onClose}
      title={`Remote access with ${info.name}`}
      width={540}
      footer={
        <div className="flex items-center justify-end gap-2">
          <a href={tool.docs} target="_blank" rel="noreferrer" className="mr-auto text-[12px] text-ink-400 hover:text-ink-100 inline-flex items-center gap-1">Docs <ExternalLink className="size-3" /></a>
          <Button variant="ghost" onClick={onClose}>Cancel</Button>
          <Button variant="primary" loading={busy} disabled={needsSecret || (publicLink && !ok)} onClick={start}>Start tunnel</Button>
        </div>
      }
    >
      <div className="space-y-4">
        <div className="text-[12.5px] text-ink-300">{info.text}</div>
        {info.secret && (
          <div>
            <label className="label">{info.secret}</label>
            <input className="field mt-1.5" type="password" autoComplete="off" value={secret} onChange={(e) => setSecret(e.target.value)} placeholder={tool.hasSecret ? 'Saved — leave empty to keep it' : ''} />
          </div>
        )}
        {info.urlLabel && (
          <div>
            <label className="label">{info.urlLabel}</label>
            <input className="field mt-1.5 font-mono" value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://neurosploit.example.com" />
          </div>
        )}
        <label className="flex items-center gap-2 text-[12.5px] text-ink-200 cursor-pointer">
          <Toggle checked={keep} onChange={setKeep} /> Start it again whenever NeuroSploit starts
        </label>
        {publicLink && (
          <label className="flex gap-2.5 items-start rounded-lg bg-warn/[0.07] border border-warn/25 px-3 py-2.5 text-[12px] text-ink-100 cursor-pointer">
            <input type="checkbox" className="mt-0.5" checked={ok} onChange={(e) => setOk(e.target.checked)} />
            <span>
              <TriangleAlert className="inline size-3.5 -mt-0.5 mr-1 text-warn" />
              Anyone with the link can reach NeuroSploit's sign-in page. Use a strong password: a signed-in session can start runs — with full machine access, on this whole machine.
            </span>
          </label>
        )}
      </div>
    </Modal>
  );
}
