import { useEffect, useState } from 'react';
import { api } from '@/lib/api';
import { fmtDate } from '@/lib/format';
import { Button, Toggle, toast } from '@/components/ui';

interface State { enabled: boolean; url: string; service: string; content: boolean; headers: string[]; sentAt?: number; error?: string; waiting: number }

/** Settings → Observability: send run traces to an OpenTelemetry backend. */
export function Telemetry() {
  const [s, setS] = useState<State | null>(null);
  const [url, setUrl] = useState('');
  const [service, setService] = useState('');
  const [header, setHeader] = useState('Authorization');
  const [value, setValue] = useState('');
  const [testing, setTesting] = useState(false);
  const took = (r: State) => {
    setS(r);
    setUrl(r.url);
    setService(r.service);
  };
  useEffect(() => {
    api.get<State>('/telemetry').then(took).catch((e) => toast(e.message, 'error'));
  }, []);
  const save = async (b: Record<string, unknown>, msg?: string) => {
    try {
      took(await api.put<State>('/telemetry', b));
      if (msg) toast(msg, 'ok');
      return true;
    } catch (e: any) {
      toast(e.message, 'error');
      return false;
    }
  };
  const test = async () => {
    setTesting(true);
    try {
      if (url !== s?.url && !(await save({ url }))) return;
      const r = await api.post<{ ok: boolean; url?: string; error?: string }>('/telemetry/test', {});
      toast(r.ok ? 'Received. Look for "workflow Connection test" in your backend' : r.error || 'It did not work', r.ok ? 'ok' : 'error');
    } finally {
      setTesting(false);
    }
  };
  if (!s) return null;
  return (
    <section className="panel p-5 space-y-5">
      <div>
        <h2 className="text-[14px] font-medium text-ink-50">Observability</h2>
        <p className="text-[12.5px] text-ink-400 mt-1">Each run has a Trace tab with its steps, model calls, tools, costs and decisions. Send the same traces to Elastic, OpenSearch or any OpenTelemetry backend.</p>
      </div>
      <div className="grid grid-cols-3 gap-3">
        <div className="col-span-2">
          <label className="label" htmlFor="otel-url">OTLP/HTTP address</label>
          <input id="otel-url" className="field mt-1.5 font-mono !text-[12px]" placeholder="https://collector.example.com:4318" value={url} onChange={(e) => setUrl(e.target.value)} onBlur={() => url !== s.url && save({ url }, 'Address saved')} />
        </div>
        <div>
          <label className="label" htmlFor="otel-service">Service name</label>
          <input id="otel-service" className="field mt-1.5" value={service} onChange={(e) => setService(e.target.value)} onBlur={() => service !== s.service && save({ service }, 'Saved')} />
        </div>
      </div>
      <div>
        <div className="label">Sign-in header</div>
        {s.headers.length ? (
          <div className="flex items-center gap-3 mt-1.5 text-[12.5px] text-ink-200"><span className="font-mono">{s.headers.join(', ')}: ••••</span><Button size="sm" onClick={() => save({ headers: {} }, 'Header removed')}>Remove</Button></div>
        ) : (
          <form className="flex gap-2 mt-1.5" onSubmit={(e) => { e.preventDefault(); if (header.trim() && value.trim()) save({ headers: { [header.trim()]: value.trim() } }, 'Header saved').then((ok) => ok && setValue('')); }}>
            <input aria-label="Header name" className="field !w-44 font-mono !text-[12px]" value={header} onChange={(e) => setHeader(e.target.value)} />
            <input aria-label="Header value" type="password" autoComplete="off" className="field flex-1 font-mono !text-[12px]" placeholder="ApiKey … or Bearer …" value={value} onChange={(e) => setValue(e.target.value)} />
            <button className="h-9 px-3 rounded-lg border border-white/[0.08] bg-ink-750 text-[12.5px] text-ink-50 hover:border-white/[0.16]">Save</button>
          </form>
        )}
      </div>
      <label className="flex items-start justify-between gap-4 cursor-pointer">
        <span>
          <span className="block text-[13px] text-ink-100">Include what tools were given and returned</span>
          <span className="block text-[11.5px] text-ink-400 mt-0.5">Shortened, with known secrets masked. Off: names, times, tokens, costs, errors and decisions only. Prompts and answers are never sent.</span>
        </span>
        <Toggle checked={s.content} onChange={(content) => save({ content })} />
      </label>
      <div className="flex items-center gap-3 pt-1">
        <label className="flex items-center gap-3 text-[13px] text-ink-100 cursor-pointer"><Toggle checked={s.enabled} onChange={(enabled) => save({ enabled, ...(url !== s.url ? { url } : {}) }, enabled ? 'New runs are sent' : 'Nothing more is sent')} /> Send traces</label>
        <Button size="sm" loading={testing} disabled={!url.trim()} onClick={test}>Test connection</Button>
        <span className="ml-auto text-[11.5px] text-ink-400">{s.sentAt ? `Last sent ${fmtDate(s.sentAt)}` : 'Nothing sent yet'}{s.waiting > 0 && `, ${s.waiting} waiting`}</span>
      </div>
      {s.error && <div className="text-[12px] text-bad">{s.error}. NeuroSploit keeps trying for a day.</div>}
    </section>
  );
}
