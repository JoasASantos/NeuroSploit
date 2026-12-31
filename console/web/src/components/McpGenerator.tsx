import clsx from 'clsx';
import { Check, Download, Search, X } from 'lucide-react';
import { useEffect, useMemo, useRef, useState } from 'react';
import { api, auth } from '@/lib/api';
import type { McpServer } from '@/lib/types';
import { Button, Modal, Segmented, Select, toast } from '@/components/ui';

interface Op { name: string; method: string; path: string; description: string; evidence?: string; unsure?: string }
interface Draft { id: string; source: 'openapi' | 'docs' | 'code'; model?: string; title: string; baseUrl: string; warnings: string[]; maxTools: number; operations: Op[] }
interface Result { name: string; ok: boolean; problem?: string }
interface Built { id: string; title: string; baseUrl: string; env: { name: string; note?: string; optional: boolean }[]; report: { ok: boolean; tools: Result[]; general: Result[] }; canTry: boolean }

const METHOD: Record<string, string> = { GET: 'text-ok', DELETE: 'text-bad' };

/** Makes an MCP server from an API: read it, choose the tools, see the tests, add it. */
export function McpGenerator({ hostExec, onClose, onAdded }: { hostExec: boolean; onClose: () => void; onAdded: (s: McpServer, warning?: string) => void }) {
  const [from, setFrom] = useState<'url' | 'text' | 'project'>('url');
  const [url, setUrl] = useState('');
  const [text, setText] = useState('');
  const [projects, setProjects] = useState<{ id: string; name: string }[]>([]);
  const [projectId, setProjectId] = useState('');
  const [draft, setDraft] = useState<Draft | null>(null);
  const [chosen, setChosen] = useState<Set<string>>(new Set());
  const [filter, setFilter] = useState('');
  const [built, setBuilt] = useState<Built | null>(null);
  const [name, setName] = useState('');
  const [env, setEnv] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState<'read' | 'build' | 'try' | 'add' | null>(null);
  const [tried, setTried] = useState<{ tool: string; ok: boolean; answer: string } | null>(null);
  const file = useRef<HTMLInputElement>(null);

  useEffect(() => {
    api.get<{ id: string; name: string }[]>('/projects').then(setProjects).catch(() => {});
  }, []);

  const work = async (what: NonNullable<typeof busy>, f: () => Promise<void>) => {
    setBusy(what);
    try {
      await f();
    } catch (e: any) {
      toast(e.message, 'error');
    } finally {
      setBusy(null);
    }
  };
  const read = () => work('read', async () => {
    const d = await api.post<Draft>('/mcp/generate/read', from === 'url' ? { url: url.trim() } : from === 'text' ? { text } : { projectId });
    setDraft(d);
    setName(d.title.slice(0, 60));
    // A long list is not chosen for the person: agents choose better from a short one.
    setChosen(new Set(d.operations.length <= 40 ? d.operations.filter((o) => !o.unsure).map((o) => o.name) : []));
  });
  const build = () => work('build', async () => {
    const b = await api.post<Built>('/mcp/generate/build', { draft: draft!.id, tools: [...chosen] });
    setTried(null);
    setBuilt(b);
  });
  const settings = () => Object.fromEntries(Object.entries(env).filter(([, v]) => v.trim()).map(([k, v]) => [k, v.trim()]));
  const download = async () => {
    const res = await fetch(`/api/mcp/generate/${built!.id}/zip`, { headers: { Authorization: `Bearer ${auth.token}` } });
    if (!res.ok) return toast('The server could not be downloaded', 'error');
    const a = document.createElement('a');
    a.href = URL.createObjectURL(await res.blob());
    a.download = 'mcp-server.zip';
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 5000);
  };

  const shown = useMemo(() => {
    const q = filter.trim().toLowerCase();
    return (draft?.operations || []).filter((o) => !q || `${o.name} ${o.method} ${o.path} ${o.description}`.toLowerCase().includes(q));
  }, [draft, filter]);
  const allShown = shown.length > 0 && shown.every((o) => chosen.has(o.name));
  const pick = (names: string[], on: boolean) => setChosen((s) => {
    const n = new Set(s);
    for (const x of names) on ? n.add(x) : n.delete(x);
    return n;
  });

  const ready = from === 'url' ? /^https?:\/\/\S+$/i.test(url.trim()) : from === 'text' ? !!text.trim() : !!projectId;
  const failed = built ? [...built.report.tools, ...built.report.general].filter((t) => !t.ok) : [];
  const needsUrl = !!built && !built.baseUrl;

  return (
    <Modal
      open
      onClose={onClose}
      width={680}
      title={!draft ? 'Make a server from an API' : !built ? `Choose the tools of ${draft.title}` : built.report.ok ? 'The server passed its tests' : 'The server did not pass its tests'}
      footer={
        !draft ? (
          <>
            <Button variant="ghost" onClick={onClose}>Cancel</Button>
            <Button variant="primary" loading={busy === 'read'} disabled={!ready} onClick={read}>Read the API</Button>
          </>
        ) : !built ? (
          <>
            <Button variant="ghost" onClick={() => setDraft(null)}>Back</Button>
            <Button variant="primary" loading={busy === 'build'} disabled={!chosen.size || chosen.size > draft.maxTools} onClick={build}>
              Make and test {chosen.size} {chosen.size === 1 ? 'tool' : 'tools'}
            </Button>
          </>
        ) : (
          <>
            <Button variant="ghost" className="mr-auto" onClick={() => setBuilt(null)}>Back</Button>
            <Button icon={<Download className="size-3.5" />} onClick={download}>Download</Button>
            {hostExec && <Button variant="primary" loading={busy === 'add'} disabled={!built.report.ok || !name.trim() || (needsUrl && !env.API_BASE_URL?.trim())} onClick={() => work('add', async () => {
              const r = await api.post<{ server: McpServer; warning?: string }>(`/mcp/generate/${built.id}/add`, { name: name.trim(), env: settings() });
              onAdded(r.server, r.warning);
            })}>Add to NeuroSploit</Button>}
          </>
        )
      }
    >
      {!draft && (
        <div className="space-y-4">
          <Segmented value={from} onChange={setFrom} options={[{ value: 'url', label: 'Address' }, { value: 'text', label: 'File or text' }, { value: 'project', label: 'Project code' }]} />
          {from === 'url' && (
            <div>
              <label className="label">Address of the OpenAPI file or documentation</label>
              <input className="field mt-1.5 font-mono" value={url} onChange={(e) => setUrl(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && ready && !busy && read()} placeholder="https://api.example.com/openapi.json" autoFocus />
            </div>
          )}
          {from === 'text' && (
            <div>
              <div className="flex items-center justify-between">
                <label className="label">OpenAPI or documentation</label>
                <Button size="sm" onClick={() => file.current?.click()}>Open a file</Button>
              </div>
              <textarea className="field mt-1.5 font-mono !text-[12px]" rows={9} value={text} onChange={(e) => setText(e.target.value)} />
              <input ref={file} type="file" accept=".json,.yaml,.yml,.md,.txt,.html" className="hidden" onChange={async (e) => {
                const f = e.target.files?.[0];
                e.target.value = '';
                if (f && f.size > 8_000_000) return toast('The file is larger than 8 MB', 'error');
                if (f) setText(await f.text());
              }} />
            </div>
          )}
          {from === 'project' && (
            <div>
              <label className="label">Project</label>
              <Select className="mt-1.5" value={projectId} onChange={setProjectId} options={[{ value: '', label: 'Choose a project' }, ...projects.map((p) => ({ value: p.id, label: p.name }))]} />
            </div>
          )}
          <div className="text-[12px] text-ink-400">{from === 'project' ? 'Your planner model reads the files that define routes.' : 'An OpenAPI file is read directly. Documentation is read by your planner model.'}</div>
        </div>
      )}

      {draft && !built && (
        <div>
          {draft.warnings.length > 0 && <ul className="mb-3 space-y-1 text-[12px] text-warn/90">{draft.warnings.map((w) => <li key={w}>{w}</li>)}</ul>}
          <div className="flex items-center gap-2 mb-2">
            <div className="relative flex-1">
              <Search className="size-3.5 text-ink-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
              <input className="field !pl-8" value={filter} onChange={(e) => setFilter(e.target.value)} placeholder={`Search ${draft.operations.length} operations`} />
            </div>
            <Button size="sm" variant="ghost" onClick={() => pick(shown.map((o) => o.name), !allShown)}>{allShown ? 'Clear' : 'Choose'} {filter.trim() ? 'these' : 'all'}</Button>
          </div>
          <div className="max-h-[46vh] overflow-auto divide-y divide-white/[0.05]">
            {shown.slice(0, 300).map((o) => (
              <label key={o.name} className="flex gap-3 py-2 px-1 cursor-pointer hover:bg-white/[0.02]" title={o.evidence ? `Based on: ${o.evidence}` : undefined}>
                <input type="checkbox" className="mt-1 accent-lav-400" checked={chosen.has(o.name)} onChange={(e) => pick([o.name], e.target.checked)} />
                <span className="min-w-0 flex-1">
                  <span className="flex gap-2 items-baseline">
                    <span className="text-[13px] text-ink-100 truncate">{o.name}</span>
                    <span className="font-mono text-[11px] text-ink-400 truncate"><span className={METHOD[o.method] || 'text-warn'}>{o.method}</span> {o.path}</span>
                  </span>
                  <span className="block text-[12px] text-ink-400 truncate">{o.description}</span>
                  {o.unsure && <span className="block text-[11.5px] text-warn">Not found in the text</span>}
                </span>
              </label>
            ))}
            {!shown.length && <div className="py-6 text-center text-[12.5px] text-ink-400">No operation matches</div>}
          </div>
          {shown.length > 300 && <div className="text-[11.5px] text-ink-400 mt-2">The first 300 are shown. Search to see others.</div>}
          {chosen.size > draft.maxTools && <div className="text-[12px] text-bad mt-2">Choose at most {draft.maxTools}. Agents choose better from a short list.</div>}
        </div>
      )}

      {built && (
        <div className="space-y-4">
          <div className="text-[12.5px] text-ink-300">
            {built.report.tools.filter((t) => t.ok).length} of {built.report.tools.length} tools sent the request that was described, to a stand-in for the API. The real API was not called.
          </div>
          <div className="space-y-1">
            {[...failed, ...built.report.general.filter((g) => g.ok)].map((t) => (
              <div key={t.name} className="flex gap-2 text-[12.5px]">
                {t.ok ? <Check className="size-3.5 mt-0.5 text-ok shrink-0" /> : <X className="size-3.5 mt-0.5 text-bad shrink-0" />}
                <span className="text-ink-200">{t.name}{t.problem && <span className="text-ink-400">: {t.problem}</span>}</span>
              </div>
            ))}
          </div>
          {built.report.ok && hostExec && (
            <>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="label">Name</label>
                  <input className="field mt-1.5" value={name} maxLength={60} onChange={(e) => setName(e.target.value)} />
                </div>
                <div>
                  <label className="label">Address of the API</label>
                  <input className="field mt-1.5 font-mono" value={env.API_BASE_URL || ''} onChange={(e) => setEnv({ ...env, API_BASE_URL: e.target.value })} placeholder={built.baseUrl || 'https://api.example.com'} />
                </div>
                {built.env.map((v) => (
                  <div key={v.name}>
                    <label className="label normal-case">{v.name}</label>
                    <input className="field mt-1.5" type="password" autoComplete="off" value={env[v.name] || ''} onChange={(e) => setEnv({ ...env, [v.name]: e.target.value })} />
                    {v.note && <div className="text-[11.5px] text-ink-400 mt-1">{v.note}</div>}
                  </div>
                ))}
              </div>
              {built.canTry && (
                <div>
                  <Button size="sm" loading={busy === 'try'} disabled={needsUrl && !env.API_BASE_URL?.trim()} onClick={() => work('try', async () => setTried(await api.post(`/mcp/generate/${built.id}/try`, { env: settings() })))}>Try it on the real API</Button>
                  {tried && (
                    <div className="mt-2">
                      <div className={clsx('text-[12px]', tried.ok ? 'text-ok' : 'text-bad')}>{tried.tool} {tried.ok ? 'answered' : 'failed'}</div>
                      <pre className="mt-1 max-h-40 overflow-auto rounded-lg bg-ink-900 p-2.5 text-[11.5px] text-ink-300 whitespace-pre-wrap break-all">{tried.answer}</pre>
                    </div>
                  )}
                </div>
              )}
            </>
          )}
          {!hostExec && <div className="text-[12px] text-ink-400">Your account cannot run programs on this computer. Download the server to use it elsewhere.</div>}
        </div>
      )}
    </Modal>
  );
}
