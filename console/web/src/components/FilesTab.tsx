import { api } from '@/lib/api';
import { TextReviser } from './Revise';
import clsx from 'clsx';
import { ChevronDown, ChevronRight, Copy, Download, Folder, FolderOpen, Pencil, Search } from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import type { Artifact, RunState } from '@/lib/types';
import { fmtSize, KIND_ICON, MediaViewer, revealArtifact, useArtifacts } from './code/MediaPanel';
import { mentionedIn, pickFinal } from '@/canvas/ResultFiles';
import { Markdown, toast } from './ui';
import { HtmlFilePreview } from './HtmlFilePreview';

/** Everything a run left on disk — scan output, downloads, dumps, the report, and any media it made — by folder. */
export function FilesTab({ runId, run }: { runId?: string | null; run: RunState }) {
  const live = run.status === 'running' || run.status === 'waiting';
  const files = useArtifacts(runId || null, live);
  const [q, setQ] = useState('');
  const [sel, setSel] = useState<string | null>(null);
  const [closed, setClosed] = useState<Set<string>>(new Set());

  const list = useMemo(() => files.list.filter((a) => !q || a.name.toLowerCase().includes(q.toLowerCase())), [files.list, q]);
  const groups = useMemo(() => {
    const m = new Map<string, Artifact[]>();
    for (const a of list) {
      const i = a.name.lastIndexOf('/');
      const dir = i > 0 ? a.name.slice(0, i) : '';
      (m.get(dir) || m.set(dir, []).get(dir)!).push(a);
    }
    return [...m].sort(([x], [y]) => x.localeCompare(y));
  }, [list]);
  // The deliverable first: what the steps' answers name (the largest video among them), else the largest video, else the newest file.
  useEffect(() => {
    if (sel && files.list.some((a) => a.id === sel)) return;
    const said = Object.values(run.nodes).map((n) => n.output || '').join('\n');
    const pick = pickFinal(mentionedIn(said, files.list), files.list) || files.list[files.list.length - 1];
    setSel(pick?.id || null);
  }, [files.list, sel, run.nodes]);
  const cur = files.list.find((a) => a.id === sel);
  const root = useMemo(() => {
    const a = files.list[0];
    if (!a) return '';
    return a.location.endsWith(a.name) ? a.location.slice(0, a.location.length - a.name.length).replace(/\/$/, '') : '';
  }, [files.list]);
  const total = files.list.reduce((n, a) => n + a.size, 0);

  if (!files.list.length)
    return (
      <div className="h-full grid place-items-center text-[13px] text-ink-400 text-center px-6">
        {live
          ? 'Files appear here as the run makes them: what a tool wrote (scan output, dumps), what the agents downloaded (source maps, archives), and the report.'
          : 'This run saved no files. A tool whose output only went to the screen leaves nothing here — written to a file, it is kept.'}
      </div>
    );

  return (
    <div className="h-full flex min-h-0">
      <div className="w-[300px] shrink-0 border-e border-edge/[0.06] flex flex-col min-h-0">
        <div className="p-2 border-b border-edge/[0.05] space-y-1.5">
          {root && (
            <div className="flex items-center gap-1">
              <button
                title="Copy folder path"
                onClick={() => navigator.clipboard.writeText(root).then(() => toast('Path copied', 'ok'))}
                className="min-w-0 flex-1 flex items-center gap-1.5 text-[11.5px] text-ink-300 hover:text-ink-50 font-mono truncate"
              >
                <Copy className="size-3 shrink-0" />
                <span className="truncate">{root}</span>
              </button>
              <button
                title="Open folder"
                onClick={() => revealArtifact(files.list[0], 'root')}
                className="shrink-0 h-5 px-1.5 rounded text-[10.5px] text-ink-400 hover:text-ink-50 hover:bg-edge/[0.06] inline-flex items-center gap-1"
              >
                <FolderOpen className="size-3" /> Open
              </button>
            </div>
          )}
          <div className="text-[11px] text-ink-500">
            {files.list.length} files · {fmtSize(total)}
          </div>
          <div className="relative">
            <Search className="size-3.5 absolute left-2 top-1/2 -translate-y-1/2 text-ink-500" />
            <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Filter" className="w-full h-7 ps-7 pe-2 rounded-md bg-edge/[0.04] border border-edge/[0.06] text-[12px] text-ink-100 outline-none focus:border-acc-400/40" />
          </div>
        </div>
        <div className="flex-1 overflow-auto py-1">
          {groups.map(([dir, items]) => {
            const isClosed = closed.has(dir);
            return (
              <div key={dir || '.'}>
                <button
                  onClick={() => setClosed((s) => { const n = new Set(s); n.has(dir) ? n.delete(dir) : n.add(dir); return n; })}
                  className="w-full flex items-center gap-1 h-[24px] px-1.5 text-[12px] text-ink-200 hover:bg-edge/[0.04]"
                  title={dir}
                >
                  {isClosed ? <ChevronRight className="size-3 text-ink-400 shrink-0" /> : <ChevronDown className="size-3 text-ink-400 shrink-0" />}
                  {isClosed ? <Folder className="size-3.5 text-acc-300 shrink-0" /> : <FolderOpen className="size-3.5 text-acc-300 shrink-0" />}
                  <span className="truncate">{dir || '.'}</span>
                  <span className="ms-auto text-[10.5px] text-ink-500">{items.length}</span>
                </button>
                {!isClosed &&
                  items.map((a) => {
                    const k = KIND_ICON[a.kind] || KIND_ICON.text;
                    return (
                      <button
                        key={a.id}
                        onClick={() => setSel(a.id)}
                        title={a.location}
                        className={clsx('w-full flex items-center gap-1.5 h-[24px] pr-2 pl-[26px] text-[12px] text-left', sel === a.id ? 'bg-acc-400/[0.12] text-ink-50' : 'text-ink-200 hover:bg-edge/[0.04]', !a.exists && 'opacity-50 line-through')}
                      >
                        <k.icon className="size-3.5 shrink-0" style={{ color: k.color }} />
                        <span className="truncate">{a.name.slice(a.name.lastIndexOf('/') + 1)}</span>
                        <span className="ms-auto text-[10px] text-ink-500 shrink-0">{fmtSize(a.size)}</span>
                      </button>
                    );
                  })}
              </div>
            );
          })}
        </div>
      </div>
      <div className="flex-1 min-w-0 min-h-0">
        {cur ? cur.kind === 'doc' ? <DocViewer a={cur} /> : <MediaViewer a={cur} onRemove={() => files.remove(cur.id).then(() => setSel(null))} /> : null}
      </div>
    </div>
  );
}

export function DocViewer({ a }: { a: Artifact }) {
  const [text, setText] = useState<string | null>(null);
  const [view, setView] = useState<'preview' | 'source'>('preview');
  const [editing, setEditing] = useState(false);
  const previewable = !!a.siteUrl && a.exists;
  const showPreview = previewable && view === 'preview';
  const [err, setErr] = useState('');
  const ext = a.name.split('.').pop()?.toLowerCase();
  const readable = ext !== 'pdf' && a.size < 3_000_000;
  const editable = text !== null && a.exists && readable && /\.(txt|md|markdown|csv|tsv|json|jsonl|ya?ml|toml|xml|html?|css|m?[jt]sx?|py|sql|srt|vtt|ini|cfg|tex|svg)$/i.test(a.name);
  useEffect(() => {
    setText(null);
    setErr('');
    if (!readable || !a.exists) return;
    let alive = true;
    fetch(a.url)
      .then((r) => (r.ok ? r.text() : Promise.reject(new Error(`HTTP ${r.status}`))))
      .then((t) => alive && setText(t))
      .catch((e) => alive && setErr(String(e?.message || e)));
    return () => {
      alive = false;
    };
  }, [a.id, a.url, readable, a.exists]);
  const pretty = useMemo(() => {
    // A source map is JSON with an extension of its own, and unformatted it is one line of 2 MB.
    if (text == null || (ext !== 'json' && ext !== 'map')) return text;
    try {
      return JSON.stringify(JSON.parse(text), null, 2);
    } catch {
      return text;
    }
  }, [text, ext]);
  return (
    <div className="h-full flex flex-col min-h-0">
      <div className="h-8 flex items-center gap-2 px-3 border-b border-edge/[0.05] text-[11.5px] text-ink-400 shrink-0">
        <span className="font-mono truncate" title={a.location}>{a.location}</span>
        <span className="shrink-0">· {fmtSize(a.size)}</span>
        <div className="ms-auto flex items-center gap-0.5">
          {previewable && (
            <div className="flex items-center rounded-md bg-edge/[0.04] p-0.5 me-1">
              {(['preview', 'source'] as const).map((v) => (
                <button key={v} onClick={() => setView(v)} className={`h-5 px-2 rounded text-[11px] capitalize ${view === v ? 'bg-edge/[0.1] text-ink-50' : 'text-ink-400 hover:text-ink-100'}`}>
                  {v}
                </button>
              ))}
            </div>
          )}
          {editable && !editing && <button title="Edit" aria-label="Edit" onClick={() => setEditing(true)} className="size-6 grid place-items-center rounded text-ink-400 hover:text-ink-50 hover:bg-edge/[0.06]"><Pencil className="size-3.5" /></button>}
          <button title="Copy path" onClick={() => navigator.clipboard.writeText(a.location).then(() => toast('Path copied', 'ok'))} className="size-6 grid place-items-center rounded text-ink-400 hover:text-ink-50 hover:bg-edge/[0.06]">
            <Copy className="size-3.5" />
          </button>
          <a title="Download" href={`${a.url}&download=1`} className="size-6 grid place-items-center rounded text-ink-400 hover:text-ink-50 hover:bg-edge/[0.06]">
            <Download className="size-3.5" />
          </a>
        </div>
      </div>
      <div className={`flex-1 min-h-0 ${showPreview ? 'overflow-hidden' : 'overflow-auto'}`}>
        {editing && text !== null ? (
          <TextReviser name={a.name} text={text} onClose={() => setEditing(false)} onSave={async (content, was) => { await api.put(`/artifacts/${a.id}/content`, { content, was }); setText(content); }} />
        ) : showPreview ? (
          <HtmlFilePreview key={a.id} src={a.siteUrl!} />
        ) : !a.exists ? (
          <div className="p-6 text-[12.5px] text-ink-400">The file is no longer at {a.location}</div>
        ) : !readable ? (
          <div className="p-6"><a href={`${a.url}&download=1`} className="text-[12.5px] text-acc-300 hover:underline">Download {a.name}</a></div>
        ) : err ? (
          <div className="p-6 text-[12.5px] text-bad">{err}</div>
        ) : pretty == null ? (
          <div className="p-6 text-[12.5px] text-ink-400">Loading…</div>
        ) : ext === 'md' ? (
          <div className="p-6 max-w-[860px]"><Markdown>{pretty}</Markdown></div>
        ) : (
          <pre className="p-4 text-[12px] leading-relaxed font-mono text-ink-100 whitespace-pre-wrap break-words">{pretty}</pre>
        )}
      </div>
    </div>
  );
}
