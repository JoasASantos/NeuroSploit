import { ChevronDown, ChevronRight, Copy, Download, ExternalLink, FileText, FolderOpen } from 'lucide-react';
import { useMemo, useState } from 'react';
import type { Artifact } from '@/lib/types';
import { useArtifacts, KIND_ICON, fmtSize, revealArtifact } from '@/components/code/MediaPanel';
import { toast } from '@/components/ui';

/** Files of a run that a step's answer points to (by full path, folder/name, or a distinctive name). */
export function mentionedIn(text: string, list: Artifact[]) {
  if (!text) return [];
  const hit = (a: Artifact) => {
    const parts = a.location.split('/');
    const tail = parts.slice(-2).join('/');
    const base = parts.at(-1) || a.name;
    return text.includes(a.location) || text.includes(a.name) || text.includes(tail) || (base.length >= 12 && text.includes(base));
  };
  return list.filter((a) => a.exists && hit(a));
}

/** The file most likely to be the deliverable: mentioned ones first, then video, image, audio, others; larger and newer first. */
export function pickFinal(mentioned: Artifact[], all: Artifact[]): Artifact | undefined {
  const rank = { video: 0, image: 1, audio: 2, doc: 3, text: 4 } as const;
  const sorted = (l: Artifact[]) => [...l].sort((a, b) => rank[a.kind] - rank[b.kind] || b.size - a.size || b.createdAt - a.createdAt);
  if (mentioned.length) return sorted(mentioned)[0];
  // Nothing named in the answer: the largest video of the run is usually the finished one.
  return sorted(all.filter((a) => a.exists && a.kind === 'video'))[0];
}

function Player({ a }: { a: Artifact }) {
  if (a.kind === 'video') return <video key={a.id} src={a.url} controls preload="metadata" className="w-full max-h-[320px] rounded-lg bg-black" />;
  if (a.kind === 'audio') return <audio key={a.id} src={a.url} controls preload="metadata" className="w-full" />;
  if (a.kind === 'image') return <img key={a.id} src={a.url} alt={a.name} className="w-full max-h-[320px] object-contain rounded-lg bg-black/40" />;
  if (a.mime === 'text/html' || a.mime === 'application/pdf')
    return (
      <a href={a.url} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1.5 text-[12.5px] text-lav-300 hover:underline">
        <ExternalLink className="size-3.5" /> Open {a.name.split('/').at(-1)}
      </a>
    );
  return (
    <a href={`${a.url}&download=1`} className="inline-flex items-center gap-1.5 text-[12.5px] text-lav-300 hover:underline">
      <FileText className="size-3.5" /> Download {a.name.split('/').at(-1)}
    </a>
  );
}

function FileRow({ a, active, onClick }: { a: Artifact; active: boolean; onClick: () => void }) {
  const k = KIND_ICON[a.kind];
  return (
    <button onClick={onClick} title={a.location} className={`w-full flex items-center gap-1.5 h-[26px] px-2 rounded-md text-[12px] text-left ${active ? 'bg-lav-400/[0.12] text-ink-50' : 'text-ink-200 hover:bg-white/[0.04]'}`}>
      <k.icon className="size-3.5 shrink-0" style={{ color: k.color }} />
      <span className="truncate">{a.name.split('/').at(-1)}</span>
      <span className="ml-auto text-[10px] text-ink-500 shrink-0">{fmtSize(a.size)}</span>
    </button>
  );
}

/**
 * The finished files of a step, shown by type: a video or audio player, an image, or a link. The main one is
 * picked from what the step's answer names; the rest of what it named sits below, and every file of the run
 * is one click away.
 */
export function ResultFiles({ runId, text, live, fallbackToRun }: { runId: string; text: string; live: boolean; fallbackToRun: boolean }) {
  const { list } = useArtifacts(runId, live);
  const mentioned = useMemo(() => mentionedIn(text, list), [text, list]);
  const final = useMemo(() => (mentioned.length || fallbackToRun ? pickFinal(mentioned, list) : undefined), [mentioned, list, fallbackToRun]);
  const [chosen, setChosen] = useState<string | null>(null);
  const [showAll, setShowAll] = useState(false);
  const current = list.find((a) => a.id === chosen) || final;
  if (!current) return null;
  const others = mentioned.filter((a) => a.id !== final?.id);
  const name = current.name.split('/').at(-1);
  return (
    <section>
      <div className="flex items-center gap-1.5 mb-1.5 text-[10.5px] uppercase tracking-[0.12em] text-ink-400">
        {current.id === final?.id ? 'Final file' : 'File'}
        <div className="ml-auto flex items-center gap-0.5 normal-case tracking-normal">
          <button title="Copy path" onClick={() => navigator.clipboard.writeText(current.location).then(() => toast('Path copied', 'ok'))} className="size-6 grid place-items-center rounded text-ink-400 hover:text-ink-50 hover:bg-white/[0.06]">
            <Copy className="size-3.5" />
          </button>
          <button title="Show in folder" onClick={() => revealArtifact(current)} className="size-6 grid place-items-center rounded text-ink-400 hover:text-ink-50 hover:bg-white/[0.06]">
            <FolderOpen className="size-3.5" />
          </button>
          <a title="Download" href={`${current.url}&download=1`} className="size-6 grid place-items-center rounded text-ink-400 hover:text-ink-50 hover:bg-white/[0.06]">
            <Download className="size-3.5" />
          </a>
        </div>
      </div>
      <div className="rounded-xl bg-ink-900/70 border border-white/[0.05] p-2.5 space-y-2">
        <Player a={current} />
        <div className="text-[11px] text-ink-400 font-mono truncate" title={current.location}>
          {name} · {fmtSize(current.size)}
        </div>
      </div>
      {(others.length > 0 || current.id !== final?.id) && (
        <div className="mt-2 space-y-0.5">
          {final && <FileRow a={final} active={current.id === final.id} onClick={() => setChosen(null)} />}
          {others.slice(0, 12).map((a) => (
            <FileRow key={a.id} a={a} active={current.id === a.id} onClick={() => setChosen(a.id)} />
          ))}
        </div>
      )}
      {list.length > 1 && (
        <div className="mt-2">
          <button onClick={() => setShowAll((s) => !s)} className="flex items-center gap-1 text-[11.5px] text-ink-400 hover:text-ink-100">
            {showAll ? <ChevronDown className="size-3" /> : <ChevronRight className="size-3" />} All files of this run · {list.length}
          </button>
          {showAll && (
            <div className="mt-1 max-h-[240px] overflow-auto space-y-0.5">
              {[...list].reverse().map((a) => (
                <FileRow key={a.id} a={a} active={current.id === a.id} onClick={() => setChosen(a.id)} />
              ))}
            </div>
          )}
        </div>
      )}
    </section>
  );
}
