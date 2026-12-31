import clsx from 'clsx';
import { ChevronDown, ChevronRight, Copy, Download, FileAudio, FileImage, FileVideo, FileText, FolderOpen, Trash2 } from 'lucide-react';
import { useEffect, useState } from 'react';
import { api } from '@/lib/api';
import type { Artifact } from '@/lib/types';
import { toast } from '../ui';

/** Binary artifacts (video, audio, images) of a run or a project — kept outside the project's files and git. */
export function useArtifacts(scope: string | null, live: boolean) {
  const [list, setList] = useState<Artifact[]>([]);
  useEffect(() => {
    setList([]);
    if (!scope) return;
    let alive = true;
    const url = scope.startsWith('project-') ? `/projects/${scope.slice(8)}/artifacts` : `/runs/${scope}/artifacts`;
    const load = () => api.get<Artifact[]>(url).then((l) => alive && setList(l)).catch(() => {});
    load();
    // While the run is going, media appears as tools finish rendering.
    const t = live ? window.setInterval(load, 4000) : undefined;
    return () => {
      alive = false;
      if (t) clearInterval(t);
    };
  }, [scope, live]);
  const remove = async (id: string) => {
    await api.del(`/artifacts/${id}`);
    setList((l) => l.filter((a) => a.id !== id));
  };
  return { list, remove };
}

/** Open the file's folder (target 'file': with the file selected) or the run's output folder ('root') on this computer. */
export function revealArtifact(a: Artifact, target: 'file' | 'root' = 'file') {
  api.post(`/artifacts/${a.id}/reveal`, { target }).catch((e: any) => toast(String(e?.message || e), 'error'));
}

export const KIND_ICON = { video: { icon: FileVideo, color: '#f472b6' }, audio: { icon: FileAudio, color: '#5ee08f' }, image: { icon: FileImage, color: '#7cc7ff' }, text: { icon: FileText, color: '#8e8e98' }, doc: { icon: FileText, color: '#c4b5fd' } };
export const fmtSize = (n: number) => (n > 1 << 30 ? `${(n / (1 << 30)).toFixed(2)} GB` : n > 1 << 20 ? `${(n / (1 << 20)).toFixed(1)} MB` : `${Math.max(1, Math.round(n / 1024))} KB`);

export function MediaList({ list, active, onOpen }: { list: Artifact[]; active?: string; onOpen: (a: Artifact) => void }) {
  const [open, setOpen] = useState(true);
  if (!list.length) return null;
  return (
    <div className="pb-1">
      <button onClick={() => setOpen((o) => !o)} className="w-full flex items-center gap-1 h-[24px] px-1.5 text-[12.5px] text-ink-200 hover:bg-white/[0.04]">
        {open ? <ChevronDown className="size-3 text-ink-400" /> : <ChevronRight className="size-3 text-ink-400" />}
        <FileVideo className="size-3.5 text-pink-300" />
        <span>Media</span>
        <span className="ml-auto text-[10.5px] text-ink-400">{list.length}</span>
      </button>
      {open &&
        list.map((a) => {
          const k = KIND_ICON[a.kind];
          return (
            <button
              key={a.id}
              onClick={() => onOpen(a)}
              title={a.location}
              className={clsx('w-full flex items-center gap-1.5 h-[24px] pr-2 pl-[22px] text-[12.5px] text-left', active === a.id ? 'bg-lav-400/[0.12] text-ink-50' : 'text-ink-200 hover:bg-white/[0.04]', !a.exists && 'opacity-50 line-through')}
            >
              <k.icon className="size-3.5 shrink-0" style={{ color: k.color }} />
              <span className="truncate">{a.name}</span>
              <span className="ml-auto text-[10px] text-ink-500 shrink-0">{fmtSize(a.size)}</span>
            </button>
          );
        })}
    </div>
  );
}

export function MediaViewer({ a, onRemove }: { a: Artifact; onRemove: () => void }) {
  const [confirm, setConfirm] = useState(false);
  return (
    <div className="h-full flex flex-col min-h-0">
      <div className="h-8 flex items-center gap-2 px-3 border-b border-white/[0.05] text-[11.5px] text-ink-400 shrink-0">
        <span className="font-mono truncate" title={a.location}>{a.location}</span>
        <span className="shrink-0">· {fmtSize(a.size)} · {a.mime}</span>
        <div className="ml-auto flex items-center gap-0.5">
          <button title="Copy path" onClick={() => navigator.clipboard.writeText(a.location).then(() => toast('Path copied', 'ok'))} className="size-6 grid place-items-center rounded text-ink-400 hover:text-ink-50 hover:bg-white/[0.06]">
            <Copy className="size-3.5" />
          </button>
          <button title="Show in folder" onClick={() => revealArtifact(a)} className="size-6 grid place-items-center rounded text-ink-400 hover:text-ink-50 hover:bg-white/[0.06]">
            <FolderOpen className="size-3.5" />
          </button>
          <a title="Download" href={`${a.url}&download=1`} className="size-6 grid place-items-center rounded text-ink-400 hover:text-ink-50 hover:bg-white/[0.06]">
            <Download className="size-3.5" />
          </a>
          {confirm ? (
            <button onClick={onRemove} onMouseLeave={() => setConfirm(false)} className="h-6 px-2 rounded text-[11px] text-bad bg-bad/10" title="Removes it from this list; files in your own folders are kept">
              Remove from list?
            </button>
          ) : (
            <button title="Remove from list" onClick={() => setConfirm(true)} className="size-6 grid place-items-center rounded text-ink-400 hover:text-ink-50 hover:bg-white/[0.06]">
              <Trash2 className="size-3.5" />
            </button>
          )}
        </div>
      </div>
      <div className="flex-1 min-h-0 grid place-items-center p-6 bg-[radial-gradient(circle_at_center,#17171b,#0e0e10)] overflow-auto">
        {!a.exists ? (
          <div className="text-[12.5px] text-ink-400">The file is no longer at {a.location}</div>
        ) : a.kind === 'video' ? (
          <video key={a.id} src={a.url} controls preload="metadata" className="max-w-full max-h-full rounded-lg shadow-2xl shadow-black/50" />
        ) : a.kind === 'audio' ? (
          <div className="w-full max-w-[560px] text-center">
            <FileAudio className="size-10 text-ok/80 mx-auto mb-4" />
            <div className="text-[13px] text-ink-100 mb-3">{a.name}</div>
            <audio key={a.id} src={a.url} controls preload="metadata" className="w-full" />
          </div>
        ) : a.kind === 'image' ? (
          <img key={a.id} src={a.url} alt={a.name} className="max-w-full max-h-full object-contain rounded-lg shadow-2xl shadow-black/50" />
        ) : (
          <a href={`${a.url}&download=1`} className="text-[12.5px] text-lav-300 hover:underline">Download {a.name}</a>
        )}
      </div>
    </div>
  );
}
