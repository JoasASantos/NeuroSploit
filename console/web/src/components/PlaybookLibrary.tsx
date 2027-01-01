/**
 * The playbook library: the reviewed methodologies NeuroSploit ships with.
 *
 * These are not the operator's skills and the page does not pretend they are. They live on disk in the
 * open part of the repository, nobody edits them here, and they are shown read-only — with the one thing
 * an operator actually needs from a list of five hundred: the name to type, and what the playbook looks for.
 */
import { useEffect, useMemo, useState } from 'react';
import clsx from 'clsx';
import { ArrowRight, BookOpen, Copy, Layers, Search, X } from 'lucide-react';
import { api } from '@/lib/api';
import { Modal, toast } from '@/components/ui';

export interface PlaybookRef {
  name: string;
  title: string;
  category: string;
  triggers: string[];
  chains: string[];
  priority: number;
  size: number;
}

interface Full extends PlaybookRef {
  id: string;
  instructions: string;
}

/** Categories, in the order an engagement runs rather than alphabetically. */
const ORDER = ['recon', 'infra', 'vulns', 'code', 'mobile', 'container', 'ai', 'chains', 'meta'];
const rank = (c: string) => {
  const i = ORDER.indexOf(c);
  return i === -1 ? ORDER.length : i;
};

const NOTE: Record<string, string> = {
  recon: 'Mapping the surface before anything is touched.',
  infra: 'Hosts, services, directories and the network between them.',
  vulns: 'One class of finding each, with its own rules about what counts as proof.',
  code: 'Reading the source for what traffic cannot show.',
  mobile: 'Android and iOS packages, and what they talk to.',
  container: 'Images, runtimes and what escapes them.',
  ai: 'Models, prompts and the tools they are given.',
  chains: 'Several findings combined into one consequence.',
  meta: 'The shape of the work: recon, re-proof, false positives, severity, the write-up.',
};

function PlaybookModal({ name, onClose }: { name: string; onClose: () => void }) {
  const [full, setFull] = useState<Full | null>(null);
  const [error, setError] = useState('');

  useEffect(() => {
    let live = true;
    api
      .get<Full>(`/offensive/playbooks/${encodeURIComponent(name)}`)
      .then((p) => live && setFull(p))
      .catch((e) => live && setError(String(e.message || e)));
    return () => {
      live = false;
    };
  }, [name]);

  return (
    <Modal open onClose={onClose} title={full?.title || name} width={880}>
      <div className="space-y-4">
        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={() => {
              void navigator.clipboard.writeText(`/${name}`);
              toast(`Copied /${name}`);
            }}
            className="inline-flex items-center gap-1.5 rounded-md bg-acc-400/10 px-2 py-1 font-mono text-[12px] text-acc-300 hover:bg-acc-400/20"
          >
            <Copy className="size-3" /> /{name}
          </button>
          {full && <span className="label">{full.category}</span>}
          {full?.chains.map((c) => (
            <span key={c} className="inline-flex items-center gap-1 rounded-md bg-edge/[0.05] px-2 py-1 font-mono text-[11px] text-ink-300">
              <ArrowRight className="size-3" /> {c}
            </span>
          ))}
        </div>
        {!!full?.triggers.length && (
          <div className="text-[12px] text-ink-400">
            Looks for: <span className="font-mono text-ink-300">{full.triggers.join(', ')}</span>
          </div>
        )}
        {error && <div className="text-[13px] text-bad">{error}</div>}
        {!full && !error && <div className="text-[13px] text-ink-400">Reading the playbook…</div>}
        {full && (
          <pre className="max-h-[56vh] overflow-auto whitespace-pre-wrap rounded-lg border border-edge/[0.07] bg-ink-900 p-4 font-mono text-[12px] leading-relaxed text-ink-200">
            {full.instructions}
          </pre>
        )}
      </div>
    </Modal>
  );
}

export function PlaybookLibrary() {
  const [list, setList] = useState<PlaybookRef[]>([]);
  const [cats, setCats] = useState<{ name: string; count: number }[]>([]);
  const [q, setQ] = useState('');
  const [cat, setCat] = useState<string | null>(null);
  const [open, setOpen] = useState<string | null>(null);
  const [failed, setFailed] = useState('');

  useEffect(() => {
    api
      .get<{ playbooks: PlaybookRef[]; categories: { name: string; count: number }[] }>('/offensive/playbooks')
      .then((d) => {
        setList(d.playbooks);
        setCats([...d.categories].sort((a, b) => rank(a.name) - rank(b.name)));
      })
      .catch((e) => setFailed(String(e.message || e)));
  }, []);

  const shown = useMemo(() => {
    const needle = q.trim().toLowerCase();
    return list.filter(
      (p) =>
        (!cat || p.category === cat) &&
        (!needle || p.name.includes(needle) || p.title.toLowerCase().includes(needle) || p.triggers.some((t) => t.toLowerCase().includes(needle))),
    );
  }, [list, q, cat]);

  const grouped = useMemo(() => {
    const by = new Map<string, PlaybookRef[]>();
    for (const p of shown) (by.get(p.category) ?? by.set(p.category, []).get(p.category)!).push(p);
    return [...by].sort((a, b) => rank(a[0]) - rank(b[0]));
  }, [shown]);

  if (failed)
    return (
      <div className="panel p-6 text-[13px] text-ink-300">
        The library could not be read: <span className="text-bad">{failed}</span>
      </div>
    );

  if (!list.length)
    return (
      <div className="panel p-10 text-center">
        <div className="mx-auto mb-4 grid size-12 place-items-center rounded-xl bg-acc-400/10">
          <BookOpen className="size-5 text-acc-300" />
        </div>
        <div className="text-[15px] font-medium text-ink-50">No playbooks on this machine</div>
        <div className="mx-auto mt-1.5 max-w-[470px] text-[13px] text-ink-300">
          The library is read from <span className="font-mono text-ink-200">agents_md/</span> next to the console, or from the folder{' '}
          <span className="font-mono text-ink-200">NEUROSPLOIT_AGENTS_DIR</span> points at. An install without it simply has no playbooks; everything else works.
        </div>
      </div>
    );

  return (
    <>
      <div className="mb-5 flex flex-wrap items-center gap-3">
        <div className="field !py-0 flex max-w-[320px] flex-1 items-center gap-2">
          <Search className="size-3.5 text-ink-400" />
          <input className="flex-1 bg-transparent py-2 outline-none" placeholder="Search name, title or trigger" value={q} onChange={(e) => setQ(e.target.value)} />
          {q && (
            <button onClick={() => setQ('')} className="text-ink-400 hover:text-ink-100">
              <X className="size-3.5" />
            </button>
          )}
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          <button
            onClick={() => setCat(null)}
            className={clsx('h-7 rounded-lg px-3 text-[12px] font-medium transition', cat === null ? 'bg-acc-500 text-white' : 'bg-edge/[0.04] text-ink-300 hover:bg-edge/[0.08] hover:text-ink-100')}
          >
            All ({list.length})
          </button>
          {cats.map((c) => (
            <button
              key={c.name}
              onClick={() => setCat(c.name)}
              className={clsx(
                'inline-flex h-7 items-center gap-1.5 rounded-lg px-3 text-[12px] font-medium transition',
                cat === c.name ? 'bg-acc-500 text-white' : 'bg-edge/[0.04] text-ink-300 hover:bg-edge/[0.08] hover:text-ink-100',
              )}
            >
              <Layers className="size-3" /> {c.name}
              <span className="text-[10px] opacity-60">({c.count})</span>
            </button>
          ))}
        </div>
      </div>

      <div className="mb-5 rounded-lg border border-edge/[0.07] bg-edge/[0.02] px-4 py-3 text-[12.5px] leading-relaxed text-ink-300">
        Type <span className="font-mono text-acc-300">/name</span> in a chat to put one playbook on the work, or{' '}
        <span className="font-mono text-acc-300">/category</span> to let the planner pick from a whole class. A name wins over a category when both exist. Whatever you
        do not name, the planner may still choose from the library on its own — these are suggestions to it, and the step that runs a playbook is handed the whole
        methodology, not the extract shown here.
      </div>

      <div className="space-y-7">
        {grouped.map(([name, items]) => (
          <div key={name}>
            <div className="mb-2 flex items-baseline gap-2">
              <span className="label">{name}</span>
              <span className="text-[11px] text-ink-500">{items.length}</span>
              {NOTE[name] && <span className="truncate text-[12px] text-ink-400">— {NOTE[name]}</span>}
            </div>
            <div className="divide-y divide-edge/[0.05] overflow-hidden rounded-lg border border-edge/[0.06] bg-ink-850">
              {items.map((p) => (
                <button key={p.name} onClick={() => setOpen(p.name)} className="flex w-full items-center gap-3 px-3.5 py-2 text-left transition hover:bg-edge/[0.04]">
                  <span className="w-[230px] shrink-0 truncate font-mono text-[12px] text-acc-300">/{p.name}</span>
                  <span className="min-w-0 flex-1 truncate text-[12.5px] text-ink-100">{p.title}</span>
                  {!!p.chains.length && (
                    <span className="hidden shrink-0 items-center gap-1 text-[11px] text-ink-500 sm:inline-flex">
                      <ArrowRight className="size-3" />
                      {p.chains.length}
                    </span>
                  )}
                  <span className="w-14 shrink-0 text-right font-mono text-[11px] text-ink-500">{Math.max(1, Math.round(p.size / 1024))}k</span>
                </button>
              ))}
            </div>
          </div>
        ))}
        {!shown.length && <div className="py-10 text-center text-[13px] text-ink-400">No playbook matches {q ? `"${q}"` : 'this category'}.</div>}
      </div>

      {open && <PlaybookModal name={open} onClose={() => setOpen(null)} />}
    </>
  );
}
