/**
 * The playbook library: the reviewed methodologies NeuroSploit ships with.
 *
 * These are not the operator's skills and the page does not pretend they are. They live on disk in the
 * open part of the repository, nobody edits them here, and they are shown read-only — with the one thing
 * an operator actually needs from a list of five hundred: the name to type, and what the playbook looks for.
 */
import { useEffect, useMemo, useState } from 'react';
import clsx from 'clsx';
import { ArrowRight, BookOpen, ChevronRight, Copy, Layers, Search, X } from 'lucide-react';
import { motion } from 'motion/react';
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
              void navigator.clipboard.writeText(`/skill ${name}`);
              toast(`Copied /skill ${name}`);
            }}
            className="inline-flex items-center gap-1.5 rounded-md bg-acc-400/10 px-2 py-1 font-mono text-[12px] text-acc-300 hover:bg-acc-400/20"
          >
            <Copy className="size-3" /> /skill {name}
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

/** One playbook, in the shape the skills pane uses for a skill: it is the same kind of thing to pick. */
function PlaybookCard({ p, i, onClick }: { p: PlaybookRef; i: number; onClick: () => void }) {
  return (
    <motion.button
      initial={{ opacity: 0, y: 8 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ delay: Math.min(i, 12) * 0.02 }}
      onClick={onClick}
      className="group relative flex min-h-[150px] flex-col overflow-hidden rounded-xl border border-edge/[0.06] bg-ink-850 p-4 text-left transition hover:border-edge/[0.12] hover:bg-ink-800"
    >
      <div className="pointer-events-none absolute -right-8 -top-8 size-24 rounded-full bg-acc-400 opacity-[0.08] blur-2xl transition group-hover:opacity-[0.16]" />
      <div className="flex items-start gap-2.5">
        <div className="grid size-8 shrink-0 place-items-center rounded-lg bg-acc-400/10">
          <BookOpen className="size-4 text-acc-300" />
        </div>
        <div className="min-w-0 flex-1">
          <div className="truncate text-[13.5px] font-medium text-ink-50">{p.title}</div>
          <div className="truncate font-mono text-[11.5px] text-acc-300">/skill {p.name}</div>
        </div>
      </div>
      {!!p.triggers.length && (
        <div className="mt-3 flex flex-wrap gap-1">
          {p.triggers.slice(0, 4).map((t) => (
            <span key={t} className="truncate rounded bg-edge/[0.05] px-1.5 py-0.5 font-mono text-[10.5px] text-ink-300">
              {t}
            </span>
          ))}
          {p.triggers.length > 4 && <span className="px-1 py-0.5 text-[10.5px] text-ink-500">+{p.triggers.length - 4}</span>}
        </div>
      )}
      <div className="mt-auto flex items-center gap-3 pt-3 text-[11px] text-ink-500">
        <span className="uppercase tracking-[0.1em]">{p.category}</span>
        {!!p.chains.length && (
          <span className="inline-flex items-center gap-1" title={`Hands off to: ${p.chains.join(', ')}`}>
            <ArrowRight className="size-3" /> {p.chains.length}
          </span>
        )}
        <span className="ml-auto font-mono">{Math.max(1, Math.round(p.size / 1024))}k</span>
      </div>
    </motion.button>
  );
}

export function PlaybookLibrary() {
  const [list, setList] = useState<PlaybookRef[]>([]);
  const [cats, setCats] = useState<{ name: string; count: number }[]>([]);
  const [q, setQ] = useState('');
  const [cat, setCat] = useState<string | null>(null);
  const [open, setOpen] = useState<string | null>(null);
  const [folded, setFolded] = useState<Set<string>>(new Set());
  const toggleFold = (name: string) =>
    setFolded((f) => {
      const next = new Set(f);
      next.has(name) ? next.delete(name) : next.add(name);
      return next;
    });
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
              onClick={() => setCat(c.name === cat ? null : c.name)}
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

      <div className="mb-6 rounded-lg border border-edge/[0.07] bg-edge/[0.02] px-4 py-3 text-[12.5px] leading-relaxed text-ink-300">
        Type <span className="font-mono text-acc-300">/skill {'<name>'}</span> in a chat to put one playbook on the work, or{' '}
        <span className="font-mono text-acc-300">/skill {'<group>'}</span> to let the planner pick from a whole class. Several at once:{' '}
        <span className="font-mono text-acc-300">/skill bola, sqli</span>. Whatever you do not name, the planner may still choose from the library on its own.
      </div>

      {cat || q ? (
        <div className="grid grid-cols-1 gap-3 md:grid-cols-2 lg:grid-cols-3">
          {shown.map((p, i) => (
            <PlaybookCard key={p.name} p={p} i={i} onClick={() => setOpen(p.name)} />
          ))}
          {!shown.length && <div className="col-span-full py-10 text-center text-[13px] text-ink-400">No playbook matches {q ? `"${q}"` : 'this category'}.</div>}
        </div>
      ) : (
        <div className="space-y-8">
          {grouped.map(([name, items]) => (
            <div key={name}>
              <div className={clsx('flex items-center gap-2', !folded.has(name) && 'mb-3')}>
                <button
                  onClick={() => toggleFold(name)}
                  title={folded.has(name) ? 'Show these playbooks' : 'Hide these playbooks'}
                  aria-expanded={!folded.has(name)}
                  className="-ml-1 grid size-6 place-items-center rounded-md text-ink-500 transition hover:bg-edge/[0.05] hover:text-ink-100"
                >
                  <ChevronRight className={clsx('size-4 transition-transform', !folded.has(name) && 'rotate-90')} />
                </button>
                <button onClick={() => setCat(name)} title="Show only this class" className="group flex cursor-pointer items-center gap-2">
                  <Layers className="size-4 text-acc-400" />
                  <span className="text-[14px] font-semibold text-ink-100 transition group-hover:text-ink-50">{name}</span>
                  <span className="rounded bg-edge/[0.04] px-1.5 py-0.5 text-[11px] text-ink-400">{items.length}</span>
                </button>
                {NOTE[name] && <span className="truncate text-[12px] text-ink-400">— {NOTE[name]}</span>}
              </div>
              {!folded.has(name) && (
                <div className="grid grid-cols-1 gap-3 md:grid-cols-2 lg:grid-cols-3">
                  {items.slice(0, 6).map((p, i) => (
                    <PlaybookCard key={p.name} p={p} i={i} onClick={() => setOpen(p.name)} />
                  ))}
                  {items.length > 6 && (
                    <button
                      onClick={() => setCat(name)}
                      className="grid min-h-[150px] place-items-center rounded-xl border border-dashed border-edge/[0.08] p-4 text-[13px] text-ink-300 transition hover:border-acc-400/40 hover:bg-acc-400/[0.03] hover:text-ink-50"
                    >
                      <span className="inline-flex items-center gap-2">
                        +{items.length - 6} more <ChevronRight className="size-4" />
                      </span>
                    </button>
                  )}
                </div>
              )}
            </div>
          ))}
        </div>
      )}

      {open && <PlaybookModal name={open} onClose={() => setOpen(null)} />}
    </>
  );
}
