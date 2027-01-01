/**
 * The reviewed methodologies NeuroSploit ships with, as the Skills page draws them.
 *
 * They sit in the same list as the operator's own skills, because to the person picking one they are the
 * same kind of thing. What every card keeps visible is the difference that matters at the moment of use:
 * a playbook is written `/skill name` and nobody edits it here, a skill of your own is `/name` and you do.
 */
import { useEffect, useState } from 'react';
import clsx from 'clsx';
import { ArrowRight, BookOpen, Copy } from 'lucide-react';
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
export const ORDER = ['recon', 'infra', 'vulns', 'code', 'mobile', 'container', 'ai', 'chains', 'meta'];
export const rank = (c: string) => {
  const i = ORDER.indexOf(c);
  return i === -1 ? ORDER.length : i;
};

export const NOTE: Record<string, string> = {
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

export function PlaybookModal({ name, onClose }: { name: string; onClose: () => void }) {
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
export function PlaybookCard({ p, i, onClick }: { p: PlaybookRef; i: number; onClick: () => void }) {
  return (
    <motion.button
      initial={{ opacity: 0, y: 8 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ delay: Math.min(i, 12) * 0.02 }}
      onClick={onClick}
      className="group relative flex min-h-[150px] flex-col overflow-hidden rounded-xl border border-edge/[0.06] bg-ink-850 p-4 text-start transition hover:border-edge/[0.12] hover:bg-ink-800"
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
        <span className="ms-auto font-mono">{Math.max(1, Math.round(p.size / 1024))}k</span>
      </div>
    </motion.button>
  );
}
