/**
 * Putting the library on a step.
 *
 * Two libraries reach an agent, and they are not the same thing. Skills are what the operator wrote —
 * how a finding is written up, what the rules of engagement are, how their paperwork looks. Playbooks
 * are the five hundred reviewed methodologies that ship with NeuroSploit, each with its own rules about
 * what counts as proof.
 *
 * Both were already understood by the planner and the executor, and neither was pickable here in any way
 * that survived a library bigger than a handful: skills were a flat wall of chips with no search and no
 * categories, and playbooks had no field at all, so a step could only get one if the planner thought of it.
 * That is what made the library look unused — it was unreachable, not unwanted.
 *
 * A category of skills is attached by reference (`cat:Reporting`), not by copying its names in: a skill
 * written next month lands on the step by itself. Playbooks are named one by one, because a category of
 * them is 268 files and a step carries about sixty thousand characters of playbook in total.
 */
import clsx from 'clsx';
import { BookOpen, ChevronDown, ChevronRight, Library, Search, Sparkles, X } from 'lucide-react';
import { useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { useApp } from '@/lib/store';
import { usePlaybooks, type PlaybookRef } from '@/lib/playbooks';
import type { Skill } from '@/lib/types';

/** A step asking for a whole category of skills writes this; the server expands it when the step runs. */
const CAT = 'cat:';
export const isCategoryRef = (v: string) => v.toLowerCase().startsWith(CAT);
export const categoryOf = (v: string) => v.slice(CAT.length);

const UNFILED = 'Uncategorised';
const match = (q: string, hay: string) => !q || hay.toLowerCase().includes(q.toLowerCase());

function Empty({ to, children }: { to: string; children: React.ReactNode }) {
  return (
    <Link to={to} className="flex items-center gap-2 rounded-lg border border-dashed border-edge/[0.08] px-2.5 py-2 text-[11.5px] text-ink-400 hover:text-ink-100">
      <Library className="size-3.5" /> {children}
    </Link>
  );
}

/** A name on the step that the library no longer holds — shown so it can be seen and removed, never silently. */
function Stale({ names, onRemove }: { names: string[]; onRemove: (n: string) => void }) {
  if (!names.length) return null;
  return (
    <div className="flex flex-wrap gap-1">
      {names.map((n) => (
        <span key={n} title="Not in the library any more" className="inline-flex items-center gap-1 rounded-md border border-warn/20 bg-warn/[0.06] px-1.5 py-0.5 text-[10.5px] text-warn/90 font-mono">
          {n}
          <button onClick={() => onRemove(n)}><X className="size-3" /></button>
        </span>
      ))}
    </div>
  );
}

// ---------------------------------------------------------------- Skills

/**
 * The operator's own skills, by category.
 *
 * A category header toggles the whole category by reference. With it on, its skills are shown as included
 * rather than hidden: somebody needs to see what the reference resolves to today without leaving the step.
 */
export function SkillPicker({ value, onChange }: { value: string[]; onChange: (v: string[]) => void }) {
  const skills = useApp((s) => s.skills);
  const [q, setQ] = useState('');

  const groups = useMemo(() => {
    const by = new Map<string, Skill[]>();
    for (const k of skills) (by.get(k.category?.trim() || UNFILED) ?? by.set(k.category?.trim() || UNFILED, []).get(k.category?.trim() || UNFILED)!).push(k);
    return [...by]
      .sort((a, b) => (a[0] === UNFILED ? 1 : 0) - (b[0] === UNFILED ? 1 : 0) || a[0].localeCompare(b[0]))
      .map(([name, list]) => ({ name, list: [...list].sort((x, y) => x.name.localeCompare(y.name)) }));
  }, [skills]);

  if (!skills.length) return <Empty to="/skills">Write skills in the library — house rules this step should follow</Empty>;

  const cats = new Set(value.filter(isCategoryRef).map((v) => categoryOf(v).toLowerCase()));
  const covered = (k: Skill) => cats.has((k.category?.trim() || UNFILED).toLowerCase());
  const on = (k: Skill) => value.includes(k.name) || covered(k);
  const toggle = (k: Skill) => onChange(value.includes(k.name) ? value.filter((x) => x !== k.name) : [...value, k.name]);
  const toggleCat = (name: string, list: Skill[]) => {
    const ref = CAT + name;
    if (cats.has(name.toLowerCase())) return onChange(value.filter((v) => !isCategoryRef(v) || categoryOf(v).toLowerCase() !== name.toLowerCase()));
    // The category covers them from here on, so the names it subsumes go: two ways of saying the same thing
    // on one step is how a step ends up with a skill nobody meant to pin.
    const names = new Set(list.map((k) => k.name));
    onChange([...value.filter((v) => !names.has(v)), ref]);
  };

  const known = new Set(skills.map((k) => k.name));
  const stale = value.filter((v) => (isCategoryRef(v) ? !skills.some((k) => (k.category?.trim() || UNFILED).toLowerCase() === categoryOf(v).toLowerCase()) : !known.has(v)));

  return (
    <div className="space-y-2">
      {skills.length > 8 && (
        <div className="flex items-center gap-1.5 rounded-md border border-edge/[0.05] bg-edge/[0.04] px-2 h-7">
          <Search className="size-3 text-ink-400" />
          <input value={q} onChange={(e) => setQ(e.target.value)} placeholder={`Filter ${skills.length} skills`} className="min-w-0 flex-1 bg-transparent text-[12px] outline-none" />
        </div>
      )}
      {groups.map((g) => {
        const shown = g.list.filter((k) => match(q, `${k.name} ${k.title} ${k.description} ${g.name}`));
        if (!shown.length) return null;
        const whole = cats.has(g.name.toLowerCase());
        const picked = g.list.filter((k) => value.includes(k.name)).length;
        return (
          <div key={g.name} className={clsx('rounded-lg border', whole || picked ? 'border-acc-400/30' : 'border-edge/[0.06]')}>
            <div className="flex items-center gap-2 px-2.5 py-1.5">
              <span className="min-w-0 flex-1 truncate text-[11px] uppercase tracking-[0.08em] text-ink-400">
                {g.name} <span className="text-ink-500">{whole ? `all ${g.list.length}` : picked ? `${picked}/${g.list.length}` : g.list.length}</span>
              </span>
              {g.name !== UNFILED && (
                <button
                  onClick={() => toggleCat(g.name, g.list)}
                  title={whole ? 'Stop following this category' : 'Follow the whole category — skills added to it later come too'}
                  className={clsx('h-6 rounded-md border px-2 text-[11px] transition', whole ? 'border-acc-400/50 bg-acc-400/10 text-ink-50' : 'border-edge/[0.08] text-ink-300 hover:text-ink-100')}
                >
                  {whole ? 'Whole category' : 'Use all'}
                </button>
              )}
            </div>
            <div className="flex flex-wrap gap-1.5 border-t border-edge/[0.05] p-2">
              {shown.map((k) => (
                <button
                  key={k.id}
                  title={covered(k) ? `Comes with the ${g.name} category` : k.description}
                  disabled={covered(k)}
                  onClick={() => toggle(k)}
                  className={clsx(
                    'inline-flex items-center gap-1.5 rounded-lg border px-2 py-1 font-mono text-[11.5px] transition',
                    on(k) ? 'text-ink-50' : 'border-edge/[0.06] text-ink-300 hover:text-ink-100',
                    covered(k) && 'opacity-60',
                  )}
                  style={on(k) ? { borderColor: k.color + '66', background: k.color + '18' } : undefined}
                >
                  <Sparkles className="size-3" style={{ color: k.color }} /> /{k.name}
                </button>
              ))}
            </div>
          </div>
        );
      })}
      <Stale names={stale} onRemove={(n) => onChange(value.filter((x) => x !== n))} />
    </div>
  );
}

// ---------------------------------------------------------------- Playbooks

/** What a step carries of the playbooks it names, before each one is cut to fit. Mirrors the executor. */
const PLAYBOOK_BUDGET = 60_000;

/**
 * The reviewed library, by category.
 *
 * Search looks across all five hundred, because somebody who knows they want `jwt-none` should not have to
 * know which category it is filed under. The budget line is the honest version of "attach what you need":
 * the step's share is fixed, so the twentieth playbook costs the other nineteen.
 */
export function PlaybookPicker({ value, onChange }: { value: string[]; onChange: (v: string[]) => void }) {
  const { playbooks, categories } = usePlaybooks();
  const [q, setQ] = useState('');
  const [open, setOpen] = useState<string | null>(null);

  const byName = useMemo(() => new Map(playbooks.map((p) => [p.name, p])), [playbooks]);
  const picked = value.map((n) => byName.get(n)).filter((p): p is PlaybookRef => !!p);
  const bytes = picked.reduce((n, p) => n + (p.size || 0), 0);
  const stale = value.filter((n) => !byName.has(n));

  if (!playbooks.length) return <Empty to="/arsenal">The playbook library is not installed on this console</Empty>;

  const toggle = (n: string) => onChange(value.includes(n) ? value.filter((x) => x !== n) : [...value, n]);
  const hits = q.trim() ? playbooks.filter((p) => match(q, `${p.name} ${p.title} ${p.category} ${p.triggers.join(' ')}`)).slice(0, 60) : [];

  const Row = ({ p, cat }: { p: PlaybookRef; cat?: boolean }) => (
    <label key={p.name} title={p.triggers.length ? `Looks for: ${p.triggers.join(', ')}` : p.title} className="flex cursor-pointer items-start gap-2 rounded px-1.5 py-1 text-[11.5px] hover:bg-edge/[0.03]">
      <input type="checkbox" className="mt-0.5 accent-[#45b4ff]" checked={value.includes(p.name)} onChange={() => toggle(p.name)} />
      <span className="min-w-0 flex-1">
        <span className="block truncate font-mono text-ink-100">{p.name}</span>
        <span className="block truncate text-ink-400">{p.title}</span>
      </span>
      {cat && <span className="shrink-0 text-[10px] uppercase tracking-[0.08em] text-ink-500">{p.category}</span>}
    </label>
  );

  return (
    <div className="space-y-2">
      <div className="flex items-center gap-1.5 rounded-md border border-edge/[0.05] bg-edge/[0.04] px-2 h-7">
        <Search className="size-3 text-ink-400" />
        <input value={q} onChange={(e) => setQ(e.target.value)} placeholder={`Search ${playbooks.length} playbooks`} className="min-w-0 flex-1 bg-transparent text-[12px] outline-none" />
        {q && <button onClick={() => setQ('')}><X className="size-3 text-ink-400" /></button>}
      </div>

      {q.trim() ? (
        <div className="max-h-64 space-y-0.5 overflow-auto rounded-lg border border-edge/[0.06] p-2">
          {hits.length ? hits.map((p) => <Row key={p.name} p={p} cat />) : <div className="px-1.5 py-1 text-[11.5px] text-ink-400">Nothing matches.</div>}
        </div>
      ) : (
        categories.map((c) => {
          const list = playbooks.filter((p) => p.category === c.name);
          const n = list.filter((p) => value.includes(p.name)).length;
          const isOpen = open === c.name;
          return (
            <div key={c.name} className={clsx('rounded-lg border', n ? 'border-acc-400/30' : 'border-edge/[0.06]')}>
              <button onClick={() => setOpen(isOpen ? null : c.name)} className="flex w-full items-center gap-1.5 px-2.5 py-2 text-start">
                {isOpen ? <ChevronDown className="size-3 text-ink-400" /> : <ChevronRight className="size-3 text-ink-400" />}
                <BookOpen className="size-3.5 shrink-0 text-acc-300" />
                <span className="truncate text-[12px] text-ink-100">{c.name}</span>
                <span className="shrink-0 text-[10.5px] text-ink-400">{n ? `${n} of ${c.count}` : `${c.count} playbooks`}</span>
              </button>
              {isOpen && (
                <div className="max-h-64 space-y-0.5 overflow-auto border-t border-edge/[0.05] p-2">
                  {list.map((p) => <Row key={p.name} p={p} />)}
                </div>
              )}
            </div>
          );
        })
      )}

      {picked.length > 0 && (
        <div className="flex flex-wrap items-center gap-1.5">
          {picked.map((p) => (
            <span key={p.name} className="inline-flex items-center gap-1 rounded-md border border-acc-400/30 bg-acc-400/10 px-1.5 py-0.5 font-mono text-[10.5px] text-ink-50">
              {p.name}
              <button onClick={() => toggle(p.name)}><X className="size-3" /></button>
            </span>
          ))}
        </div>
      )}
      {picked.length > 0 && (
        <div className={clsx('text-[10.5px]', bytes > PLAYBOOK_BUDGET ? 'text-warn' : 'text-ink-500')}>
          {bytes > PLAYBOOK_BUDGET
            ? `${picked.length} playbooks · ${Math.round(bytes / 1000)} KB, more than the ~60 KB a step carries: each one is cut to fit. Drop the ones this target does not justify.`
            : `${picked.length} playbook${picked.length > 1 ? 's' : ''} · ${Math.round(bytes / 1000)} KB of the ~60 KB a step carries, in full.`}
        </div>
      )}
      <Stale names={stale} onRemove={(n) => onChange(value.filter((x) => x !== n))} />
    </div>
  );
}
