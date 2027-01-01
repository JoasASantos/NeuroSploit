import clsx from 'clsx';
import { motion } from 'motion/react';
import { Archive, BookOpen, Check, ChevronRight, FileUp, FolderOpen, Layers, Plus, RefreshCw, Search, Sparkles, Terminal, Trash2, Wand2 } from 'lucide-react';
import { useEffect, useMemo, useRef, useState } from 'react';
import { api, auth } from '@/lib/api';
import { useApp } from '@/lib/store';
import type { Skill } from '@/lib/types';
import { PageHeader } from '@/components/Shell';
import { Button, Modal, toast } from '@/components/ui';
import { toolChipLabel, toolIcon } from '@/canvas/meta';
import { ToolPicker } from '@/components/ToolPicker';
import { NOTE, PlaybookCard, PlaybookModal, rank, type PlaybookRef } from '@/components/PlaybookLibrary';
import { usePlaybooks } from '@/lib/playbooks';

const COLORS = ['#45b4ff', '#7cc7ff', '#5fd4a0', '#ffc66d', '#ff8a7a', '#f472b6', '#a1a1aa'];
const slug = (s: string) => s.toLowerCase().trim().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 48);

async function uploadSkill(file: File, category?: string): Promise<{ skill?: Skill; imported?: Skill[]; updated?: boolean }> {
  const params = new URLSearchParams({ name: file.name });
  if (category) params.set('category', category);
  const res = await fetch(`/api/skills/upload?${params}`, {
    method: 'POST',
    headers: { 'content-type': 'application/octet-stream', ...(auth.token ? { authorization: `Bearer ${auth.token}` } : {}) },
    body: file,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || res.statusText);
  return data;
}

function SkillCard({ s, onClick, i }: { s: Skill; onClick: () => void; i: number }) {
  return (
    <motion.button
      key={s.id}
      initial={{ opacity: 0, y: 8 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ delay: i * 0.03 }}
      onClick={onClick}
      className="group relative text-start rounded-xl border border-edge/[0.06] bg-ink-850 hover:bg-ink-800 hover:border-edge/[0.12] p-4 transition overflow-hidden flex flex-col"
    >
      <div className="pointer-events-none absolute -right-8 -top-8 size-24 rounded-full blur-2xl opacity-20 group-hover:opacity-35 transition" style={{ background: s.color }} />
      <div className="flex items-center gap-2.5">
        <span className="size-8 rounded-lg grid place-items-center" style={{ background: s.color + '1f' }}>
          <Sparkles className="size-4" style={{ color: s.color }} />
        </span>
        <div className="min-w-0">
          <div className="text-[13.5px] font-medium text-ink-50 truncate">{s.title}</div>
          <div className="font-mono text-[11.5px] truncate" style={{ color: s.color }}>
            /{s.name}
          </div>
        </div>
      </div>
      <div className="text-[12px] text-ink-300 mt-3 leading-snug line-clamp-2 min-h-[34px]">{s.description || s.instructions}</div>
      <div className="mt-3 flex items-center gap-1.5 flex-wrap">
        {s.tools.map((t) => {
          const TI = toolIcon(t);
          return (
            <span key={t} className="inline-flex items-center gap-1 rounded-md bg-edge/[0.04] px-1.5 py-0.5 text-[10.5px] font-mono text-ink-300">
              <TI className="size-3" /> {toolChipLabel(t)}
            </span>
          );
        })}
        {s.scripts && s.scripts.length > 0 && (
          <span title={s.dir || ''} className="inline-flex items-center gap-1 rounded-md bg-warn/[0.08] px-1.5 py-0.5 text-[10.5px] text-warn/90">
            <Terminal className="size-3" /> {s.scripts.length} scripts
          </span>
        )}
        <span className="ms-auto text-[10.5px] text-ink-400">{s.uses ? `used ${s.uses}\u00d7` : 'not used yet'}</span>
      </div>
    </motion.button>
  );
}

export function SkillsPage() {
  const { skills, refreshSkills } = useApp();
  const pack = usePlaybooks();
  const [editing, setEditing] = useState<Skill | 'new' | null>(null);
  const [reading, setReading] = useState<string | null>(null);
  const [q, setQ] = useState('');
  const [activeCategory, setActiveCategory] = useState<string | null>(null);
  const [folderOpen, setFolderOpen] = useState(false);
  const [dragging, setDragging] = useState(false);
  const fileInput = useRef<HTMLInputElement>(null);

  // Categories folded with their arrow (remembered on this browser).
  const [folded, setFolded] = useState<Set<string>>(() => {
    try {
      return new Set(JSON.parse(localStorage.getItem('neurosploit.skills.folded') || '[]'));
    } catch {
      return new Set();
    }
  });
  const toggleFold = (cat: string) =>
    setFolded((f) => {
      const n = new Set(f);
      if (n.has(cat)) n.delete(cat);
      else n.add(cat);
      localStorage.setItem('neurosploit.skills.folded', JSON.stringify([...n]));
      return n;
    });

  useEffect(() => {
    refreshSkills();
  }, []);

  /*
   * One library, two origins.
   *
   * The shipped playbooks and the skills this operator wrote sit in the same list, because to the person
   * picking one they are the same kind of thing. What stays visible on every card is the difference that
   * matters when you go to use it: a playbook is written `/skill name`, a skill of your own is `/name`,
   * and only yours can be edited. Yours come first — it is a shorter list and it is the one you changed.
   */
  const MINE = 'Your skills';
  const groups = useMemo(() => {
    const out = new Map<string, { mine: Skill[]; packed: PlaybookRef[] }>();
    const slot = (k: string) => out.get(k) ?? out.set(k, { mine: [], packed: [] }).get(k)!;
    for (const k of skills) slot(k.category?.trim() || MINE).mine.push(k);
    for (const p of pack.playbooks) slot(p.category).packed.push(p);
    return [...out].sort(([a], [b]) => {
      // Yours first, then the classes in the order an engagement runs, then anything named by hand.
      if (a === MINE) return -1;
      if (b === MINE) return 1;
      const ra = rank(a);
      const rb = rank(b);
      return ra - rb || a.localeCompare(b);
    });
  }, [skills, pack]);

  const match = (text: string) => !q || text.toLowerCase().includes(q.toLowerCase());
  const shownGroups = useMemo(
    () =>
      groups
        .map(([name, g]) => {
          if (activeCategory !== null && name !== activeCategory) return null;
          const mine = g.mine.filter((k) => match(`${k.name} ${k.title} ${k.description} ${k.category ?? ''}`));
          const packed = g.packed.filter((p) => match(`${p.name} ${p.title} ${p.triggers.join(' ')} ${p.category}`));
          return mine.length || packed.length ? ([name, { mine, packed }] as const) : null;
        })
        .filter(Boolean) as (readonly [string, { mine: Skill[]; packed: PlaybookRef[] }])[],
    [groups, q, activeCategory],
  );

  const total = skills.length + pack.playbooks.length;
  const flat = activeCategory !== null || !!q;
  const nothing = !shownGroups.length;

  const upload = async (files: FileList | File[] | null) => {
    let added = 0;
    for (const f of Array.from(files || [])) {
      if (!/\.(md|markdown|txt|zip)$/i.test(f.name)) {
        toast(`${f.name}: use .md, .txt or .zip files`, 'error');
        continue;
      }
      try {
        const r = await uploadSkill(f);
        if (r.imported && r.imported.length > 1) {
          added += r.imported.length;
          toast(`Imported ${r.imported.length} skills from ${f.name}`, 'ok');
        } else if (r.skill) {
          added++;
          toast(`${r.updated ? 'Updated' : 'Added'} /${r.skill.name}`, 'ok');
        }
      } catch (e: any) {
        toast(`${f.name}: ${e.message}`, 'error');
      }
    }
    if (added) await refreshSkills();
  };

  const starters = async () => {
    const r = await api.post<{ added: number }>('/skills/starters');
    await refreshSkills();
    toast(r.added ? `Added ${r.added} starter skills` : 'The starters are already in your library', 'ok');
  };

  return (
    <div
      className={clsx('h-full overflow-auto', dragging && 'ring-2 ring-inset ring-acc-400/50 bg-acc-400/[0.03]')}
      onDragOver={(e) => {
        if (e.dataTransfer.types.includes('Files')) {
          e.preventDefault();
          setDragging(true);
        }
      }}
      onDragLeave={(e) => e.currentTarget === e.target && setDragging(false)}
      onDrop={(e) => {
        e.preventDefault();
        setDragging(false);
        upload(e.dataTransfer.files);
      }}
    >
      <div className="mx-auto max-w-[1080px] px-8 py-9">
        <PageHeader
          title="Skills"
          sub="The playbooks NeuroSploit ships and the ones you write, in one place. A playbook goes on the work with /skill <name>, or a whole class with /skill <group>; your own with /name. Drop .md or .zip files here to import."
          actions={
            <>
              <input ref={fileInput} type="file" accept=".md,.markdown,.txt,.zip" multiple hidden onChange={(e) => (upload(e.target.files), (e.target.value = ''))} />
              <Button icon={<FolderOpen className="size-4" />} onClick={() => setFolderOpen(true)}>
                From folder
              </Button>
              <Button icon={<FileUp className="size-4" />} onClick={() => fileInput.current?.click()}>
                Upload
              </Button>
              <Button variant="primary" icon={<Plus className="size-4" />} onClick={() => setEditing('new')}>
                New skill
              </Button>
            </>
          }
        />

        <div className="mb-5 flex flex-wrap items-center gap-3">
          <div className="field !py-0 flex max-w-[320px] flex-1 items-center gap-2">
            <Search className="size-3.5 text-ink-400" />
            <input className="flex-1 bg-transparent py-2 outline-none" placeholder="Search name, title or trigger" value={q} onChange={(e) => setQ(e.target.value)} />
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            <button
              onClick={() => setActiveCategory(null)}
              className={clsx(
                'h-7 rounded-lg px-3 text-[12px] font-medium transition',
                activeCategory === null ? 'bg-acc-500 text-white' : 'bg-edge/[0.04] text-ink-300 hover:bg-edge/[0.08] hover:text-ink-100',
              )}
            >
              All ({total})
            </button>
            {groups.map(([name, g]) => (
              <button
                key={name}
                onClick={() => setActiveCategory(name === activeCategory ? null : name)}
                className={clsx(
                  'inline-flex h-7 items-center gap-1.5 rounded-lg px-3 text-[12px] font-medium transition',
                  activeCategory === name ? 'bg-acc-500 text-white' : 'bg-edge/[0.04] text-ink-300 hover:bg-edge/[0.08] hover:text-ink-100',
                )}
              >
                {name === MINE ? <Sparkles className="size-3" /> : <Layers className="size-3" />} {name}
                <span className="text-[10px] opacity-60">({g.mine.length + g.packed.length})</span>
              </button>
            ))}
          </div>
        </div>

        {!total ? (
          <div className="panel p-10 text-center">
            <div className="mx-auto mb-4 grid size-12 place-items-center rounded-xl bg-acc-400/10">
              <Sparkles className="size-5 text-acc-300" />
            </div>
            <div className="text-[15px] font-medium text-ink-50">Nothing in the library</div>
            <div className="mx-auto mt-1.5 max-w-[480px] text-[13px] text-ink-300">
              The shipped playbooks are read from <span className="font-mono text-ink-200">agents_md/</span> beside the console, or from the folder{' '}
              <span className="font-mono text-ink-200">NEUROSPLOIT_AGENTS_DIR</span> points at. You can also write your own: a named set of instructions any agent can
              apply, used with <span className="font-mono text-acc-300">/name</span>.
            </div>
            <div className="mt-5 flex justify-center gap-3">
              <Button onClick={starters} icon={<Wand2 className="size-3.5" />}>
                Add starter skills
              </Button>
              <Button icon={<Archive className="size-3.5" />} onClick={() => fileInput.current?.click()}>
                Upload .zip / .md
              </Button>
              <Button variant="primary" onClick={() => setEditing('new')} icon={<Plus className="size-3.5" />}>
                Create a skill
              </Button>
            </div>
          </div>
        ) : nothing ? (
          <div className="py-12 text-center text-[13px] text-ink-400">Nothing matches {q ? `“${q}”` : 'this class'}.</div>
        ) : flat ? (
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2 lg:grid-cols-3">
            {shownGroups.flatMap(([, g]) => [
              ...g.mine.map((k, i) => <SkillCard key={k.id} s={k} i={i} onClick={() => setEditing(k)} />),
              ...g.packed.map((p, i) => <PlaybookCard key={p.name} p={p} i={i} onClick={() => setReading(p.name)} />),
            ])}
          </div>
        ) : (
          <div className="space-y-8">
            {shownGroups.map(([name, g]) => {
              const count = g.mine.length + g.packed.length;
              const open = !folded.has(name);
              return (
                <div key={name}>
                  <div className={clsx('flex items-center gap-2', open && 'mb-3')}>
                    <button
                      onClick={() => toggleFold(name)}
                      title={open ? 'Hide these' : 'Show these'}
                      aria-expanded={open}
                      className="-ms-1 grid size-6 place-items-center rounded-md text-ink-500 transition hover:bg-edge/[0.05] hover:text-ink-100"
                    >
                      <ChevronRight className={clsx('size-4 transition-transform', open && 'rotate-90')} />
                    </button>
                    <button onClick={() => setActiveCategory(name)} title="Show only these" className="group flex cursor-pointer items-center gap-2">
                      {name === MINE ? <Sparkles className="size-4 text-acc-400" /> : <Layers className="size-4 text-acc-400" />}
                      <span className="text-[14px] font-semibold text-ink-100 transition group-hover:text-ink-50">{name}</span>
                      <span className="rounded bg-edge/[0.04] px-1.5 py-0.5 text-[11px] text-ink-400">{count}</span>
                    </button>
                    {NOTE[name] && <span className="truncate text-[12px] text-ink-400">— {NOTE[name]}</span>}
                    {name === MINE && <span className="truncate text-[12px] text-ink-400">— yours, and the only ones you can edit here.</span>}
                  </div>
                  {open && (
                    <div className="grid grid-cols-1 gap-3 md:grid-cols-2 lg:grid-cols-3">
                      {g.mine.slice(0, 6).map((k, i) => (
                        <SkillCard key={k.id} s={k} i={i} onClick={() => setEditing(k)} />
                      ))}
                      {g.packed.slice(0, Math.max(0, 6 - Math.min(g.mine.length, 6))).map((p, i) => (
                        <PlaybookCard key={p.name} p={p} i={i} onClick={() => setReading(p.name)} />
                      ))}
                      {count > 6 && (
                        <button
                          onClick={() => setActiveCategory(name)}
                          className="grid min-h-[150px] place-items-center rounded-xl border border-dashed border-edge/[0.08] p-4 text-[13px] text-ink-300 transition hover:border-acc-400/40 hover:bg-acc-400/[0.03] hover:text-ink-50"
                        >
                          <span className="inline-flex items-center gap-2">
                            +{count - 6} more <ChevronRight className="size-4" />
                          </span>
                        </button>
                      )}
                      {name === MINE && (
                        <button
                          onClick={() => setEditing('new')}
                          className="grid min-h-[150px] place-items-center rounded-xl border border-dashed border-edge/[0.08] p-4 text-[13px] text-ink-300 transition hover:border-acc-400/40 hover:bg-acc-400/[0.03] hover:text-ink-50"
                        >
                          <span className="inline-flex items-center gap-2">
                            <Plus className="size-4" /> New skill
                          </span>
                        </button>
                      )}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>
      {reading && <PlaybookModal name={reading} onClose={() => setReading(null)} />}
      <SkillEditor
        value={editing}
        onClose={() => setEditing(null)}
        onSaved={refreshSkills}
        categories={[...new Set(skills.map((k) => k.category).filter(Boolean) as string[])]}
      />
      <FolderImport open={folderOpen} onClose={() => setFolderOpen(false)} onDone={refreshSkills} />
    </div>
  );
}

function SkillEditor({ value, onClose, onSaved, categories }: { value: Skill | 'new' | null; onClose: () => void; onSaved: () => Promise<void>; categories: string[] }) {
  const isNew = value === 'new';
  const cur = value && value !== 'new' ? value : null;
  const [title, setTitle] = useState('');
  const [name, setName] = useState('');
  const [nameTouched, setNameTouched] = useState(false);
  const [description, setDescription] = useState('');
  const [instructions, setInstructions] = useState('');
  const [picked, setPicked] = useState<string[]>([]);
  const [color, setColor] = useState(COLORS[0]);
  const [dir, setDir] = useState('');
  const [category, setCategory] = useState('');
  const [overrides, setOverrides] = useState('');
  const [reps, setReps] = useState<{ from: string; to: string }[]>([]);
  const [busy, setBusy] = useState(false);
  const [confirmDel, setConfirmDel] = useState(false);
  const key = value === 'new' ? 'new' : value?.id;
  const [lastKey, setLastKey] = useState<string | undefined>();
  if (key !== lastKey) {
    setLastKey(key);
    setTitle(cur?.title || '');
    setName(cur?.name || '');
    setNameTouched(!!cur);
    setDescription(cur?.description || '');
    setInstructions(cur?.instructions || '');
    setPicked(cur?.tools || []);
    setColor(cur?.color || COLORS[Math.floor(Math.random() * COLORS.length)]);
    setDir(cur?.dir || '');
    setCategory(cur?.category || '');
    setOverrides(cur?.overrides || '');
    setReps(cur?.replacements || []);
    setConfirmDel(false);
  }
  const finalName = useMemo(() => (nameTouched ? slug(name) : slug(title)), [name, title, nameTouched]);

  const save = async () => {
    setBusy(true);
    try {
      const body = { name: finalName, title, description, instructions, tools: picked, color, dir: dir.trim() || null, overrides, replacements: reps.filter((r) => r.from.trim()), category };
      if (isNew) await api.post('/skills', body);
      else await api.put(`/skills/${cur!.id}`, body);
      await onSaved();
      toast(`Saved /${finalName}`, 'ok');
      onClose();
    } catch (e: any) {
      toast(e.message, 'error');
    } finally {
      setBusy(false);
    }
  };
  const remove = async () => {
    await api.del(`/skills/${cur!.id}`);
    await onSaved();
    onClose();
  };

  return (
    <Modal
      open={!!value}
      onClose={onClose}
      title={isNew ? 'New skill' : `Edit /${cur?.name}`}
      width={680}
      footer={
        <>
          {!isNew &&
            (confirmDel ? (
              <Button variant="danger" className="me-auto" onClick={remove}>
                Delete /{cur?.name}
              </Button>
            ) : (
              <Button variant="ghost" className="me-auto !text-ink-400 hover:!text-bad" icon={<Trash2 className="size-3.5" />} onClick={() => setConfirmDel(true)}>
                Delete
              </Button>
            ))}
          <Button variant="ghost" onClick={onClose}>Cancel</Button>
          <Button variant="primary" onClick={save} loading={busy} disabled={!title.trim() || !finalName}>
            {isNew ? 'Create skill' : 'Save'}
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        <div className="grid grid-cols-[1fr_200px] gap-3">
          <div>
            <label className="label">Title</label>
            <input autoFocus className="field mt-1.5" value={title} onChange={(e) => setTitle(e.target.value)} placeholder="e.g. Brand voice" />
          </div>
          <div>
            <label className="label">Command</label>
            <div className="field mt-1.5 !flex items-center gap-0.5 font-mono !text-[12.5px]">
              <span className="text-acc-300">/</span>
              <input
                className="bg-transparent outline-none flex-1 min-w-0"
                value={nameTouched ? name : finalName}
                onChange={(e) => { setNameTouched(true); setName(e.target.value); }}
                placeholder="brand-voice"
              />
            </div>
          </div>
        </div>
        <div className="grid grid-cols-[1fr_200px] gap-3">
          <div>
            <label className="label">Description <span className="normal-case tracking-normal text-ink-400">(shown in the / menu)</span></label>
            <input className="field mt-1.5" value={description} onChange={(e) => setDescription(e.target.value)} placeholder="One line: what this skill makes an agent do" />
          </div>
          <div>
            <label className="label">Category</label>
            <CategoryPicker value={category} onChange={setCategory} categories={categories} placeholder="Pick one or type a new one" />
          </div>
        </div>
        <div>
          <label className="label">Instructions <span className="normal-case tracking-normal text-ink-400">(added to the system prompt — Markdown)</span></label>
          <textarea
            className="field mt-1.5 font-mono !text-[12.5px] leading-relaxed"
            rows={10}
            value={instructions}
            onChange={(e) => setInstructions(e.target.value)}
            placeholder={'- Write in a warm, confident voice\n- Lead with the benefit\n- Output a table: Issue | Impact | Fix'}
          />
        </div>
        <div>
          <label className="label">Tools this skill enables</label>
          <div className="mt-2">
            <ToolPicker value={picked} onChange={setPicked} accent="lav" />
          </div>
        </div>
        <div className="rounded-xl border border-acc-400/15 bg-acc-400/[0.03] p-3 space-y-3">
          <div>
            <label className="label">Adapt this skill</label>
            <div className="text-[11.5px] text-ink-400 mt-1">Your changes win over the skill's text and survive reloading the SKILL.md.</div>
          </div>
          <div>
            <div className="text-[11.5px] text-ink-300 mb-1.5">Replace text (e.g. the channel name)</div>
            <div className="space-y-1.5">
              {reps.map((r, i) => (
                <div key={i} className="grid grid-cols-[1fr_auto_1fr_auto] gap-1.5 items-center">
                  <input className="field !text-[12px]" value={r.from} placeholder="Papo de Cyber" onChange={(e) => setReps(reps.map((x, j) => (j === i ? { ...x, from: e.target.value } : x)))} />
                  <span className="text-ink-500 text-[12px]">{'\u2192'}</span>
                  <input className="field !text-[12px]" value={r.to} placeholder="Novo nome do canal" onChange={(e) => setReps(reps.map((x, j) => (j === i ? { ...x, to: e.target.value } : x)))} />
                  <button onClick={() => setReps(reps.filter((_, j) => j !== i))} className="size-7 grid place-items-center rounded text-ink-400 hover:text-bad">
                    <Trash2 className="size-3.5" />
                  </button>
                </div>
              ))}
              <button onClick={() => setReps([...reps, { from: '', to: '' }])} className="text-[11.5px] text-acc-300 hover:text-acc-200 inline-flex items-center gap-1">
                <Plus className="size-3" /> Add replacement
              </button>
            </div>
          </div>
          <div>
            <div className="text-[11.5px] text-ink-300 mb-1.5">Adjustments (take precedence over the skill)</div>
            <textarea className="field !text-[12px]" rows={3} value={overrides} onChange={(e) => setOverrides(e.target.value)} placeholder={'- Change duration to 20 min\n- Skip QA step'} />
          </div>
        </div>
        <div>
          <label className="label">Skill folder on this machine (optional)</label>
          <div className="mt-1.5 flex gap-2">
            <input className="field font-mono !text-[12px]" value={dir} onChange={(e) => setDir(e.target.value)} placeholder="/path/to/skill — its scripts/ become runnable via run_media_pipeline" />
            {cur?.dir && (
              <Button
                icon={<RefreshCw className="size-3.5" />}
                onClick={async () => {
                  try {
                    const k = await api.post<Skill>(`/skills/${cur.id}/reload`);
                    setTitle(k.title);
                    setDescription(k.description);
                    setInstructions(k.instructions);
                    setPicked(k.tools);
                    await onSaved();
                    toast('Reloaded SKILL.md from the folder', 'ok');
                  } catch (e: any) {
                    toast(e.message, 'error');
                  }
                }}
              >
                Reload
              </Button>
            )}
          </div>
          {cur?.scripts && cur.scripts.length > 0 && <div className="text-[11px] text-ink-400 mt-1.5 font-mono">scripts: {cur.scripts.join(', ')}</div>}
        </div>
        <div>
          <label className="label">Color</label>
          <div className="mt-2 flex gap-2">
            {COLORS.map((c) => (
              <button key={c} onClick={() => setColor(c)} className={clsx('size-6 rounded-full ring-offset-2 ring-offset-ink-850', color === c && 'ring-2 ring-white/70')} style={{ background: c }} />
            ))}
          </div>
        </div>
      </div>
    </Modal>
  );
}

function FolderImport({ open, onClose, onDone }: { open: boolean; onClose: () => void; onDone: () => Promise<void> }) {
  const { skills } = useApp();
  const categories = [...new Set(skills.map((k) => k.category || '').filter(Boolean))].sort();
  const [p, setP] = useState('');
  const [cat, setCat] = useState('');
  const [busy, setBusy] = useState(false);
  const go = async () => {
    setBusy(true);
    try {
      const r = await api.post<{ imported: Skill[] }>('/skills/import-folder', { path: p.trim(), category: cat.trim() });
      await onDone();
      toast(`Imported ${r.imported.map((k) => `/${k.name}`).join(', ')}`, 'ok');
      onClose();
    } catch (e: any) {
      toast(e.message, 'error');
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Import skills from a folder"
      width={560}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>Cancel</Button>
          <Button variant="primary" loading={busy} disabled={!p.trim()} onClick={go}>Import</Button>
        </>
      }
    >
      <div className="space-y-3">
        <div className="text-[12.5px] text-ink-300">
          A skill folder (with a <span className="font-mono">SKILL.md</span>) or a folder of skills (each subfolder with its own SKILL.md). Skills stay linked to their folders.
        </div>
        <input className="field font-mono" autoFocus value={p} onChange={(e) => setP(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && p.trim() && go()} placeholder="/Users/you/.claude/skills/canal-dark-cyber" />
        <div>
          <label className="label">Category (optional)</label>
          <CategoryPicker value={cat} onChange={setCat} categories={categories} placeholder="Pick one or type a new one — defaults to folder name" />
        </div>
        <div className="text-[11.5px] text-ink-500">Only the instance owner can link folders on this machine.</div>
      </div>
    </Modal>
  );
}

/** Category field: pick an existing category or type a new one ("Create …"). */
function CategoryPicker({ value, onChange, categories, placeholder }: { value: string; onChange: (v: string) => void; categories: string[]; placeholder?: string }) {
  const [open, setOpen] = useState(false);
  const [hi, setHi] = useState(0);
  const box = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const close = (e: MouseEvent) => !box.current?.contains(e.target as Node) && setOpen(false);
    document.addEventListener('mousedown', close);
    return () => document.removeEventListener('mousedown', close);
  }, []);
  const typed = value.trim();
  const list = categories.filter((c) => !typed || c.toLowerCase().includes(typed.toLowerCase()));
  const isNew = !!typed && !categories.some((c) => c.toLowerCase() === typed.toLowerCase());
  const rows: { label: string; value: string; create?: boolean }[] = [...list.map((c) => ({ label: c, value: c })), ...(isNew ? [{ label: typed, value: typed, create: true }] : [])];
  const pick = (v: string) => {
    onChange(v);
    setOpen(false);
  };
  return (
    <div ref={box} className="relative mt-1.5">
      <input
        className="field"
        value={value}
        onChange={(e) => {
          onChange(e.target.value);
          setOpen(true);
          setHi(0);
        }}
        onFocus={() => setOpen(true)}
        onKeyDown={(e) => {
          if (!open || !rows.length) return;
          if (e.key === 'ArrowDown') e.preventDefault(), setHi((h) => (h + 1) % rows.length);
          else if (e.key === 'ArrowUp') e.preventDefault(), setHi((h) => (h - 1 + rows.length) % rows.length);
          else if (e.key === 'Enter') e.preventDefault(), pick(rows[Math.min(hi, rows.length - 1)].value);
          else if (e.key === 'Escape') setOpen(false);
        }}
        placeholder={placeholder}
      />
      {open && (rows.length > 0 || !categories.length) && (
        <div className="absolute z-30 left-0 right-0 mt-1 rounded-xl border border-edge/[0.08] bg-ink-850 shadow-xl p-1 max-h-60 overflow-auto">
          {rows.map((r, i) => (
            <button
              key={(r.create ? '+' : '') + r.value}
              type="button"
              onMouseEnter={() => setHi(i)}
              onClick={() => pick(r.value)}
              className={clsx('w-full flex items-center gap-2 rounded-lg px-2.5 py-1.5 text-left text-[12.5px]', i === hi ? 'bg-edge/[0.06] text-ink-50' : 'text-ink-200')}
            >
              {r.create ? <Plus className="size-3.5 text-acc-300" /> : <Layers className="size-3.5 text-ink-400" />}
              <span className="truncate flex-1">{r.create ? <>Create category <b className="font-medium">“{r.label}”</b></> : r.label}</span>
              {!r.create && r.value === value && <Check className="size-3.5 text-ok" />}
            </button>
          ))}
          {!rows.length && <div className="px-2.5 py-1.5 text-[12px] text-ink-400">Type a name to create the first category.</div>}
        </div>
      )}
    </div>
  );
}
