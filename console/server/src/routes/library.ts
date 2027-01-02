/** Skills library + chat uploads. */
import express, { Router } from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { z } from 'zod';
import { all, get, id as newId, now, parse, run as sqlRun } from '../db.ts';
import { userIdOf } from '../security.ts';
import os from 'node:os';
import { isToolName } from '../tools/registry.ts';
import { DATA_DIR } from '../db.ts';
import { hostExecAllowed } from '../security.ts';
import { extractText, MAX_UPLOAD, UPLOAD_DIR } from '../uploads.ts';

export const library = Router();
const wrap = (fn: (req: express.Request, res: express.Response) => any) => (req: express.Request, res: express.Response) =>
  Promise.resolve(fn(req, res)).catch((e: any) => res.status(e?.issues ? 400 : 500).json({ error: e?.issues ? e.issues.map((i: any) => `${i.path.join('.')}: ${i.message}`).join('; ') : String(e?.message || e) }));

// ================================================================ skills

export interface Skill {
  id: string;
  name: string;
  title: string;
  description: string;
  instructions: string;
  tools: string[];
  color: string;
  uses: number;
  createdAt: number;
  updatedAt: number;
  /** Folder of the skill on this machine (scripts/, templates…), for skills imported with their files. */
  dir: string | null;
  /** Python scripts found in <dir>/scripts (runnable through run_media_pipeline). */
  scripts: string[];
  /** Your adjustments: they take precedence over the skill's own text (kept when the SKILL.md is reloaded). */
  overrides: string;
  /** Text swapped in the skill at run time, e.g. the channel name ("Papo de Cyber" → "Outro Canal"). */
  replacements: { from: string; to: string }[];
  category: string;
}

/** The skill's text as agents see it: replacements applied. */
export const applyReplacements = (text: string, reps: { from: string; to: string }[]) =>
  reps.reduce((t, r) => (r.from ? t.split(r.from).join(r.to) : t), text);

const skillScripts = (dir: string | null): string[] => {
  if (!dir) return [];
  try {
    return fs.readdirSync(path.join(dir, 'scripts')).filter((f) => /^[\w.-]+\.py$/.test(f)).sort();
  } catch {
    return [];
  }
};

const skillOut = (r: Record<string, any>): Skill => ({
  id: r.id, name: r.name, title: r.title, description: r.description, instructions: r.instructions,
  tools: parse(r.tools_json, []), color: r.color, uses: r.uses, createdAt: r.created_at, updatedAt: r.updated_at,
  dir: r.dir || null, scripts: skillScripts(r.dir || null),
  overrides: r.overrides || '', replacements: parse(r.replacements_json, []),
  category: r.category || '',
});

/** Script folders of the user's skills that have one (added to the media pipeline's allowlist). */
export const skillScriptDirs = (userId: string): string[] =>
  all("SELECT dir FROM skills WHERE user_id=? AND dir IS NOT NULL AND dir != ''", userId)
    .map((r) => path.join(r.dir, 'scripts'))
    .filter((d) => fs.existsSync(d));

// ---------------------------------------------------------------- SKILL.md

const expandHome = (p: string) => (p === '~' ? os.homedir() : p.startsWith('~/') ? path.join(os.homedir(), p.slice(2)) : p);
const slugName = (s: string) => s.toLowerCase().replace(/[^a-z0-9-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 48) || 'skill';

/** A SKILL.md (Claude/Agent Skills format): YAML front matter with name + description, then the instructions. */
export function parseSkillMd(text: string, fallbackName = 'skill') {
  const src = text.replace(/^\uFEFF/, '').replace(/\r\n/g, '\n');
  const fm = src.match(/^---\n([\s\S]*?)\n---\n?/);
  const meta: Record<string, string> = {};
  if (fm) {
    let key = '';
    for (const line of fm[1].split('\n')) {
      const m = line.match(/^([A-Za-z_][\w-]*):\s*(.*)$/);
      if (m) {
        key = m[1];
        meta[key] = m[2].replace(/^["']|["']$/g, '').replace(/^[>|]-?\s*$/, '');
      } else if (key && /^\s+\S/.test(line)) meta[key] = `${meta[key]} ${line.trim()}`.trim(); // folded / multi-line value
    }
  }
  const body = (fm ? src.slice(fm[0].length) : src).trim();
  const heading = body.match(/^#\s+(.+)$/m)?.[1]?.trim();
  const name = slugName(meta.name || fallbackName);
  return {
    name,
    title: (meta.title || heading || name.replace(/-/g, ' ').replace(/^./, (c) => c.toUpperCase())).slice(0, 80),
    description: (meta.description || '').slice(0, 400),
    instructions: body.slice(0, 40_000),
  };
}

/** Check a skill folder given by the user: it must exist on this machine, and only the owner may point at host folders. */
function checkDir(userId: string, dir: string | null | undefined): string | null {
  if (!dir?.trim()) return null;
  if (!hostExecAllowed(userId)) throw new Error('Only the instance owner can link skills to folders on this machine');
  const abs = path.resolve(expandHome(dir.trim()));
  if (!fs.existsSync(abs) || !fs.statSync(abs).isDirectory()) throw new Error(`Folder not found on the NeuroSploit machine: ${abs}`);
  return fs.realpathSync(abs);
}

/** Insert or update (same name) a skill; scripts in its folder make it use the media pipeline. */
function upsertSkill(userId: string, b: { name: string; title: string; description: string; instructions: string; tools?: string[]; color?: string; dir?: string | null; category?: string }) {
  const tools = new Set(b.tools || []);
  if (skillScripts(b.dir || null).length) tools.add('run_media_pipeline');
  const cur = get('SELECT * FROM skills WHERE user_id=? AND name=?', userId, b.name);
  if (cur) {
    const keepTools = new Set([...parse<string[]>(cur.tools_json, []), ...tools]);
    sqlRun('UPDATE skills SET title=?, description=?, instructions=?, tools_json=?, dir=?, category=?, updated_at=? WHERE id=?', b.title, b.description, b.instructions, JSON.stringify([...keepTools]), b.dir ?? cur.dir ?? null, b.category ?? cur.category ?? '', now(), cur.id);
    return { skill: skillOut(get('SELECT * FROM skills WHERE id=?', cur.id)!), updated: true };
  }
  const sid = newId('skl_');
  sqlRun('INSERT INTO skills (id,user_id,name,title,description,instructions,tools_json,color,dir,category,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)', sid, userId, b.name, b.title, b.description, b.instructions, JSON.stringify([...tools]), b.color || '#45b4ff', b.dir ?? null, b.category || '', now(), now());
  return { skill: skillOut(get('SELECT * FROM skills WHERE id=?', sid)!), updated: false };
}

/** Unpack a skill .zip into data/skills/<user>/<name>/ (safe paths only) and return its SKILL.md + folder. */
async function unpackSkillZip(userId: string, buf: Buffer, fallbackName: string) {
  const { default: JSZip } = await import('jszip');
  const zip = await JSZip.loadAsync(buf);
  const entries = Object.values(zip.files).filter((f) => !f.dir && !/(^|\/)(__MACOSX|\.DS_Store)/.test(f.name));
  if (entries.length > 3000) throw new Error('Too many files in the archive');
  const md = entries.filter((f) => /(^|\/)SKILL\.md$/i.test(f.name)).sort((a, b) => a.name.split('/').length - b.name.split('/').length)[0];
  if (!md) throw new Error('No SKILL.md in the archive');
  const root = md.name.replace(/SKILL\.md$/i, '');
  const parsed = parseSkillMd(await md.async('string'), fallbackName);
  const dest = path.join(DATA_DIR, 'skills', userId, parsed.name);
  fs.rmSync(dest, { recursive: true, force: true });
  let total = 0;
  for (const f of entries) {
    if (!f.name.startsWith(root)) continue;
    const rel = f.name.slice(root.length);
    if (!rel || rel.split('/').some((seg) => seg === '..' || seg === '') || path.isAbsolute(rel)) continue;
    const data = await f.async('nodebuffer');
    total += data.length;
    if (total > 200 * 1024 * 1024) throw new Error('Archive too large when unpacked');
    const out = path.join(dest, rel);
    fs.mkdirSync(path.dirname(out), { recursive: true });
    fs.writeFileSync(out, data);
  }
  return { parsed, dir: dest };
}

/** Unpack a zip that may contain one or many skills (each subfolder with a SKILL.md). */
async function unpackSkillZipMulti(userId: string, buf: Buffer, fallbackName: string, category: string) {
  const { default: JSZip } = await import('jszip');
  const zip = await JSZip.loadAsync(buf);
  const entries = Object.values(zip.files).filter((f) => !f.dir && !/(^|\/)(__MACOSX|\.DS_Store)/.test(f.name));
  if (entries.length > 3000) throw new Error('Too many files in the archive');
  const mdFiles = entries.filter((f) => /(^|\/)SKILL\.md$/i.test(f.name)).sort((a, b) => a.name.split('/').length - b.name.split('/').length);
  if (!mdFiles.length) throw new Error('No SKILL.md in the archive');
  const results: { skill: Skill; updated: boolean }[] = [];
  for (const md of mdFiles) {
    const root = md.name.replace(/SKILL\.md$/i, '');
    const parsed = parseSkillMd(await md.async('string'), fallbackName);
    const dest = path.join(DATA_DIR, 'skills', userId, parsed.name);
    fs.rmSync(dest, { recursive: true, force: true });
    let total = 0;
    for (const f of entries) {
      if (!f.name.startsWith(root)) continue;
      const rel = f.name.slice(root.length);
      if (!rel || rel.split('/').some((seg) => seg === '..' || seg === '') || path.isAbsolute(rel)) continue;
      const data = await f.async('nodebuffer');
      total += data.length;
      if (total > 200 * 1024 * 1024) throw new Error('Archive too large when unpacked');
      const out = path.join(dest, rel);
      fs.mkdirSync(path.dirname(out), { recursive: true });
      fs.writeFileSync(out, data);
    }
    const folderCat = root.split('/').filter(Boolean).length > 1 ? root.split('/').filter(Boolean)[0] : '';
    results.push(upsertSkill(userId, { ...parsed, dir: dest, category: category || folderCat }));
  }
  return results;
}

export const listSkills = (userId: string) => all('SELECT * FROM skills WHERE user_id=? ORDER BY name', userId).map(skillOut);

/** A step asking for a whole category writes `cat:Reporting`; one skill writes its name. */
export const SKILL_CATEGORY_PREFIX = 'cat:';
export const skillCategoryRef = (category: string) => `${SKILL_CATEGORY_PREFIX}${category}`;

/**
 * The skills a step asked for, by name or by category.
 *
 * A category is a reference rather than a copy: a step that asks for `cat:Reporting` gets the reporting
 * skills as the library holds them today, so a skill written next month lands on that step without anybody
 * reopening the workflow. That is the whole point of a library — the alternative is pinning four names and
 * finding out at report time that the fifth was never attached anywhere.
 *
 * Order follows what was asked for, and a skill named twice (on its own and through its category) appears once.
 */
export function skillsByName(userId: string, names: string[]): Skill[] {
  if (!names?.length) return [];
  const mine = listSkills(userId);
  const out = new Map<string, Skill>();
  for (const raw of names) {
    const token = String(raw).trim();
    if (!token) continue;
    if (token.toLowerCase().startsWith(SKILL_CATEGORY_PREFIX)) {
      // `cat:` with nothing after it would otherwise sweep in every skill filed under no category,
      // which is the opposite of asking for a category.
      const want = token.slice(SKILL_CATEGORY_PREFIX.length).trim().toLowerCase();
      if (want) for (const s of mine) if ((s.category || '').trim().toLowerCase() === want) out.set(s.name, s);
      continue;
    }
    const want = token.replace(/^\//, '').toLowerCase();
    const hit = mine.find((s) => s.name === want);
    if (hit) out.set(hit.name, hit);
  }
  return [...out.values()];
}

/** The categories the user's skills are filed under, with how many are in each. */
export const skillCategories = (userId: string): { name: string; count: number }[] => {
  const by = new Map<string, number>();
  for (const s of listSkills(userId)) {
    const c = (s.category || '').trim();
    if (c) by.set(c, (by.get(c) || 0) + 1);
  }
  return [...by].map(([name, count]) => ({ name, count })).sort((a, b) => b.count - a.count || a.name.localeCompare(b.name));
};
/** `/skill-name` tokens in a chat message that match the user's skills. */
export function invokedSkills(userId: string, text: string): Skill[] {
  const names = [...text.matchAll(/(?:^|\s)\/([a-z0-9][a-z0-9-]{0,47})\b/g)].map((m) => m[1]);
  return skillsByName(userId, names);
}
const PLAN_SKILL_CHARS = 40_000;

/**
 * Skills for the planner, in full: the steps it designs decide what gets made, so a deliverable that only the
 * skill's text mentions (a publication file, thumbnails, a QA report) needs a step from the start.
 * `invoked` were named in this message; `inUse` are already attached to the current workflow.
 */
export function skillsForPlanner(invoked: Skill[], inUse: Skill[] = []): string {
  const all = [...invoked, ...inUse.filter((k) => !invoked.some((i) => i.name === k.name))];
  if (!all.length) return '';
  const each = Math.floor(PLAN_SKILL_CHARS / all.length);
  const block = (k: Skill) => {
    const adjust = k.overrides.trim() ? `Adjustments from the user (they win over the text below):\n${applyReplacements(k.overrides.trim(), k.replacements)}\n\n` : '';
    const text = adjust + applyReplacements(k.instructions || k.description, k.replacements);
    return `<skill name="${k.name}" title="${applyReplacements(k.title, k.replacements)}"${invoked.includes(k) ? '' : ' in-use="true"'}>\n${text.length > each ? `${text.slice(0, each)}\n[skill text cut here: tell the agents to follow the full skill]` : text}\n</skill>`;
  };
  return [
    `${invoked.length ? 'The user invoked these skills' : 'The current workflow uses these skills'}. Attach each to every agent step it applies to with "skills": ["name"]. Agents get the full text too, so do not copy it into instructions.`,
    'Read the skill to its end and list everything it says to deliver for this kind of request, including what comes after the main result (publication text, thumbnails, subtitles, credits, reports). Every one of those deliverables must be named, with its file path, in the instruction of the step that makes it; add steps for the ones no step makes. A step without the needed tool cannot make a file, so give it the tool.',
    'Leave a deliverable out only when the user asked to, or when the skill makes it optional or keeps it for another format (say in "reply" what you left out). When editing a workflow that is already designed, change only what the user asks, and mention in "reply" any required deliverable that no step makes.',
    ...all.map(block),
  ].join('\n\n');
}

export function bumpSkillUse(ids: string[]) {
  for (const i of ids) sqlRun('UPDATE skills SET uses=uses+1 WHERE id=?', i);
}

const SkillBody = z.object({
  name: z.string().trim().toLowerCase().regex(/^[a-z0-9][a-z0-9-]{0,47}$/, 'use lowercase letters, numbers and dashes'),
  title: z.string().trim().min(1).max(80),
  description: z.string().max(400).default(''),
  instructions: z.string().max(40_000).default(''),
  tools: z.array(z.string().max(80)).max(500).default([]),
  color: z.string().regex(/^#[0-9a-f]{6}$/i).default('#45b4ff'),
  dir: z.string().max(500).nullish(),
  overrides: z.string().max(20_000).default(''),
  replacements: z.array(z.object({ from: z.string().max(200), to: z.string().max(200) })).max(50).default([]).transform((l) => l.filter((r) => r.from.trim())),
  category: z.string().max(60).default(''),
});

library.get('/skills', (req, res) => res.json(listSkills(userIdOf(req))));

library.post('/skills', wrap((req, res) => {
  const uid = userIdOf(req);
  const b = SkillBody.parse(req.body);
  b.tools = b.tools.filter((x) => isToolName(uid, x));
  const dir = checkDir(uid, b.dir);
  if (get('SELECT 1 AS ok FROM skills WHERE user_id=? AND name=?', uid, b.name)) return res.status(409).json({ error: `A skill named /${b.name} already exists` });
  const sid = newId('skl_');
  sqlRun('INSERT INTO skills (id,user_id,name,title,description,instructions,tools_json,color,dir,overrides,replacements_json,category,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)', sid, uid, b.name, b.title, b.description, b.instructions, JSON.stringify(b.tools), b.color, dir, b.overrides, JSON.stringify(b.replacements), b.category, now(), now());
  res.json(skillOut(get('SELECT * FROM skills WHERE id=?', sid)!));
}));

library.put('/skills/:id', wrap((req, res) => {
  const uid = userIdOf(req);
  const cur = get('SELECT * FROM skills WHERE id=? AND user_id=?', req.params.id, uid);
  if (!cur) return res.status(404).json({ error: 'Not found' });
  const b = SkillBody.parse(req.body);
  b.tools = b.tools.filter((x) => isToolName(uid, x));
  const dir = b.dir === undefined ? cur.dir : b.dir === cur.dir ? cur.dir : checkDir(uid, b.dir);
  if (b.name !== cur.name && get('SELECT 1 AS ok FROM skills WHERE user_id=? AND name=?', uid, b.name)) return res.status(409).json({ error: `A skill named /${b.name} already exists` });
  sqlRun('UPDATE skills SET name=?, title=?, description=?, instructions=?, tools_json=?, color=?, dir=?, overrides=?, replacements_json=?, category=?, updated_at=? WHERE id=?', b.name, b.title, b.description, b.instructions, JSON.stringify(b.tools), b.color, dir, b.overrides, JSON.stringify(b.replacements), b.category, now(), cur.id);
  res.json(skillOut(get('SELECT * FROM skills WHERE id=?', cur.id)!));
}));

library.delete('/skills/:id', wrap((req, res) => {
  sqlRun('DELETE FROM skills WHERE id=? AND user_id=?', req.params.id, userIdOf(req));
  res.json({ ok: true });
}));

/**
 * Upload a skill: a SKILL.md (or any .md) — its front matter gives name and description — or a .zip of a
 * skill folder (SKILL.md + scripts/, templates…), unpacked on the server. Same name = update.
 * ?dir= optionally links the skill to its folder on this machine (scripts become runnable).
 */
library.post('/skills/upload', express.raw({ type: () => true, limit: 50 * 1024 * 1024 }), wrap(async (req, res) => {
  const uid = userIdOf(req);
  const file = String(req.query.name || 'SKILL.md');
  const category = String(req.query.category || '');
  const buf = req.body as Buffer;
  if (!Buffer.isBuffer(buf) || !buf.length) return res.status(400).json({ error: 'Empty file' });
  const base = path.basename(file).replace(/\.(md|markdown|txt|zip)$/i, '');
  const fallback = /^skill$/i.test(base) ? 'skill' : base;
  if (/\.zip$/i.test(file) || buf.subarray(0, 2).toString('latin1') === 'PK') {
    const results = await unpackSkillZipMulti(uid, buf, fallback, category);
    if (results.length === 1) return res.json(results[0]);
    return res.json({ imported: results.map((r) => r.skill), skills: listSkills(uid) });
  }
  const parsed = parseSkillMd(buf.toString('utf8'), fallback);
  if (!parsed.instructions) return res.status(400).json({ error: 'The file has no instructions' });
  const dir = checkDir(uid, req.query.dir ? String(req.query.dir) : null);
  const r = upsertSkill(uid, { ...parsed, dir, category });
  res.json(r);
}));

/** Import a skill straight from its folder on this machine (kept in place: edits to the files show up). */
library.post('/skills/import-folder', wrap((req, res) => {
  const uid = userIdOf(req);
  const { path: p, category: catParam } = z.object({ path: z.string().min(1).max(500), category: z.string().max(60).default('') }).parse(req.body);
  const dir = checkDir(uid, p)!;
  const mdFile = ['SKILL.md', 'skill.md'].map((f) => path.join(dir, f)).find((f) => fs.existsSync(f));
  if (!mdFile) {
    const subs = fs.readdirSync(dir, { withFileTypes: true }).filter((d) => d.isDirectory() && fs.existsSync(path.join(dir, d.name, 'SKILL.md')));
    if (!subs.length) return res.status(400).json({ error: `No SKILL.md in ${dir} or its subfolders` });
    const folderCat = catParam || path.basename(dir);
    const results = subs.map((d) => upsertSkill(uid, { ...parseSkillMd(fs.readFileSync(path.join(dir, d.name, 'SKILL.md'), 'utf8'), d.name), dir: fs.realpathSync(path.join(dir, d.name)), category: folderCat }));
    return res.json({ imported: results.map((r) => r.skill), skills: listSkills(uid) });
  }
  const r = upsertSkill(uid, { ...parseSkillMd(fs.readFileSync(mdFile, 'utf8'), path.basename(dir)), dir, category: catParam });
  res.json({ imported: [r.skill], skills: listSkills(uid) });
}));

/** Re-read a folder-linked skill's SKILL.md (after you changed it on disk). */
library.post('/skills/:id/reload', wrap((req, res) => {
  const uid = userIdOf(req);
  const cur = get('SELECT * FROM skills WHERE id=? AND user_id=?', req.params.id, uid);
  if (!cur?.dir) return res.status(400).json({ error: 'This skill is not linked to a folder' });
  const mdFile = path.join(cur.dir, 'SKILL.md');
  if (!fs.existsSync(mdFile)) return res.status(400).json({ error: `No SKILL.md in ${cur.dir}` });
  const p = parseSkillMd(fs.readFileSync(mdFile, 'utf8'), cur.name);
  res.json(upsertSkill(uid, { ...p, name: cur.name, dir: cur.dir }).skill);
}));

/*
 * The starters.
 *
 * These are house style, not method: the five hundred playbooks already hold the methodologies, and a
 * starter that competed with them would be a worse copy of one. What an operator actually lacks on day
 * one is the shape of their own paperwork — how a finding is written up, what a retest says, what the
 * client is told before anything is touched.
 */
const STARTERS = [
  {
    name: 'report-style',
    title: 'Report style',
    color: '#45b4ff',
    tools: [],
    category: 'Reporting',
    description: 'How a finding is written up: impact before mechanism, evidence that stands on its own.',
    instructions:
      'Write every finding so a reader who was not there can act on it.\n' +
      '- Title: what an attacker can do, not which function is wrong. "Any user can read another tenant\'s orders", not "IDOR in /api/orders".\n' +
      '- Impact first, in the client\'s terms (money, data, access, availability), then the mechanism.\n' +
      '- Evidence stands alone: the exact request and the exact response, trimmed but never edited. A screenshot is not evidence of a request.\n' +
      '- Remediation is a change someone can make this sprint, not "validate input".\n' +
      '- Severity is argued, not asserted: say what it assumes about exposure and privilege.\n' +
      '- Never write that something is exploitable without showing it. A suspicion is a candidate, and candidates go in their own section.',
  },
  {
    name: 'retest-note',
    title: 'Retest note',
    color: '#35d39a',
    tools: [],
    category: 'Reporting',
    description: 'What a retest says: fixed, not fixed, or changed in a way that needs a new finding.',
    instructions:
      'A retest answers one question per finding, and says which of three things happened.\n' +
      '1. Fixed: the original proof no longer works, and you say what you sent and what came back.\n' +
      '2. Not fixed: the original proof still works. Show it again with today\'s date.\n' +
      '3. Changed: the original path is closed and another one reaches the same thing. That is a new finding, not a pass.\n' +
      'Never mark a finding fixed because the endpoint 404s or the host is down — that is unreachable, which is not the same as fixed, and say so.',
  },
  {
    name: 'rules-of-engagement',
    title: 'Rules of engagement',
    color: '#ffc66d',
    tools: [],
    category: 'Engagement',
    description: 'The limits every step inherits: hours, rate, what is never touched without a person.',
    instructions:
      'Follow these unless the engagement says otherwise in writing.\n' +
      '- Test only what the engagement names. Something interesting that is out of scope is a note to the client, not a target.\n' +
      '- Never change or delete the client\'s data to prove a finding. Read proves read; write is proved with a record you created.\n' +
      '- No denial of service, no password spraying past the lockout threshold, no exploitation that risks availability, without a person saying yes first.\n' +
      '- Keep to the agreed rate. A finding is not worth an outage.\n' +
      '- If you obtain credentials or personal data, record that you obtained them and where — never the values themselves.\n' +
      '- Stop and report at once if you find evidence of someone else already inside.',
  },
  {
    name: 'evidence-pack',
    title: 'Evidence pack',
    color: '#93d4ff',
    tools: [],
    category: 'Reporting',
    description: 'What to keep for each finding so it can be re-proved months later.',
    instructions:
      'For every confirmed finding keep, as files:\n' +
      '- The exact request (method, URL, headers, body) with secrets replaced by their vault names.\n' +
      '- The exact response, trimmed to what proves the point, with the status line kept.\n' +
      '- The time, to the second, and the identity used.\n' +
      '- The smallest reproduction: one command or one request, runnable as written.\n' +
      'Name files <finding>-<n>.<ext> and reference them in the finding by name. Evidence nobody can re-run is a story.',
  },
];

library.post('/skills/starters', wrap((req, res) => {
  const uid = userIdOf(req);
  let added = 0;
  for (const s of STARTERS) {
    if (get('SELECT 1 AS ok FROM skills WHERE user_id=? AND name=?', uid, s.name)) continue;
    sqlRun('INSERT INTO skills (id,user_id,name,title,description,instructions,tools_json,color,category,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)', newId('skl_'), uid, s.name, s.title, s.description, s.instructions, JSON.stringify(s.tools), s.color, s.category || '', now(), now());
    added++;
  }
  res.json({ added, skills: listSkills(uid) });
}));

// ================================================================ uploads

const uploadOut = (r: Record<string, any>) => ({ id: r.id, name: r.name, mime: r.mime, size: r.size, kind: r.kind, note: r.note, chars: r.text.length, createdAt: r.created_at });

/** Raw body upload: POST /uploads?name=report.pdf with the file as the body. */
library.post('/uploads', express.raw({ type: () => true, limit: MAX_UPLOAD }), wrap(async (req, res) => {
  const uid = userIdOf(req);
  const name = String(req.query.name || 'file').replace(/[\/\\\0]/g, '_').slice(0, 200);
  const buf = req.body as Buffer;
  if (!Buffer.isBuffer(buf) || !buf.length) return res.status(400).json({ error: 'Empty file' });
  // The browser sends the body as application/octet-stream (so global JSON/text parsers skip it); the real type comes in ?type=.
  const mime = String(req.query.type || 'application/octet-stream').slice(0, 120);
  const ex = await extractText(name, mime, buf);
  const uidUp = newId('upl_');
  fs.writeFileSync(path.join(UPLOAD_DIR, uidUp), buf);
  sqlRun('INSERT INTO uploads (id,user_id,session_id,name,mime,size,kind,text,note,created_at) VALUES (?,?,?,?,?,?,?,?,?,?)', uidUp, uid, req.query.session ? String(req.query.session) : null, name, mime, buf.length, ex.kind, ex.text, ex.note || null, now());
  res.json(uploadOut(get('SELECT * FROM uploads WHERE id=?', uidUp)!));
}));

library.get('/uploads/:id', (req, res) => {
  const r = get('SELECT * FROM uploads WHERE id=? AND user_id=?', req.params.id, userIdOf(req));
  if (!r) return res.status(404).end();
  res.setHeader('Content-Disposition', `attachment; filename*=UTF-8''${encodeURIComponent(r.name)}`);
  res.setHeader('Content-Security-Policy', "sandbox; default-src 'none'");
  res.type('application/octet-stream').sendFile(path.join(UPLOAD_DIR, r.id));
});

library.delete('/uploads/:id', wrap((req, res) => {
  const r = get('SELECT id FROM uploads WHERE id=? AND user_id=?', req.params.id, userIdOf(req));
  if (r) {
    sqlRun('DELETE FROM uploads WHERE id=?', r.id);
    fs.rmSync(path.join(UPLOAD_DIR, r.id), { force: true });
  }
  res.json({ ok: true });
}));

export function uploadsFor(userId: string, ids: string[]) {
  if (!ids?.length) return [];
  return ids.map((i) => get('SELECT * FROM uploads WHERE id=? AND user_id=?', i, userId)).filter(Boolean).map((r) => ({ ...uploadOut(r!), text: r!.text as string }));
}
