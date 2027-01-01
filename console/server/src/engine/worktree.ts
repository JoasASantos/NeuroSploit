/**
 * Every agent works on its own copy of the project, taken from the work that was finished when it started. What
 * other agents are doing at the same time is not in it. When the agent is done, its changes are merged into the
 * project the way git merges a branch: line by line, against the version both started from.
 */
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export type Version = string | null; // null: the file does not exist

const LABEL = 'NEUROSPLOIT';
const MARKED = new RegExp(`^<{7} ${LABEL} [\\s\\S]*?^>{7} ${LABEL} `, 'm');
/** Does the file still hold a conflict that this module wrote into it? */
export const hasConflict = (text: Version) => text !== null && MARKED.test(text);

/** Merge two versions of a file made from the same base. `clean: false`: they changed the same lines, marked in `content`. */
export function merge3(base: Version, mine: Version, theirs: Version, names = { mine: 'this step', theirs: 'another step' }): { content: Version; clean: boolean } {
  if (mine === theirs || theirs === base) return { content: mine, clean: true };
  if (mine === base) return { content: theirs, clean: true };
  const label = (s: string) => `${LABEL} ${s.replace(/\s+/g, ' ').slice(0, 80)}`;
  const whole = () => ({
    content: `<<<<<<< ${label(names.mine)}\n${mine ?? '(deleted the file)\n'}${mine === null || mine.endsWith('\n') ? '' : '\n'}=======\n${theirs ?? '(deleted the file)\n'}${theirs === null || theirs.endsWith('\n') ? '' : '\n'}>>>>>>> ${label(names.theirs)}\n`,
    clean: false,
  });
  // One changed it, the other deleted it.
  if (mine === null || theirs === null) return whole();
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'merge-'));
  try {
    const file = (name: string, text: string) => (fs.writeFileSync(path.join(dir, name), text), name);
    const args = ['merge-file', '-p', '-L', label(names.mine), '-L', label('before'), '-L', label(names.theirs), file('mine', mine), file('base', base ?? ''), file('theirs', theirs)];
    return { content: execFileSync('git', args, { cwd: dir, encoding: 'utf8', maxBuffer: 64 << 20, stdio: ['ignore', 'pipe', 'ignore'] }), clean: true };
  } catch (e: any) {
    // 1..127: that many conflicts, with the marked file on stdout. Anything else: git could not do it.
    return e?.status > 0 && e.status < 128 && MARKED.test(String(e.stdout)) ? { content: String(e.stdout), clean: false } : whole();
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}
