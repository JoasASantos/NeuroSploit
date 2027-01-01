/**
 * Finding a program on PATH, without spawning one to ask.
 *
 * The same lesson as the engine's own `hostcmd` (issue #165): `which` is not a program on Windows, and a
 * failed spawn reads as "not there". PATH and PATHEXT are right here in the environment; reading them is
 * correct on every platform and costs no process.
 */
import fs from 'node:fs';
import path from 'node:path';

/** Where this program is, or null. A name with a separator in it is taken as a path, not looked up. */
export function hostcmdWhich(binary: string): string | null {
  if (!binary) return null;
  const direct = path.basename(binary) !== binary || path.isAbsolute(binary);
  const dirs = direct ? [''] : (process.env.PATH ?? '').split(path.delimiter).filter(Boolean);
  const exts = process.platform === 'win32'
    ? (process.env.PATHEXT ?? '.COM;.EXE;.BAT;.CMD').split(';').filter(Boolean)
    : [''];

  for (const dir of dirs) {
    const base = direct ? binary : path.join(dir, binary);
    // An extension already written wins; PATHEXT is only for a bare name.
    const tries = path.extname(base) ? [base, ...exts.map((e) => base + e)] : [...exts.map((e) => base + e), base];
    for (const candidate of tries) {
      try {
        const s = fs.statSync(candidate);
        if (!s.isFile()) continue;
        if (process.platform !== 'win32') {
          fs.accessSync(candidate, fs.constants.X_OK);
        }
        return candidate;
      } catch {
        // Not this one.
      }
    }
  }
  return null;
}
