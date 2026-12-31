import fs from 'node:fs';
import path from 'node:path';

export const ROOT_DIR = path.resolve(import.meta.dirname, '../..');
/** Read every time: after an update the files change before the server restarts. */
export const currentVersion = (): string => {
  try { return JSON.parse(fs.readFileSync(path.join(ROOT_DIR, 'package.json'), 'utf8')).version || '0.0.0'; } catch { return '0.0.0'; }
};
