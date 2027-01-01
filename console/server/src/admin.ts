/**
 * Admin commands, run next to the server's data:
 *   node server/src/admin.ts reset-password <email>   → sets and prints a new random password
 *   node server/src/admin.ts backup [file.tgz]        → everything NeuroSploit keeps in one file; the server can be running
 *   node server/src/admin.ts restore <file.tgz>       → puts a backup in place; the server must be stopped
 *   (Docker: docker compose exec neurosploit node server/src/admin.ts reset-password <email>)
 */
import { resolve } from 'node:path';
import { createBackup, dataDir, restoreBackup } from './backup.ts';

const [cmd, arg] = process.argv.slice(2);
// npm runs workspace scripts inside server/: paths are relative to where the person typed the command.
const file = arg && resolve(process.env.INIT_CWD || process.cwd(), arg);

try {
  if (cmd === 'reset-password' && arg) await resetPassword(arg);
  else if (cmd === 'backup') {
    const b = createBackup(dataDir(), file);
    console.log(`Backup saved: ${b.file} (${(b.bytes / 1e6).toFixed(1)} MB)`);
    console.log(b.hasKey ? 'It holds the encryption key, so whoever has this file can read your API keys. Keep it somewhere private, on another disk.' : 'The encryption key is not in it: keep NEUROSPLOIT_SECRET too, or the saved API keys cannot be read.');
  } else if (cmd === 'restore' && file) {
    const r = restoreBackup(dataDir(), file);
    console.log(`Restored.${r.kept ? ` The data that was there is in ${r.kept}.` : ''} Start NeuroSploit again.`);
    if (!r.hasKey) console.log('This backup has no encryption key: start with the same NEUROSPLOIT_SECRET it was made with.');
  } else {
    console.log('Usage: node server/src/admin.ts reset-password <email> | backup [file.tgz] | restore <file.tgz>');
    process.exitCode = cmd ? 1 : 0;
  }
} catch (e: any) {
  console.error(e.message || String(e));
  process.exitCode = 1;
}

async function resetPassword(emailArg: string) {
  // Imported here: opening the database runs its migrations, which a backup must not do.
  const { generatePassword, printCredentials } = await import('./bootstrap.ts');
  const { all, get, parse, run: sqlRun } = await import('./db.ts');
  const { hashPassword, revokeSignIns } = await import('./security.ts');
  const u = get("SELECT * FROM users WHERE kind='user' AND email=?", emailArg.toLowerCase());
  if (!u) throw new Error(`No user ${emailArg}. Users: ${all("SELECT email FROM users WHERE kind='user'").map((r) => r.email).join(', ') || '(none)'}`);
  const password = generatePassword();
  sqlRun('UPDATE users SET password_hash=?, settings_json=? WHERE id=?', hashPassword(password), JSON.stringify({ ...parse(u.settings_json, {}), passwordGenerated: true, passwordNoticeHidden: false }), u.id);
  revokeSignIns(u.id); // ends every sign-in made with the old one
  printCredentials('Password reset', u.email, password, 'Sign in and change it in Settings.');
}
