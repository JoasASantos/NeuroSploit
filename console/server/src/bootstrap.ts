/**
 * First start: with no users yet, create an admin with a strong random password and print the
 * credentials once in the server log (also works in Docker: `docker compose logs neurosploit`).
 * Set NEUROSPLOIT_ADMIN_EMAIL / NEUROSPLOIT_ADMIN_PASSWORD to choose them instead.
 */
import crypto from 'node:crypto';
import { get, id as newId, now, run as sqlRun } from './db.ts';
import { hashPassword } from './security.ts';

export const generatePassword = () => crypto.randomBytes(18).toString('base64url');

export function printCredentials(title: string, email: string, password: string, note: string) {
  const lines = [title, '', `  Email:     ${email}`, `  Password:  ${password}`, '', note];
  const width = Math.max(...lines.map((l) => l.length)) + 4;
  const bar = '═'.repeat(width);
  console.log(`\n╔${bar}╗\n${lines.map((l) => `║  ${l.padEnd(width - 2)}║`).join('\n')}\n╚${bar}╝\n`);
}

export function ensureAdmin() {
  if (get('SELECT 1 AS ok FROM users LIMIT 1')) return;
  const email = (process.env.NEUROSPLOIT_ADMIN_EMAIL || 'admin@neurosploit.local').trim().toLowerCase();
  const chosen = process.env.NEUROSPLOIT_ADMIN_PASSWORD;
  const password = chosen && chosen.length >= 8 ? chosen : generatePassword();
  sqlRun(
    'INSERT INTO users (id,email,name,password_hash,settings_json,created_at) VALUES (?,?,?,?,?,?)',
    newId('usr_'), email, 'Admin', hashPassword(password),
    JSON.stringify({ defaultModel: { providerId: 'sandbox', model: 'sim-pro' }, passwordGenerated: !chosen }), now(),
  );
  printCredentials(
    'NeuroSploit admin account created',
    email,
    chosen ? '(from NEUROSPLOIT_ADMIN_PASSWORD)' : password,
    chosen ? 'Sign in with these.' : 'Shown only once — sign in and change it in Settings.',
  );
}
