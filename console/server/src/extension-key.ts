/**
 * The browser extension's pairing key: a long-lived secret per user, so only their own extension can take
 * the place of the browser that workflow agents control. Stored encrypted; shown in Settings and put into
 * the extension .zip.
 */
import crypto from 'node:crypto';
import { all, get, run as sqlRun } from './db.ts';
import { decrypt, encrypt } from './security.ts';

const newKey = () => 'syx_' + crypto.randomBytes(24).toString('base64url');

export function extensionKey(userId: string): string {
  const cur = decrypt(get('SELECT extension_key_enc FROM users WHERE id=?', userId)?.extension_key_enc);
  if (cur) return cur;
  return rotateExtensionKey(userId);
}

export function rotateExtensionKey(userId: string): string {
  const key = newKey();
  sqlRun('UPDATE users SET extension_key_enc=? WHERE id=?', encrypt(key), userId);
  return key;
}

/** The user a pairing key belongs to, compared in constant time. */
export function userOfExtensionKey(key: string): string | null {
  if (!key.startsWith('syx_')) return null;
  const given = Buffer.from(key);
  for (const u of all('SELECT id, extension_key_enc FROM users WHERE extension_key_enc IS NOT NULL')) {
    const k = Buffer.from(decrypt(u.extension_key_enc));
    if (k.length === given.length && crypto.timingSafeEqual(k, given)) return String(u.id);
  }
  return null;
}
