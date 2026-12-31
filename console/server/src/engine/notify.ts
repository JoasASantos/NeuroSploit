/**
 * Notifications for scheduled runs: Slack, Discord, Telegram, ntfy or any webhook. Channel settings
 * hold secrets (webhook URLs, bot tokens), so they are stored encrypted and never sent to the browser.
 */
import crypto from 'node:crypto';
import { get, parse, run as sqlRun } from '../db.ts';
import { decrypt, encrypt } from '../security.ts';

export type ChannelKind = 'slack' | 'discord' | 'telegram' | 'ntfy' | 'webhook';
export interface Channel {
  id: string;
  kind: ChannelKind;
  label: string;
  enabled: boolean;
  /** Encrypted JSON: { url } or { botToken, chatId } */
  secretEnc: string;
}
export type NotifyMode = 'always' | 'failures' | 'changes' | 'never';

export interface Notice {
  title: string;
  status: string;
  text: string;
  url?: string;
}

const channelsOf = (userId: string): Channel[] => parse<Channel[]>(get('SELECT notify_json FROM users WHERE id=?', userId)?.notify_json, []);
const save = (userId: string, ch: Channel[]) => sqlRun('UPDATE users SET notify_json=? WHERE id=?', JSON.stringify(ch), userId);

/** What the browser may see: no URLs or tokens, only a hint. */
export function publicChannels(userId: string) {
  return channelsOf(userId).map((c) => {
    const s = parse<any>(decrypt(c.secretEnc), {});
    const hint = s.url ? new URL(s.url).host : s.chatId ? `chat ${String(s.chatId).slice(0, 4)}…` : '';
    return { id: c.id, kind: c.kind, label: c.label, enabled: c.enabled, hint };
  });
}

export function addChannel(userId: string, b: { kind: ChannelKind; label?: string; url?: string; botToken?: string; chatId?: string }) {
  const secret = b.kind === 'telegram' ? { botToken: b.botToken?.trim(), chatId: b.chatId?.trim() } : { url: b.url?.trim() };
  // https everywhere; plain http only to this machine (e.g. a local n8n or webhook receiver).
  const okUrl = (u = '') => /^https:\/\//.test(u) || /^http:\/\/(localhost|127\.0\.0\.1|\[::1\])(:\d+)?\//.test(u);
  if (b.kind === 'telegram' ? !secret.botToken || !secret.chatId : !okUrl(secret.url)) throw new Error(b.kind === 'telegram' ? 'Bot token and chat id are required' : 'An https:// URL is required (http:// only for localhost)');
  const ch: Channel = { id: 'nch_' + crypto.randomBytes(6).toString('base64url'), kind: b.kind, label: b.label?.trim() || b.kind, enabled: true, secretEnc: encrypt(JSON.stringify(secret)) };
  save(userId, [...channelsOf(userId), ch]);
  return ch.id;
}
export function updateChannel(userId: string, id: string, b: { enabled?: boolean; label?: string }) {
  save(userId, channelsOf(userId).map((c) => (c.id === id ? { ...c, ...(b.enabled !== undefined ? { enabled: b.enabled } : {}), ...(b.label ? { label: b.label } : {}) } : c)));
}
export const removeChannel = (userId: string, id: string) => save(userId, channelsOf(userId).filter((c) => c.id !== id));

const icon = (status: string) => (status === 'completed' ? '✅' : status === 'failed' ? '❌' : status === 'warning' ? '⚠️' : 'ℹ️');

async function deliver(c: Channel, n: Notice) {
  const s = parse<any>(decrypt(c.secretEnc), {});
  const line = `${icon(n.status)} ${n.title}`;
  const body = `${n.text}${n.url ? `\n\n${n.url}` : ''}`;
  const post = (url: string, json: unknown) =>
    fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(json), signal: AbortSignal.timeout(15_000) }).then(async (r) => {
      if (!r.ok) throw new Error(`${c.kind} answered ${r.status}: ${(await r.text()).slice(0, 200)}`);
    });
  switch (c.kind) {
    case 'slack':
      return post(s.url, { text: `*${line}*\n${body}` });
    case 'discord':
      return post(s.url, { content: `**${line}**\n${body}`.slice(0, 1990) });
    case 'telegram':
      return post(`https://api.telegram.org/bot${s.botToken}/sendMessage`, { chat_id: s.chatId, text: `${line}\n\n${body}`.slice(0, 4000), disable_web_page_preview: true });
    case 'ntfy':
      return fetch(s.url, { method: 'POST', headers: { Title: line.replace(/[^\x20-\x7e]/g, '').trim() || 'NeuroSploit', Tags: n.status === 'failed' ? 'x' : 'white_check_mark', ...(n.url ? { Click: n.url } : {}) }, body: n.text, signal: AbortSignal.timeout(15_000) }).then((r) => {
        if (!r.ok) throw new Error(`ntfy answered ${r.status}`);
      });
    default:
      return post(s.url, { title: n.title, status: n.status, text: n.text, url: n.url, source: 'neurosploit' });
  }
}

/** Send to every enabled channel; returns per-channel errors (empty = all delivered). */
export async function notifyUser(userId: string, n: Notice, only?: string): Promise<{ channel: string; error: string }[]> {
  const errors: { channel: string; error: string }[] = [];
  await Promise.all(
    channelsOf(userId)
      .filter((c) => (only ? c.id === only : c.enabled))
      .map((c) => deliver(c, n).catch((e) => errors.push({ channel: c.label, error: String(e.message).slice(0, 200) }))),
  );
  return errors;
}

const normalise = (s: string) => s.replace(/\s+/g, ' ').trim();

/**
 * After a scheduled run: decide whether it is worth a notification (by the schedule's mode) and send it.
 * 'changes' (the default) notifies on failures and when the result differs from the previous run.
 */
export async function notifyScheduledRun(o: { userId: string; runId: string; workflowId?: string | null; workflowName: string; mode?: NotifyMode; appUrl?: string }) {
  const mode: NotifyMode = o.mode || 'changes';
  if (mode === 'never' || !channelsOf(o.userId).some((c) => c.enabled)) return;
  const r = get('SELECT status, error, state_json, started_at, finished_at, session_id FROM runs WHERE id=?', o.runId);
  if (!r) return;
  const output = String(parse<any>(r.state_json, {}).output || '');
  const failed = r.status !== 'completed';
  let changed = true;
  if (o.workflowId) {
    const prev = get(`SELECT state_json FROM runs WHERE workflow_id=? AND trigger IN ('schedule','event') AND id<>? AND started_at<? AND status='completed' ORDER BY started_at DESC LIMIT 1`, o.workflowId, o.runId, r.started_at);
    if (prev) changed = normalise(String(parse<any>(prev.state_json, {}).output || '')) !== normalise(output);
  }
  if (mode === 'failures' && !failed) return;
  if (mode === 'changes' && !failed && !changed) return;
  const secs = Math.round(((r.finished_at || Date.now()) - r.started_at) / 1000);
  const summary = failed ? `Failed: ${r.error || 'unknown error'}` : output.replace(/```[\s\S]*?```/g, '[code]').slice(0, 900) || 'Completed with no text output.';
  const url = o.appUrl ? `${o.appUrl.replace(/\/$/, '')}${r.session_id ? `/chat/${r.session_id}` : '/runs'}` : undefined;
  const errors = await notifyUser(o.userId, {
    title: `${o.workflowName} — ${failed ? 'failed' : changed ? 'new result' : 'completed'} (${secs}s)`,
    status: failed ? 'failed' : 'completed',
    text: summary,
    url,
  });
  for (const e of errors) console.error('[notify]', e.channel, e.error);
}
