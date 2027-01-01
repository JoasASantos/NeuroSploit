/**
 * Remote approvals: when a run stops at an approval step, NeuroSploit can ask on the notification channels.
 * - Telegram: Approve / Reject buttons on the message. NeuroSploit long-polls the bot for button presses, so it
 *   works with no public address at all.
 * - Other channels: approve / reject links (a confirmation page — link previews cannot approve) on the link
 *   address from Settings → Notifications; they work from outside once a tunnel or public URL is set up.
 * A decision made in NeuroSploit itself updates the Telegram message too.
 */
import crypto from 'node:crypto';
import { get, parse } from '../db.ts';
import { decrypt } from '../security.ts';
import { userSettings } from '../providers/registry.ts';
import { notifyUser } from './notify.ts';

interface Pending {
  token: string;
  userId: string;
  runId: string;
  nodeId: string;
  question: string;
  choices: string[];
  workflow: string;
  expires: number;
  /** Telegram messages that carry the buttons, to update once decided. */
  messages: { botToken: string; chatId: string; messageId: number }[];
}

const pending = new Map<string, Pending>();
let decide: (runId: string, nodeId: string, approved: boolean, reply?: string) => boolean = () => false;
/** The executor hands in its decideApproval (avoids an import cycle). */
export const setApprovalDecider = (fn: typeof decide) => (decide = fn);

export const remoteApprovalsOn = (userId: string) => (userSettings(userId) as any).remoteApprovals === true;
const appUrlOf = (userId: string) => String((userSettings(userId) as any).appUrl || process.env.NEUROSPLOIT_PUBLIC_URL || '').replace(/\/$/, '');

function telegramChannels(userId: string) {
  const list = parse<any[]>(get('SELECT notify_json FROM users WHERE id=?', userId)?.notify_json, []);
  return list
    .filter((c) => c.enabled && c.kind === 'telegram')
    .map((c) => parse<{ botToken?: string; chatId?: string }>(decrypt(c.secretEnc), {}))
    .filter((s) => s.botToken && s.chatId) as { botToken: string; chatId: string }[];
}

const tg = (botToken: string, method: string, body: unknown, timeoutMs = 15_000) =>
  fetch(`https://api.telegram.org/bot${botToken}/${method}`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body), signal: AbortSignal.timeout(timeoutMs) })
    .then((r) => r.json() as Promise<any>);

export async function requestRemoteApproval(o: { userId: string; runId: string; nodeId: string; question: string; choices?: string[]; workflowName: string }) {
  if (!remoteApprovalsOn(o.userId)) return;
  const token = crypto.randomBytes(18).toString('base64url');
  const p: Pending = { token, userId: o.userId, runId: o.runId, nodeId: o.nodeId, question: o.question, choices: o.choices || [], workflow: o.workflowName, expires: Date.now() + 7 * 86_400_000, messages: [] };
  pending.set(token, p);
  const base = appUrlOf(o.userId);
  const link = base ? `${base}/api/approve/${token}` : '';
  const text = `⏸ ${o.workflowName} needs your approval\n\n${o.question.slice(0, 1500)}`;
  // Telegram: buttons (work without a public address).
  for (const c of telegramChannels(o.userId)) {
    const r = await tg(c.botToken, 'sendMessage', {
      chat_id: c.chatId, text, disable_web_page_preview: true,
      // Choices first (each approves with that answer), then Approve / Reject.
      reply_markup: { inline_keyboard: [
        ...p.choices.map((c, i) => [{ text: c.slice(0, 60), callback_data: `ch${i}:${token}` }]),
        [{ text: '✅ Approve', callback_data: `ap:${token}` }, { text: '✋ Reject', callback_data: `rj:${token}` }],
      ] },
    }).catch((e) => ({ ok: false, description: e.message }));
    if (r?.ok) p.messages.push({ botToken: c.botToken, chatId: String(c.chatId), messageId: r.result.message_id });
    else console.error('[remote-approval] telegram', r?.description);
  }
  // The other channels: a link to the confirmation page.
  const others = parse<any[]>(get('SELECT notify_json FROM users WHERE id=?', o.userId)?.notify_json, []).filter((c) => c.enabled && c.kind !== 'telegram');
  for (const c of others) {
    await notifyUser(o.userId, { title: `${o.workflowName} needs your approval`, status: 'waiting', text: o.question.slice(0, 900) + (link ? '\n\nApprove or reject:' : '\n\nOpen NeuroSploit to approve or reject (set the link address in Settings → Notifications for a one-tap link).'), url: link || undefined }, c.id)
      .catch(() => {});
  }
  pollSoon();
}

/** Decide from a button or link. */
export function decideByToken(token: string, approved: boolean, via: string, reply?: string): { ok: boolean; text: string } {
  const p = pending.get(token);
  if (!p || p.expires < Date.now()) return { ok: false, text: 'This approval is no longer open (already decided, or the run ended).' };
  const done = decide(p.runId, p.nodeId, approved, reply);
  settle(p, approved, reply ? `${via}: ${reply.slice(0, 80)}` : via);
  return done ? { ok: true, text: approved ? 'Approved — the run continues.' : 'Rejected — the run takes the rejected branch.' } : { ok: false, text: 'This approval is no longer open.' };
}

function settle(p: Pending, approved: boolean, via: string) {
  pending.delete(p.token);
  for (const m of p.messages) {
    void tg(m.botToken, 'editMessageText', { chat_id: m.chatId, message_id: m.messageId, text: `${approved ? '✅ Approved' : '✋ Rejected'} (${via}) — ${p.workflow}\n\n${p.question.slice(0, 1500)}` }).catch(() => {});
  }
}

/** The approval was decided some other way (in NeuroSploit, auto mode) or the run ended: close the remote request. */
export function closeRemoteApproval(runId: string, nodeId: string, approved: boolean | null) {
  for (const p of [...pending.values()]) {
    if (p.runId !== runId || (nodeId && p.nodeId !== nodeId)) continue;
    if (approved === null) {
      pending.delete(p.token);
      for (const m of p.messages) void tg(m.botToken, 'editMessageText', { chat_id: m.chatId, message_id: m.messageId, text: `⏹ Closed — ${p.workflow} ended before a decision.` }).catch(() => {});
    } else settle(p, approved, 'in NeuroSploit');
  }
}

export const pendingFor = (token: string) => {
  const p = pending.get(token);
  return p && p.expires > Date.now() ? { question: p.question, workflow: p.workflow, choices: p.choices } : null;
};

// ---- Telegram long polling, only while something waits for a decision
const offsets = new Map<string, number>();
let polling = false;
function pollSoon() {
  if (polling) return;
  polling = true;
  void (async () => {
    try {
      while (pending.size) {
        const bots = new Map<string, Set<string>>();
        for (const p of pending.values()) for (const m of p.messages) (bots.get(m.botToken) || bots.set(m.botToken, new Set()).get(m.botToken)!).add(m.chatId);
        if (!bots.size) break;
        await Promise.all([...bots].map(([bot, chats]) => pollBot(bot, chats)));
      }
    } finally {
      polling = false;
    }
  })();
}

async function pollBot(bot: string, chats: Set<string>) {
  const r = await tg(bot, 'getUpdates', { offset: offsets.get(bot) || 0, timeout: 20, allowed_updates: ['callback_query'] }, 30_000).catch(() => null);
  if (!r?.ok) return new Promise((res) => setTimeout(res, 5000));
  for (const u of r.result || []) {
    offsets.set(bot, u.update_id + 1);
    const q = u.callback_query;
    if (!q?.data) continue;
    // Only the chat the request went to can answer it.
    const chat = String(q.message?.chat?.id ?? '');
    const [kind, token] = String(q.data).split(':');
    const p = pending.get(token || '');
    let reply = 'This approval is no longer open.';
    if (p && chats.has(chat) && p.messages.some((m) => m.chatId === chat && m.botToken === bot)) {
      const choice = /^ch(\d)$/.exec(kind)?.[1];
      reply = choice !== undefined ? decideByToken(token, true, 'from Telegram', p.choices[Number(choice)]).text : decideByToken(token, kind === 'ap', 'from Telegram').text;
    }
    void tg(bot, 'answerCallbackQuery', { callback_query_id: q.id, text: reply.slice(0, 190) }).catch(() => {});
  }
}

/** The confirmation page behind approve links (GET shows it, the buttons POST). */
export function approvalPage(token: string, result?: { ok: boolean; text: string }) {
  const p = pendingFor(token);
  const esc = (s: string) => s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]!);
  const body = result
    ? `<h1>${result.ok ? '✓' : '—'} ${esc(result.text)}</h1>`
    : p
      ? `<p class="w">${esc(p.workflow)}</p><h1>${esc(p.question)}</h1>
         <form method="post">${p.choices.map((c, i) => `<button name="c" value="${i}" class="ch">${esc(c)}</button>`).join('')}
         <textarea name="r" rows="2" placeholder="Or type an answer (optional)"></textarea>
         <div class="row"><button name="d" value="approve" class="ok">Approve</button><button name="d" value="reject">Reject</button></div></form>`
      : '<h1>This approval is no longer open.</h1>';
  return `<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>NeuroSploit approval</title>
<style>body{font:16px -apple-system,system-ui,sans-serif;background:#0f0f14;color:#e4e4eb;display:grid;place-items:center;min-height:100vh;margin:0;padding:24px;box-sizing:border-box}
main{max-width:520px;width:100%}h1{font-size:20px;line-height:1.4;font-weight:600;white-space:pre-wrap}.w{color:#9ca3af;font-size:13px;margin:0 0 8px}
form{display:flex;flex-direction:column;gap:10px;margin-top:24px}.row{display:flex;gap:10px}button{flex:1;padding:14px;border-radius:12px;border:1px solid #333;background:#1b1b22;color:#e4e4eb;font-size:15px;cursor:pointer}
.ch{text-align:left}textarea{background:#1b1b22;border:1px solid #333;border-radius:12px;color:#e4e4eb;padding:12px;font:inherit;resize:vertical}
.ok{background:#45b4ff;color:#0f0f14;border:0;font-weight:600}</style></head><body><main>${body}</main></body></html>`;
}

/** For tests: the open approval tokens. */
export const __openTokens = () => [...pending.keys()];
