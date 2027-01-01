/** A scripted OpenAI-compatible model for end-to-end tests: `reply` decides each answer from the request. */
import http from 'node:http';
import { run as q } from '../src/db.ts';
import { encrypt } from '../src/security.ts';

export interface MockRequest { system: string; user: string; messages: any[]; tools: string[]; lastTool: string; model: string }
export type MockReply = string | { tool: string; args: Record<string, unknown> };

export async function mockModel(userId: string, reply: (r: MockRequest) => MockReply | Promise<MockReply>, settings: Record<string, unknown> = {}, models = ['m']) {
  const requests: MockRequest[] = [];
  const srv = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', async () => {
      const j = JSON.parse(body);
      const text = (role: string) => j.messages.filter((m: any) => m.role === role).map((m: any) => (typeof m.content === 'string' ? m.content : JSON.stringify(m.content)));
      const r: MockRequest = { system: text('system').join('\n'), user: text('user').join('\n'), messages: j.messages, tools: (j.tools || []).map((t: any) => t.function.name), lastTool: text('tool').at(-1) || '', model: j.model };
      requests.push(r);
      let a: MockReply;
      try {
        a = await reply(r);
      } catch (e: any) {
        res.writeHead(500).end(String(e?.message || e));
        return;
      }
      res.writeHead(200, { 'content-type': 'text/event-stream' });
      const send = (o: unknown) => res.write(`data: ${JSON.stringify(o)}\n\n`);
      if (typeof a === 'string') send({ choices: [{ delta: { content: a }, finish_reason: 'stop' }] });
      else send({ choices: [{ delta: { tool_calls: [{ index: 0, id: `c${requests.length}`, function: { name: a.tool, arguments: JSON.stringify(a.args) } }] }, finish_reason: 'tool_calls' }] });
      send({ choices: [], usage: { prompt_tokens: 100, completion_tokens: 10 } });
      res.end('data: [DONE]\n\n');
    });
  });
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', () => r()));
  srv.unref(); // a test that fails before close() must not keep the process alive
  const providerId = `prv_${userId}`;
  q("INSERT INTO users (id,email,name,password_hash,created_at) VALUES (?,?,?,'x',0)", userId, `${userId}@t`, userId);
  q('INSERT INTO providers (id,user_id,name,kind,base_url,api_key_enc,models_json,created_at) VALUES (?,?,?,?,?,?,?,0)', providerId, userId, 'Mock', 'custom-openai', `http://127.0.0.1:${(srv.address() as any).port}/v1`, encrypt('k'), JSON.stringify(models.map((id) => ({ id, name: id }))));
  const set = (more: Record<string, unknown> = {}) => q('UPDATE users SET settings_json=? WHERE id=?', JSON.stringify({ defaultModel: { providerId, model: models[0] }, ...settings, ...more }), userId);
  set();
  return { requests, providerId, set, close: () => srv.close() };
}

const { getLiveRun } = await import('../src/engine/executor.ts');
export async function finished(id: string, ms = 30_000): Promise<any> {
  for (const end = Date.now() + ms; Date.now() < end; ) {
    const st = getLiveRun(id)?.state;
    if (st && !['running', 'waiting'].includes(st.status)) return st;
    await new Promise((r) => setTimeout(r, 40));
  }
  throw new Error('the run did not finish');
}

/** trigger → agents in a line. */
export function lineGraph(providerId: string, steps: Record<string, any>[], trigger: Record<string, any> = {}): any {
  const nodes = [{ id: 't', type: 'trigger', data: { label: 'Start', mode: 'manual', ...trigger } }, ...steps.map((s, i) => ({ id: s.id || `s${i + 1}`, type: s.type || 'agent', data: { label: s.label || `Step ${i + 1}`, agentName: s.label || `Step ${i + 1}`, instruction: 'Do it.', providerId, model: 'm', tools: [], retries: 0, ...s } }))].map((n) => ({ ...n, position: { x: 0, y: 0 } }));
  return { nodes, edges: nodes.slice(1).map((n, i) => ({ id: `e${i}`, source: nodes[i].id, target: n.id })) };
}
