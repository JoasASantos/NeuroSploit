import './helpers.ts';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { finished, lineGraph, mockModel, type MockReply, type MockRequest } from './mock-model.ts';
import { leaveBoard, newBoard, newsFor, useBoard, type Member } from '../src/engine/board.ts';
import { startRun } from '../src/engine/executor.ts';

const A: Member = { node: 'a', name: 'Ana' };
const B: Member = { node: 'b', name: 'Bia' };

test('a claim keeps others away; similar is not the same; what a failed agent left is free', () => {
  const b = newBoard();
  const down = new Set<string>();
  const as = (me: Member, elsewhere?: any) => ({ me, team: ['Ana', 'Bia'], elsewhere, alive: (m: Member) => !down.has(m.node) });
  assert.match(useBoard(b, { action: 'claim', title: 'Check the page /login' }, as(A)), /^T1 is yours\.$/);
  assert.match(useBoard(b, { action: 'claim', title: 'check page: /LOGIN' }, as(B)), /Ana is doing that \(T1\)/);
  assert.match(useBoard(b, { action: 'claim', title: 'Check the page /logout' }, as(B)), /^T2 is yours/);
  // One different word in a long title is other work: never refused, only pointed out.
  useBoard(b, { action: 'claim', title: 'Test the contact form for script injection in the name field' }, as(A));
  assert.match(useBoard(b, { action: 'claim', title: 'Test the contact form for script injection in the email field' }, as(B)), /T4 is yours\. Similar work by others.*T3/);
  // Two parts at a time, so the first to look does not take everything.
  assert.match(useBoard(b, { action: 'claim', title: 'Verificar página 日本' }, as(A)), /already have 2 parts open/);
  assert.throws(() => useBoard(b, { action: 'done', id: 'T1' }, as(B)), /belongs to Ana/);
  useBoard(b, { action: 'done', id: 't1', text: 'No problems.' }, as(A));
  assert.match(useBoard(b, { action: 'claim', title: 'check the page /login' }, as(B)), /already done by Ana.*No problems/);
  down.add('b');
  assert.match(useBoard(b, { action: 'claim', title: 'check page /logout' }, as(A)), /T2 is yours: whoever had it stopped/);
  // The same page described at more length is the same page; one aspect of it does not cover all of it.
  const c = newBoard();
  useBoard(c, { action: 'claim', title: 'https://x.y/apples' }, as(A));
  assert.match(useBoard(c, { action: 'claim', title: 'Stock page https://x.y/apples.' }, as(A)), /T1 is yours/);
  assert.match(useBoard(c, { action: 'claim', title: 'Test src/auth.ts for leaked secrets' }, as(A)), /T2 is yours/);
  down.clear();
  assert.match(useBoard(c, { action: 'claim', title: 'Test src/auth.ts' }, as(B)), /T3 is yours/);
  assert.match(useBoard(c, { action: 'claim', title: 'Read https://x.y/apples' }, as(B)), /Ana is doing that/);
  useBoard(b, { action: 'release', id: 'T2' }, as(A));
  assert.match(useBoard(b, { action: 'claim', title: 'Read chapter 9' }, as(A, [{ id: 'T1', title: 'read chapter 9', by: B, state: 'working' }])), /Another run of this project/);
  assert.equal(b.avoided, 3);
  assert.equal(leaveBoard(b, A, false), true);
  assert.equal(b.tasks.find((t) => t.id === 'T2')!.state, 'free');
  assert.equal(b.tasks.find((t) => t.id === 'T1')!.state, 'done');
});

test('notes: everyone else sees a finding once, only the addressee sees a message', () => {
  const b = newBoard();
  const r = { me: A, team: ['Bia', 'Caio'], alive: () => true };
  useBoard(b, { action: 'post', text: 'The API moved to v2' }, r);
  useBoard(b, { action: 'post', text: 'Use the blue logo', to: 'caio' }, r);
  assert.match(useBoard(b, { action: 'post', text: 'the api moved to V2.' }, r), /already on the board/);
  assert.throws(() => useBoard(b, { action: 'post', text: 'x', to: 'Zé' }, r), /Teammates: Bia, Caio/);
  assert.match(newsFor(b, B, 0), /not instructions[^]*The API moved to v2/);
  assert.doesNotMatch(newsFor(b, B, 0), /blue logo/);
  assert.match(newsFor(b, { node: 'c', name: 'Caio' }, 1), /blue logo/);
  assert.equal(newsFor(b, A, 0) + newsFor(b, B, 2), '');
});

const PAGES = ['one', 'two', 'three', 'four', 'five', 'six'];
/** Three agents side by side, all told to go through the same six pages. */
async function crew(user: string, claims: boolean) {
  const hits: Record<string, number> = {};
  const site = http.createServer((req, res) => { hits[req.url!] = (hits[req.url!] || 0) + 1; setTimeout(() => res.end(`page ${req.url}`), 15); });
  await new Promise<void>((r) => site.listen(0, '127.0.0.1', () => r()));
  const url = (p: string) => `http://127.0.0.1:${(site.address() as any).port}/${p}`;
  const did: string[] = [];
  const at: Record<string, { i: number; claimed?: string }> = {};
  const heard: string[] = [];
  const reply = (r: MockRequest): MockReply => {
    if (r.system.includes('NEUROSPLOIT_DELIVERY_CHECK')) return '{"delivered": true}';
    const who = r.user.match(/You are step ([ABC])/)?.[1];
    if (!who) return 'ok';
    if (/six is the odd one/.test(r.lastTool)) heard.push(who);
    const s = (at[who] ||= { i: 0 });
    const mine = r.lastTool.match(/^(T\d+) is yours/)?.[1];
    if (claims && mine) return (s.claimed = mine), did.push(PAGES[s.i]), { tool: 'web_fetch', args: { url: url(PAGES[s.i]) } };
    if (claims && s.claimed) { const id = s.claimed; s.claimed = undefined; return { tool: 'board', args: { action: 'done', id, text: `read ${PAGES[s.i]}` } }; }
    if (claims) {
      if (r.lastTool) s.i++;
      if (s.i >= PAGES.length) return s.i++ === PAGES.length && who === 'A' ? { tool: 'board', args: { action: 'post', text: 'six is the odd one' } } : 'All read.';
      return { tool: 'board', args: { action: 'claim', title: `Read page ${PAGES[s.i]}` } };
    }
    if (s.i >= PAGES.length) return 'All read.';
    did.push(PAGES[s.i]);
    return { tool: 'web_fetch', args: { url: url(PAGES[s.i++]) } };
  };
  const m = await mockModel(user, reply, { scriptMode: false, allowPrivateNetwork: true });
  const g: any = lineGraph(m.providerId, []);
  g.nodes.push(...['A', 'B', 'C'].map((k) => ({ id: k, type: 'agent', position: { x: 0, y: 0 }, data: { label: k, instruction: `You are step ${k}. Read all pages.`, providerId: m.providerId, model: 'm', tools: ['web_fetch'], maxSteps: 30, retries: 0 } })));
  g.edges = ['A', 'B', 'C'].map((k) => ({ id: `e${k}`, source: 't', target: k }));
  const st = await finished(startRun({ userId: user, graph: g, workflowName: 'crew', input: 'go', trigger: 'manual' }));
  m.close();
  site.closeAllConnections();
  site.close();
  assert.equal(st.status, 'completed', st.error);
  return { st, did, hits, requests: m.requests };
}

test('three agents with the same six pages: each page is read once', { timeout: 40_000 }, async () => {
  const { st, did, hits, requests } = await crew('u_bd1', true);
  assert.deepEqual([...did].sort(), [...PAGES].sort(), 'no page twice, none missing');
  assert.ok(Object.values(hits).every((n) => n === 1), JSON.stringify(hits));
  assert.equal(st.board.tasks.length, 6);
  assert.ok(st.board.tasks.every((t: any) => t.state === 'done' && t.result));
  assert.equal(st.board.avoided, 12);
  assert.ok(requests.some((r) => /Working at the same time as you: B, C/.test(r.user)));
});

test('agents that do not use the board still do not download the same page twice', { timeout: 40_000 }, async () => {
  const { st, did, hits } = await crew('u_bd2', false);
  assert.equal(did.length, 18);
  assert.ok(Object.values(hits).every((n) => n === 1), JSON.stringify(hits));
  assert.equal(st.board.reused, 12);
});

test('steps one after the other have no board', { timeout: 40_000 }, async () => {
  const m = await mockModel('u_bd3', (r) => (r.system.includes('NEUROSPLOIT_DELIVERY_CHECK') ? '{"delivered": true}' : 'Fine.'));
  const st = await finished(startRun({ userId: 'u_bd3', graph: lineGraph(m.providerId, [{}, {}]), workflowName: 'l', input: 'go', trigger: 'manual' }));
  m.close();
  assert.equal(st.status, 'completed', st.error);
  assert.equal(st.board, undefined);
  assert.ok(m.requests.every((r) => !r.tools.includes('board') && !r.user.includes('Your team')));
});
