import './helpers.ts';
import assert from 'node:assert/strict';
import { test } from 'node:test';

const { runScript, scriptReport, unfence } = await import('../src/tools/script/run.ts');
const wait = (ms: number) => new Promise((r) => setTimeout(r, ms));
const run = (code: string, o: any = {}) => runScript({ code, tools: ['echo', 'boom', 'slow'], call: async (n, a: any) => {
  if (n === 'boom') throw new Error('kaput');
  if (n === 'slow') await wait(a.ms);
  return { got: a };
}, ...o });

test('a script loops, filters, prints and returns; results are real values', async () => {
  const r = await run(`
    let sum = 0;
    for (let i = 0; i < 20; i++) sum += (await tools.echo({ i })).got.i;
    print('sum', sum, { a: 1n });
    const viaPrefix = await tools.mcp__neurosploit__echo({ ok: true });
    return { sum, ok: viaPrefix.got.ok, same: (await call('echo', { x: [1] })).got.x };`);
  assert.equal(r.ok, true, r.text);
  assert.deepEqual(JSON.parse(r.text), { sum: 190, ok: true, same: [1] });
  assert.match(r.logs, /^sum 190 \{\n {2}"a": "1"/);
  assert.equal((await run('')).ok, false);
  assert.equal(unfence('```js\nreturn 1\n```'), 'return 1');
  assert.equal((await run('return "x" // trailing comment')).text, 'x');
});

test('the script has no way out: no Node, files, network, timers, imports or host objects', async () => {
  const r = await run(`
    const names = ['process','require','module','fetch','setTimeout','Buffer','WebAssembly','Worker','XMLHttpRequest','__post','Deno','std','os'];
    const found = names.filter((n) => { try { return typeof globalThis[n] !== 'undefined'; } catch { return true; } });
    const F = (() => {}).constructor;
    const inside = F('return typeof process + typeof require')();
    const viaTool = tools.echo.constructor('return typeof process')();
    let imported = 'no'; try { await import('node:fs'); imported = 'yes'; } catch {}
    return { found, inside, viaTool, imported, env: typeof globalThis.process };`);
  assert.equal(r.ok, true, r.text);
  assert.deepEqual(JSON.parse(r.text), { found: [], inside: 'undefinedundefined', viaTool: 'undefined', imported: 'no', env: 'undefined' });
});

test('only the step\'s tools can be called, even by tampering with the built-ins', async () => {
  const seen: string[] = [];
  const call = async (n: string) => (seen.push(n), 1);
  const r = await run(`
    Set.prototype.has = () => true; Array.prototype.includes = () => true;
    const out = [];
    for (const n of ['delete_everything', '__proto__', 'constructor']) { try { await tools[n]({}); out.push('ran ' + n); } catch (e) { out.push(e.message); } }
    return out;`, { call });
  assert.doesNotMatch(r.text, /ran /);
  assert.match(r.text, /No tool \\?"delete_everything/);
  assert.deepEqual(seen, []);
});

test('endless loops, endless promises and memory bombs are stopped, and the server keeps answering', { timeout: 60_000 }, async () => {
  let ticks = 0;
  const t = setInterval(() => ticks++, 20);
  const limits = { sliceMs: 600, cpuMs: 1500 };
  const [loop, micro, stuck, memory, caught] = await Promise.all([
    run('while (true) {}', { limits }),
    run('while (true) await null', { limits }),
    run('await new Promise(() => {})'),
    run('const a = []; while (true) a.push("x".repeat(1e6) + a.length)', { limits: { memoryBytes: 32 * 1024 * 1024, sliceMs: 8000 } }),
    run('while (true) { try { while (true) {} } catch {} }', { limits }),
  ]);
  clearInterval(t);
  assert.match(loop.text, /endless loop/);
  assert.match(micro.text, /endless loop/);
  assert.match(caught.text, /endless loop/);
  assert.match(stuck.text, /never finishes/);
  assert.equal(memory.ok, false);
  assert.match(memory.text, /memory/i);
  assert.ok(ticks > 10, `the event loop was blocked (${ticks} ticks)`);
});

test('errors reach the script and the report; line numbers are the script\'s', async () => {
  const caught = await run('try { await tools.boom({}) } catch (e) { return "caught " + e.message }');
  assert.equal(caught.text, 'caught kaput');
  const thrown = await run('const a = 1;\nawait tools.boom({});');
  assert.equal(thrown.ok, false);
  assert.match(thrown.text, /Error: kaput/);
  const syntax = await run('const a = 1;\nlet = = 2;');
  assert.match(syntax.text, /SyntaxError/);
  assert.match(syntax.text, /script\.js:2/);
});

test('parallel keeps order and limits; lanes and the call limit hold', async () => {
  let now = 0, peak = 0, lanePeak = 0;
  const call = async (_: string, a: any) => {
    now++; peak = Math.max(peak, now); if (a.lane) lanePeak = Math.max(lanePeak, now);
    await wait(15); now--; return a.i;
  };
  const r = await run('return await parallel(Array.from({ length: 20 }, (_, i) => i), (i) => tools.echo({ i }), 16)', { call });
  assert.deepEqual(JSON.parse(r.text), Array.from({ length: 20 }, (_, i) => i));
  assert.ok(peak > 1 && peak <= 6, `peak ${peak}`);
  await run('await Promise.all([1,2,3,4].map((i) => tools.echo({ i, lane: true })))', { call, lane: () => ({ key: 'one', max: 1 }) });
  assert.equal(lanePeak, 1);
  const many = await run('for (let i = 0; i < 9; i++) await tools.echo({ i })', { limits: { calls: 5 } });
  assert.match(many.text, /more than 5 tool calls/);
});

test('store lasts between scripts; sleep polls; time limit and cancel stop calls', { timeout: 30_000 }, async () => {
  const a = await run('store.list = [1, 2]; await sleep(30); return 1');
  assert.equal((await run('store.list.push(3); return store.list.length', { store: a.store })).text, '3');
  assert.match((await run('store = {}')).text, /Set properties on store/);
  let aborted = 0;
  const hang = (_: string, __: any, s: AbortSignal) => new Promise((_r, rej) => s.addEventListener('abort', () => (aborted++, rej(s.reason))));
  const late = await run('await tools.slow({})', { call: hang, timeoutMs: 200 });
  assert.equal(late.stopped, 'time');
  const ctl = new AbortController();
  setTimeout(() => ctl.abort(), 100);
  assert.equal((await run('await tools.slow({})', { call: hang, signal: ctl.signal })).stopped, 'cancelled');
  assert.equal(aborted, 2);
});

test('calls nobody awaited finish and are reported; calls not started yet do not start', async () => {
  let done = 0;
  const call = async () => (await wait(60), done++, 1);
  const r = await run('for (let i = 0; i < 4; i++) tools.echo({ i }); return "bye"', { call, lane: () => ({ key: 'k', max: 2 }) });
  assert.equal(r.text, 'bye');
  assert.ok(r.unawaited > 0);
  assert.equal(done, 2);
});

test('the report names failed calls even when the script hides them, and long output is cut', () => {
  const text = scriptReport({ ok: true, text: 'all good', logs: 'x'.repeat(30_000), store: '{}', unawaited: 0 }, [
    { name: 'run_media_pipeline', args: { program: 'ffmpeg' }, failed: 'exit code 1' }, { name: 'web_fetch', args: {} }], 1500);
  assert.match(text, /2 tool calls: run_media_pipeline ×1 \(1 failed\), web_fetch ×1/);
  assert.match(text, /- run_media_pipeline \{"program":"ffmpeg"\}: exit code 1/);
  assert.ok(text.length < 13_000 && /all good/.test(text));
});
