/**
 * The attack picture's geometry.
 *
 * Worth a test because the numbers decide whether anyone can read the graph: the canvas used to be
 * sized off how many things were in it, so a chain of six got five empty rows of board under a
 * drawing the width had already squeezed small.
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { COLUMN, ROW, graphHeight, layout, type GraphStep, type GraphThing } from '../src/lib/attack-layout.ts';

const thing = (id: string): GraphThing => ({ id, kind: 'host', key: id, label: id });
const step = (src: string, dst: string): GraphStep => ({
  id: `${src}>${dst}`, src, dst, technique: 't', title: 't', severity: 'high', proven: true, evidence: '',
});
/** n things in a row, each reached from the one before it. */
const chain = (n: number) => {
  const things = Array.from({ length: n }, (_, i) => thing(`n${i}`));
  const steps = things.slice(1).map((t, i) => step(`n${i}`, t.id));
  return { things, steps };
};

test('a chain is laid out left to right, one thing per column', () => {
  const { things, steps } = chain(4);
  const pos = layout(things, steps);
  assert.deepEqual([...pos.values()].map((p) => p.x), [0, COLUMN, COLUMN * 2, COLUMN * 3]);
  // One per column means no vertical spread at all.
  assert.deepEqual([...new Set([...pos.values()].map((p) => p.y))], [0]);
});

test('things that share a depth are centred on the column', () => {
  const things = [thing('entry'), thing('a'), thing('b'), thing('c')];
  const steps = [step('entry', 'a'), step('entry', 'b'), step('entry', 'c')];
  const pos = layout(things, steps);
  assert.equal(pos.get('entry')!.y, 0, 'a lone entry sits opposite the middle of the fan it opens');
  assert.deepEqual([pos.get('a')!.y, pos.get('b')!.y, pos.get('c')!.y], [-ROW, 0, ROW]);
});

test('a thing no step reached still gets a place, at the entry column', () => {
  const { things, steps } = chain(2);
  const seen = [...things, thing('observed')];
  const pos = layout(seen, steps);
  assert.equal(pos.size, 3);
  assert.equal(pos.get('observed')!.x, 0);
});

test('a cycle keeps the depth it was first reached at', () => {
  const things = [thing('a'), thing('b'), thing('c')];
  const steps = [step('a', 'b'), step('b', 'c'), step('c', 'b')];
  const pos = layout(things, steps);
  assert.equal(pos.get('b')!.x, COLUMN);
  assert.equal(pos.get('c')!.x, COLUMN * 2);
});

test('the canvas is sized by the rows the drawing needs, not by how many things there are', () => {
  // The case that was wrong: six things in a line asked for 620px and used one row of it.
  const long = chain(6);
  assert.equal(graphHeight(long.things, long.steps), 260, 'a chain gets the floor, however long it is');

  const fan = {
    things: [thing('entry'), ...Array.from({ length: 3 }, (_, i) => thing(`leaf${i}`))],
    steps: Array.from({ length: 3 }, (_, i) => step('entry', `leaf${i}`)),
  };
  assert.ok(graphHeight(fan.things, fan.steps) > graphHeight(long.things, long.steps), 'a fan of fewer things needs more room than a longer chain');
  assert.equal(graphHeight(fan.things, fan.steps), 2 * ROW + 190);
});

test('the canvas has a floor and a ceiling', () => {
  assert.equal(graphHeight([], []), 260, 'nothing to draw still reserves a readable box');
  const wide = {
    things: [thing('entry'), ...Array.from({ length: 40 }, (_, i) => thing(`leaf${i}`))],
    steps: Array.from({ length: 40 }, (_, i) => step('entry', `leaf${i}`)),
  };
  assert.equal(graphHeight(wide.things, wide.steps), 620, 'past a point the canvas scrolls and zooms instead of growing');
});
