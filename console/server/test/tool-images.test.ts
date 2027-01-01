import './helpers.ts';
import { test } from 'node:test';
import assert from 'node:assert/strict';
const { IMAGE, imageOf, recentImages } = await import('../src/tools/tool-images.ts');
const { stringifyResult } = await import('../src/tools/index.ts');

const pic = (data: string) => ({ mime: 'image/jpeg', data });

test("a screenshot reaches the model as a picture and never as text", () => {
  const out = { width: 10, [IMAGE]: pic('QUJD') };
  assert.deepEqual(imageOf(out), pic('QUJD'));
  assert.ok(!stringifyResult(out).includes('QUJD'));
  assert.equal(imageOf('text'), undefined);
});

test('only the newest pictures are sent again, and none are saved', () => {
  const msgs = ['a', 'b', 'c'].map((d) => ({ role: 'tool' as const, content: d, images: [pic(d)] }));
  assert.deepEqual(recentImages(msgs).map((m) => !!m.images), [false, true, true]);
  assert.ok(recentImages(msgs, 0).every((m) => !('images' in m)));
  assert.equal(msgs[0].images.length, 1, 'the originals are left alone');
});
