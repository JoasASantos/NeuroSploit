import assert from 'node:assert/strict';
import { test } from 'node:test';
import { describeSchedule, nextRun } from '../src/engine/schedule.ts';

const at = (y: number, mo: number, d: number, h = 0, mi = 0) => new Date(y, mo - 1, d, h, mi).getTime();
const base = at(2026, 12, 9, 10, 30); // Wednesday

test('once: future time, past time', () => {
  assert.equal(nextRun({ every: 'once', at: '2026-12-10T15:00' }, base), at(2026, 12, 10, 15));
  assert.equal(nextRun({ every: 'once', at: '2026-12-09T09:00' }, base), null);
});
test('daily rolls over when today has passed', () => {
  assert.equal(nextRun({ every: 'daily', time: '09:00' }, base), at(2026, 12, 10, 9));
  assert.equal(nextRun({ every: 'daily', time: '11:00' }, base), at(2026, 12, 9, 11));
});
test('weekdays skip the weekend', () => {
  assert.equal(nextRun({ every: 'weekdays', time: '08:00' }, at(2026, 12, 11, 20)), at(2026, 12, 14, 8));
});
test('weekly on several days, and legacy single day', () => {
  assert.equal(nextRun({ every: 'weekly', days: ['Mon', 'Thu'], time: '09:00' }, base), at(2026, 12, 10, 9));
  assert.equal(nextRun({ every: 'weekly', day: 'Wed', time: '10:00' }, base), at(2026, 12, 16, 10));
});
test('monthly clamps to the month length', () => {
  assert.equal(nextRun({ every: 'monthly', dayOfMonth: 31, time: '09:00' }, at(2027, 2, 1)), at(2027, 2, 28, 9));
});
test('interval and hourly', () => {
  assert.equal(nextRun({ every: 'interval', minutes: 30 }, base), base + 30 * 60_000);
  assert.equal(nextRun({ every: 'hourly', time: '00:15' }, base), at(2026, 12, 9, 11, 15));
});
test('descriptions', () => {
  assert.equal(describeSchedule({ every: 'weekdays', time: '08:00' }), 'Every weekday at 08:00');
  assert.equal(describeSchedule({ every: 'weekly', days: ['Thu', 'Mon'], time: '09:00' }), 'Every Mon, Thu at 09:00');
  assert.equal(describeSchedule({ every: 'interval', minutes: 120 }), 'Every 2 hours');
});
