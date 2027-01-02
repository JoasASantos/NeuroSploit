/**
 * A step can ask for a category of skills, not only for names.
 *
 * The point of the reference is that it is resolved when the step runs: a skill filed under Reporting
 * next month reaches every step that asked for Reporting, without anybody reopening the workflow. These
 * tests hold that, and hold the two things that make it safe to use — order follows what was asked for,
 * and a skill reached twice is still one skill.
 */
import './helpers.ts';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { run } from '../src/db.ts';

const { skillsByName, skillCategories } = await import('../src/routes/library.ts');

run("INSERT INTO users (id,email,name,password_hash,created_at) VALUES ('sc_u','sc@t','S','x',0)");
const add = (name: string, category: string) =>
  run('INSERT INTO skills (id,user_id,name,title,description,instructions,created_at,updated_at,category) VALUES (?,?,?,?,?,?,0,0,?)', `sk_${name}`, 'sc_u', name, name, '', `text of ${name}`, category);
add('report-style', 'Reporting');
add('evidence-pack', 'Reporting');
add('rules-of-engagement', 'Engagement');
add('loose-note', '');

test('a category reference brings every skill filed under it', () => {
  const got = skillsByName('sc_u', ['cat:Reporting']).map((k) => k.name);
  assert.deepEqual(got.sort(), ['evidence-pack', 'report-style']);
});

test('the category is matched however it was typed, and an unknown one is simply empty', () => {
  assert.equal(skillsByName('sc_u', ['cat:reporting']).length, 2);
  assert.equal(skillsByName('sc_u', ['cat:  ENGAGEMENT  ']).length, 1);
  assert.equal(skillsByName('sc_u', ['cat:Nothing']).length, 0);
});

test('names and categories mix, in the order asked, and a skill reached twice comes once', () => {
  // Asked-for order, with a category expanding where it was asked (by name inside it).
  const got = skillsByName('sc_u', ['rules-of-engagement', 'cat:Reporting', '/report-style']).map((k) => k.name);
  assert.deepEqual(got, ['rules-of-engagement', 'evidence-pack', 'report-style']);
});

test('a skill under no category is only ever reached by name', () => {
  assert.deepEqual(skillsByName('sc_u', ['loose-note']).map((k) => k.name), ['loose-note']);
  assert.equal(skillsByName('sc_u', ['cat:']).length, 0);
});

test('the categories are listed with their sizes, biggest first, and the unfiled are left out', () => {
  assert.deepEqual(skillCategories('sc_u'), [{ name: 'Reporting', count: 2 }, { name: 'Engagement', count: 1 }]);
});

test('another user’s library is never reached', () => {
  assert.equal(skillsByName('someone-else', ['cat:Reporting']).length, 0);
});
