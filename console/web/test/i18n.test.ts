/**
 * Translation.
 *
 * The rules worth a test are the ones that decide whether a screen is readable when a catalogue is
 * incomplete — which every catalogue is, most of the time.
 */
import assert from 'node:assert/strict';
import { beforeEach, test } from 'node:test';

// A DOM stub: the module touches documentElement and localStorage at module scope.
const store = new Map<string, string>();
(globalThis as any).localStorage = {
  getItem: (k: string) => store.get(k) ?? null,
  setItem: (k: string, v: string) => void store.set(k, v),
  removeItem: (k: string) => void store.delete(k),
};
(globalThis as any).document = { documentElement: { lang: 'en' } };
// node defines navigator as a getter, so it is redefined rather than assigned.
Object.defineProperty(globalThis, 'navigator', { value: { languages: [] }, configurable: true });

const i18n = await import('../src/lib/i18n.ts');
await import('../src/lib/i18n/pt-BR.ts');
await import('../src/lib/i18n/es.ts');
await import('../src/lib/i18n/zh.ts');
await import('../src/lib/i18n/ja.ts');
await import('../src/lib/i18n/ru.ts');
await import('../src/lib/i18n/ar.ts');

beforeEach(() => {
  store.clear();
  i18n.setLanguage('en');
});

test('every shipped catalogue parses and registers something', () => {
  // Importing them above is most of this test: a catalogue that does not parse takes the whole app
  // down at start-up, and a catalogue that parses but registers nothing is a silent no-op.
  for (const code of ['pt-BR', 'es', 'zh', 'ja', 'ru', 'ar']) {
    i18n.setLanguage(code);
    assert.notEqual(i18n.t('Engagements'), 'Engagements', `${code} did not register`);
  }
  i18n.setLanguage('en');
});

test('an untranslated string is the English, never a blank or a key', () => {
  i18n.register('xx', { Engagements: 'Zzz' });
  i18n.setLanguage('en');
  assert.equal(i18n.t('Engagements'), 'Engagements');
  assert.equal(i18n.t('A string nobody has translated'), 'A string nobody has translated');
});

test('a translated string is the translation', () => {
  i18n.register('pt-BR', { Engagements: 'Engajamentos' });
  i18n.setLanguage('pt-BR');
  assert.equal(i18n.t('Engagements'), 'Engajamentos');
  // And the rest of that screen is still readable.
  assert.equal(i18n.t('Something else entirely'), 'Something else entirely');
});

test('an unknown language falls back to English rather than to nothing', () => {
  i18n.setLanguage('kl');
  assert.equal(i18n.language(), 'en');
  assert.equal(i18n.t('Engagements'), 'Engagements');
});

test('placeholders are filled after the lookup, so a translator may move them', () => {
  i18n.register('pt-BR', { '{n} checks could not be made.': 'Não foi possível fazer {n} verificações.' });
  i18n.setLanguage('pt-BR');
  assert.equal(i18n.t('{n} checks could not be made.', { n: 3 }), 'Não foi possível fazer 3 verificações.');
  // A placeholder with no value is left visible rather than becoming "undefined".
  assert.equal(i18n.t('{n} checks could not be made.', {}), 'Não foi possível fazer {n} verificações.');
});

test('the choice survives a reload', () => {
  i18n.setLanguage('ja');
  assert.equal(store.get('ns.language'), 'ja');
});

test('every catalogue translates only strings the app actually uses', async () => {
  // A key that matches nothing is dead weight and, worse, looks like coverage. This catches a typo in
  // the English side of a pair, which is otherwise invisible: the app keeps rendering English and
  // nobody notices the translation is never reached.
  const fs = await import('node:fs');
  const path = await import('node:path');
  const root = path.resolve(import.meta.dirname, '../src');

  const files: string[] = [];
  const walk = (dir: string) => {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, e.name);
      if (e.isDirectory()) walk(full);
      else if (/\.tsx?$/.test(e.name) && !full.includes(`${path.sep}i18n`)) files.push(full);
    }
  };
  walk(root);
  const source = files.map((f) => fs.readFileSync(f, 'utf8')).join('\n');

  for (const code of ['pt-BR', 'es', 'zh', 'ja', 'ru', 'ar']) {
    const text = fs.readFileSync(path.join(root, 'lib', 'i18n', `${code}.ts`), 'utf8');
    // The keys: either a bare identifier or a quoted string, before a colon at the start of a line.
    const keys = [...text.matchAll(/^\s{2}(?:'((?:[^'\\]|\\.)*)'|([A-Za-z][\w]*)):/gm)].map((m) => m[1] ?? m[2]);
    assert.ok(keys.length > 20, `${code}: only ${keys.length} keys found — did the format change?`);

    const unused = keys.filter((k) => {
      const plain = k.replace(/\\'/g, "'");
      return !source.includes(plain);
    });
    assert.deepEqual(unused, [], `${code} translates strings the app never shows: ${unused.join(' | ')}`);
  }
});

test('Arabic turns the page around, and every other language turns it back', () => {
  i18n.setLanguage('ar');
  assert.equal((globalThis as any).document.documentElement.dir, 'rtl');
  assert.equal((globalThis as any).document.documentElement.lang, 'ar');

  // Not sticky: leaving Arabic must restore the direction, or the next language renders mirrored.
  i18n.setLanguage('ja');
  assert.equal((globalThis as any).document.documentElement.dir, 'ltr');
  i18n.setLanguage('en');
  assert.equal((globalThis as any).document.documentElement.dir, 'ltr');
});

test('all seven languages are offered, and only one is right to left', () => {
  assert.deepEqual(i18n.LANGUAGES.map((l) => l.code), ['en', 'pt-BR', 'es', 'zh', 'ja', 'ru', 'ar']);
  assert.deepEqual(i18n.LANGUAGES.filter((l) => l.rtl).map((l) => l.code), ['ar']);
  // English is the fallback, so it never carries a note about being incomplete.
  assert.equal(i18n.LANGUAGES[0].note, undefined);
});
