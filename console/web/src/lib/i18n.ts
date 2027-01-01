/**
 * Translation, with English as the fallback.
 *
 * The rule that shapes this: **the English string is the key**. `t('Engagements')` returns the
 * translation if there is one and the English otherwise, so a screen can never render a blank, a raw
 * key, or a half-sentence. That matters more here than in most apps. Several strings in this console
 * describe what the instance will and will not do to somebody's systems — whether a target needs an
 * authorization on record, what counts as evidence — and a control that renders as `settings.proof.hint`
 * because a catalogue was out of step is worse than one that renders in English.
 *
 * It also means a translation can be added one screen at a time without a build step, an extraction
 * pass, or a moment where the app is broken. What is not translated is simply English.
 *
 * No dependency. The whole job here is a lookup and a re-render, and react-i18next would bring an
 * interpolation language, a plural engine and a loader for things this does not do.
 */
import { useSyncExternalStore } from 'react';

export interface Language {
  code: string;
  /** What speakers of it call it. */
  name: string;
  /** English name, for the picker's second line. */
  english: string;
  /** How complete it is, honestly. Shown in the picker. */
  note?: string;
  /** Written right to left. The whole page turns around, not the text alone. */
  rtl?: boolean;
}

export const LANGUAGES: Language[] = [
  { code: 'en', name: 'English', english: 'English' },
  { code: 'pt-BR', name: 'Português (Brasil)', english: 'Portuguese (Brazil)', note: 'Navigation, the settings list and the toolbox. The rest is English, and says so rather than going blank.' },
  { code: 'es', name: 'Español', english: 'Spanish', note: 'Navigation, the settings list and the toolbox. Machine-assisted: wants a native review before you rely on it.' },
  { code: 'zh', name: '简体中文', english: 'Chinese (Simplified)', note: 'Navigation, the settings list and the toolbox. Machine-assisted: wants a native review before you rely on it.' },
  { code: 'ja', name: '日本語', english: 'Japanese', note: 'Navigation, the settings list and the toolbox. Machine-assisted: wants a native review before you rely on it.' },
  { code: 'ru', name: 'Русский', english: 'Russian', note: 'Navigation, the settings list and the toolbox. Machine-assisted: wants a native review before you rely on it.' },
  { code: 'ar', name: 'العربية', english: 'Arabic', rtl: true, note: 'Navigation, the settings list and the toolbox, right to left. Machine-assisted: wants a native review before you rely on it.' },
];

/** A catalogue maps an English string to its translation. A missing entry is not an error. */
export type Catalogue = Record<string, string>;

const catalogues: Record<string, Catalogue> = {};
let current = 'en';
const listeners = new Set<() => void>();
const notify = () => listeners.forEach((l) => l());

const KEY = 'ns.language';

/** Register a language's strings. Called by the catalogue modules at import. */
export function register(code: string, strings: Catalogue): void {
  catalogues[code] = { ...catalogues[code], ...strings };
  if (code === current) notify();
}

export function language(): string {
  return current;
}

/*
 * The page turns around, not the text.
 *
 * `dir` on the root is what moves the sidebar to the other side, flips every padding-inline and the
 * arrow keys in a text box, and mirrors the layout. Setting the text direction alone would leave an
 * Arabic interface reading right to left inside a frame built left to right, which is worse than
 * leaving it in English.
 *
 * It is applied on boot as well as on a change: a reload with Arabic saved must come up mirrored,
 * and the first version of this set it only on the change, so it did not.
 *
 * Latin that people type — /skill, @name, $name, a host, a CIDR — keeps its own direction inside an
 * Arabic sentence, which is the browser's own bidi behaviour and wants nothing from us.
 */
function apply(): void {
  document.documentElement.lang = current;
  document.documentElement.dir = LANGUAGES.find((l) => l.code === current)?.rtl ? 'rtl' : 'ltr';
}

export function setLanguage(code: string): void {
  current = LANGUAGES.some((l) => l.code === code) ? code : 'en';
  try {
    localStorage.setItem(KEY, current);
  } catch {
    // A browser with storage denied still gets the language for this page.
  }
  apply();
  notify();
}

/** What the browser is set to, if we speak it. Exact match first, then the base language. */
function preferred(): string {
  try {
    const saved = localStorage.getItem(KEY);
    if (saved && LANGUAGES.some((l) => l.code === saved)) return saved;
  } catch {
    // Fall through to the browser's own setting.
  }
  for (const want of navigator.languages ?? []) {
    const exact = LANGUAGES.find((l) => l.code.toLowerCase() === want.toLowerCase());
    if (exact) return exact.code;
    const base = LANGUAGES.find((l) => l.code.toLowerCase().split('-')[0] === want.toLowerCase().split('-')[0]);
    if (base) return base.code;
  }
  return 'en';
}

/** Decide the language before the first paint, so nothing is drawn twice. */
export function startI18n(): void {
  current = preferred();
  apply();
}

/**
 * The translation of an English string.
 *
 * `vars` fills `{name}` placeholders. They are filled after the lookup, so a translator moves them
 * around the sentence freely — which is the whole reason the placeholder is named rather than `%s`.
 */
export function t(english: string, vars?: Record<string, string | number>): string {
  const out = catalogues[current]?.[english] ?? english;
  if (!vars) return out;
  return out.replace(/\{(\w+)\}/g, (whole, name) => (name in vars ? String(vars[name]) : whole));
}

/** `t`, in a component, re-rendering when the language changes. */
export function useT(): (english: string, vars?: Record<string, string | number>) => string {
  useSyncExternalStore(
    (onChange) => {
      listeners.add(onChange);
      return () => listeners.delete(onChange);
    },
    () => current,
    () => current,
  );
  return t;
}

/** Which strings a language is missing, for anyone adding one. Empty for English by definition. */
export function missing(code: string, seen: string[]): string[] {
  if (code === 'en') return [];
  const have = catalogues[code] ?? {};
  return seen.filter((s) => !(s in have));
}
