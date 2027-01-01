/**
 * Appearance: which palette and which typefaces the console is drawn in.
 *
 * A theme is nothing but a set of CSS variables. Every colour in the app is
 * written as a token (`ink-*`, `acc-*`, `edge/*`) and every token is resolved
 * at use, so switching a theme is one attribute on <html> — no re-render, no
 * second stylesheet, and no component that knows which theme is on.
 *
 * The choice lives in localStorage rather than on the account, because it is a
 * property of where you are sitting — a bright room or a dark one — and not of
 * who you are. It is also applied before React mounts, so the first paint is
 * already in the right palette instead of flashing the default.
 */

export interface Theme {
  id: string;
  name: string;
  /** What it is for, in one line. */
  note: string;
  /** Light or dark, so the picker can group them and the OS can match. */
  mode: 'dark' | 'light';
  /** Body background and accent, for the swatch in the picker. */
  swatch: [string, string, string];
}

export const THEMES: Theme[] = [
  {
    id: 'operator',
    name: 'Operator',
    note: 'Cool neutral with the NeuroSploit cyan. The default.',
    mode: 'dark',
    swatch: ['#07090b', '#151a20', '#45b4ff'],
  },
  {
    id: 'blackout',
    name: 'Blackout',
    note: 'Black surfaces and a dimmer accent, for dark rooms and projectors.',
    mode: 'dark',
    swatch: ['#000000', '#0a0a0b', '#4ab0e8'],
  },
  {
    id: 'redline',
    name: 'Redline',
    note: 'Dark, magenta accent. Keeps red free for what is actually bad.',
    mode: 'dark',
    swatch: ['#0a080c', '#131118', '#ff4fb4'],
  },
  {
    id: 'amber',
    name: 'Amber',
    note: 'Warm dark, amber accent — a serial console at 2 a.m.',
    mode: 'dark',
    swatch: ['#0a0805', '#14100a', '#ffb52e'],
  },
  {
    id: 'daylight',
    name: 'Daylight',
    note: 'Light and cool. For a bright room or a shared screen.',
    mode: 'light',
    swatch: ['#f4f7fa', '#ffffff', '#1b74c9'],
  },
  {
    id: 'paper',
    name: 'Paper',
    note: 'Warm light, deep teal. Reads like a printed report.',
    mode: 'light',
    swatch: ['#f7f4ee', '#fffdf8', '#1d7a72'],
  },
];

export interface FontChoice {
  id: string;
  name: string;
  note: string;
  /** The stack, for the preview line in the picker. */
  stack: string;
}

export const SANS: FontChoice[] = [
  { id: 'inter', name: 'Inter', note: 'The default. Neutral, dense, tested at small sizes.', stack: "'Inter Variable', system-ui, sans-serif" },
  { id: 'geist', name: 'Geist', note: 'Slightly wider, more geometric.', stack: "'Geist Variable', system-ui, sans-serif" },
  { id: 'plex', name: 'IBM Plex Sans', note: 'Engineering grotesque, a touch more character.', stack: "'IBM Plex Sans Variable', system-ui, sans-serif" },
  { id: 'system', name: 'System', note: 'Whatever this machine uses. Nothing to download.', stack: 'system-ui, -apple-system, sans-serif' },
];

export const MONO: FontChoice[] = [
  { id: 'jetbrains', name: 'JetBrains Mono', note: 'The default. Tall x-height, clear zero.', stack: "'JetBrains Mono Variable', monospace" },
  { id: 'geist-mono', name: 'Geist Mono', note: 'Narrower, fits more of a command on one line.', stack: "'Geist Mono Variable', monospace" },
  { id: 'fira', name: 'Fira Code', note: 'Ligatures on arrows and comparisons.', stack: "'Fira Code Variable', monospace" },
  { id: 'source', name: 'Source Code Pro', note: 'Conservative and very legible in logs.', stack: "'Source Code Pro Variable', monospace" },
  { id: 'system', name: 'System', note: 'The machine’s own monospace.', stack: 'ui-monospace, SFMono-Regular, monospace' },
];

export interface Appearance {
  theme: string;
  sans: string;
  mono: string;
}

export const APPEARANCE_DEFAULT: Appearance = { theme: 'operator', sans: 'inter', mono: 'jetbrains' };

const KEY = 'ns.appearance';

/** Read the stored choice, falling back to the default for anything unknown. */
export function readAppearance(): Appearance {
  let stored: Partial<Appearance> = {};
  try {
    stored = JSON.parse(localStorage.getItem(KEY) || '{}');
  } catch {
    stored = {};
  }
  const has = <T extends { id: string }>(list: T[], id: unknown) => typeof id === 'string' && list.some((x) => x.id === id);
  return {
    theme: has(THEMES, stored.theme) ? stored.theme! : APPEARANCE_DEFAULT.theme,
    sans: has(SANS, stored.sans) ? stored.sans! : APPEARANCE_DEFAULT.sans,
    mono: has(MONO, stored.mono) ? stored.mono! : APPEARANCE_DEFAULT.mono,
  };
}

/** Put the choice on <html>, where the stylesheet can see it. */
export function applyAppearance(a: Appearance): void {
  const el = document.documentElement;
  el.dataset.theme = a.theme;
  el.dataset.sans = a.sans;
  el.dataset.mono = a.mono;
  const theme = THEMES.find((t) => t.id === a.theme);
  el.classList.toggle('dark', theme?.mode !== 'light');
  const meta = document.querySelector('meta[name="theme-color"]');
  if (meta && theme) meta.setAttribute('content', theme.swatch[0]);
}

export function saveAppearance(a: Appearance): void {
  localStorage.setItem(KEY, JSON.stringify(a));
  applyAppearance(a);
}
