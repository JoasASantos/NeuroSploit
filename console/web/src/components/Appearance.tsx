/**
 * Appearance: the palette and the typefaces.
 *
 * It writes to localStorage and to <html>, not to the account, because this is
 * a property of the screen in front of you rather than of who you are: the same
 * operator wants Blackout in a dark room and Daylight on a projector, and the
 * two machines should not fight over one stored value.
 */
import { useState } from 'react';
import clsx from 'clsx';
import { Check } from 'lucide-react';
import { APPEARANCE_DEFAULT, MONO, SANS, THEMES, readAppearance, saveAppearance, type Appearance as Choice } from '@/lib/theme';
import { Button } from '@/components/ui';
import { LANGUAGES, language, setLanguage, useT } from '@/lib/i18n';

function Swatch({ colors }: { colors: [string, string, string] }) {
  return (
    <div className="flex h-8 w-14 shrink-0 overflow-hidden rounded-md border border-edge/[0.12]">
      <div className="flex-1" style={{ background: colors[0] }} />
      <div className="flex-1" style={{ background: colors[1] }} />
      <div className="w-3" style={{ background: colors[2] }} />
    </div>
  );
}

function Picker<T extends { id: string; name: string; note: string }>({
  items,
  value,
  onPick,
  preview,
  swatch,
}: {
  items: T[];
  value: string;
  onPick: (id: string) => void;
  preview?: (item: T) => React.CSSProperties;
  swatch?: (item: T) => [string, string, string];
}) {
  return (
    <div className="grid gap-2 sm:grid-cols-2">
      {items.map((it) => {
        const on = it.id === value;
        return (
          <button
            key={it.id}
            onClick={() => onPick(it.id)}
            className={clsx(
              'flex items-center gap-3 rounded-lg border px-3 py-2.5 text-left transition',
              on ? 'border-acc-400/60 bg-acc-400/[0.07]' : 'border-edge/[0.07] bg-edge/[0.02] hover:bg-edge/[0.05]',
            )}
          >
            {swatch && <Swatch colors={swatch(it)} />}
            <div className="min-w-0 flex-1">
              <div className="flex items-center gap-1.5">
                <span className="truncate text-[13px] font-medium text-ink-50" style={preview?.(it)}>
                  {it.name}
                </span>
                {on && <Check className="size-3.5 shrink-0 text-acc-400" />}
              </div>
              <div className="mt-0.5 text-[11.5px] leading-snug text-ink-400">{it.note}</div>
            </div>
          </button>
        );
      })}
    </div>
  );
}

export function Appearance() {
  const t = useT();
  const [choice, setChoice] = useState<Choice>(readAppearance);
  const [lang, setLang] = useState(language);

  const set = (patch: Partial<Choice>) => {
    const next = { ...choice, ...patch };
    setChoice(next);
    saveAppearance(next);
  };

  const dark = THEMES.filter((t) => t.mode === 'dark');
  const light = THEMES.filter((t) => t.mode === 'light');
  const isDefault = choice.theme === APPEARANCE_DEFAULT.theme && choice.sans === APPEARANCE_DEFAULT.sans && choice.mono === APPEARANCE_DEFAULT.mono;

  return (
    <div className="space-y-8">
      <div className="space-y-4">
        <div>
          <div className="text-[15px] font-semibold text-ink-50">Language</div>
          <div className="mt-1 max-w-xl text-[12px] leading-snug text-ink-400">
            The interface. It does not change what the agents write: a report comes back in the language you asked the question in, whatever is set here.
          </div>
        </div>
        <div className="grid gap-2 sm:grid-cols-2">
          {LANGUAGES.map((l) => {
            const on = l.code === lang;
            return (
              <button
                key={l.code}
                onClick={() => {
                  setLanguage(l.code);
                  setLang(l.code);
                }}
                className={clsx(
                  'flex items-start gap-3 rounded-lg border px-3 py-2.5 text-left transition',
                  on ? 'border-acc-400/60 bg-acc-400/[0.07]' : 'border-edge/[0.07] bg-edge/[0.02] hover:bg-edge/[0.05]',
                )}
              >
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-1.5">
                    <span className="truncate text-[13px] font-medium text-ink-50">{l.name}</span>
                    {on && <Check className="size-3.5 shrink-0 text-acc-400" />}
                  </div>
                  <div className="mt-0.5 text-[11.5px] leading-snug text-ink-400">
                    {l.english}
                    {l.note ? ` — ${l.note}` : ''}
                  </div>
                </div>
              </button>
            );
          })}
        </div>
        <p className="max-w-xl text-[11.5px] leading-snug text-ink-500">
          A string that has not been translated is shown in English rather than left blank — so a screen is never half a sentence. Adding a language is one file:
          see <span className="font-mono">web/src/lib/i18n/</span>.
        </p>
      </div>

      <div className="space-y-4">
        <div>
          <div className="text-[15px] font-semibold text-ink-50">{t('Theme')}</div>
          <div className="mt-1 max-w-xl text-[12px] leading-snug text-ink-400">
            Applies at once and stays on this machine. It is not shared with your team, and signing in elsewhere does not carry it over.
          </div>
        </div>
        <div className="label">Dark</div>
        <Picker items={dark} value={choice.theme} onPick={(theme) => set({ theme })} swatch={(t) => t.swatch} />
        <div className="label pt-1">Light</div>
        <Picker items={light} value={choice.theme} onPick={(theme) => set({ theme })} swatch={(t) => t.swatch} />
      </div>

      <div className="space-y-4">
        <div>
          <div className="text-[15px] font-semibold text-ink-50">Interface typeface</div>
          <div className="mt-1 max-w-xl text-[12px] leading-snug text-ink-400">Labels, prose and buttons. All of these ship with the console, so nothing is fetched from anyone else.</div>
        </div>
        <Picker items={SANS} value={choice.sans} onPick={(sans) => set({ sans })} preview={(f) => ({ fontFamily: f.stack })} />
      </div>

      <div className="space-y-4">
        <div>
          <div className="text-[15px] font-semibold text-ink-50">Monospace typeface</div>
          <div className="mt-1 max-w-xl text-[12px] leading-snug text-ink-400">
            Commands, output, hashes and evidence. Pick the one whose zero and one you can tell apart at a glance.
          </div>
        </div>
        <Picker items={MONO} value={choice.mono} onPick={(mono) => set({ mono })} preview={(f) => ({ fontFamily: f.stack })} />
        <div className="rounded-lg border border-edge/[0.07] bg-ink-900 px-3 py-2.5 font-mono text-[12.5px] text-ink-200">
          nmap -sV -p- 10.0.18.7 → 445/tcp open microsoft-ds (0O1lI|S5)
        </div>
      </div>

      {!isDefault && (
        <Button variant="ghost" onClick={() => set(APPEARANCE_DEFAULT)}>
          Back to the defaults
        </Button>
      )}
    </div>
  );
}
