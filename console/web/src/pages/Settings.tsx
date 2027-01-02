import { LessonManager } from '@/components/Lessons';
import { TrackRecord } from '@/components/TrackRecord';
import { Fragment, useEffect, useState, type ReactNode } from 'react';
import clsx from 'clsx';
import { User as UserIcon, Cpu, Bell, Gauge, Shield, Bot, Download, Monitor, Plus, Radio, ListChecks, Hand, KeyRound, ScrollText, Microscope, TerminalSquare, Palette } from 'lucide-react';
import { ChangePassword } from '@/components/ChangePassword';
import { ApiKeys } from '@/components/ApiKeys';
import { RemoteAccess } from '@/components/RemoteAccess';
import { api, auth } from '@/lib/api';
import { useApp, useCan } from '@/lib/store';
import type { User } from '@/lib/types';
import { Button, Modal, ModelPicker, Segmented, Select, TeamPicker, Toggle, toast } from '@/components/ui';
import { UpdateCheckButton } from '@/components/UpdateChecker';
import { alertsOn, chime, setAlerts } from '@/lib/alerts';
import { OffensiveRules } from '@/components/OffensiveRules';
import { Appearance } from '@/components/Appearance';
import { useT } from '@/lib/i18n';
import { DEEP_CAPS, DEEP_DEFAULTS, deepDepth } from '@shared/deep.ts';

function Section({ title, sub, children }: { title: string; sub?: string; children: ReactNode }) {
  return (
    <div className="space-y-4">
      <div>
        <div className="text-[15px] font-semibold text-ink-50">{title}</div>
        {sub && <div className="text-[12px] text-ink-400 mt-1 leading-snug max-w-xl">{sub}</div>}
      </div>
      <div className="space-y-3">{children}</div>
    </div>
  );
}

/**
 * How far deep work goes by default: the most rounds a deep step may run, and how many rounds without a new
 * confirmed finding end it. `/deep`, the planner and a step with Deep work on all start from these.
 */
function DeepDepthFields({ value, onSave }: { value?: { rounds?: number; dry?: number }; onSave: (v: { rounds?: number; dry?: number }, msg: string) => void }) {
  const cur = deepDepth(value);
  const field = (key: 'rounds' | 'dry', label: string, hint: string) => (
    <div>
      <label className="label" title={hint}>{label}</label>
      <input
        className="field mt-1.5"
        type="number"
        min={1}
        max={DEEP_CAPS[key]}
        defaultValue={value?.[key] ?? ''}
        placeholder={String(DEEP_DEFAULTS[key])}
        onBlur={(e) => {
          const v = e.target.value === '' ? undefined : Math.min(DEEP_CAPS[key], Math.max(1, Math.round(Number(e.target.value))));
          if (v === (value?.[key] ?? undefined) || (v !== undefined && !Number.isFinite(v))) return;
          onSave({ ...(value || {}), [key]: v }, `${label}: ${v ?? `default (${DEEP_DEFAULTS[key]})`}`);
        }}
      />
    </div>
  );
  return (
    <div className="space-y-3 pt-2 border-t border-edge/[0.06]">
      <div>
        <div className="text-[13px] text-ink-100">Deep work</div>
        <div className="text-[11.5px] text-ink-400 mt-0.5 leading-snug">
          A deep step (<span className="font-mono">/deep</span>, or Deep work on a step) tries new angles round after round until nothing new holds up. These are its defaults; a step or a workflow file may ask for other numbers.
        </div>
      </div>
      <div className="grid grid-cols-3 gap-3">
        {field('rounds', 'Rounds at most', 'The most rounds one deep step may run before it writes its result.')}
        {field('dry', 'Empty rounds before stopping', 'Rounds in a row without a new confirmed finding that end the work. Higher means it keeps trying new approaches after empty rounds.')}
      </div>
      <div className="text-[11.5px] text-ink-500">
        Now: up to {cur.rounds} round(s), ending after {cur.dry} in a row without a new confirmed finding. The run's own limits above still stop it first — a deep run usually needs more minutes and tokens than the defaults.
      </div>
    </div>
  );
}

type SettingsTab = 'profile' | 'execution' | 'models' | 'notifications' | 'limits' | 'network' | 'remote' | 'updates' | 'actions' | 'quality' | 'keys' | 'engagement' | 'proof' | 'toolbox' | 'appearance';

const TABS: { id: SettingsTab; label: string; icon: typeof UserIcon }[] = [
  { id: 'profile', label: 'Profile & Password', icon: UserIcon },
  { id: 'appearance', label: 'Appearance', icon: Palette },
  { id: 'models', label: 'Models', icon: Bot },
  { id: 'execution', label: 'Code Execution', icon: Cpu },
  { id: 'engagement', label: 'Engagements', icon: ScrollText },
  { id: 'proof', label: 'Proof', icon: Microscope },
  { id: 'toolbox', label: 'Local Toolbox', icon: TerminalSquare },
  { id: 'notifications', label: 'Notifications', icon: Bell },
  { id: 'quality', label: 'Run Quality', icon: ListChecks },
  { id: 'actions', label: 'Actions', icon: Hand },
  { id: 'limits', label: 'Run Limits', icon: Gauge },
  { id: 'network', label: 'Network Access', icon: Shield },
  { id: 'remote', label: 'Remote Access', icon: Radio },
  { id: 'keys', label: 'API Keys', icon: KeyRound },
  { id: 'updates', label: 'Updates', icon: Download },
];

export function SettingsPage({ initialTab }: { initialTab?: SettingsTab } = {}) {
  // The tab list maps over `t`, so the translator is `tr` here.
  const tr = useT();
  const { user, setUser } = useApp();
  const admin = useCan('admin');
  // In an organization: its settings are for admins, and what belongs to this machine or to one person's browser is not there.
  const tabs = TABS.filter((t) => t.id === 'profile' || (admin && !(user?.org && ['remote', 'updates'].includes(t.id))));
  const [tab, setTab] = useState<SettingsTab>(initialTab || 'profile');
  const [name, setName] = useState(user?.name || '');
  const save = async (body: any, msg: string) => {
    try {
      setUser(await api.patch<User>('/me', body));
      toast(msg, 'ok');
      return true;
    } catch (e: any) {
      toast(e.message, 'error');
      return false;
    }
  };
  const s = user?.settings || {};
  const [sandbox, setSandbox] = useState<{ ok: boolean; detail: string } | null>(null);
  useEffect(() => {
    api.get<{ ok: boolean; detail: string }>('/sandbox/status').then(setSandbox).catch(() => {});
  }, []);

  return (
    <div className="h-full flex">
      {/* tab sidebar */}
      <div className="w-[220px] shrink-0 border-e border-edge/[0.05] bg-ink-900/50 py-6 px-3 space-y-0.5 overflow-y-auto">
        <div className="text-[11px] uppercase tracking-[0.12em] text-ink-500 px-2.5 mb-3 font-medium">Settings</div>
        {tabs.map((t) => (
          <button
            key={t.id}
            onClick={() => setTab(t.id)}
            className={clsx(
              'w-full flex items-center gap-2.5 h-9 px-2.5 rounded-lg text-[13px] font-medium transition text-left',
              tab === t.id ? 'bg-edge/[0.07] text-ink-50' : 'text-ink-300 hover:text-ink-100 hover:bg-edge/[0.03]',
            )}
          >
            <t.icon className="size-4 shrink-0" />
            {tr(t.label)}
          </button>
        ))}
      </div>

      {/* tab content */}
      <div className="flex-1 min-w-0 overflow-y-auto">
        <div className="max-w-[640px] mx-auto px-8 py-8">
          {tab === 'profile' && (
            <div className="space-y-8">
              <Section title="Profile">
                <div className="flex items-center gap-4 mb-2">
                  <div className="size-14 rounded-full bg-gradient-to-br from-acc-300 to-acc-600 grid place-items-center text-[18px] font-semibold text-ink-950">
                    {user?.name?.[0]?.toUpperCase()}
                  </div>
                  <div>
                    <div className="text-[14px] font-medium text-ink-50">{user?.name}</div>
                    <div className="text-[12px] text-ink-400">{user?.email}</div>
                  </div>
                </div>
                <div>
                  <label className="label">Name</label>
                  <input className="field mt-1.5" value={name} onChange={(e) => setName(e.target.value)} />
                </div>
                <div>
                  <label className="label">Email</label>
                  <input className="field mt-1.5 opacity-60" value={user?.email} disabled />
                </div>
                <Button variant="primary" onClick={() => save({ name }, 'Profile saved')}>
                  Save
                </Button>
              </Section>
              <div className="border-t border-edge/[0.06]" />
              <Section title="Change Password">
                <ChangePassword />
              </Section>
              <SignIns />
            </div>
          )}

          {tab === 'execution' && (
            <div className="space-y-8">
              <Section title="Code Execution" sub="In project chats, agents can install dependencies and run tests or builds in a throwaway Docker container (2 CPUs, 2 GB, time-limited) that only sees a copy of the project.">
                <div className="flex items-center gap-2 text-[13px]">
                  <span className={`size-2 rounded-full ${sandbox?.ok ? 'bg-ok' : 'bg-warn'}`} />
                  {sandbox === null ? 'Checking…' : sandbox.ok ? `Available · ${sandbox.detail}` : 'Not available — start Docker (Docker Desktop on macOS) to let agents run code.'}
                </div>
                {sandbox && !sandbox.ok && <div className="text-[11.5px] text-ink-500 font-mono">{sandbox.detail}</div>}
              </Section>
              <Section title="Scripts" sub="An agent can write one small program that makes many tool calls (loops, filters, parallel work) instead of asking for them one at a time. It is faster and uses fewer tokens on long tool work.">
                <label className="flex items-start justify-between gap-4 cursor-pointer">
                  <span>
                    <span className="block text-[13px] text-ink-100">Let agents run scripts</span>
                    <span className="block text-[11.5px] text-ink-400 mt-0.5">Scripts run in an isolated engine with no files, network or processes. They can only use the tools the step already has, and every call shows in the step's details.</span>
                  </span>
                  <Toggle checked={(s as any).scriptMode !== false} onChange={(v) => save({ settings: { scriptMode: v } }, v ? 'Agents can run scripts' : 'Scripts are off')} />
                </label>
              </Section>
              <HostAccess />
            </div>
          )}

          {tab === 'models' && (
            <div className="space-y-8">
              <Section title="Models" sub="Agents without an explicit model use the default. The planner designs workflows from chat.">
                <div>
                  <label className="label">Default agent model</label>
                  <div className="mt-1.5">
                    <ModelPicker allowDefault={false} providerId={s.defaultModel?.providerId} model={s.defaultModel?.model} onChange={(providerId, model) => save({ settings: { defaultModel: { providerId, model } } }, 'Default model saved')} />
                  </div>
                </div>
                <div>
                  <label className="label">Chat planner model</label>
                  <div className="mt-1.5">
                    <ModelPicker providerId={s.plannerModel?.providerId} model={s.plannerModel?.model} onChange={(providerId, model) => save({ settings: { plannerModel: providerId ? { providerId, model } : null } }, 'Planner model saved')} />
                  </div>
                </div>
                <div>
                  <label className="label">Default effort</label>
                  <div className="mt-1.5 flex items-center gap-3">
                    <Segmented
                      value={((s as any).defaultEffort || 'medium') as 'low' | 'medium' | 'high'}
                      onChange={(v) => save({ settings: { defaultEffort: v } }, `Default effort: ${v}`)}
                      options={[{ value: 'low', label: 'Low' }, { value: 'medium', label: 'Medium' }, { value: 'high', label: 'High' }]}
                    />
                  </div>
                  <div className="text-[11.5px] text-ink-500 mt-1.5">How hard models think. The planner sets an effort on each step (low for simple ones, high for the hard ones); steps without one use this. Sent to Claude Code (--effort), Codex (reasoning effort) and API models that support it; others ignore it.</div>
                </div>
              </Section>
              <div className="border-t border-edge/[0.06]" />
              <Section title="Fallback Models" sub="When a model runs out — plan usage limit, quota, credits, rate limit — the step switches to the first model here on another provider and carries on from where it was. Your default model is the last resort.">
                <TeamPicker value={((s as any).fallbackModels || []) as { providerId: string; model: string }[]} onChange={(v) => save({ settings: { fallbackModels: v } }, v.length ? `Fallback order: ${v.map((x) => x.model).join(' → ')}` : 'No fallback models')} />
                <div className="text-[11.5px] text-ink-500">Order matters: the first one that isn't on the exhausted provider is used.</div>
              </Section>
            </div>
          )}

          {tab === 'appearance' && <Appearance />}
          {(tab === 'engagement' || tab === 'proof' || tab === 'toolbox') && <OffensiveRules only={tab} />}

          {tab === 'notifications' && (
            <>
            <Notifications appUrl={(s as any).appUrl} onAppUrl={(v) => save({ settings: { appUrl: v } }, 'Link address saved')} />
            <RemoteApprovals on={(s as any).remoteApprovals === true} appUrl={(s as any).appUrl} onChange={(v) => save({ settings: { remoteApprovals: v } }, v ? 'Approval requests go to your channels' : 'Remote approvals off')} />
            </>
          )}

          {tab === 'quality' && (
            <div className="space-y-8">
              <Section title="Delivery Check" sub="Workflows carry a list of what they must deliver. At the end of a run, an independent check looks at the real files, sources and numbers.">
                <label className="flex items-start justify-between gap-4 cursor-pointer">
                  <span>
                    <span className="block text-[13px] text-ink-100">Check deliverables at the end of each run</span>
                    <span className="block text-[11.5px] text-ink-400 mt-0.5">If something is missing, its step gets another try; if it still is, the run is not marked as completed. Small requests have no list and are not checked. The check uses your default model.</span>
                  </span>
                  <Toggle checked={(s as any).verifyDeliverables !== false} onChange={(v) => save({ settings: { verifyDeliverables: v } }, v ? 'Deliverables are checked' : 'Deliverables are not checked')} />
                </label>
                <label className="mt-4 flex items-start justify-between gap-4 cursor-pointer">
                  <span>
                    <span className="block text-[13px] text-ink-100">Write tests before the code</span>
                    <span className="block text-[11.5px] text-ink-400 mt-0.5">New workflows that deliver software get a first step that writes the acceptance tests. The other steps cannot change them, and the result only counts as delivered if they pass. Running them needs Docker, or full access in the chat.</span>
                  </span>
                  <Toggle checked={(s as any).testsFirst !== false} onChange={(v) => save({ settings: { testsFirst: v } }, v ? 'Tests are written before the code' : 'Tests are not written before the code')} />
                </label>
                <label className="mt-4 flex items-start justify-between gap-4 cursor-pointer">
                  <span>
                    <span className="block text-[13px] text-ink-100">Try apps in a real browser</span>
                    <span className="block text-[11.5px] text-ink-400 mt-0.5">When a run builds a site or an app, the check opens it at desktop and phone size, uses it, and keeps screenshots as evidence. It uses a separate, empty browser, never yours. Apps with a server need Docker, or full access in the chat.</span>
                  </span>
                  <Toggle checked={(s as any).verifyInBrowser !== false} onChange={(v) => save({ settings: { verifyInBrowser: v } }, v ? 'Apps are tried in a browser' : 'Apps are not opened in a browser')} />
                </label>
              </Section>
              <Section title="Learned Rules" sub="Your corrections and preferences, followed by the planner and every agent. Rules a run suggests do nothing until you keep them.">
                <label className="flex items-start justify-between gap-4 cursor-pointer">
                  <span className="text-[13px] text-ink-100">Learn from corrections and from runs that needed fixing</span>
                  <Toggle checked={(s as any).learn !== false} onChange={(v) => save({ settings: { learn: v } }, v ? 'Learning is on' : 'Learning is off: rules are kept but not used')} />
                </label>
                {(s as any).learn !== false && <LessonManager />}
              </Section>
              <Section title="Automatic Model Choice" sub="For each step, use the cheapest model that has proved itself at that kind of work in your own runs. A step whose result fails the check goes back to the planned model. Models you pick by hand are never changed.">
                <label className="flex items-start justify-between gap-4 cursor-pointer">
                  <span>
                    <span className="block text-[13px] text-ink-100">Choose models automatically</span>
                    <span className="block text-[11.5px] text-ink-400 mt-0.5">Needs at least 3 results of a model at a kind of work. Now and then it tries a cheaper model that has no record yet.</span>
                  </span>
                  <Toggle checked={(s as any).autoRoute === true} onChange={(v) => save({ settings: { autoRoute: v } }, v ? 'Models are chosen automatically' : 'Runs use the planned models')} />
                </label>
                {(s as any).autoRoute === true && (
                  <div>
                    <label className="label">Models to choose from</label>
                    <div className="mt-1.5"><TeamPicker value={((s as any).autoModels || []) as { providerId: string; model: string }[]} onChange={(v) => save({ settings: { autoModels: v } }, v.length ? `${v.length} model(s) to choose from` : 'Uses your default and fallback models')} /></div>
                    <div className="text-[11.5px] text-ink-500 mt-1">Empty: your default and fallback models.</div>
                  </div>
                )}
                <div>
                  <div className="label mb-1">Track record</div>
                  <TrackRecord />
                </div>
              </Section>
            </div>
          )}

          {tab === 'actions' && (
            <Section title="Actions" sub="What agents may do outside NeuroSploit by themselves, through MCP servers, web requests and commands. Approval steps you put in a workflow are separate.">
              <div className="divide-y divide-edge/[0.06] border-y border-edge/[0.06]">
                {(
                  [
                    ['intrusive', 'Reach a target', 'Requests, scans and exploit attempts against a target of an engagement. Never a way past the scope: what is out of scope is refused before this rule is read'],
                    ['send', 'Send and publish', 'Messages, emails, comments, posts, merges, data sent to other sites'],
                    ['pay', 'Spend and move money', 'Payments, purchases, refunds, transfers'],
                    ['delete', 'Delete', 'Removing records, files or access in other systems; destructive commands with full machine access'],
                    ['change', 'Create and update', 'New records and edits that can usually be changed back'],
                  ] as const
                ).map(([k, label, hint]) => (
                  <div key={k} className="py-3 flex items-center gap-4">
                    <div className="min-w-0 flex-1">
                      <div className="text-[13px] text-ink-100">{label}</div>
                      <div className="text-[11.5px] text-ink-400">{hint}</div>
                    </div>
                    <Segmented
                      value={((s as any).actionPolicy?.[k] || (k === 'change' ? 'allow' : 'ask')) as 'allow' | 'ask' | 'block'}
                      onChange={(v) => save({ settings: { actionPolicy: { ...((s as any).actionPolicy || {}), [k]: v } } }, `${label}: ${v === 'ask' ? 'ask first' : v}`)}
                      options={[{ value: 'allow', label: 'Allow' }, { value: 'ask', label: 'Ask first' }, { value: 'block', label: 'Block' }]}
                    />
                  </div>
                ))}
              </div>
              <div className="text-[11.5px] text-ink-500">"Ask first" pauses the step and shows exactly what will be done. Auto mode (<span className="font-mono">/mode auto</span>) answers only for "Create and update"; the others always wait for you unless set to "Allow" here or always allowed in the workflow. "Block" always holds. Raising a VPN tunnel asks every time whatever is set here. Everything is listed in <a href="/activity" className="text-acc-300 hover:underline">Activity</a>.</div>
            </Section>
          )}

          {tab === 'limits' && (
            <Section title="Run Limits" sub="Guard rails for every run, including scheduled ones. A run that goes over is stopped and marked failed, keeping what it finished.">
              <div className="grid grid-cols-3 gap-3">
                {(
                  [
                    ['maxTokensPerRun', 'Tokens per run', 2000000, 10000],
                    ['maxMinutesPerRun', 'Minutes per run', 45, 1],
                    ['maxConcurrentRuns', 'Runs at once', 3, 1],
                    ['contextTokens', 'Context per agent (tokens)', 120000, 20000],
                  ] as const
                ).map(([key, label, def, min]) => (
                  <div key={key}>
                    <label className="label">{label}</label>
                    <input
                      className="field mt-1.5"
                      type="number"
                      min={min}
                      defaultValue={(s as any).limits?.[key] ?? ''}
                      placeholder={def.toLocaleString('en')}
                      onBlur={(e) => {
                        const v = e.target.value === '' ? undefined : Math.max(min, Number(e.target.value));
                        if (v === ((s as any).limits?.[key] ?? undefined)) return;
                        save({ settings: { limits: { ...((s as any).limits || {}), [key]: v } } }, `${label}: ${v ?? `default (${def.toLocaleString('en')})`}`);
                      }}
                    />
                  </div>
                ))}
              </div>
              <div className="text-[11.5px] text-ink-500">Leave a field empty for the default. Extra runs wait for a free slot instead of failing. Past the context budget, old tool results are shortened in what the agent sends to the model; it can read them again in full.</div>
              <div className="grid grid-cols-3 gap-3">
                <div>
                  <label className="label">Dollars per run</label>
                  <input
                    className="field mt-1.5"
                    type="number"
                    min={0}
                    step={0.5}
                    defaultValue={(s as any).limits?.maxUsdPerRun ?? ''}
                    placeholder="No limit"
                    onBlur={(e) => {
                      const v = e.target.value === '' || Number(e.target.value) <= 0 ? undefined : Math.round(Number(e.target.value) * 100) / 100;
                      if (v === ((s as any).limits?.maxUsdPerRun ?? undefined)) return;
                      save({ settings: { limits: { ...((s as any).limits || {}), maxUsdPerRun: v } } }, v ? `Runs stop at an estimated $${v.toFixed(2)}` : 'No dollar limit');
                    }}
                  />
                </div>
                <div className="col-span-2 text-[11.5px] text-ink-500 self-end pb-1">
                  Estimated from tokens at API list prices, for every model with a price (below). Runs through Claude Code or Codex subscriptions are estimated the same way: it is what the work would cost through the API, not your plan's bill.
                </div>
              </div>
              <PriceList value={((s as any).limits?.prices || []) as PriceRow[]} onSave={(prices, msg) => save({ settings: { limits: { ...((s as any).limits || {}), prices } } }, msg)} />
              <DeepDepthFields value={(s as any).deep} onSave={(deep, msg) => save({ settings: { deep } }, msg)} />
            </Section>
          )}

          {tab === 'network' && (
            <Section title="Agent Network Access" sub="Web pages and files can carry instructions aimed at agents. By default, tools only reach public internet addresses.">
              <label className="flex items-start justify-between gap-4 cursor-pointer">
                <span>
                  <span className="block text-[13px] text-ink-100">Allow private networks</span>
                  <span className="block text-[11.5px] text-ink-400 mt-0.5">Let tools reach localhost, 10.x / 172.16.x / 192.168.x and link-local addresses — for scanning your own internal systems.</span>
                </span>
                <Toggle checked={s.allowPrivateNetwork === true} onChange={(v) => save({ settings: { allowPrivateNetwork: v } }, v ? 'Agents can now reach private networks' : 'Private networks blocked')} />
              </label>
            </Section>
          )}

          {tab === 'remote' && <RemoteAccess />}

          {tab === 'keys' && <ApiKeys />}


          {tab === 'updates' && (
            <Section title="Updates" sub="NeuroSploit checks GitHub for new releases every 6 hours, including a release re-published on a newer commit. Later hides the notice for 3 days; Skip hides that release.">
              <UpdateCheckButton />
            </Section>
          )}
        </div>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------- notifications

interface ChannelOut {
  id: string;
  kind: 'slack' | 'discord' | 'telegram' | 'ntfy' | 'webhook';
  label: string;
  enabled: boolean;
  hint: string;
}
const KINDS = [
  { value: 'slack', label: 'Slack (incoming webhook)' },
  { value: 'discord', label: 'Discord (webhook)' },
  { value: 'telegram', label: 'Telegram (bot)' },
  { value: 'ntfy', label: 'ntfy (topic URL)' },
  { value: 'webhook', label: 'Webhook (JSON POST)' },
];

/** Approve from your phone: Telegram buttons, or links in the other channels. */
function RemoteApprovals({ on, appUrl, onChange }: { on: boolean; appUrl?: string; onChange: (v: boolean) => void }) {
  return (
    <Section title="Remote approvals" sub="When a run stops at an approval step, ask on your notification channels so you can decide away from the screen.">
      <label className="flex items-center gap-3 rounded-lg border border-edge/[0.06] bg-ink-800/50 px-3 py-2.5 cursor-pointer">
        <div className="min-w-0 flex-1">
          <div className="text-[13px] text-ink-100">Send approval requests to my channels</div>
          <div className="text-[11px] text-ink-400">
            Telegram gets Approve / Reject buttons that work from anywhere, no tunnel needed. Slack, Discord, ntfy and webhooks get a link to a confirmation page
            {appUrl && !/127\.0\.0\.1|localhost/.test(appUrl) ? <> on <span className="font-mono">{appUrl}</span>.</> : <> — set a link address reachable from outside (Remote access) for it to open away from this machine.</>}
          </div>
        </div>
        <Toggle checked={on} onChange={onChange} />
      </label>
    </Section>
  );
}

/** Sound + desktop notification in this browser when a run asks for approval or ends. */
function BrowserAlerts() {
  const [on, setOn] = useState(alertsOn());
  return (
    <label className="flex items-center gap-3 rounded-lg border border-edge/[0.06] bg-ink-800/50 px-3 py-2.5 cursor-pointer">
      <div className="min-w-0 flex-1">
        <div className="text-[13px] text-ink-100">Sound and desktop alerts in this browser</div>
        <div className="text-[11px] text-ink-400">A chime when the run you're viewing asks for approval or finishes; a desktop notification too when the tab is in the background.</div>
      </div>
      <Button size="sm" variant="ghost" onClick={(e) => { e.preventDefault(); chime('done'); }}>Test</Button>
      <Toggle checked={on} onChange={async (v) => { await setAlerts(v); setOn(v); }} />
    </label>
  );
}

function Notifications({ appUrl, onAppUrl }: { appUrl?: string; onAppUrl: (v: string) => void }) {
  const [list, setList] = useState<ChannelOut[]>([]);
  const [form, setForm] = useState({ kind: 'slack', label: '', url: '', botToken: '', chatId: '' });
  const [busy, setBusy] = useState<string | null>(null);
  const [adding, setAdding] = useState(false);
  useEffect(() => {
    api.get<ChannelOut[]>('/notifications/channels').then(setList).catch(() => {});
  }, []);
  const add = async () => {
    try {
      setList(await api.post<ChannelOut[]>('/notifications/channels', form));
      setForm({ kind: form.kind, label: '', url: '', botToken: '', chatId: '' });
      setAdding(false);
      toast('Channel added — send a test to check it', 'ok');
    } catch (e: any) {
      toast(e.message, 'error');
    }
  };
  const test = async (c: ChannelOut) => {
    setBusy(c.id);
    try {
      await api.post(`/notifications/channels/${c.id}/test`);
      toast(`Test sent to ${c.label}`, 'ok');
    } catch (e: any) {
      toast(e.message, 'error');
    } finally {
      setBusy(null);
    }
  };
  return (
    <Section title="Notifications" sub="Where scheduled runs report. Each schedule chooses when: always, failures only, or when the result changes (default). URLs and tokens are stored encrypted.">
      <BrowserAlerts />
      {list.map((c) => (
        <div key={c.id} className="flex items-center gap-3 rounded-lg border border-edge/[0.06] bg-ink-800/50 px-3 py-2">
          <div className="min-w-0 flex-1">
            <div className="text-[13px] text-ink-100">{c.label}</div>
            <div className="text-[11px] text-ink-400">{KINDS.find((k) => k.value === c.kind)?.label} · {c.hint}</div>
          </div>
          <Button size="sm" variant="ghost" loading={busy === c.id} onClick={() => test(c)}>
            Send test
          </Button>
          <Toggle checked={c.enabled} onChange={async (v) => setList(await api.patch<ChannelOut[]>(`/notifications/channels/${c.id}`, { enabled: v }))} />
          <button onClick={async () => setList(await api.del<ChannelOut[]>(`/notifications/channels/${c.id}`))} className="text-[11.5px] text-ink-400 hover:text-bad">
            Remove
          </button>
        </div>
      ))}
      {!list.length && <div className="text-[12px] text-ink-400">No channels yet.</div>}
      <div>
        <Button icon={<Plus className="size-3.5" />} onClick={() => setAdding(true)}>Add channel</Button>
      </div>
      <Modal
        open={adding}
        onClose={() => setAdding(false)}
        title="Add a notification channel"
        width={520}
        footer={<div className="flex justify-end gap-2"><Button variant="ghost" onClick={() => setAdding(false)}>Cancel</Button><Button variant="primary" onClick={add}>Add channel</Button></div>}
      >
        <div className="space-y-3">
          <div>
            <label className="label">Where</label>
            <div className="mt-1.5"><Select value={form.kind} onChange={(v) => setForm({ ...form, kind: v })} options={KINDS} /></div>
          </div>
          <div>
            <label className="label">Name (optional)</label>
            <input className="field mt-1.5" placeholder="e.g. My phone" value={form.label} onChange={(e) => setForm({ ...form, label: e.target.value })} />
          </div>
          {form.kind === 'telegram' ? (
            <>
              <div>
                <label className="label">Bot token</label>
                <input className="field mt-1.5" type="password" autoComplete="off" placeholder="from @BotFather" value={form.botToken} onChange={(e) => setForm({ ...form, botToken: e.target.value })} />
              </div>
              <div>
                <label className="label">Chat id</label>
                <input className="field mt-1.5" placeholder="your chat with the bot (send it a message, then ask @userinfobot)" value={form.chatId} onChange={(e) => setForm({ ...form, chatId: e.target.value })} />
              </div>
              <div className="text-[11.5px] text-ink-400">With Remote approvals on, approval requests arrive here with Approve / Reject buttons.</div>
            </>
          ) : (
            <div>
              <label className="label">{form.kind === 'ntfy' ? 'Topic URL' : 'Webhook URL'}</label>
              <input className="field mt-1.5" type="password" autoComplete="off" placeholder={form.kind === 'ntfy' ? 'https://ntfy.sh/your-private-topic' : 'https://… webhook URL'} value={form.url} onChange={(e) => setForm({ ...form, url: e.target.value })} />
            </div>
          )}
        </div>
      </Modal>
      <div>
        <label className="label">Link address in notifications</label>
        <input className="field mt-1.5" defaultValue={appUrl || ''} placeholder={location.origin} onBlur={(e) => e.target.value !== (appUrl || '') && onAppUrl(e.target.value.trim())} />
      </div>
    </Section>
  );
}

// ---------------------------------------------------------------- sign-ins and sign-ups

function SignIns() {
  const [st, setSt] = useState<{ owner: boolean; allowed: boolean; env: string | null } | null>(null);
  const load = () => api.get<typeof st>('/signup').then(setSt).catch(() => {});
  useEffect(() => {
    load();
  }, []);
  return (
    <>
      <div className="border-t border-edge/[0.06]" />
      <Section title="Sign-ins" sub="Signs you out of every other browser and closes open terminals. Changing your password does the same. API keys keep working.">
        <Button
          onClick={async () => {
            try {
              auth.set((await api.post<{ token: string }>('/me/sign-out-everywhere')).token);
              toast('Every other browser was signed out', 'ok');
            } catch (e: any) {
              toast(e.message, 'error');
            }
          }}
        >
          Sign out everywhere else
        </Button>
      </Section>
      {st?.owner && (
        <Section title="New accounts" sub="Whether anyone who can open the sign-in page may create an account. Turn it on while people join, then off.">
          {st.env && <div className="text-[11.5px] text-warn">{st.env}=1 is set on the server, which overrides this switch.</div>}
          <label className="flex items-center justify-between gap-4 cursor-pointer">
            <span className="text-[13px] text-ink-100">Allow sign-ups</span>
            <Toggle
              checked={st.allowed}
              onChange={async (v) => {
                try {
                  useApp.getState().setUser(await api.patch<User>('/me', { settings: { allowSignup: v } }));
                  await load();
                } catch (e: any) {
                  toast(e.message, 'error');
                }
              }}
            />
          </label>
        </Section>
      )}
    </>
  );
}

// ---------------------------------------------------------------- host access (owner only)

function HostAccess() {
  const [st, setSt] = useState<{ owner: boolean; mode: string; accounts: { id: string; email: string; name: string; allowed: boolean }[] } | null>(null);
  const load = () => api.get<typeof st>('/host/accounts').then(setSt).catch(() => {});
  useEffect(() => {
    load();
  }, []);
  if (!st?.owner || !st.accounts.length) return null;
  return (
    <Section title="Host access" sub="Which of the other accounts may run programs on this machine: local (stdio) MCP servers and the media pipeline. You, the owner, always can.">
      {st.mode !== 'owner' && <div className="text-[11.5px] text-warn">NEUROSPLOIT_HOST_EXEC={st.mode} is set on the server, which overrides this list.</div>}
      {st.accounts.map((a) => (
        <label key={a.id} className="flex items-center justify-between gap-4 cursor-pointer">
          <span>
            <span className="block text-[13px] text-ink-100">{a.name}</span>
            <span className="block text-[11.5px] text-ink-400">{a.email}</span>
          </span>
          <Toggle
            checked={a.allowed}
            onChange={async (v) => {
              try {
                await api.put(`/host/accounts/${a.id}`, { allowed: v });
                await load();
                toast(v ? `${a.name} can now run programs on this machine` : `${a.name} can no longer run programs here`, 'ok');
              } catch (e: any) {
                toast(e.message, 'error');
              }
            }}
          />
        </label>
      ))}
    </Section>
  );
}

type PriceRow = { match: string; input: number; output: number; cached?: number };

/** Model prices in USD per million tokens: the built-in ones, plus the person's own rules (checked first). */
function PriceList({ value, onSave }: { value: PriceRow[]; onSave: (v: PriceRow[], msg: string) => void }) {
  const [rows, setRows] = useState<PriceRow[]>(value);
  const [builtin, setBuiltin] = useState<{ models: string; input: number; output: number; cached?: number }[]>([]);
  useEffect(() => setRows(value), [value]);
  useEffect(() => {
    api.get<typeof builtin>('/pricing').then(setBuiltin).catch(() => {});
  }, []);
  const commit = (next: PriceRow[]) => {
    const clean = next.filter((r) => r.match.trim() && r.input >= 0 && r.output >= 0);
    onSave(clean, `Prices saved (${clean.length} of your own)`);
  };
  const set = (i: number, k: keyof PriceRow, v: string) => setRows((r) => r.map((x, j) => (j === i ? { ...x, [k]: k === 'match' ? v : v === '' ? undefined : Number(v) } : x)) as PriceRow[]);
  const cell = 'field !h-7 !text-[12px]';
  return (
    <div className="mt-2">
      <div className="label">Prices <span className="normal-case tracking-normal text-ink-400">(USD per million tokens)</span></div>
      <div className="mt-1.5 grid grid-cols-[1fr_90px_90px_90px_28px] gap-1.5 items-center text-[11px] text-ink-400">
        <span>Model (id, * allowed)</span>
        <span>Input</span>
        <span>Output</span>
        <span>Cached input</span>
        <span />
        {rows.map((r, i) => (
          <Fragment key={i}>
            <input className={cell + ' font-mono'} value={r.match} placeholder="gemini-3*" onChange={(e) => set(i, 'match', e.target.value)} onBlur={() => commit(rows)} />
            <input className={cell} type="number" min={0} step={0.01} value={r.input ?? ''} onChange={(e) => set(i, 'input', e.target.value)} onBlur={() => commit(rows)} />
            <input className={cell} type="number" min={0} step={0.01} value={r.output ?? ''} onChange={(e) => set(i, 'output', e.target.value)} onBlur={() => commit(rows)} />
            <input className={cell} type="number" min={0} step={0.01} value={r.cached ?? ''} placeholder="= input" onChange={(e) => set(i, 'cached', e.target.value)} onBlur={() => commit(rows)} />
            <button
              title="Remove"
              onClick={() => {
                const next = rows.filter((_, j) => j !== i);
                setRows(next);
                commit(next);
              }}
              className="size-7 grid place-items-center rounded text-ink-400 hover:text-bad hover:bg-edge/[0.06]"
            >
              ×
            </button>
          </Fragment>
        ))}
      </div>
      <button onClick={() => setRows((r) => [...r, { match: '', input: 0, output: 0 }])} className="mt-2 text-[12px] text-acc-300 hover:underline">
        + Add a price
      </button>
      {builtin.length > 0 && (
        <details className="mt-3 text-[11.5px] text-ink-400">
          <summary className="cursor-pointer">Built-in prices (Anthropic and OpenAI API list prices)</summary>
          <div className="mt-1.5 grid grid-cols-[1fr_90px_90px_90px] gap-x-1.5 gap-y-0.5 font-mono">
            {builtin.map((b) => (
              <Fragment key={b.models}>
                <span className="font-sans">{b.models}</span>
                <span>{b.input}</span>
                <span>{b.output}</span>
                <span>{b.cached ?? b.input}</span>
              </Fragment>
            ))}
          </div>
          <div className="mt-1.5">Models with no price (yours or built-in) are not counted, and the run log says so.</div>
        </details>
      )}
    </div>
  );
}
