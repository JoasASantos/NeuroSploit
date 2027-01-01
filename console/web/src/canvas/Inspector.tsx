import { EventEditor } from '@/components/EventEditor';
import { ContractEditor } from '@/components/Contract';
import clsx from 'clsx';
import { Copy, Plus, Trash2, Users, X, Sparkles } from 'lucide-react';
import type { ReactNode } from 'react';
import { useApp } from '@/lib/store';
import type { Graph, GraphNode } from '@/lib/types';
import { IconButton, ModelPicker, Segmented, Select, Toggle, toast } from '@/components/ui';
import { NODE_META, TOOL_ICONS, newWorker } from './meta';
import { ScheduleEditor } from '@/components/ScheduleEditor';
import { ToolPicker } from '@/components/ToolPicker';
import { DEEP_CAPS, deepDepth } from '@shared/deep.ts';

function Field({ label, hint, children }: { label: string; hint?: ReactNode; children: ReactNode }) {
  return (
    <div className="space-y-1.5">
      <div className="flex items-center justify-between">
        <label className="label">{label}</label>
        {hint && <span className="text-[10.5px] text-ink-400">{hint}</span>}
      </div>
      {children}
    </div>
  );
}

export function Inspector({
  node,
  workflowId,
  webhookToken,
  graph,
  onChange,
  onDelete,
  onDuplicate,
  onClose,
}: {
  node: GraphNode;
  workflowId: string;
  webhookToken?: string;
  graph?: Graph;
  onChange: (patch: Record<string, any>) => void;
  onDelete: () => void;
  onDuplicate: () => void;
  onClose: () => void;
}) {
  const d = node.data;
  const meta = NODE_META[node.type];
  const tools = useApp((s) => s.tools);
  // What the person set in Settings → Run limits → Deep work: the placeholders a step inherits.
  const depth = deepDepth((useApp((s) => s.user?.settings) as any)?.deep);
  const skills = useApp((s) => s.skills);
  const set = (k: string) => (e: { target: { value: string } }) => onChange({ [k]: e.target.value });

  return (
    <div className="h-full flex flex-col">
      <div className="h-12 shrink-0 flex items-center gap-2 px-4 border-b border-edge/[0.06]">
        <span className="size-6 rounded-md grid place-items-center" style={{ background: meta.color + '22' }}>
          <meta.icon className="size-3.5" style={{ color: meta.color }} />
        </span>
        <span className="text-[13px] font-medium text-ink-50">{meta.label}</span>
        <div className="ms-auto flex">
          <IconButton title="Duplicate" onClick={onDuplicate}>
            <Copy className="size-3.5" />
          </IconButton>
          <IconButton title="Delete" onClick={onDelete} className="hover:!text-bad">
            <Trash2 className="size-3.5" />
          </IconButton>
          <IconButton onClick={onClose}>
            <X className="size-4" />
          </IconButton>
        </div>
      </div>
      <div className="flex-1 overflow-auto p-4 space-y-5">
        <Field label="Step label">
          <input className="field" value={d.label || ''} onChange={set('label')} />
        </Field>

        {node.type === 'trigger' && (
          <>
            <Field label="Mode">
              <Segmented
                value={d.mode || 'manual'}
                onChange={(v) => onChange({ mode: v })}
                options={[
                  { value: 'manual', label: 'Manual' },
                  { value: 'schedule', label: 'Schedule' },
                  { value: 'event', label: 'Event' },
                  { value: 'webhook', label: 'Webhook' },
                ]}
              />
            </Field>
            {d.mode === 'schedule' && (
              <div className="space-y-3 rounded-xl border border-edge/[0.06] p-3">
                <div className="flex items-center justify-between">
                  <span className="text-[12.5px] text-ink-200">Enabled</span>
                  <Toggle checked={d.enabled !== false} onChange={(v) => onChange({ enabled: v })} />
                </div>
                <ScheduleEditor value={d.schedule} onChange={(schedule) => onChange({ schedule })} />
                <div className="text-[11px] text-ink-500">Local time on the NeuroSploit server. All scheduled tasks are listed under Schedules.</div>
              </div>
            )}
            {d.mode === 'event' && (
              <div className="space-y-3 rounded-xl border border-edge/[0.06] p-3">
                <div className="flex items-center justify-between">
                  <span className="text-[12.5px] text-ink-200">Watching</span>
                  <Toggle checked={d.enabled !== false} onChange={(v) => onChange({ enabled: v })} />
                </div>
                <EventEditor value={d.event} onChange={(event) => onChange({ event })} />
              </div>
            )}
            {d.mode === 'webhook' && (
              <Field label="Webhook URL">
                <div className="flex gap-1.5">
                  <input readOnly className="field font-mono !text-[11px]" value={`${location.origin}/api/hooks/${workflowId}/${webhookToken}`} />
                  <IconButton
                    onClick={() => {
                      navigator.clipboard.writeText(`curl -X POST ${location.origin}/api/hooks/${workflowId}/${webhookToken} -H 'content-type: application/json' -d '{"input":"hello"}'`);
                      toast('curl command copied', 'ok');
                    }}
                  >
                    <Copy className="size-3.5" />
                  </IconButton>
                </div>
              </Field>
            )}
            <Field label="Default input" hint="available as {{input}}">
              <textarea className="field" rows={4} value={d.input || ''} onChange={set('input')} placeholder="e.g. a domain, a topic, a product brief…" />
            </Field>
            <RunLimits value={d.limits} onChange={(limits) => onChange({ limits })} />
            {graph && (
              <Field label="Delivery contract" hint="checked at the end of each run">
                <ContractEditor items={Array.isArray(d.contract) ? d.contract : []} onChange={(contract) => onChange({ contract: contract.length ? contract : undefined })} graph={graph} />
              </Field>
            )}
            {Array.isArray(d.allowActions) && d.allowActions.length > 0 && (
              <Field label="Always allowed actions" hint="these run without asking">
                <div className="flex flex-wrap gap-1.5">
                  {d.allowActions.map((a: string) => (
                    <button key={a} title="Ask again for this action" onClick={() => onChange({ allowActions: d.allowActions.filter((x: string) => x !== a) })} className="inline-flex items-center gap-1 rounded-md border border-edge/[0.08] px-2 py-1 text-[11px] font-mono text-ink-200 hover:text-bad">
                      {a} <X className="size-3" />
                    </button>
                  ))}
                </div>
              </Field>
            )}
          </>
        )}

        {node.type === 'agent' && (
          <>
            <div className="grid grid-cols-2 gap-2">
              <Field label="Agent name">
                <input className="field" value={d.agentName || ''} onChange={set('agentName')} />
              </Field>
              <Field label="Model">
                <ModelPicker providerId={d.providerId} model={d.model} onChange={(providerId, model) => onChange({ providerId, model, modelLocked: model ? true : undefined })} />
              </Field>
            </div>
            <Field label="Instruction" hint="{{input}} · {{node-label}}">
              <textarea className="field" rows={6} value={d.instruction || ''} onChange={set('instruction')} placeholder="What should this agent accomplish? Upstream outputs are passed in automatically." />
            </Field>
            <Field label="System prompt" hint="optional persona / rules">
              <textarea className="field" rows={3} value={d.systemPrompt || ''} onChange={set('systemPrompt')} placeholder="You are a meticulous analyst who always cites sources…" />
            </Field>
            <Field label="Output format">
              <Segmented
                value={d.outputFormat || 'markdown'}
                onChange={(v) => onChange({ outputFormat: v })}
                options={[
                  { value: 'markdown', label: 'Markdown' },
                  { value: 'html', label: 'HTML / Web' },
                  { value: 'json', label: 'JSON' },
                  { value: 'code', label: 'Code' },
                ]}
              />
              {d.outputFormat === 'html' && <div className="text-[11px] text-acc-300/90 mt-1.5">Renders live in the embedded browser while it streams.</div>}
            </Field>

            <Field label="Tools" hint={`${(d.tools || []).length} enabled`}>
              <ToolPicker value={d.tools || []} onChange={(v) => onChange({ tools: v })} />
            </Field>

            <Field label="Skills" hint={skills.length ? `${(d.skills || []).length} attached` : undefined}>
              {skills.length ? (
                <div className="flex flex-wrap gap-1.5">
                  {skills.map((k) => {
                    const on = (d.skills || []).includes(k.name);
                    return (
                      <button
                        key={k.id}
                        title={k.description}
                        onClick={() => onChange({ skills: on ? d.skills.filter((x: string) => x !== k.name) : [...(d.skills || []), k.name] })}
                        className={clsx('inline-flex items-center gap-1.5 rounded-lg border px-2 py-1 text-[11.5px] font-mono transition', on ? 'text-ink-50' : 'border-edge/[0.06] text-ink-300 hover:text-ink-100')}
                        style={on ? { borderColor: k.color + '66', background: k.color + '18' } : undefined}
                      >
                        <Sparkles className="size-3" style={{ color: k.color }} /> /{k.name}
                      </button>
                    );
                  })}
                </div>
              ) : (
                <a href="/skills" className="text-[11.5px] text-acc-300 hover:text-acc-200">Create skills in the library →</a>
              )}
            </Field>

            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <label className="label flex items-center gap-1.5">
                  <Users className="size-3" /> Workers
                </label>
                <div className="flex items-center gap-2">
                  {(d.workers || []).length > 1 && (
                    <Segmented
                      value={d.workerStrategy || 'parallel'}
                      onChange={(v) => onChange({ workerStrategy: v })}
                      options={[
                        { value: 'parallel', label: 'Parallel' },
                        { value: 'sequential', label: 'Sequential' },
                      ]}
                    />
                  )}
                  <IconButton onClick={() => onChange({ workers: [...(d.workers || []), newWorker()] })} title="Add worker">
                    <Plus className="size-4" />
                  </IconButton>
                </div>
              </div>
              <div className="text-[11.5px] text-ink-400 -mt-1">Workers are sub-agents that tackle parts of the task in parallel; this agent then synthesises their reports.</div>
              {(d.workers || []).map((w: any, i: number) => {
                const upd = (p: any) => onChange({ workers: d.workers.map((x: any, j: number) => (j === i ? { ...x, ...p } : x)) });
                return (
                  <div key={w.id} className="rounded-xl border border-edge/[0.06] bg-ink-800/60 p-2.5 space-y-2">
                    <div className="flex gap-1.5">
                      <input className="field !py-1.5" value={w.name} onChange={(e) => upd({ name: e.target.value })} placeholder="Worker name" />
                      <IconButton onClick={() => onChange({ workers: d.workers.filter((_: any, j: number) => j !== i) })}>
                        <X className="size-3.5" />
                      </IconButton>
                    </div>
                    <textarea className="field" rows={2} value={w.instruction} onChange={(e) => upd({ instruction: e.target.value })} placeholder="Sub-task for this worker" />
                    <div className="flex items-center gap-2">
                      <span className="text-[11px] text-ink-400 shrink-0">Model</span>
                      <ModelPicker providerId={w.providerId} model={w.model} onChange={(providerId, model) => upd({ providerId, model })} className="!py-1.5" />
                    </div>
                  </div>
                );
              })}
            </div>

            <Field label="Effort">
              <select className="field" value={d.effort || ''} onChange={set('effort')}>
                <option value="">Default (Settings)</option>
                <option value="low">Low — quick, simple work</option>
                <option value="medium">Medium — balanced</option>
                <option value="high">High — hard reasoning, final results</option>
              </select>
            </Field>
            <div className="rounded-xl border border-edge/[0.06] p-3 grid grid-cols-[1fr_auto] items-center gap-x-3 gap-y-2.5">
              <div>
                <div className="text-[12px] text-ink-200">Deep work</div>
                <div className="text-[11px] text-ink-400">Works in rounds until {depth.dry} bring nothing new. Every finding is checked independently. Uses much more time and tokens: set Run limits on the trigger.</div>
              </div>
              <Toggle checked={!!d.deep} onChange={(v) => onChange({ deep: v ? {} : undefined })} />
              {d.deep && (
                <>
                  <div className="text-[12px] text-ink-200">Rounds at most</div>
                  <input className="field !w-16" type="number" min={1} max={DEEP_CAPS.rounds} value={d.deep.rounds ?? ''} onChange={(e) => onChange({ deep: { ...d.deep, rounds: Number(e.target.value) || undefined } })} placeholder={String(depth.rounds)} />
                  <div className="text-[12px] text-ink-200">Empty rounds before stopping</div>
                  <input className="field !w-16" type="number" min={1} max={DEEP_CAPS.dry} value={d.deep.dry ?? ''} onChange={(e) => onChange({ deep: { ...d.deep, dry: Number(e.target.value) || undefined } })} placeholder={String(depth.dry)} />
                </>
              )}
            </div>
            <details className="rounded-xl border border-edge/[0.06] p-3">
              <summary className="text-[12px] text-ink-300 cursor-pointer">Advanced</summary>
              <div className="grid grid-cols-3 gap-2 mt-3">
                <Field label="Temperature">
                  <input className="field" type="number" step="0.1" min={0} max={2} value={d.temperature ?? ''} onChange={set('temperature')} placeholder="auto" />
                </Field>
                <Field label="Max steps">
                  <input className="field" type="number" min={1} max={20} value={d.maxSteps ?? ''} onChange={set('maxSteps')} placeholder="8" />
                </Field>
                <Field label="Max tokens">
                  <input className="field" type="number" min={256} value={d.maxTokens ?? ''} onChange={set('maxTokens')} placeholder="auto" />
                </Field>
                <Field label="Context budget">
                  <input className="field" type="number" min={20000} max={900000} step={10000} value={d.contextTokens ?? ''} onChange={set('contextTokens')} placeholder="120000" title="Tokens this step may carry in one request. Past it, old tool results and long earlier results are shortened; the agent can read them again in full." />
                </Field>
              </div>
              <div className="text-[11px] text-ink-400 mt-2">Temperature is ignored by models that don't support it.</div>
              <div className="grid grid-cols-[1fr_auto] items-center gap-x-3 gap-y-2.5 mt-4 pt-3 border-t border-edge/[0.05]">
                <div>
                  <div className="text-[12px] text-ink-200">Retries on failure</div>
                  <div className="text-[11px] text-ink-400">Another attempt after 5s, then 20s, for errors that may not repeat.</div>
                </div>
                <input className="field !w-16" type="number" min={0} max={3} value={d.retries ?? ''} onChange={set('retries')} placeholder="2" />
                <div>
                  <div className="text-[12px] text-ink-200">Continue on error</div>
                  <div className="text-[11px] text-ink-400">If this step still fails, the next steps run anyway and are told it failed.</div>
                </div>
                <Toggle checked={!!d.continueOnError} onChange={(v) => onChange({ continueOnError: v })} />
              </div>
            </details>
          </>
        )}

        {node.type === 'tool' && (
          <>
            <Field label="Tool">
              <Select value={d.tool} onChange={(v) => onChange({ tool: v, params: {} })} options={tools.map((t) => ({ value: t.name, label: t.label }))} />
            </Field>
            <div className="text-[11.5px] text-ink-400 -mt-2">{tools.find((t) => t.name === d.tool)?.description}</div>
            {Object.entries(tools.find((t) => t.name === d.tool)?.parameters.properties || {}).map(([k, p]) => (
              <Field key={k} label={k} hint={tools.find((t) => t.name === d.tool)?.parameters.required?.includes(k) ? 'required' : p.type}>
                <input
                  className="field font-mono !text-[12px]"
                  value={typeof d.params?.[k] === 'string' ? d.params[k] : d.params?.[k] !== undefined ? JSON.stringify(d.params[k]) : ''}
                  onChange={(e) => {
                    let v: any = e.target.value;
                    if (p.type === 'object' || p.type === 'array') {
                      try {
                        v = JSON.parse(v);
                      } catch {
                        /* keep string */
                      }
                    }
                    onChange({ params: { ...d.params, [k]: v } });
                  }}
                  placeholder={p.description || '{{input}}'}
                />
              </Field>
            ))}
            {['port_scan', 'subdomain_enum', 'tls_inspect', 'security_headers', 'dns_lookup'].includes(d.tool) && (
              <div className="text-[11.5px] text-warn/90 bg-warn/[0.06] border border-warn/15 rounded-lg px-3 py-2">Only run security tools against systems you own or are authorised to test.</div>
            )}
          </>
        )}

        {node.type === 'condition' && (
          <>
            <Field label="Mode">
              <Segmented
                value={d.mode || 'llm'}
                onChange={(v) => onChange({ mode: v })}
                options={[
                  { value: 'llm', label: 'LLM judge' },
                  { value: 'contains', label: 'Contains' },
                  { value: 'regex', label: 'Regex' },
                ]}
              />
            </Field>
            <Field label={d.mode === 'llm' || !d.mode ? 'Yes/no question' : d.mode === 'regex' ? 'Pattern' : 'Text'}>
              <textarea className="field" rows={3} value={d.value || ''} onChange={set('value')} />
            </Field>
            {(d.mode || 'llm') === 'llm' && (
              <Field label="Judge model">
                <ModelPicker providerId={d.providerId} model={d.model} onChange={(providerId, model) => onChange({ providerId, model })} />
              </Field>
            )}
            <div className="text-[11.5px] text-ink-400">Connect the ✓ handle for the true path and ✕ for the false path.</div>
          </>
        )}

        {node.type === 'approval' && (
          <Field label="Question for the reviewer">
            <textarea className="field" rows={3} value={d.question || ''} onChange={set('question')} />
          </Field>
        )}

        {node.type === 'output' && (
          <>
            <Field label="Kind">
              <Select
                value={d.kind || 'notification'}
                onChange={(v) => onChange({ kind: v })}
                options={[
                  { value: 'notification', label: 'Notification' },
                  { value: 'report', label: 'Report' },
                  { value: 'preview', label: 'Web preview' },
                  { value: 'webhook', label: 'Webhook (POST JSON)' },
                ]}
              />
            </Field>
            <Field label="Title">
              <input className="field" value={d.title || ''} onChange={set('title')} />
            </Field>
            {d.kind === 'webhook' && (
              <Field label="Webhook URL" hint="Slack, Discord, Teams, your API…">
                <input className="field font-mono !text-[12px]" value={d.webhookUrl || ''} onChange={set('webhookUrl')} placeholder="https://hooks.slack.com/…" />
              </Field>
            )}
          </>
        )}
      </div>
    </div>
  );
}

/** Limits for this workflow's runs (long productions need more than the defaults in Settings). */
type Limits = { maxMinutes?: number; maxTokens?: number; maxUsd?: number };
function RunLimits({ value, onChange }: { value?: Limits; onChange: (v: Limits | undefined) => void }) {
  const v = value || {};
  const set = (k: 'maxMinutes' | 'maxTokens' | 'maxUsd', n: number | undefined) => {
    const next = { ...v, [k]: n && n > 0 ? n : undefined };
    onChange(next.maxMinutes || next.maxTokens || next.maxUsd ? next : undefined);
  };
  const hours = v.maxMinutes ? +(v.maxMinutes / 60).toFixed(2) : '';
  const millions = v.maxTokens ? +(v.maxTokens / 1_000_000).toFixed(2) : '';
  return (
    <Field label="Run limits" hint="this workflow only">
      <div className="grid grid-cols-3 gap-2">
        <label className="block">
          <span className="text-[11px] text-ink-400">Time (hours)</span>
          <input className="field mt-1" type="number" min={0.25} max={24} step={0.25} placeholder="0.75 (default)" value={hours} onChange={(e) => set('maxMinutes', e.target.value === '' ? undefined : Math.round(Number(e.target.value) * 60))} />
        </label>
        <label className="block">
          <span className="text-[11px] text-ink-400">Tokens (millions)</span>
          <input className="field mt-1" type="number" min={0.1} max={200} step={0.5} placeholder="2 (default)" value={millions} onChange={(e) => set('maxTokens', e.target.value === '' ? undefined : Math.round(Number(e.target.value) * 1_000_000))} />
        </label>
        <label className="block" title="Estimated at API prices (Settings → Run limits → Prices)">
          <span className="text-[11px] text-ink-400">Cost (USD)</span>
          <input className="field mt-1" type="number" min={0.01} step={0.5} placeholder="none" value={v.maxUsd ?? ''} onChange={(e) => set('maxUsd', e.target.value === '' ? undefined : Math.round(Number(e.target.value) * 100) / 100)} />
        </label>
      </div>
      <div className="flex gap-1.5 mt-2">
        {[
          { label: '3 h · 10M', m: 180, t: 10_000_000 },
          { label: '6 h · 25M', m: 360, t: 25_000_000 },
        ].map((p) => (
          <button key={p.label} onClick={() => onChange({ ...v, maxMinutes: p.m, maxTokens: p.t })} className="h-6 px-2 rounded-md border border-edge/[0.08] text-[11px] text-ink-300 hover:text-ink-100">
            {p.label}
          </button>
        ))}
        {(v.maxMinutes || v.maxTokens) && (
          <button onClick={() => onChange(undefined)} className="h-6 px-2 rounded-md text-[11px] text-ink-400 hover:text-ink-100">
            Use defaults
          </button>
        )}
      </div>
      <div className="text-[11px] text-ink-500 mt-1.5">Overrides Settings → Run limits for long productions (max 24 h, 200M tokens). Empty = defaults.</div>
    </Field>
  );
}
