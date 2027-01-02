/**
 * The operator's own rules, as three pages of settings.
 *
 * They are split because they are not the same kind of decision. Engagements decides whether this instance
 * will touch a target it has no authorization for — the one switch here that can make the product less safe,
 * so it says plainly what turning it off costs instead of reading like a preference. Proof decides what this
 * instance is willing to call a finding, which costs time and tokens and nothing else. The toolbox decides
 * whether the scanners run here at all.
 */
import { useEffect, useState } from 'react';
import clsx from 'clsx';
import { AlertTriangle } from 'lucide-react';
import { api } from '@/lib/api';
import { Toggle, Select, toast } from '@/components/ui';
import { fmtNum } from '@/lib/format';

interface Rules {
  requireEngagement: boolean;
  proof: boolean;
  allowVpn: boolean;
  votingQuorum: number;
  requireValidation: boolean;
  falsePositiveFilter: boolean;
  requireEvidence: boolean;
  maxRequestsPerRun: number | null;
  localTools: boolean;
}

function Block({ title, sub, children }: { title: string; sub?: string; children: React.ReactNode }) {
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

function Row({ title, hint, children }: { title: string; hint?: string; children: React.ReactNode }) {
  return (
    <label className="flex items-start justify-between gap-4 cursor-pointer">
      <span className="min-w-0">
        <span className="block text-[13px] text-ink-100">{title}</span>
        {hint && <span className="block text-[11.5px] text-ink-400 mt-0.5 leading-snug">{hint}</span>}
      </span>
      {children}
    </label>
  );
}

export function OffensiveRules({ only }: { only: 'engagement' | 'proof' | 'toolbox' }) {
  const [r, setR] = useState<Rules | null>(null);
  const [hostExec, setHostExec] = useState(true);

  useEffect(() => {
    api.get<{ settings: Rules; hostExec: boolean }>('/offensive/settings')
      .then((d) => { setR(d.settings); setHostExec(d.hostExec); })
      .catch((e) => toast(String(e.message || e), 'error'));
  }, []);

  /* The server is the record: what comes back from the write is what is in force, not what was sent. */
  const save = async (patch: Partial<Rules>, msg: string) => {
    try {
      const d = await api.patch<{ settings: Rules; hostExec: boolean }>('/offensive/settings', patch);
      setR(d.settings);
      setHostExec(d.hostExec);
      toast(msg, 'ok');
    } catch (e: any) {
      toast(String(e.message || e), 'error');
    }
  };

  if (!r) return <div className="text-[13px] text-ink-400">Loading…</div>;

  if (only === 'engagement')
    return (
      <Block
        title="Engagements"
        sub="An engagement is an authorization on record: who allowed this work, against which document, over which targets, until when. A run that reaches a target belongs to one."
      >
        <Row
          title="Require an authorized engagement"
          hint="A graph whose steps touch a target is refused unless an engagement above them is authorized and in force. This is the default, and it is what makes a refusal mean something."
        >
          <Toggle checked={r.requireEngagement} onChange={(v) => save({ requireEngagement: v }, v ? 'Targets need an authorized engagement' : 'Runs may reach targets with no engagement on record')} />
        </Row>
        {!r.requireEngagement && (
          <div className="flex gap-2.5 rounded-md border border-warn/30 bg-warn/[0.07] px-3 py-2.5">
            <AlertTriangle className="size-3.5 text-warn shrink-0 mt-0.5" />
            <div className="text-[11.5px] text-ink-200 leading-snug">
              Runs may now reach targets with nothing on record saying they were allowed to. The scope gate still
              treats those calls as intrusive and still asks before each one, and an engagement is still honoured
              when a run names one — what is gone is the requirement to name one. That fits a lab, a CTF or a
              machine of your own. It does not fit client work, where the record is the point.
            </div>
          </div>
        )}
      </Block>
    );

  if (only === 'toolbox')
    return (
      <Block
        title="Local Toolbox"
        sub="Offensive steps run scanners and clients through this machine's shell: nmap, the C2 clients, whatever the chosen MCP servers start."
      >
        <Row
          title="Run the toolbox on this machine"
          hint="On by default — a scanner that cannot run is not a scanner. Off, steps keep only the tools that reach out over the network."
        >
          <Toggle checked={r.localTools} onChange={(v) => save({ localTools: v }, v ? 'The toolbox runs here' : 'Local tools are off for this space')} />
        </Row>
        {/*
          * Its own switch, and off by default.
          *
          * Running nmap affects a target; raising a tunnel affects this machine — every other run on
          * it, every other person signed in, for as long as it is up. Somebody who said yes to the
          * first has not said yes to the second, so it is not folded into the toggle above.
          */}
        <Row
          title="Agents may bring a VPN tunnel up"
          hint="Off by default. On, an agent can raise a tunnel from a vpn-profile in the arsenal when the engagement is inside a network this machine cannot reach — and is asked every time, with the gateway and the routes shown before you answer. It comes down when the run ends. Raising one needs root: the server must be root, or passwordless sudo configured for openvpn or wg-quick. NeuroSploit never asks you for a password and never answers a prompt for you."
        >
          <Toggle
            checked={r.allowVpn}
            onChange={(v) => save({ allowVpn: v }, v ? 'Agents may raise a tunnel, and are asked each time' : 'Agents may not raise a tunnel')}
          />
        </Row>
        {!hostExec && (
          <div className="flex gap-2.5 rounded-md border border-edge/[0.08] bg-ink-800/60 px-3 py-2.5">
            <AlertTriangle className="size-3.5 text-ink-300 shrink-0 mt-0.5" />
            <div className="text-[11.5px] text-ink-300 leading-snug">
              This instance does not let this account run programs on the host, so the setting above changes
              nothing on its own. That is an instance rule, not a preference: it is set with
              <span className="font-mono text-ink-200"> NEUROSPLOIT_HOST_EXEC</span> where the server runs.
            </div>
          </div>
        )}
      </Block>
    );

  return (
    <Block
      title="Proof"
      sub="What this instance is willing to call a finding. Every rule here costs time and tokens and buys a report that holds up — none of them makes the work safer or less safe. They apply to findings, not to chat or to the shape of a workflow: an agent still answers you the same way, and the planner still designs what you ask for."
    >
      {/*
        * One switch for the lot.
        *
        * The four rules below are a single position on what "a finding" means. It is the right
        * position for client work and the wrong one for a triage pass where you want everything in
        * front of you, false positives included. Making somebody switch off four things one at a
        * time to get there teaches them nothing.
        */}
      <Row
        title="Hold findings to the rules below"
        hint="Off, none of them apply: an agent reports what it found and it lands, and you decide what is real — by hand here, or by feeding the lot into a workflow of your own. The scope check, the gate and the ledger are untouched either way: those are about what this instance may reach, not about what it will call a finding."
      >
        <Toggle
          checked={r.proof}
          onChange={(v) => save({ proof: v }, v ? 'Findings are held to the proof rules' : 'Proof is off — everything an agent reports lands, and you decide')}
        />
      </Row>

      <div className={clsx('space-y-4 transition', !r.proof && 'opacity-40 pointer-events-none select-none')} aria-hidden={!r.proof}>
      <Row title="A finding carries the exchange that proves it" hint="The request, the response, the marker that was placed. A claim without one is reported as not demonstrated rather than as a finding.">
        <Toggle checked={r.requireEvidence} onChange={(v) => save({ requireEvidence: v }, v ? 'Findings must carry evidence' : 'Findings may be reported without evidence')} />
      </Row>
      <Row title="Re-prove independently" hint="A candidate is proved a second time, by different means, without reusing the first attempt's state.">
        <Toggle checked={r.requireValidation} onChange={(v) => save({ requireValidation: v }, v ? 'Candidates are re-proved' : 'Candidates are reported as found')} />
      </Row>
      <Row title="Run the skeptic" hint="An adversarial pass drops whatever it cannot see demonstrated. It errs towards dropping: a missed finding costs less than one that is not real.">
        <Toggle checked={r.falsePositiveFilter} onChange={(v) => save({ falsePositiveFilter: v }, v ? 'The skeptic runs' : 'The skeptic is off')} />
      </Row>
      <Row title="Agents that must reproduce it" hint="A finding stays a candidate until this many agents have each run the step and obtained it themselves. This is reproduction, not opinion: an agent that cannot reproduce it says so rather than voting against it. One means the first agent to prove it is enough.">
        <Select
          className="w-28"
          value={String(r.votingQuorum)}
          onChange={(v) => save({ votingQuorum: Number(v) }, Number(v) > 1 ? `${v} agents must agree` : 'Voting is off')}
          options={[1, 2, 3, 4, 5].map((n) => ({ value: String(n), label: n === 1 ? 'No voting' : `${n} agents` }))}
        />
      </Row>
      </div>
      <Row title="Most requests one run may send" hint="A ceiling on traffic to the targets, counted across the whole run. It is a courtesy to the target's operations team as much as a safeguard.">
        <input
          type="number"
          min={1}
          className={clsx('field w-32 text-right')}
          defaultValue={r.maxRequestsPerRun ?? ''}
          placeholder="no cap"
          onBlur={(e) => {
            const raw = e.target.value.trim();
            const v = raw === '' ? null : Number(raw);
            if (v !== null && (!Number.isInteger(v) || v < 1)) return;
            if (v === r.maxRequestsPerRun) return;
            save({ maxRequestsPerRun: v }, v === null ? 'No request cap' : `At most ${fmtNum(v)} requests per run`);
          }}
        />
      </Row>
    </Block>
  );
}
