/**
 * Sandbox provider: a deterministic simulator so the platform can be explored
 * (and demoed) without any API key. It streams plausible output, emits real
 * tool calls, and plans workflows heuristically.
 */
import type { ModelInfo, ToolCall } from '../types.ts';
import type { StreamOptions, StreamResult } from './llm.ts';

export const DEMO_MODELS: ModelInfo[] = [
  { id: 'sim-swift', name: 'Sim Swift (fast)', contextWindow: 128000, maxOutput: 16000 },
  { id: 'sim-pro', name: 'Sim Pro (reasoning)', contextWindow: 1000000, maxOutput: 64000 },
];

const est = (s: string) => Math.max(1, Math.ceil(s.length / 4));
const sleep = (ms: number, signal?: AbortSignal) =>
  new Promise<void>((resolve, reject) => {
    const t = setTimeout(resolve, ms);
    signal?.addEventListener('abort', () => {
      clearTimeout(t);
      reject(new Error('Aborted'));
    });
  });

async function emit(text: string, o: StreamOptions, speed = 1) {
  const fast = o.model === 'sim-swift';
  let i = 0;
  await sleep(250 + Math.random() * 350, o.signal); // time to first token
  while (i < text.length) {
    const n = Math.floor((fast ? 10 : 6) * speed + Math.random() * 10 * speed);
    o.onDelta?.(text.slice(i, i + n));
    i += n;
    await sleep(fast ? 10 : 16, o.signal);
  }
}

const failedOnce = new Set<string>();

export async function demoStream(o: StreamOptions): Promise<StreamResult> {
  const sys = o.system || '';
  const lastUser = [...o.messages].reverse().find((m) => m.role === 'user')?.content || '';
  const firstUser = o.messages.find((m) => m.role === 'user')?.content || '';
  // Simulated failures, for trying retries and "continue on error" without a real provider:
  // "#fail" in the task always fails; "#fail-once" fails the first time each distinct task runs.
  // Only the step's own task counts (not failures of earlier steps quoted in its context).
  const task = (firstUser.match(/# Task\n([\s\S]*?)(?:\n# |$)/)?.[1] ?? firstUser).slice(0, 2000);
  if (/#fail-once\b/.test(task)) {
    const key = task.slice(0, 400);
    if (!failedOnce.has(key)) {
      failedOnce.add(key);
      await new Promise((r) => setTimeout(r, 300));
      throw new Error('Sandbox: simulated temporary failure (#fail-once)');
    }
  } else if (/#fail\b/.test(task)) {
    await new Promise((r) => setTimeout(r, 300));
    throw new Error('Sandbox: simulated failure (#fail)');
  }
  const inputTokens = est(sys + o.messages.map((m) => m.content).join('\n'));

  let text: string;
  const toolResults = o.messages.filter((m) => m.role === 'tool');

  if (sys.includes('NEUROSPLOIT_PLANNER')) {
    text = JSON.stringify(planWorkflow(lastUser), null, 2);
    await emit(text, o, 2.5);
  } else if (sys.includes('NEUROSPLOIT_JUDGE')) {
    text = 'YES';
    await emit(text, o);
  } else if (o.tools?.length && toolResults.length === 0 && pickTarget(firstUser)) {
    const calls = planToolCalls(firstUser, o.tools.map((t) => t.name));
    if (calls.length) {
      const pre = `Starting reconnaissance on \`${pickTarget(firstUser)}\`. Running ${calls.map((c) => c.name).join(', ')}.\n\n`;
      await emit(pre, o);
      return { text: pre, toolCalls: calls, usage: { input: inputTokens, output: est(pre) + 40 }, stopReason: 'tool_calls' };
    }
    text = genericAnswer(firstUser, sys);
    await emit(text, o);
  } else if (/self-contained HTML document/i.test(sys) || /```html/.test(sys)) {
    text = '```html\n' + landingPage(firstUser) + '\n```';
    await emit(text, o, 3);
  } else if (toolResults.length) {
    text = toolReport(firstUser, toolResults.map((t) => ({ name: t.toolName || 'tool', content: t.content })));
    await emit(text, o);
  } else {
    text = genericAnswer(firstUser, sys);
    await emit(text, o);
  }
  return { text, toolCalls: [], usage: { input: inputTokens, output: est(text) }, stopReason: 'stop' };
}

// ---------------------------------------------------------------- tool simulation

function pickTarget(s: string): string | null {
  const url = s.match(/https?:\/\/[^\s)'"`]+/i);
  if (url) return url[0];
  const dom = s.match(/\b((?:[a-z0-9-]+\.)+(?:com|net|org|io|dev|app|ai|br|co|gov|edu|me|xyz|tech|cloud|info))\b/i);
  return dom ? dom[1] : null;
}

function planToolCalls(text: string, available: string[]): ToolCall[] {
  const target = pickTarget(text)!;
  const host = target.replace(/^https?:\/\//, '').split('/')[0];
  const url = target.startsWith('http') ? target : `https://${host}`;
  const calls: ToolCall[] = [];
  const add = (name: string, args: Record<string, any>) => available.includes(name) && calls.push({ id: `sim_${name}_${Date.now()}`, name, args });
  add('dns_lookup', { host });
  add('security_headers', { url });
  add('tls_inspect', { host });
  if (!calls.length) add('web_fetch', { url });
  if (!calls.length) add('http_request', { url, method: 'GET' });
  return calls;
}

function toolReport(task: string, results: { name: string; content: string }[]): string {
  const target = pickTarget(task) || 'the target';
  const lines: string[] = [`## Assessment summary — \`${target}\``, ''];
  for (const r of results) {
    let parsed: any = null;
    try {
      parsed = JSON.parse(r.content);
    } catch {
      /* text result */
    }
    lines.push(`### ${r.name.replace(/_/g, ' ')}`);
    if (r.name === 'security_headers' && parsed?.grade) {
      lines.push(`Grade **${parsed.grade}** (${parsed.score}/100).`);
      for (const m of (parsed.missing || []).slice(0, 6)) lines.push(`- ⚠️ Missing \`${m}\``);
    } else if (r.name === 'tls_inspect' && parsed?.protocol) {
      lines.push(`- Protocol: **${parsed.protocol}**, cipher \`${parsed.cipher?.name || '?'}\``);
      if (parsed.validTo) lines.push(`- Certificate valid until **${parsed.validTo}** (${parsed.daysRemaining} days left)`);
      if (parsed.issuer) lines.push(`- Issuer: ${parsed.issuer}`);
    } else if (r.name === 'dns_lookup' && parsed) {
      for (const [k, v] of Object.entries(parsed).slice(0, 6)) lines.push(`- **${k}**: ${JSON.stringify(v).slice(0, 140)}`);
    } else {
      lines.push('```\n' + r.content.slice(0, 500) + '\n```');
    }
    lines.push('');
  }
  lines.push(
    '### Recommendations',
    '1. Enforce `Strict-Transport-Security` with `includeSubDomains` and a long `max-age`.',
    '2. Add a restrictive `Content-Security-Policy` and set `X-Content-Type-Options: nosniff`.',
    '3. Monitor certificate expiry and keep TLS 1.2+ only.',
    '',
    '_Generated by the Sandbox simulator from real tool output. Connect a provider for genuine analysis._',
  );
  return lines.join('\n');
}

// ---------------------------------------------------------------- generic text

function genericAnswer(task: string, sys: string): string {
  const topic = (task.split('\n').find((l) => l.trim() && !l.startsWith('#')) || task).replace(/[#*`]/g, '').trim().slice(0, 120);
  const role = sys.match(/You are ([^.\n]+)/)?.[1] || 'an agent';
  return [
    `## ${topic.length > 70 ? topic.slice(0, 70) + '…' : topic}`,
    '',
    `As ${role}, here is my contribution to this step.`,
    '',
    '### Key findings',
    '1. **Momentum is shifting to automation** — teams are replacing manual hand-offs with orchestrated agent pipelines.',
    '2. **Pricing pressure** — two competitors introduced usage-based tiers in the last 7 days.',
    '3. **Feature parity is closing** — multi-model routing and approvals are becoming table stakes.',
    '4. **Security is a differentiator** — audit logs and scoped credentials show up in every enterprise RFP.',
    '5. **Speed of iteration wins** — weekly changelogs correlate with higher community engagement.',
    '',
    '### Why it matters',
    'These signals suggest prioritising reliability and governance features over net-new surface area this quarter.',
    '',
    '### Suggested actions',
    '- Ship a public changelog cadence (weekly).',
    '- Package approvals + audit logs into the Team plan.',
    '- Run a pricing experiment on the usage-based tier.',
    '',
    '_Sandbox output — connect a real provider in **Providers** for live results._',
  ].join('\n');
}

// ---------------------------------------------------------------- planning

function subjectOf(prompt: string): string {
  const m =
    prompt.match(/(?:called|named)\s+["“']?([^"”'.,\n]+)/i) ||
    prompt.match(/(?:for|about)\s+(?:an?|the|my)?\s*([^.,\n]{3,50})/i);
  const s = (m?.[1] || prompt.split(/\s+/).slice(0, 5).join(' ')).trim();
  return s.replace(/\b\w/g, (c) => c.toUpperCase());
}

function planWorkflow(prompt: string) {
  const p = prompt.toLowerCase();
  const subject = subjectOf(prompt);
  if (/(security|scan|recon|pentest|vuln|header|tls|ssl|dns|port|attack surface|cyber)/.test(p)) {
    const target = pickTarget(prompt) || 'example.com';
    const host = target.replace(/^https?:\/\//, '').split('/')[0];
    return {
      reply: `I designed a security reconnaissance pipeline for **${host}**: four parallel probes feed a security analyst agent, a human approves the report, then it's published.`,
      workflow: {
        name: `Security recon — ${host}`,
        description: 'Passive recon + analysis with human approval',
        input: host,
        steps: [
          { id: 'trigger', type: 'trigger', label: 'Trigger', mode: 'manual' },
          { id: 'dns', type: 'tool', label: 'DNS records', tool: 'dns_lookup', params: { host: '{{input}}' }, after: ['trigger'] },
          { id: 'headers', type: 'tool', label: 'HTTP security headers', tool: 'security_headers', params: { url: 'https://{{input}}' }, after: ['trigger'] },
          { id: 'tls', type: 'tool', label: 'TLS certificate', tool: 'tls_inspect', params: { host: '{{input}}' }, after: ['trigger'] },
          { id: 'ports', type: 'tool', label: 'Common ports', tool: 'port_scan', params: { host: '{{input}}', ports: '21,22,25,53,80,443,3306,5432,6379,8080,8443' }, after: ['trigger'] },
          {
            id: 'analyst', type: 'agent', label: 'Analysis', agentName: 'Security Analyst',
            instruction: 'Correlate the recon results into a prioritised findings report with severity, evidence and remediation.',
            outputFormat: 'markdown', tools: ['security_headers', 'tls_inspect', 'dns_lookup'], after: ['dns', 'headers', 'tls', 'ports'],
            workers: [
              { name: 'Exposure reviewer', instruction: 'Review open ports and DNS exposure; flag risky services.' },
              { name: 'Web hardening reviewer', instruction: 'Review headers and TLS posture; list concrete misconfigurations.' },
            ],
          },
          { id: 'approve', type: 'approval', label: 'Approval', question: 'Is this security report ready to share?', after: ['analyst'] },
          { id: 'out', type: 'output', label: 'Output', kind: 'report', title: `Security report — ${host}`, after: ['approve'] },
        ],
      },
    };
  }
  if (/(site|website|landing|page|portfolio|app|dashboard|game|ui|frontend|html)/.test(p)) {
    return {
      reply: `Here's a build pipeline for **${subject}**: a strategist (with copywriter + UX workers) writes the spec, a frontend engineer builds it live in the preview browser.`,
      workflow: {
        name: `Build — ${subject}`,
        description: 'Spec → design → live-coded site',
        input: prompt,
        steps: [
          { id: 'trigger', type: 'trigger', label: 'Trigger', mode: 'manual' },
          {
            id: 'strategy', type: 'agent', label: 'Product spec', agentName: 'Product Strategist',
            instruction: 'Turn the request into a concise product spec: audience, sections, tone, palette and copy for each section.',
            outputFormat: 'markdown', after: ['trigger'], model: 'sandbox::sim-swift',
            workers: [
              { name: 'Copywriter', instruction: 'Write punchy headline, subheadline, feature blurbs and CTA copy.' },
              { name: 'UX Designer', instruction: 'Propose layout, typography, colour palette and interaction details.' },
            ],
          },
          {
            id: 'build', type: 'agent', label: 'Build', agentName: 'Frontend Engineer',
            instruction: 'Implement the spec as a polished, responsive single-file website.',
            outputFormat: 'html', after: ['strategy'], model: 'sandbox::sim-pro',
          },
          { id: 'out', type: 'output', label: 'Output', kind: 'preview', title: subject, after: ['build'] },
        ],
      },
    };
  }
  return {
    reply: `I set up a research pipeline: a researcher fans out to three workers, a writer turns it into a brief, and you approve before it's sent.`,
    workflow: {
      name: subject.slice(0, 48) || 'Research brief',
      description: 'Research → brief → approval → notify',
      input: prompt,
      steps: [
        { id: 'trigger', type: 'trigger', label: 'Trigger', mode: 'manual' },
        {
          id: 'research', type: 'agent', label: 'Research', agentName: 'Researcher',
          instruction: 'Research the topic thoroughly. Include sources where possible.',
          outputFormat: 'markdown', after: ['trigger'],
          workers: [
            { name: 'Market scout', instruction: 'Find recent market moves and launches.' },
            { name: 'Pricing analyst', instruction: 'Find pricing changes and packaging.' },
            { name: 'Community listener', instruction: 'Summarise community sentiment.' },
          ],
        },
        {
          id: 'brief', type: 'agent', label: 'Brief', agentName: 'Writer',
          instruction: 'Turn the research into a short team brief: 5 key findings, why they matter, and suggested actions.',
          outputFormat: 'markdown', after: ['research'],
        },
        { id: 'approve', type: 'approval', label: 'Approval', question: 'Is this brief ready to share?', after: ['brief'] },
        { id: 'out', type: 'output', label: 'Output', kind: 'notification', title: 'Your brief is ready', after: ['approve'] },
      ],
    },
  };
}

// ---------------------------------------------------------------- website

function landingPage(prompt: string): string {
  const subject = subjectOf(prompt).slice(0, 40);
  const hue = [...subject].reduce((a, c) => a + c.charCodeAt(0), 0) % 360;
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>${subject}</title>
<style>
  :root { --h: ${hue}; --bg: hsl(var(--h) 30% 6%); --fg: #f4f4f5; --muted: #a1a1aa; --accent: hsl(var(--h) 90% 68%); }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI", sans-serif; background: var(--bg); color: var(--fg); line-height: 1.6; }
  nav { display: flex; justify-content: space-between; align-items: center; padding: 22px 6vw; position: sticky; top: 0; backdrop-filter: blur(12px); background: hsl(var(--h) 30% 6% / .7); z-index: 5; }
  nav b { font-size: 18px; letter-spacing: -.02em; }
  nav a { color: var(--muted); text-decoration: none; margin-left: 26px; font-size: 14px; }
  nav a:hover { color: var(--fg); }
  .hero { padding: 120px 6vw 90px; position: relative; overflow: hidden; }
  .hero::before { content: ""; position: absolute; inset: -40% -10% auto auto; width: 70vw; height: 70vw; background: radial-gradient(circle, hsl(var(--h) 90% 60% / .35), transparent 60%); filter: blur(40px); animation: float 9s ease-in-out infinite; }
  @keyframes float { 50% { transform: translate(-6vw, 4vw); } }
  .tag { display: inline-block; border: 1px solid hsl(var(--h) 90% 68% / .4); color: var(--accent); padding: 6px 14px; border-radius: 99px; font-size: 13px; margin-bottom: 26px; }
  h1 { font-size: clamp(42px, 7vw, 92px); line-height: 1.02; letter-spacing: -.045em; max-width: 14ch; position: relative; }
  h1 span { color: var(--accent); }
  .hero p { color: var(--muted); max-width: 52ch; margin: 26px 0 38px; font-size: 19px; position: relative; }
  .btn { display: inline-block; background: var(--accent); color: #0a0a0a; font-weight: 600; padding: 14px 26px; border-radius: 12px; text-decoration: none; transition: transform .2s; position: relative; }
  .btn:hover { transform: translateY(-2px); }
  .btn.ghost { background: transparent; color: var(--fg); border: 1px solid #ffffff26; margin-left: 10px; }
  section { padding: 90px 6vw; }
  h2 { font-size: clamp(30px, 4vw, 48px); letter-spacing: -.03em; margin-bottom: 40px; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 18px; }
  .card { background: #ffffff08; border: 1px solid #ffffff14; border-radius: 18px; padding: 28px; transition: border-color .3s, transform .3s; }
  .card:hover { border-color: hsl(var(--h) 90% 68% / .5); transform: translateY(-4px); }
  .card i { font-style: normal; font-size: 26px; }
  .card h3 { margin: 14px 0 8px; font-size: 19px; }
  .card p { color: var(--muted); font-size: 15px; }
  .stats { display: flex; gap: 60px; flex-wrap: wrap; border-top: 1px solid #ffffff14; border-bottom: 1px solid #ffffff14; }
  .stats div b { display: block; font-size: 44px; letter-spacing: -.03em; color: var(--accent); }
  .stats div span { color: var(--muted); }
  .price { text-align: left; }
  .price .card.pop { border-color: var(--accent); background: hsl(var(--h) 90% 60% / .08); }
  .price b { font-size: 40px; display: block; margin: 10px 0; }
  .price ul { list-style: none; color: var(--muted); margin: 18px 0 24px; font-size: 15px; }
  .price li::before { content: "✓  "; color: var(--accent); }
  .cta { text-align: center; background: linear-gradient(135deg, hsl(var(--h) 80% 30% / .5), transparent); border-radius: 28px; margin: 0 6vw 90px; }
  footer { padding: 40px 6vw; color: var(--muted); font-size: 13px; border-top: 1px solid #ffffff14; }
  .reveal { opacity: 0; transform: translateY(24px); transition: all .8s cubic-bezier(.2,.8,.2,1); }
  .reveal.in { opacity: 1; transform: none; }
</style>
</head>
<body>
<nav><b>◆ ${subject}</b><div><a href="#features">Features</a><a href="#pricing">Pricing</a><a href="#start">Get started</a></div></nav>
<header class="hero">
  <span class="tag">New — now in public beta</span>
  <h1>${subject} that <span>feels effortless</span>.</h1>
  <p>Everything you need, nothing you don't. Built for people who care about craft and want results from day one.</p>
  <a class="btn" href="#start">Start free</a><a class="btn ghost" href="#features">See how it works</a>
</header>
<section class="stats reveal">
  <div><b data-n="12000">0</b><span>happy customers</span></div>
  <div><b data-n="99">0</b><span>% satisfaction</span></div>
  <div><b data-n="24">0</b><span>/7 support</span></div>
</section>
<section id="features">
  <h2 class="reveal">Why people choose us</h2>
  <div class="grid">
    <div class="card reveal"><i>⚡</i><h3>Instant setup</h3><p>Go from zero to live in minutes with sensible defaults and zero config.</p></div>
    <div class="card reveal"><i>🎯</i><h3>Thoughtful details</h3><p>Every interaction is considered, tested and polished.</p></div>
    <div class="card reveal"><i>🔒</i><h3>Secure by default</h3><p>Privacy-first architecture with encryption at every layer.</p></div>
    <div class="card reveal"><i>📈</i><h3>Grows with you</h3><p>From your first customer to your millionth, without rewrites.</p></div>
  </div>
</section>
<section id="pricing" class="price">
  <h2 class="reveal">Simple pricing</h2>
  <div class="grid">
    <div class="card reveal"><h3>Starter</h3><b>$0</b><ul><li>Core features</li><li>Community support</li></ul><a class="btn ghost" href="#start">Choose</a></div>
    <div class="card pop reveal"><h3>Pro</h3><b>$19</b><ul><li>Everything in Starter</li><li>Priority support</li><li>Advanced analytics</li></ul><a class="btn" href="#start">Choose</a></div>
    <div class="card reveal"><h3>Team</h3><b>$49</b><ul><li>Everything in Pro</li><li>SSO & audit logs</li></ul><a class="btn ghost" href="#start">Choose</a></div>
  </div>
</section>
<section id="start" class="cta reveal">
  <h2>Ready when you are.</h2>
  <a class="btn" href="#" onclick="this.textContent='🎉 You are in!';return false;">Create your account</a>
</section>
<footer>© ${new Date().getFullYear()} ${subject}. Crafted live by NeuroSploit agents.</footer>
<script>
  const io = new IntersectionObserver(es => es.forEach(e => { if (e.isIntersecting) { e.target.classList.add('in');
    e.target.querySelectorAll('[data-n]').forEach(el => { const n = +el.dataset.n; let c = 0; const s = setInterval(() => { c += Math.ceil(n / 40); if (c >= n) { c = n; clearInterval(s); } el.textContent = c.toLocaleString(); }, 30); }); } }), { threshold: .2 });
  document.querySelectorAll('.reveal').forEach(el => io.observe(el));
</script>
</body>
</html>`;
}
