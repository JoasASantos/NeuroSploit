/**
 * The engagement, as a document somebody hands to a client.
 *
 * Gathering happens once and renders four ways, so the JSON a pipeline consumes and the PDF a client
 * reads can never disagree about what was found. The four are the same object: Markdown for a
 * repository or a ticket, HTML for a browser and for printing, JSON for whatever comes next, and PDF
 * for the deliverable itself.
 *
 * **Confirmed findings are the report.** Candidates appear in an appendix, under their own heading,
 * described as not validated — never in the findings section, never counted in the severity table.
 * A reader skimming a client report must not be able to mistake one for the other, and the only way
 * to guarantee that is to keep them in different parts of the document.
 *
 * That rule assumes the proof rules are in force. With them off (Settings → Proof) nothing ever
 * confirms a candidate — there is no validator, no quorum and no skeptic — so a report that printed
 * only confirmed findings would be empty, and the appendix would hold the whole engagement. So the
 * document changes shape instead of going blank: everything not dropped is a finding, there is no
 * appendix of candidates, and the headings say outright that none of it was held to the proof rules.
 * The one thing that never happens is a document implying validation that did not occur.
 *
 * The structure follows what a penetration-test report conventionally carries: who it is for and who
 * wrote it, what was authorized, what was tested and how, a summary for somebody who will not read
 * the rest, then finding by finding with the evidence and the fix, then the path they chain into.
 * The wording here is ours.
 */
import { execFile } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';

import { get } from '../db.ts';
import { ARTIFACT_DIR, registerArtifact } from '../engine/artifacts.ts';
import { authorizationsOf, getEngagement, type Engagement } from './engagement.ts';
import { findingsOfEngagement, tally, type Finding, type Tally } from './findings.ts';
import { graph as attackGraph, paths as attackPaths, type AttackStep, type Severity } from './attack-path.ts';
import { offensiveSettings } from './settings.ts';

const run = promisify(execFile);

export class ReportError extends Error {
  status = 400;
}

export interface ReportHop {
  from: string;
  to: string;
  technique: string;
  severity: Severity;
  proven: boolean;
}

export interface Report {
  /** Where the document came from, for the cover and the footer. */
  engagement: { id: string; name: string; objective: string; state: string };
  author: { name: string; email: string };
  generatedAt: number;
  scope: { inScope: string[]; outOfScope: string[] };
  authorization: {
    ref: string;
    by: string;
    from: number;
    until: number;
    revoked: boolean;
    letter: { name: string; sha256: string } | null;
  } | null;
  tally: Tally;
  /**
   * Whether the proof rules were in force when this was gathered.
   *
   * It travels with the document because every reader of it — the renderers here, and whatever
   * consumes the JSON — has to know whether "finding" means "proved" or "reported". A consumer that
   * ignores this field and treats the list as validated findings is the exact mistake the flag exists
   * to prevent, which is why it is not inferred from the counts.
   */
  proof: boolean;
  findings: Finding[];
  /** Reported, not validated. Kept apart from `findings` on purpose. Empty when the proof rules are off: there is nothing to keep it apart from. */
  candidates: Finding[];
  dropped: Finding[];
  /** Routes where every hop was demonstrated. */
  provenPaths: ReportHop[][];
}

/** F-01, F-02 … the handle a client quotes back at you in an email six weeks later. */
export const findingRef = (i: number) => `F-${String(i + 1).padStart(2, '0')}`;

const SEV_ORDER: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];

export async function gather(userId: string, engagementId: string): Promise<Report> {
  const e: Engagement | null = getEngagement(engagementId);
  if (!e) throw new ReportError('No such engagement.');
  if (e.userId !== userId) throw new ReportError('No such engagement.');

  const all = await findingsOfEngagement(userId, engagementId);
  const { proof } = offensiveSettings(userId);
  // Proof on: the report is what was proved. Proof off: nothing proves anything, so the report is
  // what was found and not ruled out, and every heading below says so.
  const reported = proof ? all.filter((f) => f.status === 'confirmed') : all.filter((f) => f.status !== 'dropped');
  const byWorst = (a: Finding, b: Finding) => SEV_ORDER.indexOf(a.severity) - SEV_ORDER.indexOf(b.severity);

  const auths = authorizationsOf(engagementId);
  const auth = auths[0] ?? null;

  const [{ nodes }, routes] = await Promise.all([
    attackGraph(userId, engagementId),
    attackPaths(engagementId, { provenOnly: true }),
  ]);
  const name = (id: string) => nodes.find((n) => n.id === id)?.label || nodes.find((n) => n.id === id)?.key || id;
  const hop = (s: AttackStep): ReportHop => ({
    from: name(s.src),
    to: name(s.dst),
    technique: s.technique,
    severity: s.severity,
    proven: s.proven,
  });

  const u = get('SELECT name, email FROM users WHERE id=?', userId);

  return {
    engagement: { id: e.id, name: e.name, objective: e.objective, state: e.state },
    author: { name: String(u?.name || 'NeuroSploit'), email: String(u?.email || '') },
    generatedAt: Date.now(),
    scope: { inScope: [...e.scope.inScope], outOfScope: [...e.scope.outOfScope] },
    authorization: auth
      ? {
          ref: auth.ref,
          by: auth.authorizedBy,
          from: auth.fromAt,
          until: auth.untilAt,
          revoked: !!auth.revokedAt,
          letter: e.letter ? { name: e.letter.name, sha256: e.letter.sha256 } : null,
        }
      : null,
    tally: tally(all, { proof }),
    proof,
    findings: [...reported].sort(byWorst),
    candidates: proof ? all.filter((f) => f.status === 'candidate').sort(byWorst) : [],
    dropped: all.filter((f) => f.status === 'dropped'),
    provenPaths: routes.map((p) => p.steps.map(hop)),
  };
}

// ---------------------------------------------------------------- shared wording

const date = (ms: number) => new Date(ms).toISOString().slice(0, 10);
const stamp = (ms: number) => new Date(ms).toISOString().replace('T', ' ').slice(0, 16) + ' UTC';

/**
 * The sentence under the severity table.
 *
 * Written from the counts rather than chosen from a list of adjectives, because an executive summary
 * that says "the security posture was found to be weak" tells a reader nothing they can act on and
 * is the same sentence every report has. What the numbers are is the summary.
 */
function overview(r: Report): string {
  const n = r.findings.length;
  const worst = r.findings[0]?.severity;
  const bits: string[] = [];
  bits.push(
    r.proof
      ? n === 0
        ? 'No finding was validated in this engagement.'
        : `${n} finding${n === 1 ? ' was' : 's were'} validated${worst ? `, the most serious of them ${worst}` : ''}.`
      : n === 0
        ? 'Nothing was reported in this engagement.'
        : `${n} finding${n === 1 ? ' was' : 's were'} reported${worst ? `, the most serious of them ${worst}` : ''}.`,
  );
  if (!r.proof)
    bits.push(
      'The proof rules were off for this engagement: nothing below was required to carry evidence, to be reproduced by a second agent or to survive review. Read it as what the work found, not as what it proved.',
    );
  if (r.provenPaths.length)
    bits.push(
      `${r.provenPaths.length} route${r.provenPaths.length === 1 ? '' : 's'} through them ${r.provenPaths.length === 1 ? 'was' : 'were'} demonstrated end to end, each hop proved rather than assumed.`,
    );
  if (r.candidates.length)
    bits.push(
      `A further ${r.candidates.length} ${r.candidates.length === 1 ? 'was' : 'were'} reported and not validated; ${r.candidates.length === 1 ? 'it is' : 'they are'} listed in the appendix and ${r.candidates.length === 1 ? 'does' : 'do'} not form part of the findings above.`,
    );
  return bits.join(' ');
}

/** The severity table's column, and the empty-findings line. Both say which of the two documents this is. */
const SEV_HEAD = (r: Report) => (r.proof ? 'Validated findings' : 'Findings reported');
const NOTHING = (r: Report) =>
  r.proof
    ? 'Nothing was validated. Anything reported during the engagement is in the appendix, marked as not validated.'
    : 'Nothing was reported in this engagement.';

const SEV_LABEL: Record<Severity, string> = {
  critical: 'Critical',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
  info: 'Informational',
};

// ---------------------------------------------------------------- JSON

export function toJson(r: Report): string {
  return JSON.stringify(
    {
      ...r,
      findings: r.findings.map((f, i) => ({ ref: findingRef(i), ...f })),
    },
    null,
    2,
  );
}

// ---------------------------------------------------------------- Markdown

export function toMarkdown(r: Report): string {
  const L: string[] = [];
  const h = (n: number, t: string) => L.push(`${'#'.repeat(n)} ${t}`, '');
  const p = (t: string) => L.push(t, '');

  h(1, `${r.engagement.name} — penetration test report`);
  p(
    [
      `**Prepared by** ${r.author.name}${r.author.email ? ` <${r.author.email}>` : ''}`,
      `**Date** ${date(r.generatedAt)}`,
      `**Engagement** \`${r.engagement.id}\``,
    ].join('  \n'),
  );
  p('> Confidential. This document describes weaknesses in a live system and is for the recipient only.');

  h(2, 'Authorization');
  if (r.authorization) {
    p(
      [
        `**Authorized by** ${r.authorization.by}`,
        `**Reference** ${r.authorization.ref}`,
        `**Window** ${date(r.authorization.from)} to ${date(r.authorization.until)}`,
        r.authorization.letter ? `**Letter on file** ${r.authorization.letter.name} (sha256 \`${r.authorization.letter.sha256}\`)` : '',
        r.authorization.revoked ? '**This authorization was revoked.**' : '',
      ].filter(Boolean).join('  \n'),
    );
  } else {
    p('_No authorization is on record for this engagement. The testing described here was carried out on an instance configured not to require one; the reader should establish, separately, that it was permitted._');
  }

  h(2, 'Scope');
  p('**In scope**');
  L.push(...(r.scope.inScope.length ? r.scope.inScope.map((s) => `- \`${s}\``) : ['- _not recorded_']), '');
  if (r.scope.outOfScope.length) {
    p('**Explicitly out of scope** — nothing here was touched, and no approval could have permitted it.');
    L.push(...r.scope.outOfScope.map((s) => `- \`${s}\``), '');
  }
  if (r.engagement.objective) {
    p('**Objective**');
    p(r.engagement.objective);
  }

  h(2, 'Summary');
  p(overview(r));
  L.push(`| Severity | ${SEV_HEAD(r)} |`, '| --- | ---: |');
  for (const s of SEV_ORDER) L.push(`| ${SEV_LABEL[s]} | ${r.tally.bySeverity[s]} |`);
  L.push('', '');

  h(2, 'Findings');
  if (!r.proof) p('_The proof rules were off: these were reported, not proved. Each is below exactly as the work recorded it._');
  if (!r.findings.length) {
    p(`_${NOTHING(r)}_`);
  }
  r.findings.forEach((f, i) => {
    h(3, `${findingRef(i)} — ${f.title}`);
    p(
      [
        `**Severity** ${SEV_LABEL[f.severity]}`,
        `**Affected** \`${f.target}\``,
        `**Class** ${f.technique}${f.cwe ? ` (${f.cwe})` : ''}`,
      ].join('  \n'),
    );
    if (f.summary) { h(4, 'Description'); p(f.summary); }
    if (f.evidence) { h(4, 'Evidence'); L.push('```http', f.evidence, '```', ''); }
    if (f.reproduction) { h(4, 'Reproduction'); L.push('```bash', f.reproduction, '```', ''); }
    if (f.poc) { h(4, 'Proof of concept'); L.push('```', f.poc, '```', ''); }
    if (f.impact) { h(4, 'Impact'); p(f.impact); }
    if (f.remediation) { h(4, 'Remediation'); p(f.remediation); }
  });

  if (r.provenPaths.length) {
    h(2, 'Attack paths');
    p('Each hop below was demonstrated. A route is worth more than the sum of its findings: it is what an attacker actually does with them.');
    r.provenPaths.forEach((hops, i) => {
      h(3, `Path ${i + 1}`);
      L.push(`\`${hops[0].from}\``);
      for (const x of hops) L.push(`→ _${x.technique}_ → \`${x.to}\``);
      L.push('');
    });
  }

  if (r.candidates.length) {
    h(2, 'Appendix A — reported, not validated');
    p('These were observed and are **not findings**. They are recorded so the next engagement does not spend its budget re-finding them, and so a reader can see what was considered.');
    for (const f of r.candidates) L.push(`- **${f.title}** — \`${f.target}\` · ${SEV_LABEL[f.severity]} claimed · ${f.technique}`);
    L.push('');
  }

  if (r.dropped.length) {
    h(2, 'Appendix B — looked at and ruled out');
    for (const f of r.dropped) L.push(`- **${f.title}** — \`${f.target}\`${f.droppedWhy ? ` — ${f.droppedWhy}` : ''}`);
    L.push('');
  }

  L.push('---', '', `Generated by NeuroSploit on ${stamp(r.generatedAt)}.`);
  return L.join('\n');
}

// ---------------------------------------------------------------- HTML

const esc = (s: string) =>
  s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

export function toHtml(r: Report): string {
  const sect = (f: Finding, i: number) => `
    <section class="finding sev-${f.severity}">
      <h3><span class="ref">${findingRef(i)}</span> ${esc(f.title)}</h3>
      <dl class="meta">
        <dt>Severity</dt><dd><span class="pill">${SEV_LABEL[f.severity]}</span></dd>
        <dt>Affected</dt><dd><code>${esc(f.target)}</code></dd>
        <dt>Class</dt><dd>${esc(f.technique)}${f.cwe ? ` (${esc(f.cwe)})` : ''}</dd>
      </dl>
      ${f.summary ? `<h4>Description</h4><p>${esc(f.summary)}</p>` : ''}
      ${f.evidence ? `<h4>Evidence</h4><pre>${esc(f.evidence)}</pre>` : ''}
      ${f.reproduction ? `<h4>Reproduction</h4><pre>${esc(f.reproduction)}</pre>` : ''}
      ${f.poc ? `<h4>Proof of concept</h4><pre>${esc(f.poc)}</pre>` : ''}
      ${f.impact ? `<h4>Impact</h4><p>${esc(f.impact)}</p>` : ''}
      ${f.remediation ? `<h4>Remediation</h4><p>${esc(f.remediation)}</p>` : ''}
    </section>`;

  /*
   * One file, no network.
   *
   * A report gets emailed, dropped on a share, opened from a USB stick two years later in a room
   * with no internet. A stylesheet or a font fetched from somewhere else means it eventually renders
   * as unstyled text, so everything it needs is in here.
   */
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>${esc(r.engagement.name)} — penetration test report</title>
<style>
  :root { --bad:#b3261e; --warn:#8a5a00; --ok:#1f6d3a; --ink:#16181d; --mute:#5d636e; --line:#dcdfe4; }
  * { box-sizing: border-box; }
  body { margin:0; padding:0; background:#fff; color:var(--ink);
         font:15px/1.6 ui-sans-serif,-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif; }
  main { max-width: 52rem; margin: 0 auto; padding: 3rem 1.5rem 5rem; }
  h1 { font-size: 1.9rem; line-height:1.25; margin:0 0 .35rem; }
  h2 { font-size: 1.25rem; margin: 2.6rem 0 .8rem; padding-bottom:.35rem; border-bottom:1px solid var(--line); }
  h3 { font-size: 1.05rem; margin: 1.8rem 0 .5rem; }
  h4 { font-size: .8rem; text-transform:uppercase; letter-spacing:.09em; color:var(--mute); margin:1.1rem 0 .3rem; }
  p { margin: .5rem 0; }
  code, pre { font-family: ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; }
  code { font-size: .88em; background:#f4f5f7; padding:.1em .35em; border-radius:3px; }
  pre { font-size: .82rem; line-height:1.5; background:#f7f8fa; border:1px solid var(--line);
        border-radius:6px; padding:.8rem; overflow-x:auto; white-space:pre-wrap; word-break:break-word; }
  .cover { color: var(--mute); font-size:.93rem; }
  .confidential { margin:1.2rem 0 0; padding:.7rem .9rem; border-inline-start:3px solid var(--bad);
                  background:#fdf3f2; font-size:.9rem; }
  table { border-collapse: collapse; margin:.8rem 0; min-width:16rem; }
  th, td { border:1px solid var(--line); padding:.35rem .7rem; text-align:left; font-size:.9rem; }
  td.n { text-align:right; font-variant-numeric: tabular-nums; }
  dl.meta { display:grid; grid-template-columns:max-content 1fr; gap:.15rem .9rem; margin:.4rem 0 .2rem; font-size:.9rem; }
  dl.meta dt { color:var(--mute); }
  dl.meta dd { margin:0; }
  .pill { font-size:.75rem; text-transform:uppercase; letter-spacing:.07em; padding:.12em .5em;
          border-radius:3px; border:1px solid currentColor; }
  .sev-critical .pill, .sev-high .pill { color:var(--bad); }
  .sev-medium .pill { color:var(--warn); }
  .sev-low .pill, .sev-info .pill { color:var(--mute); }
  .finding { break-inside: avoid-page; margin-bottom:2rem; }
  .ref { color:var(--mute); font-family:ui-monospace,monospace; font-size:.85em; margin-inline-end:.4rem; }
  .path { background:#f7f8fa; border:1px solid var(--line); border-radius:6px; padding:.7rem .9rem; margin:.6rem 0; font-size:.88rem; }
  .path .hop { color:var(--mute); }
  ul { margin:.4rem 0; padding-inline-start:1.2rem; }
  footer { margin-top:3rem; padding-top:1rem; border-top:1px solid var(--line); color:var(--mute); font-size:.82rem; }
  @media print { body { font-size:11pt; } main { padding:0; max-width:none; } h2 { break-after: avoid-page; } }
</style></head>
<body><main>
  <h1>${esc(r.engagement.name)}</h1>
  <p class="cover">Penetration test report · prepared by ${esc(r.author.name)}${r.author.email ? ` &lt;${esc(r.author.email)}&gt;` : ''} · ${date(r.generatedAt)}</p>
  <p class="confidential">Confidential. This document describes weaknesses in a live system and is for the recipient only.</p>

  <h2>Authorization</h2>
  ${
    r.authorization
      ? `<dl class="meta">
          <dt>Authorized by</dt><dd>${esc(r.authorization.by)}</dd>
          <dt>Reference</dt><dd>${esc(r.authorization.ref)}</dd>
          <dt>Window</dt><dd>${date(r.authorization.from)} to ${date(r.authorization.until)}</dd>
          ${r.authorization.letter ? `<dt>Letter on file</dt><dd>${esc(r.authorization.letter.name)} <code>${esc(r.authorization.letter.sha256.slice(0, 16))}…</code></dd>` : ''}
        </dl>${r.authorization.revoked ? '<p class="confidential">This authorization was revoked.</p>' : ''}`
      : `<p><em>No authorization is on record for this engagement. The testing described here was carried out on an instance configured not to require one; the reader should establish, separately, that it was permitted.</em></p>`
  }

  <h2>Scope</h2>
  <h4>In scope</h4>
  <ul>${(r.scope.inScope.length ? r.scope.inScope : ['not recorded']).map((s) => `<li><code>${esc(s)}</code></li>`).join('')}</ul>
  ${r.scope.outOfScope.length ? `<h4>Explicitly out of scope</h4><p>Nothing here was touched, and no approval could have permitted it.</p><ul>${r.scope.outOfScope.map((s) => `<li><code>${esc(s)}</code></li>`).join('')}</ul>` : ''}
  ${r.engagement.objective ? `<h4>Objective</h4><p>${esc(r.engagement.objective)}</p>` : ''}

  <h2>Summary</h2>
  <p>${esc(overview(r))}</p>
  <table><thead><tr><th>Severity</th><th>${esc(SEV_HEAD(r))}</th></tr></thead><tbody>
  ${SEV_ORDER.map((s) => `<tr><td>${SEV_LABEL[s]}</td><td class="n">${r.tally.bySeverity[s]}</td></tr>`).join('')}
  </tbody></table>

  <h2>Findings</h2>
  ${r.proof ? '' : '<p><em>The proof rules were off: these were reported, not proved. Each is below exactly as the work recorded it.</em></p>'}
  ${r.findings.length ? r.findings.map(sect).join('') : `<p><em>${esc(NOTHING(r))}</em></p>`}

  ${
    r.provenPaths.length
      ? `<h2>Attack paths</h2>
         <p>Each hop below was demonstrated. A route is worth more than the sum of its findings: it is what an attacker actually does with them.</p>
         ${r.provenPaths
           .map(
             (hops, i) =>
               `<div class="path"><strong>Path ${i + 1}</strong><br><code>${esc(hops[0].from)}</code>${hops
                 .map((x) => ` <span class="hop">→ ${esc(x.technique)} →</span> <code>${esc(x.to)}</code>`)
                 .join('')}</div>`,
           )
           .join('')}`
      : ''
  }

  ${
    r.candidates.length
      ? `<h2>Appendix A — reported, not validated</h2>
         <p>These were observed and are <strong>not findings</strong>. They are recorded so the next engagement does not spend its budget re-finding them, and so a reader can see what was considered.</p>
         <ul>${r.candidates.map((f) => `<li><strong>${esc(f.title)}</strong> — <code>${esc(f.target)}</code> · ${SEV_LABEL[f.severity]} claimed · ${esc(f.technique)}</li>`).join('')}</ul>`
      : ''
  }
  ${
    r.dropped.length
      ? `<h2>Appendix B — looked at and ruled out</h2>
         <ul>${r.dropped.map((f) => `<li><strong>${esc(f.title)}</strong> — <code>${esc(f.target)}</code>${f.droppedWhy ? ` — ${esc(f.droppedWhy)}` : ''}</li>`).join('')}</ul>`
      : ''
  }

  <footer>Generated by NeuroSploit on ${stamp(r.generatedAt)} · engagement <code>${esc(r.engagement.id)}</code></footer>
</main></body></html>`;
}

// ---------------------------------------------------------------- Typst → PDF

/**
 * A Typst string literal, for an argument position: `#text(size: 9pt, <here>)`.
 */
const tq = (s: string) => `"${s.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;

/**
 * The same string, for a *content* position — inside `[ … ]` or at the top level of the document.
 *
 * Typst content is markup: `_` is emphasis, `*` is bold, `@` is a reference, `#` is code. Dropping a
 * finding title or an engagement id in raw means the document is parsed differently depending on
 * what somebody called their host, and `Run run_w0PJyV4fVyH_ (no authorization on file)` fails to
 * compile at all — two underscores open an emphasis span that never closes.
 *
 * `#(" … ")` is a string expression, which Typst renders as the characters it contains and nothing
 * else. Every piece of data in this document goes in that way; only the template itself is markup.
 */
const tc = (s: string) => `#(${tq(s)})`;

const traw = (s: string) => s.replace(/\\/g, '\\\\').replace(/"/g, '\\"');

export function toTypst(r: Report): string {
  // Prose goes in as a string too: a finding's summary is as likely to contain an underscore or an
  // asterisk as anything else, and it is not markup the author wrote — it is data.
  const block = (title: string, body: string) =>
    body.trim() ? `#field(${tq(title)})\n${tc(body.trim())}\n\n` : '';
  const code = (title: string, body: string) =>
    body.trim() ? `#field(${tq(title)})\n#codeblock(${tq(traw(body))})\n\n` : '';

  const findings = r.findings
    .map((f, i) => {
      return `#finding(
  ref: ${tq(findingRef(i))},
  title: ${tq(f.title)},
  severity: ${tq(SEV_LABEL[f.severity])},
  target: ${tq(f.target)},
  class: ${tq(f.technique + (f.cwe ? ` (${f.cwe})` : ''))},
)

${block('Description', f.summary)}${code('Evidence', f.evidence)}${code('Reproduction', f.reproduction)}${code('Proof of concept', f.poc)}${block('Impact', f.impact)}${block('Remediation', f.remediation)}`;
    })
    .join('\n');

  const paths = r.provenPaths
    .map((hops, i) => {
      const line = [tq(hops[0].from), ...hops.flatMap((h) => [tq(h.technique), tq(h.to)])].join(', ');
      return `#attackpath(${i + 1}, (${line}))`;
    })
    .join('\n');

  /*
   * The template is written out with the document rather than kept as a file on disk.
   *
   * One thing to ship, nothing to find at runtime, and no way for a report to be rendered against a
   * template that moved. It is regular Typst: `typst compile` on the result produces the PDF, and a
   * person who wants a different house style edits this function.
   */
  return `#set document(title: ${tq(r.engagement.name + ' — penetration test report')}, author: ${tq(r.author.name)})
#set page(
  paper: "a4",
  margin: (x: 2.2cm, y: 2.4cm),
  header: context {
    if counter(page).get().first() > 1 [
      #set text(8pt, fill: rgb("#6b7280"))
      ${tc(r.engagement.name)} #h(1fr) Confidential
    ]
  },
  footer: context [
    #set text(8pt, fill: rgb("#6b7280"))
    NeuroSploit #h(1fr) #counter(page).display("1 of 1", both: true)
  ],
)
#set text(font: ("Helvetica Neue", "Helvetica", "Arial", "DejaVu Sans"), size: 10pt, lang: "en")
#set par(justify: false, leading: 0.68em)
#show heading.where(level: 1): it => block(above: 1.6em, below: 0.7em)[
  #set text(15pt, weight: "bold")
  #it.body
  #v(-0.35em)
  #line(length: 100%, stroke: 0.5pt + rgb("#dcdfe4"))
]
#show heading.where(level: 2): it => block(above: 1.2em, below: 0.45em)[#set text(11.5pt, weight: "bold"); #it.body]
#show heading.where(level: 3): it => block(above: 0.9em, below: 0.25em)[
  #set text(8pt, weight: "bold", fill: rgb("#5d636e"))
  #upper(it.body)
]
#show raw: set text(font: ("SF Mono", "Menlo", "DejaVu Sans Mono"), size: 8.2pt)

#let field(name) = heading(level: 3, name)
#let codeblock(body) = block(
  width: 100%, fill: rgb("#f7f8fa"), stroke: 0.5pt + rgb("#dcdfe4"),
  radius: 3pt, inset: 7pt, breakable: true,
)[#raw(body)]

#let sevcolor(s) = if s == "Critical" or s == "High" { rgb("#b3261e") } else if s == "Medium" { rgb("#8a5a00") } else { rgb("#5d636e") }

#let finding(ref: "", title: "", severity: "", target: "", class: "") = block(above: 1.5em, below: 0.5em, breakable: false)[
  #heading(level: 2)[#text(fill: rgb("#8b919c"), font: ("SF Mono", "Menlo"), size: 9pt)[#ref] #h(0.4em) #title]
  #block(above: 0.4em)[
    #set text(8.5pt)
    #box(stroke: 0.6pt + sevcolor(severity), radius: 2pt, inset: (x: 4pt, y: 1.5pt))[
      #text(fill: sevcolor(severity), weight: "bold", size: 7.5pt)[#upper(severity)]
    ]
    #h(0.6em) #text(fill: rgb("#5d636e"))[Affected] #h(0.25em) #raw(target)
    #h(0.6em) #text(fill: rgb("#5d636e"))[Class] #h(0.25em) #class
  ]
]

#let attackpath(n, parts) = block(
  width: 100%, fill: rgb("#f7f8fa"), stroke: 0.5pt + rgb("#dcdfe4"),
  radius: 3pt, inset: 7pt, above: 0.6em,
)[
  #text(weight: "bold", size: 9pt)[Path #n]
  #linebreak()
  #set text(8.5pt)
  #for (i, p) in parts.enumerate() {
    if calc.rem(i, 2) == 0 { raw(p) } else { text(fill: rgb("#5d636e"))[ #sym.arrow.r #p #sym.arrow.r ] }
  }
]

// ---------------------------------------------------------------- cover

#v(1.5cm)
#text(20pt, weight: "bold", ${tq(r.engagement.name)})
#v(0.2cm)
#text(12pt, fill: rgb("#5d636e"))[Penetration test report]
#v(0.8cm)
#block[
  #set text(9.5pt)
  #grid(columns: (auto, 1fr), gutter: 0.8em,
    text(fill: rgb("#5d636e"))[Prepared by], [${tc(r.author.name + (r.author.email ? ` (${r.author.email})` : ''))}],
    text(fill: rgb("#5d636e"))[Date], [${date(r.generatedAt)}],
    text(fill: rgb("#5d636e"))[Engagement], raw(${tq(r.engagement.id)}),
  )
]
#v(0.6cm)
#block(width: 100%, fill: rgb("#fdf3f2"), stroke: (left: 2pt + rgb("#b3261e")), inset: 8pt)[
  #set text(9pt)
  Confidential. This document describes weaknesses in a live system and is for the recipient only.
]

= Authorization
${
  r.authorization
    ? `#grid(columns: (auto, 1fr), gutter: 0.7em,
  text(fill: rgb("#5d636e"), size: 9.5pt)[Authorized by], text(9.5pt)[${tc(r.authorization.by)}],
  text(fill: rgb("#5d636e"), size: 9.5pt)[Reference], text(9.5pt)[${tc(r.authorization.ref)}],
  text(fill: rgb("#5d636e"), size: 9.5pt)[Window], text(9.5pt)[${tc(`${date(r.authorization.from)} to ${date(r.authorization.until)}`)}],
${r.authorization.letter ? `  text(fill: rgb("#5d636e"), size: 9.5pt)[Letter on file], text(9.5pt)[${tc(r.authorization.letter.name)}],\n` : ''})`
    : `#text(9.5pt, style: "italic")[No authorization is on record for this engagement. The testing described here was carried out on an instance configured not to require one; the reader should establish, separately, that it was permitted.]`
}

= Scope
== In scope
${(r.scope.inScope.length ? r.scope.inScope : ['not recorded']).map((x) => `- #raw(${tq(x)})`).join('\n')}
${
  r.scope.outOfScope.length
    ? `\n== Explicitly out of scope\nNothing here was touched, and no approval could have permitted it.\n\n${r.scope.outOfScope.map((x) => `- #raw(${tq(x)})`).join('\n')}\n`
    : ''
}
${r.engagement.objective ? `\n== Objective\n${tc(r.engagement.objective)}\n` : ''}

= Summary
${tc(overview(r))}

#v(0.4em)
#table(
  columns: (auto, auto),
  align: (left, right),
  stroke: 0.5pt + rgb("#dcdfe4"),
  inset: 6pt,
  table.header(text(weight: "bold", size: 9pt)[Severity], text(weight: "bold", size: 9pt)[${SEV_HEAD(r)}]),
${SEV_ORDER.map((sv) => `  text(9pt)[${SEV_LABEL[sv]}], text(9pt)[${r.tally.bySeverity[sv]}],`).join('\n')}
)

= Findings
${r.proof ? '' : '#text(9.5pt, style: "italic")[The proof rules were off: these were reported, not proved. Each is below exactly as the work recorded it.]\n'}
${r.findings.length ? findings : `#text(9.5pt, style: "italic")[${NOTHING(r)}]`}

${
  r.provenPaths.length
    ? `= Attack paths\nEach hop below was demonstrated. A route is worth more than the sum of its findings: it is what an attacker actually does with them.\n\n${paths}\n`
    : ''
}
${
  r.candidates.length
    ? `= Appendix A — reported, not validated\nThese were observed and are *not findings*. They are recorded so the next engagement does not spend its budget re-finding them, and so a reader can see what was considered.\n\n${r.candidates.map((f) => `- ${tc(f.title)} — #raw(${tq(f.target)}) · ${SEV_LABEL[f.severity]} claimed · ${tc(f.technique)}`).join('\n')}\n`
    : ''
}
${
  r.dropped.length
    ? `= Appendix B — looked at and ruled out\n${r.dropped.map((f) => `- ${tc(f.title)} — #raw(${tq(f.target)})${f.droppedWhy ? ` — ${tc(f.droppedWhy)}` : ''}`).join('\n')}\n`
    : ''
}
`;
}

/**
 * Compile the Typst source to a PDF.
 *
 * Typst is not bundled, and that is a deliberate limit rather than an oversight: it is a 30 MB
 * binary, the other three formats need nothing, and an instance that never exports a PDF should not
 * carry it. When it is missing the caller gets a message naming the one command that fixes it — not
 * a silent fallback to a worse PDF, which would leave somebody wondering why their report looks
 * different on one machine.
 */
export async function toPdf(r: Report): Promise<Buffer> {
  const bin = process.env.NEUROSPLOIT_TYPST?.trim() || 'typst';
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ns-report-'));
  const src = path.join(dir, 'report.typ');
  const out = path.join(dir, 'report.pdf');
  try {
    fs.writeFileSync(src, toTypst(r), 'utf8');
    await run(bin, ['compile', '--root', dir, src, out], { timeout: 60_000 });
    return fs.readFileSync(out);
  } catch (err: any) {
    if (err?.code === 'ENOENT')
      throw new ReportError(
        'PDF export needs Typst, and it is not on this machine. Install it (brew install typst, or see typst.app) or point NEUROSPLOIT_TYPST at the binary. The other three formats need nothing.',
      );
    const why = String(err?.stderr || err?.message || err).trim().split('\n').slice(0, 4).join('\n');
    throw new ReportError(`Typst could not compile the report:\n${why}`);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
  }
}

/**
 * Write the engagement's report into a run's files, as Markdown and as JSON.
 *
 * A report that exists only behind a download button on the engagement page is a report nobody reads:
 * the operator finishes a run, looks at what it produced, and the document the run was for is not
 * among it. So each run that filed anything leaves the report beside its other files, at the state the
 * engagement was in when that run ended.
 *
 * Both formats, because they answer to different readers — the Markdown is the one a person opens in
 * the viewer, the JSON is the one the next pipeline parses — and writing one without the other invites
 * somebody to reconstruct the other by hand.
 *
 * It never throws. This is called while a run is being torn down, and a report that could not be
 * written is not a reason to fail a run that has already done its work.
 */
export async function saveWithRun(userId: string, engagementId: string, runId: string): Promise<string[]> {
  try {
    const r = await gather(userId, engagementId);
    // Nothing was found and nothing was tried: a file saying so is noise in every run that recons and stops.
    if (!r.findings.length && !r.candidates.length && !r.dropped.length && !r.provenPaths.length) return [];
    const dir = path.join(ARTIFACT_DIR, runId, 'report');
    fs.mkdirSync(dir, { recursive: true });
    const written: string[] = [];
    for (const [ext, body] of [['md', toMarkdown(r)], ['json', toJson(r)]] as const) {
      const file = path.join(dir, filename(r, ext));
      fs.writeFileSync(file, body);
      if (registerArtifact({ userId, runId, file, name: `report/${filename(r, ext)}`, source: 'report' })) written.push(file);
    }
    return written;
  } catch {
    return [];
  }
}

/** A filename a person can find again: the engagement, the date, the format. */
export function filename(r: Report, ext: string): string {
  const slug = r.engagement.name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 48) || 'engagement';
  return `${slug}-${date(r.generatedAt)}.${ext}`;
}
