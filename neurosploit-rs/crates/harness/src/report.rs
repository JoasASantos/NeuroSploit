use crate::types::Finding;
use std::path::{Path, PathBuf};

/// Engagement metadata for the report: names the ASSET (product + stack), not just
/// the URL. Read from `meta.json` written by the pipeline after the probe.
#[derive(Default, Clone, serde::Deserialize)]
pub struct EngagementMeta {
    #[serde(default)] pub target: String,
    #[serde(default)] pub asset: String,
    #[serde(default)] pub title: String,
    #[serde(default)] pub tech: Vec<String>,
    #[serde(default)] pub server: String,
    #[serde(default)] pub status: u16,
}

/// Read `<dir>/meta.json` if present (best-effort).
pub fn read_meta(dir: &Path) -> EngagementMeta {
    std::fs::read_to_string(dir.join("meta.json")).ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}


/// The blank, structured Typst template (rendering logic). Data (`meta`,
/// `findings`) is prepended by `typst_report` to make a self-contained file.
const TYPST_TEMPLATE: &str = include_str!("../../../templates/report.typ");

fn sev_rank(s: &str) -> u8 {
    match s {
        "Critical" => 0,
        "High" => 1,
        "Medium" => 2,
        "Low" => 3,
        _ => 4,
    }
}

fn sev_color(s: &str) -> &'static str {
    match s {
        "Critical" => "#c0392b",
        "High" => "#e67e22",
        "Medium" => "#f1c40f",
        "Low" => "#3498db",
        _ => "#7f8c8d",
    }
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

/// Render an HTML report for the validated findings — same design language as
/// the Typst PDF template (`templates/report.typ`): violet brand accent,
/// severity-colored left-border finding cards, a 5-box executive-summary
/// grid, and a vulnerability summary table. No attack-path/kill-chain
/// section — that lives in the interactive web console's live graph instead.
pub fn html(target: &str, findings: &[Finding], meta: &EngagementMeta) -> String {
    html_with_pocs(target, findings, meta, &[])
}

/// As [`html`], but told which scripts exist in the run's `pocs/` directory so
/// each finding can link the ones it cites.
/// Render a compliance-mapping section (one table per framework) and splice it
/// into a finished report just before `</body>`. Kept separate from
/// `html_with_pocs` so the base report has no notion of compliance and callers
/// opt in only when frameworks were requested.
pub fn with_compliance(html: String, findings: &[Finding], frameworks: &[String]) -> String {
    let mut section = String::new();
    for name in frameworks {
        let Some(fw) = crate::compliance::Framework::parse(name) else { continue };
        let r = crate::compliance::map_findings(findings, fw, true);
        section.push_str(&format!(
            "<h2>Compliance — {}</h2><p class=m style=\"font-style:italic\">{}</p>",
            esc(&r.framework_title), esc(&r.disclaimer())
        ));
        if r.controls_with_gaps.is_empty() {
            section.push_str("<p>No confirmed finding mapped to a control in this framework. This is not evidence of compliance — only that this engagement found no gap here.</p>");
            continue;
        }
        section.push_str("<table class=fieldgrid><tr><th>Control</th><th>Requirement</th><th>Severity</th><th>Findings</th></tr>");
        for g in &r.controls_with_gaps {
            section.push_str(&format!(
                "<tr><td><b>{}</b></td><td>{}</td><td>{}</td><td>{}</td></tr>",
                esc(&g.control.id), esc(&g.control.requirement), esc(&g.max_severity), g.finding_ids.len()
            ));
        }
        section.push_str("</table>");
    }
    if section.is_empty() {
        return html;
    }
    html.replacen("<p class=footer>", &format!("{section}<p class=footer>"), 1)
}

/// Stylesheet of the HTML report. Kept out of the `format!` call so it can be
/// written as plain CSS (no doubled braces). Light by default, dark when the
/// reader's system asks for it, and a print layout for "Save as PDF".
const REPORT_CSS: &str = r#"
:root{--bg:#f6f6f8;--card:#fff;--line:#e7e7ec;--text:#0f0f14;--dim:#565664;--faint:#8a8a98;--accent:#5b4cf0;--soft:#efedfe;--code:#0f1117;--codefg:#dfe6f3;color-scheme:light dark}
@media (prefers-color-scheme:dark){:root{--bg:#09090b;--card:#111114;--line:#24242a;--text:#ededf0;--dim:#a1a1ad;--faint:#6c6c78;--accent:#8b7dff;--soft:#1b1835;--code:#0b0b0e}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:14px/1.65 Inter,ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;-webkit-font-smoothing:antialiased}
a{color:var(--accent);text-decoration:none}a:hover{text-decoration:underline}
code,pre{font-family:"JetBrains Mono",ui-monospace,Menlo,Consolas,monospace}
.wrap{max-width:920px;margin:0 auto;padding:40px 24px 64px}
.cover{background:var(--card);border:1px solid var(--line);border-radius:18px;padding:28px 30px;margin-bottom:20px}
.brand{display:flex;align-items:center;gap:10px;font-weight:700;letter-spacing:-.01em;font-size:14px}
.brand .b{color:var(--accent)}
.brand .tag{margin-left:auto;font-size:11px;font-weight:600;color:var(--faint);border:1px solid var(--line);border-radius:99px;padding:2px 10px;text-transform:uppercase;letter-spacing:.06em}
h1{font-size:30px;line-height:1.15;letter-spacing:-.03em;margin:22px 0 4px}
.sub{color:var(--dim);margin:0 0 20px;font-family:"JetBrains Mono",ui-monospace,monospace;font-size:13px;word-break:break-all}
table.assettbl{border-collapse:collapse;width:100%;font-size:13px}
table.assettbl td{padding:7px 0;border-top:1px solid var(--line);vertical-align:top}
table.assettbl td:first-child{color:var(--faint);width:150px}
h2{font-size:12px;text-transform:uppercase;letter-spacing:.08em;color:var(--faint);margin:34px 0 12px;font-weight:700}
.panel{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:18px 20px}
.sevbar{display:flex;height:10px;border-radius:99px;overflow:hidden;background:var(--line);margin:4px 0 14px}
.sevbar span{display:block;height:100%}
.summary-grid{display:grid;grid-template-columns:repeat(5,1fr);gap:10px}
.sumbox{border:1px solid var(--line);border-radius:12px;padding:12px 10px;position:relative;overflow:hidden;background:var(--card)}
.sumbox::before{content:"";position:absolute;left:0;top:0;bottom:0;width:3px;background:var(--sc)}
.sumn{font-size:26px;font-weight:750;letter-spacing:-.03em;line-height:1.1}
.suml{font-size:10.5px;letter-spacing:.06em;color:var(--faint);font-weight:650;margin-top:2px}
.sumbox.zero .sumn{color:var(--faint)}
table.kc{border-collapse:separate;border-spacing:0;width:100%;font-size:13px;background:var(--card);border:1px solid var(--line);border-radius:14px;overflow:hidden}
table.kc th,table.kc td{padding:10px 14px;text-align:left;border-bottom:1px solid var(--line);vertical-align:top}
table.kc tr:last-child td{border-bottom:none}
table.kc th{color:var(--faint);font-size:11px;font-weight:650;text-transform:uppercase;letter-spacing:.05em;background:color-mix(in srgb,var(--line) 35%,var(--card))}
table.kc td:first-child{color:var(--faint);width:36px;font-variant-numeric:tabular-nums}
table.kc a{color:var(--text);font-weight:550}
.sev{display:inline-flex;align-items:center;gap:6px;color:#fff;border-radius:6px;padding:2px 8px;font-size:11px;font-weight:700;letter-spacing:.02em;text-transform:capitalize;white-space:nowrap}
.st-ok{color:#16a34a;font-weight:600}.st-review{color:#9333ea;font-weight:600}
.finding{background:var(--card);border:1px solid var(--line);border-radius:16px;padding:22px 24px;margin:14px 0;position:relative;overflow:hidden;break-inside:avoid-page}
.finding::before{content:"";position:absolute;left:0;top:0;right:0;height:3px;background:var(--sc,#999)}
.finding h3{margin:0 0 14px;font-size:17px;letter-spacing:-.015em;line-height:1.35;display:flex;gap:10px;align-items:baseline;flex-wrap:wrap}
.finding h3 .num{color:var(--faint);font-weight:600;font-variant-numeric:tabular-nums}
table.fieldgrid{border-collapse:collapse;width:100%;font-size:12.5px;margin:0 0 6px;background:color-mix(in srgb,var(--line) 25%,var(--card));border-radius:10px;overflow:hidden}
table.fieldgrid td{padding:6px 12px;border-bottom:1px solid var(--line);word-break:break-word}
table.fieldgrid tr:last-child td{border-bottom:none}
.fk{color:var(--faint);white-space:nowrap;width:1%;font-weight:550}
h4{margin:20px 0 6px;font-size:11px;text-transform:uppercase;letter-spacing:.07em;color:var(--accent);font-weight:700}
p{margin:0 0 8px}.finding p,.finding td,.finding li{overflow-wrap:anywhere}.where{font-family:"JetBrains Mono",ui-monospace,monospace;font-size:12.5px;word-break:break-all}
pre{background:var(--code);color:var(--codefg);padding:12px 14px;border-radius:10px;overflow:auto;font-size:12px;line-height:1.55;white-space:pre-wrap;word-break:break-word;margin:6px 0}
ol.steps{padding-left:20px;margin:6px 0}ol.steps li{margin:6px 0}ol.steps pre{margin:4px 0}
.m{font-size:12.5px;border-radius:10px;padding:10px 12px;margin:10px 0;background:color-mix(in srgb,#9333ea 10%,var(--card));border:1px solid color-mix(in srgb,#9333ea 30%,var(--line))}
.hint{color:var(--faint);font-size:12.5px}
.shots{display:flex;flex-wrap:wrap;gap:12px;margin:6px 0}
.shot{margin:0;max-width:100%}.shot img{max-width:100%;border:1px solid var(--line);border-radius:10px;display:block}
.shot figcaption{color:var(--faint);font-size:11px;margin-top:4px;font-family:ui-monospace,Menlo,monospace}
.precond{background:color-mix(in srgb,#eab308 10%,var(--card));border:1px solid color-mix(in srgb,#eab308 35%,var(--line));border-radius:10px;padding:10px 12px;margin:10px 0;font-size:12.5px}
.empty{background:var(--card);border:1px dashed var(--line);border-radius:14px;padding:28px;text-align:center;color:var(--dim)}
.footer{color:var(--faint);font-size:11.5px;margin-top:40px;border-top:1px solid var(--line);padding-top:14px}
ol.pathsteps{list-style:none;padding:0;margin:8px 0 0;counter-reset:ps}
ol.pathsteps li{position:relative;padding:8px 0 8px 34px;border-left:2px solid var(--line);margin-left:10px;counter-increment:ps}
ol.pathsteps li::before{content:counter(ps);position:absolute;left:-12px;top:7px;width:22px;height:22px;border-radius:50%;background:var(--card);border:2px solid var(--sc);font-size:11px;font-weight:700;display:grid;place-items:center}
.pk{font-size:10.5px;font-weight:700;text-transform:uppercase;letter-spacing:.05em;color:var(--accent);background:var(--soft);border-radius:5px;padding:1px 6px;margin-right:6px}
.st-rej{color:#dc2626;font-weight:600}
.vec{font-family:"JetBrains Mono",ui-monospace,monospace;font-size:10.5px;color:var(--faint);margin-top:2px;word-break:break-all}
.caveat{font-size:12.5px;border-radius:10px;padding:10px 12px;margin:10px 0;background:color-mix(in srgb,#eab308 10%,var(--card));border:1px solid color-mix(in srgb,#eab308 35%,var(--line))}
ol.receipts{list-style:none;padding:0;margin:6px 0;display:flex;flex-direction:column;gap:6px}
ol.receipts li{display:flex;gap:10px;align-items:flex-start}
ol.receipts code{flex:1;font-size:11.5px;background:color-mix(in srgb,var(--line) 30%,var(--card));border:1px solid var(--line);border-radius:8px;padding:6px 9px;overflow-wrap:anywhere;white-space:pre-wrap}
.eid{flex:none;font-size:10.5px;font-weight:700;color:var(--accent);background:var(--soft);border-radius:5px;padding:2px 6px;margin-top:4px;font-family:"JetBrains Mono",ui-monospace,monospace}
.codebox{border:1px solid var(--line);border-radius:10px;overflow:hidden;margin:6px 0}
.codehead{font-family:"JetBrains Mono",ui-monospace,monospace;font-size:11.5px;padding:7px 12px;background:color-mix(in srgb,var(--line) 35%,var(--card));border-bottom:1px solid var(--line);color:var(--dim)}
pre.code{margin:0;border-radius:0;background:#1e1e1e;color:#d4d4d4;font-size:12px;line-height:1.6}
pre.code .tk{color:#569cd6}pre.code .ts{color:#ce9178}pre.code .tc{color:#6a9955;font-style:italic}pre.code .tn{color:#b5cea8}pre.code .td{color:#c586c0}
.step-t{font-weight:600;font-size:13px;margin:2px 0 4px}
.toplink{position:fixed;right:20px;bottom:20px;background:var(--card);border:1px solid var(--line);border-radius:99px;padding:6px 12px;font-size:12px;box-shadow:0 8px 24px -10px rgba(0,0,0,.3)}
@media (max-width:640px){.summary-grid{grid-template-columns:repeat(3,1fr)}h1{font-size:24px}.cover,.finding{padding:18px}.wrap{padding:20px 14px 48px}}
@media print{:root{--bg:#fff;--card:#fff;--line:#ddd;--text:#111;--dim:#444;--faint:#777;--accent:#4b3fd1;--code:#f4f4f6;--codefg:#111}
 body{font-size:11.5px}.wrap{max-width:none;padding:0}.toplink{display:none}.cover{border:none;padding:0 0 18px;border-bottom:2px solid var(--accent);border-radius:0}
 .finding{break-inside:auto;border-radius:8px}h2{break-after:avoid}pre{white-space:pre-wrap}a{color:inherit}}
"#;

pub fn html_with_pocs(target: &str, findings: &[Finding], meta: &EngagementMeta, available_pocs: &[String]) -> String {
    let available_pocs = available_pocs.to_vec();
    let mut sorted = findings.to_vec();
    sorted.sort_by_key(|f| sev_rank(&f.severity));

    let mut counts: std::collections::BTreeMap<&str, usize> = Default::default();
    let mut review_counts: std::collections::BTreeMap<&str, usize> = Default::default();
    for f in &sorted {
        if !needs_review(f) { *counts.entry(f.severity.as_str()).or_default() += 1; }
        else { *review_counts.entry(f.severity.as_str()).or_default() += 1; }
    }
    // Executive-summary grid: always all 5 severities, zero-count included —
    // matches the Typst template's #grid(columns: 5, ...) exactly.
    let summary_grid: String = ["Critical", "High", "Medium", "Low", "Info"]
        .iter()
        .map(|s| format!(
            "<div class=\"sumbox{}\" style=--sc:{}><div class=sumn>{}</div><div class=suml>{}</div></div>",
            if counts.get(*s).copied().unwrap_or(0) == 0 { " zero" } else { "" },
            sev_color(s), counts.get(*s).copied().unwrap_or(0), s.to_uppercase()
        ))
        .collect();

    // One stacked bar: the shape of the risk at a glance.
    let confirmed_total: usize = counts.values().sum();
    let sevbar: String = if confirmed_total == 0 { String::new() } else {
        ["Critical", "High", "Medium", "Low", "Info"].iter()
            .filter_map(|s| counts.get(*s).copied().filter(|n| *n > 0).map(|n| format!(
                "<span style=\"width:{:.2}%;background:{}\" title=\"{} {}\"></span>",
                n as f64 * 100.0 / confirmed_total as f64, sev_color(s), n, s)))
            .collect()
    };

    // Vulnerability summary table — numbered, title, severity badge, status, OWASP.
    let vuln_summary: String = if sorted.is_empty() {
        String::new()
    } else {
        let rows: String = sorted.iter().enumerate().map(|(i, f)| format!(
            "<tr><td>{}</td><td><a href=\"#f{}\">{}</a></td><td><span class=sev style=background:{}>{}</span></td>\
             <td>{}</td><td>{}</td></tr>",
            i + 1, i + 1, esc(&f.title), sev_color(&f.severity), esc(&f.severity),
            status_html(f).to_string(),
            esc(&f.owasp),
        )).collect();
        format!(
            "<h2>Findings index</h2>\
             <table class=kc><tr><th>#</th><th>Vulnerability</th><th>Severity</th><th>Status</th><th>OWASP</th></tr>{rows}</table>"
        )
    };

    // Attack paths: the chained view, ahead of the per-finding detail because
    // that is the order the question is asked in — what was the route, then
    // what were the individual holes.
    let paths_section = attack_paths_html(target, findings);

    let rows: String = sorted
        .iter()
        .enumerate()
        .map(|(i, f)| {
            format!(
                "<section class=finding id=f{i} style=--sc:{sevc}>\
                 <h3><span class=sev style=background:{sevc}>{sev}</span><span class=num>{i}.</span> {title}{review}</h3>\
                 <table class=fieldgrid>\
                   <tr><td class=fk>Status</td><td>{status}</td><td class=fk>CVSS</td><td>{cvss}</td></tr>\
                   <tr><td class=fk>Classification</td><td>{owaspcwe}</td><td class=fk>Confidence</td><td>{confline}</td></tr>\
                   {aff_ep_row}\
                   <tr><td class=fk>Validation</td><td>{val_level}{det_method}</td><td class=fk>Agent</td><td>{agent}</td></tr>\
                   {authrow}\
                 </table>\
                 {preconditions}\
                 {reviewnote}\
                 {where_block}\
                 {impact}\
                 <h4>How to fix it</h4><p>{remediation}</p>\
                 <h4>{steps_title}</h4>{steps}\
                 {payloadblock}\
                 {evidence_block}{shots}\
                 {scripts}</section>",
                sevc = sev_color(&f.severity), sev = esc(&f.severity), i = i + 1, title = esc(&f.title),
                agent = esc(&f.agent),
                owaspcwe = [esc(&f.owasp), esc(&f.cwe)].into_iter().filter(|s| !s.is_empty()).collect::<Vec<_>>().join(" · "),
                confline = {
                    let pct = format!("<b>{:.0}%</b>", (f.confidence * 100.0).clamp(0.0, 100.0));
                    let votes = f.votes.replace("receipt_missing", "no wire receipt").replace('·', "·");
                    if votes.trim().is_empty() { pct } else { format!("{pct} · votes {}", esc(votes.trim())) }
                },
                cvss = cvss_html(&f.cvss),
                aff_ep_row = {
                    let kind = finding_kind(f);
                    let ep = if !f.affected_endpoint.is_empty() { f.affected_endpoint.clone() } else { location_line(f) };
                    if ep.trim().is_empty() { String::new() }
                    else { format!("<tr><td class=fk>{}</td><td colspan=3><code>{}</code></td></tr>", kind.location_label(), esc(&ep)) }
                },
                where_block = {
                    let kind = finding_kind(f);
                    if kind == TestKind::Code {
                        let code = f.evidence.split("\nPoC:").next().unwrap_or("").trim();
                        let loc = location_line(f);
                        if code.is_empty() { format!("<h4>Where the problem is</h4><p class=where>{}</p>", esc(&loc)) }
                        else { format!("<h4>Vulnerable code</h4><div class=codebox><div class=codehead>{}</div><pre class=code>{}</pre></div>", esc(&loc), highlight_code(code, &loc)) }
                    } else {
                        format!("<h4>Where the problem is</h4><p class=where>{}</p>", esc(&location_line(f)))
                    }
                },
                steps_title = match finding_kind(f) {
                    TestKind::Code => "How to verify",
                    TestKind::Infra => "Reproduce — commands",
                    TestKind::Ai => "Reproduce the prompt",
                    TestKind::Mobile => "Reproduce on the device",
                    TestKind::Cloud => "Reproduce — cloud CLI",
                    TestKind::Web => "Proof of concept — requests",
                },
                evidence_block = match finding_kind(f) {
                    // For code the vulnerable snippet above is the evidence.
                    TestKind::Code => String::new(),
                    TestKind::Ai => format!("<h4>Model response</h4><pre>{}</pre>", esc(&technical_evidence(f))),
                    _ => format!("<h4>Technical evidence</h4><pre>{}</pre>", esc(&technical_evidence(f))),
                },
                val_level = {
                    let vl = if !f.validation_level.is_empty() { &f.validation_level }
                        else if f.validated && !f.votes.is_empty() { "L2 — AI Consensus" }
                        else if f.validated { "L1 — Source Detection" }
                        else { "Unconfirmed" };
                    esc(vl)
                },
                det_method = if f.detection_method.is_empty() { String::new() } else { format!(" · {}", esc(&f.detection_method)) },
                preconditions = if f.preconditions_checked.is_empty() { String::new() }
                    else { format!("<div class=precond><strong>Security preconditions checked:</strong> {}</div>", esc(&f.preconditions_checked)) },
                steps = {
                    // Numbered, pasteable commands. A reader who cannot
                    // reproduce a finding has to take it on faith, and a report
                    // that must be believed is worth less than one that can be
                    // checked.
                    let items: String = repro_steps(f).iter()
                        .map(|st| {
                            let (head, rest) = st.split_once('\n').unwrap_or((st.as_str(), ""));
                            let rest = rest.trim();
                            format!("<li><div class=step-t>{}</div>{}</li>", esc(head.trim_end_matches(':')),
                                if rest.is_empty() { String::new() } else { format!("<pre class=step>{}</pre>", esc(rest)) })
                        })
                        .collect();
                    format!("<ol class=steps>{items}</ol>")
                },
                payloadblock = if f.payload.trim().is_empty() || repro_steps(f).join("\n").contains(f.payload.trim().get(..60.min(f.payload.trim().len())).unwrap_or("")) { String::new() } else {
                    format!("<h4>Payload</h4><pre class=payload>{}</pre>", esc(f.payload.trim()))
                },
                scripts = {
                    let names = poc_scripts(f, &available_pocs);
                    if names.is_empty() { String::new() } else {
                        let items: String = names.iter()
                            .map(|n| format!("<li><a href=\"pocs/{n}\"><code>pocs/{n}</code></a></li>", n = esc(n)))
                            .collect();
                        format!("<h4>Runnable script (extra)</h4><p class=hint>The steps above are the proof; this script automates them.</p><ul class=pocs>{items}</ul>")
                    }
                },
                impact = impact_html(&f.impact, finding_kind(f) != TestKind::Code), remediation = esc(&f.remediation),
                status = status_html(f),
                shots = if f.screenshots.is_empty() { String::new() } else {
                    let imgs: String = f.screenshots.iter()
                        .map(|p| format!("<figure class=shot><img src=\"{}\" alt=\"proof for {}\"><figcaption>{}</figcaption></figure>",
                            esc(p), esc(&f.title), esc(p))).collect();
                    format!("<h4>Proof screenshots</h4><div class=shots>{imgs}</div>")
                },
                review = "",
                reviewnote = if needs_review(f) && !f.review_reason.is_empty() {
                    format!("<div class=m><strong>{}</strong> {}</div>",
                        if f.review_status == "rejected" { "Why validation rejected it:" } else { "Why it needs review:" },
                        esc(&f.review_reason))
                } else { String::new() },
                authrow = {
                    if f.auth_context.is_empty() && f.account.is_empty() { String::new() }
                    else {
                        let ac = if f.auth_context.is_empty() { "—".to_string() } else { esc(&f.auth_context) };
                        let acct = if f.account.is_empty() { String::new() } else { format!(" · {}", esc(&f.account)) };
                        format!("<tr><td class=fk>Auth context</td><td colspan=3>{ac}{acct}</td></tr>")
                    }
                },
            )
        })
        .collect();
    let body = if rows.is_empty() {
        "<div class=empty><strong>No validated findings.</strong><br>Nothing in this engagement passed validation.</div>".to_string()
    } else {
        rows
    };

    format!(
        "<!DOCTYPE html><html lang=en><head><meta charset=utf-8><meta name=viewport content=\"width=device-width,initial-scale=1\">\
         <title>Pentest report — {t}</title><style>{css}</style></head><body><div class=wrap id=top>\
         <header class=cover>\
           <div class=brand><span><span class=b>Neuro</span>Sploit</span><span class=tag>Penetration test report</span></div>\
           <h1>{asset}</h1><p class=sub>{t}</p>\
           <table class=assettbl>\
             <tr><td>Target</td><td>{t}</td></tr>\
             {kindrow}\
             {techrow}{serverrow}\
             <tr><td>Findings</td><td><b>{n}</b> total · <b>{confirmed_total}</b> confirmed</td></tr>\
           </table>\
         </header>\
         <h2>Executive summary</h2>\
         <div class=panel><div class=sevbar>{sevbar}</div><div class=summary-grid>{summary_grid}</div>{unconfirmed}</div>\
         {paths_section}\
         {vuln_summary}\
         <h2>Findings ({n})</h2>{body}\
         <p class=footer>Authorized testing only. Confirmed findings passed multi-model voting, receipt grounding and adversarial refute; \"needs review\" items are flagged for a human.<br>NeuroSploit v{VER} · by <b>Joas A Santos</b> &amp; <b>Red Team Leaders</b><br><span style=\"font-family:ui-monospace,monospace\">{provenance}</span></p>\
         </div><a class=toplink href=#top>↑ Top</a></body></html>",
        css = REPORT_CSS, sevbar = sevbar, confirmed_total = confirmed_total,
        kindrow = engagement_kind(findings).map(|k| format!("<tr><td>Test type</td><td>{}</td></tr>", k.label())).unwrap_or_default(),
        unconfirmed = {
            let n: usize = review_counts.values().sum();
            if n == 0 { String::new() } else {
                format!("<p class=hint style=\"margin:12px 0 0\">Counts above are confirmed findings only. {n} more need review or were rejected by validation and are listed below with the reason.</p>")
            }
        },
        t = esc(target), n = sorted.len(), body = body, summary_grid = summary_grid, vuln_summary = vuln_summary,
        paths_section = paths_section,
        VER = env!("CARGO_PKG_VERSION"),
        // Which build produced this document. A report that circulates without
        // it is a report nobody can trace back to the run that made it.
        provenance = esc(&crate::provenance::Provenance::process().tag()),
        asset = esc(if meta.asset.is_empty() { "unidentified web asset" } else { &meta.asset }),
        techrow = if meta.tech.is_empty() { String::new() } else { format!("<tr><td>Technology</td><td>{}</td></tr>", esc(&meta.tech.join(", "))) },
        serverrow = if meta.server.is_empty() { String::new() } else { format!("<tr><td>Server</td><td>{}</td></tr>", esc(&meta.server)) },
    )
}

// ===== Typst report =====

// ---------------------------------------------------------------------------
// Proof of concept & technical evidence
//
// A finding is only useful if the reader can (a) find the problem, (b) see why
// it matters, (c) fix it, and (d) reproduce it without trusting us. The report
// used to print a payload blob and an evidence blob, which serves (d) badly and
// the rest not at all: "payload: ' OR 1=1--" tells a developer nothing about
// WHERE to look, and a PoC script attached as a file is a black box unless you
// run it.
//
// So the PoC is rendered as steps a person can paste, with the script offered
// as an extra artifact rather than as the proof itself.
// ---------------------------------------------------------------------------

/// Where the problem is, in one line, as precisely as the finding allows.
/// The ranked attack paths as an HTML section. Empty when nothing chained.
fn attack_paths_html(target: &str, findings: &[Finding]) -> String {
    let g = crate::attack_path::build(target, findings, &[]);
    let paths = g.paths(5);
    let real: Vec<&crate::attack_path::Path> = paths.iter().filter(|p| p.steps >= 2).collect();
    if real.is_empty() {
        return String::new();
    }
    let mut s = String::from(
        "<h2>Attack paths</h2><p class=hint>Each path is a proven sequence: a weakness yields \
         material — a credential, a token, a session, a foothold — and the next step consumes it. Links are \
         drawn only where that material could travel: host-local access stays on its host, directory and tenant \
         material moves inside its realm, credentials move anywhere.</p>",
    );
    for (i, p) in real.iter().enumerate() {
        let ends = if p.impacts.is_empty() {
            "chained impact".to_string()
        } else {
            p.impacts.iter().map(|i| i.as_str()).collect::<Vec<_>>().join(" + ")
        };
        s.push_str(&format!(
            "<section class=\"finding path\" style=--sc:#e5484d><h3><span class=num>Path {}</span> {}</h3>\
             <p class=hint>{} exploited weakness(es) · {} domain(s): {} · {} host(s)</p><ol class=pathsteps>",
            i + 1,
            esc(&ends),
            p.steps,
            p.domains.len(),
            esc(&p.domains.iter().map(|d| d.as_str()).collect::<Vec<_>>().join(", ")),
            p.hosts.len().max(1)
        ));
        for id in &p.nodes {
            let Some(n) = g.node(id) else { continue };
            if n.kind == crate::attack_path::NodeKind::Entry {
                continue;
            }
            let detail = if n.detail.is_empty() { String::new() } else { format!(" <span class=hint>({})</span>", esc(&n.detail)) };
            s.push_str(&format!(
                "<li><span class=pk>{}</span> {}{}</li>",
                esc(n.kind.as_str()),
                esc(&n.label),
                detail
            ));
        }
        s.push_str("</ol></section>");
    }
    s
}

pub fn location_line(f: &Finding) -> String {
    match (f.location.trim(), f.endpoint.trim()) {
        ("", "") => "(location not recorded)".into(),
        ("", ep) => ep.to_string(),
        (loc, "") => loc.to_string(),
        (loc, ep) if loc.contains(ep) => loc.to_string(),
        (loc, ep) => format!("{ep} — {loc}"),
    }
}

/// A curl command that reproduces the request, built from the structured
/// evidence when the agent recorded it and from the endpoint/payload otherwise.
/// Light syntax colouring for a code snippet in the HTML report (comments,
/// strings, decorators, keywords, numbers). No external dependency; good
/// enough to read a vulnerable line the way an editor shows it.
pub fn highlight_code(src: &str, file: &str) -> String {
    let lower = file.to_lowercase();
    let hash_comments = [".py", ".rb", ".sh", ".yml", ".yaml", ".toml", ".conf", ".tf", ".ps1"].iter().any(|e| lower.split(':').next().unwrap_or("").ends_with(e));
    let comment = if hash_comments { r"#[^\n]*" } else { r"//[^\n]*|/\*[\s\S]*?\*/" };
    let pattern = format!(r#"({comment})|("(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*')|(@[\w.]+)|(\b\d+(?:\.\d+)?\b)|([A-Za-z_]\w*)"#);
    let re = match regex::Regex::new(&pattern) { Ok(r) => r, Err(_) => return esc(src) };
    const KW: &[&str] = &["def", "class", "return", "if", "elif", "else", "for", "while", "in", "not", "and", "or", "import", "from", "try", "except",
        "finally", "with", "as", "raise", "lambda", "None", "True", "False", "self", "function", "const", "let", "var", "new", "this", "public",
        "private", "protected", "static", "void", "null", "true", "false", "async", "await", "func", "fn", "pub", "impl", "struct", "use", "match", "package", "throw", "catch"];
    let mut out = String::new();
    let mut last = 0;
    for c in re.captures_iter(src) {
        let m = c.get(0).unwrap();
        out.push_str(&esc(&src[last..m.start()]));
        let t = esc(m.as_str());
        let cls = if c.get(1).is_some() { "c" } else if c.get(2).is_some() { "s" } else if c.get(3).is_some() { "d" } else if c.get(4).is_some() { "n" }
            else if KW.contains(&m.as_str()) { "k" } else { "" };
        if cls.is_empty() { out.push_str(&t) } else { out.push_str(&format!("<span class=t{cls}>{t}</span>")) }
        last = m.end();
    }
    out.push_str(&esc(&src[last..]));
    out
}

/// What kind of test produced a finding. Each kind is read, reproduced and
/// reported differently: a white-box finding is a file and a line, an AD
/// finding is a host and a command, a web finding is a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TestKind { Web, Code, Infra, Mobile, Ai, Cloud }

impl TestKind {
    pub fn as_str(self) -> &'static str {
        match self { TestKind::Web => "web", TestKind::Code => "code", TestKind::Infra => "infra", TestKind::Mobile => "mobile", TestKind::Ai => "ai", TestKind::Cloud => "cloud" }
    }
    pub fn label(self) -> &'static str {
        match self {
            TestKind::Web => "Web application", TestKind::Code => "Source code review", TestKind::Infra => "Infrastructure & Active Directory",
            TestKind::Mobile => "Mobile application", TestKind::Ai => "AI / LLM application", TestKind::Cloud => "Cloud configuration",
        }
    }
    /// What the "location" of a finding is called for this kind.
    pub fn location_label(self) -> &'static str {
        match self { TestKind::Web => "Endpoint", TestKind::Code => "File", TestKind::Infra => "Host / service", TestKind::Mobile => "Component", TestKind::Ai => "Model endpoint", TestKind::Cloud => "Resource" }
    }
    fn from_str(s: &str) -> Option<Self> {
        match s.trim().to_lowercase().as_str() {
            "web" | "http" | "dast" => Some(TestKind::Web), "code" | "sast" | "whitebox" => Some(TestKind::Code),
            "infra" | "network" | "ad" | "host" => Some(TestKind::Infra), "mobile" | "android" | "ios" | "binary" => Some(TestKind::Mobile),
            "ai" | "llm" => Some(TestKind::Ai), "cloud" => Some(TestKind::Cloud), _ => None,
        }
    }
}

fn looks_like_source_path(s: &str) -> bool {
    let t = s.trim();
    if t.is_empty() || t.contains("://") || t.contains(' ') { return false; }
    let file = t.rsplit_once(':').filter(|(_, n)| n.chars().all(|c| c.is_ascii_digit()) && !n.is_empty()).map(|(f, _)| f).unwrap_or(t);
    const EXT: &[&str] = &[".py", ".js", ".ts", ".tsx", ".jsx", ".go", ".java", ".kt", ".rb", ".php", ".cs", ".rs", ".c", ".cc", ".cpp", ".h",
        ".swift", ".m", ".scala", ".sql", ".yaml", ".yml", ".json", ".xml", ".tf", ".sh", ".ps1", ".vue", ".erb", ".jsp", ".aspx", ".cshtml", ".gradle", ".toml", ".ini", ".conf", ".dockerfile"];
    let low = file.to_lowercase();
    EXT.iter().any(|e| low.ends_with(e)) || low.ends_with("dockerfile")
}

/// Classify a finding. An explicit `finding_type` wins; otherwise the shape
/// of what the agent recorded decides.
pub fn finding_kind(f: &Finding) -> TestKind {
    if let Some(k) = TestKind::from_str(&f.finding_type) { return k; }
    let agent = f.agent.to_lowercase();
    let ep = f.endpoint.trim().to_lowercase();
    let blob = format!("{} {} {}", ep, f.payload.to_lowercase(), agent);
    if !f.source_file.is_empty() || agent.starts_with("code_") || agent.starts_with("sast") || f.detection_method.contains("static")
        || looks_like_source_path(&f.endpoint) || looks_like_source_path(&f.location) {
        return TestKind::Code;
    }
    if f.owasp.to_uppercase().starts_with("LLM") || agent.contains("llm") || agent.contains("prompt_inj") || agent.starts_with("ai_") || agent.contains("mcp_") {
        return TestKind::Ai;
    }
    if blob.contains(".apk") || blob.contains(".ipa") || agent.contains("android") || agent.contains("ios_") || agent.starts_with("mobile")
        || blob.contains("frida") || blob.contains("adb ") || blob.contains("androidmanifest") {
        return TestKind::Mobile;
    }
    if ep.starts_with("arn:") || ep.starts_with("cloud:") || ep.starts_with("s3://") || ep.starts_with("gs://") || agent.starts_with("cloud")
        || agent.contains("aws") || agent.contains("gcp") || agent.contains("azure") || blob.contains("aws ") || blob.contains("gcloud ") {
        return TestKind::Cloud;
    }
    let looks_http = |u: &str| { let u = u.trim().to_lowercase(); u.starts_with("http://") || u.starts_with("https://") || u.starts_with('/') };
    if f.evidence_data.as_ref().and_then(|e| e.attack.as_ref()).map(|a| looks_http(&a.url)).unwrap_or(false)
        || looks_http(&f.endpoint) || looks_http(&f.affected_endpoint) {
        return TestKind::Web;
    }
    let infra = [":445", ":389", ":636", ":88", ":22", ":3389", ":5985", ":1433", "smb", "ldap", "kerberos", "nxc ", "netexec", "impacket",
        "secretsdump", "certipy", "evil-winrm", "tunnel", "proxychains", "ntds", "winrm", "rdp", "ad_", "infra_", "host_", "network_"];
    if infra.iter().any(|k| blob.contains(k)) { return TestKind::Infra; }
    // A bare host or IP with no protocol hint: a host test.
    if !ep.is_empty() && !ep.contains(' ') && (ep.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false)) { return TestKind::Infra; }
    TestKind::Web
}

/// The engagement's kind: what most of its findings are.
pub fn engagement_kind(findings: &[Finding]) -> Option<TestKind> {
    let mut n: std::collections::HashMap<&'static str, (usize, TestKind)> = Default::default();
    for f in findings { let k = finding_kind(f); n.entry(k.as_str()).or_insert((0, k)).0 += 1; }
    n.into_values().max_by_key(|(c, _)| *c).map(|(_, k)| k)
}

/// Record each finding's kind so the console, the graph and later rebuilds
/// read the same classification. Never overwrites an explicit type.
pub fn stamp_kind(findings: &mut [Finding]) {
    for f in findings.iter_mut() {
        if TestKind::from_str(&f.finding_type).is_none() {
            f.finding_type = finding_kind(f).as_str().to_string();
        }
    }
}

/// Is this finding about HTTP? Only web findings are reproduced with curl.
pub fn is_http_finding(f: &Finding) -> bool {
    finding_kind(f) == TestKind::Web
}

/// Tools whose command lines are the proof for a non-HTTP finding.
const CLI_TOOLS: &[&str] = &[
    "nxc ", "netexec ", "crackmapexec ", "impacket-", "secretsdump", "getuserspns", "getnpusers", "psexec", "wmiexec", "smbexec",
    "smbclient", "rpcclient", "ldapsearch", "ldapdomaindump", "bloodhound", "certipy", "rubeus", "mimikatz", "kerbrute",
    "evil-winrm", "proxychains", "chisel", "ligolo", "ssh ", "nmap ", "hashcat", "john ", "responder", "ntlmrelayx",
    "petitpotam", "coercer", "dacledit", "bloodyad", "pywhisker", "gettgt", "getst", "ticketer", "lookupsid", "enum4linux",
    "aws ", "gcloud ", "az ", "kubectl ", "pacu", "prowler", "scoutsuite", "adb ", "frida", "objection", "apktool", "jadx", "drozer",
];

/// Command lines found in a free-text field: lines starting with `$ `/`# `,
/// or naming a known offensive tool.
fn command_lines(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw in text.lines() {
        let l = raw.trim().trim_start_matches("- ").trim();
        let cmd = l.strip_prefix("$ ").or_else(|| l.strip_prefix("# ")).unwrap_or(l);
        let low = cmd.to_lowercase();
        if CLI_TOOLS.iter().any(|t| low.starts_with(t) || low.contains(&format!(" {t}"))) && !out.contains(&cmd.to_string()) {
            out.push(cmd.to_string());
        }
    }
    out
}

/// White-box: the file and line, the code at fault, how it is reached.
fn code_steps(f: &Finding) -> Vec<String> {
    let loc = if !f.source_file.is_empty() { f.source_file.clone() } else if !f.location.is_empty() { f.location.clone() } else { f.endpoint.clone() };
    let mut steps = vec![format!("Open the vulnerable code:\n{}", loc.trim())];
    let code = f.evidence.trim();
    if !code.is_empty() { steps.push(format!("The code at fault:\n{code}")); }
    let p = f.payload.trim();
    if !p.is_empty() {
        let poc = p.split_whitespace().find(|w| w.contains("pocs/"));
        if let Some(poc) = poc {
            let rest = p.split_once("::").map(|(_, r)| r.trim()).unwrap_or("");
            if !rest.is_empty() { steps.push(format!("How it is reached:\n{rest}")); }
            steps.push(format!("Proof script: {}", poc.rsplit("runs/").next().unwrap_or(poc).splitn(2, '/').nth(1).unwrap_or(poc)));
        } else {
            steps.push(format!("How it is reached:\n{p}"));
        }
    }
    steps
}

/// AI / LLM: the prompt sent and what the model answered.
fn ai_steps(f: &Finding) -> Vec<String> {
    let mut steps = Vec::new();
    if !f.endpoint.trim().is_empty() { steps.push(format!("Target model endpoint:\n{}", f.endpoint.trim())); }
    if !f.payload.trim().is_empty() { steps.push(format!("Send this prompt:\n{}", f.payload.trim())); }
    let resp = f.evidence_data.as_ref().and_then(|e| e.attack.as_ref()).map(|a| a.body.clone()).unwrap_or_else(|| f.evidence.clone());
    if !resp.trim().is_empty() { steps.push(format!("The model answered:\n{}", clip(resp.trim(), 1200))); }
    if steps.is_empty() { steps.push("No reproduction steps were recorded for this finding.".into()); }
    steps
}

/// Step-by-step for a non-HTTP finding: where to go, what to run, what to see.
fn command_steps(f: &Finding) -> Vec<String> {
    let mut steps = Vec::new();
    let ep = f.endpoint.trim();
    if ep.contains("->") || ep.to_lowercase().contains("tunnel") || ep.to_lowercase().contains("via ") {
        steps.push(format!("Reach the target through the pivot used during the test:\n{ep}"));
    } else if !ep.is_empty() {
        steps.push(format!("Target service:\n{ep}"));
    }
    let mut cmds: Vec<String> = f.payload.lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).collect();
    for c in command_lines(&f.evidence) { if !cmds.contains(&c) { cmds.push(c); } }
    match cmds.len() {
        0 => {}
        1 => steps.push(format!("Run:\n{}", cmds[0])),
        _ => for (i, c) in cmds.iter().enumerate() { steps.push(format!("Command {}:\n{c}", i + 1)); },
    }
    // What the operator should see: the first receipt lines of the evidence.
    let receipts: Vec<&str> = f.evidence.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with("PoC:")).take(4).collect();
    if !receipts.is_empty() {
        steps.push(format!("Expected result — the run observed:\n{}", receipts.join("\n")));
    }
    if let Some(i) = f.evidence.find("pocs/") {
        let poc: String = f.evidence[i..].chars().take_while(|c| !c.is_whitespace()).collect();
        steps.push(format!("Full procedure recorded by the agent: {}", poc.trim_end_matches(['.', ')', ','])));
    }
    steps
}

pub fn curl_command(f: &Finding) -> String {
    if !is_http_finding(f) {
        return String::new();
    }
    if let Some(ev) = &f.evidence_data {
        if let Some(a) = &ev.attack {
            let mut cmd = String::from("curl -i -s");
            let method = a.method.to_uppercase();
            if !method.is_empty() && method != "GET" {
                cmd.push_str(&format!(" -X {method}"));
            }
            for (k, v) in &a.request_headers {
                // Never print a real credential into a document that gets
                // shared; the reader substitutes their own.
                // A token, not the value: the vault resolves it on demand, so
                // a shared report never carries a live credential.
                let masked = format!("{{{{REVEALSECRET:{}}}}}", k.to_lowercase());
                let val = if is_secret_header(k) { masked.as_str() } else { v.as_str() };
                cmd.push_str(&format!(" \\\n  -H '{k}: {val}'"));
            }
            if !f.payload.trim().is_empty() && method != "GET" {
                cmd.push_str(&format!(" \\\n  --data-raw '{}'", f.payload.replace('\'', "'\\''")));
            }
            cmd.push_str(&format!(" \\\n  '{}'", a.url));
            return cmd;
        }
    }
    if f.endpoint.trim().is_empty() {
        return String::new();
    }
    format!("curl -i -s '{}'", f.endpoint.trim())
}

fn is_secret_header(k: &str) -> bool {
    let k = k.to_lowercase();
    k == "authorization" || k == "cookie" || k == "x-api-key" || k.contains("token") || k.contains("secret")
}

/// Ordered reproduction steps. Uses what the agent recorded; falls back to a
/// minimal derived sequence so every finding carries something runnable.
pub fn repro_steps(f: &Finding) -> Vec<String> {
    if !f.repro_steps.is_empty() {
        return f.repro_steps.clone();
    }
    match finding_kind(f) {
        TestKind::Code => return code_steps(f),
        TestKind::Ai => return ai_steps(f),
        _ => {}
    }
    if !is_http_finding(f) {
        let steps = command_steps(f);
        return if steps.is_empty() { vec!["No reproduction commands were recorded for this finding.".into()] } else { steps };
    }
    let mut steps = Vec::new();
    let curl = curl_command(f);
    if let Some(ev) = &f.evidence_data {
        if let Some(b) = &ev.baseline {
            steps.push(format!("Baseline — request the same resource without the payload:\ncurl -i -s '{}'", b.url));
        }
        if ev.identity_a.is_some() && ev.identity_b.is_some() {
            let a = ev.identity_a.as_ref().unwrap();
            let b = ev.identity_b.as_ref().unwrap();
            steps.push(format!("As {}: curl -i -s '{}'", if a.identity.is_empty() { "the owner" } else { &a.identity }, a.url));
            steps.push(format!("As {}: request the SAME resource:\ncurl -i -s '{}'", if b.identity.is_empty() { "the other identity" } else { &b.identity }, b.url));
            steps.push("Compare the two bodies — the second returning the first's data is the finding.".into());
            return steps;
        }
    }
    if !curl.is_empty() {
        steps.push(format!("Send the request carrying the payload:\n{curl}"));
    }
    if !f.payload.trim().is_empty() {
        steps.push(format!("Payload used:\n{}", f.payload.trim()));
    }
    if steps.is_empty() {
        steps.push("No reproduction steps were recorded for this finding.".into());
    }
    steps
}

/// The detailed technical evidence: the measured difference between baseline
/// and attack, then the raw exchanges. This is what turns "it returned a 500"
/// into something a reviewer can check.
pub fn technical_evidence(f: &Finding) -> String {
    let mut out = String::new();
    if let Some(ev) = &f.evidence_data {
        if let (Some(b), Some(a)) = (&ev.baseline, &ev.attack) {
            let d = crate::validation::diff(b, a);
            out.push_str(&format!(
                "MEASURED DIFFERENCE\n  baseline : {} {} · {} bytes · {} ms\n  attack   : {} {} · {} bytes · {} ms\n  delta    : {}\n",
                b.status, b.url, b.len(), b.elapsed_ms,
                a.status, a.url, a.len(), a.elapsed_ms,
                d.describe()
            ));
            if !ev.repeats.is_empty() {
                let (ok, hits) = crate::validation::reproducible(b, &ev.repeats, 2);
                out.push_str(&format!(
                    "  repeats  : {hits}/{} reproduced the same difference{}\n",
                    ev.repeats.len(),
                    if ok { "" } else { " — NOT deterministic" }
                ));
            }
            out.push('\n');
        }
        if !ev.marker.is_empty() {
            out.push_str(&format!(
                "CONTROLLED MARKER\n  {} — observed: {}{}{}\n\n",
                ev.marker,
                if ev.marker_observed { "yes" } else { "no" },
                if ev.browser_executed { " · executed in a real browser" } else { "" },
                if ev.callback_received { " · out-of-band callback received" } else { "" },
            ));
        }
        for (label, x) in [("BASELINE", &ev.baseline), ("ATTACK", &ev.attack), ("AS OWNER", &ev.identity_a), ("AS OTHER IDENTITY", &ev.identity_b)] {
            if let Some(x) = x {
                out.push_str(&render_exchange(label, x));
            }
        }
    }
    if !f.evidence.trim().is_empty() {
        out.push_str("AGENT-RECORDED EVIDENCE\n");
        out.push_str(f.evidence.trim());
        out.push('\n');
    }
    out.trim_end().to_string()
}

fn render_exchange(label: &str, x: &crate::validation::Exchange) -> String {
    let mut s = format!("{label}\n  {} {} → {}\n", if x.method.is_empty() { "GET" } else { &x.method }, x.url, x.status);
    if !x.identity.is_empty() {
        s.push_str(&format!("  identity: {}\n", x.identity));
    }
    for k in ["location", "set-cookie", "content-type", "access-control-allow-origin", "access-control-allow-credentials", "x-frame-options", "content-security-policy", "retry-after"] {
        let v = x.header(k);
        if !v.is_empty() {
            s.push_str(&format!("  {k}: {}\n", clip(v, 200)));
        }
    }
    if !x.body.trim().is_empty() {
        s.push_str(&format!("  body ({} bytes, excerpt):\n{}\n", x.len(), indent(&clip(x.body.trim(), 1200), "    ")));
    }
    s.push('\n');
    s
}

fn clip(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        return s.to_string();
    }
    let cut: String = s.chars().take(n).collect();
    format!("{cut}…")
}

fn indent(s: &str, pad: &str) -> String {
    s.lines().map(|l| format!("{pad}{l}")).collect::<Vec<_>>().join("\n")
}

/// PoC scripts this finding cites, or that the run wrote. The script is an
/// extra artifact — the steps above are the proof.
pub fn poc_scripts(f: &Finding, available: &[String]) -> Vec<String> {
    let cited = format!("{} {} {}", f.evidence, f.payload, f.repro_steps.join(" "));
    let matches: Vec<String> = available.iter().filter(|p| cited.contains(p.as_str())).cloned().collect();
    matches
}

/// Insert zero-width break opportunities into text that would otherwise
/// overflow the page.
///
/// Typst's `raw` does not wrap, so a 300-character URL-encoded POST body ran
/// off the page edge. The first attempt at a fix was worse: it inserted breaks
/// every N characters regardless of context, which chopped ordinary prose
/// mid-word — "rota ted", "lockoutOnFailu re=false". Evidence text is usually
/// prose with a few long machine tokens embedded in it.
///
/// So the rule is per token: anything that fits on a line is left exactly as
/// it is, and only a token too long to fit gets internal break points. A
/// zero-width space carries no width and no content, so copying the text back
/// out yields the original either way.
pub fn wrappable(s: &str) -> String {
    const ZWSP: char = '\u{200b}';
    // Roughly the character budget of one line in the report's 7.5pt mono at
    // the page width. Prose words never reach it; encoded payloads always do.
    const LONG: usize = 46;
    const AFTER: &[char] = &['&', '?', '/', '=', ';', ',', '+', '%', '|'];

    let mut out = String::with_capacity(s.len() + s.len() / 16);
    for chunk in s.split_inclusive(char::is_whitespace) {
        let (token, trailing) = match chunk.find(char::is_whitespace) {
            Some(i) => (&chunk[..i], &chunk[i..]),
            None => (chunk, ""),
        };
        if token.chars().count() <= LONG {
            out.push_str(token);
        } else {
            let mut run = 0usize;
            for ch in token.chars() {
                out.push(ch);
                run += 1;
                if AFTER.contains(&ch) {
                    out.push(ZWSP);
                    run = 0;
                } else if run >= LONG - 6 {
                    // A base64 blob or a hash has no separators at all; break it
                    // rather than let it push the margin.
                    out.push(ZWSP);
                    run = 0;
                }
            }
        }
        out.push_str(trailing);
    }
    out
}

/// Is the `typst` binary available on PATH?
fn typst_available() -> bool {
    std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).any(|d| d.join("typst").is_file()))
        .unwrap_or(false)
}

fn sorted_findings(findings: &[Finding]) -> Vec<Finding> {
    let mut v = findings.to_vec();
    v.sort_by_key(|f| sev_rank(&f.severity));
    v
}

/// Escape a string for embedding inside a Typst `"..."` literal (single line).
fn tq(s: &str) -> String {
    let cleaned: String = s.replace('\\', "\\\\").replace('"', "\\\"").replace(['\n', '\r'], " ");
    format!("\"{}\"", cleaned)
}

/// Like `tq` but preserves newlines as literal `\n` inside the Typst string,
/// so multi-paragraph text renders with proper line breaks.
fn tq_multi(s: &str) -> String {
    let cleaned: String = s
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\r', "");
    format!("\"{}\"", cleaned)
}

/// Generate a self-contained `report.typ` (data + bundled template) in `dir`
/// and compile it to `report.pdf` via the `typst` binary. Falls back to leaving
/// the `.typ` when `typst` is unavailable.
pub fn typst_report(target: &str, findings: &[Finding], dir: &Path) -> std::io::Result<PathBuf> {
    std::fs::create_dir_all(dir)?;
    let shown = crate::redact::for_people(findings);
    let findings = &shown[..];
    let run_id = dir.file_name().and_then(|s| s.to_str()).unwrap_or("run").to_string();
    let meta = read_meta(dir);

    // Prose blocks + account list rendered in Rust, passed as strings to Typst.
    let sorted = sorted_findings(findings);
    let confirmed: Vec<&Finding> = sorted.iter().filter(|f| !needs_review(f)).collect();
    let review: Vec<&Finding> = sorted.iter().filter(|f| needs_review(f)).collect();
    let asset = if meta.asset.is_empty() { "unidentified web asset".to_string() } else { meta.asset.clone() };
    let accounts_raw = findings.iter().find(|f| f.id == "test-accounts").map(|f| f.evidence.clone()).unwrap_or_default();
    let account_lines: Vec<&str> = accounts_raw.split('\n')
        .map(|l| l.trim())
        .filter(|l| !l.is_empty())
        .collect();
    let accounts_header = account_lines.first().copied().unwrap_or("");
    let account_items: Vec<&str> = account_lines.iter().skip(1)
        .filter(|l| l.starts_with("•") || l.starts_with("-") || l.starts_with("*"))
        .map(|l| l.trim_start_matches(['•', '-', '*', ' ']))
        .collect();

    let mut data = String::new();
    let accounts_arr = format!("({})", account_items.iter().map(|a| format!("{},", tq(a))).collect::<String>());
    data.push_str(&format!(
        "#let meta = (target: {}, asset: {}, tech: {}, server: {}, run_id: {}, generated: {}, model: {}, exec: {}, conclusion: {}, accounts_header: {}, accounts: {}, provenance: {})\n",
        tq(target), tq(&asset), tq(&meta.tech.join(", ")), tq(&meta.server),
        tq(&run_id), tq("July 2026"), tq("multi-model"),
        tq(&strip_md(&exec_summary(target, &meta, &confirmed, &review))),
        tq(&strip_md(&conclusion(target, &meta, &confirmed, &review))),
        tq(&strip_md(accounts_header)),
        accounts_arr,
        tq(&crate::provenance::Provenance::process().tag()),
    ));
    // Attack paths for the PDF: the chained story, as data the template
    // renders. A client deliverable that lists holes without the route between
    // them makes the reader rebuild the engagement in their head.
    {
        let g = crate::attack_path::build(target, findings, &[]);
        let paths = g.paths(5);
        data.push_str("#let attack_paths = (\n");
        for p in paths.iter().filter(|p| p.steps >= 2) {
            let ends = if p.impacts.is_empty() {
                "chained impact".to_string()
            } else {
                p.impacts.iter().map(|i| i.as_str()).collect::<Vec<_>>().join(" + ")
            };
            let meta_line = format!(
                "{} exploited weakness(es) · {} domain(s): {} · {} host(s)",
                p.steps,
                p.domains.len(),
                p.domains.iter().map(|d| d.as_str()).collect::<Vec<_>>().join(", "),
                p.hosts.len().max(1)
            );
            let steps: String = p
                .nodes
                .iter()
                .filter_map(|id| g.node(id))
                .filter(|n| n.kind != crate::attack_path::NodeKind::Entry)
                .map(|n| {
                    let detail = if n.detail.is_empty() { String::new() } else { format!(" ({})", n.detail) };
                    format!("{},", tq(&format!("{} — {}{}", n.kind.as_str(), n.label, detail)))
                })
                .collect();
            data.push_str(&format!(
                "  (title: {}, meta: {}, steps: ({})),\n",
                tq(&ends),
                tq(&meta_line),
                steps
            ));
        }
        data.push_str(")\n");
    }
    data.push_str("#let findings = (\n");
    for f in &sorted {
        let owasp = if f.owasp.is_empty() { f.cwe.clone() } else { f.owasp.clone() };
        let status = if needs_review(f) { "needs-review" } else { "confirmed" };
        let shots = format!("({})",
            f.screenshots.iter().map(|p| format!("{},", tq(p))).collect::<String>());
        // Steps go as an ARRAY so the template can render a real numbered
        // list. Flattening them into one string is what produced the run-on
        // paragraph in the last report, where five separate commands ran
        // together as prose.
        let steps = format!("({})",
            repro_steps(f).iter().map(|st| format!("{},", tq(&wrappable(st)))).collect::<String>());
        data.push_str(&format!(
            "  (severity: {}, title: {}, agent: {}, cwe: {}, owasp: {}, cvss: {}, endpoint: {}, payload: {}, evidence: {}, impact: {}, remediation: {}, votes: {}, confidence: {}, status: {}, auth: {}, screenshots: {}, location: {}, steps: {}),\n",
            tq(&f.severity), tq(&f.title), tq(&f.agent), tq(&f.cwe), tq(&owasp), tq(&f.cvss),
            tq(&f.endpoint), tq(&wrappable(&f.payload)), tq(&wrappable(&technical_evidence(f))), tq_multi(&f.impact),
            tq_multi(&f.remediation), tq(&f.votes), f.confidence, tq(status),
            tq(if f.auth_context.is_empty() { "-" } else { &f.auth_context }),
            shots,
            tq(&location_line(f)),
            steps,
        ));
    }
    data.push_str(")\n\n");

    let typ_path = dir.join("report.typ");
    std::fs::write(&typ_path, format!("{data}{TYPST_TEMPLATE}"))?;

    if typst_available() {
        let pdf_path = dir.join("report.pdf");
        match std::process::Command::new("typst")
            .arg("compile").arg(&typ_path).arg(&pdf_path).output()
        {
            Ok(o) if o.status.success() && pdf_path.exists() => return Ok(pdf_path),
            Ok(o) => eprintln!("typst compile failed: {}",
                String::from_utf8_lossy(&o.stderr).lines().next().unwrap_or("").trim()),
            Err(e) => eprintln!("typst not runnable: {e}"),
        }
    }
    Ok(typ_path)
}

/// True if a finding is flagged for human review (kept, not deleted).
/// Anything not confirmed: a human must look at it before it is a finding.
fn needs_review(f: &Finding) -> bool { f.review_status == "needs-review" || f.review_status == "rejected" }

fn status_html(f: &Finding) -> &'static str {
    match f.review_status.as_str() {
        "rejected" => "<span class=st-rej>Rejected by validation</span>",
        "needs-review" => "<span class=st-review>Needs review</span>",
        _ => "<span class=st-ok>Confirmed</span>",
    }
}

/// CVSS "7.5 (CVSS:3.1/…)" → "7.5 · High" with the vector kept for the reader.
fn cvss_html(cvss: &str) -> String {
    let c = cvss.trim();
    if c.is_empty() { return "—".into(); }
    let score: f64 = c.split_whitespace().next().and_then(|t| t.parse().ok()).unwrap_or(-1.0);
    let band = match score { s if s >= 9.0 => "Critical", s if s >= 7.0 => "High", s if s >= 4.0 => "Medium", s if s > 0.0 => "Low", s if s == 0.0 => "None", _ => "" };
    let vector = c.find("CVSS:").map(|i| c[i..].trim_end_matches(')').to_string()).unwrap_or_default();
    if score < 0.0 { return esc(c); }
    format!("<b>{score:.1}</b> · {band}{}", if vector.is_empty() { String::new() } else { format!("<div class=vec>{}</div>", esc(&vector)) })
}

/// The impact text, split into what the reader needs in order: the impact,
/// what was not demonstrated, and the numbered receipts behind it.
fn impact_html(raw: &str, show_receipts: bool) -> String {
    let text = crate::pipeline::strip_attribution_text(raw);
    if !text.contains("Observed:") {
        return if text.is_empty() { String::new() } else { format!("<h4>Impact</h4><p>{}</p>", esc(&text)) };
    }
    let marks = ["Observed:", "Not demonstrated:", "The assessment could not verify", "Potential impact:"];
    let mut at: Vec<(usize, &str)> = marks.iter().filter_map(|m| text.find(m).map(|i| (i, *m))).collect();
    at.sort();
    let seg = |m: &str| -> String {
        at.iter().position(|(_, k)| *k == m).map(|p| {
            let start = at[p].0 + if m == "The assessment could not verify" { 0 } else { m.len() };
            let end = at.get(p + 1).map(|x| x.0).unwrap_or(text.len());
            text[start..end].trim().trim_end_matches('.').to_string()
        }).unwrap_or_default()
    };
    let observed = seg("Observed:");
    let not_demo = seg("Not demonstrated:");
    let caveat = seg("The assessment could not verify");
    let potential = seg("Potential impact:");

    let re = regex::Regex::new(r"\[(E\d+)\]").expect("static regex");
    let mut items: Vec<(String, String)> = Vec::new();
    let mut last = 0;
    for m in re.captures_iter(&observed) {
        let whole = m.get(0).unwrap();
        let body = observed[last..whole.start()].trim().trim_start_matches('-').trim().to_string();
        if !body.is_empty() { items.push((m[1].to_string(), body)); }
        last = whole.end();
    }
    let tail = observed[last..].trim().trim_start_matches('-').trim();
    if !tail.is_empty() { items.push((String::new(), tail.to_string())); }

    let impact = if !potential.is_empty() { potential.clone() } else { not_demo.clone() };
    let mut out = String::new();
    if !impact.is_empty() { out.push_str(&format!("<h4>Impact</h4><p>{}.</p>", esc(&impact))); }
    if !caveat.is_empty() || (!not_demo.is_empty() && !potential.is_empty() && not_demo != potential) {
        let why = if caveat.is_empty() { format!("Not demonstrated: {not_demo}.") } else { format!("{caveat}.") };
        out.push_str(&format!("<div class=caveat><strong>Not demonstrated end-to-end.</strong> {}</div>", esc(&why)));
    }
    if show_receipts && !items.is_empty() {
        out.push_str("<h4>Evidence observed</h4><ol class=receipts>");
        for (id, body) in &items {
            out.push_str(&format!("<li>{}<code>{}</code></li>", if id.is_empty() { String::new() } else { format!("<span class=eid>{id}</span>") }, esc(body)));
        }
        out.push_str("</ol>");
    }
    out
}

/// Strip Markdown emphasis/backticks so prose renders cleanly inside Typst.
fn strip_md(s: &str) -> String {
    s.replace("**", "").replace(['`', '*'], "")
}

/// Written prose executive summary: names the asset, the counts, and the top risks.
fn exec_summary(target: &str, meta: &EngagementMeta, confirmed: &[&Finding], review: &[&Finding]) -> String {
    let asset = if meta.asset.is_empty() { format!("the web asset at `{target}`") }
        else { format!("**{}** (`{target}`)", meta.asset) };
    let stack = if meta.tech.is_empty() { String::new() }
        else { format!(" The asset fingerprints as {}.", meta.tech.join(", ")) };
    if confirmed.is_empty() && review.is_empty() {
        return format!("This authorized engagement assessed {asset}.{stack} No findings were \
            produced: candidate issues were either unproven or rejected by multi-model adversarial \
            validation. The asset presented no confirmed weaknesses within the tested scope.\n\n");
    }
    let by_sev = |list: &[&Finding], s: &str| list.iter().filter(|f| f.severity == s).count();
    let crit = by_sev(confirmed, "Critical");
    let high = by_sev(confirmed, "High");
    let med = by_sev(confirmed, "Medium");
    let low = by_sev(confirmed, "Low");
    let mut risk = Vec::new();
    if crit > 0 { risk.push(format!("{crit} critical")); }
    if high > 0 { risk.push(format!("{high} high")); }
    if med > 0 { risk.push(format!("{med} medium")); }
    if low > 0 { risk.push(format!("{low} low")); }
    let riskline = if risk.is_empty() { "no severity-rated confirmed".into() } else { risk.join(", ") };
    let top: Vec<String> = confirmed.iter().take(3).map(|f| format!("*{}*", f.title)).collect();
    let topline = if top.is_empty() { String::new() } else { format!(" The most significant confirmed issues are {}.", top.join(", ")) };
    let reviewline = if review.is_empty() { String::new() }
        else { format!(" A further **{}** finding(s) are flagged **needs-review** — kept for a human analyst to adjudicate rather than discarded.", review.len()) };
    format!("This authorized penetration test assessed {asset}.{stack} The engagement confirmed \
        **{} finding(s)** ({riskline}) via multi-model voting, tool-receipt grounding and an adversarial \
        refute pass.{topline}{reviewline} Details, evidence and remediation follow.\n\n", confirmed.len())
}

/// Render a Markdown report: asset identification, executive summary, a
/// vulnerability table, created test accounts (from the vault), detailed
/// confirmed findings, a separate needs-review section, and a written conclusion.
pub fn markdown(target: &str, findings: &[Finding], meta: &EngagementMeta) -> String {
    let sorted = sorted_findings(findings);
    let confirmed: Vec<&Finding> = sorted.iter().filter(|f| !needs_review(f)).collect();
    let review: Vec<&Finding> = sorted.iter().filter(|f| needs_review(f)).collect();

    let fmt = |f: &Finding, i: usize| -> String {
        let mut s = format!("### {}. [{}] {}\n\n", i + 1, f.severity, f.title);
        let mut m = vec![format!("**Agent:** {}", f.agent)];
        if !f.cwe.is_empty() { m.push(format!("**CWE:** {}", f.cwe)); }
        if !f.owasp.is_empty() { m.push(format!("**OWASP:** {}", f.owasp)); }
        if !f.cvss.is_empty() { m.push(format!("**CVSS:** {}", f.cvss)); }
        if !f.votes.is_empty() { m.push(format!("**Votes:** {}", f.votes)); }
        m.push(format!("**Confidence:** {:.2}", f.confidence));
        if !f.auth_context.is_empty() { m.push(format!("**Auth:** {}", f.auth_context)); }
        if !f.account.is_empty() { m.push(format!("**Account:** {}", f.account)); }
        s.push_str(&m.join(" · "));
        s.push_str("\n\n");
        if needs_review(f) && !f.review_reason.is_empty() {
            s.push_str(&format!("> ⚠️ **Needs human review** — {}\n\n", f.review_reason));
        }
        // Order follows how a reader works through a finding: where it is, what
        // it means, how to fix it, then how to see it for themselves.
        s.push_str(&format!("**Where the problem is:** {}\n\n", location_line(f)));
        if !f.impact.is_empty() { s.push_str(&format!("**What it means:** {}\n\n", f.impact)); }
        if !f.remediation.is_empty() { s.push_str(&format!("**How to fix it:** {}\n\n", f.remediation)); }
        let steps = repro_steps(f);
        if !steps.is_empty() {
            s.push_str("**Proof of concept — step by step**\n\n");
            for (n, st) in steps.iter().enumerate() {
                s.push_str(&format!("{}. ```\n{}\n```\n", n + 1, st));
            }
            s.push('\n');
        }
        if !f.payload.trim().is_empty() { s.push_str(&format!("**Payload**\n```\n{}\n```\n\n", f.payload.trim())); }
        let tech = technical_evidence(f);
        if !tech.is_empty() { s.push_str(&format!("**Technical evidence**\n```\n{}\n```\n\n", tech)); }
        if !f.screenshots.is_empty() {
            s.push_str("**Proof screenshots**\n\n");
            for p in &f.screenshots { s.push_str(&format!("![{}]({})\n\n", f.title.replace(']', ")"), p)); }
        }
        s.push_str("---\n\n");
        s
    };

    let mut out = String::new();
    out.push_str("# NeuroSploit Penetration Test Report\n\n");
    out.push_str("_by Joas A Santos & Red Team Leaders · NeuroSploit v3.6.5 · confidential_\n\n");

    // --- Asset under test ---
    out.push_str("## Asset under test\n\n");
    out.push_str(&format!("- **Asset:** {}\n", if meta.asset.is_empty() { "unidentified web asset".into() } else { meta.asset.clone() }));
    out.push_str(&format!("- **URL / target:** `{target}`\n"));
    if !meta.title.is_empty() { out.push_str(&format!("- **Page title:** {}\n", meta.title)); }
    if !meta.tech.is_empty() { out.push_str(&format!("- **Technology:** {}\n", meta.tech.join(", "))); }
    if !meta.server.is_empty() { out.push_str(&format!("- **Server:** {}\n", meta.server)); }
    out.push('\n');

    // --- Executive summary ---
    out.push_str("## Executive summary\n\n");
    out.push_str(&exec_summary(target, meta, &confirmed, &review));

    // --- Attack paths ---
    // An engagement is read as a story before it is read as a list: what did
    // one weakness hand the attacker, and what did the next one do with it.
    // The section is placed before the per-finding detail because that is the
    // order the question is asked in.
    {
        let paths = crate::attack_path::build(target, findings, &[]);
        if paths.paths(1).iter().any(|p| p.steps >= 2) {
            out.push_str(&paths.markdown(5));
        }
    }

    // --- Threat actor similarity ---
    // TTP overlap with known intrusion sets, framed as prioritisation aid —
    // the module itself refuses to render when the overlap is too thin to be
    // defensible.
    out.push_str(&crate::threat_actors::markdown(findings));

    // --- Vulnerability table ---
    out.push_str("## Vulnerability summary\n\n");
    if confirmed.is_empty() && review.is_empty() {
        out.push_str("_No findings._\n\n");
    } else {
        out.push_str("| # | Vulnerability | Severity | CWE / OWASP | Status | Auth |\n");
        out.push_str("|---|---------------|----------|-------------|--------|------|\n");
        for (i, f) in sorted.iter().enumerate() {
            let owc = if !f.owasp.is_empty() { f.owasp.clone() } else { f.cwe.clone() };
            let status = if needs_review(f) { "needs-review" } else { "confirmed" };
            let auth = if f.auth_context.is_empty() { "-" } else { f.auth_context.as_str() };
            out.push_str(&format!("| {} | {} | {} | {} | {} | {} |\n",
                i + 1, f.title.replace('|', "\\|"), f.severity, owc.replace('|', "\\|"), status, auth));
        }
        out.push('\n');
    }

    // --- Test accounts created (from the vault cleanup finding) ---
    if let Some(acc) = findings.iter().find(|f| f.id == "test-accounts") {
        out.push_str("## Test accounts created (delete after)\n\n");
        out.push_str("These accounts were created to reach the authenticated surface. Credentials are in the run vault (`.neurosploit/vault/<run-id>.json`); delete them once testing is complete.\n\n");
        out.push_str(&format!("{}\n\n", acc.evidence));
    }

    // --- Detailed confirmed findings ---
    out.push_str(&format!("## Confirmed findings ({})\n\n", confirmed.len()));
    if confirmed.is_empty() { out.push_str("_None confirmed._\n\n"); }
    else { for (i, f) in confirmed.iter().enumerate() { out.push_str(&fmt(f, i)); } }

    // --- Needs-review ---
    if !review.is_empty() {
        out.push_str(&format!("## Needs human review ({}) — signalled, not deleted\n\n", review.len()));
        out.push_str("The harness kept these uncertain findings for a human to adjudicate instead of discarding them.\n\n");
        for (i, f) in review.iter().enumerate() { out.push_str(&fmt(f, i)); }
    }

    // --- Conclusion ---
    out.push_str("## Conclusion\n\n");
    out.push_str(&conclusion(target, meta, &confirmed, &review));
    out
}

/// Written conclusion paragraph.
fn conclusion(target: &str, meta: &EngagementMeta, confirmed: &[&Finding], review: &[&Finding]) -> String {
    let asset = if meta.asset.is_empty() { format!("the asset at `{target}`") } else { format!("**{}**", meta.asset) };
    let has_high = confirmed.iter().any(|f| f.severity == "Critical" || f.severity == "High");
    let mut s = String::new();
    if confirmed.is_empty() && review.is_empty() {
        s.push_str(&format!("Within the tested scope, {asset} did not yield confirmed vulnerabilities. \
            This is not proof of absence — re-test after changes and widen scope (authenticated flows, \
            business logic, and any endpoints not reachable during this run).\n"));
    } else {
        s.push_str(&format!("The assessment of {asset} confirmed {} finding(s)", confirmed.len()));
        if has_high { s.push_str(" including high-impact issues that warrant prompt remediation"); }
        s.push_str(". Prioritise fixes by severity, then re-test to verify closure.");
        if !review.is_empty() {
            s.push_str(&format!(" {} additional finding(s) are flagged for human review — a security \
                analyst should adjudicate these before they are accepted or dismissed.", review.len()));
        }
        s.push_str(" Remediation guidance accompanies each finding above.\n");
    }
    s
}

/// Structured JSON report: run metadata + findings split into confirmed and
/// needs-review buckets (plus the flat list). Machine-consumable.
pub fn json_report(target: &str, findings: &[Finding], run_id: &str, meta: &EngagementMeta) -> String {
    let confirmed: Vec<&Finding> = findings.iter().filter(|f| !needs_review(f)).collect();
    let review: Vec<&Finding> = findings.iter().filter(|f| needs_review(f)).collect();
    let v = serde_json::json!({
        "tool": "NeuroSploit",
        "version": "3.6.5",
        "target": target,
        "run_id": run_id,
        "asset": {
            "name": if meta.asset.is_empty() { "unidentified web asset" } else { &meta.asset },
            "title": meta.title,
            "tech": meta.tech,
            "server": meta.server,
        },
        "summary": {
            "confirmed": confirmed.len(),
            "needs_review": review.len(),
            "total": findings.len(),
        },
        "threat_actor_similarity": crate::threat_actors::match_actors(findings),
        "confirmed": confirmed,
        "needs_review": review,
        "findings": findings,
    });
    serde_json::to_string_pretty(&v).unwrap_or_default()
}

/// Write the full report bundle: Markdown, JSON, HTML, and the Typst/PDF.
/// Returns the primary artifact path (PDF if typst present, else the .typ).
/// A "## Reproduction — PoC scripts" section listing the runnable proof-of-concept
/// scripts agents wrote to `<run>/pocs/`. Each is a self-contained artifact the
/// operator can re-run to replicate a finding, so the report ships with a live
/// reproduction kit — not just prose. Empty string when no PoCs were produced.
pub fn pocs_section(dir: &Path) -> String {
    let pocs = dir.join("pocs");
    let mut entries: Vec<(String, String)> = Vec::new();
    if let Ok(rd) = std::fs::read_dir(&pocs) {
        for e in rd.flatten() {
            let p = e.path();
            if !p.is_file() { continue; }
            let name = match p.file_name().and_then(|s| s.to_str()) { Some(n) => n.to_string(), None => continue };
            // First non-empty comment line doubles as a one-line description.
            let desc = std::fs::read_to_string(&p).ok()
                .and_then(|t| t.lines()
                    .map(|l| l.trim())
                    .find(|l| l.starts_with('#') || l.starts_with("//") || l.starts_with("/*"))
                    .map(|l| l.trim_start_matches(['#', '/', '*', ' ']).trim().to_string()))
                .unwrap_or_default();
            entries.push((name, desc));
        }
    }
    if entries.is_empty() { return String::new(); }
    entries.sort();
    let mut s = String::from("## Reproduction — PoC scripts\n\n");
    s.push_str("Runnable proofs written to `pocs/` during the engagement. Re-run any of \
        them to replicate the corresponding finding.\n\n");
    for (name, desc) in entries {
        if desc.is_empty() {
            s.push_str(&format!("- `pocs/{name}`\n"));
        } else {
            s.push_str(&format!("- `pocs/{name}` — {desc}\n"));
        }
    }
    s.push('\n');
    s
}

pub fn write_all(target: &str, findings: &[Finding], dir: &Path) -> std::io::Result<PathBuf> {
    std::fs::create_dir_all(dir)?;
    let run_id = dir.file_name().and_then(|s| s.to_str()).unwrap_or("run").to_string();
    let meta = read_meta(dir);
    // Reports are for people: credentials the agents quoted become `$SECRET_n`.
    // findings.json and the vault keep the raw values for re-testing.
    let redactor = crate::redact::Redactor::learn(findings);
    let raw = findings;
    let mut shown = redactor.findings(findings);
    crate::pipeline::strip_attribution(&mut shown);
    let findings = &shown[..];
    let mut md = markdown(target, findings, &meta);
    md.push_str(&pocs_section(dir));
    std::fs::write(dir.join("report.md"), redactor.text(&md))?;
    std::fs::write(dir.join("report.json"), json_report(target, findings, &run_id, &meta))?;
    std::fs::write(dir.join("report.sarif"), crate::sarif::to_string(target, findings))?;
    // Additive deliverables (differential proof, custody chain, exploit-as-test,
    // detection content, personas). Best-effort: a failure here never affects
    // the reports above.
    // They get the raw findings: the regression tests need the real payloads,
    // and each applies its own data-minimisation rules.
    if let Err(e) = crate::deliverables::write_all(target, raw, dir) {
        eprintln!("deliverables: skipped ({e})");
    }
    // Attack graph (web + internal): chains, Cypher export, JSON. Works without
    // Neo4j; best-effort like the deliverables. Raw so equal secrets correlate
    // (only salted fingerprints are written).
    if let Err(e) = crate::graph_memory::write_artifacts(target, &run_id, raw, dir) {
        eprintln!("graph: skipped ({e})");
    }
    // Cross-domain attack paths: the chained view, as JSON for tooling and
    // Mermaid for anything that renders a diagram. Loot carried forward by the
    // chaining rounds is folded in when the run recorded it.
    {
        let loot: Vec<String> = std::fs::read_to_string(dir.join("loot.json"))
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default();
        let g = crate::attack_path::build(target, raw, &loot);
        let _ = std::fs::write(dir.join("attack-paths.json"), redactor.text(&g.json()));
        let _ = std::fs::write(dir.join("attack-paths.mmd"), redactor.text(&g.mermaid()));
    }
    let pocs: Vec<String> = std::fs::read_dir(dir.join("pocs"))
        .map(|rd| rd.filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().to_string()).collect())
        .unwrap_or_default();
    std::fs::write(dir.join("report.html"), redactor.text(&html_with_pocs(target, findings, &meta, &pocs)))?;
    typst_report(target, findings, dir)
}

/// Rebuild every report artifact for a finished run, reading its own
/// `findings.json`.
///
/// The web console needs this: a PDF is only produced at run time, and when
/// `typst` was missing then (or the report template improved since), the
/// operator has no way to get one without re-running the engagement. This
/// regenerates from the evidence already on disk.
pub fn rebuild(dir: &Path) -> std::io::Result<PathBuf> {
    let mut findings: Vec<Finding> = std::fs::read_to_string(dir.join("findings.json"))
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default();
    // Re-enrich on rebuild: a run finished before a mapping existed (CVSS, a
    // new CWE→technique entry) would otherwise keep reprinting the gap forever,
    // and the whole point of rebuilding is to get the current report.
    crate::attack_graph::enrich(&mut findings);
    // A rebuild applies the CURRENT mappings, including ones that did not exist
    // when the run finished.
    crate::attack_graph::remap_stages(&mut findings);
    crate::chain::repair(&mut findings);
    crate::chain::apply_links(&mut findings);
    // The cross-domain links the web-local rules cannot see.
    crate::attack_path::apply(&mut findings);
    let _ = std::fs::write(dir.join("findings.json"), serde_json::to_string_pretty(&findings).unwrap_or_default());
    let status: serde_json::Value = std::fs::read_to_string(dir.join("status.json"))
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or(serde_json::Value::Null);
    let meta = read_meta(dir);
    let target = status
        .get("target")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| if meta.target.is_empty() { None } else { Some(meta.target.clone()) })
        .unwrap_or_else(|| dir.file_name().and_then(|s| s.to_str()).unwrap_or("target").to_string());
    write_all(&target, &findings, dir)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Finding;

    #[test]
    fn findings_are_classified_by_test_kind() {
        let code = Finding { agent: "code_csrf_disabled".into(), endpoint: "plugins/docker/views.py:95".into(), evidence: "def f():\n    pass".into(), ..Default::default() };
        assert_eq!(finding_kind(&code), TestKind::Code);
        assert!(curl_command(&code).is_empty());
        assert!(repro_steps(&code)[0].contains("plugins/docker/views.py:95"));
        let ad = Finding { endpoint: "10.0.0.5:8445 (tunnel -> DC01 10.0.1.6:445)".into(), payload: "nxc smb 10.0.0.5 --ntds".into(), ..Default::default() };
        assert_eq!(finding_kind(&ad), TestKind::Infra);
        let web = Finding { endpoint: "https://app.example.com/login".into(), ..Default::default() };
        assert_eq!(finding_kind(&web), TestKind::Web);
        let mut v = vec![code.clone()];
        stamp_kind(&mut v);
        assert_eq!(v[0].finding_type, "code");
        assert!(highlight_code("def f(): return 'x'  # c", "a.py").contains("<span class=tk>def</span>"));
    }

    #[test]
    fn ad_findings_get_commands_not_curl() {
        let f = Finding {
            endpoint: "10.0.0.5:8445 (tunnel -> DC01.corp.local 10.0.1.6:445)".into(),
            payload: "nxc smb 10.0.0.5 --port 8445 -u adm -p 'x' -d corp.local --ntds".into(),
            evidence: "File loot/ntds (29 lines)\nkrbtgt:502:aad3b:a3289:::\nPoC: pocs/ntds.md".into(),
            ..Default::default()
        };
        assert!(!is_http_finding(&f));
        assert!(curl_command(&f).is_empty());
        let steps = repro_steps(&f).join("\n");
        assert!(steps.contains("nxc smb") && steps.contains("pocs/ntds.md") && !steps.contains("curl"));
        let web = Finding { endpoint: "https://app.example.com/x".into(), ..Default::default() };
        assert!(is_http_finding(&web));
    }

    #[test]
    fn markdown_separates_confirmed_and_needs_review() {
        let confirmed = Finding { title: "SQLi login bypass".into(), severity: "High".into(),
            endpoint: "/rest/user/login".into(), evidence: "HTTP/1.1 200".into(),
            review_status: "confirmed".into(), validated: true, confidence: 0.9, ..Default::default() };
        let review = Finding { title: "Maybe SSRF".into(), severity: "Medium".into(),
            review_status: "needs-review".into(), review_reason: "below vote quorum (1/3)".into(),
            confidence: 0.33, ..Default::default() };
        let meta = EngagementMeta { asset: "OWASP Juice Shop".into(), ..Default::default() };
        let md = markdown("http://t", &[confirmed, review.clone()], &meta);
        assert!(md.contains("## Confirmed findings (1)"));
        assert!(md.contains("## Needs human review (1)"));
        assert!(md.contains("Needs human review") && md.contains("below vote quorum"));
        assert!(md.contains("OWASP Juice Shop")); // asset named, not just URL

        let js = json_report("http://t", &[review], "run1", &meta);
        let v: serde_json::Value = serde_json::from_str(&js).unwrap();
        assert_eq!(v["summary"]["needs_review"], 1);
        assert_eq!(v["summary"]["confirmed"], 0);
    }
}

#[cfg(test)]
mod wrap_tests {
    use super::*;
    const ZWSP: char = '\u{200b}';

    /// The regression: evidence is prose with machine tokens in it, and the
    /// first implementation broke the prose.
    #[test]
    fn ordinary_words_are_never_split() {
        let prose = "token not rotated/consumed, so ASP.NET Core Identity configured with lockoutOnFailure=false";
        let out = wrappable(prose);
        assert!(!out.contains(ZWSP), "no word here is long enough to need breaking: {out:?}");
        assert_eq!(out, prose);
    }

    #[test]
    fn a_long_encoded_payload_gets_break_points() {
        let payload = "Input.Nome=poc&Input.Email=victim@example.test&Input.Password=NrSplt!Test123&Input.ConfirmPassword=NrSplt!Test123&__RequestVerificationToken=CfDJ8A0uCaR&_handler=register";
        let out = wrappable(payload);
        assert!(out.contains(ZWSP), "a 170-character token must be breakable");
        // The text itself is unchanged once the invisible marks are removed.
        assert_eq!(out.replace(ZWSP, ""), payload);
    }

    #[test]
    fn an_unbroken_blob_is_still_breakable() {
        let blob = "A".repeat(200);
        let out = wrappable(&blob);
        assert!(out.contains(ZWSP), "a base64 blob has no separators and still must wrap");
        assert_eq!(out.replace(ZWSP, ""), blob);
    }

    #[test]
    fn whitespace_and_newlines_survive_untouched() {
        let s = "line one\n  indented two\ttabbed";
        assert_eq!(wrappable(s), s);
    }

    #[test]
    fn a_url_just_under_the_limit_is_left_alone() {
        let url = "https://arenahockeypara.com.br/Account/Login";
        assert_eq!(wrappable(url), url, "a normal URL fits and must not be peppered with breaks");
    }
}
