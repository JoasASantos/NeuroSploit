//! Bridge between the generic reactive engine and the NeuroSploit pipeline.
//!
//! `run_reactive()` has the same signature as `pipeline::run()` so the app crate
//! can call it in place of the phased pipeline when `--reactive` is active. It
//! runs basic recon, seeds the dual graph, then hands control to the reactive
//! engine with an executor that calls agents through the model pool.

use crate::exploration_graph::DualGraph;
use crate::pipeline::RunOutput;
use crate::planner::{PlannerConfig, PlannerIntent, IntentAction};
use crate::pool::ModelPool;
use crate::reactive::{self, ExecFn, ReactiveConfig, WorkCtx, WorkOutcome};
use crate::types::RunConfig;
use crate::agents::Library;
use futures::FutureExt;
use std::collections::HashSet;
use std::path::Path;
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc::Sender;

/// Extract operator constraints from run config (same logic as pipeline's private helper).
fn operator_constraints(cfg: &RunConfig) -> crate::constraints::ConstraintSet {
    let text = [cfg.objective.as_deref(), cfg.instructions.as_deref(), cfg.out_of_scope.as_deref()]
        .into_iter().flatten().collect::<Vec<_>>().join("\n");
    if text.trim().is_empty() { return crate::constraints::ConstraintSet::new(); }
    crate::constraints::extract(&text, &cfg.target, None)
}

fn env_usize(key: &str, default: usize) -> usize {
    std::env::var(key)
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(default)
}

/// Rounds a worker may take for an intent, weighted by planner priority so the
/// budget goes to the intents that matter (cost control).
/// The three things a worker can report about a line of its own output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Label {
    Finding,
    Negative,
    Fact,
}

/// Classify one line of a worker's reply.
///
/// This used to be `trimmed.strip_prefix("Finding:")`. Models write
/// `**Finding:**`, `- Negative:`, `#### Fact:` — markdown, every time — so the
/// prefix never matched, the structured parse found nothing, and control fell
/// through to a substring fallback that asked whether the line contained the
/// word "vulnerable".
///
/// Run ns-1796764101 shows what that costs. The model reported, correctly:
///
///   **Negative: No SPF, DMARC, or DNSSEC** — … leaving the domain spoofable
///   in email and vulnerable to DNS cache poisoning.
///
/// The label was invisible behind `**`; the fallback saw "vulnerable"; the
/// negative was published as a medium-severity FINDING. Three of that run's
/// four findings were negatives promoted this way.
fn classify(line: &str) -> Option<(Label, String)> {
    // Strip list bullets, block quotes and headings, then emphasis.
    let t = line.trim();
    let t = t.trim_start_matches(|c| matches!(c, '-' | '*' | '+' | '>' | '#' | ' ' | '\t' | '•'));
    let t = t.trim_start_matches(|c| matches!(c, '*' | '_' | '`'));
    let lower = t.to_ascii_lowercase();
    for (name, label) in [
        ("negative", Label::Negative),
        ("finding", Label::Finding),
        ("fact", Label::Fact),
    ] {
        if let Some(rest) = lower.strip_prefix(name) {
            // Accept `Finding:`, `Finding**:`, `Finding:**`, and the
            // parenthetical the model actually writes:
            //   **Finding (inherited from deterministic probe): …**
            // Without this the line matched no label and was dropped entirely
            // — neither finding nor fact, just gone.
            let mut skip = rest.len() - rest.trim_start_matches(|c| matches!(c, '*' | '_' | '`' | ' ')).len();
            if rest[skip..].starts_with('(') {
                match rest[skip..].find(')') {
                    Some(close) => {
                        skip += close + 1;
                        skip += rest[skip..].len() - rest[skip..].trim_start_matches(' ').len();
                    }
                    None => continue,
                }
            }
            let after = &rest[skip..];
            if !after.starts_with(':') {
                continue;
            }
            let body = t[name.len() + skip + 1..]
                .trim_start_matches(|c| matches!(c, '*' | '_' | '`' | ' ' | '—' | '-'))
                // `**Finding: X**` closes its emphasis after the body, so the
                // title carried a trailing `**` into the report. Backticks are
                // NOT stripped here: a body ending in `/api` is quoting a path.
                .trim_end_matches(['*', '_', ' '])
                .trim()
                .to_string();
            return Some((label, body));
        }
    }
    None
}

/// Where a line of worker output is actually filed.
///
/// `classify` reads the label the model wrote; this decides whether to honour
/// it. The label is a claim, not a verdict: run 7 filed "`/admin` ... returns
/// 403 — no administrative surface is exposed" and the bare word "none" under
/// `Finding:`. A report that repeats the model's labelling repeats its
/// mistakes, so a body that denies an outcome is filed as the negative it is,
/// and a body that says nothing is filed nowhere.
fn route(line: &str) -> Option<(Label, String)> {
    match classify(line)? {
        (Label::Finding, body) => {
            if says_nothing(&body) {
                None
            } else if negated(&body.to_ascii_lowercase()) {
                Some((Label::Negative, body))
            } else {
                Some((Label::Finding, body))
            }
        }
        other => Some(other),
    }
}

/// Does this line deny something rather than assert it?
///
/// The old fallback only knew the exact phrase "not vulnerable", so every other
/// way of saying nothing-was-found — "no evidence of", "were not requested",
/// "could not be confirmed" — fell through to the branch that looks for the
/// word "vulnerable" and publishes a finding.
fn negated(lower: &str) -> bool {
    [
        "not vulnerable",
        "no vulnerability",
        "no vulnerabilities",
        "not exploitable",
        "no evidence",
        "not reachable",
        "not requested",
        "not confirmed",
        "could not",
        "unable to",
        "were not",
        "was not",
        "is not",
        "are not",
        "nothing was",
        "no indication",
        "unverified",
    ]
    .iter()
    .any(|n| lower.contains(n))
        || denies_outcome(lower)
}

/// The generic shape a literal phrase list keeps missing: "no <something>
/// <verb>", where the verb is the one that would have made it a finding.
///
/// Run 7 published two of these as findings — "no administrative surface is
/// exposed" and "no SSRF-capable parameter was identified" — because neither
/// sentence contains any phrase from the list above. Growing the list one
/// sentence at a time loses to the next wording; matching the shape does not.
fn denies_outcome(lower: &str) -> bool {
    const OUTCOMES: &[&str] = &[
        "exposed",
        "reachable",
        "accessible",
        "identified",
        "found",
        "detected",
        "observed",
        "discovered",
        "present",
        "available",
        "returned",
        "disclosed",
        "possible",
        "vulnerable",
    ];
    // How far past the "no" the verb may sit: enough for a noun phrase
    // ("no SSRF-capable parameter was identified"), not a whole sentence.
    const WINDOW: usize = 64;

    let bytes = lower.as_bytes();
    let mut from = 0usize;
    while let Some(rel) = lower[from..].find("no ") {
        let at = from + rel;
        from = at + 3;
        // A word boundary before "no", so "casino " and "know " do not match.
        if at > 0 && !matches!(bytes[at - 1], b' ' | b'(' | b',' | b';' | b'-' | b'\t') {
            continue;
        }
        // `from + WINDOW` is a byte count, and the sentences this reads are
        // full of em dashes: cutting there split a '—' and panicked the whole
        // parse loop, losing a worker's entire reply (run ns-1796789239).
        let mut end = lower.len().min(from + WINDOW);
        while end > from && !lower.is_char_boundary(end) {
            end -= 1;
        }
        let window = &lower[from..end];
        // Stop at a clause break: the denial does not reach past it.
        let clause = window
            .find(['.', ';', ','])
            .map(|i| &window[..i])
            .unwrap_or(window);
        // "no authentication is present" and "no rate limiting was found"
        // match the same shape but mean the opposite: the thing absent is a
        // control, and its absence is the finding. Only the absence of an
        // attack surface is a denial.
        const CONTROLS: &[&str] = &[
            "authentication",
            "authorization",
            "rate limit",
            "rate-limit",
            "csrf token",
            "validation",
            "sanitiz",
            "spf",
            "dmarc",
            "dkim",
            "dnssec",
            "hsts",
            "csp",
            "content-security",
            "signing",
            "encryption",
            "tls",
            "https",
            "x-frame-options",
            "same-origin",
            "lockout",
            "mfa",
            "2fa",
        ];
        if CONTROLS.iter().any(|c| clause.contains(c)) {
            continue;
        }
        if OUTCOMES.iter().any(|v| clause.contains(v)) {
            return true;
        }
    }
    false
}

/// A body that says nothing. The worker writes these when a section of its
/// template has no content — run 7 shipped a finding whose whole text was
/// "none. The response is a Cloudflare edge rejection".
fn says_nothing(body: &str) -> bool {
    let b = body
        .trim()
        .trim_start_matches(['*', '_', '`', ' '])
        .to_ascii_lowercase();
    b.is_empty()
        || b == "none"
        || b == "n/a"
        || b == "na"
        || b == "nothing"
        || b.starts_with("none.")
        || b.starts_with("none ")
        || b.starts_with("n/a.")
        || b.starts_with("n/a ")
}

/// The part of a finding that states the weakness, with the impact clause cut off.
///
/// The reporting contract asks for "<weakness> — <what an attacker gains>", so
/// every finding now ends in a sentence naming the attacks the weakness could
/// feed. Grading on the whole line read those as the finding's own class:
/// "Internal address disclosure — … to aim SSRF … attacks at" graded as an
/// SSRF, and "allows inline script — … becomes directly exploitable XSS"
/// graded as an XSS. Neither is the weakness that was found.
fn claim_head(text: &str) -> &str {
    const CUTS: &[&str] = &[
        "—", "–", " - ", ";", "an attacker", "allowing", "letting", "enabling",
        "which allows", "so that", "so an", "giving an", "to aim",
    ];
    let lower = text.to_ascii_lowercase();
    let mut end = text.len();
    for m in CUTS {
        if let Some(i) = lower.find(m) {
            end = end.min(i);
        }
    }
    text[..end].trim()
}

/// `haystack.contains(needle)` with word boundaries.
///
/// Without this, the three-letter needle "rce" matched inside "policy
/// enforcement", so "no DMARC record" graded as OS command injection — high.
/// Short acronyms are exactly the needles a severity table needs and exactly
/// the ones a substring match gets wrong.
fn contains_word(hay: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    // A needle that starts or ends on punctuation ("cve-") carries its own
    // boundary there; requiring another would never match.
    let open_bounded = !needle.as_bytes()[0].is_ascii_alphanumeric();
    let close_bounded = !needle.as_bytes()[needle.len() - 1].is_ascii_alphanumeric();
    let bytes = hay.as_bytes();
    let mut from = 0usize;
    while let Some(rel) = hay[from..].find(needle) {
        let at = from + rel;
        from = at + 1;
        let after = at + needle.len();
        let before_ok = open_bounded || at == 0 || !bytes[at - 1].is_ascii_alphanumeric();
        let after_ok =
            close_bounded || after >= bytes.len() || !bytes[after].is_ascii_alphanumeric();
        if before_ok && after_ok {
            return true;
        }
    }
    false
}

/// The CWE a free-text finding is claiming, so severity comes from the
/// vulnerability class rather than from a constant.
///
/// Reactive findings carry no structured CWE — they are a sentence a worker
/// wrote. Matching the sentence to a CWE lets `claims::cwe_severity_floor`,
/// which is already the project's severity table, do the grading; nothing here
/// invents a second one.
fn cwe_of(text: &str) -> &'static str {
    let t = claim_head(text).to_ascii_lowercase();
    // Ordered: the most specific class that matches wins, so "sql injection"
    // is not swallowed by the generic "injection" of a lower rung.
    const CLASSES: &[(&[&str], &str)] = &[
        (&["sql injection", "sqli", "union select", "error-based injection"], "89"),
        (&["command injection", "remote code execution", "rce", "os command"], "78"),
        (&["deserializ"], "502"),
        (&["template injection", "ssti"], "1336"),
        (&["xml external entity", "xxe"], "611"),
        (&["server-side request forgery", "ssrf"], "918"),
        (&["path traversal", "directory traversal", "local file inclusion", "lfi"], "22"),
        (&["cross-site scripting", "xss"], "79"),
        (&["cross-site request forgery", "csrf"], "352"),
        (&["open redirect", "unvalidated redirect"], "601"),
        (&["hardcoded credential", "api key", "access key", "private key", "password disclosure", "credentials exposed", "secret key"], "798"),
        (&["insecure direct object", "idor", "broken access control", "missing access control", "unauthorized access"], "639"),
        (&["privilege escalation", "privesc"], "269"),
        (&["authentication bypass", "auth bypass", "login bypass"], "287"),
        (&["brute force", "rate limiting", "rate limit"], "307"),
        (&["weak tls", "weak key", "weak cipher", "weak ssl", "inadequate encryption", "rsa 256", "rsa 512", "rc4", "sslv2", "sslv3", "md5 signature"], "326"),
        (&["known cve", "cve-", "outdated", "end of life", "unpatched"], "1104"),
    ];
    for (needles, cwe) in CLASSES {
        if needles.iter().any(|n| contains_word(&t, n)) {
            return cwe;
        }
    }
    // Everything else — a disclosed path, a sitemap, a banner, a missing
    // hardening header — is information. CWE-200 is not in the floor table,
    // so it grades as Info, which is what these are.
    "200"
}

/// Severity for a reactive finding, from its claimed vulnerability class.
///
/// Every reactive finding used to be born `"medium"`. That made a sitemap
/// listing and a SQL injection the same colour in the report, and no amount of
/// better reporting could separate them afterwards.
fn severity_of(text: &str) -> String {
    crate::claims::cwe_severity_floor(cwe_of(text)).to_ascii_lowercase()
}

/// What the model is asked for once the target has actually been measured.
///
/// The instruction it replaces was "Perform reconnaissance and return
/// structured JSON results" with no tool and no request available — so the
/// answer was necessarily invented, and the planner built intents from it.
/// Now the measurement is the fact and this asks only for leads.
/// What the three labels mean, stated once for every worker role.
///
/// The roles used to carry their own one-line version ("report findings as
/// 'Finding: ...'"), which said where to put a finding but never what one is.
/// Run 7 filed a sitemap listing, a 403, and the sentence "none" under
/// `Finding:` — all true, none of them a finding. The deterministic guard in
/// `classify`/`negated` catches the denials; this catches the rest at source.
const REPORTING_CONTRACT: &str = "\
REPORTING. Every line of your answer that reports something must start with one \
of exactly three labels. Pick by what the line claims, not by how interesting it is.\n\n\
Finding: a specific security weakness you have evidence for, with the evidence on \
the same line. It must name what an attacker gains. If you cannot say what an \
attacker gains, it is not a Finding.\n\
Fact: something true about the target that is not itself a weakness — a path that \
exists, a header that is present, a technology banner, a sitemap, a redirect, a \
WAF being in the way. Most of what you learn is a Fact.\n\
Negative: you tested something and it did not work, is not reachable, is not \
exposed, or is blocked. A thing you could NOT reach is a Negative even when the \
attempt was interesting.\n\n\
Write nothing under a label you have no content for — omit the label instead of \
writing 'none'. Do not restate one result under two labels. Severity is graded \
from the class of weakness you name, so name it precisely (\"SQL injection\", \
\"path traversal\", \"internal address disclosure\") rather than describing it, and \
name it at the START of the line, before the dash — everything after the dash is \
read as impact, not as the class.";

const CANDIDATE_SURFACE_SYS: &str =
    "You are a web reconnaissance specialist. You are given what the harness MEASURED on the target. \
     Propose ADDITIONAL surface worth probing that the measurement does not already name: likely \
     subdomains, endpoints, parameters. Return JSON with keys: subdomains, endpoints, params, hosts. \
     Everything you return is a hypothesis to be confirmed by a request, not a fact — do not restate \
     the measured data as if you had found it.";

/// Render a probe as the surface of record, including what its files disclosed.
///
/// `disclosure` is wired into `probe_in_scope`, so the paths a robots.txt or an
/// OpenAPI document names are available here — and useless unless they are put
/// where the planner reads them.
fn measured_block(p: &crate::probe::Probe) -> String {
    let files: String = p.disclosures.iter().map(|d| d.to_block()).collect();
    format!(
        "MEASURED SURFACE (the harness fetched this; treat as fact):\n{}\n{}",
        crate::probe::probe_json(p),
        if files.is_empty() {
            String::new()
        } else {
            format!("\nFILES READ — paths below are already scope-filtered:\n{files}")
        }
    )
}

/// Wall-clock bound on a reactive run.
///
/// `reactive::run` implements the entire deadline path — signal the workers to
/// wrap up, drain what is in flight within `drain_grace`, stop, and report
/// `EndReason::Deadline` — and `reactive.rs` has a test asserting it works.
/// The bridge passed `None`, so none of it ever ran, and a reactive run had no
/// wall-clock bound of any kind.
///
/// Run ns-1796743433 sat for 2h41m on 15s of CPU: every thread parked in the
/// scheduler, no task runnable, nothing written for half an hour, and nothing
/// in the process that would ever end it. The comment this replaces said to
/// use the token budget instead, but a token budget cannot cover this — a run
/// that stops making calls stops spending, and then waits forever.
///
/// The deadline asks for a wrap-up, it does not kill: a legitimately long run
/// reaches it and still writes its report. `NEUROSPLOIT_RUN_SECS=0` opts out
/// for an operator who wants to sit with a run indefinitely.
fn reactive_deadline() -> Option<std::time::Duration> {
    match std::env::var("NEUROSPLOIT_RUN_SECS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
    {
        Some(0) => None,
        Some(n) => Some(std::time::Duration::from_secs(n)),
        None => Some(std::time::Duration::from_secs(90 * 60)),
    }
}

/// Tool-calling rounds one intent gets, by priority.
///
/// Two bugs lived here.
///
/// The tiers were `base.min(3)` and `base.min(2)`, which ignore `base`: with
/// `NEUROSPLOIT_WORKER_TOOL_ROUNDS=10` a medium-priority intent still got 3 and
/// a low one still got 2, so the documented knob did nothing for two of the
/// three tiers. They are fractions of the base now, so raising it raises all
/// of them.
///
/// And the base was 4 — one tool call per round — while the run-wide budget it
/// shares a job with allows hundreds. Run ns-1796764101 finished having spent
/// 47 of 320 permitted calls, because every worker hit this cap first: the
/// looser limiter could never bind. In that run the worker was handed 37
/// measured paths from the target's own robots.txt and sitemap and then cut
/// off after spending its rounds on the two seed URLs — it said so itself, in
/// a negative naming /admin, /api/, /conta, /go/ and /buscar as unverified.
///
/// 8 rounds costs more than 4. The shared budget, not this, is where an
/// operator caps total spend.
/// Rounds a worker gets, by how much the planner wanted this intent.
///
/// A round is one full think-act-observe step: the model reads what it has,
/// runs something, and sees the result. Exploiting anything takes a sequence of
/// them -- find the parameter, see how it answers, shape the payload, confirm
/// it, then prove it -- and the first one or two are always spent just looking.
/// The old ceiling gave an attack intent six, of which a missing binary could
/// eat two, and that is why workers reported `/api -> 307` and stopped: they
/// ran out of turns before they ran out of ideas.
///
/// The run-wide `ToolBudget` is what actually bounds cost, and it is shared, so
/// a worker that finishes early leaves its rounds to the others. This number
/// only decides how long one worker may keep pulling on a thread.
fn rounds_for(priority: u32) -> usize {
    let base = env_usize("NEUROSPLOIT_WORKER_TOOL_ROUNDS", 24).clamp(1, 60);
    let n = if priority >= 80 {
        base
    } else if priority >= 40 {
        base * 3 / 4
    } else {
        base / 2
    };
    n.max(1)
}

/// Entry point for the reactive engine, matching pipeline::run()'s signature.
pub async fn run_reactive(
    mut cfg: RunConfig,
    _lib: &Library,
    pool: &ModelPool,
    tx: Sender<String>,
) -> RunOutput {
    let _ = tx.send("[reactive] starting event-driven engine".into()).await;

    // --- Setup workdir ---
    let workdir = if let Some(d) = &cfg.workdir {
        let _ = std::fs::create_dir_all(d);
        d.clone()
    } else {
        let run_name = format!("ns-reactive-{}", std::process::id());
        let d = std::env::current_dir()
            .unwrap_or_else(|_| std::path::PathBuf::from("."))
            .join(&run_name)
            .display()
            .to_string();
        let _ = std::fs::create_dir_all(&d);
        cfg.workdir = Some(d.clone());
        d
    };

    // --- Engagement mode ---
    //
    // The reactive engine used to be web-only regardless of what the operator
    // asked for: `host`/`network`/`ad` engagements either never reached it
    // (Mode::Host had no reactive dispatch) or, once dispatched, were probed as
    // if they were an HTTP target. A bare IP/hostname with no profile is still
    // infrastructure, not a web URL.
    let profile = cfg
        .profile
        .as_deref()
        .and_then(crate::profile::Profile::parse);
    let target_is_url = cfg.target.starts_with("http://") || cfg.target.starts_with("https://");
    let is_ad = matches!(&profile, Some(crate::profile::Profile::Ad));
    let is_network = matches!(&profile, Some(crate::profile::Profile::Network));
    let host_mode = is_ad || is_network || (profile.is_none() && !target_is_url);
    let catalog_mode = if is_ad {
        "ad"
    } else if host_mode {
        "host"
    } else {
        "run"
    };
    let directives = Arc::new(crate::pipeline::operator_directives(&cfg));
    let _ = tx
        .send(format!(
            "[reactive] mode: {}",
            if is_ad {
                "active directory"
            } else if host_mode {
                "host/network"
            } else {
                "web"
            }
        ))
        .await;

    // --- Recon ---
    //
    // This used to be one `pool.complete` call whose entire content was:
    //
    //   "You are a web reconnaissance specialist. Enumerate the target's
    //    surface: subdomains, endpoints, technologies, open ports."
    //   "Target: {t}\nPerform reconnaissance and return structured JSON."
    //
    // No tool, no request, no probe — the model was asked to perform recon on
    // a host it cannot reach, and whatever it produced became the surface the
    // planner built its intents from. Measured across four runs against a real
    // target, that surface was 100, 710, 1154 and 1432 characters. The 100-char
    // run yielded two intents, went quiescent, and idled until the deadline.
    //
    // The target is now actually fetched. `probe_in_scope` is the harness's own
    // network chokepoint: it checks scope, measures headers, cookies, CORS, the
    // 404 baseline and forms, and reads the sensitive files it finds rather than
    // counting them (see `disclosure`). Its facts are the surface of record.
    //
    // The model's guesses are kept, because a plausible subdomain is worth
    // trying, but they are labelled as guesses — the planner can tell a
    // measurement from a hypothesis only if we tell it.
    let recon_text = if !cfg.offline && host_mode {
        let host = crate::scope::host_of(&cfg.target);
        let _ = tx.send(format!("[reactive] host recon on {host}...")).await;
        let mut measured = String::new();
        if target_is_url {
            let p = crate::probe::probe_in_scope(&cfg.target, &crate::pipeline::effective_scope(&cfg)).await;
            let _ = tx.send(format!("[reactive] {}", crate::probe::probe_summary(&p))).await;
            measured.push_str(&measured_block(&p));
        } else {
            measured.push_str(&crate::svc_probe::scan_enrich_and_lookup(&cfg, &host, &tx).await);
        }
        // Same deterministic kernel/binary pass run_host does, when the
        // operator supplied authorized SSH/Windows credentials.
        if is_network || is_ad {
            if let Some(creds) = cfg.creds_path.as_deref().and_then(|p| crate::creds::Creds::load(Path::new(p))) {
                if let Some(ssh) = &creds.ssh {
                    measured.push_str(&crate::kernel_recon::linux_kernel_facts(&cfg, ssh, &tx).await);
                }
                if let Some(win) = &creds.win {
                    if let Some(wd) = cfg.workdir.as_deref() {
                        measured.push_str(&crate::winbin_harvest::harvest_and_analyze(&cfg, win, Path::new(wd), &tx).await);
                    }
                }
            }
        }
        let _ = tx.send("[reactive] asking for host surface interpretation...".into()).await;
        let user = format!(
            "{}{}Target: {}\n\nDETERMINISTIC RECON (measured — treat as fact):\n{}\n\nName additional in-scope hosts, services or attack paths worth testing. Do not re-scan ports already listed.",
            directives.as_str(),
            profile.as_ref().map(|p| p.recon_hint()).unwrap_or(""),
            cfg.target,
            measured.chars().take(12000).collect::<String>(),
        );
        let guessed = match pool.complete(crate::pipeline::HOST_RECON_SYS, &user).await {
            Ok((_, text)) => {
                let _ = tx.send(format!("[reactive] host surface: {} chars (unverified)", text.len())).await;
                text
            }
            Err(e) => {
                let _ = tx.send(format!("[reactive] host surface interpretation failed: {e} — continuing on measured facts alone")).await;
                String::new()
            }
        };
        if guessed.trim().is_empty() {
            measured
        } else {
            format!("{measured}\n\nCANDIDATE SURFACE (model guesses — CONFIRM each before reporting anything about it):\n{guessed}")
        }
    } else if !cfg.offline {
        let _ = tx.send("[reactive] probing the target...".into()).await;
        let measured = {
            let p = crate::probe::probe_in_scope(&cfg.target, &crate::pipeline::effective_scope(&cfg)).await;
            let _ = tx.send(format!("[reactive] {}", crate::probe::probe_summary(&p))).await;
            let secrets: usize = p.disclosures.iter().map(|d| d.secrets.len()).sum();
            if secrets > 0 {
                let _ = tx
                    .send(format!("[reactive] ⚠ {secrets} secret-shaped value(s) in files the target serves"))
                    .await;
            }
            measured_block(&p)
        };

        let _ = tx.send("[reactive] asking for candidate surface...".into()).await;
        let user = format!("Target: {}\n\n{measured}\n\nWhat else is worth probing?", cfg.target);
        let system = CANDIDATE_SURFACE_SYS;
        let guessed = match pool.complete(system, &user).await {
            Ok((_, text)) => {
                let _ = tx.send(format!("[reactive] candidate surface: {} chars (unverified)", text.len())).await;
                text
            }
            Err(e) => {
                let _ = tx.send(format!("[reactive] candidate surface failed: {e} — continuing on measured facts alone")).await;
                String::new()
            }
        };
        if guessed.trim().is_empty() {
            measured
        } else {
            format!("{measured}\n\nCANDIDATE SURFACE (a model's guesses — CONFIRM each with a request before reporting anything about it):\n{guessed}")
        }
    } else {
        let _ = tx.send("[reactive] offline mode — skipping recon".into()).await;
        String::new()
    };

    // --- Seed dual graph from recon ---
    let graph_dir = Path::new(&workdir).join("graphs");
    let _ = std::fs::create_dir_all(&graph_dir);
    let scope = crate::pipeline::effective_scope(&cfg);
    let scope_check = move |url: &str| {
        matches!(scope.check(url, crate::scope::Action::Probe), crate::scope::Decision::Allow)
    };
    let mut graph = DualGraph::load(&graph_dir).unwrap_or_default();
    crate::dual_build::add_recon(&mut graph, &cfg.target, &recon_text, &scope_check);
    // Automatic fingerprint → CVE enrichment, folded into the graph as facts so
    // the planner/workers see them without a separate command.
    {
        let fps = crate::cve_lookup::extract(&recon_text);
        if !fps.is_empty() {
            let hits = crate::cve_lookup::lookup(&fps).await;
            if !hits.is_empty() {
                let goal = graph
                    .exploration
                    .nodes
                    .iter()
                    .find(|n| matches!(n.kind, crate::exploration_graph::ExplorationKind::Goal))
                    .map(|n| n.id.clone())
                    .unwrap_or_else(|| {
                        graph
                            .exploration
                            .add_goal(&format!("Assess {}", cfg.target), "cve-lookup")
                    });
                for h in &hits {
                    graph.exploration.add_fact(
                        &format!("cve:{}:{}/{}@{}", h.id, h.product, h.version, cfg.target),
                        &goal,
                        "cve-lookup",
                    );
                }
                let _ = tx
                    .send(format!(
                        "[reactive] CVE lookup: {} known CVE(s) from fingerprints",
                        hits.len()
                    ))
                    .await;
            }
        }
    }
    let _ = graph.save(&graph_dir);

    // --- Deterministic probes (run before LLM agents, same as pipeline) ---
    let mut probe_loot: Vec<String> = Vec::new();
    let mut probe_evidence: Vec<String> = Vec::new();
    if !cfg.offline && !host_mode {
        let _ = tx.send("[reactive] running deterministic probes...".into()).await;
        let probe_timeout: u64 = 15;

        // Shell runner for deterministic probes (no LLM, just command execution)
        let run_cmd = |cmd: String| {
            async move {
                let output = tokio::process::Command::new("sh")
                    .arg("-c")
                    .arg(&cmd)
                    .output()
                    .await
                    .ok()?;
                if output.status.success() || !output.stdout.is_empty() {
                    Some(String::from_utf8_lossy(&output.stdout).to_string())
                } else {
                    None
                }
            }
        };

        // Extract domain from target (strip scheme/port/path)
        let domain = cfg.target
            .trim_start_matches("http://")
            .trim_start_matches("https://")
            .split('/')
            .next()
            .unwrap_or(&cfg.target)
            .split(':')
            .next()
            .unwrap_or(&cfg.target);

        // 1. DNS probe
        let _ = tx.send("[reactive] probe: dns...".into()).await;
        let dns_facts = crate::dns_probe::probe_dns(domain, &[], probe_timeout, &run_cmd).await;
        probe_loot.extend(dns_facts.loot.clone());
        if !dns_facts.evidence.is_empty() {
            probe_evidence.push(format!("[DNS]\n{}", dns_facts.evidence));
        }
        let _ = tx.send(format!("[reactive] dns: {} records, {} loot", dns_facts.records.len(), dns_facts.loot.len())).await;

        // 2. TLS/SSL probe on common ports
        let _ = tx.send("[reactive] probe: tls/ssl...".into()).await;
        let tls_ports: Vec<u16> = vec![443, 8443];
        let tls_facts = crate::ssl_probe::probe_tls(domain, &tls_ports, probe_timeout, &run_cmd).await;
        probe_loot.extend(tls_facts.loot.clone());
        if !tls_facts.evidence.is_empty() {
            probe_evidence.push(format!("[TLS]\n{}", tls_facts.evidence));
        }
        let _ = tx.send(format!("[reactive] tls: {} port(s) scanned, {} loot", tls_facts.ports.len(), tls_facts.loot.len())).await;

        // 3. Cloud probe
        let _ = tx.send("[reactive] probe: cloud metadata...".into()).await;
        let cloud_facts = crate::cloud_probe::probe_cloud(domain, &recon_text, probe_timeout, &run_cmd).await;
        probe_loot.extend(cloud_facts.loot.clone());
        if !cloud_facts.evidence.is_empty() {
            probe_evidence.push(format!("[CLOUD]\n{}", cloud_facts.evidence));
        }
        let _ = tx.send(format!("[reactive] cloud: provider={:?}, {} loot", cloud_facts.provider, cloud_facts.loot.len())).await;

        // 4. GraphQL probe — look for /graphql endpoints in recon
        let mut gql_urls: Vec<String> = Vec::new();
        for scheme in &["https", "http"] {
            gql_urls.push(format!("{}://{}/graphql", scheme, domain));
        }
        // Also scan recon text for GraphQL endpoint hints
        for line in recon_text.lines() {
            let lower = line.to_lowercase();
            if lower.contains("graphql") || lower.contains("/graphql") {
                for word in line.split_whitespace() {
                    if word.starts_with("http") && word.contains("graphql") {
                        gql_urls.push(word.to_string());
                    }
                }
            }
        }
        gql_urls.sort();
        gql_urls.dedup();
        if !gql_urls.is_empty() {
            let _ = tx.send(format!("[reactive] probe: graphql ({} endpoints)...", gql_urls.len())).await;
            let gql_facts = crate::graphql_probe::probe_graphql(&gql_urls, probe_timeout, &run_cmd).await;
            probe_loot.extend(gql_facts.loot.clone());
            if !gql_facts.evidence.is_empty() {
                probe_evidence.push(format!("[GRAPHQL]\n{}", gql_facts.evidence));
            }
            let _ = tx.send(format!("[reactive] graphql: {} endpoint(s), {} loot", gql_facts.endpoints.len(), gql_facts.loot.len())).await;
        }

        let _ = tx.send(format!(
            "[reactive] deterministic probes complete: {} total loot items",
            probe_loot.len()
        )).await;
    }

    // Feed probe results into dual graph as additional recon
    if !probe_loot.is_empty() {
        let probe_text = probe_evidence.join("\n\n");
        let scope2 = crate::pipeline::effective_scope(&cfg);
        let scope_check2 = move |url: &str| {
            matches!(scope2.check(url, crate::scope::Action::Probe), crate::scope::Decision::Allow)
        };
        crate::dual_build::add_recon(&mut graph, &cfg.target, &probe_text, &scope_check2);
        let _ = graph.save(&graph_dir);
    }

    // Verify what deterministic recon already surfaced (a hardcoded token in a
    // served file, credentials in a scan) before the first worker starts, so
    // wave one can reuse them instead of re-discovering.
    let live_sessions: Arc<Mutex<LiveSessions>> = Arc::new(Mutex::new(LiveSessions::default()));
    {
        let loot = ladder_loot(&graph, &probe_loot);
        let new_facts = ladder_step(&cfg, &live_sessions, &loot, &tx).await;
        if !new_facts.is_empty() {
            let goal = graph
                .exploration
                .nodes
                .iter()
                .find(|n| n.kind == crate::exploration_graph::ExplorationKind::Goal)
                .map(|n| n.id.clone())
                .unwrap_or_else(|| {
                    graph
                        .exploration
                        .add_goal(&format!("Assess {}", cfg.target), "credential-ladder")
                });
            for f in new_facts {
                graph.exploration.add_fact(&f, &goal, "credential-ladder");
            }
            let _ = graph.save(&graph_dir);
        }
    }

    // --- Build reactive config ---
    let reactive_cfg = ReactiveConfig {
        target: cfg.target.clone(),
        workers: cfg.concurrency.min(8).max(1),
        deadline: reactive_deadline(),
        state_dir: Some(graph_dir.clone()),
        workdir: Some(std::path::PathBuf::from(&workdir)),
        planner: PlannerConfig::default(),
        profile: Some(catalog_mode.to_string()),
        ..ReactiveConfig::new(&cfg.target)
    };

    // Resume from saved state if available
    let (graph, queue) = reactive::resume_state(&graph_dir)
        .map(|(g, q)| (g, Some(q)))
        .unwrap_or((graph, None));

    let handle = reactive::prepare(&reactive_cfg, graph, queue);

    // --- Load knowledge base from agent markdowns ---
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_default());
    let kb = Arc::new(crate::knowledge::load(&exe_dir));
    if !kb.is_empty() {
        let _ = tx.send(format!("[reactive] knowledge base: {} entries loaded", kb.len())).await;
    }

    // --- Resolve MCP profile context ---
    let mcp_context: Arc<String> = Arc::new(match &cfg.mcp_profile {
        Some(name) => {
            let profile = match name.as_str() {
                "web" => crate::mcp_profiles::Profile::Web,
                "mobile-android" => crate::mcp_profiles::Profile::MobileAndroid,
                "mobile-ios" => crate::mcp_profiles::Profile::MobileIos,
                "binary" => crate::mcp_profiles::Profile::BinaryAnalysis,
                "burp" => crate::mcp_profiles::Profile::BurpSuite,
                "cobaltstrike" | "cobalt" | "cs" => crate::mcp_profiles::Profile::CobaltStrike,
                "sliver" | "sliverc2" | "sliver-c2" => crate::mcp_profiles::Profile::SliverC2,
                "adaptix" | "adaptixc2" | "adaptix-c2" => crate::mcp_profiles::Profile::AdaptixC2,
                "havoc" | "havocc2" | "havoc-c2" => crate::mcp_profiles::Profile::HavocC2,
                "mythic" | "mythicc2" | "mythic-c2" => crate::mcp_profiles::Profile::MythicC2,
                "c2" => crate::mcp_profiles::Profile::SliverC2,
                "infra" | "host" => crate::mcp_profiles::Profile::Infra,
                "ad" | "internal" => crate::mcp_profiles::Profile::Ad,
                "cloud" => crate::mcp_profiles::Profile::Cloud,
                "kali" => crate::mcp_profiles::Profile::Kali,
                "nmap" => crate::mcp_profiles::Profile::Nmap,
                "full" => crate::mcp_profiles::Profile::Full,
                other => crate::mcp_profiles::Profile::Custom(other.to_string()),
            };
            let ctx = crate::mcp_profiles::prompt_context(&profile);
            let _ = tx.send(format!("[reactive] MCP profile '{}' active", name)).await;
            ctx
        }
        None => String::new(),
    });

    // --- Build the executor closure ---
    // SAFETY: pool is held alive by the caller (spawn_engagement) which owns the
    // JoinHandle that awaits this future. The wrapper makes the pointer Send+Sync.
    struct PoolHandle(*const ModelPool);
    unsafe impl Send for PoolHandle {}
    unsafe impl Sync for PoolHandle {}
    impl PoolHandle {
        fn get(&self) -> &ModelPool { unsafe { &*self.0 } }
    }
    let pool_handle = Arc::new(PoolHandle(pool as *const ModelPool));
    let cfg_arc = Arc::new(cfg.clone());
    let constraints = Arc::new(operator_constraints(&cfg));
    // Cost-aware worker tool loop (opt-in): one shared budget across all workers
    // bounds total LLM rounds, tool executions and concurrency.
    //
    // The budget is run-wide but was sized as if it were per-worker: a flat 60
    // calls whether one worker or eight shared it. In run ns-1796740423 four
    // workers burned it inside the first few intents, and from then on the log
    // is `tool-call budget exhausted ... 0 execution(s)` and `falling back to
    // single-shot` — the cost governor starved the work it exists to govern,
    // and the run reported no candidates at all.
    //
    // It scales with the workers that draw on it. Both env vars still set an
    // absolute run-wide ceiling when an operator wants one.
    let tool_budget: Option<Arc<crate::agentic_tools::ToolBudget>> =
        if std::env::var("NEUROSPLOIT_WORKER_TOOLS").ok().as_deref() == Some("1") {
            let workers = cfg.concurrency.min(8).max(1);
            Some(crate::agentic_tools::ToolBudget::new(
                // One run claimed 292 of its 320 calls and 211 of those failed on
                // a missing binary, so the ceiling was reached having executed 81
                // things. With provisioning on, nearly every claimed call now
                // runs something, and a worker allowed to pull on a thread needs
                // room to pull. Raised less than twofold; the real multiplier is
                // that the calls are no longer wasted.
                env_usize("NEUROSPLOIT_WORKER_TOOL_MAX_CALLS", 80 * workers),
                env_usize("NEUROSPLOIT_WORKER_TOOL_MAX_ROUNDS", 90 * workers),
                env_usize("NEUROSPLOIT_WORKER_TOOL_CONCURRENCY", 3),
            ))
        } else {
            None
        };
    let tx2 = tx.clone();
    let live_for_exec = live_sessions.clone();
    let directives_for_exec = directives.clone();
    let budget_for_exec = tool_budget.clone();
    let probe_context: Arc<String> = Arc::new(if probe_loot.is_empty() {
        String::new()
    } else {
        format!(
            "\n--- Deterministic Probe Results ---\n{}\n--- End Probe Results ---\n",
            probe_loot.join("\n")
        )
    });

    let exec: ExecFn = Arc::new(move |intent: PlannerIntent, ctx: WorkCtx| {
        let cfg = cfg_arc.clone();
        let tx = tx2.clone();
        let pool_handle = pool_handle.clone();
        let kb = kb.clone();
        let mcp_context = mcp_context.clone();
        let probe_context = probe_context.clone();
        let constraints = constraints.clone();
        let tool_budget = budget_for_exec.clone();
        let live = live_for_exec.clone();
        let directives = directives_for_exec.clone();

        async move {
            let _ = tx.send(format!("[reactive] worker: {:?} on {}", intent.action, intent.target)).await;

            // Build system + user prompts based on intent action. In host/AD
            // mode the same actions mean infrastructure work, not HTTP probing.
            let role = match intent.action {
                IntentAction::Recon if catalog_mode == "ad" => {
                    "You are an Active Directory reconnaissance specialist on an AUTHORIZED engagement. Enumerate the domain: users, groups, computers, trusts, shares, delegation and certificate services with netexec/impacket/bloodhound-python/ldapsearch. Stay in scope; never brute-force or run destructive actions."
                }
                IntentAction::Recon if catalog_mode == "host" => {
                    "You are an infrastructure reconnaissance specialist on an AUTHORIZED engagement against a HOST/IP. Enumerate services, versions, shares and auth surfaces with nmap/netexec/smbclient/ssh. Stay in scope; never brute-force or run destructive actions."
                }
                IntentAction::Recon => {
                    "You are a web security reconnaissance specialist. Enumerate the target surface: endpoints, parameters, technologies."
                }
                IntentAction::Exploit | IntentAction::Fuzz if catalog_mode != "run" => {
                    "You are an infrastructure exploitation specialist on an AUTHORIZED engagement. Test the specific vulnerability described against the named service with the relevant tool (netexec/impacket/nmap scripts/ssh), proving impact without destructive actions or denial of service."
                }
                IntentAction::Exploit | IntentAction::Fuzz => {
                    "You are a penetration testing specialist. Test the specific vulnerability described."
                }
                IntentAction::Validate => {
                    "You are a security validation specialist. Verify whether the described finding is real."
                }
                IntentAction::Chain if catalog_mode == "ad" => {
                    "You are an Active Directory privilege escalation and lateral movement specialist. Follow the described attack path inside the authorized domain (ACLs, delegation, ADCS, coercion, credential reuse) and record each confirmed gain as a Fact."
                }
                IntentAction::Chain if catalog_mode == "host" => {
                    "You are a Linux/Windows privilege escalation and lateral movement specialist. Reuse the described credentials/sessions to escalate and move within scope, and record each confirmed gain as a Fact."
                }
                IntentAction::Chain => {
                    "You are a privilege escalation and lateral movement specialist. Attempt to chain from the described foothold."
                }
                IntentAction::Probe | IntentAction::Retry => {
                    "You are a security testing agent. Execute the task precisely."
                }
            };
            let directives_block = if host_mode {
                format!("\n{}\n{}", directives.as_str(), crate::pipeline::HOST_TOOLING)
            } else {
                String::new()
            };
            let session_block = live.lock().unwrap().prompt_block();
            let system_prompt = format!("{role}\n\n{REPORTING_CONTRACT}");
            let system = system_prompt.as_str();

            // Inject methodology from knowledge base when relevant
            let task_desc = format!("{:?} {}", intent.action, intent.rationale);
            let methodology = kb.methodology_for(&task_desc, 2, 3000);
            // The MCP profile text names Playwright/REA tool ids (browser_navigate,
            // browser_click…). Those are dispatched by an MCP client, NOT by
            // `toolbox::run`, which is the only executor this worker's JSON
            // protocol reaches. Showing both lists made the model pick the first
            // one and fail every round on a name the loop cannot call, so when
            // the tool loop is on the MCP block is marked as what it is: context
            // about the engagement, not a menu of callable ids.
            let mcp_block = if mcp_context.is_empty() {
                String::new()
            } else if tool_budget.is_some() {
                format!(
                    "\nENGAGEMENT CONTEXT (background — these tool names are NOT callable from \
                     this loop; only TOOL CATALOG ids below are):\n{}\n",
                    *mcp_context
                )
            } else {
                format!("\n{}\n", *mcp_context)
            };
            let probe_block = if probe_context.is_empty() { String::new() } else { (*probe_context).clone() };
            // Compact the shared activity transcript so a long run keeps the
            // signal (receipts, findings, errors) without overflowing the window.
            let activity_block = crate::context::compact(&crate::activity::prompt_block(cfg.workdir.as_deref(), None), 6000);
            // With the worker tool loop on, the model must see the real catalog so
            // it calls existing tool IDs instead of hallucinating (and burning rounds).
            let catalog_block = if tool_budget.is_some() {
                let shell = if cfg.sandbox.is_some() {
                    "\n\nSHELL: tool \"sh\" runs `args` as a command in the Kali sandbox --                      pipes, redirection and loops included, and you may install what you need                      (`apt-get install -y ...`). Use it whenever the catalog does not have the                      exact command you want; prefer a catalog ID when one fits, because those                      are parsed into findings for you. The engagement scope and the operator's                      constraints apply to what you type, so stay on the target."
                } else {
                    ""
                };
                format!(
                    "\n\nTOOL CATALOG (ids you can call):\n{}{}",
                    crate::toolbox::agent_catalog(catalog_mode),
                    shell
                )
            } else {
                String::new()
            };
            let c2x_block = crate::c2_reuse::context();
            // The operator-approved plan, when the run was armed with a
            // Playbook. Prepended to the fact-gated next steps so a worker
            // reads the engagement's shape before the chain's current edge.
            let ad_block = format!(
                "{}{}",
                cfg.playbook.as_ref().map(|p| p.prompt_block()).unwrap_or_default(),
                crate::recipe::prompt_block(cfg.workdir.as_deref())
            );
            // Cross-run few-shot memory (opt-in): proven techniques + exemplars
            // seed the worker so it tries what worked before, not a re-derivation.
            let campaign_block = if std::env::var("NEUROSPLOIT_CAMPAIGN").ok().as_deref() == Some("1") {
                crate::campaign::seed_block(catalog_mode, "")
            } else {
                String::new()
            };

            let user = format!(
                "Target: {}\nTask: {:?}\nSpecific target: {}\nRationale: {}{}\
                 {}{}{}{}{}{}{}{}{}\n\
                 Execute this task. Report results using the prefixes: Finding:, Fact:, Negative:\n\
                 {}",
                cfg.target,
                intent.action,
                intent.target,
                intent.rationale,
                directives_block,
                if methodology.is_empty() { String::new() } else { format!("\n\n{}", methodology) },
                mcp_block,
                probe_block,
                session_block,
                activity_block,
                catalog_block,
                c2x_block,
                ad_block,
                campaign_block,
                if ctx.wrapping() { "\nWRAP-UP: Time is running out. Persist your results NOW and stop." } else { "" },
            );

             // AD receipts extracted deterministically from the tools this worker
             // runs (netexec/impacket/certipy) become facts for the chain.
             let mut ad_facts: Vec<String> = Vec::new();
             let mut cve_facts: Vec<String> = Vec::new();
             // Cloud/container/pivot receipts (aws/gcloud/az/kubectl/docker/chisel…)
             // close the non-AD recipe chains the same way.
             let mut wf_facts: Vec<String> = Vec::new();
            let result = if let Some(budget) = tool_budget.clone() {
                // Impactful, cost-aware worker: plan → run real tools → observe →
                // decide, bounded by the shared budget. Every tool call is recorded
                // by the activity store, and identical commands are reused.
                let run_cfg = crate::toolbox::ToolRunConfig {
                    sandbox: cfg.sandbox.clone(),
                    // A sandbox is a throwaway Kali container, and installing a
                    // tool in one is as allowed as running it there -- the same
                    // rule the phased pipeline has always applied
                    // (`pipeline::provision_allowed`). Requiring a flag on top of
                    // `--sandbox` is how a run announces "sandbox enabled" and
                    // then spends 211 of 292 rounds on "not installed".
                    provision: std::env::var("NEUROSPLOIT_PROVISION").ok().as_deref() == Some("1")
                        || cfg.sandbox.is_some(),
                    timeout_secs: Some(120),
                    audit_dir: cfg.workdir.as_ref().map(|w| std::path::PathBuf::from(w).join("toolbox")),
                    scope: Some(crate::pipeline::effective_scope(&cfg)),
                    constraints: (*constraints).clone(),
                };
                let mut ac = crate::agentic_tools::AgenticConfig::new(cfg.stealth);
                ac.max_rounds = rounds_for(intent.priority);
                ac.dedupe = true;
                ac.workdir = cfg.workdir.clone();
                ac.budget = Some(budget.clone());
                let label = format!("reactive:{}", intent.id);
                let ar = crate::agentic_tools::run(
                    pool_handle.get(),
                    &label,
                    system,
                    &user,
                    &cfg.target,
                    run_cfg,
                    ac,
                    &tx,
                )
                .await;
                let _ = tx
                    .send(format!(
                        "[reactive] worker tools: {} round(s), {} execution(s) — {}{}",
                        ar.rounds_used,
                        ar.runs.len(),
                        ar.stopped_reason,
                        if ar.final_text.trim().is_empty() { "; falling back to single-shot" } else { "" }
                    ))
                    .await;
                for run in &ar.runs {
                    let combined = format!("{}\n{}", run.stdout, run.stderr);
                    let receipts = crate::ad_evidence::classify(&run.tool, &combined);
                    crate::ad_recipe::record(cfg.workdir.as_deref(), &receipts);
                    for r in receipts {
                        let f = r.fact();
                        if !ad_facts.contains(&f) {
                            ad_facts.push(f);
                        }
                    }
                    let cloud = crate::cloud_evidence::classify(&run.tool, &combined);
                    crate::cloud_evidence::record(cfg.workdir.as_deref(), &cloud);
                    for r in cloud {
                        let f = r.fact();
                        if !wf_facts.contains(&f) {
                            wf_facts.push(f);
                        }
                    }
                    let re = crate::re_evidence::classify(&run.tool, &combined);
                    crate::cloud_evidence::record(cfg.workdir.as_deref(), &re);
                    for r in re {
                        let f = r.fact();
                        if !wf_facts.contains(&f) {
                            wf_facts.push(f);
                        }
                    }
                    // Fingerprint → known CVE (offline index). The agent still
                    // verifies with a nuclei template / PoC before reporting.
                    let fps = crate::cve_lookup::extract(&combined);
                    for hit in crate::cve_lookup::lookup_offline(&fps) {
                        let f = format!("cve:{}:{}/{}@{}", hit.id, hit.product, hit.version, cfg.target);
                        if !cve_facts.contains(&f) {
                            cve_facts.push(f);
                        }
                    }
                }
                if !ad_facts.is_empty() {
                    let _ = tx
                        .send(format!("[reactive] AD evidence: {} receipt-fact(s)", ad_facts.len()))
                        .await;
                }
                if !wf_facts.is_empty() {
                    let _ = tx
                        .send(format!("[reactive] cloud/container evidence: {} receipt-fact(s)", wf_facts.len()))
                        .await;
                }
                if !cve_facts.is_empty() {
                    let _ = tx
                        .send(format!("[reactive] CVE lookup: {} known CVE(s) from fingerprints", cve_facts.len()))
                        .await;
                }
                if ar.final_text.trim().is_empty() {
                    pool_handle.get().complete(system, &user).await
                } else {
                    Ok((
                        crate::models::ModelRef {
                            provider: "worker-tools".into(),
                            model: "agentic".into(),
                            force_backend: None,
                        },
                        ar.final_text,
                    ))
                }
            } else {
                pool_handle.get().complete(system, &user).await
            };
            let response = match result {
                Ok((model, text)) => {
                    let _ = tx.send(format!("[reactive] {} responded ({} chars)", model.model, text.len())).await;
                    text
                }
                Err(e) => {
                    let _ = tx.send(format!("[reactive] error: {e} — attempting conclude fallback")).await;
                    // Session resume / conclude fallback: try to salvage partial work
                    let mut session = crate::wrapup::SessionState::new(
                        &format!("{:?} on {}", intent.action, intent.target),
                    );
                    session.partial_output = format!("Model call failed: {e}");
                    let conclude_sys = "You are a security testing results extractor.";
                    let conclude_user = crate::wrapup::conclude_prompt(
                        crate::wrapup::Role::Worker,
                        &session.context(),
                    );
                    if let Ok((_m, text)) = pool_handle.get().complete(conclude_sys, &conclude_user).await {
                        let r = crate::wrapup::parse_conclude(&text);
                        if !r.findings.is_empty() || !r.facts.is_empty() || !r.negatives.is_empty() {
                            let _ = tx.send(format!(
                                "[reactive] conclude salvaged: {} finding(s), {} fact(s), {} negative(s)",
                                r.findings.len(), r.facts.len(), r.negatives.len()
                            )).await;
                            return WorkOutcome {
                                ok: !r.findings.is_empty() || !r.facts.is_empty(),
                                summary: format!("conclude fallback: {} finding(s), {} fact(s)", r.findings.len(), r.facts.len()),
                                facts: r.facts,
                                negatives: r.negatives,
                                findings: r.findings,
                            };
                        }
                    }
                    return WorkOutcome {
                        ok: false,
                        summary: format!("model call failed: {e}"),
                        ..Default::default()
                    };
                }
            };

            // Record what this worker actually observed (the raw model output,
            // including observations the parser discards) so other workers can
            // search it — Artex-style process-level exchange.
            crate::activity::record_step(
                "llm",
                &format!("{:?} {} :: {}", intent.action, intent.target, intent.rationale),
                &response,
                0,
                !response.trim().is_empty(),
            );

            // Parse structured output
            let mut facts = Vec::new();
            let mut negatives = Vec::new();
            let mut findings = Vec::new();

            for line in response.lines() {
                match route(line) {
                    Some((Label::Finding, rest)) => findings.push(rest),
                    Some((Label::Negative, rest)) => negatives.push(rest),
                    Some((Label::Fact, rest)) => facts.push(rest),
                    None => {}
                }
            }

            // Fallback: if no structured output, check for common patterns
            if findings.is_empty() && facts.is_empty() && negatives.is_empty() {
                for line in response.lines() {
                    let lower = line.to_lowercase();
                    if negated(&lower) {
                        negatives.push(line.trim().to_string());
                    } else if lower.contains("vulnerable") {
                        findings.push(line.trim().to_string());
                    } else if lower.contains("discovered") || lower.contains("found") || lower.contains("detected") {
                        facts.push(line.trim().to_string());
                    }
                }
            }

            // Deterministic AD receipts join the model-reported facts so they
            // enter the exploration graph and gate the AD recipe steps.
            for f in ad_facts.drain(..) {
                // A cleartext/recoverable password is a vulnerability, not just
                // a fact — surface it as a finding so it lands in the report.
                if let Some(rest) = f.strip_prefix("ad:cleartext:") {
                    let who = rest.trim_end_matches('@').trim();
                    let finding = format!(
                        "credentials exposed: cleartext/recoverable password in Active Directory ({who})"
                    );
                    if !findings.contains(&finding) {
                        findings.push(finding);
                    }
                }
                if !facts.contains(&f) {
                    facts.push(f);
                }
            }
            for f in cve_facts.drain(..) {
                if !facts.contains(&f) {
                    facts.push(f);
                }
            }
            for f in wf_facts.drain(..) {
                if !facts.contains(&f) {
                    facts.push(f);
                }
            }

            // Impact chaining: a finding of ANY class becomes a receipt that
            // unlocks follow-up recipes (XSS→session hijack, SQLi→extract,
            // SSRF→metadata, SSTI/deser/upload/bof→RCE, …) regardless of the
            // surface it was found on. Structure only — no secrets, no prose.
            for text in &findings {
                if let Some(class) = crate::impact_chain::cwe_class(cwe_of(text)) {
                    let f = format!("wf:{}:{}", class, intent.target);
                    if !facts.contains(&f) {
                        facts.push(f);
                    }
                }
            }

            // Wire facts: every measured exchange / worker output is new
            // surface. Turn it back into leads the planner wakes on, so the
            // wire potentiates the run instead of only gating findings.
            {
                let wf = crate::wire_facts::from_text(&response, &cfg.target);
                let leads = crate::wire_facts::leads(&wf);
                for lead in &leads {
                    if !facts.contains(lead) {
                        facts.push(lead.clone());
                    }
                }
                if !leads.is_empty() {
                    let payload = serde_json::json!({
                        "count": leads.len(),
                        "leads": leads.iter().take(50).cloned().collect::<Vec<_>>()
                    });
                    let _ = tx.send(format!("lead_json: {payload}")).await;
                    let _ = tx.send(format!(
                        "[reactive] wire facts: {} new lead(s) fed back to the planner",
                        leads.len()
                    )).await;
                }
            }

            // Harvest credentials from this worker's output and verify them NOW,
            // before the next intents are planned: verified sessions go into
            // every later worker's prompt and return as facts so the chain
            // continues from a real foothold in the same run.
            let mut worker_loot: Vec<String> = response
                .lines()
                .map(|l| l.trim().to_string())
                .filter(|l| !l.is_empty())
                .collect();
            for mut a in crate::economy::harvest_text(&format!("reactive:{}", intent.id), &response) {
                if a.host.is_empty() {
                    a.host = crate::scope::host_of(&cfg.target);
                }
                let cred_line = match a.kind.as_str() {
                    "token" | "apikey" => format!("token:{}@{}", a.secret, a.host),
                    "hash" => format!("cred:{}:{}@{}", a.username, a.secret, a.host),
                    "credential" if !a.username.is_empty() => {
                        format!("{}:{}@{}", a.username, a.secret, a.host)
                    }
                    _ => String::new(),
                };
                if !cred_line.is_empty() {
                    worker_loot.push(cred_line);
                }
                let _ = crate::economy::record(a).await;
            }
            // Wire-derived secrets join the ladder the same way the economy
            // harvest does, so a token/credential observed on the wire is tried
            // deterministically in the same run.
            for line in crate::wire_facts::loot(&response, &cfg.target) {
                if !worker_loot.contains(&line) {
                    worker_loot.push(line);
                }
            }
            for f in ladder_step(&cfg, &live, &worker_loot, &tx).await {
                if !facts.contains(&f) {
                    facts.push(f);
                }
            }

            let ok = !findings.is_empty() || !facts.is_empty() || !negatives.is_empty();
            let summary = format!(
                "{} finding(s), {} fact(s), {} negative(s)",
                findings.len(), facts.len(), negatives.len()
            );
            let _ = tx.send(format!("[reactive] result: {summary}")).await;

            WorkOutcome { ok, summary, facts, negatives, findings }
        }.boxed()
    });

    let _ = tx.send("[reactive] engine running — planner wakes on graph changes".into()).await;

    // --- Run ---
    let (report, final_graph) = reactive::run(reactive_cfg, handle, exec).await;
    if let Some(b) = &tool_budget {
        let (calls, rounds, hits, max_calls) = b.stats();
        let _ = tx
            .send(format!(
                "[reactive] worker-tool budget: {calls}/{max_calls} tool calls, {rounds} rounds, {hits} cache hit(s)"
            ))
            .await;
    }

    // Save final graph
    let _ = final_graph.save(&graph_dir);

    let _ = tx.send(format!(
        "[reactive] done: {:?} — {} done, {} failed, {} findings, {} rounds",
        report.reason, report.done, report.failed, report.findings, report.planner_rounds
    )).await;

    // Extract findings from the graph
    let findings: Vec<crate::types::Finding> = final_graph.exploration.nodes.iter()
        .filter(|n| n.kind == crate::exploration_graph::ExplorationKind::Finding)
        .enumerate()
        .map(|(i, n)| {
            let endpoint = final_graph.exploration.anchors.iter()
                .find(|a| a.exploration_id == n.id)
                .and_then(|a| final_graph.assets.nodes.iter().find(|an| an.id == a.asset_id))
                .map(|a| a.value.clone())
                .unwrap_or_default();
            crate::types::Finding {
                id: format!("reactive-{i}"),
                agent: n.agent.clone(),
                severity: severity_of(&n.content),
                title: n.content.clone(),
                endpoint,
                validated: n.status == crate::exploration_graph::ExplorationStatus::Completed,
                ..Default::default()
            }
        })
        .collect();
    // Five workers each requested `/api`, each saw the same loopback redirect,
    // and each wrote it up. The graph keeps all five; the report shows one.
    let findings = crate::finding_dedup::collapse_by_evidence(findings);

    // The reactive engine reported everything on the agent's word: the
    // deterministic gates ran in the phased pipeline only, so a reactive run
    // printed `validated` counts nothing had validated. Gate here, after the
    // collapse so a duplicate is not probed twice. `enforce` honours
    // `--offline` and `--no-gates` itself, and a finding whose endpoint the
    // graph never anchored is left untouched rather than judged against the
    // target root — an unanchored claim is unmeasured, not false.
    let mut findings = crate::gates::enforce(&cfg, findings, &tx).await;

    // Credential reuse and privilege escalation. Most of this ran mid-run
    // (each worker's output was probed as it arrived); this last pass catches
    // anything only the final graph carries and appends the book's findings.
    // Appended after the gates: `credtest` and `privesc` verified these on the
    // wire themselves, so a re-probe would be measuring the same thing twice,
    // and the gate's HTTP model has nothing to say about an SSH session.
    {
        let final_loot = ladder_loot(&final_graph, &probe_loot);
        let _ = ladder_step(&cfg, &live_sessions, &final_loot, &tx).await;
    }
    findings.extend(live_sessions.lock().unwrap().findings.clone());

    // Cross-run campaign memory (opt-in). Remember what worked and the
    // credentials/sessions the run verified, so the next engagement reuses them
    // instead of re-deriving from scratch.
    if std::env::var("NEUROSPLOIT_CAMPAIGN").ok().as_deref() == Some("1") {
        let scope = if catalog_mode == "ad" {
            "ad"
        } else if catalog_mode == "host" {
            "host"
        } else {
            "web"
        };
        for f in &findings {
            let technique = if f.cwe.is_empty() { f.agent.clone() } else { format!("cwe-{}", f.cwe) };
            crate::campaign::remember_technique(scope, &technique, f.validated);
            // Few-shot exemplar: a validated finding's class + proof, so the
            // next run seeds the LLM with what actually worked.
            if f.validated {
                if let Some(class) = crate::impact_chain::cwe_class(&f.cwe) {
                    let text = if f.payload.is_empty() { f.title.clone() } else { format!("{} — {}", f.title, f.payload) };
                    crate::campaign::remember_exemplar(class, &text);
                }
            }
        }
        // Scope the lock so the guard is dropped before the next await: a
        // std MutexGuard held across .await makes the whole future !Send.
        {
            let sessions = live_sessions.lock().unwrap();
            for r in &sessions.sessions {
                crate::campaign::remember_credential(&r.credential.user, &r.credential.secret, &r.host, &r.credential.kind);
            }
        }
        for a in &final_graph.assets.nodes {
            crate::campaign::remember_asset(&a.value);
        }
        let _ = tx.send("[reactive] campaign memory updated".into()).await;
    }

    // Persist model/task routing quality so the preference survives a restart.
    crate::model_quality::save();

    RunOutput {
        target: cfg.target.clone(),
        findings,
        agents_ran: vec!["reactive-engine".into()],
        workdir,
        ..Default::default()
    }
}

/// Everything this run produced that a credential could be hiding in.
///
/// The deterministic probes write their own loot; the workers write theirs
/// into the graph as facts and findings. A credential can arrive by either
/// route, so both are read — a password a worker pulled out of a sourcemap
/// is in the graph, not in `probe_loot`.
fn ladder_loot(graph: &DualGraph, probe_loot: &[String]) -> Vec<String> {
    let mut loot: Vec<String> = probe_loot.to_vec();
    loot.extend(
        graph
            .exploration
            .nodes
            .iter()
            .filter(|n| {
                matches!(
                    n.kind,
                    crate::exploration_graph::ExplorationKind::Fact
                        | crate::exploration_graph::ExplorationKind::Finding
                )
            })
            .map(|n| n.content.clone()),
    );
    loot
}

/// Live credential/session state shared by every worker in one reactive run.
///
/// The ladder used to run once, after the engine had already stopped: a
/// credential a worker pulled out of a sourcemap or JS bundle was only written
/// to the graph and tried after there was no work left to use it. This book is
/// populated mid-run — as each worker finishes — and every later worker gets
/// the verified sessions in its prompt, so a foothold found in one round is
/// reused by the next workers of the same run.
#[derive(Default)]
struct LiveSessions {
    /// Credential+host+service combinations already probed (a probe is a connection).
    attempted: HashSet<String>,
    /// Sessions verified on the wire, in discovery order.
    sessions: Vec<crate::credtest::ProbeResult>,
    /// Read-only privesc enumeration lines from verified SSH/WinRM sessions.
    privesc: Vec<String>,
    /// Findings the ladder produced (credential reuse + privesc).
    findings: Vec<crate::types::Finding>,
    /// Footholds already escalated, so privesc runs once per session.
    escalated: HashSet<String>,
}

impl LiveSessions {
    fn finding_id(&self, kind: &str) -> String {
        format!("reactive-{kind}-{}", self.findings.len())
    }

    fn has_session(&self, r: &crate::credtest::ProbeResult) -> bool {
        self.sessions.iter().any(|s| {
            s.host == r.host
                && s.service == r.service
                && s.credential.user == r.credential.user
                && s.credential.secret == r.credential.secret
        })
    }

    /// Session block injected into every subsequent worker's prompt.
    fn prompt_block(&self) -> String {
        if self.sessions.is_empty() && self.privesc.is_empty() {
            return String::new();
        }
        let mut s = String::from(
            "\n\nVERIFIED SESSIONS (confirmed by the harness earlier in THIS run — reuse these directly, do not re-harvest or re-probe them):\n",
        );
        for r in &self.sessions {
            if r.credential.kind == "token" {
                s.push_str(&format!(
                    "- token/API key on {} via {} — `{}` is VALID (send it as Authorization: Bearer or X-Api-Key)\n",
                    r.host, r.service, r.credential.secret
                ));
            } else {
                s.push_str(&format!(
                    "- {}@{} via {} — {} `{}` is VALID (use sshpass/netexec/impacket/curl as appropriate)\n",
                    r.credential.user, r.host, r.service, r.credential.kind, r.credential.secret
                ));
            }
        }
        if !self.privesc.is_empty() {
            s.push_str("Privilege-escalation findings from those sessions:\n");
            for l in self.privesc.iter().take(20) {
                s.push_str(&format!("- {l}\n"));
            }
        }
        s.push_str(
            "Continue from these authenticated footholds; stay in scope and use the exact host/credential above.\n",
        );
        s
    }
}

/// Try credentials in `loot`, update the shared session book, and return the
/// verified-access fact lines to write into the exploration graph.
///
/// This is the pipeline's ladder (`credtest` → `privesc`) made callable at any
/// point during a reactive run. It never sprays: `credtest::probe` makes one
/// authenticated connection attempt per credential and service against hosts
/// this run already put in scope. Already-attempted combinations are skipped so
/// concurrent workers do not probe the same credential twice.
async fn ladder_step(
    cfg: &RunConfig,
    book: &Arc<Mutex<LiveSessions>>,
    loot: &[String],
    tx: &Sender<String>,
) -> Vec<String> {
    // `--offline` means no packets. A credential probe is a connection.
    if cfg.offline {
        return Vec::new();
    }

    let creds = crate::credtest::parse_loot(loot);
    if creds.is_empty() {
        return Vec::new();
    }

    let mut hosts_hint = crate::credtest::known_hosts("", loot);
    // A credential whose loot line named no host still has one obvious
    // candidate: the engagement's own target. `known_hosts` only recovers
    // bare IPs, so a domain target is otherwise never tried.
    let own_host = crate::scope::host_of(&cfg.target);
    if !own_host.is_empty() && !hosts_hint.contains(&own_host) {
        hosts_hint.push(own_host);
    }

    let mut verified_new: Vec<crate::credtest::ProbeResult> = Vec::new();
    let mut attempted_now = 0usize;
    for c in &creds {
        let targets: Vec<String> = if c.host.is_empty() {
            hosts_hint.clone()
        } else {
            vec![c.host.clone()]
        };
        for h in targets.iter().take(5) {
            for svc in crate::credtest::services_for(c) {
                let key = format!("{}|{}|{}|{}|{}", c.user, c.secret, h, svc, c.kind);
                {
                    let mut b = book.lock().unwrap();
                    if !b.attempted.insert(key) {
                        continue;
                    }
                }
                attempted_now += 1;
                let secs = 15u64;
                if let Some(r) = crate::credtest::probe(c, h, svc, secs, |cmd| async move {
                    crate::pipeline::recon_tool_timed(cfg, "sh", &cmd, secs + 5).await
                })
                .await
                {
                    if r.verified {
                        let mut b = book.lock().unwrap();
                        if !b.has_session(&r) {
                            let id = b.finding_id("cred");
                            b.findings.push(crate::types::Finding {
                                id,
                                agent: "credtest".into(),
                                severity: "high".into(),
                                title: format!(
                                    "Credential reuse — `{}` authenticates on `{}` over {}; an attacker holding this credential gains an authenticated session on that host",
                                    r.credential.user, r.host, r.service
                                ),
                                endpoint: r.host.clone(),
                                validated: true,
                                validation_level: "wire".into(),
                                ..Default::default()
                            });
                            b.sessions.push(r.clone());
                            verified_new.push(r);
                        }
                    }
                }
            }
        }
    }

    if attempted_now > 0 {
        let _ = tx
            .send(format!(
                "[reactive] 🔑 credential test: {} verified of {} new probe(s) ({} credential(s) from loot)",
                verified_new.len(),
                attempted_now,
                creds.len()
            ))
            .await;
    }

    for r in &verified_new {
        let _ = tx
            .send(format!(
                "[reactive] 🔑 VERIFIED: {}@{} via {} — reusing in subsequent workers",
                r.credential.user, r.host, r.service
            ))
            .await;

        // Persist verified material in the economy vault so a later run can
        // reuse it even without this run's prompt context.
        let kind = match r.credential.kind.as_str() {
            "hash" => "hash",
            "token" => "token",
            _ => "credential",
        };
        let _ = crate::economy::record(crate::economy::ArtifactInput {
            kind: kind.into(),
            source: "reactive".into(),
            host: r.host.clone(),
            username: r.credential.user.clone(),
            secret: r.credential.secret.clone(),
            note: format!("verified over {}", r.service),
            origin: "credential_ladder".into(),
        })
        .await;

        // A verified SSH/WinRM session is a foothold, not an endpoint: run the
        // standard read-only enumeration over it now, rather than leaving "you
        // have a shell" as a lead nothing acts on.
        if r.service != "ssh" && r.service != "winrm" {
            continue;
        }
        let key = format!("{}|{}|{}|{}", r.host, r.service, r.credential.user, r.credential.secret);
        {
            let mut b = book.lock().unwrap();
            if !b.escalated.insert(key) {
                continue;
            }
        }
        let secs = 20u64;
        let facts = if r.service == "ssh" {
            crate::privesc::linux_privesc(&r.credential, &r.host, secs, |cmd| async move {
                crate::pipeline::recon_tool_timed(cfg, "sh", &cmd, secs + 5).await
            })
            .await
        } else {
            crate::privesc::windows_privesc(&r.credential, &r.host, secs, |cmd| async move {
                crate::pipeline::recon_tool_timed(cfg, "sh", &cmd, secs + 5).await
            })
            .await
        };
        let Some(f) = facts else { continue };
        if f.loot.is_empty() {
            continue;
        }
        let _ = tx
            .send(format!("[reactive] 🔺 privesc on {}: {}", r.host, f.loot.join("; ")))
            .await;
        let mut b = book.lock().unwrap();
        b.privesc.extend(f.loot.iter().cloned());
        let endpoint = r.host.clone();
        for line in &f.loot {
            // `privesc` states its own confidence in the loot line: it writes
            // VERIFIED only for the two cases it proved with a second call,
            // and leaves everything else explicitly untested. Carry that
            // distinction into the report instead of flattening it.
            let proven = line.contains("VERIFIED");
            let id = b.finding_id("privesc");
            b.findings.push(crate::types::Finding {
                id,
                agent: "privesc".into(),
                severity: if proven { "critical".into() } else { "medium".into() },
                title: line.clone(),
                endpoint: endpoint.clone(),
                validated: proven,
                validation_level: if proven { "wire".into() } else { "hypothesis".into() },
                review_status: if proven { String::new() } else { "needs-review".into() },
                review_reason: if proven {
                    String::new()
                } else {
                    "privesc enumeration reports this as plausible but untested — it needs a step this harness does not take".into()
                },
                evidence: f.evidence.chars().take(2000).collect(),
                ..Default::default()
            });
        }
    }

    crate::credtest::verified_loot(&verified_new)
}

/// Try the credentials this run produced, then escalate over what works.
///
/// `credtest` and `privesc` were reachable from `pipeline.rs` only. Since
/// `autoconfig` turns the reactive engine on by default, that meant the
/// default run parsed no credentials, tried none and escalated nothing: a
/// credential a worker harvested stayed a line of text in the graph, and the
/// run ended there. Every escalation module the repository owns —
/// `credtest`, `privesc`, `pivot`, `nday_restore` — sat behind the engine
/// nobody runs.
///
/// Kept as the one-shot entry point the tests and any late caller use; a live
/// run shares one [`LiveSessions`] across workers through [`ladder_step`].
#[allow(dead_code)]
async fn credential_ladder(
    cfg: &RunConfig,
    graph: &DualGraph,
    probe_loot: &[String],
    tx: &Sender<String>,
) -> Vec<crate::types::Finding> {
    let book = Arc::new(Mutex::new(LiveSessions::default()));
    let loot = ladder_loot(graph, probe_loot);
    let _ = ladder_step(cfg, &book, &loot, tx).await;
    let findings = book.lock().unwrap().findings.clone();
    findings
}

#[cfg(test)]
mod credential_ladder_tests {
    use super::*;
    use crate::exploration_graph::DualGraph;

    fn graph_with_fact(fact: &str) -> DualGraph {
        let mut g = DualGraph::new();
        let goal = g.exploration.add_goal("test", "planner");
        let intent = g.exploration.add_intent("look", &goal, "worker-0");
        g.exploration.add_fact(fact, &intent, "worker-0");
        g
    }

    #[test]
    fn a_credential_a_worker_found_reaches_the_ladder() {
        // The worker writes into the graph, not into probe_loot. Reading only
        // probe_loot was why a harvested credential never got tried.
        let g = graph_with_fact("creds: deploy:Sup3rS3cret@10.0.0.5");
        let loot = ladder_loot(&g, &[]);
        assert!(
            !crate::credtest::parse_loot(&loot).is_empty(),
            "a credential written as a worker fact must be parsed, got {loot:?}"
        );
    }

    #[test]
    fn probe_loot_and_graph_loot_are_both_read() {
        let g = graph_with_fact("from the graph");
        let loot = ladder_loot(&g, &["from the probes".to_string()]);
        assert!(loot.iter().any(|l| l == "from the probes"));
        assert!(loot.iter().any(|l| l == "from the graph"));
    }

    #[tokio::test]
    async fn offline_tries_no_credential() {
        // `--offline` means no packets, and a credential probe is a connection.
        let mut cfg = RunConfig::new("https://example.test");
        cfg.offline = true;
        let g = graph_with_fact("creds: deploy:Sup3rS3cret@10.0.0.5");
        let (tx, _rx) = tokio::sync::mpsc::channel(16);
        assert!(credential_ladder(&cfg, &g, &[], &tx).await.is_empty());
    }

    #[tokio::test]
    async fn a_run_with_no_credential_does_nothing() {
        let cfg = RunConfig::new("https://example.test");
        let g = graph_with_fact("HSTS not set on example.test");
        let (tx, _rx) = tokio::sync::mpsc::channel(16);
        assert!(credential_ladder(&cfg, &g, &[], &tx).await.is_empty());
    }

    #[test]
    fn a_verified_session_is_offered_to_later_workers() {
        let mut book = LiveSessions::default();
        assert!(book.prompt_block().is_empty());
        book.sessions.push(crate::credtest::ProbeResult {
            credential: crate::credtest::Credential {
                user: "deploy".into(),
                secret: "Sup3rS3cret".into(),
                host: "10.0.0.5".into(),
                kind: "password".into(),
            },
            service: "ssh".into(),
            host: "10.0.0.5".into(),
            verified: true,
            command: "true".into(),
            evidence: String::new(),
        });
        let block = book.prompt_block();
        assert!(block.contains("deploy@10.0.0.5"));
        assert!(block.contains("Sup3rS3cret"));
        assert!(block.contains("via ssh"));
        assert!(book.has_session(&book.sessions[0]));
    }
}

#[cfg(test)]
mod round_budget_tests {
    use super::rounds_for;

    // Env-var-driven, so one test rather than several racing for the variable.
    #[test]
    fn the_documented_knob_moves_every_priority_tier() {
        std::env::remove_var("NEUROSPLOIT_WORKER_TOOL_ROUNDS");
        let (hi, mid, lo) = (rounds_for(90), rounds_for(50), rounds_for(10));
        assert_eq!((hi, mid, lo), (24, 18, 12), "default tiers changed");

        // A round is one think-act-observe step, and exploiting takes a
        // sequence of them: find the parameter, see how it answers, shape the
        // payload, confirm it, prove it. At the old defaults an attack intent
        // had eight and a probe four, so workers reported what they saw on the
        // way in -- `/api -> 307` -- and stopped. These floors are the point of
        // the numbers above; the run-wide ToolBudget is what bounds cost.
        assert!(hi >= 12, "an attack intent cannot finish a chain in {hi} rounds");
        assert!(lo >= 6, "even a probe needs to follow one lead, not just look: {lo}");

        // Above the default, so "the knob raises every tier" is still what is
        // being asserted. 20 used to be above it and is now below.
        std::env::set_var("NEUROSPLOIT_WORKER_TOOL_ROUNDS", "40");
        let (hi2, mid2, lo2) = (rounds_for(90), rounds_for(50), rounds_for(10));
        std::env::remove_var("NEUROSPLOIT_WORKER_TOOL_ROUNDS");

        // The bug: mid and lo were `base.min(3)` / `base.min(2)`, so they
        // stayed at 3 and 2 no matter what the operator set.
        assert!(hi2 > hi, "high tier ignored the knob");
        assert!(mid2 > mid, "medium tier ignores the knob: {mid} -> {mid2}");
        assert!(lo2 > lo, "low tier ignores the knob: {lo} -> {lo2}");
        assert!(hi2 >= mid2 && mid2 >= lo2, "priority no longer orders the tiers");
    }

    #[test]
    fn no_tier_is_ever_starved_to_zero() {
        std::env::set_var("NEUROSPLOIT_WORKER_TOOL_ROUNDS", "1");
        let got = [rounds_for(90), rounds_for(50), rounds_for(10)];
        std::env::remove_var("NEUROSPLOIT_WORKER_TOOL_ROUNDS");
        assert!(got.iter().all(|&n| n >= 1), "a worker with zero rounds cannot act: {got:?}");
    }

    #[test]
    fn a_worker_gets_enough_rounds_to_work_through_a_measured_surface() {
        std::env::remove_var("NEUROSPLOIT_WORKER_TOOL_ROUNDS");
        // The run that motivated this was handed 37 paths and given 4 rounds,
        // of which 2 went to the seed URLs. The floor is not "cover all 37",
        // it is "more than the seeds".
        assert!(rounds_for(90) >= 6, "a high-priority intent cannot get past its seed URLs");
    }
}

#[cfg(test)]
mod worker_output_tests {
    //! Every string here is verbatim from run ns-1796764101 against the
    //! engagement target, where three of four reported findings were negatives
    //! the classifier had promoted.
    use super::{classify, negated, Label};

    #[test]
    fn a_markdown_wrapped_negative_stays_a_negative() {
        let line = "**Negative: No SPF, DMARC, or DNSSEC** — Per deterministic probe results,                     `www.evidelo.com.br` publishes no SPF record, no DMARC record, and has DNSSEC                     disabled, leaving the domain spoofable in email and vulnerable to DNS cache poisoning.";
        let (label, body) = classify(line).expect("the label must be seen through the markdown");
        assert_eq!(label, Label::Negative, "published as a finding: {body}");
        assert!(body.starts_with("No SPF"), "{body}");
    }

    #[test]
    fn the_other_promoted_negative_from_that_run() {
        let line = "**Negative:** `/admin`, `/api/`, `/conta`, `/go/`, `/buscar` were **not**                     requested in this loop (tool budget exhausted on the two seed URLs).";
        assert_eq!(classify(line).map(|(l, _)| l), Some(Label::Negative));
    }

    #[test]
    fn every_markdown_shape_a_model_uses_is_understood() {
        for (line, want) in [
            ("Finding: SQL injection in /search", Label::Finding),
            ("**Finding:** SQL injection in /search", Label::Finding),
            ("**Finding**: SQL injection in /search", Label::Finding),
            ("- Finding: SQL injection", Label::Finding),
            ("  * **FINDING:** SQL injection", Label::Finding),
            ("#### Fact: 12 scripts on /", Label::Fact),
            ("> Negative: no listing on /assets", Label::Negative),
            ("`Fact:` nginx 1.24", Label::Fact),
        ] {
            assert_eq!(classify(line).map(|(l, _)| l), Some(want), "misread: {line}");
        }
    }

    #[test]
    fn a_qualified_label_is_still_a_label() {
        // Verbatim from run ns-1796771382. Before this, the parenthetical made
        // the line match nothing and it was dropped — silent data loss, which
        // is worse than misfiling it.
        let line = "**Finding (inherited from deterministic probe): Email/DNS hygiene gaps**";
        let (label, body) = classify(line).expect("the qualifier hid the label");
        assert_eq!(label, Label::Finding);
        assert!(body.starts_with("Email/DNS"), "{body}");

        assert_eq!(
            classify("Negative (this pass): no content discovery was run").map(|(l, _)| l),
            Some(Label::Negative)
        );
        // An unclosed parenthesis must not be read as a label.
        assert!(classify("Finding (unterminated and then nothing").is_none());
    }

    #[test]
    fn the_body_comes_back_without_its_decoration() {
        let (_, body) = classify("**Finding:** — SQL injection in /search").unwrap();
        assert_eq!(body, "SQL injection in /search");
    }

    #[test]
    fn prose_that_merely_mentions_a_finding_is_not_one() {
        assert!(classify("I will report each finding as required.").is_none());
        assert!(classify("The findings are summarised below.").is_none());
        assert!(classify("").is_none());
        assert!(classify("   ").is_none());
    }

    #[test]
    fn the_fallback_reads_a_denial_as_a_denial() {
        // The branch that promoted the run's negatives: it asked only whether
        // the line contained "vulnerable".
        for line in [
            "no evidence of exposed admin panels was obtained",
            "/admin was not requested in this loop",
            "the endpoint could not be confirmed as vulnerable",
            "status codes are unverified",
        ] {
            assert!(negated(line), "still reads as an assertion: {line}");
        }
        assert!(!negated("sql injection is exploitable at /search?q="));
    }
}

#[cfg(test)]
mod recon_surface_tests {
    //! The reactive engine is the DEFAULT engine (`autoconfig` turns it on),
    //! so what it calls "recon" is what a default run is built from. It used
    //! to be a single model call with no tool and no request: measured over
    //! four runs against a real target, that surface was 100, 710, 1154 and
    //! 1432 characters, and the 100-char run produced two intents and then
    //! idled until its deadline.
    use super::{measured_block, CANDIDATE_SURFACE_SYS};

    #[test]
    fn the_model_is_asked_for_leads_not_for_facts_it_cannot_gather() {
        let s = CANDIDATE_SURFACE_SYS;
        assert!(s.contains("MEASURED"), "the measurement is not handed to it: {s}");
        assert!(s.contains("hypothesis"), "its output is not framed as unconfirmed: {s}");
        assert!(
            !s.contains("Perform reconnaissance"),
            "it is still being told to enumerate with nothing to enumerate with"
        );
    }

    #[test]
    fn the_measured_surface_is_labelled_as_fact() {
        let p = crate::probe::Probe::default();
        let b = measured_block(&p);
        assert!(b.contains("MEASURED SURFACE"), "{b}");
        assert!(b.contains("treat as fact"), "{b}");
    }

    #[test]
    fn what_a_file_disclosed_reaches_the_planner() {
        // A robots.txt naming /admin is the case that motivated `disclosure`;
        // reading it is pointless if the block never enters the surface.
        let mut p = crate::probe::Probe::default();
        p.disclosures = vec![crate::disclosure::read(
            "https://t.test/robots.txt",
            "Disallow: /admin-backup/\n",
        )];
        let b = measured_block(&p);
        assert!(b.contains("FILES READ"), "{b}");
        assert!(b.contains("/admin-backup/"), "the disclosed path never reaches the planner: {b}");
    }

    #[test]
    fn a_probe_that_found_no_files_says_nothing_about_files() {
        let b = measured_block(&crate::probe::Probe::default());
        assert!(!b.contains("FILES READ"), "an empty file list is announced as a section: {b}");
    }
}

#[cfg(test)]
mod deadline_tests {
    use super::reactive_deadline;

    fn with<T>(v: Option<&str>, f: impl FnOnce() -> T) -> T {
        match v {
            Some(v) => std::env::set_var("NEUROSPLOIT_RUN_SECS", v),
            None => std::env::remove_var("NEUROSPLOIT_RUN_SECS"),
        }
        let out = f();
        std::env::remove_var("NEUROSPLOIT_RUN_SECS");
        out
    }

    // One test, not four: the knob is a process-wide environment variable, and
    // four tests reading it in parallel race each other rather than the code.
    #[test]
    fn a_reactive_run_is_always_bounded_unless_the_operator_says_otherwise() {
        // The defect: this returned None, so a stalled engine ran forever.
        assert_eq!(
            with(None, reactive_deadline).map(|d| d.as_secs()),
            Some(5400),
            "a run with no wall-clock bound has nothing to end it"
        );

        assert_eq!(with(Some("600"), reactive_deadline).map(|d| d.as_secs()), Some(600));

        // 0 is an opt-out, not a deadline that has already passed.
        assert!(with(Some("0"), reactive_deadline).is_none());

        // Nonsense must fall back to the bound, never to no bound.
        for bad in ["", "abc", "-5", "1.5", "99999999999999999999"] {
            assert_eq!(
                with(Some(bad), reactive_deadline).map(|d| d.as_secs()),
                Some(5400),
                "{bad:?} removed the bound"
            );
        }
    }
}

/// Every assertion here is pinned to a line a worker really wrote in run
/// `ns-1796771382` against the authorised target, taken from that run's
/// activity store. The run published 14 findings, every one of them `medium`;
/// three of the fourteen were not findings at all.
#[cfg(test)]
mod run7_label_discipline_tests {
    use super::{route, severity_of, says_nothing, Label};

    // Verbatim from runs/ns-1796771382-www_evidelo_com_br/activity/activity.jsonl.
    const DENIED_ADMIN: &str = "**Finding: `/admin` is fronted by a Cloudflare WAF challenge and returns 403 — no administrative surface is exposed to unauthenticated probing.**";
    const DENIED_LOOPBACK: &str = "**Finding:** The disclosed `127.0.0.1:8000` is a **loopback-only** bind — the redirect is emitted by the app itself (Caddy `via` header), not a routable internal host. It is not reachable from the internet and no SSRF-capable parameter was identified in the exposed paths to pivot to it.";
    const SAYS_NONE: &str = "Finding: none. The response is a Cloudflare edge rejection, not evidence of a reachable internal service.";
    const REAL: &str = "**Finding: Internal backend address disclosed via redirect on `/api`**";

    #[test]
    fn a_finding_that_denies_its_own_outcome_is_filed_as_a_negative() {
        for line in [DENIED_ADMIN, DENIED_LOOPBACK] {
            let (label, _) = route(line).expect("line should still be classified");
            assert_eq!(label, Label::Negative, "published as a finding: {line}");
        }
    }

    #[test]
    fn a_finding_whose_body_is_none_is_filed_nowhere() {
        assert!(says_nothing("none. The response is a Cloudflare edge rejection"));
        assert!(route(SAYS_NONE).is_none(), "the word 'none' was published as a finding");
    }

    #[test]
    fn a_real_finding_still_reaches_the_report_without_its_markdown() {
        let (label, body) = route(REAL).unwrap();
        assert_eq!(label, Label::Finding);
        // The report carried the closing `**` into the finding title.
        assert!(!body.ends_with('*'), "trailing emphasis kept: {body:?}");
        assert_eq!(body, "Internal backend address disclosed via redirect on `/api`");
    }

    #[test]
    fn the_absence_of_a_control_is_a_finding_not_a_denial() {
        // Same "no <noun> <verb>" shape as the two denials above, opposite
        // meaning: what is missing is the control, and that is the finding.
        for line in [
            "Finding: the endpoint has no authentication and is accessible to anyone",
            "Finding: no rate limiting is present on /login",
            "Finding: no CSRF token found on the password-change form",
        ] {
            assert_eq!(
                route(line).map(|(l, _)| l),
                Some(Label::Finding),
                "missing control swallowed as a negative: {line}"
            );
        }
    }

    #[test]
    fn severity_comes_from_the_class_not_from_a_constant() {
        // Run 7's own findings, which all shipped as "medium".
        assert_eq!(severity_of("Internal backend address disclosed via redirect on `/api`"), "info");
        assert_eq!(severity_of("robots.txt advertises 9 sitemaps"), "info");
        assert_eq!(severity_of("HSTS inconsistency between ports."), "info");
        // What a real one would grade as.
        assert_eq!(severity_of("SQL injection in the id parameter of /buscar"), "high");
        assert_eq!(severity_of("Server-side request forgery via the url parameter"), "medium");
        assert_eq!(severity_of("Path traversal reading /etc/passwd via ?file="), "medium");
        assert_eq!(severity_of("Hardcoded credential: AWS access key in /static/app.js"), "high");
    }

    #[test]
    fn the_fourteen_findings_of_run_seven_no_longer_grade_alike() {
        let titles = [
            "Internal backend address disclosed via redirect on `/api`",
            "robots.txt is publicly served and discloses internal path structure",
            "Email/DNS hardening absent for www.evidelo.com.br.",
            "Weak TLS key material reported on 443 and 8443.",
            "HSTS inconsistency between ports.",
            "Unauthenticated API schema disclosure.",
            "SQL injection in /buscar",
        ];
        let graded: Vec<String> = titles.iter().map(|t| severity_of(t)).collect();
        let distinct: std::collections::BTreeSet<&String> = graded.iter().collect();
        assert!(distinct.len() > 1, "every finding still grades the same: {graded:?}");
    }
}


/// Run `ns-1796789239` was the first run graded by `severity_of`, and it
/// misgraded every weakness class it met. Both causes are pinned here.
#[cfg(test)]
mod run8_grading_tests {
    use super::{claim_head, contains_word, cwe_of, severity_of};

    // Verbatim from runs/ns-1796789239-www_evidelo_com_br/report.json.
    const DMARC: &str = "no DMARC record for `www.evidelo.com.br` — email spoofing/domain impersonation with no policy enforcement or aggregate reporting to detect it.";
    const DISCLOSURE: &str = "Internal address disclosure — `GET https://www.evidelo.com.br/api` returns `HTTP/2 307` with `location: http://127.0.0.1:8000/api/`, revealing that the API backend is bound to loopback port 8000 behind the edge; an attacker gains the internal host:port to aim SSRF, host-header, and cache-poisoning attacks at.";
    const TLS: &str = "Weak TLS key — the deterministic probe reports RSA 256-bit keys on `www.evidelo.com.br:443` and `:8443`; an attacker who captures a session can recover the private key and decrypt/impersonate (MITM).";
    const CSP: &str = "CSP delivered on `/` allows inline script (`content-security-policy: ... script-src 'self' 'unsafe-inline' ...`) — any HTML-injection bug elsewhere becomes directly exploitable XSS.";

    #[test]
    fn an_acronym_does_not_match_inside_a_word() {
        // "rce" inside "policy enforcement" graded a missing DMARC record as
        // OS command injection, severity high.
        assert!(!contains_word("no policy enforcement", "rce"));
        assert!(contains_word("led to rce on the host", "rce"));
        assert!(!contains_word("the sqlite file", "sqli"));
        assert!(contains_word("sqli in the id parameter", "sqli"));
        // A needle carrying its own boundary still matches.
        assert!(contains_word("affected by cve-2021-44228", "cve-"));
        assert_eq!(cwe_of(DMARC), "200", "graded as command injection");
        assert_eq!(severity_of(DMARC), "info");
    }

    #[test]
    fn a_class_named_in_the_impact_clause_is_not_the_finding() {
        assert_eq!(claim_head(DISCLOSURE), "Internal address disclosure");
        // Graded as SSRF (medium) because the impact clause says an attacker
        // could aim SSRF at what was disclosed.
        assert_eq!(severity_of(DISCLOSURE), "info");
        // Graded as XSS (medium) because a permissive CSP would make an
        // injection bug elsewhere exploitable. The CSP is not the XSS.
        assert_eq!(severity_of(CSP), "info");
    }

    #[test]
    fn weak_key_material_grades_as_weak_crypto_not_as_a_leaked_key() {
        // "recover the private key" matched the hardcoded-credential class.
        assert_eq!(cwe_of(TLS), "326");
        assert_eq!(severity_of(TLS), "medium");
    }

    #[test]
    fn a_class_named_up_front_still_grades_on_its_class() {
        assert_eq!(severity_of("SQL injection in the id parameter of /buscar — dumps the user table"), "high");
        assert_eq!(severity_of("Server-side request forgery via ?url= — reaches 127.0.0.1:8000"), "medium");
        assert_eq!(severity_of("Path traversal via ?file= — reads /etc/passwd"), "medium");
        assert_eq!(severity_of("Hardcoded credential: AWS access key in /static/app.js"), "high");
        assert_eq!(severity_of("Reflected XSS on /buscar?q= — executes in the victim's session"), "medium");
    }

    #[test]
    fn the_sixteen_findings_of_run_eight_regrade_consistently() {
        // The same weakness said three ways must land on the same severity.
        let spf = [
            "no SPF record for `www.evidelo.com.br` — email spoofing",
            "Email spoofing exposure — no SPF and no DMARC record for `www.evidelo.com.br`",
            DMARC,
        ];
        let graded: Vec<String> = spf.iter().map(|t| severity_of(t)).collect();
        assert!(
            graded.windows(2).all(|w| w[0] == w[1]),
            "one weakness, three severities: {graded:?}"
        );
    }
}


/// `route` runs on every line of every worker reply. A panic there does not
/// lose a line, it loses the whole reply — which is what happened to a worker
/// in run `ns-1796789239`.
#[cfg(test)]
mod parse_is_total_tests {
    use super::route;

    #[test]
    fn a_multibyte_character_at_the_window_edge_does_not_panic() {
        // Verbatim from that run's activity store: the em dash lands at byte
        // 67, inside the 64-byte lookahead that follows "No ".
        let line = "**Finding:** No SPF record for `www.evidelo.com.br` (deterministic DNS probe) — an attacker gains the ability to send mail claiming to be from the domain, enabling phishing.";
        let _ = route(line);
    }

    #[test]
    fn no_line_of_either_real_run_panics() {
        // Every line a worker wrote in runs ns-1796771382 and ns-1796789239 is
        // replayed through the parser in the repo's own fixtures; here we cover
        // the shape class directly: a multibyte character at every byte offset
        // that the window can cut.
        for pad in 0..96 {
            let line = format!("Finding: no {} — exposed çãé", "a".repeat(pad));
            let _ = route(&line);
            let line = format!("Negative: no {}— é", "b".repeat(pad));
            let _ = route(&line);
        }
    }
}
