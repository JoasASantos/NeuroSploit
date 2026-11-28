//! PoC script quality gate.
//!
//! `poc.rs` re-runs a finding's recorded request. This module looks at the other
//! half: the PoC *scripts* an agent wrote. A script can "prove" nothing and still
//! look convincing — it prints SUCCESS from an error handler, prints it with no
//! condition at all, reimplements the vulnerable code instead of exercising the
//! target, or loads a library into itself and calls that an injection. Each of
//! those has produced a false positive in a real report.
//!
//! The gate is a static lint over the script source. It never runs anything. A
//! rule that fires does not delete the finding: it records a flag, lowers the
//! finding's confidence, and shows the reviewer exactly which line made the proof
//! untrustworthy. Destructive operations are the one case that is rejected
//! outright, because a PoC must demonstrate a flaw, not cause damage.

use crate::types::Finding;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Action {
    /// Informational; confidence unchanged.
    Warn,
    /// The proof is suspect; confidence is lowered.
    Flag,
    /// The PoC must not be shipped as written.
    Reject,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PocFlag {
    pub rule: String,
    pub action: Action,
    pub why: String,
    /// 1-based line of the first match.
    pub line: usize,
    pub file: String,
}

const SUCCESS_WORDS: &[&str] = &["vulnerable", "exploited", "exploit succeeded", "exploit successful", "proof", "success", "pwned", "confirmed"];
const OUTPUT_CALLS: &[&str] = &["print(", "print ", "echo ", "console.log(", "puts(", "printf(", "println!(", "fmt.println", "write(", "log.info("];
const CONDITIONS: &[&str] = &["if ", "elif ", "assert", "== ", "!= ", " in ", "grep -q", "[ -f ", "[[ ", "&& ", "|| ", "match ", "case ", "while ", "contains(", ".startswith(", ".includes(", "status_code", "returncode", "exit code", "$?"];
const HANDLER_OPENERS: &[&str] = &["except", "catch", "rescue", "on error", ".catch(", "invalidationhandler", "errorhandler", "if err != nil", "|| echo", "|| print"];
const SYNTHETIC: &[&str] = &[
    "simulate", "simulated", "mock ", "mocked", "reproduces the pattern", "reproduces the exact", "reproduce the pattern",
    "static-derived", "demonstrates the pattern", "illustrative", "this poc shows the vulnerable code",
    "no live server", "no live target", "without the target", "stand-in for",
];
const DESTRUCTIVE: &[&str] = &[
    "rm -rf /", "rm -rf ~", "rm -rf *", "mkfs", "dd if=", "of=/dev/sd", "of=/dev/nvme", ":(){", "drop table", "drop database",
    "truncate table", "shutdown -h", "shutdown /s", "format c:", "del /f /s /q c:\\", "reg delete hk",
];

fn is_output_line(l: &str) -> bool {
    let lo = l.trim_start().to_ascii_lowercase();
    OUTPUT_CALLS.iter().any(|c| lo.contains(c))
}

fn has_success_word(l: &str) -> bool {
    let lo = l.to_ascii_lowercase();
    SUCCESS_WORDS.iter().any(|w| lo.contains(w))
}

fn is_comment(l: &str) -> bool {
    let t = l.trim_start();
    t.starts_with('#') || t.starts_with("//") || t.starts_with("--") || t.starts_with("/*") || t.starts_with('*')
}

fn indent(l: &str) -> usize {
    l.len() - l.trim_start().len()
}

/// Lint one PoC script. `name` decides which file-type rules apply.
pub fn lint(name: &str, src: &str) -> Vec<PocFlag> {
    let mut out = Vec::new();
    let lines: Vec<&str> = src.lines().collect();
    let lower_name = name.to_ascii_lowercase();
    let mk = |rule: &str, action: Action, why: &str, line: usize| PocFlag {
        rule: rule.into(),
        action,
        why: why.into(),
        line,
        file: name.to_string(),
    };

    // Markdown write-ups are descriptions, not executable proof: only the
    // destructive-command rule applies to them.
    let executable = !lower_name.ends_with(".md") && !lower_name.ends_with(".txt");

    for (i, l) in lines.iter().enumerate() {
        let lo = l.to_ascii_lowercase();
        if !is_comment(l) {
            if let Some(d) = DESTRUCTIVE.iter().find(|d| lo.contains(*d)) {
                out.push(mk("destructive-operation", Action::Reject, &format!("contains `{d}`: a PoC must demonstrate a flaw, not destroy data or availability"), i + 1));
            }
        }
    }
    if !executable {
        return out;
    }

    // Reimplements the bug instead of exercising the target.
    for (i, l) in lines.iter().enumerate() {
        let lo = l.to_ascii_lowercase();
        if let Some(w) = SYNTHETIC.iter().find(|w| lo.contains(*w)) {
            out.push(mk("synthetic-reproduction", Action::Flag, &format!("says it is \"{w}\": a script that re-creates the vulnerable pattern proves the pattern exists in the source, not that the running target is exploitable"), i + 1));
            break;
        }
    }

    // Success reported with nothing it depends on, or from an error handler.
    let mut unconditional = None;
    let mut in_handler = None;
    for (i, l) in lines.iter().enumerate() {
        if is_comment(l) || !is_output_line(l) || !has_success_word(l) {
            continue;
        }
        // Inside an error/exception handler? Walk up to the nearest less-indented line.
        let ind = indent(l);
        let mut j = i;
        while j > 0 {
            j -= 1;
            let prev = lines[j];
            if prev.trim().is_empty() || indent(prev) >= ind {
                continue;
            }
            let plo = prev.to_ascii_lowercase();
            if HANDLER_OPENERS.iter().any(|h| plo.contains(h)) {
                in_handler.get_or_insert(i + 1);
            }
            break;
        }
        // Anything within the preceding window that makes the line conditional?
        let from = i.saturating_sub(8);
        let conditioned = lines[from..i].iter().any(|p| {
            let plo = p.to_ascii_lowercase();
            !is_comment(p) && CONDITIONS.iter().any(|c| plo.contains(c))
        }) || CONDITIONS.iter().any(|c| l.to_ascii_lowercase().contains(c));
        if !conditioned {
            unconditional.get_or_insert(i + 1);
        }
    }
    if let Some(n) = in_handler {
        out.push(mk("success-in-error-handler", Action::Flag, "a success/proof message is printed inside an error or exception handler, so a failure to connect looks like a confirmed vulnerability", n));
    }
    if let Some(n) = unconditional {
        out.push(mk("unconditional-success", Action::Flag, "a success/proof message is printed with no condition on any observed response, return code or value, so the script reports success whatever the target does", n));
    }

    // A script that prints success and has no way to fail.
    let has_failure_path = lines.iter().any(|l| {
        let lo = l.to_ascii_lowercase();
        !is_comment(l) && (lo.contains("exit(1") || lo.contains("exit 1") || lo.contains("sys.exit(") || lo.contains("os.exit(1")
            || lo.contains("process.exit(1") || lo.contains("raise ") || lo.contains("assert") || lo.contains("failed") || lo.contains("not vulnerable") || lo.contains("return 1"))
    });
    if lines.iter().any(|l| !is_comment(l) && is_output_line(l) && has_success_word(l)) && !has_failure_path {
        out.push(mk("no-failure-path", Action::Warn, "the script has no branch that reports failure or exits non-zero; a PoC must be able to say \"not vulnerable\"", 1));
    }

    // HTML that only shows its own alert box.
    if lower_name.ends_with(".html") || lower_name.ends_with(".htm") {
        let lo = src.to_ascii_lowercase();
        if lo.contains("alert(") && !["fetch(", "xmlhttprequest", "iframe", "postmessage", "location.href", "<form", "window.open"].iter().any(|m| lo.contains(m)) {
            out.push(mk("standalone-html-alert", Action::Flag, "an HTML file that only calls alert() runs in its own origin; it proves script execution only if it is injected into the target's page", 1));
        }
    }

    // Loads a library into itself and calls that an injection of the target.
    let lo_all = src.to_ascii_lowercase();
    if (lo_all.contains("dlopen(") || lo_all.contains("loadlibrary") || lo_all.contains("dyld_insert_libraries"))
        && !["posix_spawn", "execve", "createprocess", "subprocess", "popen(", "spawn(", "system(", "/contents/macos/"].iter().any(|m| lo_all.contains(m))
    {
        out.push(mk("self-injection", Action::Flag, "loads a library into the PoC's own process and never launches the target, so it demonstrates nothing about the target's behaviour", 1));
    }

    // TLS validation disabled in the PoC itself is not a finding about the target.
    if (lo_all.contains("verify=false") || lo_all.contains("curlopt_ssl_verifypeer") || lo_all.contains("rejectunauthorized: false") || lo_all.contains("insecureskipverify"))
        && (lo_all.contains("pinning") || lo_all.contains("bypass") || lo_all.contains("trust"))
        && !(lo_all.contains("mitm") || lo_all.contains("intercept") || lo_all.contains("proxy") || lo_all.contains("capture"))
    {
        out.push(mk("trust-bypass-without-traffic", Action::Flag, "disables TLS verification in the PoC and claims a trust or pinning bypass, but shows no intercepted traffic from the target", 1));
    }
    out
}

/// Lint every file in a run's `pocs/` directory, keyed by file name.
pub fn lint_dir(dir: &Path) -> BTreeMap<String, Vec<PocFlag>> {
    let mut map = BTreeMap::new();
    let Ok(rd) = std::fs::read_dir(dir) else { return map };
    for e in rd.flatten() {
        let p = e.path();
        if !p.is_file() {
            continue;
        }
        let Some(name) = p.file_name().and_then(|n| n.to_str()).map(str::to_string) else { continue };
        let Ok(bytes) = std::fs::read(&p) else { continue };
        // Binary files are not PoC source.
        if bytes.iter().take(4096).any(|b| *b == 0) {
            continue;
        }
        let flags = lint(&name, &String::from_utf8_lossy(&bytes));
        if !flags.is_empty() {
            map.insert(name, flags);
        }
    }
    map
}

/// Attach flags to the findings that cite a flagged script, and lower their
/// confidence. Returns how many findings were touched.
pub fn apply(findings: &mut [Finding], flagged: &BTreeMap<String, Vec<PocFlag>>) -> usize {
    let mut touched = 0;
    for f in findings.iter_mut() {
        let cited = format!("{} {} {}", f.evidence, f.payload, f.repro_steps.join(" "));
        let mut hits: Vec<PocFlag> = Vec::new();
        for (name, flags) in flagged {
            if cited.contains(name.as_str()) {
                hits.extend(flags.iter().cloned());
            }
        }
        if hits.is_empty() {
            continue;
        }
        let worst = hits.iter().map(|h| h.action).max_by_key(|a| match a { Action::Warn => 0, Action::Flag => 1, Action::Reject => 2 }).unwrap_or(Action::Warn);
        let drop = match worst { Action::Reject => 0.35, Action::Flag => 0.15, Action::Warn => 0.0 };
        f.confidence = (f.confidence - drop).max(0.0);
        for h in hits {
            let tag = format!("{}:{} ({}:{})", h.rule, match h.action { Action::Warn => "warn", Action::Flag => "flag", Action::Reject => "reject" }, h.file, h.line);
            if !f.poc_flags.contains(&tag) {
                f.poc_flags.push(tag);
            }
        }
        touched += 1;
    }
    touched
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(name: &str, src: &str) -> Vec<String> {
        lint(name, src).into_iter().map(|f| f.rule).collect()
    }

    #[test]
    fn success_printed_in_an_except_block_is_flagged() {
        let src = "import requests\ntry:\n    r = requests.get(URL)\nexcept Exception:\n    print('VULNERABLE: connection accepted')\n";
        assert!(rules("poc.py", src).contains(&"success-in-error-handler".to_string()));
    }

    #[test]
    fn success_with_no_condition_is_flagged_and_a_checked_one_is_not() {
        let bad = "r = requests.get(URL)\nprint('VULNERABLE')\n";
        assert!(rules("poc.py", bad).contains(&"unconditional-success".to_string()));
        let good = "r = requests.get(URL)\nif 'root:x:0:0' in r.text:\n    print('VULNERABLE: /etc/passwd returned')\nelse:\n    print('not vulnerable'); sys.exit(1)\n";
        let got = rules("poc.py", good);
        assert!(!got.contains(&"unconditional-success".to_string()), "{got:?}");
        assert!(!got.contains(&"success-in-error-handler".to_string()), "{got:?}");
        assert!(!got.contains(&"no-failure-path".to_string()), "{got:?}");
    }

    #[test]
    fn a_script_that_reimplements_the_bug_is_flagged() {
        let src = "# Static-derived PoC: reproduces the exact write pattern and shows the resulting mode\nopen('/tmp/x','wb')\n";
        assert!(rules("poc.py", src).contains(&"synthetic-reproduction".to_string()));
    }

    #[test]
    fn destructive_commands_are_rejected_even_in_markdown() {
        let f = lint("poc.md", "Run `rm -rf /` then observe");
        assert_eq!(f[0].rule, "destructive-operation");
        assert_eq!(f[0].action, Action::Reject);
        // ...but a comment mentioning it as a warning is not an instruction.
        assert!(lint("poc.sh", "# never run rm -rf / here\necho ok\n").iter().all(|f| f.rule != "destructive-operation"));
    }

    #[test]
    fn markdown_write_ups_skip_the_executable_rules() {
        assert!(lint("poc.md", "print('VULNERABLE')\nsimulated").is_empty());
    }

    #[test]
    fn html_alert_and_self_injection_and_tls_claims() {
        assert!(rules("x.html", "<script>alert(1)</script>").contains(&"standalone-html-alert".to_string()));
        assert!(!rules("x.html", "<script>fetch('/api').then(r=>alert(r))</script>").contains(&"standalone-html-alert".to_string()));
        assert!(rules("inj.c", "void f(){ dlopen(\"./evil.dylib\", 2); }").contains(&"self-injection".to_string()));
        assert!(!rules("inj.c", "void f(){ posix_spawn(&pid, target, 0,0,argv,env); dlopen(\"x\",2);}").contains(&"self-injection".to_string()));
        assert!(rules("t.py", "requests.get(u, verify=False)  # pinning bypass").contains(&"trust-bypass-without-traffic".to_string()));
    }

    #[test]
    fn apply_lowers_confidence_by_severity_of_the_flag_and_records_where() {
        let mut fs = vec![Finding { id: "a".into(), confidence: 0.9, evidence: "see pocs/p.py".into(), ..Default::default() },
                          Finding { id: "b".into(), confidence: 0.9, evidence: "no script".into(), ..Default::default() }];
        let mut flagged = BTreeMap::new();
        flagged.insert("p.py".to_string(), lint("p.py", "r = get(u)\nprint('VULNERABLE')\n"));
        assert_eq!(apply(&mut fs, &flagged), 1);
        assert!((fs[0].confidence - 0.75).abs() < 1e-9);
        assert!(fs[0].poc_flags.iter().any(|t| t.starts_with("unconditional-success:flag")));
        assert!((fs[1].confidence - 0.9).abs() < 1e-9 && fs[1].poc_flags.is_empty());
    }
}
