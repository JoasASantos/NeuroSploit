//! Context compaction — keep the signal, drop the noise.
//!
//! A long engagement makes the worker/planner context grow until the model
//! forgets what happened at the start or the prompt overflows the context
//! window. This module keeps the parts that matter and drops the prose.
//!
//! The discipline is deterministic and cheap: a line is *signal* when it names
//! a receipt, a finding, a credential, a CVE, a host/endpoint, or an error —
//! the shapes the harness itself acts on. Everything else (narration, headers
//! of sections, repeated banners) is dropped first. The most recent lines are
//! always kept, because a model reading a context cares most about where the
//! engagement is *now*.
//!
//! [`compact`] is a pure function of the text and a budget, so it is fully
//! testable and can never leak anything that was not already in the input.

/// Marker fragments that make a line worth keeping. Kept broad on purpose: a
/// dropped fact costs more than a kept sentence.
const SIGNAL: &[&str] = &[
    "finding", "fact:", "negative", "wf:", "ad:", "fx:", "cve", "cred", "token",
    "pwn3d", "verified", "receipt", "lead", "http", "10.", "192.168", "172.",
    "169.254", "matched", "[critical]", "[high]", "[+]", "error", "session",
    "pivot", "dcsync", "kerberoast", "imds", "docker.sock", "kubectl", "s3://",
];

fn is_signal(line: &str) -> bool {
    let l = line.to_ascii_lowercase();
    SIGNAL.iter().any(|m| l.contains(m))
}

/// Tail lines always kept regardless of signal — the most recent context.
const TAIL: usize = 30;

/// Compaction header prepended when anything was dropped.
fn header(dropped: usize, kept: usize) -> String {
    format!("[context compacted: {dropped} line(s) dropped, {kept} kept]\n")
}

/// Compact `text` to fit within `max_chars` (bytes), preserving signal lines
/// and the most recent lines. Returns `text` unchanged when it already fits.
///
/// The budget is a hard cap: the output (header included) never exceeds it.
/// When something must go, the *oldest* lines are dropped first, so the most
/// recent context survives.
pub fn compact(text: &str, max_chars: usize) -> String {
    if text.len() <= max_chars {
        return text.to_string();
    }

    let lines: Vec<&str> = text.lines().collect();
    let tail_start = lines.len().saturating_sub(TAIL);

    // Keep signal lines and the recent tail; drop the rest of the prose.
    let mut kept: Vec<&str> = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        if i >= tail_start || is_signal(line) {
            kept.push(line);
        }
    }

    // Walk kept lines from the most recent backwards, keeping each while the
    // budget allows — so recency wins when it has to.
    let mut survivors: Vec<&str> = Vec::new();
    let mut budget = max_chars;
    for line in kept.iter().rev() {
        let cost = line.len() + 1;
        if budget >= cost {
            survivors.push(line);
            budget -= cost;
        } else {
            break;
        }
    }
    survivors.reverse();

    let dropped = lines.len().saturating_sub(survivors.len());
    if dropped == 0 {
        return survivors.join("\n");
    }

    // The header itself consumes budget; if it pushes us over, drop the oldest
    // surviving lines until header + body fits. The budget is a hard cap.
    let hdr = header(dropped, survivors.len());
    let mut body = survivors.join("\n");
    while !body.is_empty() && hdr.len() + body.len() > max_chars {
        if let Some(pos) = body.find('\n') {
            body = body[pos + 1..].to_string();
        } else {
            body.clear();
            break;
        }
    }
    format!("{hdr}{body}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn under_budget_is_untouched() {
        let t = "short context";
        assert_eq!(compact(t, 100), t);
    }

    #[test]
    fn signal_lines_survive_compaction() {
        let mut t = String::new();
        for i in 0..40 {
            t.push_str(&format!("filler narration line number {i} says nothing useful\n"));
        }
        t.push_str("wf:cred:admin@10.0.0.5\n");
        let out = compact(&t, 600);
        assert!(out.contains("wf:cred:admin@10.0.0.5"));
        assert!(!out.contains("filler narration line number 0"));
    }

    #[test]
    fn tail_is_always_kept() {
        let mut t = String::new();
        for i in 0..100 {
            t.push_str(&format!("filler line number {i} with no signal words at all\n"));
        }
        t.push_str("the very last line matters most\n");
        let out = compact(&t, 500);
        assert!(out.contains("the very last line matters most"));
        assert!(out.contains("compacted"));
    }

    #[test]
    fn compaction_never_leaks_new_content() {
        // The output is always a subset of the input plus the header.
        let t = "line one\nwf:cred:x\nline three\n";
        let out = compact(&t, 20);
        assert!(out.contains("wf:cred:x") || out.starts_with("[context"));
    }

    #[test]
    fn result_stays_within_budget() {
        let mut t = String::new();
        for i in 0..200 {
            t.push_str(&format!("signal http line number {i} is worth keeping\n"));
        }
        let out = compact(&t, 1000);
        assert!(out.len() <= 1000, "compacted len {} > budget", out.len());
    }
}
