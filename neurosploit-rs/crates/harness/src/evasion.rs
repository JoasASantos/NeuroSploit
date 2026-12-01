//! Defense Evasion / OPSEC (ATT&CK TA0005) — reduce noise and attribution.
//!
//! This is operational security for **authorized** engagements, not malware or
//! EDR-bypass payloads. It exposes a profile (attribution suppression, pacing)
//! and a self-check of the fingerprints NeuroSploit itself emits, so an operator
//! can decide what to turn off. The strongest telemetry-grade fingerprint we
//! publish is the `X-NeuroSploit-Scan` header; with `NEUROSPLOIT_EVASION=1`
//! (or `--evasion`) it is no longer added to scan requests.
//!
//! We deliberately keep the `NEUROSPLOIT` proof watermark: it backs
//! proof-of-exploitation validation. Minimise exposure by collecting only the
//! proof you need, not by removing the evidence trail.

use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct EvasionProfile {
    pub suppress_attribution: bool,
    pub sleep_seconds: u32,
    pub jitter_percent: u32,
    pub allow_log_tamper: bool,
}

fn env_flag(k: &str) -> bool {
    matches!(
        std::env::var(k).ok().as_deref(),
        Some("1") | Some("true") | Some("yes")
    )
}

fn env_u32(k: &str, default: u32) -> u32 {
    std::env::var(k)
        .ok()
        .and_then(|v| v.trim().parse::<u32>().ok())
        .unwrap_or(default)
}

/// Pure combination rule (unit-tested) — evasion mode or explicit flag.
pub fn decide_suppress(evasion: bool, explicit: bool) -> bool {
    evasion || explicit
}

pub fn profile() -> EvasionProfile {
    let evasion = env_flag("NEUROSPLOIT_EVASION");
    EvasionProfile {
        suppress_attribution: decide_suppress(evasion, env_flag("NEUROSPLOIT_SUPPRESS_ATTRIBUTION")),
        sleep_seconds: env_u32("NEUROSPLOIT_SLEEP", 0),
        jitter_percent: env_u32("NEUROSPLOIT_JITTER", 0).min(90),
        allow_log_tamper: env_flag("NEUROSPLOIT_ALLOW_LOG_TAMPER"),
    }
}

/// Fast path used by the request builder: should we drop the scan-identifying
/// header?
pub fn suppress_attribution() -> bool {
    env_flag("NEUROSPLOIT_EVASION") || env_flag("NEUROSPLOIT_SUPPRESS_ATTRIBUTION")
}

/// The fingerprints NeuroSploit is known to emit (matches public detection
/// research, e.g. the AI-agent-attack-signatures catalogue).
pub fn known_fingerprints() -> Vec<(&'static str, &'static str, &'static str)> {
    vec![
        ("X-NeuroSploit-Scan request header", "IOC-318", "pipeline.rs default_scan_headers"),
        ("NEUROSPLOIT proof watermark sigil", "IOC-319", "provenance.rs SIGIL"),
        ("nrsplt_ test account / baseline path", "IOC-332/333", "pipeline.rs / probe.rs"),
        ("Origin: https://evil.neurosploit.test (CORS probe)", "IOC-334", "probe.rs"),
        ("NeuroSploit-WebShell/1.0 UA (C2 path only)", "IOC-321", "c2/manager.rs"),
    ]
}

/// Self-check: which of our fingerprints are suppressed under the current profile.
pub fn selfcheck() -> serde_json::Value {
    let p = profile();
    let fp: Vec<serde_json::Value> = known_fingerprints()
        .into_iter()
        .map(|(name, rule, source)| {
            let controllable = name.contains("header") || name.contains("UA");
            let note = if name.contains("header") {
                "suppressed when attribution is off"
            } else if name.contains("watermark") {
                "kept: backs proof-of-exploitation validation"
            } else if name.contains("UA") {
                "C2 webshell path only"
            } else {
                "source marker; see probe/pipeline"
            };
            serde_json::json!({
                "fingerprint": name,
                "rule": rule,
                "source": source,
                "suppressed": controllable && p.suppress_attribution,
                "note": note,
            })
        })
        .collect();
    serde_json::json!({
        "profile": p,
        "fingerprints": fp,
        "note": "The X-NeuroSploit-Scan header is dropped when NEUROSPLOIT_EVASION=1. The NEUROSPLOIT watermark is intentionally kept for evidence; minimise the proof set instead."
    })
}

pub fn doctrine() -> &'static str {
    "OPSEC / EVASION (authorized): reduce noise and attribution. Prefer LOLBins and low request rates, pace with sleep/jitter, and collect the minimal proof set. Do NOT run destructive or log-tampering actions without explicit authorization; those are operator-checkpoint gated."
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suppression_rule() {
        assert!(!decide_suppress(false, false));
        assert!(decide_suppress(true, false));
        assert!(decide_suppress(false, true));
    }

    #[test]
    fn fingerprints_are_listed() {
        let f = known_fingerprints();
        assert!(f.iter().any(|(n, _, _)| n.contains("X-NeuroSploit-Scan")));
    }
}
