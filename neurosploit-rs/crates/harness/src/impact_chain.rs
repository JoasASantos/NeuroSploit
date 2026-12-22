//! Impact chaining — any validated finding, any scope, becomes a receipt.
//!
//! The tool-output classifiers (`ad_evidence`, `cloud_evidence`) know specific
//! tool families. This module is the *scope-independent* counterpart: it keys
//! off **what the vulnerability is** (its CWE), not which tool found it. A
//! reflected XSS in a web app, a stored XSS in a mobile WebView and an XSS in
//! an API all share CWE-79 — so they all become the same `wf:xss:` receipt and
//! unlock the same follow-up recipes (`session-hijack`, `account-takeover`).
//!
//! This is what makes the recipe engine cover *any* vulnerability: the mapping
//! below collapses the ~hundreds of CWEs the agents can report into a small set
//! of chaining classes, each with a fact-gated follow-up in [`crate::recipe`].

/// Normalise a CWE id from any spelling ("CWE-79", "cwe-79", "79", "CWE 79").
fn norm(cwe: &str) -> String {
    cwe.trim()
        .trim_start_matches("cwe-")
        .trim_start_matches("CWE-")
        .trim_start_matches("cwe ")
        .trim_start_matches("CWE ")
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_string()
}

/// Map a CWE id to a chaining class tag. `None` when the CWE is not one the
/// engine knows how to chain (it still reports; it just has no follow-up).
pub fn cwe_class(cwe: &str) -> Option<&'static str> {
    let n = norm(cwe);
    match n.as_str() {
        // Cross-site scripting (reflected/stored/DOM and friends).
        "79" | "80" | "81" | "82" | "83" | "84" | "85" | "86" | "87" => Some("xss"),
        // SQL / NoSQL injection.
        "89" | "90" | "91" | "564" => Some("sqli"),
        "943" => Some("nosqli"),
        // Command injection / code execution.
        "77" | "78" | "94" | "95" | "96" | "98" => Some("rce"),
        // Template injection.
        "1336" => Some("ssti"),
        // Insecure deserialisation.
        "502" => Some("deser"),
        // SSRF.
        "918" => Some("ssrf"),
        // Path traversal / LFI / file read.
        "22" | "23" | "35" | "36" | "37" | "40" => Some("lfi"),
        // Unrestricted file upload.
        "434" => Some("upload"),
        // XXE.
        "611" => Some("xxe"),
        // Broken access control / IDOR / BOLA.
        "639" | "862" | "863" | "441" | "425" | "284" | "266" | "306" => Some("idor"),
        // Authentication bypass / missing auth.
        "287" | "288" | "290" | "302" | "303" | "305" | "307" | "645" => Some("auth"),
        // CSRF.
        "352" => Some("csrf"),
        // Open redirect / header injection.
        "601" => Some("redirect"),
        "93" | "113" => Some("header"),
        // Information disclosure.
        "200" | "201" | "203" | "209" | "526" | "538" | "540" | "548" | "598" => Some("info"),
        // Hardcoded / exposed secrets.
        "798" | "259" | "256" | "312" | "319" | "522" | "523" | "549" | "315" | "316" | "317" | "318" => Some("cred"),
        // Weak crypto.
        "326" | "327" | "328" | "310" | "311" | "320" | "321" | "330" => Some("crypto"),
        // Prototype pollution.
        "1321" => Some("proto"),
        // Race condition.
        "362" | "367" => Some("race"),
        // Mass assignment.
        "915" => Some("mass"),
        // Request smuggling / response splitting.
        "444" => Some("smuggling"),
        // Binary memory-safety classes (RE / exploit dev).
        "120" | "121" | "122" | "787" | "805" => Some("bof"),
        "134" => Some("fmt"),
        "416" | "415" => Some("uaf"),
        "190" | "191" => Some("overflow"),
        // Privilege escalation.
        "269" | "268" | "267" | "264" => Some("privesc"),
        // Clickjacking.
        "1021" => Some("clickjack"),
        _ => None,
    }
}

/// Receipt line for a finding — `wf:<class>:<location>`, structure only (no
/// secrets, no prose). `location` is the finding's `location` or `endpoint`.
pub fn receipt_for(cwe: &str, location: &str) -> Option<String> {
    let class = cwe_class(cwe)?;
    let loc = if location.trim().is_empty() { "-" } else { location.trim() };
    Some(format!("wf:{}:{}", class, loc))
}

/// Receipts for every known class a CWE maps to (a CWE maps to at most one).
pub fn receipt_for_finding(cwe: &str, endpoint: &str, location: &str) -> Option<String> {
    let loc = if location.trim().is_empty() { endpoint } else { location };
    receipt_for(cwe, loc)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cwe_spellings_normalise() {
        assert_eq!(cwe_class("CWE-79"), Some("xss"));
        assert_eq!(cwe_class("cwe-89"), Some("sqli"));
        assert_eq!(cwe_class("78"), Some("rce"));
        assert_eq!(cwe_class("CWE 918"), Some("ssrf"));
    }

    #[test]
    fn memory_safety_classes_are_recognised() {
        assert_eq!(cwe_class("120"), Some("bof"));
        assert_eq!(cwe_class("134"), Some("fmt"));
        assert_eq!(cwe_class("416"), Some("uaf"));
    }

    #[test]
    fn unknown_cwe_has_no_chain() {
        assert_eq!(cwe_class("9999"), None);
        assert_eq!(cwe_class(""), None);
    }

    #[test]
    fn receipt_carries_class_and_location_only() {
        assert_eq!(receipt_for("CWE-79", "GET /search?q=").unwrap(), "wf:xss:GET /search?q=");
        assert_eq!(receipt_for("79", "").unwrap(), "wf:xss:-");
    }

    #[test]
    fn every_recipe_class_is_reachable_from_some_cwe() {
        // The recipe engine gates on these tags; sanity-check the map produces them.
        for cwe in ["79", "89", "77", "918", "611", "22", "639", "287", "352", "601", "200", "798", "434", "1336", "502", "943", "120", "134"] {
            assert!(cwe_class(cwe).is_some(), "CWE-{cwe} should map to a class");
        }
    }
}
