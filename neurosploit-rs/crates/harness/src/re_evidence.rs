//! Deterministic mobile / binary (reverse-engineering) evidence extraction.
//!
//! [`crate::ad_evidence`] and [`crate::cloud_evidence`] turn tool output into
//! typed receipts for the AD and cloud/container chains. This module is the
//! reverse-engineering counterpart: it classifies the output of the mobile and
//! binary tools (MobSF, apktool, jadx, Frida; Ghidra `analyzeHeadless`, radare2,
//! checksec, strings) into the *same* `wf:` receipt vocabulary the recipe
//! engine already gates on.
//!
//! A hardcoded secret in an APK is a `wf:cred:` receipt (→ credential reuse); a
//! format-string finding in a native library is `wf:fmt:` (→ format-string
//! exploit → RCE); a `setJavaScriptEnabled` WebView is `wf:xss:`. Because these
//! reuse the classes from [`crate::impact_chain`], a mobile or binary finding
//! unlocks the exact same follow-up chains as its web equivalent — no new
//! recipes, no new vocabulary.
//!
//! Conservative like the others: every receipt keys off a tool family AND a
//! distinctive marker, so generic text does not masquerade as a confirmed fact.

use crate::cloud_evidence::CloudReceipt;
use regex::Regex;
use std::collections::HashSet;

/// Classify a tool's combined output into mobile/binary receipts (`wf:` facts).
pub fn classify(tool: &str, output: &str) -> Vec<CloudReceipt> {
    let t = tool.to_ascii_lowercase();
    let mobile = t.contains("mobsf") || t.contains("apktool") || t.contains("jadx")
        || t.contains("frida") || t.contains("objection") || t.contains("adb")
        || t.contains("apkleaks") || t.contains("class-dump") || t.contains("otool");
    let binary = t.contains("ghidra") || t.contains("objdump") || t.contains("radare")
        || t.contains("rizin") || t.contains("checksec") || t.contains("readelf")
        || t.contains("strings") || t.contains("ida") || t.contains("nm")
        || t.contains("binwalk") || t.contains("gdb") || t.contains("pwntools");

    let re_ip = Regex::new(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b").expect("ip regex");

    let mut out: Vec<CloudReceipt> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut add = |kind: &str, line: &str, out: &mut Vec<CloudReceipt>| {
        let host = re_ip.captures(line).map(|m| m[1].to_string()).unwrap_or_default();
        let r = CloudReceipt {
            kind: kind.to_string(),
            value: String::new(),
            host,
            detail: line.trim().chars().take(240).collect(),
        };
        if seen.insert(r.fact()) {
            out.push(r);
        }
    };

    for line in output.lines() {
        let l = line.to_ascii_lowercase();
        if l.trim().is_empty() {
            continue;
        }

        // Hardcoded / insecurely stored secrets → credential reuse.
        if l.contains("hardcoded") && (l.contains("secret") || l.contains("key") || l.contains("password") || l.contains("credential") || l.contains("api"))
            || l.contains("hardcoded secret")
            || l.contains("insecure data storage")
            || l.contains("plaintext credential")
            || l.contains("plaintext storage")
        {
            add("cred", line, &mut out);
        }

        // WebView / JS bridge is an XSS sink in a mobile context.
        if mobile && (l.contains("setjavascriptenabled") || l.contains("addjavascriptinterface") || (l.contains("webview") && l.contains("javascript"))) {
            add("xss", line, &mut out);
        }

        // Memory-safety classes (binary). Explicit phrasing only — a bare
        // `strcpy` is a hint, not a confirmed overflow.
        if binary {
            if l.contains("buffer overflow") || l.contains("stack overflow") || l.contains("stack-based") || l.contains("heap overflow") {
                add("bof", line, &mut out);
            }
            if l.contains("format string") {
                add("fmt", line, &mut out);
            }
            if l.contains("use-after-free") || l.contains("use after free") || l.contains("double free") {
                add("uaf", line, &mut out);
            }
            if l.contains("weak crypto") || l.contains("hardcoded iv") || l.contains("ecb mode") || (l.contains("md5") && l.contains("hash")) || l.contains("rc4") || (l.contains("des") && l.contains("key")) {
                add("crypto", line, &mut out);
            }
        }

        // Hardening flags / insecure transport — informational facts.
        if l.contains("no pie") || l.contains("no canary") || l.contains("nx disabled") || l.contains("no relro") || l.contains("partial relro")
            || l.contains("cleartext") || l.contains("android:debuggable") || l.contains("nsallowsarbitraryloads") || l.contains("certificate pinning")
        {
            add("info", line, &mut out);
        }
    }
    out
}

/// Run the classifier over every tool family and merge the receipts. Use when
/// the tool name is not known (a full transcript or combined recon/tool output).
pub fn classify_auto(output: &str) -> Vec<CloudReceipt> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut out: Vec<CloudReceipt> = Vec::new();
    for tool in ["mobsf", "apktool", "frida", "ghidra", "radare2", "checksec", "strings", "jadx"] {
        for r in classify(tool, output) {
            if seen.insert(r.fact()) {
                out.push(r);
            }
        }
    }
    out
}

/// Convenience: classify `text` across cloud + mobile/binary families and
/// return the merged receipts (deduplicated). This is the phased pipeline's
/// single call site for scope-generic tool-output receipts.
pub fn classify_all(output: &str) -> Vec<CloudReceipt> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut out: Vec<CloudReceipt> = Vec::new();
    for r in crate::cloud_evidence::classify_auto(output).into_iter().chain(classify_auto(output)) {
        if seen.insert(r.fact()) {
            out.push(r);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(tool: &str, out: &str) -> Vec<String> {
        classify(tool, out).into_iter().map(|r| r.kind).collect()
    }

    #[test]
    fn mobsf_hardcoded_secret_is_cred() {
        let out = "[HIGH] Hardcoded API key found in com/app/Config.java";
        assert!(kinds("mobsf", out).contains(&"cred".to_string()));
    }

    #[test]
    fn webview_js_is_xss() {
        let out = "setJavaScriptEnabled(true) in WebView";
        assert!(kinds("mobsf", out).contains(&"xss".to_string()));
        // Not gated on a non-mobile tool.
        assert!(!kinds("strings", out).contains(&"xss".to_string()));
    }

    #[test]
    fn binary_memory_safety_classes() {
        assert!(kinds("ghidra", "stack-based buffer overflow in parse()").contains(&"bof".to_string()));
        assert!(kinds("radare2", "format string vulnerability at 0x8048").contains(&"fmt".to_string()));
        assert!(kinds("gdb", "use-after-free in free()").contains(&"uaf".to_string()));
    }

    #[test]
    fn weak_crypto_and_hardening() {
        assert!(kinds("checksec", "NX disabled, no canary, no PIE").contains(&"info".to_string()));
        assert!(kinds("ghidra", "hardcoded IV in AES-ECB").contains(&"crypto".to_string()));
    }

    #[test]
    fn bare_strcpy_is_not_a_confirmed_overflow() {
        assert!(!kinds("ghidra", "strcpy(dest, src)").contains(&"bof".to_string()));
    }

    #[test]
    fn generic_text_is_not_a_receipt() {
        assert!(classify("ghidra", "this is just a decompiled function").is_empty());
    }

    #[test]
    fn classify_all_merges_cloud_and_mobile() {
        let out = "AccessKeyId ASIA SecretAccessKey x\nHardcoded API key in Config.java";
        let k: Vec<String> = classify_all(out).into_iter().map(|r| r.kind).collect();
        assert!(k.contains(&"cloud-cred".to_string()));
        assert!(k.contains(&"cred".to_string()));
    }
}
