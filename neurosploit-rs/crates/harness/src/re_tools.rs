//! Reverse-engineering helper scripts and headless drivers.
//!
//! The scripts live in `tools/re/` and are embedded in the binary, so a
//! distributed `neurosploit` can write them next to a run and drive the
//! analysers headlessly without a checkout. Every script is read-only: it
//! reports what it found (callers of unsafe functions with their decompiled
//! bodies, crypto constants, rwx segments, secret-shaped strings, runtime calls)
//! and never patches the artifact or alters a running program.

use std::path::{Path, PathBuf};

pub const R2_AUDIT: &str = include_str!("../../../tools/re/ns_quick_audit.r2");
pub const GHIDRA_DANGEROUS_CALLS: &str = include_str!("../../../tools/re/NsDangerousCalls.java");
pub const GHIDRA_CRYPTO_CONSTANTS: &str = include_str!("../../../tools/re/NsCryptoConstants.java");
pub const IDA_SCAN: &str = include_str!("../../../tools/re/ns_idb_scan.py");
pub const FRIDA_TRACE: &str = include_str!("../../../tools/re/ns_api_trace.js");

/// Write every embedded script into `dir` and return the directory.
pub fn write_scripts(dir: &Path) -> std::io::Result<PathBuf> {
    std::fs::create_dir_all(dir)?;
    for (name, body) in [
        ("ns_quick_audit.r2", R2_AUDIT),
        ("NsDangerousCalls.java", GHIDRA_DANGEROUS_CALLS),
        ("NsCryptoConstants.java", GHIDRA_CRYPTO_CONSTANTS),
        ("ns_idb_scan.py", IDA_SCAN),
        ("ns_api_trace.js", FRIDA_TRACE),
    ] {
        std::fs::write(dir.join(name), body)?;
    }
    Ok(dir.to_path_buf())
}

/// Where Ghidra's `analyzeHeadless` is: on PATH, or under `GHIDRA_INSTALL_DIR`.
pub fn ghidra_headless() -> Option<String> {
    if on_path("analyzeHeadless") {
        return Some("analyzeHeadless".into());
    }
    let dir = std::env::var("GHIDRA_INSTALL_DIR").ok()?;
    let p = Path::new(&dir).join("support").join("analyzeHeadless");
    p.is_file().then(|| p.display().to_string())
}

/// IDA's batch binary, if installed and on PATH.
pub fn ida_batch() -> Option<&'static str> {
    ["idat64", "idat"].into_iter().find(|b| on_path(b))
}

pub fn on_path(bin: &str) -> bool {
    std::env::var_os("PATH")
        .map(|paths| std::env::split_paths(&paths).any(|d| d.join(bin).is_file()))
        .unwrap_or(false)
}

fn sq(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Shell command that runs both Ghidra scripts headlessly over `binary` and
/// prints a bounded excerpt of each result. `work` holds the throwaway project.
pub fn ghidra_command(ghidra: &str, binary: &str, scripts: &Path, work: &Path) -> String {
    let proj = work.join("ghidra_proj");
    let calls = work.join("ghidra_dangerous_calls.jsonl");
    let crypto = work.join("ghidra_crypto_constants.jsonl");
    format!(
        "mkdir -p {proj}; rm -f {calls} {crypto}; {ghidra} {proj} ns -import {bin} -scriptPath {scripts} \
         -postScript NsDangerousCalls.java {calls} -postScript NsCryptoConstants.java {crypto} -deleteProject >/dev/null 2>&1; \
         echo '## unsafe-call sites (with decompiled caller)'; head -c 9000 {calls} 2>/dev/null; echo; \
         echo '## crypto constants'; head -c 3000 {crypto} 2>/dev/null",
        proj = sq(&proj.display().to_string()),
        calls = sq(&calls.display().to_string()),
        crypto = sq(&crypto.display().to_string()),
        ghidra = ghidra,
        bin = sq(binary),
        scripts = sq(&scripts.display().to_string()),
    )
}

/// Shell command for IDA's batch mode.
pub fn ida_command(ida: &str, binary: &str, scripts: &Path, work: &Path) -> String {
    let out = work.join("ida_scan.jsonl");
    format!(
        "rm -f {out}; cp {bin} {copy} 2>/dev/null; {ida} -A -S{script} {copy} >/dev/null 2>&1; head -c 9000 {out} 2>/dev/null",
        out = sq(&out.display().to_string()),
        bin = sq(binary),
        copy = sq(&work.join("ida_input.bin").display().to_string()),
        ida = ida,
        script = sq(&format!("\"{}\" \"{}\"", scripts.join("ns_idb_scan.py").display(), out.display())),
    )
}

/// Radare2 triage over `binary`.
pub fn r2_command(binary: &str, scripts: &Path) -> String {
    format!(
        "r2 -q -e bin.relocs.apply=true -i {} {} 2>/dev/null | head -c 12000",
        sq(&scripts.join("ns_quick_audit.r2").display().to_string()),
        sq(binary)
    )
}

/// Run the full deterministic deep pass over ONE native binary: radare2
/// triage, then Ghidra and IDA headless when installed. Returns the text block
/// to append to recon, how many steps produced output, and what was skipped
/// (tool missing / timed out). Used by the mobile/binary pipeline for a local
/// artifact and by the Windows binary harvest for a file pulled off a live host
/// — same tools, same budgets, same report shape either way.
pub async fn deep_native_pass(
    cfg: &crate::types::RunConfig,
    binary_path: &str,
    work_dir: &std::path::Path,
) -> (String, usize, Vec<String>) {
    let _ = std::fs::create_dir_all(work_dir);
    let mut block = String::new();
    let mut ran = 0usize;
    let mut skipped = Vec::new();
    match write_scripts(&work_dir.join("re")) {
        Ok(scripts) => {
            block.push_str(&format!(
                "HELPER SCRIPTS (read-only, written for this run): {} — ns_quick_audit.r2, NsDangerousCalls.java, NsCryptoConstants.java, ns_idb_scan.py, ns_api_trace.js\n",
                scripts.display()
            ));
            let mut deep: Vec<(&str, &str, String, u64)> = vec![(
                "r2",
                "radare2 triage: protections, sections, imports by group, callers of unsafe imports",
                r2_command(binary_path, &scripts),
                180,
            )];
            if let Some(g) = ghidra_headless() {
                deep.push((
                    "sh",
                    "Ghidra headless: unsafe-call sites with decompiled callers, crypto constants",
                    ghidra_command(&g, binary_path, &scripts, work_dir),
                    900,
                ));
            }
            if let Some(i) = ida_batch() {
                deep.push((
                    "sh",
                    "IDA batch: unsafe-call sites, rwx segments, secret-shaped strings",
                    ida_command(i, binary_path, &scripts, work_dir),
                    900,
                ));
            }
            for (tool, what, cmd, secs) in deep {
                match crate::pipeline::recon_tool_timed(cfg, tool, &cmd, secs).await {
                    Some(out) => {
                        ran += 1;
                        let clipped: String = out.chars().take(12000).collect();
                        block.push_str(&format!("--- {what}\n{}\n", clipped.trim_end()));
                    }
                    None => skipped.push(what.to_string()),
                }
            }
        }
        Err(e) => skipped.push(format!("deep pass (could not write helper scripts: {e})")),
    }
    (block, ran, skipped)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scripts_are_embedded_and_written() {
        let d = std::env::temp_dir().join(format!("ns-re-{}", std::process::id()));
        let out = write_scripts(&d).unwrap();
        for f in ["ns_quick_audit.r2", "NsDangerousCalls.java", "NsCryptoConstants.java", "ns_idb_scan.py", "ns_api_trace.js"] {
            assert!(out.join(f).is_file(), "{f} missing");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_helper_scripts_are_read_only() {
        // They report; none of them may patch, write memory or rewrite arguments.
        for (name, body) in [("r2", R2_AUDIT), ("ghidra", GHIDRA_DANGEROUS_CALLS), ("ghidra2", GHIDRA_CRYPTO_CONSTANTS), ("ida", IDA_SCAN), ("frida", FRIDA_TRACE)] {
            for banned in ["patch_bytes", "idc.patch", "Memory.protect", "writeByteArray", "args[0] = ", "retval.replace"] {
                assert!(!body.contains(banned), "{name} contains {banned:?}");
            }
        }
        // radare2 write commands, only where a command can start (line start).
        for line in R2_AUDIT.lines().map(str::trim_start) {
            for w in ["wx ", "wa ", "wao ", "wv ", "wz ", "w ", "wo "] {
                assert!(!line.starts_with(w), "r2 script has a write command: {line}");
            }
        }
    }

    #[test]
    fn commands_quote_paths_with_spaces_and_quotes() {
        let c = r2_command("/tmp/a b'c", Path::new("/tmp/re dir"));
        assert!(c.contains("'/tmp/a b'\\''c'") && c.contains("'/tmp/re dir/ns_quick_audit.r2'"));
        let g = ghidra_command("analyzeHeadless", "/tmp/x y", Path::new("/s"), Path::new("/w"));
        assert!(g.contains("'/tmp/x y'") && g.contains("-deleteProject"));
    }
}
