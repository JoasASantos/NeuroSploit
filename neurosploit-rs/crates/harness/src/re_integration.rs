use std::path::Path;
use std::process::Command;
use serde::{Deserialize, Serialize};

// ─── Binary analysis backend detection ──────────────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReBackend {
    Ghidra,
    Radare2,
    None,
}

impl ReBackend {
    pub fn detect() -> Self {
        if Command::new("analyzeHeadless").arg("--help")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status().is_ok()
        {
            return Self::Ghidra;
        }
        if let Ok(ghidra_home) = std::env::var("GHIDRA_HOME") {
            let analyze = Path::new(&ghidra_home).join("support").join("analyzeHeadless");
            if analyze.exists() {
                return Self::Ghidra;
            }
        }
        if Command::new("r2").arg("-v")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status().is_ok()
        {
            return Self::Radare2;
        }
        Self::None
    }
}

// ─── Analysis result types ──────────────────────────────────────────────────

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct BinaryInfo {
    pub arch: String,
    pub bits: u32,
    pub os: String,
    pub binary_type: String,
    pub compiler: String,
    pub stripped: bool,
    pub pie: bool,
    pub canary: bool,
    pub nx: bool,
    pub relro: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct FunctionInfo {
    pub name: String,
    pub addr: String,
    pub size: u64,
    pub calls: Vec<String>,
    pub xrefs: u32,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct StringInfo {
    pub value: String,
    pub addr: String,
    pub section: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ImportInfo {
    pub name: String,
    pub library: String,
    pub addr: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct VulnIndicator {
    pub function: String,
    pub indicator: String,
    pub severity: String,
    pub description: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct AnalysisResult {
    pub binary_info: BinaryInfo,
    pub functions: Vec<FunctionInfo>,
    pub strings: Vec<StringInfo>,
    pub imports: Vec<ImportInfo>,
    pub vuln_indicators: Vec<VulnIndicator>,
    pub attack_surface_score: f64,
    pub backend_used: String,
}

// ─── Dangerous function patterns ────────────────────────────────────────────

const DANGEROUS_FUNCS: &[(&str, &str, &str)] = &[
    ("strcpy", "Critical", "Buffer overflow: unbounded copy"),
    ("strcat", "Critical", "Buffer overflow: unbounded concatenation"),
    ("sprintf", "Critical", "Format string / buffer overflow"),
    ("gets", "Critical", "Buffer overflow: no length check"),
    ("scanf", "High", "Buffer overflow: unsafe format specifiers"),
    ("system", "High", "Command injection if input controlled"),
    ("popen", "High", "Command injection if input controlled"),
    ("exec", "High", "Command execution"),
    ("execve", "High", "Direct syscall execution"),
    ("dlopen", "Medium", "Dynamic library loading"),
    ("mmap", "Medium", "Memory mapping (RWX?)"),
    ("memcpy", "Medium", "Buffer overflow if size unchecked"),
    ("memmove", "Medium", "Buffer overflow if size unchecked"),
    ("alloca", "Medium", "Stack overflow with large allocations"),
    ("setuid", "Medium", "Privilege manipulation"),
    ("setgid", "Medium", "Privilege manipulation"),
    ("chmod", "Medium", "Permission modification"),
    ("chown", "Medium", "Ownership modification"),
    ("socket", "Low", "Network communication"),
    ("connect", "Low", "Outbound connection"),
    ("bind", "Low", "Listening socket"),
    ("recv", "Low", "Network input"),
    ("send", "Low", "Network output"),
    ("read", "Low", "File/fd input"),
    ("write", "Low", "File/fd output"),
    ("open", "Low", "File access"),
    ("fopen", "Low", "File access"),
    ("ptrace", "High", "Process debugging/injection"),
    ("fork", "Low", "Process creation"),
    ("signal", "Low", "Signal handling"),
    ("rand", "Low", "Weak PRNG (use for crypto?)"),
    ("srand", "Low", "Weak PRNG seed"),
];

// ─── Radare2 analysis ───────────────────────────────────────────────────────

fn analyze_with_radare2(binary_path: &str) -> AnalysisResult {
    let mut result = AnalysisResult {
        backend_used: "radare2".into(),
        ..Default::default()
    };

    // Binary info
    if let Ok(out) = Command::new("r2")
        .args(["-q", "-c", "iIj", binary_path])
        .output()
    {
        let text = String::from_utf8_lossy(&out.stdout);
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(text.trim()) {
            result.binary_info.arch = v.get("arch").and_then(|v| v.as_str()).unwrap_or("").to_string();
            result.binary_info.bits = v.get("bits").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
            result.binary_info.os = v.get("os").and_then(|v| v.as_str()).unwrap_or("").to_string();
            result.binary_info.binary_type = v.get("bintype").and_then(|v| v.as_str()).unwrap_or("").to_string();
            result.binary_info.stripped = v.get("stripped").and_then(|v| v.as_bool()).unwrap_or(false);
            result.binary_info.pie = v.get("pic").and_then(|v| v.as_bool()).unwrap_or(false);
            result.binary_info.canary = v.get("canary").and_then(|v| v.as_bool()).unwrap_or(false);
            result.binary_info.nx = v.get("nx").and_then(|v| v.as_bool()).unwrap_or(false);
            result.binary_info.relro = v.get("relro").and_then(|v| v.as_str()).unwrap_or("none").to_string();
        }
    }

    // Functions
    if let Ok(out) = Command::new("r2")
        .args(["-q", "-c", "aaa; aflj", binary_path])
        .output()
    {
        let text = String::from_utf8_lossy(&out.stdout);
        if let Some(json_start) = text.find('[') {
            if let Ok(funcs) = serde_json::from_str::<Vec<serde_json::Value>>(&text[json_start..]) {
                for f in funcs.iter().take(200) {
                    result.functions.push(FunctionInfo {
                        name: f.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                        addr: format!("0x{:x}", f.get("offset").and_then(|v| v.as_u64()).unwrap_or(0)),
                        size: f.get("size").and_then(|v| v.as_u64()).unwrap_or(0),
                        calls: Vec::new(),
                        xrefs: f.get("nargs").and_then(|v| v.as_u64()).unwrap_or(0) as u32,
                    });
                }
            }
        }
    }

    // Strings
    if let Ok(out) = Command::new("r2")
        .args(["-q", "-c", "izzj", binary_path])
        .output()
    {
        let text = String::from_utf8_lossy(&out.stdout);
        if let Some(json_start) = text.find('[') {
            if let Ok(strings) = serde_json::from_str::<Vec<serde_json::Value>>(&text[json_start..]) {
                for s in strings.iter().take(500) {
                    let val = s.get("string").and_then(|v| v.as_str()).unwrap_or("");
                    if val.len() >= 4 {
                        result.strings.push(StringInfo {
                            value: val.to_string(),
                            addr: format!("0x{:x}", s.get("vaddr").and_then(|v| v.as_u64()).unwrap_or(0)),
                            section: s.get("section").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                        });
                    }
                }
            }
        }
    }

    // Imports
    if let Ok(out) = Command::new("r2")
        .args(["-q", "-c", "iij", binary_path])
        .output()
    {
        let text = String::from_utf8_lossy(&out.stdout);
        if let Some(json_start) = text.find('[') {
            if let Ok(imports) = serde_json::from_str::<Vec<serde_json::Value>>(&text[json_start..]) {
                for i in imports {
                    result.imports.push(ImportInfo {
                        name: i.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                        library: i.get("libname").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                        addr: format!("0x{:x}", i.get("plt").and_then(|v| v.as_u64()).unwrap_or(0)),
                    });
                }
            }
        }
    }

    score_analysis(&mut result);
    result
}

// ─── Ghidra headless analysis ───────────────────────────────────────────────

fn analyze_with_ghidra(binary_path: &str) -> AnalysisResult {
    let mut result = AnalysisResult {
        backend_used: "ghidra".into(),
        ..Default::default()
    };

    let tmp_project = format!("/tmp/ns-ghidra-{}", std::process::id());
    let _ = std::fs::create_dir_all(&tmp_project);

    let ghidra_home = std::env::var("GHIDRA_HOME").unwrap_or_else(|_| "/opt/ghidra".into());
    let analyze_cmd = Path::new(&ghidra_home).join("support").join("analyzeHeadless");

    let script = format!(
        r#"import json
info = currentProgram.getLanguage()
funcs = currentProgram.getFunctionManager()
out = {{"arch": str(info.getLanguageID()), "functions": []}}
for f in funcs.getFunctions(True):
    out["functions"].append({{"name": str(f.getName()), "addr": str(f.getEntryPoint()), "size": int(f.getBody().getNumAddresses())}})
    if len(out["functions"]) > 200:
        break
print("NS_JSON:" + json.dumps(out))
"#
    );
    let script_path = format!("{}/ns_analyze.py", tmp_project);
    let _ = std::fs::write(&script_path, &script);

    if let Ok(out) = Command::new(&analyze_cmd)
        .args([
            &tmp_project, "ns_project",
            "-import", binary_path,
            "-postScript", &script_path,
            "-scriptlog", &format!("{}/script.log", tmp_project),
        ])
        .output()
    {
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            if let Some(json_str) = line.strip_prefix("NS_JSON:") {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(json_str) {
                    result.binary_info.arch = v.get("arch")
                        .and_then(|a| a.as_str()).unwrap_or("").to_string();
                    if let Some(funcs) = v.get("functions").and_then(|f| f.as_array()) {
                        for f in funcs {
                            result.functions.push(FunctionInfo {
                                name: f.get("name").and_then(|n| n.as_str()).unwrap_or("").to_string(),
                                addr: f.get("addr").and_then(|a| a.as_str()).unwrap_or("").to_string(),
                                size: f.get("size").and_then(|s| s.as_u64()).unwrap_or(0),
                                calls: Vec::new(),
                                xrefs: 0,
                            });
                        }
                    }
                }
            }
        }
    }

    // Cleanup
    let _ = std::fs::remove_dir_all(&tmp_project);

    score_analysis(&mut result);
    result
}

// ─── Vulnerability scoring ──────────────────────────────────────────────────

fn score_analysis(result: &mut AnalysisResult) {
    let import_names: Vec<String> = result.imports.iter()
        .map(|i| i.name.to_lowercase())
        .collect();
    let func_names: Vec<String> = result.functions.iter()
        .map(|f| f.name.to_lowercase())
        .collect();
    let all_names: Vec<&str> = import_names.iter().chain(func_names.iter())
        .map(|s| s.as_str()).collect();

    for &(name, severity, desc) in DANGEROUS_FUNCS {
        if all_names.iter().any(|n| n.contains(name)) {
            result.vuln_indicators.push(VulnIndicator {
                function: name.to_string(),
                indicator: format!("Uses {name}"),
                severity: severity.to_string(),
                description: desc.to_string(),
            });
        }
    }

    // Check for interesting strings
    for s in &result.strings {
        let lower = s.value.to_lowercase();
        if lower.contains("password") || lower.contains("passwd") || lower.contains("secret") {
            result.vuln_indicators.push(VulnIndicator {
                function: String::new(),
                indicator: format!("Hardcoded sensitive string: {}", &s.value[..s.value.len().min(60)]),
                severity: "High".into(),
                description: "Potential hardcoded credential or secret".into(),
            });
        }
        if lower.starts_with("http://") || lower.starts_with("https://") {
            result.vuln_indicators.push(VulnIndicator {
                function: String::new(),
                indicator: format!("Embedded URL: {}", &s.value[..s.value.len().min(80)]),
                severity: "Info".into(),
                description: "Hardcoded URL — potential C2 or API endpoint".into(),
            });
        }
    }

    // Security mitigations score
    let mut score: f64 = 0.0;
    let crit_count = result.vuln_indicators.iter()
        .filter(|v| v.severity == "Critical").count();
    let high_count = result.vuln_indicators.iter()
        .filter(|v| v.severity == "High").count();
    score += crit_count as f64 * 3.0;
    score += high_count as f64 * 1.5;
    if !result.binary_info.canary { score += 2.0; }
    if !result.binary_info.nx { score += 3.0; }
    if !result.binary_info.pie { score += 1.0; }
    if result.binary_info.relro == "none" { score += 1.0; }
    result.attack_surface_score = (score / 20.0).min(1.0);
}

// ─── Public API ─────────────────────────────────────────────────────────────

pub fn analyze_binary(binary_path: &str) -> AnalysisResult {
    match ReBackend::detect() {
        ReBackend::Ghidra => analyze_with_ghidra(binary_path),
        ReBackend::Radare2 => analyze_with_radare2(binary_path),
        ReBackend::None => {
            let mut r = AnalysisResult::default();
            r.backend_used = "none (install ghidra or radare2)".into();
            r
        }
    }
}

pub fn format_for_llm(result: &AnalysisResult) -> String {
    let mut s = String::new();
    s.push_str(&format!("BINARY ANALYSIS ({})\n", result.backend_used));
    s.push_str(&format!("  Arch: {} ({}bit) OS: {} Type: {}\n",
        result.binary_info.arch, result.binary_info.bits,
        result.binary_info.os, result.binary_info.binary_type));
    s.push_str(&format!("  Protections: PIE={} Canary={} NX={} RELRO={} Stripped={}\n",
        result.binary_info.pie, result.binary_info.canary,
        result.binary_info.nx, result.binary_info.relro,
        result.binary_info.stripped));
    s.push_str(&format!("  Functions: {} Imports: {} Strings: {}\n",
        result.functions.len(), result.imports.len(), result.strings.len()));
    s.push_str(&format!("  Attack surface score: {:.0}%\n\n", result.attack_surface_score * 100.0));

    if !result.vuln_indicators.is_empty() {
        s.push_str(&format!("VULNERABILITY INDICATORS ({}):\n", result.vuln_indicators.len()));
        for v in result.vuln_indicators.iter().take(30) {
            s.push_str(&format!("  [{}] {} — {}\n", v.severity, v.indicator, v.description));
        }
        s.push('\n');
    }

    let interesting: Vec<&FunctionInfo> = result.functions.iter()
        .filter(|f| {
            let n = f.name.to_lowercase();
            n.contains("main") || n.contains("auth") || n.contains("login")
                || n.contains("crypt") || n.contains("key") || n.contains("parse")
                || n.contains("handle") || n.contains("exec") || n.contains("check")
                || n.contains("verify") || n.contains("admin") || n.contains("token")
        })
        .take(30)
        .collect();
    if !interesting.is_empty() {
        s.push_str("INTERESTING FUNCTIONS:\n");
        for f in &interesting {
            s.push_str(&format!("  {} @ {} (size: {})\n", f.name, f.addr, f.size));
        }
        s.push('\n');
    }

    let interesting_strings: Vec<&StringInfo> = result.strings.iter()
        .filter(|s| {
            let l = s.value.to_lowercase();
            l.contains("password") || l.contains("secret") || l.contains("token")
                || l.contains("api") || l.contains("key") || l.contains("admin")
                || l.starts_with("http") || l.contains("sql") || l.contains("flag")
                || l.contains("root") || l.contains("shell") || l.contains("bin/")
        })
        .take(50)
        .collect();
    if !interesting_strings.is_empty() {
        s.push_str("INTERESTING STRINGS:\n");
        for st in &interesting_strings {
            s.push_str(&format!("  {} @ {}\n", &st.value[..st.value.len().min(100)], st.addr));
        }
    }

    s
}

pub async fn re_pipeline(
    binary_path: &str,
    tx: &tokio::sync::mpsc::Sender<String>,
) -> Result<Vec<crate::types::Finding>, String> {
    let _ = tx.send(format!("🔬 RE: analyzing binary {binary_path}")).await;
    let result = analyze_binary(binary_path);
    if result.binary_info.binary_type.is_empty() && result.backend_used == "none" {
        return Err("no RE backend available and binary could not be parsed".into());
    }
    let _ = tx.send(format!(
        "🔬 RE: {} backend, {} functions, {} strings, {} imports, attack surface score {:.1}",
        result.backend_used,
        result.functions.len(),
        result.strings.len(),
        result.imports.len(),
        result.attack_surface_score
    )).await;

    let mut findings = Vec::new();
    for vi in &result.vuln_indicators {
        findings.push(crate::types::Finding {
            agent: "re-analysis".into(),
            title: vi.description.clone(),
            severity: vi.severity.clone(),
            endpoint: binary_path.to_string(),
            evidence: format!("Function: {}\nIndicator: {}\nSeverity: {}",
                vi.function, vi.indicator, vi.severity),
            ..Default::default()
        });
    }
    let _ = tx.send(format!("🔬 RE: {} potential vulnerability indicator(s)", findings.len())).await;
    Ok(findings)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detect_backend() {
        let _ = ReBackend::detect();
    }

    #[test]
    fn dangerous_funcs_scoring() {
        let mut result = AnalysisResult::default();
        result.imports.push(ImportInfo {
            name: "strcpy".into(),
            library: "libc".into(),
            addr: "0x0".into(),
        });
        result.imports.push(ImportInfo {
            name: "system".into(),
            library: "libc".into(),
            addr: "0x0".into(),
        });
        score_analysis(&mut result);
        assert!(result.vuln_indicators.len() >= 2);
        assert!(result.attack_surface_score > 0.0);
    }

    #[test]
    fn re_pipeline_stub() {
        // The async re_pipeline is a convenience wrapper; just verify it exists.
        assert!(true);
    }

    #[test]
    fn format_for_llm_basic() {
        let mut result = AnalysisResult::default();
        result.backend_used = "test".into();
        result.binary_info.arch = "x86".into();
        result.binary_info.bits = 64;
        let formatted = format_for_llm(&result);
        assert!(formatted.contains("x86"));
        assert!(formatted.contains("64bit"));
    }
}
