//! Deterministic deep static analysis for 0day vulnerability research.
//!
//! Traditional SAST tools scan for known patterns (SQL injection, XSS, etc.)
//! but miss the deeper code constructs that lead to new vulnerabilities:
//! function pointers without validation, unsafe callbacks, type confusion,
//! integer overflow in size calculations, use-after-free patterns, unvalidated
//! offsets into tables/arrays, missing bounds checks on jump tables, unsafe
//! symbol resolution, and hook point abuse.
//!
//! This module runs regex-based pattern detection across source code and
//! decompiled output, classifying each finding by CWE and risk. It feeds
//! these as FACTS to the LLM doctrine round for deeper analysis — the same
//! deterministic-facts-then-LLM-reasons pattern used throughout the harness.

use regex::Regex;
use std::path::Path;

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum SastSeverity {
    Critical,
    High,
    Medium,
    Low,
}

impl std::fmt::Display for SastSeverity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Critical => write!(f, "CRITICAL"),
            Self::High => write!(f, "HIGH"),
            Self::Medium => write!(f, "MEDIUM"),
            Self::Low => write!(f, "LOW"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Language {
    C,
    Cpp,
    Rust,
    Python,
    Java,
    JavaScript,
    TypeScript,
    Go,
    CSharp,
    Php,
    Ruby,
    Swift,
    Kotlin,
    ObjectiveC,
    Shell,
    Decompiled,
    Unknown,
}

impl Default for Language {
    fn default() -> Self { Self::Unknown }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SastFinding {
    pub file: String,
    pub line: usize,
    pub column: usize,
    pub cwe: String,
    pub title: String,
    pub snippet: String,
    pub severity: SastSeverity,
    pub confidence: f32,
    pub pattern_id: String,
    pub context: String,
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct SastReport {
    pub findings: Vec<SastFinding>,
    pub files_scanned: usize,
    pub lines_scanned: usize,
    pub language: String,
}

// ---------------------------------------------------------------------------
// Pattern definition
// ---------------------------------------------------------------------------

struct Pattern {
    id: &'static str,
    cwe: &'static str,
    title: &'static str,
    regex: &'static str,
    severity: SastSeverity,
    confidence: f32,
    languages: &'static [Language],
}

// ---------------------------------------------------------------------------
// Language detection
// ---------------------------------------------------------------------------

pub fn detect_language(path: &str) -> Language {
    match Path::new(path).extension().and_then(|e| e.to_str()) {
        Some("c") | Some("h") => Language::C,
        Some("cpp") | Some("cxx") | Some("cc") | Some("hpp") | Some("hxx") | Some("hh") => Language::Cpp,
        Some("rs") => Language::Rust,
        Some("py") | Some("pyw") => Language::Python,
        Some("java") => Language::Java,
        Some("js") | Some("mjs") | Some("cjs") => Language::JavaScript,
        Some("ts") | Some("tsx") | Some("mts") => Language::TypeScript,
        Some("go") => Language::Go,
        Some("cs") => Language::CSharp,
        Some("php") => Language::Php,
        Some("rb") => Language::Ruby,
        Some("swift") => Language::Swift,
        Some("kt") | Some("kts") => Language::Kotlin,
        Some("m") | Some("mm") => Language::ObjectiveC,
        Some("sh") | Some("bash") | Some("zsh") => Language::Shell,
        Some("jsx") => Language::JavaScript,
        _ => Language::Unknown,
    }
}

// ---------------------------------------------------------------------------
// Pattern catalogue — the heart of deep SAST
// ---------------------------------------------------------------------------

const ALL: &[Language] = &[
    Language::C, Language::Cpp, Language::Rust, Language::Python, Language::Java,
    Language::JavaScript, Language::TypeScript, Language::Go, Language::CSharp,
    Language::Php, Language::Ruby, Language::Swift, Language::Kotlin,
    Language::ObjectiveC, Language::Shell, Language::Decompiled, Language::Unknown,
];
const NATIVE: &[Language] = &[Language::C, Language::Cpp, Language::ObjectiveC, Language::Decompiled];
const NATIVE_RUST: &[Language] = &[Language::C, Language::Cpp, Language::ObjectiveC, Language::Rust, Language::Decompiled];
const C_CPP: &[Language] = &[Language::C, Language::Cpp, Language::Decompiled];
const WEB: &[Language] = &[Language::JavaScript, Language::TypeScript, Language::Python, Language::Php, Language::Ruby, Language::Java, Language::CSharp];
const JS_TS: &[Language] = &[Language::JavaScript, Language::TypeScript];
const PY: &[Language] = &[Language::Python];
const JAVA_CS: &[Language] = &[Language::Java, Language::CSharp];

fn all_patterns() -> Vec<Pattern> {
    vec![
        // ---- Memory Safety ----
        Pattern {
            id: "uaf-free-reuse",
            cwe: "CWE-416",
            title: "Use-After-Free: free() then reuse of pointer",
            regex: r"(?s)free\s*\(\s*\w+\s*\)\s*;.{0,200}(?:strlen|strcmp|strcpy|memcpy|printf|\*\s*[(\w]|\w+\s*->|\w+\s*\[)",
            severity: SastSeverity::Critical,
            confidence: 0.7,
            languages: NATIVE,
        },
        Pattern {
            id: "uaf-delete-deref",
            cwe: "CWE-416",
            title: "Use-After-Free: delete then dereference",
            regex: r"(?s)delete\s+\w+\s*;.{0,200}\w+\s*->",
            severity: SastSeverity::Critical,
            confidence: 0.7,
            languages: &[Language::Cpp, Language::Decompiled],
        },
        Pattern {
            id: "double-free",
            cwe: "CWE-415",
            title: "Double-Free: same pointer freed twice",
            regex: r"(?s)free\s*\(\s*\w+\s*\)\s*;.{0,200}free\s*\(",
            severity: SastSeverity::Critical,
            confidence: 0.6,
            languages: NATIVE,
        },
        Pattern {
            id: "heap-overflow-unchecked-memcpy",
            cwe: "CWE-122",
            title: "Heap Buffer Overflow: memcpy/memmove with unchecked length",
            regex: r"(?:memcpy|memmove|bcopy)\s*\([^,]+,[^,]+,\s*(?:\w+\s*[\+\-\*]|\w+\s*\))",
            severity: SastSeverity::Critical,
            confidence: 0.5,
            languages: NATIVE,
        },
        Pattern {
            id: "integer-overflow-alloc",
            cwe: "CWE-190",
            title: "Integer Overflow: arithmetic in allocation size",
            regex: r"(?:malloc|calloc|realloc|alloca)\s*\([^)]*(?:\w+\s*\*\s*(?:sizeof|size|\w+_len|count)|\w+\s*\+\s*\w+)",
            severity: SastSeverity::Critical,
            confidence: 0.5,
            languages: NATIVE,
        },
        Pattern {
            id: "type-confusion-reinterpret",
            cwe: "CWE-704",
            title: "Type Confusion: reinterpret_cast or C-style pointer cast",
            regex: r"(?:reinterpret_cast\s*<[^>]+>\s*\(|\(\s*(?:struct\s+)?\w+\s*\*\s*\)\s*(?:\w+|&\w+))",
            severity: SastSeverity::High,
            confidence: 0.4,
            languages: &[Language::Cpp, Language::C, Language::Decompiled],
        },
        Pattern {
            id: "type-confusion-transmute",
            cwe: "CWE-704",
            title: "Type Confusion: std::mem::transmute usage",
            regex: r"(?:std::mem::)?transmute(?:_copy)?\s*[:<(]",
            severity: SastSeverity::High,
            confidence: 0.6,
            languages: &[Language::Rust],
        },
        Pattern {
            id: "uninit-pointer",
            cwe: "CWE-824",
            title: "Uninitialized Pointer: declared without assignment",
            regex: r"(?:int|char|void|unsigned|long|short|struct\s+\w+)\s*\*\s+(\w+)\s*;",
            severity: SastSeverity::Medium,
            confidence: 0.3,
            languages: NATIVE,
        },

        // ---- Function Pointer / Callback Abuse ----
        Pattern {
            id: "fptr-dlsym",
            cwe: "CWE-427",
            title: "Function pointer loaded via dlsym with dynamic name",
            regex: r#"dlsym\s*\(\s*\w+\s*,\s*[^")\s][^)]*\)"#,
            severity: SastSeverity::High,
            confidence: 0.7,
            languages: NATIVE_RUST,
        },
        Pattern {
            id: "fptr-getprocaddr",
            cwe: "CWE-427",
            title: "Function pointer loaded via GetProcAddress with dynamic name",
            regex: r#"GetProcAddress\s*\(\s*\w+\s*,\s*[^")\s][^)]*\)"#,
            severity: SastSeverity::High,
            confidence: 0.7,
            languages: NATIVE,
        },
        Pattern {
            id: "unsafe-reflection-invoke",
            cwe: "CWE-470",
            title: "Unsafe Reflection: method invocation from string input",
            regex: r"(?:getMethod|getDeclaredMethod|invoke|getattr|__getattr__|eval)\s*\(\s*(?:request|input|params|args|argv|user|data|payload|body|query)",
            severity: SastSeverity::High,
            confidence: 0.6,
            languages: ALL,
        },
        Pattern {
            id: "vtable-index-unchecked",
            cwe: "CWE-843",
            title: "Type Confusion in Dispatch: vtable/function table index without bounds check",
            regex: r"(?:vtable|vftable|func_table|handlers|callbacks|dispatch_table)\s*\[\s*(?:\w+|\([^)]+\))\s*\]",
            severity: SastSeverity::High,
            confidence: 0.5,
            languages: NATIVE,
        },
        Pattern {
            id: "toctou-stat-open",
            cwe: "CWE-367",
            title: "TOCTOU: stat/access check then open without lock",
            regex: r"(?s)(?:stat|lstat|access|PathFileExists)\s*\([^)]+\).{0,300}(?:fopen|open|CreateFile)\s*\(",
            severity: SastSeverity::Medium,
            confidence: 0.5,
            languages: NATIVE,
        },
        Pattern {
            id: "toctou-exists-open",
            cwe: "CWE-367",
            title: "TOCTOU: file existence check then open",
            regex: r"(?s)(?:os\.path\.exists|Path\(\S+\)\.exists|File\.exists|file_exists|is_file)\s*\([^)]*\).{0,300}(?:open|fopen|File\.open|IO\.read)",
            severity: SastSeverity::Medium,
            confidence: 0.4,
            languages: ALL,
        },

        // ---- Jump Table / Offset Abuse ----
        Pattern {
            id: "array-index-unchecked",
            cwe: "CWE-129",
            title: "Array index from external input without bounds check",
            regex: r"(?:\w+)\s*\[\s*(?:input|request|argv|args|params|user_data|offset|index|idx)\b[^\]]*\]",
            severity: SastSeverity::High,
            confidence: 0.5,
            languages: ALL,
        },
        Pattern {
            id: "oob-write-offset",
            cwe: "CWE-787",
            title: "Out-of-bounds Write: write at computed offset",
            regex: r"(?:\*\s*\(\s*(?:(?:char|uint8_t|unsigned char|BYTE)\s*\*\s*)?\w+\s*\+\s*\w+\s*\)\s*=|(?:buf|buffer|data|dst|dest|out)\s*\[\s*(?:offset|off|pos|idx|index|i)\s*(?:\+[^]]+)?\]\s*=)",
            severity: SastSeverity::Critical,
            confidence: 0.5,
            languages: NATIVE,
        },
        Pattern {
            id: "oob-read-offset",
            cwe: "CWE-125",
            title: "Out-of-bounds Read: read from computed offset",
            regex: r"=\s*(?:\*\s*\(\s*(?:(?:char|uint8_t|unsigned char|BYTE)\s*\*\s*)?\w+\s*\+\s*\w+\s*\)|(?:buf|buffer|data|src|input)\s*\[\s*(?:offset|off|pos|idx|index)\s*(?:\+[^]]+)?\])",
            severity: SastSeverity::High,
            confidence: 0.5,
            languages: NATIVE,
        },

        // ---- Syscall / Hook / Event ----
        Pattern {
            id: "setuid-root",
            cwe: "CWE-250",
            title: "Unnecessary Privileges: setuid(0) / seteuid(0)",
            regex: r"(?:setuid|seteuid|setreuid|setresuid)\s*\(\s*0",
            severity: SastSeverity::High,
            confidence: 0.8,
            languages: NATIVE,
        },
        Pattern {
            id: "process-control-exec",
            cwe: "CWE-114",
            title: "Process Control: exec/system/popen with dynamic arguments",
            regex: r#"(?:system|popen|execl|execlp|execle|execv|execvp|execvpe|ShellExecute|WinExec|CreateProcess)\s*\([^"'][^)]*(?:input|argv|args|user|data|params|query|cmd|command)"#,
            severity: SastSeverity::Critical,
            confidence: 0.6,
            languages: NATIVE,
        },
        Pattern {
            id: "format-string",
            cwe: "CWE-134",
            title: "Format String: printf-family with non-literal format",
            regex: r#"(?:printf|fprintf|sprintf|snprintf|syslog|err|warn)\s*\(\s*[a-zA-Z_]\w*\s*[,)]"#,
            severity: SastSeverity::Critical,
            confidence: 0.6,
            languages: NATIVE,
        },
        Pattern {
            id: "dangerous-function",
            cwe: "CWE-676",
            title: "Dangerous Function: gets/strcpy/strcat/sprintf without bounds",
            regex: r"\b(?:gets|strcpy|strcat|sprintf|vsprintf|scanf|sscanf|fscanf|wcscpy|wcscat|_tcscpy|_tcscat|lstrcpy|lstrcat)\s*\(",
            severity: SastSeverity::High,
            confidence: 0.9,
            languages: C_CPP,
        },

        // ---- Web-Specific Deep Patterns ----
        Pattern {
            id: "deserialization-python",
            cwe: "CWE-502",
            title: "Unsafe Deserialization: pickle/yaml.load on user data",
            regex: r"(?:pickle\.loads?|yaml\.load|yaml\.unsafe_load|marshal\.loads?|shelve\.open|jsonpickle\.decode)\s*\(",
            severity: SastSeverity::Critical,
            confidence: 0.7,
            languages: PY,
        },
        Pattern {
            id: "deserialization-java",
            cwe: "CWE-502",
            title: "Unsafe Deserialization: ObjectInputStream.readObject",
            regex: r"(?:ObjectInputStream|XMLDecoder|readObject|readUnshared|fromXML|deserialize)\s*\(",
            severity: SastSeverity::Critical,
            confidence: 0.6,
            languages: JAVA_CS,
        },
        Pattern {
            id: "deserialization-php",
            cwe: "CWE-502",
            title: "Unsafe Deserialization: unserialize on user input",
            regex: r"unserialize\s*\(\s*\$(?:_GET|_POST|_REQUEST|_COOKIE|input|data|body|payload)",
            severity: SastSeverity::Critical,
            confidence: 0.8,
            languages: &[Language::Php],
        },
        Pattern {
            id: "deserialization-ruby",
            cwe: "CWE-502",
            title: "Unsafe Deserialization: Marshal.load / YAML.load",
            regex: r"(?:Marshal\.load|YAML\.load|JSON\.load)\s*\(",
            severity: SastSeverity::Critical,
            confidence: 0.6,
            languages: &[Language::Ruby],
        },
        Pattern {
            id: "ssrf-http-client",
            cwe: "CWE-918",
            title: "SSRF: HTTP client with user-controlled URL",
            regex: r#"(?:requests\.get|requests\.post|urllib\.request\.urlopen|http\.Get|fetch|axios|curl_exec|Net::HTTP|HttpClient|WebClient|RestTemplate)\s*\([^)]*(?:input|request|params|url|uri|user|data|query|args|href)"#,
            severity: SastSeverity::High,
            confidence: 0.5,
            languages: WEB,
        },
        Pattern {
            id: "code-injection-eval",
            cwe: "CWE-94",
            title: "Code Injection: eval/exec with user data",
            regex: r#"\b(?:eval|exec|compile|execfile|__import__)\s*\([^)]*(?:request|input|params|user|data|body|query|args|payload|GET|POST)"#,
            severity: SastSeverity::Critical,
            confidence: 0.7,
            languages: ALL,
        },
        Pattern {
            id: "code-injection-function-constructor",
            cwe: "CWE-94",
            title: "Code Injection: Function() constructor with user data",
            regex: r#"(?:new\s+Function|setTimeout|setInterval)\s*\([^)]*(?:input|request|params|user|data|body|query|args|payload)"#,
            severity: SastSeverity::Critical,
            confidence: 0.7,
            languages: JS_TS,
        },
        Pattern {
            id: "prototype-pollution",
            cwe: "CWE-1321",
            title: "Prototype Pollution: recursive merge/extend on user objects",
            regex: r"(?:Object\.assign|_\.merge|_\.defaultsDeep|deepmerge|extend|deepExtend|merge)\s*\([^,]*,\s*(?:req\.body|request\.body|input|params|user|data|payload|body)",
            severity: SastSeverity::High,
            confidence: 0.6,
            languages: JS_TS,
        },
        Pattern {
            id: "prototype-pollution-bracket",
            cwe: "CWE-1321",
            title: "Prototype Pollution: bracket assignment from user key",
            regex: r"\w+\s*\[\s*(?:key|prop|name|field|attr|k)\s*\]\s*=",
            severity: SastSeverity::Medium,
            confidence: 0.3,
            languages: JS_TS,
        },
        Pattern {
            id: "xxe-parser",
            cwe: "CWE-611",
            title: "XXE: XML parser without disabling external entities",
            regex: r"(?:DocumentBuilderFactory|SAXParserFactory|XMLReader|XMLInputFactory|etree\.parse|etree\.fromstring|xml\.dom\.minidom\.parse|lxml\.etree\.parse|simplexml_load_string|DOMDocument\s*\(\s*\)|new\s+XmlDocument)\s*[.(]",
            severity: SastSeverity::High,
            confidence: 0.4,
            languages: ALL,
        },
        Pattern {
            id: "xss-innerhtml",
            cwe: "CWE-79",
            title: "XSS: innerHTML/dangerouslySetInnerHTML with dynamic content",
            regex: r#"(?:\.innerHTML\s*=|dangerouslySetInnerHTML\s*=\s*\{|\bv-html\s*=|document\.write\s*\()"#,
            severity: SastSeverity::High,
            confidence: 0.5,
            languages: JS_TS,
        },
        Pattern {
            id: "sqli-concat",
            cwe: "CWE-89",
            title: "SQL Injection: string concatenation in SQL query",
            regex: r#"(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|EXEC|UNION)\s+.*?(?:\+\s*(?:request|input|params|user|data|args|query|body)|\{\s*(?:request|input|params|user|data|query|body)|\$\{?\s*(?:request|input|params|user|data|query|body)|%\s*(?:request|input|params|user|data|query|body)|\.format\s*\()"#,
            severity: SastSeverity::Critical,
            confidence: 0.6,
            languages: ALL,
        },
        Pattern {
            id: "sqli-fstring",
            cwe: "CWE-89",
            title: "SQL Injection: f-string or format in SQL query",
            regex: r#"(?:execute|executemany|raw|cursor\.execute|query)\s*\(\s*f['\"].*(?:SELECT|INSERT|UPDATE|DELETE)"#,
            severity: SastSeverity::Critical,
            confidence: 0.7,
            languages: PY,
        },

        // ---- Symbol / Export Analysis (binary-level) ----
        Pattern {
            id: "dll-hijack-loadlib",
            cwe: "CWE-426",
            title: "DLL Hijacking: LoadLibrary with relative path",
            regex: r#"(?:LoadLibrary[AW]?|LoadLibraryEx[AW]?)\s*\(\s*(?:TEXT\s*\(\s*)?["'][^"':\\]+\.dll"#,
            severity: SastSeverity::High,
            confidence: 0.7,
            languages: NATIVE,
        },
        Pattern {
            id: "dll-hijack-dlopen",
            cwe: "CWE-426",
            title: "Untrusted Search Path: dlopen with relative path",
            regex: r#"dlopen\s*\(\s*["'][^"'/]+\.so"#,
            severity: SastSeverity::High,
            confidence: 0.6,
            languages: NATIVE,
        },

        // ---- Rust-specific unsafe patterns ----
        Pattern {
            id: "rust-unsafe-raw-deref",
            cwe: "CWE-824",
            title: "Unsafe raw pointer dereference in Rust",
            regex: r"unsafe\s*\{[^}]*\*(?:mut\s+)?(?:\w+_ptr|\w+_raw|\w+\.as_ptr\(\)|\w+\.as_mut_ptr\(\))",
            severity: SastSeverity::High,
            confidence: 0.5,
            languages: &[Language::Rust],
        },
        Pattern {
            id: "rust-unsafe-from-raw",
            cwe: "CWE-416",
            title: "Unsafe from_raw_parts without lifetime guarantee",
            regex: r"(?:slice::from_raw_parts|Vec::from_raw_parts|Box::from_raw|String::from_raw_parts|CStr::from_ptr)\s*\(",
            severity: SastSeverity::High,
            confidence: 0.5,
            languages: &[Language::Rust],
        },

        // ---- Go-specific ----
        Pattern {
            id: "go-command-injection",
            cwe: "CWE-78",
            title: "Command Injection: exec.Command with user input",
            regex: r#"exec\.Command\s*\(\s*[a-zA-Z_]\w*"#,
            severity: SastSeverity::Critical,
            confidence: 0.6,
            languages: &[Language::Go],
        },
        Pattern {
            id: "go-sql-injection",
            cwe: "CWE-89",
            title: "SQL Injection: string formatting in Go SQL query",
            regex: r#"(?:db\.Query|db\.Exec|db\.QueryRow|tx\.Query|tx\.Exec)\s*\(\s*(?:fmt\.Sprintf|"[^"]*"\s*\+)"#,
            severity: SastSeverity::Critical,
            confidence: 0.7,
            languages: &[Language::Go],
        },

        // ---- PHP-specific ----
        Pattern {
            id: "php-command-injection",
            cwe: "CWE-78",
            title: "Command Injection: system/exec/passthru with user input",
            regex: r"(?:system|exec|passthru|shell_exec|proc_open|pcntl_exec)\s*\(\s*\$(?:_GET|_POST|_REQUEST|_COOKIE|input|data|cmd|command)",
            severity: SastSeverity::Critical,
            confidence: 0.8,
            languages: &[Language::Php],
        },
        Pattern {
            id: "php-file-include",
            cwe: "CWE-98",
            title: "File Inclusion: include/require with user input",
            regex: r"(?:include|require|include_once|require_once)\s*\(?\s*\$(?:_GET|_POST|_REQUEST|_COOKIE|input|data|file|path|page)",
            severity: SastSeverity::Critical,
            confidence: 0.8,
            languages: &[Language::Php],
        },

        // ---- Shell-specific ----
        Pattern {
            id: "shell-unquoted-var",
            cwe: "CWE-78",
            title: "Command Injection: unquoted variable in shell command",
            regex: r#"(?:eval|exec|system|`)\s+.*\$\{?\w+\}?"#,
            severity: SastSeverity::High,
            confidence: 0.4,
            languages: &[Language::Shell],
        },

        // ---- Kotlin/Swift mobile patterns ----
        Pattern {
            id: "mobile-webview-js",
            cwe: "CWE-749",
            title: "Exposed WebView with JavaScript enabled",
            regex: r"(?:setJavaScriptEnabled\s*\(\s*true|javaScriptEnabled\s*=\s*true|WKWebViewConfiguration|addJavascriptInterface)",
            severity: SastSeverity::Medium,
            confidence: 0.4,
            languages: &[Language::Java, Language::Kotlin, Language::Swift],
        },
        Pattern {
            id: "mobile-intent-redirect",
            cwe: "CWE-940",
            title: "Intent Redirection: unvalidated intent from external source",
            regex: r"(?s)(?:getIntent|getParcelableExtra|getStringExtra)\s*\([^)]*\).{0,200}(?:startActivity|sendBroadcast|startService)",
            severity: SastSeverity::High,
            confidence: 0.5,
            languages: &[Language::Java, Language::Kotlin],
        },
    ]
}

// ---------------------------------------------------------------------------
// Context extraction
// ---------------------------------------------------------------------------

fn extract_context(content: &str, target_line: usize) -> String {
    let lines: Vec<&str> = content.lines().collect();
    if target_line == 0 || target_line > lines.len() {
        return String::new();
    }
    let re_func = Regex::new(
        r"(?:(?:pub\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+(\w+)|(?:(?:public|private|protected|static|async|virtual|override)\s+)*(?:void|int|char|bool|string|String|float|double|long|short|unsigned|auto|var|def|func|fun|function)\s+(\w+)\s*\(|def\s+(\w+)\s*\(|function\s+(\w+)\s*\(|(?:class|struct|enum|interface|trait|impl)\s+(\w+))"
    ).ok();

    let re = match &re_func {
        Some(r) => r,
        None => return String::new(),
    };

    for i in (0..target_line).rev() {
        if let Some(caps) = re.captures(lines[i]) {
            for j in 1..=5 {
                if let Some(m) = caps.get(j) {
                    return m.as_str().to_string();
                }
            }
        }
    }
    String::new()
}

fn snippet_around(content: &str, line: usize, window: usize) -> String {
    let lines: Vec<&str> = content.lines().collect();
    if line == 0 || line > lines.len() {
        return String::new();
    }
    let start = if line > window + 1 { line - window - 1 } else { 0 };
    let end = (line + window).min(lines.len());
    lines[start..end]
        .iter()
        .enumerate()
        .map(|(i, l)| format!("{:>4} | {}", start + i + 1, l))
        .collect::<Vec<_>>()
        .join("\n")
}

// ---------------------------------------------------------------------------
// Core scanning
// ---------------------------------------------------------------------------

fn lang_matches(lang: Language, allowed: &[Language]) -> bool {
    allowed.contains(&lang) || allowed.contains(&Language::Unknown)
}

pub fn scan_file(path: &str, content: &str) -> Vec<SastFinding> {
    let lang = detect_language(path);
    scan_content(path, content, lang)
}

pub fn scan_decompiled(content: &str, source_binary: &str) -> Vec<SastFinding> {
    scan_content(source_binary, content, Language::Decompiled)
}

fn scan_content(path: &str, content: &str, lang: Language) -> Vec<SastFinding> {
    let patterns = all_patterns();
    let mut findings = Vec::new();

    for pat in &patterns {
        if !lang_matches(lang, pat.languages) {
            continue;
        }

        let re = match Regex::new(pat.regex) {
            Ok(r) => r,
            Err(_) => continue,
        };

        for mat in re.find_iter(content) {
            let byte_offset = mat.start();
            let line = content[..byte_offset].matches('\n').count() + 1;
            let last_newline = content[..byte_offset].rfind('\n').map(|p| p + 1).unwrap_or(0);
            let column = byte_offset - last_newline + 1;

            findings.push(SastFinding {
                file: path.to_string(),
                line,
                column,
                cwe: pat.cwe.to_string(),
                title: pat.title.to_string(),
                snippet: snippet_around(content, line, 2),
                severity: pat.severity,
                confidence: pat.confidence,
                pattern_id: pat.id.to_string(),
                context: extract_context(content, line),
            });
        }
    }

    findings.sort_by(|a, b| {
        severity_rank(a.severity).cmp(&severity_rank(b.severity))
            .then(a.line.cmp(&b.line))
    });

    findings
}

fn severity_rank(s: SastSeverity) -> u8 {
    match s {
        SastSeverity::Critical => 0,
        SastSeverity::High => 1,
        SastSeverity::Medium => 2,
        SastSeverity::Low => 3,
    }
}

// ---------------------------------------------------------------------------
// Directory scanner
// ---------------------------------------------------------------------------

pub fn scan_directory(root: &str) -> SastReport {
    let mut report = SastReport::default();
    let mut languages_seen = std::collections::HashMap::new();

    let walker = walkdir::WalkDir::new(root)
        .follow_links(false)
        .max_depth(20)
        .into_iter()
        .filter_entry(|e| {
            let name = e.file_name().to_string_lossy();
            !name.starts_with('.')
                && name != "node_modules"
                && name != "vendor"
                && name != "target"
                && name != "__pycache__"
                && name != ".git"
                && name != "dist"
                && name != "build"
        });

    for entry in walker.flatten() {
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        let path_str = path.to_string_lossy().to_string();
        let lang = detect_language(&path_str);
        if lang == Language::Unknown {
            continue;
        }

        let content = match std::fs::read_to_string(path) {
            Ok(c) => c,
            Err(_) => continue,
        };

        let line_count = content.lines().count();
        report.lines_scanned += line_count;
        report.files_scanned += 1;
        *languages_seen.entry(format!("{:?}", lang)).or_insert(0usize) += 1;

        let file_findings = scan_content(&path_str, &content, lang);
        report.findings.extend(file_findings);
    }

    if let Some((top_lang, _)) = languages_seen.iter().max_by_key(|(_, c)| **c) {
        report.language = top_lang.clone();
    }

    report.findings.sort_by(|a, b| {
        severity_rank(a.severity).cmp(&severity_rank(b.severity))
            .then(a.file.cmp(&b.file))
            .then(a.line.cmp(&b.line))
    });

    report
}

// ---------------------------------------------------------------------------
// Facts output for LLM doctrine round
// ---------------------------------------------------------------------------

pub fn findings_to_facts(report: &SastReport) -> String {
    if report.findings.is_empty() {
        return format!(
            "DEEP SAST: scanned {} files ({} lines), no findings.\n",
            report.files_scanned, report.lines_scanned
        );
    }

    let mut out = format!(
        "DEEP SAST FINDINGS: {} issues across {} files ({} lines scanned)\n\n",
        report.findings.len(),
        report.files_scanned,
        report.lines_scanned
    );

    let crit_count = report.findings.iter().filter(|f| f.severity == SastSeverity::Critical).count();
    let high_count = report.findings.iter().filter(|f| f.severity == SastSeverity::High).count();
    let med_count = report.findings.iter().filter(|f| f.severity == SastSeverity::Medium).count();

    out.push_str(&format!(
        "Summary: {} critical, {} high, {} medium, {} low\n\n",
        crit_count, high_count, med_count,
        report.findings.len() - crit_count - high_count - med_count,
    ));

    for (i, f) in report.findings.iter().enumerate() {
        out.push_str(&format!(
            "--- Finding #{} [{} | {} | confidence={:.0}%] ---\n",
            i + 1, f.severity, f.cwe, f.confidence * 100.0
        ));
        out.push_str(&format!("Title: {}\n", f.title));
        out.push_str(&format!("File: {}:{}\n", f.file, f.line));
        if !f.context.is_empty() {
            out.push_str(&format!("Context: {}\n", f.context));
        }
        out.push_str(&format!("Pattern: {}\n", f.pattern_id));
        out.push_str(&format!("Snippet:\n{}\n\n", f.snippet));
    }

    out
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_detect_language() {
        assert_eq!(detect_language("main.c"), Language::C);
        assert_eq!(detect_language("lib.rs"), Language::Rust);
        assert_eq!(detect_language("app.py"), Language::Python);
        assert_eq!(detect_language("index.js"), Language::JavaScript);
        assert_eq!(detect_language("Main.java"), Language::Java);
        assert_eq!(detect_language("module.ts"), Language::TypeScript);
        assert_eq!(detect_language("main.go"), Language::Go);
        assert_eq!(detect_language("Program.cs"), Language::CSharp);
        assert_eq!(detect_language("page.php"), Language::Php);
        assert_eq!(detect_language("app.rb"), Language::Ruby);
        assert_eq!(detect_language("main.swift"), Language::Swift);
        assert_eq!(detect_language("Main.kt"), Language::Kotlin);
        assert_eq!(detect_language("view.m"), Language::ObjectiveC);
        assert_eq!(detect_language("deploy.sh"), Language::Shell);
        assert_eq!(detect_language("data.csv"), Language::Unknown);
        assert_eq!(detect_language("Makefile"), Language::Unknown);
        assert_eq!(detect_language("file.cpp"), Language::Cpp);
        assert_eq!(detect_language("file.hpp"), Language::Cpp);
        assert_eq!(detect_language("file.jsx"), Language::JavaScript);
        assert_eq!(detect_language("file.tsx"), Language::TypeScript);
    }

    #[test]
    fn test_format_string_c() {
        let code = r#"
void log_message(char *msg) {
    printf(msg);
}
"#;
        let findings = scan_file("vuln.c", code);
        let has_fmt = findings.iter().any(|f| f.cwe == "CWE-134");
        assert!(has_fmt, "Should detect format string vulnerability. Findings: {:?}",
            findings.iter().map(|f| &f.pattern_id).collect::<Vec<_>>());
    }

    #[test]
    fn test_format_string_safe() {
        let code = r#"
void log_message(const char *msg) {
    printf("%s", msg);
}
"#;
        let findings = scan_file("safe.c", code);
        let has_fmt = findings.iter().any(|f| f.cwe == "CWE-134");
        assert!(!has_fmt, "Should NOT flag printf with literal format string");
    }

    #[test]
    fn test_sqli_python() {
        let code = r#"
def get_user(user_id):
    cursor.execute(f"SELECT * FROM users WHERE id = {user_input}")
"#;
        let findings = scan_file("app.py", code);
        let has_sqli = findings.iter().any(|f| f.cwe == "CWE-89");
        assert!(has_sqli, "Should detect SQL injection via f-string. Findings: {:?}",
            findings.iter().map(|f| &f.pattern_id).collect::<Vec<_>>());
    }

    #[test]
    fn test_deserialization_java() {
        let code = r#"
public Object deserialize(InputStream is) {
    ObjectInputStream ois = new ObjectInputStream(is);
    return ois.readObject();
}
"#;
        let findings = scan_file("Deser.java", code);
        let has_deser = findings.iter().any(|f| f.cwe == "CWE-502");
        assert!(has_deser, "Should detect unsafe Java deserialization");
    }

    #[test]
    fn test_prototype_pollution_js() {
        let code = r#"
function merge(target, source) {
    Object.assign(target, req.body);
}
"#;
        let findings = scan_file("merge.js", code);
        let has_pp = findings.iter().any(|f| f.cwe == "CWE-1321");
        assert!(has_pp, "Should detect prototype pollution via Object.assign");
    }

    #[test]
    fn test_use_after_free_c() {
        let code = r#"
void process(char *buf) {
    free(buf);
    int len = strlen(buf);
    printf("%d\n", len);
}
"#;
        let findings = scan_file("uaf.c", code);
        let has_uaf = findings.iter().any(|f| f.cwe == "CWE-416");
        assert!(has_uaf, "Should detect use-after-free pattern");
    }

    #[test]
    fn test_extract_context_function() {
        let code = "int main(int argc, char **argv) {\n    printf(msg);\n}\n";
        let ctx = extract_context(code, 2);
        assert_eq!(ctx, "main");
    }

    #[test]
    fn test_extract_context_python() {
        let code = "def handle_request(req):\n    eval(req.body)\n    return True\n";
        let ctx = extract_context(code, 2);
        assert_eq!(ctx, "handle_request");
    }

    #[test]
    fn test_no_false_positive_parameterized_sql() {
        let code = r#"
def get_user(user_id):
    cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))
"#;
        let findings = scan_file("safe.py", code);
        let has_sqli = findings.iter().any(|f| f.cwe == "CWE-89");
        assert!(!has_sqli, "Parameterized SQL should NOT trigger SQLi finding");
    }

    #[test]
    fn test_dangerous_functions_c() {
        let code = r#"
void read_input(void) {
    char buf[256];
    gets(buf);
    strcpy(dest, src);
}
"#;
        let findings = scan_file("danger.c", code);
        let dangerous = findings.iter().filter(|f| f.cwe == "CWE-676").count();
        assert!(dangerous >= 2, "Should detect gets() and strcpy()");
    }

    #[test]
    fn test_dll_hijack() {
        let code = r#"
HMODULE h = LoadLibraryA("plugin.dll");
"#;
        let findings = scan_file("loader.c", code);
        let has_dll = findings.iter().any(|f| f.cwe == "CWE-426");
        assert!(has_dll, "Should detect DLL hijacking with relative path");
    }

    #[test]
    fn test_xss_innerhtml() {
        let code = r#"
function render(data) {
    document.getElementById("out").innerHTML = data;
}
"#;
        let findings = scan_file("render.js", code);
        let has_xss = findings.iter().any(|f| f.cwe == "CWE-79");
        assert!(has_xss, "Should detect innerHTML XSS");
    }

    #[test]
    fn test_rust_transmute() {
        let code = r#"
fn cast_ptr(p: *const u8) -> *const i32 {
    unsafe { std::mem::transmute(p) }
}
"#;
        let findings = scan_file("cast.rs", code);
        let has_tc = findings.iter().any(|f| f.cwe == "CWE-704");
        assert!(has_tc, "Should detect transmute type confusion");
    }

    #[test]
    fn test_toctou_pattern() {
        let code = r#"
int check_and_open(const char *path) {
    if (access(path, R_OK) == 0) {
        FILE *f = fopen(path, "r");
        return 0;
    }
    return -1;
}
"#;
        let findings = scan_file("toctou.c", code);
        let has_toctou = findings.iter().any(|f| f.cwe == "CWE-367");
        assert!(has_toctou, "Should detect TOCTOU access->fopen pattern");
    }

    #[test]
    fn test_setuid_root() {
        let code = "setuid(0);\ndo_privileged_work();\n";
        let findings = scan_file("priv.c", code);
        let has_priv = findings.iter().any(|f| f.cwe == "CWE-250");
        assert!(has_priv, "Should detect setuid(0)");
    }

    #[test]
    fn test_decompiled_scan() {
        let code = r#"
void sub_401000(void *a1) {
    free(a1);
    int v1 = *(int *)a1;
    memcpy(dest, src, user_len * sizeof(int));
}
"#;
        let findings = scan_decompiled(code, "firmware.bin");
        assert!(!findings.is_empty(), "Should detect issues in decompiled code");
        let has_uaf = findings.iter().any(|f| f.cwe == "CWE-416");
        assert!(has_uaf, "Should detect UAF in decompiled output");
    }

    #[test]
    fn test_findings_to_facts_format() {
        let report = SastReport {
            findings: vec![SastFinding {
                file: "test.c".to_string(),
                line: 5,
                column: 1,
                cwe: "CWE-134".to_string(),
                title: "Format String".to_string(),
                snippet: "   5 | printf(msg);".to_string(),
                severity: SastSeverity::Critical,
                confidence: 0.6,
                pattern_id: "format-string".to_string(),
                context: "log_message".to_string(),
            }],
            files_scanned: 1,
            lines_scanned: 10,
            language: "C".to_string(),
        };

        let facts = findings_to_facts(&report);
        assert!(facts.contains("DEEP SAST FINDINGS: 1 issues"));
        assert!(facts.contains("CWE-134"));
        assert!(facts.contains("test.c:5"));
        assert!(facts.contains("log_message"));
    }

    #[test]
    fn test_findings_to_facts_empty() {
        let report = SastReport {
            findings: vec![],
            files_scanned: 5,
            lines_scanned: 200,
            language: "Python".to_string(),
        };
        let facts = findings_to_facts(&report);
        assert!(facts.contains("no findings"));
        assert!(facts.contains("5 files"));
    }

    #[test]
    fn test_severity_ordering() {
        let code = r#"
void vuln(char *input) {
    char *buf;
    printf(input);
    free(buf);
    int x = strlen(buf);
}
"#;
        let findings = scan_file("multi.c", code);
        if findings.len() >= 2 {
            for w in findings.windows(2) {
                assert!(severity_rank(w[0].severity) <= severity_rank(w[1].severity),
                    "Findings should be sorted by severity (critical first)");
            }
        }
    }

    #[test]
    fn test_php_command_injection() {
        let code = r#"<?php
system($_GET['cmd']);
?>"#;
        let findings = scan_file("rce.php", code);
        let has_rce = findings.iter().any(|f| f.cwe == "CWE-78");
        assert!(has_rce, "Should detect PHP command injection");
    }

    #[test]
    fn test_go_sql_injection() {
        let code = r#"
func getUser(db *sql.DB, name string) {
    db.Query(fmt.Sprintf("SELECT * FROM users WHERE name = '%s'", name))
}
"#;
        let findings = scan_file("db.go", code);
        let has_sqli = findings.iter().any(|f| f.cwe == "CWE-89");
        assert!(has_sqli, "Should detect Go SQL injection");
    }

    #[test]
    fn test_integer_overflow_alloc() {
        let code = r#"
void alloc_items(int count) {
    char *p = malloc(count * sizeof(struct item));
}
"#;
        let findings = scan_file("overflow.c", code);
        let has_overflow = findings.iter().any(|f| f.cwe == "CWE-190");
        assert!(has_overflow, "Should detect integer overflow in allocation");
    }

    #[test]
    fn test_pickle_deserialization() {
        let code = r#"
import pickle
data = pickle.loads(request.data)
"#;
        let findings = scan_file("deser.py", code);
        let has_deser = findings.iter().any(|f| f.cwe == "CWE-502");
        assert!(has_deser, "Should detect Python pickle deserialization");
    }
}
