//! Repository code index for white-box review.
//!
//! The old white-box context was the first 200 files in directory order, each cut
//! to 8 KB, 90–120 KB in all — roughly three thousand lines, handed identically to
//! every agent. On a real repository that is a few percent of the code, chosen by
//! file-system order, and nothing in it connected a risky line in one file to the
//! request handler in another.
//!
//! This module reads the WHOLE repository (bounded by file size, not by count) and
//! builds a lightweight index: function definitions, the names each function calls,
//! HTTP routes and other entry points, input sources, dangerous sinks by class, and
//! sanitizers. From that it builds **flows**: for each sink, the chain of callers
//! back to an entry point, across files. Context for an agent is then assembled
//! from the flows relevant to its class, as code windows around the functions on
//! the path, within a budget — instead of the same arbitrary slice for everyone.
//!
//! It is deliberately approximate: name-based call resolution with no type
//! information. The output is a ranked list of *candidates* to read, and each is
//! shown with the exact code so the reviewer (or model) can confirm or discard it.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};

const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;
const MAX_FILES: usize = 30_000;
const SKIP_DIRS: &[&str] = &[
    ".git", "node_modules", "target", "vendor", "dist", "build", ".venv", "venv", "__pycache__", "site-packages",
    ".next", ".gradle", "Pods", "bower_components", ".tox", "coverage", "third_party", "thirdparty",
];
const EXTS: &[&str] = &[
    "rs", "py", "js", "mjs", "cjs", "ts", "tsx", "jsx", "go", "java", "kt", "php", "rb", "c", "cc", "cpp", "h", "hpp", "cs",
    "swift", "scala", "sh", "sql", "vue", "yml", "yaml", "tf", "erb", "jinja", "j2", "html", "xml", "gradle", "properties", "env",
];

/// A function-like definition.
#[derive(Debug, Clone)]
pub struct Def {
    pub file: usize,
    pub name: String,
    pub start: usize, // 1-based
    pub end: usize,
    pub is_entry: bool,
    pub entry_desc: String,
}

/// A class of dangerous operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Class {
    Sql,
    Command,
    CodeEval,
    Path,
    Ssrf,
    Deserialize,
    Template,
    Xss,
    Xml,
    Redirect,
    Crypto,
    Ldap,
    Authz,
    Secret,
    Config,
}

impl Class {
    pub fn as_str(self) -> &'static str {
        match self {
            Class::Sql => "sql-injection",
            Class::Command => "command-injection",
            Class::CodeEval => "code-injection",
            Class::Path => "path-traversal/file-access",
            Class::Ssrf => "ssrf",
            Class::Deserialize => "insecure-deserialization",
            Class::Template => "template-injection",
            Class::Xss => "xss/html-output",
            Class::Xml => "xxe/xml-parsing",
            Class::Redirect => "open-redirect",
            Class::Crypto => "weak-crypto/randomness",
            Class::Ldap => "ldap/xpath/nosql-injection",
            Class::Authz => "authz/csrf/session",
            Class::Secret => "secrets",
            Class::Config => "dangerous-config",
        }
    }
}

/// `(class, regex-free needles)`; a line matches when it contains any needle
/// (case-insensitive). Needles are chosen to be specific enough to be useful and
/// loose enough to catch the framework variants of each class.
const SINKS: &[(Class, &[&str])] = &[
    (Class::Sql, &[".execute(", ".executemany(", "executescript(", "cursor.execute", "raw(", ".rawquery(", "createquery(", "createnativequery(", "preparestatement(", "sqlalchemy.text(", "text(f\"", "db.query(", "knex.raw(", "sequelize.query(", "->query(", "mysqli_query(", "pg_query(", "select * from", "insert into", "update set", "delete from"]),
    (Class::Command, &["os.system(", "subprocess.", "popen(", "shell=true", "exec.command(", "runtime.getruntime().exec", "processbuilder(", "child_process", "execsync(", "spawn(", "system(", "shell_exec(", "passthru(", "proc_open(", "`", "backtick", "os.popen("]),
    (Class::CodeEval, &["eval(", "exec(", "compile(", "new function(", "settimeout(\"", "vm.runin", "scriptengine", "evaluate(", "assert(", "create_function(", "ognl", "spel", "expressionparser"]),
    (Class::Path, &["open(", "readfile(", "readfilesync(", "createreadstream(", "send_file(", "send_from_directory(", "file_get_contents(", "include(", "require(", "fopen(", "path.join(", "os.path.join(", "unlink(", "rmtree(", "zipfile", "extractall(", "tarfile", "filepath.join(", "new file(", "fileinputstream("]),
    (Class::Ssrf, &["requests.get(", "requests.post(", "requests.request(", "urllib.request", "urlopen(", "httpx.", "aiohttp", "http.get(", "axios", "fetch(", "got(", "curl_exec(", "file_get_contents(\"http", "httpclient", "resttemplate", "webclient", "http.newrequest(", "net/http"]),
    (Class::Deserialize, &["pickle.load", "pickle.loads", "marshal.load", "yaml.load(", "unserialize(", "objectinputstream", "readobject(", "xstream", "binaryformatter", "jsonpickle", "node-serialize", "deserialize(", "snakeyaml", "yaml.unsafe_load", "shelve.open"]),
    (Class::Template, &["render_template_string(", "template(", "jinja2.template(", "environment(", "velocity", "freemarker", "thymeleaf", "ejs.render(", "pug.render(", "handlebars.compile(", "smarty", "twig", "mustache.render("]),
    (Class::Xss, &["innerhtml", "outerhtml", "document.write(", "dangerouslysetinnerhtml", "v-html", "|safe", "mark_safe(", "markupsafe.markup(", "response.write(", "echo $_", "print $_", "res.send(", "raw(", "{!!", "ng-bind-html", "bypasssecuritytrust"]),
    (Class::Xml, &["xml.etree", "lxml", "parsestring(", "documentbuilder", "saxparser", "xmlreader", "simplexml_load", "xmlparser", "domparser", "xmldecoder", "libxml", "resolve_entities", "load_dtd"]),
    (Class::Redirect, &["redirect(", "res.redirect(", "sendredirect(", "header(\"location", "location.href", "http_redirect", "window.location"]),
    (Class::Crypto, &["md5(", "hashlib.md5", "hashlib.sha1", "sha1(", "des", "rc4", "ecb", "random.random(", "math.random(", "random.randint(", "java.util.random", "mt_rand(", "rand(", "verify=false", "rejectunauthorized: false", "insecureskipverify", "ssl._create_unverified_context", "trustall", "secretkeyspec("]),
    (Class::Ldap, &["ldap_search(", "ldap.search", "search_s(", "ldapsearch", "xpath(", "evaluate(\"//", "$where", "$ne", "find({", "collection.find(", "ldap_bind("]),
    (Class::Authz, &["csrf_exempt", "csrf=false", "csrf.disable", "@permitall", "allow_any", "login_required", "@authorize", "isauthenticated", "samesite", "set_cookie(", "session[", "jwt.decode(", "verify_signature", "algorithms=[\"none", "current_user", "is_admin", "check_password(", "== password"]),
    (Class::Secret, &["password =", "passwd =", "secret =", "secret_key", "api_key", "apikey", "access_key", "private_key", "begin rsa private", "begin ec private", "token =", "akia", "aizasy"]),
    (Class::Config, &["debug = true", "debug=true", "app.run(", "allowed_hosts = [\"*\"", "cors_origin", "access-control-allow-origin", "origins=\"*\"", "chmod(", "0o777", "0777", "umask(", "disable_ssl", "autoescape=false", "x-frame-options"]),
];

/// Where untrusted input enters.
const SOURCES: &[&str] = &[
    "request.args", "request.form", "request.json", "request.get_json", "request.values", "request.data", "request.files", "request.cookies", "request.headers",
    "request.get", "request.post", "http_context.json_body", "http_context.query", "http_context.body", "http_context.params", "json_body(", "get_argument(",
    "req.body", "req.query", "req.params", "req.headers", "req.cookies", "ctx.request", "$_get", "$_post", "$_request", "$_cookie", "$_files", "$_server[",
    "getparameter(", "getheader(", "getinputstream(", "@requestparam", "@pathvariable", "@requestbody", "@requestheader", "formparam", "queryparam",
    "os.environ", "sys.argv", "input(", "readline(", "stdin", "argv[", "process.argv", "getenv(", "recv(", "socket.recv",
];

/// Anything that plausibly neutralises input before a sink.
const SANITIZERS: &[&str] = &[
    "escape(", "html.escape", "markupsafe.escape", "quote(", "shlex.quote", "parameterize", "?,", "%s\", (", "bindparam", "prepare(", "preparedstatement", "setstring(",
    "sanitize", "validate", "whitelist", "allowlist", "isalnum(", "isdigit(", "fullmatch(", "re.match(", "secure_filename", "realpath(", "abspath(", "normpath(", "startswith(",
    "is_relative_to(", "urlparse(", "ipaddress.", "encodeuricomponent", "htmlspecialchars(", "escapeshellarg(", "mysqli_real_escape_string(", "dompurify", "bleach.clean", "csrf_protect",
    "@csrf", "safe_load(", "defusedxml", "disable_entities", "resolve_entities=false", "no_network=true",
];

/// Route / handler declarations by framework.
const ROUTES: &[&str] = &[
    "@app.route", "@bp.route", "@blueprint.route", "@router.", "@api.route", "@get(", "@post(", "@put(", "@delete(", "@patch(", "@url(", "@endpoint(", "@route(",
    "@getmapping", "@postmapping", "@requestmapping", "@putmapping", "@deletemapping", "@restcontroller", "@webservlet", "[httpget", "[httppost", "[route(",
    "app.get(", "app.post(", "app.put(", "app.delete(", "app.use(", "router.get(", "router.post(", "router.put(", "router.delete(", "router.use(",
    "http.handlefunc(", "mux.handle", "r.get(\"", "r.post(\"", "path(\"", "re_path(", "url(r", "route::get(", "route::post(", "get '/", "post '/",
    "def do_get", "def do_post", "def handle_api_", "def handle_", "serve_http", "async def endpoint",
];

#[derive(Debug, Clone)]
pub struct SinkHit {
    pub class: Class,
    pub file: usize,
    pub line: usize,
    pub def: Option<usize>,
    pub text: String,
}

#[derive(Debug, Clone)]
pub struct Flow {
    pub class: Class,
    pub sink: SinkHit,
    /// Functions from the entry point (first) to the one containing the sink (last).
    pub path: Vec<usize>,
    pub reaches_entry: bool,
    pub has_source: bool,
    pub has_sanitizer: bool,
    pub score: i32,
}

pub struct CodeIndex {
    pub root: PathBuf,
    pub files: Vec<PathBuf>,
    pub defs: Vec<Def>,
    pub sinks: Vec<SinkHit>,
    /// def index → called names
    calls: Vec<Vec<String>>,
    /// def index → (has source line, has sanitizer line)
    marks: Vec<(bool, bool)>,
    by_name: HashMap<String, Vec<usize>>,
    pub total_lines: usize,
    pub skipped_large: usize,
}

fn rel(root: &Path, p: &Path) -> String {
    p.strip_prefix(root).unwrap_or(p).display().to_string()
}

fn walk(root: &Path) -> (Vec<PathBuf>, usize) {
    let mut out = Vec::new();
    let mut skipped = 0usize;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else { continue };
        let mut entries: Vec<_> = rd.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let p = e.path();
            let name = e.file_name().to_string_lossy().to_string();
            let Ok(ft) = e.file_type() else { continue };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                if !SKIP_DIRS.contains(&name.as_str()) {
                    stack.push(p);
                }
                continue;
            }
            let ext = p.extension().and_then(|x| x.to_str()).unwrap_or("").to_ascii_lowercase();
            if !EXTS.contains(&ext.as_str()) || name.ends_with(".min.js") || name.ends_with(".bundle.js") {
                continue;
            }
            if e.metadata().map(|m| m.len() > MAX_FILE_BYTES).unwrap_or(true) {
                skipped += 1;
                continue;
            }
            out.push(p);
            if out.len() >= MAX_FILES {
                return (out, skipped);
            }
        }
    }
    (out, skipped)
}

fn contains_any(lower: &str, needles: &[&str]) -> bool {
    needles.iter().any(|n| lower.contains(n))
}

/// A function definition on this line, if any: its name.
fn def_name(line: &str) -> Option<String> {
    let t = line.trim_start();
    let take = |s: &str| -> Option<String> {
        let name: String = s.chars().skip_while(|c| c.is_whitespace()).take_while(|c| c.is_alphanumeric() || *c == '_' || *c == '$').collect();
        if name.is_empty() || name.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(true) { None } else { Some(name) }
    };
    for kw in ["async def ", "def ", "func ", "fn ", "function ", "async function ", "sub "] {
        if let Some(r) = t.strip_prefix(kw) {
            return take(r);
        }
    }
    // Go methods: func (r *T) Name(
    if let Some(r) = t.strip_prefix("func (") {
        return r.split(')').nth(1).and_then(take);
    }
    // JS arrow / assigned functions: const name = (…) => , name = function(
    for kw in ["const ", "let ", "var ", "export const ", "exports."] {
        if let Some(r) = t.strip_prefix(kw) {
            if r.contains("=>") || r.contains("function") {
                return take(r);
            }
        }
    }
    // C-like methods: `[modifiers] Type name(args) {` — a line with `(`…`)` and `{`, not a statement.
    if (t.ends_with('{') || t.ends_with(") {")) && t.contains('(') && !t.starts_with("if ") && !t.starts_with("if(") && !t.starts_with("for ") && !t.starts_with("for(")
        && !t.starts_with("while") && !t.starts_with("switch") && !t.starts_with("catch") && !t.starts_with("else") && !t.starts_with("return") && !t.contains(" = ") && !t.contains("new ") {
        let head = t.split('(').next().unwrap_or("");
        let word = head.split_whitespace().last().unwrap_or("");
        let name: String = word.chars().filter(|c| c.is_alphanumeric() || *c == '_').collect();
        if !name.is_empty() && head.split_whitespace().count() >= 2 && !name.chars().next().unwrap().is_ascii_digit() {
            return Some(name);
        }
    }
    // Python-style class bodies are covered by `def`; JS class methods: `name(args) {`
    None
}

fn called_names(line: &str, out: &mut Vec<String>) {
    let b = line.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'(' && i > 0 {
            let mut j = i;
            while j > 0 && (b[j - 1].is_ascii_alphanumeric() || b[j - 1] == b'_' || b[j - 1] == b'$') {
                j -= 1;
            }
            if j < i {
                let n = &line[j..i];
                if !n.chars().next().unwrap().is_ascii_digit() && n.len() > 2 {
                    out.push(n.to_string());
                }
            }
        }
        i += 1;
    }
}

impl CodeIndex {
    pub fn build(root: &Path) -> CodeIndex {
        let (files, skipped_large) = walk(root);
        let mut idx = CodeIndex {
            root: root.to_path_buf(),
            files,
            defs: Vec::new(),
            sinks: Vec::new(),
            calls: Vec::new(),
            marks: Vec::new(),
            by_name: HashMap::new(),
            total_lines: 0,
            skipped_large,
        };
        for fi in 0..idx.files.len() {
            let Ok(text) = std::fs::read_to_string(&idx.files[fi]) else { continue };
            let lines: Vec<&str> = text.lines().collect();
            idx.total_lines += lines.len();
            idx.scan_file(fi, &lines);
        }
        for (i, d) in idx.defs.iter().enumerate() {
            idx.by_name.entry(d.name.clone()).or_default().push(i);
        }
        idx
    }

    fn scan_file(&mut self, fi: usize, lines: &[&str]) {
        let first_def = self.defs.len();
        // Pass 1: definitions and their extents (indentation for Python-like, brace depth otherwise).
        struct Open { idx: usize, indent: usize, depth: i32, brace: bool }
        let mut open: Vec<Open> = Vec::new();
        let mut depth: i32 = 0;
        let mut pending_route: Option<String> = None;
        for (n, raw) in lines.iter().enumerate() {
            let lower = raw.to_ascii_lowercase();
            let t = raw.trim();
            let ind = raw.len() - raw.trim_start().len();
            // close Python-style defs when indentation returns
            while let Some(top) = open.last() {
                if !top.brace && !t.is_empty() && ind <= top.indent && !t.starts_with('#') && !t.starts_with('@') && !t.starts_with(')') {
                    let o = open.pop().unwrap();
                    self.defs[o.idx].end = n; // previous line (1-based n == 0-based n-1 +1)
                } else {
                    break;
                }
            }
            if contains_any(&lower, ROUTES) && (t.starts_with('@') || t.starts_with('[') || lower.contains("app.") || lower.contains("router.") || lower.contains("route") || lower.contains("handle")) && !t.starts_with("def ") {
                pending_route = Some(t.chars().take(100).collect());
            }
            if let Some(name) = def_name(raw) {
                let is_py = t.starts_with("def ") || t.starts_with("async def ");
                let entry_by_name = name.starts_with("handle_api_") || name.starts_with("do_get") || name.starts_with("do_post") || name == "main";
                let desc = pending_route.take().unwrap_or_default();
                let is_entry = !desc.is_empty() || entry_by_name;
                self.defs.push(Def { file: fi, name, start: n + 1, end: lines.len(), is_entry, entry_desc: if desc.is_empty() && entry_by_name { t.chars().take(100).collect() } else { desc } });
                open.push(Open { idx: self.defs.len() - 1, indent: ind, depth, brace: !is_py });
                self.calls.push(Vec::new());
                self.marks.push((false, false));
            } else if !t.starts_with('@') && !t.is_empty() && !contains_any(&lower, ROUTES) {
                pending_route = None;
            }
            // brace depth bookkeeping for C-like languages
            for c in raw.chars() {
                if c == '{' { depth += 1; } else if c == '}' {
                    depth -= 1;
                    while let Some(top) = open.last() {
                        if top.brace && depth <= top.depth {
                            let o = open.pop().unwrap();
                            self.defs[o.idx].end = n + 1;
                        } else { break; }
                    }
                }
            }
        }
        for o in open { self.defs[o.idx].end = lines.len(); }
        // Pass 2: per line facts, attributed to the innermost def containing it.
        let def_range: Vec<(usize, usize, usize)> = (first_def..self.defs.len()).map(|d| (d, self.defs[d].start, self.defs[d].end)).collect();
        let owner = |line1: usize| -> Option<usize> {
            def_range.iter().filter(|(_, s, e)| *s <= line1 && line1 <= *e).max_by_key(|(_, s, _)| *s).map(|(d, _, _)| *d)
        };
        for (n, raw) in lines.iter().enumerate() {
            let line1 = n + 1;
            let t = raw.trim();
            if t.is_empty() || t.starts_with('#') || t.starts_with("//") || t.starts_with("/*") || t.starts_with('*') { continue; }
            let lower = t.to_ascii_lowercase();
            let o = owner(line1);
            if let Some(d) = o {
                let ci = d; // calls/marks are indexed by def index
                called_names(t, &mut self.calls[ci]);
                if contains_any(&lower, SOURCES) { self.marks[ci].0 = true; }
                if contains_any(&lower, SANITIZERS) { self.marks[ci].1 = true; }
            }
            for (class, needles) in SINKS {
                if contains_any(&lower, needles) {
                    // Skip class-noise lines: bare config/secret needles only count outside comments (already filtered).
                    self.sinks.push(SinkHit { class: *class, file: fi, line: line1, def: o, text: t.chars().take(160).collect() });
                }
            }
        }
    }

    pub fn file_name(&self, fi: usize) -> String {
        rel(&self.root, &self.files[fi])
    }

    /// Callers of def `d`, by name resolution.
    #[allow(dead_code)]
    fn callers(&self, d: usize) -> Vec<usize> {
        let name = &self.defs[d].name;
        (0..self.defs.len())
            .filter(|c| *c != d && self.calls[*c].iter().any(|n| n == name))
            .collect()
    }

    /// Build ranked flows: each sink with the call chain back to an entry point.
    pub fn flows(&self, max_depth: usize) -> Vec<Flow> {
        // Reverse call graph once.
        let mut rev: HashMap<usize, Vec<usize>> = HashMap::new();
        for (c, names) in self.calls.iter().enumerate() {
            let uniq: BTreeSet<&String> = names.iter().collect();
            for n in uniq {
                if let Some(targets) = self.by_name.get(n.as_str()) {
                    // A name defined in many places is too ambiguous to follow.
                    if targets.len() <= 4 {
                        for t in targets {
                            if *t != c {
                                rev.entry(*t).or_default().push(c);
                            }
                        }
                    }
                }
            }
        }
        let mut flows = Vec::new();
        for s in &self.sinks {
            let Some(d) = s.def else { continue };
            // BFS backwards to the nearest entry point.
            let mut prev: HashMap<usize, usize> = HashMap::new();
            let mut q = VecDeque::new();
            let mut seen = HashSet::new();
            q.push_back((d, 0usize));
            seen.insert(d);
            let mut entry: Option<usize> = if self.defs[d].is_entry { Some(d) } else { None };
            while entry.is_none() {
                let Some((cur, depth)) = q.pop_front() else { break };
                if depth >= max_depth { continue; }
                for c in rev.get(&cur).into_iter().flatten() {
                    if seen.insert(*c) {
                        prev.insert(*c, cur);
                        if self.defs[*c].is_entry { entry = Some(*c); break; }
                        q.push_back((*c, depth + 1));
                    }
                }
            }
            let mut path = Vec::new();
            match entry {
                Some(e) => {
                    let mut cur = e;
                    path.push(cur);
                    while let Some(n) = prev.get(&cur) {
                        path.push(*n);
                        cur = *n;
                        if cur == d { break; }
                    }
                    if *path.last().unwrap() != d { path.push(d); }
                }
                None => path.push(d),
            }
            let has_source = path.iter().any(|p| self.marks[*p].0);
            let has_sanitizer = path.iter().any(|p| self.marks[*p].1);
            let reaches_entry = entry.is_some();
            let mut score = 10;
            if reaches_entry { score += 40; }
            if has_source { score += 30; }
            if has_sanitizer { score -= 15; }
            score -= (path.len() as i32 - 1) * 2;
            // Secrets/config/crypto-need-no-flow classes are scored on their own.
            if matches!(s.class, Class::Secret | Class::Config | Class::Crypto) { score = score.min(35); }
            flows.push(Flow { class: s.class, sink: s.clone(), path, reaches_entry, has_source, has_sanitizer, score });
        }
        flows.sort_by(|a, b| b.score.cmp(&a.score).then(a.sink.file.cmp(&b.sink.file)).then(a.sink.line.cmp(&b.sink.line)));
        flows
    }

    /// Source of one function, clipped.
    fn read_def(&self, d: usize, max_lines: usize) -> String {
        let def = &self.defs[d];
        let Ok(text) = std::fs::read_to_string(&self.files[def.file]) else { return String::new() };
        let lines: Vec<&str> = text.lines().collect();
        let a = def.start.saturating_sub(1);
        let b = def.end.min(lines.len());
        let mut out = String::new();
        for (i, l) in lines[a..b].iter().take(max_lines).enumerate() {
            out.push_str(&format!("{:>5}| {}\n", a + i + 1, l));
        }
        if b - a > max_lines {
            out.push_str(&format!("      | … {} more lines in this function\n", b - a - max_lines));
        }
        out
    }

    fn render_flow(&self, f: &Flow, per_fn_lines: usize) -> String {
        let mut s = String::new();
        let route = f.path.first().map(|d| &self.defs[*d]).filter(|d| d.is_entry);
        s.push_str(&format!(
            "### FLOW [{}] sink at {}:{}{}{}{}\n",
            f.class.as_str(), self.file_name(f.sink.file), f.sink.line,
            if f.reaches_entry { " — reaches an entry point" } else { " — no entry point found by call-graph (may be reached by reflection, config, a framework hook, or not at all)" },
            if f.has_source { "; input source on the path" } else { "" },
            if f.has_sanitizer { "; a sanitizer/validator is on the path (check whether it can be circumvented)" } else { "" },
        ));
        if let Some(r) = route {
            if !r.entry_desc.is_empty() { s.push_str(&format!("entry: {}\n", r.entry_desc)); }
        }
        s.push_str(&format!("sink line: {}\n", f.sink.text));
        if f.path.len() > 1 {
            let chain: Vec<String> = f.path.iter().map(|d| format!("{} ({}:{})", self.defs[*d].name, self.file_name(self.defs[*d].file), self.defs[*d].start)).collect();
            s.push_str(&format!("call chain: {}\n", chain.join("  →  ")));
        }
        for d in &f.path {
            s.push_str(&format!("// ----- {}  ({})\n{}", self.defs[*d].name, self.file_name(self.defs[*d].file), self.read_def(*d, per_fn_lines)));
        }
        s.push('\n');
        s
    }

    /// Repository overview: size, languages, entry points, densest sink files.
    pub fn overview(&self, max_entries: usize) -> String {
        let mut by_ext: BTreeMap<String, usize> = BTreeMap::new();
        for f in &self.files {
            *by_ext.entry(f.extension().and_then(|e| e.to_str()).unwrap_or("").to_string()).or_default() += 1;
        }
        let mut s = format!(
            "REPOSITORY MAP: {} source file(s), {} lines read in full ({} file(s) over {} MB skipped); {} function(s) indexed; languages: {}.\n",
            self.files.len(), self.total_lines, self.skipped_large, MAX_FILE_BYTES / 1024 / 1024, self.defs.len(),
            by_ext.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join(" "),
        );
        let entries: Vec<&Def> = self.defs.iter().filter(|d| d.is_entry).collect();
        s.push_str(&format!("{} entry point(s) detected (routes/handlers). First {}:\n", entries.len(), max_entries.min(entries.len())));
        for d in entries.iter().take(max_entries) {
            s.push_str(&format!("- {} ({}:{}) {}\n", d.name, self.file_name(d.file), d.start, d.entry_desc));
        }
        let mut density: HashMap<usize, usize> = HashMap::new();
        for h in &self.sinks { *density.entry(h.file).or_default() += 1; }
        let mut dv: Vec<_> = density.into_iter().collect();
        dv.sort_by(|a, b| b.1.cmp(&a.1));
        s.push_str("Files with the most risky operations: ");
        s.push_str(&dv.iter().take(12).map(|(f, n)| format!("{} ({n})", self.file_name(*f))).collect::<Vec<_>>().join(", "));
        s.push('\n');
        s
    }

    /// Text the grounding gate matches findings against: the repository map and
    /// every indexed file's path, so a `file:line` into ANY indexed file is
    /// recognised, not only into the slice one agent happened to be shown.
    pub fn grounding_text(&self) -> String {
        let mut s = self.overview(60);
        for f in self.files.iter().take(20_000) {
            s.push_str(&format!("// ===== file: {} =====\n", rel(&self.root, f)));
        }
        s
    }

    /// Context for one agent: the overview, then the best flows for `classes`
    /// (all classes when empty), as code, within `budget` bytes. Returns the
    /// text and how many matching flows did not fit (so a later pass can take them).
    pub fn context_for(&self, classes: &[Class], flows: &[Flow], skip: usize, budget: usize) -> (String, usize, usize) {
        let mut out = String::new();
        out.push_str(&self.overview(40));
        out.push('\n');
        let matching: Vec<&Flow> = flows.iter().filter(|f| classes.is_empty() || classes.contains(&f.class)).collect();
        let mut used = 0usize;
        let mut taken = 0usize;
        let mut seen_fn: HashSet<usize> = HashSet::new();
        for f in matching.iter().skip(skip) {
            // A function already shown in full is referenced, not repeated.
            let fresh = f.path.iter().filter(|d| seen_fn.insert(**d)).count();
            let r = if fresh == 0 {
                format!("### FLOW [{}] sink at {}:{} (functions on this path already shown above)\nsink line: {}\n\n", f.class.as_str(), self.file_name(f.sink.file), f.sink.line, f.sink.text)
            } else {
                self.render_flow(f, 70)
            };
            if out.len() + r.len() > budget { break; }
            out.push_str(&r);
            used += r.len();
            taken += 1;
        }
        let _ = used;
        let left = matching.len().saturating_sub(skip + taken);
        (out, taken, left)
    }
}

/// Classes an agent is about, from its name and CWE. Empty = a generalist.
pub fn classes_for_agent(name: &str, cwe: &str) -> Vec<Class> {
    let n = name.to_ascii_lowercase();
    let mut c: Vec<Class> = Vec::new();
    let mut add = |x: Class| if !c.contains(&x) { c.push(x) };
    let has = |ks: &[&str]| ks.iter().any(|k| n.contains(k));
    if has(&["sql", "orm", "nosql"]) { add(Class::Sql); if has(&["nosql"]) { add(Class::Ldap); } }
    if has(&["command", "cmd", "subprocess", "child_process", "exec"]) { add(Class::Command); }
    if has(&["eval", "code_inj", "spring_el", "php_assert", "unsafe_eval"]) { add(Class::CodeEval); }
    if has(&["path", "traversal", "lfi", "file_upload", "zip_slip", "upload", "toctou", "file_perms"]) { add(Class::Path); }
    if has(&["ssrf", "redirect_ssrf", "webhook"]) { add(Class::Ssrf); }
    if has(&["deser", "pickle", "yaml", "unserialize", "xstream"]) { add(Class::Deserialize); }
    if has(&["template", "ssti"]) { add(Class::Template); }
    if has(&["xss", "dom_", "html", "react_dangerous"]) { add(Class::Xss); }
    if has(&["xxe", "xml"]) { add(Class::Xml); }
    if has(&["redirect"]) { add(Class::Redirect); }
    if has(&["crypto", "random", "tls", "weak_", "jwt", "hash"]) { add(Class::Crypto); }
    if has(&["ldap", "xpath"]) { add(Class::Ldap); }
    if has(&["csrf", "auth", "authz", "idor", "session", "cors", "cookie", "ratelimit", "mass_assign", "jwt", "access"]) { add(Class::Authz); }
    if has(&["secret", "committed", "hardcoded"]) { add(Class::Secret); }
    if has(&["debug", "config", "cors", "header_injection", "file_perms"]) { add(Class::Config); }
    let cw = cwe.to_ascii_uppercase();
    if c.is_empty() {
        for (k, cl) in [("CWE-89", Class::Sql), ("CWE-78", Class::Command), ("CWE-94", Class::CodeEval), ("CWE-95", Class::CodeEval), ("CWE-22", Class::Path),
                        ("CWE-918", Class::Ssrf), ("CWE-502", Class::Deserialize), ("CWE-79", Class::Xss), ("CWE-611", Class::Xml), ("CWE-601", Class::Redirect),
                        ("CWE-327", Class::Crypto), ("CWE-338", Class::Crypto), ("CWE-352", Class::Authz), ("CWE-287", Class::Authz), ("CWE-798", Class::Secret)] {
            if cw.contains(k) { c.push(cl); }
        }
    }
    c
}

#[cfg(test)]
mod tests {
    use super::*;

    fn repo(files: &[(&str, &str)]) -> PathBuf {
        // Tests run in parallel threads sharing one process id, so the dir name
        // must be unique per CALL, not per content shape (two different tests
        // can easily produce the same files.len()+content-length sum and race
        // on the same directory).
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let d = std::env::temp_dir().join(format!("ns-ci-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        for (p, body) in files {
            let f = d.join(p);
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(f, body).unwrap();
        }
        d
    }

    const HANDLER: &str = "from flask import Flask, request\nfrom lib.db import run_query\napp = Flask(__name__)\n\n@app.route('/search')\ndef search():\n    term = request.args.get('q')\n    return run_query(term)\n";
    const LIB: &str = "import sqlite3\n\ndef run_query(term):\n    conn = sqlite3.connect('x.db')\n    cur = conn.cursor()\n    cur.execute(\"select * from t where n = '%s'\" % term)\n    return cur.fetchall()\n";

    #[test]
    fn a_sink_in_one_file_is_connected_to_the_route_in_another() {
        let root = repo(&[("app.py", HANDLER), ("lib/db.py", LIB)]);
        let idx = CodeIndex::build(&root);
        let flows = idx.flows(4);
        let f = flows.iter().find(|f| f.class == Class::Sql).expect("an sql flow");
        assert!(f.reaches_entry, "route should be reached through the call graph");
        assert!(f.has_source, "request.args is an input source on the path");
        let names: Vec<&str> = f.path.iter().map(|d| idx.defs[*d].name.as_str()).collect();
        assert_eq!(names, vec!["search", "run_query"]);
        let ctx = idx.context_for(&[Class::Sql], &flows, 0, 50_000).0;
        assert!(ctx.contains("app.py") && ctx.contains("lib/db.py") && ctx.contains("call chain: search"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_sanitizer_on_the_path_lowers_the_rank_but_is_still_reported() {
        let safe = "from flask import request\nfrom lib.db import run_query\n\n@app.route('/s')\ndef s():\n    term = request.args.get('q')\n    term = html.escape(term)\n    return run_query(term)\n";
        let root_a = repo(&[("app.py", HANDLER), ("lib/db.py", LIB)]);
        let root_b = repo(&[("app.py", safe), ("lib/db.py", LIB), ("pad.py", "x = 1\n")]);
        let a = CodeIndex::build(&root_a).flows(4).into_iter().find(|f| f.class == Class::Sql).unwrap();
        let b = CodeIndex::build(&root_b).flows(4).into_iter().find(|f| f.class == Class::Sql).unwrap();
        assert!(b.has_sanitizer && !a.has_sanitizer);
        assert!(b.score < a.score);
        let _ = std::fs::remove_dir_all(&root_a);
        let _ = std::fs::remove_dir_all(&root_b);
    }

    #[test]
    fn the_whole_repository_is_indexed_not_the_first_files_only() {
        let mut files: Vec<(String, String)> = (0..400).map(|i| (format!("m{i:03}.py"), format!("def f{i}():\n    return {i}\n"))).collect();
        files.push(("zzz_last.py".into(), "import os\n\ndef run(cmd):\n    os.system(cmd)\n".into()));
        let refs: Vec<(&str, &str)> = files.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
        let root = repo(&refs);
        let idx = CodeIndex::build(&root);
        assert_eq!(idx.files.len(), 401);
        assert!(idx.sinks.iter().any(|s| s.class == Class::Command && idx.file_name(s.file) == "zzz_last.py"), "a sink in the 401st file must be found");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_budget_is_respected_and_leftover_flows_are_counted_for_a_second_pass() {
        let mut body = String::new();
        for i in 0..40 {
            body.push_str(&format!("@app.route('/r{i}')\ndef r{i}():\n    return os.system(request.args.get('c{i}'))\n\n"));
        }
        let root = repo(&[("many.py", &body)]);
        let idx = CodeIndex::build(&root);
        let flows = idx.flows(3);
        let (ctx, taken, left) = idx.context_for(&[Class::Command], &flows, 0, 4_000);
        assert!(ctx.len() <= 4_000 + 200, "len {}", ctx.len());
        assert!(taken > 0 && left > 0 && taken + left >= 40);
        let (_, taken2, _) = idx.context_for(&[Class::Command], &flows, taken, 100_000);
        assert!(taken2 >= left.min(40 - taken));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn vendor_and_build_directories_and_huge_files_are_skipped() {
        let root = repo(&[("src/a.py", "def a():\n    os.system(x)\n"), ("node_modules/b.js", "function b(){ eval(x) }"), ("dist/c.min.js", "eval(1)")]);
        let idx = CodeIndex::build(&root);
        assert_eq!(idx.files.len(), 1);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn agents_map_to_the_classes_they_are_about_and_unknown_ones_are_generalists() {
        assert_eq!(classes_for_agent("code_sqli", "CWE-89"), vec![Class::Sql]);
        assert!(classes_for_agent("code_ssrf_webhook", "").contains(&Class::Ssrf));
        assert!(classes_for_agent("code_csrf_disabled", "CWE-352").contains(&Class::Authz));
        assert!(classes_for_agent("research_source_to_sink_taint", "").is_empty());
        assert_eq!(classes_for_agent("weirdname", "CWE-502"), vec![Class::Deserialize]);
    }
}
