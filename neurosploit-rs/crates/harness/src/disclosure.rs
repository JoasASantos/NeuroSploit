//! What a fetched file actually discloses.
//!
//! The harness fetched `/robots.txt`, `/.env`, `/.git/config`, `/sitemap.xml`
//! and a dozen more on every run — and kept the HTTP status code. The body went
//! to `/dev/null`. One file was the exception: `sitemap.xml` had a `<loc>`
//! extractor sitting right beside the loop that threw the others away.
//!
//! So the run would report "200 /robots.txt" and never learn that it names
//! `/admin-backup/`, and "200 /.env" without noticing it carries a live
//! database password. The agent methodology, meanwhile, tells the model to
//! "parse robots.txt/sitemap.xml" — against data recon never collected.
//!
//! This module reads a body once and returns what it gives away: paths to test,
//! secrets (recorded redacted — the harness never needs the value, only the
//! fact), and notes. Every known format has a parser; everything else still
//! goes through the generic pass, because the next interesting file is one
//! nobody listed here.
//!
//! Endpoints that come out are CANDIDATES, not findings, and they are not in
//! scope by virtue of being in a file: a `Sitemap:` line can name any host in
//! the world, and `.git/config` almost always names one. Callers put them
//! through `scope` before probing — see `scope_filter`.

use serde::{Deserialize, Serialize};

/// A secret-shaped value found in a body. The value is never stored: the
/// engagement needs to prove exposure, and a report that quotes a live
/// credential is a second breach.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Secret {
    /// What it is ("AWS access key id", "DB_PASSWORD").
    pub label: String,
    /// Enough to recognise it, never enough to use it.
    pub redacted: String,
}

impl Secret {
    fn new(label: impl Into<String>, value: &str) -> Self {
        Self { label: label.into(), redacted: redact(value) }
    }
}

/// Everything one fetched file gave up.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Disclosure {
    /// The URL the body came from.
    pub source: String,
    /// Which parser read it ("robots.txt", "openapi", "dotenv", "generic"…).
    pub kind: String,
    /// Absolute URLs worth probing. Unfiltered — see `scope_filter`.
    pub endpoints: Vec<String>,
    /// Secret-shaped values, redacted.
    pub secrets: Vec<Secret>,
    /// Anything that is neither a path nor a secret but changes the plan.
    pub notes: Vec<String>,
}

impl Disclosure {
    pub fn is_empty(&self) -> bool {
        self.endpoints.is_empty() && self.secrets.is_empty() && self.notes.is_empty()
    }

    /// One line per disclosure for the recon block the agents read.
    pub fn to_block(&self) -> String {
        if self.is_empty() {
            return String::new();
        }
        let mut s = format!("- {} [{}]\n", self.source, self.kind);
        for n in &self.notes {
            s.push_str(&format!("    note: {n}\n"));
        }
        for sec in &self.secrets {
            s.push_str(&format!("    secret: {} = {}\n", sec.label, sec.redacted));
        }
        if !self.endpoints.is_empty() {
            s.push_str(&format!("    discloses {} path(s):\n", self.endpoints.len()));
            for e in &self.endpoints {
                s.push_str(&format!("      {e}\n"));
            }
        }
        s
    }
}

/// Cap on how much of a body we parse. A sitemap index can be megabytes; the
/// paths worth testing are in the first slice of it.
pub const BODY_CAP: usize = 64 * 1024;

/// The paths worth asking for on any HTTP target, as a shared list so the
/// probe, the tool-recon pass and the CAG collector cannot drift apart.
///
/// Ordered by what it costs to be wrong about: credentials and source control
/// first, then API surface, then the merely interesting.
pub const SENSITIVE_PATHS: &[&str] = &[
    // Credentials and source control.
    "/.env",
    "/.env.local",
    "/.env.production",
    "/.git/config",
    "/.git/HEAD",
    "/.svn/entries",
    "/.npmrc",
    "/.dockercfg",
    "/docker-compose.yml",
    "/config.json",
    "/appsettings.json",
    "/web.config",
    "/.htaccess",
    "/credentials",
    "/.aws/credentials",
    // Declared surface.
    "/robots.txt",
    "/sitemap.xml",
    "/sitemap_index.xml",
    "/.well-known/security.txt",
    "/crossdomain.xml",
    "/clientaccesspolicy.xml",
    // API description.
    "/swagger.json",
    "/openapi.json",
    "/swagger/v1/swagger.json",
    "/api-docs",
    "/v2/api-docs",
    "/graphql",
    // Platform.
    "/wp-json/",
    "/wp-json/wp/v2/users",
    "/package.json",
    "/composer.json",
    "/phpinfo.php",
    "/server-status",
    "/actuator",
    "/actuator/env",
    "/actuator/health",
    "/.DS_Store",
];

/// True when a path is one whose BODY is worth reading, not just its status.
pub fn is_sensitive(path: &str) -> bool {
    let p = path.split(['?', '#']).next().unwrap_or(path).to_ascii_lowercase();
    if SENSITIVE_PATHS.iter().any(|s| p.ends_with(&s.to_ascii_lowercase())) {
        return true;
    }
    let name = p.rsplit('/').next().unwrap_or(&p);
    name.starts_with(".env")
        || name.starts_with(".git")
        || name.ends_with(".bak")
        || name.ends_with(".old")
        || name.ends_with(".swp")
        || name.ends_with(".sql")
        || name.ends_with(".log")
        || p.contains("/.well-known/")
        || p.contains("swagger")
        || p.contains("openapi")
        || p.contains("api-docs")
        || p.contains("sitemap")
        || p.contains("/actuator")
}

/// Read a fetched body and report what it discloses.
///
/// `url` is the absolute URL the body came from — relative paths inside the
/// file are resolved against it. Unknown formats are not skipped: they take the
/// generic pass, which is also run on top of every specific parser.
pub fn read(url: &str, body: &str) -> Disclosure {
    let body: &str = if body.len() > BODY_CAP { &body[..floor_char_boundary(body, BODY_CAP)] } else { body };
    let path = path_of(url).to_ascii_lowercase();
    let name = path.rsplit('/').next().unwrap_or("").to_string();

    let mut d = Disclosure { source: url.to_string(), kind: "generic".into(), ..Default::default() };

    if name == "robots.txt" {
        d.kind = "robots.txt".into();
        robots(url, body, &mut d);
    } else if path.contains("sitemap") || body.contains("<urlset") || body.contains("<sitemapindex") {
        d.kind = "sitemap".into();
        sitemap(body, &mut d);
    } else if name.starts_with(".env") || looks_like_dotenv(body) {
        d.kind = "dotenv".into();
        dotenv(url, body, &mut d);
    } else if path.contains("/.git/") {
        d.kind = "git".into();
        git(url, body, &mut d);
    } else if name == "security.txt" {
        d.kind = "security.txt".into();
        security_txt(body, &mut d);
    } else if is_openapi(&path, body) {
        d.kind = "openapi".into();
        openapi(url, body, &mut d);
    } else if name == "crossdomain.xml" || name == "clientaccesspolicy.xml" {
        d.kind = "cross-domain policy".into();
        cross_domain(body, &mut d);
    } else if path.contains("/wp-json") {
        d.kind = "wp-json".into();
        wp_json(url, body, &mut d);
    } else if name == "package.json" || name == "composer.json" {
        d.kind = "manifest".into();
        manifest(&name, body, &mut d);
    } else if path.contains("/actuator") {
        d.kind = "actuator".into();
        actuator(url, body, &mut d);
    } else if name == ".ds_store" {
        d.kind = ".DS_Store".into();
        d.notes.push(
            "a macOS .DS_Store is served — it indexes the directory's real filenames; \
             parse it with a DS_Store reader to enumerate them"
                .into(),
        );
    }

    // Every body takes the generic pass, whatever parsed it first. The specific
    // parsers know their format; this one knows what a credential looks like.
    generic(url, body, &mut d);

    dedupe(&mut d);
    d
}

// ---------------------------------------------------------------------------
// Format parsers
// ---------------------------------------------------------------------------

/// `robots.txt` — the file whose whole purpose is to name paths the owner would
/// rather you did not visit, and the one the harness read as a status code.
fn robots(url: &str, body: &str, d: &mut Disclosure) {
    let mut disallowed = 0usize;
    for line in body.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        let Some((key, value)) = line.split_once(':') else { continue };
        let value = value.trim();
        if value.is_empty() {
            continue;
        }
        match key.trim().to_ascii_lowercase().as_str() {
            // A bare "/" disallows everything and names nothing.
            "disallow" | "allow" if value != "/" => {
                if let Some(abs) = absolutize(url, value) {
                    d.endpoints.push(abs);
                    disallowed += 1;
                }
            }
            "sitemap" => {
                if value.starts_with("http") {
                    d.endpoints.push(value.to_string());
                    d.notes.push(format!("declares a sitemap at {value} — fetch it for the full URL list"));
                }
            }
            _ => {}
        }
    }
    if disallowed > 0 {
        d.notes.push(format!(
            "{disallowed} path(s) the owner asked crawlers to skip — these are hints, not access control; test each"
        ));
    }
}

/// How many URLs of one shape a sitemap contributes, and the overall cap.
const PER_SHAPE: usize = 2;
const SITEMAP_CAP: usize = 80;

/// A real sitemap is a catalogue: the engagement target's declared 20,047 URLs
/// are 19,900 product pages behind one route. Testing the 20,047th adds
/// nothing the 2nd did not, and listing them all buries the routes that matter
/// under `/produto/kit-whey-...`.
///
/// So the URLs are grouped by route SHAPE — `/produto/<slug>` is one shape —
/// and a couple of examples of each survive. The count of what was collapsed
/// is kept, because "this site has 19,900 product pages" is itself a fact about
/// the target.
fn sitemap(body: &str, d: &mut Disclosure) {
    let mut by_shape: std::collections::BTreeMap<String, (usize, Vec<String>)> = Default::default();
    let mut total = 0usize;
    for cap in between(body, "<loc>", "</loc>") {
        let u = cap.trim();
        if !u.starts_with("http") {
            continue;
        }
        total += 1;
        let e = by_shape.entry(route_shape(&path_of(u))).or_default();
        e.0 += 1;
        if e.1.len() < PER_SHAPE {
            e.1.push(u.to_string());
        }
    }
    if total == 0 {
        return;
    }
    let shapes = by_shape.len();
    // Rarest shapes first: a route with one URL is more interesting than the
    // catalogue route with ten thousand.
    let mut ordered: Vec<(String, (usize, Vec<String>))> = by_shape.into_iter().collect();
    ordered.sort_by_key(|(_, (n, _))| *n);
    for (_, (_, urls)) in ordered.iter().take(SITEMAP_CAP) {
        for u in urls {
            d.endpoints.push(u.clone());
        }
    }
    d.notes.push(format!(
        "{total} URL(s) declared across {shapes} route shape(s); up to {PER_SHAPE} example(s) \
         of each kept — the rest are more of the same route"
    ));
    for (shape, (n, _)) in ordered.iter().rev().take(3) {
        if *n > 20 {
            d.notes.push(format!("{shape} has {n} URL(s) — one route, test it once"));
        }
    }
}

/// Collapse a concrete path to its route: `/produto/kit-2x-whey-900g` →
/// `/produto/{}`. A segment is an identifier when it carries a digit, is long,
/// or is a multi-word slug.
fn route_shape(path: &str) -> String {
    let mut out = String::new();
    for seg in path.split('/').filter(|s| !s.is_empty()) {
        let s = seg.split(['?', '#']).next().unwrap_or(seg);
        let identifier = s.len() > 20
            || s.chars().any(|c| c.is_ascii_digit())
            || s.matches('-').count() >= 2
            || s.contains('.') && s.len() > 12;
        out.push('/');
        out.push_str(if identifier { "{}" } else { s });
    }
    if out.is_empty() {
        out.push('/');
    }
    out
}

fn looks_like_dotenv(body: &str) -> bool {
    let mut pairs = 0;
    for line in body.lines().take(40) {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        match l.split_once('=') {
            Some((k, _)) if !k.is_empty() && k.chars().all(|c| c.is_ascii_uppercase() || c == '_' || c.is_ascii_digit()) => {
                pairs += 1
            }
            _ => return false,
        }
    }
    pairs >= 3
}

/// A served `.env` is the highest-value file on this list: it is not a hint
/// about the app, it is the app's credentials.
fn dotenv(url: &str, body: &str, d: &mut Disclosure) {
    let mut keys = 0usize;
    for line in body.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let Some((k, v)) = l.split_once('=') else { continue };
        let k = k.trim();
        let v = v.trim().trim_matches('"').trim_matches('\'');
        if k.is_empty() {
            continue;
        }
        keys += 1;
        if v.is_empty() {
            continue;
        }
        if is_secret_key(k) {
            d.secrets.push(Secret::new(k, v));
        }
        // Values routinely carry hosts the target talks to.
        if v.starts_with("http://") || v.starts_with("https://") {
            d.endpoints.push(v.to_string());
        } else if let Some(host) = dsn_host(v) {
            d.notes.push(format!("{k} points at {host}"));
        }
    }
    if keys > 0 {
        d.notes.push(format!(
            "environment file served over HTTP with {keys} key(s) — treat every value as compromised"
        ));
    }
    let _ = url;
}

fn git(url: &str, body: &str, d: &mut Disclosure) {
    if body.contains("[core]") || body.contains("[remote") {
        d.notes.push(
            "a .git/config is readable — the repository is likely dumpable in full (git-dumper), \
             which yields source and history, not just this file"
                .into(),
        );
    }
    if body.starts_with("ref:") {
        d.notes.push("a .git/HEAD is readable — the .git directory is exposed".into());
    }
    for line in body.lines() {
        let l = line.trim();
        if let Some(rest) = l.strip_prefix("url") {
            let v = rest.trim_start_matches([' ', '=']).trim();
            if !v.is_empty() {
                d.notes.push(format!("git remote: {}", strip_userinfo(v)));
                if let Some(creds) = userinfo(v) {
                    d.secrets.push(Secret::new("credentials embedded in the git remote URL", &creds));
                }
            }
        }
    }
    let _ = url;
}

fn security_txt(body: &str, d: &mut Disclosure) {
    for line in body.lines() {
        let l = line.split('#').next().unwrap_or("").trim();
        let Some((k, v)) = l.split_once(':') else { continue };
        let v = v.trim();
        if v.starts_with("http") && matches!(k.trim().to_ascii_lowercase().as_str(), "policy" | "acknowledgments" | "hiring" | "contact") {
            d.endpoints.push(v.to_string());
        }
    }
    if !body.trim().is_empty() {
        d.notes.push("the target publishes a disclosure policy — read it before reporting".into());
    }
}

fn is_openapi(path: &str, body: &str) -> bool {
    path.contains("swagger") || path.contains("openapi") || path.contains("api-docs") || {
        let head: String = body.chars().take(400).collect();
        (head.contains("\"swagger\"") || head.contains("\"openapi\"")) && body.contains("\"paths\"")
    }
}

/// An OpenAPI document is a complete map of the API surface, written by the
/// people who built it. Nothing a fuzzer finds competes with it.
fn openapi(url: &str, body: &str, d: &mut Disclosure) {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(body) else {
        d.notes.push("an API description is served here but did not parse as JSON — fetch it directly".into());
        return;
    };
    let base = v
        .get("servers")
        .and_then(|s| s.as_array())
        .and_then(|a| a.first())
        .and_then(|s| s.get("url"))
        .and_then(|u| u.as_str())
        .map(str::to_string)
        .or_else(|| v.get("basePath").and_then(|b| b.as_str()).map(str::to_string))
        .unwrap_or_default();

    if let Some(paths) = v.get("paths").and_then(|p| p.as_object()) {
        for (p, item) in paths.iter().take(400) {
            let methods: Vec<&str> = item
                .as_object()
                .map(|o| {
                    o.keys()
                        .filter(|m| matches!(m.as_str(), "get" | "post" | "put" | "patch" | "delete"))
                        .map(|m| m.as_str())
                        .collect()
                })
                .unwrap_or_default();
            let joined = format!("{base}{p}");
            if let Some(abs) = absolutize(url, &joined) {
                d.endpoints.push(if methods.is_empty() {
                    abs
                } else {
                    format!("{abs} [{}]", methods.join(",").to_uppercase())
                });
            }
        }
        d.notes.push(format!(
            "API description declares {} path(s) — this is the API surface, test it before fuzzing for one",
            paths.len()
        ));
    }
    if v.get("components").and_then(|c| c.get("securitySchemes")).is_some() || v.get("securityDefinitions").is_some() {
        d.notes.push("the description names its auth schemes — check each endpoint that declares none".into());
    }
}

fn cross_domain(body: &str, d: &mut Disclosure) {
    let mut wildcard = false;
    for dom in between(body, "domain=\"", "\"") {
        if dom == "*" {
            wildcard = true;
        } else {
            d.notes.push(format!("cross-domain policy trusts {dom}"));
        }
    }
    if wildcard {
        d.notes.push(
            "cross-domain policy allows ANY origin (domain=\"*\") — confirm what it actually exposes before reporting"
                .into(),
        );
    }
}

fn wp_json(url: &str, body: &str, d: &mut Disclosure) {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(body) else { return };
    if let Some(routes) = v.get("routes").and_then(|r| r.as_object()) {
        for r in routes.keys().take(300) {
            if let Some(abs) = absolutize(url, &format!("/wp-json{r}")) {
                d.endpoints.push(abs);
            }
        }
        d.notes.push(format!("WordPress REST API exposes {} route(s)", routes.len()));
    }
    // /wp-json/wp/v2/users is a user list when it answers.
    if let Some(users) = v.as_array() {
        let names: Vec<String> = users
            .iter()
            .filter_map(|u| u.get("slug").or_else(|| u.get("name")).and_then(|s| s.as_str()))
            .take(50)
            .map(str::to_string)
            .collect();
        if !names.is_empty() {
            d.notes.push(format!("REST API enumerates {} username(s): {}", names.len(), names.join(", ")));
        }
    }
}

fn manifest(name: &str, body: &str, d: &mut Disclosure) {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(body) else { return };
    let mut deps: Vec<String> = Vec::new();
    for key in ["dependencies", "devDependencies", "require", "require-dev"] {
        if let Some(o) = v.get(key).and_then(|x| x.as_object()) {
            for (k, ver) in o.iter().take(100) {
                deps.push(format!("{k}@{}", ver.as_str().unwrap_or("?")));
            }
        }
    }
    if !deps.is_empty() {
        d.notes.push(format!(
            "{name} discloses {} pinned dependency version(s) — check them against known CVEs: {}",
            deps.len(),
            deps.iter().take(25).cloned().collect::<Vec<_>>().join(", ")
        ));
    }
    if let Some(s) = v.get("scripts").and_then(|s| s.as_object()) {
        if !s.is_empty() {
            d.notes.push(format!("{name} also discloses {} build script(s)", s.len()));
        }
    }
}

fn actuator(url: &str, body: &str, d: &mut Disclosure) {
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(body) {
        if let Some(links) = v.get("_links").and_then(|l| l.as_object()) {
            for (name, link) in links.iter().take(100) {
                if let Some(href) = link.get("href").and_then(|h| h.as_str()) {
                    d.endpoints.push(href.to_string());
                    if matches!(name.as_str(), "env" | "heapdump" | "threaddump" | "configprops" | "beans") {
                        d.notes.push(format!("actuator/{name} is exposed — it leaks runtime configuration"));
                    }
                }
            }
            d.notes.push(format!("Spring Boot Actuator exposes {} endpoint(s)", links.len()));
        }
    }
    let _ = url;
}

// ---------------------------------------------------------------------------
// The generic pass — runs on every body, known format or not
// ---------------------------------------------------------------------------

/// Credential shapes, as (label, pattern). Each is anchored enough that a
/// random hex blob does not match: a false "AWS key found" costs the operator
/// more than a missed one, because they go and check it.
fn secret_patterns() -> &'static [(&'static str, regex::Regex)] {
    use std::sync::OnceLock;
    static PATTERNS: OnceLock<Vec<(&'static str, regex::Regex)>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        let p: Vec<(&'static str, &'static str)> = vec![
            ("AWS access key id", r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b"),
            ("Google API key", r"\bAIza[0-9A-Za-z\-_]{35}\b"),
            ("Slack token", r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
            ("GitHub token", r"\bgh[pousr]_[0-9A-Za-z]{36}\b"),
            ("Stripe secret key", r"\b[sr]k_(?:live|test)_[0-9A-Za-z]{10,}\b"),
            ("Twilio account sid", r"\bAC[0-9a-fA-F]{32}\b"),
            ("SendGrid API key", r"\bSG\.[0-9A-Za-z\-_]{16,}\.[0-9A-Za-z\-_]{16,}\b"),
            ("OpenAI API key", r"\bsk-[A-Za-z0-9\-_]{20,}\b"),
            ("JSON Web Token", r"\beyJ[A-Za-z0-9\-_]{8,}\.eyJ[A-Za-z0-9\-_]{8,}\.[A-Za-z0-9\-_]{8,}\b"),
            ("private key block", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
            ("database connection string", r"\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|amqp)://[^\s'\x22<>]{6,}"),
            ("basic-auth URL", r"\bhttps?://[^\s/:@'\x22<>]+:[^\s/@'\x22<>]+@[^\s'\x22<>]+"),
        ];
        p.into_iter()
            .filter_map(|(label, re)| regex::Regex::new(re).ok().map(|r| (label, r)))
            .collect()
    })
}

fn url_regex() -> &'static regex::Regex {
    use std::sync::OnceLock;
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    RE.get_or_init(|| regex::Regex::new(r#"https?://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]+"#).unwrap())
}

/// Anything the specific parsers did not claim: credential shapes and absolute
/// URLs. This is the part that covers the file nobody wrote a parser for.
fn generic(url: &str, body: &str, d: &mut Disclosure) {
    for (label, re) in secret_patterns() {
        for m in re.find_iter(body).take(10) {
            let v = m.as_str();
            let s = Secret::new(*label, v);
            if !d.secrets.contains(&s) {
                d.secrets.push(s);
            }
        }
    }
    // Only harvest URLs generically when a specific parser did not already
    // produce a path list — otherwise a sitemap's 500 URLs come back twice.
    if d.endpoints.is_empty() {
        for m in url_regex().find_iter(body).take(200) {
            let u = m.as_str().trim_end_matches(['"', '\'', '<', '>', ')', ',', '.']);
            if u.len() > 10 {
                d.endpoints.push(u.to_string());
            }
        }
    }
    let _ = url;
}

fn is_secret_key(key: &str) -> bool {
    let k = key.to_ascii_uppercase();
    ["SECRET", "PASSWORD", "PASSWD", "TOKEN", "APIKEY", "API_KEY", "PRIVATE", "CREDENTIAL", "AUTH", "SALT", "CERT", "SIGNING", "ACCESS_KEY", "DSN"]
        .iter()
        .any(|needle| k.contains(needle))
}

// ---------------------------------------------------------------------------
// Scope
// ---------------------------------------------------------------------------

/// Keep only the endpoints the engagement is authorized to touch.
///
/// This is not a formality. `robots.txt` routinely carries a `Sitemap:` line on
/// a CDN host, and `.git/config` names the code-hosting provider — both would
/// otherwise enter recon as "discovered endpoints" on someone else's property.
pub fn scope_filter(d: &mut Disclosure, scope: &crate::scope::ScopePolicy) -> usize {
    let before = d.endpoints.len();
    let mut dropped: Vec<String> = Vec::new();
    d.endpoints.retain(|e| {
        let url = e.split_whitespace().next().unwrap_or(e);
        if scope.in_hard_scope(url) {
            true
        } else {
            dropped.push(crate::scope::host_of(url));
            false
        }
    });
    let n = before - d.endpoints.len();
    if n > 0 {
        dropped.sort();
        dropped.dedup();
        d.notes.push(format!(
            "{n} path(s) named here are outside the authorized scope and were dropped ({}) — do not test them",
            dropped.join(", ")
        ));
    }
    n
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

fn dedupe(d: &mut Disclosure) {
    let mut seen = std::collections::BTreeSet::new();
    d.endpoints.retain(|e| seen.insert(e.clone()));
    let mut seen_n = std::collections::BTreeSet::new();
    d.notes.retain(|n| seen_n.insert(n.clone()));
}

fn floor_char_boundary(s: &str, mut i: usize) -> usize {
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn path_of(url: &str) -> String {
    match url.split_once("://") {
        Some((_, rest)) => match rest.find('/') {
            Some(i) => rest[i..].to_string(),
            None => "/".to_string(),
        },
        None => url.to_string(),
    }
}

fn origin_of(url: &str) -> String {
    match url.split_once("://") {
        Some((scheme, rest)) => {
            let host = rest.split('/').next().unwrap_or(rest);
            format!("{scheme}://{host}")
        }
        None => String::new(),
    }
}

/// Resolve a path found inside a file against the URL the file came from.
/// A wildcard (`/admin/*`) becomes the directory, which is what you test.
fn absolutize(base: &str, value: &str) -> Option<String> {
    let v = value.trim();
    if v.is_empty() {
        return None;
    }
    if v.starts_with("http://") || v.starts_with("https://") {
        return Some(v.to_string());
    }
    let v = v.split('*').next().unwrap_or(v).trim_end_matches('$');
    if v.is_empty() || v == "/" {
        return None;
    }
    let origin = origin_of(base);
    if origin.is_empty() {
        return None;
    }
    if v.starts_with('/') {
        Some(format!("{origin}{v}"))
    } else {
        Some(format!("{origin}/{v}"))
    }
}

fn between(body: &str, open: &str, close: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = body;
    while let Some(i) = rest.find(open) {
        rest = &rest[i + open.len()..];
        let Some(j) = rest.find(close) else { break };
        out.push(rest[..j].to_string());
        rest = &rest[j + close.len()..];
    }
    out
}

/// `postgres://user:pw@db.internal:5432/app` → `db.internal:5432`.
fn dsn_host(v: &str) -> Option<String> {
    let (_, rest) = v.split_once("://")?;
    let after_auth = rest.rsplit('@').next().unwrap_or(rest);
    let host = after_auth.split('/').next().unwrap_or(after_auth);
    if host.is_empty() {
        None
    } else {
        Some(host.to_string())
    }
}

fn userinfo(url: &str) -> Option<String> {
    let (_, rest) = url.split_once("://")?;
    let (auth, _) = rest.split_once('@')?;
    if auth.contains(':') && !auth.contains('/') {
        Some(auth.to_string())
    } else {
        None
    }
}

fn strip_userinfo(url: &str) -> String {
    match url.split_once("://") {
        Some((scheme, rest)) => match rest.split_once('@') {
            Some((auth, host)) if auth.contains(':') && !auth.contains('/') => format!("{scheme}://***:***@{host}"),
            _ => url.to_string(),
        },
        None => url.to_string(),
    }
}

/// Keep enough to recognise the value; never enough to use it.
fn redact(v: &str) -> String {
    let n = v.chars().count();
    if n <= 8 {
        return format!("<redacted, {n} chars>");
    }
    let head: String = v.chars().take(4).collect();
    let tail: String = v.chars().skip(n - 2).collect();
    format!("{head}…{tail} <redacted, {n} chars>")
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = "https://t.test/robots.txt";

    #[test]
    fn robots_disallow_entries_become_paths_to_test() {
        let body = "User-agent: *\nDisallow: /admin-backup/\nDisallow: /internal/reports\nAllow: /public\n";
        let d = read(BASE, body);
        assert_eq!(d.kind, "robots.txt");
        assert!(d.endpoints.contains(&"https://t.test/admin-backup/".to_string()), "{:?}", d.endpoints);
        assert!(d.endpoints.contains(&"https://t.test/internal/reports".to_string()));
        assert!(d.notes.iter().any(|n| n.contains("not access control")));
    }

    #[test]
    fn a_blanket_disallow_names_nothing_and_is_not_an_endpoint() {
        let d = read(BASE, "User-agent: *\nDisallow: /\n");
        assert!(d.endpoints.is_empty(), "a site-wide disallow is not a discovered path: {:?}", d.endpoints);
    }

    #[test]
    fn a_wildcard_entry_is_reduced_to_the_directory() {
        let d = read(BASE, "Disallow: /files/*.bak\n");
        assert_eq!(d.endpoints, vec!["https://t.test/files/".to_string()]);
    }

    #[test]
    fn a_comment_is_not_a_path() {
        let d = read(BASE, "# Disallow: /not-real\nDisallow: /real\n");
        assert_eq!(d.endpoints, vec!["https://t.test/real".to_string()]);
    }

    #[test]
    fn a_sitemap_line_is_followed_up() {
        let d = read(BASE, "Sitemap: https://t.test/sitemap.xml\n");
        assert!(d.endpoints.contains(&"https://t.test/sitemap.xml".to_string()));
    }

    #[test]
    fn an_env_file_is_read_as_credentials_not_as_a_status_code() {
        let body = "APP_ENV=production\nDB_PASSWORD=sup3rs3cr3tvalue\nAPI_URL=https://api.t.test/v1\nSTRIPE_SECRET=sk_live_abcdefghijklmnop\n";
        let d = read("https://t.test/.env", body);
        assert_eq!(d.kind, "dotenv");
        assert!(d.secrets.iter().any(|s| s.label == "DB_PASSWORD"));
        assert!(d.endpoints.contains(&"https://api.t.test/v1".to_string()));
        assert!(d.notes.iter().any(|n| n.contains("every value as compromised")));
    }

    #[test]
    fn a_secret_is_recorded_without_its_value() {
        let d = read("https://t.test/.env", "DB_PASSWORD=sup3rs3cr3tvalue\n");
        let s = &d.secrets[0];
        assert!(!s.redacted.contains("s3cr3tvalue"), "the value survived into the record: {}", s.redacted);
        assert!(s.redacted.contains("16 chars"), "{}", s.redacted);
    }

    #[test]
    fn an_openapi_document_is_the_api_surface() {
        let body = r#"{"openapi":"3.0.0","servers":[{"url":"/api/v2"}],
            "paths":{"/users/{id}":{"get":{},"delete":{}},"/admin/export":{"post":{}}}}"#;
        let d = read("https://t.test/openapi.json", body);
        assert_eq!(d.kind, "openapi");
        assert!(d.endpoints.iter().any(|e| e.contains("/api/v2/admin/export") && e.contains("POST")), "{:?}", d.endpoints);
        // serde_json maps are ordered, so the verb list is alphabetical.
        assert!(d.endpoints.iter().any(|e| e.contains("/api/v2/users/{id}") && e.contains("DELETE,GET")), "{:?}", d.endpoints);
    }

    #[test]
    fn a_git_config_reports_the_repo_not_just_the_file() {
        let body = "[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = https://u:pw@github.test/acme/app.git\n";
        let d = read("https://t.test/.git/config", body);
        assert!(d.notes.iter().any(|n| n.contains("dumpable in full")));
        assert!(d.notes.iter().any(|n| n.contains("***:***@")), "credentials echoed into a note: {:?}", d.notes);
        assert!(d.secrets.iter().any(|s| s.label.contains("git remote")));
    }

    #[test]
    fn an_unknown_file_still_gives_up_its_credentials() {
        // No parser claims this name. The generic pass must still read it.
        let body = "backup written 2024-01-02\nAKIAIOSFODNN7EXAMPLE\nbucket=s3://acme-dumps\n";
        let d = read("https://t.test/notes-2024.txt.bak", body);
        assert_eq!(d.kind, "generic");
        assert!(d.secrets.iter().any(|s| s.label == "AWS access key id"), "{:?}", d.secrets);
    }

    #[test]
    fn a_private_key_in_any_body_is_caught() {
        let d = read("https://t.test/whatever", "-----BEGIN RSA PRIVATE KEY-----\nMIIE...\n");
        assert!(d.secrets.iter().any(|s| s.label == "private key block"));
    }

    #[test]
    fn a_connection_string_is_caught_wherever_it_appears() {
        let d = read("https://t.test/config.json", r#"{"db":"postgres://app:hunter2@db.internal:5432/prod"}"#);
        assert!(d.secrets.iter().any(|s| s.label == "database connection string"), "{:?}", d.secrets);
        assert!(!d.secrets.iter().any(|s| s.redacted.contains("hunter2")));
    }

    #[test]
    fn ordinary_prose_is_not_a_credential() {
        let d = read("https://t.test/page.html", "<p>Our security team reviews access keys and tokens regularly.</p>");
        assert!(d.secrets.is_empty(), "false positives: {:?}", d.secrets);
    }

    #[test]
    fn a_wordpress_rest_route_list_becomes_endpoints() {
        let body = r#"{"routes":{"/wp/v2/users":{},"/wp/v2/posts":{}}}"#;
        let d = read("https://t.test/wp-json/", body);
        assert!(d.endpoints.contains(&"https://t.test/wp-json/wp/v2/users".to_string()), "{:?}", d.endpoints);
    }

    #[test]
    fn a_manifest_discloses_pinned_versions_to_check() {
        let body = r#"{"dependencies":{"lodash":"4.17.11","express":"4.16.0"}}"#;
        let d = read("https://t.test/package.json", body);
        assert!(d.notes.iter().any(|n| n.contains("lodash@4.17.11")), "{:?}", d.notes);
    }

    #[test]
    fn an_endpoint_outside_scope_is_dropped_and_said_so() {
        let mut d = read(BASE, "Disallow: /ok\nSitemap: https://cdn.elsewhere.test/sitemap.xml\n");
        assert_eq!(d.endpoints.len(), 2);
        let scope = crate::scope::ScopePolicy::for_target("https://t.test");
        let dropped = scope_filter(&mut d, &scope);
        assert_eq!(dropped, 1);
        assert_eq!(d.endpoints, vec!["https://t.test/ok".to_string()]);
        assert!(d.notes.iter().any(|n| n.contains("outside the authorized scope")));
    }

    #[test]
    fn a_catalogue_sitemap_is_reduced_to_its_routes() {
        // The engagement target declares 20,047 URLs, almost all one route.
        let mut body = String::from("<urlset>");
        body.push_str("<loc>https://t.test/catalogo</loc>");
        body.push_str("<loc>https://t.test/sobre</loc>");
        for i in 0..500 {
            body.push_str(&format!("<loc>https://t.test/produto/kit-whey-protein-{i}-900g</loc>"));
        }
        body.push_str("</urlset>");

        let d = read("https://t.test/sitemap.xml", &body);
        assert!(d.endpoints.len() < 20, "catalogue flooded the block: {}", d.endpoints.len());
        // The two real routes survive...
        assert!(d.endpoints.contains(&"https://t.test/catalogo".to_string()), "{:?}", d.endpoints);
        assert!(d.endpoints.contains(&"https://t.test/sobre".to_string()), "{:?}", d.endpoints);
        // ...and the catalogue route is represented, not erased.
        assert_eq!(d.endpoints.iter().filter(|e| e.contains("/produto/")).count(), PER_SHAPE);
        assert!(d.notes.iter().any(|n| n.contains("502 URL(s) declared")), "{:?}", d.notes);
        assert!(d.notes.iter().any(|n| n.contains("/produto/{}") && n.contains("500")), "{:?}", d.notes);
    }

    #[test]
    fn a_route_shape_ignores_the_identifier_not_the_route() {
        assert_eq!(route_shape("/produto/kit-2x-whey-900g"), "/produto/{}");
        assert_eq!(route_shape("/blog/2024/my-post-title"), "/blog/{}/{}");
        assert_eq!(route_shape("/catalogo"), "/catalogo");
        assert_eq!(route_shape("/api/users"), "/api/users");
        assert_eq!(route_shape("/"), "/");
    }

    #[test]
    fn the_sensitive_list_covers_what_the_parsers_can_read() {
        for p in ["/robots.txt", "/.env", "/.git/config", "/sitemap.xml", "/openapi.json", "/wp-json/", "/actuator/env"] {
            assert!(is_sensitive(p), "{p} is parseable but would never be fetched");
        }
        assert!(is_sensitive("/backup.sql"));
        assert!(is_sensitive("/index.php.bak"));
        assert!(!is_sensitive("/images/logo.png"));
    }

    #[test]
    fn a_body_larger_than_the_cap_is_still_read() {
        let mut body = String::from("Disallow: /first\n");
        body.push_str(&"# padding padding padding\n".repeat(20_000));
        let d = read(BASE, &body);
        assert!(d.endpoints.contains(&"https://t.test/first".to_string()));
    }

    /// The real file from the engagement, fetched 2026-12-05. Run
    /// `ns-1796480615-www_evidelo_com_br` recorded this as "200 /robots.txt"
    /// and went on to fuzz for paths while six of them sat in the body.
    const REAL_ROBOTS: &str = "User-agent: *\n\
        Disallow: /admin\n\
        Disallow: /api/\n\
        Disallow: /conta\n\
        Disallow: /go/\n\
        Disallow: /buscar\n\
        Disallow: /comparar?\n\
        Allow: /\n\
        Sitemap: https://www.evidelo.com.br/sitemap.xml\n\
        Sitemap: https://www.evidelo.com.br/sitemap-produtos-2.xml\n\
        Sitemap: https://www.evidelo.com.br/blog/sitemap.xml\n";

    #[test]
    fn the_run_that_learned_nothing_from_robots_txt_now_learns_six_paths() {
        let mut d = read("https://www.evidelo.com.br/robots.txt", REAL_ROBOTS);
        let scope = crate::scope::ScopePolicy::for_target("https://www.evidelo.com.br");
        scope_filter(&mut d, &scope);

        for p in ["/admin", "/api/", "/conta", "/go/", "/buscar"] {
            assert!(
                d.endpoints.contains(&format!("https://www.evidelo.com.br{p}")),
                "{p} is in the file and still not in recon: {:?}",
                d.endpoints
            );
        }
        // `Allow: /` names nothing; three sitemaps do.
        assert_eq!(
            d.endpoints.iter().filter(|e| e.contains("sitemap")).count(),
            3,
            "{:?}",
            d.endpoints
        );
        assert!(!d.endpoints.contains(&"https://www.evidelo.com.br/".to_string()));
        // All on the authorized host: nothing was dropped, nothing smuggled in.
        assert!(d.endpoints.iter().all(|e| e.contains("www.evidelo.com.br")));
    }

    #[test]
    fn a_truncated_multibyte_body_does_not_panic() {
        let body = "é".repeat(BODY_CAP);
        let d = read("https://t.test/x", &body);
        assert!(d.endpoints.is_empty());
    }
}
