//! Execution layer for the toolbox.
//!
//! One place resolves a catalog ID into a command, checks scope and operator
//! constraints, detects/provisions the binary, runs it (host or Kali sandbox),
//! caps output, records an audit line, and returns structured JSON. The CLI,
//! the agent tool loop and the MCP tools all call this — never `sh -c` from a
//! prompt directly.

use serde::{Deserialize, Serialize};
use serde_json::json;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use super::catalog::{find, ToolSpec};
use crate::constraints::ConstraintSet;
use crate::sandbox::{Sandbox, SandboxConfig};
use crate::scope::ScopePolicy;

const OUTPUT_CAP: usize = 256 * 1024;
const DEFAULT_TIMEOUT: u64 = 300;
const INSTALL_TIMEOUT: u64 = 300;

#[derive(Debug, Clone, Default)]
pub struct ToolRunConfig {
    /// Kali/container image. `Some("")` uses the default image.
    pub sandbox: Option<String>,
    /// Explicit opt-in: install the tool when missing.
    pub provision: bool,
    pub timeout_secs: Option<u64>,
    /// Directory for `toolbox-audit.jsonl` and run artifacts.
    pub audit_dir: Option<PathBuf>,
    /// Engagement scope. `None` means the operator invoked the tool directly.
    pub scope: Option<ScopePolicy>,
    pub constraints: ConstraintSet,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolRun {
    pub tool: String,
    pub name: String,
    pub category: String,
    pub command: String,
    pub target: String,
    pub installed: bool,
    pub provisioned: bool,
    pub code: i32,
    pub timed_out: bool,
    pub duration_ms: u128,
    pub stdout: String,
    pub stderr: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolCheck {
    pub tool: String,
    pub name: String,
    pub binary: String,
    pub category: String,
    pub installed: bool,
    pub version: String,
    pub install_hint: String,
    pub intrusive: bool,
    pub requires_root: bool,
}

/// What this machine can install with.
///
/// A recipe is not portable because it is written down; it is portable because
/// the command it expands to exists. `apt-get` is on no Mac and no stock
/// Windows, so telling someone there `apt: nmap` is worse than telling them
/// nothing: it reads like an instruction they failed to carry out, and it sent
/// the whole catalog through a shell that could not run a line of it.
///
/// Inside the sandbox the host does not matter — the image is Debian.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Host {
    Debian,
    MacOS,
    Windows,
    /// A Unix that is not Debian: Arch, Fedora, Alpine. Its own package manager
    /// is not guessed at; only the cross-platform recipes are offered.
    OtherUnix,
}

pub fn host() -> Host {
    if cfg!(target_os = "macos") {
        Host::MacOS
    } else if cfg!(target_os = "windows") {
        Host::Windows
    } else if std::path::Path::new("/usr/bin/apt-get").exists()
        || std::path::Path::new("/usr/bin/apt").exists()
    {
        Host::Debian
    } else {
        Host::OtherUnix
    }
}

/// The recipes this side of the fence can actually run, best first.
///
/// Native packaging comes before a language toolchain — `brew install nmap` is
/// one download where `cargo install` builds from source — and `docker` comes
/// last, because it provisions an image rather than a binary on PATH and so
/// only helps when nothing else does. A kind the host cannot run is not
/// ordered last; it is left out, which is the whole point.
fn installer_order(on: Host, in_sandbox: bool) -> &'static [&'static str] {
    const DEBIAN: &[&str] = &["apt", "pipx", "go", "cargo", "npm", "gem", "git", "docker"];
    const MAC: &[&str] = &["brew", "brew-cask", "pipx", "go", "cargo", "npm", "gem", "git", "docker"];
    // No `git`: that recipe writes a `#!/bin/sh` shim into /usr/local/bin.
    const WINDOWS: &[&str] = &["winget", "scoop", "pipx", "go", "cargo", "npm", "gem", "docker"];
    const OTHER_UNIX: &[&str] = &["pipx", "go", "cargo", "npm", "gem", "git", "docker"];

    if in_sandbox {
        return DEBIAN;
    }
    match on {
        Host::Debian => DEBIAN,
        Host::MacOS => MAC,
        Host::Windows => WINDOWS,
        Host::OtherUnix => OTHER_UNIX,
    }
}

fn usable_installers<'a>(spec: &'a ToolSpec, in_sandbox: bool) -> Vec<(&'a str, &'a str)> {
    installer_order(host(), in_sandbox)
        .iter()
        .filter_map(|k| spec.install.get_key_value(*k).map(|(k, v)| (k.as_str(), v.as_str())))
        .collect()
}

/// What to tell the operator when the tool is missing.
///
/// When the catalog has nothing this host can run, the hint says so and names
/// the sandbox, rather than printing a command that cannot exist here.
pub fn install_hint(spec: &ToolSpec, in_sandbox: bool) -> String {
    if let Some((kind, pkg)) = usable_installers(spec, in_sandbox).first() {
        return format!("neurosploit tools install {}  ({kind}: {pkg})", spec.id);
    }
    if spec.install.is_empty() {
        return format!("install `{}` manually and put it on PATH", spec.binary);
    }
    let known: Vec<&str> = spec.install.keys().map(String::as_str).collect();
    format!(
        "no installer for this host in the catalog (it carries {}); run it with --sandbox, or install `{}` yourself",
        known.join(", "),
        spec.binary
    )
}

fn sandbox_for(cfg: &ToolRunConfig) -> Result<Option<Sandbox>, String> {
    let Some(image) = cfg.sandbox.as_deref() else { return Ok(None) };
    let mut sc = SandboxConfig::default();
    if !image.trim().is_empty() {
        sc = sc.with_image(image);
    }
    // The shared tool cache is on by default — a container that re-downloads
    // the Go toolchain every run is not a toolbox. `NEUROSPLOIT_NO_TOOL_CACHE=1`
    // gives a clean room for reproducing an install problem.
    if std::env::var("NEUROSPLOIT_NO_TOOL_CACHE").ok().as_deref() == Some("1") {
        sc = sc.without_tool_cache();
    }
    Sandbox::new(sc).map(Some)
}

/// Whether the host has this program.
///
/// Resolved against PATH in Rust rather than by spawning `which`, which stock Windows does not have —
/// the failed spawn came back as `false`, so a machine with nmap on PATH reported every one of the 240
/// tools missing and said nothing about why. It is also 240 directory lookups instead of 240 processes,
/// which is the difference between `tools check --all` taking a second and taking a minute.
async fn host_has(binary: &str) -> bool {
    crate::hostcmd::has(binary)
}

/// The first line a program prints when asked its version, or an empty string.
///
/// Run directly rather than through a shell: no pipe, no `head`, nothing that has to exist on the host.
/// Output on stderr counts — plenty of tools print their banner there — and a tool that rejects one flag
/// is asked the next, because "installed, version unknown" reads to an operator as "half broken".
async fn host_version(binary: &str) -> String {
    let Some(path) = crate::hostcmd::which(binary) else { return String::new() };
    for flag in ["--version", "-version", "-V"] {
        let fut = tokio::process::Command::new(&path).arg(flag).kill_on_drop(true).output();
        let Ok(Ok(out)) = tokio::time::timeout(Duration::from_secs(8), fut).await else { continue };
        let raw = if out.stdout.is_empty() { String::from_utf8_lossy(&out.stderr).to_string() } else { String::from_utf8_lossy(&out.stdout).to_string() };
        // Colour first: a tool that colours its output would otherwise have its escape codes compared
        // against "usage:" and pass the check, then be drawn in the console as `[1;34musage:`.
        let text = crate::hostcmd::strip_ansi(&raw);
        let line = crate::hostcmd::first_line(&text);
        // A usage message is the tool telling us the flag is wrong, not telling us its version.
        let lower = line.to_lowercase();
        // A complaint about the flag, however it is phrased. Some tools prefix it with their own path
        // (`/usr/bin/ldapsearch: illegal option -- -`), so the start of the line is not enough to go on.
        if line.is_empty()
            || lower.starts_with("usage")
            || lower.starts_with("error:")
            || lower.contains("flag provided but not defined")
            || lower.contains("unknown option")
            || lower.contains("unrecognized option")
            || lower.contains("illegal option")
            || lower.contains("invalid option")
            || lower.contains("unknown argument")
            || lower.contains("unrecognized argument")
            || lower.starts_with("invalid")
            // A version banner has a number in it. Without this, a tool that answers a flag it does not
            // understand with a sentence (`Invalid general control name: rsion`) has that sentence
            // reported as its version — worse than reporting no version, because it reads as real.
            || !line.chars().any(|c| c.is_ascii_digit())
        {
            continue;
        }
        return line.chars().take(120).collect();
    }
    String::new()
}

fn installer_command(kind: &str, pkg: &str) -> Option<String> {
    match kind {
        "apt" => Some(format!(
            "DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq {pkg}"
        )),
        "pipx" => Some(format!("pipx install --force {pkg}")),
        "go" => Some(format!("GOBIN=/usr/local/bin go install {pkg}@latest")),
        "cargo" => Some(format!("cargo install --locked {pkg}")),
        "npm" => Some(format!("npm install -g {pkg}")),
        "gem" => Some(format!("gem install --no-document {pkg}")),
        "docker" => Some(format!("docker pull {pkg}")),
        "brew" => Some(format!("brew install {pkg}")),
        // A cask is an application bundle, not a formula; `brew install` alone
        // misses it, and the error reads as if the tool does not exist.
        "brew-cask" => Some(format!("brew install --cask {pkg}")),
        "winget" => Some(format!(
            "winget install --exact --id {pkg} --accept-package-agreements --accept-source-agreements"
        )),
        // `extras/<app>` needs that bucket added once. Scoop does not add it on
        // demand, and its "couldn't find manifest" does not say which bucket is
        // missing — so the recipe adds it. Adding one already present exits
        // non-zero, which is why the two are sequenced and not chained: the
        // install must run either way. The separator is the host shell's, known
        // since the Windows work in #165.
        "scoop" => Some(match pkg.split_once('/') {
            Some((bucket, _)) => {
                let sep = if crate::hostcmd::shell().posix { ";" } else { "&" };
                format!("scoop bucket add {bucket}{sep} scoop install {pkg}")
            }
            None => format!("scoop install {pkg}"),
        }),
        // A single-file PoC published on GitHub has no package index to
        // install from: `pipx` wants a `pyproject.toml` these repositories do
        // not carry, and `apt` has never heard of a CVE that is three days
        // old. Clone it and drop an executable shim on PATH, so the rest of
        // the toolbox — which only ever asks `which <binary>` — treats it
        // like any other tool.
        //
        // `pkg` is `<clone-url> <entrypoint> <shim-name>`. A malformed recipe
        // yields `None` and the caller moves to the next installer, which is
        // the same thing an unknown kind does.
        "git" => {
            let mut parts = pkg.split_whitespace();
            let (url, entry, bin) = (parts.next()?, parts.next()?, parts.next()?);
            Some(format!(
                "mkdir -p {GIT_TOOLS_DIR} && rm -rf {GIT_TOOLS_DIR}/{bin} && \
                 git clone --depth 1 {url} {GIT_TOOLS_DIR}/{bin} && \
                 printf '#!/bin/sh\\nexec python3 {GIT_TOOLS_DIR}/{bin}/{entry} \"$@\"\\n' \
                   > /usr/local/bin/{bin} && \
                 chmod +x /usr/local/bin/{bin}"
            ))
        }
        _ => None,
    }
}

/// Where `git`-installed tools are cloned. One directory per shim name, so a
/// reinstall replaces exactly that tool and nothing else.
const GIT_TOOLS_DIR: &str = "/opt/ns-tools";

/// The toolchain a package installer needs in order to run at all, and the
/// Debian packages that provide it.
///
/// `go install …` is useless on an image without Go. A Kali container is a
/// throwaway: if provisioning is allowed there, installing the toolchain is as
/// allowed as installing the tool, and refusing to is how a run ends with
/// `sh: 1: go: not found` after announcing it auto-installs tools.
///
/// The CA store is NOT bundled here on purpose — see [`ensure_ca_certs`]. This
/// bootstrap is skipped once the toolchain binary exists, and a container that
/// has `go` but no CA store is exactly the case that needs the certificates.
fn toolchain_for(kind: &str) -> Option<(&'static str, &'static str)> {
    match kind {
        "go" => Some(("go", "golang-go")),
        "pipx" => Some(("pipx", "pipx")),
        "cargo" => Some(("cargo", "cargo")),
        "npm" => Some(("npm", "npm")),
        "gem" => Some(("gem", "ruby")),
        // The clone needs `git`; the shim it writes runs `python3`.
        "git" => Some(("git", "git python3")),
        _ => None,
    }
}

/// How to add a missing toolchain here.
///
/// This used to be `apt-get install golang-go` wherever it ran, so a Mac
/// without Go answered a Go recipe by failing to find apt — the recipe was
/// fine and the bootstrap was the thing that could not run. Debian package
/// names are not reused off Debian: `golang-go` is `go` to Homebrew.
fn toolchain_install(kind: &str, in_sandbox: bool) -> Option<String> {
    toolchain_install_on(kind, host(), in_sandbox)
}

fn toolchain_install_on(kind: &str, on: Host, in_sandbox: bool) -> Option<String> {
    let debian = toolchain_for(kind)?.1;
    if in_sandbox {
        return installer_command("apt", debian);
    }
    match on {
        Host::Debian => installer_command("apt", debian),
        Host::MacOS => installer_command(
            "brew",
            match kind {
                "go" => "go",
                "pipx" => "pipx",
                "cargo" => "rust",
                "npm" => "node",
                "gem" => "ruby",
                "git" => "git python3",
                _ => return None,
            },
        ),
        // Nothing is assumed about a package manager that may not be there.
        Host::Windows | Host::OtherUnix => None,
    }
}

/// Make sure the container can verify TLS at all.
///
/// `kalilinux/kali-rolling` ships without a CA store, so every package
/// manager that fetches over HTTPS dies on
/// `x509: certificate signed by unknown authority` — a failure that reads like
/// a broken package name and is not one.
///
/// This is deliberately separate from [`toolchain_for`]. Bundling the
/// certificates into the toolchain bootstrap looked right and was wrong: that
/// bootstrap only runs when the toolchain binary is MISSING, so a container
/// where a previous attempt had already installed `go` skipped it entirely and
/// kept failing every fetch. Observed in run ns-1796482767, where the error
/// moved from `code 127: go: not found` to `code 1: x509: …` and stayed.
///
/// A precondition for installing anything is checked on its own, not as a
/// side-effect of installing something else.
async fn ensure_ca_certs(sb: &Sandbox) {
    static DONE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if DONE.swap(true, std::sync::atomic::Ordering::SeqCst) {
        return;
    }
    // /etc/ssl/certs/ca-certificates.crt is what OpenSSL and Go both read.
    if sb.exec("test -s /etc/ssl/certs/ca-certificates.crt").await.map(|o| o.code == 0).unwrap_or(false) {
        return;
    }
    if let Some(cmd) = installer_command("apt", "ca-certificates") {
        let _ = sb.exec(&cmd).await;
        let _ = sb.exec("update-ca-certificates").await;
    }
}

/// Let apt keep the `.deb` files it downloads, so the cache volume mounted at
/// `/var/cache/apt/archives` is worth having.
///
/// Debian's container images ship `/etc/apt/apt.conf.d/docker-clean`, a
/// post-invoke hook that deletes every downloaded package the moment it is
/// installed. With it in place the archive volume stays empty and each run
/// re-downloads the same ~200 MB of toolchain. Removing it is a change to the
/// container's own config and never runs on the host — which is why this takes
/// a `&Sandbox` rather than going through `run_shell`.
async fn enable_apt_cache(sb: &Sandbox) {
    static DONE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if DONE.swap(true, std::sync::atomic::Ordering::SeqCst) {
        return;
    }
    let _ = sb
        .exec(
            "rm -f /etc/apt/apt.conf.d/docker-clean; \
             printf 'Binary::apt::APT::Keep-Downloaded-Packages \"true\";\\n' \
               > /etc/apt/apt.conf.d/99neurosploit-keep-cache",
        )
        .await;
}

/// Is `binary` on PATH, in the sandbox when there is one and on this host
/// otherwise?
async fn have(binary: &str, sandbox: Option<&Sandbox>) -> Result<bool, String> {
    match sandbox {
        Some(sb) => Ok(sb.exec(&format!("command -v {}", shell_quote(binary))).await?.code == 0),
        None => Ok(host_has(binary).await),
    }
}

async fn run_shell(command: &str, timeout_secs: u64, sandbox: Option<&Sandbox>) -> Result<(i32, String, String, bool), String> {
    if let Some(sb) = sandbox {
        let out = sb.exec(command).await?;
        return Ok((out.code, out.stdout, out.stderr, out.timed_out));
    }
    let sh = crate::hostcmd::shell();
    let fut = crate::hostcmd::tokio_shell_command(command).kill_on_drop(true).output();
    match tokio::time::timeout(Duration::from_secs(timeout_secs), fut).await {
        Ok(Ok(out)) => Ok((
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stdout).to_string(),
            String::from_utf8_lossy(&out.stderr).to_string(),
            false,
        )),
        // A recipe written for sh cannot run under cmd. Say that, rather than handing back a spawn
        // error that reads as though the tool itself were missing.
        Ok(Err(e)) => Err(if sh.posix { format!("spawn failed: {e}") } else { format!("{e} — {}", sh.why_not_posix()) }),
        Err(_) => Ok((124, String::new(), format!("timed out after {timeout_secs}s"), true)),
    }
}

fn clip(s: String) -> String {
    // Head+tail, UTF-8 safe. `OUTPUT_CAP` is overridable for operators who
    // need the whole scanner dump; the default is deliberately generous.
    crate::limits::clip(&s, crate::limits::env_cap("NEUROSPLOIT_CMD_CAP", OUTPUT_CAP))
}

/// Every placeholder name the catalog's `usage` templates use: 115 `{target}`,
/// 66 `{host}`, 15 `{user}`, 14 `{password}`, 12 `{domain}`, 1 `{url}`.
/// `target`/`host`/`url` are filled from the engagement; the rest must come
/// from the caller, and a leftover one of those is a real error.
const PLACEHOLDERS: &[&str] = &["target", "host", "url", "user", "password", "domain"];

fn substitute(template: &str, target: &str) -> Result<String, String> {
    let host = if target.trim().is_empty() {
        String::new()
    } else {
        crate::scope::host_of(target)
    };
    let needs_target = template.contains("{target}") || template.contains("{host}") || template.contains("{url}");
    if needs_target && target.trim().is_empty() {
        return Err("this tool needs a target (use --target or pass concrete args)".into());
    }
    let out = template
        .replace("{target}", target)
        .replace("{host}", &host)
        .replace("{url}", target);
    // Only a NAME from the catalog's own vocabulary is an unresolved
    // placeholder. Rejecting every `{` rejected the most ordinary thing anyone
    // asks curl for — run ns-1796740423:
    //
    //   curl failed: unresolved placeholder in command:
    //     -s -o /dev/null -w '%{http_code}\n' -X GET https://.../api/v1/status
    //
    // The harness's own recon passes that exact format string. It did it and
    // forbade the model from doing it. A brace that is not one of these six is
    // a format string or a JSON literal the tool wants.
    if let Some(name) = PLACEHOLDERS.iter().find(|n| out.contains(&format!("{{{n}}}"))) {
        return Err(format!(
            "unresolved placeholder `{{{name}}}` in command: {out}\n\
             Pass a concrete value for it in the args."
        ));
    }
    Ok(out)
}

/// Hosts the model named in its OWN argument string, checked against the
/// engagement scope.
///
/// `scope_allows` reads the engagement target, which the operator chose. It
/// says nothing about the arguments, and the arguments are where a model puts
/// a URL it read somewhere — a `Sitemap:` line in robots.txt, a git remote in
/// .git/config, a `servers[].url` in an OpenAPI document. Those are written by
/// whoever controls the target, and they routinely name other people's hosts.
/// Until this check existed, naming one was enough to have it fetched.
fn scope_allows_args(scope: Option<&ScopePolicy>, args: &str) -> Result<(), String> {
    let Some(scope) = scope else { return Ok(()) };
    if scope.hard.is_empty() || args.trim().is_empty() {
        return Ok(());
    }
    // Split on commas as well as whitespace: httpx, nuclei and others take a
    // comma-separated target list, and run ns-1796741749 refused a legitimate
    // one — `https://evidelo.com.br,https://www.evidelo.com.br` is a single
    // whitespace token, so `host_of` read the host as "evidelo.com.br,https"
    // and nothing in it could ever be in scope.
    for tok in args.split([' ', '\t', '\n', ',']) {
        let tok = tok.trim_matches(|c| matches!(c, '"' | '\'' | '(' | ')'));
        if !(tok.starts_with("http://") || tok.starts_with("https://")) {
            continue;
        }
        if !scope.in_hard_scope(tok) {
            return Err(format!(
                "argument names '{}', which is outside the engagement's hard scope — \
                 a URL read out of a file or a page is not an authorization",
                crate::scope::host_of(tok)
            ));
        }
    }
    Ok(())
}

/// Shell constructs allowed in a model-written argument string.
///
/// The catalog's own usage lines pipe (`echo {host} | gau`), so a blanket ban
/// on `|` would reject idiomatic calls. Everything else that turns one command
/// into two is refused, and each side of a pipe must be a catalog binary or a
/// plain text filter — otherwise `… | sh` is a command injection wearing a
/// pipe, and the bodies that reach the model now include files written by the
/// target.
fn args_shell_allowed(args: &str) -> Result<(), String> {
    for bad in [";", "&&", "||", "`", "$(", ">", "<", "\n", "\r"] {
        if args.contains(bad) {
            return Err(format!("argument contains `{bad}`, which would start a second command"));
        }
    }
    if args.trim_end().ends_with('&') {
        return Err("argument backgrounds the command with `&`".into());
    }
    const FILTERS: &[&str] = &[
        "echo", "printf", "cat", "sort", "uniq", "head", "tail", "grep", "egrep",
        "cut", "tr", "sed", "awk", "wc", "tee", "jq", "xargs", "rev", "tac",
    ];
    for seg in args.split('|').skip(1) {
        let Some(bin) = seg.split_whitespace().next() else {
            return Err("argument pipes into nothing".into());
        };
        let bin = bin.rsplit('/').next().unwrap_or(bin).to_ascii_lowercase();
        if !FILTERS.contains(&bin.as_str()) && find(&bin).is_none() {
            return Err(format!(
                "argument pipes into `{bin}`, which is neither a catalog tool nor a text filter"
            ));
        }
    }
    Ok(())
}

fn scope_allows(scope: Option<&ScopePolicy>, target: &str) -> Result<(), String> {
    let Some(scope) = scope else { return Ok(()) };
    if scope.hard.is_empty() || target.trim().is_empty() {
        return Ok(());
    }
    let probe = if target.contains("://") {
        target.to_string()
    } else {
        format!("https://{}", target.trim())
    };
    if !scope.in_hard_scope(&probe) {
        return Err(format!("target '{target}' is outside the engagement's hard scope"));
    }
    Ok(())
}

fn audit(cfg: &ToolRunConfig, run: &ToolRun) {
    let dir = cfg
        .audit_dir
        .clone()
        .or_else(|| std::env::var_os("NEUROSPLOIT_TOOLBOX_DIR").map(PathBuf::from))
        .unwrap_or_else(|| {
            std::env::current_dir()
                .unwrap_or_else(|_| PathBuf::from("."))
                .join(".neurosploit")
                .join("toolbox")
        });
    let _ = std::fs::create_dir_all(&dir);
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);
    let rec = json!({
        "ts": ts,
        "tool": run.tool,
        "command": run.command,
        "target": run.target,
        "code": run.code,
        "timed_out": run.timed_out,
        "duration_ms": run.duration_ms,
        "stdout_len": run.stdout.len(),
        "stderr_len": run.stderr.len(),
    });
    let path = dir.join("toolbox-audit.jsonl");
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(Path::new(&path)) {
        let _ = writeln!(f, "{rec}");
    }
}

/// Serializes provisioning across concurrent workers.
///
/// Every worker shares one container, and apt/dpkg are not re-entrant: a
/// second `apt-get install` while the first holds the frontend lock does not
/// wait, it fails with code 100. The gate is process-wide because the
/// contention is container-wide.
fn install_gate() -> &'static tokio::sync::Mutex<()> {
    static GATE: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
    GATE.get_or_init(|| tokio::sync::Mutex::new(()))
}

/// Detect a tool and (when allowed) provision it. Returns whether it is now
/// available.
pub async fn ensure_installed(
    spec: &ToolSpec,
    cfg: &ToolRunConfig,
    sandbox: Option<&Sandbox>,
) -> Result<(bool, bool), String> {
    if have(&spec.binary, sandbox).await? {
        return Ok((true, false));
    }
    if !cfg.provision {
        return Ok((false, false));
    }

    // apt and dpkg hold machine-wide locks, and the reactive engine runs four
    // workers inside ONE container. Four of them reaching this point together
    // produced, in run ns-1796740423:
    //
    //   go is not installed and `golang-go` could not be added:
    //     E: Unable to lock directory /var/lib/apt/lists/
    //   apt install failed (code 100):
    //     E: Unable to acquire the dpkg frontend lock
    //
    // Four of the first five rounds died there, and the workers fell back to
    // reasoning without tools. Installation is serialized run-wide — it is
    // I/O-bound setup, not the work, so nothing is lost by queueing it.
    let _gate = install_gate().lock().await;

    // Another worker may have installed it while we waited for the gate; that
    // is the common case once several workers want the same tool.
    if have(&spec.binary, sandbox).await? {
        return Ok((true, false));
    }

    if let Some(sb) = sandbox {
        enable_apt_cache(sb).await;
        ensure_ca_certs(sb).await;
    }
    let mut last_err = String::new();
    let in_sandbox = sandbox.is_some();
    let recipes = usable_installers(spec, in_sandbox);
    if recipes.is_empty() && !spec.install.is_empty() {
        return Err(format!("could not provision '{}': {}", spec.id, install_hint(spec, in_sandbox)));
    }
    for (kind, pkg) in recipes {
        let Some(cmd) = installer_command(kind, pkg) else { continue };
        // Bootstrap the toolchain this recipe runs on, if the host lacks it.
        if let Some((bin, _)) = toolchain_for(kind) {
            if !have(bin, sandbox).await? {
                let Some(boot) = toolchain_install(kind, in_sandbox) else {
                    last_err = format!("{kind} is not installed, and this host has no catalog recipe for it");
                    continue;
                };
                let (c, o, e, t) = run_shell(&boot, INSTALL_TIMEOUT, sandbox).await?;
                if c != 0 || t || !have(bin, sandbox).await? {
                    // Named by toolchain, not by Debian package: off Debian the
                    // package is called something else, and a message quoting
                    // `golang-go` on a Mac sends the reader looking for it.
                    last_err = format!(
                        "{kind} is not installed and `{bin}` could not be added: {}",
                        if t { "timed out".into() } else { e.lines().last().unwrap_or(&o).trim().to_string() }
                    );
                    continue;
                }
            }
        }
        let (code, out, err, timed) = run_shell(&cmd, INSTALL_TIMEOUT, sandbox).await?;
        if code == 0 && !timed {
            if have(&spec.binary, sandbox).await? {
                return Ok((true, true));
            }
            last_err = format!("{kind} install succeeded but `{}` is still not on PATH", spec.binary);
        } else {
            last_err = format!(
                "{kind} install failed (code {code}): {}",
                err.lines().last().unwrap_or(&out).trim()
            );
        }
    }
    if last_err.is_empty() {
        last_err = install_hint(spec, in_sandbox);
    }
    Err(format!("could not provision '{}': {last_err}", spec.id))
}

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Check availability + version without running a scan.
pub async fn check(spec: &ToolSpec, cfg: &ToolRunConfig) -> Result<ToolCheck, String> {
    let sb = sandbox_for(cfg)?;
    if let Some(s) = &sb {
        s.ensure().await?;
    }
    let installed = if let Some(s) = &sb {
        s.exec(&format!("command -v {}", shell_quote(&spec.binary)))
            .await?
            .code
            == 0
    } else {
        host_has(&spec.binary).await
    };
    // The version banner.
    //
    // Inside a sandbox the shell is certain, so the old pipeline is kept. On the host it is not: `head`
    // is not a program on Windows and a pipe is not syntax in cmd, so the program is run directly and the
    // first line is taken in Rust. Three spellings are tried because a Go tool answers `-version`, a
    // Python one often answers only `-V`, and a banner on stderr is still a banner — a tool that is
    // plainly installed must not be reported with no version because it dislikes a flag.
    let mut version = String::new();
    if installed {
        if let Some(sandbox) = sb.as_ref() {
            let cmd = format!("{} --version 2>&1 | head -n 1", shell_quote(&spec.binary));
            if let Ok((_, out, _, _)) = run_shell(&cmd, 8, Some(sandbox)).await {
                version = out.trim().chars().take(160).collect();
            }
        } else {
            version = host_version(&spec.binary).await;
        }
    }
    Ok(ToolCheck {
        tool: spec.id.clone(),
        name: spec.name.clone(),
        binary: spec.binary.clone(),
        category: spec.category.clone(),
        installed,
        version,
        install_hint: install_hint(spec, sb.is_some()),
        intrusive: spec.intrusive,
        requires_root: spec.requires_root,
    })
}

/// Install a tool explicitly (operator asked for it).
pub async fn install(spec: &ToolSpec, cfg: &ToolRunConfig) -> Result<(bool, String), String> {
    let sb = sandbox_for(cfg)?;
    if let Some(s) = &sb {
        s.ensure().await?;
    }
    let sb_present = sb.is_some();
    let mut cfg = cfg.clone();
    cfg.provision = true;
    match ensure_installed(spec, &cfg, sb.as_ref()).await {
        Ok((true, _)) => {
            let chk = check(spec, &cfg).await?;
            Ok((true, chk.version))
        }
        Ok((false, _)) => Err(install_hint(spec, sb_present)),
        Err(e) => Err(e),
    }
}

/// The exact command `run` would execute, without running it. Used to key the
/// cross-worker tool-result cache so two workers choosing the same tool+args+
/// target reuse one execution instead of paying for it twice.
/// Resolve a model-written tool call against the catalog. Shell-style names
/// (`Bash`, `shell`, `run`, ...) are accepted only when the command is a single
/// catalog binary with simple arguments; pipelines/redirects/chaining are
/// refused, so a recovered call cannot turn into arbitrary `sh -c`.
pub fn resolve_text_call(name: &str, args: &str) -> Option<(String, String)> {
    let name = name.trim();
    let name = name.rsplit('/').next().unwrap_or(name).to_ascii_lowercase();
    let args = args.trim();
    if name.is_empty() || !shell_safe(args) {
        return None;
    }
    if find(&name).is_some() {
        return Some((name, args.to_string()));
    }
    if !matches!(name.as_str(), "bash" | "shell" | "sh" | "command" | "exec" | "run" | "terminal" | "cmd") {
        return None;
    }
    let mut parts = args.splitn(2, char::is_whitespace);
    let bin = parts.next()?.trim();
    let rest = parts.next().unwrap_or("").trim();
    if bin.is_empty() || !shell_safe(rest) {
        return None;
    }
    let id = bin.rsplit('/').next()?.to_ascii_lowercase();
    if find(&id).is_some() {
        Some((id, rest.to_string()))
    } else {
        None
    }
}

fn shell_safe(args: &str) -> bool {
    !args.contains(';')
        && !args.contains('|')
        && !args.contains('`')
        && !args.contains("$(")
        && !args.contains('>')
        && !args.contains('<')
        && !args.contains('\n')
        && !args.contains("&&")
        && !args.trim_end().ends_with('&')
}

pub fn preview_command(tool_id: &str, args: Option<&str>, target: &str) -> Result<String, String> {
    let spec = find(tool_id).ok_or_else(|| format!("unknown tool '{tool_id}'"))?;
    build_command(spec, args, target)
}

/// Drop the binary name when the model already wrote it.
///
/// The protocol asks for flags, and the model sends the whole command —
/// `{"tool":"crt_sh","args":"curl -s -i https://…"}`. Prepending the binary
/// then produced `curl curl -s -i https://…`, where the first `curl` is a
/// hostname: run ns-1796789239 logged seven "Could not resolve host: curl".
/// curl carried on with the real URL and exited 0, so nothing failed loudly —
/// the command in the audit log was simply not the command that was meant.
fn strip_leading_binary<'a>(args: &'a str, spec: &ToolSpec) -> &'a str {
    let rest = args.trim_start();
    let first = rest.split_whitespace().next().unwrap_or("");
    // Either the binary (`curl`) or the catalog id the model was calling
    // (`crt_sh`), which is what it writes when the two differ.
    let dup = !first.is_empty()
        && (first == spec.binary
            || first == spec.id
            || std::path::Path::new(first).file_name().and_then(|f| f.to_str()) == Some(spec.binary.as_str()));
    if dup {
        rest[first.len()..].trim_start()
    } else {
        rest
    }
}

fn build_command(spec: &ToolSpec, args: Option<&str>, target: &str) -> Result<String, String> {
    match args.map(|a| a.trim()).filter(|a| !a.is_empty()) {
        Some(a) => {
            let a = substitute(a, target)?;
            let a = strip_leading_binary(&a, spec);
            let mut cmd = format!("{} {}", spec.binary, a);
            // Convenience: a bare flag list (e.g. "-Pn -p 443") plus --target
            // appends the target. A full command (contains "://" or the target)
            // is left untouched.
            if !target.trim().is_empty() && !a.contains("://") && !a.contains(target) {
                cmd.push(' ');
                cmd.push_str(target);
            }
            Ok(cmd)
        }
        None => substitute(&spec.usage, target),
    }
}

/// Run a catalog tool.
/// The message a model gets back when it names a tool that does not exist.
///
/// This string is fed straight back into an agentic loop whose ONLY output
/// channel is `{"tool": …}`. It used to end with "try `neurosploit tools
/// search <id>`" — operator advice, which a model in that loop can only act on
/// by calling a tool named `neurosploit` with args `tools search <id>`. It did
/// exactly that: one run spent 18 of its 60 tool calls on `neurosploit`,
/// `tools` and `neurosploit` again, executing nothing. Suggest real catalog
/// ids instead, and say what to do when none of them fit.
pub(crate) fn unknown_tool(tool_id: &str) -> String {
    let near: Vec<String> = crate::toolbox::catalog::search(tool_id)
        .into_iter()
        .map(|t| t.id.to_string())
        .take(5)
        .collect();
    if near.is_empty() {
        format!(
            "unknown tool '{tool_id}' — it is not in the catalog. Call one of the ids listed in \
             TOOLBOX CATALOG above, or finish with {{\"action\":\"done\",...}} if none of them fit."
        )
    } else {
        format!(
            "unknown tool '{tool_id}' — it is not in the catalog. Closest ids that do exist: {}. \
             Call one of those, or finish with {{\"action\":\"done\",...}}.",
            near.join(", ")
        )
    }
}

pub async fn run(
    tool_id: &str,
    args: Option<&str>,
    target: &str,
    cfg: &ToolRunConfig,
) -> Result<ToolRun, String> {
    let spec = find(tool_id).ok_or_else(|| unknown_tool(tool_id))?;
    scope_allows(cfg.scope.as_ref(), target)?;
    // The target is the operator's choice; the arguments are the model's. Both
    // are checked, because only one of them was ever authorized by a human.
    if let Some(a) = args.map(str::trim).filter(|a| !a.is_empty()) {
        args_shell_allowed(a)?;
        scope_allows_args(cfg.scope.as_ref(), a)?;
    }

    let cmd = build_command(spec, args, target)?;
    if let Some(c) = cfg.constraints.check_command(&cmd) {
        return Err(format!("operator constraint blocked this command: {}", c.text));
    }

    let sb = sandbox_for(cfg)?;
    if let Some(s) = &sb {
        s.ensure().await?;
    }
    let (installed, provisioned) = ensure_installed(spec, cfg, sb.as_ref()).await?;
    if !installed {
        return Err(format!(
            "tool '{}' is not installed — {} (or pass --provision)",
            spec.id,
            install_hint(spec, sb.is_some())
        ));
    }

    let started = Instant::now();
    let timeout = cfg.timeout_secs.unwrap_or(DEFAULT_TIMEOUT).max(1);
    let (code, stdout, stderr, timed_out) = run_shell(&cmd, timeout, sb.as_ref()).await?;
    let run = ToolRun {
        tool: spec.id.clone(),
        name: spec.name.clone(),
        category: spec.category.clone(),
        command: cmd,
        target: target.to_string(),
        installed,
        provisioned,
        code,
        timed_out,
        duration_ms: started.elapsed().as_millis(),
        stdout: clip(stdout),
        stderr: clip(stderr),
    };
    // Record this tool/command as a worker activity step when a run context is
    // bound (reactive worker); standalone `tools run` has no context and no-ops.
    crate::activity::record_step(
        &run.tool,
        &run.command,
        &format!("{}\n{}", run.stdout, run.stderr),
        run.code,
        !run.timed_out && run.code == 0,
    );
    audit(cfg, &run);
    Ok(run)
}

/// Run a command the model wrote itself, inside the engagement sandbox.
///
/// The catalog answers "which of these 240 tools do you want"; this answers
/// "what do you want to type". An operator driving a shell writes
/// `ffuf -w list -u .../FUZZ | grep -v 302`, and when a binary is missing they
/// install it and carry on. A worker that can only name a catalog ID cannot do
/// either: one run spent 211 of its 292 rounds on `tool '...' is not installed`
/// and fell back to `curl` every time, which is how a run ends with nine
/// TLS/DNS findings and no exploitation.
///
/// What still applies, because it is what makes this a scoped engagement and
/// not a free shell:
///
///   * the hard scope, over every URL in the command, exactly as it is applied
///     to a catalog tool's arguments -- a host read off a page is not an
///     authorization,
///   * the operator's constraints, checked against the command text,
///   * the sandbox: without a container there is nowhere disposable to run
///     this, and the operator's own machine is not that place.
///
/// What deliberately does NOT apply is [`args_shell_allowed`]. Pipes, loops and
/// redirection are the point here; restricting them is what the catalog path is
/// for.
pub async fn run_command(command: &str, cfg: &ToolRunConfig) -> Result<ToolRun, String> {
    let command = command.trim();
    if command.is_empty() {
        return Err("empty command".into());
    }
    scope_allows_args(cfg.scope.as_ref(), command)?;
    if let Some(c) = cfg.constraints.check_command(command) {
        return Err(format!("operator constraint blocked this command: {}", c.text));
    }
    let sb = sandbox_for(cfg)?.ok_or_else(|| {
        "a shell command needs the sandbox; this run has none, so use a TOOL CATALOG id instead"
            .to_string()
    })?;
    sb.ensure().await?;

    let started = Instant::now();
    let timeout = cfg.timeout_secs.unwrap_or(DEFAULT_TIMEOUT).max(1);
    let (code, stdout, stderr, timed_out) = run_shell(command, timeout, Some(&sb)).await?;
    let run = ToolRun {
        tool: "sh".into(),
        name: "shell".into(),
        category: "shell".into(),
        command: command.to_string(),
        target: String::new(),
        installed: true,
        provisioned: false,
        code,
        timed_out,
        duration_ms: started.elapsed().as_millis(),
        stdout: clip(stdout),
        stderr: clip(stderr),
    };
    crate::activity::record_step(
        &run.tool,
        &run.command,
        &format!("{}\n{}", run.stdout, run.stderr),
        run.code,
        !run.timed_out && run.code == 0,
    );
    audit(cfg, &run);
    Ok(run)
}

/// Names the worker may use for the shell instead of a catalog ID.
pub fn is_shell_tool(id: &str) -> bool {
    matches!(id.trim().to_ascii_lowercase().as_str(), "sh" | "bash" | "shell" | "exec" | "cmd")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn substitution_handles_targets() {
        assert_eq!(substitute("nmap {target}", "https://example.com").unwrap(), "nmap https://example.com");
        assert_eq!(substitute("nmap {host}", "https://example.com:8443/x").unwrap(), "nmap example.com");
        assert!(substitute("nmap {target}", "").is_err());
        assert!(substitute("hydra {user}", "10.0.0.5").is_err());
    }

    #[test]
    fn install_hints_and_commands() {
        let nmap = find("nmap").unwrap();
        assert!(install_hint(nmap, true).contains("nmap"));
        assert!(installer_command("apt", "nmap").unwrap().contains("apt-get"));
        assert!(installer_command("go", "github.com/x/y").unwrap().contains("go install"));
    }

    #[test]
    fn a_single_file_poc_installs_from_its_repository() {
        // A CVE PoC published three days ago is on GitHub and nowhere else:
        // no apt package, and no `pyproject.toml` for pipx to build.
        let c = installer_command("git", "https://github.com/u/r poc.py ns-poc").unwrap();
        assert!(c.contains("git clone --depth 1 https://github.com/u/r"), "{c}");
        assert!(c.contains("/usr/local/bin/ns-poc"), "shim must land on PATH: {c}");
        assert!(c.contains("poc.py"), "shim must run the entrypoint: {c}");
        assert!(c.contains("chmod +x"), "{c}");
    }

    #[test]
    fn a_malformed_git_recipe_installs_nothing() {
        // Rather than clone into a path built from half a recipe.
        assert!(installer_command("git", "https://github.com/u/r").is_none());
        assert!(installer_command("git", "").is_none());
    }

    #[test]
    fn the_new_iis_pocs_are_reachable_and_name_their_entrypoint() {
        for (id, entry) in [
            ("nemesiis_verify", "verify_only.py"),
            ("nemesiis_rce", "nemesiis_rce.py"),
            ("iis2bleed", "iis2bleed.py"),
        ] {
            let spec = find(id).unwrap_or_else(|| panic!("{id} is not in the catalog"));
            let recipe = spec.install.get("git").unwrap_or_else(|| panic!("{id} has no git recipe"));
            assert!(recipe.contains(entry), "{id}: recipe does not name {entry}");
            assert!(
                installer_command("git", recipe).is_some(),
                "{id}: recipe is malformed — `<url> <entrypoint> <shim>`"
            );
            assert!(spec.intrusive, "{id}: a CVE PoC is intrusive");
        }
    }

    #[tokio::test]
    async fn unknown_tool_is_an_error() {
        let cfg = ToolRunConfig::default();
        assert!(run("__nope__", None, "", &cfg).await.is_err());
    }

    #[test]
    fn resolves_shell_style_calls_to_catalog_tools() {
        assert_eq!(resolve_text_call("Bash", "curl -s http://t"), Some(("curl".into(), "-s http://t".into())));
        assert_eq!(resolve_text_call("/usr/bin/curl", "-s http://t"), Some(("curl".into(), "-s http://t".into())));
        assert_eq!(resolve_text_call("nmap", "-Pn 10.0.0.1"), Some(("nmap".into(), "-Pn 10.0.0.1".into())));
    }

    #[test]
    fn refuses_shell_chaining_and_unknown_binaries() {
        assert!(resolve_text_call("Bash", "curl http://t; rm -rf /").is_none());
        assert!(resolve_text_call("Bash", "curl http://t | sh").is_none());
        assert!(resolve_text_call("Bash", "cd /tmp && curl http://t").is_none());
        assert!(resolve_text_call("Bash", "not-a-real-tool --x").is_none());
    }
}

/// The model's arguments are checked, not just the operator's target.
///
/// `run()` used to call `scope_allows(cfg.scope, target)` and nothing else, so
/// a URL the model wrote into `args` went to `sh -c` unexamined. That mattered
/// little while the only thing a model saw was recon summaries; it matters now
/// that `disclosure` feeds it the contents of files the TARGET wrote.
/// What run ns-1796740423 against the engagement target exposed: three
/// defects that only appear when four workers share one container.
#[cfg(test)]
mod concurrent_provisioning_tests {
    use super::*;

    #[test]
    fn curl_can_ask_for_the_status_code_it_was_built_to_report() {
        // The exact argument string the run refused.
        let args = "-s -o /dev/null -w '%{http_code}\n' -X GET https://t.test/api/v1/status";
        let out = substitute(args, "https://t.test").expect("a curl format string is not a placeholder");
        assert!(out.contains("%{http_code}"), "{out}");
    }

    #[test]
    fn a_json_literal_is_not_a_placeholder_either() {
        assert!(substitute("-d '{\"a\":1}' {target}", "https://t.test").is_ok());
        assert!(substitute("'{\"query\":\"{__typename}\"}'", "https://t.test").is_ok());
    }

    #[test]
    fn a_real_unresolved_placeholder_is_still_an_error_and_names_itself() {
        let err = substitute("hydra -l {user} -P {password} {target}", "10.0.0.5")
            .expect_err("credentials must still be demanded");
        assert!(err.contains("{user}"), "the error should name which one: {err}");
    }

    #[test]
    fn every_catalog_placeholder_is_in_the_vocabulary() {
        // If a tool's usage gains a new {name}, the check must know about it.
        for t in crate::toolbox::catalog::all() {
            let mut rest = t.usage.as_str();
            while let Some(i) = rest.find('{') {
                rest = &rest[i + 1..];
                let Some(j) = rest.find('}') else { break };
                let name = &rest[..j];
                if !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                    assert!(
                        PLACEHOLDERS.contains(&name),
                        "{}'s usage has {{{name}}}, which substitute() would silently pass through",
                        t.id
                    );
                }
                rest = &rest[j + 1..];
            }
        }
    }

    #[tokio::test]
    async fn provisioning_is_serialized_across_concurrent_callers() {
        // Four callers racing the gate the way four workers race apt. The test
        // asserts the gate is exclusive; without it, apt returns code 100.
        let gate = install_gate();
        let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let peak = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut tasks = Vec::new();
        for _ in 0..4 {
            let (h, pk) = (hits.clone(), peak.clone());
            tasks.push(tokio::spawn(async move {
                let _g = gate.lock().await;
                let n = h.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                pk.fetch_max(n, std::sync::atomic::Ordering::SeqCst);
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                h.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
        assert_eq!(peak.load(std::sync::atomic::Ordering::SeqCst), 1, "two installs ran at once");
    }
}

#[cfg(test)]
mod shell_tests {
    use super::*;

    fn scoped(host: &str) -> ToolRunConfig {
        ToolRunConfig {
            scope: Some(ScopePolicy::for_target(host)),
            sandbox: Some(String::new()),
            ..Default::default()
        }
    }

    #[test]
    fn the_worker_may_say_shell_in_the_words_a_worker_uses() {
        for id in ["sh", "bash", "Shell", "EXEC", "cmd"] {
            assert!(is_shell_tool(id), "{id} should reach the shell");
        }
        for id in ["ffuf", "sqlmap", "shellshock", ""] {
            assert!(!is_shell_tool(id), "{id} is a catalog id, not the shell");
        }
    }

    #[tokio::test]
    async fn a_typed_command_is_still_held_to_the_engagement_scope() {
        // The whole point of the shell is that the model writes the command,
        // which means the model can also write someone else's host into it.
        let err = run_command("curl -s https://cdn.elsewhere.test/x", &scoped("https://example.com"))
            .await
            .expect_err("an out-of-scope URL must not run just because it was typed");
        assert!(err.contains("outside the engagement's hard scope"), "{err}");
        assert!(err.contains("elsewhere.test"), "the error should name the host: {err}");
    }

    #[tokio::test]
    async fn a_typed_command_is_still_held_to_the_operator_constraints() {
        let mut cfg = scoped("https://example.com");
        cfg.constraints = crate::constraints::parse_extraction(
            r#"{"constraints":[{"type":"deny","class":"port-scan","text":"no port scanning"}]}"#,
            "https://example.com",
        );
        let err = run_command("nmap -p- example.com", &cfg)
            .await
            .expect_err("a constraint the operator set applies to typed commands too");
        assert!(err.contains("operator constraint"), "{err}");
    }

    #[tokio::test]
    async fn without_a_sandbox_there_is_nowhere_to_type() {
        let cfg = ToolRunConfig {
            scope: Some(ScopePolicy::for_target("https://example.com")),
            sandbox: None,
            ..Default::default()
        };
        let err = run_command("id", &cfg).await.expect_err("no container, no shell");
        assert!(err.contains("sandbox"), "the error must say why: {err}");
        assert!(err.contains("CATALOG"), "and what to do instead: {err}");
    }

    #[tokio::test]
    async fn an_empty_command_is_not_a_command() {
        assert!(run_command("   ", &scoped("https://example.com")).await.is_err());
    }

    #[test]
    fn a_pipeline_is_allowed_here_even_though_the_catalog_path_refuses_it() {
        // `args_shell_allowed` guards catalog arguments; the shell is the way
        // around it on purpose, so the two must disagree about this string.
        let piped = "ffuf -w w.txt -u https://example.com/FUZZ | grep -v 302 > out.txt";
        assert!(args_shell_allowed(piped).is_err(), "the catalog path still restricts this");
        assert!(
            scope_allows_args(Some(&ScopePolicy::for_target("https://example.com")), piped).is_ok(),
            "and the shell path lets it through once it is in scope"
        );
    }
}

#[cfg(test)]
mod agent_arg_authority_tests {
    use super::*;

    fn only(host: &str) -> ScopePolicy {
        ScopePolicy::for_target(host)
    }

    #[tokio::test]
    async fn a_url_from_a_file_cannot_pull_the_run_off_scope() {
        let cfg = ToolRunConfig { scope: Some(only("https://example.com")), ..Default::default() };
        // Exactly the shape of a `Sitemap:` line pointing at someone else.
        let err = run("curl", Some("-s https://cdn.elsewhere.test/sitemap.xml"), "https://example.com", &cfg)
            .await
            .expect_err("an out-of-scope URL in args must not run");
        assert!(err.contains("outside the engagement's hard scope"), "{err}");
        assert!(err.contains("elsewhere.test"), "the error should name the host: {err}");
    }

    #[test]
    fn an_in_scope_argument_is_untouched() {
        let scope = only("https://example.com");
        assert!(scope_allows_args(Some(&scope), "-s https://example.com/admin").is_ok());
        // A wordlist path is not a URL and is none of this check's business.
        assert!(scope_allows_args(Some(&scope), "-w /usr/share/wordlists/common.txt -t 20").is_ok());
    }

    #[test]
    fn no_scope_configured_means_no_opinion() {
        assert!(scope_allows_args(None, "-s https://anything.test").is_ok());
        assert!(scope_allows_args(Some(&ScopePolicy::default()), "-s https://anything.test").is_ok());
    }

    #[tokio::test]
    async fn a_second_command_in_the_arguments_is_refused() {
        let cfg = ToolRunConfig { scope: Some(only("https://example.com")), ..Default::default() };
        for args in ["-s https://example.com; id", "-s https://example.com && id", "-s $(id)"] {
            let err = run("curl", Some(args), "https://example.com", &cfg)
                .await
                .expect_err("{args} must not run");
            assert!(err.contains("second command") || err.contains("`$(`"), "{args} → {err}");
        }
    }

    #[test]
    fn a_comma_separated_target_list_is_not_off_scope() {
        // httpx/nuclei take `-u a,b`. Run ns-1796741749 refused this exact
        // shape because the whole thing was read as one host.
        let scope = only("https://www.evidelo.com.br");
        let mut s2 = scope;
        s2.allow("evidelo.com.br");
        assert!(
            scope_allows_args(Some(&s2), "-u https://evidelo.com.br,https://www.evidelo.com.br").is_ok(),
            "a legitimate target list was refused"
        );
    }

    #[test]
    fn a_comma_list_hiding_a_foreign_host_is_still_refused() {
        let scope = only("https://example.com");
        let err = scope_allows_args(Some(&scope), "-u https://example.com,https://evil.test")
            .expect_err("splitting on commas must not become a bypass");
        assert!(err.contains("evil.test"), "{err}");
    }

    #[test]
    fn a_pipe_into_a_text_filter_is_still_allowed() {
        // The catalog's own usage lines pipe; rejecting that would break
        // idiomatic calls the harness itself taught the model.
        assert!(args_shell_allowed("echo example.com | gau --threads 20").is_ok());
        assert!(args_shell_allowed("-s https://example.com | grep -i token").is_ok());
    }

    #[test]
    fn a_pipe_into_a_shell_is_not() {
        let err = args_shell_allowed("-s https://example.com | sh").expect_err("pipe to sh");
        assert!(err.contains("neither a catalog tool nor a text filter"), "{err}");
        assert!(args_shell_allowed("-s https://example.com | bash -i").is_err());
    }

    #[test]
    fn redirection_cannot_write_a_file() {
        assert!(args_shell_allowed("-s https://example.com > /etc/cron.d/x").is_err());
        assert!(args_shell_allowed("-s https://example.com < /etc/passwd").is_err());
    }
}

#[cfg(test)]
mod unknown_tool_tests {
    use super::unknown_tool;

    // Run ns-1796480615-www_evidelo_com_br spent 18 of its 60 tool calls on
    // these four names and executed nothing. Rounds 2-4 were induced by the
    // error message for round 1.
    #[test]
    fn the_failure_message_never_suggests_a_shell_command() {
        for id in ["browser_navigate", "neurosploit", "tools", "http_request"] {
            let msg = unknown_tool(id);
            assert!(!msg.contains("neurosploit tools"),
                "'{id}' was told to run a CLI command it can only express as a tool call: {msg}");
            assert!(msg.contains("action\":\"done"),
                "'{id}' was given no way out of the loop: {msg}");
        }
    }

    #[test]
    fn a_near_miss_is_answered_with_ids_that_exist() {
        // The model asked for an HTTP tool by a name we do not have.
        let msg = unknown_tool("httpx_probe");
        assert!(msg.contains("httpx"), "no real id offered: {msg}");
    }

    #[test]
    fn a_name_with_no_relative_still_gets_an_exit() {
        let msg = unknown_tool("zzzz_not_a_tool_at_all");
        assert!(msg.contains("not in the catalog"));
        assert!(msg.contains("action\":\"done"));
    }

    #[test]
    fn the_catalog_block_does_not_teach_a_shell_command_either() {
        let cat = crate::toolbox::agent_catalog("run");
        assert!(!cat.contains("neurosploit tools search"),
            "the catalog tells the model to run a CLI command: {cat}");
        assert!(cat.contains("do not invent an id"));
    }
}

#[cfg(test)]
mod provisioning_tests {
    use super::{installer_command, toolchain_for};
    use crate::toolbox::catalog::find;

    // Run ns-1796480615 inside a Kali container:
    //   httpx  -> "go install failed (code 127): sh: 1: go: not found"
    //   crt_sh -> "install `curl` manually and put it on PATH"
    // Both while the run had announced it auto-installs tools.

    #[test]
    fn every_package_installer_names_the_toolchain_it_needs() {
        for kind in ["go", "pipx", "cargo", "npm", "gem"] {
            let (bin, pkg) = toolchain_for(kind)
                .unwrap_or_else(|| panic!("{kind} can fail with 'not found' and has no bootstrap"));
            assert!(!bin.is_empty() && !pkg.is_empty());
            assert!(installer_command("apt", pkg).is_some(), "{pkg} is not apt-installable");
        }
        // apt and docker are not run through an interpreter of their own.
        assert!(toolchain_for("apt").is_none());
        assert!(toolchain_for("docker").is_none());
    }

    #[test]
    fn go_is_bootstrapped_from_the_distro_package() {
        assert_eq!(toolchain_for("go"), Some(("go", "golang-go")));
    }

    #[test]
    fn the_ca_store_is_not_tied_to_the_toolchain_bootstrap() {
        // Run ns-1796482767: a container where a previous attempt had already
        // installed go skipped the bootstrap (it only runs when the binary is
        // missing) and therefore never got the CA store. The error moved from
        // "code 127: go: not found" to "code 1: x509: certificate signed by
        // unknown authority" and stayed there.
        //
        // A precondition for installing anything is checked on its own.
        for kind in ["go", "pipx", "cargo", "npm", "gem"] {
            let (_, pkgs) = toolchain_for(kind).unwrap();
            assert!(!pkgs.contains("ca-certificates"),
                "{kind} hides the CA store behind a check that is skipped once \
                 the toolchain exists — the exact case that needs it");
        }
        // It is still installable: ensure_ca_certs() uses this recipe.
        assert!(installer_command("apt", "ca-certificates").is_some());
    }

    #[test]
    fn the_tools_that_sent_operators_to_a_shell_now_install_themselves() {
        for id in ["crt_sh", "curl", "wget", "host", "file", "httprobe"] {
            let spec = find(id).unwrap_or_else(|| panic!("{id} left the catalog"));
            assert!(!spec.install.is_empty(),
                "{id} still has no install recipe — in a throwaway container \
                 'install it manually' is not an option the run has");
            for kind in spec.install.keys() {
                assert!(installer_command(kind, "x").is_some(), "{id}: unknown installer '{kind}'");
            }
        }
    }

    #[test]
    fn httpx_still_installs_from_go() {
        let spec = find("httpx").unwrap();
        assert_eq!(spec.install.get("go").map(String::as_str),
            Some("github.com/projectdiscovery/httpx/cmd/httpx"));
    }
}

/// Pinned to the commands a worker really issued in run `ns-1796789239`.
#[cfg(test)]
mod duplicated_binary_tests {
    use super::{find, preview_command};

    #[test]
    fn the_model_writing_the_binary_does_not_double_it() {
        // Verbatim args from that run's activity store, under tool id crt_sh.
        let cmd = preview_command(
            "crt_sh",
            Some("curl -s -i -m 20 https://www.evidelo.com.br/api/"),
            "www.evidelo.com.br",
        )
        .unwrap();
        assert!(!cmd.contains("curl curl"), "doubled binary: {cmd}");
        assert_eq!(cmd, "curl -s -i -m 20 https://www.evidelo.com.br/api/");
    }

    #[test]
    fn the_catalog_id_is_stripped_too_when_it_differs_from_the_binary() {
        let spec = find("crt_sh").expect("crt_sh in catalog");
        assert_eq!(spec.binary, "curl", "test assumes crt_sh runs curl");
        let cmd = preview_command("crt_sh", Some("crt_sh -s https://example.test/"), "example.test").unwrap();
        assert_eq!(cmd, "curl -s https://example.test/");
    }

    #[test]
    fn a_plain_flag_list_is_untouched() {
        let cmd = preview_command("httpx", Some("-status-code -title"), "example.test").unwrap();
        assert_eq!(cmd, "httpx -status-code -title example.test");
    }

    #[test]
    fn an_argument_that_merely_mentions_the_binary_is_kept() {
        // Only a LEADING duplicate is dropped; "curl" as a value stays.
        let cmd = preview_command("httpx", Some("-u https://example.test/curl"), "example.test").unwrap();
        assert_eq!(cmd, "httpx -u https://example.test/curl");
    }
}

#[cfg(test)]
mod host_installers {
    use super::*;

    /// The measured complaint in issue #167: on stock Windows none of the 240
    /// recipes could run, and the console still printed `apt: nmap`.
    #[test]
    fn a_host_is_never_offered_a_package_manager_it_has_not_got() {
        for on in [Host::MacOS, Host::Windows, Host::OtherUnix] {
            let order = installer_order(on, false);
            assert!(!order.contains(&"apt"), "apt offered on {on:?}");
        }
        assert_eq!(installer_order(Host::Debian, false)[0], "apt");
        assert_eq!(installer_order(Host::MacOS, false)[0], "brew");
        assert_eq!(installer_order(Host::Windows, false)[0], "winget");
    }

    /// The shim that recipe writes begins `#!/bin/sh` and lands in
    /// /usr/local/bin. Neither exists on Windows, so offering it there would
    /// report success and leave nothing on PATH.
    #[test]
    fn the_clone_recipe_is_not_offered_to_windows() {
        assert!(!installer_order(Host::Windows, false).contains(&"git"));
        assert!(installer_order(Host::MacOS, false).contains(&"git"));
    }

    /// Inside the container the operator's laptop is irrelevant.
    #[test]
    fn the_sandbox_is_debian_whatever_the_host_is() {
        for on in [Host::Debian, Host::MacOS, Host::Windows, Host::OtherUnix] {
            assert_eq!(installer_order(on, true)[0], "apt", "sandbox order wrong from {on:?}");
        }
    }

    /// nmap is packaged for Debian and for Homebrew and for neither language
    /// toolchain, so it is the case that decides whether this worked.
    #[test]
    fn nmap_installs_on_a_mac_and_says_so() {
        let nmap = find("nmap").unwrap();
        assert_eq!(nmap.install.get("brew").map(String::as_str), Some("nmap"));
        let cmd = installer_command("brew", nmap.install.get("brew").unwrap()).unwrap();
        assert_eq!(cmd, "brew install nmap");
    }

    /// A cask is an application bundle; plain `brew install` does not find one,
    /// and the error reads as if the tool does not exist at all.
    #[test]
    fn a_cask_is_installed_as_a_cask() {
        assert!(installer_command("brew-cask", "metasploit").unwrap().contains("--cask"));
        let msf = find("metasploit").unwrap();
        assert_eq!(msf.install.get("brew-cask").map(String::as_str), Some("metasploit"));
    }

    /// 22 of the catalog's Debian-only tools have no Homebrew package. Saying
    /// nothing runs here is the truth; printing `apt: wpscan` is not.
    #[test]
    fn a_debian_only_tool_admits_it_rather_than_printing_apt() {
        let wpscan = find("wpscan").unwrap();
        assert!(wpscan.install.contains_key("apt"));
        assert!(!wpscan.install.contains_key("brew"), "wpscan gained a brew recipe; pick another case");
        assert!(usable_installers(wpscan, false).is_empty() || host() == Host::Debian);
        if host() != Host::Debian {
            let hint = install_hint(wpscan, false);
            assert!(hint.contains("no installer for this host"), "{hint}");
            assert!(hint.contains("--sandbox"), "{hint}");
            assert!(!hint.contains("apt-get"), "{hint}");
        }
        // In the sandbox the same tool installs normally.
        assert!(install_hint(wpscan, true).contains("apt: wpscan"));
    }

    /// The bootstrap ran `apt-get install golang-go` on every host, so a Mac
    /// answered a Go recipe by failing to find apt.
    #[test]
    fn a_missing_toolchain_is_added_with_the_hosts_own_manager() {
        assert!(toolchain_install_on("go", Host::Debian, false).unwrap().contains("golang-go"));
        let mac = toolchain_install_on("go", Host::MacOS, false).unwrap();
        assert_eq!(mac, "brew install go");
        assert!(toolchain_install_on("cargo", Host::MacOS, false).unwrap().contains("rust"));
        // Nothing is assumed where no manager is known.
        assert!(toolchain_install_on("go", Host::Windows, false).is_none());
        // The sandbox keeps the Debian package.
        assert!(toolchain_install_on("go", Host::MacOS, true).unwrap().contains("golang-go"));
    }
}

#[cfg(test)]
mod windows_recipes {
    use super::super::catalog::all;
    use super::*;

    /// Every winget id in the catalog was taken from an index built from
    /// microsoft/winget-pkgs, so the shape is a guarantee the data kept its
    /// form: `Publisher.Package`, no spaces, never bare.
    #[test]
    fn every_winget_id_is_publisher_dot_package() {
        let mut n = 0;
        for t in all() {
            let Some(id) = t.install.get("winget") else { continue };
            n += 1;
            assert!(id.contains('.'), "{}: `{id}` has no publisher", t.id);
            assert!(!id.contains(' '), "{}: `{id}` has a space", t.id);
            assert!(!id.starts_with('.') && !id.ends_with('.'), "{}: `{id}`", t.id);
        }
        assert!(n >= 25, "only {n} winget ids; the catalog lost data");
    }

    /// nmap is the case that decides it: packaged for Debian, Homebrew, winget
    /// and scoop, and for no language toolchain.
    #[test]
    fn nmap_installs_on_the_three_hosts_with_a_known_manager() {
        let nmap = find("nmap").unwrap();
        assert_eq!(nmap.install.get("winget").map(String::as_str), Some("Insecure.Nmap"));
        assert_eq!(nmap.install.get("scoop").map(String::as_str), Some("nmap"));
        for on in [Host::Debian, Host::MacOS, Host::Windows] {
            let first = installer_order(on, false).iter().find(|k| nmap.install.contains_key(**k));
            assert!(first.is_some(), "nmap has nothing to run on {on:?}");
        }
        // Arch and Fedora get nothing here, and that is the honest answer: no
        // pacman or dnf name is guessed at, so nmap — packaged natively
        // everywhere and by no language toolchain — has no recipe there. The
        // hint says so, and --sandbox still works.
        assert!(installer_order(Host::OtherUnix, false).iter().all(|k| !nmap.install.contains_key(*k)));
    }

    /// An `extras` app is useless without its bucket, and scoop does not add it
    /// on demand — its "couldn't find manifest" does not even name the bucket.
    #[test]
    fn an_extras_app_brings_its_bucket() {
        let c = installer_command("scoop", "extras/ghidra").unwrap();
        assert!(c.contains("scoop bucket add extras"), "{c}");
        assert!(c.contains("scoop install extras/ghidra"), "{c}");
        // A main-bucket app needs none of that.
        assert_eq!(installer_command("scoop", "nmap").unwrap(), "scoop install nmap");
    }

    /// THC-Hydra is not in either registry. `HydraLauncher.Hydra` is a game
    /// launcher and matching the name alone would have picked it up — so the
    /// tool stays honestly unreachable on Windows instead.
    #[test]
    fn a_name_collision_was_not_taken_for_the_tool() {
        let hydra = find("hydra").unwrap();
        assert!(!hydra.install.contains_key("winget"), "hydra must not claim a winget package");
        assert!(!hydra.install.contains_key("scoop"));
        // On a Mac it installs from Homebrew; Windows is where the collision
        // would have done damage, so that is what this checks.
        assert!(installer_order(Host::Windows, false).iter().all(|k| !hydra.install.contains_key(*k)));
    }

    /// Windows is now the reach this claims. Written down so a later edit that
    /// drops the data fails here rather than quietly on someone's laptop.
    #[test]
    fn windows_reaches_what_the_catalog_says_it_does() {
        let reach = all()
            .iter()
            .filter(|t| !installer_order(Host::Windows, false).iter().all(|k| !t.install.contains_key(*k)))
            .count();
        assert!(reach >= 165, "Windows reach fell to {reach}");
    }
}
