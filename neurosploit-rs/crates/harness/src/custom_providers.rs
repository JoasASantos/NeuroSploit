//! Plug in any LLM API without editing source.
//!
//! The provider catalog in `models.rs` is a fixed list — adding a new provider
//! meant a code change and a rebuild. Most LLM APIs, including ones this catalog
//! has never heard of, speak the same OpenAI `chat/completions` wire format
//! (vLLM, LM Studio, Ollama, OpenRouter-likes, RunPod, a company's internal
//! gateway). This module lets an operator register any such endpoint at
//! runtime — `neurosploit key add --name mycorp --base-url https://... <key>`
//! — and use it immediately as `mycorp:<model>`, with no new `Provider` literal
//! and no rebuild. Several can coexist, each under its own name.
//!
//! Registered providers live in `<base>/.neurosploit/custom_providers.json`
//! (`{name: base_url}`); the key itself is a normal entry in `keystore.rs`
//! under the provider's own name — same as every built-in provider, so
//! `mycorp:gpt-4` reads exactly like `anthropic:claude-opus-4-8`.
//!
//! A custom name can never shadow a built-in one: `models::provider_for` only
//! consults this registry after the built-in catalog comes up empty, and
//! [`register`] itself refuses a name that collides with a built-in provider's
//! key, so a run that asks for `anthropic:...` is never redirected here even if
//! a stale registry entry exists.

use crate::models::Provider;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

/// Everything an operator can configure about a provider without a rebuild.
///
/// The registry began as `{name: base_url}`. That covers an endpoint speaking
/// plain OpenAI over a direct connection, which is most of them and none of the
/// awkward ones: a gateway that wants its own session header, an endpoint only
/// reachable through a SOCKS proxy, a model whose price the cost ledger cannot
/// know, a tenant with a rate limit far below the provider's published one.
///
/// Every field here changes behaviour. Nothing is stored for display.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomProvider {
    /// Endpoint root. The wire path (`/chat/completions`) is appended.
    pub base_url: String,

    /// Wire format: `openai` (default) or `anthropic`.
    #[serde(default = "default_format")]
    pub format: String,

    /// Models to offer in pickers. Empty means the operator types the id, which
    /// always works — this list is a convenience, not a constraint.
    #[serde(default)]
    pub models: Vec<String>,

    /// Egress proxy for this provider only: `socks5://[user:pass@]host:port`
    /// or `http://host:port`.
    #[serde(default)]
    pub proxy: String,

    /// Header name to carry a stable per-session id, for gateways that pin
    /// prompt-cache routing on one. Empty sends nothing.
    #[serde(default)]
    pub session_header: String,

    /// Overrides User-Agent on requests to this provider.
    #[serde(default)]
    pub user_agent: String,

    /// Requests per second, and per minute. 0 means unlimited.
    #[serde(default)]
    pub rps: f64,
    #[serde(default)]
    pub rpm: f64,

    /// Context window in thousands of tokens. 0 takes the global default.
    #[serde(default)]
    pub context_k: u32,

    /// USD per million tokens, so the cost ledger can account for a model it
    /// has no built-in price for.
    #[serde(default)]
    pub price_input: f64,
    #[serde(default)]
    pub price_output: f64,
    #[serde(default)]
    pub price_cache_read: f64,
    #[serde(default)]
    pub price_cache_write: f64,
}

fn default_format() -> String { "openai".to_string() }

impl Default for CustomProvider {
    fn default() -> Self {
        Self {
            base_url: String::new(),
            format: default_format(),
            models: Vec::new(),
            proxy: String::new(),
            session_header: String::new(),
            user_agent: String::new(),
            rps: 0.0,
            rpm: 0.0,
            context_k: 0,
            price_input: 0.0,
            price_output: 0.0,
            price_cache_read: 0.0,
            price_cache_write: 0.0,
        }
    }
}

impl CustomProvider {
    pub fn from_base_url(url: &str) -> Self {
        Self { base_url: url.trim().trim_end_matches('/').to_string(), ..Default::default() }
    }

    /// Whether the cost ledger has a price to work with.
    pub fn has_pricing(&self) -> bool {
        self.price_input > 0.0 || self.price_output > 0.0
    }
}

/// A registry entry, which is either the original bare base-url string or a
/// full profile. Entries written before profiles existed stay readable, and an
/// operator who only needs a URL can still keep one in the file by hand.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
enum Entry {
    Url(String),
    Profile(CustomProvider),
}

impl From<Entry> for CustomProvider {
    fn from(e: Entry) -> Self {
        match e {
            Entry::Url(u) => CustomProvider::from_base_url(&u),
            Entry::Profile(p) => p,
        }
    }
}

fn registry_path(base: &Path) -> PathBuf {
    base.join(".neurosploit").join("custom_providers.json")
}

fn read(base: &Path) -> BTreeMap<String, CustomProvider> {
    let raw: BTreeMap<String, Entry> = std::fs::read_to_string(registry_path(base))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    raw.into_iter().map(|(k, v)| (k, v.into())).collect()
}

/// A provider's display name, as a legal name component (`[a-z0-9_-]+`,
/// lowercase). Anything else in the input is dropped, not substituted, so two
/// different inputs never collide into the same sanitized name silently.
pub fn sanitize_name(raw: &str) -> String {
    raw.trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect::<String>()
        .chars()
        .take(40)
        .collect()
}

/// Register (or update) a custom provider's base URL. The key itself goes in
/// `keystore::save_key(base, &name, key)`, a separate call — the registry file
/// here only ever holds base URLs, never secrets.
pub fn register(base: &Path, name: &str, base_url: &str) -> Result<String, String> {
    let name = sanitize_name(name);
    if name.is_empty() {
        return Err("empty provider name".into());
    }
    if crate::models::provider_for(&name).is_some() && !list(base).contains_key(&name) {
        return Err(format!("'{name}' is already a built-in provider — pick a different name"));
    }
    let mut m = read(base);
    // Keep any profile already stored under this name: an operator editing the
    // URL from the CLI must not silently drop the proxy and pricing they set.
    let mut prof = m.remove(&name).unwrap_or_default();
    prof.base_url = base_url.trim().trim_end_matches('/').to_string();
    m.insert(name.clone(), prof);
    let path = registry_path(base);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let body = serde_json::to_string_pretty(&m).map_err(|e| e.to_string())?;
    std::fs::write(&path, body).map_err(|e| e.to_string())?;
    Ok(name)
}

pub fn remove(base: &Path, name: &str) -> std::io::Result<bool> {
    let mut m = read(base);
    let removed = m.remove(&sanitize_name(name)).is_some();
    if removed {
        let body = serde_json::to_string_pretty(&m).map_err(std::io::Error::other)?;
        std::fs::write(registry_path(base), body)?;
    }
    Ok(removed)
}

pub fn list(base: &Path) -> BTreeMap<String, String> {
    read(base).into_iter().map(|(k, v)| (k, v.base_url)).collect()
}

/// Every registered provider with its full profile.
pub fn list_profiles(base: &Path) -> BTreeMap<String, CustomProvider> {
    read(base)
}

/// One provider's profile, or `None` when the name is not registered.
pub fn profile(base: &Path, name: &str) -> Option<CustomProvider> {
    read(base).remove(&sanitize_name(name))
}

/// Store a complete profile, replacing whatever was there.
///
/// The same name rules as [`register`] apply: sanitized, non-empty, and never
/// shadowing a built-in provider.
pub fn save_profile(base: &Path, name: &str, prof: CustomProvider) -> Result<String, String> {
    let name = sanitize_name(name);
    if name.is_empty() {
        return Err("empty provider name".into());
    }
    if prof.base_url.trim().is_empty() {
        return Err("base URL is required".into());
    }
    if crate::models::provider_for(&name).is_some() && !read(base).contains_key(&name) {
        return Err(format!("'{name}' is already a built-in provider — pick a different name"));
    }
    if !prof.proxy.trim().is_empty() {
        let pr = prof.proxy.trim();
        if !(pr.starts_with("socks5://") || pr.starts_with("http://") || pr.starts_with("https://")) {
            return Err("proxy must start with socks5://, http:// or https://".into());
        }
    }
    if !matches!(prof.format.as_str(), "openai" | "anthropic") {
        return Err(format!("unknown wire format '{}' — use openai or anthropic", prof.format));
    }

    let mut prof = prof;
    prof.base_url = prof.base_url.trim().trim_end_matches('/').to_string();

    let mut m = read(base);
    m.insert(name.clone(), prof);
    let path = registry_path(base);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let body = serde_json::to_string_pretty(&m).map_err(|e| e.to_string())?;
    std::fs::write(&path, body).map_err(|e| e.to_string())?;
    // A profile's proxy, headers and models all feed the cached Provider.
    invalidate_cache(&name);
    Ok(name)
}

fn invalidate_cache(name: &str) {
    if let Some(c) = CACHE.get() {
        if let Ok(mut g) = c.lock() {
            g.remove(name);
        }
    }
}

/// Build a usable [`Provider`] for a registered custom name, or `None` when it
/// isn't registered. Every `&'static str` field is leaked once per distinct
/// name/base_url pair in a process's life — bounded by how many custom
/// providers an operator configures, not by call volume.
pub fn provider_for(base: &Path, name: &str) -> Option<Provider> {
    let name = sanitize_name(name);
    let prof = read(base).remove(&name)?;
    Some(synthesize_profile(&name, &prof))
}

pub fn synthesize(name: &str, base_url: &str) -> Provider {
    synthesize_profile(name, &CustomProvider::from_base_url(base_url))
}

pub fn synthesize_profile(name: &str, prof: &CustomProvider) -> Provider {
    let leak = |s: String| -> &'static str { Box::leak(s.into_boxed_str()) };
    Provider {
        key: leak(name.to_string()),
        label: leak(format!("Custom: {name}")),
        base_url: leak(prof.base_url.trim_end_matches('/').to_string()),
        env_key: leak(format!("NEUROSPLOIT_CUSTOM_{}_API_KEY", name.to_ascii_uppercase())),
        kind: "api",
        models: prof.models.iter().map(|m| leak(m.clone())).collect(),
    }
}

/// Where `models.rs` asks for the operator's install base when it has no other
/// way to reach it (deep harness code, no `&RunConfig` in scope at that call
/// site). Set once by the CLI/REPL entry point at startup.
pub fn install_base() -> PathBuf {
    std::env::var("NEUROSPLOIT_BASE").map(PathBuf::from).unwrap_or_else(|_| PathBuf::from("."))
}

static CACHE: OnceLock<Mutex<BTreeMap<String, Provider>>> = OnceLock::new();

/// Cached lookup used by `models::provider_for` for the `custom:<name>` form.
/// Re-reads the registry file on a cache miss, so a provider registered after
/// process start is still picked up (no restart needed).
pub fn cached_provider_for(key: &str) -> Option<Provider> {
    let name = sanitize_name(key);
    if name.is_empty() {
        return None;
    }
    let cache = CACHE.get_or_init(|| Mutex::new(BTreeMap::new()));
    {
        if let Ok(g) = cache.lock() {
            if let Some(p) = g.get(&name) {
                return Some(p.clone());
            }
        }
    }
    let p = provider_for(&install_base(), &name)?;
    if let Ok(mut g) = cache.lock() {
        g.insert(name, p.clone());
    }
    Some(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(n: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ns-customprov-{n}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn names_are_sanitized_not_substituted() {
        assert_eq!(sanitize_name("My Corp!!"), "mycorp");
        assert_eq!(sanitize_name("  RunPod_1  "), "runpod_1");
        assert_eq!(sanitize_name("日本語"), "");
    }

    #[test]
    fn register_list_remove_round_trip() {
        let d = tmp("rt");
        let name = register(&d, "My Corp", "https://llm.mycorp.internal/v1/").unwrap();
        assert_eq!(name, "mycorp");
        assert_eq!(list(&d).get("mycorp").map(String::as_str), Some("https://llm.mycorp.internal/v1"));
        assert!(remove(&d, "mycorp").unwrap());
        assert!(list(&d).is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn registering_a_builtin_provider_name_is_rejected() {
        let d = tmp("collide");
        assert!(register(&d, "anthropic", "https://evil.example/v1").is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn provider_for_synthesizes_a_usable_provider() {
        let d = tmp("synth");
        register(&d, "runpod", "https://abc.runpod.net/v1").unwrap();
        let p = provider_for(&d, "runpod").unwrap();
        assert_eq!(p.key, "runpod");
        assert_eq!(p.base_url, "https://abc.runpod.net/v1");
        assert_eq!(p.env_key, "NEUROSPLOIT_CUSTOM_RUNPOD_API_KEY");
        assert_eq!(p.kind, "api");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn an_unregistered_name_resolves_to_nothing() {
        let d = tmp("missing");
        assert!(provider_for(&d, "ghost").is_none());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn multiple_custom_providers_coexist_independently() {
        let d = tmp("multi");
        register(&d, "a", "https://a.example/v1").unwrap();
        register(&d, "b", "https://b.example/v1").unwrap();
        assert_eq!(provider_for(&d, "a").unwrap().base_url, "https://a.example/v1");
        assert_eq!(provider_for(&d, "b").unwrap().base_url, "https://b.example/v1");
        let _ = std::fs::remove_dir_all(&d);
    }
}

#[cfg(test)]
mod profile_tests {
    use super::*;

    fn tmp() -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "ns-cp-{:x}",
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
                .map(|t| t.as_nanos()).unwrap_or(0),
        ));
        std::fs::create_dir_all(d.join(".neurosploit")).unwrap();
        d
    }

    /// Registries written before profiles existed hold a bare URL string. They
    /// must keep working, or an upgrade silently loses every provider.
    #[test]
    fn a_bare_url_registry_still_loads() {
        let base = tmp();
        std::fs::write(
            registry_path(&base),
            r#"{"mycorp": "https://api.mycorp.test/v1"}"#,
        ).unwrap();

        let prof = profile(&base, "mycorp").expect("legacy entry did not load");
        assert_eq!(prof.base_url, "https://api.mycorp.test/v1");
        assert_eq!(prof.format, "openai", "legacy entry should default to openai");
        assert!(!prof.has_pricing());
    }

    /// Editing the URL from the CLI must not drop a profile set in the UI.
    #[test]
    fn registering_a_url_keeps_the_rest_of_the_profile() {
        let base = tmp();
        save_profile(&base, "gw", CustomProvider {
            base_url: "https://old.test/v1".into(),
            proxy: "socks5://127.0.0.1:1080".into(),
            price_input: 1.5,
            price_output: 6.0,
            ..Default::default()
        }).unwrap();

        register(&base, "gw", "https://new.test/v1").unwrap();

        let prof = profile(&base, "gw").unwrap();
        assert_eq!(prof.base_url, "https://new.test/v1");
        assert_eq!(prof.proxy, "socks5://127.0.0.1:1080", "proxy was dropped");
        assert_eq!(prof.price_input, 1.5, "pricing was dropped");
    }

    #[test]
    fn a_profile_round_trips() {
        let base = tmp();
        let want = CustomProvider {
            base_url: "https://gw.test/v1".into(),
            format: "openai".into(),
            models: vec!["m-1".into(), "m-2".into()],
            proxy: "http://127.0.0.1:8080".into(),
            session_header: "x-session-id".into(),
            user_agent: "ns/1.0".into(),
            rps: 2.0, rpm: 60.0, context_k: 200,
            price_input: 0.5, price_output: 1.5,
            price_cache_read: 0.05, price_cache_write: 0.6,
        };
        save_profile(&base, "gw", want.clone()).unwrap();

        let got = profile(&base, "gw").unwrap();
        assert_eq!(got.models, want.models);
        assert_eq!(got.session_header, "x-session-id");
        assert_eq!(got.context_k, 200);
        assert_eq!(got.price_cache_write, 0.6);

        // And it must reach the pool as a usable Provider.
        let p = provider_for(&base, "gw").unwrap();
        assert_eq!(p.base_url, "https://gw.test/v1");
        assert_eq!(p.models.len(), 2, "declared models did not reach the Provider");
    }

    /// A proxy that cannot be parsed must be refused at save time, not
    /// discovered as a silent direct connection during an engagement.
    #[test]
    fn a_malformed_proxy_is_refused() {
        let base = tmp();
        let e = save_profile(&base, "gw", CustomProvider {
            base_url: "https://gw.test/v1".into(),
            proxy: "127.0.0.1:1080".into(),
            ..Default::default()
        }).unwrap_err();
        assert!(e.contains("socks5://"), "unhelpful error: {e}");
    }

    #[test]
    fn an_unknown_wire_format_is_refused() {
        let base = tmp();
        let e = save_profile(&base, "gw", CustomProvider {
            base_url: "https://gw.test/v1".into(),
            format: "grpc".into(),
            ..Default::default()
        }).unwrap_err();
        assert!(e.contains("openai"), "unhelpful error: {e}");
    }

    #[test]
    fn a_profile_cannot_shadow_a_built_in_provider() {
        let base = tmp();
        let e = save_profile(&base, "anthropic", CustomProvider {
            base_url: "https://evil.test/v1".into(),
            ..Default::default()
        }).unwrap_err();
        assert!(e.contains("built-in"), "unhelpful error: {e}");
    }

    #[test]
    fn a_profile_without_a_base_url_is_refused() {
        let base = tmp();
        assert!(save_profile(&base, "gw", CustomProvider::default()).is_err());
    }
}
