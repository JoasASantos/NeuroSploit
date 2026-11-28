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
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

fn registry_path(base: &Path) -> PathBuf {
    base.join(".neurosploit").join("custom_providers.json")
}

fn read(base: &Path) -> BTreeMap<String, String> {
    std::fs::read_to_string(registry_path(base))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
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
    m.insert(name.clone(), base_url.trim().trim_end_matches('/').to_string());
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
    read(base)
}

/// Build a usable [`Provider`] for a registered custom name, or `None` when it
/// isn't registered. Every `&'static str` field is leaked once per distinct
/// name/base_url pair in a process's life — bounded by how many custom
/// providers an operator configures, not by call volume.
pub fn provider_for(base: &Path, name: &str) -> Option<Provider> {
    let name = sanitize_name(name);
    let url = read(base).get(&name)?.clone();
    Some(synthesize(&name, &url))
}

pub fn synthesize(name: &str, base_url: &str) -> Provider {
    let leak = |s: String| -> &'static str { Box::leak(s.into_boxed_str()) };
    Provider {
        key: leak(name.to_string()),
        label: leak(format!("Custom: {name}")),
        base_url: leak(base_url.trim_end_matches('/').to_string()),
        env_key: leak(format!("NEUROSPLOIT_CUSTOM_{}_API_KEY", name.to_ascii_uppercase())),
        kind: "api",
        models: Vec::new(),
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
