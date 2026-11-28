//! Persistent LLM API keys, shared by the CLI and the web console.
//!
//! The web console already persists keys to `<base>/.neurosploit/keys.json` as
//! `{ "<provider>": "<secret>" }`. The CLI only read environment variables, so a
//! key entered once was gone next session. This module reads and writes the same
//! file, so a key added in either place works in both.
//!
//! A custom OpenAI-compatible endpoint also needs its base URL remembered; that
//! lives beside the keys in `base_urls.json` (provider → URL) so the keys file
//! keeps the exact shape the web console already parses.

use crate::models::provider_for;
use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};

pub fn dir(base: &Path) -> PathBuf {
    base.join(".neurosploit")
}

fn read_map(path: &Path) -> BTreeMap<String, String> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str::<BTreeMap<String, String>>(&s).ok())
        .unwrap_or_default()
}

fn write_map(path: &Path, map: &BTreeMap<String, String>) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let body = serde_json::to_string_pretty(map).map_err(io::Error::other)?;
    std::fs::write(path, body)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

pub fn keys_path(base: &Path) -> PathBuf {
    dir(base).join("keys.json")
}
pub fn base_urls_path(base: &Path) -> PathBuf {
    dir(base).join("base_urls.json")
}

pub fn load(base: &Path) -> BTreeMap<String, String> {
    read_map(&keys_path(base))
}

/// Save (or replace) one provider's key.
pub fn save_key(base: &Path, provider: &str, key: &str) -> io::Result<()> {
    let mut m = load(base);
    m.insert(provider.to_string(), key.trim().to_string());
    write_map(&keys_path(base), &m)
}

/// Remember a custom endpoint for a provider (used for `litellm`).
pub fn save_base_url(base: &Path, provider: &str, url: &str) -> io::Result<()> {
    let mut m = read_map(&base_urls_path(base));
    m.insert(provider.to_string(), url.trim().trim_end_matches('/').to_string());
    write_map(&base_urls_path(base), &m)
}

/// Export saved keys (and custom base URLs) into the process environment. A
/// variable that is already set wins, so `export ANTHROPIC_API_KEY=…` still
/// overrides the file. Returns how many variables were set.
pub fn apply_to_env(base: &Path) -> usize {
    let mut n = 0;
    for (prov, key) in load(base) {
        if key.is_empty() {
            continue;
        }
        if let Some(p) = provider_for(&prov) {
            if std::env::var(p.env_key).map(|v| v.is_empty()).unwrap_or(true) {
                std::env::set_var(p.env_key, key);
                n += 1;
            }
        }
    }
    for (prov, url) in read_map(&base_urls_path(base)) {
        let var = match prov.as_str() {
            "litellm" => "LITELLM_BASE_URL",
            "ollama" => "OLLAMA_BASE_URL",
            "llamacpp" => "LLAMACPP_BASE_URL",
            _ => continue,
        };
        if std::env::var(var).map(|v| v.is_empty()).unwrap_or(true) {
            std::env::set_var(var, url);
            n += 1;
        }
    }
    n
}

/// First and last characters only — enough to recognise a key, not to use it.
pub fn mask(key: &str) -> String {
    let k = key.trim();
    let n = k.chars().count();
    if n <= 8 {
        return "*".repeat(n);
    }
    format!("{}…{}", k.chars().take(4).collect::<String>(), k.chars().skip(n - 3).collect::<String>())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ns-keystore-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn keys_round_trip_in_the_shape_the_web_console_reads() {
        let d = tmp("rt");
        save_key(&d, "openai", " sk-abc ").unwrap();
        save_key(&d, "groq", "gsk_x").unwrap();
        let raw = std::fs::read_to_string(keys_path(&d)).unwrap();
        let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(v["openai"], "sk-abc");
        assert_eq!(v["groq"], "gsk_x");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn the_keys_file_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let d = tmp("perm");
        save_key(&d, "openai", "sk-abc").unwrap();
        let mode = std::fs::metadata(keys_path(&d)).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn an_exported_variable_beats_the_file() {
        let d = tmp("env");
        save_key(&d, "moonshot", "from-file").unwrap();
        std::env::set_var("MOONSHOT_API_KEY", "from-env");
        apply_to_env(&d);
        assert_eq!(std::env::var("MOONSHOT_API_KEY").unwrap(), "from-env");
        std::env::remove_var("MOONSHOT_API_KEY");
        apply_to_env(&d);
        assert_eq!(std::env::var("MOONSHOT_API_KEY").unwrap(), "from-file");
        std::env::remove_var("MOONSHOT_API_KEY");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn masking_never_reveals_the_middle() {
        assert_eq!(mask("sk-ant-api03-SECRETSECRET-xyz"), "sk-a…xyz");
        assert_eq!(mask("short"), "*****");
    }
}
