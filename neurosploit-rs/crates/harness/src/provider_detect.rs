//! Identify an LLM provider from an API key and list the models it can use.
//!
//! The operator pastes a key; the harness works out which provider issued it by
//! calling that provider's authenticated `GET /models`, and returns the models
//! the account can actually call. The operator then only picks a model.
//!
//! Sending a key to a host is a disclosure, so the order is:
//! 1. **Prefix.** Many keys name their issuer (`sk-ant-`, `AIza`, `gsk_`, `xai-`,
//!    `nvapi-`, `sk-or-`). A recognised prefix probes that one provider only.
//! 2. **Ambiguous keys** (a bare `sk-…` is issued by half the industry) are NOT
//!    probed against every provider unless the caller opts in with `probe_all`.
//!    The outcome lists the candidates instead, so the operator can confirm or
//!    name the provider.
//! 3. **Unknown providers** go through [`detect_custom`] with a base URL the
//!    operator typed; any OpenAI-compatible endpoint (vLLM, Ollama, OpenRouter,
//!    an internal gateway) is handled as the generic `litellm` provider.
//!
//! The key is only ever sent in a request header to the endpoint under test; it
//! is never logged or placed in a URL.

use crate::models::{provider_for, providers, Provider};
use serde::Serialize;
use std::time::Duration;

#[derive(Debug, Clone, Serialize)]
pub struct Detected {
    pub provider: String,
    pub label: String,
    pub base_url: String,
    /// Chat-capable model ids the key can call, sorted.
    pub models: Vec<String>,
    /// A model from NeuroSploit's catalog that this account can use, if any.
    pub recommended: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct DetectOutcome {
    /// Providers that accepted the key.
    pub detected: Vec<Detected>,
    /// Providers that were contacted (so the operator knows where the key went).
    pub contacted: Vec<String>,
    /// Providers the key might belong to but which were NOT contacted.
    pub candidates: Vec<String>,
    /// Providers that rejected the key (401/403).
    pub rejected: Vec<String>,
    /// Human-readable reason when nothing was detected.
    pub note: String,
}

/// Providers a key prefix identifies with confidence.
const PREFIXES: &[(&str, &str)] = &[
    ("sk-ant-", "anthropic"),
    ("sk-bf16-", "bf16"),
    ("sk-orca-", "orcarouter"),
    ("sk-or-", "openrouter"),
    ("sk-nc-", "nodecode"),
    ("sk_sr_", "scrokroad"),
    ("sk-proj-", "openai"),
    ("sk-svcacct-", "openai"),
    ("AIza", "gemini"),
    ("gsk_", "groq"),
    ("xai-", "xai"),
    ("nvapi-", "nvidia_nim"),
];

/// Local or per-tenant providers that have no fixed public endpoint to probe.
const NOT_PROBEABLE: &[&str] = &["ollama", "litellm", "llamacpp", "vllm", "lmstudio", "azure"];

/// Provider keys a prefix identifies, or `None` when the key does not name its issuer.
pub fn provider_by_prefix(key: &str) -> Option<&'static str> {
    let k = key.trim();
    PREFIXES.iter().find(|(p, _)| k.starts_with(p)).map(|(_, prov)| *prov)
}

/// Every provider with a public endpoint — the candidates for an ambiguous key.
pub fn probeable() -> Vec<Provider> {
    providers().into_iter().filter(|p| !p.base_url.is_empty() && !NOT_PROBEABLE.contains(&p.key)).collect()
}

enum Probe {
    Ok(Vec<String>),
    Rejected,
    Unreachable(String),
}

fn http() -> reqwest::Client {
    reqwest::Client::builder().timeout(Duration::from_secs(10)).build().unwrap_or_default()
}

/// Ids that are not chat models (embeddings, speech, image, moderation).
fn is_chat_model(id: &str) -> bool {
    let l = id.to_ascii_lowercase();
    !["embed", "whisper", "tts", "dall-e", "moderation", "rerank", "transcribe", "image", "audio", "realtime", "guard"]
        .iter()
        .any(|bad| l.contains(bad))
}

/// Pull model ids out of the shapes providers use: OpenAI `{data:[{id}]}`,
/// Gemini `{models:[{name:"models/x"}]}`, or a bare array.
fn parse_models(body: &serde_json::Value) -> Vec<String> {
    let arr = body
        .get("data")
        .or_else(|| body.get("models"))
        .and_then(|v| v.as_array())
        .or_else(|| body.as_array());
    // Catalogs that tag each row with its API (AI/ML API: `type`) list every
    // modality; keep the chat-completions rows only.
    const CHAT_TYPE: &str = "openai/chat-completions";
    let typed = arr.is_some_and(|a| a.iter().any(|m| m.get("type").and_then(|t| t.as_str()) == Some(CHAT_TYPE)));
    let mut out: Vec<String> = arr
        .map(|a| {
            a.iter()
                .filter(|m| !typed || m.get("type").and_then(|t| t.as_str()) == Some(CHAT_TYPE))
                .filter_map(|m| {
                    m.get("id").or_else(|| m.get("name")).and_then(|v| v.as_str()).or_else(|| m.as_str())
                })
                .map(|s| s.trim_start_matches("models/").to_string())
                .filter(|s| !s.is_empty() && is_chat_model(s))
                .collect()
        })
        .unwrap_or_default();
    out.sort();
    out.dedup();
    out
}

/// The URL whose answer says whether `key` is valid. Usually `/models`, but
/// AI/ML API serves `/models` to anyone, so a 200 there would accept any key;
/// its `/key` endpoint answers 401 to a bad one.
fn auth_probe_url(base_url: &str, provider: &str) -> String {
    let base = base_url.trim_end_matches('/');
    if provider == "aimlapi" {
        format!("{base}/key")
    } else {
        format!("{base}/models")
    }
}

async fn probe(client: &reqwest::Client, base_url: &str, provider: &str, key: &str) -> Probe {
    if provider == "aimlapi" {
        match client.get(auth_probe_url(base_url, provider)).bearer_auth(key).send().await {
            Ok(r) if r.status().is_success() || r.status().as_u16() == 429 => {}
            Ok(r) if matches!(r.status().as_u16(), 401 | 403) => return Probe::Rejected,
            Ok(r) => return Probe::Unreachable(format!("HTTP {}", r.status().as_u16())),
            Err(e) => return Probe::Unreachable(if e.is_timeout() { "timeout".into() } else { "unreachable".into() }),
        }
    }
    let url = format!("{}/models", base_url.trim_end_matches('/'));
    let req = if provider == "anthropic" {
        client.get(&url).header("x-api-key", key).header("anthropic-version", "2023-06-01")
    } else {
        client.get(&url).bearer_auth(key)
    };
    match req.send().await {
        Ok(r) if r.status().is_success() => match r.json::<serde_json::Value>().await {
            Ok(v) => Probe::Ok(parse_models(&v)),
            Err(_) => Probe::Unreachable("answered 200 but not with a model list".into()),
        },
        Ok(r) if matches!(r.status().as_u16(), 401 | 403) => Probe::Rejected,
        // Rate-limited means the key authenticated.
        Ok(r) if r.status().as_u16() == 429 => Probe::Ok(Vec::new()),
        Ok(r) => Probe::Unreachable(format!("HTTP {}", r.status().as_u16())),
        Err(e) => Probe::Unreachable(if e.is_timeout() { "timeout".into() } else { "unreachable".into() }),
    }
}

fn recommend(p: &Provider, models: &[String]) -> Option<String> {
    p.models.iter().find(|m| models.iter().any(|x| x == *m)).map(|m| m.to_string())
}

fn detected(p: &Provider, models: Vec<String>) -> Detected {
    let recommended = recommend(p, &models);
    Detected { provider: p.key.to_string(), label: p.label.to_string(), base_url: p.base_url.to_string(), models, recommended }
}

/// Identify the provider for `key`. `probe_all` allows sending an ambiguous key
/// to every public provider; without it only a prefix match is contacted.
pub async fn detect(key: &str, probe_all: bool) -> DetectOutcome {
    let key = key.trim();
    let mut out = DetectOutcome::default();
    if key.is_empty() {
        out.note = "empty key".into();
        return out;
    }
    let targets: Vec<Provider> = match provider_by_prefix(key).and_then(provider_for) {
        Some(p) => vec![p],
        None if probe_all => probeable(),
        None => {
            out.candidates = probeable().into_iter().map(|p| p.key.to_string()).collect();
            out.note = "this key does not name its provider; confirm to try the candidates, or name the provider".into();
            return out;
        }
    };
    let client = http();
    let results = futures::future::join_all(targets.iter().map(|p| {
        let client = client.clone();
        let (base, prov, key) = (p.base_url, p.key, key.to_string());
        async move { probe(&client, base, prov, &key).await }
    }))
    .await;
    let mut unreachable = Vec::new();
    for (p, r) in targets.iter().zip(results) {
        out.contacted.push(p.key.to_string());
        match r {
            Probe::Ok(models) => out.detected.push(detected(p, models)),
            Probe::Rejected => out.rejected.push(p.key.to_string()),
            Probe::Unreachable(why) => unreachable.push(format!("{} ({why})", p.key)),
        }
    }
    if out.detected.is_empty() {
        out.note = if !unreachable.is_empty() {
            format!("no provider accepted the key; could not verify: {}", unreachable.join(", "))
        } else {
            "every provider contacted rejected this key".into()
        };
    }
    out
}

/// Check a key against ONE provider the operator named (no guessing, so the key
/// goes only to that provider's host).
pub async fn detect_named(key: &str, provider: &str) -> DetectOutcome {
    let mut out = DetectOutcome::default();
    let Some(p) = provider_for(provider) else {
        out.note = format!("unknown provider '{provider}'");
        return out;
    };
    if p.base_url.is_empty() || NOT_PROBEABLE.contains(&p.key) {
        out.note = format!("{} has no fixed public endpoint — give its base URL instead", p.key);
        return out;
    }
    out.contacted.push(p.key.to_string());
    match probe(&http(), p.base_url, p.key, key.trim()).await {
        Probe::Ok(models) => out.detected.push(detected(&p, models)),
        Probe::Rejected => {
            out.rejected.push(p.key.to_string());
            out.note = format!("{} rejected the key", p.key);
        }
        Probe::Unreachable(why) => out.note = format!("could not verify with {}: {why}", p.key),
    }
    out
}

/// An OpenAI-compatible endpoint the operator named. Handled as the generic
/// `litellm` provider, whose base URL comes from `LITELLM_BASE_URL`.
pub async fn detect_custom(key: &str, base_url: &str, name: Option<&str>) -> DetectOutcome {
    let mut out = DetectOutcome::default();
    let base = base_url.trim();
    if !(base.starts_with("http://") || base.starts_with("https://")) {
        out.note = "base URL must start with http:// or https://".into();
        return out;
    }
    out.contacted.push(base.to_string());
    // A named endpoint gets its own provider slot (`mycorp:<model>`), so several
    // custom endpoints can coexist; without a name it falls back to the single
    // shared `litellm` slot, matching the one-gateway setup most operators have.
    let provider_key = match name.map(crate::custom_providers::sanitize_name) {
        Some(n) if !n.is_empty() => n,
        _ => "litellm".to_string(),
    };
    match probe(&http(), base, &provider_key, key.trim()).await {
        Probe::Ok(models) => {
            let p = provider_for(&provider_key);
            out.detected.push(Detected {
                label: p.map(|p| p.label.to_string()).unwrap_or_else(|| format!("Custom: {provider_key}")),
                provider: provider_key,
                base_url: base.trim_end_matches('/').to_string(),
                models,
                recommended: None,
            });
        }
        Probe::Rejected => {
            out.rejected.push(base.to_string());
            out.note = "the endpoint rejected the key".into();
        }
        Probe::Unreachable(why) => out.note = format!("could not verify the endpoint: {why}"),
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefixes_identify_their_issuer() {
        assert_eq!(provider_by_prefix("sk-ant-api03-x"), Some("anthropic"));
        assert_eq!(provider_by_prefix("AIzaSyX"), Some("gemini"));
        assert_eq!(provider_by_prefix("gsk_abc"), Some("groq"));
        assert_eq!(provider_by_prefix("xai-abc"), Some("xai"));
        assert_eq!(provider_by_prefix("sk-or-v1-abc"), Some("openrouter"));
        assert_eq!(provider_by_prefix("sk-bf16-v1-abc"), Some("bf16"));
        assert_eq!(provider_by_prefix("sk-orca-abc"), Some("orcarouter"));
        assert_eq!(provider_by_prefix("sk-nc-abc"), Some("nodecode"));
        assert_eq!(provider_by_prefix("sk_sr_live_abc"), Some("scrokroad"));
        assert_eq!(provider_by_prefix("sk-proj-abc"), Some("openai"));
    }

    #[test]
    fn aimlapi_key_is_checked_on_key_not_on_its_public_model_list() {
        let p = provider_for("aimlapi").expect("aimlapi is in the provider registry");
        assert_eq!(auth_probe_url(p.base_url, p.key), "https://api.aimlapi.com/v1/key");
        assert_eq!(auth_probe_url("https://api.openai.com/v1/", "openai"), "https://api.openai.com/v1/models");
    }

    #[test]
    fn typed_catalog_keeps_chat_completion_rows_only() {
        let aiml = serde_json::json!({"data":[
            {"id":"deepseek/deepseek-v4.1-flash","type":"openai/chat-completions"},
            {"id":"google/veo-4","type":"video"},
            {"id":"deepseek/deepseek-v4.1-flash","type":"anthropic/messages"}
        ]});
        assert_eq!(parse_models(&aiml), vec!["deepseek/deepseek-v4.1-flash"]);
        // Anthropic tags rows `type: "model"`; untouched.
        let anth = serde_json::json!({"data":[{"id":"claude-opus-5-5","type":"model"}]});
        assert_eq!(parse_models(&anth), vec!["claude-opus-5-5"]);
    }

    #[tokio::test]
    async fn aimlapi_bad_key_is_rejected_even_though_models_answers_200() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = l.accept().await else { break };
                let mut buf = vec![0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).to_string();
                let resp = if head.starts_with("GET /v1/key") {
                    "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                } else {
                    let body = r#"{"data":[{"id":"x/chat","type":"openai/chat-completions"}]}"#;
                    format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
                };
                let _ = s.write_all(resp.as_bytes()).await;
            }
        });
        let base = format!("http://{addr}/v1");
        assert!(matches!(probe(&http(), &base, "aimlapi", "bad").await, Probe::Rejected));
        // Any other provider still trusts /models.
        assert!(matches!(probe(&http(), &base, "openai", "bad").await, Probe::Ok(_)));
    }

    #[test]
    fn a_bare_sk_key_does_not_name_its_issuer() {
        assert_eq!(provider_by_prefix("sk-abcdef"), None);
        assert_eq!(provider_by_prefix(""), None);
    }

    #[test]
    fn every_prefix_target_is_a_real_provider() {
        for (_, prov) in PREFIXES {
            assert!(provider_for(prov).is_some(), "{prov} is not in the provider catalog");
        }
    }

    #[test]
    fn openai_and_gemini_model_lists_parse_and_drop_non_chat_models() {
        let openai = serde_json::json!({"data":[{"id":"gpt-5"},{"id":"text-embedding-3-large"},{"id":"whisper-1"},{"id":"gpt-5"}]});
        assert_eq!(parse_models(&openai), vec!["gpt-5"]);
        let gemini = serde_json::json!({"models":[{"name":"models/gemini-2.5-pro"},{"name":"models/embedding-001"}]});
        assert_eq!(parse_models(&gemini), vec!["gemini-2.5-pro"]);
        let nodecode = serde_json::json!({"data":[{"id":"nodecode-cyber-v1"},{"id":"nodecode-image-v1"}]});
        let nc_models = parse_models(&nodecode);
        assert_eq!(nc_models, vec!["nodecode-cyber-v1"]);
        assert_eq!(recommend(&provider_for("nodecode").unwrap(), &nc_models), Some("nodecode-cyber-v1".into()));
    }

    #[test]
    fn local_and_tenant_providers_are_never_probed_with_a_key() {
        let keys: Vec<&str> = probeable().iter().map(|p| p.key).collect();
        for skip in NOT_PROBEABLE {
            assert!(!keys.contains(skip), "{skip} must not be probed");
        }
        assert!(keys.contains(&"openai") && keys.contains(&"deepseek"));
    }

    #[tokio::test]
    async fn an_ambiguous_key_is_not_sent_anywhere_without_consent() {
        let o = detect("sk-0123456789", false).await;
        assert!(o.contacted.is_empty());
        assert!(o.detected.is_empty());
        assert!(o.candidates.iter().any(|c| c == "openai"));
    }

    #[tokio::test]
    async fn custom_base_url_must_be_http() {
        let o = detect_custom("k", "ftp://x", None).await;
        assert!(o.detected.is_empty() && o.contacted.is_empty());
    }
}
