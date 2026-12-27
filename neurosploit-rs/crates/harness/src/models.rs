use anyhow::{anyhow, Result};
use serde::Serialize;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;

/// A model provider exposing an OpenAI-compatible `/chat/completions` endpoint.
#[derive(Clone, Debug, Serialize)]
pub struct Provider {
    pub key: &'static str,
    pub label: &'static str,
    pub base_url: &'static str,
    pub env_key: &'static str,
    /// "cli" (also drivable by an agentic CLI) | "api"
    pub kind: &'static str,
    pub models: Vec<&'static str>,
}

/// The full provider registry. Every entry speaks the OpenAI chat schema
/// (Anthropic, xAI, NVIDIA NIM, DeepSeek, Mistral, Qwen, Groq, Together,
/// OpenRouter, Gemini-compat, Ollama).
pub fn providers() -> Vec<Provider> {
    vec![
        Provider { key: "anthropic", label: "Anthropic Claude", base_url: "https://api.anthropic.com/v1", env_key: "ANTHROPIC_API_KEY", kind: "cli",
            models: vec!["claude-fable-5-2", "claude-mythos-5-2", "claude-opus-5-5", "claude-fable-5-1", "claude-mythos-5-1", "claude-opus-5", "claude-sonnet-5", "claude-opus-4-8", "claude-opus-4-6", "claude-sonnet-4-6", "claude-haiku-4-5"] },
        Provider { key: "openai", label: "OpenAI (ChatGPT)", base_url: "https://api.openai.com/v1", env_key: "OPENAI_API_KEY", kind: "cli",
            models: vec!["gpt-6-astra", "gpt-6-sol", "gpt-6-luna", "gpt-5.6-sol", "gpt-5.6-terra", "gpt-5.6-luna", "gpt-5.5", "gpt-5.4", "gpt-5.4-mini", "gpt-5.3-codex", "gpt-5.2", "gpt-5.1", "gpt-5.1-codex", "o4"] },
        Provider { key: "xai", label: "xAI Grok", base_url: "https://api.x.ai/v1", env_key: "XAI_API_KEY", kind: "cli",
            models: vec!["grok-4.7", "grok-4.5", "grok-4", "grok-4-fast"] },
        Provider { key: "gemini", label: "Google Gemini", base_url: "https://generativelanguage.googleapis.com/v1beta/openai", env_key: "GEMINI_API_KEY", kind: "cli",
            models: vec!["gemini-3-pro", "gemini-3.8-flash", "gemini-2.5-pro", "gemini-2.5-flash"] },
        Provider { key: "nvidia_nim", label: "NVIDIA NIM", base_url: "https://integrate.api.nvidia.com/v1", env_key: "NVIDIA_NIM_API_KEY", kind: "api",
            models: vec!["nvidia/llama-3.3-nemotron-super-49b-v1", "deepseek-ai/deepseek-r1", "qwen/qwen2.5-coder-32b-instruct"] },
        Provider { key: "deepseek", label: "DeepSeek", base_url: "https://api.deepseek.com/v1", env_key: "DEEPSEEK_API_KEY", kind: "api",
            models: vec!["deepseek-v4-pro", "deepseek-v4-1-flash-1017", "deepseek-flash", "deepseek-reasoner", "deepseek-chat"] },
        Provider { key: "mistral", label: "Mistral", base_url: "https://api.mistral.ai/v1", env_key: "MISTRAL_API_KEY", kind: "api",
            models: vec!["mistral-large-latest", "mistral-small-latest", "codestral-latest", "ministral-8b-latest", "ministral-3b-latest", "mistral-medium-latest"] },
        Provider { key: "qwen", label: "Qwen (DashScope)", base_url: "https://dashscope-intl.aliyuncs.com/compatible-mode/v1", env_key: "DASHSCOPE_API_KEY", kind: "api",
            models: vec!["qwen3.8-max", "qwen3.8-omni-flash", "qwen-max", "qwen2.5-coder-32b-instruct", "qwq-plus"] },
        // Z.ai (Zhipu / GLM). OpenAI-compatible open platform endpoint.
        // Z.ai GLM. `kind: "cli"` so a run can drive GLM agentically through the
        // Claude Code CLI using Z.ai's Anthropic-compatible endpoint (the Z.ai
        // devpack "cline"/"zcode" integration) — the base URL + auth token are
        // injected for the `claude` binary in chat_claude_stream. The plain HTTP
        // API path (api.z.ai/api/paas/v4, OpenAI-compatible) still works too.
        Provider { key: "zai", label: "Z.ai (GLM)", base_url: "https://api.z.ai/api/paas/v4", env_key: "ZAI_API_KEY", kind: "cli",
            models: vec!["glm-5.3", "glm-5.2", "glm-5.1", "glm-5.3-flashx", "glm-4.6"] },
        Provider { key: "groq", label: "Groq", base_url: "https://api.groq.com/openai/v1", env_key: "GROQ_API_KEY", kind: "api",
            models: vec!["llama-3.3-70b-versatile", "qwen-2.5-coder-32b"] },
        Provider { key: "together", label: "Together AI", base_url: "https://api.together.xyz/v1", env_key: "TOGETHER_API_KEY", kind: "api",
            models: vec!["Qwen/Qwen2.5-Coder-32B-Instruct", "deepseek-ai/DeepSeek-R1", "meta-llama/Llama-3.3-70B-Instruct-Turbo"] },
        // Moonshot AI (Kimi). OpenAI-compatible; use api.moonshot.cn for the CN endpoint.
        Provider { key: "moonshot", label: "Moonshot AI (Kimi)", base_url: "https://api.moonshot.ai/v1", env_key: "MOONSHOT_API_KEY", kind: "api",
            models: vec!["kimi-k3", "kimi-k2", "moonshot-v1-128k", "moonshot-v1-32k"] },
        // LiteLLM proxy (OpenAI-compatible). Point at your gateway with
        // LITELLM_BASE_URL (default http://localhost:4000/v1); key = LITELLM_API_KEY.
        // Use `litellm:<any-model-the-proxy-routes>` — model names pass through.
        Provider { key: "litellm", label: "LiteLLM (proxy)", base_url: "http://localhost:4000/v1", env_key: "LITELLM_API_KEY", kind: "api",
            models: vec!["gpt-4o", "claude-3-7-sonnet", "gemini/gemini-2.5-pro"] },
        Provider { key: "openrouter", label: "OpenRouter", base_url: "https://openrouter.ai/api/v1", env_key: "OPENROUTER_API_KEY", kind: "api",
            models: vec!["anthropic/claude-fable-5-2", "anthropic/claude-mythos-5-2", "anthropic/claude-opus-5-5", "anthropic/claude-fable-5-1", "anthropic/claude-mythos-5-1", "anthropic/claude-opus-4-8", "z-ai/glm-5.3", "qwen/qwen3.8-max", "deepseek/deepseek-v4.1-flash-1017", "deepseek/deepseek-v4.1-flash", "deepseek/deepseek-v4-pro", "meta-llama/llama-3.3-70b-instruct"] },
        Provider { key: "orcarouter", label: "OrcaRouter", base_url: "https://api.orcarouter.ai/v1", env_key: "ORCAROUTER_API_KEY", kind: "api",
            models: vec!["orcarouter/auto", "orcarouter/free", "orcarouter/fusion", "deepseek/deepseek-v4.1-flash", "deepseek/deepseek-v4-pro", "deepseek/deepseek-chat"] },
        // AI/ML API — OpenAI-compatible gateway (https://aimlapi.com). The base
        // URL is fixed (no env override), so AIMLAPI_API_KEY only goes to
        // api.aimlapi.com. Use `aimlapi:<model-id>` with any chat model it
        // lists at /v1/models; the defaults below all support tool calls and streaming.
        Provider { key: "aimlapi", label: "AI/ML API", base_url: "https://api.aimlapi.com/v1", env_key: "AIMLAPI_API_KEY", kind: "api",
            models: vec!["anthropic/claude-opus-5-5", "anthropic/claude-sonnet-5-5", "openai/gpt-5.6-sol", "google/gemini-3.8-flash", "x-ai/grok-4-7", "zhipu/glm-5.3", "alibaba/qwen3.8-max", "moonshot/kimi-k3-1-pro", "deepseek/deepseek-v4-pro", "deepseek/deepseek-v4.1-flash"] },
        // bf16.ai — 1M-context uncensored open-weight models with Zero Data Retention
        // and native tool calling (https://bf16.ai). Keys start with `sk-bf16-`.
        Provider { key: "bf16", label: "bf16.ai", base_url: "https://api.bf16.ai/v1", env_key: "BF16_API_KEY", kind: "api",
            models: vec!["bf16/auto", "bf16/auto:coding", "deepseek/deepseek-v4.1-flash-uncensored", "deepseek/deepseek-v4.1-flash-uncensored-fast", "zai-org/glm-5.3-uncensored", "zai-org/glm-5.3-flash-uncensored", "moonshotai/kimi-k3.1-pro-uncensored", "qwen/qwen4-35b-a3b-uncensored"] },
        // OpenCode Zen — the curated OpenAI-compatible gateway behind the
        // `opencode` CLI (https://opencode.ai/zen). Works two ways, like
        // anthropic/openai/xai/gemini above: as a plain API-key provider here,
        // or (with --subscription) driven through the locally-installed
        // `opencode` agentic CLI on the user's own Zen/plan login — no key
        // needed in that mode. `kind: "cli"` reflects the latter.
        Provider { key: "opencode", label: "OpenCode Zen", base_url: "https://opencode.ai/zen/v1", env_key: "OPENCODE_API_KEY", kind: "cli",
            models: vec!["claude-fable-5-2", "claude-mythos-5-2", "claude-opus-5-5", "claude-fable-5-1", "claude-mythos-5-1", "claude-opus-5", "claude-sonnet-5", "gpt-6-sol", "gpt-5.6-sol", "gpt-5.5", "gemini-3-pro", "gemini-3.8-flash", "grok-4.7", "grok-4.5", "glm-5.3", "deepseek-v4.1", "deepseek-v4-pro", "qwen3.8-max", "kimi-k3"] },
        // Nous Research — Hermes models via the Nous Portal. As an API-key
        // provider here (OpenAI-compatible `inference-api.nousresearch.com`),
        // or (with --subscription) driven through the `hermes` CLI
        // (NousResearch/hermes-agent) on the user's OAuth Portal login
        // (`hermes setup --portal`) — 300+ routed frontier models, no key.
        // The Hermes portal routes 300+ models, so the model name passes through
        // (`hermes chat -m <model> --provider nous`): `nous:qwen3.8-max` and other
        // routed models work even though only the Hermes-family defaults are listed.
        Provider { key: "nous", label: "Nous Research (Hermes)", base_url: "https://inference-api.nousresearch.com/v1", env_key: "NOUS_API_KEY", kind: "cli",
            models: vec!["Hermes-4-405B", "Hermes-4-70B", "DeepHermes-3-Mistral-24B-Preview", "claude-fable-5-2", "claude-mythos-5-2", "claude-mythos-5-1", "qwen3.8-max", "qwen3.8-omni-flash"] },
        // Azure OpenAI (OpenAI-compatible). Set AZURE_OPENAI_ENDPOINT (e.g.
        // https://<resource>.openai.azure.com), optionally AZURE_OPENAI_API_VERSION
        // (default 2024-10-21), and use `azure:<your-deployment-name>` as the model.
        // base_url is resolved from the endpoint at call time; auth uses an api-key header.
        Provider { key: "azure", label: "Azure OpenAI", base_url: "", env_key: "AZURE_OPENAI_API_KEY", kind: "api",
            models: vec!["gpt-4o", "gpt-4o-mini", "gpt-5.1", "o4-mini"] },
        // AWS Bedrock — native, SigV4-signed Bedrock Runtime `Converse` API (no
        // OpenAI shim). Uses the standard AWS credential/region env chain:
        // AWS_ACCESS_KEY_ID + AWS_SECRET_ACCESS_KEY (+ AWS_SESSION_TOKEN), region
        // from BEDROCK_REGION / AWS_REGION / AWS_DEFAULT_REGION. Use
        // `bedrock:<model-id>` (e.g. `bedrock:anthropic.claude-3-5-sonnet-20241022-v2:0`);
        // override the endpoint with BEDROCK_ENDPOINT (VPC endpoint / gateway).
        Provider { key: "bedrock", label: "AWS Bedrock", base_url: "", env_key: "AWS_ACCESS_KEY_ID", kind: "api",
            models: vec!["anthropic.claude-3-5-sonnet-20241022-v2:0", "anthropic.claude-3-5-haiku-20241022-v1:0", "us.anthropic.claude-3-5-sonnet-20241022-v2:0", "meta.llama3-3-70b-instruct-v1:0", "amazon.nova-pro-v1:0", "amazon.nova-lite-v1:0"] },
        // Venice AI — OpenAI-compatible broker that serves open-weight and
        // uncensored model variants the vendor's own API does not (e.g.
        // deepseek-v4-1-flash-1017-uncensored). Use `venice:<model>` with any
        // model Venice routes; the defaults below are what it has listed.
        Provider { key: "venice", label: "Venice AI", base_url: "https://api.venice.ai/api/v1", env_key: "VENICE_API_KEY", kind: "api",
            models: vec!["deepseek-v4-1-flash-1017-uncensored", "venice-uncensored", "llama-3.3-70b", "qwen3-235b", "dolphin-mistral-24b-venice-edition"] },
        Provider { key: "morse", label: "Morse", base_url: "https://inference.trymorse.ai/v1", env_key: "MORSE_API_KEY", kind: "api",
            models: vec!["z-ai/glm-5.3-uncensored", "deepseek-ai/deepseek-v4.1-flash-uncensored", "moonshotai/kimi-k3.1-pro-uncensored", "qwen/qwen3.8-27b-uncensored", "z-ai/glm-5.3-flash-uncensored", "deepseek/deepseek-v4-pro"] },
        Provider { key: "nodecode", label: "Nodecode", base_url: "https://api.nodecode.ai/v1", env_key: "NODECODE_API_KEY", kind: "api",
            models: vec!["nodecode-cyber-v1"] },
        // Scrokroad — OpenAI-compatible API for open-weight models, uncensored variants
        // included (https://scrokroad.com/docs). Keys start with `sk_sr_`.
        Provider { key: "scrokroad", label: "Scrokroad", base_url: "https://api.scrokroad.com/v1", env_key: "SCROKROAD_API_KEY", kind: "api",
            models: vec!["deepseek-v4.1-flash-uncensored", "deepseek-v4.1-flash-uncensored-turbo", "glm-5.3-uncensored", "glm-5.3-flash-uncensored", "glm-5.4-uncensored", "kimi-k3.1-pro-uncensored", "qwen4-35b-uncensored"] },
        Provider { key: "ollama", label: "Ollama (local)", base_url: "http://localhost:11434/v1", env_key: "OLLAMA_API_KEY", kind: "api",
            models: vec!["qwen2.5-coder:32b", "qwq:32b", "deepseek-r1:32b", "llama3.3:70b"] },
        // llama.cpp server (`llama-server`, OpenAI-compatible). Runs CPU-only or
        // GPU-offloaded, fully local & uncensored — no API key. Point at your
        // server with LLAMACPP_BASE_URL (default http://localhost:8080/v1); the
        // `model` name is whatever gguf you loaded (pass-through).
        Provider { key: "llamacpp", label: "llama.cpp (local)", base_url: "http://localhost:8080/v1", env_key: "LLAMACPP_API_KEY", kind: "api",
            models: vec!["qwen2.5-coder-32b-instruct", "dolphin-2.9-llama3-70b", "deepseek-r1-distill-qwen-32b", "llama-3.3-70b-instruct"] },
        // vLLM's own OpenAI-compatible server (`vllm serve ...`). Local, GPU-backed,
        // no API key by default. Point at your server with VLLM_BASE_URL (default
        // http://localhost:8000/v1); `model` is whatever you served (pass-through).
        Provider { key: "vllm", label: "vLLM (local)", base_url: "http://localhost:8000/v1", env_key: "VLLM_API_KEY", kind: "api",
            models: vec!["deepseek-v4-1-flash-1017", "qwen2.5-coder-32b-instruct", "llama-3.3-70b-instruct"] },
        // LM Studio's local server (OpenAI-compatible, GUI model manager). Point at
        // your instance with LMSTUDIO_BASE_URL (default http://localhost:1234/v1).
        Provider { key: "lmstudio", label: "LM Studio (local)", base_url: "http://localhost:1234/v1", env_key: "LMSTUDIO_API_KEY", kind: "api",
            models: vec!["qwen2.5-coder-32b-instruct", "deepseek-r1-distill-qwen-32b", "llama-3.3-70b-instruct"] },
    ]
}

pub fn provider_for(key: &str) -> Option<Provider> {
    providers()
        .into_iter()
        .find(|p| p.key == key)
        .or_else(|| crate::custom_providers::cached_provider_for(key))
}

/// Resolve a provider's API key from the environment, honoring common aliases.
/// For Gemini we also accept `GOOGLE_API_KEY` (Google's standard env var name)
/// when `GEMINI_API_KEY` is unset.
fn resolve_key(p: &Provider) -> String {
    let mut k = std::env::var(p.env_key).unwrap_or_default();
    if k.is_empty() && p.key == "gemini" {
        k = std::env::var("GOOGLE_API_KEY").unwrap_or_default();
    }
    k
}

/// Whether native JSON structured output is enabled (opt-in).
fn json_mode_on() -> bool {
    std::env::var("NEUROSPLOIT_JSON_MODE").ok().as_deref() == Some("1")
}

/// Does this prompt already demand a JSON answer? Used to scope JSON mode to
/// the finding/plan extraction calls instead of forcing it on free-form work.
fn wants_json(system: &str, user: &str) -> bool {
    system.to_ascii_lowercase().contains("json") || user.to_ascii_lowercase().contains("json")
}

/// Providers whose `/chat/completions` endpoint honours
/// `response_format: {"type":"json_object"}`. Local servers and the native
/// Bedrock Converse path are excluded (they either ignore or reject the field).
fn json_mode_supported(key: &str) -> bool {
    matches!(key,
        "openai" | "azure" | "deepseek" | "mistral" | "groq" | "together"
        | "openrouter" | "orcarouter" | "aimlapi" | "bf16" | "nodecode"
        | "moonshot" | "qwen" | "zai" | "xai" | "nvidia_nim" | "gemini"
        | "venice" | "morse" | "nous" | "opencode" | "litellm"
    )
}

/// An inline image for a multimodal (vision) request: a MIME type and the
/// base64-encoded bytes.
#[derive(Clone, Debug)]
pub struct VisionImage {
    pub mime: String,
    pub base64: String,
}

impl VisionImage {
    pub fn new(mime: impl Into<String>, base64: impl Into<String>) -> Self {
        VisionImage { mime: mime.into(), base64: base64.into() }
    }
}

/// Build the `messages` array for a request. With no images this is the plain
/// system+user text pair the text path has always sent; with images the user
/// turn becomes OpenAI-style content parts (text + `image_url` data URIs).
pub fn build_messages(system: &str, user: &str, images: &[VisionImage]) -> serde_json::Value {
    if images.is_empty() {
        return serde_json::json!([
            {"role": "system", "content": system},
            {"role": "user", "content": user}
        ]);
    }
    let mut parts = vec![serde_json::json!({ "type": "text", "text": user })];
    for img in images {
        parts.push(serde_json::json!({
            "type": "image_url",
            "image_url": { "url": format!("data:{};base64,{}", img.mime, img.base64) }
        }));
    }
    serde_json::json!([
        {"role": "system", "content": system},
        {"role": "user", "content": parts}
    ])
}

/// Apply `response_format: {type:"json_object"}` to an OpenAI-compatible request
/// body. `enabled` gates the feature (from the operator flag); the provider must
/// support it and the prompt must already want JSON. Returns true when added.
/// Pure, so it is fully testable without a live provider.
pub fn apply_json_mode(enabled: bool, body: &mut serde_json::Value, provider: &str, system: &str, user: &str) -> bool {
    if enabled && wants_json(system, user) && json_mode_supported(provider) {
        body["response_format"] = serde_json::json!({ "type": "json_object" });
        return true;
    }
    false
}

/// A `provider:model` selection.
#[derive(Clone, Debug)]
pub struct ModelRef {
    pub provider: String,
    pub model: String,
    /// Per-model backend override: `Some(true)` = force subscription CLI,
    /// `Some(false)` = force API, `None` = follow the pool's global flag.
    /// Set via a `:sub`/`:cli` or `:api` suffix on the model string.
    pub force_backend: Option<bool>,
}

impl ModelRef {
    pub fn parse(s: &str) -> ModelRef {
        // Check for :sub/:cli/:api suffix (after the second colon).
        // Format: provider:model[:sub|:cli|:api]
        let (base, force_backend) = if s.ends_with(":sub") || s.ends_with(":cli") {
            (&s[..s.len() - 4], Some(true))
        } else if s.ends_with(":api") {
            (&s[..s.len() - 4], Some(false))
        } else {
            (s, None)
        };
        match base.split_once(':') {
            Some((p, m)) if !m.is_empty() => ModelRef { provider: p.to_string(), model: m.to_string(), force_backend },
            Some((p, _)) => {
                let model = provider_for(p)
                    .and_then(|prov| prov.models.first().map(|s| s.to_string()))
                    .unwrap_or_default();
                ModelRef { provider: p.to_string(), model, force_backend }
            }
            None => ModelRef { provider: "anthropic".into(), model: base.to_string(), force_backend },
        }
    }
    pub fn label(&self) -> String {
        let suffix = match self.force_backend {
            Some(true) => ":sub",
            Some(false) => ":api",
            None => "",
        };
        format!("{}:{}{}", self.provider, self.model, suffix)
    }
    /// Whether this model should use the subscription CLI backend, given the
    /// pool-level `subscription` flag.
    pub fn use_cli(&self, pool_subscription: bool) -> bool {
        let want_cli = self.force_backend.unwrap_or(pool_subscription);
        want_cli && cli_binary_for(&self.provider).is_some()
    }
}

/// OpenAI-compatible chat client shared across the model pool.
#[derive(Clone)]
pub struct ChatClient {
    http: reqwest::Client,
}

/// HTTP request timeout (seconds) for an API chat completion. Large reasoning
/// responses (GLM/DeepSeek, raised `max_tokens`) can take minutes, so the
/// default is generous; override with `NEUROSPLOIT_HTTP_TIMEOUT` (seconds).
fn http_timeout_secs() -> u64 {
    std::env::var("NEUROSPLOIT_HTTP_TIMEOUT")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(300)
}

/// Per-provider HTTP clients, for the custom providers that need their own
/// egress route or User-Agent. Built once per provider and reused: a reqwest
/// Client owns a connection pool, so building one per request would open a new
/// connection every time.
fn client_for(name: &str, prof: &crate::custom_providers::CustomProvider) -> reqwest::Client {
    use std::sync::{Mutex, OnceLock};
    static CLIENTS: OnceLock<Mutex<std::collections::HashMap<String, reqwest::Client>>> =
        OnceLock::new();
    let cache = CLIENTS.get_or_init(|| Mutex::new(std::collections::HashMap::new()));

    // Key on the settings, not just the name, so editing a profile takes effect
    // without a restart.
    let key = format!("{name}|{}|{}", prof.proxy, prof.user_agent);
    if let Ok(g) = cache.lock() {
        if let Some(c) = g.get(&key) {
            return c.clone();
        }
    }

    let mut b = reqwest::Client::builder().timeout(Duration::from_secs(http_timeout_secs()));
    if !prof.proxy.trim().is_empty() {
        match reqwest::Proxy::all(prof.proxy.trim()) {
            Ok(p) => b = b.proxy(p),
            // A misconfigured proxy must not silently become a direct
            // connection: that is the one outcome an operator routing through
            // a proxy cannot afford.
            Err(e) => {
                eprintln!("  [!] provider '{name}': proxy '{}' rejected ({e}) — refusing to fall back to a direct connection", prof.proxy);
                b = b.proxy(reqwest::Proxy::all("http://127.0.0.1:1").unwrap());
            }
        }
    }
    if !prof.user_agent.trim().is_empty() {
        b = b.user_agent(prof.user_agent.trim());
    }
    let client = b.build().unwrap_or_else(|_| reqwest::Client::new());
    if let Ok(mut g) = cache.lock() {
        g.insert(key, client.clone());
    }
    client
}

/// A stable id for this process, for `session_header`.
fn session_id() -> &'static str {
    use std::sync::OnceLock;
    static ID: OnceLock<String> = OnceLock::new();
    ID.get_or_init(|| {
        format!("ns-{:x}", std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0))
    })
}

impl ChatClient {
    pub fn new() -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(http_timeout_secs()))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        ChatClient { http }
    }

    /// One chat completion. Errors (missing key, network, non-2xx) propagate so
    /// the pool can fail over to the next candidate model.
    pub async fn chat(&self, m: &ModelRef, system: &str, user: &str) -> Result<String> {
        self.chat_labeled("", m, system, user).await
    }

    /// Same as [`chat`], attributing the provider-reported usage to `label` in
    /// the [`crate::usage`] ledger.
    pub async fn chat_labeled(&self, label: &str, m: &ModelRef, system: &str, user: &str) -> Result<String> {
        self.chat_core(label, m, system, user, &[]).await
    }

    /// Multimodal (vision) completion: send `images` alongside the text prompt.
    /// Only providers/models that accept OpenAI-style image content parts will
    /// succeed; callers gate on that capability.
    pub async fn chat_vision(&self, label: &str, m: &ModelRef, system: &str, user: &str, images: &[VisionImage]) -> Result<String> {
        self.chat_core(label, m, system, user, images).await
    }

    async fn chat_core(&self, label: &str, m: &ModelRef, system: &str, user: &str, images: &[VisionImage]) -> Result<String> {
        let p = provider_for(&m.provider)
            .ok_or_else(|| anyhow!("unknown provider '{}'", m.provider))?;
        // AWS Bedrock speaks its own SigV4-signed Converse API, not the OpenAI
        // schema — handle it before the API-key / URL construction below.
        if p.key == "bedrock" {
            return self.chat_bedrock(label, m, system, user).await;
        }
        let key = resolve_key(&p);
        if key.is_empty() && p.key != "ollama" && p.key != "litellm" && p.key != "llamacpp" && p.key != "vllm" && p.key != "lmstudio" {
            let hint = if p.key == "gemini" { format!("{} (or GOOGLE_API_KEY)", p.env_key) } else { p.env_key.to_string() };
            return Err(anyhow!("no API key ({}) for provider '{}'", hint, p.key));
        }
        // Azure OpenAI uses a per-resource endpoint + deployment + api-version,
        // and authenticates with an `api-key` header instead of Bearer.
        let azure = p.key == "azure";
        let url = if azure {
            let endpoint = std::env::var("AZURE_OPENAI_ENDPOINT").unwrap_or_default();
            if endpoint.is_empty() {
                return Err(anyhow!("set AZURE_OPENAI_ENDPOINT (e.g. https://<resource>.openai.azure.com) for the azure provider"));
            }
            let ver = std::env::var("AZURE_OPENAI_API_VERSION").unwrap_or_else(|_| "2024-10-21".to_string());
            // `model` is the Azure DEPLOYMENT name (use `azure:<deployment>`).
            format!("{}/openai/deployments/{}/chat/completions?api-version={}",
                endpoint.trim_end_matches('/'), m.model, ver)
        } else {
            // Allow an env base-URL override (LiteLLM gateway, self-hosted proxies, …).
            let base = match p.key {
                "litellm" => std::env::var("LITELLM_BASE_URL").unwrap_or_else(|_| p.base_url.to_string()),
                "ollama" => {
                    let raw = std::env::var("OLLAMA_BASE_URL").unwrap_or_else(|_| p.base_url.to_string());
                    let trimmed = raw.trim_end_matches('/');
                    if trimmed.ends_with("/v1") { raw } else { format!("{trimmed}/v1") }
                }
                "llamacpp" => std::env::var("LLAMACPP_BASE_URL").unwrap_or_else(|_| p.base_url.to_string()),
                "vllm" => std::env::var("VLLM_BASE_URL").unwrap_or_else(|_| p.base_url.to_string()),
                "lmstudio" => std::env::var("LMSTUDIO_BASE_URL").unwrap_or_else(|_| p.base_url.to_string()),
                _ => p.base_url.to_string(),
            };
            format!("{}/chat/completions", base.trim_end_matches('/'))
        };
        let mut body = serde_json::json!({
            "model": m.model,
            "max_tokens": max_tokens_for(&m.model),
            "temperature": temperature_for(),
            "messages": build_messages(system, user, images)
        });
        // Native JSON structured output for providers that honour it (opt-in).
        let _json = apply_json_mode(json_mode_on(), &mut body, p.key, system, user);
        // A custom provider may need its own egress route or headers, so it
        // gets its own client. Built-ins share the one on self.
        let prof = crate::custom_providers::profile(
            &crate::custom_providers::install_base(), &m.provider,
        );
        let http = match prof.as_ref() {
            Some(c) if !c.proxy.trim().is_empty() || !c.user_agent.trim().is_empty() => {
                client_for(&m.provider, c)
            }
            _ => self.http.clone(),
        };

        let mut req = http.post(&url).json(&body);
        if !key.is_empty() {
            if azure { req = req.header("api-key", &key); } else { req = req.bearer_auth(&key); }
        }
        // Gateways that pin prompt-cache routing on a session id want it stable
        // across a run and distinct between runs.
        if let Some(c) = prof.as_ref() {
            if !c.session_header.trim().is_empty() {
                req = req.header(c.session_header.trim(), session_id());
            }
        }
        let resp = req.send().await.map_err(|e| {
            if e.is_connect() {
                let local = matches!(p.key, "ollama" | "litellm" | "llamacpp");
                if local {
                    anyhow!("{} connection refused at {} — is the server running? ({})", p.key, url, e)
                } else {
                    anyhow!("{} connection error: {}", p.key, e)
                }
            } else if e.is_timeout() {
                anyhow!("{} request timed out ({}s) for model '{}' — raise NEUROSPLOIT_HTTP_TIMEOUT, or the model may be too large/slow for this prompt", p.key, http_timeout_secs(), m.model)
            } else {
                anyhow!("{} request error: {}", p.key, e)
            }
        })?;
        let status = resp.status();
        // Read the body explicitly: a failure here (connection dropped mid-stream,
        // or the request timeout firing while a large response is still streaming)
        // must surface as itself, not get silently flattened to "" and then
        // reappear downstream as a bogus "EOF while parsing" JSON error.
        let text = resp.text().await.map_err(|e| {
            if e.is_timeout() {
                anyhow!("{} response body read timed out ({}s) for model '{}' — large/slow response was cut off mid-stream; raise NEUROSPLOIT_HTTP_TIMEOUT or lower max_tokens", p.key, http_timeout_secs(), m.model)
            } else {
                anyhow!("{} response body read failed (status {}) for model '{}': {}", p.key, status, m.model, e)
            }
        })?;
        if !status.is_success() {
            return Err(anyhow!("{} returned {}: {}", p.key, status, truncate(&text, 200)));
        }
        if text.trim().is_empty() {
            return Err(anyhow!("{} returned an empty body (status {}) for model '{}'", p.key, status, m.model));
        }
        let v: serde_json::Value = match serde_json::from_str(&text) {
            Ok(v) => v,
            Err(e) => {
                // Some gateways emit Server-Sent Events even when stream wasn't
                // requested. Reassemble the answer from the `data:` frames before
                // giving up; only then report an unparseable body (with a snippet,
                // so a truncated/HTML/error page is actually diagnosable).
                if let Some(sse) = parse_sse_content(&text) {
                    if !sse.trim().is_empty() {
                        return Ok(sse);
                    }
                }
                return Err(anyhow!(
                    "{} returned unparseable body ({} bytes, model '{}'): {} — body starts: {}",
                    p.key, text.len(), m.model, e, truncate(text.trim_start(), 300)
                ));
            }
        };
        if let Some((i, o, c)) = v.get("usage").and_then(crate::usage::parse) {
            crate::usage::record(label, i, o, c);
            crate::budget::cost_ledger().record(label, &m.model, i, o, c);
        }
        let choice = &v["choices"][0];
        if choice.is_null() {
            // Some providers signal a soft failure with an empty `choices` and an
            // `error` object in an otherwise-200 body — surface that, not a blank.
            let err = v["error"]["message"].as_str().unwrap_or("empty choices");
            return Err(anyhow!("{} returned no choices: {}", p.key, truncate(err, 200)));
        }
        let content = extract_message_text(&choice["message"]);
        let finish = choice["finish_reason"].as_str().unwrap_or("unknown");
        if content.trim().is_empty() {
            let hint = if finish == "length" {
                " — raised max_tokens may help, or the model is reasoning-heavy for this prompt size"
            } else {
                ""
            };
            return Err(anyhow!(
                "{} returned empty content (finish_reason={finish}, model='{}'){hint}",
                p.key, m.model
            ));
        }
        // Output hit token limit with partial content — the JSON findings
        // block is likely truncated. Warn so the operator knows findings may
        // be lost, and the truncation-repair parser can attempt recovery.
        if finish == "length" {
            eprintln!(
                "[models] ⚠ agent {}: output truncated (finish_reason=length, {} chars, max_tokens={}). JSON repair will attempt recovery.",
                label, content.len(), max_tokens_for(&m.model)
            );
        }
        Ok(content)
    }
}

impl ChatClient {
    /// Complete via a locally-installed **agentic CLI subscription** (Claude
    /// Code / Codex / Grok / Gemini) instead of an API key. This uses the user's
    /// logged-in subscription, so no provider key is required.
    ///
    /// When `mcp_config` is set (a path to an `.mcp.json`), Claude/Codex run with
    /// the MCP servers enabled and tool autonomy, so agents can actually drive
    /// **Playwright** (browse, execute JS, screenshot) during execution.
    #[allow(clippy::too_many_arguments)]
    pub async fn chat_cli(
        &self,
        label: &str,
        provider: &str,
        model: &str,
        system: &str,
        user: &str,
        mcp_config: Option<&str>,
        progress: Option<tokio::sync::mpsc::Sender<String>>,
    ) -> Result<String> {
        let bin = cli_binary_for(provider)
            .ok_or_else(|| anyhow!("no CLI/subscription backend for provider '{}'", provider))?;
        let prompt = format!("{system}\n\n{user}");

        // Claude Code can stream structured events (tools, commands, files) which
        // we surface live as a categorized activity feed, attributed to `label`.
        if bin == "claude" {
            return self.chat_claude_stream(label, provider, model, &prompt, mcp_config, progress).await;
        }
        // Codex exec streams JSONL events (`--json`): commands it runs, agent
        // messages, file changes, token usage. Surface them live so recon and
        // exploitation are visible tool-by-tool instead of a silent black box.
        if bin == "codex" {
            return self.chat_codex_stream(label, model, &prompt, mcp_config, progress).await;
        }

        let mut cmd = Command::new(bin);
        // Most agentic CLIs here take the prompt on stdin; opencode and hermes
        // take it as a trailing positional argument instead — track which so we
        // don't also pipe it into stdin below (that would just hang the child
        // waiting on a request it already got as an argv value).
        let mut prompt_via_stdin = true;
        match bin {
            // Codex non-interactive exec (uses the ChatGPT/Codex login), prompt on stdin.
            "codex" => {
                cmd.arg("exec").arg("--model").arg(model)
                    .arg("--dangerously-bypass-approvals-and-sandbox");
                // Codex takes MCP servers as `-c mcp_servers.<name>....` TOML
                // overrides, NOT a config-file path. Read our .mcp.json and inject
                // each server's command/args so the browser MCP actually loads.
                if let Some(mcp) = mcp_config {
                    for (name, cmdline, args) in mcp_servers_from(mcp) {
                        cmd.arg("-c").arg(format!("mcp_servers.{name}.command={cmdline}"));
                        cmd.arg("-c").arg(format!("mcp_servers.{name}.args={args}"));
                    }
                }
                cmd.arg("-");
            }
            // Google Gemini CLI (uses the Gemini subscription login).
            "gemini" => {
                cmd.arg("-m").arg(model);
            }
            // Grok CLI, prompt on stdin (best-effort flags).
            "grok" => {
                cmd.arg("--model").arg(model);
            }
            // OpenCode CLI (`opencode run`) — non-interactive one-shot, prompt
            // as a positional arg, not stdin. `--auto` auto-approves anything
            // not explicitly denied (our equivalent of --dangerously-skip-permissions).
            // MCP (Playwright) is injected via a generated opencode.json pointed
            // at through OPENCODE_CONFIG rather than a CLI flag (opencode has none).
            "opencode" => {
                prompt_via_stdin = false;
                cmd.arg("run").arg("--model").arg(model).arg("--auto");
                if let Some(mcp) = mcp_config {
                    match write_opencode_mcp_config(mcp) {
                        Ok(cfg) => { cmd.env("OPENCODE_CONFIG", cfg); }
                        Err(e) => eprintln!("  [!] opencode MCP config failed: {e}"),
                    }
                }
                cmd.arg(&prompt);
            }
            // Hermes Agent CLI (NousResearch/hermes-agent) — single-query mode.
            // `-q` is the prompt-supplying flag (not a stdin read); `--provider
            // nous` pins the Nous Portal OAuth login; `-Q` quiets banner/spinner
            // for programmatic use; `--yolo` bypasses dangerous-command prompts.
            // No CLI-level MCP hook — Hermes falls back to its own built-in
            // toolsets (web/terminal/computer-use) rather than our Playwright MCP.
            "hermes" => {
                prompt_via_stdin = false;
                cmd.arg("chat").arg("-m").arg(model).arg("--provider").arg("nous")
                    .arg("-Q").arg("--yolo").arg("-q").arg(&prompt);
            }
            _ => {}
        }
        cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
        let mut child = cmd.spawn().map_err(|e| anyhow!("spawn {} failed: {}", bin, e))?;
        if prompt_via_stdin {
            if let Some(mut stdin) = child.stdin.take() {
                stdin.write_all(prompt.as_bytes()).await?;
                // Drop closes stdin so the CLI processes the prompt and exits.
            }
        } else {
            // Prompt went in as an argv value; close stdin immediately so
            // nothing lingers waiting on it (opencode/hermes never read it).
            drop(child.stdin.take());
        }
        // Cap a single agentic CLI turn so a stuck tool-loop can't hang the run.
        let out = match tokio::time::timeout(Duration::from_secs(600), child.wait_with_output()).await {
            Ok(r) => r?,
            Err(_) => return Err(anyhow!("{} subscription CLI timed out after 600s", bin)),
        };
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let stderr = String::from_utf8_lossy(&out.stderr);
        if !out.status.success() {
            // The CLI often writes the real reason (rate limit, auth) to stdout,
            // not stderr — surface both plus the exit code so the error isn't blank.
            let detail = if !stderr.trim().is_empty() {
                stderr.trim().to_string()
            } else if !stdout.is_empty() {
                stdout.clone()
            } else {
                "no output".to_string()
            };
            // Agentic CLIs (esp. `codex exec` in bypass-sandbox mode) exit
            // non-zero when a tool/command they ran internally returned non-zero
            // (e.g. a curl/nmap that failed) — even though they produced a valid
            // final answer. Treat that as success and use the output; only fail
            // hard on a genuine auth/rate/quota error or when there's no output.
            let low = format!("{stdout}\n{stderr}").to_lowercase();
            let hard = ["not logged in", "please log in", "please login", "run /login",
                "unauthorized", "not authenticated", "invalid api key", "no api key",
                "rate limit", "429", "quota", "credit balance", "usage limit"]
                .iter().any(|k| low.contains(k));
            if !stdout.is_empty() && !hard {
                return Ok(stdout);
            }
            return Err(anyhow!(
                "{} subscription CLI exit {}: {}",
                bin,
                out.status.code().map(|c| c.to_string()).unwrap_or_else(|| "signal".into()),
                truncate(&detail, 240)
            ));
        }
        if stdout.is_empty() {
            return Err(anyhow!("{} subscription CLI returned empty output", bin));
        }
        // Subscription CLIs report a hit session/usage limit as ordinary stdout
        // with a ZERO exit code — a short sentence, not an error. Left as Ok it
        // becomes a "response" the agent then fails to parse, and the run burns
        // every remaining agent against a dead session instead of pausing. Catch
        // the sentinel (kept short so a real finding that merely mentions "rate
        // limit" is not misread) and surface it as exhaustion so the pool parks.
        let low = stdout.to_lowercase();
        let session_dead = stdout.len() < 300 && [
            "session limit", "you've hit your", "you have hit your", "usage limit",
            "resets ", "reset at", "try again later", "come back later",
        ].iter().any(|k| low.contains(k));
        if session_dead {
            return Err(anyhow!("{} subscription session/usage limit reached: {}", bin, truncate(&stdout, 160)));
        }
        Ok(stdout)
    }

    /// Drive Claude Code with `--output-format stream-json` and surface its
    /// activity as a live, categorized feed (states, tools, commands, files).
    /// Tagged events are sent to `progress`; the final assistant text is returned.
    async fn chat_claude_stream(
        &self,
        label: &str,
        provider: &str,
        model: &str,
        prompt: &str,
        mcp_config: Option<&str>,
        progress: Option<tokio::sync::mpsc::Sender<String>>,
    ) -> Result<String> {
        let mut cmd = Command::new("claude");
        cmd.arg("-p").arg("--model").arg(model)
            .arg("--output-format").arg("stream-json").arg("--verbose")
            .arg("--dangerously-skip-permissions")
            // Use the user's subscription login but ignore their personal ~/.claude
            // setup (CLAUDE.md, output style, hooks, project settings): an output-style
            // footer otherwise corrupts every reply so extract_findings sees no JSON.
            .arg("--setting-sources").arg("")
            .env("IS_SANDBOX", "1");
        if provider == "zai" {
            // Z.ai GLM via the Claude Code CLI (devpack / cline / zcode): point
            // the CLI at Z.ai's Anthropic-compatible endpoint and authenticate
            // with the Z.ai key, so `claude --model glm-5.3` drives GLM.
            let token = std::env::var("ZAI_API_KEY").unwrap_or_default();
            if token.trim().is_empty() {
                return Err(anyhow!("Z.ai GLM via CLI needs ZAI_API_KEY (get a key at https://z.ai, see https://docs.z.ai/devpack/tool/cline)"));
            }
            cmd.env("ANTHROPIC_BASE_URL", zai_anthropic_base_url())
                .env("ANTHROPIC_AUTH_TOKEN", token)
                .env_remove("ANTHROPIC_API_KEY");
        } else {
            // Subscription mode means the `claude` CLI must authenticate with the
            // user's logged-in session. A stray ANTHROPIC_API_KEY in the inherited
            // environment (e.g. an invalid/stale key saved in the web console)
            // makes the CLI switch to API-key billing and fail with
            // "Invalid API key · Fix external API key". Strip it so the CLI
            // always uses the subscription login here.
            //
            // ANTHROPIC_AUTH_TOKEN / ANTHROPIC_BASE_URL are different: when both
            // are set they describe an Anthropic-compatible gateway (e.g. a
            // local model gateway) that the CLI authenticates through. Stripping
            // them forced the CLI onto the subscription OAuth login, which then
            // failed with "OAuth session expired and could not be refreshed"
            // even though the gateway login worked. Keep them when present.
            cmd.env_remove("ANTHROPIC_API_KEY");
        }
        if let Some(mcp) = mcp_config {
            cmd.arg("--mcp-config").arg(mcp);
        }
        cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
        let mut child = cmd.spawn().map_err(|e| anyhow!("spawn claude failed: {e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(prompt.as_bytes()).await?;
        }
        let stdout = child.stdout.take().ok_or_else(|| anyhow!("no stdout"))?;
        let mut lines = BufReader::new(stdout).lines();
        // Tag every streamed event with the agent label so the feed is attributable.
        let lbl = if label.is_empty() { String::new() } else { format!("@{label} ") };
        let emit = |s: String| {
            if let Some(tx) = &progress {
                let _ = tx.try_send(format!("{lbl}{s}"));
            }
        };

        let mut result = String::new();
        let mut had_err = String::new();
        let read = async {
            while let Ok(Some(line)) = lines.next_line().await {
                let Ok(v) = serde_json::from_str::<serde_json::Value>(&line) else { continue };
                match v.get("type").and_then(|t| t.as_str()) {
                    Some("assistant") => {
                        if let Some(content) = v.pointer("/message/content").and_then(|c| c.as_array()) {
                            for blk in content {
                                match blk.get("type").and_then(|t| t.as_str()) {
                                    Some("text") => {
                                        if let Some(t) = blk.get("text").and_then(|x| x.as_str()) {
                                            let t = t.trim();
                                            if !t.is_empty() {
                                                emit(format!("ai: {}", truncate(t, 240)));
                                            }
                                        }
                                    }
                                    Some("tool_use") => {
                                        let name = blk.get("name").and_then(|x| x.as_str()).unwrap_or("tool");
                                        let input = blk.get("input");
                                        emit(tool_event(name, input));
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }
                    Some("result") => {
                        if let Some(r) = v.get("result").and_then(|x| x.as_str()) {
                            result = r.to_string();
                        }
                        // Token/cost telemetry from the final result event.
                        let ti = v.pointer("/usage/input_tokens").and_then(|x| x.as_u64());
                        let to = v.pointer("/usage/output_tokens").and_then(|x| x.as_u64());
                        let cost = v.get("total_cost_usd").and_then(|x| x.as_f64());
                        if let Some(u) = v.get("usage") {
                            if let Some((i, o, c)) = crate::usage::parse(u) {
                                crate::usage::record(label, i, o, c);
                                crate::budget::cost_ledger().record(label, model, i, o, c);
                            }
                        }
                        if ti.is_some() || to.is_some() || cost.is_some() {
                            emit(format!("tokens: in={} out={} cost=${:.4}",
                                ti.unwrap_or(0), to.unwrap_or(0), cost.unwrap_or(0.0)));
                        }
                        if v.get("is_error").and_then(|x| x.as_bool()).unwrap_or(false) {
                            had_err = v.get("result").and_then(|x| x.as_str()).unwrap_or("error").to_string();
                        }
                    }
                    _ => {}
                }
            }
        };
        // Bound the whole streamed turn.
        if tokio::time::timeout(Duration::from_secs(900), read).await.is_err() {
            return Err(anyhow!("claude stream timed out after 900s"));
        }
        let _ = child.wait().await;
        if !had_err.is_empty() && result.is_empty() {
            return Err(anyhow!("claude: {}", truncate(&had_err, 240)));
        }
        if result.is_empty() {
            return Err(anyhow!("claude stream produced no result"));
        }
        Ok(result)
    }

    /// Drive `codex exec --json` and surface its JSONL event stream as a live,
    /// categorized activity feed (commands, agent messages, file changes, MCP
    /// tool calls, token usage). The final agent message is returned as the
    /// result. Mirrors `chat_claude_stream` so Codex runs are just as visible.
    async fn chat_codex_stream(
        &self,
        label: &str,
        model: &str,
        prompt: &str,
        mcp_config: Option<&str>,
        progress: Option<tokio::sync::mpsc::Sender<String>>,
    ) -> Result<String> {
        let mut cmd = Command::new("codex");
        cmd.arg("exec").arg("--json").arg("--model").arg(model)
            .arg("--dangerously-bypass-approvals-and-sandbox")
            // Subscription mode uses the ChatGPT/Codex login; a stray
            // OPENAI_API_KEY in the environment makes codex bill the API key
            // instead. Strip it so the subscription login is used here.
            .env_remove("OPENAI_API_KEY");
        if let Some(mcp) = mcp_config {
            for (name, cmdline, args) in mcp_servers_from(mcp) {
                cmd.arg("-c").arg(format!("mcp_servers.{name}.command={cmdline}"));
                cmd.arg("-c").arg(format!("mcp_servers.{name}.args={args}"));
            }
        }
        cmd.arg("-");
        cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
        let mut child = cmd.spawn().map_err(|e| anyhow!("spawn codex failed: {e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(prompt.as_bytes()).await?;
            // Drop closes stdin so Codex processes the prompt and exits.
        }
        let stdout = child.stdout.take().ok_or_else(|| anyhow!("no stdout"))?;
        let stderr = child.stderr.take().ok_or_else(|| anyhow!("no stderr"))?;
        let mut lines = BufReader::new(stdout).lines();
        let lbl = if label.is_empty() { String::new() } else { format!("@{label} ") };
        let emit = |s: String| {
            if let Some(tx) = &progress {
                let _ = tx.try_send(format!("{lbl}{s}"));
            }
        };

        // Last agent_message is the model's final answer; keep every one so a
        // run that ends on a tool call still returns the most recent reasoning.
        let mut result = String::new();
        let read = async {
            while let Ok(Some(line)) = lines.next_line().await {
                let Ok(v) = serde_json::from_str::<serde_json::Value>(&line) else { continue };
                let ty = v.get("type").and_then(|t| t.as_str()).unwrap_or("");
                match ty {
                    "item.started" | "item.completed" => {
                        let Some(item) = v.get("item") else { continue };
                        let itype = item.get("type").and_then(|t| t.as_str()).unwrap_or("");
                        match itype {
                            "command_execution" => {
                                // Only announce on start (avoid double lines); note failures on completion.
                                let c = item.get("command").and_then(|x| x.as_str()).unwrap_or("");
                                // Strip the `/bin/sh -lc '...'` wrapper Codex adds.
                                let c = c.strip_prefix("/bin/sh -lc ").map(|s| s.trim_matches('\'')).unwrap_or(c);
                                if ty == "item.started" {
                                    let danger = c.contains("rm -rf") || c.contains("mkfs")
                                        || c.contains(":(){") || c.contains("dd if=") || c.contains("> /dev/");
                                    emit(format!("{}: {}", if danger { "danger" } else { "exec" }, truncate(c, 200)));
                                } else if let Some(code) = item.get("exit_code").and_then(|x| x.as_i64()) {
                                    if code != 0 {
                                        emit(format!("exec: (exit {code}) {}", truncate(c, 120)));
                                    }
                                }
                            }
                            "agent_message" => {
                                if let Some(t) = item.get("text").and_then(|x| x.as_str()) {
                                    let t = t.trim();
                                    if !t.is_empty() {
                                        if ty == "item.completed" { result = t.to_string(); }
                                        emit(format!("ai: {}", truncate(t, 240)));
                                    }
                                }
                            }
                            "file_change" | "patch" => {
                                let p = item.get("path").and_then(|x| x.as_str())
                                    .or_else(|| item.get("file").and_then(|x| x.as_str())).unwrap_or("file");
                                emit(format!("edit: {p}"));
                            }
                            "mcp_tool_call" => {
                                let name = item.get("tool").and_then(|x| x.as_str())
                                    .or_else(|| item.get("name").and_then(|x| x.as_str())).unwrap_or("mcp");
                                emit(format!("tool: {name}"));
                            }
                            "web_search" => {
                                let q = item.get("query").and_then(|x| x.as_str()).unwrap_or("");
                                emit(format!("net: search {}", truncate(q, 100)));
                            }
                            _ => {}
                        }
                    }
                    "turn.completed" => {
                        let ti = v.pointer("/usage/input_tokens").and_then(|x| x.as_u64());
                        let to = v.pointer("/usage/output_tokens").and_then(|x| x.as_u64());
                        if let Some(u) = v.get("usage") {
                            if let Some((i, o, c)) = crate::usage::parse(u) {
                                crate::usage::record(label, i, o, c);
                                crate::budget::cost_ledger().record(label, model, i, o, c);
                            }
                        }
                        if ti.is_some() || to.is_some() {
                            emit(format!("tokens: in={} out={}", ti.unwrap_or(0), to.unwrap_or(0)));
                        }
                    }
                    _ => {}
                }
            }
        };
        // Bound the whole streamed turn (matches the buffered path's cap).
        if tokio::time::timeout(Duration::from_secs(900), read).await.is_err() {
            return Err(anyhow!("codex stream timed out after 900s"));
        }
        let status = child.wait().await.ok();
        // Drain stderr for auth/rate diagnostics if we got nothing usable.
        if result.is_empty() {
            let mut errbuf = String::new();
            let mut el = BufReader::new(stderr).lines();
            while let Ok(Some(l)) = el.next_line().await {
                if !errbuf.is_empty() { errbuf.push('\n'); }
                errbuf.push_str(&l);
                if errbuf.len() > 2000 { break; }
            }
            let low = errbuf.to_lowercase();
            let hard = ["not logged in", "please log in", "please login", "run /login",
                "unauthorized", "not authenticated", "invalid api key", "no api key",
                "rate limit", "429", "quota", "credit balance", "usage limit"]
                .iter().any(|k| low.contains(k));
            let code = status.and_then(|s| s.code()).map(|c| c.to_string()).unwrap_or_else(|| "signal".into());
            if hard || !errbuf.trim().is_empty() {
                return Err(anyhow!("codex subscription CLI exit {}: {}", code, truncate(errbuf.trim(), 240)));
            }
            return Err(anyhow!("codex stream produced no result"));
        }
        Ok(result)
    }
}

/// Categorise a Claude tool_use block into a tagged activity-feed event.
fn tool_event(name: &str, input: Option<&serde_json::Value>) -> String {
    let s = |k: &str| input.and_then(|i| i.get(k)).and_then(|x| x.as_str()).unwrap_or("");
    match name {
        "Bash" => {
            let c = s("command");
            let danger = c.contains("rm -rf") || c.contains("mkfs") || c.contains(":(){")
                || c.contains("dd if=") || c.contains("> /dev/");
            format!("{}: {}", if danger { "danger" } else { "exec" }, truncate(c, 200))
        }
        "Read" => format!("read: {}", s("file_path")),
        "Write" | "Edit" => format!("edit: {}", s("file_path")),
        "Grep" => format!("tool: grep {}", truncate(s("pattern"), 80)),
        "Glob" => format!("tool: glob {}", truncate(s("pattern"), 80)),
        "WebFetch" => format!("net: fetch {}", s("url")),
        n if n.contains("playwright") || n.contains("browser") => {
            let url = s("url");
            format!("net: browser {}{}", n.rsplit('_').next().unwrap_or(n), if url.is_empty() { String::new() } else { format!(" {url}") })
        }
        other => format!("tool: {other}"),
    }
}

/// Parse an `.mcp.json` (`{ "mcpServers": { name: { command, args } } }`) into
/// `(name, command, args_json)` tuples — used to inject servers into Codex's
/// `-c mcp_servers.*` TOML overrides (Codex has no config-file flag).
fn mcp_servers_from(path: &str) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    let Ok(txt) = std::fs::read_to_string(path) else { return out };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&txt) else { return out };
    let servers = v.get("mcpServers").cloned().unwrap_or(v);
    if let Some(obj) = servers.as_object() {
        for (name, s) in obj {
            let command = s.get("command").and_then(|c| c.as_str()).unwrap_or("").to_string();
            if command.is_empty() { continue; }
            let args = s.get("args").cloned().unwrap_or(serde_json::json!([]));
            out.push((name.clone(), command, args.to_string()));
        }
    }
    out
}

/// Map a provider to its local agentic CLI binary (subscription backend).
pub fn cli_binary_for(provider: &str) -> Option<&'static str> {
    match provider {
        "anthropic" => Some("claude"),
        // Z.ai GLM runs through the Claude Code CLI pointed at Z.ai's
        // Anthropic-compatible endpoint (the Z.ai devpack "cline"/"zcode" setup):
        // chat_claude_stream injects ANTHROPIC_BASE_URL + ANTHROPIC_AUTH_TOKEN
        // from ZAI_API_KEY for this provider.
        "zai" => Some("claude"),
        "openai" => Some("codex"),
        "xai" => Some("grok"),
        "gemini" => Some("gemini"),
        "opencode" => Some("opencode"),
        "nous" => Some("hermes"),
        _ => None,
    }
}

/// Z.ai's Anthropic-compatible base URL for driving GLM through the Claude Code
/// CLI (Z.ai devpack / cline / zcode). Overridable for self-hosted gateways.
pub fn zai_anthropic_base_url() -> String {
    std::env::var("ZAI_ANTHROPIC_BASE_URL")
        .or_else(|_| std::env::var("ZAI_CODING_BASE_URL"))
        .unwrap_or_else(|_| "https://api.z.ai/api/anthropic".to_string())
}

/// Is `name` an executable found on PATH?
pub fn binary_in_path(name: &str) -> bool {
    std::env::var_os("PATH")
        .map(|path| std::env::split_paths(&path).any(|dir| dir.join(name).is_file()))
        .unwrap_or(false)
}

/// Which subscription CLI backends are installed locally.
pub fn installed_cli_backends() -> Vec<&'static str> {
    ["claude", "codex", "grok", "gemini", "opencode", "hermes"].into_iter().filter(|b| binary_in_path(b)).collect()
}

/// Login state of a subscription CLI backend.
#[derive(Debug, PartialEq, Eq)]
pub enum LoginStatus {
    NotInstalled,
    LoggedIn,
    NotLoggedIn,
    Unknown, // installed but couldn't determine (timeout / weird output)
}

/// Check whether a subscription CLI is installed AND logged in, by sending it a
/// trivial prompt and inspecting the reply. Cheap (a few tokens) and bounded by a
/// short timeout. Detects the common "not authenticated / please login / no
/// credit" errors so the operator is warned before a whole run comes back empty.
pub async fn cli_login_status(provider: &str) -> LoginStatus {
    let Some(bin) = cli_binary_for(provider) else { return LoginStatus::NotInstalled };
    if !binary_in_path(bin) { return LoginStatus::NotInstalled; }
    // Z.ai GLM runs through the `claude` binary but authenticates with a Z.ai
    // key, not the Claude login — so a trivial `claude` probe here would check
    // the wrong credential. It's usable iff the binary exists and ZAI_API_KEY
    // is set.
    if provider == "zai" {
        let has_key = std::env::var("ZAI_API_KEY").map(|v| !v.trim().is_empty()).unwrap_or(false);
        return if has_key { LoginStatus::LoggedIn } else { LoginStatus::NotLoggedIn };
    }
    let mut cmd = Command::new(bin);
    // opencode/hermes take the probe prompt as an argv value, not stdin.
    let prompt_via_stdin = !matches!(bin, "opencode" | "hermes");
    match bin {
        "claude" => { cmd.arg("-p").arg("--output-format").arg("text").arg("--dangerously-skip-permissions").arg("--setting-sources").arg(""); }
        "codex" => { cmd.arg("exec").arg("--dangerously-bypass-approvals-and-sandbox").arg("-"); }
        "opencode" => { cmd.arg("run").arg("--auto").arg("Reply with exactly: OK"); }
        "hermes" => { cmd.arg("chat").arg("--provider").arg("nous").arg("-Q").arg("--yolo").arg("-q").arg("Reply with exactly: OK"); }
        _ => { cmd.arg("-p"); } // grok / gemini: prompt on stdin
    }
    cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
    let mut child = match cmd.spawn() { Ok(c) => c, Err(_) => return LoginStatus::Unknown };
    if prompt_via_stdin {
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(b"Reply with exactly: OK").await;
        }
    } else {
        drop(child.stdin.take());
    }
    let out = match tokio::time::timeout(Duration::from_secs(45), child.wait_with_output()).await {
        Ok(Ok(o)) => o,
        _ => return LoginStatus::Unknown,
    };
    let text = format!("{}\n{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)).to_lowercase();
    let auth_err = ["not logged in", "please log in", "please login", "run /login", "authenticate",
        "authentication", "unauthorized", "not authenticated", "no credit", "credit balance",
        "invalid api key", "no api key", "sign in", "session expired", "logged out"];
    if auth_err.iter().any(|k| text.contains(k)) {
        return LoginStatus::NotLoggedIn;
    }
    if out.status.success() && text.contains("ok") {
        return LoginStatus::LoggedIn;
    }
    // Produced *some* non-auth output → almost certainly usable.
    if out.status.success() && !text.trim().is_empty() {
        return LoginStatus::LoggedIn;
    }
    LoginStatus::Unknown
}

/// Does this provider's agentic CLI accept a Playwright MCP config?
/// Claude Code, Codex, and OpenCode do (OpenCode via a generated
/// `opencode.json` + `OPENCODE_CONFIG`, see `write_opencode_mcp_config`).
/// Gemini/Grok/Hermes have no CLI-level MCP hook, so they fall back to their
/// own built-in tools (Hermes ships web/terminal/computer-use natively).
pub fn mcp_supported(provider: &str) -> bool {
    matches!(provider, "anthropic" | "openai" | "opencode")
}

/// Convert our `.mcp.json` (`{"mcpServers": {name: {command, args}}}`) into
/// OpenCode's own config schema (`{"mcp": {name: {"type":"local","command":
/// [command, ...args], "enabled": true}}}`) and write it next to the source
/// file. OpenCode has no `--mcp-config` flag; it's pointed at a config file
/// via the `OPENCODE_CONFIG` env var instead (set by the `opencode` arm of
/// `chat_cli`), so this doesn't touch the user's own `opencode.json`.
fn write_opencode_mcp_config(mcp_json_path: &str) -> Result<std::path::PathBuf> {
    let txt = std::fs::read_to_string(mcp_json_path)
        .map_err(|e| anyhow!("read {mcp_json_path}: {e}"))?;
    let v: serde_json::Value = serde_json::from_str(&txt)
        .map_err(|e| anyhow!("parse {mcp_json_path}: {e}"))?;
    let servers = v.get("mcpServers").cloned().unwrap_or(v);
    let mut mcp = serde_json::Map::new();
    if let Some(obj) = servers.as_object() {
        for (name, s) in obj {
            let command = s.get("command").and_then(|c| c.as_str()).unwrap_or("").to_string();
            if command.is_empty() { continue; }
            let mut argv = vec![serde_json::Value::String(command)];
            if let Some(args) = s.get("args").and_then(|a| a.as_array()) {
                argv.extend(args.iter().cloned());
            }
            mcp.insert(name.clone(), serde_json::json!({
                "type": "local",
                "command": argv,
                "enabled": true
            }));
        }
    }
    let cfg = serde_json::json!({
        "$schema": "https://opencode.ai/config.json",
        "mcp": mcp
    });
    let path = std::path::Path::new(mcp_json_path).with_file_name("opencode.json");
    std::fs::write(&path, serde_json::to_string_pretty(&cfg).unwrap_or_default())
        .map_err(|e| anyhow!("write {}: {e}", path.display()))?;
    Ok(path)
}

/// Best-effort ensure the Playwright MCP server is available locally. Requires
/// `npx`; pre-warms `@playwright/mcp` so the first agent call isn't a cold start.
/// Returns Err with a clear reason when it can't be provisioned (caller then
/// degrades to built-in tools).
pub fn ensure_playwright_mcp() -> Result<()> {
    if !binary_in_path("npx") {
        return Err(anyhow!("npx (Node.js) not found — install Node to use Playwright MCP"));
    }
    // `npx -y @playwright/mcp@latest --help` installs the package into the npx
    // cache on first run; ignore non-zero exit (some versions lack --help) as long
    // as the package resolves.
    let out = std::process::Command::new("npx")
        .args(["-y", "@playwright/mcp@latest", "--help"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    if let Err(e) = out {
        return Err(anyhow!("could not provision @playwright/mcp via npx: {e}"));
    }
    // Ensure the Chromium browser the MCP server drives is actually installed —
    // otherwise the FIRST browser action fails/hangs and the agent gives up with
    // no findings (a very common "MCP doesn't execute" cause). Best-effort,
    // skippable via NEUROSPLOIT_SKIP_BROWSER_INSTALL=1; non-fatal on failure.
    if std::env::var("NEUROSPLOIT_SKIP_BROWSER_INSTALL").ok().as_deref() != Some("1") {
        let _ = std::process::Command::new("npx")
            .args(["-y", "playwright", "install", "chromium"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    Ok(())
}

/// Write an `.mcp.json` into `dir` (Playwright by default) and return its path,
/// so the agentic CLI can drive a real browser during execution. If
/// `extra_servers` points at a JSON file shaped like `{ "mcpServers": {...} }`
/// (or just `{...}` of servers), those servers are MERGED in — letting users
/// plug additional MCP tools into the pipeline to potentiate testing.
pub fn write_mcp_config(dir: &std::path::Path, extra_servers: Option<&std::path::Path>) -> std::io::Result<std::path::PathBuf> {
    std::fs::create_dir_all(dir)?;
    let mut servers = serde_json::json!({
        "playwright": { "command": "npx", "args": ["-y", "@playwright/mcp@latest", "--headless", "--isolated"] }
    });
    if let Some(extra) = extra_servers {
        if let Ok(txt) = std::fs::read_to_string(extra) {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&txt) {
                let add = v.get("mcpServers").cloned().unwrap_or(v);
                if let (Some(dst), Some(src)) = (servers.as_object_mut(), add.as_object()) {
                    for (k, val) in src {
                        dst.insert(k.clone(), val.clone());
                    }
                }
            }
        }
    }
    // Curated MCP tool servers selected with --mcp-server (nmap, kali, ...).
    if let Some(dst) = servers.as_object_mut() {
        crate::toolbox::mcp_catalog::merge_selected(dst);
    }
    // C2 opt-in: expose NeuroSploit's own MCP server to the agentic CLI so the
    // LLM can drive listeners, sessions, tasks and WebShells with the same
    // guardrails the CLI enforces (the daemon fails closed when C2 is off).
    if std::env::var("NEUROSPLOIT_C2").ok().as_deref() == Some("1") {
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dst) = servers.as_object_mut() {
                dst.insert("neurosploit".to_string(), serde_json::json!({
                    "command": exe.display().to_string(),
                    "args": ["mcp"]
                }));
            }
        }
    }
    let cfg = serde_json::json!({ "mcpServers": servers });
    let path = dir.join(".mcp.json");
    std::fs::write(&path, serde_json::to_string_pretty(&cfg).unwrap_or_default())?;
    Ok(path)
}

impl Default for ChatClient {
    fn default() -> Self {
        Self::new()
    }
}

/// Sampling temperature for an API chat completion. The default (0.2) keeps the
/// agent consistent and low-"creativity"; raise it for more exploratory runs
/// (0.7) or drop it to 0.0 for deterministic output. Override with
/// `NEUROSPLOIT_TEMPERATURE` (the `--temperature` CLI flag sets this). Values
/// outside the accepted 0.0..=2.0 range are ignored and fall back to the default.
///
/// Only the HTTP API path honours this; the subscription-CLI backends
/// (`chat_claude_stream` / `chat_codex_stream`) drive agentic CLIs that expose
/// no temperature knob.
fn temperature_for() -> f32 {
    std::env::var("NEUROSPLOIT_TEMPERATURE")
        .ok()
        .and_then(|v| v.trim().parse::<f32>().ok())
        .filter(|&v| (0.0..=2.0).contains(&v))
        .unwrap_or(0.2)
}

/// Default output budget for a chat completion, keyed off the model family.
///
/// Reasoning models (GLM, DeepSeek, Qwen "thinking", the o-series, …) spend a
/// large, hidden chunk of their output budget on an internal reasoning stream
/// *before* the answer. With a 4K cap and a big prompt — e.g. whitebox code
/// review, which inlines a whole source bundle — they routinely hit
/// `finish_reason: "length"` with an empty `content`, surfacing as the
/// "empty content" error. Give those families more headroom; leave the rest at
/// the cheaper default. Override for all models with `NEUROSPLOIT_MAX_TOKENS`.
pub(crate) fn max_tokens_for(model: &str) -> u32 {
    if let Some(v) = std::env::var("NEUROSPLOIT_MAX_TOKENS")
        .ok()
        .and_then(|v| v.trim().parse::<u32>().ok())
        .filter(|&v| v > 0)
    {
        return v;
    }
    let m = model.to_ascii_lowercase();
    // Strip a provider/route prefix like "anthropic/" or "z-ai/" so the family
    // match works for OpenRouter/LiteLLM-style ids too.
    let fam = m.rsplit('/').next().unwrap_or(&m);
    let reasoning = fam.contains("glm")
        || fam.contains("deepseek")
        || fam.contains("nodecode-cyber")
        || fam.contains("qwen")
        || fam.contains("kimi")
        || fam.contains("reason")
        || fam.contains("think")
        || fam.contains("-r1")
        || fam.contains("-r2")
        // OpenAI o-series (o1/o3/o4…) and "sol" reasoning variants.
        || fam.starts_with('o') && fam.chars().nth(1).is_some_and(|c| c.is_ascii_digit())
        || fam.contains("-sol");
    // Anthropic Claude models produce ReAct chains + full JSON findings;
    // 4096 truncates mid-JSON and loses every finding from the agent.
    let claude_large = fam.starts_with("claude-");
    // Go big. Output budget is the single most common cause of a truncated
    // ReAct chain or a JSON findings block cut mid-object, and a re-run costs
    // far more than the extra output tokens. These are ceilings, not usage:
    // a model that answers in 800 tokens still bills 800. A provider with a
    // lower hard limit can be pinned with NEUROSPLOIT_MAX_TOKENS.
    if reasoning || claude_large {
        131072
    } else {
        65536
    }
}

/// Reassemble assistant text from a Server-Sent Events body — the streaming
/// chat-completions format (`data: {json}\n\n` frames, ending with
/// `data: [DONE]`). Some gateways return this even when `stream` wasn't
/// requested, which makes a whole-body `serde_json::from_str` fail. Each frame's
/// delta lives at `choices[0].delta.content` (final frames may use `message`
/// instead). Returns `None` when the body isn't SSE at all.
fn parse_sse_content(body: &str) -> Option<String> {
    let mut saw_frame = false;
    let mut out = String::new();
    for line in body.lines() {
        let line = line.trim_start();
        let Some(payload) = line.strip_prefix("data:") else { continue };
        let payload = payload.trim();
        if payload.is_empty() || payload == "[DONE]" {
            saw_frame = true;
            continue;
        }
        let Ok(v) = serde_json::from_str::<serde_json::Value>(payload) else { continue };
        saw_frame = true;
        let choice = &v["choices"][0];
        if let Some(delta) = choice.get("delta") {
            out.push_str(&extract_message_text(delta));
        }
        // Non-streaming frame delivered over SSE (some gateways do this).
        if choice.get("message").is_some() {
            out.push_str(&extract_message_text(&choice["message"]));
        }
    }
    if saw_frame {
        Some(out)
    } else {
        None
    }
}

/// Pull the assistant text out of an OpenAI-compatible `message`, tolerating the
/// three response shapes seen across providers:
///   1. `content` is a plain string (classic OpenAI).
///   2. `content` is an array of parts `[{"type":"text","text":"…"}, …]`
///      (some proxies and Z.ai/GLM in certain modes).
///   3. `content` is null but the text lives in `reasoning_content`
///      (reasoning models like GLM / DeepSeek, often when cut off early).
/// Returns an empty string when none carries usable text, so the caller can
/// report a precise, diagnosable error instead of a bare "no content".
fn extract_message_text(msg: &serde_json::Value) -> String {
    if let Some(s) = msg["content"].as_str() {
        if !s.trim().is_empty() {
            return s.to_string();
        }
    }
    if let Some(arr) = msg["content"].as_array() {
        let joined: String = arr
            .iter()
            .filter_map(|part| part["text"].as_str().or_else(|| part.as_str()))
            .collect::<Vec<_>>()
            .join("");
        if !joined.trim().is_empty() {
            return joined;
        }
    }
    // Last resort: a reasoning model that never finalized an answer. The chain
    // of thought often still contains the JSON we want, and downstream
    // extraction is robust to surrounding prose.
    if let Some(s) = msg["reasoning_content"].as_str() {
        if !s.trim().is_empty() {
            return s.to_string();
        }
    }
    String::new()
}

fn truncate(s: &str, n: usize) -> String {
    // Truncate by CHARACTERS, never bytes — slicing `&s[..n]` panics when `n`
    // lands inside a multi-byte char (e.g. '—'). That panic was crashing agent
    // tasks and silently dropping their findings.
    if s.chars().count() <= n {
        s.to_string()
    } else {
        format!("{}…", s.chars().take(n).collect::<String>())
    }
}

// ---------------------------------------------------------------------------
// AWS Bedrock — native Converse API with hand-rolled SigV4 (no aws-sdk dep).
// ---------------------------------------------------------------------------

impl ChatClient {
    /// One Bedrock Runtime `Converse` call. Errors (missing creds, signing,
    /// network, non-2xx, guardrail) propagate so the pool can fail over.
    async fn chat_bedrock(
        &self,
        label: &str,
        m: &ModelRef,
        system: &str,
        user: &str,
    ) -> Result<String> {
        let region = std::env::var("BEDROCK_REGION")
            .or_else(|_| std::env::var("AWS_REGION"))
            .or_else(|_| std::env::var("AWS_DEFAULT_REGION"))
            .unwrap_or_else(|_| "us-east-1".to_string());
        let access = std::env::var("AWS_ACCESS_KEY_ID")
            .or_else(|_| std::env::var("AWS_ACCESS_KEY"))
            .unwrap_or_default();
        let secret = std::env::var("AWS_SECRET_ACCESS_KEY")
            .or_else(|_| std::env::var("AWS_SECRET_KEY"))
            .unwrap_or_default();
        if access.is_empty() || secret.is_empty() {
            return Err(anyhow!(
                "bedrock: set AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY (optional AWS_SESSION_TOKEN; region via BEDROCK_REGION/AWS_REGION)"
            ));
        }
        let session = std::env::var("AWS_SESSION_TOKEN").unwrap_or_default();
        let endpoint = std::env::var("BEDROCK_ENDPOINT")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("https://bedrock-runtime.{region}.amazonaws.com"));
        let endpoint = endpoint.trim_end_matches('/').to_string();
        let host = endpoint
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .split('/')
            .next()
            .unwrap_or("")
            .to_string();
        let path = format!("/model/{}/converse", m.model);
        let url = format!("{endpoint}{path}");

        let mut body = serde_json::json!({
            "messages": [{"role": "user", "content": [{"text": user}]}],
            "inferenceConfig": {
                "maxTokens": max_tokens_for(&m.model),
                "temperature": temperature_for(),
            }
        });
        if !system.trim().is_empty() {
            body["system"] = serde_json::json!([{"text": system}]);
        }
        let payload = serde_json::to_string(&body)?;
        let content_type = "application/json";

        let (amz_date, date_stamp) = utc_now_stamps();
        let payload_hash = sha256_hex(payload.as_bytes());
        let mut canonical_headers = format!(
            "content-type:{content_type}\nhost:{host}\nx-amz-date:{amz_date}\n"
        );
        let mut signed_headers = String::from("content-type;host;x-amz-date");
        if !session.is_empty() {
            canonical_headers.push_str(&format!("x-amz-security-token:{session}\n"));
            signed_headers.push_str(";x-amz-security-token");
        }
        let canonical_request = format!(
            "POST\n{path}\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
        );
        let scope = format!("{date_stamp}/{region}/bedrock/aws4_request");
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
            sha256_hex(canonical_request.as_bytes())
        );
        let signing_key = aws_signing_key(&secret, &date_stamp, &region);
        let signature = hex_str(&hmac_sha256(&signing_key, &string_to_sign));
        let authorization = format!(
            "AWS4-HMAC-SHA256 Credential={access}/{scope}, SignedHeaders={signed_headers}, Signature={signature}"
        );

        let mut req = self
            .http
            .post(&url)
            .header("content-type", content_type)
            .header("x-amz-date", &amz_date)
            .header("authorization", authorization)
            .body(payload);
        if !session.is_empty() {
            req = req.header("x-amz-security-token", &session);
        }
        let resp = req.send().await.map_err(|e| {
            if e.is_timeout() {
                anyhow!(
                    "bedrock request timed out ({}s) for model '{}' — raise NEUROSPLOIT_HTTP_TIMEOUT",
                    http_timeout_secs(),
                    m.model
                )
            } else {
                anyhow!("bedrock request error: {e}")
            }
        })?;
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(anyhow!("bedrock returned {}: {}", status, truncate(&text, 300)));
        }
        let v: serde_json::Value = serde_json::from_str(&text).map_err(|e| {
            anyhow!(
                "bedrock returned unparseable body ({e}): {}",
                truncate(text.trim_start(), 300)
            )
        })?;
        let input = v["usage"]["inputTokens"].as_u64().unwrap_or(0);
        let output = v["usage"]["outputTokens"].as_u64().unwrap_or(0);
        if input + output > 0 {
            crate::usage::record(label, input, output, 0);
            crate::budget::cost_ledger().record(label, &m.model, input, output, 0);
        }
        let mut out = String::new();
        if let Some(parts) = v["output"]["message"]["content"].as_array() {
            for part in parts {
                if let Some(t) = part["text"].as_str() {
                    out.push_str(t);
                }
            }
        }
        if out.trim().is_empty() {
            let reason = v["stopReason"].as_str().unwrap_or("unknown");
            let guard = v.get("message").and_then(|x| x.as_str()).unwrap_or("");
            return Err(anyhow!(
                "bedrock returned empty content (stopReason={reason}, model='{}') {guard}",
                m.model
            ));
        }
        Ok(out)
    }
}

fn aws_signing_key(secret: &str, date_stamp: &str, region: &str) -> Vec<u8> {
    let k_date = hmac_sha256(format!("AWS4{secret}").as_bytes(), date_stamp);
    let k_region = hmac_sha256(&k_date, region);
    let k_service = hmac_sha256(&k_region, "bedrock");
    hmac_sha256(&k_service, "aws4_request")
}

fn hmac_sha256(key: &[u8], message: &str) -> Vec<u8> {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(message.as_bytes());
    mac.finalize().into_bytes().to_vec()
}

fn sha256_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(data);
    hex_str(&digest[..])
}

fn hex_str(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// UTC now as (`YYYYMMDDTHHMMSSZ`, `YYYYMMDD`) without pulling in a date crate.
fn utc_now_stamps() -> (String, String) {
    use std::time::{SystemTime, UNIX_EPOCH};
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let (y, mo, d) = civil_from_days(days);
    let (hh, mm, ss) = (sod / 3600, (sod % 3600) / 60, sod % 60);
    (
        format!("{y:04}{mo:02}{d:02}T{hh:02}{mm:02}{ss:02}Z"),
        format!("{y:04}{mo:02}{d:02}"),
    )
}

/// Howard Hinnant's `civil_from_days` (days since 1970-01-01 → y/m/d).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let y = y + if m <= 2 { 1 } else { 0 };
    (y, m as u32, d as u32)
}

#[cfg(test)]
mod bedrock_tests {
    use super::*;

    #[test]
    fn civil_from_days_known_dates() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(18_993), (2022, 1, 1));
        assert_eq!(civil_from_days(19_358), (2023, 1, 1));
    }

    #[test]
    fn bedrock_provider_registered() {
        let p = provider_for("bedrock").expect("bedrock provider");
        assert_eq!(p.kind, "api");
        assert!(p.base_url.is_empty());
    }

    #[test]
    fn model_ref_keeps_bedrock_model_colon() {
        let m = ModelRef::parse("bedrock:anthropic.claude-3-5-sonnet-20241022-v2:0");
        assert_eq!(m.provider, "bedrock");
        assert_eq!(m.model, "anthropic.claude-3-5-sonnet-20241022-v2:0");
        assert_eq!(m.force_backend, None);
    }

    #[test]
    fn sha256_hex_matches_known_vector() {
        // SHA-256("abc")
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}

#[cfg(test)]
mod response_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn zai_glm_catalog_and_cli_backend() {
        // GLM must be offered in all requested versions and be drivable through
        // the Claude Code CLI (Z.ai devpack / cline / zcode).
        let z = providers().into_iter().find(|p| p.key == "zai").expect("zai provider");
        for m in ["glm-5.1", "glm-5.2", "glm-5.3"] {
            assert!(z.models.contains(&m), "GLM {m} missing from catalog: {:?}", z.models);
        }
        assert_eq!(cli_binary_for("zai"), Some("claude"), "GLM runs via the claude CLI");
        // GLM is reasoning-heavy → gets the larger token ceiling.
        assert_eq!(max_tokens_for("glm-5.3"), 131072);
    }

    #[test]
    fn anthropic_catalog_lists_opus_4_6() {
        // Regression: the web console offers claude-opus-4-6, so the harness
        // catalog must list it too — otherwise the model id is "corrected" to a
        // sibling and the requested model never runs.
        let a = providers().into_iter().find(|p| p.key == "anthropic").expect("anthropic provider");
        assert!(a.models.contains(&"claude-opus-4-6"), "catalog: {:?}", a.models);
    }

    #[test]
    fn nodecode_provider_registered() {
        let p = provider_for("nodecode").expect("nodecode provider");
        assert_eq!(p.base_url, "https://api.nodecode.ai/v1");
        assert_eq!(p.env_key, "NODECODE_API_KEY");
        assert!(p.models.contains(&"nodecode-cyber-v1"), "catalog: {:?}", p.models);
    }

    #[test]
    fn scrokroad_provider_registered() {
        let p = provider_for("scrokroad").expect("scrokroad provider");
        assert_eq!(p.base_url, "https://api.scrokroad.com/v1");
        assert_eq!(p.env_key, "SCROKROAD_API_KEY");
        assert_eq!(p.models.first(), Some(&"deepseek-v4.1-flash-uncensored"));
    }

    #[test]
    fn reasoning_models_get_more_headroom() {
        for m in ["glm-5.3", "glm-4.6", "deepseek-v4.1", "nodecode-cyber-v1", "z-ai/glm-5.3", "qwen3.8-max", "kimi-k3", "o3", "gpt-6-sol"] {
            assert_eq!(max_tokens_for(m), 131072, "{m} should be treated as reasoning-heavy");
        }
    }

    #[test]
    fn plain_models_keep_default() {
        for m in ["gpt-5.5", "gemini-3-pro", "grok-4.7", "meta-llama/llama-3.3-70b-instruct"] {
            assert_eq!(max_tokens_for(m), 65536, "{m} should keep the default cap");
        }
    }

    #[test]
    fn claude_models_get_extended_output() {
        for m in ["claude-opus-5-5", "anthropic/claude-opus-4-8", "claude-sonnet-4-6", "claude-haiku-4-5"] {
            assert_eq!(max_tokens_for(m), 131072, "{m} should get 128k for ReAct+JSON output");
        }
    }

    #[test]
    fn temperature_defaults_and_overrides() {
        // Env var drives the whole process, so keep this test self-contained and
        // restore the prior value to avoid cross-test interference.
        let prev = std::env::var("NEUROSPLOIT_TEMPERATURE").ok();

        std::env::remove_var("NEUROSPLOIT_TEMPERATURE");
        assert_eq!(temperature_for(), 0.2, "default temperature");

        std::env::set_var("NEUROSPLOIT_TEMPERATURE", "0.0");
        assert_eq!(temperature_for(), 0.0, "deterministic override");

        std::env::set_var("NEUROSPLOIT_TEMPERATURE", "0.7");
        assert_eq!(temperature_for(), 0.7, "exploratory override");

        // Out-of-range and garbage fall back to the default.
        std::env::set_var("NEUROSPLOIT_TEMPERATURE", "2.5");
        assert_eq!(temperature_for(), 0.2, "above range → default");
        std::env::set_var("NEUROSPLOIT_TEMPERATURE", "-1");
        assert_eq!(temperature_for(), 0.2, "below range → default");
        std::env::set_var("NEUROSPLOIT_TEMPERATURE", "hot");
        assert_eq!(temperature_for(), 0.2, "unparseable → default");

        match prev {
            Some(v) => std::env::set_var("NEUROSPLOIT_TEMPERATURE", v),
            None => std::env::remove_var("NEUROSPLOIT_TEMPERATURE"),
        }
    }

    #[test]
    fn extracts_plain_string_content() {
        let msg = json!({"content": "hello"});
        assert_eq!(extract_message_text(&msg), "hello");
    }

    #[test]
    fn extracts_array_content_parts() {
        let msg = json!({"content": [{"type": "text", "text": "foo"}, {"type": "text", "text": "bar"}]});
        assert_eq!(extract_message_text(&msg), "foobar");
    }

    #[test]
    fn falls_back_to_reasoning_content() {
        let msg = json!({"content": serde_json::Value::Null, "reasoning_content": "the answer"});
        assert_eq!(extract_message_text(&msg), "the answer");
    }

    #[test]
    fn reassembles_sse_stream() {
        let body = "data: {\"choices\":[{\"delta\":{\"content\":\"foo\"}}]}\n\ndata: {\"choices\":[{\"delta\":{\"content\":\"bar\"}}]}\n\ndata: [DONE]\n\n";
        assert_eq!(parse_sse_content(body).as_deref(), Some("foobar"));
    }

    #[test]
    fn non_sse_body_returns_none() {
        assert!(parse_sse_content("{\"choices\":[]}").is_none());
        assert!(parse_sse_content("plain text").is_none());
    }

    #[test]
    fn empty_everywhere_yields_empty() {
        let msg = json!({"content": "   "});
        assert!(extract_message_text(&msg).trim().is_empty());
    }

    #[test]
    fn model_ref_parse_sub_suffix() {
        let m = ModelRef::parse("anthropic:claude-sonnet-4-6:sub");
        assert_eq!(m.provider, "anthropic");
        assert_eq!(m.model, "claude-sonnet-4-6");
        assert_eq!(m.force_backend, Some(true));
    }

    #[test]
    fn model_ref_parse_cli_suffix() {
        let m = ModelRef::parse("anthropic:claude-opus-4-8:cli");
        assert_eq!(m.provider, "anthropic");
        assert_eq!(m.model, "claude-opus-4-8");
        assert_eq!(m.force_backend, Some(true));
    }

    #[test]
    fn model_ref_parse_api_suffix() {
        let m = ModelRef::parse("deepseek:deepseek-v4-pro:api");
        assert_eq!(m.provider, "deepseek");
        assert_eq!(m.model, "deepseek-v4-pro");
        assert_eq!(m.force_backend, Some(false));
    }

    #[test]
    fn model_ref_parse_no_suffix() {
        let m = ModelRef::parse("deepseek:deepseek-v4-pro");
        assert_eq!(m.provider, "deepseek");
        assert_eq!(m.model, "deepseek-v4-pro");
        assert_eq!(m.force_backend, None);
    }

    #[test]
    fn model_ref_label_includes_suffix() {
        let sub = ModelRef::parse("anthropic:claude-sonnet-4-6:sub");
        assert_eq!(sub.label(), "anthropic:claude-sonnet-4-6:sub");
        let api = ModelRef::parse("deepseek:deepseek-v4-pro:api");
        assert_eq!(api.label(), "deepseek:deepseek-v4-pro:api");
        let plain = ModelRef::parse("deepseek:deepseek-v4-pro");
        assert_eq!(plain.label(), "deepseek:deepseek-v4-pro");
    }

    #[test]
    fn use_cli_respects_per_model_override() {
        // force_backend=Some(true) overrides pool subscription=false
        let m = ModelRef::parse("anthropic:claude-sonnet-4-6:sub");
        // use_cli depends on cli_binary_for returning Some; anthropic has "claude"
        // so this should be true when CLI is installed. We test the logic only:
        // force_backend=Some(true) means want_cli=true regardless of pool flag.
        assert_eq!(m.force_backend, Some(true));

        // force_backend=Some(false) overrides pool subscription=true
        let m2 = ModelRef::parse("anthropic:claude-opus-4-8:api");
        assert_eq!(m2.force_backend, Some(false));
        // Even with pool subscription=true, force_backend=false means want_cli=false
        assert!(!m2.use_cli(true));
    }
}

#[cfg(test)]
mod aimlapi_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn aimlapi_is_registered_on_its_exact_https_host() {
        let p = provider_for("aimlapi").expect("aimlapi is in the provider registry");
        assert_eq!(p.label, "AI/ML API");
        assert_eq!(p.env_key, "AIMLAPI_API_KEY");
        assert_eq!(p.kind, "api");
        let url = reqwest::Url::parse(p.base_url).unwrap();
        assert_eq!(url.scheme(), "https");
        assert_eq!(url.host_str(), Some("api.aimlapi.com"));
        assert_eq!(url.path(), "/v1");
        assert!(!p.models.is_empty());
        // `aimlapi:` with no model picks the first listed one.
        assert_eq!(ModelRef::parse("aimlapi:").model, p.models[0]);
    }

    /// Read one HTTP request head from a test socket.
    async fn read_head(sock: &mut tokio::net::TcpStream) -> String {
        let mut buf = vec![0u8; 8192];
        let mut got = Vec::new();
        loop {
            let n = sock.read(&mut buf).await.unwrap();
            if n == 0 { break; }
            got.extend_from_slice(&buf[..n]);
            if got.windows(4).any(|w| w == b"\r\n\r\n") { break; }
        }
        String::from_utf8_lossy(&got).to_ascii_lowercase()
    }

    #[tokio::test]
    async fn aimlapi_key_is_not_forwarded_on_a_redirect_to_another_host() {
        // Same request shape as chat_labeled: the shared client, bearer auth
        // with the provider's key. The first server stands in for the
        // provider and redirects to a second origin.
        let p = provider_for("aimlapi").expect("aimlapi is in the provider registry");
        let key = format!("{}-test-value", p.env_key.to_ascii_lowercase());

        let other = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let other_addr = other.local_addr().unwrap();
        let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let first_addr = first.local_addr().unwrap();

        let first_task = tokio::spawn(async move {
            let (mut s, _) = first.accept().await.unwrap();
            let head = read_head(&mut s).await;
            let resp = format!(
                "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://{other_addr}/v1/chat/completions\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            s.write_all(resp.as_bytes()).await.unwrap();
            head
        });
        let other_task = tokio::spawn(async move {
            let (mut s, _) = other.accept().await.unwrap();
            let head = read_head(&mut s).await;
            let body = "{}";
            let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            s.write_all(resp.as_bytes()).await.unwrap();
            head
        });

        let client = ChatClient::new();
        let _ = client
            .http
            .post(format!("http://{first_addr}/v1/chat/completions"))
            .json(&serde_json::json!({"model": p.models[0]}))
            .bearer_auth(&key)
            .send()
            .await
            .unwrap();
        let first_head = first_task.await.unwrap();
        let other_head = other_task.await.unwrap();
        assert!(first_head.contains(&format!("authorization: bearer {key}")));
        assert!(!other_head.contains("authorization"), "key leaked across the redirect: {other_head}");
        assert!(!other_head.contains(&key));
    }

    #[test]
    fn json_mode_is_opt_in_scoped_and_provider_gated() {
        let mut body = serde_json::json!({ "model": "x" });
        // Disabled by default.
        assert!(!apply_json_mode(false, &mut body, "openai", "return JSON", ""));
        assert!(body.get("response_format").is_none());
        // Enabled + JSON prompt + supported provider => field added.
        assert!(apply_json_mode(true, &mut body, "openai", "return JSON", "findings"));
        assert_eq!(body["response_format"]["type"], "json_object");
        // Enabled but the prompt doesn't ask for JSON => not forced on.
        let mut plain = serde_json::json!({ "model": "x" });
        assert!(!apply_json_mode(true, &mut plain, "openai", "plan next steps", "summarise"));
        assert!(plain.get("response_format").is_none());
        // Enabled + JSON prompt but unsupported (local) provider => skipped.
        let mut local = serde_json::json!({ "model": "x" });
        assert!(!apply_json_mode(true, &mut local, "ollama", "return JSON", ""));
        assert!(local.get("response_format").is_none());
    }

    #[test]
    fn build_messages_is_text_only_without_images() {
        let m = build_messages("sys", "usr", &[]);
        assert_eq!(m[0]["role"], "system");
        assert_eq!(m[0]["content"], "sys");
        assert_eq!(m[1]["role"], "user");
        assert_eq!(m[1]["content"], "usr");
    }

    #[test]
    fn build_messages_emits_image_content_parts() {
        let img = VisionImage::new("image/png", "AAAA");
        let m = build_messages("sys", "describe", &[img]);
        let parts = &m[1]["content"];
        assert_eq!(parts[0]["type"], "text");
        assert_eq!(parts[0]["text"], "describe");
        assert_eq!(parts[1]["type"], "image_url");
        assert_eq!(parts[1]["image_url"]["url"], "data:image/png;base64,AAAA");
    }
}
