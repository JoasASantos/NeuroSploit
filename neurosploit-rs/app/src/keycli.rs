//! `neurosploit key …` — paste an LLM API key, the provider is identified for
//! you, and you only choose the model. Thin CLI over `harness::provider_detect`
//! and `harness::keystore`, so the CLI, the REPL and the web console share one
//! detector and one keys file.

use clap::Subcommand;
use harness::keystore;
use harness::provider_detect::{self, DetectOutcome, Detected};
use std::io::{BufRead, IsTerminal, Write};
use std::path::Path;

#[derive(Subcommand)]
pub enum KeyCmd {
    /// Add a key: identify the provider, list the models it can call, save it.
    /// The key is read from the argument, or from stdin when omitted (a key on
    /// the command line lands in shell history).
    Add {
        key: Option<String>,
        /// Skip detection and verify against this provider only.
        #[arg(long)]
        provider: Option<String>,
        /// Any OpenAI-compatible endpoint (vLLM, Ollama, a gateway): its base URL.
        #[arg(long)]
        base_url: Option<String>,
        /// Name this endpoint so it gets its own `<name>:<model>` slot (with
        /// --base-url). Lets several custom endpoints coexist; omit to use the
        /// single shared `litellm` slot.
        #[arg(long)]
        name: Option<String>,
        /// Allow sending a key that does not name its issuer to every public provider.
        #[arg(long)]
        probe_all: bool,
        /// Model to use (skips the prompt); must be one the key can call.
        #[arg(long)]
        model: Option<String>,
    },
    /// Show the saved keys (masked) and where they are stored.
    List,
    /// Remove a saved key.
    Remove { provider: String },
    /// Detect only: read a key from stdin, print JSON, save nothing. Used by the web console.
    Detect {
        #[arg(long)]
        provider: Option<String>,
        #[arg(long)]
        base_url: Option<String>,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        probe_all: bool,
    },
}

fn read_key_from_stdin() -> anyhow::Result<String> {
    let stdin = std::io::stdin();
    if stdin.is_terminal() {
        eprint!("  paste your API key (it is not stored in shell history; the terminal will echo it): ");
        std::io::stderr().flush().ok();
    }
    let mut line = String::new();
    stdin.lock().read_line(&mut line)?;
    let k = line.trim().to_string();
    if k.is_empty() {
        anyhow::bail!("no key given");
    }
    Ok(k)
}

fn ask(prompt: &str) -> Option<String> {
    if !std::io::stdin().is_terminal() {
        return None;
    }
    eprint!("{prompt}");
    std::io::stderr().flush().ok();
    let mut s = String::new();
    std::io::stdin().lock().read_line(&mut s).ok()?;
    Some(s.trim().to_string())
}

async fn run_detect(key: &str, provider: &Option<String>, base_url: &Option<String>, name: &Option<String>, probe_all: bool) -> DetectOutcome {
    if let Some(url) = base_url {
        provider_detect::detect_custom(key, url, name.as_deref()).await
    } else if let Some(p) = provider {
        provider_detect::detect_named(key, p).await
    } else {
        provider_detect::detect(key, probe_all).await
    }
}

fn pick_provider(o: &DetectOutcome) -> anyhow::Result<&Detected> {
    if o.detected.len() == 1 {
        return Ok(&o.detected[0]);
    }
    eprintln!("  more than one provider accepted this key:");
    for (i, d) in o.detected.iter().enumerate() {
        eprintln!("    {}. {} ({}) — {} model(s)", i + 1, d.label, d.provider, d.models.len());
    }
    match ask("  which one? [number]: ").and_then(|s| s.parse::<usize>().ok()).filter(|n| (1..=o.detected.len()).contains(n)) {
        Some(n) => Ok(&o.detected[n - 1]),
        None => anyhow::bail!("ambiguous — rerun with --provider <name>"),
    }
}

fn pick_model(d: &Detected, wanted: &Option<String>) -> anyhow::Result<Option<String>> {
    if let Some(m) = wanted {
        if !d.models.is_empty() && !d.models.contains(m) {
            anyhow::bail!("'{m}' is not among the {} model(s) this key can call", d.models.len());
        }
        return Ok(Some(m.clone()));
    }
    if d.models.is_empty() {
        return Ok(None);
    }
    let default = d.recommended.clone().unwrap_or_else(|| d.models[0].clone());
    eprintln!("  {} model(s) available on this key:", d.models.len());
    for (i, m) in d.models.iter().take(40).enumerate() {
        let star = if *m == default { "  ← recommended" } else { "" };
        eprintln!("    {:>2}. {m}{star}", i + 1);
    }
    if d.models.len() > 40 {
        eprintln!("    … and {} more (pass --model <id> for any of them)", d.models.len() - 40);
    }
    let chosen = match ask(&format!("  model [number or id, Enter = {default}]: ")) {
        None => return Ok(Some(default)),
        Some(s) if s.is_empty() => default,
        Some(s) => match s.parse::<usize>() {
            Ok(n) if (1..=d.models.len().min(40)).contains(&n) => d.models[n - 1].clone(),
            _ => s,
        },
    };
    Ok(Some(chosen))
}

pub async fn handle(base: &Path, cmd: KeyCmd) -> anyhow::Result<()> {
    match cmd {
        KeyCmd::Add { key, provider, base_url, name, probe_all, model } => {
            let key = match key {
                Some(k) => k.trim().to_string(),
                None => read_key_from_stdin()?,
            };
            let mut o = run_detect(&key, &provider, &base_url, &name, probe_all).await;

            // An ambiguous key: say where it would go, and only go there on consent.
            if o.detected.is_empty() && !o.candidates.is_empty() {
                eprintln!("  this key does not name its provider. It would be sent to: {}", o.candidates.join(", "));
                let yes = ask("  try them all? [y/N]: ").map(|s| s.eq_ignore_ascii_case("y")).unwrap_or(false);
                if yes {
                    o = run_detect(&key, &provider, &base_url, &name, true).await;
                } else {
                    anyhow::bail!("not sent anywhere. Name the provider: neurosploit key add --provider <name>, or use --base-url for a custom endpoint");
                }
            }
            if o.detected.is_empty() {
                anyhow::bail!("{}", if o.note.is_empty() { "no provider accepted the key".to_string() } else { o.note.clone() });
            }

            let d = pick_provider(&o)?;
            eprintln!("  ✓ {} ({})", d.label, d.provider);
            let chosen = pick_model(d, &model)?;

            keystore::save_key(base, &d.provider, &key)?;
            if d.provider == "litellm" {
                keystore::save_base_url(base, "litellm", &d.base_url)?;
            }
            eprintln!("  saved to {} ({})", keystore::keys_path(base).display(), keystore::mask(&key));
            match chosen {
                Some(m) => {
                    println!("{}:{m}", d.provider);
                    eprintln!("  use it:  neurosploit run <url> --model {}:{m}", d.provider);
                }
                None => eprintln!("  the provider did not list models; pass --model {}:<model-id>", d.provider),
            }
        }
        KeyCmd::List => {
            let keys = keystore::load(base);
            println!("  keys file: {}", keystore::keys_path(base).display());
            if keys.is_empty() {
                println!("  (none saved — neurosploit key add <key>)");
            }
            let custom = harness::custom_providers::list(base);
            for (prov, k) in keys {
                let url = custom.get(&prov).map(|u| format!("  ({u})")).unwrap_or_default();
                println!("    {prov:<12} {}{url}", keystore::mask(&k));
            }
        }
        KeyCmd::Remove { provider } => {
            let mut keys = keystore::load(base);
            let had_key = keys.remove(&provider).is_some();
            if had_key {
                let body = serde_json::to_string_pretty(&keys)?;
                std::fs::write(keystore::keys_path(base), body)?;
            }
            let had_custom = harness::custom_providers::remove(base, &provider).unwrap_or(false);
            if had_key || had_custom {
                println!("  removed {provider}");
            } else {
                println!("  no saved key for {provider}");
            }
        }
        KeyCmd::Detect { provider, base_url, name, probe_all } => {
            let key = read_key_from_stdin()?;
            let o = run_detect(&key, &provider, &base_url, &name, probe_all).await;
            println!("{}", serde_json::to_string(&o)?);
        }
    }
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// Custom provider profiles
// ─────────────────────────────────────────────────────────────────────────────

/// Register any LLM endpoint with the settings it actually needs, so adding a
/// provider never means editing source.
///
/// `key add --base-url --name` covers a plain OpenAI endpoint on a direct
/// connection. This is for the rest: a gateway behind a proxy, one that wants
/// its own session header, a model the cost ledger has no price for.
#[derive(clap::Subcommand, Debug)]
pub enum ProviderCmd {
    /// List registered providers.
    List,

    /// Show one provider's full profile.
    Show { name: String },

    /// Add or update a provider. Only the flags given are changed, so editing
    /// one setting never clears the others.
    Add {
        /// Name this provider; used as `<name>:<model>`.
        name: String,

        /// Endpoint root, e.g. https://gateway.internal/v1 (required when new).
        #[arg(long)]
        base_url: Option<String>,

        /// Wire format: openai (default) or anthropic.
        #[arg(long)]
        format: Option<String>,

        /// Model ids to offer in pickers. Repeatable or comma-separated.
        /// A model not listed here can still be used by typing its id.
        #[arg(long, value_delimiter = ',')]
        model: Vec<String>,

        /// Route this provider's traffic through a proxy:
        /// socks5://[user:pass@]host:port or http://host:port.
        #[arg(long)]
        proxy: Option<String>,

        /// Send a stable per-run id in this header, for gateways that pin
        /// prompt-cache routing on one.
        #[arg(long)]
        session_header: Option<String>,

        /// Override User-Agent for this provider.
        #[arg(long)]
        user_agent: Option<String>,

        /// Requests per second (0 = unlimited).
        #[arg(long)]
        rps: Option<f64>,

        /// Requests per minute (0 = unlimited).
        #[arg(long)]
        rpm: Option<f64>,

        /// Context window in thousands of tokens (0 = global default).
        #[arg(long)]
        context_k: Option<u32>,

        /// USD per million tokens. Without these the cost ledger guesses from
        /// the model name, which tells it nothing about a private gateway.
        #[arg(long)]
        price_input: Option<f64>,
        #[arg(long)]
        price_output: Option<f64>,
        #[arg(long)]
        price_cache_read: Option<f64>,
        #[arg(long)]
        price_cache_write: Option<f64>,
    },

    /// Remove a provider. Its API key is removed separately with `key remove`.
    Remove { name: String },
}

pub fn handle_provider(base: &Path, cmd: ProviderCmd) -> anyhow::Result<()> {
    use harness::custom_providers as cp;

    match cmd {
        ProviderCmd::List => {
            let all = cp::list_profiles(base);
            if all.is_empty() {
                println!("No custom providers. Add one:");
                println!("  neurosploit provider add mygw --base-url https://gateway.internal/v1");
                return Ok(());
            }
            for (name, p) in all {
                let key = if harness::keystore::load(base).contains_key(&name) { "key set" } else { "no key" };
                let mut notes = vec![key.to_string()];
                if !p.proxy.is_empty() { notes.push("proxied".into()); }
                if p.has_pricing() { notes.push("priced".into()); }
                if p.rpm > 0.0 || p.rps > 0.0 { notes.push("rate-limited".into()); }
                println!("  {name:<20} {:<44} [{}]", p.base_url, notes.join(", "));
            }
        }

        ProviderCmd::Show { name } => {
            let p = cp::profile(base, &name)
                .ok_or_else(|| anyhow::anyhow!("'{name}' is not registered"))?;
            println!("  name           : {name}");
            println!("  base URL       : {}", p.base_url);
            println!("  format         : {}", p.format);
            println!("  API key        : {}",
                if harness::keystore::load(base).contains_key(&name) { "set".to_string() } else { format!("not set — neurosploit key add --provider {name}") });
            println!("  models         : {}",
                if p.models.is_empty() { "(type any id)".into() } else { p.models.join(", ") });
            println!("  proxy          : {}", if p.proxy.is_empty() { "direct" } else { &p.proxy });
            println!("  session header : {}", if p.session_header.is_empty() { "(none)" } else { &p.session_header });
            println!("  user agent     : {}", if p.user_agent.is_empty() { "(default)" } else { &p.user_agent });
            println!("  rate limit     : {}",
                match (p.rps, p.rpm) {
                    (0.0, 0.0) => "unlimited".to_string(),
                    (s, 0.0) => format!("{s}/s"),
                    (0.0, m) => format!("{m}/min"),
                    (s, m) => format!("{s}/s, {m}/min"),
                });
            println!("  context        : {}",
                if p.context_k == 0 { "global default".into() } else { format!("{}K", p.context_k) });
            if p.has_pricing() {
                println!("  price (USD/Mtok): in {} · out {} · cache read {} · cache write {}",
                    p.price_input, p.price_output, p.price_cache_read, p.price_cache_write);
            } else {
                println!("  price          : not set — the cost ledger will guess from the model name");
            }
        }

        ProviderCmd::Add {
            name, base_url, format, model, proxy, session_header, user_agent,
            rps, rpm, context_k, price_input, price_output, price_cache_read, price_cache_write,
        } => {
            // Start from what is stored so a one-flag edit leaves the rest alone.
            let mut p = cp::profile(base, &name).unwrap_or_default();
            let is_new = p.base_url.is_empty();
            if let Some(v) = base_url { p.base_url = v; }
            if p.base_url.trim().is_empty() {
                anyhow::bail!("--base-url is required when adding a new provider");
            }
            if let Some(v) = format { p.format = v; }
            if !model.is_empty() { p.models = model; }
            if let Some(v) = proxy { p.proxy = v; }
            if let Some(v) = session_header { p.session_header = v; }
            if let Some(v) = user_agent { p.user_agent = v; }
            if let Some(v) = rps { p.rps = v; }
            if let Some(v) = rpm { p.rpm = v; }
            if let Some(v) = context_k { p.context_k = v; }
            if let Some(v) = price_input { p.price_input = v; }
            if let Some(v) = price_output { p.price_output = v; }
            if let Some(v) = price_cache_read { p.price_cache_read = v; }
            if let Some(v) = price_cache_write { p.price_cache_write = v; }

            let saved = cp::save_profile(base, &name, p).map_err(|e| anyhow::anyhow!(e))?;
            println!("  {} provider '{saved}'", if is_new { "added" } else { "updated" });
            if !harness::keystore::load(base).contains_key(&saved) {
                println!("  next: neurosploit key add --provider {saved} --base-url <url>");
            }
            println!("  use : --model {saved}:<model-id>");
        }

        ProviderCmd::Remove { name } => {
            if cp::remove(base, &name)? {
                println!("  removed provider '{name}' (its API key is separate: neurosploit key remove {name})");
            } else {
                println!("  '{name}' was not registered");
            }
        }
    }
    Ok(())
}
