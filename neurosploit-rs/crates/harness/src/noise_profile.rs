//! Noise profiles — scan pacing and stealth control.
//!
//! Three built-in profiles control how aggressively NeuroSploit scans:
//! - **quiet**: minimal traffic, slow scans, passive-first, single-host serial
//! - **balanced** (default): moderate parallelism, rate-limited, back off on 429/503
//! - **aggressive**: maximum speed, full parallelism, used only on isolated lab envs
//!
//! The profile injects rate-limit flags into every agent's system prompt so the
//! LLM applies the correct tool flags (nmap -T2, nuclei -rate-limit, etc.).
//! Configured via `NEUROSPLOIT_NOISE=quiet|balanced|aggressive`.

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NoiseLevel {
    Quiet,
    Balanced,
    Aggressive,
}

impl Default for NoiseLevel {
    fn default() -> Self {
        Self::Balanced
    }
}

impl std::fmt::Display for NoiseLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Quiet => "quiet",
            Self::Balanced => "balanced",
            Self::Aggressive => "aggressive",
        })
    }
}

#[derive(Clone, Debug)]
pub struct NoiseProfile {
    pub level: NoiseLevel,
    pub rps: u32,
    pub max_concurrent_hosts: u32,
    pub nmap_timing: &'static str,
    pub nmap_max_rate: u32,
    pub nmap_max_retries: u32,
    pub delay_between_requests_ms: u32,
    pub backoff_on_429: bool,
    pub passive_first: bool,
}

impl NoiseProfile {
    pub fn from_env() -> Self {
        let level = std::env::var("NEUROSPLOIT_NOISE")
            .ok()
            .and_then(|v| match v.to_lowercase().as_str() {
                "quiet" | "stealth" | "slow" => Some(NoiseLevel::Quiet),
                "balanced" | "normal" | "default" => Some(NoiseLevel::Balanced),
                "aggressive" | "fast" | "loud" => Some(NoiseLevel::Aggressive),
                _ => None,
            })
            .unwrap_or(NoiseLevel::Balanced);
        Self::for_level(level)
    }

    pub fn for_level(level: NoiseLevel) -> Self {
        match level {
            NoiseLevel::Quiet => Self {
                level: NoiseLevel::Quiet,
                rps: 2,
                max_concurrent_hosts: 1,
                nmap_timing: "-T2",
                nmap_max_rate: 2,
                nmap_max_retries: 2,
                delay_between_requests_ms: 500,
                backoff_on_429: true,
                passive_first: true,
            },
            NoiseLevel::Balanced => Self {
                level: NoiseLevel::Balanced,
                rps: 10,
                max_concurrent_hosts: 3,
                nmap_timing: "-T3",
                nmap_max_rate: 10,
                nmap_max_retries: 2,
                delay_between_requests_ms: 100,
                backoff_on_429: true,
                passive_first: true,
            },
            NoiseLevel::Aggressive => Self {
                level: NoiseLevel::Aggressive,
                rps: 50,
                max_concurrent_hosts: 10,
                nmap_timing: "-T4",
                nmap_max_rate: 50,
                nmap_max_retries: 1,
                delay_between_requests_ms: 20,
                backoff_on_429: true,
                passive_first: false,
            },
        }
    }

    /// Generate the prompt block that injects rate limits into agent system prompts.
    pub fn prompt_block(&self) -> String {
        if self.level == NoiseLevel::Aggressive {
            return String::new();
        }

        let mut b = String::new();
        b.push_str(&format!("[Noise profile: {}. Operator setting, not a target fact.]\n", self.level));
        b.push_str("Scan at a controlled rate. When you run one of these scanners, use the flags exactly:\n");
        b.push_str(&format!("- nmap: {} --max-rate {} --max-retries {}\n",
            self.nmap_timing, self.nmap_max_rate, self.nmap_max_retries));
        b.push_str(&format!("- nuclei: -rate-limit {} -c {}\n", self.rps, self.max_concurrent_hosts));
        b.push_str(&format!("- httpx: -rl {} -t {}\n", self.rps, self.max_concurrent_hosts));
        b.push_str(&format!("- katana: -rl {} -c {}\n", self.rps, self.max_concurrent_hosts));
        b.push_str(&format!("- ffuf: -rate {} -t {}\n", self.rps, self.max_concurrent_hosts));
        b.push_str(&format!("- dalfox scan: --rate-limit {} --workers {}\n", self.rps, self.max_concurrent_hosts));

        let delay_sec = format!("{:.1}", self.delay_between_requests_ms as f64 / 1000.0);
        b.push_str(&format!("- sqlmap: --delay={} --threads=1\n", delay_sec));
        b.push_str(&format!("- gobuster/dirsearch: -t {} --delay {}ms\n",
            self.max_concurrent_hosts, self.delay_between_requests_ms));
        b.push_str(&format!("- feroxbuster: --rate-limit {} --threads {}\n",
            self.rps, self.max_concurrent_hosts));

        b.push_str(&format!(
            "For any other tool, stay at or below {} requests per second per host, \
             at most {} host(s) in parallel, and at least {} ms between requests.\n",
            self.rps, self.max_concurrent_hosts, self.delay_between_requests_ms
        ));

        if self.passive_first {
            b.push_str("Prefer passive and read-only checks first; ");
        }
        b.push_str("test one host at a time when possible; ");
        b.push_str("on 429 or 503, stop immediately and back off; ");
        b.push_str("never raise the rate to meet a deadline.\n");

        b
    }

    /// Whether the current run should start with passive-only recon.
    pub fn passive_first(&self) -> bool {
        self.passive_first
    }

    /// Suggested concurrency for running exploit agents in parallel.
    pub fn agent_concurrency(&self) -> usize {
        match self.level {
            NoiseLevel::Quiet => 1,
            NoiseLevel::Balanced => 3,
            NoiseLevel::Aggressive => 6,
        }
    }

    /// Inter-request delay for tools that accept it.
    pub fn delay_secs(&self) -> f64 {
        self.delay_between_requests_ms as f64 / 1000.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quiet_profile_is_slow() {
        let p = NoiseProfile::for_level(NoiseLevel::Quiet);
        assert_eq!(p.rps, 2);
        assert_eq!(p.max_concurrent_hosts, 1);
        assert_eq!(p.nmap_timing, "-T2");
        assert!(p.passive_first);
    }

    #[test]
    fn balanced_is_default() {
        let p = NoiseProfile::for_level(NoiseLevel::Balanced);
        assert_eq!(p.rps, 10);
        assert_eq!(p.nmap_timing, "-T3");
    }

    #[test]
    fn aggressive_no_prompt_block() {
        let p = NoiseProfile::for_level(NoiseLevel::Aggressive);
        assert!(p.prompt_block().is_empty());
    }

    #[test]
    fn quiet_prompt_has_all_tools() {
        let block = NoiseProfile::for_level(NoiseLevel::Quiet).prompt_block();
        assert!(block.contains("nmap: -T2"));
        assert!(block.contains("nuclei:"));
        assert!(block.contains("httpx:"));
        assert!(block.contains("ffuf:"));
        assert!(block.contains("sqlmap:"));
        assert!(block.contains("feroxbuster:"));
        assert!(block.contains("2 requests per second"));
    }

    #[test]
    fn agent_concurrency_scales() {
        assert_eq!(NoiseProfile::for_level(NoiseLevel::Quiet).agent_concurrency(), 1);
        assert_eq!(NoiseProfile::for_level(NoiseLevel::Balanced).agent_concurrency(), 3);
        assert_eq!(NoiseProfile::for_level(NoiseLevel::Aggressive).agent_concurrency(), 6);
    }
}
