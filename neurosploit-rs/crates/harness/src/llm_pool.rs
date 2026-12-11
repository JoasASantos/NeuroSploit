use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::pool::{ModelPool, Task};

// ─── Circuit Breaker ────────────────────────────────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BreakerState {
    Closed,
    Open,
    HalfOpen,
}

struct BreakerInner {
    failures: u32,
    last_failure: Option<Instant>,
    state: BreakerState,
}

pub struct CircuitBreaker {
    inner: Mutex<BreakerInner>,
    threshold: u32,
    timeout: Duration,
}

impl CircuitBreaker {
    pub fn new(threshold: u32, timeout_secs: u64) -> Self {
        Self {
            inner: Mutex::new(BreakerInner {
                failures: 0,
                last_failure: None,
                state: BreakerState::Closed,
            }),
            threshold,
            timeout: Duration::from_secs(timeout_secs),
        }
    }

    pub fn state(&self) -> BreakerState {
        let mut inner = self.inner.lock().unwrap();
        if inner.state == BreakerState::Open {
            if let Some(last) = inner.last_failure {
                if last.elapsed() >= self.timeout {
                    inner.state = BreakerState::HalfOpen;
                }
            }
        }
        inner.state
    }

    pub fn record_success(&self) {
        let mut inner = self.inner.lock().unwrap();
        inner.failures = 0;
        inner.state = BreakerState::Closed;
    }

    pub fn record_failure(&self) {
        let mut inner = self.inner.lock().unwrap();
        inner.failures += 1;
        inner.last_failure = Some(Instant::now());
        if inner.failures >= self.threshold {
            inner.state = BreakerState::Open;
        }
    }

    pub fn allows_request(&self) -> bool {
        self.state() != BreakerState::Open
    }
}

// ─── Rate Limiter (token bucket) ────────────────────────────────────────────

pub struct RateLimiter {
    inner: Mutex<RateLimiterInner>,
}

struct RateLimiterInner {
    tokens: f64,
    capacity: f64,
    refill_rate: f64,
    last_refill: Instant,
}

impl RateLimiter {
    pub fn new(requests_per_minute: f64) -> Self {
        let rate = requests_per_minute / 60.0;
        Self {
            inner: Mutex::new(RateLimiterInner {
                tokens: requests_per_minute,
                capacity: requests_per_minute,
                refill_rate: rate,
                last_refill: Instant::now(),
            }),
        }
    }

    pub fn try_acquire(&self) -> bool {
        let mut inner = self.inner.lock().unwrap();
        let elapsed = inner.last_refill.elapsed().as_secs_f64();
        inner.tokens = (inner.tokens + elapsed * inner.refill_rate).min(inner.capacity);
        inner.last_refill = Instant::now();
        if inner.tokens >= 1.0 {
            inner.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

// ─── Provider Health ────────────────────────────────────────────────────────

pub struct ProviderHealth {
    pub name: String,
    pub breaker: CircuitBreaker,
    pub limiter: RateLimiter,
    pub latency_ms: AtomicU64,
    pub total_requests: AtomicU64,
    pub total_errors: AtomicU64,
    pub total_tokens_used: AtomicU64,
}

impl ProviderHealth {
    pub fn new(name: &str, rpm: f64, failure_threshold: u32) -> Self {
        Self {
            name: name.to_string(),
            breaker: CircuitBreaker::new(failure_threshold, 60),
            limiter: RateLimiter::new(rpm),
            latency_ms: AtomicU64::new(0),
            total_requests: AtomicU64::new(0),
            total_errors: AtomicU64::new(0),
            total_tokens_used: AtomicU64::new(0),
        }
    }

    pub fn record_request(&self, latency_ms: u64, tokens: u64, error: bool) {
        self.total_requests.fetch_add(1, Ordering::Relaxed);
        self.total_tokens_used.fetch_add(tokens, Ordering::Relaxed);
        self.latency_ms.store(latency_ms, Ordering::Relaxed);
        if error {
            self.total_errors.fetch_add(1, Ordering::Relaxed);
            self.breaker.record_failure();
        } else {
            self.breaker.record_success();
        }
    }

    pub fn available(&self) -> bool {
        self.breaker.allows_request() && self.limiter.try_acquire()
    }

    pub fn error_rate(&self) -> f64 {
        let total = self.total_requests.load(Ordering::Relaxed);
        let errors = self.total_errors.load(Ordering::Relaxed);
        if total == 0 { 0.0 } else { errors as f64 / total as f64 }
    }
}

// ─── Noise Profile ──────────────────────────────────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoiseLevel {
    Quiet,
    Balanced,
    Aggressive,
}

impl NoiseLevel {
    pub fn from_env() -> Self {
        match std::env::var("NEUROSPLOIT_NOISE").unwrap_or_default().to_lowercase().as_str() {
            "quiet" | "stealth" => Self::Quiet,
            "aggressive" | "loud" => Self::Aggressive,
            _ => Self::Balanced,
        }
    }

    pub fn delay_ms(&self) -> u64 {
        match self {
            Self::Quiet => 2000,
            Self::Balanced => 500,
            Self::Aggressive => 50,
        }
    }

    pub fn max_concurrent(&self) -> usize {
        match self {
            Self::Quiet => 1,
            Self::Balanced => 3,
            Self::Aggressive => 8,
        }
    }

    pub fn jitter_range_ms(&self) -> (u64, u64) {
        match self {
            Self::Quiet => (500, 3000),
            Self::Balanced => (100, 800),
            Self::Aggressive => (0, 100),
        }
    }
}

// ─── Failover Chain ─────────────────────────────────────────────────────────

pub type FailoverPool = FailoverChain;

pub struct FailoverChain {
    providers: Vec<Arc<ProviderHealth>>,
    noise: NoiseLevel,
}

impl FailoverChain {
    pub fn new(noise: NoiseLevel) -> Self {
        Self {
            providers: Vec::new(),
            noise,
        }
    }

    pub fn add_provider(&mut self, name: &str, rpm: f64, failure_threshold: u32) {
        self.providers.push(Arc::new(ProviderHealth::new(name, rpm, failure_threshold)));
    }

    pub fn from_env() -> Self {
        let noise = NoiseLevel::from_env();
        let mut chain = Self::new(noise);

        // Per-provider pacing where we have a reason for it; everything else
        // takes the conservative default.
        let tuned: &[(&str, f64, u32)] = &[
            ("anthropic", 60.0, 3),
            ("openai", 60.0, 3),
            ("gemini", 60.0, 3),
            ("deepseek", 30.0, 3),
            ("xai", 30.0, 3),
            ("mistral", 30.0, 3),
            ("groq", 30.0, 5),
            ("together", 30.0, 5),
            ("openrouter", 30.0, 5),
            ("morse", 20.0, 5),
            ("bf16", 30.0, 5),
            ("ollama", 10.0, 10),
        ];

        // Walk the provider registry rather than a list kept here by hand. The
        // hand-kept list named eleven providers and did not name `orcarouter`,
        // so a run driven entirely by OrcaRouter reported pool health for three
        // providers it never called and none for the one it did. A provider
        // added through the console was invisible here for the same reason.
        let installed = crate::models::installed_cli_backends();
        for pr in crate::models::providers() {
            let usable = std::env::var(pr.env_key).map(|v| !v.trim().is_empty()).unwrap_or(false)
                || (pr.kind == "cli"
                    && crate::models::cli_binary_for(pr.key)
                        .map(|b| installed.contains(&b))
                        .unwrap_or(false));
            if !usable {
                continue;
            }
            let (rpm, thresh) = tuned
                .iter()
                .find(|(n, _, _)| *n == pr.key)
                .map(|&(_, r, t)| (r, t))
                .unwrap_or((30.0, 5));
            chain.add_provider(pr.key, rpm, thresh);
        }

        chain
    }

    pub fn next_available(&self) -> Option<&str> {
        for p in &self.providers {
            if p.available() {
                return Some(&p.name);
            }
        }
        None
    }

    pub fn provider(&self, name: &str) -> Option<&Arc<ProviderHealth>> {
        self.providers.iter().find(|p| p.name == name)
    }

    pub fn noise_level(&self) -> NoiseLevel {
        self.noise
    }

    /// Health of the providers this run actually called.
    ///
    /// A provider that handled no request has no health to report, and listing
    /// it reads as a failure: a run showed three providers `[Closed] reqs=0`
    /// and looked like a pool-wide outage when nothing had gone wrong.
    pub fn status_report(&self) -> String {
        let mut s = String::new();
        let mut idle: Vec<&str> = Vec::new();
        for p in &self.providers {
            let reqs = p.total_requests.load(Ordering::Relaxed);
            if reqs == 0 {
                idle.push(&p.name);
                continue;
            }
            let state = p.breaker.state();
            let errs = p.total_errors.load(Ordering::Relaxed);
            let lat = p.latency_ms.load(Ordering::Relaxed);
            s.push_str(&format!(
                "  {} [{:?}] reqs={reqs} errs={errs} lat={lat}ms err_rate={:.1}%\n",
                p.name, state, p.error_rate() * 100.0
            ));
        }
        if !idle.is_empty() {
            s.push_str(&format!("  unused this run: {}\n", idle.join(", ")));
        }
        s
    }

    pub fn summary(&self) -> String {
        self.status_report()
    }
}

// ─── Completion wrapper with failover ───────────────────────────────────────

pub async fn complete_with_failover(
    pool: &ModelPool,
    chain: &FailoverChain,
    task: Task,
    label: &str,
    system: &str,
    user: &str,
) -> Result<(String, String), anyhow::Error> {
    let start = Instant::now();
    match pool.complete_routed(task, label, system, user).await {
        Ok((model_ref, text)) => {
            let elapsed = start.elapsed().as_millis() as u64;
            if let Some(ph) = chain.provider(&model_ref.provider) {
                ph.record_request(elapsed, text.len() as u64 / 4, false);
            }
            Ok((model_ref.label(), text))
        }
        Err(e) => {
            let elapsed = start.elapsed().as_millis() as u64;
            if let Some(next) = chain.next_available() {
                if let Some(ph) = chain.provider(next) {
                    ph.record_request(elapsed, 0, true);
                }
            }
            Err(e)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn circuit_breaker_opens_after_threshold() {
        let cb = CircuitBreaker::new(3, 60);
        assert_eq!(cb.state(), BreakerState::Closed);
        cb.record_failure();
        cb.record_failure();
        assert_eq!(cb.state(), BreakerState::Closed);
        cb.record_failure();
        assert_eq!(cb.state(), BreakerState::Open);
        assert!(!cb.allows_request());
    }

    #[test]
    fn circuit_breaker_resets_on_success() {
        let cb = CircuitBreaker::new(3, 60);
        cb.record_failure();
        cb.record_failure();
        cb.record_success();
        assert_eq!(cb.state(), BreakerState::Closed);
    }

    #[test]
    fn rate_limiter_basic() {
        let rl = RateLimiter::new(60.0);
        assert!(rl.try_acquire());
        assert!(rl.try_acquire());
    }

    #[test]
    fn noise_levels() {
        assert_eq!(NoiseLevel::Quiet.max_concurrent(), 1);
        assert_eq!(NoiseLevel::Balanced.max_concurrent(), 3);
        assert_eq!(NoiseLevel::Aggressive.max_concurrent(), 8);
        assert!(NoiseLevel::Quiet.delay_ms() > NoiseLevel::Balanced.delay_ms());
    }

    #[test]
    fn failover_chain_status() {
        let mut chain = FailoverChain::new(NoiseLevel::Balanced);
        chain.add_provider("test-provider", 60.0, 3);
        chain.provider("test-provider").unwrap().record_request(120, 50, false);
        let report = chain.status_report();
        assert!(report.contains("test-provider"), "{report}");
        assert!(report.contains("Closed"), "{report}");
        assert!(report.contains("reqs=1"), "{report}");
    }

    /// A provider that handled nothing has no health to report. Printing it as
    /// `[Closed] reqs=0` made an untouched provider look like a failed one.
    #[test]
    fn a_provider_that_was_never_called_is_listed_as_unused() {
        let mut chain = FailoverChain::new(NoiseLevel::Balanced);
        chain.add_provider("called", 60.0, 3);
        chain.add_provider("never-called", 60.0, 3);
        chain.provider("called").unwrap().record_request(90, 10, false);

        let report = chain.status_report();
        assert!(report.contains("called [Closed] reqs=1"), "{report}");
        assert!(report.contains("unused this run: never-called"), "{report}");
        assert!(
            !report.contains("never-called [Closed]"),
            "an idle provider must not be reported as pool health: {report}"
        );
    }
}
