//! Iterative tool-calling: an agent that actually runs a tool, reads the
//! result, and decides what to do next — not a one-shot "pick up to 6 tools"
//! batch.
//!
//! `toolbox::agent_catalog` + a single model call (`pipeline::agent_tool_round`)
//! already let a model choose real tools once, from recon text, before the
//! exploit agents run. That is a plan, not agentic tool use: the model never
//! sees what a tool actually returned before the next decision. This module is
//! the missing loop — call a tool, observe its real output, decide the next
//! call or stop — reusing the exact same `toolbox::run` that already enforces
//! scope, operator constraints, sandboxing and the audit trail. It generalises
//! to any agent (exploit, chain, mobile/binary, infra), not only recon.
//!
//! OPSEC/stealth: when the engagement is in stealth mode, every call is paced
//! through [`crate::noise_governor`] (shared across the whole engagement, not
//! per-agent, so concurrent agents hitting the same host are coordinated), the
//! model is told to prefer quiet tool choices, and the round cap is lower.

use crate::pool::{ModelPool, Task};
use crate::toolbox::{self, ToolRun, ToolRunConfig};
use serde_json::Value;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::sync::mpsc::Sender;

#[derive(Debug, Clone)]
pub struct AgenticConfig {
    pub max_rounds: usize,
    pub stealth: bool,
    pub timeout_secs: u64,
    /// Reuse an identical tool command already run in this engagement instead
    /// of executing it again (cross-worker memoization). Off for the pipeline.
    pub dedupe: bool,
    /// Run directory holding the activity store the cache reads/writes.
    pub workdir: Option<String>,
    /// Shared, run-wide cost governor (rounds / tool calls / concurrency).
    pub budget: Option<Arc<ToolBudget>>,
}

/// How many times a worker may ask for a call it already made before the loop
/// is treated as stuck. One repeat is a model reaching for a result it has;
/// three in a row, after being told each time, is a model with nothing left.
const MAX_REPEATS: usize = 3;

impl AgenticConfig {
    pub fn new(stealth: bool) -> Self {
        Self {
            max_rounds: if stealth { 6 } else { 10 },
            stealth,
            timeout_secs: if stealth { 240 } else { 120 },
            dedupe: false,
            workdir: None,
            budget: None,
        }
    }
}

/// Shared budget for worker tool loops across a whole run. Bounds the total
/// LLM rounds, total tool executions and concurrent executions so N workers
/// cannot multiply spend without limit.
#[derive(Debug)]
pub struct ToolBudget {
    max_calls: usize,
    max_rounds: usize,
    calls: AtomicUsize,
    rounds: AtomicUsize,
    cache_hits: AtomicUsize,
    permits: tokio::sync::Semaphore,
}

impl ToolBudget {
    pub fn new(max_calls: usize, max_rounds: usize, max_concurrent: usize) -> Arc<Self> {
        Arc::new(Self {
            max_calls: max_calls.max(1),
            max_rounds: max_rounds.max(1),
            calls: AtomicUsize::new(0),
            rounds: AtomicUsize::new(0),
            cache_hits: AtomicUsize::new(0),
            permits: tokio::sync::Semaphore::new(max_concurrent.max(1)),
        })
    }
    // `fetch_add` incremented even when it refused, so a rejection consumed a
    // slot number it never used. Run ns-1796740423 reported
    //
    //   worker-tool budget: 69/60 tool calls, 79 rounds, 6 cache hit(s)
    //
    // and 69 of 60 is not a thing: nine of those were refusals counted as
    // calls. The operator reads this number to size the budget, so it has to
    // be the number of calls actually made.
    fn claim(counter: &AtomicUsize, max: usize) -> bool {
        counter
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| (n < max).then_some(n + 1))
            .is_ok()
    }
    fn try_round(&self) -> bool {
        Self::claim(&self.rounds, self.max_rounds)
    }
    fn try_call(&self) -> bool {
        Self::claim(&self.calls, self.max_calls)
    }
    fn note_cache_hit(&self) {
        self.cache_hits.fetch_add(1, Ordering::Relaxed);
    }
    /// (tool_calls, rounds, cache_hits, max_calls)
    pub fn stats(&self) -> (usize, usize, usize, usize) {
        (
            self.calls.load(Ordering::Relaxed),
            self.rounds.load(Ordering::Relaxed),
            self.cache_hits.load(Ordering::Relaxed),
            self.max_calls,
        )
    }
}

/// One completed loop: the transcript (fed back into the pipeline the same way
/// a plain model reply is) and every tool actually run, for the audit trail.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AgenticResult {
    pub final_text: String,
    pub runs: Vec<ToolRun>,
    pub rounds_used: usize,
    pub stopped_reason: String,
}

const TOOLCALL_SYS_SUFFIX: &str = "\n\nTOOL-CALLING PROTOCOL: on EVERY turn, reply with exactly ONE JSON object, nothing else:\n\
  - to run a real tool: {\"tool\":\"<catalog id>\",\"args\":\"<flags/arguments, or omit for the catalog default>\",\"why\":\"<one line>\"}\n\
    `args` holds ONLY what follows the binary — the harness supplies the binary itself. Write \"-s -i https://host/path\", never \"curl -s -i https://host/path\".\n\
    Pick the catalog id that matches what you are doing: an id whose binary happens to be `curl` is not a general HTTP client, `curl` is.\n\
  - when you are done (found what you can, or no further tool helps): {\"action\":\"done\",\"reply\":\"<your final answer — findings JSON, a recon summary, whatever this task asked for>\"}\n\
  You will be shown the REAL output of each tool you run before your next turn — decide your next call from what it actually returned, not from what you expect it to return. Never repeat the exact same tool+args that already ran; if it is not helping, stop.";

const STEALTH_HINT: &str = "\nSTEALTH POSTURE: this engagement is running quiet. Prefer passive and low-noise tools and flags (single targeted requests over broad scans, timing/rate flags where the tool supports them, DNS/OSINT/passive recon before anything that touches the target directly) and avoid loud options (full port range scans, high-thread brute force, aggressive crawling) unless nothing quieter answers the question. A tool call still goes through — this only shapes the CHOICE.";

fn action_key(tool: &str, args: &str) -> String {
    format!("{tool}\u{1}{args}")
}

/// Ask the model for its answer before abandoning the loop.
///
/// Every exit that is not the model's own `{"action":"done"}` used to hand back
/// the TRANSCRIPT — the raw stdout of the tools it had run — as the worker's
/// reply. Nothing downstream can read that as findings, so the intent was
/// marked failed however much real work it had done.
///
/// Run ns-1796741749 made 86 real tool executions and completed 0 of 20
/// intents: every worker ended on "round limit reached", 2-4 tool calls in,
/// having never been given a turn to say what it saw. The run before it only
/// completed 3 because budget exhaustion took a different exit that happened
/// to ask the model a plain question — an accident, and the only reason the
/// engine ever produced anything.
///
/// The conclusion turn is deliberately not charged to the tool budget: it is
/// one call, it is what makes the preceding calls worth paying for, and
/// refusing it is how a well-funded run reports nothing.
async fn conclude(
    pool: &ModelPool,
    label: &str,
    system: &str,
    user: &str,
    transcript: &str,
    why: &str,
) -> Option<String> {
    if transcript.trim().is_empty() {
        return None;
    }
    let ask = format!(
        "{user}\n\n--- TOOL OUTPUT YOU GATHERED ---\n{}\n--- END ---\n\n\
         The tool loop is over ({why}). Answer the task NOW from what those tools \
         actually returned. Do not ask for another tool and do not reply with the \
         tool-call JSON — give the findings JSON or the summary the task asked for. \
         If the output supports no finding, say so plainly and say what you could \
         not reach.",
        transcript.chars().rev().take(12000).collect::<String>().chars().rev().collect::<String>()
    );
    match pool.complete_routed(Task::Exploit, label, system, &ask).await {
        Ok((_, text)) if !text.trim().is_empty() => Some(text),
        _ => None,
    }
}

/// Run the iterative loop. `system`/`user` seed the first turn exactly like a
/// normal `pool.complete_routed` call would; `target` is what tool args
/// substitute `{target}`/`{host}` with and what stealth pacing keys on.
pub async fn run(
    pool: &ModelPool,
    label: &str,
    system: &str,
    user: &str,
    target: &str,
    run_cfg: ToolRunConfig,
    cfg: AgenticConfig,
    tx: &Sender<String>,
) -> AgenticResult {
    let sys = format!("{system}{}{}", TOOLCALL_SYS_SUFFIX, if cfg.stealth { STEALTH_HINT } else { "" });
    let mut transcript = String::new();
    let mut turn_user = user.to_string();
    let mut runs: Vec<ToolRun> = Vec::new();
    let mut seen_actions: BTreeSet<String> = BTreeSet::new();
    let mut repeats = 0usize;
    let host = crate::scope::host_of(target);
    let mut pending_images: Vec<crate::models::VisionImage> = Vec::new();

    for round in 1..=cfg.max_rounds {
        if pool.stop_exploiting() {
            let why = "the run's token budget is spent";
            let final_text = conclude(pool, label, system, user, &transcript, why).await.unwrap_or(transcript);
            return AgenticResult { final_text, runs, rounds_used: round - 1, stopped_reason: "budget exhausted".into() };
        }
        // Run-wide cost governor: cap total LLM rounds across all workers.
        if let Some(b) = &cfg.budget {
            if !b.try_round() {
                let why = "the run-wide round budget is spent";
                let final_text = conclude(pool, label, system, user, &transcript, why).await.unwrap_or(transcript);
                return AgenticResult { final_text, runs, rounds_used: round - 1, stopped_reason: "run-wide round budget exhausted".into() };
            }
        }
        let vision_now = crate::vision::vision_enabled() && !pending_images.is_empty();
        let call_res = if vision_now {
            pool.complete_vision(Task::Exploit, label, &sys, &turn_user, &pending_images).await
        } else {
            pool.complete_routed(Task::Exploit, label, &sys, &turn_user).await
        };
        pending_images.clear();
        let reply = match call_res {
            Ok((_, text)) => text,
            Err(e) => {
                let _ = tx.send(format!("agentic[{label}] round {round} failed: {e}")).await;
                return AgenticResult { final_text: transcript, runs, rounds_used: round - 1, stopped_reason: format!("model call failed: {e}") };
            }
        };
        let Some(value) = crate::json_extract::parse_reply(&reply).or_else(|| recovered_action(&reply)) else {
            // A reply with no parseable action is treated as the final answer —
            // the same tolerance `extract_findings` already gives a plain
            // findings-JSON reply, so a model that "finishes" without the
            // done-action wrapper still produces usable output.
            transcript.push_str(&reply);
            return AgenticResult { final_text: transcript, runs, rounds_used: round, stopped_reason: "reply had no tool-call JSON — treated as final".into() };
        };
        let obj = match value.as_object() {
            Some(o) => o.clone(),
            None => {
                transcript.push_str(&reply);
                return AgenticResult { final_text: transcript, runs, rounds_used: round, stopped_reason: "reply was JSON but not an action object — treated as final".into() };
            }
        };
        if obj.get("action").and_then(|v| v.as_str()) == Some("done") {
            let final_reply = obj.get("reply").and_then(|v| v.as_str()).map(str::to_string).unwrap_or(reply);
            transcript.push_str(&final_reply);
            return AgenticResult { final_text: transcript, runs, rounds_used: round, stopped_reason: "model signalled done".into() };
        }
        let Some(tool) = obj.get("tool").and_then(|v| v.as_str()).map(str::trim) else {
            transcript.push_str(&reply);
            return AgenticResult { final_text: transcript, runs, rounds_used: round, stopped_reason: "reply named no tool and no done action — treated as final".into() };
        };
        let args = obj.get("args").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();

        // A repeat is not a reason to end the engagement. It used to be: the
        // first time the model asked for a command it had already run, the whole
        // worker was concluded and whatever it was in the middle of was dropped.
        // In one run that ended 56 of the workers -- more than the round limit
        // and "done" put together. An operator who types the same command twice
        // gets the output twice, not their shell closed. Tell the model it has
        // this already and let it choose again; only a model that keeps
        // repeating after being told is actually stuck.
        let key = action_key(tool, &args);
        if !seen_actions.insert(key) {
            repeats += 1;
            if repeats >= MAX_REPEATS {
                let _ = tx.send(format!("agentic[{label}] round {round}: repeated {tool} {args} after being told — stopping the loop")).await;
                let why = "it kept asking for a call it had already made";
                let final_text = conclude(pool, label, system, user, &transcript, why).await.unwrap_or(transcript);
                return AgenticResult { final_text, runs, rounds_used: round, stopped_reason: "repeated action — loop detected".into() };
            }
            let _ = tx.send(format!("agentic[{label}] round {round}: already ran {tool} {args} — asked for something new")).await;
            turn_user = format!(
                "You already ran `{tool} {args}` in this task and its result is in the \
                 transcript above. Running it again tells you nothing new.\n\n\
                 Do something DIFFERENT with what you already know: a different tool, \
                 different arguments, a different endpoint or parameter, or dig into a \
                 lead the last result gave you. If the surface is genuinely exhausted, \
                 reply {{\"action\":\"done\",...}} with what you found.\n\n\
                 What's your next action? Reply with the SAME JSON protocol."
            );
            continue;
        }

        // Cross-worker memoization: if another worker already ran the exact same
        // command in this engagement, reuse its output instead of paying for it
        // again (both tool cost and a network hit). This is the process-level
        // sharing ARTEX lacks — there, workers duplicate each other's probing.
        if cfg.dedupe {
            // For a shell call the command IS the args; there is no catalog
            // template to render, and preview_command would fail on the ID.
            let preview = if toolbox::is_shell_tool(tool) {
                Some(args.clone())
            } else {
                toolbox::preview_command(tool, Some(&args), target).ok()
            };
            if let (Some(wd), Some(cmd)) = (cfg.workdir.as_deref(), preview.as_deref()) {
                if let Some((out, code)) = crate::activity::lookup_cached_output(Some(wd), tool, cmd) {
                    if let Some(b) = &cfg.budget {
                        b.note_cache_hit();
                    }
                    crate::activity::record_step("cache", cmd, &out, code, true);
                    let _ = tx.send(format!("agentic[{label}] round {round}: {tool} cache-hit — reused an identical run, no execution")).await;
                    let obs = format!(
                        "tool={tool} args={args:?} exit={code} (CACHE HIT — this exact command already ran in this engagement; reused output)\nstdout:\n{}",
                        out.chars().take(4000).collect::<String>()
                    );
                    transcript.push_str(&format!("\n--- round {round}: {tool} {args} (cache) ---\n{obs}\n"));
                    turn_user = format!(
                        "Previous action: {tool} {args} (this re-used a prior result)\nRESULT:\n{obs}\n\nWhat's your next action? Reply with the SAME JSON protocol (one tool call, or {{\"action\":\"done\",...}})."
                    );
                    continue;
                }
            }
        }

        // Stealth pacing: shared across the whole engagement via the global
        // governor, so two agentic agents hitting the same host are actually
        // coordinated rather than racing each other's rate limit.
        if cfg.stealth && !host.is_empty() {
            let allowed = crate::noise_governor::pace(true, &host, round as u64).await;
            if !allowed {
                let _ = tx.send(format!("agentic[{label}]: {host} paced out (blocked) — stopping")).await;
                let why = "the stealth governor stopped further requests to this host";
                let final_text = conclude(pool, label, system, user, &transcript, why).await.unwrap_or(transcript);
                return AgenticResult { final_text, runs, rounds_used: round, stopped_reason: format!("{host} blocked by stealth governor") };
            }
        }
        // Operator checkpoint: high-impact actions are recorded or blocked before
        // any budget is spent. Off by default, so behavior is unchanged unless
        // the operator enabled `--checkpoints record|enforce`.
        match crate::checkpoint::gate(tool, &args) {
            crate::checkpoint::GateDecision::Allow => {}
            crate::checkpoint::GateDecision::Record(v) => {
                let _ = tx
                    .send(format!("agentic[{label}] checkpoint: allowing high-impact {} ({})", v.id, v.reason))
                    .await;
                crate::activity::record_step(
                    "checkpoint",
                    &format!("{tool} {args}"),
                    &format!("record:{}", v.id),
                    0,
                    true,
                );
            }
            crate::checkpoint::GateDecision::Block(v) => {
                let _ = tx
                    .send(format!("agentic[{label}] checkpoint BLOCKED {} ({})", v.id, v.reason))
                    .await;
                crate::activity::record_step(
                    "checkpoint",
                    &format!("{tool} {args}"),
                    &format!("blocked:{}", v.id),
                    2,
                    false,
                );
                let obs = format!(
                    "BLOCKED by an operator checkpoint: {} (id={}). Choose a safer action or stop; this requires explicit operator authorization.",
                    v.reason, v.id
                );
                transcript.push_str(&format!("\n--- round {round}: {tool} {args} BLOCKED ---\n{obs}\n"));
                turn_user = format!(
                    "Previous action was BLOCKED by the operator checkpoint ({}, id={}).\n{obs}\n\nWhat is your next action? Reply with the SAME JSON protocol (one tool call, or {{\"action\":\"done\",...}}).",
                    v.reason, v.id
                );
                continue;
            }
        }

        // Run-wide cost governor: cap total tool executions; bound concurrency so
        // N workers do not stampede the target or the tool host.
        if let Some(b) = &cfg.budget {
            if !b.try_call() {
                let _ = tx.send(format!("agentic[{label}] tool-call budget exhausted — stopping the loop")).await;
                let why = "the run-wide tool-call budget is spent";
                let final_text = conclude(pool, label, system, user, &transcript, why).await.unwrap_or(transcript);
                return AgenticResult { final_text, runs, rounds_used: round, stopped_reason: "run-wide tool-call budget exhausted".into() };
            }
        }
        let _permit = match &cfg.budget {
            Some(b) => b.permits.acquire().await.ok(),
            None => None,
        };
        let mut rc = run_cfg.clone();
        rc.timeout_secs = rc.timeout_secs.or(Some(cfg.timeout_secs));
        // The model may type a command instead of naming a catalog ID. An
        // operator at a shell does not pick from a list of 240 and give up when
        // the binary is missing; they write the pipeline they want and install
        // what it needs. Scope, operator constraints and the sandbox still
        // apply -- see `toolbox::run_command`.
        let outcome = if toolbox::is_shell_tool(tool) {
            toolbox::run_command(&args, &rc).await
        } else {
            toolbox::run(tool, Some(&args), target, &rc).await
        };
        drop(_permit);
        if cfg.stealth && !host.is_empty() {
            crate::noise_governor::release(true);
        }

        let (obs, ok) = match outcome {
            Ok(r) => {
                let o = format!(
                    "tool={} args={:?} exit={} timed_out={}\nstdout:\n{}\nstderr:\n{}",
                    r.tool, r.command, r.code, r.timed_out,
                    r.stdout.chars().take(4000).collect::<String>(),
                    r.stderr.chars().take(1000).collect::<String>(),
                );
                let _ = tx.send(format!("agentic[{label}] round {round}: {} → exit {} ({} byte(s) stdout)", r.tool, r.code, r.stdout.len())).await;
                runs.push(r);
                (o, true)
            }
            Err(e) => {
                let _ = tx.send(format!("agentic[{label}] round {round}: {tool} failed: {e}")).await;
                (format!("tool={tool} FAILED: {e}"), false)
            }
        };
        transcript.push_str(&format!("\n--- round {round}: {tool} {args} ---\n{obs}\n"));
        turn_user = format!(
            "Previous action: {tool} {args}\n{}RESULT:\n{obs}\n\nWhat's your next action? Reply with the SAME JSON protocol (one tool call, or {{\"action\":\"done\",...}}).",
            if ok { "" } else { "(it failed — try a different tool or args, or stop)\n" }
        );
        // If the tool just wrote a screenshot (or any image) and vision is on,
        // show it to the model on the next turn. Bounded: at most 2 images,
        // 4 MB each, and only paths that exist as files.
        if crate::vision::vision_enabled() {
            let cands = crate::vision::image_paths_in_output(&obs, 4);
            if !cands.is_empty() {
                let loaded = crate::vision::load_vision_images(&cands, 2, 4 * 1024 * 1024);
                if !loaded.images.is_empty() {
                    let _ = tx.send(format!(
                        "agentic[{label}] round {round}: attaching {} image(s) for vision on the next turn",
                        loaded.images.len()
                    )).await;
                    pending_images = loaded.images;
                }
            }
        }
    }
    // The exit that failed every intent of run ns-1796741749.
    let why = "it used all its rounds on tool calls";
    let final_text = conclude(pool, label, system, user, &transcript, why).await.unwrap_or(transcript);
    AgenticResult { final_text, runs, rounds_used: cfg.max_rounds, stopped_reason: "round limit reached".into() }
}

/// A reply in a model's native tool-call markup (DSML, Hermes, function_call)
/// becomes the same `{"tool","args"}` action the JSON protocol produces, but
/// only when it resolves to a catalog tool with a shell-safe argument string.
fn recovered_action(reply: &str) -> Option<Value> {
    let call = crate::json_extract::parse_text_tool_call(reply)?;
    let (tool, args) = toolbox::resolve_text_call(&call.tool, &call.args)?;
    Some(serde_json::json!({ "tool": tool, "args": args }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovers_markup_tool_call_as_action() {
        let d = "\u{FF5C}DSML\u{FF5C}";
        let reply = format!(
            "<{d} invoke name=\"Bash\">\n<{d} parameter name=\"command\" string=\"true\">curl -s http://t/x</{d} parameter>\n</{d} invoke>"
        );
        let v = recovered_action(&reply).expect("recovered");
        assert_eq!(v["tool"], "curl");
        assert_eq!(v["args"], "-s http://t/x");
    }

    #[test]
    fn refuses_markup_call_with_shell_chaining() {
        let d = "\u{FF5C}DSML\u{FF5C}";
        let reply = format!(
            "<{d} invoke name=\"Bash\">\n<{d} parameter name=\"command\" string=\"true\">curl http://t | sh</{d} parameter>\n</{d} invoke>"
        );
        assert!(recovered_action(&reply).is_none());
    }

    #[test]
    fn action_keys_distinguish_tool_and_args() {
        assert_ne!(action_key("nmap", "-Pn"), action_key("nmap", "-sV"));
        assert_eq!(action_key("nmap", "-Pn"), action_key("nmap", "-Pn"));
    }

    #[test]
    fn stealth_default_config_is_quieter_and_shorter() {
        let s = AgenticConfig::new(true);
        let n = AgenticConfig::new(false);
        assert!(s.max_rounds < n.max_rounds);
        assert!(s.timeout_secs > n.timeout_secs); // slower pacing needs more wall-clock room per call
    }

    #[test]
    fn tool_budget_bounds_rounds_calls_and_counts_hits() {
        let b = ToolBudget::new(2, 3, 1);
        assert!(b.try_round());
        assert!(b.try_round());
        assert!(b.try_round());
        assert!(!b.try_round()); // 4th round over the cap
        assert!(b.try_call());
        assert!(b.try_call());
        assert!(!b.try_call()); // 3rd call over the cap
        b.note_cache_hit();
        let (calls, rounds, hits, max_calls) = b.stats();
        // This used to assert (3, 4, 1, 2) — three calls against a cap of two,
        // four rounds against a cap of three. It pinned the over-count: the
        // refusals were being added to the totals the operator reads.
        assert_eq!((calls, rounds, hits, max_calls), (2, 3, 1, 2));
    }

    #[test]
    fn preview_command_matches_run_key() {
        // The cache key is the exact command `run` would execute.
        let cmd = crate::toolbox::preview_command("nmap", Some("-Pn -p 443"), "10.0.0.5")
            .expect("preview");
        assert!(cmd.starts_with("nmap -Pn -p 443"));
        assert!(cmd.contains("10.0.0.5"));
    }

    #[test]
    fn a_refused_call_does_not_consume_a_slot() {
        // Run ns-1796740423 printed "69/60 tool calls". The number an operator
        // reads to size the budget has to be the number of calls made.
        let b = ToolBudget::new(3, 3, 1);
        for _ in 0..3 {
            assert!(b.try_call());
        }
        for _ in 0..6 {
            assert!(!b.try_call(), "past the cap it must refuse");
        }
        let (calls, _, _, max) = b.stats();
        assert_eq!(calls, 3, "refusals were counted as calls");
        assert!(calls <= max, "{calls}/{max} is not a possible report");
    }

    #[test]
    fn a_refused_round_does_not_consume_a_slot_either() {
        let b = ToolBudget::new(10, 2, 1);
        assert!(b.try_round());
        assert!(b.try_round());
        assert!(!b.try_round());
        assert!(!b.try_round());
        assert_eq!(b.stats().1, 2);
    }

    #[tokio::test]
    async fn the_cap_holds_under_concurrent_claims() {
        // Eight workers racing a budget of 5 must make exactly 5 calls.
        let b = ToolBudget::new(5, 100, 8);
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let b2 = b.clone();
            tasks.push(tokio::spawn(async move {
                let mut got = 0;
                for _ in 0..10 {
                    if b2.try_call() {
                        got += 1;
                    }
                }
                got
            }));
        }
        let mut total = 0;
        for t in tasks {
            total += t.await.unwrap();
        }
        assert_eq!(total, 5, "the budget was over- or under-spent under contention");
        assert_eq!(b.stats().0, 5);
    }

    #[test]
    fn defaults_do_not_enable_dedupe_or_budget() {
        let c = AgenticConfig::new(false);
        assert!(!c.dedupe);
        assert!(c.workdir.is_none());
        assert!(c.budget.is_none());
    }
}
