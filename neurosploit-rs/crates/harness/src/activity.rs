//! Step-level worker activity store (Artex-inspired).
//!
//! ARTEX lets a worker search the *execution process* of other workers, not
//! just the formal facts in the graph. NeuroSploit already shares whole-agent
//! transcripts ([`crate::traces`]); this module adds the finer, durable layer:
//! every tool/command step is appended with its intent id, worker, command and
//! a clipped output to `<workdir>/activity/activity.jsonl`, and workers can
//! search/list/retrieve those steps across intents.
//!
//! * Append-only (never overwrites history, unlike the per-agent transcript).
//! * The current `(workdir, intent_id, worker)` is a tokio task-local, so the
//!   tool runner records automatically without threading it through every call.
//! * Secrets are not redacted here on purpose: this is engagement evidence in
//!   the run directory, the same trust boundary as `traces/` and `evidence/`.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

pub(crate) const STEP_OUTPUT_CAP: usize = 16 * 1024;

static STEP_SEQ: AtomicU64 = AtomicU64::new(1);

fn write_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn new_step_id() -> String {
    let n = STEP_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("st_{:x}{n:x}", now_ms())
}

/// Where the activity store lives for a run.
pub fn dir(workdir: Option<&str>) -> Option<PathBuf> {
    Some(Path::new(workdir?).join("activity"))
}

fn log_file(workdir: &str) -> PathBuf {
    Path::new(workdir).join("activity").join("activity.jsonl")
}

// ---------------------------------------------------------------------------
// Records
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActivityStep {
    pub step_id: String,
    pub intent_id: String,
    pub worker: String,
    pub ts: i64,
    /// tool id, "shell", or "intent" (an executor-level summary).
    pub tool: String,
    pub args: String,
    pub output: String,
    pub exit: i32,
    pub ok: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct TraceSummary {
    pub intent_id: String,
    pub workers: Vec<String>,
    pub steps: usize,
    pub first_ts: i64,
    pub last_ts: i64,
    pub tools: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Hit {
    pub intent_id: String,
    pub step_id: String,
    pub worker: String,
    pub tool: String,
    pub ts: i64,
    pub snippet: String,
}

// ---------------------------------------------------------------------------
// Task-local context
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct ActivityCtx {
    workdir: Option<String>,
    intent_id: String,
    worker: String,
}

tokio::task_local! {
    static CTX: ActivityCtx;
}

/// Run `fut` with the current worker/intent bound, so tool calls inside it are
/// attributed to the right intent and searchable by other workers.
pub async fn with_ctx<F>(workdir: Option<String>, intent_id: String, worker: String, fut: F) -> F::Output
where
    F: std::future::Future,
{
    CTX.scope(ActivityCtx { workdir, intent_id, worker }, fut).await
}

fn current_ctx() -> Option<ActivityCtx> {
    CTX.try_with(|c| c.clone()).ok()
}

/// Record a tool/command step under the current task-local intent. No-op when
/// there is no worker context (e.g. a standalone `neurosploit tools run`).
pub fn record_step(tool: &str, args: &str, output: &str, exit: i32, ok: bool) {
    if let Some(ctx) = current_ctx() {
        append(
            ctx.workdir.as_deref(),
            &ctx.intent_id,
            &ctx.worker,
            tool,
            args,
            output,
            exit,
            ok,
        );
    }
}

/// Append a step with an explicit workdir/intent/worker.
pub fn append(
    workdir: Option<&str>,
    intent_id: &str,
    worker: &str,
    tool: &str,
    args: &str,
    output: &str,
    exit: i32,
    ok: bool,
) {
    let Some(wd) = workdir.filter(|w| !w.trim().is_empty()) else {
        return;
    };
    let step = ActivityStep {
        step_id: new_step_id(),
        intent_id: intent_id.to_string(),
        worker: worker.to_string(),
        ts: now_ms(),
        tool: tool.to_string(),
        args: clip(args),
        output: clip(output),
        exit,
        ok,
    };
    let Ok(line) = serde_json::to_string(&step) else { return };
    let path = log_file(wd);
    let _g = write_lock().lock();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
        let _ = writeln!(f, "{line}");
    }
}

fn clip(s: &str) -> String {
    crate::limits::clip(s, STEP_OUTPUT_CAP)
}

// ---------------------------------------------------------------------------
// Read / search
// ---------------------------------------------------------------------------

fn read_steps(workdir: &str) -> Vec<ActivityStep> {
    let Ok(text) = std::fs::read_to_string(log_file(workdir)) else {
        return Vec::new();
    };
    text.lines()
        .filter_map(|l| serde_json::from_str::<ActivityStep>(l.trim()).ok())
        .collect()
}

/// Group the run's steps by intent, newest intent first.
pub fn list(workdir: Option<&str>) -> Vec<TraceSummary> {
    let Some(wd) = workdir else { return Vec::new() };
    let steps = read_steps(wd);
    let mut map: std::collections::BTreeMap<String, TraceSummary> = std::collections::BTreeMap::new();
    for s in &steps {
        let e = map.entry(s.intent_id.clone()).or_insert_with(|| TraceSummary {
            intent_id: s.intent_id.clone(),
            workers: Vec::new(),
            steps: 0,
            first_ts: s.ts,
            last_ts: s.ts,
            tools: Vec::new(),
        });
        e.steps += 1;
        e.first_ts = e.first_ts.min(s.ts);
        e.last_ts = e.last_ts.max(s.ts);
        if !e.workers.contains(&s.worker) {
            e.workers.push(s.worker.clone());
        }
        if !e.tools.contains(&s.tool) {
            e.tools.push(s.tool.clone());
        }
    }
    let mut out: Vec<TraceSummary> = map.into_values().collect();
    out.sort_by_key(|t| std::cmp::Reverse(t.last_ts));
    out
}

/// Search every step's tool/args/output for `query`, skipping `exclude_worker`.
pub fn search(workdir: Option<&str>, query: &str, exclude_worker: Option<&str>, limit: usize) -> Vec<Hit> {
    let Some(wd) = workdir else { return Vec::new() };
    let needle = query.trim().to_lowercase();
    if needle.is_empty() {
        return Vec::new();
    }
    let limit = limit.clamp(1, 500);
    let mut hits = Vec::new();
    for s in read_steps(wd) {
        if hits.len() >= limit {
            break;
        }
        if let Some(ex) = exclude_worker {
            if !ex.is_empty() && s.worker == ex {
                continue;
            }
        }
        let hay = format!("{}\n{}\n{}", s.tool, s.args, s.output).to_lowercase();
        if let Some(pos) = hay.find(&needle) {
            hits.push(Hit {
                intent_id: s.intent_id.clone(),
                step_id: s.step_id.clone(),
                worker: s.worker.clone(),
                tool: s.tool.clone(),
                ts: s.ts,
                snippet: snippet(&hay, pos, needle.len()),
            });
        }
    }
    hits
}

fn snippet(hay: &str, pos: usize, len: usize) -> String {
    let start = pos.saturating_sub(60);
    let end = (pos + len + 120).min(hay.len());
    let mut s: String = hay.get(start..end).unwrap_or("").replace('\n', " ⏎ ");
    if start > 0 {
        s.insert(0, '…');
    }
    if end < hay.len() {
        s.push('…');
    }
    s
}

/// Reuse the output of an identical tool command already run in this run
/// (cross-worker memoization). Returns the recorded `(combined_output, exit)`.
/// Only successful tool steps are eligible; `cache`/`llm`/`intent` markers are
/// never cache sources (they are not real tool executions).
pub fn lookup_cached_output(workdir: Option<&str>, tool: &str, command: &str) -> Option<(String, i32)> {
    let wd = workdir?;
    let cmd = command.trim();
    if cmd.is_empty() || matches!(tool, "cache" | "llm" | "intent") {
        return None;
    }
    for s in read_steps(wd).into_iter().rev() {
        if s.ok && s.tool == tool && s.args.trim() == cmd && !s.output.trim().is_empty() {
            return Some((s.output, s.exit));
        }
    }
    None
}

/// Full steps for one intent, optionally only the given step ids.
pub fn get(workdir: Option<&str>, intent_id: &str, step_ids: Option<&[String]>) -> Vec<ActivityStep> {
    let Some(wd) = workdir else { return Vec::new() };
    read_steps(wd)
        .into_iter()
        .filter(|s| s.intent_id == intent_id)
        .filter(|s| match step_ids {
            Some(ids) if !ids.is_empty() => ids.iter().any(|id| id == &s.step_id),
            _ => true,
        })
        .collect()
}

/// Prompt block: what other workers have done, and how to query it.
pub fn prompt_block(workdir: Option<&str>, exclude_worker: Option<&str>) -> String {
    let Some(wd) = workdir else { return String::new() };
    let summaries = list(Some(wd));
    if summaries.is_empty() {
        return String::new();
    }
    let rows: Vec<String> = summaries
        .iter()
        .filter(|t| {
            exclude_worker.map(|ex| !t.workers.iter().all(|w| w == ex)).unwrap_or(true)
        })
        .take(12)
        .map(|t| {
            format!(
                "- intent {} · worker(s) {} · {} step(s) · tools: {}",
                t.intent_id,
                t.workers.join(","),
                t.steps,
                t.tools.iter().take(6).cloned().collect::<Vec<_>>().join(",")
            )
        })
        .collect();
    if rows.is_empty() {
        return String::new();
    }
    let excl = exclude_worker.map(|e| format!(" --exclude {e}")).unwrap_or_default();
    format!(
        "\n\nWORKER ACTIVITY (other workers' execution steps — reuse their observations):\n{}\n\
Search another worker's process before repeating work: \
`neurosploit activity search --run {wd} --q \"<term>\"{excl} --json`; \
pull one intent's steps: `neurosploit activity get --run {wd} --intent <intent_id> --json`.\n",
        rows.join("\n"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp() -> PathBuf {
        let d = std::env::temp_dir().join(format!("ns_activity_{}_{}", std::process::id(), new_step_id()));
        let _ = std::fs::create_dir_all(&d);
        d
    }

    #[test]
    fn append_list_search_get_roundtrip() {
        let d = tmp();
        let wd = d.display().to_string();
        append(Some(&wd), "i1", "worker-0", "curl", "curl https://x/api?id=1", "HTTP 200 admin panel", 0, true);
        append(Some(&wd), "i1", "worker-0", "nmap", "nmap -sV x", "22/tcp open ssh", 0, true);
        append(Some(&wd), "i2", "worker-1", "gobuster", "gobuster dir x", "found /backup.sql", 0, true);

        let list = self::list(Some(&wd));
        assert_eq!(list.len(), 2);
        let i1 = list.iter().find(|t| t.intent_id == "i1").unwrap();
        assert_eq!(i1.steps, 2);
        assert_eq!(i1.tools.len(), 2);

        let hits = search(Some(&wd), "backup", None, 50);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].intent_id, "i2");

        // Excluding the only worker that matched yields nothing.
        assert!(search(Some(&wd), "backup", Some("worker-1"), 50).is_empty());

        let steps = get(Some(&wd), "i1", None);
        assert_eq!(steps.len(), 2);
        let one = get(Some(&wd), "i1", Some(&[steps[0].step_id.clone()]));
        assert_eq!(one.len(), 1);

        // Cross-worker memoization: the exact same tool+command is reusable.
        let cmd = "gobuster dir x";
        let cached = lookup_cached_output(Some(&wd), "gobuster", cmd).expect("cache hit");
        assert_eq!(cached.1, 0);
        assert!(cached.0.contains("backup"));
        assert!(lookup_cached_output(Some(&wd), "gobuster", "gobuster dir y").is_none());

        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn no_workdir_is_noop() {
        append(None, "i1", "w", "t", "a", "o", 0, true);
        assert!(list(None).is_empty());
        assert!(search(None, "x", None, 10).is_empty());
    }
}
