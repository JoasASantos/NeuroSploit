//! Per-(model, task) completion quality — route the right model to the right job.
//!
//! [`crate::pool::ModelPool`] routes by availability and provider preference,
//! not by "which model is actually good at this task". This module keeps a
//! small score per `(task, model)` — successful completions raise it, auth/quota
//! failures lower it — and [`reorder`] moves historically-good models to the
//! front of the pool's candidate order for that task, so recon goes to the fast
//! reliable model and exploitation to the one that has actually produced results
//! before.
//!
//! Deliberately low-stakes: a model with no history keeps its original order
//! (stable sort), and nothing here can *remove* a candidate — it only prefers.
//! State is session-scoped in memory and persisted across runs under
//! `.neurosploit/model-quality.json` so the preference survives a restart.

use crate::models::ModelRef;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Score {
    #[serde(default)]
    pub ok: u64,
    #[serde(default)]
    pub fail: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ModelQuality {
    #[serde(default)]
    pub scores: BTreeMap<String, Score>,
}

static STATE: OnceLock<Mutex<ModelQuality>> = OnceLock::new();

fn state() -> &'static Mutex<ModelQuality> {
    STATE.get_or_init(|| Mutex::new(load()))
}

fn key(task: &str, m: &ModelRef) -> String {
    format!("{}::{}::{}", task.trim().to_ascii_lowercase(), m.provider, m.model)
}

pub fn dir() -> PathBuf {
    if let Ok(p) = std::env::var("NEUROSPLOIT_MODEL_QUALITY_DIR") {
        if !p.trim().is_empty() {
            return PathBuf::from(p);
        }
    }
    std::env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
        .join(".neurosploit")
}

fn path() -> PathBuf {
    dir().join("model-quality.json")
}

fn load_at(p: &std::path::Path) -> ModelQuality {
    std::fs::read_to_string(p)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_at(p: &std::path::Path, st: &ModelQuality) {
    if let Ok(body) = serde_json::to_vec_pretty(st) {
        let _ = std::fs::write(p, body);
    }
}

pub fn load() -> ModelQuality {
    load_at(&path())
}

pub fn save() {
    let d = dir();
    if std::fs::create_dir_all(&d).is_err() {
        return;
    }
    let g = state().lock().unwrap();
    save_at(&d.join("model-quality.json"), &*g);
}

/// Record a completion outcome for a task+model. `ok = true` on a successful
/// completion; `false` on an auth/quota/exhaustion failure (transient network
/// blips are deliberately ignored by the caller, not here).
pub fn remember(task: &str, model: &ModelRef, ok: bool) {
    let g = state();
    let mut st = g.lock().unwrap();
    let e = st.scores.entry(key(task, model)).or_default();
    if ok {
        e.ok += 1;
    } else {
        e.fail += 1;
    }
}

fn score_of(task: &str, m: &ModelRef, st: &ModelQuality) -> i64 {
    match st.scores.get(&key(task, m)) {
        Some(s) => s.ok as i64 - s.fail as i64,
        None => 0,
    }
}

/// Move historically-good models for `task` to the front, preserving the
/// relative order of models with no history (stable sort). Never removes or
/// invents candidates.
pub fn reorder(task: &str, order: &mut Vec<ModelRef>) {
    let g = state();
    let st = g.lock().unwrap();
    // Reverse on (score) so higher scores sort first; stable keeps ties in
    // their original order (which is the provider preference).
    order.sort_by_key(|m| std::cmp::Reverse(score_of(task, m, &st)));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(provider: &str, model: &str) -> ModelRef {
        ModelRef { provider: provider.to_string(), model: model.to_string(), force_backend: None }
    }

    #[test]
    fn no_history_keeps_original_order() {
        let mut order = vec![m("nh1", "one"), m("nh2", "two"), m("nh3", "three")];
        reorder("exploit", &mut order);
        assert_eq!(order[0].model, "one");
        assert_eq!(order[2].model, "three");
    }

    #[test]
    fn a_good_model_floats_to_the_front_for_its_task_only() {
        // f2:two has succeeded a lot on "exploit".
        for _ in 0..5 {
            remember("exploit", &m("f2", "two"), true);
        }
        let mut order = vec![m("f1", "one"), m("f2", "two"), m("f3", "three")];
        reorder("exploit", &mut order);
        assert_eq!(order[0].model, "two");
        // But for "recon", f2:two has no history, so the original order holds.
        let mut order2 = vec![m("f1", "one"), m("f2", "two"), m("f3", "three")];
        reorder("recon", &mut order2);
        assert_eq!(order2[0].model, "one");
    }

    #[test]
    fn failures_demote_a_model() {
        for _ in 0..3 {
            remember("exploit", &m("d1", "one"), false);
        }
        remember("exploit", &m("d2", "two"), true);
        let mut order = vec![m("d1", "one"), m("d2", "two")];
        reorder("exploit", &mut order);
        assert_eq!(order[0].model, "two");
    }

    #[test]
    fn score_roundtrips_through_disk() {
        let d = std::env::temp_dir().join(format!("ns-mq-{}-{}", std::process::id(), now()));
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("model-quality.json");
        let mut s = ModelQuality::default();
        s.scores.insert("exploit::b::two".into(), Score { ok: 4, fail: 1 });
        save_at(&p, &s);
        let loaded = load_at(&p);
        assert_eq!(loaded.scores.get("exploit::b::two").map(|x| x.ok), Some(4));
        let _ = std::fs::remove_dir_all(&d);
    }

    fn now() -> u128 {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    }
}
