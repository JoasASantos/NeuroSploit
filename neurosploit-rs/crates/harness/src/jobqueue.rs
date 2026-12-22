//! Job queue — the seam for running the harness as a fleet.
//!
//! Today the web console spawns the CLI locally and streams it; one box, one
//! run at a time. Large-scale engagements need the opposite: an orchestrator
//! that enqueues work (targets, modes, configs) and any number of worker nodes
//! that claim and run jobs, with the results shipped back.
//!
//! This module provides that seam without dragging in a broker. [`Job`] is the
//! wire shape a Redis/NATS backend would carry as-is; [`QueueBackend`] is the
//! contract a broker adapter implements. [`FileQueue`] is a working, file-backed
//! backend: jobs are one JSON file each, and claiming a job is an atomic rename
//! `pending/ → running/`, so several worker processes on a shared volume can
//! pull work without stepping on each other. Swap it for Redis/NATS by
//! implementing the same trait; nothing downstream changes.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum JobStatus {
    #[default]
    Pending,
    Running,
    Done,
    Failed,
}

impl JobStatus {
    fn dir(&self) -> &'static str {
        match self {
            JobStatus::Pending => "pending",
            JobStatus::Running => "running",
            JobStatus::Done => "done",
            JobStatus::Failed => "failed",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Job {
    pub id: String,
    pub target: String,
    pub mode: String,
    #[serde(default)]
    pub payload: serde_json::Value,
    #[serde(default)]
    pub status: JobStatus,
    #[serde(default)]
    pub attempts: u32,
    #[serde(default)]
    pub error: Option<String>,
}

impl Job {
    fn new(id: String, target: String, mode: String, payload: serde_json::Value) -> Self {
        Job { id, target, mode, payload, status: JobStatus::Pending, attempts: 0, error: None }
    }
}

/// The contract a broker adapter implements. All operations are total: an empty
/// queue yields `None`, a missing id yields `Err`, nothing panics.
pub trait QueueBackend: Send + Sync {
    fn enqueue(&mut self, job: Job) -> Result<String, String>;
    /// Atomically claim the next pending job (pending → running). `None` when
    /// nothing is waiting.
    fn claim(&mut self) -> Option<Job>;
    fn complete(&mut self, id: &str) -> Result<(), String>;
    fn fail(&mut self, id: &str, reason: &str) -> Result<(), String>;
    fn pending(&self) -> usize;
    fn list(&self) -> Vec<Job>;
}

// ── File-backed backend ──────────────────────────────────────────────────────

pub struct FileQueue {
    root: PathBuf,
}

impl FileQueue {
    pub fn open(root: impl Into<PathBuf>) -> Self {
        let root = root.into();
        for d in ["pending", "running", "done", "failed"] {
            let _ = std::fs::create_dir_all(root.join(d));
        }
        FileQueue { root }
    }

    fn write(&self, job: &Job) -> Result<(), String> {
        let dir = self.root.join(job.status.dir());
        let body = serde_json::to_vec_pretty(job).map_err(|e| e.to_string())?;
        std::fs::write(dir.join(format!("{}.json", job.id)), body).map_err(|e| e.to_string())
    }

    fn read(&self, id: &str) -> Option<Job> {
        for d in ["pending", "running", "done", "failed"] {
            if let Ok(body) = std::fs::read_to_string(self.root.join(d).join(format!("{id}.json"))) {
                if let Ok(job) = serde_json::from_str::<Job>(&body) {
                    return Some(job);
                }
            }
        }
        None
    }

    fn move_to(&self, id: &str, from: JobStatus, to: JobStatus) -> Result<(), String> {
        let a = self.root.join(from.dir()).join(format!("{id}.json"));
        let b = self.root.join(to.dir()).join(format!("{id}.json"));
        std::fs::rename(&a, &b).map_err(|e| e.to_string())
    }
}

impl QueueBackend for FileQueue {
    fn enqueue(&mut self, job: Job) -> Result<String, String> {
        let id = job.id.clone();
        self.write(&job)?;
        Ok(id)
    }

    fn claim(&mut self) -> Option<Job> {
        let mut pending: Vec<String> = std::fs::read_dir(self.root.join("pending"))
            .ok()?
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.ends_with(".json"))
            .collect();
        pending.sort(); // FIFO by id; ids are time-ordered.
        let name = pending.first()?;
        let id = name.trim_end_matches(".json").to_string();
        let mut job = self.read(&id)?;
        job.status = JobStatus::Running;
        job.attempts += 1;
        if self.move_to(&id, JobStatus::Pending, JobStatus::Running).is_err() {
            return None;
        }
        if self.write(&job).is_err() {
            return None;
        }
        Some(job)
    }

    fn complete(&mut self, id: &str) -> Result<(), String> {
        if let Some(mut job) = self.read(id) {
            job.status = JobStatus::Done;
            job.error = None;
            self.move_to(id, JobStatus::Running, JobStatus::Done)?;
            self.write(&job)?;
            return Ok(());
        }
        Err(format!("no such job: {id}"))
    }

    fn fail(&mut self, id: &str, reason: &str) -> Result<(), String> {
        if let Some(mut job) = self.read(id) {
            job.status = JobStatus::Failed;
            job.error = Some(reason.to_string());
            self.move_to(id, JobStatus::Running, JobStatus::Failed)?;
            self.write(&job)?;
            return Ok(());
        }
        Err(format!("no such job: {id}"))
    }

    fn pending(&self) -> usize {
        std::fs::read_dir(self.root.join("pending"))
            .map(|d| d.filter_map(|e| e.ok()).filter(|e| e.file_name().to_string_lossy().ends_with(".json")).count())
            .unwrap_or(0)
    }

    fn list(&self) -> Vec<Job> {
        let mut out: Vec<Job> = Vec::new();
        for d in ["pending", "running", "done", "failed"] {
            if let Ok(rd) = std::fs::read_dir(self.root.join(d)) {
                for e in rd.flatten() {
                    if let Ok(body) = std::fs::read_to_string(e.path()) {
                        if let Ok(job) = serde_json::from_str::<Job>(&body) {
                            out.push(job);
                        }
                    }
                }
            }
        }
        out.sort_by(|a, b| a.id.cmp(&b.id));
        out
    }
}

// ── In-memory backend (tests / single node) ─────────────────────────────────

#[derive(Default)]
pub struct MemoryQueue {
    jobs: Vec<Job>,
}

impl QueueBackend for MemoryQueue {
    fn enqueue(&mut self, job: Job) -> Result<String, String> {
        let id = job.id.clone();
        self.jobs.push(job);
        Ok(id)
    }

    fn claim(&mut self) -> Option<Job> {
        let i = self.jobs.iter().position(|j| j.status == JobStatus::Pending)?;
        self.jobs[i].status = JobStatus::Running;
        self.jobs[i].attempts += 1;
        Some(self.jobs[i].clone())
    }

    fn complete(&mut self, id: &str) -> Result<(), String> {
        match self.jobs.iter_mut().find(|j| j.id == id) {
            Some(j) => { j.status = JobStatus::Done; j.error = None; Ok(()) }
            None => Err(format!("no such job: {id}")),
        }
    }

    fn fail(&mut self, id: &str, reason: &str) -> Result<(), String> {
        match self.jobs.iter_mut().find(|j| j.id == id) {
            Some(j) => { j.status = JobStatus::Failed; j.error = Some(reason.to_string()); Ok(()) }
            None => Err(format!("no such job: {id}")),
        }
    }

    fn pending(&self) -> usize {
        self.jobs.iter().filter(|j| j.status == JobStatus::Pending).count()
    }

    fn list(&self) -> Vec<Job> {
        self.jobs.clone()
    }
}

fn job_id(target: &str) -> String {
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let tag: String = target.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '.').take(24).collect();
    format!("{t:016x}-{tag}")
}

/// Convenience constructor for the common orchestrator call.
pub fn new_job(target: &str, mode: &str, payload: serde_json::Value) -> Job {
    Job::new(job_id(target), target.to_string(), mode.to_string(), payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_queue_claims_in_order_and_completes() {
        let d = std::env::temp_dir().join(format!("ns-queue-{}-{}", std::process::id(), uuid()));
        let mut q = FileQueue::open(&d);
        q.enqueue(new_job("https://a.com", "run", serde_json::json!({}))).unwrap();
        q.enqueue(new_job("https://b.com", "run", serde_json::json!({}))).unwrap();
        assert_eq!(q.pending(), 2);

        let j1 = q.claim().unwrap();
        assert_eq!(j1.target, "https://a.com");
        assert_eq!(j1.status, JobStatus::Running);
        assert_eq!(q.pending(), 1);

        let j2 = q.claim().unwrap();
        assert_eq!(j2.target, "https://b.com");
        assert_eq!(q.pending(), 0);
        assert_eq!(q.claim(), None); // empty

        q.complete(&j1.id).unwrap();
        q.fail(&j2.id, "boom").unwrap();
        let list = q.list();
        assert!(list.iter().any(|j| j.id == j1.id && j.status == JobStatus::Done));
        assert!(list.iter().any(|j| j.id == j2.id && j.status == JobStatus::Failed && j.error.as_deref() == Some("boom")));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn memory_queue_claim_marks_running() {
        let mut q = MemoryQueue::default();
        q.enqueue(new_job("t", "host", serde_json::json!({}))).unwrap();
        let j = q.claim().unwrap();
        assert_eq!(j.status, JobStatus::Running);
        assert_eq!(q.pending(), 0);
        q.complete(&j.id).unwrap();
        assert!(q.list()[0].status == JobStatus::Done);
    }

    #[test]
    fn complete_unknown_job_is_an_error_not_a_panic() {
        let mut q = MemoryQueue::default();
        assert!(q.complete("missing").is_err());
    }

    fn uuid() -> u128 {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    }
}
