//! Atomic state writes for the harness's JSON state files.
//!
//! A crash mid-save must never erase state: [`write_atomic`] lands new content
//! in a `.tmp-` sibling, fsyncs it, rotates the previous version to
//! `<path>.bak`, then renames into place. [`load_json`] mirrors that with
//! two-deep recovery — main, then `.bak` — and quarantines unrecoverable bytes
//! to `<path>.corrupt-<ts>` instead of letting the next save overwrite them.

use serde::de::DeserializeOwned;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// `<path>.bak` — the previous version kept by [`write_atomic`]. The suffix is
/// appended to the full file name: `runs.json` → `runs.json.bak`, never
/// `runs.bak`.
fn bak_path(path: &Path) -> PathBuf {
    append_suffix(path, ".bak")
}

fn tmp_path(path: &Path) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    append_suffix(
        path,
        &format!(".tmp-{}-{}", std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed)),
    )
}

fn append_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut os = path.as_os_str().to_owned();
    os.push(suffix);
    PathBuf::from(os)
}

/// Write `data` to `path` without ever leaving a half-written file there:
/// tmp → fsync → `.bak` rotation → rename-in. At every instant the path holds
/// either the old content, the new content, or nothing (with the old content
/// one step away in `.bak`).
pub fn write_atomic(path: &Path, data: &[u8]) -> io::Result<()> {
    let tmp = tmp_path(path);
    let result = (|| {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        drop(f);
        if path.exists() {
            std::fs::rename(path, bak_path(path))?;
        }
        std::fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// What [`load_json`] found at a state path.
pub enum Load<T> {
    /// Nothing there, or nothing recoverable — start fresh.
    Fresh,
    /// The state read from the path, or recovered from its `.bak`.
    Value(T),
    /// Both layers were corrupt; the bytes were preserved at `quarantined`.
    Corrupt { quarantined: PathBuf },
}

/// Read the JSON state at `path`: the main file first, then its `.bak` (the
/// crash window after the rotation). Parse-corrupt bytes are copied to
/// `<file>.corrupt-<ts>` and the original removed — quarantined out of the save
/// path — with a loud stderr warning naming the quarantined file.
pub fn load_json<T: DeserializeOwned>(path: &Path) -> Load<T> {
    let mut corrupt: Vec<PathBuf> = Vec::new();
    for cand in [path.to_path_buf(), bak_path(path)] {
        if let Ok(bytes) = std::fs::read(&cand) {
            match serde_json::from_slice::<T>(&bytes) {
                Ok(v) => return Load::Value(v),
                Err(_) => corrupt.push(cand),
            }
        }
    }
    let mut quarantined: Option<PathBuf> = None;
    for cand in corrupt {
        let q = append_suffix(&cand, &format!(".corrupt-{}", now_ms()));
        if std::fs::copy(&cand, &q).is_ok() {
            let _ = std::fs::remove_file(&cand);
            eprintln!("WARNING: corrupt state file quarantined → {} (was {})", q.display(), cand.display());
            if quarantined.is_none() {
                quarantined = Some(q);
            }
        }
    }
    match quarantined {
        Some(q) => Load::Corrupt { quarantined: q },
        None => Load::Fresh,
    }
}

fn now_ms() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

/// Remove a state file and its `.bak` together: deleting only the main file
/// would let [`load_json`] resurrect the backup on the next load.
pub fn remove_state(path: &Path) {
    let _ = std::fs::remove_file(path);
    let _ = std::fs::remove_file(bak_path(path));
}

/// Sweep `.tmp-*` orphans left behind by crashed [`write_atomic`] calls.
pub fn sweep_orphan_tmp(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        if entry.file_name().to_string_lossy().contains(".tmp-") {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "state-test-{}-{}-{}",
            name,
            std::process::id(),
            now_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn tmp_orphans(dir: &Path) -> Vec<PathBuf> {
        std::fs::read_dir(dir)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.file_name().unwrap().to_string_lossy().contains(".tmp-"))
            .collect()
    }

    #[test]
    fn write_atomic_rotates_bak_and_leaves_no_tmp() {
        let dir = scratch("rotation");
        let p = dir.join("runs.json");
        write_atomic(&p, b"[\"v1\"]").unwrap();
        write_atomic(&p, b"[\"v2\"]").unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), b"[\"v2\"]", "main holds the new content");
        assert_eq!(std::fs::read(bak_path(&p)).unwrap(), b"[\"v1\"]", ".bak holds the previous content");
        assert!(tmp_orphans(&dir).is_empty(), "no .tmp orphan after a successful write");
    }

    #[test]
    fn load_json_recovers_corrupt_main_from_bak() {
        let dir = scratch("recover");
        let p = dir.join("runs.json");
        write_atomic(&p, b"[\"v1\"]").unwrap();
        write_atomic(&p, b"[\"v2\"]").unwrap();
        std::fs::write(&p, b"{torn").unwrap();
        match load_json::<Vec<String>>(&p) {
            Load::Value(v) => assert_eq!(v, vec!["v1".to_string()]),
            _ => panic!("corrupt main must recover from .bak"),
        }
    }

    #[test]
    fn corrupt_both_is_quarantined_with_warning() {
        let dir = scratch("quarantine");
        let p = dir.join("runs.json");
        write_atomic(&p, b"[\"v1\"]").unwrap();
        write_atomic(&p, b"[\"v2\"]").unwrap();
        std::fs::write(&p, b"{torn-main").unwrap();
        std::fs::write(bak_path(&p), b"{torn-bak").unwrap();
        let quarantined = match load_json::<Vec<String>>(&p) {
            Load::Corrupt { quarantined } => quarantined,
            _ => panic!("corrupt both must return Corrupt"),
        };
        assert!(quarantined.exists(), "quarantined copy preserved");
        assert_eq!(
            std::fs::read(&quarantined).unwrap(),
            b"{torn-main",
            "the quarantined copy keeps the corrupt bytes verbatim"
        );
        assert!(
            quarantined.file_name().unwrap().to_string_lossy().starts_with("runs.json.corrupt-"),
            "quarantine name is <file>.corrupt-<ts>: {}",
            quarantined.display()
        );
        assert!(!p.exists() && !bak_path(&p).exists(), "quarantine moves the bytes out of the save path");
        let copies: Vec<PathBuf> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .filter(|x| x.file_name().unwrap().to_string_lossy().contains(".corrupt-"))
            .collect();
        assert_eq!(copies.len(), 2, "both corrupt layers are quarantined (main and .bak)");
    }

    #[test]
    fn absent_state_is_fresh_and_quarantines_nothing() {
        let dir = scratch("fresh");
        let p = dir.join("session.json");
        assert!(matches!(load_json::<serde_json::Value>(&p), Load::Fresh));
        assert!(std::fs::read_dir(&dir).unwrap().next().is_none(), "nothing is created for absent state");
    }

    #[test]
    fn torn_partial_tmp_never_yields_empty_history() {
        let dir = scratch("torn");
        let p = dir.join("runs.json");
        write_atomic(&p, b"[\"v1\"]").unwrap();
        // kill -9 mid-save: a partial .tmp- sibling, main untouched.
        std::fs::write(dir.join("runs.json.tmp-999-0"), b"[\"to").unwrap();
        match load_json::<Vec<String>>(&p) {
            Load::Value(v) => assert_eq!(v, vec!["v1".to_string()]),
            _ => panic!("a partial tmp must never cost the history"),
        }
        sweep_orphan_tmp(&dir);
        assert!(tmp_orphans(&dir).is_empty(), "startup sweep clears the orphan");
        match load_json::<Vec<String>>(&p) {
            Load::Value(v) => assert_eq!(v, vec!["v1".to_string()]),
            _ => panic!("history must survive the sweep"),
        }
    }

    #[test]
    fn torn_rotation_window_recovers_from_bak() {
        let dir = scratch("window");
        let p = dir.join("runs.json");
        write_atomic(&p, b"[\"v1\"]").unwrap();
        write_atomic(&p, b"[\"v2\"]").unwrap();
        // kill -9 after the .bak rotation and before the rename-in: the main
        // file is gone and the new content is still in the tmp.
        std::fs::rename(&p, bak_path(&p)).unwrap();
        std::fs::write(dir.join("runs.json.tmp-999-1"), b"[\"v3").unwrap();
        match load_json::<Vec<String>>(&p) {
            Load::Value(v) => assert_eq!(v, vec!["v2".to_string()]),
            _ => panic!("the rotation window must recover from .bak, not read as empty"),
        }
    }

    #[test]
    fn sweep_removes_only_tmp_orphans() {
        let dir = scratch("sweep");
        std::fs::write(dir.join("runs.json.tmp-1-1"), b"partial").unwrap();
        std::fs::write(dir.join("session.json.tmp-2-2"), b"partial").unwrap();
        std::fs::write(dir.join("runs.json"), b"[]").unwrap();
        std::fs::write(dir.join("runs.json.bak"), b"[]").unwrap();
        std::fs::write(dir.join("runs.json.corrupt-5"), b"{").unwrap();
        sweep_orphan_tmp(&dir);
        let mut left: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        left.sort();
        assert_eq!(left, vec!["runs.json", "runs.json.bak", "runs.json.corrupt-5"]);
    }

    #[test]
    fn remove_state_drops_main_and_bak() {
        let dir = scratch("remove");
        let p = dir.join("active_run.json");
        write_atomic(&p, b"{}").unwrap();
        write_atomic(&p, b"{}").unwrap();
        remove_state(&p);
        assert!(!p.exists() && !bak_path(&p).exists());
        assert!(matches!(load_json::<serde_json::Value>(&p), Load::Fresh));
    }
}
