use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use serde_json::{json, Value};
use tokio::sync::Mutex;

use super::{now_ms, EconomyState, STATE_VERSION};

/// Serializes read-modify-write cycles across the process (phish captures, the
/// pipeline and the CLI all touch the same file).
pub(crate) fn lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

pub(crate) fn load(dir: &Path) -> EconomyState {
    let _ = std::fs::create_dir_all(dir);
    let path = dir.join("state.json");
    match std::fs::read(&path) {
        Ok(bytes) => match serde_json::from_slice::<EconomyState>(&bytes) {
            Ok(mut s) => {
                if s.version == 0 {
                    s.version = STATE_VERSION;
                }
                s
            }
            Err(_) => {
                let backup = dir.join(format!("state.corrupt-{}.json", now_ms()));
                let _ = std::fs::rename(&path, &backup);
                EconomyState::default()
            }
        },
        Err(_) => EconomyState::default(),
    }
}

pub(crate) fn save(dir: &Path, state: &EconomyState) -> std::io::Result<()> {
    let bytes = serde_json::to_vec_pretty(state)?;
    write_private(&dir.join("state.json"), &bytes)
}

pub(crate) fn audit(dir: &Path, action: &str, detail: Value) {
    let rec = json!({ "ts": now_ms(), "action": action, "detail": detail });
    let line = format!("{rec}\n");
    let _ = append_private(&dir.join("audit.jsonl"), line.as_bytes());
}

pub(crate) fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    {
        let mut f = std::fs::File::create(&tmp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = f.set_permissions(std::fs::Permissions::from_mode(0o600));
        }
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    if path.exists() {
        let _ = std::fs::remove_file(path);
    }
    std::fs::rename(&tmp, path)
}

fn append_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(bytes)?;
    Ok(())
}

pub(crate) fn default_creds_path(dir: &Path) -> PathBuf {
    dir.join("creds.yaml")
}
