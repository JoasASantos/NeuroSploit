use std::io::Write;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};
use tokio::sync::RwLock;

use super::{now_ms, PhishState, STATE_VERSION};

pub(crate) struct PhishStore {
    pub(crate) dir: PathBuf,
    pub(crate) state: RwLock<PhishState>,
}

impl PhishStore {
    pub(crate) fn open(dir: &Path) -> std::io::Result<Self> {
        std::fs::create_dir_all(dir)?;
        for sub in ["phishlets", "lures", "logs", "evilginx"] {
            std::fs::create_dir_all(dir.join(sub))?;
        }
        let path = dir.join("state.json");
        let state = match std::fs::read(&path) {
            Ok(bytes) => match serde_json::from_slice::<PhishState>(&bytes) {
                Ok(mut s) => {
                    if s.version == 0 {
                        s.version = STATE_VERSION;
                    }
                    s
                }
                Err(_) => {
                    let backup = dir.join(format!("state.corrupt-{}.json", now_ms()));
                    let _ = std::fs::rename(&path, &backup);
                    PhishState::default()
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => PhishState::default(),
            Err(e) => return Err(e),
        };
        Ok(Self {
            dir: dir.to_path_buf(),
            state: RwLock::new(state),
        })
    }

    pub(crate) async fn snapshot(&self) -> PhishState {
        self.state.read().await.clone()
    }

    async fn save_locked(&self, state: &PhishState) -> std::io::Result<()> {
        let bytes = serde_json::to_vec_pretty(state)?;
        write_private(&self.dir.join("state.json"), &bytes)
    }

    pub(crate) async fn mutate<R>(&self, f: impl FnOnce(&mut PhishState) -> R) -> R {
        let mut guard = self.state.write().await;
        let out = f(&mut guard);
        if let Err(e) = self.save_locked(&guard).await {
            eprintln!("[phish] could not persist state: {e}");
        }
        out
    }

    pub(crate) fn audit(&self, action: &str, detail: Value) {
        let rec = json!({
            "ts": now_ms(),
            "action": action,
            "detail": detail,
        });
        let line = format!("{rec}\n");
        let _ = append_private(&self.dir.join("audit.jsonl"), line.as_bytes());
    }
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

pub(crate) fn write_executable(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    write_private(path, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
    }
    Ok(())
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

// ---------------------------------------------------------------------------
// Domain guardrails
// ---------------------------------------------------------------------------

/// Match a host against an allow-list of exact hosts, `*.dom` or `.dom` entries.
pub(crate) fn domain_matches_allowlist(host: &str, patterns: &[String]) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty() {
        return false;
    }
    patterns.iter().any(|p| {
        let p = p.trim().trim_end_matches('.').to_ascii_lowercase();
        if p.is_empty() {
            return false;
        }
        if let Some(suffix) = p.strip_prefix("*.") {
            return h == suffix || h.ends_with(&format!(".{suffix}"));
        }
        if let Some(suffix) = p.strip_prefix('.') {
            return h == suffix || h.ends_with(&format!(".{suffix}"));
        }
        h == p
    })
}
