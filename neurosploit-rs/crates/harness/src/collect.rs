//! Collection (ATT&CK TA0009): stage and track what the engagement gathered.
//!
//! A complete red-team agent must be able to *collect* (files, configs,
//! credentials, database dumps, screenshots) with a defensible record of what
//! it took. This module keeps a per-run `collection/manifest.json` (0600) with
//! size + SHA-256 + a conservative sensitivity classification, so the report can
//! prove exactly what was collected and exfiltration can be size/hash-checked.
//!
//! It records metadata and hashes local staged files; it does not itself pull
//! from remote hosts (that is the C2/toolbox path).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CollectionItem {
    pub id: String,
    pub kind: String,
    pub host: String,
    pub session: String,
    pub source: String,
    pub bytes: u64,
    pub sha256: String,
    /// low | medium | high
    pub sensitivity: String,
    pub note: String,
    pub ts: i64,
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

pub fn dir(workdir: Option<&str>) -> Option<PathBuf> {
    Some(Path::new(workdir?).join("collection"))
}

fn manifest(workdir: &str) -> PathBuf {
    Path::new(workdir).join("collection").join("manifest.json")
}

pub fn load(workdir: Option<&str>) -> Vec<CollectionItem> {
    let Some(w) = workdir else { return Vec::new() };
    std::fs::read_to_string(manifest(w))
        .ok()
        .and_then(|s| serde_json::from_str::<Vec<CollectionItem>>(&s).ok())
        .unwrap_or_default()
}

fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(p) = path.parent() {
        std::fs::create_dir_all(p)?;
    }
    let tmp = path.with_extension("tmp");
    {
        use std::io::Write;
        let mut f = std::fs::File::create(&tmp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = f.set_permissions(std::fs::Permissions::from_mode(0o600));
        }
        f.write_all(bytes)?;
        f.flush()?;
    }
    if path.exists() {
        let _ = std::fs::remove_file(path);
    }
    std::fs::rename(&tmp, path)
}

fn save(workdir: &str, items: &[CollectionItem]) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(items).map_err(|e| e.to_string())?;
    write_private(&manifest(workdir), &bytes)
        .map_err(|e| format!("could not write collection manifest: {e}"))
}

fn sha256_hex(bytes: &[u8]) -> String {
    let d = Sha256::digest(bytes);
    d.iter().map(|b| format!("{b:02x}")).collect()
}

/// Conservative sensitivity classification from content (falls back to path).
pub fn classify_sensitivity(text: &str) -> &'static str {
    let l = text.to_ascii_lowercase();
    let high = [
        "private key", "begin rsa", "begin openssh", "password=", "passwd=", "secret=",
        "api_key", "apikey", "client_secret", "access_token", "aws_secret", "ssn", "cvv",
        "$2a$", "$2y$", "ntlm", "krb5tgs", "aad3b435",
    ];
    if high.iter().any(|n| l.contains(n)) {
        return "high";
    }
    // crude card-number / long secret-ish run
    let re = regex::Regex::new(r"\b(?:\d[ -]?){13,19}\b").ok();
    if re.map(|r| r.is_match(text)).unwrap_or(false) {
        return "high";
    }
    let email = regex::Regex::new(r"[\w.+-]+@[\w-]+\.[\w.-]+").ok();
    if email.map(|r| r.is_match(text)).unwrap_or(false) {
        return "medium";
    }
    "low"
}

fn guess_sensitivity(path: &Path, bytes: &[u8]) -> &'static str {
    let name = path.to_string_lossy().to_ascii_lowercase();
    if [".kdbx", ".pfx", ".p12", "id_rsa", "id_ed25519", ".pem", ".key", "shadow"]
        .iter()
        .any(|s| name.contains(s))
    {
        return "high";
    }
    match std::str::from_utf8(bytes) {
        Ok(t) => classify_sensitivity(crate::limits::head(t, 256 * 1024)),
        Err(_) => "high", // opaque/binary: treat as sensitive by default
    }
}

fn nav(workdir: &str, path: &Path) -> String
where
    Path: AsRef<Path>,
{
    let base = Path::new(workdir);
    path.strip_prefix(base)
        .unwrap_or(path)
        .display()
        .to_string()
}

/// Stage a local file (already pulled from the target) with hash + sensitivity.
pub fn stage_file(
    workdir: &str,
    file: &Path,
    kind: &str,
    host: &str,
    session: &str,
    note: &str,
) -> Result<CollectionItem, String> {
    let bytes = std::fs::read(file).map_err(|e| format!("{}: {e}", file.display()))?;
    let sha = sha256_hex(&bytes);
    let mut items = load(Some(workdir));
    if let Some(existing) = items
        .iter()
        .find(|i| i.sha256 == sha && i.source == nav(workdir, file))
    {
        return Ok(existing.clone());
    }
    let item = CollectionItem {
        id: format!("col_{}", &sha[..12.min(sha.len())]),
        kind: if kind.is_empty() { "file".into() } else { kind.to_string() },
        host: host.to_string(),
        session: session.to_string(),
        source: nav(workdir, file),
        bytes: bytes.len() as u64,
        sha256: sha,
        sensitivity: guess_sensitivity(file, &bytes).to_string(),
        note: note.to_string(),
        ts: now_ms(),
    };
    items.push(item.clone());
    save(workdir, &items)?;
    Ok(item)
}

/// Recommended collection checklist for a context (web/host/ad/cloud).
pub fn plan(context: &str) -> Vec<&'static str> {
    match context.to_ascii_lowercase().as_str() {
        "ad" | "windows" => vec![
            "SAM/SYSTEM/SECURITY hive copies (local creds + boot key)",
            "DPAPI master keys + browser credential stores",
            "Group Policy Preferences (cpassword) and SYSVOL scripts",
            "Exchange/AD config, LAPS/gMSA readable secrets",
            "Interesting shares: finance, HR, source, backups",
        ],
        "cloud" => vec![
            "Instance metadata / IAM role credentials (STS)",
            "S3/GCS bucket listings and small higher-value objects",
            "CI/CD secrets, k8s service-account tokens",
            "CloudTrail/audit config (excluding destructive changes)",
        ],
        "host" | "linux" => vec![
            "SSH keys, .aws/.gcp/.azure creds, history files",
            "Application configs and .env files with secrets",
            "/etc/shadow (readable) and cron/systemd units",
            "Web root source + database dumps (staged, not mass-deleted)",
        ],
        _ => vec![
            "Authentication/session tokens and cookies",
            "Application config and secrets endpoints",
            "User data/objects reachable with the current access (minimal proof set)",
            "Database schema + a small sample proving exposure (not bulk PII)",
        ],
    }
}

/// Verify locally staged files still match their recorded SHA-256.
pub fn verify(workdir: Option<&str>) -> Vec<serde_json::Value> {
    let Some(w) = workdir else { return Vec::new() };
    load(Some(w))
        .into_iter()
        .map(|i| {
            let path = Path::new(w).join(&i.source);
            let intact = std::fs::read(&path).ok().map(|b| sha256_hex(&b) == i.sha256);
            serde_json::json!({
                "id": i.id, "source": i.source, "sha256": i.sha256,
                "present": path.exists(), "intact": intact,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sensitivity_is_conservative() {
        assert_eq!(classify_sensitivity("DB_PASSWORD=hunter2"), "high");
        assert_eq!(classify_sensitivity("-----BEGIN RSA PRIVATE KEY-----"), "high");
        assert_eq!(classify_sensitivity("card 4111 1111 1111 1111"), "high");
        assert_eq!(classify_sensitivity("contact: alice@example.com"), "medium");
        assert_eq!(classify_sensitivity("nothing here"), "low");
    }

    #[test]
    fn stage_records_hash_size_and_dedupes() {
        let d = std::env::temp_dir().join(format!("ns_col_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&d);
        let f = d.join("app.env");
        std::fs::write(&f, "API_KEY=sk_test_123\n").unwrap();
        let wd = d.display().to_string();
        let a = stage_file(&wd, &f, "config", "host1", "s1", "app env").unwrap();
        assert_eq!(a.sensitivity, "high");
        assert_eq!(a.bytes, std::fs::metadata(&f).unwrap().len());
        assert_eq!(a.sha256.len(), 64);
        // Same file staged again returns the same item (no duplicate).
        let b = stage_file(&wd, &f, "config", "host1", "s1", "").unwrap();
        assert_eq!(a.id, b.id);
        assert_eq!(load(Some(&wd)).len(), 1);
        let _ = std::fs::remove_dir_all(&d);
    }
}
