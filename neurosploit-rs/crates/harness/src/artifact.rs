//! Mobile and binary artifacts: resolve, fetch, classify.
//!
//! `neurosploit mobile` takes a local path or an http(s) URL. A URL is downloaded
//! into `<base>/uploads/<id>/` (size-capped, name sanitised, extension checked);
//! a path must be an existing regular file. Either way the artifact is then
//! classified — Android, iOS or a native binary — from its extension AND its
//! leading bytes, because an `.apk` that is not a ZIP, or a `.bin` that is really
//! an ELF, changes which analysis applies.
//!
//! The web console's upload endpoint writes to the same `uploads/` directory, so
//! the CLI and the console hand the analyser the same kind of path.

use serde::Serialize;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Platform {
    Android,
    Ios,
    Binary,
}

impl Platform {
    pub fn as_str(self) -> &'static str {
        match self {
            Platform::Android => "android",
            Platform::Ios => "ios",
            Platform::Binary => "binary",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Info {
    pub path: String,
    pub name: String,
    pub size: u64,
    pub sha256: String,
    pub platform: Platform,
    /// `apk` · `aab` · `xapk` · `ipa` · `elf` · `pe` · `macho` · `dex` · `jar` · `zip` · `unknown`
    pub kind: String,
    /// Set when the extension and the content disagree.
    pub warning: Option<String>,
}

pub const ALLOWED_EXT: &[&str] = &[
    "apk", "aab", "xapk", "apks", "ipa", "jar", "war", "dex", "so", "elf", "exe", "dll", "bin", "zip", "macho", "dylib",
];

pub fn max_bytes() -> u64 {
    std::env::var("NEUROSPLOIT_MAX_UPLOAD_MB").ok().and_then(|v| v.trim().parse::<u64>().ok()).unwrap_or(1024).clamp(1, 8192) * 1024 * 1024
}

pub fn uploads_dir(base: &Path) -> PathBuf {
    base.join("uploads")
}

/// A file name that cannot escape its directory or smuggle control characters.
pub fn sanitize_name(raw: &str) -> String {
    let last = raw.rsplit(['/', '\\']).next().unwrap_or(raw);
    let cleaned: String = last
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+') { c } else { '_' })
        .collect();
    let cleaned = cleaned.trim_matches('.').to_string();
    if cleaned.is_empty() { "artifact".into() } else { cleaned.chars().take(120).collect() }
}

fn ext_of(name: &str) -> String {
    Path::new(name).extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase()
}

pub fn extension_allowed(name: &str) -> bool {
    ALLOWED_EXT.contains(&ext_of(name).as_str())
}

fn kind_from_magic(head: &[u8]) -> &'static str {
    match head {
        [b'P', b'K', 3, 4, ..] | [b'P', b'K', 5, 6, ..] => "zip",
        [b'd', b'e', b'x', b'\n', ..] => "dex",
        [0x7f, b'E', b'L', b'F', ..] => "elf",
        [b'M', b'Z', ..] => "pe",
        [0xfe, 0xed, 0xfa, 0xce | 0xcf, ..] | [0xce | 0xcf, 0xfa, 0xed, 0xfe, ..] | [0xca, 0xfe, 0xba, 0xbe, ..] => "macho",
        _ => "unknown",
    }
}

/// Classify an artifact by extension and content. Pure over the bytes it is given.
pub fn classify_bytes(name: &str, head: &[u8]) -> (Platform, String, Option<String>) {
    let ext = ext_of(name);
    let magic = kind_from_magic(head);
    let (platform, kind) = match ext.as_str() {
        "apk" | "aab" | "xapk" | "apks" => (Platform::Android, ext.clone()),
        "dex" => (Platform::Android, "dex".to_string()),
        "ipa" => (Platform::Ios, "ipa".to_string()),
        "jar" | "war" => (Platform::Binary, ext.clone()),
        _ => match magic {
            "macho" => (Platform::Binary, "macho".to_string()),
            "elf" | "pe" | "dex" => (Platform::Binary, magic.to_string()),
            "zip" => (Platform::Binary, "zip".to_string()),
            _ => (Platform::Binary, if ext.is_empty() { "unknown".into() } else { ext.clone() }),
        },
    };
    let zip_ext = matches!(ext.as_str(), "apk" | "aab" | "xapk" | "apks" | "ipa" | "jar" | "war" | "zip");
    let warning = if zip_ext && magic != "zip" {
        Some(format!(".{ext} is expected to be a ZIP container but starts with {magic} bytes — it may be corrupt, truncated or mislabelled"))
    } else if ext == "dex" && magic != "dex" {
        Some("a .dex file should start with the 'dex' magic".to_string())
    } else {
        None
    };
    (platform, kind, warning)
}

/// Read, hash and classify a local file.
pub fn inspect(path: &Path) -> Result<Info, String> {
    let meta = std::fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    use std::io::Read;
    let mut f = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let mut hasher = Sha256::new();
    let mut head = [0u8; 8];
    let mut got = 0usize;
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = f.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        if got < head.len() {
            let take = (head.len() - got).min(n);
            head[got..got + take].copy_from_slice(&buf[..take]);
            got += take;
        }
        hasher.update(&buf[..n]);
    }
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("artifact").to_string();
    let (platform, kind, warning) = classify_bytes(&name, &head[..got]);
    Ok(Info {
        path: path.display().to_string(),
        name,
        size: meta.len(),
        sha256: hasher.finalize().iter().map(|b| format!("{b:02x}")).collect(),
        platform,
        kind,
        warning,
    })
}

fn random_id() -> String {
    let mut h = Sha256::new();
    h.update(std::process::id().to_le_bytes());
    h.update(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0).to_le_bytes());
    h.finalize().iter().take(8).map(|b| format!("{b:02x}")).collect()
}

fn name_from_url(url: &str, content_disposition: Option<&str>) -> String {
    if let Some(cd) = content_disposition {
        if let Some(i) = cd.to_ascii_lowercase().find("filename=") {
            let v = cd[i + 9..].trim().trim_matches(|c| c == '"' || c == '\'' || c == ';');
            let v = v.split(';').next().unwrap_or(v).trim_matches('"');
            if !v.is_empty() {
                return sanitize_name(v);
            }
        }
    }
    let path = url.split(['?', '#']).next().unwrap_or(url);
    sanitize_name(path.rsplit('/').next().unwrap_or("artifact"))
}

/// Download `url` into `<base>/uploads/<id>/`. Refuses non-http(s), a disallowed
/// extension, and anything larger than the cap (the partial file is removed).
pub async fn fetch(base: &Path, url: &str) -> Result<PathBuf, String> {
    if !(url.starts_with("https://") || url.starts_with("http://")) {
        return Err("only http:// and https:// URLs can be downloaded".into());
    }
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(900))
        .redirect(reqwest::redirect::Policy::limited(5))
        .build()
        .map_err(|e| e.to_string())?;
    let mut resp = client.get(url).send().await.map_err(|e| format!("download failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("download failed: HTTP {}", resp.status().as_u16()));
    }
    let cap = max_bytes();
    if resp.content_length().map(|l| l > cap).unwrap_or(false) {
        return Err(format!("artifact is larger than the {} MB limit (NEUROSPLOIT_MAX_UPLOAD_MB)", cap / 1024 / 1024));
    }
    let cd = resp.headers().get(reqwest::header::CONTENT_DISPOSITION).and_then(|v| v.to_str().ok()).map(str::to_string);
    let name = name_from_url(resp.url().as_str(), cd.as_deref());
    if !extension_allowed(&name) {
        return Err(format!("'{name}' is not an allowed artifact type ({})", ALLOWED_EXT.join(", ")));
    }
    let dir = uploads_dir(base).join(random_id());
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let dest = dir.join(&name);
    let mut out = std::fs::File::create(&dest).map_err(|e| e.to_string())?;
    let mut total: u64 = 0;
    use std::io::Write;
    while let Some(chunk) = resp.chunk().await.map_err(|e| format!("download failed: {e}"))? {
        total += chunk.len() as u64;
        if total > cap {
            drop(out);
            let _ = std::fs::remove_dir_all(&dir);
            return Err(format!("artifact exceeded the {} MB limit — download aborted", cap / 1024 / 1024));
        }
        out.write_all(&chunk).map_err(|e| e.to_string())?;
    }
    Ok(dest)
}

/// A local path or a URL → a local file ready to analyse.
pub async fn resolve(base: &Path, input: &str) -> Result<PathBuf, String> {
    let input = input.trim();
    if input.starts_with("http://") || input.starts_with("https://") {
        return fetch(base, input).await;
    }
    if input.contains("://") {
        return Err(format!("{input}: only http:// and https:// URLs can be downloaded"));
    }
    let p = PathBuf::from(input);
    if !p.exists() {
        return Err(format!("{input}: no such file"));
    }
    if !p.is_file() {
        return Err(format!("{input} is a directory — pass the .apk / .ipa / binary itself"));
    }
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extension_picks_the_platform() {
        assert_eq!(classify_bytes("app.apk", b"PK\x03\x04").0, Platform::Android);
        assert_eq!(classify_bytes("app.aab", b"PK\x03\x04").0, Platform::Android);
        assert_eq!(classify_bytes("App.IPA", b"PK\x03\x04").0, Platform::Ios);
    }

    #[test]
    fn a_renamed_native_binary_is_classified_by_its_bytes() {
        let (p, k, w) = classify_bytes("firmware.bin", &[0x7f, b'E', b'L', b'F']);
        assert_eq!((p, k.as_str(), w), (Platform::Binary, "elf", None));
        assert_eq!(classify_bytes("x", b"MZ\x90\x00").1, "pe");
        assert_eq!(classify_bytes("x", &[0xcf, 0xfa, 0xed, 0xfe]).1, "macho");
    }

    #[test]
    fn an_apk_that_is_not_a_zip_is_flagged() {
        let (_, _, w) = classify_bytes("fake.apk", b"<html>");
        assert!(w.unwrap().contains("ZIP"));
        assert!(classify_bytes("real.apk", b"PK\x03\x04").2.is_none());
    }

    #[test]
    fn file_names_cannot_escape_their_directory() {
        assert_eq!(sanitize_name("../../etc/passwd"), "passwd");
        assert_eq!(sanitize_name("a b\u{0}c.apk"), "a_b_c.apk");
        assert_eq!(sanitize_name("..."), "artifact");
        assert_eq!(sanitize_name("C:\\tmp\\app.ipa"), "app.ipa");
    }

    #[test]
    fn download_names_prefer_content_disposition_then_the_url() {
        assert_eq!(name_from_url("https://x/y/app.apk?sig=1", None), "app.apk");
        assert_eq!(name_from_url("https://x/dl", Some("attachment; filename=\"Real.ipa\"")), "Real.ipa");
        assert_eq!(name_from_url("https://x/dl", Some("attachment; filename=../../evil.apk")), "evil.apk");
    }

    #[test]
    fn only_artifact_extensions_are_allowed() {
        assert!(extension_allowed("a.apk") && extension_allowed("a.IPA") && extension_allowed("lib.so"));
        assert!(!extension_allowed("a.sh") && !extension_allowed("a.html") && !extension_allowed("noext"));
    }

    #[tokio::test]
    async fn non_http_schemes_are_refused() {
        assert!(fetch(Path::new("/tmp"), "file:///etc/passwd").await.is_err());
        assert!(fetch(Path::new("/tmp"), "ftp://x/a.apk").await.is_err());
    }

    #[test]
    fn inspect_hashes_and_classifies_a_real_file() {
        let d = std::env::temp_dir().join(format!("ns-art-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let f = d.join("t.apk");
        std::fs::write(&f, b"PK\x03\x04hello").unwrap();
        let i = inspect(&f).unwrap();
        assert_eq!((i.platform, i.size), (Platform::Android, 9));
        assert_eq!(i.sha256.len(), 64);
        assert!(i.warning.is_none());
        let _ = std::fs::remove_dir_all(&d);
    }
}
