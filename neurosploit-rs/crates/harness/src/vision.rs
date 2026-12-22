//! Vision wiring: turn image paths that a tool printed into inline images for
//! the model's next turn.
//!
//! Opt-in (`NEUROSPLOIT_VISION=1`) so a run without a multimodal model behaves
//! exactly as before. Extraction is pure (no filesystem) and bounded so a chatty
//! tool output can never attach an unbounded amount of image data.

use crate::models::VisionImage;

/// Image extensions we treat as worth showing the model.
const IMAGE_EXTS: &[&str] = &["png", "jpg", "jpeg", "webp", "gif"];

/// Is vision attachment enabled for this run?
pub fn vision_enabled() -> bool {
    std::env::var("NEUROSPLOIT_VISION").ok().as_deref() == Some("1")
}

/// Strip surrounding punctuation/quoting that a path can pick up in free text
/// (commas, quotes, brackets) while leaving the extension dot intact.
fn clean_token(raw: &str) -> &str {
    raw.trim_matches(|c: char| {
        matches!(c, '"' | '\'' | '`' | ',' | ';' | ')' | ']' | '}' | '(' | '[' | '{' | '>' | '<')
    })
}

/// Candidate image paths mentioned in arbitrary tool output, deduplicated and
/// capped at `max`. Pure: it does not touch the filesystem — callers use
/// [`load_vision_images`] to confirm existence, size and read the bytes.
pub fn image_paths_in_output(text: &str, max: usize) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for raw in text.split_whitespace() {
        let tok = clean_token(raw);
        if tok.is_empty() {
            continue;
        }
        let lower = tok.to_ascii_lowercase();
        if !IMAGE_EXTS.iter().any(|e| lower.ends_with(&format!(".{e}"))) {
            continue;
        }
        if out.iter().any(|p| p == tok) {
            continue;
        }
        out.push(tok.to_string());
        if out.len() >= max {
            break;
        }
    }
    out
}

fn mime_for(path: &str) -> &'static str {
    let lower = path.to_ascii_lowercase();
    if lower.ends_with(".png") {
        "image/png"
    } else if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
        "image/jpeg"
    } else if lower.ends_with(".webp") {
        "image/webp"
    } else if lower.ends_with(".gif") {
        "image/gif"
    } else {
        "application/octet-stream"
    }
}

/// Images actually loaded for the next turn, plus the paths they came from.
#[derive(Default)]
pub struct LoadedImages {
    pub images: Vec<VisionImage>,
    pub paths: Vec<String>,
}

/// Read candidate paths that exist as regular files no larger than `max_bytes`,
/// base64-encode them, and return at most `max_images`. Missing, oversized or
/// unreadable files are skipped — a screenshot that failed to save simply does
/// not attach.
pub fn load_vision_images(candidates: &[String], max_images: usize, max_bytes: usize) -> LoadedImages {
    use base64::Engine;
    let mut out = LoadedImages::default();
    for p in candidates {
        if out.images.len() >= max_images {
            break;
        }
        let path = std::path::Path::new(p);
        let Ok(meta) = std::fs::metadata(path) else { continue };
        if !meta.is_file() || meta.len() as usize > max_bytes {
            continue;
        }
        let Ok(bytes) = std::fs::read(path) else { continue };
        let b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
        out.images.push(VisionImage::new(mime_for(p), b64));
        out.paths.push(p.clone());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_image_paths_and_ignores_other_tokens() {
        let text = "saved screenshot to /tmp/shot.png (exit 0)\nlogo at 'https://x/y.jpg' done";
        let paths = image_paths_in_output(text, 4);
        assert_eq!(paths, vec!["/tmp/shot.png".to_string(), "https://x/y.jpg".to_string()]);
    }

    #[test]
    fn dedupes_and_caps_paths() {
        let text = "a.png a.png b.png c.png d.png";
        assert_eq!(image_paths_in_output(text, 2), vec!["a.png".to_string(), "b.png".to_string()]);
    }

    #[test]
    fn loads_only_existing_files_under_the_size_cap() {
        let dir = std::env::temp_dir().join(format!("ns-vision-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let good = dir.join("shot.png");
        std::fs::write(&good, b"\x89PNG\r\n\x1a\npayload").unwrap();
        let big = dir.join("big.png");
        std::fs::write(&big, vec![0u8; 4096]).unwrap();
        let missing = dir.join("missing.png");

        let cands = vec![
            good.to_string_lossy().to_string(),
            big.to_string_lossy().to_string(),
            missing.to_string_lossy().to_string(),
        ];
        let loaded = load_vision_images(&cands, 4, 1024);
        assert_eq!(loaded.images.len(), 1);
        assert_eq!(loaded.images[0].mime, "image/png");
        assert!(!loaded.images[0].base64.is_empty());
        assert_eq!(loaded.paths, vec![good.to_string_lossy().to_string()]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
