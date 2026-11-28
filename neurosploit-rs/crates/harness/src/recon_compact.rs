//! Semantic compaction of the recon JSON before it goes into agent prompts.
//!
//! A hard `chars().take(N)` keeps the head of the reply and silently drops the
//! tail — which is often where the later hosts, endpoints and secrets are. When
//! recon fits the budget this is a no-op. When it does not, the largest array is
//! halved repeatedly (every key keeps its leading entries and a marker says how
//! many were omitted), so every section survives in reduced form and the model
//! can see that something was cut.

use serde_json::Value;

const MARK: &str = "…(+";

type Path = Vec<Seg>;
#[derive(Clone)]
enum Seg { Key(String), Idx(usize) }

fn chars(v: &Value) -> usize {
    v.to_string().chars().count()
}

/// Path and serialized size of the largest array with more than one real entry.
fn largest_array(v: &Value, here: &mut Path, best: &mut Option<(usize, Path)>) {
    match v {
        Value::Array(a) => {
            let real = a.iter().filter(|x| !is_marker(x)).count();
            if real > 1 {
                let size = chars(v);
                if best.as_ref().map(|(s, _)| size > *s).unwrap_or(true) {
                    *best = Some((size, here.clone()));
                }
            }
            for (i, x) in a.iter().enumerate() {
                here.push(Seg::Idx(i));
                largest_array(x, here, best);
                here.pop();
            }
        }
        Value::Object(o) => {
            for (k, x) in o {
                here.push(Seg::Key(k.clone()));
                largest_array(x, here, best);
                here.pop();
            }
        }
        _ => {}
    }
}

fn is_marker(v: &Value) -> bool {
    v.as_str().map(|s| s.starts_with(MARK)).unwrap_or(false)
}

fn at<'a>(v: &'a mut Value, path: &Path) -> Option<&'a mut Value> {
    let mut cur = v;
    for seg in path {
        cur = match (seg, cur) {
            (Seg::Key(k), Value::Object(o)) => o.get_mut(k)?,
            (Seg::Idx(i), Value::Array(a)) => a.get_mut(*i)?,
            _ => return None,
        };
    }
    Some(cur)
}

/// Halve one array, keeping its leading entries and a running "omitted" marker.
fn halve(arr: &mut Vec<Value>) {
    let mut omitted: usize = 0;
    if arr.last().map(is_marker).unwrap_or(false) {
        if let Some(Value::String(s)) = arr.pop() {
            omitted = s.trim_start_matches(MARK).split(' ').next().and_then(|n| n.parse().ok()).unwrap_or(0);
        }
    }
    let keep = (arr.len() / 2).max(1);
    omitted += arr.len() - keep;
    arr.truncate(keep);
    arr.push(Value::String(format!("{MARK}{omitted} more omitted)")));
}

/// Last resort for a reply that is not JSON, or has nothing left to halve:
/// keep the head and the tail, and say so.
fn head_tail(text: &str, limit: usize) -> String {
    let n = text.chars().count();
    if n <= limit { return text.to_string(); }
    let marker = format!("\n…[{} chars omitted]…\n", n - limit);
    let budget = limit.saturating_sub(marker.chars().count());
    let head = budget * 2 / 3;
    let tail = budget - head;
    let h: String = text.chars().take(head).collect();
    let t: String = text.chars().skip(n - tail).collect();
    format!("{h}{marker}{t}")
}

/// Fit `text` into `limit` characters, preserving structure when it is JSON.
pub fn compact_to(text: &str, limit: usize) -> String {
    if text.chars().count() <= limit {
        return text.to_string();
    }
    let Some(mut v) = crate::json_extract::parse_reply(text) else { return head_tail(text, limit) };
    if !matches!(v, Value::Object(_) | Value::Array(_)) {
        return head_tail(text, limit);
    }
    for _ in 0..200 {
        if chars(&v) <= limit {
            return v.to_string();
        }
        let mut best = None;
        largest_array(&v, &mut Vec::new(), &mut best);
        let Some((_, path)) = best else { break };
        match at(&mut v, &path) {
            Some(Value::Array(a)) => halve(a),
            _ => break,
        }
    }
    head_tail(&v.to_string(), limit)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_input_is_untouched() {
        let s = r#"{"hosts":["a","b"]}"#;
        assert_eq!(compact_to(s, 1000), s);
    }

    #[test]
    fn every_key_survives_and_cuts_are_marked() {
        let hosts: Vec<String> = (0..200).map(|i| format!("h{i}.example.com")).collect();
        let eps: Vec<String> = (0..200).map(|i| format!("/api/v1/resource{i}")).collect();
        let text = serde_json::json!({"hosts": hosts, "endpoints": eps, "secrets": ["AKIA-KEY"]}).to_string();
        let out = compact_to(&text, 1500);
        assert!(out.chars().count() <= 1500);
        let v: Value = serde_json::from_str(&out).unwrap();
        assert!(v["hosts"].as_array().unwrap().len() > 1);
        assert!(v["endpoints"].as_array().unwrap().len() > 1);
        assert_eq!(v["secrets"][0], "AKIA-KEY");
        assert!(out.contains("more omitted"));
    }

    #[test]
    fn the_tail_of_a_long_list_is_not_the_only_casualty() {
        // A plain truncation would keep only the first ~1500 chars (all "hosts").
        let hosts: Vec<String> = (0..300).map(|i| format!("h{i}.example.com")).collect();
        let text = serde_json::json!({"hosts": hosts, "secrets": ["tail-secret"]}).to_string();
        let out = compact_to(&text, 1200);
        assert!(out.contains("tail-secret"));
    }

    #[test]
    fn prose_falls_back_to_head_and_tail() {
        let text = "x".repeat(5000);
        let out = compact_to(&text, 1000);
        assert!(out.chars().count() <= 1000);
        assert!(out.contains("chars omitted"));
    }
}
