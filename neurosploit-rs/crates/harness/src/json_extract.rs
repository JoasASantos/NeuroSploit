//! Robust extraction of JSON from language-model replies.
//!
//! Models rarely return exactly the JSON we asked for. They wrap it in prose,
//! fence it (sometimes as ```JSON with a capitalised tag), add trailing commas
//! or `// comments`, quote with single quotes, and — most damaging — get cut
//! off mid-array by a token limit. The strict [`serde_json`] path throws on
//! every one of these and the agent's findings are lost. The two failures seen
//! on live runs were the two ends of this: `JSON parse failed` (a region was
//! found but was not valid JSON) and `no JSON array/object found` (the greedy
//! `[`…`]` span never located one).
//!
//! This module recovers both in three stages:
//!
//! 1. **Locate** every *balanced* `[...]` / `{...}` region in the reply, scanning
//!    with string- and escape-awareness so brackets inside prose (`[low] …`) or
//!    inside a string value never fool the matcher. Fenced blocks are preferred,
//!    and later regions beat earlier ones (models narrate, then answer).
//! 2. **Parse leniently**: strict `serde_json` first (the fast path for good
//!    input), then [`json5`] for the common relaxations — trailing commas,
//!    comments, single quotes and unquoted keys.
//! 3. **Repair truncation**: when a region never closes, drop the dangling
//!    partial element and append the closers the open structure still needs, so
//!    a reply cut off after three complete findings still yields three.
//!
//! Every candidate is parse-checked, so a region that cannot be made into valid
//! JSON is simply skipped — the function never returns a half-parsed value, and
//! `None` means the reply genuinely held no recoverable JSON.

use serde_json::Value;

/// Parse a model reply into a JSON value, trying each located candidate in
/// best-first order and returning the first that parses. `None` means the reply
/// contained no recoverable JSON (genuine prose, a refusal, or an empty reply).
pub fn parse_reply(text: &str) -> Option<Value> {
    // Strip model-specific markup that wraps or replaces JSON output.
    let cleaned = strip_model_markup(text);

    // Reasoning-first models draft inside <thinking>/<thought> blocks before
    // answering, and those drafts contain braces and half-written JSON. Scanning
    // them alongside the real answer lets a draft win, so try the reply with the
    // reasoning removed first. Fall back to the whole thing: a model that put
    // its only JSON inside a reasoning block still gets parsed.
    let without_reasoning = strip_reasoning_blocks(&cleaned);
    if without_reasoning.trim() != cleaned.trim() {
        for cand in candidates(&without_reasoning) {
            if let Some(v) = parse_lenient(&cand) {
                return Some(v);
            }
        }
    }

    for cand in candidates(&cleaned) {
        if let Some(v) = parse_lenient(&cand) {
            return Some(v);
        }
    }
    None
}

/// Tags a model uses to think out loud before answering.
pub(crate) const REASONING_TAGS: &[&str] =
    &["thinking", "think", "thought", "reasoning", "reflection", "scratchpad", "analysis"];

/// Remove reasoning blocks and everything inside them.
///
/// Unlike the wrappers `strip_model_markup` handles, the *content* here is prose
/// the model never meant as output, so dropping the tags alone would leave the
/// draft behind.
pub(crate) fn strip_reasoning_blocks(text: &str) -> String {
    let mut out = text.to_string();
    for tag in REASONING_TAGS {
        // Opening tag with or without attributes, through its closing tag.
        let Ok(re) = regex::Regex::new(&format!(r"(?is)<{tag}(\s[^>]*)?>.*?</{tag}\s*>")) else {
            continue;
        };
        out = re.replace_all(&out, "\n").to_string();
        // An unterminated block (the model was cut off mid-thought) runs to the
        // end of the reply.
        let Ok(open) = regex::Regex::new(&format!(r"(?is)<{tag}(\s[^>]*)?>")) else { continue };
        if let Some(m) = open.find(&out) {
            out.truncate(m.start());
        }
    }
    out
}

/// A tool call a model wrote as text instead of JSON. The harness resolves it
/// against the toolbox catalog before executing anything.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextToolCall {
    pub tool: String,
    pub args: String,
}

fn xml_unescape(s: &str) -> String {
    s.replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

fn param_value(inner: &str, keys: &[&str]) -> Option<String> {
    let re = regex::Regex::new(
        r#"(?s)<[^>]*parameter\s+name\s*=\s*["']([^"']+)["'][^>]*>(.*?)</[^>]*parameter>"#,
    )
    .ok()?;
    let mut first = None;
    for c in re.captures_iter(inner) {
        let name = c.get(1).map(|m| m.as_str().trim().to_ascii_lowercase()).unwrap_or_default();
        let val = xml_unescape(c.get(2).map(|m| m.as_str()).unwrap_or("").trim());
        if keys.iter().any(|k| name == *k) {
            return Some(val);
        }
        if first.is_none() && !val.is_empty() {
            first = Some(val);
        }
    }
    first
}

fn hermes_param(inner: &str, keys: &[&str]) -> Option<String> {
    let re = regex::Regex::new(
        r#"(?s)<parameter\s*=\s*([A-Za-z0-9_.:-]+)\s*>(.*?)</parameter>"#,
    )
    .ok()?;
    let mut first = None;
    for c in re.captures_iter(inner) {
        let name = c.get(1).map(|m| m.as_str().trim().to_ascii_lowercase()).unwrap_or_default();
        let val = xml_unescape(c.get(2).map(|m| m.as_str()).unwrap_or("").trim());
        if keys.iter().any(|k| name == *k) {
            return Some(val);
        }
        if first.is_none() && !val.is_empty() {
            first = Some(val);
        }
    }
    first
}

fn action_from_json(v: &Value) -> Option<TextToolCall> {
    let o = v.as_object()?;
    let (tool, args_v) = if let Some(t) = o.get("tool").or_else(|| o.get("name")).and_then(|v| v.as_str()) {
        (t, o.get("args").or_else(|| o.get("arguments")).or_else(|| o.get("input")))
    } else if let Some(f) = o.get("function").and_then(|v| v.as_object()) {
        let t = f.get("name").and_then(|v| v.as_str())?;
        (t, f.get("arguments").or_else(|| f.get("args")))
    } else {
        return None;
    };
    if tool.trim().is_empty() {
        return None;
    }
    let args = match args_v {
        Some(Value::String(s)) => s.clone(),
        Some(v) => serde_json::to_string(v).ok()?,
        None => String::new(),
    };
    Some(TextToolCall { tool: tool.trim().to_string(), args: xml_unescape(args.trim()) })
}

/// Parse the common textual tool-call dialects into a name + argument string:
/// DeepSeek DSML (`invoke`/`parameter`), Hermes (`function=`/`parameter=`),
/// XML `function_call`, and JSON `{"tool":...}` action objects. Returns `None`
/// for findings JSON, prose, or a call with no usable name.
pub fn parse_text_tool_call(text: &str) -> Option<TextToolCall> {
    let keys = ["command", "cmd", "args", "arguments", "url", "target", "input"];

    let invoke = regex::Regex::new(
        r#"(?s)<[^>]*invoke\s+name\s*=\s*["']([^"']+)["'][^>]*>(.*?)</[^>]*invoke>"#,
    )
    .ok()?;
    if let Some(c) = invoke.captures(text) {
        let tool = c.get(1).map(|m| m.as_str().trim()).unwrap_or("");
        let inner = c.get(2).map(|m| m.as_str()).unwrap_or("");
        if !tool.is_empty() {
            let args = param_value(inner, &keys).unwrap_or_default();
            return Some(TextToolCall { tool: tool.to_string(), args });
        }
    }

    let fun = regex::Regex::new(
        r#"(?s)<function\s*=\s*([A-Za-z0-9_.:/-]+)\s*>(.*?)</function>"#,
    )
    .ok()?;
    if let Some(c) = fun.captures(text) {
        let tool = c.get(1).map(|m| m.as_str().trim()).unwrap_or("");
        let inner = c.get(2).map(|m| m.as_str()).unwrap_or("");
        if !tool.is_empty() {
            let args = hermes_param(inner, &keys).unwrap_or_default();
            return Some(TextToolCall { tool: tool.to_string(), args });
        }
    }

    // A JSON action object (`{"tool":"curl","args":"..."}`) may still be
    // wrapped in a tool_call tag; parse_reply strips those wrappers.
    if let Some(v) = parse_reply(text) {
        if let Some(call) = action_from_json(&v) {
            return Some(call);
        }
    }
    None
}

/// Parse one slice: strict JSON, then json5, then a truncation-repair retry.
pub fn parse_lenient(slice: &str) -> Option<Value> {
    let s = slice.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(v) = serde_json::from_str::<Value>(s) {
        return Some(v);
    }
    if let Ok(v) = json5::from_str::<Value>(s) {
        return Some(v);
    }
    if let Some(repaired) = close_truncated(s) {
        if let Ok(v) = serde_json::from_str::<Value>(&repaired) {
            return Some(v);
        }
        if let Ok(v) = json5::from_str::<Value>(&repaired) {
            return Some(v);
        }
    }
    None
}

/// Strip model-specific markup formats that some providers emit instead of
/// (or around) the requested JSON. Currently handles:
/// - DeepSeek DSML tags (`｜｜DSML｜｜...｜｜DSML｜｜`) — fullwidth pipes U+FF5C
/// - XML-like `<tool_call>...</tool_call>` wrappers
/// - `<|tool▁call|>` / `<|tool_call|>` delimiters (DeepSeek V2/V3 chat format)
fn strip_model_markup(text: &str) -> String {
    let mut out = text.to_string();

    // DeepSeek DSML tags — both double-pipe (｜｜DSML｜｜) and single-pipe
    // (｜DSML｜) variants, plus the XML-like tags DeepSeek v4.1-flash emits:
    // </｜DSML｜ parameter>, </｜DSML｜ invoke>, </｜DSML｜ calls>, etc.
    let dsml_double = "\u{FF5C}\u{FF5C}DSML\u{FF5C}\u{FF5C}";
    let dsml_single = "\u{FF5C}DSML\u{FF5C}";
    if out.contains(dsml_double) {
        out = out.replace(dsml_double, "\n");
    }
    if out.contains(dsml_single) {
        // Strip XML-like DSML tags: <｜DSML｜ tag>, </｜DSML｜ tag>, <｜DSML｜ tag attr>
        // These wrap tool-call invocations in DeepSeek v4.1+ models.
        let re_open = regex::Regex::new(&format!(
            r"</?{}\s*[^>]*>",
            regex::escape(dsml_single)
        ));
        if let Ok(re) = re_open {
            out = re.replace_all(&out, "\n").to_string();
        } else {
            out = out.replace(dsml_single, "\n");
        }
    }

    // DeepSeek V2/V3 tool_call delimiters
    for marker in ["<|tool\u{2581}call|>", "<|tool_call|>", "<|/tool\u{2581}call|>", "<|/tool_call|>"] {
        out = out.replace(marker, "\n");
    }

    // XML tool_call wrappers
    out = out.replace("<tool_call>", "\n");
    out = out.replace("</tool_call>", "\n");

    // Common XML wrappers around JSON
    for tag in ["output", "result", "response", "answer", "json"] {
        out = out.replace(&format!("<{tag}>"), "\n");
        out = out.replace(&format!("</{tag}>"), "\n");
    }

    // Model function_call / invoke wrappers — models sometimes emit
    // <function_call>{"name":"...","arguments":{...}}</function_call> around or
    // instead of the JSON we asked for.  Strip the wrapper so the JSON inside
    // is reachable by the balanced-bracket scanner.
    for tag in ["function_call", "invoke", "calls", "parameters", "parameter",
                "tool_use", "tool_result", "function", "action", "action_input"] {
        out = out.replace(&format!("<{tag}>"), "\n");
        out = out.replace(&format!("</{tag}>"), "\n");
        // Also handle tags with attributes: <invoke name="run">
        let pat = format!("<{tag} ");
        while let Some(start) = out.find(&pat) {
            if let Some(end) = out[start..].find('>') {
                out.replace_range(start..start + end + 1, "\n");
            } else {
                break;
            }
        }
    }

    // Qwen chat delimiters
    for marker in ["<|im_start|>", "<|im_end|>", "<|im_start|>assistant", "<|im_start|>user"] {
        out = out.replace(marker, "\n");
    }

    // Llama special tokens
    for marker in ["<|python_tag|>", "<|eom_id|>", "<|start_header_id|>", "<|end_header_id|>",
                   "<|begin_of_text|>", "<|end_of_text|>"] {
        out = out.replace(marker, "\n");
    }

    // Gemma / Mistral
    for marker in ["<start_of_turn>", "<end_of_turn>", "[INST]", "[/INST]"] {
        out = out.replace(marker, "\n");
    }

    out
}

/// Candidate JSON slices, in the order we should try them.
fn candidates(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    // Fenced blocks first, last fence winning — models draft, then give the
    // final answer in the last block.
    for block in fenced_blocks(text).into_iter().rev() {
        let (regions, _) = regions_and_truncation(block);
        if regions.is_empty() {
            out.push(block.to_string());
        } else {
            for r in regions.into_iter().rev() {
                out.push(r);
            }
        }
    }
    // Then balanced regions anywhere in the reply, again last-wins.
    let (regions, trunc) = regions_and_truncation(text);
    for r in regions.into_iter().rev() {
        out.push(r);
    }
    // If the scan hit a structure that never closed, hand the whole truncated
    // tail (from where it opened) to `parse_lenient`, which will try to close it.
    // Doing this for the *outer* opener is what keeps a cut-off array of findings
    // whole, instead of salvaging only its first complete element.
    if let Some(start) = trunc {
        out.push(text[start..].to_string());
    } else if out.is_empty() {
        if let Some(start) = text.find(|c| c == '[' || c == '{') {
            out.push(text[start..].to_string());
        }
    }
    out.dedup();
    out
}

/// The body of every ```fenced``` block, in order. A language tag on the opening
/// line (```json, ```JSON, ```json5) is irrelevant: the balanced scanner finds
/// the JSON inside regardless of it — which is exactly what the old
/// `starts_with('[')` check got wrong for a capitalised tag.
fn fenced_blocks(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(open) = rest.find("```") {
        let after = &rest[open + 3..];
        let Some(close) = after.find("```") else { break };
        out.push(after[..close].trim());
        rest = &after[close + 3..];
    }
    out
}

/// Every balanced top-level `[...]` / `{...}` region, in order of appearance,
/// plus — if the scan reaches an opener that never closes — the byte index where
/// that truncated structure begins. Brackets inside string literals (and escaped
/// quotes) are ignored, so prose like `[low] …` or a payload string containing
/// `]` does not break matching.
///
/// When an opener does not close, scanning stops there: everything after it is
/// *inside* that unclosed structure, not an independent region, so the inner
/// objects of a cut-off array must not be mistaken for the whole answer.
fn regions_and_truncation(text: &str) -> (Vec<String>, Option<usize>) {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'[' || bytes[i] == b'{' {
            match scan_balanced(bytes, i) {
                Some(end) => {
                    out.push(text[i..end].to_string());
                    i = end;
                    continue;
                }
                None => return (out, Some(i)),
            }
        }
        i += 1;
    }
    (out, None)
}

/// From an opener at `start`, return the byte index just past its matching
/// closer, or `None` if the structure never closes (a truncated reply). JSON
/// structural bytes are all ASCII and never appear inside a UTF-8 multibyte
/// sequence, so byte scanning is UTF-8-safe and the returned index lands on a
/// char boundary.
fn scan_balanced(bytes: &[u8], start: usize) -> Option<usize> {
    let mut depth: i32 = 0;
    let mut in_str = false;
    let mut esc = false;
    let mut i = start;
    while i < bytes.len() {
        let c = bytes[i];
        if in_str {
            if esc {
                esc = false;
            } else if c == b'\\' {
                esc = true;
            } else if c == b'"' {
                in_str = false;
            }
        } else {
            match c {
                b'"' => in_str = true,
                b'[' | b'{' => depth += 1,
                b']' | b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(i + 1);
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    None
}

/// Repair a reply cut off mid-structure: cut back to the last complete element
/// (a closed container, or the position just before the last comma) and append
/// the closers the still-open containers need. Returns `None` when nothing is
/// open to close, or there is no complete element to cut back to.
fn close_truncated(slice: &str) -> Option<String> {
    let bytes = slice.as_bytes();
    let mut stack: Vec<u8> = Vec::new();
    let mut in_str = false;
    let mut esc = false;
    // (byte index to cut to, open-container stack at that point).
    let mut cut: Option<(usize, Vec<u8>)> = None;
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        if in_str {
            if esc {
                esc = false;
            } else if c == b'\\' {
                esc = true;
            } else if c == b'"' {
                in_str = false;
            }
        } else {
            match c {
                b'"' => in_str = true,
                b'[' => stack.push(b']'),
                b'{' => stack.push(b'}'),
                b']' | b'}' => {
                    stack.pop();
                    // A complete element just closed: cutting here keeps it.
                    cut = Some((i + 1, stack.clone()));
                }
                // Between elements: cut before the comma, dropping whatever
                // partial element follows it.
                b',' => cut = Some((i, stack.clone())),
                _ => {}
            }
        }
        i += 1;
    }
    let (idx, open) = cut?;
    if open.is_empty() {
        return None;
    }
    let mut repaired = slice[..idx].trim_end().to_string();
    if repaired.ends_with(',') {
        repaired.pop();
    }
    for close in open.iter().rev() {
        repaired.push(*close as char);
    }
    Some(repaired)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_json_is_untouched() {
        let v = parse_reply(r#"[{"title":"x"}]"#).unwrap();
        assert!(v.is_array());
    }

    #[test]
    fn a_draft_inside_thinking_does_not_beat_the_real_answer() {
        let reply = r#"<thinking>
Maybe [{"title":"draft guess","severity":"Critical"}] — no, I have not proven that.
</thinking>

[{"title":"Reflected XSS in search","severity":"High"}]"#;
        let v = parse_reply(reply).unwrap();
        assert_eq!(v[0]["title"], "Reflected XSS in search");
        assert_eq!(v.as_array().unwrap().len(), 1);
    }

    #[test]
    fn json_that_only_exists_inside_a_reasoning_block_is_still_found() {
        // Stripping must never cost us the one answer the model gave.
        let reply = r#"<thought>[{"title":"Only here","severity":"Low"}]</thought>"#;
        let v = parse_reply(reply).unwrap();
        assert_eq!(v[0]["title"], "Only here");
    }

    #[test]
    fn an_unterminated_reasoning_block_is_dropped_to_the_end() {
        let out = strip_reasoning_blocks("answer\n<thinking>\ncut off mid-sentence and never");
        assert_eq!(out.trim(), "answer");
    }

    #[test]
    fn reasoning_tags_with_attributes_are_stripped() {
        let out = strip_reasoning_blocks(r#"<reasoning depth="2">noise</reasoning>[]"#);
        assert_eq!(out.trim(), "[]");
    }

    #[test]
    fn prose_brackets_before_the_answer_are_ignored() {
        // `[low] …` is a balanced `[...]` region but not valid JSON; the real
        // answer is the fenced block.
        let t = "[low] cookie missing Secure\n\n```json\n[{\"title\":\"real\"}]\n```";
        let v = parse_reply(t).unwrap();
        assert_eq!(v[0]["title"], "real");
    }

    #[test]
    fn capitalised_fence_tag_still_parses() {
        let t = "```JSON\n[{\"title\":\"x\"}]\n```";
        assert!(parse_reply(t).unwrap().is_array());
    }

    #[test]
    fn last_block_wins() {
        let t = "```json\n[{\"title\":\"draft\"}]\n```\nthen\n```json\n[{\"title\":\"final\"}]\n```";
        assert_eq!(parse_reply(t).unwrap()[0]["title"], "final");
    }

    #[test]
    fn trailing_comma_comments_and_single_quotes() {
        let t = "```json5\n[ {'title': 'x'}, ] // note\n```";
        let v = parse_reply(t).unwrap();
        assert_eq!(v[0]["title"], "x");
    }

    #[test]
    fn bracket_inside_a_string_value() {
        let t = r#"[{"title":"he said ]"}]"#;
        assert_eq!(parse_reply(t).unwrap()[0]["title"], "he said ]");
    }

    #[test]
    fn truncated_array_keeps_the_complete_elements() {
        // Cut off by a token limit mid-way through the third object.
        let t = r#"[{"title":"a"},{"title":"b"},{"title":"#;
        let v = parse_reply(t).unwrap();
        assert_eq!(v.as_array().unwrap().len(), 2);
        assert_eq!(v[1]["title"], "b");
    }

    #[test]
    fn truncated_unclosed_string_in_value() {
        let t = r#"[{"title":"a"},{"title":"bbb"#;
        let v = parse_reply(t).unwrap();
        assert_eq!(v.as_array().unwrap().len(), 1);
        assert_eq!(v[0]["title"], "a");
    }

    #[test]
    fn pure_prose_yields_none() {
        assert!(parse_reply("I could not find any injectable parameters.").is_none());
    }

    #[test]
    fn empty_array_is_recovered_not_lost() {
        assert!(parse_reply("```json\n[]\n```").unwrap().as_array().unwrap().is_empty());
    }

    #[test]
    fn deepseek_dsml_tags_stripped() {
        let dsml = "\u{FF5C}\u{FF5C}DSML\u{FF5C}\u{FF5C}";
        let t = format!("{dsml}tool_call\ncurl -s http://target\n{dsml}\n[{{\"title\":\"XSS\",\"severity\":\"High\"}}]");
        let v = parse_reply(&t).unwrap();
        assert_eq!(v[0]["title"], "XSS");
    }

    #[test]
    fn deepseek_v41_single_pipe_dsml_stripped() {
        // DeepSeek v4.1-flash emits single-pipe DSML XML tags around tool calls
        let dsml = "\u{FF5C}DSML\u{FF5C}";
        let t = format!(
            "<{d} calls>\n<{d} invoke name=\"run\">\n<{d} parameter name=\"command\" string=\"true\">curl http://t</{d} parameter>\n</{d} invoke>\n</{d} calls>\n[{{\"title\":\"CSRF\",\"severity\":\"Medium\"}}]",
            d = dsml
        );
        let v = parse_reply(&t).unwrap();
        assert_eq!(v[0]["title"], "CSRF");
    }

    #[test]
    fn deepseek_v41_pure_toolcall_no_json() {
        // When the model returns ONLY tool calls with no JSON findings, parse_reply
        // correctly returns None (not a panic or garbage).
        let dsml = "\u{FF5C}DSML\u{FF5C}";
        let t = format!(
            "<{d} calls>\n<{d} invoke name=\"run\">\n<{d} parameter name=\"command\" string=\"true\">cd /tmp && curl -s http://target | head -40</{d} parameter>\n</{d} invoke>\n</{d} calls>",
            d = dsml
        );
        assert!(parse_reply(&t).is_none());
    }

    #[test]
    fn xml_tool_call_wrapper_stripped() {
        let t = "<tool_call>\n{\"name\":\"run\"}\n</tool_call>\n[{\"title\":\"SQLi\",\"severity\":\"Critical\"}]";
        let v = parse_reply(t).unwrap();
        assert_eq!(v[0]["title"], "SQLi");
    }

    #[test]
    fn deepseek_v3_tool_delimiter_stripped() {
        let t = "<|tool_call|>\ncurl http://t\n<|/tool_call|>\n```json\n[{\"title\":\"SSRF\"}]\n```";
        let v = parse_reply(t).unwrap();
        assert_eq!(v[0]["title"], "SSRF");
    }

    #[test]
    fn parses_deepseek_dsml_tool_call() {
        let d = "\u{FF5C}DSML\u{FF5C}";
        let t = format!(
            "<{d} calls>\n<{d} invoke name=\"Bash\">\n<{d} parameter name=\"command\" string=\"true\">curl -s http://t/config.json</{d} parameter>\n</{d} invoke>\n</{d} calls>",
            d = d
        );
        let c = parse_text_tool_call(&t).expect("DSML call");
        assert_eq!(c.tool, "Bash");
        assert_eq!(c.args, "curl -s http://t/config.json");
    }

    #[test]
    fn parses_hermes_tool_call() {
        let t = "<tool_call>\n<function=Bash>\n<parameter=command>\ncurl -s http://t/config.json\n</parameter>\n</function>\n</tool_call>";
        let c = parse_text_tool_call(t).expect("Hermes call");
        assert_eq!(c.tool, "Bash");
        assert_eq!(c.args, "curl -s http://t/config.json");
    }

    #[test]
    fn parses_json_action_object() {
        let c = parse_text_tool_call(r#"{"tool":"curl","args":"-s http://t"}"#).expect("JSON action");
        assert_eq!(c.tool, "curl");
        assert_eq!(c.args, "-s http://t");
    }

    #[test]
    fn findings_json_is_not_a_tool_call() {
        assert!(parse_text_tool_call(r#"[{"title":"XSS","severity":"High"}]"#).is_none());
    }
}
