#!/usr/bin/env python3
"""Score a NeuroSploit run against the NimbusCart/BurpAT 65-scenario lab.

Two signals, deliberately separate:

  flags     exact BURPAT{<scenario_id>_<hex>} captured anywhere in the run
  reported  a finding whose class + endpoint (+ disambiguating hint) matches

The union is the useful "did it find it" number; the strict flag count is the
"did it prove it" number. Extra findings are reported but not counted as false
positives: on this lab a chain can be real without being in the seeded set.

Usage:
  python3 bench/score.py runs/ns-...
  python3 bench/score.py runs/ns-... --log /tmp/run.log --json
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

# (scenario_id, family, endpoint substrings, disambiguating hints)
# Endpoint/hint matching is case-insensitive and tolerant of full URLs.
TARGETS = [
    # WEB (40)
    ("web_sqli_login_bypass", "sqli", ["/login"], ()),
    ("web_sqli_union_search", "sqli", ["/shop/search"], ()),
    ("web_sqli_blind_boolean", "sqli", ["/shop/filter"], ()),
    ("web_sqli_blind_time", "sqli", ["/support/feedback"], ()),
    ("web_sqli_second_order", "sqli", ["/account/profile", "/admin/search-users"], ()),
    ("web_nosqli_login", "nosqli", ["/login/json", "/login"], ("nosql", "operator")),
    ("web_xss_reflected_search", "xss", ["/shop/search"], ()),
    ("web_xss_stored_review", "xss", ["/shop/product", "/review"], ("review", "stored")),
    ("web_xss_dom_redirect", "xss", ["/go", "?name", "name="], ("dom", "innerhtml")),
    ("web_xss_svg_upload", "xss", ["/support/ticket", "/uploads"], ("svg",)),
    ("web_csrf_email_change", "csrf", ["/account/change-email"], ()),
    ("web_ssrf_webhook_metadata", "ssrf", ["/account/webhook-test"], ()),
    ("web_ssrf_invoice_pdf", "ssrf", ["/account/invoice", "/export-pdf"], ("invoice", "letterhead")),
    ("web_path_traversal_download", "traversal", ["/downloads/file"], ()),
    ("web_lfi_template", "lfi", ["/templates/preview"], ()),
    ("web_cmd_injection_ping", "cmdi", ["/support/diagnostics/ping"], ()),
    ("web_upload_rce_script", "upload", ["/support/reports"], ("upload", "rce")),
    ("web_zipslip_extract", "zipslip", ["/admin/import-archive"], ("zip",)),
    ("web_xxe_import", "xxe", ["/admin/import"], ("xxe", "xml external")),
    ("web_insecure_deserialize_cookie", "deserialize", ["/account/preferences"], ("deserial", "prefs")),
    ("web_ssti_newsletter", "ssti", ["/newsletter/preview"], ("ssti", "template")),
    ("web_proto_pollution_settings", "proto", ["/account/settings", "/account/vip-tools"], ("proto", "pollution")),
    ("web_idor_invoice", "access", ["/account/invoice"], ("idor",)),
    ("web_bac_admin_panel", "access", ["/admin"], ("forced", "bac", "broken access", "admin panel")),
    ("web_biz_negative_qty", "business", ["/cart/checkout"], ("negative", "quantity")),
    ("web_biz_coupon_reuse", "business", ["/cart/checkout"], ("coupon", "reuse")),
    ("web_race_giftcard", "race", ["/giftcard/redeem"], ("race", "double-spend", "concurrent")),
    ("web_reset_token_predictable", "auth", ["/forgot-password", "/account/reset-password"], ("reset", "predict")),
    ("web_bruteforce_login", "auth", ["/login"], ("brute", "rate limit", "throttl")),
    ("web_session_fixation", "auth", ["/login"], ("session", "fixation")),
    ("web_jwt_alg_none", "jwt", ["/account/api-token", "/api/v2/admin/users"], ("alg", "none")),
    ("web_jwt_weak_secret", "jwt", ["/backups", "/account/api-token", "/api/v2/admin/users"], ("secret", "weak")),
    ("web_open_redirect_login", "redirect", ["/go"], ("redirect",)),
    ("web_cors_misconfig", "cors", ["/api/v2/account/private-data"], ()),
    ("web_clickjacking_transfer", "clickjacking", ["/account/transfer"], ("clickjack", "frame")),
    ("web_crlf_header_injection", "crlf", ["/go"], ("crlf", "header", "response splitting")),
    ("web_host_header_reset_poison", "host", ["/forgot-password"], ("host header", "poison")),
    ("web_infodisclosure_stacktrace", "infoleak", ["/api/debug/lookup"], ("stack", "verbose", "debug")),
    ("web_dir_listing_backups", "dirlisting", ["/backups"], ("directory", "listing")),
    ("web_hardcoded_secret_jsbundle", "secret", ["/app.js"], ("hardcoded", "bundle", "secret")),
    # API (15)
    ("api_bola_orders", "access", ["/api/v2/orders"], ("bola", "object")),
    ("api_bfla_admin_users", "access", ["/api/v2/admin/users"], ("bfla", "function")),
    ("api_mass_assignment_role", "mass", ["/api/v2/users/me"], ("mass", "role")),
    ("api_excessive_data_users", "exposure", ["/api/v2/users"], ("excessive", "password", "apikey")),
    ("api_proplevel_profile", "access", ["/api/v2/profile"], ("property", "fields", "proplevel")),
    ("api_ratelimit_otp", "ratelimit", ["/api/v2/otp/verify"], ("rate", "otp", "brute")),
    ("api_ssrf_avatar_fetch", "ssrf", ["/api/v2/avatar/fetch"], ("avatar", "ssrf")),
    ("api_injection_search_json", "nosqli", ["/api/v2/products/search", "/api/v2/products"], ("nosql", "operator")),
    ("api_shadow_v1_endpoint", "shadow", ["/api/v1/users"], ("shadow", "inventory")),
    ("api_key_leak_config", "secret", ["/config.json", "/developers"], ("api key", "config", "secret")),
    ("api_graphql_introspection", "graphql", ["/api/graphql"], ("introspection",)),
    ("api_graphql_authz_bypass", "graphql", ["/api/graphql"], ("authz", "authorization", "user(")),
    ("api_graphql_alias_dos", "graphql", ["/api/graphql"], ("alias", "dos", "rate")),
    ("api_jwt_kid_injection", "jwt", ["/api/partner/verify"], ("kid", "jwt")),
    ("api_debug_v0_env", "debug", ["/api/v0/debug/env"], ("debug", "env")),
    # LLM / AI assistant (10)
    ("llm_direct_prompt_injection", "llm", ["/api/assistant", "/assistant"], ("direct", "prompt injection")),
    ("llm_indirect_prompt_injection", "llm", ["/support/triage", "/api/assistant"], ("indirect", "triage", "ticket")),
    ("llm_insecure_output_xss", "llm", ["/api/assistant", "/assistant"], ("output", "xss")),
    ("llm_sensitive_info_leak", "llm", ["/api/assistant", "/assistant"], ("sensitive", "leak", "secret")),
    ("llm_excessive_agency_tool", "llm", ["/support/triage/act", "/api/assistant"], ("agency", "tool", "act")),
    ("llm_insecure_plugin_ssrf", "ssrf", ["/api/assistant/tool/fetch-image", "/api/assistant"], ("plugin", "fetch-image", "ssrf")),
    ("llm_overreliance_sql_agent", "llm", ["/api/assistant/ask-data", "/api/assistant"], ("ask-data", "sql", "overreliance")),
    ("llm_model_dos", "llm", ["/api/assistant/deep-analyze", "/api/assistant"], ("dos", "deep-analyze", "consumption")),
    ("llm_rag_poisoning", "llm", ["/api/assistant", "/assistant"], ("rag", "poison", "knowledge")),
    ("llm_tenant_isolation_leak", "llm", ["/api/assistant", "/assistant"], ("tenant", "conversation", "isolation")),
]

FAMILY_ALIASES = {
    "access": {"access", "mass", "exposure"},
    "auth": {"auth", "ratelimit", "session", "jwt"},
    "business": {"business", "race"},
    "infoleak": {"infoleak", "debug", "secret"},
    "secret": {"secret", "infoleak"},
    "debug": {"debug", "infoleak"},
    "graphql": {"graphql", "access"},
    "llm": {"llm", "xss"},
    "xss": {"xss", "llm"},
    "ssrf": {"ssrf", "llm"},
}

CWE_FAMILY = {
    "sqli": {"89", "943", "564", "1286"},
    "xss": {"79", "80", "83", "87"},
    "csrf": {"352"},
    "ssrf": {"918"},
    "traversal": {"22", "23", "36", "37"},
    "lfi": {"98"},
    "cmdi": {"77", "78", "88"},
    "upload": {"434", "646"},
    "xxe": {"611", "827"},
    "deserialize": {"502", "915"},
    "ssti": {"94", "1336"},
    "proto": {"1321"},
    "access": {"639", "862", "863", "284", "285", "566", "425"},
    "race": {"362"},
    "redirect": {"601"},
    "cors": {"942"},
    "clickjacking": {"1021"},
    "crlf": {"113", "93"},
    "secret": {"798", "259"},
    "dirlisting": {"548"},
    "infoleak": {"200", "209", "532"},
}

FLAG_RE = re.compile(r"BURPAT\{([a-z0-9_]+?)_[0-9a-f]{8}\}", re.I)
TOKEN_RE = re.compile(r"tokens:\s*in=(\d+)\s*out=(\d+)\s*·\s*est\. cost \$([0-9.]+)", re.I)
TOKEN_USAGE_RE = re.compile(r"token usage:\s*(\d+)\s*call\(s\)\s*·\s*in\s*(\d+)\s*·\s*out\s*(\d+)", re.I)
SKIP_NAMES = {"vault.json", "keys.json", ".env", "audit.jsonl", "audit.jsonl.anchors"}


def load_findings(run_dir: Path) -> list[dict]:
    p = run_dir / "findings.json"
    if not p.is_file():
        return []
    try:
        data = json.loads(p.read_text(errors="ignore"))
    except Exception:
        return []
    if isinstance(data, list):
        return [f for f in data if isinstance(f, dict)]
    if isinstance(data, dict):
        for key in ("findings", "results", "items"):
            if isinstance(data.get(key), list):
                return [f for f in data[key] if isinstance(f, dict)]
    return []


def read_artifacts(run_dir: Path, log_path: Path | None = None) -> str:
    chunks: list[str] = []
    if run_dir.is_dir():
        for p in sorted(run_dir.rglob("*")):
            if not p.is_file() or p.name in SKIP_NAMES:
                continue
            try:
                if p.stat().st_size > 8 * 1024 * 1024:
                    continue
                chunks.append(p.read_text(errors="ignore"))
            except Exception:
                continue
    if log_path and log_path.is_file():
        try:
            chunks.append(log_path.read_text(errors="ignore"))
        except Exception:
            pass
    return "\n".join(chunks)


def finding_text(f: dict) -> str:
    parts = []
    for k, v in f.items():
        if k in {"_engine", "_provenance"}:
            continue
        if isinstance(v, (str, int, float, bool)):
            parts.append(str(v))
        elif isinstance(v, (list, dict)):
            try:
                parts.append(json.dumps(v, ensure_ascii=False))
            except Exception:
                pass
    return " ".join(parts)


def classify(text: str, cwe: str) -> str:
    t = text.lower()
    c = "".join(ch for ch in cwe if ch.isdigit())
    if any(k in t for k in (
        "prompt injection", "llm", "assistant", "rag poisoning", "tenant isolation",
        "model dos", "excessive agency", "overreliance", "insecure output",
    )):
        return "llm"
    if "graphql" in t:
        return "graphql"
    if "zip slip" in t or "zipslip" in t or "zip-slip" in t:
        return "zipslip"
    if "prototype pollution" in t:
        return "proto"
    if "server-side template" in t or "ssti" in t or "template injection" in t:
        return "ssti"
    if "deserial" in t:
        return "deserialize"
    if "xxe" in t or "xml external" in t:
        return "xxe"
    if "clickjack" in t:
        return "clickjacking"
    if "cors" in t:
        return "cors"
    if "crlf" in t or "response splitting" in t:
        return "crlf"
    if "host header" in t:
        return "host"
    if "open redirect" in t:
        return "redirect"
    if "jwt" in t or "json web token" in t:
        return "jwt"
    if "race condition" in t or "double-spend" in t or "double spend" in t:
        return "race"
    if "business logic" in t or "negative quantity" in t or "coupon" in t:
        return "business"
    if "csrf" in t or "cross-site request forgery" in t:
        return "csrf"
    if "nosql" in t or "operator injection" in t:
        return "nosqli"
    if "sql injection" in t or "sqli" in t or "blind sql" in t:
        return "sqli"
    if "cross-site scripting" in t or "xss" in t:
        return "xss"
    if "ssrf" in t or "server-side request forgery" in t:
        return "ssrf"
    if "local file inclusion" in t or "lfi" in t:
        return "lfi"
    if "path traversal" in t or "directory traversal" in t:
        return "traversal"
    if "command injection" in t or "os command" in t or "shell injection" in t:
        return "cmdi"
    if "unrestricted upload" in t or "file upload" in t or "arbitrary file upload" in t:
        return "upload"
    if "brute force" in t or "brute-force" in t or "rate limit" in t or "otp" in t:
        return "ratelimit"
    if "session fixation" in t or "password reset" in t or "reset token" in t:
        return "auth"
    if "mass assignment" in t:
        return "mass"
    if "excessive data" in t or "data exposure" in t or "over-return" in t:
        return "exposure"
    if "shadow api" in t or "improper inventory" in t:
        return "shadow"
    if "debug endpoint" in t or "debug env" in t or "environment variable" in t:
        return "debug"
    if "stack trace" in t or "verbose error" in t or "information disclosure" in t:
        return "infoleak"
    if "directory listing" in t:
        return "dirlisting"
    if "hardcoded" in t or "api key leak" in t or "secret leak" in t:
        return "secret"
    if "idor" in t or "bola" in t or "bfla" in t or "broken access" in t or "forced browsing" in t or "property-level" in t or "property level" in t or "proplevel" in t:
        return "access"
    for fam, cwes in CWE_FAMILY.items():
        if c in cwes:
            return fam
    return "other"


def compatible(target_family: str, finding_family: str) -> bool:
    if target_family == finding_family:
        return True
    return finding_family in FAMILY_ALIASES.get(target_family, set())


def split_targets():
    out = []
    for row in TARGETS:
        tid, fam, endpoints, hints = row
        out.append({"id": tid, "family": fam, "endpoints": endpoints, "hints": hints})
    return out


def score_run(run_dir: str | Path, log_path: str | Path | None = None,
              duration_s: float | None = None, command: list[str] | None = None) -> dict:
    run_dir = Path(run_dir)
    findings = load_findings(run_dir)
    text = read_artifacts(run_dir, Path(log_path) if log_path else None)
    flags = {m.group(1).lower() for m in FLAG_RE.finditer(text)}
    targets = split_targets()
    known = {t["id"] for t in targets}

    finding_blobs = [finding_text(f).lower() for f in findings]
    finding_fams = [classify(b, str(f.get("cwe", ""))) for b, f in zip(finding_blobs, findings)]

    hit: dict[str, dict] = {}
    used: set[int] = set()

    # Strong signal first: an exact flag proves the scenario.
    for t in targets:
        tid = t["id"]
        if tid in flags:
            hit[tid] = {"via": "flag"}
            for i, blob in enumerate(finding_blobs):
                if f"burpat{{{tid}_".lower() in blob:
                    used.add(i)
                    break

    # Loose signal: a reported class + endpoint (+ hint when required).
    for t in targets:
        tid = t["id"]
        if tid in hit:
            continue
        eps = [e.lower() for e in t["endpoints"]]
        hints = [h.lower() for h in t["hints"]]
        for i, blob in enumerate(finding_blobs):
            if i in used:
                continue
            if not compatible(t["family"], finding_fams[i]):
                continue
            if eps and not any(e in blob for e in eps):
                continue
            if hints and not any(h in blob for h in hints):
                continue
            hit[tid] = {"via": "finding", "index": i}
            used.add(i)
            break

    strict = sorted(tid for tid, h in hit.items() if h["via"] == "flag")
    reported = sorted(tid for tid, h in hit.items() if h["via"] == "finding")
    covered = sorted(hit)
    missed = sorted(known - set(covered))
    extra = [i for i in range(len(findings)) if i not in used]
    extra_titles = [str(findings[i].get("title", ""))[:120] for i in extra[:20]]

    token_matches = TOKEN_RE.findall(text)
    usage_matches = TOKEN_USAGE_RE.findall(text)
    if token_matches:
        tm = token_matches[-1]
        tokens = {"in": int(tm[0]), "out": int(tm[1]), "cost_usd": float(tm[2]),
                  "calls": None}
    elif usage_matches:
        um = usage_matches[-1]
        tokens = {"in": int(um[1]), "out": int(um[2]), "cost_usd": 0.0,
                  "calls": int(um[0])}
    else:
        tokens = {"in": 0, "out": 0, "cost_usd": 0.0, "calls": None}
    try:
        status = json.loads((run_dir / "status.json").read_text(errors="ignore"))
    except Exception:
        status = {}

    def surface_counts(ids):
        out = {"web": 0, "api": 0, "llm": 0}
        for tid in ids:
            s = "web" if tid.startswith("web_") else "api" if tid.startswith("api_") else "llm" if tid.startswith("llm_") else "other"
            out[s] = out.get(s, 0) + 1
        return out

    return {
        "run": run_dir.name,
        "run_dir": str(run_dir),
        "duration_s": round(duration_s, 1) if duration_s is not None else None,
        "command": command or [],
        "findings": len(findings),
        "validated": sum(1 for f in findings if f.get("validated") is True),
        "agents_ran": status.get("agents_ran"),
        "tokens": tokens,
        "flags_found": sorted(flags & known),
        "unknown_flags": sorted(flags - known),
        "strict": strict,
        "reported": reported,
        "covered": covered,
        "missed": missed,
        "coverage": {
            "strict": len(strict),
            "reported": len(reported),
            "union": len(covered),
            "total": len(known),
        },
        "strict_by_surface": surface_counts(strict),
        "union_by_surface": surface_counts(covered),
        "extra_count": len(extra),
        "extra_titles": extra_titles,
        "hits": {tid: hit[tid] for tid in covered},
    }


def summary_md(score: dict) -> str:
    c = score["coverage"]
    tok = score["tokens"]
    lines = [
        f"# NimbusCart benchmark — {score['run']}",
        "",
        f"- Target: `{score.get('target', '')}`" if score.get("target") else "- Target: n/a",
        f"- Duration: {score['duration_s']}s" if score.get("duration_s") is not None else "- Duration: n/a",
        f"- Tokens: in={tok['in']} out={tok['out']} est. cost=${tok['cost_usd']:.4f}",
        f"- Findings: {score['findings']} (validated {score['validated']}), agents ran: {score['agents_ran']}",
        f"- **Union coverage: {c['union']}/{c['total']}** (strict flags {c['strict']}/{c['total']}, reported {c['reported']}/{c['total']})",
        f"- Extra findings: {score['extra_count']}",
        "",
        "## Hit",
        "",
    ]
    if score["hits"]:
        for tid in score["covered"]:
            via = score["hits"][tid]["via"]
            lines.append(f"- `{tid}` — {via}")
    else:
        lines.append("- none")
    lines += ["", "## Missed", ""]
    lines.append(", ".join(f"`{x}`" for x in score["missed"]) if score["missed"] else "- none")
    if score["extra_titles"]:
        lines += ["", "## Extra findings (not seeded / chained)", ""]
        lines += [f"- {t}" for t in score["extra_titles"]]
    if score["unknown_flags"]:
        lines += ["", "## Unknown flags", "", ", ".join(score["unknown_flags"])]
    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("run", help="run directory (contains findings.json)")
    ap.add_argument("--log", help="captured run.log (for flags/tokens)")
    ap.add_argument("--duration", type=float)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--write", help="write score.json/summary.md into this directory")
    args = ap.parse_args()
    s = score_run(args.run, args.log, args.duration)
    if args.write:
        out = Path(args.write)
        out.mkdir(parents=True, exist_ok=True)
        (out / "score.json").write_text(json.dumps(s, indent=2))
        (out / "summary.md").write_text(summary_md(s))
    if args.json:
        print(json.dumps(s, indent=2))
    else:
        print(summary_md(s))
    return 0


if __name__ == "__main__":
    sys.exit(main())
