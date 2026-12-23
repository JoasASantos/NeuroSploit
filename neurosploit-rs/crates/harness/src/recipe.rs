//! Generalized, fact-gated recipe engine — every scope, one discipline.
//!
//! [`crate::ad_recipe`] encodes the AD/host compromise as dependency-gated
//! steps: a step is only released when the typed receipts it requires already
//! exist as facts, and it produces the receipts the next step needs. That
//! discipline is right for *every* surface, not just AD. This module extends it
//! to cloud, container and network/web-post-exploitation, reading receipts from
//! two sources:
//!
//!  * `ad:<kind>:...` — AD/host receipts (classified by [`crate::ad_evidence`]).
//!  * `wf:<kind>:...` — wire facts (extracted by [`crate::wire_facts`]).
//!
//! Like `ad_recipe`, this only *plans*; it never executes. Execution stays with
//! the agents/tools, and `high_impact` steps are for the operator-checkpoint
//! layer to gate. The harness injects the next steps into every worker's prompt
//! via [`prompt_block`], so a run flows end-to-end without an operator nudging
//! each hop.

use serde::Serialize;
use std::collections::BTreeSet;

#[derive(Debug, Clone, Serialize)]
pub struct RecipeStep {
    pub scope: &'static str,
    pub id: &'static str,
    pub name: &'static str,
    /// Receipt kinds that must already be present (all of them).
    pub requires: Vec<&'static str>,
    /// Receipt kinds this step should yield.
    pub produces: Vec<&'static str>,
    pub tool_hint: &'static str,
    pub rationale: &'static str,
    /// High-impact steps a checkpoint layer should require explicit allow for.
    pub high_impact: bool,
}

/// Cloud / container / network / web-post-exploit recipes. AD and host privesc
/// live in `crate::ad_recipe`; this is everything else.
pub fn recipes() -> Vec<RecipeStep> {
    vec![
        // ── Cloud ────────────────────────────────────────────────────────────
        RecipeStep {
            scope: "cloud",
            id: "imds-query",
            name: "Query instance metadata for role credentials",
            requires: vec!["cloud"],
            produces: vec!["cloud-cred"],
            tool_hint: "curl -s http://169.254.169.254/latest/meta-data/iam/security-credentials/ (AWS); http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/ (GCP, header Metadata-Flavor: Google); http://169.254.169.254/metadata/instance?api-version=2021-02-01 (Azure)",
            rationale: "A metadata-service reference means the host may be a cloud instance; its role credential is the crown jewel.",
            high_impact: false,
        },
        RecipeStep {
            scope: "cloud",
            id: "iam-enum",
            name: "Enumerate the cloud identity's permissions",
            requires: vec!["cloud-cred"],
            produces: vec!["iam"],
            tool_hint: "enumerate-iam / cloudsplaining / `gcloud auth list` / `az account show`",
            rationale: "Know what the harvested credential can do before trying to escalate with it.",
            high_impact: false,
        },
        RecipeStep {
            scope: "cloud",
            id: "iam-privesc",
            name: "Abuse the IAM misconfiguration to escalate",
            requires: vec!["iam"],
            produces: vec!["cloud-admin"],
            tool_hint: "Pacu / aws iam create-policy+attach / gcloud projects add-iam-policy-binding / az role assignment create",
            rationale: "An over-permissioned principal is the cloud equivalent of a domain-admin path.",
            high_impact: true,
        },
        RecipeStep {
            scope: "cloud",
            id: "storage-enum",
            name: "Enumerate and read cloud storage",
            requires: vec!["cloud-admin"],
            produces: vec!["data"],
            tool_hint: "aws s3 ls / gcloud storage ls / az storage blob list — read-only first, never destroy",
            rationale: "With the escalated principal, map the storage it can read.",
            high_impact: true,
        },

        // ── Container / Kubernetes ──────────────────────────────────────────
        RecipeStep {
            scope: "container",
            id: "runtime-abuse",
            name: "Abuse the exposed container runtime",
            requires: vec!["container"],
            produces: vec!["docker"],
            tool_hint: "docker -H unix:///var/run/docker.sock ps; or curl the kubelet API (10250)",
            rationale: "An exposed docker.sock / kubelet is effectively host root.",
            high_impact: false,
        },
        RecipeStep {
            scope: "container",
            id: "container-escape",
            name: "Escape to the host",
            requires: vec!["docker"],
            produces: vec!["host-escape"],
            tool_hint: "docker -H unix:///var/run/docker.sock run -v /:/mnt --rm -it alpine chroot /mnt",
            rationale: "A privileged runtime mount gives the host filesystem and often host execution.",
            high_impact: true,
        },
        RecipeStep {
            scope: "container",
            id: "k8s-token",
            name: "Use the service-account token against the API server",
            requires: vec!["container"],
            produces: vec!["k8s-cred"],
            tool_hint: "kubectl --token=$(cat /run/secrets/kubernetes.io/serviceaccount/token) --server=https://kubernetes.default.svc get pods",
            rationale: "A mounted SA token may grant cluster-wide read or more.",
            high_impact: false,
        },

        // ── Network / pivot ─────────────────────────────────────────────────
        RecipeStep {
            scope: "network",
            id: "pivot-internal",
            name: "Tunnel to the internal address",
            requires: vec!["internal"],
            produces: vec!["pivot"],
            tool_hint: "chisel client / portproxy / ligolo through the compromised host to the internal subnet",
            rationale: "An internal address is unreachable from the operator box; a tunnel chain gets there.",
            high_impact: false,
        },
        RecipeStep {
            scope: "network",
            id: "service-cve",
            name: "Map the service banner to known CVEs",
            requires: vec!["service"],
            produces: vec!["cve"],
            tool_hint: "searchsploit / nuclei -t cves/ on the fingerprinted version",
            rationale: "A versioned service banner is the input the CVE index needs.",
            high_impact: false,
        },
        RecipeStep {
            scope: "network",
            id: "cve-exploit",
            name: "Exploit the known CVE",
            requires: vec!["cve"],
            produces: vec!["cve-confirmed"],
            tool_hint: "nuclei -t cves/<CVE>.yaml, or reconstruct a PoC (nday_restore) — verify with a canary, never destructive",
            rationale: "A matched CVE is a hypothesis until a PoC reproduces it.",
            high_impact: true,
        },

        // ── Web post-exploitation ───────────────────────────────────────────
        RecipeStep {
            scope: "web",
            id: "rce-post",
            name: "From confirmed RCE, harvest and pivot",
            requires: vec!["rce"],
            produces: vec!["cred", "pivot"],
            tool_hint: "Through the verified shell: read env/DB config, then deploy chisel/portproxy for the next hop",
            rationale: "A confirmed RCE foothold is the start of lateral movement, not the end of the report.",
            high_impact: true,
        },

        // ── Generic vulnerability chaining (any scope, any CWE) ─────────────
        // Receipts for these come from `impact_chain` (a validated finding's
        // CWE), so the follow-ups fire regardless of the surface the weakness
        // was found on.
        RecipeStep {
            scope: "any",
            id: "xss-hijack",
            name: "Chain XSS into session/account takeover",
            requires: vec!["xss"],
            produces: vec!["cookie"],
            tool_hint: "Steal the session cookie / set up a hook via the XSS, then replay as the victim",
            rationale: "An executed XSS is a foothold in a victim's browser, not a popup.",
            high_impact: false,
        },
        RecipeStep {
            scope: "any",
            id: "cookie-reuse",
            name: "Replay a captured session",
            requires: vec!["cookie"],
            produces: vec!["idor", "cred"],
            tool_hint: "Replay the cookie/token against the app as that identity; enumerate what it can reach",
            rationale: "A session is a credential; reuse it to reach authenticated surface.",
            high_impact: false,
        },
        RecipeStep {
            scope: "any",
            id: "sqli-extract",
            name: "Extract data / escalate via SQL injection",
            requires: vec!["sqli"],
            produces: vec!["data", "cred"],
            tool_hint: "sqlmap --dump / union extraction, then auth bypass on the same backend",
            rationale: "SQLi is a data breach and often an auth bypass in one.",
            high_impact: false,
        },
        RecipeStep {
            scope: "any",
            id: "nosqli-extract",
            name: "Abuse the NoSQL injection",
            requires: vec!["nosqli"],
            produces: vec!["data", "cred"],
            tool_hint: "Operator injection ($ne/$gt) and auth bypass against the document store",
            rationale: "NoSQL operator injection leaks documents or bypasses auth.",
            high_impact: false,
        },
        RecipeStep {
            scope: "any",
            id: "ssrf-meta",
            name: "Pivot SSRF to internal services / cloud metadata",
            requires: vec!["ssrf"],
            produces: vec!["internal", "cloud"],
            tool_hint: "Point the SSRF at 169.254.169.254 / internal hosts; read the response",
            rationale: "SSRF turns the server into a pivot into its own network.",
            high_impact: false,
        },
        RecipeStep {
            scope: "any",
            id: "lfi-read",
            name: "Read sensitive files via LFI/path traversal",
            requires: vec!["lfi"],
            produces: vec!["cred", "data"],
            tool_hint: "Read /etc/passwd, env files, DB config, source through the traversal",
            rationale: "File read is credential discovery by another name.",
            high_impact: false,
        },
        RecipeStep {
            scope: "any",
            id: "xxe-chain",
            name: "Chain XXE into file read / SSRF",
            requires: vec!["xxe"],
            produces: vec!["lfi", "ssrf"],
            tool_hint: "External entity to read files or reach internal URLs",
            rationale: "XXE gives file read and SSRF from one parser flaw.",
            high_impact: false,
        },
        RecipeStep {
            scope: "any",
            id: "ssti-rce",
            name: "Turn template injection into RCE",
            requires: vec!["ssti"],
            produces: vec!["rce"],
            tool_hint: "SSTI gadget ({{7*7}} → payload) to execute in the template engine",
            rationale: "Server-side template injection is a code-execution primitive.",
            high_impact: true,
        },
        RecipeStep {
            scope: "any",
            id: "deser-rce",
            name: "Turn deserialisation into RCE",
            requires: vec!["deser"],
            produces: vec!["rce"],
            tool_hint: "ysoserial / the framework's gadget chain against the endpoint",
            rationale: "Insecure deserialisation executes the gadget chain.",
            high_impact: true,
        },
        RecipeStep {
            scope: "any",
            id: "upload-shell",
            name: "Turn file upload into a webshell",
            requires: vec!["upload"],
            produces: vec!["rce"],
            tool_hint: "Upload a benign probe first; confirm execution before a shell",
            rationale: "An unrestricted upload that executes is RCE.",
            high_impact: true,
        },
        RecipeStep {
            scope: "any",
            id: "idor-enum",
            name: "Enumerate other objects via IDOR/BAC",
            requires: vec!["idor"],
            produces: vec!["data"],
            tool_hint: "Walk the object id space and read other tenants' records",
            rationale: "A missing object-level check leaks every id, not one.",
            high_impact: false,
        },
        RecipeStep {
            scope: "any",
            id: "auth-bypass",
            name: "Exploit the authentication gap to reach admin",
            requires: vec!["auth"],
            produces: vec!["admin"],
            tool_hint: "Reach the protected function the auth check missed",
            rationale: "A bypassed authz check grants the protected action.",
            high_impact: false,
        },
        RecipeStep {
            scope: "any",
            id: "csrf-chain",
            name: "Chain CSRF into a state-changing action",
            requires: vec!["csrf"],
            produces: vec!["idor"],
            tool_hint: "Forge the cross-site request for a victim account action",
            rationale: "CSRF is only meaningful as a forced state change.",
            high_impact: false,
        },
        RecipeStep {
            scope: "any",
            id: "redirect-phish",
            name: "Abuse the open redirect",
            requires: vec!["redirect"],
            produces: vec!["cred"],
            tool_hint: "Use the redirect to phish / steal OAuth tokens",
            rationale: "An open redirect launders a link a victim trusts.",
            high_impact: false,
        },
        RecipeStep {
            scope: "any",
            id: "bof-exploit",
            name: "Develop the buffer-overflow exploit",
            requires: vec!["bof"],
            produces: vec!["rce"],
            tool_hint: "Confirm the overwrite, craft the payload, prove control",
            rationale: "A memory-corruption write is the entry to arbitrary code.",
            high_impact: true,
        },
        RecipeStep {
            scope: "any",
            id: "fmt-exploit",
            name: "Develop the format-string exploit",
            requires: vec!["fmt"],
            produces: vec!["rce"],
            tool_hint: "%n arbitrary write to hijack control flow",
            rationale: "A format-string write is an arbitrary write primitive.",
            high_impact: true,
        },
        RecipeStep {
            scope: "any",
            id: "uaf-exploit",
            name: "Exploit the use-after-free",
            requires: vec!["uaf"],
            produces: vec!["rce"],
            tool_hint: "Heap grooming to reclaim the freed object and hijack a vtable/pointer",
            rationale: "A use-after-free is a control-flow hijack primitive.",
            high_impact: true,
        },
        RecipeStep {
            scope: "any",
            id: "cred-reuse",
            name: "Reuse the exposed credential everywhere in scope",
            requires: vec!["cred"],
            produces: vec!["idor", "pivot"],
            tool_hint: "Spray the credential against every in-scope service (ssh/smb/http/cloud)",
            rationale: "Password reuse is the cheapest way one finding becomes many.",
            high_impact: false,
        },
    ]
}

/// Receipt kinds present in a set of fact strings. Reads both `ad:` (AD/host)
/// and `wf:` (wire facts) prefixes.
pub fn receipt_kinds(facts: &[String]) -> BTreeSet<String> {
    let mut out: BTreeSet<String> = BTreeSet::new();
    for f in facts {
        for prefix in ["ad:", "wf:"] {
            if let Some(rest) = f.strip_prefix(prefix) {
                if let Some(kind) = rest.split(':').next() {
                    if !kind.is_empty() {
                        out.insert(kind.to_string());
                    }
                }
            }
        }
    }
    out
}

/// The next `wf:`-gated steps whose prerequisites are satisfied and whose
/// products are not all present yet.
pub fn plan(facts: &[String]) -> Vec<RecipeStep> {
    let have = receipt_kinds(facts);
    recipes()
        .into_iter()
        .filter(|s| s.requires.iter().all(|r| have.contains(*r)))
        .filter(|s| !s.produces.iter().all(|p| have.contains(*p)))
        .collect()
}

/// The runnable steps of [`plan`], restricted to the surfaces an engagement
/// actually enabled.
///
/// [`plan`] gates on *facts*: a step is offered the moment its receipts exist.
/// An engagement plan also decides which surfaces are in play at all — a web
/// playbook has no business being offered a Kubernetes escape because an SSRF
/// happened to leak a cluster hint. `scopes` holds the enabled surface names
/// (`web`, `cloud`, `container`, `network`); an empty list means "no
/// restriction" and behaves exactly like [`plan`], which is what every existing
/// caller gets.
///
/// Steps carrying the `any` scope are weakness-class follow-ups (XSS → session
/// hijack, SQLi → extraction) rather than surface-specific ones, so they stay
/// available whenever any surface is enabled.
pub fn plan_scoped(facts: &[String], scopes: &[String]) -> Vec<RecipeStep> {
    let steps = plan(facts);
    if scopes.is_empty() {
        return steps;
    }
    steps
        .into_iter()
        .filter(|s| s.scope == "any" || scopes.iter().any(|w| w == s.scope))
        .collect()
}

/// Every high-impact step on the named surfaces, regardless of facts.
///
/// [`plan_scoped`] answers "what can run now"; this answers "what will need an
/// operator's explicit allow if this plan ever gets that far", which a
/// compiler has to know *before* the first packet, when no receipt exists yet.
pub fn high_impact_in_scopes(scopes: &[String]) -> Vec<RecipeStep> {
    recipes()
        .into_iter()
        .filter(|s| s.high_impact)
        .filter(|s| scopes.is_empty() || s.scope == "any" || scopes.iter().any(|w| w == s.scope))
        .collect()
}

/// Read the `wf:` wire-fact lines already in a run's exploration graph, so the
/// recipe engine sees the same surface the planner does.
pub fn facts_from_run(workdir: Option<&str>) -> Vec<String> {
    let Some(wd) = workdir else { return Vec::new() };
    let graphs = std::path::Path::new(wd).join("graphs");
    let mut out = Vec::new();
    for (file, pointer) in [
        ("reactive-state.json", "/graph/exploration/nodes"),
        ("dual-graph.json", "/exploration/nodes"),
    ] {
        let Ok(raw) = std::fs::read_to_string(graphs.join(file)) else { continue };
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw) else { continue };
        if let Some(nodes) = v.pointer(pointer).and_then(|x| x.as_array()) {
            out.extend(
                nodes
                    .iter()
                    .filter_map(|n| n.get("content").and_then(|c| c.as_str()))
                    .filter(|c| c.starts_with("wf:"))
                    .map(str::to_string),
            );
        }
    }
    // Facts recorded by the cloud/container classifier live in their own file,
    // exactly as `ad_recipe` keeps `ad-facts.json`.
    if let Ok(raw) = std::fs::read_to_string(graphs.join("wf-facts.json")) {
        if let Ok(list) = serde_json::from_str::<Vec<String>>(&raw) {
            out.extend(list);
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Prompt block with the next fact-gated steps across AD/host + the new scopes.
/// Injected automatically; the operator never has to run a planner by hand.
pub fn prompt_block(workdir: Option<&str>) -> String {
    // AD/host recipes read their own receipts (ad:), already generalized to
    // Linux/Windows privesc by `ad_recipe`.
    let ad = crate::ad_recipe::prompt_block(workdir);

    // Collect `wf:` wire-fact receipts from the same run sources.
    let mut facts = crate::ad_recipe::facts_from_run(workdir);
    facts.extend(facts_from_run(workdir));
    facts.sort();
    facts.dedup();
    let steps = plan(&facts);
    let mut fx = String::new();
    if !steps.is_empty() {
        let rows: Vec<String> = steps
            .iter()
            .take(10)
            .map(|s| {
                format!(
                    "- [{}] {} — {}{} (requires: {})",
                    s.scope,
                    s.id,
                    s.name,
                    if s.high_impact { " [high-impact]" } else { "" },
                    if s.requires.is_empty() { "none".to_string() } else { s.requires.join(",") }
                )
            })
            .collect();
        fx = format!(
            "\n\nNEXT STEPS (automatic, fact-gated; authorized scope only):\n{}\n",
            rows.join("\n")
        );
    }
    format!("{ad}{fx}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(facts: &[&str]) -> Vec<&'static str> {
        let owned: Vec<String> = facts.iter().map(|s| s.to_string()).collect();
        plan(&owned).into_iter().map(|s| s.id).collect()
    }

    #[test]
    fn nothing_is_offered_without_receipts() {
        assert!(ids(&[]).is_empty());
    }

    #[test]
    fn cloud_hint_unlocks_metadata_query() {
        let got = ids(&["wf:cloud:169.254.169.254"]);
        assert!(got.contains(&"imds-query"));
        assert!(!got.contains(&"iam-privesc"));
    }

    #[test]
    fn cloud_cred_unlocks_iam_enum_then_privesc() {
        assert!(ids(&["wf:cloud-cred:role@i"]).contains(&"iam-enum"));
        let got = ids(&["wf:iam:role"]);
        assert!(got.contains(&"iam-privesc"));
        assert!(!got.contains(&"iam-enum"));
    }

    #[test]
    fn container_hint_unlocks_runtime_and_k8s() {
        let got = ids(&["wf:container:docker.sock"]);
        assert!(got.contains(&"runtime-abuse"));
        assert!(got.contains(&"k8s-token"));
        assert!(!got.contains(&"container-escape"));
    }

    #[test]
    fn internal_address_unlocks_pivot() {
        assert!(ids(&["wf:internal:10.0.1.6"]).contains(&"pivot-internal"));
    }

    #[test]
    fn cve_unlocks_exploitation() {
        assert!(ids(&["wf:cve:CVE-2021-44228"]).contains(&"cve-exploit"));
        assert!(ids(&["wf:service:nginx/1.24"]).contains(&"service-cve"));
    }

    #[test]
    fn produced_steps_are_not_offered_again() {
        let got = ids(&["wf:cloud:169.254.169.254", "wf:cloud-cred:role@i"]);
        assert!(!got.contains(&"imds-query"));
        assert!(got.contains(&"iam-enum"));
    }

    #[test]
    fn receipt_kinds_reads_both_prefixes() {
        let f = vec![
            "ad:smbadmin:u@h".to_string(),
            "wf:cloud:x".to_string(),
            "unrelated".to_string(),
        ];
        let k = receipt_kinds(&f);
        assert!(k.contains("smbadmin"));
        assert!(k.contains("cloud"));
        assert!(!k.contains("unrelated"));
    }

    #[test]
    fn any_cwe_class_unlocks_its_follow_up() {
        assert!(ids(&["wf:xss:/search"]).contains(&"xss-hijack"));
        assert!(ids(&["wf:sqli:/login"]).contains(&"sqli-extract"));
        assert!(ids(&["wf:ssrf:/fetch"]).contains(&"ssrf-meta"));
        assert!(ids(&["wf:lfi:/file"]).contains(&"lfi-read"));
        assert!(ids(&["wf:idor:/api/orders/1"]).contains(&"idor-enum"));
        assert!(ids(&["wf:auth:/admin"]).contains(&"auth-bypass"));
        assert!(ids(&["wf:bof:0x41414141"]).contains(&"bof-exploit"));
        assert!(ids(&["wf:fmt:%n"]).contains(&"fmt-exploit"));
    }

    #[test]
    fn plan_scoped_restricts_to_enabled_surfaces() {
        let facts: Vec<String> = ["wf:container:docker.sock", "wf:cloud:169.254.169.254", "wf:xss:/search"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        // No restriction behaves exactly like plan().
        let all: Vec<&str> = plan_scoped(&facts, &[]).into_iter().map(|s| s.id).collect();
        let plain: Vec<&str> = plan(&facts).into_iter().map(|s| s.id).collect();
        assert_eq!(all, plain);
        // Enabling only cloud drops the container steps but keeps the
        // weakness-class follow-ups, which belong to no single surface.
        let cloud: Vec<&str> = plan_scoped(&facts, &["cloud".to_string()]).into_iter().map(|s| s.id).collect();
        assert!(cloud.contains(&"imds-query"));
        assert!(!cloud.contains(&"runtime-abuse"));
        assert!(cloud.contains(&"xss-hijack"));
    }

    #[test]
    fn high_impact_in_scopes_is_fact_free() {
        let cloud: Vec<&str> = high_impact_in_scopes(&["cloud".to_string()]).into_iter().map(|s| s.id).collect();
        assert!(cloud.contains(&"iam-privesc"));
        assert!(cloud.contains(&"storage-enum"));
        assert!(!cloud.contains(&"container-escape"));
        // Nothing low-impact ever appears.
        assert!(!cloud.contains(&"imds-query"));
        // `any` follow-ups come along with whatever surface is enabled.
        assert!(cloud.contains(&"ssti-rce"));
    }

    #[test]
    fn two_stage_chains_connect() {
        // SSTI → rce → post-exploit (rce-post produces cred+pivot).
        let got = ids(&["wf:ssti:{{7*7}}"]);
        assert!(got.contains(&"ssti-rce"));
        let got = ids(&["wf:rce:whoami"]);
        assert!(got.contains(&"rce-post"));
        // XSS → cookie → reuse.
        assert!(ids(&["wf:cookie:SESSIONID=x"]).contains(&"cookie-reuse"));
        // SSRF → cloud → IMDS.
        assert!(ids(&["wf:cloud:169.254.169.254"]).contains(&"imds-query"));
    }
}
