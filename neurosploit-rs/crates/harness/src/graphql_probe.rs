//! Deterministic GraphQL security probe.
//!
//! Tests for introspection exposure, field suggestion abuse, batch query
//! DoS potential, debug mode, and common GraphQL misconfigurations.
//! Read-only, non-destructive.

use serde_json::Value;

// ---------------------------------------------------------------------------
// Data structures
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct GraphqlType {
    pub name: String,
    pub fields: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct GraphqlSchema {
    pub types: Vec<GraphqlType>,
    pub mutations: Vec<String>,
    pub subscriptions: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct GraphqlEndpoint {
    pub url: String,
    pub introspection_enabled: bool,
    pub schema: Option<GraphqlSchema>,
    pub batch_enabled: bool,
    pub debug_mode: bool,
    pub sensitive_fields: Vec<String>,
    pub field_suggestions: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct GraphqlFacts {
    pub endpoints: Vec<GraphqlEndpoint>,
    pub loot: Vec<String>,
    pub evidence: String,
}

// ---------------------------------------------------------------------------
// Sensitive field patterns
// ---------------------------------------------------------------------------

const SENSITIVE_NAMES: &[&str] = &[
    "password", "passwd", "secret", "token", "apikey", "api_key", "apitoken",
    "api_token", "accesstoken", "access_token", "refreshtoken", "refresh_token",
    "ssn", "social_security", "credit_card", "creditcard", "card_number",
    "cardnumber", "cvv", "cvc", "pin", "private_key", "privatekey",
    "secret_key", "secretkey", "auth_token", "authtoken", "session_token",
    "sessiontoken", "jwt", "bearer", "otp", "mfa_secret", "totp_secret",
];

// ---------------------------------------------------------------------------
// Command builders
// ---------------------------------------------------------------------------

pub fn introspection_command(url: &str) -> String {
    let query = r#"{"query":"{ __schema { types { name fields { name } } } }"}"#;
    format!(
        "curl -s -X POST -H 'Content-Type: application/json' -d '{}' '{}'",
        query, url
    )
}

pub fn introspection_full_command(url: &str) -> String {
    let query = r#"{"query":"{ __schema { queryType { name } mutationType { name } subscriptionType { name } types { kind name description fields(includeDeprecated: true) { name description args { name type { name kind ofType { name kind } } } type { name kind ofType { name kind } } isDeprecated deprecationReason } inputFields { name type { name kind ofType { name kind } } } enumValues { name } possibleTypes { name } } directives { name description locations args { name type { name kind ofType { name kind } } } } } }"}"#;
    format!(
        "curl -s -X POST -H 'Content-Type: application/json' -d '{}' '{}'",
        query, url
    )
}

pub fn field_suggestion_command(url: &str, type_name: &str) -> String {
    let query = format!(
        r#"{{"query":"{{ {}__typo_field }}"}}"#,
        type_name
    );
    format!(
        "curl -s -X POST -H 'Content-Type: application/json' -d '{}' '{}'",
        query, url
    )
}

pub fn batch_test_command(url: &str) -> String {
    format!(
        r#"curl -s -X POST -H 'Content-Type: application/json' -d '[{{"query":"{{__typename}}"}},{{"query":"{{__typename}}"}}]' '{}'"#,
        url
    )
}

pub fn debug_mode_command(url: &str) -> String {
    let query = r#"{"query":"{ __INVALID_QUERY_FOR_DEBUG_CHECK }"}"#;
    format!(
        "curl -s -X POST -H 'Content-Type: application/json' -H 'X-Debug: 1' -H 'X-Request-Type: debug' -d '{}' '{}'",
        query, url
    )
}

pub fn mutation_list_command(url: &str) -> String {
    let query = r#"{"query":"{ __schema { mutationType { fields { name description args { name type { name kind } } } } } }"}"#;
    format!(
        "curl -s -X POST -H 'Content-Type: application/json' -d '{}' '{}'",
        query, url
    )
}

// ---------------------------------------------------------------------------
// Parsers
// ---------------------------------------------------------------------------

pub fn detect_graphql_endpoint(response: &str) -> bool {
    let Ok(val) = serde_json::from_str::<Value>(response) else { return false };
    val.get("data").is_some() || val.get("errors").is_some()
}

pub fn parse_introspection(response: &str) -> Option<GraphqlSchema> {
    let val: Value = serde_json::from_str(response).ok()?;
    let schema = val.get("data")?.get("__schema")?;

    let mut types = Vec::new();
    if let Some(arr) = schema.get("types").and_then(|t| t.as_array()) {
        for t in arr {
            let name = t.get("name").and_then(|n| n.as_str()).unwrap_or("").to_string();
            if name.starts_with("__") {
                continue;
            }
            let fields: Vec<String> = t.get("fields")
                .and_then(|f| f.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|f| f.get("name").and_then(|n| n.as_str()).map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            types.push(GraphqlType { name, fields });
        }
    }

    let mutations = schema.get("mutationType")
        .and_then(|mt| mt.get("fields"))
        .and_then(|f| f.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|f| f.get("name").and_then(|n| n.as_str()).map(String::from))
                .collect()
        })
        .unwrap_or_default();

    let subscriptions = schema.get("subscriptionType")
        .and_then(|st| st.get("fields"))
        .and_then(|f| f.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|f| f.get("name").and_then(|n| n.as_str()).map(String::from))
                .collect()
        })
        .unwrap_or_default();

    Some(GraphqlSchema { types, mutations, subscriptions })
}

pub fn parse_field_suggestions(response: &str) -> Vec<String> {
    let mut suggestions = Vec::new();
    let Ok(val) = serde_json::from_str::<Value>(response) else { return suggestions };
    let Some(errors) = val.get("errors").and_then(|e| e.as_array()) else { return suggestions };

    for err in errors {
        let msg = err.get("message").and_then(|m| m.as_str()).unwrap_or("");
        // "Did you mean" pattern from graphql-js error messages
        for pattern in &["Did you mean", "did you mean", "Perhaps you meant"] {
            if let Some(pos) = msg.find(pattern) {
                let after = &msg[pos..];
                // Extract quoted field names: "fieldName", 'fieldName', or `fieldName`
                let mut chars = after.chars().peekable();
                while let Some(ch) = chars.next() {
                    if ch == '"' || ch == '\'' || ch == '`' {
                        let close = ch;
                        let name: String = chars.by_ref().take_while(|&c| c != close).collect();
                        if !name.is_empty() && name.len() < 100 {
                            suggestions.push(name);
                        }
                    }
                }
            }
        }
    }
    suggestions.sort();
    suggestions.dedup();
    suggestions
}

pub fn find_sensitive_fields(schema: &GraphqlSchema) -> Vec<String> {
    let mut found = Vec::new();
    for t in &schema.types {
        for f in &t.fields {
            let lower = f.to_lowercase();
            for sensitive in SENSITIVE_NAMES {
                if lower == *sensitive || lower.contains(sensitive) {
                    found.push(format!("{}.{}", t.name, f));
                    break;
                }
            }
        }
    }
    found.sort();
    found.dedup();
    found
}

pub fn find_mutations(schema: &GraphqlSchema) -> Vec<String> {
    schema.mutations.clone()
}

// ---------------------------------------------------------------------------
// Main probe
// ---------------------------------------------------------------------------

pub async fn probe_graphql<F, Fut>(urls: &[String], _timeout_secs: u64, runner: F) -> GraphqlFacts
where
    F: Fn(String) -> Fut,
    Fut: std::future::Future<Output = Option<String>>,
{
    let mut facts = GraphqlFacts::default();
    let mut evidence_lines: Vec<String> = Vec::new();

    for url in urls {
        let mut endpoint = GraphqlEndpoint {
            url: url.clone(),
            ..Default::default()
        };

        // 1. Try introspection
        let intro_cmd = introspection_command(url);
        if let Some(resp) = runner(intro_cmd).await {
            if let Some(schema) = parse_introspection(&resp) {
                endpoint.introspection_enabled = true;
                let type_count = schema.types.len();
                let mutation_count = schema.mutations.len();

                let sensitive = find_sensitive_fields(&schema);
                endpoint.sensitive_fields = sensitive.clone();

                facts.loot.push(format!(
                    "graphql:introspection:{} — full schema exposed ({} types, {} mutations)",
                    url, type_count, mutation_count
                ));
                evidence_lines.push(format!(
                    "[introspection] {} — {} types, {} mutations exposed",
                    url, type_count, mutation_count
                ));

                if !sensitive.is_empty() {
                    let field_list = sensitive.join(", ");
                    facts.loot.push(format!(
                        "graphql:sensitive-fields:{} — {} exposed in schema",
                        url, field_list
                    ));
                    evidence_lines.push(format!(
                        "[sensitive] {} — fields: {}",
                        url, field_list
                    ));
                }

                endpoint.schema = Some(schema);
            }
        }

        // 2. If introspection disabled, try field suggestion abuse
        if !endpoint.introspection_enabled {
            let suggest_cmd = field_suggestion_command(url, "Query");
            if let Some(resp) = runner(suggest_cmd).await {
                let suggestions = parse_field_suggestions(&resp);
                if !suggestions.is_empty() {
                    endpoint.field_suggestions = suggestions.clone();
                    let field_list = suggestions.join(", ");
                    facts.loot.push(format!(
                        "graphql:field-suggestions:{} — field suggestions leak schema ({})",
                        url, field_list
                    ));
                    evidence_lines.push(format!(
                        "[suggestions] {} — leaked fields: {}",
                        url, field_list
                    ));
                }
            }
        }

        // 3. Test batch query support
        let batch_cmd = batch_test_command(url);
        if let Some(resp) = runner(batch_cmd).await {
            if let Ok(val) = serde_json::from_str::<Value>(&resp) {
                if val.is_array() {
                    endpoint.batch_enabled = true;
                    facts.loot.push(format!(
                        "graphql:batch-enabled:{} — batch queries allowed (DoS amplification risk)",
                        url
                    ));
                    evidence_lines.push(format!("[batch] {} — batch queries accepted", url));
                }
            }
        }

        // 4. Check for debug mode / verbose errors
        let debug_cmd = debug_mode_command(url);
        if let Some(resp) = runner(debug_cmd).await {
            if let Ok(val) = serde_json::from_str::<Value>(&resp) {
                let has_debug = if let Some(errors) = val.get("errors").and_then(|e| e.as_array()) {
                    errors.iter().any(|e| {
                        let msg = e.get("message").and_then(|m| m.as_str()).unwrap_or("");
                        let has_extensions = e.get("extensions").is_some();
                        let has_stack = msg.contains("stacktrace")
                            || msg.contains("stack trace")
                            || msg.contains("at /")
                            || msg.contains("at \\")
                            || msg.contains("node_modules")
                            || msg.contains(".py:")
                            || msg.contains(".rb:")
                            || msg.contains(".java:");
                        let has_locations = e.get("locations").is_some();
                        has_extensions || has_stack || (has_locations && msg.len() > 200)
                    })
                } else {
                    false
                };

                if has_debug {
                    endpoint.debug_mode = true;
                    facts.loot.push(format!(
                        "graphql:debug-mode:{} — debug/verbose error messages enabled",
                        url
                    ));
                    evidence_lines.push(format!("[debug] {} — verbose errors detected", url));
                }
            }
        }

        facts.endpoints.push(endpoint);
    }

    facts.evidence = evidence_lines.join("\n");
    facts
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_introspection_response() -> String {
        r#"{
            "data": {
                "__schema": {
                    "queryType": { "name": "Query" },
                    "mutationType": {
                        "name": "Mutation",
                        "fields": [
                            { "name": "createUser" },
                            { "name": "deleteUser" },
                            { "name": "updatePassword" }
                        ]
                    },
                    "subscriptionType": null,
                    "types": [
                        {
                            "name": "User",
                            "fields": [
                                { "name": "id" },
                                { "name": "email" },
                                { "name": "password" },
                                { "name": "name" }
                            ]
                        },
                        {
                            "name": "Query",
                            "fields": [
                                { "name": "users" },
                                { "name": "me" }
                            ]
                        },
                        {
                            "name": "__Schema",
                            "fields": [
                                { "name": "types" }
                            ]
                        },
                        {
                            "name": "Token",
                            "fields": [
                                { "name": "accessToken" },
                                { "name": "refreshToken" },
                                { "name": "expiresIn" }
                            ]
                        }
                    ]
                }
            }
        }"#.to_string()
    }

    #[test]
    fn parse_introspection_extracts_types() {
        let schema = parse_introspection(&sample_introspection_response()).unwrap();
        // Should skip __Schema (internal type)
        assert_eq!(schema.types.len(), 3);
        assert_eq!(schema.types[0].name, "User");
        assert!(schema.types[0].fields.contains(&"email".to_string()));
    }

    #[test]
    fn parse_introspection_extracts_mutations() {
        let schema = parse_introspection(&sample_introspection_response()).unwrap();
        assert_eq!(schema.mutations.len(), 3);
        assert!(schema.mutations.contains(&"createUser".to_string()));
        assert!(schema.mutations.contains(&"deleteUser".to_string()));
    }

    #[test]
    fn find_sensitive_fields_detects_password() {
        let schema = parse_introspection(&sample_introspection_response()).unwrap();
        let sensitive = find_sensitive_fields(&schema);
        assert!(sensitive.iter().any(|s| s.contains("password")), "Should detect User.password");
    }

    #[test]
    fn find_sensitive_fields_detects_token() {
        let schema = parse_introspection(&sample_introspection_response()).unwrap();
        let sensitive = find_sensitive_fields(&schema);
        assert!(sensitive.iter().any(|s| s.contains("accessToken") || s.contains("Token")),
            "Should detect Token.accessToken or Token.refreshToken");
    }

    #[test]
    fn parse_field_suggestions_extracts_names() {
        let response = r#"{
            "errors": [
                {
                    "message": "Cannot query field \"Query__typo_field\" on type \"Query\". Did you mean \"users\", \"me\", or \"admin\"?"
                }
            ]
        }"#;
        let suggestions = parse_field_suggestions(response);
        assert!(suggestions.contains(&"users".to_string()));
        assert!(suggestions.contains(&"me".to_string()));
        assert!(suggestions.contains(&"admin".to_string()));
    }

    #[test]
    fn detect_graphql_endpoint_recognizes_data() {
        assert!(detect_graphql_endpoint(r#"{"data":{"__typename":"Query"}}"#));
    }

    #[test]
    fn detect_graphql_endpoint_recognizes_errors() {
        assert!(detect_graphql_endpoint(r#"{"errors":[{"message":"syntax error"}]}"#));
    }

    #[test]
    fn detect_graphql_endpoint_rejects_non_graphql() {
        assert!(!detect_graphql_endpoint("<html>Not Found</html>"));
        assert!(!detect_graphql_endpoint(r#"{"status":"ok"}"#));
        assert!(!detect_graphql_endpoint(""));
    }

    #[test]
    fn introspection_command_builds_correct_curl() {
        let cmd = introspection_command("http://target/graphql");
        assert!(cmd.contains("curl"));
        assert!(cmd.contains("-X POST"));
        assert!(cmd.contains("__schema"));
        assert!(cmd.contains("http://target/graphql"));
    }

    #[test]
    fn batch_test_command_sends_array() {
        let cmd = batch_test_command("http://target/graphql");
        assert!(cmd.contains("[{"));
        assert!(cmd.contains("__typename"));
    }

    #[tokio::test]
    async fn probe_graphql_introspection_enabled_produces_loot() {
        let intro_resp = sample_introspection_response();
        let runner = |cmd: String| {
            let intro_resp = intro_resp.clone();
            async move {
                if cmd.contains("__schema") && !cmd.contains("mutationType { fields") {
                    Some(intro_resp)
                } else if cmd.contains("[{") {
                    // batch test — not an array response
                    Some(r#"{"data":{"__typename":"Query"}}"#.to_string())
                } else if cmd.contains("__INVALID_QUERY") {
                    Some(r#"{"errors":[{"message":"syntax error"}]}"#.to_string())
                } else {
                    None
                }
            }
        };

        let urls = vec!["http://target/graphql".to_string()];
        let facts = probe_graphql(&urls, 30, runner).await;
        assert!(!facts.loot.is_empty());
        assert!(facts.loot.iter().any(|l| l.contains("graphql:introspection")));
        assert!(facts.loot.iter().any(|l| l.contains("graphql:sensitive-fields")));
        assert_eq!(facts.endpoints.len(), 1);
        assert!(facts.endpoints[0].introspection_enabled);
    }

    #[tokio::test]
    async fn probe_graphql_batch_enabled_produces_loot() {
        let runner = |cmd: String| async move {
            if cmd.contains("__schema") {
                // introspection disabled
                Some(r#"{"errors":[{"message":"introspection is disabled"}]}"#.to_string())
            } else if cmd.contains("[{") {
                // batch test — returns array
                Some(r#"[{"data":{"__typename":"Query"}},{"data":{"__typename":"Query"}}]"#.to_string())
            } else if cmd.contains("__typo_field") {
                Some(r#"{"errors":[{"message":"Cannot query field. Did you mean \"users\"?"}]}"#.to_string())
            } else if cmd.contains("__INVALID_QUERY") {
                Some(r#"{"errors":[{"message":"syntax error"}]}"#.to_string())
            } else {
                None
            }
        };

        let urls = vec!["http://target/graphql".to_string()];
        let facts = probe_graphql(&urls, 30, runner).await;
        assert!(facts.loot.iter().any(|l| l.contains("graphql:batch-enabled")));
        assert!(facts.endpoints[0].batch_enabled);
    }

    #[tokio::test]
    async fn probe_graphql_no_introspection_tries_suggestions() {
        let runner = |cmd: String| async move {
            if cmd.contains("__schema") {
                Some(r#"{"errors":[{"message":"introspection is disabled"}]}"#.to_string())
            } else if cmd.contains("__typo_field") {
                Some(r#"{"errors":[{"message":"Cannot query field \"Query__typo_field\" on type \"Query\". Did you mean \"users\", \"admin\"?"}]}"#.to_string())
            } else if cmd.contains("[{") {
                Some(r#"{"data":{"__typename":"Query"}}"#.to_string())
            } else if cmd.contains("__INVALID_QUERY") {
                Some(r#"{"errors":[{"message":"syntax error"}]}"#.to_string())
            } else {
                None
            }
        };

        let urls = vec!["http://target/graphql".to_string()];
        let facts = probe_graphql(&urls, 30, runner).await;
        assert!(!facts.endpoints[0].introspection_enabled);
        assert!(facts.loot.iter().any(|l| l.contains("graphql:field-suggestions")));
        assert!(!facts.endpoints[0].field_suggestions.is_empty());
    }

    #[test]
    fn find_mutations_returns_mutation_names() {
        let schema = parse_introspection(&sample_introspection_response()).unwrap();
        let mutations = find_mutations(&schema);
        assert_eq!(mutations.len(), 3);
        assert!(mutations.contains(&"updatePassword".to_string()));
    }

    #[test]
    fn field_suggestion_command_includes_type_name() {
        let cmd = field_suggestion_command("http://target/graphql", "Query");
        assert!(cmd.contains("Query__typo_field"));
    }

    #[test]
    fn debug_mode_command_includes_debug_headers() {
        let cmd = debug_mode_command("http://target/graphql");
        assert!(cmd.contains("X-Debug"));
    }
}
