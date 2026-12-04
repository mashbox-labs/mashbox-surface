#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use surface_core::{AuthVerdict, BundleSurface, DiscoveredEndpoint, MatrixFinding, ProbeResult, ReconcileReport};

const VOLATILE_KEYS: &[&str] = &[
    "timestamp",
    "created_at",
    "updated_at",
    "request_id",
    "requestId",
    "trace_id",
    "nonce",
    "etag",
];

fn uuid_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b").unwrap()
    })
}

fn iso8601_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})\b")
            .unwrap()
    })
}

fn is_volatile_key(key: &str) -> bool {
    VOLATILE_KEYS.iter().any(|vk| vk.eq_ignore_ascii_case(key))
}

/// Recursively strips volatile keys and replaces UUID / ISO-8601 values so diffs are noise-immune.
pub fn normalize_json(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, v) in map {
                if is_volatile_key(k) {
                    continue;
                }
                out.insert(k.clone(), normalize_json(v));
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(normalize_json).collect()),
        Value::String(s) => {
            let s1 = uuid_regex().replace_all(s, "<UUID>");
            let s2 = iso8601_regex().replace_all(&s1, "<ISO8601>");
            Value::String(s2.into_owned())
        }
        other => other.clone(),
    }
}

fn collect_keys(val: &Value, prefix: &str, out: &mut BTreeSet<String>) {
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                let path = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                out.insert(path.clone());
                collect_keys(v, &path, out);
            }
        }
        Value::Array(items) => {
            if let Some(first) = items.first() {
                let path = if prefix.is_empty() {
                    "[]".to_string()
                } else {
                    format!("{prefix}[]")
                };
                collect_keys(first, &path, out);
            }
        }
        _ => {}
    }
}

fn extract_normalized_json(res: &ProbeResult) -> Option<Value> {
    if let Some(ref v) = res.body_json {
        return Some(normalize_json(v));
    }
    if !res.body_preview.trim().is_empty() {
        if let Ok(parsed) = serde_json::from_str::<Value>(&res.body_preview) {
            return Some(normalize_json(&parsed));
        }
    }
    None
}

fn is_anon_profile(profile: &str) -> bool {
    let lower = profile.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "anon" | "anonymous" | "guest" | "unauth" | "unauthenticated" | "public"
    )
}

fn is_timing_delta(baseline_ms: u64, compared_ms: u64) -> bool {
    baseline_ms > 0 && compared_ms > baseline_ms.saturating_mul(3)
}

/// Compares each case across profiles against `baseline_profile` and classifies auth findings.
pub fn evaluate_auth_matrix(results: &[ProbeResult], baseline_profile: &str) -> Vec<MatrixFinding> {
    let mut by_case: BTreeMap<&str, Vec<&ProbeResult>> = BTreeMap::new();
    for r in results {
        by_case.entry(r.case_name.as_str()).or_default().push(r);
    }

    let mut findings = Vec::new();
    for (case_name, case_results) in by_case {
        let Some(baseline) = case_results.iter().find(|r| r.profile == baseline_profile) else {
            continue;
        };
        let baseline_json = extract_normalized_json(baseline);
        let mut baseline_keys = BTreeSet::new();
        if let Some(ref bj) = baseline_json {
            collect_keys(bj, "", &mut baseline_keys);
        }

        for compared in case_results.iter().filter(|r| r.profile != baseline_profile) {
            if !baseline.error.is_empty()
                || !compared.error.is_empty()
                || baseline.status == 0
                || compared.status == 0
            {
                let detail = if !compared.error.is_empty() {
                    format!("probe error: {}", compared.error)
                } else if !baseline.error.is_empty() {
                    format!("baseline error: {}", baseline.error)
                } else {
                    "missing HTTP status".to_string()
                };
                findings.push(MatrixFinding {
                    case_name: case_name.to_string(),
                    baseline_profile: baseline_profile.to_string(),
                    compared_profile: compared.profile.clone(),
                    verdict: AuthVerdict::Error,
                    baseline_status: baseline.status,
                    compared_status: compared.status,
                    detail,
                    extra_keys: Vec::new(),
                    missing_keys: Vec::new(),
                });
                continue;
            }

            if compared.status == 401 || compared.status == 403 {
                if is_timing_delta(baseline.elapsed_ms, compared.elapsed_ms) {
                    findings.push(MatrixFinding {
                        case_name: case_name.to_string(),
                        baseline_profile: baseline_profile.to_string(),
                        compared_profile: compared.profile.clone(),
                        verdict: AuthVerdict::TimingDelta,
                        baseline_status: baseline.status,
                        compared_status: compared.status,
                        detail: format!(
                            "auth check latency {}ms vs baseline {}ms (>3x)",
                            compared.elapsed_ms, baseline.elapsed_ms
                        ),
                        extra_keys: Vec::new(),
                        missing_keys: Vec::new(),
                    });
                } else {
                    findings.push(MatrixFinding {
                        case_name: case_name.to_string(),
                        baseline_profile: baseline_profile.to_string(),
                        compared_profile: compared.profile.clone(),
                        verdict: AuthVerdict::DeniedClean,
                        baseline_status: baseline.status,
                        compared_status: compared.status,
                        detail: format!("cleanly denied with HTTP {}", compared.status),
                        extra_keys: Vec::new(),
                        missing_keys: Vec::new(),
                    });
                }
                continue;
            }

            if (200..300).contains(&compared.status) {
                let compared_json = extract_normalized_json(compared);
                let mut compared_keys = BTreeSet::new();
                if let Some(ref cj) = compared_json {
                    collect_keys(cj, "", &mut compared_keys);
                }

                let extra_keys: Vec<String> = compared_keys
                    .difference(&baseline_keys)
                    .cloned()
                    .collect();
                let missing_keys: Vec<String> = baseline_keys
                    .difference(&compared_keys)
                    .cloned()
                    .collect();

                let same_body = match (&baseline_json, &compared_json) {
                    (Some(bj), Some(cj)) => bj == cj,
                    _ => !baseline.body_preview.is_empty() && baseline.body_preview == compared.body_preview,
                };

                let (verdict, detail) = if is_anon_profile(&compared.profile) {
                    (
                        AuthVerdict::AuthLeak,
                        format!(
                            "unauthenticated profile {} received HTTP {} (same_body={})",
                            compared.profile, compared.status, same_body
                        ),
                    )
                } else if !extra_keys.is_empty() {
                    (
                        AuthVerdict::PartialFieldLeak,
                        format!(
                            "profile {} exposed {} extra field(s): {}",
                            compared.profile,
                            extra_keys.len(),
                            extra_keys.join(", ")
                        ),
                    )
                } else if same_body && (200..300).contains(&baseline.status) {
                    (
                        AuthVerdict::AuthLeak,
                        format!(
                            "profile {} received identical 2xx payload to baseline {}",
                            compared.profile, baseline_profile
                        ),
                    )
                } else if !missing_keys.is_empty() {
                    (
                        AuthVerdict::SchemaDrift,
                        format!(
                            "profile {} missing {} key(s) vs baseline: {}",
                            compared.profile,
                            missing_keys.len(),
                            missing_keys.join(", ")
                        ),
                    )
                } else if is_timing_delta(baseline.elapsed_ms, compared.elapsed_ms) {
                    (
                        AuthVerdict::TimingDelta,
                        format!(
                            "latency {}ms vs baseline {}ms (>3x)",
                            compared.elapsed_ms, baseline.elapsed_ms
                        ),
                    )
                } else {
                    (
                        AuthVerdict::Ok,
                        format!("HTTP {} with distinct response", compared.status),
                    )
                };

                findings.push(MatrixFinding {
                    case_name: case_name.to_string(),
                    baseline_profile: baseline_profile.to_string(),
                    compared_profile: compared.profile.clone(),
                    verdict,
                    baseline_status: baseline.status,
                    compared_status: compared.status,
                    detail,
                    extra_keys,
                    missing_keys,
                });
                continue;
            }

            let (verdict, detail) = if compared.status >= 500 {
                (
                    AuthVerdict::Error,
                    format!("server error HTTP {}", compared.status),
                )
            } else if is_timing_delta(baseline.elapsed_ms, compared.elapsed_ms) {
                (
                    AuthVerdict::TimingDelta,
                    format!(
                        "latency {}ms vs baseline {}ms (>3x)",
                        compared.elapsed_ms, baseline.elapsed_ms
                    ),
                )
            } else {
                (
                    AuthVerdict::Ok,
                    format!("HTTP {}", compared.status),
                )
            };

            findings.push(MatrixFinding {
                case_name: case_name.to_string(),
                baseline_profile: baseline_profile.to_string(),
                compared_profile: compared.profile.clone(),
                verdict,
                baseline_status: baseline.status,
                compared_status: compared.status,
                detail,
                extra_keys: Vec::new(),
                missing_keys: Vec::new(),
            });
        }
    }

    findings
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SurfaceDiff {
    pub added: Vec<DiscoveredEndpoint>,
    pub removed: Vec<DiscoveredEndpoint>,
    pub new_auth_headers: Vec<String>,
}

fn endpoint_key(ep: &DiscoveredEndpoint) -> (String, String, Option<String>) {
    (
        ep.method.trim().to_ascii_uppercase(),
        ep.path.trim().to_string(),
        ep.operation_name.clone(),
    )
}

pub fn diff_surfaces(old: &BundleSurface, new: &BundleSurface) -> SurfaceDiff {
    let old_keys: BTreeSet<_> = old.endpoints.iter().map(endpoint_key).collect();
    let new_keys: BTreeSet<_> = new.endpoints.iter().map(endpoint_key).collect();

    let added: Vec<DiscoveredEndpoint> = new
        .endpoints
        .iter()
        .filter(|ep| !old_keys.contains(&endpoint_key(ep)))
        .cloned()
        .collect();

    let removed: Vec<DiscoveredEndpoint> = old
        .endpoints
        .iter()
        .filter(|ep| !new_keys.contains(&endpoint_key(ep)))
        .cloned()
        .collect();

    let old_headers: BTreeSet<String> = old
        .auth_header_names
        .iter()
        .map(|h| h.to_ascii_lowercase())
        .collect();
    let mut new_auth_headers: Vec<String> = new
        .auth_header_names
        .iter()
        .filter(|h| !old_headers.contains(&h.to_ascii_lowercase()))
        .cloned()
        .collect();
    new_auth_headers.sort();
    new_auth_headers.dedup();

    SurfaceDiff {
        added,
        removed,
        new_auth_headers,
    }
}

fn normalize_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "/".to_string();
    }

    // Strip scheme + host if a full URL was passed.
    let without_origin = if let Some(idx) = trimmed.find("://") {
        let rest = &trimmed[idx + 3..];
        match rest.find('/') {
            Some(slash) => &rest[slash..],
            None => "/",
        }
    } else {
        trimmed
    };

    // Strip query and fragment.
    let path_only = without_origin
        .split(['?', '#'])
        .next()
        .unwrap_or("/");

    let segments: Vec<&str> = path_only
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();

    if segments.is_empty() {
        return "/".to_string();
    }

    let uuid_re = uuid_regex();
    let normalized: Vec<String> = segments
        .into_iter()
        .map(|seg| {
            if seg.chars().all(|c| c.is_ascii_digit())
                || uuid_re.is_match(seg)
                || (seg.starts_with('{') && seg.ends_with('}'))
                || seg.starts_with(':')
            {
                ":id".to_string()
            } else {
                seg.to_string()
            }
        })
        .collect();

    format!("/{}", normalized.join("/"))
}

/// Reconciles bundle-discovered paths, live observed paths, and OpenAPI paths.
pub fn reconcile(
    bundle: &BundleSurface,
    live_paths: &[String],
    openapi_paths: &[String],
) -> ReconcileReport {
    let bundle_set: BTreeSet<String> = bundle
        .endpoints
        .iter()
        .map(|ep| normalize_path(&ep.path))
        .collect();
    let live_set: BTreeSet<String> = live_paths.iter().map(|p| normalize_path(p)).collect();
    let openapi_set: BTreeSet<String> = openapi_paths.iter().map(|p| normalize_path(p)).collect();

    let bundle_only_shadow: Vec<String> = bundle_set
        .iter()
        .filter(|p| !openapi_set.contains(*p) && !live_set.contains(*p))
        .cloned()
        .collect();

    let openapi_only_ghost: Vec<String> = openapi_set
        .iter()
        .filter(|p| !bundle_set.contains(*p) && !live_set.contains(*p))
        .cloned()
        .collect();

    let live_only_undocumented: Vec<String> = live_set
        .iter()
        .filter(|p| !bundle_set.contains(*p) && !openapi_set.contains(*p))
        .cloned()
        .collect();

    let matched_all: Vec<String> = bundle_set
        .iter()
        .filter(|p| live_set.contains(*p) && openapi_set.contains(*p))
        .cloned()
        .collect();

    ReconcileReport {
        bundle_only_shadow,
        openapi_only_ghost,
        live_only_undocumented,
        matched_all,
    }
}

/// Formats a clean PR-ready Markdown summary of findings, surface diff, and reconcile report.
pub fn format_markdown_summary(
    findings: &[MatrixFinding],
    surface_diff: Option<&SurfaceDiff>,
    reconcile: Option<&ReconcileReport>,
) -> String {
    let mut out = String::new();
    out.push_str("# Surface Security Summary\n\n");

    // Findings section (omit empty placeholder when only rendering a static surface diff or reconcile)
    if !findings.is_empty() || (surface_diff.is_none() && reconcile.is_none()) {
        out.push_str("## Auth Matrix Findings\n\n");
        if findings.is_empty() {
            out.push_str("No matrix findings recorded.\n\n");
        } else {
        let leaks = findings
            .iter()
            .filter(|f| matches!(f.verdict, AuthVerdict::AuthLeak | AuthVerdict::PartialFieldLeak))
            .count();
        let denied = findings
            .iter()
            .filter(|f| f.verdict == AuthVerdict::DeniedClean)
            .count();
        out.push_str(&format!(
            "- **Total checks:** {}\n- **Leaks (Auth / Partial):** {}\n- **Cleanly denied:** {}\n\n",
            findings.len(),
            leaks,
            denied
        ));
        out.push_str("| Case | Baseline | Compared | Status | Verdict | Detail |\n");
        out.push_str("|------|----------|----------|--------|---------|--------|\n");
        for f in findings {
            out.push_str(&format!(
                "| `{}` | `{}` | `{}` | {} -> {} | `{:?}` | {} |\n",
                f.case_name,
                f.baseline_profile,
                f.compared_profile,
                f.baseline_status,
                f.compared_status,
                f.verdict,
                f.detail.replace('|', "\\|")
            ));
        }
            out.push('\n');
        }
    }

    // Surface diff section
    if let Some(diff) = surface_diff {
        out.push_str("## Surface Diff\n\n");
        out.push_str(&format!(
            "- **Added endpoints:** {}\n- **Removed endpoints:** {}\n- **New auth headers:** {}\n\n",
            diff.added.len(),
            diff.removed.len(),
            diff.new_auth_headers.len()
        ));
        if !diff.added.is_empty() {
            out.push_str("### Added\n");
            for ep in &diff.added {
                out.push_str(&format!("- `{} {}`\n", ep.method, ep.path));
            }
            out.push('\n');
        }
        if !diff.removed.is_empty() {
            out.push_str("### Removed\n");
            for ep in &diff.removed {
                out.push_str(&format!("- `{} {}`\n", ep.method, ep.path));
            }
            out.push('\n');
        }
        if !diff.new_auth_headers.is_empty() {
            out.push_str("### New Auth Headers\n");
            for h in &diff.new_auth_headers {
                out.push_str(&format!("- `{h}`\n"));
            }
            out.push('\n');
        }
    }

    // Reconcile section
    if let Some(rec) = reconcile {
        out.push_str("## Reconcile Report\n\n");
        out.push_str(&format!(
            "- **Matched all:** {}\n- **Bundle-only (shadow):** {}\n- **OpenAPI-only (ghost):** {}\n- **Live-only (undocumented):** {}\n\n",
            rec.matched_all.len(),
            rec.bundle_only_shadow.len(),
            rec.openapi_only_ghost.len(),
            rec.live_only_undocumented.len()
        ));
        if !rec.bundle_only_shadow.is_empty() {
            out.push_str("### Bundle-Only (Shadow)\n");
            for p in &rec.bundle_only_shadow {
                out.push_str(&format!("- `{p}`\n"));
            }
            out.push('\n');
        }
        if !rec.openapi_only_ghost.is_empty() {
            out.push_str("### OpenAPI-Only (Ghost)\n");
            for p in &rec.openapi_only_ghost {
                out.push_str(&format!("- `{p}`\n"));
            }
            out.push('\n');
        }
        if !rec.live_only_undocumented.is_empty() {
            out.push_str("### Live-Only (Undocumented)\n");
            for p in &rec.live_only_undocumented {
                out.push_str(&format!("- `{p}`\n"));
            }
            out.push('\n');
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn mk_probe(
        case_name: &str,
        profile: &str,
        status: u16,
        elapsed_ms: u64,
        body_json: Option<Value>,
        error: &str,
    ) -> ProbeResult {
        ProbeResult {
            case_name: case_name.to_string(),
            profile: profile.to_string(),
            method: "GET".to_string(),
            url: "https://api.example.com/v1/resource".to_string(),
            status,
            content_type: "application/json".to_string(),
            body_bytes: 0,
            elapsed_ms,
            redirects: Vec::new(),
            set_cookie_names: Vec::new(),
            body_preview: body_json
                .as_ref()
                .map(|v| v.to_string())
                .unwrap_or_default(),
            body_json,
            error: error.to_string(),
        }
    }

    fn mk_endpoint(method: &str, path: &str) -> DiscoveredEndpoint {
        DiscoveredEndpoint {
            path: path.to_string(),
            method: method.to_string(),
            kind: "rest".to_string(),
            operation_name: None,
            body_keys: Vec::new(),
            auth_headers: Vec::new(),
            source_file: "app.js".to_string(),
            original_source: None,
            confidence: "ast".to_string(),
        }
    }

    fn mk_surface(endpoints: Vec<DiscoveredEndpoint>, headers: Vec<&str>) -> BundleSurface {
        BundleSurface {
            generated_at: serde_json::from_str("\"2026-12-04T00:00:00Z\"").unwrap(),
            files: Vec::new(),
            endpoints,
            urls: Vec::new(),
            auth_header_names: headers.into_iter().map(String::from).collect(),
            remote_chunks: Vec::new(),
        }
    }

    #[test]
    fn normalizes_volatile_keys_uuids_and_iso8601() {
        let input = json!({
            "id": "550e8400-e29b-41d4-a716-446655440000",
            "timestamp": 1700000000,
            "created_at": "2026-12-04T01:23:45Z",
            "updated_at": "2026-12-04T01:23:45.123Z",
            "request_id": "req-1",
            "requestId": "req-2",
            "trace_id": "tr-1",
            "nonce": "abc",
            "etag": "\"v1\"",
            "nested": {
                "seen_at": "2026-12-04T02:00:00+00:00",
                "name": "alice"
            }
        });
        let norm = normalize_json(&input);
        assert_eq!(
            norm,
            json!({
                "id": "<UUID>",
                "nested": {
                    "seen_at": "<ISO8601>",
                    "name": "alice"
                }
            })
        );
    }

    #[test]
    fn evaluates_auth_matrix_verdicts() {
        let results = vec![
            // Case 1: anon denied cleanly
            mk_probe("me", "member_a", 200, 20, Some(json!({"id": 1, "email": "a@x.com"})), ""),
            mk_probe("me", "anon", 401, 15, Some(json!({"error": "unauthorized"})), ""),
            // Case 2: anon auth leak
            mk_probe("secret", "member_a", 200, 20, Some(json!({"secret": "xyz"})), ""),
            mk_probe("secret", "anon", 200, 20, Some(json!({"secret": "xyz"})), ""),
            // Case 3: partial field leak
            mk_probe("profile", "member_a", 200, 20, Some(json!({"id": 1})), ""),
            mk_probe("profile", "member_b", 200, 20, Some(json!({"id": 2, "ssn": "123"})), ""),
            // Case 4: schema drift
            mk_probe("settings", "member_a", 200, 20, Some(json!({"id": 1, "role": "admin"})), ""),
            mk_probe("settings", "member_b", 200, 20, Some(json!({"id": 2})), ""),
            // Case 5: timing delta on auth check
            mk_probe("slow_deny", "member_a", 200, 10, Some(json!({"ok": true})), ""),
            mk_probe("slow_deny", "anon", 403, 100, Some(json!({"error": "forbidden"})), ""),
            // Case 6: ok (distinct 2xx)
            mk_probe("own_data", "member_a", 200, 20, Some(json!({"owner": "a"})), ""),
            mk_probe("own_data", "member_b", 200, 25, Some(json!({"owner": "b"})), ""),
            // Case 7: error
            mk_probe("broken", "member_a", 200, 20, Some(json!({"ok": true})), ""),
            mk_probe("broken", "anon", 0, 10, None, "connection refused"),
        ];

        let findings = evaluate_auth_matrix(&results, "member_a");
        let by_case: BTreeMap<String, &MatrixFinding> = findings
            .iter()
            .map(|f| (f.case_name.clone(), f))
            .collect();

        assert_eq!(by_case["me"].verdict, AuthVerdict::DeniedClean);
        assert_eq!(by_case["secret"].verdict, AuthVerdict::AuthLeak);
        assert_eq!(by_case["profile"].verdict, AuthVerdict::PartialFieldLeak);
        assert_eq!(by_case["profile"].extra_keys, vec!["ssn"]);
        assert_eq!(by_case["settings"].verdict, AuthVerdict::SchemaDrift);
        assert_eq!(by_case["settings"].missing_keys, vec!["role"]);
        assert_eq!(by_case["slow_deny"].verdict, AuthVerdict::TimingDelta);
        assert_eq!(by_case["own_data"].verdict, AuthVerdict::Ok);
        assert_eq!(by_case["broken"].verdict, AuthVerdict::Error);
    }

    #[test]
    fn diffs_surfaces() {
        let old = mk_surface(
            vec![mk_endpoint("GET", "/v1/a"), mk_endpoint("GET", "/v1/old")],
            vec!["Authorization"],
        );
        let new = mk_surface(
            vec![mk_endpoint("GET", "/v1/a"), mk_endpoint("POST", "/v1/new")],
            vec!["authorization", "X-Api-Key"],
        );

        let diff = diff_surfaces(&old, &new);
        assert_eq!(diff.added.len(), 1);
        assert_eq!(diff.added[0].path, "/v1/new");
        assert_eq!(diff.removed.len(), 1);
        assert_eq!(diff.removed[0].path, "/v1/old");
        assert_eq!(diff.new_auth_headers, vec!["X-Api-Key"]);
    }

    #[test]
    fn reconciles_normalized_paths() {
        let bundle = mk_surface(
            vec![
                mk_endpoint("GET", "/v1/users/123"),
                mk_endpoint("GET", "/v1/shadow/550e8400-e29b-41d4-a716-446655440000"),
            ],
            vec![],
        );
        let live = vec![
            "https://api.example.com/v1/users/999?expand=true".to_string(),
            "/v1/undocumented/42".to_string(),
        ];
        let openapi = vec![
            "/v1/users/{userId}".to_string(),
            "/v1/ghost/{id}".to_string(),
        ];

        let report = reconcile(&bundle, &live, &openapi);
        assert_eq!(report.matched_all, vec!["/v1/users/:id"]);
        assert_eq!(report.bundle_only_shadow, vec!["/v1/shadow/:id"]);
        assert_eq!(report.openapi_only_ghost, vec!["/v1/ghost/:id"]);
        assert_eq!(report.live_only_undocumented, vec!["/v1/undocumented/:id"]);
    }

    #[test]
    fn formats_markdown_summary() {
        let findings = vec![MatrixFinding {
            case_name: "secret".into(),
            baseline_profile: "member_a".into(),
            compared_profile: "anon".into(),
            verdict: AuthVerdict::AuthLeak,
            baseline_status: 200,
            compared_status: 200,
            detail: "leaked".into(),
            extra_keys: vec![],
            missing_keys: vec![],
        }];
        let diff = SurfaceDiff {
            added: vec![mk_endpoint("GET", "/v1/new")],
            removed: vec![],
            new_auth_headers: vec!["X-Custom-Auth".into()],
        };
        let rec = ReconcileReport {
            bundle_only_shadow: vec!["/v1/shadow".into()],
            openapi_only_ghost: vec![],
            live_only_undocumented: vec![],
            matched_all: vec!["/v1/users/:id".into()],
        };

        let md = format_markdown_summary(&findings, Some(&diff), Some(&rec));
        assert!(md.contains("# Surface Security Summary"));
        assert!(md.contains("AuthLeak"));
        assert!(md.contains("GET /v1/new"));
        assert!(md.contains("X-Custom-Auth"));
        assert!(md.contains("/v1/shadow"));
    }
}
