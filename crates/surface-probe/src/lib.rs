#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

use reqwest::header::{HeaderMap, HeaderName, HeaderValue, LOCATION, SET_COOKIE};
use reqwest::{Client, Method};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use surface_core::{
    scrub_secrets, PlanFile, PolicyConfig, ProbeResult, ProfileSpec, RedirectHop, Result,
    SurfaceError,
};
use url::Url;

const MAX_REDIRECT_HOPS: usize = 10;

#[derive(Debug, Clone)]
pub struct ProbeOptions {
    pub allow_post: bool,
    pub timeout_secs: u64,
}

impl Default for ProbeOptions {
    fn default() -> Self {
        Self {
            allow_post: false,
            timeout_secs: 30,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeRunOutput {
    pub results: Vec<ProbeResult>,
    pub total_requests: usize,
    pub seeded_vars: BTreeMap<String, String>,
}

struct ExecState {
    client: Client,
    total_requests: usize,
    consecutive_errors: usize,
    last_host_req: HashMap<String, Instant>,
}

impl ExecState {
    fn new(timeout_secs: u64) -> Result<Self> {
        let client = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(timeout_secs.max(1)))
            .build()
            .map_err(|e| SurfaceError::Policy(format!("failed to build HTTP client: {e}")))?;
        Ok(Self {
            client,
            total_requests: 0,
            consecutive_errors: 0,
            last_host_req: HashMap::new(),
        })
    }

    async fn before_request(&mut self, policy: &PolicyConfig, url: &Url) -> Result<()> {
        if self.total_requests >= policy.max_requests {
            return Err(SurfaceError::BudgetExceeded(format!(
                "request budget of {} reached",
                policy.max_requests
            )));
        }

        let host = url
            .host_str()
            .unwrap_or_default()
            .to_ascii_lowercase();
        let min_interval = Duration::from_nanos(1_000_000_000u64 / u64::from(policy.max_rps.max(1)));
        if let Some(last) = self.last_host_req.get(&host) {
            let elapsed = last.elapsed();
            if elapsed < min_interval {
                tokio::time::sleep(min_interval - elapsed).await;
            }
        }
        self.last_host_req.insert(host, Instant::now());
        self.total_requests += 1;
        Ok(())
    }

    fn record_status(&mut self, policy: &PolicyConfig, status: u16) -> Result<()> {
        if status == 429 || (500..=599).contains(&status) {
            self.consecutive_errors += 1;
            if policy.circuit_breaker_threshold > 0
                && self.consecutive_errors >= policy.circuit_breaker_threshold
            {
                return Err(SurfaceError::CircuitBreaker(format!(
                    "{} consecutive 429/5xx responses (last status {status})",
                    self.consecutive_errors
                )));
            }
        } else {
            self.consecutive_errors = 0;
        }
        Ok(())
    }
}

struct RawResponse {
    final_url: String,
    status: u16,
    content_type: String,
    body: Vec<u8>,
    elapsed_ms: u64,
    redirects: Vec<RedirectHop>,
    set_cookie_names: Vec<String>,
}

async fn send_with_redirects(
    state: &mut ExecState,
    policy: &PolicyConfig,
    method_str: &str,
    initial_url: Url,
    headers: &BTreeMap<String, String>,
    body: Option<&Value>,
) -> Result<RawResponse> {
    let start = Instant::now();
    let mut current_url = initial_url;
    let mut current_method = Method::from_bytes(method_str.as_bytes())
        .map_err(|e| SurfaceError::BlockedMethod(format!("invalid HTTP method {method_str}: {e}")))?;
    let mut current_body = body.cloned();
    let mut redirects = Vec::new();
    let mut header_map = HeaderMap::new();
    for (k, v) in headers {
        let name = HeaderName::from_bytes(k.as_bytes())
            .map_err(|e| SurfaceError::Policy(format!("invalid header name {k}: {e}")))?;
        let val = HeaderValue::from_str(v)
            .map_err(|e| SurfaceError::Policy(format!("invalid header value for {k}: {e}")))?;
        header_map.insert(name, val);
    }

    for hop in 0..=MAX_REDIRECT_HOPS {
        state.before_request(policy, &current_url).await?;

        let mut req = state
            .client
            .request(current_method.clone(), current_url.clone())
            .headers(header_map.clone());
        if let Some(ref json_body) = current_body {
            match json_body {
                Value::String(raw_str) => {
                    if !header_map.contains_key(reqwest::header::CONTENT_TYPE) {
                        let trimmed = raw_str.trim_start();
                        if trimmed.starts_with('{') || trimmed.starts_with('[') {
                            req = req.header(reqwest::header::CONTENT_TYPE, "application/json");
                        }
                    }
                    req = req.body(raw_str.clone());
                }
                other => {
                    req = req.json(other);
                }
            }
        }

        let resp = req.send().await.map_err(|e| {
            SurfaceError::Io(std::io::Error::new(
                std::io::ErrorKind::Other,
                format!("HTTP request failed: {e}"),
            ))
        })?;

        let status = resp.status().as_u16();
        state.record_status(policy, status)?;

        let is_redirect = matches!(status, 301 | 302 | 303 | 307 | 308);
        if is_redirect {
            if let Some(loc_val) = resp.headers().get(LOCATION) {
                let loc_str = loc_val
                    .to_str()
                    .map_err(|e| SurfaceError::InvalidUrl(format!("invalid Location header: {e}")))?;
                let next_url = current_url
                    .join(loc_str)
                    .map_err(|e| SurfaceError::InvalidUrl(format!("invalid redirect target: {e}")))?;

                // Re-validate every redirect target against policy so redirects cannot escape the allowlist.
                let validated_next = policy.validate_url(next_url.as_str())?;
                redirects.push(RedirectHop {
                    status,
                    location: validated_next.to_string(),
                });

                if hop == MAX_REDIRECT_HOPS {
                    return Err(SurfaceError::Policy(format!(
                        "redirect chain exceeded {MAX_REDIRECT_HOPS} hops"
                    )));
                }

                if matches!(status, 301 | 302 | 303) {
                    current_method = Method::GET;
                    current_body = None;
                }
                current_url = validated_next;
                continue;
            }
        }

        let content_type = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string();

        let set_cookie_names = extract_set_cookie_names(resp.headers());

        let body_bytes = resp
            .bytes()
            .await
            .map_err(|e| {
                SurfaceError::Io(std::io::Error::new(
                    std::io::ErrorKind::Other,
                    format!("failed reading response body: {e}"),
                ))
            })?
            .to_vec();

        return Ok(RawResponse {
            final_url: current_url.to_string(),
            status,
            content_type,
            body: body_bytes,
            elapsed_ms: start.elapsed().as_millis() as u64,
            redirects,
            set_cookie_names,
        });
    }

    Err(SurfaceError::Policy(format!(
        "redirect chain exceeded {MAX_REDIRECT_HOPS} hops"
    )))
}

fn extract_set_cookie_names(headers: &HeaderMap) -> Vec<String> {
    let mut names = Vec::new();
    for val in headers.get_all(SET_COOKIE) {
        if let Ok(s) = val.to_str() {
            if let Some((name, _)) = s.split_once('=') {
                let trimmed = name.trim();
                if !trimmed.is_empty() {
                    names.push(trimmed.to_string());
                }
            }
        }
    }
    names
}

fn build_var_scope(
    plan: &PlanFile,
    active_profile: &str,
    seeded_vars: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut vars = BTreeMap::new();

    // 1. All profiles' static vars as `profile.var`
    for (pname, pspec) in &plan.profiles {
        for (k, v) in &pspec.vars {
            vars.insert(format!("{pname}.{k}"), v.clone());
        }
    }

    // 2. All seeded vars (`profile.var` and `var`)
    for (k, v) in seeded_vars {
        vars.insert(k.clone(), v.clone());
    }

    // 3. Active profile's own static vars as unqualified `var` and `active_profile.var`
    if let Some(pspec) = plan.profiles.get(active_profile) {
        for (k, v) in &pspec.vars {
            vars.insert(k.clone(), v.clone());
            vars.insert(format!("{active_profile}.{k}"), v.clone());
        }
    }

    vars
}

fn expand_template(input: &str, vars: &BTreeMap<String, String>) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after_open = &rest[start + 2..];
        if let Some(end) = after_open.find("}}") {
            let key = after_open[..end].trim();
            if let Some(val) = vars.get(key) {
                out.push_str(val);
            } else {
                out.push_str("{{");
                out.push_str(&after_open[..end]);
                out.push_str("}}");
            }
            rest = &after_open[end + 2..];
        } else {
            out.push_str("{{");
            rest = after_open;
        }
    }
    out.push_str(rest);
    out
}

fn expand_json(value: &Value, vars: &BTreeMap<String, String>) -> Value {
    match value {
        Value::String(s) => Value::String(expand_template(s, vars)),
        Value::Array(arr) => Value::Array(arr.iter().map(|v| expand_json(v, vars)).collect()),
        Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                out.insert(expand_template(k, vars), expand_json(v, vars));
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

fn extract_dot_path<'a>(root: &'a Value, path: &str) -> Option<&'a Value> {
    let mut cur = root;
    for seg in path.split('.') {
        if seg.is_empty() {
            continue;
        }
        match cur {
            Value::Object(map) => {
                cur = map.get(seg)?;
            }
            Value::Array(arr) => {
                let idx: usize = seg.parse().ok()?;
                cur = arr.get(idx)?;
            }
            _ => return None,
        }
    }
    Some(cur)
}

fn value_to_var_string(val: &Value) -> Option<String> {
    match val {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Null => None,
        other => Some(other.to_string()),
    }
}

fn make_body_preview(bytes: &[u8], max_bytes: usize, scrub_pii: bool) -> String {
    let text = String::from_utf8_lossy(bytes);
    let mut preview = if text.len() <= max_bytes {
        text.into_owned()
    } else {
        let mut end = max_bytes;
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        text[..end].to_string()
    };
    if scrub_pii {
        preview = scrub_secrets(&preview);
    }
    preview
}

pub async fn execute_plan(
    plan: &PlanFile,
    policy: &PolicyConfig,
    opts: &ProbeOptions,
) -> Result<ProbeRunOutput> {
    policy.validate()?;

    let mut state = ExecState::new(opts.timeout_secs)?;
    let mut seeded_vars: BTreeMap<String, String> = BTreeMap::new();
    let empty_profile = ProfileSpec {
        headers: BTreeMap::new(),
        vars: BTreeMap::new(),
    };

    // 1. Execute seeds first (always read-only GET, policy-validated).
    for seed in &plan.seeds {
        let profile_spec = plan.profiles.get(&seed.profile).ok_or_else(|| {
            SurfaceError::Policy(format!(
                "seed '{}' references unknown profile '{}'",
                seed.name, seed.profile
            ))
        })?;

        let vars = build_var_scope(plan, &seed.profile, &seeded_vars);
        let expanded_url = expand_template(&seed.url, &vars);
        let validated_url = policy.validate_url(&expanded_url)?;
        let merged_headers = policy.merge_headers(&profile_spec.headers, &BTreeMap::new())?;

        let raw = send_with_redirects(
            &mut state,
            policy,
            "GET",
            validated_url,
            &merged_headers,
            None,
        )
        .await?;

        if let Ok(json_val) = serde_json::from_slice::<Value>(&raw.body) {
            for (var_name, dot_path) in &seed.extract {
                if let Some(extracted) = extract_dot_path(&json_val, dot_path) {
                    if let Some(s) = value_to_var_string(extracted) {
                        seeded_vars.insert(format!("{}.{var_name}", seed.profile), s.clone());
                        if !var_name.contains('.') {
                            seeded_vars.insert(var_name.clone(), s);
                        }
                    }
                }
            }
        }
    }

    // 2. Execute plan cases across profiles.
    let mut results = Vec::new();

    for case in &plan.cases {
        let method = policy.validate_method(&case.method, opts.allow_post)?;

        let target_profiles: Vec<String> = if !case.profiles.is_empty() {
            case.profiles.clone()
        } else if !plan.profiles.is_empty() {
            plan.profiles.keys().cloned().collect()
        } else {
            vec!["default".to_string()]
        };

        for prof_name in target_profiles {
            let profile_spec = if plan.profiles.is_empty() && prof_name == "default" {
                &empty_profile
            } else {
                plan.profiles.get(&prof_name).ok_or_else(|| {
                    SurfaceError::Policy(format!(
                        "case '{}' references unknown profile '{}'",
                        case.name, prof_name
                    ))
                })?
            };

            let vars = build_var_scope(plan, &prof_name, &seeded_vars);
            let expanded_url = expand_template(&case.url, &vars);
            let validated_url = policy.validate_url(&expanded_url)?;

            let mut expanded_case_headers = BTreeMap::new();
            for (k, v) in &case.headers {
                expanded_case_headers.insert(k.clone(), expand_template(v, &vars));
            }
            let merged_headers = policy.merge_headers(&profile_spec.headers, &expanded_case_headers)?;

            let expanded_body = case.body.as_ref().map(|b| expand_json(b, &vars));

            let raw = send_with_redirects(
                &mut state,
                policy,
                &method,
                validated_url,
                &merged_headers,
                expanded_body.as_ref(),
            )
            .await?;

            let body_json = serde_json::from_slice::<Value>(&raw.body).ok();
            let body_preview = make_body_preview(
                &raw.body,
                policy.max_body_preview_bytes,
                policy.scrub_pii,
            );

            results.push(ProbeResult {
                case_name: case.name.clone(),
                profile: prof_name,
                method: method.clone(),
                url: raw.final_url,
                status: raw.status,
                content_type: raw.content_type,
                body_bytes: raw.body.len(),
                elapsed_ms: raw.elapsed_ms,
                redirects: raw.redirects,
                set_cookie_names: raw.set_cookie_names,
                body_preview,
                body_json,
                error: String::new(),
            });
        }
    }

    Ok(ProbeRunOutput {
        results,
        total_requests: state.total_requests,
        seeded_vars,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use surface_core::{PlanCase, SeedStep};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn spawn_test_server() -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let n = match socket.read(&mut buf).await {
                        Ok(n) if n > 0 => n,
                        _ => return,
                    };
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let mut lines = req.lines();
                    let first_line = lines.next().unwrap_or_default();
                    let mut parts = first_line.split_whitespace();
                    let method = parts.next().unwrap_or("GET");
                    let path = parts.next().unwrap_or("/");

                    let mut has_required_header = false;
                    for line in lines {
                        if line.is_empty() {
                            break;
                        }
                        if let Some((k, v)) = line.split_once(':') {
                            if k.trim().eq_ignore_ascii_case("x-qa-origin")
                                && v.trim() == "mashbox-surface"
                            {
                                has_required_header = true;
                            }
                        }
                    }

                    let response = if !has_required_header {
                        "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: 26\r\nConnection: close\r\n\r\n{\"error\":\"missing header\"}".to_string()
                    } else if method == "GET" && path == "/me" {
                        let body = r#"{"data":{"org":{"id":"org-42"},"user":{"id":"u-1"}}}"#;
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nSet-Cookie: session_id=supersecretvalue; HttpOnly\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        )
                    } else if method == "GET" && path == "/orgs/org-42" {
                        let body = r#"{"org":"org-42","token":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"}"#;
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nSet-Cookie: csrf=abc123; Path=/\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        )
                    } else if method == "GET" && path == "/redirect-evil" {
                        "HTTP/1.1 302 Found\r\nLocation: https://evil.example.com/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                    } else if method == "POST" && path == "/echo" {
                        let body = r#"{"created":true}"#;
                        format!(
                            "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        )
                    } else {
                        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                    };

                    let _ = socket.write_all(response.as_bytes()).await;
                    let _ = socket.shutdown().await;
                });
            }
        });

        format!("http://127.0.0.1:{}", addr.port())
    }

    fn loopback_policy() -> PolicyConfig {
        let mut required_headers = BTreeMap::new();
        required_headers.insert("X-QA-Origin".into(), "mashbox-surface".into());
        PolicyConfig {
            allowed_hosts: vec!["127.0.0.1".into()],
            required_headers,
            max_rps: 100,
            max_requests: 50,
            max_body_preview_bytes: 2048,
            circuit_breaker_threshold: 5,
            scrub_pii: true,
            allow_http_loopback: true,
        }
    }

    #[tokio::test]
    async fn e2e_seeding_headers_scrubbing_redirects_and_post_gate() {
        let base = spawn_test_server().await;
        let policy = loopback_policy();

        // 1. Required header injection + seeding + cross-profile var + JWT scrubbing + cookie names only
        let mut profiles = BTreeMap::new();
        profiles.insert(
            "member_a".into(),
            ProfileSpec {
                headers: BTreeMap::from([("Authorization".into(), "Bearer secret-a".into())]),
                vars: BTreeMap::new(),
            },
        );
        profiles.insert(
            "member_b".into(),
            ProfileSpec {
                headers: BTreeMap::from([("Authorization".into(), "Bearer secret-b".into())]),
                vars: BTreeMap::new(),
            },
        );

        let plan = PlanFile {
            profiles: profiles.clone(),
            seeds: vec![SeedStep {
                name: "seed_member_a".into(),
                profile: "member_a".into(),
                url: format!("{base}/me"),
                extract: BTreeMap::from([("org_id".into(), "data.org.id".into())]),
            }],
            cases: vec![PlanCase {
                name: "cross_org_read".into(),
                method: "GET".into(),
                url: format!("{base}/orgs/{{{{member_a.org_id}}}}"),
                headers: BTreeMap::new(),
                body: None,
                profiles: vec!["member_a".into(), "member_b".into()],
                expect_status: BTreeMap::new(),
            }],
        };

        let out = execute_plan(&plan, &policy, &ProbeOptions::default())
            .await
            .unwrap();
        assert_eq!(out.seeded_vars.get("member_a.org_id").map(String::as_str), Some("org-42"));
        assert_eq!(out.results.len(), 2);
        assert_eq!(out.total_requests, 3); // 1 seed + 2 probes
        for res in &out.results {
            assert_eq!(res.status, 200);
            assert_eq!(res.set_cookie_names, vec!["csrf".to_string()]);
            assert!(!res.body_preview.contains("eyJ"), "JWT should be scrubbed from body_preview");
            assert!(res.body_preview.contains("[REDACTED_JWT]"));
            assert_eq!(
                res.body_json.as_ref().and_then(|v| v.get("org")).and_then(|v| v.as_str()),
                Some("org-42")
            );
        }

        // 2. Required headers cannot be overridden
        let mut spoof_profiles = BTreeMap::new();
        spoof_profiles.insert(
            "spoof".into(),
            ProfileSpec {
                headers: BTreeMap::from([("x-qa-origin".into(), "evil".into())]),
                vars: BTreeMap::new(),
            },
        );
        let spoof_plan = PlanFile {
            profiles: spoof_profiles,
            seeds: vec![],
            cases: vec![PlanCase {
                name: "spoof_header".into(),
                method: "GET".into(),
                url: format!("{base}/me"),
                headers: BTreeMap::new(),
                body: None,
                profiles: vec!["spoof".into()],
                expect_status: BTreeMap::new(),
            }],
        };
        let err = execute_plan(&spoof_plan, &policy, &ProbeOptions::default())
            .await
            .unwrap_err();
        assert!(err.to_string().contains("required header cannot be overridden"));

        // 3. Redirects to non-allowlisted hosts are blocked
        let redirect_plan = PlanFile {
            profiles: profiles.clone(),
            seeds: vec![],
            cases: vec![PlanCase {
                name: "evil_redirect".into(),
                method: "GET".into(),
                url: format!("{base}/redirect-evil"),
                headers: BTreeMap::new(),
                body: None,
                profiles: vec!["member_a".into()],
                expect_status: BTreeMap::new(),
            }],
        };
        let err = execute_plan(&redirect_plan, &policy, &ProbeOptions::default())
            .await
            .unwrap_err();
        assert!(err.to_string().contains("host is not allowlisted"));

        // 4. POST is blocked without allow_post: true and allowed with it
        let post_plan = PlanFile {
            profiles,
            seeds: vec![],
            cases: vec![PlanCase {
                name: "create_item".into(),
                method: "POST".into(),
                url: format!("{base}/echo"),
                headers: BTreeMap::new(),
                body: Some(serde_json::json!({"hello": "world"})),
                profiles: vec!["member_a".into()],
                expect_status: BTreeMap::new(),
            }],
        };
        let err = execute_plan(
            &post_plan,
            &policy,
            &ProbeOptions {
                allow_post: false,
                timeout_secs: 10,
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(err, SurfaceError::BlockedMethod(_)));

        let post_out = execute_plan(
            &post_plan,
            &policy,
            &ProbeOptions {
                allow_post: true,
                timeout_secs: 10,
            },
        )
        .await
        .unwrap();
        assert_eq!(post_out.results.len(), 1);
        assert_eq!(post_out.results[0].status, 201);
    }
}
