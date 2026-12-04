#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::time::{Duration, Instant};

use reqwest::header::{HeaderMap, HeaderName, HeaderValue, LOCATION, SET_COOKIE};
use reqwest::multipart::{Form, Part};
use reqwest::{Client, Method};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use surface_core::{
    scrub_secrets, EnumGroup, EnumReport, MultipartPart, PlanCase, PlanFile, PolicyConfig,
    ProbeResult, ProfileSpec, RedirectHop, Result, SurfaceError, SECRET_HEADER_NAMES,
};
use url::Url;

const MAX_REDIRECT_HOPS: usize = 10;
const MAX_ENUM_SAMPLE_PATHS: usize = 5;

#[derive(Debug, Clone)]
pub struct ProbeOptions {
    pub allow_post: bool,
    pub timeout_secs: u64,
    pub dry_run: bool,
    pub repeat: usize,
    pub run_variants: bool,
}

impl Default for ProbeOptions {
    fn default() -> Self {
        Self {
            allow_post: false,
            timeout_secs: 30,
            dry_run: false,
            repeat: 1,
            run_variants: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimingStats {
    pub count: usize,
    pub min_ms: u64,
    pub max_ms: u64,
    pub avg_ms: f64,
    pub jitter_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VariantDiff {
    pub case_name: String,
    pub profile: String,
    pub variant: String,
    pub baseline_status: u16,
    pub variant_status: u16,
    pub baseline_body_bytes: usize,
    pub variant_body_bytes: usize,
    pub body_preview: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeRunOutput {
    pub results: Vec<ProbeResult>,
    pub total_requests: usize,
    pub seeded_vars: BTreeMap<String, String>,
    #[serde(default)]
    pub timing_stats: BTreeMap<String, TimingStats>,
    #[serde(default)]
    pub variant_diffs: Vec<VariantDiff>,
}

#[derive(Debug, Clone)]
enum RequestBody {
    None,
    Raw {
        bytes: Vec<u8>,
        infer_json_ct: bool,
    },
    Json(Value),
    Multipart(Vec<MultipartPart>),
}

impl RequestBody {
    fn describe_for_dry_run(&self) -> Result<String> {
        match self {
            RequestBody::None => Ok(String::new()),
            RequestBody::Raw { bytes, .. } => Ok(String::from_utf8_lossy(bytes).into_owned()),
            RequestBody::Json(v) => {
                serde_json::to_string(v).map_err(SurfaceError::Json)
            }
            RequestBody::Multipart(parts) => {
                let mut lines = Vec::with_capacity(parts.len());
                for p in parts {
                    if let Some(path) = &p.path {
                        let bytes = std::fs::read(path)?;
                        lines.push(format!(
                            "part name={} file={} bytes={} content_type={}",
                            p.name,
                            p.filename.as_deref().unwrap_or(path.as_str()),
                            bytes.len(),
                            p.content_type.as_deref().unwrap_or("application/octet-stream")
                        ));
                    } else {
                        let val = p.value.as_deref().unwrap_or("");
                        lines.push(format!("part name={} value={}", p.name, val));
                    }
                }
                Ok(lines.join("\n"))
            }
        }
    }

    fn as_json_value(&self) -> Option<&Value> {
        match self {
            RequestBody::Json(v) => Some(v),
            _ => None,
        }
    }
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

fn build_multipart_form(parts: &[MultipartPart]) -> Result<Form> {
    let mut form = Form::new();
    for p in parts {
        let mut part = if let Some(path) = &p.path {
            let bytes = std::fs::read(path)?;
            let mut mp = Part::bytes(bytes);
            let fname = p.filename.clone().or_else(|| {
                Path::new(path)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .map(|s| s.to_string())
            });
            if let Some(f) = fname {
                mp = mp.file_name(f);
            }
            mp
        } else {
            let text = p.value.clone().unwrap_or_default();
            let mut mp = Part::text(text);
            if let Some(f) = &p.filename {
                mp = mp.file_name(f.clone());
            }
            mp
        };

        if let Some(ct) = &p.content_type {
            part = part
                .mime_str(ct)
                .map_err(|e| SurfaceError::Policy(format!("invalid multipart content_type '{ct}': {e}")))?;
        }
        form = form.part(p.name.clone(), part);
    }
    Ok(form)
}

async fn send_with_redirects(
    state: &mut ExecState,
    policy: &PolicyConfig,
    method_str: &str,
    initial_url: Url,
    headers: &BTreeMap<String, String>,
    body: &RequestBody,
) -> Result<RawResponse> {
    let start = Instant::now();
    let mut current_url = initial_url;
    let mut current_method = Method::from_bytes(method_str.as_bytes())
        .map_err(|e| SurfaceError::BlockedMethod(format!("invalid HTTP method {method_str}: {e}")))?;
    let mut current_body = body.clone();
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
        match &current_body {
            RequestBody::None => {}
            RequestBody::Raw {
                bytes,
                infer_json_ct,
            } => {
                if *infer_json_ct && !header_map.contains_key(reqwest::header::CONTENT_TYPE) {
                    if let Ok(s) = std::str::from_utf8(bytes) {
                        let trimmed = s.trim_start();
                        if trimmed.starts_with('{') || trimmed.starts_with('[') {
                            req = req.header(reqwest::header::CONTENT_TYPE, "application/json");
                        }
                    }
                }
                req = req.body(bytes.clone());
            }
            RequestBody::Json(val) => {
                req = req.json(val);
            }
            RequestBody::Multipart(parts) => {
                let form = build_multipart_form(parts)?;
                req = req.multipart(form);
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
                    current_body = RequestBody::None;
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

fn apply_extractions(
    body_json: Option<&Value>,
    extract: &BTreeMap<String, String>,
    profile_name: &str,
    seeded_vars: &mut BTreeMap<String, String>,
) {
    let Some(json_val) = body_json else {
        return;
    };
    for (var_name, dot_path) in extract {
        if let Some(extracted) = extract_dot_path(json_val, dot_path) {
            if let Some(s) = value_to_var_string(extracted) {
                seeded_vars.insert(format!("{profile_name}.{var_name}"), s.clone());
                if !var_name.contains('.') {
                    seeded_vars.insert(var_name.clone(), s);
                }
            }
        }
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

fn resolve_request_body(case: &PlanCase, vars: &BTreeMap<String, String>) -> Result<RequestBody> {
    if !case.multipart.is_empty() {
        let expanded_parts = case
            .multipart
            .iter()
            .map(|p| MultipartPart {
                name: expand_template(&p.name, vars),
                path: p.path.as_ref().map(|s| expand_template(s, vars)),
                value: p.value.as_ref().map(|s| expand_template(s, vars)),
                filename: p.filename.as_ref().map(|s| expand_template(s, vars)),
                content_type: p.content_type.as_ref().map(|s| expand_template(s, vars)),
            })
            .collect();
        return Ok(RequestBody::Multipart(expanded_parts));
    }

    if let Some(path) = &case.body_file {
        let expanded_path = expand_template(path, vars);
        let bytes = std::fs::read(&expanded_path)?;
        return Ok(RequestBody::Raw {
            bytes,
            infer_json_ct: false,
        });
    }

    if let Some(raw) = &case.body_raw {
        let expanded = expand_template(raw, vars);
        return Ok(RequestBody::Raw {
            bytes: expanded.into_bytes(),
            infer_json_ct: false,
        });
    }

    if let Some(json_val) = &case.body_json {
        return Ok(RequestBody::Json(expand_json(json_val, vars)));
    }

    if let Some(body_val) = &case.body {
        let expanded = expand_json(body_val, vars);
        return match expanded {
            Value::String(s) => Ok(RequestBody::Raw {
                bytes: s.into_bytes(),
                infer_json_ct: true,
            }),
            other => Ok(RequestBody::Json(other)),
        };
    }

    Ok(RequestBody::None)
}

fn is_secret_header(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    SECRET_HEADER_NAMES.iter().any(|s| *s == lower)
}

fn format_dry_run_preview(
    method: &str,
    url: &Url,
    headers: &BTreeMap<String, String>,
    body: &RequestBody,
    scrub_pii: bool,
) -> Result<String> {
    let mut out = format!("{} {}\n", method, url);
    for (k, v) in headers {
        if !is_secret_header(k) {
            out.push_str(&format!("{k}: {v}\n"));
        }
    }
    let body_str = body.describe_for_dry_run()?;
    if !body_str.is_empty() {
        out.push('\n');
        out.push_str(&body_str);
    }
    if scrub_pii {
        Ok(scrub_secrets(&out))
    } else {
        Ok(out)
    }
}

fn generate_json_variants(base: &Value) -> Vec<(String, Value)> {
    let mut variants = Vec::new();
    let Value::Object(map) = base else {
        return variants;
    };

    for (key, val) in map {
        // 1. Missing field
        let mut without = map.clone();
        without.remove(key);
        variants.push((format!("{key}:missing"), Value::Object(without)));

        // 2. Null / empty
        let mut with_null = map.clone();
        with_null.insert(key.clone(), Value::Null);
        variants.push((format!("{key}:null"), Value::Object(with_null)));

        match val {
            Value::String(_) => {
                // Empty string
                let mut empty = map.clone();
                empty.insert(key.clone(), Value::String(String::new()));
                variants.push((format!("{key}:empty_string"), Value::Object(empty)));

                // Type swap -> number
                let mut as_num = map.clone();
                as_num.insert(key.clone(), Value::Number(serde_json::Number::from(0)));
                variants.push((format!("{key}:type_swap_num"), Value::Object(as_num)));

                // Long string
                let mut long_s = map.clone();
                long_s.insert(key.clone(), Value::String("A".repeat(4096)));
                variants.push((format!("{key}:long_string"), Value::Object(long_s)));

                // Unicode escape / special chars
                let mut uni = map.clone();
                uni.insert(key.clone(), Value::String("\u{0000}\u{202E}test\u{FFFD}".into()));
                variants.push((format!("{key}:unicode_escape"), Value::Object(uni)));
            }
            Value::Number(_) => {
                // Type swap -> string
                let mut as_str = map.clone();
                as_str.insert(key.clone(), Value::String("0".into()));
                variants.push((format!("{key}:type_swap_str"), Value::Object(as_str)));

                // Boundary numbers: 0, -1, i64::MAX
                for (label, num) in [
                    ("boundary_zero", 0i64),
                    ("boundary_neg1", -1i64),
                    ("boundary_max", i64::MAX),
                ] {
                    let mut b = map.clone();
                    b.insert(key.clone(), Value::Number(serde_json::Number::from(num)));
                    variants.push((format!("{key}:{label}"), Value::Object(b)));
                }
            }
            Value::Bool(b_val) => {
                let mut flipped = map.clone();
                flipped.insert(key.clone(), Value::Bool(!b_val));
                variants.push((format!("{key}:bool_flip"), Value::Object(flipped)));

                let mut as_str = map.clone();
                as_str.insert(key.clone(), Value::String(b_val.to_string()));
                variants.push((format!("{key}:type_swap_str"), Value::Object(as_str)));
            }
            _ => {
                let mut as_str = map.clone();
                as_str.insert(key.clone(), Value::String("type_swap".into()));
                variants.push((format!("{key}:type_swap_str"), Value::Object(as_str)));
            }
        }
    }

    variants
}

fn is_id_like_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    lower == "id"
        || lower == "uuid"
        || lower == "code"
        || lower == "token"
        || key.ends_with("Id")
        || lower.ends_with("_id")
}

fn collect_id_like_fields(val: &Value, out: &mut BTreeMap<String, String>) {
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                if is_id_like_key(k) {
                    if let Some(s) = value_to_var_string(v) {
                        if !s.is_empty() {
                            out.entry(k.clone()).or_insert(s);
                        }
                    }
                }
                collect_id_like_fields(v, out);
            }
        }
        Value::Array(arr) => {
            for item in arr {
                collect_id_like_fields(item, out);
            }
        }
        _ => {}
    }
}

fn replace_in_json(val: &Value, from: &str, to: &str) -> Value {
    match val {
        Value::String(s) => Value::String(s.replace(from, to)),
        Value::Array(arr) => Value::Array(arr.iter().map(|v| replace_in_json(v, from, to)).collect()),
        Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                out.insert(k.clone(), replace_in_json(v, from, to));
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

async fn run_single_request(
    state: &mut ExecState,
    policy: &PolicyConfig,
    opts: &ProbeOptions,
    case_name: &str,
    prof_name: &str,
    method: &str,
    validated_url: Url,
    merged_headers: &BTreeMap<String, String>,
    req_body: &RequestBody,
    timing_stats: &mut BTreeMap<String, TimingStats>,
) -> Result<ProbeResult> {
    if opts.dry_run {
        let preview = format_dry_run_preview(
            method,
            &validated_url,
            merged_headers,
            req_body,
            policy.scrub_pii,
        )?;
        let body_bytes = req_body.describe_for_dry_run()?.len();
        return Ok(ProbeResult {
            case_name: case_name.to_string(),
            profile: prof_name.to_string(),
            method: method.to_string(),
            url: validated_url.to_string(),
            status: 0,
            content_type: String::new(),
            body_bytes,
            elapsed_ms: 0,
            redirects: Vec::new(),
            set_cookie_names: Vec::new(),
            body_preview: preview,
            body_json: None,
            error: String::new(),
        });
    }

    let repeat_count = opts.repeat.max(1);
    let mut elapsed_samples = Vec::with_capacity(repeat_count);
    let mut last_raw: Option<RawResponse> = None;

    for _ in 0..repeat_count {
        let raw = send_with_redirects(
            state,
            policy,
            method,
            validated_url.clone(),
            merged_headers,
            req_body,
        )
        .await?;
        elapsed_samples.push(raw.elapsed_ms);
        last_raw = Some(raw);
    }

    if repeat_count > 1 {
        let min_ms = *elapsed_samples.iter().min().unwrap_or(&0);
        let max_ms = *elapsed_samples.iter().max().unwrap_or(&0);
        let sum: u64 = elapsed_samples.iter().sum();
        let avg_ms = sum as f64 / elapsed_samples.len() as f64;
        timing_stats.insert(
            format!("{case_name}::{prof_name}"),
            TimingStats {
                count: elapsed_samples.len(),
                min_ms,
                max_ms,
                avg_ms,
                jitter_ms: max_ms.saturating_sub(min_ms),
            },
        );
    }

    let raw = last_raw.expect("repeat_count >= 1");
    let body_json = serde_json::from_slice::<Value>(&raw.body).ok();
    let body_preview = make_body_preview(
        &raw.body,
        policy.max_body_preview_bytes,
        policy.scrub_pii,
    );

    Ok(ProbeResult {
        case_name: case_name.to_string(),
        profile: prof_name.to_string(),
        method: method.to_string(),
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
    })
}

pub async fn execute_plan(
    plan: &PlanFile,
    policy: &PolicyConfig,
    opts: &ProbeOptions,
) -> Result<ProbeRunOutput> {
    policy.validate()?;

    let mut state = ExecState::new(opts.timeout_secs)?;
    let mut seeded_vars: BTreeMap<String, String> = BTreeMap::new();
    let mut timing_stats: BTreeMap<String, TimingStats> = BTreeMap::new();
    let mut variant_diffs: Vec<VariantDiff> = Vec::new();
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

        if opts.dry_run {
            continue;
        }

        let raw = send_with_redirects(
            &mut state,
            policy,
            "GET",
            validated_url,
            &merged_headers,
            &RequestBody::None,
        )
        .await?;

        let json_val = serde_json::from_slice::<Value>(&raw.body).ok();
        apply_extractions(json_val.as_ref(), &seed.extract, &seed.profile, &mut seeded_vars);
    }

    // 2. Execute plan cases across profiles.
    let mut results = Vec::new();

    for case in &plan.cases {
        let target_profiles: Vec<String> = if !case.profiles.is_empty() {
            case.profiles.clone()
        } else if !plan.profiles.is_empty() {
            plan.profiles.keys().cloned().collect()
        } else {
            vec!["default".to_string()]
        };

        // Track per-profile extracted ID-like fields & request details for optional `swap_refs`.
        let mut profile_refs: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
        let mut profile_requests: BTreeMap<String, (String, Url, BTreeMap<String, String>, RequestBody)> =
            BTreeMap::new();

        if !case.steps.is_empty() {
            // Multi-step sequential execution per profile.
            for prof_name in &target_profiles {
                let profile_spec = if plan.profiles.is_empty() && prof_name == "default" {
                    &empty_profile
                } else {
                    plan.profiles.get(prof_name).ok_or_else(|| {
                        SurfaceError::Policy(format!(
                            "case '{}' references unknown profile '{}'",
                            case.name, prof_name
                        ))
                    })?
                };

                for step in &case.steps {
                    let step_method = policy.validate_method(&step.method, opts.allow_post)?;
                    let vars = build_var_scope(plan, prof_name, &seeded_vars);
                    let expanded_url = expand_template(&step.url, &vars);
                    let validated_url = policy.validate_url(&expanded_url)?;

                    let mut expanded_headers = BTreeMap::new();
                    for (k, v) in &step.headers {
                        expanded_headers.insert(k.clone(), expand_template(v, &vars));
                    }
                    let merged_headers =
                        policy.merge_headers(&profile_spec.headers, &expanded_headers)?;
                    let req_body = resolve_request_body(step, &vars)?;

                    let step_case_name = if case.name.is_empty() {
                        step.name.clone()
                    } else {
                        format!("{}::{}", case.name, step.name)
                    };

                    let res = run_single_request(
                        &mut state,
                        policy,
                        opts,
                        &step_case_name,
                        prof_name,
                        &step_method,
                        validated_url,
                        &merged_headers,
                        &req_body,
                        &mut timing_stats,
                    )
                    .await?;

                    apply_extractions(
                        res.body_json.as_ref(),
                        &step.extract,
                        prof_name,
                        &mut seeded_vars,
                    );
                    results.push(res);
                }
            }
            continue;
        }

        let method = policy.validate_method(&case.method, opts.allow_post)?;

        for prof_name in &target_profiles {
            let profile_spec = if plan.profiles.is_empty() && prof_name == "default" {
                &empty_profile
            } else {
                plan.profiles.get(prof_name).ok_or_else(|| {
                    SurfaceError::Policy(format!(
                        "case '{}' references unknown profile '{}'",
                        case.name, prof_name
                    ))
                })?
            };

            let vars = build_var_scope(plan, prof_name, &seeded_vars);
            let expanded_url = expand_template(&case.url, &vars);
            let validated_url = policy.validate_url(&expanded_url)?;

            let mut expanded_case_headers = BTreeMap::new();
            for (k, v) in &case.headers {
                expanded_case_headers.insert(k.clone(), expand_template(v, &vars));
            }
            let merged_headers = policy.merge_headers(&profile_spec.headers, &expanded_case_headers)?;
            let req_body = resolve_request_body(case, &vars)?;

            let baseline_res = run_single_request(
                &mut state,
                policy,
                opts,
                &case.name,
                prof_name,
                &method,
                validated_url.clone(),
                &merged_headers,
                &req_body,
                &mut timing_stats,
            )
            .await?;

            apply_extractions(
                baseline_res.body_json.as_ref(),
                &case.extract,
                prof_name,
                &mut seeded_vars,
            );

            if case.swap_refs && !opts.dry_run {
                if let Some(json_val) = baseline_res.body_json.as_ref() {
                    let mut ids = BTreeMap::new();
                    collect_id_like_fields(json_val, &mut ids);
                    if !ids.is_empty() {
                        profile_refs.insert(prof_name.clone(), ids);
                    }
                }
                profile_requests.insert(
                    prof_name.clone(),
                    (
                        method.clone(),
                        validated_url.clone(),
                        merged_headers.clone(),
                        req_body.clone(),
                    ),
                );
            }

            // Input variation matrix on JSON bodies if enabled.
            if (opts.run_variants || case.variants) && !opts.dry_run {
                if let Some(base_json) = req_body.as_json_value() {
                    for (variant_label, variant_json) in generate_json_variants(base_json) {
                        let var_body = RequestBody::Json(variant_json);
                        let raw = send_with_redirects(
                            &mut state,
                            policy,
                            &method,
                            validated_url.clone(),
                            &merged_headers,
                            &var_body,
                        )
                        .await?;

                        if raw.status != baseline_res.status
                            || raw.body.len() != baseline_res.body_bytes
                        {
                            variant_diffs.push(VariantDiff {
                                case_name: case.name.clone(),
                                profile: prof_name.clone(),
                                variant: variant_label,
                                baseline_status: baseline_res.status,
                                variant_status: raw.status,
                                baseline_body_bytes: baseline_res.body_bytes,
                                variant_body_bytes: raw.body.len(),
                                body_preview: make_body_preview(
                                    &raw.body,
                                    policy.max_body_preview_bytes,
                                    policy.scrub_pii,
                                ),
                            });
                        }
                    }
                }
            }

            results.push(baseline_res);
        }

        // Cross-profile ID-reference swapping when `case.swap_refs` is true.
        if case.swap_refs && !opts.dry_run && target_profiles.len() > 1 {
            for (src_prof, src_ids) in &profile_refs {
                for dst_prof in &target_profiles {
                    if dst_prof == src_prof {
                        continue;
                    }
                    let Some((dst_method, dst_url, dst_headers, dst_body)) =
                        profile_requests.get(dst_prof)
                    else {
                        continue;
                    };
                    let dst_ids = profile_refs.get(dst_prof);

                    for (field_name, src_val) in src_ids {
                        let dst_own_val = dst_ids.and_then(|m| m.get(field_name));
                        let mut swapped_url_str = dst_url.to_string();
                        let mut swapped_body = dst_body.clone();
                        let mut changed = false;

                        if let Some(own_val) = dst_own_val {
                            if own_val != src_val {
                                if swapped_url_str.contains(own_val.as_str()) {
                                    swapped_url_str =
                                        swapped_url_str.replace(own_val.as_str(), src_val);
                                    changed = true;
                                }
                                if let RequestBody::Json(ref jv) = swapped_body {
                                    let replaced = replace_in_json(jv, own_val, src_val);
                                    if &replaced != jv {
                                        swapped_body = RequestBody::Json(replaced);
                                        changed = true;
                                    }
                                }
                            }
                        }

                        if !changed {
                            // Append as query param to probe reference handling if not already present.
                            let sep = if swapped_url_str.contains('?') { '&' } else { '?' };
                            swapped_url_str.push_str(&format!("{sep}{field_name}={src_val}"));
                        }

                        let validated_swapped_url = policy.validate_url(&swapped_url_str)?;
                        let swap_case_name = format!(
                            "{}::swap_ref({}->{}:{})",
                            case.name, src_prof, dst_prof, field_name
                        );
                        let res = run_single_request(
                            &mut state,
                            policy,
                            opts,
                            &swap_case_name,
                            dst_prof,
                            dst_method,
                            validated_swapped_url,
                            dst_headers,
                            &swapped_body,
                            &mut timing_stats,
                        )
                        .await?;
                        results.push(res);
                    }
                }
            }
        }
    }

    Ok(ProbeRunOutput {
        results,
        total_requests: state.total_requests,
        seeded_vars,
        timing_stats,
        variant_diffs,
    })
}

pub async fn execute_enum(
    base_url: &str,
    paths: &[String],
    policy: &PolicyConfig,
    opts: &ProbeOptions,
) -> Result<EnumReport> {
    policy.validate()?;
    let method = policy.validate_method("GET", opts.allow_post)?;
    let mut state = ExecState::new(opts.timeout_secs)?;
    let merged_headers = policy.merge_headers(&BTreeMap::new(), &BTreeMap::new())?;

    let trimmed_base = base_url.trim_end_matches('/');
    let mut grouped: BTreeMap<(u16, usize, String), (usize, Vec<String>)> = BTreeMap::new();

    for path in paths {
        let normalized_path = if path.starts_with('/') {
            path.clone()
        } else {
            format!("/{path}")
        };
        let full_url = format!("{trimmed_base}{normalized_path}");
        let validated_url = policy.validate_url(&full_url)?;

        let (status, body_bytes, content_type) = if opts.dry_run {
            (0u16, 0usize, String::new())
        } else {
            let raw = send_with_redirects(
                &mut state,
                policy,
                &method,
                validated_url,
                &merged_headers,
                &RequestBody::None,
            )
            .await?;
            (raw.status, raw.body.len(), raw.content_type)
        };

        let entry = grouped
            .entry((status, body_bytes, content_type))
            .or_insert_with(|| (0, Vec::new()));
        entry.0 += 1;
        if entry.1.len() < MAX_ENUM_SAMPLE_PATHS {
            entry.1.push(normalized_path);
        }
    }

    let groups = grouped
        .into_iter()
        .map(|((status, body_bytes, content_type), (count, sample_paths))| EnumGroup {
            status,
            body_bytes,
            content_type,
            count,
            sample_paths,
        })
        .collect();

    Ok(EnumReport {
        base_url: base_url.to_string(),
        total_requests: state.total_requests,
        groups,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use surface_core::{PlanCase, SeedStep};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn base_case(name: &str, method: &str, url: String) -> PlanCase {
        PlanCase {
            name: name.into(),
            method: method.into(),
            url,
            headers: BTreeMap::new(),
            body: None,
            body_raw: None,
            body_json: None,
            body_file: None,
            multipart: Vec::new(),
            extract: BTreeMap::new(),
            steps: Vec::new(),
            variants: false,
            swap_refs: false,
            profiles: Vec::new(),
            expect_status: BTreeMap::new(),
        }
    }

    async fn spawn_test_server() -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let mut header_end = None;
                    let mut content_length = 0usize;

                    loop {
                        let n = match socket.read(&mut chunk).await {
                            Ok(n) if n > 0 => n,
                            _ => break,
                        };
                        buf.extend_from_slice(&chunk[..n]);
                        if header_end.is_none() {
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                header_end = Some(pos + 4);
                                let hdr_str = String::from_utf8_lossy(&buf[..pos]);
                                for line in hdr_str.lines() {
                                    if let Some((k, v)) = line.split_once(':') {
                                        if k.trim().eq_ignore_ascii_case("content-length") {
                                            content_length = v.trim().parse().unwrap_or(0);
                                        }
                                    }
                                }
                            }
                        }
                        if let Some(he) = header_end {
                            if buf.len() >= he + content_length {
                                break;
                            }
                        }
                    }

                    if buf.is_empty() {
                        return;
                    }

                    let he = header_end.unwrap_or(buf.len());
                    let header_text = String::from_utf8_lossy(&buf[..he]);
                    let req_body = &buf[he..];

                    let mut lines = header_text.lines();
                    let first_line = lines.next().unwrap_or_default();
                    let mut parts = first_line.split_whitespace();
                    let method = parts.next().unwrap_or("GET");
                    let path = parts.next().unwrap_or("/");

                    let mut has_required_header = false;
                    let mut req_content_type = String::new();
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
                            if k.trim().eq_ignore_ascii_case("content-type") {
                                req_content_type = v.trim().to_string();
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
                    } else if method == "POST" && path == "/echo-body" {
                        let echoed = serde_json::json!({
                            "content_type": req_content_type,
                            "raw": String::from_utf8_lossy(req_body),
                        })
                        .to_string();
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            echoed.len(),
                            echoed
                        )
                    } else if method == "GET" && path == "/step1" {
                        let body = r#"{"item":{"id":"item-99"}}"#;
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        )
                    } else if method == "GET" && path == "/items/item-99" {
                        let body = r#"{"id":"item-99","ok":true}"#;
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        )
                    } else if method == "GET" && (path == "/enum/a" || path == "/enum/b") {
                        let body = r#"{"found":true}"#;
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        )
                    } else {
                        let body = "not found";
                        format!(
                            "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        )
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
            max_requests: 100,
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

        let mut cross_case = base_case(
            "cross_org_read",
            "GET",
            format!("{base}/orgs/{{{{member_a.org_id}}}}"),
        );
        cross_case.profiles = vec!["member_a".into(), "member_b".into()];

        let plan = PlanFile {
            profiles: profiles.clone(),
            seeds: vec![SeedStep {
                name: "seed_member_a".into(),
                profile: "member_a".into(),
                url: format!("{base}/me"),
                extract: BTreeMap::from([("org_id".into(), "data.org.id".into())]),
            }],
            cases: vec![cross_case],
        };

        let out = execute_plan(&plan, &policy, &ProbeOptions::default())
            .await
            .unwrap();
        assert_eq!(
            out.seeded_vars.get("member_a.org_id").map(String::as_str),
            Some("org-42")
        );
        assert_eq!(out.results.len(), 2);
        assert_eq!(out.total_requests, 3);
        for res in &out.results {
            assert_eq!(res.status, 200);
            assert_eq!(res.set_cookie_names, vec!["csrf".to_string()]);
            assert!(!res.body_preview.contains("eyJ"));
            assert!(res.body_preview.contains("[REDACTED_JWT]"));
            assert_eq!(
                res.body_json
                    .as_ref()
                    .and_then(|v| v.get("org"))
                    .and_then(|v| v.as_str()),
                Some("org-42")
            );
        }

        // Required headers cannot be overridden
        let mut spoof_profiles = BTreeMap::new();
        spoof_profiles.insert(
            "spoof".into(),
            ProfileSpec {
                headers: BTreeMap::from([("x-qa-origin".into(), "evil".into())]),
                vars: BTreeMap::new(),
            },
        );
        let mut spoof_case = base_case("spoof_header", "GET", format!("{base}/me"));
        spoof_case.profiles = vec!["spoof".into()];
        let spoof_plan = PlanFile {
            profiles: spoof_profiles,
            seeds: vec![],
            cases: vec![spoof_case],
        };
        let err = execute_plan(&spoof_plan, &policy, &ProbeOptions::default())
            .await
            .unwrap_err();
        assert!(err.to_string().contains("required header cannot be overridden"));

        // Redirects to non-allowlisted hosts are blocked
        let mut redirect_case = base_case("evil_redirect", "GET", format!("{base}/redirect-evil"));
        redirect_case.profiles = vec!["member_a".into()];
        let redirect_plan = PlanFile {
            profiles: profiles.clone(),
            seeds: vec![],
            cases: vec![redirect_case],
        };
        let err = execute_plan(&redirect_plan, &policy, &ProbeOptions::default())
            .await
            .unwrap_err();
        assert!(err.to_string().contains("host is not allowlisted"));

        // POST is blocked without allow_post: true and allowed with it
        let mut post_case = base_case("create_item", "POST", format!("{base}/echo"));
        post_case.body = Some(serde_json::json!({"hello": "world"}));
        post_case.profiles = vec!["member_a".into()];
        let post_plan = PlanFile {
            profiles,
            seeds: vec![],
            cases: vec![post_case],
        };
        let err = execute_plan(
            &post_plan,
            &policy,
            &ProbeOptions {
                allow_post: false,
                timeout_secs: 10,
                ..ProbeOptions::default()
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
                ..ProbeOptions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(post_out.results.len(), 1);
        assert_eq!(post_out.results[0].status, 201);
    }

    #[tokio::test]
    async fn e2e_body_raw_vs_body_json_body_file_and_multipart() {
        let base = spawn_test_server().await;
        let policy = loopback_policy();
        let opts = ProbeOptions {
            allow_post: true,
            ..ProbeOptions::default()
        };

        // 1. body_raw sent byte-for-byte
        let mut raw_case = base_case("raw_post", "POST", format!("{base}/echo-body"));
        raw_case.body_raw = Some("raw-bytes=1&b=2".into());
        raw_case
            .headers
            .insert("Content-Type".into(), "text/plain".into());

        // 2. body_json serialized as JSON
        let mut json_case = base_case("json_post", "POST", format!("{base}/echo-body"));
        json_case.body_json = Some(serde_json::json!({"k": "v", "n": 7}));

        // 3. body_file reads from disk
        let tmp_dir = std::env::temp_dir();
        let payload_path = tmp_dir.join(format!("surface_probe_body_{}.bin", std::process::id()));
        std::fs::write(&payload_path, b"FILE_PAYLOAD_XYZ").unwrap();
        let mut file_case = base_case("file_post", "POST", format!("{base}/echo-body"));
        file_case.body_file = Some(payload_path.to_string_lossy().into_owned());

        // 4. multipart form
        let mut mp_case = base_case("mp_post", "POST", format!("{base}/echo-body"));
        mp_case.multipart = vec![
            MultipartPart {
                name: "field1".into(),
                path: None,
                value: Some("hello_mp".into()),
                filename: None,
                content_type: None,
            },
            MultipartPart {
                name: "upload".into(),
                path: Some(payload_path.to_string_lossy().into_owned()),
                value: None,
                filename: Some("test.txt".into()),
                content_type: Some("text/plain".into()),
            },
        ];

        let plan = PlanFile {
            profiles: BTreeMap::new(),
            seeds: vec![],
            cases: vec![raw_case, json_case, file_case, mp_case],
        };

        let out = execute_plan(&plan, &policy, &opts).await.unwrap();
        let _ = std::fs::remove_file(&payload_path);

        assert_eq!(out.results.len(), 4);

        let r0 = out.results[0].body_json.as_ref().unwrap();
        assert_eq!(r0["raw"].as_str(), Some("raw-bytes=1&b=2"));
        assert_eq!(r0["content_type"].as_str(), Some("text/plain"));

        let r1 = out.results[1].body_json.as_ref().unwrap();
        assert!(r1["content_type"]
            .as_str()
            .unwrap()
            .contains("application/json"));
        let parsed_r1: Value = serde_json::from_str(r1["raw"].as_str().unwrap()).unwrap();
        assert_eq!(parsed_r1, serde_json::json!({"k": "v", "n": 7}));

        let r2 = out.results[2].body_json.as_ref().unwrap();
        assert_eq!(r2["raw"].as_str(), Some("FILE_PAYLOAD_XYZ"));

        let r3 = out.results[3].body_json.as_ref().unwrap();
        assert!(r3["content_type"]
            .as_str()
            .unwrap()
            .starts_with("multipart/form-data"));
        let raw_mp = r3["raw"].as_str().unwrap();
        assert!(raw_mp.contains("hello_mp"));
        assert!(raw_mp.contains("FILE_PAYLOAD_XYZ"));
        assert!(raw_mp.contains("test.txt"));
    }

    #[tokio::test]
    async fn e2e_dry_run_sends_zero_requests_and_omits_secrets() {
        let base = spawn_test_server().await;
        let policy = loopback_policy();

        let mut profiles = BTreeMap::new();
        profiles.insert(
            "user".into(),
            ProfileSpec {
                headers: BTreeMap::from([
                    ("Authorization".into(), "Bearer super-secret-token".into()),
                    ("X-Custom".into(), "visible".into()),
                ]),
                vars: BTreeMap::new(),
            },
        );

        let mut case = base_case("dry_post", "POST", format!("{base}/echo-body"));
        case.body_raw = Some("exact-dry-body".into());
        case.profiles = vec!["user".into()];

        let plan = PlanFile {
            profiles,
            seeds: vec![],
            cases: vec![case],
        };

        let out = execute_plan(
            &plan,
            &policy,
            &ProbeOptions {
                allow_post: true,
                dry_run: true,
                ..ProbeOptions::default()
            },
        )
        .await
        .unwrap();

        assert_eq!(out.total_requests, 0);
        assert_eq!(out.results.len(), 1);
        assert_eq!(out.results[0].status, 0);
        let preview = &out.results[0].body_preview;
        assert!(preview.contains("POST http://127.0.0.1:"));
        assert!(preview.contains("X-Custom: visible"));
        assert!(preview.contains("X-QA-Origin: mashbox-surface"));
        assert!(!preview.contains("super-secret-token"));
        assert!(!preview.contains("Authorization"));
        assert!(preview.contains("exact-dry-body"));
    }

    #[tokio::test]
    async fn e2e_execute_enum_groups_by_status_len_and_ct() {
        let base = spawn_test_server().await;
        let policy = loopback_policy();

        let paths = vec![
            "/enum/a".into(),
            "/enum/b".into(),
            "/missing/1".into(),
            "/missing/2".into(),
            "/missing/3".into(),
            "/missing/4".into(),
            "/missing/5".into(),
            "/missing/6".into(),
        ];

        let report = execute_enum(&base, &paths, &policy, &ProbeOptions::default())
            .await
            .unwrap();
        assert_eq!(report.total_requests, 8);
        assert_eq!(report.groups.len(), 2);

        let ok_group = report.groups.iter().find(|g| g.status == 200).unwrap();
        assert_eq!(ok_group.count, 2);
        assert_eq!(ok_group.sample_paths.len(), 2);

        let nf_group = report.groups.iter().find(|g| g.status == 404).unwrap();
        assert_eq!(nf_group.count, 6);
        assert_eq!(nf_group.sample_paths.len(), 5);
    }

    #[tokio::test]
    async fn e2e_multistep_extract_and_repeat_timing_stats() {
        let base = spawn_test_server().await;
        let policy = loopback_policy();

        let mut step1 = base_case("fetch_id", "GET", format!("{base}/step1"));
        step1
            .extract
            .insert("item_id".into(), "item.id".into());

        let step2 = base_case(
            "fetch_item",
            "GET",
            format!("{base}/items/{{{{item_id}}}}"),
        );

        let mut chain_case = base_case("chain", "GET", format!("{base}/step1"));
        chain_case.steps = vec![step1, step2];

        let plan = PlanFile {
            profiles: BTreeMap::new(),
            seeds: vec![],
            cases: vec![chain_case],
        };

        let out = execute_plan(
            &plan,
            &policy,
            &ProbeOptions {
                repeat: 2,
                ..ProbeOptions::default()
            },
        )
        .await
        .unwrap();

        assert_eq!(out.results.len(), 2);
        assert_eq!(out.results[0].case_name, "chain::fetch_id");
        assert_eq!(out.results[0].status, 200);
        assert_eq!(out.results[1].case_name, "chain::fetch_item");
        assert_eq!(out.results[1].status, 200);
        assert_eq!(
            out.results[1]
                .body_json
                .as_ref()
                .and_then(|v| v.get("id"))
                .and_then(|v| v.as_str()),
            Some("item-99")
        );
        assert_eq!(out.total_requests, 4); // 2 steps * repeat 2
        assert_eq!(out.timing_stats.len(), 2);
        assert_eq!(
            out.timing_stats
                .get("chain::fetch_item::default")
                .map(|t| t.count),
            Some(2)
        );
    }
}
