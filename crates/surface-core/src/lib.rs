#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;
use std::sync::OnceLock;

use chrono::{DateTime, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use url::Url;

pub const SAFE_METHODS: &[&str] = &["GET", "HEAD", "OPTIONS"];
pub const BLOCKED_METHODS: &[&str] = &["PUT", "PATCH", "DELETE", "CONNECT", "TRACE"];
pub const SECRET_HEADER_NAMES: &[&str] = &[
    "authorization",
    "cookie",
    "proxy-authorization",
    "x-api-key",
    "x-auth-token",
    "x-access-token",
    "token",
    "x-csrf-token",
];

#[derive(Debug, Error)]
pub enum SurfaceError {
    #[error("policy error: {0}")]
    Policy(String),
    #[error("invalid URL: {0}")]
    InvalidUrl(String),
    #[error("method blocked: {0}")]
    BlockedMethod(String),
    #[error("budget exceeded: {0}")]
    BudgetExceeded(String),
    #[error("circuit breaker open: {0}")]
    CircuitBreaker(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, SurfaceError>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyConfig {
    pub allowed_hosts: Vec<String>,
    pub required_headers: BTreeMap<String, String>,
    #[serde(default = "default_max_rps")]
    pub max_rps: u32,
    #[serde(default = "default_max_requests")]
    pub max_requests: usize,
    #[serde(default = "default_max_body_preview_bytes")]
    pub max_body_preview_bytes: usize,
    #[serde(default = "default_circuit_breaker")]
    pub circuit_breaker_threshold: usize,
    #[serde(default = "default_true")]
    pub scrub_pii: bool,
    /// Only for local unit/E2E testing against 127.0.0.1 / localhost.
    #[serde(default)]
    pub allow_http_loopback: bool,
}

fn default_max_rps() -> u32 {
    10
}
fn default_max_requests() -> usize {
    500
}
fn default_max_body_preview_bytes() -> usize {
    4096
}
fn default_circuit_breaker() -> usize {
    5
}
fn default_true() -> bool {
    true
}

impl PolicyConfig {
    pub fn validate(&self) -> Result<()> {
        if self.allowed_hosts.is_empty()
            || self.allowed_hosts.iter().any(|h| h.trim().is_empty())
        {
            return Err(SurfaceError::Policy(
                "policy requires a non-empty allowed_hosts array".into(),
            ));
        }
        if self.required_headers.is_empty()
            || self
                .required_headers
                .iter()
                .any(|(k, v)| k.trim().is_empty() || v.trim().is_empty())
        {
            return Err(SurfaceError::Policy(
                "policy requires a non-empty required_headers object".into(),
            ));
        }
        if self.max_rps == 0 {
            return Err(SurfaceError::Policy("max_rps must be >= 1".into()));
        }
        if self.max_requests == 0 {
            return Err(SurfaceError::Policy("max_requests must be >= 1".into()));
        }
        Ok(())
    }

    pub fn validate_url(&self, raw: &str) -> Result<Url> {
        let parsed = Url::parse(raw).map_err(|e| SurfaceError::InvalidUrl(e.to_string()))?;
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(SurfaceError::Policy(
                "credentials in URLs are not allowed".into(),
            ));
        }
        let host = parsed
            .host_str()
            .ok_or_else(|| SurfaceError::InvalidUrl("missing host".into()))?
            .to_ascii_lowercase();

        let is_loopback = host == "127.0.0.1" || host == "localhost" || host == "::1";
        if parsed.scheme() != "https" {
            if !(self.allow_http_loopback && parsed.scheme() == "http" && is_loopback) {
                return Err(SurfaceError::Policy(format!("HTTPS is required: {raw}")));
            }
        }

        // SSRF guard: block raw private/link-local/metadata IPs unless loopback test mode.
        if let Ok(ip) = host.parse::<IpAddr>() {
            let blocked_ip = match ip {
                IpAddr::V4(v4) => {
                    v4.is_private()
                        || v4.is_link_local()
                        || v4.is_multicast()
                        || v4.is_unspecified()
                        || (v4.is_loopback() && !self.allow_http_loopback)
                }
                IpAddr::V6(v6) => {
                    v6.is_multicast()
                        || v6.is_unspecified()
                        || (v6.is_loopback() && !self.allow_http_loopback)
                }
            };
            if blocked_ip {
                return Err(SurfaceError::Policy(format!(
                    "SSRF guard blocked non-public IP: {host}"
                )));
            }
        }

        let allowed: HashSet<String> = self
            .allowed_hosts
            .iter()
            .map(|h| h.to_ascii_lowercase())
            .collect();
        if !allowed.contains(&host) {
            return Err(SurfaceError::Policy(format!(
                "host is not allowlisted: {host}"
            )));
        }
        Ok(parsed)
    }

    pub fn validate_method(&self, method: &str, allow_post: bool) -> Result<String> {
        let upper = method.trim().to_ascii_uppercase();
        if BLOCKED_METHODS.contains(&upper.as_str()) {
            return Err(SurfaceError::BlockedMethod(format!(
                "method is always blocked: {upper}"
            )));
        }
        if SAFE_METHODS.contains(&upper.as_str()) {
            return Ok(upper);
        }
        if upper == "POST" && allow_post {
            return Ok(upper);
        }
        Err(SurfaceError::BlockedMethod(format!(
            "{upper} is not enabled; only POST can be enabled with --allow-post"
        )))
    }

    pub fn merge_headers(
        &self,
        profile_headers: &BTreeMap<String, String>,
        case_headers: &BTreeMap<String, String>,
    ) -> Result<BTreeMap<String, String>> {
        let mut merged: BTreeMap<String, String> = BTreeMap::new();
        for (k, v) in profile_headers.iter().chain(case_headers.iter()) {
            merged.insert(k.clone(), v.clone());
        }
        for (req_k, req_v) in &self.required_headers {
            let existing = merged
                .keys()
                .find(|k| k.eq_ignore_ascii_case(req_k))
                .cloned();
            if let Some(ex) = existing {
                if merged.get(&ex).map(|s| s.as_str()) != Some(req_v.as_str()) {
                    return Err(SurfaceError::Policy(format!(
                        "required header cannot be overridden: {req_k}"
                    )));
                }
                merged.remove(&ex);
            }
            merged.insert(req_k.clone(), req_v.clone());
        }
        Ok(merged)
    }
}

pub fn scrub_secrets(input: &str) -> String {
    static JWT_RE: OnceLock<Regex> = OnceLock::new();
    static BEARER_RE: OnceLock<Regex> = OnceLock::new();
    static KEY_RE: OnceLock<Regex> = OnceLock::new();

    let jwt = JWT_RE.get_or_init(|| {
        Regex::new(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}").unwrap()
    });
    let bearer = BEARER_RE.get_or_init(|| {
        Regex::new(r"(?i)(Bearer\s+)[A-Za-z0-9._~+/-]{12,}=*").unwrap()
    });
    let key = KEY_RE.get_or_init(|| {
        Regex::new(r"(?i)\b(sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b").unwrap()
    });

    let s = jwt.replace_all(input, "[REDACTED_JWT]");
    let s = bearer.replace_all(&s, "${1}[REDACTED_TOKEN]");
    let s = key.replace_all(&s, "[REDACTED_KEY]");
    s.into_owned()
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiscoveredEndpoint {
    pub path: String,
    pub method: String,
    #[serde(default)]
    pub kind: String, // "rest" | "graphql" | "rpc" | "ws" | "url"
    #[serde(default)]
    pub operation_name: Option<String>,
    #[serde(default)]
    pub body_keys: Vec<String>,
    #[serde(default)]
    pub auth_headers: Vec<String>,
    #[serde(default)]
    pub source_file: String,
    #[serde(default)]
    pub original_source: Option<String>,
    #[serde(default)]
    pub call_site: Option<String>,
    #[serde(default)]
    pub confidence: String, // "ast" | "template" | "regex"
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleSurface {
    pub generated_at: DateTime<Utc>,
    pub files: Vec<FileDigest>,
    pub endpoints: Vec<DiscoveredEndpoint>,
    pub urls: Vec<String>,
    pub auth_header_names: Vec<String>,
    pub remote_chunks: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileDigest {
    pub path: String,
    pub sha256: String,
    pub bytes: usize,
    pub has_sourcemap: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileSpec {
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub vars: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SeedStep {
    pub name: String,
    pub profile: String,
    pub url: String,
    /// Map of `var_name` -> dot-separated JSON path (e.g. "data.user.id").
    pub extract: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MultipartPart {
    pub name: String,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub value: Option<String>,
    #[serde(default)]
    pub filename: Option<String>,
    #[serde(default)]
    pub content_type: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlanCase {
    pub name: String,
    #[serde(default = "default_get")]
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body: Option<serde_json::Value>,
    #[serde(default)]
    pub body_raw: Option<String>,
    #[serde(default)]
    pub body_json: Option<serde_json::Value>,
    #[serde(default)]
    pub body_file: Option<String>,
    #[serde(default)]
    pub multipart: Vec<MultipartPart>,
    #[serde(default)]
    pub extract: BTreeMap<String, String>,
    #[serde(default)]
    pub steps: Vec<PlanCase>,
    #[serde(default)]
    pub variants: bool,
    #[serde(default)]
    pub swap_refs: bool,
    #[serde(default)]
    pub profiles: Vec<String>,
    #[serde(default)]
    pub expect_status: BTreeMap<String, u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnumGroup {
    pub status: u16,
    pub body_bytes: usize,
    pub content_type: String,
    pub count: usize,
    pub sample_paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnumReport {
    pub base_url: String,
    pub total_requests: usize,
    pub groups: Vec<EnumGroup>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffThresholds {
    #[serde(default = "default_len_delta")]
    pub body_length_delta: usize,
    #[serde(default = "default_timing_delta")]
    pub timing_delta_ms: u64,
    #[serde(default)]
    pub volatile_fields: Vec<String>,
}

fn default_len_delta() -> usize {
    64
}
fn default_timing_delta() -> u64 {
    500
}

impl Default for DiffThresholds {
    fn default() -> Self {
        Self {
            body_length_delta: default_len_delta(),
            timing_delta_ms: default_timing_delta(),
            volatile_fields: Vec::new(),
        }
    }
}

fn default_get() -> String {
    "GET".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlanFile {
    #[serde(default)]
    pub profiles: BTreeMap<String, ProfileSpec>,
    #[serde(default)]
    pub seeds: Vec<SeedStep>,
    pub cases: Vec<PlanCase>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedirectHop {
    pub status: u16,
    pub location: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeResult {
    pub case_name: String,
    pub profile: String,
    pub method: String,
    pub url: String,
    pub status: u16,
    pub content_type: String,
    pub body_bytes: usize,
    pub elapsed_ms: u64,
    pub redirects: Vec<RedirectHop>,
    pub set_cookie_names: Vec<String>,
    pub body_preview: String,
    #[serde(default)]
    pub body_json: Option<serde_json::Value>,
    #[serde(default)]
    pub error: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AuthVerdict {
    DeniedClean,
    AuthLeak,
    PartialFieldLeak,
    SchemaDrift,
    PiiExposure,
    TimingDelta,
    Ok,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MatrixFinding {
    pub case_name: String,
    pub baseline_profile: String,
    pub compared_profile: String,
    pub verdict: AuthVerdict,
    pub baseline_status: u16,
    pub compared_status: u16,
    pub detail: String,
    #[serde(default)]
    pub extra_keys: Vec<String>,
    #[serde(default)]
    pub missing_keys: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReconcileReport {
    pub bundle_only_shadow: Vec<String>,
    pub openapi_only_ghost: Vec<String>,
    pub live_only_undocumented: Vec<String>,
    pub matched_all: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunReceipt {
    pub generated_at: DateTime<Utc>,
    pub policy_sha256: String,
    pub plan_sha256: String,
    pub report_sha256: String,
    pub total_requests: usize,
    pub receipt_sha256: String,
}

impl RunReceipt {
    pub fn compute(
        policy_bytes: &[u8],
        plan_bytes: &[u8],
        report_bytes: &[u8],
        total_requests: usize,
    ) -> Self {
        let policy_sha256 = sha256_hex(policy_bytes);
        let plan_sha256 = sha256_hex(plan_bytes);
        let report_sha256 = sha256_hex(report_bytes);
        let chain = format!("{policy_sha256}:{plan_sha256}:{report_sha256}:{total_requests}");
        let receipt_sha256 = sha256_hex(chain.as_bytes());
        Self {
            generated_at: Utc::now(),
            policy_sha256,
            plan_sha256,
            report_sha256,
            total_requests,
            receipt_sha256,
        }
    }

    pub fn verify(&self) -> bool {
        let chain = format!(
            "{}:{}:{}:{}",
            self.policy_sha256, self.plan_sha256, self.report_sha256, self.total_requests
        );
        sha256_hex(chain.as_bytes()) == self.receipt_sha256
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_policy() -> PolicyConfig {
        let mut required_headers = BTreeMap::new();
        required_headers.insert("X-QA-Origin".into(), "mashbox-surface".into());
        PolicyConfig {
            allowed_hosts: vec!["api.example.com".into()],
            required_headers,
            max_rps: 10,
            max_requests: 100,
            max_body_preview_bytes: 1024,
            circuit_breaker_threshold: 5,
            scrub_pii: true,
            allow_http_loopback: false,
        }
    }

    #[test]
    fn blocks_mutating_methods_and_gates_post() {
        let p = sample_policy();
        assert!(p.validate_method("GET", false).is_ok());
        assert!(p.validate_method("HEAD", false).is_ok());
        assert!(p.validate_method("OPTIONS", false).is_ok());
        assert!(p.validate_method("POST", false).is_err());
        assert!(p.validate_method("POST", true).is_ok());
        for m in BLOCKED_METHODS {
            assert!(p.validate_method(m, true).is_err());
        }
    }

    #[test]
    fn enforces_allowlist_https_and_ssrf() {
        let p = sample_policy();
        assert!(p.validate_url("https://api.example.com/v1/me").is_ok());
        assert!(p.validate_url("http://api.example.com/v1/me").is_err());
        assert!(p.validate_url("https://evil.example.com/v1/me").is_err());
        assert!(p.validate_url("https://user:pass@api.example.com/v1").is_err());
        assert!(p.validate_url("https://169.254.169.254/latest/meta-data").is_err());
    }

    #[test]
    fn required_headers_cannot_be_overridden() {
        let p = sample_policy();
        let mut prof = BTreeMap::new();
        prof.insert("x-qa-origin".into(), "spoofed".into());
        assert!(p.merge_headers(&prof, &BTreeMap::new()).is_err());

        let mut ok_prof = BTreeMap::new();
        ok_prof.insert("Accept".into(), "application/json".into());
        let merged = p.merge_headers(&ok_prof, &BTreeMap::new()).unwrap();
        assert_eq!(merged.get("X-QA-Origin").unwrap(), "mashbox-surface");
    }

    #[test]
    fn scrubs_jwt_and_bearer_tokens() {
        let raw = "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
        let scrubbed = scrub_secrets(raw);
        assert!(!scrubbed.contains("eyJ"));
        assert!(scrubbed.contains("[REDACTED"));
    }

    #[test]
    fn receipt_verifies_chain() {
        let r = RunReceipt::compute(b"policy", b"plan", b"report", 4);
        assert!(r.verify());
    }
}
