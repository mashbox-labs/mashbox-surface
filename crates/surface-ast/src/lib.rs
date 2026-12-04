#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use chrono::Utc;
use oxc_allocator::Allocator;
use oxc_ast::ast::{
    Argument, ArrayExpressionElement, BinaryExpression, BinaryOperator, CallExpression,
    ClassElement, Declaration, Expression, FunctionBody, ModuleDeclaration, ObjectExpression,
    ObjectProperty, ObjectPropertyKind, Program, PropertyKey, Statement, TemplateLiteral,
};
use oxc_parser::Parser;
use oxc_span::{SourceType, Span};
use regex::Regex;
use serde_json::{Map, Value};
use surface_core::{
    sha256_hex, BundleSurface, DiscoveredEndpoint, FileDigest, PlanCase, PlanFile, ProfileSpec,
    Result,
};

const SUPPORTED_EXTENSIONS: &[&str] = &["js", "mjs", "cjs", "ts", "tsx", "jsx"];

/// Analyze one or more JS/TS files or directories and return the discovered API surface.
pub fn analyze_paths(paths: &[PathBuf]) -> Result<BundleSurface> {
    let files_to_scan = collect_source_files(paths)?;
    let mut file_digests = Vec::new();
    let mut endpoints = Vec::new();
    let mut urls = BTreeSet::new();
    let mut auth_header_names = BTreeSet::new();
    let mut remote_chunks = BTreeSet::new();

    for file_path in files_to_scan {
        let bytes = fs::read(&file_path)?;
        let sha256 = sha256_hex(&bytes);
        let (has_sourcemap, original_source) = inspect_sourcemap(&file_path);
        let source_file = file_path.to_string_lossy().into_owned();

        file_digests.push(FileDigest {
            path: source_file.clone(),
            sha256,
            bytes: bytes.len(),
            has_sourcemap,
        });

        let source_text = String::from_utf8_lossy(&bytes);
        let mut ctx = FileAnalysis::new(source_file, original_source, &source_text);

        let source_type = source_type_for_path(&file_path);
        let allocator = Allocator::default();
        let ret = Parser::new(&allocator, &source_text, source_type).parse();

        if ret.panicked || (ret.program.body.is_empty() && !ret.errors.is_empty()) {
            ctx.fallback_regex_scan(&source_text);
        } else {
            ctx.walk_program(&ret.program);
            if !ret.errors.is_empty() {
                // Supplement partial AST parse with regex fallback.
                ctx.fallback_regex_scan(&source_text);
            }
        }

        endpoints.extend(ctx.endpoints);
        urls.extend(ctx.urls);
        auth_header_names.extend(ctx.auth_header_names);
        remote_chunks.extend(ctx.remote_chunks);
    }

    let endpoints = deduplicate_endpoints(endpoints);

    Ok(BundleSurface {
        generated_at: Utc::now(),
        files: file_digests,
        endpoints,
        urls: urls.into_iter().collect(),
        auth_header_names: auth_header_names.into_iter().collect(),
        remote_chunks: remote_chunks.into_iter().collect(),
    })
}

/// Turn discovered endpoints into a runnable draft `PlanFile`.
pub fn generate_draft_plan(
    surface: &BundleSurface,
    base_url: &str,
    profiles: &[String],
) -> PlanFile {
    let base = base_url.trim_end_matches('/');
    let mut profile_map = BTreeMap::new();
    for p in profiles {
        profile_map.insert(
            p.clone(),
            ProfileSpec {
                headers: BTreeMap::new(),
                vars: BTreeMap::new(),
            },
        );
    }

    let mut cases = Vec::new();
    let mut seen: BTreeSet<(String, String, Option<String>)> = BTreeSet::new();

    for ep in &surface.endpoints {
        let method = normalize_method(&ep.method);
        let url = resolve_plan_url(base, &ep.path);
        if url.starts_with("ws://") || url.starts_with("wss://") {
            continue;
        }

        let key = (method.clone(), url.clone(), ep.operation_name.clone());
        if !seen.insert(key) {
            continue;
        }

        let tag = match method.as_str() {
            "GET" => "GET",
            "POST" => "POST",
            other => other,
        };
        let slug = sanitize_case_slug(
            ep.operation_name
                .as_deref()
                .unwrap_or_else(|| ep.path.as_str()),
        );
        let name = format!("[{tag}] {slug}");

        let body = if method == "POST" {
            let mut obj = Map::new();
            if ep.kind == "graphql" {
                if let Some(op) = &ep.operation_name {
                    obj.insert("operationName".into(), Value::String(op.clone()));
                }
                obj.insert("query".into(), Value::String(String::new()));
                obj.insert("variables".into(), Value::Object(Map::new()));
            }
            for k in &ep.body_keys {
                obj.entry(k.clone()).or_insert_with(|| Value::String(String::new()));
            }
            Some(Value::Object(obj))
        } else {
            None
        };

        let mut headers = BTreeMap::new();
        if method == "POST" {
            headers.insert("Content-Type".into(), "application/json".into());
        }

        cases.push(PlanCase {
            name,
            method,
            url,
            headers,
            body,
            body_raw: None,
            body_json: None,
            body_file: None,
            multipart: Vec::new(),
            extract: BTreeMap::new(),
            steps: Vec::new(),
            variants: false,
            swap_refs: false,
            profiles: profiles.to_vec(),
            expect_status: BTreeMap::new(),
        });
    }

    PlanFile {
        profiles: profile_map,
        seeds: Vec::new(),
        cases,
    }
}

fn collect_source_files(paths: &[PathBuf]) -> Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    for p in paths {
        if p.is_dir() {
            walk_dir(p, &mut out)?;
        } else if p.is_file() {
            out.push(p.clone());
        } else if let Some(pattern) = p.to_str() {
            if let Ok(entries) = glob::glob(pattern) {
                for entry in entries.flatten() {
                    if entry.is_file() && is_supported_file(&entry) {
                        out.push(entry);
                    }
                }
            }
        }
    }
    out.sort();
    out.dedup();
    Ok(out)
}

fn walk_dir(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            walk_dir(&path, out)?;
        } else if path.is_file() && is_supported_file(&path) {
            out.push(path);
        }
    }
    Ok(())
}

fn is_supported_file(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|ext| SUPPORTED_EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str()))
        .unwrap_or(false)
}

fn source_type_for_path(path: &Path) -> SourceType {
    SourceType::from_path(path).unwrap_or_else(|_| SourceType::mjs())
}

fn inspect_sourcemap(path: &Path) -> (bool, Option<String>) {
    let mut map_os = path.as_os_str().to_os_string();
    map_os.push(".map");
    let map_path = PathBuf::from(map_os);
    if !map_path.is_file() {
        return (false, None);
    }
    let original_source = fs::read_to_string(&map_path)
        .ok()
        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
        .and_then(|val| {
            val.get("sources")
                .and_then(|s| s.as_array())
                .and_then(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str())
                        .find(|s| !s.trim().is_empty())
                        .map(|s| s.to_string())
                })
        });
    (true, original_source)
}

struct FileAnalysis<'a> {
    source_file: String,
    original_source: Option<String>,
    source_text: &'a str,
    endpoints: Vec<DiscoveredEndpoint>,
    urls: BTreeSet<String>,
    auth_header_names: BTreeSet<String>,
    remote_chunks: BTreeSet<String>,
}

impl<'a> FileAnalysis<'a> {
    fn new(source_file: String, original_source: Option<String>, source_text: &'a str) -> Self {
        Self {
            source_file,
            original_source,
            source_text,
            endpoints: Vec::new(),
            urls: BTreeSet::new(),
            auth_header_names: BTreeSet::new(),
            remote_chunks: BTreeSet::new(),
        }
    }

    fn snippet_from_span(&self, span: Span) -> Option<String> {
        self.snippet_from_range(span.start as usize, span.end as usize)
    }

    fn snippet_from_range(&self, start: usize, end: usize) -> Option<String> {
        if start >= end || end > self.source_text.len() {
            return None;
        }
        if !self.source_text.is_char_boundary(start) || !self.source_text.is_char_boundary(end) {
            return None;
        }
        let raw = &self.source_text[start..end];
        let collapsed = raw.split_whitespace().collect::<Vec<_>>().join(" ");
        if collapsed.is_empty() {
            return None;
        }
        if collapsed.chars().count() <= 120 {
            Some(collapsed)
        } else {
            let truncated: String = collapsed.chars().take(117).collect();
            Some(format!("{truncated}..."))
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_endpoint(
        &mut self,
        path: String,
        method: String,
        kind: &str,
        operation_name: Option<String>,
        body_keys: Vec<String>,
        auth_headers: Vec<String>,
        call_site: Option<String>,
        confidence: &str,
    ) {
        let path = normalize_endpoint_path(&path);
        if path.is_empty() {
            return;
        }
        for h in &auth_headers {
            self.auth_header_names.insert(h.clone());
        }
        if is_full_url(&path) {
            self.urls.insert(path.clone());
        }
        self.endpoints.push(DiscoveredEndpoint {
            path,
            method: normalize_method(&method),
            kind: kind.to_string(),
            operation_name,
            body_keys,
            auth_headers,
            source_file: self.source_file.clone(),
            original_source: self.original_source.clone(),
            call_site,
            confidence: confidence.to_string(),
        });
    }

    fn inspect_string(&mut self, value: &str, confidence: &str, span: Option<Span>) {
        let trimmed = value.trim();
        if trimmed.is_empty() {
            return;
        }

        if is_remote_chunk(trimmed) {
            self.remote_chunks.insert(trimmed.to_string());
        }

        if is_auth_header_name(trimmed) {
            self.auth_header_names.insert(trimmed.to_string());
        }

        let call_site = span.and_then(|s| self.snippet_from_span(s));

        if let Some(op) = extract_graphql_operation(trimmed) {
            self.record_endpoint(
                "/graphql".to_string(),
                "POST".to_string(),
                "graphql",
                Some(op),
                Vec::new(),
                Vec::new(),
                call_site.clone(),
                confidence,
            );
        }

        if is_full_url(trimmed) {
            self.urls.insert(trimmed.to_string());
            let kind = classify_kind(trimmed, None);
            if kind != "url" || looks_like_api_path(trimmed) {
                self.record_endpoint(
                    trimmed.to_string(),
                    "GET".to_string(),
                    kind,
                    None,
                    Vec::new(),
                    Vec::new(),
                    call_site,
                    confidence,
                );
            }
            return;
        }

        if looks_like_api_path(trimmed) {
            let kind = classify_kind(trimmed, None);
            self.record_endpoint(
                trimmed.to_string(),
                "GET".to_string(),
                kind,
                None,
                Vec::new(),
                Vec::new(),
                call_site,
                confidence,
            );
        }
    }

    fn handle_fetch_call(&mut self, call: &CallExpression<'_>) {
        let Some(first_arg) = call.arguments.first() else {
            return;
        };
        let Some((url, is_template)) = extract_url_from_arg(first_arg) else {
            return;
        };

        let mut method = "GET".to_string();
        let mut body_keys = Vec::new();
        let mut auth_headers = Vec::new();
        let mut operation_name = None;

        if let Some(Argument::ObjectExpression(opts)) = call.arguments.get(1) {
            self.extract_request_options(
                opts,
                &mut method,
                &mut body_keys,
                &mut auth_headers,
                &mut operation_name,
            );
        }

        let kind = classify_kind(&url, operation_name.as_deref());
        let confidence = if is_template { "template" } else { "ast" };
        let call_site = self.snippet_from_span(call.span);
        self.record_endpoint(
            url,
            method,
            kind,
            operation_name,
            body_keys,
            auth_headers,
            call_site,
            confidence,
        );
    }

    fn handle_axios_or_ky_method(&mut self, client: &str, method_name: &str, call: &CallExpression<'_>) {
        let lower = method_name.to_ascii_lowercase();
        if client == "axios" && lower == "request" {
            if let Some(Argument::ObjectExpression(cfg)) = call.arguments.first() {
                self.handle_axios_config_call(cfg, Some(call.span));
            }
            return;
        }

        let http_method = match lower.as_str() {
            "get" | "post" | "put" | "patch" | "delete" | "head" | "options" => {
                lower.to_ascii_uppercase()
            }
            _ => return,
        };

        let Some(first_arg) = call.arguments.first() else {
            return;
        };
        let Some((url, is_template)) = extract_url_from_arg(first_arg) else {
            return;
        };

        let mut body_keys = Vec::new();
        let mut auth_headers = Vec::new();
        let mut operation_name = None;

        if client == "axios" {
            let has_data_arg = matches!(http_method.as_str(), "POST" | "PUT" | "PATCH");
            if has_data_arg {
                if let Some(data_arg) = call.arguments.get(1) {
                    extract_body_info_from_arg(data_arg, &mut body_keys, &mut operation_name);
                }
                if let Some(Argument::ObjectExpression(cfg)) = call.arguments.get(2) {
                    extract_headers_from_config(cfg, &mut auth_headers);
                }
            } else if let Some(Argument::ObjectExpression(cfg)) = call.arguments.get(1) {
                extract_headers_from_config(cfg, &mut auth_headers);
            }
        } else if client == "ky" {
            if let Some(Argument::ObjectExpression(opts)) = call.arguments.get(1) {
                let mut ignored_method = http_method.clone();
                self.extract_request_options(
                    opts,
                    &mut ignored_method,
                    &mut body_keys,
                    &mut auth_headers,
                    &mut operation_name,
                );
            }
        }

        let kind = classify_kind(&url, operation_name.as_deref());
        let confidence = if is_template { "template" } else { "ast" };
        let call_site = self.snippet_from_span(call.span);
        self.record_endpoint(
            url,
            http_method,
            kind,
            operation_name,
            body_keys,
            auth_headers,
            call_site,
            confidence,
        );
    }

    fn handle_axios_config_call(&mut self, cfg: &ObjectExpression<'_>, outer_span: Option<Span>) {
        let mut url = None;
        let mut is_template = false;
        let mut method = None;
        let mut body_keys = Vec::new();
        let mut auth_headers = Vec::new();
        let mut operation_name = None;
        let mut has_request_hint = false;

        for prop in &cfg.properties {
            let ObjectPropertyKind::ObjectProperty(p) = prop else {
                continue;
            };
            let Some(key) = property_key_name(&p.key) else {
                continue;
            };
            match key.to_ascii_lowercase().as_str() {
                "url" => {
                    if let Some((u, tmpl)) = extract_url_from_expr(&p.value) {
                        url = Some(u);
                        is_template = tmpl;
                    }
                }
                "method" => {
                    if let Some(m) = extract_static_string(&p.value) {
                        method = Some(m.to_ascii_uppercase());
                        has_request_hint = true;
                    }
                }
                "data" | "body" | "json" => {
                    has_request_hint = true;
                    extract_body_info_from_expr(&p.value, &mut body_keys, &mut operation_name);
                }
                "headers" => {
                    has_request_hint = true;
                    if let Expression::ObjectExpression(h_obj) = &p.value {
                        collect_auth_headers_from_object(h_obj, &mut auth_headers);
                    }
                }
                _ => {}
            }
        }

        if let Some(url) = url {
            if outer_span.is_none() && !has_request_hint && !looks_like_api_path(&url) && !is_full_url(&url) {
                return;
            }
            let method = method.unwrap_or_else(|| "GET".to_string());
            let kind = classify_kind(&url, operation_name.as_deref());
            let confidence = if is_template { "template" } else { "ast" };
            let call_site = self.snippet_from_span(outer_span.unwrap_or(cfg.span));
            self.record_endpoint(
                url,
                method,
                kind,
                operation_name,
                body_keys,
                auth_headers,
                call_site,
                confidence,
            );
        }
    }

    fn extract_request_options(
        &mut self,
        opts: &ObjectExpression<'_>,
        method: &mut String,
        body_keys: &mut Vec<String>,
        auth_headers: &mut Vec<String>,
        operation_name: &mut Option<String>,
    ) {
        for prop in &opts.properties {
            let ObjectPropertyKind::ObjectProperty(p) = prop else {
                continue;
            };
            let Some(key) = property_key_name(&p.key) else {
                continue;
            };
            match key.to_ascii_lowercase().as_str() {
                "method" => {
                    if let Some(m) = extract_static_string(&p.value) {
                        *method = m.to_ascii_uppercase();
                    }
                }
                "headers" => {
                    if let Expression::ObjectExpression(h_obj) = &p.value {
                        collect_auth_headers_from_object(h_obj, auth_headers);
                    }
                }
                "body" | "json" | "data" => {
                    extract_body_info_from_expr(&p.value, body_keys, operation_name);
                }
                _ => {}
            }
        }
    }

    fn fallback_regex_scan(&mut self, source: &str) {
        static FETCH_RE: OnceLock<Regex> = OnceLock::new();
        static CLIENT_RE: OnceLock<Regex> = OnceLock::new();
        static URL_RE: OnceLock<Regex> = OnceLock::new();
        static PATH_RE: OnceLock<Regex> = OnceLock::new();
        static GQL_RE: OnceLock<Regex> = OnceLock::new();
        static CHUNK_RE: OnceLock<Regex> = OnceLock::new();

        let fetch_re = FETCH_RE.get_or_init(|| {
            Regex::new(r#"\bfetch\s*\(\s*["'`]([^"'`]+)["'`]"#).unwrap()
        });
        for cap in fetch_re.captures_iter(source) {
            let raw = cap[1].to_string();
            let resolved = resolve_template_string_fallback(&raw);
            let kind = classify_kind(&resolved, None);
            let call_site = cap
                .get(0)
                .and_then(|m| self.snippet_from_range(m.start(), m.end()));
            self.record_endpoint(
                resolved,
                "GET".into(),
                kind,
                None,
                Vec::new(),
                Vec::new(),
                call_site,
                "regex",
            );
        }

        let client_re = CLIENT_RE.get_or_init(|| {
            Regex::new(
                r#"\b(?:axios|ky)\.(get|post|put|patch|delete|head|options)\s*\(\s*["'`]([^"'`]+)["'`]"#,
            )
            .unwrap()
        });
        for cap in client_re.captures_iter(source) {
            let method = cap[1].to_ascii_uppercase();
            let resolved = resolve_template_string_fallback(&cap[2]);
            let kind = classify_kind(&resolved, None);
            let call_site = cap
                .get(0)
                .and_then(|m| self.snippet_from_range(m.start(), m.end()));
            self.record_endpoint(
                resolved,
                method,
                kind,
                None,
                Vec::new(),
                Vec::new(),
                call_site,
                "regex",
            );
        }

        let url_re = URL_RE.get_or_init(|| {
            Regex::new(r#"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+"#).unwrap()
        });
        for m in url_re.find_iter(source) {
            self.urls.insert(m.as_str().to_string());
        }

        let path_re = PATH_RE.get_or_init(|| {
            Regex::new(r#"["'`](/+(?:api|v[0-9]+|graphql|rpc|auth|oauth|admin|internal)/[A-Za-z0-9._~:/{}$-]*|(?:api|v[0-9]+|rpc|auth|oauth|admin|internal)/[A-Za-z0-9._~:/{}$-]+|graphql(?:/[A-Za-z0-9._~:/{}$-]*)?)["'`]"#).unwrap()
        });
        for cap in path_re.captures_iter(source) {
            let resolved = resolve_template_string_fallback(&cap[1]);
            let kind = classify_kind(&resolved, None);
            let call_site = cap
                .get(0)
                .and_then(|m| self.snippet_from_range(m.start(), m.end()));
            self.record_endpoint(
                resolved,
                "GET".into(),
                kind,
                None,
                Vec::new(),
                Vec::new(),
                call_site,
                "regex",
            );
        }

        let gql_re = GQL_RE.get_or_init(|| {
            Regex::new(r#"\b(?:query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]*)"#).unwrap()
        });
        for cap in gql_re.captures_iter(source) {
            let call_site = cap
                .get(0)
                .and_then(|m| self.snippet_from_range(m.start(), m.end()));
            self.record_endpoint(
                "/graphql".into(),
                "POST".into(),
                "graphql",
                Some(cap[1].to_string()),
                Vec::new(),
                Vec::new(),
                call_site,
                "regex",
            );
        }

        let chunk_re = CHUNK_RE.get_or_init(|| {
            Regex::new(r#"["'`]([^"'`]*(?:remoteEntry\.js|\.[0-9a-fA-F]{8,}\.m?js))["'`]"#)
                .unwrap()
        });
        for cap in chunk_re.captures_iter(source) {
            self.remote_chunks.insert(cap[1].to_string());
        }
    }
}

impl<'a> FileAnalysis<'a> {
    fn walk_program(&mut self, program: &Program<'_>) {
        for stmt in &program.body {
            self.walk_statement(stmt);
        }
    }

    fn walk_statement(&mut self, stmt: &Statement<'_>) {
        match stmt {
            Statement::BlockStatement(b) => {
                for s in &b.body {
                    self.walk_statement(s);
                }
            }
            Statement::ExpressionStatement(e) => self.walk_expression(&e.expression),
            Statement::ReturnStatement(r) => {
                if let Some(arg) = &r.argument {
                    self.walk_expression(arg);
                }
            }
            Statement::ThrowStatement(t) => self.walk_expression(&t.argument),
            Statement::IfStatement(i) => {
                self.walk_expression(&i.test);
                self.walk_statement(&i.consequent);
                if let Some(alt) = &i.alternate {
                    self.walk_statement(alt);
                }
            }
            Statement::WhileStatement(w) => {
                self.walk_expression(&w.test);
                self.walk_statement(&w.body);
            }
            Statement::DoWhileStatement(w) => {
                self.walk_statement(&w.body);
                self.walk_expression(&w.test);
            }
            Statement::ForStatement(f) => {
                if let Some(test) = &f.test {
                    self.walk_expression(test);
                }
                if let Some(update) = &f.update {
                    self.walk_expression(update);
                }
                self.walk_statement(&f.body);
            }
            Statement::ForInStatement(f) => {
                self.walk_expression(&f.right);
                self.walk_statement(&f.body);
            }
            Statement::ForOfStatement(f) => {
                self.walk_expression(&f.right);
                self.walk_statement(&f.body);
            }
            Statement::SwitchStatement(s) => {
                self.walk_expression(&s.discriminant);
                for case in &s.cases {
                    if let Some(test) = &case.test {
                        self.walk_expression(test);
                    }
                    for cs in &case.consequent {
                        self.walk_statement(cs);
                    }
                }
            }
            Statement::TryStatement(t) => {
                for s in &t.block.body {
                    self.walk_statement(s);
                }
                if let Some(handler) = &t.handler {
                    for s in &handler.body.body {
                        self.walk_statement(s);
                    }
                }
                if let Some(fin) = &t.finalizer {
                    for s in &fin.body {
                        self.walk_statement(s);
                    }
                }
            }
            Statement::LabeledStatement(l) => self.walk_statement(&l.body),
            Statement::WithStatement(w) => {
                self.walk_expression(&w.object);
                self.walk_statement(&w.body);
            }
            Statement::VariableDeclaration(decl) => {
                for d in &decl.declarations {
                    if let Some(init) = &d.init {
                        self.walk_expression(init);
                    }
                }
            }
            Statement::FunctionDeclaration(f) => {
                if let Some(body) = &f.body {
                    self.walk_function_body(body);
                }
            }
            Statement::ClassDeclaration(c) => {
                for elem in &c.body.body {
                    self.walk_class_element(elem);
                }
            }
            Statement::ExportDefaultDeclaration(e) => {
                if let Some(expr) = e.declaration.as_expression() {
                    self.walk_expression(expr);
                }
            }
            Statement::ExportNamedDeclaration(e) => {
                if let Some(decl) = &e.declaration {
                    self.walk_declaration(decl);
                }
            }
            _ => {
                if let Some(decl) = stmt.as_declaration() {
                    self.walk_declaration(decl);
                } else if let Some(mod_decl) = stmt.as_module_declaration() {
                    self.walk_module_declaration(mod_decl);
                }
            }
        }
    }

    fn walk_declaration(&mut self, decl: &Declaration<'_>) {
        match decl {
            Declaration::VariableDeclaration(v) => {
                for d in &v.declarations {
                    if let Some(init) = &d.init {
                        self.walk_expression(init);
                    }
                }
            }
            Declaration::FunctionDeclaration(f) => {
                if let Some(body) = &f.body {
                    self.walk_function_body(body);
                }
            }
            Declaration::ClassDeclaration(c) => {
                for elem in &c.body.body {
                    self.walk_class_element(elem);
                }
            }
            _ => {}
        }
    }

    fn walk_module_declaration(&mut self, decl: &ModuleDeclaration<'_>) {
        match decl {
            ModuleDeclaration::ExportNamedDeclaration(e) => {
                if let Some(d) = &e.declaration {
                    self.walk_declaration(d);
                }
            }
            ModuleDeclaration::ExportDefaultDeclaration(e) => {
                if let Some(expr) = e.declaration.as_expression() {
                    self.walk_expression(expr);
                }
            }
            _ => {}
        }
    }

    fn walk_function_body(&mut self, body: &FunctionBody<'_>) {
        for s in &body.statements {
            self.walk_statement(s);
        }
    }

    fn walk_class_element(&mut self, elem: &ClassElement<'_>) {
        match elem {
            ClassElement::MethodDefinition(m) => {
                if let Some(body) = &m.value.body {
                    self.walk_function_body(body);
                }
            }
            ClassElement::PropertyDefinition(p) => {
                if let Some(val) = &p.value {
                    self.walk_expression(val);
                }
            }
            ClassElement::StaticBlock(b) => {
                for s in &b.body {
                    self.walk_statement(s);
                }
            }
            _ => {}
        }
    }

    fn walk_expression(&mut self, expr: &Expression<'_>) {
        match expr {
            Expression::StringLiteral(s) => {
                self.inspect_string(s.value.as_str(), "ast", Some(s.span));
            }
            Expression::TemplateLiteral(t) => {
                let (resolved, has_expr) = resolve_template_literal(t);
                let confidence = if has_expr { "template" } else { "ast" };
                self.inspect_string(&resolved, confidence, Some(t.span));
                for sub in &t.expressions {
                    self.walk_expression(sub);
                }
            }
            Expression::TaggedTemplateExpression(t) => {
                self.walk_expression(&t.tag);
                let (resolved, has_expr) = resolve_template_literal(&t.quasi);
                let confidence = if has_expr { "template" } else { "ast" };
                self.inspect_string(&resolved, confidence, Some(t.span));
                for sub in &t.quasi.expressions {
                    self.walk_expression(sub);
                }
            }
            Expression::CallExpression(call) => {
                self.inspect_call_expression(call);
                self.walk_expression(&call.callee);
                for arg in &call.arguments {
                    if let Some(e) = arg.as_expression() {
                        self.walk_expression(e);
                    }
                }
            }
            Expression::NewExpression(n) => {
                self.walk_expression(&n.callee);
                for arg in &n.arguments {
                    if let Some(e) = arg.as_expression() {
                        self.walk_expression(e);
                    }
                }
            }
            Expression::ObjectExpression(obj) => {
                self.handle_axios_config_call(obj, None);
                for prop in &obj.properties {
                    match prop {
                        ObjectPropertyKind::ObjectProperty(p) => self.walk_object_property(p),
                        ObjectPropertyKind::SpreadProperty(sp) => {
                            self.walk_expression(&sp.argument)
                        }
                    }
                }
            }
            Expression::ArrayExpression(arr) => {
                for elem in &arr.elements {
                    match elem {
                        ArrayExpressionElement::SpreadElement(sp) => {
                            self.walk_expression(&sp.argument)
                        }
                        ArrayExpressionElement::Elision(_) => {}
                        other => {
                            if let Some(e) = other.as_expression() {
                                self.walk_expression(e);
                            }
                        }
                    }
                }
            }
            Expression::ArrowFunctionExpression(f) => {
                self.walk_function_body(&f.body);
            }
            Expression::FunctionExpression(f) => {
                if let Some(body) = &f.body {
                    self.walk_function_body(body);
                }
            }
            Expression::AwaitExpression(a) => self.walk_expression(&a.argument),
            Expression::YieldExpression(y) => {
                if let Some(arg) = &y.argument {
                    self.walk_expression(arg);
                }
            }
            Expression::ParenthesizedExpression(p) => self.walk_expression(&p.expression),
            Expression::UnaryExpression(u) => self.walk_expression(&u.argument),
            Expression::BinaryExpression(b) => {
                if b.operator == BinaryOperator::Addition {
                    if let Some((url, is_template)) = extract_url_from_binary(b) {
                        let confidence = if is_template { "template" } else { "ast" };
                        self.inspect_string(&url, confidence, Some(b.span));
                    }
                }
                self.walk_expression(&b.left);
                self.walk_expression(&b.right);
            }
            Expression::LogicalExpression(l) => {
                self.walk_expression(&l.left);
                self.walk_expression(&l.right);
            }
            Expression::ConditionalExpression(c) => {
                self.walk_expression(&c.test);
                self.walk_expression(&c.consequent);
                self.walk_expression(&c.alternate);
            }
            Expression::AssignmentExpression(a) => {
                self.walk_expression(&a.right);
            }
            Expression::SequenceExpression(s) => {
                for e in &s.expressions {
                    self.walk_expression(e);
                }
            }
            Expression::StaticMemberExpression(m) => self.walk_expression(&m.object),
            Expression::ComputedMemberExpression(m) => {
                self.walk_expression(&m.object);
                self.walk_expression(&m.expression);
            }
            Expression::ChainExpression(c) => {
                if let Some(e) = c.expression.as_member_expression() {
                    self.walk_expression(e.object());
                } else if let oxc_ast::ast::ChainElement::CallExpression(call) = &c.expression {
                    self.inspect_call_expression(call);
                    self.walk_expression(&call.callee);
                    for arg in &call.arguments {
                        if let Some(e) = arg.as_expression() {
                            self.walk_expression(e);
                        }
                    }
                }
            }
            Expression::TSAsExpression(t) => self.walk_expression(&t.expression),
            Expression::TSTypeAssertion(t) => self.walk_expression(&t.expression),
            Expression::TSNonNullExpression(t) => self.walk_expression(&t.expression),
            Expression::TSSatisfiesExpression(t) => self.walk_expression(&t.expression),
            _ => {}
        }
    }

    fn walk_object_property(&mut self, prop: &ObjectProperty<'_>) {
        if let Some(key) = property_key_name(&prop.key) {
            if is_auth_header_name(&key) {
                self.auth_header_names.insert(key.clone());
            }
            if key == "operationName" {
                if let Some(op) = extract_static_string(&prop.value) {
                    if !op.trim().is_empty() {
                        let call_site = self.snippet_from_span(prop.span);
                        self.record_endpoint(
                            "/graphql".to_string(),
                            "POST".to_string(),
                            "graphql",
                            Some(op),
                            Vec::new(),
                            Vec::new(),
                            call_site,
                            "ast",
                        );
                    }
                }
            }
        }
        self.walk_expression(&prop.value);
    }

    fn inspect_call_expression(&mut self, it: &CallExpression<'_>) {
        match &it.callee {
            Expression::Identifier(ident) => {
                let name = ident.name.as_str();
                if name == "fetch" {
                    self.handle_fetch_call(it);
                } else if name == "axios" || name == "$http" || name == "http" {
                    if let Some(Argument::ObjectExpression(cfg)) = it.arguments.first() {
                        self.handle_axios_config_call(cfg, Some(it.span));
                    }
                }
            }
            Expression::StaticMemberExpression(member) => {
                let prop = member.property.name.as_str();
                if prop == "fetch" {
                    self.handle_fetch_call(it);
                } else if let Expression::Identifier(obj) = &member.object {
                    let obj_name = obj.name.as_str();
                    if obj_name == "axios" || obj_name == "ky" {
                        self.handle_axios_or_ky_method(obj_name, prop, it);
                    }
                }
            }
            _ => {}
        }
    }
}

fn extract_url_from_arg(arg: &Argument<'_>) -> Option<(String, bool)> {
    arg.as_expression().and_then(extract_url_from_expr)
}

fn extract_url_from_expr(expr: &Expression<'_>) -> Option<(String, bool)> {
    match expr {
        Expression::StringLiteral(s) => Some((s.value.to_string(), false)),
        Expression::TemplateLiteral(t) => Some(resolve_template_literal(t)),
        Expression::BinaryExpression(bin) => extract_url_from_binary(bin),
        _ => None,
    }
}

fn extract_url_from_binary(bin: &BinaryExpression<'_>) -> Option<(String, bool)> {
    if bin.operator != BinaryOperator::Addition {
        return None;
    }
    let left = extract_url_from_expr(&bin.left);
    let right = extract_url_from_expr(&bin.right);
    match (left, right) {
        (Some((l, lt)), Some((r, rt))) => Some((format!("{l}{r}"), lt || rt)),
        (None, Some((r, _rt))) => {
            if r.starts_with('/') || looks_like_api_path(&r) {
                Some((normalize_endpoint_path(&r), true))
            } else {
                None
            }
        }
        (Some((l, _lt)), None) => {
            let param = template_expr_name(&bin.right);
            Some((format!("{l}:{param}"), true))
        }
        _ => None,
    }
}

fn resolve_template_literal(tmpl: &TemplateLiteral<'_>) -> (String, bool) {
    let mut out = String::new();
    let has_expr = !tmpl.expressions.is_empty();

    for (i, quasi) in tmpl.quasis.iter().enumerate() {
        let raw = quasi
            .value
            .cooked
            .as_ref()
            .map(|s| s.as_str())
            .unwrap_or_else(|| quasi.value.raw.as_str());
        out.push_str(raw);

        if let Some(expr) = tmpl.expressions.get(i) {
            let next_starts_with_slash = tmpl
                .quasis
                .get(i + 1)
                .map(|q| {
                    q.value
                        .cooked
                        .as_ref()
                        .map(|s| s.as_str())
                        .unwrap_or_else(|| q.value.raw.as_str())
                        .starts_with('/')
                })
                .unwrap_or(false);

            let ident_name = template_expr_name(expr);
            let is_leading_base =
                i == 0 && raw.is_empty() && next_starts_with_slash && is_base_var_name(&ident_name);

            if !is_leading_base {
                out.push(':');
                out.push_str(&ident_name);
            }
        }
    }

    (out, has_expr)
}

fn template_expr_name(expr: &Expression<'_>) -> String {
    match expr {
        Expression::Identifier(id) => id.name.to_string(),
        Expression::StaticMemberExpression(mem) => mem.property.name.to_string(),
        _ => "param".to_string(),
    }
}

fn is_base_var_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("base")
        || lower.contains("host")
        || lower.contains("origin")
        || lower.ends_with("url")
        || lower == "api"
        || lower == "endpoint"
}

fn resolve_template_string_fallback(raw: &str) -> String {
    static INTERP_RE: OnceLock<Regex> = OnceLock::new();
    let re = INTERP_RE.get_or_init(|| Regex::new(r"\$\{([^}]+)\}").unwrap());
    let mut out = raw.to_string();
    if let Some(cap) = re.captures(raw) {
        if cap.get(0).map(|m| m.start()) == Some(0) {
            let var = cap[1].trim();
            let after = &raw[cap.get(0).unwrap().end()..];
            if after.starts_with('/') && is_base_var_name(var) {
                out = after.to_string();
            }
        }
    }
    re.replace_all(&out, |caps: &regex::Captures<'_>| {
        let name = caps[1].trim().rsplit('.').next().unwrap_or("param");
        format!(":{name}")
    })
    .into_owned()
}

fn extract_static_string(expr: &Expression<'_>) -> Option<String> {
    match expr {
        Expression::StringLiteral(s) => Some(s.value.to_string()),
        Expression::TemplateLiteral(t) if t.expressions.is_empty() => {
            Some(resolve_template_literal(t).0)
        }
        _ => None,
    }
}

fn property_key_name(key: &PropertyKey<'_>) -> Option<String> {
    match key {
        PropertyKey::StaticIdentifier(id) => Some(id.name.to_string()),
        PropertyKey::StringLiteral(s) => Some(s.value.to_string()),
        _ => None,
    }
}

fn extract_headers_from_config(cfg: &ObjectExpression<'_>, auth_headers: &mut Vec<String>) {
    for prop in &cfg.properties {
        let ObjectPropertyKind::ObjectProperty(p) = prop else {
            continue;
        };
        if let Some(key) = property_key_name(&p.key) {
            if key.eq_ignore_ascii_case("headers") {
                if let Expression::ObjectExpression(h_obj) = &p.value {
                    collect_auth_headers_from_object(h_obj, auth_headers);
                }
            }
        }
    }
}

fn collect_auth_headers_from_object(obj: &ObjectExpression<'_>, out: &mut Vec<String>) {
    for prop in &obj.properties {
        let ObjectPropertyKind::ObjectProperty(p) = prop else {
            continue;
        };
        if let Some(key) = property_key_name(&p.key) {
            if is_auth_header_name(&key) && !out.contains(&key) {
                out.push(key);
            }
        }
    }
}

fn extract_body_info_from_arg(
    arg: &Argument<'_>,
    body_keys: &mut Vec<String>,
    operation_name: &mut Option<String>,
) {
    if let Some(expr) = arg.as_expression() {
        extract_body_info_from_expr(expr, body_keys, operation_name);
    }
}

fn extract_body_info_from_expr(
    expr: &Expression<'_>,
    body_keys: &mut Vec<String>,
    operation_name: &mut Option<String>,
) {
    match expr {
        Expression::ObjectExpression(obj) => {
            for prop in &obj.properties {
                let ObjectPropertyKind::ObjectProperty(p) = prop else {
                    continue;
                };
                if let Some(key) = property_key_name(&p.key) {
                    if !body_keys.contains(&key) {
                        body_keys.push(key.clone());
                    }
                    if key == "operationName" {
                        if let Some(op) = extract_static_string(&p.value) {
                            *operation_name = Some(op);
                        }
                    } else if key == "query" {
                        if let Some(q) = extract_static_string(&p.value) {
                            if operation_name.is_none() {
                                *operation_name = extract_graphql_operation(&q);
                            }
                        }
                    }
                }
            }
        }
        Expression::CallExpression(call) => {
            // Handle JSON.stringify({ ... })
            if let Expression::StaticMemberExpression(mem) = &call.callee {
                if mem.property.name.as_str() == "stringify" {
                    if let Some(first) = call.arguments.first() {
                        extract_body_info_from_arg(first, body_keys, operation_name);
                    }
                }
            }
        }
        Expression::StringLiteral(s) => {
            if operation_name.is_none() {
                *operation_name = extract_graphql_operation(s.value.as_str());
            }
        }
        Expression::TemplateLiteral(t) => {
            if operation_name.is_none() {
                let (resolved, _) = resolve_template_literal(t);
                *operation_name = extract_graphql_operation(&resolved);
            }
        }
        _ => {}
    }
}

fn extract_graphql_operation(text: &str) -> Option<String> {
    static GQL_OP_RE: OnceLock<Regex> = OnceLock::new();
    let re = GQL_OP_RE.get_or_init(|| {
        Regex::new(r"\b(?:query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]*)\s*[({]").unwrap()
    });
    re.captures(text).map(|c| c[1].to_string())
}

fn is_full_url(s: &str) -> bool {
    s.starts_with("https://")
        || s.starts_with("http://")
        || s.starts_with("wss://")
        || s.starts_with("ws://")
}

fn looks_like_api_path(s: &str) -> bool {
    static API_PATH_RE: OnceLock<Regex> = OnceLock::new();
    let re = API_PATH_RE.get_or_init(|| {
        Regex::new(
            r"(?i)^(?:/(?:api|v[0-9]+|graphql|gql|rpc|jsonrpc|auth|oauth|oauth2|admin|internal|rest|trpc)(?:/|$)|(?:api|v[0-9]+|gql|rpc|jsonrpc|auth|oauth|oauth2|admin|internal|rest|trpc)/[^\s]+|graphql(?:/[^\s]*)?|https?://[^/\s]+/(?:api|v[0-9]+|graphql|rpc|auth|oauth|admin|internal)(?:/|$))",
        )
        .unwrap()
    });
    re.is_match(s)
}

fn normalize_endpoint_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if is_full_url(trimmed) || trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{trimmed}")
    }
}

fn is_auth_header_name(s: &str) -> bool {
    static AUTH_HDR_RE: OnceLock<Regex> = OnceLock::new();
    let re = AUTH_HDR_RE.get_or_init(|| {
        Regex::new(
            r"(?i)^(?:authorization|proxy-authorization|x-[a-z0-9-]+-(?:token|key|auth)|x-api-key|x-auth-token|x-access-token|x-csrf-token)$",
        )
        .unwrap()
    });
    re.is_match(s)
}

fn is_remote_chunk(s: &str) -> bool {
    static CHUNK_RE: OnceLock<Regex> = OnceLock::new();
    let re = CHUNK_RE.get_or_init(|| {
        Regex::new(r"(?i)(?:^|/)remoteEntry\.m?js$|\.[0-9a-f]{8,}\.m?js$").unwrap()
    });
    re.is_match(s)
}

fn classify_kind(path: &str, operation_name: Option<&str>) -> &'static str {
    let lower = path.to_ascii_lowercase();
    if operation_name.is_some()
        || lower == "graphql"
        || lower.starts_with("graphql/")
        || lower.contains("/graphql")
        || lower.contains("/gql")
        || lower.starts_with("gql/")
    {
        "graphql"
    } else if lower.starts_with("ws://") || lower.starts_with("wss://") {
        "ws"
    } else if lower.starts_with("rpc/")
        || lower.contains("/rpc")
        || lower.starts_with("jsonrpc/")
        || lower.contains("/jsonrpc")
        || lower.starts_with("trpc/")
        || lower.contains("/trpc")
    {
        "rpc"
    } else if lower.starts_with('/') || looks_like_api_path(&lower) {
        "rest"
    } else {
        "url"
    }
}

fn normalize_method(method: &str) -> String {
    let m = method.trim().to_ascii_uppercase();
    if m.is_empty() {
        "GET".to_string()
    } else {
        m
    }
}

fn resolve_plan_url(base: &str, path: &str) -> String {
    if is_full_url(path) {
        path.to_string()
    } else if path.starts_with('/') {
        format!("{base}{path}")
    } else {
        format!("{base}/{path}")
    }
}

fn sanitize_case_slug(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_underscore = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_underscore = false;
        } else if !prev_underscore && !out.is_empty() {
            out.push('_');
            prev_underscore = true;
        }
    }
    let trimmed = out.trim_end_matches('_');
    if trimmed.is_empty() {
        "endpoint".to_string()
    } else {
        trimmed.to_string()
    }
}

fn deduplicate_endpoints(endpoints: Vec<DiscoveredEndpoint>) -> Vec<DiscoveredEndpoint> {
    let mut merged: BTreeMap<(String, String, Option<String>), DiscoveredEndpoint> = BTreeMap::new();
    for ep in endpoints {
        let key = (ep.path.clone(), ep.method.clone(), ep.operation_name.clone());
        merged
            .entry(key)
            .and_modify(|existing| {
                for k in &ep.body_keys {
                    if !existing.body_keys.contains(k) {
                        existing.body_keys.push(k.clone());
                    }
                }
                for h in &ep.auth_headers {
                    if !existing.auth_headers.contains(h) {
                        existing.auth_headers.push(h.clone());
                    }
                }
                if existing.confidence == "regex" && ep.confidence != "regex" {
                    existing.confidence = ep.confidence.clone();
                    if ep.call_site.is_some() {
                        existing.call_site = ep.call_site.clone();
                    }
                }
                if existing.original_source.is_none() && ep.original_source.is_some() {
                    existing.original_source = ep.original_source.clone();
                }
                if existing.call_site.is_none() && ep.call_site.is_some() {
                    existing.call_site = ep.call_site.clone();
                }
            })
            .or_insert(ep);
    }
    let high_conf_paths: std::collections::HashSet<String> = merged
        .values()
        .filter(|e| e.confidence != "regex")
        .map(|e| e.path.clone())
        .collect();
    merged
        .into_values()
        .filter(|e| !(e.confidence == "regex" && e.method == "GET" && high_conf_paths.contains(&e.path)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(prefix: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("surface_ast_{prefix}_{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn resolves_template_literals_and_fetch_calls() {
        let dir = temp_dir("template_fetch");
        let file = dir.join("app.ts");
        fs::write(
            &file,
            r#"
            const API_BASE = "https://api.example.com";
            export async function updateOrg(id: string) {
                return fetch(`${API_BASE}/v2/orgs/${id}`, {
                    method: "POST",
                    headers: {
                        "Authorization": "Bearer tok",
                        "X-Custom-Token": "abc"
                    },
                    body: JSON.stringify({ name: "acme", billingTier: "pro" })
                });
            }
            "#,
        )
        .unwrap();

        let surface = analyze_paths(&[file]).unwrap();
        let ep = surface
            .endpoints
            .iter()
            .find(|e| e.path == "/v2/orgs/:id" && e.method == "POST")
            .expect("expected /v2/orgs/:id POST endpoint");

        assert_eq!(ep.confidence, "template");
        assert!(ep.body_keys.contains(&"name".to_string()));
        assert!(ep.body_keys.contains(&"billingTier".to_string()));
        assert!(ep.auth_headers.contains(&"Authorization".to_string()));
        assert!(ep.auth_headers.contains(&"X-Custom-Token".to_string()));
        assert!(surface.auth_header_names.contains(&"Authorization".to_string()));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn extracts_axios_and_ky_methods_and_body_keys() {
        let dir = temp_dir("axios_ky");
        let file = dir.join("client.js");
        fs::write(
            &file,
            r#"
            axios.get("/api/v1/users");
            axios.post("/api/v1/invoices", { amount: 100, currency: "USD" }, {
                headers: { "X-Api-Key": "secret" }
            });
            axios.request({
                url: "/api/v1/sessions",
                method: "POST",
                data: { refreshToken: "r1" }
            });
            ky.post("/api/v1/webhooks", { json: { targetUrl: "https://hook.test", secret: "s" } });
            "#,
        )
        .unwrap();

        let surface = analyze_paths(&[file]).unwrap();
        assert!(surface
            .endpoints
            .iter()
            .any(|e| e.path == "/api/v1/users" && e.method == "GET"));

        let inv = surface
            .endpoints
            .iter()
            .find(|e| e.path == "/api/v1/invoices" && e.method == "POST")
            .expect("expected axios.post /api/v1/invoices");
        assert!(inv.body_keys.contains(&"amount".to_string()));
        assert!(inv.body_keys.contains(&"currency".to_string()));
        assert!(inv.auth_headers.contains(&"X-Api-Key".to_string()));

        let sess = surface
            .endpoints
            .iter()
            .find(|e| e.path == "/api/v1/sessions" && e.method == "POST")
            .expect("expected axios.request /api/v1/sessions");
        assert!(sess.body_keys.contains(&"refreshToken".to_string()));

        let hook = surface
            .endpoints
            .iter()
            .find(|e| e.path == "/api/v1/webhooks" && e.method == "POST")
            .expect("expected ky.post /api/v1/webhooks");
        assert!(hook.body_keys.contains(&"targetUrl".to_string()));
        assert!(hook.body_keys.contains(&"secret".to_string()));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn detects_graphql_operations_and_remote_chunks() {
        let dir = temp_dir("graphql_chunks");
        let file = dir.join("gql.jsx");
        fs::write(
            &file,
            r#"
            const GET_USER = `query GetUser($id: ID!) { user(id: $id) { id email } }`;
            fetch("/graphql", {
                method: "POST",
                body: JSON.stringify({ operationName: "UpdateProfile", query: "mutation UpdateProfile($n: String) { update(n: $n) }" })
            });
            const remote = "https://cdn.example.com/remoteEntry.js";
            const lazy = "/static/chunk.deadbeef12.js";
            "#,
        )
        .unwrap();

        let surface = analyze_paths(&[file]).unwrap();
        assert!(surface
            .endpoints
            .iter()
            .any(|e| e.kind == "graphql" && e.operation_name.as_deref() == Some("GetUser")));
        assert!(surface
            .endpoints
            .iter()
            .any(|e| e.kind == "graphql" && e.operation_name.as_deref() == Some("UpdateProfile")));
        assert!(surface
            .remote_chunks
            .iter()
            .any(|c| c.contains("remoteEntry.js")));
        assert!(surface
            .remote_chunks
            .iter()
            .any(|c| c.contains("chunk.deadbeef12.js")));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn detects_sibling_sourcemap_and_original_source() {
        let dir = temp_dir("sourcemap");
        let js_file = dir.join("bundle.js");
        let map_file = dir.join("bundle.js.map");
        fs::write(&js_file, r#"fetch("/api/v2/health");"#).unwrap();
        fs::write(
            &map_file,
            r#"{"version":3,"sources":["webpack:///src/api/health.ts"],"mappings":""}"#,
        )
        .unwrap();

        let surface = analyze_paths(&[js_file]).unwrap();
        assert_eq!(surface.files.len(), 1);
        assert!(surface.files[0].has_sourcemap);
        assert_eq!(surface.files[0].sha256.len(), 64);

        let ep = surface
            .endpoints
            .iter()
            .find(|e| e.path == "/api/v2/health")
            .expect("expected /api/v2/health");
        assert_eq!(
            ep.original_source.as_deref(),
            Some("webpack:///src/api/health.ts")
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn generates_draft_plan_with_get_and_post_cases() {
        let dir = temp_dir("draft_plan");
        let file = dir.join("routes.js");
        fs::write(
            &file,
            r#"
            fetch("/api/v1/me");
            axios.post("/api/v1/orders", { sku: "abc", qty: 1 });
            "#,
        )
        .unwrap();

        let surface = analyze_paths(&[file]).unwrap();
        let profiles = vec!["anon".to_string(), "user_a".to_string()];
        let plan = generate_draft_plan(&surface, "https://api.example.com/", &profiles);

        assert_eq!(plan.profiles.len(), 2);
        let get_case = plan
            .cases
            .iter()
            .find(|c| c.method == "GET" && c.url == "https://api.example.com/api/v1/me")
            .expect("expected GET case");
        assert!(get_case.name.starts_with("[GET]"));
        assert!(get_case.body.is_none());

        let post_case = plan
            .cases
            .iter()
            .find(|c| c.method == "POST" && c.url == "https://api.example.com/api/v1/orders")
            .expect("expected POST case");
        assert!(post_case.name.starts_with("[POST]"));
        let body = post_case.body.as_ref().expect("expected POST body");
        assert!(body.get("sku").is_some());
        assert!(body.get("qty").is_some());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn detects_relative_paths_without_leading_slash() {
        let dir = temp_dir("relative_paths");
        let file = dir.join("factory.js");
        fs::write(
            &file,
            r#"
            const p1 = "api/code/codeRequest/findByToken";
            const p2 = "v1/users/list";
            const p3 = "graphql";
            const p4 = "rpc/orders.get";
            const p5 = "auth/session/refresh";
            "#,
        )
        .unwrap();

        let surface = analyze_paths(&[file]).unwrap();
        assert!(surface
            .endpoints
            .iter()
            .any(|e| e.path == "/api/code/codeRequest/findByToken" && e.kind == "rest"));
        assert!(surface
            .endpoints
            .iter()
            .any(|e| e.path == "/v1/users/list" && e.kind == "rest"));
        assert!(surface
            .endpoints
            .iter()
            .any(|e| e.path == "/graphql" && e.kind == "graphql"));
        assert!(surface
            .endpoints
            .iter()
            .any(|e| e.path == "/rpc/orders.get" && e.kind == "rpc"));
        assert!(surface
            .endpoints
            .iter()
            .any(|e| e.path == "/auth/session/refresh" && e.kind == "rest"));

        let plan = generate_draft_plan(&surface, "https://app.example.com", &["anon".into()]);
        assert!(plan
            .cases
            .iter()
            .any(|c| c.url == "https://app.example.com/api/code/codeRequest/findByToken"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn detects_base_variable_string_concatenation() {
        let dir = temp_dir("base_concat");
        let file = dir.join("concat.js");
        fs::write(
            &file,
            r#"
            function createOrder(payload) {
                return fetch(API_BASE + "api/orders/create", {
                    method: "POST",
                    body: JSON.stringify(payload)
                });
            }
            const itemUrl = baseUrl + "/v2/items/" + itemId;
            "#,
        )
        .unwrap();

        let surface = analyze_paths(&[file]).unwrap();
        let create = surface
            .endpoints
            .iter()
            .find(|e| e.path == "/api/orders/create" && e.method == "POST")
            .expect("expected POST /api/orders/create from API_BASE + string");
        assert_eq!(create.confidence, "template");
        assert!(create.call_site.as_deref().unwrap_or("").contains("API_BASE"));

        let item = surface
            .endpoints
            .iter()
            .find(|e| e.path == "/v2/items/:itemId")
            .expect("expected /v2/items/:itemId from baseUrl + string + var");
        assert_eq!(item.confidence, "template");
        assert!(item.call_site.is_some());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn infers_method_body_keys_and_call_site_from_generic_config_object() {
        let dir = temp_dir("generic_config");
        let file = dir.join("angular_factory.js");
        fs::write(
            &file,
            r#"
            function findByToken(token, userName) {
                return $http({
                    method: "POST",
                    url: "api/code/findByToken",
                    data: { token, userName }
                });
            }
            const wrapperConfig = {
                method: "POST",
                url: "api/profile/update",
                body: { displayName: "x", email: "y" }
            };
            "#,
        )
        .unwrap();

        let surface = analyze_paths(&[file]).unwrap();
        let ep = surface
            .endpoints
            .iter()
            .find(|e| e.path == "/api/code/findByToken" && e.method == "POST")
            .expect("expected POST /api/code/findByToken from $http config object");
        assert!(ep.body_keys.contains(&"token".to_string()));
        assert!(ep.body_keys.contains(&"userName".to_string()));
        let call_site = ep.call_site.as_deref().expect("expected non-empty call_site");
        assert!(!call_site.is_empty());
        assert!(call_site.len() <= 120);
        assert!(call_site.contains("api/code/findByToken"));

        let ep2 = surface
            .endpoints
            .iter()
            .find(|e| e.path == "/api/profile/update" && e.method == "POST")
            .expect("expected POST /api/profile/update from generic config object");
        assert!(ep2.body_keys.contains(&"displayName".to_string()));
        assert!(ep2.body_keys.contains(&"email".to_string()));
        assert!(ep2.call_site.as_deref().map(|s| !s.is_empty()).unwrap_or(false));

        let _ = fs::remove_dir_all(&dir);
    }
}
