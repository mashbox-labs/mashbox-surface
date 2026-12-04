#![forbid(unsafe_code)]

use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use chrono::Utc;
use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use surface_ast::{analyze_paths, generate_draft_plan};
use surface_core::{
    AuthVerdict, BundleSurface, MatrixFinding, PlanFile, PolicyConfig, ProbeResult, RunReceipt,
};
use surface_diff::{
    diff_surfaces, evaluate_auth_matrix, export_curl, export_har, format_enum_csv,
    format_markdown_summary, reconcile,
};
use surface_probe::{execute_enum, execute_plan, ProbeOptions};
use surface_store::{
    import_har_paths, import_looper_db_paths_filtered, import_openapi_paths, SurfaceStore,
};

#[derive(Parser)]
#[command(
    name = "mashbox-surface",
    version,
    about = "Frontend surface discovery, three-way reconciliation, and policy-locked auth-matrix QA engine"
)]
struct Cli {
    /// Optional SQLite project store (.mbxsurface.db)
    #[arg(long, global = true)]
    project: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// AST-parse JS/TS bundles, resolve source maps, and optionally emit a draft probe plan
    Analyze {
        /// JS/TS bundle files, directories, or globs
        paths: Vec<String>,
        /// Output JSON report path (default: stdout)
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Optional base URL to emit a draft plan.json
        #[arg(long)]
        base_url: Option<String>,
        /// Role profile names for draft plan
        #[arg(long, value_delimiter = ',')]
        profiles: Vec<String>,
        /// Output path for draft plan JSON (requires --base-url)
        #[arg(long)]
        draft_plan: Option<PathBuf>,
    },
    /// Three-way reconciliation across bundle surface, mashbox-looper DB / HAR, and OpenAPI spec
    Reconcile {
        /// Bundle surface JSON report path
        bundle_report: PathBuf,
        /// Optional mashbox-looper SQLite DB
        #[arg(long)]
        looper_db: Option<PathBuf>,
        /// Filter mashbox-looper DB paths to these hostnames (comma-separated)
        #[arg(long, value_delimiter = ',')]
        hosts: Vec<String>,
        /// Only output unexercised bundle routes (zero live traffic)
        #[arg(long)]
        unexercised: bool,
        /// Optional HAR 1.2 capture file
        #[arg(long)]
        har: Option<PathBuf>,
        /// Optional OpenAPI 3.x JSON spec
        #[arg(long)]
        openapi: Option<PathBuf>,
        /// Output JSON path (default: stdout)
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Execute a policy-locked multi-role probe plan and emit a signed RunReceipt
    Probe {
        /// Probe plan JSON path
        plan: PathBuf,
        /// Policy JSON path (allowed_hosts, required_headers, rate caps)
        #[arg(long)]
        policy: PathBuf,
        /// Enable POST requests (still blocked: PUT/PATCH/DELETE/CONNECT/TRACE)
        #[arg(long)]
        allow_post: bool,
        /// Print exact request bytes without sending network traffic
        #[arg(long)]
        dry_run: bool,
        /// Repeat each request N times and record timing jitter stats
        #[arg(long, default_value_t = 1)]
        repeat: usize,
        /// Run input variation matrix on JSON bodies
        #[arg(long)]
        variants: bool,
        /// Per-request timeout in seconds
        #[arg(long, default_value_t = 15)]
        timeout: u64,
        /// Baseline profile for auth-matrix verdict comparison
        #[arg(long, default_value = "member_a")]
        baseline: String,
        /// Output report JSON path (default: stdout)
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Optional Markdown summary output path
        #[arg(long)]
        markdown: Option<PathBuf>,
        /// Optional HAR 1.2 export output path
        #[arg(long)]
        export_har: Option<PathBuf>,
        /// Optional RunReceipt JSON output path
        #[arg(long)]
        receipt: Option<PathBuf>,
    },
    /// Policy-rate-limited path/parameter enumeration from a wordlist
    Enum {
        /// Base HTTPS URL (must be allowlisted in policy.json)
        base_url: String,
        /// Wordlist file (one path per line)
        #[arg(long)]
        wordlist: PathBuf,
        /// Policy JSON path
        #[arg(long)]
        policy: PathBuf,
        /// Output CSV instead of JSON
        #[arg(long)]
        csv: bool,
        /// Output file path (default: stdout)
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Diff two bundle surfaces (old vs new)
    Diff {
        /// Old bundle surface JSON
        old_surface: PathBuf,
        /// New bundle surface JSON
        new_surface: PathBuf,
        /// Output Markdown instead of JSON
        #[arg(long)]
        markdown: bool,
    },
    /// Validate a policy.json or verify a RunReceipt
    Policy {
        #[command(subcommand)]
        action: PolicyAction,
    },
    /// Query the .mbxsurface.db project store
    Project {
        #[command(subcommand)]
        action: ProjectAction,
    },
    /// Run resident NDJSON daemon for the MCP server
    Serve {
        /// Project SQLite path
        #[arg(long)]
        project: PathBuf,
    },
}

#[derive(Subcommand)]
enum PolicyAction {
    /// Validate policy.json invariants
    Validate { path: PathBuf },
    /// Cryptographically verify a RunReceipt JSON
    VerifyReceipt { path: PathBuf },
}

#[derive(Subcommand)]
enum ProjectAction {
    /// Show store statistics
    Stats,
    /// Full-text search discovered endpoints
    Search {
        query: String,
        #[arg(long, default_value_t = 25)]
        limit: usize,
    },
    /// List recent runs
    Runs {
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
}

#[derive(Debug, Serialize, Deserialize)]
struct ProbeReport {
    run_id: String,
    generated_at: chrono::DateTime<Utc>,
    total_requests: usize,
    results: Vec<ProbeResult>,
    findings: Vec<MatrixFinding>,
    receipt: RunReceipt,
}

fn expand_paths(raw_paths: &[String]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for raw in raw_paths {
        let p = PathBuf::from(raw);
        if p.exists() {
            out.push(p);
        } else if let Ok(entries) = glob::glob(raw) {
            for entry in entries.flatten() {
                out.push(entry);
            }
        } else {
            out.push(p);
        }
    }
    out
}

fn read_json_file<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    serde_json::from_slice(&bytes).map_err(|e| format!("invalid JSON in {}: {e}", path.display()))
}

fn write_output(path: Option<&Path>, text: &str) -> Result<(), String> {
    if let Some(p) = path {
        if let Some(parent) = p.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
            }
        }
        std::fs::write(p, text).map_err(|e| format!("failed to write {}: {e}", p.display()))?;
    } else {
        println!("{text}");
    }
    Ok(())
}

fn new_run_id(prefix: &str) -> String {
    format!("{prefix}-{}", Utc::now().format("%Y%m%dT%H%M%S%.3fZ"))
}

fn open_optional_store(project: Option<&Path>) -> Result<Option<SurfaceStore>, String> {
    match project {
        Some(p) => SurfaceStore::open(p)
            .map(Some)
            .map_err(|e| format!("failed to open store {}: {e}", p.display())),
        None => Ok(None),
    }
}

async fn run_cli(cli: Cli) -> Result<ExitCode, String> {
    match cli.command {
        Commands::Analyze {
            paths,
            output,
            base_url,
            profiles,
            draft_plan,
        } => {
            let expanded = expand_paths(&paths);
            let surface = analyze_paths(&expanded).map_err(|e| e.to_string())?;
            if let Some(store) = open_optional_store(cli.project.as_deref())? {
                let run_id = new_run_id("analyze");
                store
                    .save_surface(&run_id, &surface)
                    .map_err(|e| e.to_string())?;
            }
            if let Some(base) = base_url {
                let profs = if profiles.is_empty() {
                    vec!["anon".into(), "member_a".into(), "member_b".into()]
                } else {
                    profiles
                };
                let plan = generate_draft_plan(&surface, &base, &profs);
                let plan_json = serde_json::to_string_pretty(&plan).map_err(|e| e.to_string())?;
                if let Some(dp) = draft_plan {
                    write_output(Some(&dp), &plan_json)?;
                }
            }
            let text = serde_json::to_string_pretty(&surface).map_err(|e| e.to_string())?;
            write_output(output.as_deref(), &text)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Reconcile {
            bundle_report,
            looper_db,
            hosts,
            unexercised,
            har,
            openapi,
            output,
        } => {
            let surface: BundleSurface = read_json_file(&bundle_report)?;
            let mut live_paths = Vec::new();
            if let Some(db) = looper_db {
                live_paths.extend(
                    import_looper_db_paths_filtered(&db, &hosts).map_err(|e| e.to_string())?,
                );
            }
            if let Some(h) = har {
                live_paths.extend(import_har_paths(&h).map_err(|e| e.to_string())?);
            }
            let openapi_paths = if let Some(oa) = openapi {
                import_openapi_paths(&oa).map_err(|e| e.to_string())?
            } else {
                Vec::new()
            };
            let report = reconcile(&surface, &live_paths, &openapi_paths);
            let text = if unexercised {
                serde_json::to_string_pretty(&report.bundle_only_shadow)
                    .map_err(|e| e.to_string())?
            } else {
                serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
            };
            write_output(output.as_deref(), &text)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Probe {
            plan,
            policy,
            allow_post,
            dry_run,
            repeat,
            variants,
            timeout,
            baseline,
            output,
            markdown,
            export_har: export_har_path,
            receipt,
        } => {
            let policy_bytes =
                std::fs::read(&policy).map_err(|e| format!("failed to read policy: {e}"))?;
            let plan_bytes =
                std::fs::read(&plan).map_err(|e| format!("failed to read plan: {e}"))?;
            let policy_cfg: PolicyConfig =
                serde_json::from_slice(&policy_bytes).map_err(|e| format!("invalid policy: {e}"))?;
            let plan_cfg: PlanFile =
                serde_json::from_slice(&plan_bytes).map_err(|e| format!("invalid plan: {e}"))?;

            let opts = ProbeOptions {
                allow_post,
                timeout_secs: timeout,
                dry_run,
                repeat: repeat.max(1),
                run_variants: variants,
            };
            let run_out = execute_plan(&plan_cfg, &policy_cfg, &opts)
                .await
                .map_err(|e| e.to_string())?;
            let findings = evaluate_auth_matrix(&run_out.results, &baseline);
            let run_id = new_run_id("probe");

            let results_bytes =
                serde_json::to_vec(&run_out.results).map_err(|e| e.to_string())?;
            let run_receipt = RunReceipt::compute(
                &policy_bytes,
                &plan_bytes,
                &results_bytes,
                run_out.total_requests,
            );

            if let Some(store) = open_optional_store(cli.project.as_deref())? {
                store
                    .save_probe_run(&run_id, &run_out.results)
                    .map_err(|e| e.to_string())?;
                store
                    .save_findings(&run_id, &findings)
                    .map_err(|e| e.to_string())?;
                store
                    .save_receipt(&run_id, &run_receipt)
                    .map_err(|e| e.to_string())?;
            }

            if let Some(rcpt_path) = receipt {
                let r_txt = serde_json::to_string_pretty(&run_receipt).map_err(|e| e.to_string())?;
                write_output(Some(&rcpt_path), &r_txt)?;
            }
            if let Some(md_path) = markdown {
                let md = format_markdown_summary(&findings, None, None);
                write_output(Some(&md_path), &md)?;
            }
            if let Some(har_p) = export_har_path {
                let har_val = export_har(&run_out.results);
                let har_txt = serde_json::to_string_pretty(&har_val).map_err(|e| e.to_string())?;
                write_output(Some(&har_p), &har_txt)?;
            }

            let has_auth_leak = findings.iter().any(|f| {
                matches!(
                    f.verdict,
                    AuthVerdict::AuthLeak | AuthVerdict::PartialFieldLeak | AuthVerdict::PiiExposure
                )
            });
            let has_drift = findings
                .iter()
                .any(|f| matches!(f.verdict, AuthVerdict::SchemaDrift));

            let report = ProbeReport {
                run_id,
                generated_at: Utc::now(),
                total_requests: run_out.total_requests,
                results: run_out.results,
                findings,
                receipt: run_receipt,
            };
            let text = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
            write_output(output.as_deref(), &text)?;

            if has_auth_leak {
                Ok(ExitCode::from(2))
            } else if has_drift {
                Ok(ExitCode::from(3))
            } else {
                Ok(ExitCode::SUCCESS)
            }
        }
        Commands::Enum {
            base_url,
            wordlist,
            policy,
            csv,
            output,
        } => {
            let policy_cfg: PolicyConfig = read_json_file(&policy)?;
            let raw_words = std::fs::read_to_string(&wordlist)
                .map_err(|e| format!("failed to read wordlist: {e}"))?;
            let paths: Vec<String> = raw_words
                .lines()
                .map(|l| l.trim().to_string())
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .collect();
            let opts = ProbeOptions::default();
            let report = execute_enum(&base_url, &paths, &policy_cfg, &opts)
                .await
                .map_err(|e| e.to_string())?;
            let text = if csv {
                format_enum_csv(&report)
            } else {
                serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
            };
            write_output(output.as_deref(), &text)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Diff {
            old_surface,
            new_surface,
            markdown,
        } => {
            let old: BundleSurface = read_json_file(&old_surface)?;
            let new: BundleSurface = read_json_file(&new_surface)?;
            let diff = diff_surfaces(&old, &new);
            if markdown {
                println!("{}", format_markdown_summary(&[], Some(&diff), None));
            } else {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&diff).map_err(|e| e.to_string())?
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Policy { action } => match action {
            PolicyAction::Validate { path } => {
                let cfg: PolicyConfig = read_json_file(&path)?;
                cfg.validate().map_err(|e| e.to_string())?;
                println!(
                    "{}",
                    json!({
                        "valid": true,
                        "allowed_hosts": cfg.allowed_hosts,
                        "required_header_count": cfg.required_headers.len(),
                        "max_rps": cfg.max_rps,
                        "max_requests": cfg.max_requests
                    })
                );
                Ok(ExitCode::SUCCESS)
            }
            PolicyAction::VerifyReceipt { path } => {
                let raw: Value = read_json_file(&path)?;
                let rcpt_val = raw.get("receipt").cloned().unwrap_or(raw);
                let rcpt: RunReceipt = serde_json::from_value(rcpt_val)
                    .map_err(|e| format!("invalid RunReceipt JSON: {e}"))?;
                let ok = rcpt.verify();
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "valid": ok,
                        "receipt_sha256": rcpt.receipt_sha256,
                        "total_requests": rcpt.total_requests
                    }))
                    .unwrap()
                );
                if ok {
                    Ok(ExitCode::SUCCESS)
                } else {
                    Ok(ExitCode::from(4))
                }
            }
        },
        Commands::Project { action } => {
            let project_path = cli
                .project
                .ok_or_else(|| "project commands require --project <path>".to_string())?;
            let store = SurfaceStore::open(&project_path).map_err(|e| e.to_string())?;
            match action {
                ProjectAction::Stats => {
                    let s = store.stats().map_err(|e| e.to_string())?;
                    println!("{}", serde_json::to_string_pretty(&s).map_err(|e| e.to_string())?);
                }
                ProjectAction::Search { query, limit } => {
                    let rows = store.search_endpoints(&query, limit).map_err(|e| e.to_string())?;
                    println!("{}", serde_json::to_string_pretty(&rows).map_err(|e| e.to_string())?);
                }
                ProjectAction::Runs { limit } => {
                    let runs = store.list_runs(limit).map_err(|e| e.to_string())?;
                    println!("{}", serde_json::to_string_pretty(&runs).map_err(|e| e.to_string())?);
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Serve { project } => {
            run_daemon(&project).await?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

#[derive(Deserialize)]
struct DaemonReq {
    id: Value,
    op: String,
    #[serde(default)]
    params: Value,
}

async fn run_daemon(project: &Path) -> Result<(), String> {
    let store = SurfaceStore::open(project).map_err(|e| e.to_string())?;
    let stdin = io::stdin();
    let mut stdout = io::stdout();

    for line in stdin.lock().lines() {
        let line = match line {
            Ok(l) => l,
            Err(_) => break,
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req: DaemonReq = match serde_json::from_str(trimmed) {
            Ok(r) => r,
            Err(e) => {
                let err = json!({"id": null, "ok": false, "error": {"code": "parse_error", "message": e.to_string()}});
                let _ = writeln!(stdout, "{err}");
                let _ = stdout.flush();
                continue;
            }
        };

        let resp = match handle_daemon_op(&store, project, &req.op, &req.params).await {
            Ok(result) => json!({"id": req.id, "ok": true, "result": result}),
            Err((code, msg)) => {
                json!({"id": req.id, "ok": false, "error": {"code": code, "message": msg}})
            }
        };
        if writeln!(stdout, "{resp}").is_err() {
            break;
        }
        let _ = stdout.flush();
    }
    Ok(())
}

fn runs_dir_for(project: &Path) -> PathBuf {
    let base = project.parent().unwrap_or_else(|| Path::new("."));
    let dir = base.join("runs");
    let _ = std::fs::create_dir_all(&dir);
    dir
}

fn default_looper_db_path() -> Option<PathBuf> {
    let home = std::env::var_os("HOME")?;
    let p = PathBuf::from(home).join(".local/share/mashbox-looper/default.db");
    if p.is_file() {
        Some(p)
    } else {
        None
    }
}

/// Resolves a file path, a `run_id` (e.g. `analyze-...` / `probe-...`), or `"latest"`
/// into an artifact path under `<project_dir>/runs/`.
fn resolve_artifact_path(
    store: &SurfaceStore,
    runs_dir: &Path,
    raw: &str,
    expected_kind: &str,
    suffix: &str,
) -> Result<PathBuf, (&'static str, String)> {
    let direct = PathBuf::from(raw);
    if direct.is_file() {
        return Ok(direct);
    }
    let target_id = if raw == "latest" {
        let runs = store
            .list_runs(50)
            .map_err(|e| ("store_error", e.to_string()))?;
        runs.into_iter()
            .find(|r| r.kind == expected_kind)
            .map(|r| r.run_id)
            .ok_or((
                "not_found",
                format!("no previous '{expected_kind}' run found in project store"),
            ))?
    } else {
        raw.to_string()
    };
    let candidate = runs_dir.join(format!("{target_id}{suffix}.json"));
    if candidate.is_file() {
        return Ok(candidate);
    }
    Err((
        "io_error",
        format!(
            "artifact not found for '{raw}' (checked {} and {})",
            direct.display(),
            candidate.display()
        ),
    ))
}

async fn handle_daemon_op(
    store: &SurfaceStore,
    project: &Path,
    op: &str,
    params: &Value,
) -> Result<Value, (&'static str, String)> {
    let runs_dir = runs_dir_for(project);
    match op {
        "analyze" => {
            let paths: Vec<String> = params
                .get("paths")
                .and_then(|v| serde_json::from_value(v.clone()).ok())
                .ok_or(("invalid_params", "paths array required".into()))?;
            let expanded = expand_paths(&paths);
            let surface = analyze_paths(&expanded).map_err(|e| ("analyze_error", e.to_string()))?;
            let run_id = new_run_id("analyze");
            let _ = store.save_surface(&run_id, &surface);

            let surface_path = runs_dir.join(format!("{run_id}.json"));
            if let Ok(txt) = serde_json::to_string_pretty(&surface) {
                let _ = std::fs::write(&surface_path, txt);
            }

            let mut out = json!({
                "run_id": run_id,
                "surface_path": surface_path.to_string_lossy(),
                "endpoint_count": surface.endpoints.len(),
                "surface": surface
            });
            if let Some(base_url) = params.get("base_url").and_then(|v| v.as_str()) {
                let profiles: Vec<String> = params
                    .get("profiles")
                    .and_then(|v| serde_json::from_value(v.clone()).ok())
                    .unwrap_or_else(|| vec!["anon".into(), "member_a".into(), "member_b".into()]);
                let draft = generate_draft_plan(
                    &serde_json::from_value::<BundleSurface>(out["surface"].clone()).unwrap(),
                    base_url,
                    &profiles,
                );
                let plan_path = runs_dir.join(format!("{run_id}-plan.json"));
                if let Ok(txt) = serde_json::to_string_pretty(&draft) {
                    let _ = std::fs::write(&plan_path, txt);
                }
                out["draft_plan_path"] = json!(plan_path.to_string_lossy());
                out["draft_plan"] = serde_json::to_value(draft).unwrap();
            }
            Ok(out)
        }
        "reconcile" => {
            let raw_bundle = params
                .get("bundle_report")
                .and_then(|v| v.as_str())
                .unwrap_or("latest");
            let bundle_path =
                resolve_artifact_path(store, &runs_dir, raw_bundle, "surface", "")?;
            let surface: BundleSurface =
                read_json_file(&bundle_path).map_err(|e| ("io_error", e))?;
            let hosts: Vec<String> = params
                .get("hosts")
                .and_then(|v| serde_json::from_value(v.clone()).ok())
                .unwrap_or_default();
            let unexercised = params
                .get("unexercised")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let mut live_paths = Vec::new();
            let har_param = params.get("har").and_then(|v| v.as_str());
            let looper_param = params.get("looper_db").and_then(|v| v.as_str());
            if let Some(db) = looper_param {
                let db_path = if db == "default" {
                    default_looper_db_path().ok_or((
                        "io_error",
                        "default mashbox-looper DB not found at ~/.local/share/mashbox-looper/default.db".into(),
                    ))?
                } else {
                    PathBuf::from(db)
                };
                live_paths.extend(
                    import_looper_db_paths_filtered(&db_path, &hosts)
                        .map_err(|e| ("import_error", e.to_string()))?,
                );
            } else if har_param.is_none() {
                if let Some(db_path) = default_looper_db_path() {
                    if let Ok(paths) = import_looper_db_paths_filtered(&db_path, &hosts) {
                        live_paths.extend(paths);
                    }
                }
            }
            if let Some(har) = har_param {
                live_paths.extend(
                    import_har_paths(Path::new(har)).map_err(|e| ("import_error", e.to_string()))?,
                );
            }
            let openapi_paths = if let Some(oa) = params.get("openapi").and_then(|v| v.as_str()) {
                import_openapi_paths(Path::new(oa)).map_err(|e| ("import_error", e.to_string()))?
            } else {
                Vec::new()
            };
            let report = reconcile(&surface, &live_paths, &openapi_paths);
            if unexercised {
                Ok(json!({"unexercised": report.bundle_only_shadow}))
            } else {
                serde_json::to_value(report).map_err(|e| ("json_error", e.to_string()))
            }
        }
        "probe" => {
            let policy_path = params
                .get("policy")
                .and_then(|v| v.as_str())
                .ok_or(("invalid_params", "policy path required".into()))?;
            let policy_bytes = std::fs::read(policy_path).map_err(|e| ("io_error", e.to_string()))?;
            let policy_cfg: PolicyConfig =
                serde_json::from_slice(&policy_bytes).map_err(|e| ("policy_error", e.to_string()))?;

            // Optional wordlist enumeration mode via ms_probe(wordlist=..., base_url=..., policy=...)
            if let (Some(wl_path), Some(base_url)) = (
                params.get("wordlist").and_then(|v| v.as_str()),
                params.get("base_url").and_then(|v| v.as_str()),
            ) {
                let raw_words =
                    std::fs::read_to_string(wl_path).map_err(|e| ("io_error", e.to_string()))?;
                let paths: Vec<String> = raw_words
                    .lines()
                    .map(|l| l.trim().to_string())
                    .filter(|l| !l.is_empty() && !l.starts_with('#'))
                    .collect();
                let opts = ProbeOptions {
                    dry_run: params.get("dry_run").and_then(|v| v.as_bool()).unwrap_or(false),
                    ..ProbeOptions::default()
                };
                let report = execute_enum(base_url, &paths, &policy_cfg, &opts)
                    .await
                    .map_err(|e| ("probe_error", e.to_string()))?;
                return serde_json::to_value(report).map_err(|e| ("json_error", e.to_string()));
            }

            let raw_plan = params
                .get("plan")
                .and_then(|v| v.as_str())
                .ok_or(("invalid_params", "plan path or run_id required".into()))?;
            let plan_path = resolve_artifact_path(store, &runs_dir, raw_plan, "surface", "-plan")?;
            let allow_post = params
                .get("allow_post")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let dry_run = params
                .get("dry_run")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let repeat = params
                .get("repeat")
                .and_then(|v| v.as_u64())
                .unwrap_or(1)
                .max(1) as usize;
            let run_variants = params
                .get("variants")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let baseline = params
                .get("baseline_profile")
                .and_then(|v| v.as_str())
                .unwrap_or("member_a");

            let plan_bytes = std::fs::read(&plan_path).map_err(|e| ("io_error", e.to_string()))?;
            let plan_cfg: PlanFile =
                serde_json::from_slice(&plan_bytes).map_err(|e| ("plan_error", e.to_string()))?;

            let opts = ProbeOptions {
                allow_post,
                timeout_secs: 15,
                dry_run,
                repeat,
                run_variants,
            };
            let run_out = execute_plan(&plan_cfg, &policy_cfg, &opts)
                .await
                .map_err(|e| ("probe_error", e.to_string()))?;
            let findings = evaluate_auth_matrix(&run_out.results, baseline);
            let run_id = new_run_id("probe");
            let results_bytes =
                serde_json::to_vec(&run_out.results).map_err(|e| ("json_error", e.to_string()))?;
            let receipt = RunReceipt::compute(
                &policy_bytes,
                &plan_bytes,
                &results_bytes,
                run_out.total_requests,
            );
            let _ = store.save_probe_run(&run_id, &run_out.results);
            let _ = store.save_findings(&run_id, &findings);
            let _ = store.save_receipt(&run_id, &receipt);

            let receipt_path = runs_dir.join(format!("{run_id}-receipt.json"));
            if let Ok(txt) = serde_json::to_string_pretty(&receipt) {
                let _ = std::fs::write(&receipt_path, txt);
            }

            Ok(json!({
                "run_id": run_id,
                "receipt_path": receipt_path.to_string_lossy(),
                "total_requests": run_out.total_requests,
                "results": run_out.results,
                "findings": findings,
                "timing_stats": run_out.timing_stats,
                "variant_diffs": run_out.variant_diffs,
                "receipt": receipt
            }))
        }
        "diff" => {
            if let (Some(old_raw), Some(new_raw)) = (
                params.get("old_surface").and_then(|v| v.as_str()),
                params.get("new_surface").and_then(|v| v.as_str()),
            ) {
                let old_p = resolve_artifact_path(store, &runs_dir, old_raw, "surface", "")?;
                let new_p = resolve_artifact_path(store, &runs_dir, new_raw, "surface", "")?;
                let old: BundleSurface = read_json_file(&old_p).map_err(|e| ("io_error", e))?;
                let new: BundleSurface = read_json_file(&new_p).map_err(|e| ("io_error", e))?;
                let diff = diff_surfaces(&old, &new);
                let md = format_markdown_summary(&[], Some(&diff), None);
                return Ok(json!({"diff": diff, "markdown": md}));
            }
            if let Some(run_id) = params.get("run_id").and_then(|v| v.as_str()) {
                let runs = store.list_runs(50).map_err(|e| ("store_error", e.to_string()))?;
                let matched = runs.into_iter().find(|r| r.run_id == run_id);
                let verdicts = store
                    .get_run_findings(run_id)
                    .map_err(|e| ("store_error", e.to_string()))?;
                return Ok(json!({"run_id": run_id, "run": matched, "verdicts": verdicts}));
            }
            Err(("invalid_params", "provide old_surface+new_surface or run_id".into()))
        }
        "policy" => {
            let action = params
                .get("action")
                .and_then(|v| v.as_str())
                .ok_or(("invalid_params", "action required".into()))?;
            let path = params
                .get("path")
                .and_then(|v| v.as_str())
                .ok_or(("invalid_params", "path or run_id required".into()))?;
            match action {
                "validate" => {
                    let cfg: PolicyConfig =
                        read_json_file(Path::new(path)).map_err(|e| ("io_error", e))?;
                    cfg.validate().map_err(|e| ("policy_error", e.to_string()))?;
                    Ok(json!({
                        "valid": true,
                        "allowed_hosts": cfg.allowed_hosts,
                        "required_header_count": cfg.required_headers.len(),
                        "max_rps": cfg.max_rps,
                        "max_requests": cfg.max_requests
                    }))
                }
                "verify_receipt" => {
                    let resolved =
                        resolve_artifact_path(store, &runs_dir, path, "probe", "-receipt")?;
                    let raw: Value = read_json_file(&resolved).map_err(|e| ("io_error", e))?;
                    let rcpt_val = raw.get("receipt").cloned().unwrap_or(raw);
                    let rcpt: RunReceipt = serde_json::from_value(rcpt_val)
                        .map_err(|e| ("invalid_receipt", e.to_string()))?;
                    Ok(json!({
                        "valid": rcpt.verify(),
                        "receipt_sha256": rcpt.receipt_sha256,
                        "total_requests": rcpt.total_requests
                    }))
                }
                _ => Err(("invalid_params", format!("unknown policy action: {action}"))),
            }
        }
        "project" => {
            let action = params
                .get("action")
                .and_then(|v| v.as_str())
                .ok_or(("invalid_params", "action required".into()))?;
            let limit = params
                .get("limit")
                .and_then(|v| v.as_u64())
                .unwrap_or(25) as usize;
            match action {
                "stats" => {
                    let s = store.stats().map_err(|e| ("store_error", e.to_string()))?;
                    serde_json::to_value(s).map_err(|e| ("json_error", e.to_string()))
                }
                "search" => {
                    let q = params
                        .get("query")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let rows = store
                        .search_endpoints(q, limit)
                        .map_err(|e| ("store_error", e.to_string()))?;
                    serde_json::to_value(rows).map_err(|e| ("json_error", e.to_string()))
                }
                "runs" => {
                    let runs = store
                        .list_runs(limit)
                        .map_err(|e| ("store_error", e.to_string()))?;
                    serde_json::to_value(runs).map_err(|e| ("json_error", e.to_string()))
                }
                "export_markdown" => {
                    if let Some(run_id) = params.get("query").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                        let findings = store
                            .get_run_findings(run_id)
                            .map_err(|e| ("store_error", e.to_string()))?;
                        let results = store
                            .get_run_results(run_id)
                            .map_err(|e| ("store_error", e.to_string()))?;
                        let mut md = format_markdown_summary(&findings, None, None);
                        if !results.is_empty() {
                            md.push_str(&format!("\n## Probed Cases ({run_id})\n\n"));
                            for r in &results {
                                md.push_str(&format!("- `{}` [{}] `{}` -> {} ({}B, {}ms)\n", r.case_name, r.profile, r.url, r.status, r.body_bytes, r.elapsed_ms));
                            }
                        }
                        return Ok(json!({"run_id": run_id, "markdown": md}));
                    }
                    let s = store.stats().map_err(|e| ("store_error", e.to_string()))?;
                    let runs = store.list_runs(limit).map_err(|e| ("store_error", e.to_string()))?;
                    let mut md = format!(
                        "# mashbox-surface Project Summary\n\n- Runs: {}\n- Endpoints: {}\n- Probe Results: {}\n- Findings: {}\n- Receipts: {}\n",
                        s.runs, s.endpoints, s.probe_results, s.findings, s.receipts
                    );
                    if !runs.is_empty() {
                        md.push_str("\n## Recent Runs\n\n");
                        for r in runs {
                            md.push_str(&format!("- `{}` ({}, {})\n", r.run_id, r.kind, r.created_at));
                        }
                    }
                    Ok(json!({"markdown": md}))
                }
                "export_har" => {
                    let run_id = params
                        .get("query")
                        .and_then(|v| v.as_str())
                        .ok_or(("invalid_params", "query (run_id) required for export_har".into()))?;
                    let results = store
                        .get_run_results(run_id)
                        .map_err(|e| ("store_error", e.to_string()))?;
                    Ok(export_har(&results))
                }
                "export_curl" => {
                    let run_id = params
                        .get("query")
                        .and_then(|v| v.as_str())
                        .ok_or(("invalid_params", "query (run_id) required for export_curl".into()))?;
                    let results = store
                        .get_run_results(run_id)
                        .map_err(|e| ("store_error", e.to_string()))?;
                    let cmds: Vec<String> = results.iter().map(export_curl).collect();
                    Ok(json!({"run_id": run_id, "curls": cmds}))
                }
                _ => Err(("invalid_params", format!("unknown project action: {action}"))),
            }
        }
        _ => Err(("unknown_op", format!("unknown daemon op: {op}"))),
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match run_cli(cli).await {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
