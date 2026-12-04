#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::path::Path;

use chrono::Utc;
use rusqlite::{params, Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use surface_core::{
    BundleSurface, DiscoveredEndpoint, MatrixFinding, ProbeResult, Result, RunReceipt, SurfaceError,
};
use url::Url;

fn db_err(e: rusqlite::Error) -> SurfaceError {
    SurfaceError::Io(std::io::Error::other(format!("sqlite error: {e}")))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunSummary {
    pub run_id: String,
    pub kind: String,
    pub created_at: String,
    pub item_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoreStats {
    pub runs: usize,
    pub endpoints: usize,
    pub probe_results: usize,
    pub findings: usize,
    pub receipts: usize,
}

pub struct SurfaceStore {
    conn: Connection,
}

impl SurfaceStore {
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self> {
        let conn = Connection::open(path).map_err(db_err)?;
        let store = Self { conn };
        store.init_schema()?;
        Ok(store)
    }

    fn init_schema(&self) -> Result<()> {
        self.conn
            .execute_batch(
                "
                PRAGMA journal_mode = WAL;
                PRAGMA synchronous = NORMAL;
                PRAGMA foreign_keys = ON;

                CREATE TABLE IF NOT EXISTS runs (
                    run_id TEXT PRIMARY KEY,
                    kind TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    item_count INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS endpoints (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    run_id TEXT NOT NULL,
                    path TEXT NOT NULL,
                    method TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    operation_name TEXT,
                    body_keys_json TEXT NOT NULL,
                    auth_headers_json TEXT NOT NULL,
                    source_file TEXT NOT NULL,
                    original_source TEXT,
                    confidence TEXT NOT NULL
                );

                CREATE VIRTUAL TABLE IF NOT EXISTS endpoints_fts USING fts5(
                    path,
                    method,
                    kind,
                    operation_name,
                    source_file,
                    content='endpoints',
                    content_rowid='id'
                );

                CREATE TRIGGER IF NOT EXISTS endpoints_ai AFTER INSERT ON endpoints BEGIN
                    INSERT INTO endpoints_fts(rowid, path, method, kind, operation_name, source_file)
                    VALUES (new.id, new.path, new.method, new.kind, COALESCE(new.operation_name, ''), new.source_file);
                END;

                CREATE TRIGGER IF NOT EXISTS endpoints_ad AFTER DELETE ON endpoints BEGIN
                    INSERT INTO endpoints_fts(endpoints_fts, rowid, path, method, kind, operation_name, source_file)
                    VALUES ('delete', old.id, old.path, old.method, old.kind, COALESCE(old.operation_name, ''), old.source_file);
                END;

                CREATE TABLE IF NOT EXISTS probe_results (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    run_id TEXT NOT NULL,
                    case_name TEXT NOT NULL,
                    profile TEXT NOT NULL,
                    method TEXT NOT NULL,
                    url TEXT NOT NULL,
                    status INTEGER NOT NULL,
                    elapsed_ms INTEGER NOT NULL,
                    payload_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    run_id TEXT NOT NULL,
                    case_name TEXT NOT NULL,
                    baseline_profile TEXT NOT NULL,
                    compared_profile TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    baseline_status INTEGER NOT NULL,
                    compared_status INTEGER NOT NULL,
                    detail TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS receipts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    run_id TEXT NOT NULL,
                    generated_at TEXT NOT NULL,
                    policy_sha256 TEXT NOT NULL,
                    plan_sha256 TEXT NOT NULL,
                    report_sha256 TEXT NOT NULL,
                    total_requests INTEGER NOT NULL,
                    receipt_sha256 TEXT NOT NULL
                );
                ",
            )
            .map_err(db_err)?;
        Ok(())
    }

    pub fn save_surface(&self, run_id: &str, surface: &BundleSurface) -> Result<()> {
        let now = surface.generated_at.to_rfc3339();
        self.conn
            .execute(
                "INSERT OR REPLACE INTO runs (run_id, kind, created_at, item_count) VALUES (?1, 'surface', ?2, ?3)",
                params![run_id, now, surface.endpoints.len() as i64],
            )
            .map_err(db_err)?;

        let mut stmt = self
            .conn
            .prepare(
                "INSERT INTO endpoints (run_id, path, method, kind, operation_name, body_keys_json, auth_headers_json, source_file, original_source, confidence)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            )
            .map_err(db_err)?;

        for ep in &surface.endpoints {
            let body_keys = serde_json::to_string(&ep.body_keys)?;
            let auth_headers = serde_json::to_string(&ep.auth_headers)?;
            stmt.execute(params![
                run_id,
                ep.path,
                ep.method,
                ep.kind,
                ep.operation_name,
                body_keys,
                auth_headers,
                ep.source_file,
                ep.original_source,
                ep.confidence,
            ])
            .map_err(db_err)?;
        }
        Ok(())
    }

    pub fn save_probe_run(&self, run_id: &str, results: &[ProbeResult]) -> Result<()> {
        let now = Utc::now().to_rfc3339();
        self.conn
            .execute(
                "INSERT OR REPLACE INTO runs (run_id, kind, created_at, item_count) VALUES (?1, 'probe', ?2, ?3)",
                params![run_id, now, results.len() as i64],
            )
            .map_err(db_err)?;

        let mut stmt = self
            .conn
            .prepare(
                "INSERT INTO probe_results (run_id, case_name, profile, method, url, status, elapsed_ms, payload_json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )
            .map_err(db_err)?;

        for r in results {
            let payload = serde_json::to_string(r)?;
            stmt.execute(params![
                run_id,
                r.case_name,
                r.profile,
                r.method,
                r.url,
                r.status as i64,
                r.elapsed_ms as i64,
                payload,
            ])
            .map_err(db_err)?;
        }
        Ok(())
    }

    pub fn save_findings(&self, run_id: &str, findings: &[MatrixFinding]) -> Result<()> {
        let mut stmt = self
            .conn
            .prepare(
                "INSERT INTO findings (run_id, case_name, baseline_profile, compared_profile, verdict, baseline_status, compared_status, detail, payload_json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            )
            .map_err(db_err)?;

        for f in findings {
            let verdict = serde_json::to_string(&f.verdict)?;
            let payload = serde_json::to_string(f)?;
            stmt.execute(params![
                run_id,
                f.case_name,
                f.baseline_profile,
                f.compared_profile,
                verdict,
                f.baseline_status as i64,
                f.compared_status as i64,
                f.detail,
                payload,
            ])
            .map_err(db_err)?;
        }
        Ok(())
    }

    pub fn save_receipt(&self, run_id: &str, receipt: &RunReceipt) -> Result<()> {
        self.conn
            .execute(
                "INSERT INTO receipts (run_id, generated_at, policy_sha256, plan_sha256, report_sha256, total_requests, receipt_sha256)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    run_id,
                    receipt.generated_at.to_rfc3339(),
                    receipt.policy_sha256,
                    receipt.plan_sha256,
                    receipt.report_sha256,
                    receipt.total_requests as i64,
                    receipt.receipt_sha256,
                ],
            )
            .map_err(db_err)?;
        Ok(())
    }

    pub fn search_endpoints(&self, query: &str, limit: usize) -> Result<Vec<DiscoveredEndpoint>> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT e.path, e.method, e.kind, e.operation_name, e.body_keys_json, e.auth_headers_json, e.source_file, e.original_source, e.confidence
                 FROM endpoints_fts f
                 JOIN endpoints e ON e.id = f.rowid
                 WHERE endpoints_fts MATCH ?1
                 LIMIT ?2",
            )
            .map_err(db_err)?;

        let rows = stmt
            .query_map(params![query, limit as i64], |row| {
                let body_keys_str: String = row.get(4)?;
                let auth_headers_str: String = row.get(5)?;
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, Option<String>>(3)?,
                    body_keys_str,
                    auth_headers_str,
                    row.get::<_, String>(6)?,
                    row.get::<_, Option<String>>(7)?,
                    row.get::<_, String>(8)?,
                ))
            })
            .map_err(db_err)?;

        let mut out = Vec::new();
        for row in rows {
            let (
                path,
                method,
                kind,
                operation_name,
                body_keys_str,
                auth_headers_str,
                source_file,
                original_source,
                confidence,
            ) = row.map_err(db_err)?;
            let body_keys: Vec<String> = serde_json::from_str(&body_keys_str)?;
            let auth_headers: Vec<String> = serde_json::from_str(&auth_headers_str)?;
            out.push(DiscoveredEndpoint {
                path,
                method,
                kind,
                operation_name,
                body_keys,
                auth_headers,
                source_file,
                original_source,
                confidence,
            });
        }
        Ok(out)
    }

    pub fn list_runs(&self, limit: usize) -> Result<Vec<RunSummary>> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT run_id, kind, created_at, item_count FROM runs ORDER BY created_at DESC LIMIT ?1",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map(params![limit as i64], |row| {
                Ok(RunSummary {
                    run_id: row.get(0)?,
                    kind: row.get(1)?,
                    created_at: row.get(2)?,
                    item_count: row.get::<_, i64>(3)? as usize,
                })
            })
            .map_err(db_err)?;

        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(db_err)?);
        }
        Ok(out)
    }

    pub fn stats(&self) -> Result<StoreStats> {
        let count = |table: &str| -> Result<usize> {
            let sql = format!("SELECT COUNT(*) FROM {table}");
            let n: i64 = self
                .conn
                .query_row(&sql, [], |r| r.get(0))
                .map_err(db_err)?;
            Ok(n as usize)
        };
        Ok(StoreStats {
            runs: count("runs")?,
            endpoints: count("endpoints")?,
            probe_results: count("probe_results")?,
            findings: count("findings")?,
            receipts: count("receipts")?,
        })
    }
}

fn extract_path_from_url_or_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(u) = Url::parse(trimmed) {
        return Some(u.path().to_string());
    }
    let path_only = trimmed.split(['?', '#']).next().unwrap_or(trimmed);
    if path_only.starts_with('/') {
        Some(path_only.to_string())
    } else {
        Some(format!("/{path_only}"))
    }
}

/// Reads `url` and/or `path` columns from the `exchanges` table in a `mashbox-looper` SQLite DB.
/// Cleanly returns an empty list if the `exchanges` table or columns are missing.
pub fn import_looper_db_paths(path: &Path) -> Result<Vec<String>> {
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(db_err)?;

    let table_exists: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='exchanges')",
            [],
            |r| r.get(0),
        )
        .map_err(db_err)?;
    if !table_exists {
        return Ok(Vec::new());
    }

    let mut cols_stmt = conn.prepare("PRAGMA table_info(exchanges)").map_err(db_err)?;
    let cols: BTreeSet<String> = cols_stmt
        .query_map([], |r| r.get::<_, String>(1))
        .map_err(db_err)?
        .filter_map(|r| r.ok())
        .map(|c| c.to_ascii_lowercase())
        .collect();

    let col = if cols.contains("path") {
        "path"
    } else if cols.contains("url") {
        "url"
    } else {
        return Ok(Vec::new());
    };

    let sql = format!("SELECT {col} FROM exchanges WHERE {col} IS NOT NULL");
    let mut stmt = conn.prepare(&sql).map_err(db_err)?;
    let rows = stmt
        .query_map([], |r| r.get::<_, String>(0))
        .map_err(db_err)?;

    let mut out = BTreeSet::new();
    for row in rows {
        let raw = row.map_err(db_err)?;
        if let Some(p) = extract_path_from_url_or_path(&raw) {
            out.insert(p);
        }
    }
    Ok(out.into_iter().collect())
}

/// Extracts unique URL paths from a HAR 1.2 JSON file.
pub fn import_har_paths(path: &Path) -> Result<Vec<String>> {
    let bytes = std::fs::read(path)?;
    let doc: Value = serde_json::from_slice(&bytes)?;
    let mut out = BTreeSet::new();
    if let Some(entries) = doc
        .get("log")
        .and_then(|l| l.get("entries"))
        .and_then(|e| e.as_array())
    {
        for entry in entries {
            if let Some(raw_url) = entry
                .get("request")
                .and_then(|r| r.get("url"))
                .and_then(|u| u.as_str())
            {
                if let Some(p) = extract_path_from_url_or_path(raw_url) {
                    out.insert(p);
                }
            }
        }
    }
    Ok(out.into_iter().collect())
}

/// Extracts unique path keys under `paths` in an OpenAPI 3.x JSON document.
pub fn import_openapi_paths(path: &Path) -> Result<Vec<String>> {
    let bytes = std::fs::read(path)?;
    let doc: Value = serde_json::from_slice(&bytes)?;
    let mut out = BTreeSet::new();
    if let Some(paths) = doc.get("paths").and_then(|p| p.as_object()) {
        for key in paths.keys() {
            out.insert(key.clone());
        }
    }
    Ok(out.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::time::{SystemTime, UNIX_EPOCH};
    use surface_core::AuthVerdict;

    fn temp_path(name: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("surface_store_test_{name}_{nanos}"))
    }

    #[test]
    fn sqlite_wal_fts5_round_trip() {
        let db_path = temp_path("roundtrip.sqlite");
        let store = SurfaceStore::open(&db_path).unwrap();

        let surface = BundleSurface {
            generated_at: Utc::now(),
            files: Vec::new(),
            endpoints: vec![
                DiscoveredEndpoint {
                    path: "/v1/admin/users".into(),
                    method: "GET".into(),
                    kind: "rest".into(),
                    operation_name: Some("ListUsers".into()),
                    body_keys: vec![],
                    auth_headers: vec!["Authorization".into()],
                    source_file: "admin.js".into(),
                    original_source: None,
                    confidence: "ast".into(),
                },
                DiscoveredEndpoint {
                    path: "/v1/billing/invoices".into(),
                    method: "GET".into(),
                    kind: "rest".into(),
                    operation_name: None,
                    body_keys: vec![],
                    auth_headers: vec![],
                    source_file: "billing.js".into(),
                    original_source: None,
                    confidence: "ast".into(),
                },
            ],
            urls: vec![],
            auth_header_names: vec!["Authorization".into()],
            remote_chunks: vec![],
        };

        store.save_surface("run-1", &surface).unwrap();

        let probe = ProbeResult {
            case_name: "admin_users".into(),
            profile: "anon".into(),
            method: "GET".into(),
            url: "https://api.example.com/v1/admin/users".into(),
            status: 401,
            content_type: "application/json".into(),
            body_bytes: 20,
            elapsed_ms: 12,
            redirects: vec![],
            set_cookie_names: vec![],
            body_preview: "{}".into(),
            body_json: Some(json!({})),
            error: String::new(),
        };
        store.save_probe_run("run-2", &[probe]).unwrap();

        let finding = MatrixFinding {
            case_name: "admin_users".into(),
            baseline_profile: "admin".into(),
            compared_profile: "anon".into(),
            verdict: AuthVerdict::DeniedClean,
            baseline_status: 200,
            compared_status: 401,
            detail: "cleanly denied".into(),
            extra_keys: vec![],
            missing_keys: vec![],
        };
        store.save_findings("run-2", &[finding]).unwrap();

        let receipt = RunReceipt::compute(b"pol", b"plan", b"rep", 1);
        store.save_receipt("run-2", &receipt).unwrap();

        let hits = store.search_endpoints("admin", 10).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].path, "/v1/admin/users");

        let runs = store.list_runs(10).unwrap();
        assert_eq!(runs.len(), 2);

        let stats = store.stats().unwrap();
        assert_eq!(
            stats,
            StoreStats {
                runs: 2,
                endpoints: 2,
                probe_results: 1,
                findings: 1,
                receipts: 1,
            }
        );

        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_file(db_path.with_extension("sqlite-wal"));
        let _ = std::fs::remove_file(db_path.with_extension("sqlite-shm"));
    }

    #[test]
    fn imports_looper_db_paths_and_handles_missing_table() {
        let db_path = temp_path("looper.sqlite");
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE exchanges (id INTEGER PRIMARY KEY, url TEXT);
                 INSERT INTO exchanges (url) VALUES ('https://api.example.com/v1/orders/42?foo=bar');
                 INSERT INTO exchanges (url) VALUES ('https://api.example.com/v1/me');",
            )
            .unwrap();
        }
        let paths = import_looper_db_paths(&db_path).unwrap();
        assert_eq!(paths, vec!["/v1/me", "/v1/orders/42"]);
        let _ = std::fs::remove_file(&db_path);

        let empty_db = temp_path("empty.sqlite");
        {
            let _conn = Connection::open(&empty_db).unwrap();
        }
        let empty_paths = import_looper_db_paths(&empty_db).unwrap();
        assert!(empty_paths.is_empty());
        let _ = std::fs::remove_file(&empty_db);
    }

    #[test]
    fn imports_har_paths() {
        let har_path = temp_path("sample.har");
        let har = json!({
            "log": {
                "version": "1.2",
                "entries": [
                    { "request": { "url": "https://api.example.com/v1/items/123?page=1" } },
                    { "request": { "url": "https://api.example.com/v1/health" } }
                ]
            }
        });
        std::fs::write(&har_path, serde_json::to_vec(&har).unwrap()).unwrap();
        let paths = import_har_paths(&har_path).unwrap();
        assert_eq!(paths, vec!["/v1/health", "/v1/items/123"]);
        let _ = std::fs::remove_file(&har_path);
    }

    #[test]
    fn imports_openapi_paths() {
        let oa_path = temp_path("openapi.json");
        let oa = json!({
            "openapi": "3.1.0",
            "paths": {
                "/v1/users/{id}": { "get": {} },
                "/v1/health": { "get": {} }
            }
        });
        std::fs::write(&oa_path, serde_json::to_vec(&oa).unwrap()).unwrap();
        let paths = import_openapi_paths(&oa_path).unwrap();
        assert_eq!(paths, vec!["/v1/health", "/v1/users/{id}"]);
        let _ = std::fs::remove_file(&oa_path);
    }
}
