---
name: mashbox-surface
description: Operational guide for the 6-tool mashbox-surface MCP server (JS/TS bundle AST surface discovery, source-map resolution, three-way reconciliation with mashbox-looper/HAR and OpenAPI, policy-locked multi-role auth-matrix probing, PR build-to-build surface diffing, and RunReceipt verification). Load when you want compact workflow recipes on top of the self-describing MCP schema.
---

# mashbox-surface Agent Workflow

The 6-tool MCP schema is self-describing (`ms_analyze`, `ms_reconcile`, `ms_probe`, `ms_diff`, `ms_policy`, `ms_project`). Use these recipes to run deterministic, policy-locked API surface audits.

## Workflow Recipes

### 1. Bundle AST Discovery -> Draft Probe Plan

Parse built JS/TS bundles (resolving `.map` source maps when present) and emit a draft probe plan scoped to your target base URL and role profiles:

```json
ms_analyze({
  "paths": ["./dist/assets/*.js", "./dist/chunks/*.js"],
  "base_url": "https://api.example.com",
  "profiles": ["admin", "member", "unauth"]
})
```

Review the extracted routes, methods, GraphQL operations, and parameter templates before locking a policy and running any live probes.

### 2. Three-Way Reconciliation (`mashbox-looper` + OpenAPI)

Cross-reference the static bundle surface against live traffic captured in a `mashbox-looper` SQLite DB (or HAR 1.2) and your OpenAPI 3.x spec to surface undocumented, shadow, or unexercised endpoints:

```json
ms_reconcile({
  "bundle_report": "./out/surface.json",
  "looper_db": "./session.mbxlooper.db",
  "openapi": "./specs/openapi.yaml"
})
```

You can also pass `"har": "./session.har"` instead of (or alongside) `looper_db`.

### 3. Policy-Locked Multi-Role Auth-Matrix Probing

Always validate `policy.json` first (enforcing allowed hosts, SSRF blocks, mandatory headers, and rate/request caps), then execute the probe plan against your baseline role:

```json
ms_policy({"action": "validate", "path": "./policy.json"})
ms_probe({
  "plan": "./out/plan.json",
  "policy": "./policy.json",
  "allow_post": false,
  "baseline_profile": "admin"
})
```

`allow_post` defaults to `false` (read-only methods only). After the run completes, inspect auth-matrix verdicts by `run_id`:

```json
ms_diff({"run_id": "<run_id>"})
```

### 4. PR Build-to-Build Surface Diffing

Compare the bundle surface of a base branch build against a PR build to catch newly exposed endpoints, removed routes, or method/parameter changes before merge:

```json
ms_diff({
  "old_surface": "./out/surface-main.json",
  "new_surface": "./out/surface-pr.json"
})
```

### 5. Verifying Run Receipts & Querying the Project Store

Cryptographically verify a `RunReceipt` emitted by `ms_probe` (confirming policy hash, plan hash, and zero-secret integrity):

```json
ms_policy({"action": "verify_receipt", "path": "./out/receipt.json"})
```

Query past runs, search indexed endpoints, or export a Markdown report from `.mbxsurface.db`:

```json
ms_project({"action": "stats"})
ms_project({"action": "runs", "limit": 10})
ms_project({"action": "search", "query": "/api/v1/admin", "limit": 25})
ms_project({"action": "export_markdown", "query": "<run_id>"})
```

## Guardrails

- **Never bypass `policy.json`:** Every live probe requires a valid policy file with explicit host allowlists and rate limits.
- **Keep `allow_post: false` unless explicitly authorized** to send state-changing requests.
- **Zero-secret reports:** Credentials stay in environment/profile bindings and are never written into surface reports, diffs, or `RunReceipt` artifacts.

## Minimal Copy-Paste Schemas

### `policy.json` (required by `ms_probe` / `probe` and `ms_policy` / `policy validate`)

```json
{
  "allowed_hosts": ["api.example.com"],
  "required_headers": {
    "X-QA-Origin": "mashbox-surface"
  },
  "max_rps": 10,
  "max_requests": 500,
  "scrub_pii": true
}
```
For local `127.0.0.1` / `localhost` testing only, add `"allow_http_loopback": true`.

### `plan.json` (required by `ms_probe` / `probe`)

```json
{
  "profiles": {
    "anon": { "headers": {} },
    "member_a": { "headers": { "Authorization": "Bearer <TOKEN_A>" } },
    "member_b": { "headers": { "Authorization": "Bearer <TOKEN_B>" } }
  },
  "seeds": [
    {
      "name": "seed_me",
      "profile": "member_a",
      "url": "https://api.example.com/v1/me",
      "extract": { "org_id": "data.org_id" }
    }
  ],
  "cases": [
    {
      "name": "get_org",
      "method": "GET",
      "url": "https://api.example.com/v1/orgs/{{member_a.org_id}}",
      "profiles": ["member_a", "member_b", "anon"]
    }
  ]
}
```

## CLI Quick Reference (1:1 with MCP)

```sh
mashbox-surface analyze ./dist/*.js -o surface.json --base-url https://api.example.com --draft-plan plan.json
mashbox-surface reconcile surface.json --looper-db ./session.mbxlooper.db --openapi ./openapi.json -o reconcile.json
mashbox-surface policy validate policy.json
mashbox-surface probe plan.json --policy policy.json --baseline member_a -o probe-report.json --markdown report.md
mashbox-surface policy verify-receipt probe-report.json
mashbox-surface diff old-surface.json new-surface.json --markdown
```
