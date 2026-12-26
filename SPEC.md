# Marma: API Security Testing Framework

*Find the weak points before attackers do.*

**Full Rebuild Spec**

> Name meaning: in Kalari, *marma* points are the body's vulnerable spots. Marma finds the marma points of an API.

> How to use this file with Antigravity: put it in the project root as `SPEC.md`. For each phase, tell the agent: *"Read SPEC.md. Implement Phase N only. Do not touch other phases. Stop when the acceptance criteria pass and show me the proof."* Finish and commit one phase before starting the next.

---

## 0. Product summary

**Marma** is a **local-only** automated API VAPT framework. A tester adds a target API, configures authentication profiles (e.g. User A, User B, Admin), imports an OpenAPI/Postman/HAR file, runs security checks, reviews evidence, and exports reports.

**Principles**
1. Detection accuracy is more important than the number of features.
2. Every finding must carry evidence (raw request and response) and be re-playable.
3. Every check is a plugin. Adding a check means adding one file.
4. Authorized use only: scope lock and an authorization confirmation are built in.

## 1. Tech stack (fixed)

| Layer | Choice |
|---|---|
| Backend | Python 3.11+, FastAPI, Pydantic v2 |
| HTTP client for checks | `httpx` (sync and async), custom wrapper that logs every exchange |
| Database | **PostgreSQL 16** (Docker), SQLAlchemy 2.0, Alembic migrations, psycopg 3 |
| Background scans | Worker thread or `asyncio` task now, with a clean interface so Celery/RQ can be added later |
| Live progress | Server-Sent Events (SSE) |
| Frontend | **Vite + React + TypeScript**, Tailwind CSS, shadcn/ui, React Router, TanStack Query, Recharts |
| Reports | Jinja2 to HTML, WeasyPrint to PDF, plus JSON and SARIF |
| Secrets | Tokens and API keys encrypted at rest with Fernet (key in `.env`) |
| Tests | pytest, Vitest, Playwright |
| Run | `docker compose up` (Postgres) plus `make dev` (backend and frontend) |

(Flask is also fine for the backend, but FastAPI gives async, validation, and auto docs.)

## 2. Repository layout

```
marma/
├── docker-compose.yml        # postgres (+ optional vulnerable labs)
├── .env.example
├── Makefile
├── SPEC.md
├── backend/
│   ├── app/
│   │   ├── main.py
│   │   ├── core/             # config, security (fernet), scope guard
│   │   ├── db/               # models, session, alembic
│   │   ├── api/              # routers: projects, targets, auth_profiles, scans, findings, reports
│   │   ├── services/         # scan_service, report_service, import_service
│   │   └── schemas/          # pydantic models
│   ├── engine/
│   │   ├── context.py        # ScanContext (target, auth profiles, endpoints, http client)
│   │   ├── http_client.py    # logged client (captures req/resp)
│   │   ├── base.py           # BaseCheck, CheckResult, Status, Severity
│   │   ├── registry.py       # auto-discovers checks/
│   │   ├── runner.py
│   │   ├── parsers/          # openapi.py, postman.py, har.py
│   │   └── checks/           # one file per check
│   └── tests/
├── frontend/                 # Vite app
│   └── src/{pages,components,lib,hooks}
└── reports/                  # generated files
```

## 3. Database schema (PostgreSQL)

All tables: `id UUID PK`, `created_at`, `updated_at`.

- **projects**: name, description
- **targets**: project_id, name, base_url, spec_source (file/url/none), spec_raw (JSONB), authorized_confirmed (bool), authorized_at, allowed_hosts (text[])
- **auth_profiles**: target_id, label ("User A", "User B", "Admin", "Anonymous"), type (bearer/jwt/api_key/basic/custom_header/none), header_name, secret_encrypted, role_hint (user/admin/none), extra (JSONB)
- **endpoints**: target_id, method, path, summary, params (JSONB), request_schema (JSONB), requires_auth (bool), source (spec/manual/har/postman/discovered), is_shadow (bool)
- **scans**: target_id, status (queued/running/completed/failed/cancelled), config (JSONB: selected checks, intensity, auth profiles used), started_at, finished_at, totals (JSONB: passed/finding/skipped/failed)
- **check_results**: scan_id, check_id, endpoint_id (nullable), status (passed/finding/skipped/failed), skip_reason, error_message, duration_ms
- **findings**: scan_id, check_result_id, check_id, title, severity (critical/high/medium/low/info), confidence (high/medium/low), owasp_category (e.g. API1:2023), cwe, description, impact, remediation, status (open/fixed/accepted/false_positive), fingerprint (hash used for scan-to-scan comparison)
- **evidence**: finding_id, request_method, request_url, request_headers (JSONB, secrets redacted), request_body, response_status, response_headers (JSONB), response_body (truncated), response_time_ms, note
- **http_log**: scan_id, every request the engine sent (for the Traffic tab and the Repeater)
- **reports**: scan_id, format, file_path

Indexes: `findings(scan_id, severity)`, `findings(fingerprint)`, `http_log(scan_id)`.

## 4. Check plugin contract (core of the engine)

```python
class BaseCheck:
    id: str                 # "bola"
    name: str
    owasp: str              # "API1:2023"
    description: str
    intrusive: bool         # intrusive checks need explicit opt-in
    requires: list[str]     # e.g. ["two_auth_profiles"] -> else status=skipped with reason
    def run(self, ctx: ScanContext) -> list[CheckResult]: ...
```

Rules:
- A check returns **Passed / Finding / Skipped (with reason) / Failed (with error)**. Skipped must always say *why* ("needs 2 auth profiles").
- Checks use `ctx.http`, never raw `requests`, so every exchange is logged and evidence is automatic.
- Severity and confidence are set by the check, with a short reason.

## 5. Safety and scope (build in Phase 2, enforce everywhere)

- A target cannot be scanned until `authorized_confirmed = true` (checkbox: "I own this API or have written permission").
- `ctx.http` blocks any request whose host is not in `allowed_hosts` for that target.
- Intrusive checks (injection, rate-limit flood, mass assignment writes) are **off by default**, with a clear toggle.
- Global request cap and delay setting per scan. Default 5 req/s.
- Destructive methods (DELETE/PUT) are only sent to endpoints the user explicitly marks "safe to mutate".

---

# PHASES

## Phase 0: Project scaffolding

**Goal:** Empty but runnable skeleton.

**Tasks**
1. Create the repo layout above.
2. `docker-compose.yml` with Postgres 16, a named volume, healthcheck.
3. `.env.example` (DATABASE_URL, FERNET_KEY, CORS origins for Vite dev server).
4. Backend: FastAPI app with `/health`. Frontend: `npm create vite@latest` (React + TS), Tailwind, shadcn/ui init.
5. Makefile: `make db`, `make dev`, `make test`, `make migrate`.
6. Linting: ruff and black (backend), eslint and prettier (frontend).

**Acceptance:** `docker compose up -d`, `make dev` opens the Vite page that shows "Backend: OK" from `/health`.

**Antigravity prompt:** "Read SPEC.md. Implement Phase 0 only."

---

## Phase 1: Database and models

**Tasks**
1. SQLAlchemy models for every table in section 3.
2. Alembic initial migration.
3. Fernet helper in `core/security.py` to encrypt and decrypt secrets.
4. Seed script with one demo project.

**Acceptance:** `make migrate` creates all tables. A pytest creates a target, an auth profile (the secret is stored encrypted, not plaintext), and reads it back.

---

## Phase 2: Engine core

**Tasks**
1. `ScanContext`, `BaseCheck`, `CheckResult`, enums (Status, Severity, Confidence).
2. `http_client.py`: wrapper around httpx that: injects the chosen auth profile, enforces scope lock and rate cap, records each exchange (redacting Authorization and API keys), and has timeouts and retry settings.
3. `registry.py`: auto-discovers every class in `checks/`.
4. `runner.py`: runs selected checks, stores `check_results`, `findings`, `evidence`, `http_log`, and emits progress events.
5. Parsers: `openapi.py` (OpenAPI 3.x and Swagger 2.0, JSON and YAML, resolves `$ref`), `postman.py`, `har.py`. Output is a list of Endpoint objects.
6. One dummy check to prove the pipeline end to end.

**Acceptance:** A pytest runs the dummy check against a local mock server, and the finding and evidence land in Postgres. The scope lock blocks an off-scope URL.

---

## Phase 3: Port existing checks, upgraded

Build each as a plugin with tests. **Upgrades over the old version** are listed.

| Check | Old behaviour | New behaviour |
|---|---|---|
| **security_headers** | Presence check | Check HSTS (max-age, includeSubDomains), X-Content-Type-Options, CSP, Cache-Control on auth responses (`no-store`), X-Frame-Options, Referrer-Policy, and server/version leakage headers (`Server`, `X-Powered-By`). Per-header severity and fix text. |
| **cors** | Wildcard detection | Send `Origin: https://evil.example`, `null`, and a subdomain trick. Flag reflected origin, `null` origin allowed, and wildcard with credentials. Check preflight (OPTIONS) too. |
| **rate_limit** (intrusive) | Repeated requests, 429 check | Burst test with a configurable count. Detect 429 and `Retry-After`. Try bypass with `X-Forwarded-For` and `X-Real-IP` rotation. Report where the limit kicks in. |
| **jwt** | Structure check | Decode and inspect claims (`exp` missing, very long expiry, `alg`). Tests: `alg=none` accepted, tampered payload accepted (signature not verified), expired token accepted, missing token vs invalid token behaviour, weak HS256 secret (offline wordlist, local only). |
| **bola** | Single token, status-code based | Needs **two auth profiles**. Collect object IDs owned by A, request them as B. Compare **response body structure and data**, not just the status. Try ID variants (numeric +/-1, UUID from other profile's list responses). Confidence = high if B receives A's data. |
| **openapi analysis** | Endpoint list | Also detect: endpoints with no security scheme defined, overly broad schemas, missing auth on write operations, deprecated endpoints still live. |

**Acceptance:** Each check has unit tests against a small purpose-built vulnerable Flask mock (`tests/vulnerable_mock/`) that has both a vulnerable and a fixed route, so the tests prove detection **and** no false positive.

---

## Phase 4: Backend REST API

Routers (all under `/api/v1`):
- `projects`: CRUD
- `targets`: CRUD, `POST /targets/{id}/import` (OpenAPI/Postman/HAR upload or URL), `POST /targets/{id}/authorize`
- `auth_profiles`: CRUD, `POST /{id}/test` (checks whether the credential works)
- `endpoints`: list, edit, mark "safe to mutate"
- `checks`: list available checks with metadata (name, owasp, intrusive, requires)
- `scans`: create, list, get, cancel, `GET /scans/{id}/events` (SSE)
- `findings`: list with filters, get with evidence, update status, mark false positive
- `replay`: `POST /http-log/{id}/replay` and `POST /repeater/send` (edit and resend a request)
- `reports`: generate and download
- `scans/compare?a=&b=`: new, fixed, and unchanged findings (by fingerprint)

**Acceptance:** OpenAPI docs at `/docs` show all routes. Integration tests pass using a test Postgres.

---

## Phase 5: Frontend foundation (Vite)

**Tasks**
1. Layout: sidebar (Dashboard, Targets, Scans, Findings, Repeater, Reports, Settings), top bar, **dark theme default** with light toggle.
2. Design tokens: severity colors (Critical red, High orange, Medium yellow, Low blue, Info gray). Use consistent spacing, rounded cards, and monospaced font for HTTP data.
3. API client (typed, from the FastAPI OpenAPI schema), TanStack Query setup, error toasts, loading skeletons, and empty states.
4. Reusable components: SeverityBadge, StatusBadge, HttpViewer (syntax-highlighted request/response with copy button), JsonViewer, DataTable (sort, filter, paginate), ConfirmDialog.

**Acceptance:** Navigation works, the theme toggles, and components are shown on a `/styleguide` page.

---

## Phase 6: Core pages

1. **Targets**: create target (name, base URL, allowed hosts, authorization checkbox), import spec (drag and drop), endpoint table with search, mark safe-to-mutate.
2. **Auth profiles** (inside a target): add User A / User B / Admin / Anonymous, choose type, "Test credential" button with a green/red result.
3. **New Scan wizard**: step 1 pick target, step 2 pick auth profiles, step 3 pick checks (grouped by OWASP category, intrusive ones flagged with a warning), step 4 intensity (rate, delay), review and start.

**Acceptance:** A user can go from zero to a started scan fully through the UI.

---

## Phase 7: Live scan, findings, repeater

1. **Live scan page**: SSE-driven progress bar, per-check status list (running, passed, finding, skipped, failed), live request counter, cancel button.
2. **Scan results**: summary cards (Passed, Findings, Skipped, Failed), severity donut chart, findings table.
3. **Finding detail**: title, severity, confidence, OWASP and CWE tags, description, impact, remediation, **evidence tabs** (Request, Response, Diff against the normal response), "Replay" and "Open in Repeater" buttons, status dropdown (open / fixed / accepted / false positive).
4. **Traffic tab**: full `http_log` of the scan, searchable.
5. **Repeater**: edit method, URL, headers, and body, choose an auth profile, send, and view the response with timing. Save as a custom evidence note.

**Acceptance:** Run a scan against the vulnerable mock and watch it update live. Open a BOLA finding and replay it.

---

## Phase 8: New checks

Each follows the plugin contract and has vulnerable and fixed mock routes for testing.

| Check | OWASP | What it does |
|---|---|---|
| **bfla** | API5 | Use the low-privilege profile against admin-looking endpoints (`/admin`, methods like DELETE, role-hinted paths) and compare with the admin profile's response. |
| **mass_assignment** (intrusive) | API3 | On create/update endpoints, add privileged fields (`role`, `isAdmin`, `price`, `balance`) and check whether they are reflected or persisted (read back). |
| **excessive_data_exposure** | API3 | Scan responses for sensitive keys (`password`, `hash`, `token`, `secret`, `ssn`, `card`) and for fields not defined in the OpenAPI response schema. |
| **injection** (intrusive) | API8 | Safe error-based and boolean probes for SQLi and NoSQLi in query/body params. Flag on DB error strings or response differences. No destructive payloads. |
| **verbose_errors** | API8 | Send malformed JSON, wrong types, oversized values. Flag stack traces, SQL errors, and framework debug pages. |
| **http_methods** | API8 | OPTIONS and unexpected methods (PUT/DELETE/TRACE) on read-only endpoints. |
| **shadow_endpoints** | API9 | Probe a small wordlist (`/v1`, `/v2`, `/admin`, `/debug`, `/swagger.json`, `/actuator`, `/.env`) and compare with the spec to find undocumented endpoints. |
| **auth_missing** | API2 | Call each endpoint with no credentials and with an invalid token. Flag endpoints that return data anyway. |
| **unrestricted_resource** | API4 | Check pagination limits (`limit=100000`), large payload acceptance. |

**Acceptance:** Detection rate is measured (see Phase 10).

---

## Phase 9: Reports and comparison

1. HTML report: executive summary, scope, method, severity chart, findings with evidence, remediation, and an appendix of what was skipped and why.
2. PDF export (WeasyPrint). JSON export. **SARIF** export.
3. **Compare scans**: choose two scans, see New / Fixed / Still-open findings by fingerprint. Use it for a "retest after fix" workflow.
4. Findings can be exported as a Markdown bug-report template per finding.
5. Redaction option: mask tokens and PII in the exported evidence.

**Acceptance:** Generate a PDF from a real scan, and compare two scans in the UI.

---

## Phase 10: Test lab and accuracy benchmark

1. Add to `docker-compose.yml` (profile `lab`): **OWASP crAPI**, **VAmPI**, and **DVGA** (all local).
2. Write `benchmarks/expected.yaml`: the known vulnerabilities in each lab.
3. `make benchmark` runs scans against the labs and prints: **detected / missed / false positives**.
4. Tune the checks until the benchmark improves. Save the benchmark results in the README. This is great for interviews.
5. Tests: pytest (engine and API), Vitest (components), Playwright (one full flow: create target, scan, view finding, export report).

**Acceptance:** `make benchmark` produces a table, and the CI-style command `make test` passes.

---

## Phase 11: Polish

1. **CLI mode**: `marma scan --target <id> --checks all --out report.html` (entry point `marma` defined in `pyproject.toml`, module `python -m engine.cli`).
2. Settings page: default rate limit, theme, and data purge ("delete all scan data").
3. Postman and HAR import from the UI (parsers were built in Phase 2).
4. README: title "Marma: API Security Testing Framework", tagline, architecture diagram, screenshots, setup, benchmark table, and a responsible-use notice.
5. Optional later ideas: GraphQL checks, scheduled rescans, webhook/Slack notification, and a "learn mode" that explains each finding in simple language.

---

## Definition of done (whole project)

- The project is named **Marma** everywhere: repo `marma-api-security`, app title, CLI command, report header, README.
- Fresh machine: `docker compose up` and `make dev` give a working app.
- Benchmark table in the README shows detection results on crAPI and VAmPI.
- Every finding has evidence, severity, OWASP mapping, remediation, and replay.
- Scope lock and authorization gate cannot be bypassed from the UI or the CLI.
- All tests pass.
