# MARMA — Project Description

*Beyond Every Endpoint*

---

## 1. Project Overview

### What is MARMA?
**MARMA** is a local-first, automated **API Vulnerability Assessment and Penetration Testing (VAPT)** framework. An **API** (Application Programming Interface) is the bridge that lets mobile apps, web frontends, and backend services exchange data. MARMA inspects these APIs for security weaknesses before attackers can exploit them.

The name comes from *Kalari*, a traditional martial art where *marma* points are the body's vital, vulnerable spots. In the same way, MARMA helps developers and security teams find the vulnerable spots in an API.

### What Problem Does It Solve?
Modern applications expose dozens or hundreds of REST and GraphQL endpoints. Traditional web scanners often miss API-specific logic flaws—such as one user reading another user's private records (**BOLA**), or a regular user calling an admin function (**BFLA**). MARMA solves this by combining specification-driven API testing, multi-user authentication profiles, deterministic security checks, and clear reporting in one local tool.

### Who Can Use It?
- **Backend & Full-Stack Developers** testing their own APIs before release.
- **Security Engineers & Pentesters** running structured, repeatable API assessments on authorized targets.
- **Students & Cybersecurity Learners** practicing against intentionally vulnerable local labs (such as OWASP crAPI, VAmPI, and DVGA).

### Primary Purpose
To provide a safe, repeatable, scope-locked workbench for discovering API endpoints, testing them against OWASP API Security Top 10 (2023) checks, tracking remediation posture over time, and exporting professional assessment reports.

---

## 2. Problem Statement

### Problems with Traditional API Security Testing
1. **Page-centric scanners miss APIs**: Legacy scanners crawl HTML links and forms, which misses JSON-based REST APIs and GraphQL operations.
2. **Single-user blind spots**: Many tools test with either no login or one user token. Without comparing User A vs. User B (or User vs. Admin), authorization flaws go undetected.
3. **Opaque output**: Raw scanner logs rarely explain *why* a finding matters in plain language or how findings connect into a multi-step attack.

### Why Manual API Testing Is Time-Consuming
Testing every endpoint manually in a proxy tool—checking headers, CORS policies, JWT signatures, pagination limits, mass assignment, and cross-user object IDs across every route—takes hours or days per release.

### Why API Security Automation Is Important
Automated checks catch regressions early, enforce consistent baselines across scans, and free human reviewers to focus on complex business-logic testing.

---

## 3. Project Objectives

- **Security Testing Objectives**: Detect common OWASP API Top 10 (2023) weaknesses deterministically using real HTTP evidence, never LLM guesses.
- **Safety & Governance Objectives**: Enforce an explicit authorization gate (`authorized_confirmed = true`) and strict host scope lock (`allowed_hosts`) on every scan, discovery probe, and manual replay.
- **Automation Objectives**: Support spec ingestion (OpenAPI, Swagger, Postman, HAR, GraphQL), passive/active endpoint discovery, APK static extraction, CLI execution, and CI/CD SARIF export.
- **Reporting & Assessment Objectives**: Provide A–F Security Scorecards, OWASP/CWE analytics, Attack Chain visualization, Scan Comparison, and 15-section VAPT reports.

---

## 4. How MARMA Works

MARMA follows a structured 6-stage workflow from target onboarding to final report export:

```mermaid
flowchart LR
  A["1. Create Project & Target\n(Set allowed_hosts)"] --> B["2. Authorize Target\n(Explicit permission gate)"]
  B --> C["3. Build Endpoint Inventory\n(Spec / GraphQL / Discovery / APK)"]
  C --> D["4. Add & Test Auth Profiles\n(Fernet-encrypted credentials)"]
  D --> E["5. Run Scan\n(23 checks, SSE progress, HTTP log)"]
  E --> F["6. Triage, Chain, Scorecard & Report\n(HTML/PDF/JSON/SARIF/CSV)"]
```

1. **Create a Project & Target**: You register the API's `base_url` and `allowed_hosts` (for example, `127.0.0.1`).
2. **Authorize the Target**: MARMA blocks scanning and discovery (`HTTP 403`) until you explicitly confirm written permission.
3. **Build the Endpoint Inventory**: You import an OpenAPI/Swagger, Postman, or HAR file, introspect a GraphQL endpoint, run passive/active discovery, or extract candidate paths from an Android `.apk`.
4. **Configure Auth Profiles**: You add encrypted credentials (JWT, Bearer, API Key, Basic, or Custom Header) with role hints (`user`, `admin`, `none`) and test them.
5. **Run a Scan**: You choose non-intrusive (and optionally intrusive) checks, set a request-per-second rate cap, and watch live progress via Server-Sent Events (SSE).
6. **Review & Export**: You inspect redacted request/response evidence, view the Attack Chain Graph and Security Scorecard, optionally generate local AI explanations/fix proposals, and export reports.

---

## 5. Main Features

| Feature | Status | Description |
| :--- | :--- | :--- |
| **Project & Target Management** | Implemented | Create/edit/delete projects and targets; cascading cleanup; optional `tech_stack` field. |
| **Target Authorization Gate** | Implemented | Requires explicit `confirm=true` (`authorized_confirmed=true`) before scanning or discovery. |
| **Host Scope Lock** | Implemented | Every request and redirect is checked against `allowed_hosts` in `LoggedHttpClient`. |
| **Spec & Traffic Imports** | Implemented | Parses OpenAPI 3.0/3.1, Swagger 2.0 (JSON/YAML), Postman v2.0/v2.1, and HAR (≤ 10 MB), redacting secrets in imports. |
| **GraphQL Introspection** | Implemented | Queries live GraphQL endpoints and imports queries, mutations, and subscriptions (`protocol="graphql"`). |
| **Passive & Active Discovery** | Implemented | Passive checks well-known paths (`/openapi.json`, `/swagger.json`, `/robots.txt`, etc.); active adds wordlist probing + HTML/JS crawling (explicit opt-in). |
| **Android APK Discovery** | Implemented | Analyzes uploaded `.apk` files (≤ 150 MB) via `androguard` for permissions, exported components, cleartext flags, hardcoded secrets, and candidate API paths. |
| **Auth Profiles** | Implemented | Stores `bearer`, `jwt`, `api_key`, `basic`, `custom_header`, `none` encrypted with Fernet; exposes `••••last4` hint only; supports `Test credential`. |
| **Security Checks (23 plugins)** | Implemented | Deterministic REST & GraphQL checks with capability requirements (`two_auth_profiles`, `endpoints`, etc.) and intrusive opt-in gate. |
| **Finding Management & Evidence** | Implemented | Search/filter findings, update status (`open`, `fixed`, `accepted`, `false_positive`), inspect redacted Request/Response/Diff evidence, compliance guidance tags. |
| **AI Explanations (Optional)** | Implemented | Async job queue calling local Ollama (or Anthropic) with deterministic terminology context, 5 short structured blocks, and helpfulness feedback. |
| **AI Fix Patches & Verification** | Implemented | Category-aware: unified diff + in-memory mock-server verification for `infra_config` checks; illustrative pseudocode (not a literal diff) for `application_logic` checks. **Never auto-applied.** |
| **Security Scorecard & Trends** | Implemented | Deterministic 0–100 score & A–F grade (Critical caps at C, High caps at B), SVG badge endpoint, and per-target historical `Trend` chart. |
| **Assessment Intelligence** | Implemented | OWASP API Top 10 (2023) coverage, CWE distribution, inventory-normalized endpoint risk ranking, remediation progress, and check coverage. |
| **Attack Chain Visualization** | Implemented | Rule-based correlator linking findings of the same scan into multi-step attack paths rendered with ReactFlow. |
| **Scan Comparison** | Implemented | Compares two scans of the same target by fingerprint into `New`, `Fixed`, and `Still-open` findings. |
| **HTTP Repeater & Replay** | Implemented | Scope-locked manual request editor with history, auto-populated target `base_url`, and one-click evidence attachment. |
| **VAPT Reporting** | Implemented | Exports 15-section HTML & PDF reports (evidence bodies capped at 2 KB in exports), structured JSON, SARIF 2.1.0, CSV, and per-finding Markdown. |
| **CLI (`marma`)** | Implemented | `marma targets`, `marma scan ...`, and `marma reset-workspace --confirm`. |
| **API6 / API7 / API10 Checks** | Not implemented | No dedicated checks for Business Flow Abuse (API6), SSRF (API7), or Unsafe Consumption (API10) yet. |
| **Scheduled Scans / Webhooks** | Not implemented | Planned for future releases; not currently implemented. |

---

## 6. Technology Stack

| Category | Technologies | What It Does & Why MARMA Uses It |
| :--- | :--- | :--- |
| **Frontend** | React 19, TypeScript 5.9, Tailwind CSS v4, `@base-ui/react`, TanStack Query v5, React Router v7, Recharts, ReactFlow, Lucide React | Builds the browser UI with strict type safety, cached API polling, dark/light design tokens, severity/CWE/trend charts, and the interactive attack-chain graph. |
| **Backend** | Python 3.11+, FastAPI, Uvicorn, Pydantic v2, `pydantic-settings`, `python-multipart` | Serves typed `/api/v1` REST endpoints, SSE live scan streams, file uploads (specs and APKs), and OpenAPI docs (`/docs`). |
| **Database** | PostgreSQL 16 / 18, SQLAlchemy 2.0, Alembic, `psycopg` v3 | Stores all 10 relational tables reliably with schema migrations (`alembic`) and an isolated `marma_test` database for testing. |
| **Security Testing & Engine** | `httpx`, `cryptography` (Fernet), PyYAML (`yaml.safe_load`), `androguard` | `httpx` powers `LoggedHttpClient` (scope lock, rate cap, redaction); Fernet encrypts auth secrets at rest; PyYAML parses OpenAPI safely; `androguard` inspects `.apk` files statically. |
| **AI & Local LLM (Optional)** | Ollama (`http://127.0.0.1:11434`, `llama3.1:8b`, `qwen2.5-coder:7b`), optional Anthropic | Runs open-weight models locally for plain-language explanations and fix proposals without sending unredacted secrets to external clouds. |
| **Reporting** | Jinja2, WeasyPrint, headless Chromium/Chrome/Edge fallback | Renders 15-section VAPT HTML reports and converts them to PDF (automatically using headless Chromium/Edge on Windows if Pango/GTK3 is unavailable). |
| **Testing Frameworks** | `pytest`, Vitest, `@testing-library/react`, `jsdom`, Playwright | Verifies backend checks/APIs against `marma_test`, frontend components/pages in Vitest, and full browser flows in Playwright. |
| **Build, Lint & DevOps Tools** | Vite 8, `tsc -b`, `setuptools`, `ruff`, ESLint, Prettier, PowerShell (`scripts/*.ps1`), GitHub Actions, Docker Compose (`lab` profile) | Bundles the frontend, packages the `marma` CLI, enforces code quality (`ruff`/`eslint`/`prettier`), runs CI/SARIF workflows, and optionally hosts local crAPI/VAmPI/DVGA labs. |

---

## 7. System Architecture

```mermaid
flowchart TB
  subgraph Client["Frontend (frontend/src/)"]
    Pages["Pages: Dashboard, Targets, TargetDetail, Scans, NewScan, ScanDetail, Findings, FindingDetail, Repeater, CompareScans, Reports, Settings"]
    Lib["Typed API Client (lib/api/) + TanStack Query"]
  end

  subgraph Server["Backend (backend/app/)"]
    Routers["11 FastAPI Routers (/api/v1/*)"]
    Services["Services: report_service, ai_service, ai_jobs, ollama_manager, patch_verifier"]
    DB[("PostgreSQL (10 tables)")]
  end

  subgraph Engine["Security Engine (backend/engine/)"]
    Runner["Scan Runner + 23 Check Plugins"]
    HTTP["LoggedHttpClient (Scope Lock, Rate Cap, Redaction)"]
    Parsers["Parsers & Discovery (OpenAPI, Postman, HAR, GraphQL, APK, Crawl, Wordlist)"]
    Intel["Intelligence, Scorecard, Chaining, Compliance, Narrative"]
  end

  Pages --> Lib -->|HTTP/JSON & SSE| Routers
  Routers --> Services
  Routers --> Engine
  Services --> DB
  Runner --> HTTP
  Runner --> DB
  Parsers --> HTTP
```

- **Database Structure (`backend/app/db/models.py`)**: 10 core tables—`projects`, `targets`, `auth_profiles`, `endpoints`, `scans`, `check_results`, `findings`, `evidence`, `http_log`, and `reports`—managed by Alembic migrations (`backend/alembic/`).
- **Engine Isolation**: All outbound testing traffic (scans, discovery, GraphQL introspection, Repeater) flows through `LoggedHttpClient`, enforcing `allowed_hosts`, redirect blocking, rate limits, and secret redaction.
- **Report Pipeline**: `_build_report_context()` aggregates scan/scorecard/retest/compliance data, caps exported evidence bodies to 2 KB per block (preserving full DB evidence), and renders `app/templates/report.html.j2` to HTML or PDF.

---

## 8. Security Testing Capabilities

MARMA's registry (`engine/registry.py`) discovers **23 check plugins**:

| OWASP API Category | Check IDs | What They Detect |
| :--- | :--- | :--- |
| **API1:2023 — Broken Object Level Authorization** | `bola` | Cross-user object access (CWE-639) using 2 auth profiles and collection/path IDs. |
| **API2:2023 — Broken Authentication** | `auth_missing`, `jwt_checks`, `token_expiration`, `refresh_token_security`, `session_authorization` | Missing auth, `alg=none`/unverified JWTs, expired token acceptance, refresh token reuse, session fixation/stale roles. |
| **API3:2023 — Broken Object Property Level Authorization** | `excessive_data_exposure`, `mass_assignment` *(intrusive)* | Leaked sensitive fields/undeclared schema properties; overwriting privileged fields (`role`, `isAdmin`, etc.). |
| **API4:2023 — Unrestricted Resource Consumption** | `unrestricted_resource`, `rate_limit` *(intrusive)*, `graphql_batching_dos` *(intrusive)*, `graphql_depth_limit` *(intrusive)* | Missing pagination/payload size limits, missing rate limits, unbounded GraphQL batching/nesting. |
| **API5:2023 — Broken Function Level Authorization** | `bfla`, `rbac_matrix` | Low-privilege profiles invoking admin/privileged endpoints or inconsistent role enforcement. |
| **API6:2023 — Sensitive Business Flows** | *(Not yet mapped)* | Currently not covered by a dedicated check. |
| **API7:2023 — SSRF** | *(Not yet implemented)* | Currently not covered by a dedicated check. |
| **API8:2023 — Security Misconfiguration** | `cors`, `security_headers`, `http_methods`, `verbose_errors`, `injection` *(intrusive)*, `graphql_introspection_exposed`, `graphql_field_suggestion_leak` | Permissive CORS with credentials, missing security headers/HSTS/CSP, unsafe HTTP methods, stack traces, SQLi/NoSQLi probes, GraphQL introspection/suggestions. |
| **API9:2023 — Improper Inventory Management** | `shadow_endpoints` | Exposed undocumented/sensitive paths (e.g., `/.env`, `/debug`). |
| **API10:2023 — Unsafe Consumption of APIs** | *(Not automatable)* | Requires source-code/architecture review; not tested via black-box scanning. |
| **Informational / Demo** | `dummy_server_header` | Demo check for `Server` header presence. |

---

## 9. AI Integration

- **Optional & Local by Default**: MARMA uses **Ollama** (`http://127.0.0.1:11434`) by default (`llama3.1:8b` for explanations, `qwen2.5-coder:7b` for fix proposals) and also supports an optional `anthropic` provider (`AI_PROVIDER=anthropic`).
- **Deterministic Terminology Grounding**: `ai_service.py` injects trusted definitions (e.g. `BOLA = Broken Object Level Authorization`) into the prompt so small local models do not misdefine security terms.
- **Category-Aware Fix Proposals**:
  - `infra_config` (`cors`, `security_headers`, `rate_limit`, `http_methods`): Generates a unified diff and runs an isolated in-memory Python mock server (`patch_verifier.py`) to test whether the fix pattern resolves the check.
  - `application_logic` (`bola`, `bfla`, `mass_assignment`, `jwt_checks`, etc.): Generates **illustrative pseudocode** rather than a literal diff and explicitly forbids reverse-proxy/nginx workarounds.
- **What AI Cannot Do**: AI never participates in vulnerability detection, never modifies finding severity/status, and **never applies patches automatically**. Mock-server verification confirms a pattern against a synthetic reproduction, not your real source code.
- **Privacy & Redaction**: Before any prompt is sent, `sanitize_evidence_for_ai()` strips JWTs, `Bearer` tokens, sensitive headers, and truncates bodies to 512 characters. Low-confidence findings are skipped automatically.

---

## 10. Difference Between MARMA and Existing Tools

| Tool | Primary Focus | How MARMA Differs |
| :--- | :--- | :--- |
| **OWASP ZAP** | General web & API DAST proxy | ZAP is a mature general-purpose proxy/scanner with broad web coverage; MARMA is lighter and focuses on multi-profile API authorization (`bola`/`bfla`/`rbac_matrix`), attack chains, and A–F scorecards. |
| **Burp Suite** | Interactive manual web pentesting proxy | Burp Professional is the industry standard for manual web testing; MARMA is an open, local-first workbench combining automated OWASP API checks with a simpler built-in Repeater. |
| **Postman** | API development & functional testing | Postman manages collections and functional requests; MARMA imports Postman collections (redacting secrets) to run security checks against them. |
| **Nuclei** | Fast YAML template vulnerability scanner | Nuclei excels at large-scale signature/CVE scanning; MARMA focuses on stateful, multi-profile API authorization comparisons and consolidated VAPT reporting. |

MARMA is not intended to replace mature commercial or manual pentesting suites; its advantage is an integrated, beginner-accessible, authorization-gated API assessment workflow.

---

## 11. Installation and Setup

### Prerequisites
- **Windows 10/11** (native setup, no Docker required for core app)
- **Python 3.11+**
- **Node.js 20+** and **npm**
- **PostgreSQL 16 or 18** running locally
- **Optional**: [Ollama](https://ollama.com/) for local AI; **Docker Desktop** only for the vulnerable lab targets

### Setup Steps (Windows PowerShell)

1. **Clone & configure `.env`**:
   ```powershell
   git clone https://github.com/nadeeen7/marma.git
   cd marma
   Copy-Item .env.example .env
   ```
   Edit `.env` to set your local PostgreSQL `DATABASE_URL` (never commit `.env`).

2. **Install backend & generate `FERNET_KEY`**:
   ```powershell
   python -m venv backend\venv
   .\backend\venv\Scripts\python.exe -m pip install -r backend\requirements.txt
   .\backend\venv\Scripts\python.exe -m pip install -e backend --no-deps
   .\backend\venv\Scripts\python.exe scripts\generate_fernet_key.py --write-env .env
   ```

3. **Verify DB, run migrations & optional demo seed**:
   ```powershell
   .\scripts\db-check.ps1
   .\scripts\migrate.ps1
   Push-Location backend; .\venv\Scripts\python.exe -m app.db.seed; Pop-Location
   ```

4. **Install frontend dependencies**:
   ```powershell
   Set-Location frontend
   npm install
   Set-Location ..
   ```

5. **Optional Ollama setup**:
   ```powershell
   ollama pull llama3.1:8b
   ollama pull qwen2.5-coder:7b
   ```

6. **Start MARMA**:
   ```powershell
   .\scripts\dev.ps1
   ```
   - Web UI: `http://localhost:5173`
   - Backend API / Swagger: `http://127.0.0.1:8000/docs`

7. **Optional Docker Vulnerable API Lab**:
   ```powershell
   docker compose --profile lab up -d
   ```

---

## 12. How to Use MARMA

1. **Check Health**: Open `http://localhost:5173` and verify `Backend` and `Database` show `ok`.
2. **Create & Authorize Target**: Go to **Targets**, create a project and target (e.g., `http://127.0.0.1:8888`, `allowed_hosts`: `127.0.0.1`), open it, and click **Authorize target**.
3. **Import or Discover Endpoints**: Upload an OpenAPI/Postman/HAR file, introspect GraphQL, click **Discover Endpoints**, or upload an `.apk`.
4. **Add Auth Profiles**: Under **Auth Profiles**, add user/admin credentials and click **Test credential**.
5. **Run a Scan**: Click **New Scan**, pick your target, auth profiles, checks, and rate limit, then click **Launch scan**.
6. **Review Results**: Inspect **Results**, **Attack Chain**, **Traffic**, and individual **Finding Detail** pages (including **AI Explanation** and **AI Fix Patch**).
7. **Export Reports**: Go to **Reports**, select the scan and format (`HTML`, `PDF`, `JSON`, or `SARIF 2.1.0`), and download.

---

## 13. Example Use Case (Assessing OWASP crAPI Locally)

1. Start the local crAPI lab containers (`docker compose --profile lab up -d crapi-web crapi-identity crapi-db crapi-mailhog`).
2. Create and authorize `OWASP crAPI (Local Lab)` at `http://127.0.0.1:8888` (`allowed_hosts: ["127.0.0.1"]`).
3. Import the crAPI endpoints (including `/identity/api/v2/vehicle/vehicles` and `/identity/api/v2/vehicle/{vehicleId}/location`).
4. Create two JWT auth profiles (**User A** and **User B**).
5. Run the `bola` check: MARMA discovers User A's vehicle UUID from the collection endpoint, replays the location request using User B's token, compares status and body content, and records a **High** severity **BOLA (API1:2023 / CWE-639)** finding with redacted evidence for both accounts.
6. Generate a plain-language AI explanation with `llama3.1:8b`, an illustrative ownership-check pseudocode proposal with `qwen2.5-coder:7b`, and export a VAPT PDF report.

---

## 14. Security and Safety

- **Authorization Gate**: Backend refuses scan creation (`403`) and discovery (`403`) unless `target.authorized_confirmed` is `true`.
- **Host Scope Lock**: `LoggedHttpClient` validates every URL and blocks redirects to hosts outside `target.allowed_hosts`.
- **Rate Limiting**: Global per-scan RPS cap (default 5 req/s; 20 req/s for fast-fail discovery) and configurable inter-request delay.
- **Secret Redaction**: Fernet encryption at rest for `auth_profiles.secret`; `Authorization`, `Cookie`, `X-API-Key`, JWTs, and sensitive query parameters are redacted in `http_log`, `evidence`, AI payloads, and exported reports.
- **AI Safety**: AI never detects vulnerabilities, never alters finding severity/status, and never auto-applies patches.

---

## 15. Testing and Quality Assurance

Run the full verification suite via PowerShell (uses an isolated `marma_test` PostgreSQL database, never touching production data):

```powershell
.\scripts\test.ps1
```

What it runs:
- **Backend**: `ruff check`, `ruff format --check`, and `pytest` (unit + integration tests covering DB models, security helpers, parsers, discovery, all checks, AI jobs, reports, scorecard, intelligence, and chaining).
- **Frontend**: `eslint .`, `prettier --check .`, `vitest run`, and `tsc -b && vite build`.
- **Optional E2E**: `.\scripts\test.ps1 -WithE2E` runs Playwright browser tests (`frontend/e2e/`).

---

## 16. Current Limitations

- **Coverage Gaps**: No dedicated automated checks yet for `API6:2023` (Business Flows) or `API7:2023` (SSRF); `API10:2023` requires manual architecture/code review.
- **CPU-Only AI Latency**: On CPU-only hardware (16 GB RAM), uncached `llama3.1:8b` / `qwen2.5-coder:7b` calls take roughly 1.5–2+ minutes.
- **Single-Latest-Scan Intelligence**: `compute_workspace_intelligence()` evaluates the latest completed scan per target; if the latest scan was a single-check retest, other OWASP categories appear as skipped for that scan.
- **Windows PDF Fallback**: Requires headless Chromium/Chrome/Edge if native WeasyPrint Pango/GTK3 libraries are not installed.

---

## 17. Future Development Roadmap

- Implement non-blind SSRF (`API7:2023`) detection (`ssrf_basic`) and dual-map `rate_limit` to `API6:2023`.
- Improve OWASP coverage labels (`Passed — no issues found`, `Not automatable` for `API10:2023`) and distinct UI status styling.
- Optional scheduled rescans and webhook/Slack notifications (not currently implemented).

---

## 18. Glossary

| Term | Simple Meaning |
| :--- | :--- |
| **API** | Application Programming Interface — how software components talk to each other over HTTP. |
| **REST** | Representational State Transfer — a common API style using URLs and HTTP methods (`GET`, `POST`, etc.). |
| **Endpoint** | A specific URL path and HTTP method exposed by an API (e.g., `GET /api/users/{id}`). |
| **VAPT** | Vulnerability Assessment and Penetration Testing — finding and validating security weaknesses. |
| **BOLA** | Broken Object Level Authorization (`API1:2023`) — accessing someone else's record by changing an ID. |
| **BFLA** | Broken Function Level Authorization (`API5:2023`) — a normal user calling an admin-only action. |
| **IDOR** | Insecure Direct Object Reference — another name for object-ID access bypasses like BOLA. |
| **OWASP** | Open Worldwide Application Security Project — publishes the OWASP API Security Top 10 list. |
| **CWE** | Common Weakness Enumeration — standardized IDs for software weakness types (e.g., `CWE-639`). |
| **JWT** | JSON Web Token — a signed token commonly used to prove a user's identity in API requests. |
| **SSRF** | Server-Side Request Forgery (`API7:2023`) — tricking a server into fetching an unintended URL. |
| **SQL Injection** | Tricking a backend database query by sneaking query commands inside user input. |
| **LLM** | Large Language Model — an AI text/code model such as Llama 3.1 or Qwen 2.5 Coder. |
| **Ollama** | A tool for running open-weight LLMs locally on your own computer. |
| **CVSS** | Common Vulnerability Scoring System — a standard severity scoring system (Marma uses its own severity/confidence model instead). |

---

## 19. Conclusion

MARMA provides a practical, safe, and transparent foundation for local API security testing. By pairing deterministic OWASP API Top 10 checks with strict authorization/scope controls, multi-profile testing, posture intelligence, VAPT reporting, and optional local AI explanations, it helps teams and learners find and fix API vulnerabilities before they reach production.
