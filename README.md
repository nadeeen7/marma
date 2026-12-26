<p align="center">
  <img src="docs/assets/logo-marma-header.png" alt="MARMA logo" width="96" />
</p>

# MARMA

*Beyond Every Endpoint*

[![CI](https://github.com/nadeeen7/marma/actions/workflows/ci.yml/badge.svg)](https://github.com/nadeeen7/marma/actions/workflows/ci.yml)

> In Kalari, _marma_ points are the body's vulnerable spots. **MARMA** finds the marma points of an API.

---

## 3. Project Introduction

**MARMA** is a local-first, automated API Vulnerability Assessment and Penetration Testing (VAPT) framework. It helps developers and security engineers discover API attack surfaces, run deterministic OWASP API Top 10 (2023) security checks, visualize attack chains, calculate target security scorecards, and export professional reports—all under strict target authorization and host scope-lock controls.

---

## 4. What is MARMA?

MARMA combines an interactive web workbench (React + TypeScript), a REST/SSE backend (FastAPI + PostgreSQL), and a plugin-based Python scanning engine (`engine/` + `marma` CLI). It tests REST and GraphQL APIs using imported specifications (OpenAPI/Swagger, Postman, HAR), automatic endpoint discovery, or Android APK static analysis.

---

## 5. Why MARMA?

- **Authorization-first safety**: Scans and active discovery are blocked by default until a target is explicitly authorized (`authorized_confirmed = true`) and constrained to `allowed_hosts`.
- **Deterministic detection**: Security findings come from repeatable HTTP checks—never LLM guesses.
- **Multi-profile testing**: Supports testing across multiple encrypted auth profiles (e.g., User A vs. User B for BOLA, or User vs. Admin for BFLA/RBAC).
- **Actionable reporting**: Produces HTML, PDF, JSON, SARIF 2.1.0, CSV, and per-finding Markdown exports with aggressive secret/PII redaction.
- **Optional local AI**: Uses local Ollama (`llama3.1:8b` / `qwen2.5-coder:7b`) to explain findings in plain language and propose category-aware fix guidance without sending unredacted secrets to external services.

---

## 6. Key Features

| Area | Implemented Capabilities |
| :--- | :--- |
| **Target & Scope Management** | Project grouping, target registration, `allowed_hosts` scope lock, explicit authorization gate, optional `tech_stack` metadata |
| **Endpoint Ingestion** | OpenAPI 3.0/3.1 & Swagger 2.0 (JSON/YAML), Postman v2.0/v2.1, HAR, GraphQL introspection, passive/active discovery, Android APK static analysis (`androguard`) |
| **Authentication Profiles** | Fernet-encrypted credentials (`Bearer`, `JWT`, `API Key`, `Basic`, `Custom Header`, `None`), role hints (`user`/`admin`/`none`), live credential testing |
| **Security Scan Engine** | 23 check plugins covering REST & GraphQL, intrusive opt-in gate, configurable RPS/delay, live SSE progress, scan cancellation, HTTP traffic logging |
| **Posture & Intelligence** | A–F Security Scorecard, OWASP API Top 10 (2023) coverage, CWE distribution, inventory-normalized endpoint risk, Attack Chain Graph, Scan Comparison, Target Trend |
| **Manual Testing** | Scope-locked HTTP Repeater with history and one-click evidence attachment, plus finding Replay |
| **AI Assistance (Optional)** | Asynchronous AI Explanations (5 structured blocks + feedback) and category-aware AI Fix Patches (`infra_config` verified diffs vs. `application_logic` pseudocode) |
| **Reporting** | 15-section VAPT HTML & PDF reports, JSON, SARIF 2.1.0, CSV, per-finding Markdown, optional Compliance Relevance appendix (GDPR/PCI-DSS/OWASP ASVS guidance) |

---

## 7. How MARMA Works

1. **Register & Authorize**: Create a project and target, define `allowed_hosts`, and confirm written permission.
2. **Build Inventory**: Import an OpenAPI/Postman/HAR spec, introspect GraphQL, run passive/active discovery, or analyze an `.apk`.
3. **Configure Auth Profiles**: Add encrypted credentials for one or more user roles and verify them with **Test credential**.
4. **Scan**: Select non-intrusive (and optionally intrusive) checks in the 4-step wizard, set rate limits, and monitor live SSE progress.
5. **Analyze & Remediate**: Review findings, redacted evidence, Attack Chain Graph, Scorecard, and optional AI Explanations/Fix Patches.
6. **Report & Retest**: Export HTML/PDF/JSON/SARIF/CSV reports, apply fixes, re-scan, and verify fixes in **Compare Scans**.

---

## 8. Architecture Overview

```mermaid
flowchart LR
  UI["React + TypeScript UI\n(Dashboard, Targets, Scans, Repeater, Reports)"] -->|REST + SSE /api/v1| API["FastAPI Backend\n(Auth, Scope Gate, AI Jobs, Reports)"]
  API --> DB[("PostgreSQL 16/18\nEncrypted Auth Profiles, Findings, Logs")]
  API --> ENG["Scan & Discovery Engine\n(LoggedHttpClient, Parsers, 23 Checks)"]
  API -. Optional .-> AI["Local Ollama / Anthropic\n(Explain & Fix Proposals)"]
  ENG -->|Scope-locked HTTP| TGT["Authorized Target API"]
```

---

## 9. Technology Stack

| Category | Technologies | Purpose in MARMA |
| :--- | :--- | :--- |
| **Frontend** | React 19, TypeScript 5.9, Vite 8, Tailwind CSS v4, `@base-ui/react`, TanStack Query v5, React Router v7, Recharts, ReactFlow, Lucide React | Interactive security workbench, dark/light design tokens, live SSE polling, severity/trend/CWE charts, and attack-chain graph |
| **Backend** | Python 3.11+ (tested on 3.13), FastAPI, Uvicorn, Pydantic v2, `pydantic-settings`, `python-multipart` | REST API (`/api/v1`), SSE scan streaming, request/response validation, and file uploads |
| **Database** | PostgreSQL 16 / 18, SQLAlchemy 2.0, Alembic, `psycopg` v3 | Relational persistence for projects, targets, encrypted credentials, endpoints, scans, findings, evidence, and HTTP logs |
| **Security & Engine** | `httpx`, `cryptography` (Fernet), PyYAML (`yaml.safe_load`), `androguard` | Scope-locked HTTP client, credential encryption at rest, OpenAPI/Swagger parsing, and Android APK static analysis |
| **AI & Local LLM (Optional)** | Ollama (`http://127.0.0.1:11434`, `llama3.1:8b`, `qwen2.5-coder:7b`), optional Anthropic API | Free local finding explanations and category-aware fix proposals with automatic Windows lifecycle management |
| **Reporting** | Jinja2, WeasyPrint (plus headless Chromium/Chrome/Edge fallback on Windows) | 15-section VAPT HTML & PDF reports, plus JSON, SARIF 2.1.0, CSV, and per-finding Markdown exports |
| **Testing & QA** | `pytest`, `ruff`, Vitest, `@testing-library/react`, ESLint, Prettier, Playwright | Backend & frontend unit/integration/E2E testing, linting, and formatting |
| **Build & DevOps** | Vite / `tsc -b`, `setuptools`, PowerShell scripts (`scripts/*.ps1`), GitHub Actions, Docker Compose (`lab` profile) | Production bundling, `marma` CLI packaging, CI/SARIF workflows, and optional crAPI/VAmPI/DVGA lab containers |

---

## 10. MARMA vs Existing Security Tools

| Capability | MARMA | Generic DAST Scanners | Manual Proxy Tools |
| :--- | :--- | :--- | :--- |
| **API-first workflow (OpenAPI/Postman/HAR/GraphQL)** | Built-in | Partial / plugin-based | Manual |
| **Multi-profile BOLA / BFLA / RBAC testing** | Automated across auth profiles | Limited | Manual |
| **Scope lock + explicit target authorization** | Enforced in engine, API, CLI, Repeater | Varies | Manual |
| **Attack Chain & A–F Scorecard** | Built-in | Usually enterprise-only | No |
| **Local-only AI explanations & category-aware fixes** | Built-in (Ollama default) | Cloud-only or none | None |

---

## 11. Screenshots

### Dashboard & Security Overview
![Dashboard & Security Overview](docs/screenshots/dashboard.png)

### Target Detail & Security Scorecard
![Target Detail & Security Scorecard](docs/screenshots/target-scorecard.png)

### Scan Detail & Attack Chain Graph
![Scan Detail & Attack Chain Graph](docs/screenshots/scan-attack-chain.png)

### Finding Detail, AI Explanation & Fix Patch
![Finding Detail, AI Explanation & Fix Patch](docs/screenshots/finding-detail.png)

---

## 12. Installation and Setup

> **Note:** Docker Desktop is **not** required for normal development or testing on Windows. It is only needed for the optional vulnerable lab targets.

### Prerequisites

- Python 3.11+
- Node.js 20+ and npm
- PostgreSQL 16 or 18 running locally

### Clone & Configure Environment

```powershell
git clone https://github.com/nadeeen7/marma.git
cd marma
Copy-Item .env.example .env
```

Edit `.env` to set your local PostgreSQL `DATABASE_URL` (never commit `.env`), then set up the Python virtual environment and generate `FERNET_KEY`:

```powershell
python -m venv backend\venv
.\backend\venv\Scripts\python.exe -m pip install -r backend\requirements.txt
.\backend\venv\Scripts\python.exe -m pip install -e backend --no-deps
.\backend\venv\Scripts\python.exe scripts\generate_fernet_key.py --write-env .env
```

### Database Verification, Migrations & Optional Demo Seed

```powershell
.\scripts\db-check.ps1
.\scripts\migrate.ps1
Push-Location backend; .\venv\Scripts\python.exe -m app.db.seed; Pop-Location
```

### Frontend Installation

```powershell
Set-Location frontend
npm install
Set-Location ..
```

---

## 13. How to Run on Windows

Start both the FastAPI backend (`http://127.0.0.1:8000`) and Vite frontend (`http://localhost:5173`):

```powershell
.\scripts\dev.ps1
```

- **Web UI**: `http://localhost:5173`
- **API & Swagger Docs**: `http://127.0.0.1:8000/docs`

### CLI Usage (`marma`)

```powershell
.\backend\venv\Scripts\marma.exe targets
.\backend\venv\Scripts\marma.exe scan --target <TARGET_UUID> --checks all --out report.html
.\backend\venv\Scripts\marma.exe reset-workspace --confirm
```

---

## 14. Optional Docker Vulnerable API Lab

`docker-compose.yml` includes a `lab` profile with **OWASP crAPI**, **VAmPI**, and **DVGA** for local practice and benchmarking against `benchmarks/expected.yaml`:

```powershell
docker compose --profile lab up -d
.\scripts\benchmark.ps1
docker compose --profile lab down
```

---

## 15. Local AI Setup with Ollama

MARMA runs **100% deterministically without AI**. If you want AI Explanations and AI Fix Patches locally:

1. Install [Ollama](https://ollama.com/) on Windows.
2. Pull the default models (MARMA never auto-downloads models):
   ```powershell
   ollama pull llama3.1:8b        # OLLAMA_EXPLAIN_MODEL (default)
   ollama pull qwen2.5-coder:7b   # OLLAMA_FIX_MODEL (recommended for code fixes)
   ```
3. `.\scripts\dev.ps1` and the backend startup hook automatically detect a running Ollama instance at `http://127.0.0.1:11434` (or start `ollama serve` if installed and not running).

---

## 16. How to Use MARMA

1. Open `http://localhost:5173` and check the **Backend Connectivity** card.
2. Go to **Targets** → create a project and target (with `allowed_hosts`), then open the target and click **Authorize target**.
3. Import an OpenAPI/Postman/HAR file, introspect a GraphQL URL, run **Discover Endpoints**, or upload an `.apk`.
4. Add and test **Auth Profiles** (optional, required for multi-user/authenticated checks).
5. Click **New Scan** → complete the 4-step wizard → watch live progress, inspect **Results**, **Attack Chain**, and **Traffic**.
6. Open individual findings to triage status, **Replay** requests, **Open in Repeater**, export Markdown, or run **Explain with AI** / **Generate Fix Patch**.
7. Open **Reports** to generate HTML, PDF, JSON, or SARIF 2.1.0 reports, or **Compare Scans** to verify fixes across scans.

---

## 17. Security Testing Capabilities

MARMA includes **23 check plugins** mapped to OWASP API Security Top 10 (2023):

| Category | Implemented Checks |
| :--- | :--- |
| **API1:2023 — BOLA** | `bola` (cross-account object ID access & collection ID discovery) |
| **API2:2023 — Broken Authentication** | `auth_missing`, `jwt_checks`, `token_expiration`, `refresh_token_security`, `session_authorization` |
| **API3:2023 — BOPLA** | `excessive_data_exposure`, `mass_assignment` *(intrusive)* |
| **API4:2023 — Unrestricted Resource Consumption** | `unrestricted_resource`, `rate_limit` *(intrusive)*, `graphql_batching_dos` *(intrusive)*, `graphql_depth_limit` *(intrusive)* |
| **API5:2023 — BFLA** | `bfla`, `rbac_matrix` |
| **API8:2023 — Security Misconfiguration** | `cors`, `security_headers`, `http_methods`, `verbose_errors`, `injection` *(intrusive)*, `graphql_introspection_exposed`, `graphql_field_suggestion_leak` |
| **API9:2023 — Improper Inventory Management** | `shadow_endpoints` |
| **Demo / Informational** | `dummy_server_header` |

---

## 18. Testing and Quality Assurance

Run the full backend + frontend regression suite (uses an isolated `marma_test` database):

```powershell
.\scripts\test.ps1
```

Options:
- `.\scripts\test.ps1 -BackendOnly` — runs `ruff check`, `ruff format --check`, and `pytest`.
- `.\scripts\test.ps1 -WithE2E` — also runs Playwright E2E tests (`npm run test:e2e` with `.\scripts\dev.ps1` running).

CI workflows are defined in [`.github/workflows/ci.yml`](.github/workflows/ci.yml) and [`.github/workflows/self-scan.yml`](.github/workflows/self-scan.yml).

---

## 19. Project Structure

```text
Marma/
├── backend/
│   ├── app/                # FastAPI routers, DB models, schemas, services, templates
│   ├── engine/             # Scan runner, LoggedHttpClient, parsers, discovery, 23 checks, CLI
│   ├── alembic/            # Database migrations
│   ├── tests/              # Pytest suite (isolated marma_test DB)
│   └── pyproject.toml      # Package config & `marma` CLI entry point
├── frontend/
│   ├── src/                # React pages, components, typed API client, theme tokens
│   └── e2e/                # Playwright end-to-end tests
├── benchmarks/             # Expected vulnerabilities for local Docker lab targets
├── docs/                   # Header logo, screenshots, and design review captures
├── examples/               # Bundled vulnerable demo API for CI self-scan
├── scripts/                # Windows PowerShell helpers (dev, test, migrate, db-check, benchmark)
├── docker-compose.yml      # Optional lab profile (crAPI, VAmPI, DVGA) + PostgreSQL
└── SPEC.md                 # Architecture and design specification
```

---

## 20. Current Limitations

- **No automated API6 / API7 / API10 coverage yet**: Business-flow logic (API6), SSRF (API7), and unsafe third-party API consumption (API10) are not yet covered by dedicated checks.
- **CPU-only local AI speed**: Running `llama3.1:8b` / `qwen2.5-coder:7b` on CPU-only hardware (16 GB RAM) can take ~1.5–2+ minutes for uncached responses.
- **PDF rendering on Windows**: Uses WeasyPrint when Pango/GTK3 is installed, and falls back to headless Chromium/Chrome/Edge (`MARMA_PDF_BROWSER`) otherwise.
- **Automated scanning scope**: Automated checks complement—but do not replace—manual penetration testing or source-code review.

---

## 21. Future Roadmap

- Add non-blind SSRF (`API7:2023`) detection and `rate_limit` dual-mapping toward `API6:2023`.
- Improve OWASP coverage reporting for single-check retest scans and non-automatable categories (`API10:2023`).
- Optional webhook/Slack notifications and scheduled rescans.

---

## 22. Documentation

- [Project Description (`docs/PROJECT_DESCRIPTION.md`)](docs/PROJECT_DESCRIPTION.md)
- [Architecture & Specification (`SPEC.md`)](SPEC.md)
- [CI Workflow (`.github/workflows/ci.yml`)](.github/workflows/ci.yml)
- [SARIF Self-Scan Workflow (`.github/workflows/self-scan.yml`)](.github/workflows/self-scan.yml)
- [Lab Benchmark Expectations (`benchmarks/expected.yaml`)](benchmarks/expected.yaml)
- Interactive OpenAPI Docs: `http://127.0.0.1:8000/docs` (when backend is running)

---

## 23. Security and Responsible Testing Notice

MARMA is intended **strictly for authorized API security testing** against systems you own or have explicit written permission to test. Unauthorized scanning of third-party systems is prohibited. MARMA enforces an explicit target authorization gate (`authorized_confirmed = true`) and a strict host scope lock (`allowed_hosts`) across the API, scan engine, discovery, CLI, and Repeater.

---

## 24. Author / Project Information

- **Repository**: [https://github.com/nadeeen7/marma](https://github.com/nadeeen7/marma)
- **License & Contribution Files**: No `LICENSE` or `CONTRIBUTING.md` file is currently present in this repository.
