# Intelligent Web Security System

An engineering and academic project supporting structured, authorized web application security assessment workflows through a React dashboard, a FastAPI backend, deterministic offline vulnerability rules, SQLite persistence, and local containerized packaging.

---

## A. Project Overview

Web applications are commonly exposed to transport weaknesses and missing HTTP security headers that increase risk to users and data. Manual configuration checks across multiple targets, assessments, and reports are error-prone and difficult to track consistently.

The **Intelligent Web Security System** addresses this problem by providing a unified workspace for registering target web applications, managing assessment runs, running bounded offline reconnaissance and deterministic rule evaluations, calculating risk summaries, and generating structured remediation reports. The broader project roadmap also targets AI-assisted analysis in later evolution, while the current implementation operates exclusively with deterministic rule logic and in-process offline simulation.

---

## B. Problem Statement and Objectives

Security teams and researchers evaluating web applications need traceable target scope records, repeatable assessment state transitions, consistent evidence-to-finding rules, and clear remediation guidance. Currently implemented project objectives include:

- **Assessment Organization:** Persist target applications and timestamped assessment runs (`pending`, `running`, `completed`, `failed`) with strict relational integrity.
- **Controlled Assessment Workflows:** Enforce fail-closed target URL normalization, internal authorization-grant checks, destination safety policies, and bounded single-request execution contracts.
- **Vulnerability Identification & Organization:** Evaluate transport and security-header rules deterministically (`WEB-TRANSPORT-001`, `WEB-HEADER-001` through `WEB-HEADER-004`) with UUIDv5 observation deduplication.
- **Risk Analysis & Remediation Guidance:** Decouple finding confidence (`high`, `medium`, `low`) from rule severity (`critical`, `high`, `medium`, `low`, `informational`), aggregate overall risk levels, and attach standardized remediation steps.
- **Web Dashboard Presentation:** Provide a React + TypeScript UI for target creation, assessment lifecycle actions, health status monitoring, report inspection, and export downloads.
- **Reporting & CI Evaluation:** Support JSON and Markdown report exports alongside a 30-case deterministic evaluation fixture suite and automated GitHub Actions CI checks.

---

## C. Key Capabilities

| Capability Area | Current Status | Implementation Details |
| :--- | :--- | :--- |
| **Target Management** | **Implemented** | `POST /api/targets`, `GET /api/targets`, `GET /api/targets/{target_id}` with whitespace trimming, length caps, and HTTP/HTTPS URL validation (`backend/app/schemas.py`). A URL is rejected before it is stored if it has a username or password part, or a value whose name is on a fixed list of names for passwords, tokens, keys and signatures. This check cannot recognize every secret; see [Secrets in Target URLs](docs/STAGE7_PRODUCTION_HARDENING.md#secrets-in-target-urls). Other query values, fragments and `name=value` parts of a path are stored, but hidden in every API reply, report and export (`backend/app/url_privacy.py`). For targets saved earlier, see [Removing Old Secrets](docs/STAGE7_PRODUCTION_HARDENING.md#removing-old-secrets-from-stored-targets). |
| **Assessment Lifecycle** | **Implemented** | `POST /api/targets/{target_id}/assessments`, `GET /api/targets/{target_id}/assessments`, `GET /api/assessments`, `GET /api/assessments/{assessment_id}`, `/start`, `/complete`, `/fail` with atomic status transitions. The dashboard refreshes running assessments every 2 seconds. Assessments left `running` by a stopped backend are marked `failed` (`interrupted`) at the next startup. |
| **Dashboard** | **Implemented** | Overview, Targets, Findings, Reports and System pages. All figures come from `GET /api/assessments`, `GET /api/findings`, `GET /api/targets` and `GET /api/system`. |
| **Authorization & Scope Contracts** | **Implemented (Internal Only)** | `AssessmentGrantProvider`, `AuthorizationPolicy`, and `DestinationSafetyPolicy` enforce fail-closed origin, port, path-prefix, query, expiry, and private/metadata-IP checks. |
| **Reconnaissance Transport** | **Simulated by Default** | Executed in-process through `FakeReconnaissanceTransport` and `DefaultAddressResolver`; no scanner for websites or other computers exists. |
| **Local Lab Assessment** | **Off by Default, Demonstrated Against Local Juice Shop** | `LAB_TARGET_ORIGIN` allows two fixed `GET` requests to one deliberately vulnerable application on `127.0.0.1`, after an approval in the dashboard for each run. By default it sends no SQL injection or XSS input. `LAB_PROFILE=juice-shop-sqli-1` adds a fixed, non-destructive SQL injection test of one search field. Every result shows whether it is simulated or from the local lab. Two supervised demonstrations used OWASP Juice Shop 20.5.0. The [first](docs/LAB_ASSESSMENT.md#supervised-demonstration-27-december-2026) used the default profile and recorded two confirmed findings. The [second](docs/LAB_ASSESSMENT.md#supervised-sql-injection-demonstration-27-december-2026) was one run of the SQL injection profile and also confirmed SQL injection in that search field. These results apply only to that version and input. |
| **Live API Assessment Execution** | **Disabled by Default** | `create_default_assessment_runner()` seeds an empty `InMemoryApprovalStore()`, so `POST /api/assessments/{id}/start` runs fail closed with `authorization_denied` unless test/programmatic approvals are supplied. |
| **Simulation Mode** | **Optional, Off by Default** | `SIMULATION_MODE=true` issues a 60-second in-memory approval for hosts ending in `.test` only. Responses are synthetic, no target is contacted, and all other hosts stay denied (`backend/app/simulation.py`). |
| **Vulnerability Detection Rules** | **Implemented (Deterministic)** | Five rule-based offline checks in `backend/app/vulnerability_detection.py` (`WEB-TRANSPORT-001`, `WEB-HEADER-001`, `WEB-HEADER-002`, `WEB-HEADER-003`, `WEB-HEADER-004`). |
| **SQL Injection & XSS Rules** | **Simulated; SQL Injection Also in the Optional Lab Profile** | In simulation mode, `WEB-SQLI-001` and `WEB-XSS-001` read hand-written synthetic pages for reserved `.test` hosts (`backend/app/simulated_probes.py`). They send no input, contact no website and execute no script. Eight example hosts cover confirmed, potential, safe and inconclusive results. They do not measure accuracy on real sites; see their [known limits](docs/STAGE7_TESTING_EVALUATION.md#addendum-simulated-sql-injection-and-xss-checks). |
| **Reporting & Export** | **Implemented** | Findings are classified as confirmed, potential or inconclusive, and only confirmed findings set the overall risk. An assessment completed by hand, without evaluated checks, is reported as risk unknown and never as clean. Failed reports name the cause, such as a denied authorization or an interruption. Credentials and query values in target URLs are left out of reports. Risk aggregation (`ReportingService`), remediation catalog, `GET /api/assessments/{id}/report`, and Markdown/JSON export via `GET /api/assessments/{id}/report/export`. |
| **CVSS v3.1 Base Scores** | **Implemented as Scenario-Based Estimates** | The calculator and standard vectors follow the FIRST specification. Confirmed cleartext HTTP (4.8) and reflected XSS (6.1) findings show an estimate with its assumptions, not verified impact on a target. SQL injection is not scored, because the evidence does not show privileges or impact. Missing headers, unconfirmed and unknown findings are not scored either. Every missing score has a reason, and CVSS does not change Sentinel severity, confidence or overall risk. See [docs/CVSS.md](docs/CVSS.md). |
| **AI/ML Vulnerability Analysis** | **Planned / Not Integrated** | No ML framework, LLM client, or trained model exists in the codebase or dependencies. |
| **External User Auth & RBAC** | **Not Implemented** | No user accounts, login routes, API keys, JWT/session authentication, or role-based access control exist. |

---

## D. Technology Stack

Verified directly against [backend/requirements.txt](backend/requirements.txt), [backend/requirements-dev.txt](backend/requirements-dev.txt), [frontend/package.json](frontend/package.json), [.github/workflows/ci.yml](.github/workflows/ci.yml), and Stage 7D container definitions:

- **Backend Language & Framework:** Python (`3.11+`; CI runs `3.12`), FastAPI (`>=0.115,<1.0`), Uvicorn (`>=0.34,<1.0`)
- **Local Lab HTTP Client:** `httpx` (`>=0.28,<1.0`), also used by the backend tests
- **Database & Migrations:** SQLAlchemy 2 (`>=2.0,<3.0`), SQLite (`PRAGMA foreign_keys=ON`), Alembic (`>=1.13,<2.0`)
- **Frontend:** React 19 (`^19.2.0`), TypeScript (`~6.0.2`), Vite (`^8.3.0`)
- **Testing & CI:** Pytest (`>=8.0,<9.0`), `pytest-asyncio` (`>=0.23.8,<2.0`), Vitest (`^5.0.3`), React Testing Library, GitHub Actions
- **Packaging & Reverse Proxy:** Docker, Docker Compose, Nginx (`nginx:1.27-alpine`)

> [!NOTE]
> No AI/ML library or model inference runtime is currently integrated in the backend or frontend packages.

---

## E. System Architecture

- **Frontend (`frontend/`):** Single-page React application bundled by Vite. Polls `GET /api/health` every 5 seconds, validates target form inputs, invokes backend REST endpoints, renders assessment reports, and triggers Markdown/JSON downloads via `Blob` URLs.
- **Backend API (`backend/app/main.py`):** FastAPI service managing CORS (`CORSMiddleware` with `allow_credentials=False`), `lifespan` runner initialization, liveness/readiness probes, atomic assessment state transitions, `SQLAlchemyError` exception masking, and `BackgroundTasks` dispatch.
- **Execution & Reconnaissance (`backend/app/assessment_runner.py`, `pipeline.py`, `reconnaissance/`):** `AssessmentRunner` coordinates `SecurityPipeline` outside active database transactions using `FakeReconnaissanceTransport` and `DefaultAddressResolver`.
- **Database (`backend/app/database.py`, `models.py`):** File-backed SQLite accessed through SQLAlchemy `SessionLocal` (`check_same_thread=False`), enforcing single-worker Uvicorn execution (`--workers 1`) and Alembic schema migrations.
- **Compose Routing (`docker-compose.yml`, `frontend/nginx.conf`):** In containerized mode, Vite builds with `VITE_API_BASE_URL=/api`. Because `frontend/src/api.ts` appends `/api/...` paths, browser calls target `/api/api/...`. Nginx binds only to `127.0.0.1:8080`, strips the outer `/api/` prefix via `proxy_pass http://backend:8000/;`, and forwards `/api/...` internally to FastAPI over the `sentinel_internal` bridge network.

```mermaid
flowchart TD
    Browser["Host Browser (localhost only)"] -->|"Development: localhost:5173\nCompose: http://127.0.0.1:8080 (/api/api/...)"| Nginx["Frontend / Reverse Proxy\n(Vite Dev Server or Nginx :8080)"]
    Nginx -->|"Compose internal network: /api/ -> / (/api/...)"| API["FastAPI Backend\n(uvicorn --workers 1, internal :8000)"]
    API --> DB[("SQLite Database\nintelligent_web_security.db")]
    API -->|"POST /start: pending -> running, then BackgroundTasks"| Runner["AssessmentRunner & SecurityPipeline"]
    API -.->|"Local lab only: consume one-use approval before running"| Auth["InMemoryApprovalStore\n(empty by default)"]
    Runner --> Recon["ReconnaissanceExecutor"]
    Recon -->|"Simulated (default)"| Fake["FakeReconnaissanceTransport\n(offline, synthetic)"]
    Recon -->|"Local lab (opt-in, approved)"| Lab["LabHttpTransport\n(loopback 127.0.0.1 only)"]
    Auth -.-> Lab
    Fake --> Rules["VulnerabilityDetector & ReportingService\n(deterministic rule evaluation)"]
    Lab --> Rules
    Rules -->|"findings persisted only on completed"| DB
```

The assessment lifecycle has exactly four persisted states (`pending`, `running`, `completed`, `failed`; `backend/app/models.py`). There is no separate `cancelled` status: a stopped, timed-out or unreachable run ends as `failed`, with the cause recorded in `outcome` / `error_code`. Findings are persisted only when a run reaches `completed`.

```mermaid
stateDiagram-v2
    [*] --> pending: create assessment
    pending --> running: POST /start (local lab consumes its one-use approval first)
    running --> completed: findings detected, analysis complete, or insufficient evidence
    running --> failed: execution failed, timed out, invalid input, cancelled, or lab unreachable
    running --> failed: interrupted by backend restart (recovered at startup)
    completed --> [*]
    failed --> [*]
    note right of completed
        Findings persist only on completed.
        Failed runs (including cancelled) retain no findings.
    end note
```

---

## F. Repository Structure

```text
/
├── .dockerignore
├── .github/
│   └── workflows/
│       └── ci.yml
├── .gitignore
├── CONTRIBUTING.md
├── README.md
├── docker-compose.yml
├── backend/
│   ├── .env.example
│   ├── Dockerfile
│   ├── alembic.ini
│   ├── requirements-dev.txt
│   ├── requirements.txt
│   ├── app/
│   │   ├── __init__.py
│   │   ├── assessment_runner.py
│   │   ├── config.py
│   │   ├── database.py
│   │   ├── execution_mode.py
│   │   ├── lab.py
│   │   ├── lab_probes.py
│   │   ├── lab_profile.py
│   │   ├── main.py
│   │   ├── models.py
│   │   ├── pipeline.py
│   │   ├── schemas.py
│   │   ├── simulated_probes.py
│   │   ├── simulation.py
│   │   ├── url_privacy.py
│   │   ├── vulnerability_detection.py
│   │   ├── vulnerability_service.py
│   │   ├── authorization/
│   │   │   ├── __init__.py
│   │   │   ├── contracts.py
│   │   │   └── provider.py
│   │   ├── execution/
│   │   │   ├── __init__.py
│   │   │   ├── contracts.py
│   │   │   ├── runner.py
│   │   │   ├── scope.py
│   │   │   └── target.py
│   │   ├── reconnaissance/
│   │   │   ├── __init__.py
│   │   │   ├── contracts.py
│   │   │   ├── executor.py
│   │   │   ├── lab_executor.py
│   │   │   ├── lab_transport.py
│   │   │   ├── policy.py
│   │   │   └── transport.py
│   │   └── reporting/
│   │       ├── __init__.py
│   │       ├── contracts.py
│   │       ├── cvss.py
│   │       ├── evidence.py
│   │       ├── exporter.py
│   │       ├── remediation.py
│   │       └── service.py
│   ├── migrations/
│   │   ├── env.py
│   │   ├── script.py.mako
│   │   └── versions/
│   │       ├── 0001_system_checks_baseline.py
│   │       ├── 0002_initial_application_schema.py
│   │       ├── 0003_vulnerability_findings.py
│   │       └── 0004_assessment_execution_mode.py
│   └── tests/
│       ├── conftest.py
│       ├── lab_support.py
│       ├── test_api.py
│       ├── test_assessment_reliability.py
│       ├── test_authorization.py
│       ├── test_cvss.py
│       ├── test_execution.py
│       ├── test_lab_assessment.py
│       ├── test_lab_authorization.py
│       ├── test_lab_sqli.py
│       ├── test_lab_transport.py
│       ├── test_migration_execution_mode.py
│       ├── test_reconnaissance.py
│       ├── test_simulated_injection.py
│       ├── test_stage2e_integration.py
│       ├── test_stage2f_runner_api.py
│       ├── test_stage2g_reporting.py
│       ├── test_stage2h_system_integration.py
│       ├── test_stage7a_detection_evaluation.py
│       ├── test_stage7b_hardening.py
│       ├── test_url_privacy.py
│       ├── test_vulnerability_detection.py
│       └── test_vulnerability_service.py
├── docs/
│   ├── CVSS.md
│   ├── LAB_ASSESSMENT.md
│   ├── STAGE7_CI_AUTOMATION.md
│   ├── STAGE7_DEPLOYMENT.md
│   ├── STAGE7_PRODUCTION_HARDENING.md
│   └── STAGE7_TESTING_EVALUATION.md
├── screenshots/
│   └── dashboard-improvements/   # seven images of the simulated demonstration
└── frontend/
    ├── .env.example
    ├── .gitignore
    ├── Dockerfile
    ├── index.html
    ├── nginx.conf
    ├── package-lock.json
    ├── package.json
    ├── tsconfig.json
    ├── vite.config.ts
    └── src/
        ├── App.test.tsx
        ├── App.tsx
        ├── LabApprovalDialog.tsx
        ├── ReportView.tsx
        ├── api.test.ts
        ├── api.ts
        ├── components.tsx
        ├── dashboard.test.tsx
        ├── format.ts
        ├── hooks.ts
        ├── index.css
        ├── lab.test.tsx
        ├── main.tsx
        ├── test-setup.ts
        └── pages/
            ├── FindingsPage.tsx
            ├── OverviewPage.tsx
            ├── ReportsPage.tsx
            ├── SystemPage.tsx
            └── TargetsPage.tsx
```

---

## G. Prerequisites

- **Python:** 3.11 or newer (`3.12` used in CI and container images)
- **Node.js & npm:** Node.js `22.13` or newer in the 22 line (CI uses Node.js `22`). The frontend tests do not support Node.js 20. The Docker image uses `node:20-alpine` only to build the frontend, which needs `20.19+`
- **Docker (Optional — For Containerized Local Run):** Docker Engine / Docker Desktop with Docker Compose v2 (`docker compose`)

---

## H. Backend Setup and Execution (PowerShell)

Run from the repository root (`intelligent-web-security`):

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# Install runtime dependencies (add requirements-dev.txt to run tests)
python -m pip install -r requirements.txt
python -m pip install -r requirements-dev.txt

# Configure SQLite database URL for this PowerShell session
$env:DATABASE_URL = "sqlite:///./data/intelligent_web_security.db"

# Apply Alembic schema migrations
python -m alembic upgrade head

# Start FastAPI with mandatory single-worker mode for SQLite
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000 --workers 1
```

> [!IMPORTANT]
> `backend/app/config.py` reads `os.environ` directly and does **not** load `.env` files automatically. Set environment variables in your shell or container environment.

### Simulated demonstration

To demonstrate complete assessments without contacting any website, start the backend with simulation mode and a separate database. Run from `backend/` with the virtual environment active:

```powershell
$env:DATABASE_URL = "sqlite:///./data/demo.db"
$env:SIMULATION_MODE = "true"
python -m alembic upgrade head
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --workers 1
```

Then start the frontend, open **Targets**, and choose one of the simulated examples:

| Target | Expected result |
| :--- | :--- |
| `https://compliant.test/` | Completed, no findings, risk none |
| `https://missing-headers.test/` | Four confirmed findings, risk high |
| `https://weak-policy.test/account` | Four confirmed findings, risk high |
| `https://redirect.test/` | Four potential findings, risk unknown |
| `https://ambiguous.test/` | One inconclusive check, risk unknown |
| `https://unavailable.test/` | Failed with a synthetic transport error |
| `https://sqli-confirmed.test/products` | One confirmed finding, risk critical |
| `https://sqli-potential.test/products` | One potential finding, risk unknown |
| `https://sqli-safe.test/products` | No findings, risk none |
| `https://sqli-inconclusive.test/products` | One inconclusive check, risk unknown |
| `https://xss-confirmed.test/search` | One confirmed finding, risk high |
| `https://xss-potential.test/search` | One potential finding, risk unknown |
| `https://xss-safe.test/search` | No findings, risk none |
| `https://xss-inconclusive.test/search` | One inconclusive check, risk unknown |
| Any host that does not end in `.test` | Failed, authorization denied |

These results describe synthetic responses, not real websites. The Docker Compose stack does not enable simulation mode.

---

## I. Frontend Setup and Execution

Run from `frontend/`:

```powershell
cd frontend

# Install dependencies strictly from package-lock.json
npm ci

# Optional: configure local dev API base URL
Copy-Item .env.example .env.local

# Start Vite development server (http://localhost:5173)
npm run dev

# Run Vitest unit/integration suite
npm run test

# Run TypeScript compiler type check (uses tsconfig.json noEmit: true)
npx tsc --noEmit

# Build production bundle into frontend/dist/
npm run build
```

---

## J. Environment Configuration

| Variable | Local Default | Compose Default | Scope | Purpose & Validation |
| :--- | :--- | :--- | :--- | :--- |
| `DATABASE_URL` | `sqlite:///...` (`backend/data/intelligent_web_security.db`) | `sqlite:////app/data/intelligent_web_security.db` | Backend runtime | SQLite-only URI validated fail-closed by `_validate_sqlite_url` in [backend/app/config.py](backend/app/config.py). |
| `CORS_ALLOWED_ORIGINS` | `http://localhost:5173,http://127.0.0.1:5173` | `http://127.0.0.1:8080,http://localhost:8080` | Backend runtime | Comma-separated `http`/`https` origins; `*`, paths, queries, fragments, and credentials are rejected. |
| `ENVIRONMENT` | `development` | `production` | Backend runtime | Informational environment identifier in `Settings`. |
| `SIMULATION_MODE` | `false` | Not set (off) | Backend runtime | Enables simulated assessments for `.test` hosts. An unrecognized value stops startup. |
| `LAB_TARGET_ORIGIN` | Not set (off) | Not supported | Backend runtime | Address of the local lab application, only as `http://127.0.0.1:<port>`. Any other value stops startup. Set it only for a supervised local run; see [docs/LAB_ASSESSMENT.md](docs/LAB_ASSESSMENT.md). |
| `LAB_PROFILE` | `juice-shop-1` | Not supported | Backend runtime | Fixed request list of the local lab. `juice-shop-sqli-1` adds the SQL injection test; see [docs/LAB_ASSESSMENT.md](docs/LAB_ASSESSMENT.md#sql-injection-profile). Any other value stops startup. |
| `VITE_API_BASE_URL` | `http://localhost:8000` | `/api` | Frontend build time | Embedded statically by Vite during build. In Compose, browser `/api/api/...` requests match Nginx `location /api/` with `proxy_pass http://backend:8000/;` so FastAPI receives `/api/...`. |

See [backend/.env.example](backend/.env.example) and [frontend/.env.example](frontend/.env.example) for non-secret templates. Do not commit `.env`, `.env.local`, tokens, or database files.

---

## K. Database and Migrations

- **SQLite Location:** Local runs store the database at `backend/data/intelligent_web_security.db` (directory created automatically on import by [backend/app/database.py](backend/app/database.py)). Containerized runs persist it inside the named Docker volume `backend_data` mounted at `/app/data`.
- **Schema Management:** Application startup does **not** execute `Base.metadata.create_all()`. Alembic ([backend/alembic.ini](backend/alembic.ini), [backend/migrations/env.py](backend/migrations/env.py)) manages migrations `0001_system_checks`, `0002_application_schema`, `0003_vulnerability_findings`, and `0004_execution_mode`. The backend needs all of them: back up an existing database and run the upgrade before starting this version.
- **Local Migration Commands (from `backend/`):**

```powershell
python -m alembic upgrade head
```

*(Legacy Stage 1C-1 unversioned databases matching migration 001 require `python -m alembic stamp 0001_system_checks` before `upgrade head`.)*
- **Backup & Restore:** Containerized volume backup and restore procedures (including stopping the backend and applying `chown appuser:appuser` / `chmod 640` via the backend image) are documented in [docs/STAGE7_DEPLOYMENT.md](docs/STAGE7_DEPLOYMENT.md).

---

## L. Testing

Run the automated test, typecheck, and build commands from a configured local environment:

```powershell
# Backend test suite (from repository root)
$env:PYTHONPATH = "backend"
python -m pytest backend/tests -v

# Frontend test suite, typecheck, and production build (from frontend/)
cd frontend
npm run test
npx tsc --noEmit
npm run build
```

For CI automation details and the 30-case synthetic rule evaluation matrix, see [docs/STAGE7_CI_AUTOMATION.md](docs/STAGE7_CI_AUTOMATION.md) and [docs/STAGE7_TESTING_EVALUATION.md](docs/STAGE7_TESTING_EVALUATION.md).

---

## M. Docker Compose Deployment

The repository provides a local, single-host Docker Compose stack in [docker-compose.yml](docker-compose.yml) combining a non-root single-worker backend (`python:3.12-slim`) with an Nginx frontend (`nginx:1.27-alpine`) bound strictly to `127.0.0.1:8080`.

Refer to the dedicated guide in [docs/STAGE7_DEPLOYMENT.md](docs/STAGE7_DEPLOYMENT.md) for:
- Docker prerequisites and port requirements
- Build, startup, shutdown, and rebuild commands
- Container health checks and pre-start Alembic migrations
- Persistent SQLite named-volume configuration, backup, and restore
- Prefix-rewriting `/api` routing details and security boundaries

---

## N. Health and Readiness Endpoints

Implemented in [backend/app/main.py](backend/app/main.py):

- **`GET /api/health` (Liveness):** Returns HTTP `200` `{"status": "ok"}`. Confirms the FastAPI process is responding, independent of SQLite connectivity.
- **`GET /api/health/db` (Readiness):** Calls `database_is_available()` in [backend/app/database.py](backend/app/database.py). Verifies the SQLite file exists on disk (without creating an empty 0-byte file) and executes `SELECT count(*) FROM sqlite_master`. Returns HTTP `200` `{"status": "ok", "database": "connected"}` or HTTP `503` `{"detail": {"status": "error", "database": "unavailable"}}`.
  - *Scope note:* Readiness verifies file presence and SQLite catalog readability only; it does **not** prove migrations are current, tables exist, write locks are free, or background runner execution succeeds.

---

## O. Security Considerations and Limitations

> [!CAUTION]
> **Strict Security & Operational Boundaries:**
> 1. **Simulated Transport by Default (`FakeReconnaissanceTransport`):** Reconnaissance runs through the offline, deterministic `FakeReconnaissanceTransport` unless the local lab is configured. The lab transport can reach one address on `127.0.0.1` only.
> 2. **No Verified Live Network Scanning:** Outbound scanning of websites, DNS resolution, and TLS verification are not implemented. The local lab transport has been used against one application only, OWASP Juice Shop 20.5.0 on `127.0.0.1`, in five supervised runs of which two completed. One of them tested a single search field for SQL injection and confirmed it. Other inputs and XSS were not tested there. This does not show production readiness or accuracy on other websites.
> 3. **No Live-Scan Claims:** Simulated reconnaissance outcomes must not be represented as real-world target vulnerability scanning.
> 4. **Incomplete Authentication & RBAC:** The application has no operator login, session tokens, API keys, or Role-Based Access Control on `/api/*` endpoints.
> 5. **Empty Default Approval Store:** `create_default_assessment_runner()` creates an empty `InMemoryApprovalStore()`, so actual assessment execution fails closed (`authorization_denied`) through the default API without programmatic/test approvals. Optional simulation mode approves `.test` hosts only and always uses the fake transport.
> 6. **Public Deployment Prohibited:** Do not expose this system to the public internet or untrusted networks until external/internal authentication, RBAC, and persistent authorization controls are implemented.
> 7. **Restricted Local/Private Scope:** Intended only for localhost (`127.0.0.1`) evaluation or restricted internal networks behind a separately configured authenticating reverse proxy or private mesh (see [docs/STAGE7_PRODUCTION_HARDENING.md](docs/STAGE7_PRODUCTION_HARDENING.md)).
> 8. **Pending Docker Runtime Verification:** Docker Desktop is now installed on the implementation workstation (engine 29.10.2) and was used to run the pinned OWASP Juice Shop image for the controlled local lab demonstration; this says nothing about any other machine. The Stage 7D Compose stack itself remains `NOT RUN — stack not built`: container builds, startup, health checks, proxy routing, and volume persistence have not been executed or verified at runtime. No production deployment readiness is claimed.

---

## P. Current Project Status

| Stage | Roadmap Focus | Current Repository Status |
| :--- | :--- | :--- |
| **1. Project Setup & Foundation** | FastAPI, React/Vite, SQLite/Alembic schema, health checks | **Implemented** |
| **2. Frontend Dashboard & Target Management** | Target & assessment CRUD workspace, runner API, report UI/exports | **Implemented** |
| **3. Reconnaissance & Security Scanning** | Bounded contracts, policies, offline executor (`FakeReconnaissanceTransport`) | **Implemented as Offline Simulation Only** *(a local lab transport exists, off by default and demonstrated against one local application)* |
| **4. AI-Based Vulnerability Analysis** | Deterministic transport/header rules (`WEB-TRANSPORT-001`, `WEB-HEADER-001..004`) | **Deterministic Rules Implemented; AI/ML Integration Pending** |
| **5. Validation & Risk Assessment** | Grant derivation, destination policy, severity/risk calculation | **Implemented (Internal Contracts); External Auth/RBAC Incomplete** |
| **6. Reporting & Complete System Integration** | Report service, remediation guidance, Markdown/JSON export, UI integration | **Implemented** |
| **7. Testing, Evaluation & Final Deployment** | 7A Evaluation, 7B Hardening, 7C GitHub Actions CI, 7D Compose Packaging | **Implemented in Repository** *(Docker runtime execution pending)* |

See [CONTRIBUTING.md](CONTRIBUTING.md) for the project workflow, branch discipline, security boundaries, and publication approval requirements.
