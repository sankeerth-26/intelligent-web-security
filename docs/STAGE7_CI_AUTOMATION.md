# Stage 7C — CI & Evaluation Automation Guide

## 1. Purpose and Scope

The Stage 7C Continuous Integration (CI) pipeline automates code quality validation, type verification, deterministic evaluation, and test suite execution across the **Intelligent Web Security** repository.

The pipeline ensures that all backend and frontend components satisfy functional contracts, architectural boundaries, and regression suites on every pull request and push to the primary branch.

---

## 2. Workflow Location

The CI workflow is defined in the standard GitHub Actions configuration file:

```text
.github/workflows/ci.yml
```

---

## 3. Trigger Conditions

The workflow executes automatically under the following conditions:

- **Push Events:** Any commit pushed directly to the `main` branch.
- **Pull Request Events:** Any pull request targeting the `main` branch (opened, synchronized, or reopened).

> [!IMPORTANT]
> The workflow uses the secure `pull_request` trigger event. It explicitly does **not** use `pull_request_target`, preventing untrusted pull request code from accessing write permissions or repository secrets.

---

## 4. Workflow Permissions

The workflow declares minimal least-privilege permissions at top-level scope:

```yaml
permissions:
  contents: read
```

- **Read Access:** Restricted strictly to repository source checkout (`contents: read`).
- **No Elevated Privileges:** Zero write access to repository contents, pull requests, issues, packages, deployments, or environments.
- **No Secrets Injected:** Repository secrets and credentials are not exposed to test runner environments or subprocesses.

---

## 5. Two Independent Parallel Jobs

The workflow defines two decoupled jobs that execute independently and in parallel:

```text
                  +----------------------------------------+
                  | GitHub Actions Event: push / PR (main) |
                  +----------------------------------------+
                                      |
                   +------------------+------------------+
                   |                                     |
                   v                                     v
       +---------------------------+             +---------------------------+
       |       Job 1: backend      |             |      Job 2: frontend      |
       |  (Runner: ubuntu-latest)  |             |  (Runner: ubuntu-latest)  |
       +---------------------------+             +---------------------------+
       | - Checkout repository     |             | - Checkout repository     |
       | - Setup Python 3.12       |             | - Setup Node.js 22        |
       | - Pip cache & install     |             | - Npm cache & npm ci      |
       | - Backend pytest          |             | - Vitest test suite       |
       |   (complete test suite    |             | - TypeScript check        |
       |    incl. Stage 7A & 7B)   |             | - Vite build (bundle)     |
       +---------------------------+             +---------------------------+
```

Neither job depends on the other (`needs` is omitted), enabling maximum concurrency and fast feedback.

---

## 6. Ubuntu Runner Environments

Both jobs execute on GitHub-hosted virtual machines running Ubuntu Linux:

- **Runner Label:** `ubuntu-latest`.
- **Environment Architecture:** Standard x86_64 GitHub-hosted virtual machine (VM).
- **Image Lifecycle:** `ubuntu-latest` is a moving label pointing to the latest stable Ubuntu LTS virtual machine image maintained by GitHub. The workflow does not pin or guarantee a specific Ubuntu release (such as 22.04 or 24.04).
- **Isolation:** Ephemeral VM instances provisioned clean for each workflow run and destroyed upon job completion.

---

## 7. Actual Python and Node.js Versions

The workflow pins verified runtime versions matching project requirements:

- **Backend Runtime:** Python `3.12`
  - Configured via `actions/setup-python@v5`.
  - Satisfies dependencies in `backend/requirements.txt` (`fastapi>=0.115`, `uvicorn>=0.34`, `SQLAlchemy>=2.0`, `Alembic>=1.13`) and `backend/requirements-dev.txt` (`pytest>=8.0,<9.0`, `httpx>=0.27`).
- **Frontend Runtime:** Node.js `22`
  - Configured via `actions/setup-node@v4`.
  - LTS release line compatible with Vite 8 (`^8.3.0`), React 19 (`^19.2.0`), TypeScript ~6.0 (`~6.0.2`), and Vitest 5 (`^5.0.3`) as locked in `frontend/package-lock.json`. Vitest 5.0.3 does not support Node.js 20, and the locked `jsdom` needs at least `22.13` within Node.js 22.

---

## 8. Dependency Installation and Caching

Both jobs leverage standard GitHub Actions dependency caching to accelerate pipeline runs while respecting project dependency structures:

### A. Backend Caching & Installation
- **Action:** `actions/setup-python@v5`
- **Cache Mechanism:** Built-in `pip` cache.
- **Cache Dependency Path:** `backend/requirements-dev.txt`
- **Installation Commands:**

```bash
python -m pip install --upgrade pip
python -m pip install -r backend/requirements-dev.txt
```

- **Manifest Structure & Reproducibility:**
  - `backend/requirements-dev.txt` references `-r requirements.txt` on line 1, which pip resolves relative to `backend/`. This ensures both development and runtime manifests are installed together.
  - The manifests specify version ranges (e.g. `fastapi>=0.115,<1.0`, `pytest>=8.0,<9.0`) rather than fully locked pins, and `pip` is upgraded dynamically without a pinned version. Consequently, installation is range-bounded rather than strictly version-locked or deterministic.

### B. Frontend Caching & Installation
- **Action:** `actions/setup-node@v4`
- **Cache Mechanism:** Built-in `npm` cache.
- **Cache Dependency Path:** `frontend/package-lock.json`
- **Working Directory:** `frontend/`
- **Installation Command:**

```bash
npm ci
```

- **Behavior:** Restores dependencies strictly according to `frontend/package-lock.json` without modifying packages or generating an updated lockfile.

---

## 9. Backend CI Commands

The backend job executes the complete backend test suite from the repository root:

```bash
python -m pip install --upgrade pip
python -m pip install -r backend/requirements-dev.txt
PYTHONPATH=backend python -m pytest backend/tests -v
```

All test modules in `backend/tests/` are executed in a single comprehensive run (actual test counts are reported dynamically during individual test execution):
- API endpoint integration tests (`test_api.py`, `test_stage2f_runner_api.py`).
- Security authorization and parameter validation tests (`test_authorization.py`).
- Assessment execution and reconnaissance tests (`test_execution.py`, `test_reconnaissance.py`).
- System integration and report export tests (`test_stage2e_integration.py`, `test_stage2g_reporting.py`, `test_stage2h_system_integration.py`).
- Stage 7A deterministic vulnerability detection evaluation (`test_stage7a_detection_evaluation.py`).
- Stage 7B production hardening and configuration tests (`test_stage7b_hardening.py`).
- Vulnerability detection rules and service tests (`test_vulnerability_detection.py`, `test_vulnerability_service.py`).
- Assessment reliability, simulated injection rules and URL privacy tests (`test_assessment_reliability.py`, `test_simulated_injection.py`, `test_url_privacy.py`).

---

## 10. Frontend CI Commands

The frontend job executes the following sequential steps within `frontend/`:

```bash
npm ci
npm run test
npm run build
```

- **`npm run test`:** Invokes `vitest run`, executing the complete frontend component and API integration test suite headlessly in `jsdom` (actual test counts are reported dynamically during individual test execution).
- **`npm run build`:** Invokes `tsc && vite build`, which:
  - Performs strict static type analysis (`tsc`) across all TypeScript sources (`noEmit: true`).
  - Compiles and bundles production static assets (`dist/index.html`, `dist/assets/*.js`, `dist/assets/*.css`) via Vite.

---

## 11. Stage 7A Deterministic Evaluation Coverage

The Stage 7A deterministic evaluation matrix is fully integrated into CI via `backend/tests/test_stage7a_detection_evaluation.py`.

It systematically evaluates 30 structured, synthetic test fixtures across all 5 implemented security rules:

1. **`WEB-TRANSPORT-001` (Insecure Cleartext Transport):** 5 fixtures validating cleartext HTTP detection, HTTPS acceptance on standard/custom ports, and contradictory transport metadata handling.
2. **`WEB-HEADER-001` (`X-Content-Type-Options`):** 6 fixtures validating missing header detection, whitespace-only/empty header handling, invalid directive rejection, and case-insensitive `nosniff` acceptance.
3. **`WEB-HEADER-002` (`Content-Security-Policy`):** 6 fixtures validating missing enforced CSP detection, Report-Only inadequacy, malformed directive rejection, and valid multi-directive policy acceptance.
4. **`WEB-HEADER-003` (`Strict-Transport-Security`):** 7 fixtures validating missing HSTS on HTTPS targets, missing `max-age`, `max-age=0` ineffectiveness, HTTP inapplicability gate enforcement, and conflicting duplicate directive handling.
5. **`WEB-HEADER-004` (Framing Protection):** 6 fixtures validating missing framing protection detection, legacy `ALLOW-FROM` inadequacy, and valid enforcement via `DENY`, `SAMEORIGIN`, or CSP `frame-ancestors`.

Additionally, the suite verifies:
- Strict decoupling of finding confidence (evidence reliability: `high`, `medium`, `low`) from finding severity (`critical`, `high`, `medium`, `low`, `informational`).
- Deterministic observation identity and deduplication via UUIDv5 (`compute_finding_id`).
- Known reconnaissance result conversion limitations (`headers=None`).

---

## 12. Synthetic Evaluation Limitations

To prevent overstating detection capabilities, the evaluation scope boundaries are explicitly defined:

| Dimension | Proved by Deterministic CI Evaluation | NOT Proved (Out of Scope / Limitation) |
|:---|:---|:---|
| **Rule Logic** | Validates that Python detection rules strictly adhere to specified logic when presented with synthetic evidence objects. | Does not prove ability to parse malformed HTTP wire protocol streams or non-standard server responses. |
| **False Positives** | Proves that compliant synthetic evidence produces zero findings under codified rules. | Does not guarantee zero false positives against real-world websites with complex reverse proxy or CDN header configurations. |
| **Transport Boundary** | In-process simulation (`FakeReconnaissanceTransport`) proves offline assessment runner execution and database state persistence. | Does not prove live network scanning, socket management, TLS handshake verification, or DNS resolution. |
| **Evaluation Type** | Deterministic unit/integration evaluation against a fixed 30-case matrix. | Does not represent statistical benchmark accuracy, live scanning capability, or real-world vulnerability coverage. |

No claims of statistical precision, recall, F1-scores, or real-world detection accuracy are made.

---

## 13. SQLite and Security Boundaries

1. **Network Egress Boundary:**
   - **Infrastructure Phase:** Runner provisioning, `actions/checkout@v4`, `pip install`, and `npm ci` require standard outbound HTTPS access to GitHub and package registries (PyPI, npm).
   - **Test Execution Phase:** Test execution operates within an **offline testing boundary**. Tests do **not** initiate live target scanning, external reconnaissance, or communication with remote web applications.
   - **In-Process Simulation:** Backend reconnaissance tests employ `FakeReconnaissanceTransport`. FastAPI endpoint tests use `TestClient(app)`, which dispatches HTTP requests entirely in-memory via ASGI without binding public sockets.
2. **Database Isolation:**
   - Tests execute against SQLite in-memory databases (`sqlite:///:memory:`) or isolated temporary directory files (`tmp_path`).
   - No production or shared databases are accessed or required by CI.
3. **Secrets Protection:**
   - No repository secrets, custom tokens, or external credentials are configured or passed to the test commands. The checkout action uses GitHub's automatically provided GITHUB_TOKEN, restricted by the workflow's contents: read permission.
4. **Single-Worker Concurrency Model:**
   - Tests execute in-process and do not spawn multi-worker Uvicorn processes, strictly preserving the SQLite single-worker concurrency model.

---

## 14. Local Reproduction Instructions

Developers can reproduce the exact checks executed by CI directly on their local workstation from the repository root:

### A. Backend Test Suite Reproduction

#### Windows (PowerShell):
```powershell
$env:PYTHONPATH = "backend"
python -m pip install -r backend/requirements-dev.txt
python -m pytest backend/tests -v
```

#### Linux / macOS (Bash):
```bash
export PYTHONPATH="backend"
python -m pip install -r backend/requirements-dev.txt
python -m pytest backend/tests -v
```

### B. Frontend Verification Reproduction

#### Windows (PowerShell):
```powershell
cd frontend
npm ci
npm run test
npm run build
```

#### Linux / macOS (Bash):
```bash
cd frontend
npm ci
npm run test
npm run build
```

---

## 15. GitHub Actions Failure Reporting

If any check fails in CI:

1. **Job Status:** GitHub Actions marks the corresponding job (`backend` or `frontend`) as failed (`exit code != 0`).
2. **Actionable Logs:**
   - **Pytest Failures:** Full failure tracebacks, assertion diffs, and parameter IDs are printed directly in the `Run backend test suite` step log.
   - **Vitest Failures:** Component render errors, failing expectation diffs, and DOM snapshots are output in the `Run frontend tests` step log.
   - **TypeScript Errors:** Compiler diagnostics including file path, line number, column, and error code (e.g., `TS2322`) are output in the `Run TypeScript typecheck & production build` step log.

---

## 16. Branch Protection & Required-Check Behavior

- **Merge Behavior:** Committing the GitHub Actions workflow file does **not** automatically block pull requests from merging.
- **Administrative Requirement:** Branch protection rules or a GitHub repository ruleset must be explicitly configured by a repository administrator on `main` to require passing status checks (specifically the `backend` and `frontend` jobs) before pull requests can be merged.
- **Current State:** Branch protection is an external repository setting governed by GitHub organization policy and is independent of repository source files.

---

## 17. Known Limitations

1. **Single-OS CI Execution:** The workflow runs exclusively on `ubuntu-latest`. While local verification has been performed on Windows (PowerShell), CI does not execute a parallel matrix on Windows or macOS runners.
2. **Artifact Uploads:** The compiled frontend `dist/` bundle is verified during build but not uploaded as a persistent GitHub Actions artifact, keeping CI execution lightweight. (Deployment automation will be addressed in Stage 7D).
3. **Reconnaissance Header Limitation:** Header values come only from `FakeReconnaissanceTransport` and are held in memory for one analysis. If no values are collected, the header rules produce `INSUFFICIENT_EVIDENCE`.
