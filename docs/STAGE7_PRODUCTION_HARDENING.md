# Stage 7B — Production Hardening & Configuration Guide

## 1. Overview and Operational Boundaries

The **Intelligent Web Security** application is designed for **local, single-operator demonstration, testing, and evaluation**.

### Context Boundaries
- **Environment:** Local workstations, isolated evaluation sandboxes, or private demonstration environments.
- **Audience:** Single security researcher, assessor, or developer evaluating automated reconnaissance and vulnerability detection capabilities.
- **Network Boundaries:** Offline reconnaissance by default. The optional [local lab](LAB_ASSESSMENT.md) can reach one application on `127.0.0.1` and is off unless configured. Otherwise, network requests are served by deterministic in-process simulation (`FakeReconnaissanceTransport`). No outbound network traffic or external scanning is performed.
- **Security Boundaries:** The system currently does **not** include external multi-tenant user authentication, session tokens, or Role-Based Access Control (RBAC). It must **not** be exposed directly to the public internet or untrusted multi-tenant networks without an authenticating reverse proxy (e.g., Cloudflare Tunnel, Tailscale, or NGINX with HTTP Basic Auth/OIDC).

---

## 2. Configuration Parameters

Application configuration is loaded from environment variables and encapsulated in the immutable `Settings` dataclass (`backend/app/config.py`).

| Variable Name | Default Value | Description | Constraints & Validation |
|---|---|---|---|
| `DATABASE_URL` | Application default: absolute path under `backend/data/intelligent_web_security.db`<br>`.env.example`: `sqlite:///./data/intelligent_web_security.db` | SQLAlchemy connection string for SQLite database.<br><br>**Application default:**<br>- An absolute SQLite database path under:<br>  `backend/data/intelligent_web_security.db`<br><br>**`.env.example` value:**<br>- `sqlite:///./data/intelligent_web_security.db`<br>- This is a relative-path override resolved from the backend directory. | Must begin with `sqlite:///`. Non-SQLite schemes, remote host authorities (including `localhost`), query parameters, fragments, and null bytes are rejected with `ValueError`. |
| `CORS_ALLOWED_ORIGINS` | `http://localhost:5173,http://127.0.0.1:5173` | Comma-separated list of allowed browser origins for CORS. | Fail-closed validation. Strict RFC 1123 hostname label checking, numeric port range validation (1–65535), IPv4/IPv6 parsing. At most one trailing slash accepted; multiple trailing slashes, wildcards (`*`), paths (`/api`), credentials, queries, fragments, and non-http(s) schemes are rejected. |
| `ENVIRONMENT` | `development` | Deployment environment identifier (`development`, `test`, `staging`). | Informational string flag. |
| `SIMULATION_MODE` | `false` | Runs simulated assessments for hosts ending in `.test`. Responses are synthetic and no target is contacted. | `true` or `false` (also `1`/`0`, `yes`/`no`, `on`/`off`). Any other value stops startup. |
| `LAB_TARGET_ORIGIN` | Not set (off) | Address of the one local lab application. See [LAB_ASSESSMENT.md](LAB_ASSESSMENT.md). | Exactly `http://127.0.0.1:<port>`. Names, other addresses, HTTPS, paths and queries stop startup. |
| `VITE_API_BASE_URL` | `http://localhost:8000` | Frontend API base URL. | **Build-time configuration**. Statically bundled by Vite into frontend assets. Changing this requires running `npm run build` or restarting the Vite dev server. |

---

## 3. SQLite Concurrency & Process Architecture

### Single-Worker Execution Model (`--workers 1`)
SQLite is a serverless, file-backed database engine. While SQLite supports concurrent reads, write operations acquire an exclusive table/file lock.

```
       +-------------------------------------------------------------+
       |                  Uvicorn Process (--workers 1)             |
       |                                                             |
       |  +-------------------------+   +-------------------------+  |
       |  | FastAPI Request Handler |   | Background Worker Task  |  |
       |  | (API, Health, Reports)  |   | (Assessment Execution)  |  |
       |  +-------------------------+   +-------------------------+  |
       |               \                             /               |
       |                \                           /                |
       |           SessionLocal (check_same_thread=False)            |
       |                               |                             |
       +-------------------------------|-----------------------------+
                                       v
                     +-----------------------------------+
                     | SQLite Database File on Disk      |
                     | (data/intelligent_web_security.db)|
                     | - PRAGMA foreign_keys = ON        |
                     +-----------------------------------+
```

- **Mandatory Constraint:** The backend process MUST be launched with a single worker process (`--workers 1`).
- **Rationale:** Running multiple Uvicorn worker processes with SQLite introduces database file lock contention, `sqlite3.OperationalError: database is locked` exceptions, and potential uncoordinated write collisions.
- **Internal Concurrency:** Concurrency within the single worker is managed via Python asynchronous event loop (`asyncio`) and background assessment execution (`BackgroundTasks`), using thread-safe SQLAlchemy sessions configured with `check_same_thread=False`.

---

## 4. Persistent Storage Requirements

- **File Location:** Default SQLite database path is located at:
  ```
  backend/data/intelligent_web_security.db
  ```
- **Directory Initialization:** On startup, `backend/app/database.py` verifies the existence of the parent directory (`data/`) and automatically creates it (`mkdir(parents=True, exist_ok=True)`) if absent.
- **Docker / Container Volume:** If deploying inside a container, mount a persistent volume at the directory containing the SQLite file:
  ```dockerfile
  VOLUME ["/app/data"]
  ```
  Ensure file permissions grant read/write access to the non-root application user running the Uvicorn process.

---

## 5. Health Probes & Monitoring

The application provides two distinct health probes designed for container orchestrators (e.g., Kubernetes, Docker Compose, or Cloud Run):

### 1. Liveness Probe (`GET /api/health`)
- **Purpose:** Verifies that the FastAPI process is running and actively processing HTTP requests.
- **Independence:** Decoupled from database connectivity. Returns HTTP 200 even if the database is temporarily locked or undergoing migration.
- **Response (HTTP 200):**
  ```json
  {
    "status": "ok"
  }
  ```

### 2. Readiness Probe (`GET /api/health/db`)
- **Purpose:** Verifies that the backend can establish a connection to the SQLite database and read database schema metadata.
- **Read-Only Verification:**
  - **Disk Pre-check:** Checks SQLite database file existence on disk prior to connection using the exact engine-resolved path directly from `engine.url.database`. This prevents the probe from accidentally creating an empty 0-byte database file if the target path does not exist. In-memory databases (`:memory:`) bypass the disk check safely.
  - **Schema Metadata Query:** Executes `SELECT count(*) FROM sqlite_master`. Verifies basic database connectivity, file header format readability, and schema catalog accessibility without modifying database state. It is a low-overhead catalog readiness probe, NOT a full structural integrity check (e.g. `PRAGMA integrity_check`), and does not verify the existence of application tables or write permissions.
  - **Readiness Scope:** Proves connectivity and catalog readability. It does **not** perform write tests, validate application-table correctness, or guarantee the success of subsequent write operations.
- **Startup Behavior:** If the database is unreachable at application startup, the application process starts normally (non-fatal), logs a warning, and initializes the in-memory assessment runner. Subsequent readiness checks return 503 until the database file is accessible.
- **Response Contracts:**
  - **Healthy (HTTP 200):**
    ```json
    {
      "status": "ok",
      "database": "connected"
    }
    ```
  - **Unavailable (HTTP 503):**
    ```json
    {
      "detail": {
        "status": "error",
        "database": "unavailable"
      }
    }
    ```

---

## 6. Security Posture & Error Handling

- **Database Exception Masking:** All unhandled `SQLAlchemyError` exceptions are intercepted by a global exception handler in `backend/app/main.py`. The API returns an opaque HTTP 500 response:
  ```json
  {
    "detail": "An unexpected database error occurred"
  }
  ```
  Internal database file paths, table schemas, and SQL dialect details are never exposed to clients.
- **CORS Restriction:** `CORSMiddleware` enforces the parsed origin list with `allow_credentials=False`. Wildcard origins (`*`) are disallowed by configuration validation.
- **No In-Band Network Scanning:** The assessment runner uses `FakeReconnaissanceTransport` by default. The optional local lab contacts only its configured `127.0.0.1` address with a fixed list of requests. In both cases, no arbitrary IP scanning or unauthorized outbound connections can be triggered through the API.

---

### Secrets in Target URLs

`POST /api/targets` checks a URL before anything is stored. It rejects:

- a username or password, also inside a nested URL;
- a query, path or fragment value whose name contains, for example, `token`, `password`, `secret`, `api_key`, `authorization`, `credential`, `session` or `signature`. Letter case, punctuation, percent-encoding and separators such as `;` make no difference;
- JSON Web Tokens and bearer tokens under any name;
- spaces, backslashes and control characters, which programs read in different ways.

Other query values are accepted and stored, but never shown. The check goes by names, so it does not recognize every secret. These are accepted and stored:

- a secret in a plain path segment (`/reset/abc123`), which is also **shown**;
- a secret without a name (`?abc123`) or under an unrelated name (`?x=abc123`);
- names that are not on the list, such as `code`, `pin`, `cookie`, `creds`, `private`, `sharedkey` or `masterkey`, and misspelled names.

The full list is in `backend/app/url_privacy.py`. Do not enter a URL that contains a secret of any kind.

### Removing Old Secrets from Stored Targets

The application never changes targets that were saved before this check existed. It only hides their secrets. Removing them is a manual task that **needs separate approval**, because it changes existing records:

1. Treat every stored secret as exposed. Change or revoke it first; the steps below do not make it safe again.
2. Stop the backend and copy the database file to a protected place.
3. List the affected IDs without printing any URL. Run this from `backend/`, on the copy, and replace `COPY.db`:

   ```python
   import sqlite3
   from app.url_privacy import check_new_url

   for target_id, url in sqlite3.connect("COPY.db").execute(
       "SELECT id, base_url FROM target_applications ORDER BY id"
   ):
       try:
           check_new_url(url)
       except ValueError as error:
           print(target_id, error)
   ```

4. Review the list and approve each ID. A changed URL also changes what earlier assessments of that target refer to.
5. Test the change on the copy: for each approved ID, set `base_url` to the same URL without the secret. If the secret was in the path, also change `target_path` and `affected_component` in `vulnerability_findings`.
6. Repeat the change on the real database in one transaction. Run `PRAGMA secure_delete = ON` before it and `VACUUM` after it, so that old values do not stay in the file.
7. Run step 3 again. Start the backend, check the targets and reports, and then delete the copies.

---

## 7. Execution & Build Commands

### Backend Startup (Development / Demonstration)
```powershell
cd backend
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --workers 1
```

### Frontend Build & Preview
```powershell
cd frontend
# Install dependencies (if needed)
npm install

# Production build (embeds VITE_API_BASE_URL)
npm run build

# Preview production build locally
npm run preview
```

### Running the Full Test Suite
```powershell
# Backend test suite (pytest)
$env:PYTHONPATH="backend"
python -m pytest backend/tests -v

# Frontend test suite (vitest)
cd frontend
npx vitest run

# Frontend type check
npx tsc --noEmit
```
