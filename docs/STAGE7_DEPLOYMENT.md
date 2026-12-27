# Stage 7D — Deployment & Container Packaging Guide

## 1. Operational Scope & Public Deployment Prohibition

The **Intelligent Web Security** containerized stack is packaged strictly for **local workstation (`127.0.0.1`) or restricted internal demonstration and evaluation**. It is **not** production-ready for multi-user or public environments.

> [!CAUTION]
> **Public Deployment Prohibited:** This application MUST NOT be exposed directly to the public internet or untrusted multi-tenant networks. It lacks user authentication, session security, and Role-Based Access Control (RBAC), uses single-worker SQLite, and does not perform verified live target scanning.

### Security & Execution Limitations
1. **Incomplete Authentication & RBAC:** Neither `backend/app/main.py` nor `frontend/src/api.ts` implements user accounts, sign-in, session tokens, API keys, or Role-Based Access Control (RBAC). All `/api/*` endpoints are open to any client able to reach the frontend or proxy.
2. **Empty Default Approval Store & Disabled Actual Assessment Execution:** At startup, `lifespan` in `backend/app/main.py` initializes `create_default_assessment_runner()` (`backend/app/assessment_runner.py`), which constructs an empty `InMemoryApprovalStore()` with no REST endpoint or database table to register `ManualApprovalRecord` entries at runtime. Consequently, calling `POST /api/assessments/{id}/start` against the live containerized backend fails closed with `status="failed"`, `outcome="execution_failed"`, `error_code="authorization_denied"`. Actual live assessment execution through the default UI/API is disabled unless approvals are supplied in code or tests.
3. **Offline Reconnaissance Only (`FakeReconnaissanceTransport`):** No real HTTP client or network scanner exists in `backend/app/`. All reconnaissance uses the deterministic in-process `FakeReconnaissanceTransport` (`backend/app/reconnaissance/transport.py`) and static `DefaultAddressResolver`. No live target scanning occurs or has been verified.
4. **Single-Worker SQLite Concurrency (`--workers 1`):** SQLite write locking requires running exactly one Uvicorn worker process (`--workers 1`). Background tasks run in-process via FastAPI `BackgroundTasks`; restarting the container while an assessment is `running` does not resume interrupted tasks.
5. **Restricted Internal Exposure Requirement:** The current Docker Compose configuration binds the frontend strictly to `127.0.0.1` and keeps the backend internal to the Compose network (`sentinel_internal`). If exposed across a private network rather than `127.0.0.1`, operators MUST place a separately configured authenticating reverse proxy or private mesh in front of the frontend (e.g., Tailscale, Cloudflare Access, or an external Nginx/OIDC/Basic-Auth gateway) with appropriate network configuration, `CORS_ALLOWED_ORIGINS`, and `VITE_API_BASE_URL` if cross-origin. Public deployment remains prohibited because authentication and RBAC are incomplete.

---

## 2. Prerequisites

- **Docker Engine / Docker Desktop:** Version supporting multi-stage builds and BuildKit (Linux containers).
- **Docker Compose v2:** Invoked via `docker compose` (`docker compose version`).
- **Host Port Availability:** TCP port `8080` on `127.0.0.1` available on the host.
- **No Exposed Backend Port:** Host access goes exclusively through the Nginx frontend on `127.0.0.1:8080`; port `8000` remains internal to the Docker Compose network.

---

## 3. Deployment Architecture & Frontend/API Routing

```text
   Host Browser (http://127.0.0.1:8080)
                    |
                    | Localhost Only (127.0.0.1:8080:8080)
                    | Browser requests: /api/api/...
                    v
   +------------------------------------------+
   | frontend (nginx:1.27-alpine, port 8080)  |
   | - Built with VITE_API_BASE_URL=/api      |
   | - Serves Vite dist/ static SPA bundle    |
   | - Security headers (CSP, XFO, nosniff)   |
   | - location /api/ matches outer /api/ and |
   |   proxy_pass http://backend:8000/; maps  |
   |   the outer prefix to /                  |
   +------------------------------------------+
                    |
                    | Compose Internal Network (sentinel_internal)
                    | Rewritten path: /api/...
                    | (backend is NOT published on host ports)
                    v
   +------------------------------------------+
   | backend (python:3.12-slim, non-root)     |
   | - Receives /api/... on port 8000         |
   | - Runs `alembic upgrade head` on start   |
   | - Runs `uvicorn app.main:app --workers 1`|
   | - Uses FakeReconnaissanceTransport       |
   +------------------------------------------+
                    |
                    v
   +------------------------------------------+
   | Named Volume: backend_data -> /app/data  |
   | - /app/data/intelligent_web_security.db  |
   +------------------------------------------+
```

### Container Security & Routing Details
- **Localhost-Only Access:** `docker-compose.yml` publishes `"127.0.0.1:8080:8080"` on `frontend` only. External hosts cannot reach port `8080` directly.
- **Internal-Only Backend:** `backend` uses `expose: ["8000"]` on `sentinel_internal` with no `ports:` binding to the host.
- **Non-Root Backend & Single Worker:** `backend/Dockerfile` creates system user `appuser`, assigns `/app/data` ownership before `VOLUME ["/app/data"]`, switches to `USER appuser`, and launches `uvicorn app.main:app --host 0.0.0.0 --port 8000 --workers 1`.
- **Frontend/API Routing & Prefix Replacement:**
  1. The frontend production build configures `VITE_API_BASE_URL=/api` (in `frontend/Dockerfile` and `docker-compose.yml`).
  2. Existing endpoint paths in `frontend/src/api.ts` also begin with `/api/` (such as `/api/health`, `/api/targets`, and `/api/assessments/123`).
  3. Consequently, browser requests resolve to same-origin paths containing `/api/api/...` (e.g., `/api/api/health`).
  4. Nginx matches the outer `/api/` prefix via `location /api/`.
  5. Inside that block, `proxy_pass http://backend:8000/;` (with the intentional trailing slash) replaces the matched `/api/` prefix with `/`.
  6. FastAPI on `backend:8000` therefore receives the clean `/api/...` endpoint path (while preserving request headers and `Host`/`X-Forwarded-*` headers):
     - Browser `/api/api/health` -> FastAPI `/api/health`
     - Browser `/api/api/targets` -> FastAPI `/api/targets`
     - Browser `/api/api/assessments/123` -> FastAPI `/api/assessments/123`

---

## 4. Packaged File Inventory

| File | Purpose |
|:---|:---|
| `.dockerignore` | Excludes `.git`, docs, `.env` secrets, virtual environments, `node_modules`, build output, tests, and local `*.db` files from Docker build contexts. |
| `backend/Dockerfile` | Builds non-root `python:3.12-slim` image, installs `requirements.txt`, prepares `/app/data`, runs `alembic upgrade head`, and launches single-worker `uvicorn`. |
| `frontend/Dockerfile` | Multi-stage build using `node:20-alpine` (`npm ci && npm run build` with `ARG VITE_API_BASE_URL=/api`) and `nginx:1.27-alpine` runtime. |
| `frontend/nginx.conf` | Serves SPA routes (`try_files`), sets `nosniff`, `DENY`, `Referrer-Policy`, and `CSP` headers, and proxies `/api/` to `http://backend:8000/` so `/api/api/...` requests arrive at FastAPI as `/api/...`. |
| `docker-compose.yml` | Orchestrates `backend` and `frontend` on `sentinel_internal`, mounts `backend_data`, enforces healthcheck dependency, and binds `127.0.0.1:8080:8080`. |
| `docs/STAGE7_DEPLOYMENT.md` | Deployment guide, configuration reference, backup/restore procedures, limitations, and verification status. |

---

## 5. Environment Configuration

| Variable | Default in Compose | Scope | Description & Constraints |
|:---|:---|:---|:---|
| `DATABASE_URL` | `sqlite:////app/data/intelligent_web_security.db` | Backend runtime | Absolute SQLite URI inside the `backend_data` volume; validated fail-closed by `backend/app/config.py`. |
| `CORS_ALLOWED_ORIGINS` | `http://127.0.0.1:8080,http://localhost:8080` | Backend runtime | Comma-separated allowed origins; wildcards (`*`), paths, queries, and credentials are rejected. |
| `ENVIRONMENT` | `production` | Backend runtime | Environment label stored in `Settings`. |
| `VITE_API_BASE_URL` | `/api` | Frontend build arg | Build-time constant embedded by Vite into static JS assets; changing it requires rebuilding `frontend`. |

---

## 6. Database Migrations, Volume Persistence & Health Checks

### Pre-Startup Alembic Migration Execution
`backend/Dockerfile` executes Alembic before starting Uvicorn:

```sh
python -m alembic upgrade head && exec python -m uvicorn app.main:app --host 0.0.0.0 --port 8000 --workers 1
```

If migration fails, the container exits immediately without launching the API server.

### SQLite Named-Volume Persistence
- Named volume `backend_data` is mounted at `/app/data` in the `backend` container.
- All persisted tables (`target_applications`, `assessments`, `vulnerability_findings`, `system_checks`) survive `docker compose restart` and `docker compose down && docker compose up -d`.

### Backend Health & Readiness Checks
- **Liveness (`GET /api/health`):** Returns HTTP `200` `{"status": "ok"}` independently of SQLite.
- **Readiness (`GET /api/health/db`):** Verified by Docker `HEALTHCHECK` and Compose `depends_on: condition: service_healthy` using Python stdlib `urllib.request`. Checks disk file presence (`if not db_file.is_file(): return False`) and queries `SELECT count(*) FROM sqlite_master`.
- **Frontend Liveness (`GET /`):** Checked inside Nginx via `wget -qO- http://127.0.0.1:8080/`.

---

## 7. Startup, Shutdown, Rebuild & Backup/Restore Commands

Execute from the repository root on a host with Docker Engine and Docker Compose v2:

### Startup
```bash
docker compose up -d
docker compose ps
```

### Shutdown
```bash
# Stop and remove containers while preserving the backend_data SQLite volume
docker compose down

# Stop containers AND delete the persistent backend_data volume (destructive)
docker compose down -v
```

### Rebuild
```bash
# Rebuild images (required after changing VITE_API_BASE_URL or source files) and recreate containers
docker compose build --no-cache
docker compose up -d --build
```

### Database Backup & Restore (`backend_data` Volume)
Stop the single-worker `backend` container before copying SQLite files to guarantee a consistent snapshot without active writes:

```bash
# 1. Backup: stop backend, copy database from named volume to ./backup/, restart backend
mkdir -p backup
docker compose stop backend
docker run --rm -v intelligent-web-security_backend_data:/data:ro -v "$(pwd)/backup:/backup" alpine \
  cp /data/intelligent_web_security.db /backup/intelligent_web_security.db
docker compose start backend
```

*(Note: verify the exact Compose volume name via `docker volume ls` if your project directory name differs from `intelligent-web-security`.)*

To restore a backup into the existing persistent `backend_data` volume (mounted at `/app/data`), use a temporary container launched from the project's built `backend` service image:

```bash
# 2. Restore: stop backend, restore backup via temporary root backend container, restart backend
docker compose stop backend
docker compose run --rm --no-deps --user 0:0 --entrypoint sh \
  -v "$(pwd)/backup:/backup:ro" \
  backend -c "cp /backup/intelligent_web_security.db /app/data/intelligent_web_security.db && chown appuser:appuser /app/data/intelligent_web_security.db && chmod 640 /app/data/intelligent_web_security.db"
docker compose start backend
```

#### Restore Procedure Requirements & Safeguards
- **Temporary Root Scope (`--user 0:0`):** Root privileges are used solely inside the ephemeral `--rm` restore container so it can overwrite `/app/data/intelligent_web_security.db` and update ownership; the normal `backend` service container continues running as non-root `appuser`.
- **Image Account Resolution:** `chown appuser:appuser /app/data/intelligent_web_security.db` resolves ownership directly from the `appuser` account and group defined in the existing `backend` image rather than guessing numeric UID/GID values.
- **Prebuilt Image Prerequisite:** The `backend` image must already be built (`docker compose build`) before running this restore procedure.
- **Target Volume & Path Preservation:** `docker compose run` mounts the existing persistent Compose `backend_data` volume at `/app/data` and mounts `./backup` read-only (`:ro`), restoring directly to `/app/data/intelligent_web_security.db` without creating a new volume or changing the database path.
- **Service Quiesce & Restart:** The `backend` service must remain stopped while the SQLite file is replaced and is restarted afterward with `docker compose start backend`.

---

## 8. Verification Status

- **Local Unit, Type, Build & Static Checks:** Backend pytest suite, frontend Vitest suite, TypeScript typecheck (`tsc --noEmit`), Vite production build with `VITE_API_BASE_URL=/api`, YAML parsing of `docker-compose.yml`, and `git diff --check` pass locally.
- **Docker Runtime Verification Status:** **`NOT RUN — stack not built`**. Docker Desktop is now installed on the implementation workstation (engine 29.10.2) and was used to run the pinned OWASP Juice Shop image for the controlled local lab demonstration; this says nothing about any other deployment machine, which may not have Docker at all. The Stage 7D Compose stack itself has still not been built or run: container image builds, container startup, container health checks, live Nginx `/api` proxy routing, and SQLite container volume persistence across restarts have not been executed or verified at runtime.
