# Intelligent Web Security

An AI-driven system intended to support authorized security assessment of web applications.

## Project status

Stage 1D is complete: the frontend integrates with the target and assessment persistence APIs. Stage 1E is the current team workflow and reproducibility milestone. Alembic manages the existing SQLite schema, which contains target applications and assessments alongside the retained `system_checks` proof table. Vulnerability scanning, reconnaissance, penetration testing, AI/ML analysis, authentication, and reporting are future stages and are not implemented.

## Architecture

- **Frontend:** React, TypeScript, and Vite
- **Backend:** Python and FastAPI
- **Prototype database:** SQLite, accessed through SQLAlchemy
- **Schema migrations:** Alembic
- **Communication:** JSON over REST; the frontend uses the health, target, and assessment API endpoints

```text
frontend/  React + TypeScript + Vite (localhost:5173)
    │ JSON REST API
    ▼
backend/   FastAPI (localhost:8000)
    │ SQLAlchemy
    ▼
backend/data/intelligent_web_security.db  SQLite prototype database
```

## Project structure

```text
/
├── backend/
│   ├── app/
│   │   ├── __init__.py
│   │   ├── database.py
│   │   ├── models.py
│   │   ├── schemas.py
│   │   └── main.py
│   ├── alembic.ini
│   ├── .env.example
│   ├── requirements.txt
│   ├── requirements-dev.txt
│   ├── migrations/
│   │   ├── env.py
│   │   ├── script.py.mako
│   │   └── versions/
│   │       ├── 0001_system_checks_baseline.py
│   │       └── 0002_initial_application_schema.py
│   ├── tests/
│   │   └── test_api.py
├── frontend/
│   ├── .env.example
│   ├── index.html
│   ├── package-lock.json
│   ├── package.json
│   ├── src/
│   │   ├── App.tsx
│   │   ├── api.ts
│   │   ├── api.test.ts
│   │   ├── App.test.tsx
│   │   ├── test-setup.ts
│   │   ├── index.css
│   │   └── main.tsx
│   ├── .gitignore
│   ├── package.json
│   ├── tsconfig.json
│   └── vite.config.ts
├── CONTRIBUTING.md
├── .gitignore
└── README.md
```

The backend creates `backend/data/` and its SQLite file at runtime; database files are ignored by Git.

## Requirements

- Python 3.11 or newer
- Node.js 22.12 or newer (required by Vite 8) and npm

## Fresh clone setup

```powershell
git clone <repository-url>
cd intelligent-web-security
```

Replace `<repository-url>` with the repository's clone URL. Use separate terminals from the repository root for the backend and frontend.

### Backend environment and database

From the backend terminal:

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m pip install -r requirements-dev.txt
$env:DATABASE_URL = "sqlite:///./data/intelligent_web_security.db"
python -m alembic upgrade head
```

`requirements-dev.txt` includes the runtime requirements and additional backend test dependencies. The default SQLite database is `backend/data/intelligent_web_security.db`; the `DATABASE_URL` assignment above selects that same local file for this PowerShell session. Run Alembic from `backend/` after setting the variable. Database files are ignored by Git and should remain local to each developer.

`backend/.env.example` is a template containing a local database URL. The backend reads `DATABASE_URL` from the process environment and does not load `.env` files itself. Copying this example to `.env` alone does not set the process variable; set it in the shell or configure the development environment to load it. Never commit real `.env` files or secrets.

### Frontend environment

From the frontend terminal:

```powershell
cd frontend
npm ci
Copy-Item .env.example .env.local
```

`frontend/.env.example` sets `VITE_API_BASE_URL=http://localhost:8000`. Vite automatically loads `.env.local` from `frontend/`; copying the example there makes the setting available to the frontend dev server. `.env.local` is ignored by Git. Do not put secrets in frontend environment variables because Vite exposes them to browser code.

### Run the project

In the backend terminal, from `backend/` with the virtual environment active and `DATABASE_URL` set:

```powershell
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

In the frontend terminal, from `frontend/`:

```powershell
npm run dev
```

The API is available at `http://localhost:8000`; the frontend is served at `http://localhost:5173` by default. The frontend supports target metadata creation and listing, assessment creation and listing, and starting pending assessments. These actions update metadata only: target URLs are never contacted and starting an assessment does not launch a scan.

### Tests and build

From `frontend/` after `npm ci`:

```powershell
npm test
npm run build
```

From `backend/` with the virtual environment active and development requirements installed:

```powershell
python -m pytest
```

### SQLite configuration and verification

The backend reads `DATABASE_URL` from its process environment; it does not parse `.env` files. From `backend/`, the example assignment `sqlite:///./data/intelligent_web_security.db` selects the local database under `backend/data/`. Use `python -m alembic upgrade head` from `backend/` to create or update the schema. Alembic is authoritative; application startup does not call `create_all()`.

For a fresh developer database, use the setup above. The migration command applies migration 001 (`system_checks`) and migration 002 (the application tables). Do not use `stamp` for a fresh database.

#### Existing database / legacy procedure

Use this procedure only for an existing Stage 1C-1 database that has a `system_checks` table but has not yet been versioned. First confirm that the table matches migration 001 and preserve its data. From `backend/`, run `python -m alembic stamp 0001_system_checks` once to record the baseline without recreating the table, then run `python -m alembic upgrade head`. A database already managed by Alembic needs only `python -m alembic upgrade head`.

The current domain tables are `target_applications` (`id`, `name`, `base_url`, `created_at`) and `assessments` (`id`, `target_application_id`, `status`, `created_at`, `started_at`, `completed_at`). Each assessment belongs to one target; one target can have multiple assessments. Assessment status is constrained to `pending`, `running`, `completed`, or `failed`. The `system_checks` table remains as a database proof table. No security scan or vulnerability data is stored yet.

Check database connectivity at `GET http://localhost:8000/api/health/db`, which returns `{"status":"ok","database":"connected"}` when the database responds. The existing `/api/health` response remains unchanged.

### Target and assessment metadata API

Stage 1C-3 provides these persistence-only endpoints:

| Method | Path | Result |
| --- | --- | --- |
| `POST` | `/api/targets` | Create a target metadata record (`201`) |
| `GET` | `/api/targets` | List target records |
| `GET` | `/api/targets/{target_id}` | Retrieve one target (`404` if missing) |
| `POST` | `/api/targets/{target_id}/assessments` | Create a pending assessment (`201`, empty body) |
| `GET` | `/api/targets/{target_id}/assessments` | List a target's assessments |
| `GET` | `/api/assessments/{assessment_id}` | Retrieve one assessment (`404` if missing) |

Example PowerShell requests from a terminal while the backend is running:

```powershell
$target = Invoke-RestMethod -Method Post -Uri http://localhost:8000/api/targets `
  -ContentType "application/json" `
  -Body '{"name":"Example","base_url":"https://example.com"}'

Invoke-RestMethod -Method Get -Uri http://localhost:8000/api/targets
Invoke-RestMethod -Method Get -Uri "http://localhost:8000/api/targets/$($target.id)"

$assessment = Invoke-RestMethod -Method Post `
  -Uri "http://localhost:8000/api/targets/$($target.id)/assessments"
Invoke-RestMethod -Method Get `
  -Uri "http://localhost:8000/api/targets/$($target.id)/assessments"
Invoke-RestMethod -Method Get `
  -Uri "http://localhost:8000/api/assessments/$($assessment.id)"
```

Target names and URLs are trimmed at their boundaries; target URLs must be absolute HTTP or HTTPS URLs with a hostname. Assessment creation accepts no body and assigns `pending` status with server-generated timestamps. These endpoints only store and return metadata: they never contact the supplied target URL or start an assessment scan.

## Frontend/backend connection

The frontend requests the health endpoint on page load and every five seconds. It displays **Backend Connected** when it receives the expected successful JSON response, and **Backend Disconnected** when the request fails or returns an unexpected response. FastAPI permits the local Vite origins `http://localhost:5173` and `http://127.0.0.1:5173` through development-only CORS settings.

See [CONTRIBUTING.md](CONTRIBUTING.md) for branch, review, commit, and handoff conventions. Local environment files, virtual environments, dependency directories, SQLite databases, and build output are ignored. Never commit credentials or secrets; `.env.example` files are templates for non-secret configuration only.
