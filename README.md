# Intelligent Web Security

An AI-driven system intended to support authorized security assessment of web applications.

## Current status

Stage 1C establishes the initial frontend, backend, local REST connection, and SQLite data foundation. Alembic manages schema changes. The initial application schema contains target applications and assessments, alongside the retained `system_checks` proof table. Vulnerability scanning, reconnaissance, penetration testing, AI/ML analysis, authentication, and reporting are future stages and are not implemented.

## Architecture

- **Frontend:** React, TypeScript, and Vite
- **Backend:** Python and FastAPI
- **Prototype database:** SQLite, accessed through SQLAlchemy
- **Schema migrations:** Alembic
- **Communication:** JSON over REST; the frontend uses the health, target, and assessment API endpoints

```text
frontend/  React + TypeScript + Vite (localhost:5173)
    │ GET /api/health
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
│   │   └── main.py
│   ├── alembic.ini
│   ├── .env.example
│   ├── migrations/
│   │   ├── env.py
│   │   ├── script.py.mako
│   │   └── versions/
│   │       ├── 0001_system_checks_baseline.py
│   │       └── 0002_initial_application_schema.py
│   └── requirements.txt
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
│   │   ├── index.css
│   │   └── main.tsx
│   ├── tsconfig.json
│   └── vite.config.ts
├── .gitignore
└── README.md
```

The backend creates `backend/data/` and its SQLite file at runtime; database files are ignored by Git.

## Prerequisites

- Node.js 22.12 or newer (Vite 8 requirement)
- npm
- Python 3.11 or newer

## Frontend setup

```powershell
cd frontend
npm install
npm run dev
```

Vite serves the development frontend at `http://localhost:5173` by default. Copy `.env.example` to `.env.local` only if you need to override the API URL; the default is `http://localhost:8000`.

The frontend lets you save target name/URL metadata, select a target, create and view its assessments, and start an assessment that is still pending. Saving or starting only changes backend metadata; the frontend never sends requests to a URL entered as a target. Run the frontend tests from `frontend/` with:

```powershell
npm test
npm run build
```

## Backend setup

In a separate terminal:

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m alembic upgrade head
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

The API listens at `http://localhost:8000`. Its health endpoint is `GET http://localhost:8000/api/health`, which returns `{"status":"ok"}`.

### SQLite configuration and verification

The local SQLite file defaults to `backend/data/intelligent_web_security.db`. Set `DATABASE_URL` to override the location; for example, from the `backend` directory in PowerShell:

```powershell
$env:DATABASE_URL = "sqlite:///./data/intelligent_web_security.db"
```

`backend/.env.example` contains the same safe local example. The application reads `DATABASE_URL` from the process environment. Use `python -m alembic upgrade head` to create or update the schema. Alembic is the authoritative schema migration mechanism; application startup does not call `create_all()`.

For a fresh developer database, create the virtual environment, install requirements, set `DATABASE_URL` if the default is unsuitable, and run `python -m alembic upgrade head` from `backend/`. This applies migration 001 (`system_checks`) and migration 002 (the application tables).

For an existing Stage 1C-1 database that has not yet been versioned, first confirm that its `system_checks` table matches migration 001 and retain its data. Then run `python -m alembic stamp 0001_system_checks` once to record the baseline without recreating the table, followed by `python -m alembic upgrade head`. Databases already managed by Alembic need only `python -m alembic upgrade head`.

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

## Git development notes

- Work from the current project branch and review `git status` before committing.
- Local environment files, virtual environments, dependency directories, SQLite database files, and build output are ignored.
- Never commit credentials or secrets. `.env.example` contains only a local URL placeholder/default.
