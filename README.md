# Intelligent Web Security

An AI-driven system intended to support authorized security assessment of web applications.

## Current status

Stage 1C establishes the initial frontend, backend, local REST connection, and SQLite database foundation. The schema currently contains only a minimal `system_checks` proof table. Vulnerability scanning, reconnaissance, penetration testing, AI/ML analysis, authentication, and reporting are future stages and are not implemented.

## Architecture

- **Frontend:** React, TypeScript, and Vite
- **Backend:** Python and FastAPI
- **Prototype database:** SQLite, accessed through SQLAlchemy
- **Communication:** JSON over REST; the frontend checks `GET /api/health`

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
│   │   └── main.py
│   ├── .env.example
│   └── requirements.txt
├── frontend/
│   ├── .env.example
│   ├── index.html
│   ├── package-lock.json
│   ├── package.json
│   ├── src/
│   │   ├── App.tsx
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

## Backend setup

In a separate terminal:

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

The API listens at `http://localhost:8000`. Its health endpoint is `GET http://localhost:8000/api/health`, which returns `{"status":"ok"}`.

### SQLite configuration and verification

The local SQLite file defaults to `backend/data/intelligent_web_security.db`. Set `DATABASE_URL` to override the location; for example, from the `backend` directory in PowerShell:

```powershell
$env:DATABASE_URL = "sqlite:///./data/intelligent_web_security.db"
```

`backend/.env.example` contains the same safe local example. The application reads `DATABASE_URL` from the process environment. On startup, SQLAlchemy creates the `system_checks` table and ensures one proof record with status `ok` exists. The schema is intentionally minimal; project-specific tables will be designed in later stages.

Check database connectivity at `GET http://localhost:8000/api/health/db`, which returns `{"status":"ok","database":"connected"}` when the database responds. The existing `/api/health` response remains unchanged.

## Frontend/backend connection

The frontend requests the health endpoint on page load and every five seconds. It displays **Backend Connected** when it receives the expected successful JSON response, and **Backend Disconnected** when the request fails or returns an unexpected response. FastAPI permits the local Vite origins `http://localhost:5173` and `http://127.0.0.1:5173` through development-only CORS settings.

## Git development notes

- Work from the current project branch and review `git status` before committing.
- Local environment files, virtual environments, dependency directories, SQLite database files, and build output are ignored.
- Never commit credentials or secrets. `.env.example` contains only a local URL placeholder/default.
