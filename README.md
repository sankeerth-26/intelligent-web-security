# Intelligent Web Security

An AI-driven system intended to support authorized security assessment of web applications.

## Current status

Stage 1B establishes the initial frontend, backend, and local REST connection. Vulnerability scanning, reconnaissance, penetration testing, AI/ML analysis, database functionality, authentication, and reporting are future stages and are not implemented.

## Architecture

- **Frontend:** React, TypeScript, and Vite
- **Backend:** Python and FastAPI
- **Communication:** JSON over REST; the frontend checks `GET /api/health`

```text
frontend/  React + TypeScript + Vite (localhost:5173)
    │ GET /api/health
    ▼
backend/   FastAPI (localhost:8000)
```

## Project structure

```text
/
├── backend/
│   ├── app/
│   │   ├── __init__.py
│   │   └── main.py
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

## Frontend/backend connection

The frontend requests the health endpoint on page load and every five seconds. It displays **Backend Connected** when it receives the expected successful JSON response, and **Backend Disconnected** when the request fails or returns an unexpected response. FastAPI permits the local Vite origins `http://localhost:5173` and `http://127.0.0.1:5173` through development-only CORS settings.

## Git development notes

- Work from the current project branch and review `git status` before committing.
- Local environment files, virtual environments, dependency directories, and build output are ignored.
- Never commit credentials or secrets. `.env.example` contains only a local URL placeholder/default.
