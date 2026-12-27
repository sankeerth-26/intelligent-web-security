# Local Lab Assessment

Lab mode lets Sentinel read two public pages of one deliberately vulnerable application on this computer. It is **off by default**. Every other assessment stays simulated.

**Status:** the backend and the [dashboard](#dashboard) are implemented and tested with mock HTTP only. Lab mode has never contacted a running application. Keep it off until a supervised first run against Juice Shop has been approved and recorded.

## What a lab run does

1. `GET /rest/admin/application-version` must return a version number.
2. `GET /` must return a page titled "OWASP Juice Shop". The five header and transport rules read its response headers.

Nothing else is requested. The two paths are fixed in `backend/app/lab_profile.py`; no API, setting or database value can add one.

**SQL injection and cross-site scripting are not evaluated.** No test input is sent. Reports say so, and such a report is never rated "none". Most Juice Shop XSS runs in the browser, so HTTP requests alone could not prove or rule it out.

## Safeguards

| Risk | Safeguard |
| :--- | :--- |
| Contacting another address | `LAB_TARGET_ORIGIN` accepts only `http://127.0.0.1:<port>`; anything else stops startup. The connection address comes from this setting, not from a target record. No name is looked up, and the address of the connection is checked before a reply is used. |
| Leaving through a proxy or redirect | Proxy variables and `.netrc` are ignored. Redirects, cookies, credentials and retries are off. |
| Starting without permission | Each run needs its own approval: five minutes, one use, in memory only. |
| Another website approving a run | Approvals must be JSON, with a local `Host` and an allowed `Origin`. |
| Continuing after a stop | A separate session is checked before every request. It ends on "Stop run", after 45 seconds, when the backend is asked to stop (Ctrl+C) and on restart. A request already sent may take up to 5 seconds to end. |
| Too much traffic | At most 10 requests per run (two are used), one at a time, 5 seconds each, 30 seconds in total, 256 KB per reply, one lab run at a time. A stopped run keeps the lab until its last request has ended. |
| Wrong application on the port | The version and the page title must match, or the run fails. |
| Mixing real and simulated results | The server stores the mode when it creates the assessment. A failed lab run stays a failed lab run; it never uses synthetic data. |
| Keeping sensitive content | Page text stays in memory during the request. Only the findings, mode, profile and application version are stored. |

`DestinationSafetyPolicy` is unchanged and still refuses loopback addresses for every other assessment.

## Preparing Juice Shop (not executed yet)

Checked on 27 December 2026 against the publisher's release page, Docker Hub and source code:

- **Version:** `v20.5.0`, released 28 November 2026.
- **Image:** `bkimminich/juice-shop@sha256:c9fee339f833aafdcd7da115c9b99409f2766de5e2882f0267838efafbfedd09` (amd64 and arm64). Compare the digest with Docker Hub again before pulling.
- **Requires:** Docker Desktop, which is not installed on the development computer.

> **Do not start Juice Shop directly with Node.js.** It sets no bind address, so other devices on the network could reach it. The `127.0.0.1:` part of the Docker command below prevents this.

After separate approval:

```powershell
docker pull bkimminich/juice-shop@sha256:c9fee339f833aafdcd7da115c9b99409f2766de5e2882f0267838efafbfedd09
docker run --rm --name sentinel-lab -p 127.0.0.1:3000:3000 bkimminich/juice-shop@sha256:c9fee339f833aafdcd7da115c9b99409f2766de5e2882f0267838efafbfedd09

# In a second window: every listed address must be 127.0.0.1
Get-NetTCPConnection -State Listen -LocalPort 3000 | Select-Object LocalAddress

# When finished
docker stop sentinel-lab
```

Do not add Juice Shop to Sentinel's `docker-compose.yml`, and do not mount folders into it.

## Running Sentinel with the lab (not executed yet)

Use a separate database, from `backend/` with the virtual environment active:

```powershell
$env:DATABASE_URL = "sqlite:///./data/lab-demo.db"
$env:LAB_TARGET_ORIGIN = "http://127.0.0.1:3000"
python -m alembic upgrade head
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --workers 1
```

1. On the Targets page, select "OWASP Juice Shop" under "Use the configured local lab", save the target and create an assessment. Its badge must say "Local lab assessment".
2. Select "Review and approve", compare the address and limits, tick the confirmation and approve.
3. Select "Start assessment" within five minutes. "Stop run" ends a run early.

If another run is active or still stopping, the start is refused as busy and the approval stays unused. Wait a moment and start again. The lab has no time limit for this, because freeing it early could allow two requests at once. It also stays busy if Sentinel cannot confirm that the last connection was closed. If it is still busy after a minute, restart the backend; this also ends all approvals.

If ports 8000 and 5173 are in use, run the demonstration on 8010 and 5183: set `CORS_ALLOWED_ORIGINS` to `http://127.0.0.1:5183` for the backend and `VITE_API_BASE_URL` to `http://127.0.0.1:8010` for the dashboard, in those windows only.

The same steps work through the API: `POST /api/assessments/{id}/lab-approval` with the body below, then `POST /api/assessments/{id}/start`.

```json
{
  "origin": "http://127.0.0.1:3000",
  "confirmation": "I am authorized to assess this local application"
}
```

Expected, but not yet observed: confirmed findings for missing HTTPS and for the missing Content-Security-Policy.

The Docker Compose stack does not support lab mode, because `127.0.0.1` inside its container is the container itself.

## Database change

Migration `0004_execution_mode` adds `execution_mode`, `lab_profile` and `target_version` to `assessments`. Existing rows become `simulated`, which is correct because no other transport existed.

The backend code now needs these columns. For an existing database: stop the backend, copy the database file, run `python -m alembic upgrade head`, then start the backend. Do not start it before the upgrade: it starts and `/api/health/db` reports success, but the assessment pages fail. The downgrade refuses to run while lab assessments exist, because they would lose their label.

## Dashboard

- **Mode:** every assessment, finding and report shows its stored mode: "Simulated" or "Local lab assessment". Any other value shows "Unknown mode" and cannot be started. Overview, Findings and Reports have a mode filter.
- **Banner:** says that no website is contacted only while `local_lab` from `/api/system` is null. Otherwise it names the one address that can be contacted.
- **Approval dialog:** shows the assessment, application, exact address, fixed requests, request limit and expiry. These come from the backend and cannot be edited. Approving needs an explicit tick, and starting is a separate step.
- **What the dashboard sends:** the approval repeats the address and confirmation text that the backend supplied, and the backend compares both with its own settings. The dashboard never sends a mode, path, limit or payload.
- **Refused approvals:** the backend returns a code for each cause (missing, expired, already used, another run active, wrong address, lab off). The dashboard explains each one. A new approval always needs a new tick.
- **Reports:** show the mode notice, the application version and the checks that were not evaluated.

The images in `screenshots/local-lab/` show an in-memory stand-in for Juice Shop (version "0.0.0"), not results of the real application.

Closing the dialog after approving does not withdraw the approval. It ends by itself after five minutes, on a restart, or when used.

## Remaining limits

- There are no user accounts. An approval records intent, not identity: any program on this computer can send one.
- Another program listening on the configured port would receive one harmless GET request before the identity check stops the run.
- Checked with mock HTTP only: the reported address of a real connection, real timeouts and the real replies of Juice Shop.
