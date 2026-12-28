# Local Lab Assessment

Lab mode lets Sentinel read two public pages of one deliberately vulnerable application on this computer. A second profile, which must be chosen separately, also [tests one search field for SQL injection](#sql-injection-profile). Lab mode is **off by default**. Every other assessment stays simulated.

**Status:** the backend and the [dashboard](#dashboard) are implemented. The automated tests use mock HTTP only. On 27 December 2026, lab mode was also used in two supervised demonstrations against OWASP Juice Shop 20.5.0: [four runs](#supervised-demonstration-27-december-2026) with the default profile, and [one run](#supervised-sql-injection-demonstration-27-december-2026) with the SQL injection profile. Keep lab mode off except for a supervised run.

These are demonstrations on one deliberately vulnerable application. They do not show that Sentinel is ready for production or how accurate it is on other websites.

## What a lab run does

With the default profile, `juice-shop-1`:

1. `GET /rest/admin/application-version` must return a version number.
2. `GET /` must return a page titled "OWASP Juice Shop". The five header and transport rules read its response headers.

Nothing else is requested. All requests are fixed in `backend/app/lab_profile.py`; no API, setting or database value can add one. `LAB_PROFILE` only chooses between the two profiles.

**This profile does not evaluate SQL injection or cross-site scripting.** No test input is sent. Reports say so, and such a report is never rated "none". Most Juice Shop XSS runs in the browser, so HTTP requests alone could not prove or rule it out.

## SQL injection profile

`LAB_PROFILE=juice-shop-sqli-1` adds a test of one input: the parameter `q` of `GET /rest/products/search`, without a login. Cross-site scripting stays [not evaluated](#cross-site-scripting).

**Before any test input is sent**, the run must have a valid approval, reach the exact address, read version `20.5.0`, find the expected page title, and get the same non-empty result from two normal searches. A wrong address, version or title fails the run at once. An unusable normal search ends the test as inconclusive.

| Request | Input | If the input changes the query |
| :--- | :--- | :--- |
| 3, 4 | `apple` | Normal results, twice the same |
| 5 | `apple'` | SQL syntax error |
| 6, 7 | `apple%' AND '1%'='1`, then `apple%' AND '1%'='2` | Normal results, then none |
| 8, 9 | `apple%' AND '7%'='7`, then `apple%' AND '7%'='8` | Normal results, then none |

| Result | Evidence | Confidence |
| :--- | :--- | :--- |
| Confirmed | A recognized SQLite syntax error **and** both pairs as predicted | High |
| Potential | Only the error, or only both pairs | Medium |
| Inconclusive | An unusable reply, or results without a pattern | Low |
| No finding | The same results for every test input, without an error | |

A general database error is not recognized as a syntax error, and even a recognized one never confirms anything alone. A stop, a timeout, a lost connection or an oversized reply fails the whole run, without findings.

- **Non-destructive, not strictly read-only.** The conditions can only keep or remove normal results. There is no `UNION`, comment, second statement or data extraction. However, the database error of request 5 marks Juice Shop's "Error Handling" challenge as solved. That state belongs to the running container.
- **Stored:** the endpoint, the parameter name and a fixed signal. Replies, error messages and test input are not stored, logged or exported. The approval window and the System page show the input, so that it is known before approval.
- **Rating:** a confirmed finding is Critical in Sentinel. Its CVSS entry stays "Not scored", because the impact is not tested; see [CVSS.md](CVSS.md).
- **Scope of the result:** reports list SQL injection in every other input as not evaluated, so no finding does not mean that the application is safe.

The inputs were written from the published source code of Juice Shop 20.5.0. Automated tests run them against that query in an in-memory SQLite table. The real error reply of version 20.5.0 was recognized in the [supervised run](#supervised-sql-injection-demonstration-27-december-2026). If an error reply is not recognized, the result is at most potential.

## Cross-site scripting

Simulated XSS detection is implemented (`WEB-XSS-001`), from hand-written synthetic pages; it measures no real site. Juice Shop's reflected and "local" XSS render client-side in the Angular app (DOM sinks), so an HTTP-only client cannot confirm them: reflection in a response is not the same as executable XSS.

### Browser profile (optional, not yet run live)

A third profile, `LAB_PROFILE=juice-shop-xss-1`, observes one such DOM XSS **in a real headless browser** instead of over HTTP. It navigates Chromium to the search route with one fixed payload whose code, if the application renders it as live markup, calls a binding that returns this run's random marker. A finding is confirmed only when that marker comes back from the authorized page's own top frame — execution, not mere reflection.

This capability is **optional and off by default**. Its browser runtime is not part of the normal install, the Docker image or CI; an operator opts in locally with `pip install -r backend/requirements-browser.txt` and `python -m playwright install chromium`. When the runtime is absent, the profile refuses cleanly and every other mode is unaffected.

The browser is confined to the one authorized loopback origin by several independent layers (a Chromium resolver block, proxies disabled, service workers blocked, and request interception that aborts any navigation, redirect or subresource outside the origin). None of these is treated as an absolute sandbox; run it only on a trusted, isolated machine.

**Status:** implemented with mock-driven tests, and the browser runtime has been installed and launch-verified offline (headless Chromium opened an empty local `about:blank` page and tore down cleanly, contacting no target). It has **not yet been run against a live Juice Shop** — that supervised execution is a separate, explicitly authorized step. Versions verified in that offline setup: Python 3.11.9, Playwright 1.66.1, Chrome Headless Shell 161.0.8219.4 (Playwright chromium build 1260).

**Not evaluated does not mean safe, and a not-yet-run capability proves nothing.** The application may still be vulnerable.

## Safeguards

| Risk | Safeguard |
| :--- | :--- |
| Contacting another address | `LAB_TARGET_ORIGIN` accepts only `http://127.0.0.1:<port>`; anything else stops startup. The connection address comes from this setting, not from a target record. No name is looked up, and the address of the connection is checked before a reply is used. |
| Leaving through a proxy or redirect | Proxy variables and `.netrc` are ignored. Redirects, cookies, credentials and retries are off. |
| Starting without permission | Each run needs its own approval: five minutes, one use, in memory only. |
| Another website approving a run | Approvals must be JSON, with a local `Host` and an allowed `Origin`. |
| Continuing after a stop | A separate session is checked before every request. It ends on "Stop run", after 45 seconds, when the backend is asked to stop (Ctrl+C) and on restart. A request already sent may take up to 5 seconds to end. |
| Too much traffic | At most 10 requests per run (two are used, or nine with the SQL injection profile), one at a time, 5 seconds each, 30 seconds in total, 256 KB per reply, one lab run at a time. A stopped run keeps the lab until its last request has ended. |
| Wrong application on the port | There must be a version and the expected page title, or the run fails. The SQL injection profile accepts version 20.5.0 only. |
| Mixing real and simulated results | The server stores the mode when it creates the assessment. A failed lab run stays a failed lab run; it never uses synthetic data. |
| Keeping sensitive content | Page text stays in memory during the request. Only the findings, mode, profile and application version are stored. |

`DestinationSafetyPolicy` is unchanged and still refuses loopback addresses for every other assessment.

## Preparing Juice Shop

Checked on 27 December 2026 against the publisher's release page, Docker Hub and source code:

- **Version:** `v20.5.0`, released 28 November 2026.
- **Image:** `bkimminich/juice-shop@sha256:c9fee339f833aafdcd7da115c9b99409f2766de5e2882f0267838efafbfedd09` (amd64 and arm64). Compare the digest with Docker Hub again before pulling.
- **Requires:** Docker Desktop. The demonstration used Docker Engine 29.10.2 with WSL 2.
- **Outgoing connections:** the container can reach the internet. At startup, Juice Shop itself checked `https://www.alchemy.com/` for one of its own challenges.

> **Do not start Juice Shop directly with Node.js.** It sets no bind address, so other devices on the network could reach it. The `127.0.0.1:` part of the Docker command below prevents this.

Each session needs separate approval:

```powershell
docker pull bkimminich/juice-shop@sha256:c9fee339f833aafdcd7da115c9b99409f2766de5e2882f0267838efafbfedd09
docker run --rm --name sentinel-lab -p 127.0.0.1:3000:3000 bkimminich/juice-shop@sha256:c9fee339f833aafdcd7da115c9b99409f2766de5e2882f0267838efafbfedd09

# In a second window: every listed address must be 127.0.0.1
Get-NetTCPConnection -State Listen -LocalPort 3000 | Select-Object LocalAddress

# When finished
docker stop sentinel-lab
```

Do not add Juice Shop to Sentinel's `docker-compose.yml`, and do not mount folders into it.

## Running Sentinel with the lab

Use a separate database, from `backend/` with the virtual environment active:

```powershell
$env:DATABASE_URL = "sqlite:///./data/lab-demo.db"
$env:LAB_TARGET_ORIGIN = "http://127.0.0.1:3000"
python -m alembic upgrade head
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --workers 1
```

This uses the default profile. To test for SQL injection, also set `$env:LAB_PROFILE = "juice-shop-sqli-1"` before starting the backend, after a separate approval. Remove it afterwards with `Remove-Item Env:LAB_PROFILE`. A pending assessment can only be approved with the profile it was created with.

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

The Docker Compose stack does not support lab mode, because `127.0.0.1` inside its container is the container itself.

## Supervised demonstration (27 December 2026)

Commit `619ab03`, Juice Shop 20.5.0 from the pinned image, published on `127.0.0.1:3000` only, with a separate database. The project owner approved and started each of the four assessments in the dashboard.

| Run | Purpose | Result | HTTP requests by Sentinel |
| :--- | :--- | :--- | :--- |
| 1 | Complete assessment | **Demonstrated.** Completed with two confirmed findings. | 2 |
| 2 | Stop a run | **Demonstrated.** Ended as `cancelled`, with no request after the stop and no findings. | 1 |
| 3 | Refuse a second run while one is active | **Not demonstrated.** It was started about six seconds after run 2 had ended, so the start was correctly accepted. Juice Shop was still paused, and the run failed as `lab_unreachable`. | 1 |
| 4 | Application not running | **Demonstrated.** Failed as `lab_unreachable`, with no findings. | 0 (one connection attempt) |

Findings of run 1, both rated High by Sentinel's fixed rules:

- **Missing Content-Security-Policy** (`WEB-HEADER-002`): the header was not in the response to `GET /`.
- **Unencrypted HTTP** (`WEB-TRANSPORT-001`): the target address uses HTTP. This was expected, because the lab address is always HTTP.

These are missing protections, not proof that an attack would succeed.

**What this does not show**

- **SQL injection and XSS were not tested.** The SQL injection profile did not exist yet. No test input was sent, and the reports list both as not evaluated.
- The `lab_busy` refusal of a second run is verified by automated tests only.
- One completed run on one application says nothing about accuracy elsewhere.

**Limits of the evidence**

- Juice Shop's access log confirms the first request of run 1 and the requests of runs 2 and 3. It does not record page loads, so the second request of run 1 (`GET /`) is known only because the run cannot complete without it.
- The connections of run 1 were not captured. For runs 2 to 4, only connections to port 3000 were sampled. Those from Sentinel all went to `127.0.0.1`, never two at once.
- A stop cannot recall a request that was already delivered. Juice Shop answered the requests of runs 2 and 3 after it was resumed, when Sentinel had already disconnected.
- The access log also contains 22 requests from a browser, made before run 1. They were not sent by Sentinel.

The evidence files are kept outside this repository.

## Supervised SQL injection demonstration (27 December 2026)

Commit `a5b92ca`, profile `juice-shop-sqli-1`, Juice Shop 20.5.0 from the pinned image, with a separate database. The project owner approved and started one assessment in the dashboard. It completed in about eight seconds, with overall risk **Critical** and three confirmed findings:

| Finding | Confidence | Sentinel severity | CVSS 3.1 |
| :--- | :--- | :--- | :--- |
| **SQL injection** (`WEB-SQLI-001`) in `q` of `/rest/products/search` | High | Critical | Not scored |
| Missing Content-Security-Policy (`WEB-HEADER-002`) | High | High | Not scored |
| Unencrypted HTTP (`WEB-TRANSPORT-001`) | High | High | 4.8 Medium, scenario-based estimate |

**Evidence for SQL injection**

- The quote caused a SQL syntax error that Sentinel recognized (status 500).
- In both pairs, the true condition returned the normal results and the false one returned none.
- CVSS is "Not scored", because the run did not establish what data could be read, changed or deleted.

**Requests:** exactly nine were forwarded to Juice Shop, in the [documented order](#sql-injection-profile), and none was refused. Juice Shop's access log agrees; it does not record `GET /`.

**Checks afterwards**

- The findings list, the report and both exports agreed.
- No test input, SQL error text or product name was found in the demonstration database, the reports or the backend log.
- The two existing project databases were byte-for-byte unchanged.
- The servers of the demonstration were stopped, and its containers and networks were removed.

**Protection added by the temporary environment, not by Sentinel**

These two controls are not permanent Sentinel features. Sentinel's own protections are listed under [Safeguards](#safeguards).

- **Nine requests:** a small relay on `127.0.0.1:3000` was set to refuse a tenth request. None was sent. Sentinel's own general limit remains 10.
- **Network isolation:** Juice Shop ran on an internal Docker network without a route to the internet. The Docker command in this document does not provide that.

**What this does not show**

- The result applies only to this input of this version of one deliberately vulnerable application. It says nothing about other websites or general detection accuracy.
- XSS and SQL injection in other inputs were not evaluated.
- The impact of the SQL injection was not tested. Sentinel did not retain the exact error text; it was retained in the private Juice Shop console log.

The evidence files are kept outside this repository.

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

The images in `screenshots/local-lab/` show an in-memory stand-in for Juice Shop (version "0.0.0"), not results of the real application or of the demonstrations above.

Closing the dialog after approving does not withdraw the approval. It ends by itself after five minutes, on a restart, or when used.

## Remaining limits

- There are no user accounts. An approval records intent, not identity: any program on this computer can send one.
- Another program listening on the configured port would receive one harmless GET request before the identity check stops the run. A program that imitates Juice Shop 20.5.0 would also receive the test input.
- The SQL injection profile tests one known input of one version. It says nothing about other inputs, applications or general accuracy.
- A SQL injection finding names the search endpoint as its affected component, but its target path is `/`, the path of the assessment.
- Real connections, a real timeout and the real replies of Juice Shop were seen only in the five runs above. The refusal of a second run, a failed close and most other failures are checked with mock HTTP only.
