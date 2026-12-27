# Exhibition Guide

A single reference for demonstrating Sentinel honestly: what it does, how to show it safely, what evidence exists, and what it does not do. Measured results are in [STAGE7_TESTING_EVALUATION.md](STAGE7_TESTING_EVALUATION.md#addendum-measured-full-suite-run-27-december-2026); the lab procedure is in [LAB_ASSESSMENT.md](LAB_ASSESSMENT.md).

## Capability matrix

Each capability is labelled by how it was established: **verified** (by the automated suite and CI), **demonstrated** (a supervised live run with saved evidence), **mocked** (covered by tests only, no live run), or **not implemented / not evaluated**.

| Capability | State | Basis |
| :--- | :--- | :--- |
| Target management, assessment lifecycle | Verified | Backend suite, API tests |
| Dashboard (Overview, Targets, Findings, Reports, System) | Verified | Frontend suite |
| Deterministic rules `WEB-TRANSPORT-001`, `WEB-HEADER-001..004` | Verified | `test_vulnerability_detection.py` |
| Simulated SQL injection and XSS detection | Verified | `test_simulated_injection.py`, synthetic fixtures only |
| Markdown and JSON report export | Verified | `test_stage2g_reporting.py` |
| CVSS v3.1 scenario-based estimates | Verified | `test_cvss.py`; see [CVSS.md](CVSS.md) |
| Controlled live SQL injection detection | Demonstrated | One supervised run, Juice Shop 20.5.0 |
| Cancellation, timeout, transport-error handling | Mocked | `httpx.MockTransport` in `test_lab_transport.py`, `test_assessment_reliability.py` |
| Live reflected XSS | Not evaluated | HTTP-only; no browser JavaScript |
| PDF export | Not implemented | `format=pdf` returns HTTP 422 |
| Authentication / RBAC | Not implemented | No accounts or roles exist |
| AI/ML analysis | Not implemented | Deterministic rules only |
| Live scanning beyond the one loopback lab | Not implemented | `FakeReconnaissanceTransport` by default |
| Stage 7D Docker Compose runtime | Not verified | Stack never built; see [STAGE7_DEPLOYMENT.md](STAGE7_DEPLOYMENT.md) |

## Demonstration script (safe, repeatable, offline)

This runs entirely offline and sends no network request. No Docker and no live lab run are required.

1. **System page** — show capabilities, the fixed detection rules, and the local-lab limits. Confirm simulation mode and that no live target is configured.
2. **Simulated assessment end to end** — register a `.test` target, create and start a simulated assessment, watch it move `pending → running → completed`, and open the findings.
3. **Report and export** — open the report, then export Markdown and JSON; note the simulated/live label and the CVSS notes.
4. **Findings filters** — filter by mode (simulated vs local lab), severity and confidence.
5. **Recorded live evidence** — walk the saved SQL injection evidence (screenshots and exports) rather than performing a live run. A fresh live run needs separate authorization and Docker.
6. **Close on limitations** — show the Security Considerations section and this guide's limitations below.

## Supervised live demonstrations already performed

Two supervised sessions were run against OWASP Juice Shop 20.5.0, each approved and started by the project owner in the dashboard; full records are kept outside the repository.

- **One default laboratory demonstration session** — four runs with the default profile (`juice-shop-1`): one completed with two confirmed findings (missing CSP, cleartext HTTP), plus a stopped run and two unreachable runs. No test input was sent; SQL injection and XSS were not evaluated.
- **One controlled-live SQL injection demonstration** — one run with the opt-in `juice-shop-sqli-1` profile: SQL injection confirmed on the single search parameter `q`, with a recognized SQL syntax error and two matching true/false differences. Also confirmed missing CSP and cleartext HTTP.

See [LAB_ASSESSMENT.md](LAB_ASSESSMENT.md#supervised-demonstration-27-december-2026) and [its SQL injection section](LAB_ASSESSMENT.md#supervised-sql-injection-demonstration-27-december-2026).

## Evidence inventory

**In the repository**
- `screenshots/dashboard-improvements/` — 7 dashboard screenshots.
- `screenshots/local-lab/` — 11 local-lab screenshots (approval, running, stopped, findings, report).
- Measured results addendum in [STAGE7_TESTING_EVALUATION.md](STAGE7_TESTING_EVALUATION.md#addendum-measured-full-suite-run-27-december-2026).

**Outside the repository** (kept private, not published)
- Two supervised demonstration bundles: console and access logs, JSON/Markdown exports, dashboard screenshots, and SHA-256 checksums.

**To collect later** (each needs separate approval)
- Refreshed dashboard screenshots at the current commit.
- Any new supervised live run.
- Rendered diagram images, if a non-Markdown format is wanted (the README diagrams are Mermaid text).

## Known limitations

- HTTP-only: Sentinel runs no browser JavaScript, so client-side and DOM-based XSS cannot be observed.
- No PDF export; exports are Markdown and JSON only.
- No authentication, roles or multi-user access control.
- No AI/ML analysis; detection is deterministic rules plus the fixed lab probes.
- No live scanning of arbitrary sites; the only live target is one approved loopback lab.
- The Stage 7D Docker Compose stack has not been built or verified at runtime.
- Scenario-based CVSS values are estimates with stated assumptions, not verified impact on any target.
- Measured results describe these fixtures and this repository only; they are not a general accuracy claim.
