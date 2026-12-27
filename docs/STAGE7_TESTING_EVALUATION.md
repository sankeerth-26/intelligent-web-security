# Stage 7A: Vulnerability Detection Evaluation & Verification Report

**Milestone:** Stage 7A — Offline Vulnerability Detection Evaluation & Deterministic Test Fixtures  
**Date:** 2026-11-24  
**Status:** Complete & Verified  

---

## 1. Evaluation Methodology

Stage 7A establishes a rigorous, deterministic offline evaluation methodology for the five vulnerability detection rules implemented in the Intelligent Web Security system.

### Principles of the Evaluation Framework
1. **Strictly Offline Execution:** Evaluation is 100% offline, deterministic, and self-contained. No live network sockets, DNS resolvers, or external targets are accessed during evaluation.
2. **Controlled Synthetic Evidence:** Controlled `VulnerabilityEvidence` instances are fed directly into rule evaluation engines. This isolates rule logic from network transport variability.
3. **Comprehensive Scenario Partitioning:** Each rule is evaluated across a partitioned matrix of inputs:
   - **Positive Scenarios:** Clear presence of vulnerability conditions (e.g. cleartext HTTP, missing headers, ineffective directives).
   - **Negative Scenarios:** Fully compliant implementations where no finding should be produced.
   - **Missing / Unavailable Evidence:** Incomplete evidence (e.g., `headers=None`) resulting in `INSUFFICIENT_EVIDENCE` observations.
   - **Malformed / Contradictory Scenarios:** Syntax errors or contradictory transport metadata resulting in safe error handling or `INSUFFICIENT_EVIDENCE`.
   - **Boundary Scenarios:** Edge conditions (e.g., non-standard HTTPS ports, case-insensitivity, whitespace padding, applicability boundaries).
4. **Independent Dimension Verification:**
   - **Finding Confidence:** Evaluated strictly as evidence reliability (`high`, `medium`, `low`), enforced at finding creation.
   - **Vulnerability Severity:** Evaluated strictly at the reporting/risk layer (`critical`, `high`, `medium`, `low`, `informational`), independent of evidence confidence.
5. **Deterministic Deduplication:** Verifying that identical observations yield identical deterministic UUIDv5 identifiers and are deduplicated.

---

## 2. 30-Case Deterministic Fixture Matrix & Evaluation Results

All 30 deterministic fixtures were evaluated against their target rules in `backend/tests/test_stage7a_detection_evaluation.py`.

| Fixture ID | Target Rule | Scenario Description | Expected Outcome | Actual Outcome | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `FIX-TRANS-POS-1` | `WEB-TRANSPORT-001` | Cleartext HTTP scheme on standard port | `CONFIRMED_OBSERVATION` (`HIGH` confidence) | `CONFIRMED_OBSERVATION` (`HIGH` confidence) | **PASS** |
| `FIX-TRANS-NEG-1` | `WEB-TRANSPORT-001` | Valid HTTPS scheme on standard port | `None` (Compliant) | `None` (Compliant) | **PASS** |
| `FIX-TRANS-BND-1` | `WEB-TRANSPORT-001` | Valid HTTPS scheme on non-standard port 8443 | `None` (Compliant) | `None` (Compliant) | **PASS** |
| `FIX-TRANS-ERR-1` | `WEB-TRANSPORT-001` | Contradictory transport: HTTP on port 443 | `INSUFFICIENT_EVIDENCE` (`LOW` confidence) | `INSUFFICIENT_EVIDENCE` (`LOW` confidence) | **PASS** |
| `FIX-TRANS-ERR-2` | `WEB-TRANSPORT-001` | Contradictory transport: HTTPS with tls=False | `INSUFFICIENT_EVIDENCE` (`LOW` confidence) | `INSUFFICIENT_EVIDENCE` (`LOW` confidence) | **PASS** |
| `FIX-XCTO-POS-1` | `WEB-HEADER-001` | Missing X-Content-Type-Options header | `CONFIRMED_OBSERVATION` (`HIGH` confidence) | `CONFIRMED_OBSERVATION` (`HIGH` confidence) | **PASS** |
| `FIX-XCTO-POS-2` | `WEB-HEADER-001` | Empty / whitespace-only XCTO header | `CONFIRMED_OBSERVATION` (`HIGH` confidence) | `CONFIRMED_OBSERVATION` (`HIGH` confidence) | **PASS** |
| `FIX-XCTO-POS-3` | `WEB-HEADER-001` | Invalid directive (`sniff`) | `CONFIRMED_OBSERVATION` (`HIGH` confidence) | `CONFIRMED_OBSERVATION` (`HIGH` confidence) | **PASS** |
| `FIX-XCTO-NEG-1` | `WEB-HEADER-001` | Valid `nosniff` directive | `None` (Compliant) | `None` (Compliant) | **PASS** |
| `FIX-XCTO-NEG-2` | `WEB-HEADER-001` | Case-insensitive and padded `  NoSniff  ` | `None` (Compliant) | `None` (Compliant) | **PASS** |
| `FIX-XCTO-MIS-1` | `WEB-HEADER-001` | Headers unavailable (`headers=None`) | `INSUFFICIENT_EVIDENCE` (`LOW` confidence) | `INSUFFICIENT_EVIDENCE` (`LOW` confidence) | **PASS** |
| `FIX-CSP-POS-1` | `WEB-HEADER-002` | Missing Content-Security-Policy header | `CONFIRMED_OBSERVATION` (`HIGH` confidence) | `CONFIRMED_OBSERVATION` (`HIGH` confidence) | **PASS** |
| `FIX-CSP-POS-2` | `WEB-HEADER-002` | Report-Only CSP present without enforced CSP | `CONFIRMED_OBSERVATION` (`HIGH` confidence) | `CONFIRMED_OBSERVATION` (`HIGH` confidence) | **PASS** |
| `FIX-CSP-POS-3` | `WEB-HEADER-002` | Malformed or unrecognized CSP directives | `CONFIRMED_OBSERVATION` (`HIGH` confidence) | `CONFIRMED_OBSERVATION` (`HIGH` confidence) | **PASS** |
| `FIX-CSP-NEG-1` | `WEB-HEADER-002` | Valid enforced CSP (`default-src 'self'`) | `None` (Compliant) | `None` (Compliant) | **PASS** |
| `FIX-CSP-NEG-2` | `WEB-HEADER-002` | Valid multi-directive enforced CSP | `None` (Compliant) | `None` (Compliant) | **PASS** |
| `FIX-CSP-MIS-1` | `WEB-HEADER-002` | Headers unavailable (`headers=None`) | `INSUFFICIENT_EVIDENCE` (`LOW` confidence) | `INSUFFICIENT_EVIDENCE` (`LOW` confidence) | **PASS** |
| `FIX-HSTS-POS-1` | `WEB-HEADER-003` | Missing HSTS on HTTPS target | `CONFIRMED_OBSERVATION` (`HIGH` confidence) | `CONFIRMED_OBSERVATION` (`HIGH` confidence) | **PASS** |
| `FIX-HSTS-POS-2` | `WEB-HEADER-003` | HSTS header present but lacks max-age | `CONFIRMED_OBSERVATION` (`HIGH` confidence) | `CONFIRMED_OBSERVATION` (`HIGH` confidence) | **PASS** |
| `FIX-HSTS-POS-3` | `WEB-HEADER-003` | HSTS max-age is 0 (ineffective) | `CONFIRMED_OBSERVATION` (`HIGH` confidence) | `CONFIRMED_OBSERVATION` (`HIGH` confidence) | **PASS** |
| `FIX-HSTS-NEG-1` | `WEB-HEADER-003` | Valid HSTS with non-zero max-age on HTTPS | `None` (Compliant) | `None` (Compliant) | **PASS** |
| `FIX-HSTS-NEG-2` | `WEB-HEADER-003` | HTTP target (HSTS inapplicable) | `None` (Compliant / Inapplicable) | `None` (Compliant / Inapplicable) | **PASS** |
| `FIX-HSTS-ERR-1` | `WEB-HEADER-003` | Duplicate conflicting max-age directives | `INSUFFICIENT_EVIDENCE` (`LOW` confidence) | `INSUFFICIENT_EVIDENCE` (`LOW` confidence) | **PASS** |
| `FIX-HSTS-MIS-1` | `WEB-HEADER-003` | Headers unavailable on HTTPS target | `INSUFFICIENT_EVIDENCE` (`LOW` confidence) | `INSUFFICIENT_EVIDENCE` (`LOW` confidence) | **PASS** |
| `FIX-FRAME-POS-1`| `WEB-HEADER-004` | Missing framing protection headers | `CONFIRMED_OBSERVATION` (`HIGH` confidence) | `CONFIRMED_OBSERVATION` (`HIGH` confidence) | **PASS** |
| `FIX-FRAME-NEG-1`| `WEB-HEADER-004` | Compliant framing via X-Frame-Options: DENY | `None` (Compliant) | `None` (Compliant) | **PASS** |
| `FIX-FRAME-NEG-2`| `WEB-HEADER-004` | Compliant framing via XFO: SAMEORIGIN | `None` (Compliant) | `None` (Compliant) | **PASS** |
| `FIX-FRAME-NEG-3`| `WEB-HEADER-004` | Compliant framing via CSP frame-ancestors | `None` (Compliant) | `None` (Compliant) | **PASS** |
| `FIX-FRAME-POS-2`| `WEB-HEADER-004` | Invalid XFO (ALLOW-FROM) without CSP | `CONFIRMED_OBSERVATION` (`HIGH` confidence) | `CONFIRMED_OBSERVATION` (`HIGH` confidence) | **PASS** |
| `FIX-FRAME-MIS-1`| `WEB-HEADER-004` | Headers unavailable (`headers=None`) | `INSUFFICIENT_EVIDENCE` (`LOW` confidence) | `INSUFFICIENT_EVIDENCE` (`LOW` confidence) | **PASS** |

**Result Summary:** 30 evaluated, 30 passed, 0 failed.

---

## 3. Rule-by-Rule Coverage & Analysis

### 1. `WEB-TRANSPORT-001`: Insecure Cleartext Transport
- **Category:** `transport_security`
- **Standard Severity:** `HIGH`
- **Remediation Reference:** `REM-2C/v1/WEB-TRANSPORT-001`
- **Coverage Status:** 5 fixtures (1 positive, 2 negative, 2 contradictory error cases).
- **Behavior Verified:** Detects cleartext HTTP; accepts HTTPS across default and custom ports; flags transport contradictions as insufficient evidence.

### 2. `WEB-HEADER-001`: X-Content-Type-Options
- **Category:** `header_security`
- **Standard Severity:** `LOW`
- **Remediation Reference:** `REM-2C/v1/WEB-HEADER-001`
- **Coverage Status:** 6 fixtures (3 positive, 2 negative, 1 missing evidence case) + unit suite.
- **Behavior Verified:** Detects missing or empty header; detects invalid directives (`sniff`); accepts `nosniff` case-insensitively with whitespace trimming; flags unavailable headers as insufficient evidence.

### 3. `WEB-HEADER-002`: Content-Security-Policy (CSP)
- **Category:** `header_security`
- **Standard Severity:** `HIGH`
- **Remediation Reference:** `REM-2C/v1/WEB-HEADER-002`
- **Coverage Status:** 6 fixtures (3 positive, 2 negative, 1 missing evidence case) + unit suite.
- **Behavior Verified:** Flags missing enforced CSP; proves Report-Only CSP alone does *not* satisfy enforcement; rejects malformed directive strings; accepts valid policies; flags unavailable headers as insufficient evidence.

### 4. `WEB-HEADER-003`: Strict-Transport-Security (HSTS)
- **Category:** `header_security`
- **Standard Severity:** `MEDIUM`
- **Remediation Reference:** `REM-2C/v1/WEB-HEADER-003`
- **Coverage Status:** 7 fixtures (3 positive, 2 negative, 1 conflicting error, 1 missing evidence case) + unit suite.
- **Behavior Verified:** Flags missing HSTS on HTTPS targets; flags missing `max-age` and `max-age=0`; accepts valid positive `max-age`; strictly enforces HTTP-inapplicability gate (HTTP targets *never* receive missing HSTS findings); flags conflicting duplicate directives as insufficient evidence.

### 5. `WEB-HEADER-004`: Framing Protection
- **Category:** `header_security`
- **Standard Severity:** `MEDIUM`
- **Remediation Reference:** `REM-2C/v1/WEB-HEADER-004`
- **Coverage Status:** 6 fixtures (2 positive, 3 negative, 1 missing evidence case) + 6 dedicated unit tests.
- **Behavior Verified:** Flags missing framing protection; accepts `X-Frame-Options: DENY` and `SAMEORIGIN`; accepts `Content-Security-Policy: frame-ancestors ...`; rejects deprecated/ineffective `ALLOW-FROM`; flags unavailable headers as insufficient evidence.

---

## 4. Architectural Boundaries & Crucial Limitations

### A. Reconnaissance Evidence Limitation
> [!IMPORTANT]
> **Controlled Fixtures vs. Reconnaissance Pipeline Boundary**
>
> **Update:** Points 2 to 4 describe Stage 7A. `ReconnaissanceResult` now also carries the values of the four evaluated headers in memory for one analysis, so the header rules can reach a result. The values come only from `FakeReconnaissanceTransport` and are never stored. Without them, points 3 and 4 still apply.
>
> In the current system architecture:
> 1. `VulnerabilityEvidence.from_reconnaissance_result()` constructs an evidence instance from a `ReconnaissanceResult`.
> 2. `ReconnaissanceResult` only retains security metadata presence markers (e.g., `{"content_type": "present"}`) and does **not** carry raw HTTP response header mappings.
> 3. Consequently, whenever `VulnerabilityEvidence` is constructed from a `ReconnaissanceResult`, its `headers` attribute is set to `None`.
> 4. As proven programmatically in `test_reconnaissance_result_conversion_sets_headers_to_none`, all header rules (`WEB-HEADER-001`, `WEB-HEADER-002`, `WEB-HEADER-003`, `WEB-HEADER-004`) evaluate to `INSUFFICIENT_EVIDENCE` when fed data solely through the reconnaissance result conversion.
>
> **Implications:**
> - Direct fixture evaluation proves the correctness and robustness of the detection rules when supplied with controlled, synthetic HTTP header evidence.
> - Direct fixture evaluation does **not** claim or prove that the current reconnaissance pipeline can collect raw HTTP response headers from live websites.
> - Live target network scanning remains out of scope for this offline milestone.

### B. Risk-Classification Gating Limitations
- **Terminal Status Gating:** Risk calculation requires `status == "completed"` AND `outcome in {"findings_detected", "analysis_complete"}`.
- Incomplete assessments (`pending`, `running`), failed executions (`execution_failed`), timeouts (`execution_timed_out`), or insufficient evidence (`insufficient_evidence`) **always** evaluate to `OverallRiskLevel.UNKNOWN`.
- A completed assessment with 0 findings evaluates to `OverallRiskLevel.NONE`, accompanied by an explicit disclaimer stating that this does not guarantee immunity against un-evaluated attack surfaces.

---

## 5. Test Suite Verification Summary

These are the results recorded for Stage 7A on 2026-11-24. The suites have grown since then; run the commands in the README for current counts.

```text
Focused Detection Suites:
  backend/tests/test_vulnerability_detection.py:     53 passed
  backend/tests/test_stage7a_detection_evaluation.py: 35 passed
  Total Focused Detection Tests:                     88 passed in 1.40s

Full Backend Test Suite:
  backend/tests/ (11 test files):                    471 passed in 40.15s

Frontend Verification:
  frontend/src/ (2 test files):                      28 passed in 46.55s
  TypeScript compilation:                            0 errors
  Production Vite build:                             0 errors, 3 assets built
```

---

## Addendum: Simulated SQL Injection and XSS Checks

These two rules are not part of the 30-case matrix above. They run only in simulation mode, on hand-written pages for reserved `.test` hosts. The results show that the rules follow their definition; they do not measure accuracy on real websites.

| Rule | Confirmed | Potential | No finding | Inconclusive |
| :--- | :--- | :--- | :--- | :--- |
| `WEB-SQLI-001` | Database error and a true/false difference | Only one of the two | Input has no influence | Unstable normal page, unclear difference (such as a page that only a quote changes) or missing pages |
| `WEB-XSS-001` | Marker unescaped as markup, in a tag or in a script | Marker in a comment, link address, text field or other unclear place, or in SVG, XML or an unknown content type | Marker encoded or absent, or the response is JSON, CSS, CSV or plain text | Marker already in the normal page, or missing pages |

Known limits of these rules:

- **Possible false positives (XSS):** an unescaped marker inside any `<script>` counts as confirmed, also in a JavaScript comment or in a data block such as `type="application/json"`, where it may not run. The same applies to a script inside a text field and to text after `<plaintext>`.
- **Possible false negatives (XSS):** an encoded marker in `style`, `data`, `xlink:href` or a `data-*` attribute counts as safe.
- **Possible false negatives (SQL injection):** only error messages of MySQL/MariaDB, PostgreSQL, SQLite, SQL Server and Oracle are recognized. If all three test inputs return the same page, even an error page, the result is "no finding".

None of the example hosts depends on these cases.

Not covered: time-based, second-order and out-of-band SQL injection; stored and DOM-based XSS.

Tests: `backend/tests/test_simulated_injection.py`.

## Addendum: Measured full-suite run (27 December 2026)

Measured on the implementation workstation at commit `24dc68f` (the subsequent docs-only commit `002faf7` changes no tested code, and GitHub Actions re-confirmed both jobs green at `002faf7`). These are observed results, not expected counts.

| Check | Command | Result |
| :--- | :--- | :--- |
| Backend suite | `python -m pytest tests -q` | 1,337 passed, 0 failed, 0 skipped, 1 warning, 146.76 s |
| Frontend suite | `npx vitest run` | 137 passed, 0 failed, 0 skipped, 4 files, 18.16 s |
| Type check + build | `npm run build` (`tsc && vite build`) | Passed, 27 modules, 453 ms, exit 0 |
| Database integrity | `PRAGMA integrity_check` / `foreign_key_check` | `ok`, no foreign-key errors, both DBs at migration `0004_execution_mode` |

The single backend warning is an upstream `StarletteDeprecationWarning` from the FastAPI test client, not a Sentinel failure. The two project databases were unchanged (SHA-256 `6d389f85…` and `9085b0d8…`). API-contract, Markdown/JSON export, cancellation, timeout, error-handling, simulated and mocked-lab checks all run within the backend suite above. No detection-accuracy claim is made beyond what the fixtures measure.
