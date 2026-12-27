# CVSS v3.1 Scores

Sentinel calculates CVSS v3.1 **base scores** from standard vectors. Confirmed cleartext HTTP and reflected XSS findings show one as a **scenario-based estimate**: it rests on stated assumptions, not on verified impact on the target. Every other finding says "Not scored" and gives the reason.

## Four separate values

| Value | Question it answers | Source |
| :--- | :--- | :--- |
| Sentinel severity | How urgently does Sentinel rate this rule? | Fixed label for each rule |
| Confidence | How reliable is the evidence? | Set by the check |
| CVSS base score | How severe is the vulnerability by the public standard? | Calculated from the rule's vector, otherwise none |
| Overall risk | What is the highest confirmed severity in this assessment? | Sentinel severity only |

CVSS does not change the other three.

## Policy

- An estimate is never presented as proof of privileges, attack requirements or impact. Worst-case values are not used to fill gaps.
- **HTTP and reflected XSS** are the two approved estimates. Each describes a typical scenario, and its assumptions are shown with the score.
- **SQL injection** gets a vector only if the evidence states the required privileges and the impact. The simulated examples do not: they contain only page text. The local lab test does not either: it needs no login, but it does not test what could be read, changed or deleted.
- Only confirmed findings can get a score. Potential and inconclusive findings, and findings of unknown rules, are not scored.
- "Not scored" is never shown as 0.0, because that would mean "no impact".
- The simulated or local lab label of a finding stays beside its CVSS entry.

## Decision for each rule

| Rule | CVSS | Reason |
| :--- | :--- | :--- |
| `WEB-TRANSPORT-001` | 4.8 Medium, estimate | See the assumptions below |
| `WEB-SQLI-001`, simulated | Not scored | In synthetic pages, input changes a database query. Unknown: whether a login is needed (PR), and what could be read, changed or deleted (C, I, A). |
| `WEB-SQLI-001`, local lab | Not scored | Input changes a database query without a login. Unknown: what could be read, changed or deleted (C, I, A). |
| `WEB-XSS-001` | 6.1 Medium, estimate | See the assumptions below |
| `WEB-HEADER-001` to `WEB-HEADER-004` | Not scored | A missing or weak protective header is not by itself a proven vulnerability, so there is no impact to rate. |

### Assumptions for HTTP

`CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N`

| Metric | Assumption |
| :--- | :--- |
| AV:N | The traffic crosses a network that an attacker can reach. |
| AC:H | The attacker must first get between the user and the application. |
| PR:N, UI:N | The attacker needs no account, and the user does nothing unusual. |
| S:U | Only the application's own traffic is affected. |
| C:L, I:L | Some of the traffic can be read and changed. What it contains was not checked. |
| A:N | Availability is not affected. |

The evidence shows only that the address uses HTTP. For an application on `127.0.0.1`, such as the local lab, the first assumption does not hold in practice. A base score does not take that into account.

```text
ISS            = 1 - (1 - 0.22) * (1 - 0.22) * (1 - 0) = 0.3916
Impact         = 6.42 * 0.3916                         = 2.514
Exploitability = 8.22 * 0.85 * 0.44 * 0.85 * 0.85      = 2.221
Base score     = Roundup(4.735)                        = 4.8
```

### Assumptions for reflected XSS

`CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N`

| Metric | Assumption |
| :--- | :--- |
| AV:N, AC:L | The page can be reached over a network, and the attack needs no special conditions. |
| PR:N | The attacker needs no account. |
| UI:R | A victim must open a prepared link. |
| S:C | The weakness is in the application, but the script runs in the victim's browser. |
| C:L, I:L | The script can read and change some data in the browser. |
| A:N | Availability is not affected. |

The evidence shows only that input becomes part of a synthetic page. FIRST gives the same vector and score to a published reflected XSS example, CVE-2017-5942.

## Calculation

`backend/app/reporting/cvss.py` implements the [base score formula of FIRST](https://www.first.org/cvss/v3.1/specification-document). A score or rating is never written down, only calculated from a vector.

The tests check the calculator against all 28 [published examples](https://www.first.org/cvss/v3.1/examples), and compare all 2,592 possible base vectors with the results of FIRST's own calculator.

## Where it appears

- **Findings page and reports:** apart from "Sentinel severity".
- **API and JSON export:** `cvss` (`version`, `score`, `rating`, `vector`, or `null`) and `cvss_note` in `GET /api/findings` and in reports.
- **Markdown export:** the same values for each finding.

## Older findings

Nothing about CVSS is stored, so no migration is needed and reading a report writes nothing. The entry is worked out each time a finding is opened.

**It can therefore change:** if a rule's vector is added, changed or removed later, reopened reports show the new result, while files that were already exported keep the old one.

## Adding a rule

Add an entry to `RULE_CVSS`: no score with a reason, or a vector with its assumptions. A test fails if a rule has no entry. Until then, its findings are not scored.

## Limits

- Each estimate is the same for every target. "Not scored" says nothing about how severe a finding is.
- A vector belongs to a rule, not to a single finding. If different findings of one rule support different vectors, this design must be extended.
- Base score only: no temporal or environmental score.
- CVSS v4.0 is not supported.

CVSS is owned by [FIRST](https://www.first.org/cvss/) and used by permission.
