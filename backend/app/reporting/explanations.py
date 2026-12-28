"""Plain-language explanations of findings, written for a non-technical reader.

These are static, human-authored descriptions keyed by rule id. They explain, in
simple words, what a finding means, what it could lead to, and why it matters. No
model generates them, and they invent no evidence: they describe the kind of
weakness a rule looks for, not the result of any particular run.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class PlainExplanation:
    """A finding explained without security jargon."""

    means: str
    could_cause: str
    why_matters: str


_GENERIC = PlainExplanation(
    means=(
        "This check looked at how the application is configured or how it responds "
        "and noted something worth a closer look."
    ),
    could_cause=(
        "Depending on the details, a weakness like this can make other attacks easier "
        "or expose information that should stay private."
    ),
    why_matters=(
        "Small configuration gaps are often the first step an attacker uses, so they "
        "are worth understanding and, where confirmed, fixing."
    ),
)


_EXPLANATIONS: dict[str, PlainExplanation] = {
    "WEB-TRANSPORT-001": PlainExplanation(
        means=(
            "The connection to the site is not fully protected in transit. Traffic can "
            "travel without the strong, enforced encryption that keeps it private."
        ),
        could_cause=(
            "Someone positioned on the network — for example on shared public Wi-Fi — "
            "could read or tamper with the data as it travels between the browser and "
            "the server, including passwords or session cookies."
        ),
        why_matters=(
            "Encryption in transit is the basic lock on the front door of a web app. "
            "Without it enforced, everything else built on top is easier to undermine."
        ),
    ),
    "WEB-HEADER-001": PlainExplanation(
        means=(
            "A recommended safety instruction (a security header) that the server can "
            "send to the browser is missing or weak."
        ),
        could_cause=(
            "The browser misses an extra hint that would help it block certain abuses, "
            "so a mistake elsewhere in the app is more likely to turn into a real problem."
        ),
        why_matters=(
            "Security headers are cheap, defence-in-depth guardrails. On their own they "
            "are not a breach, but they make many common attacks harder."
        ),
    ),
    "WEB-HEADER-002": PlainExplanation(
        means=(
            "The site does not send a Content-Security-Policy, the rule that tells the "
            "browser which scripts and resources are allowed to run."
        ),
        could_cause=(
            "If an attacker manages to inject a script into a page, the browser has no "
            "policy telling it to refuse, so the malicious script can run freely."
        ),
        why_matters=(
            "A Content-Security-Policy is one of the strongest defences against "
            "cross-site scripting. Its absence removes an important safety net."
        ),
    ),
    "WEB-HEADER-003": PlainExplanation(
        means=(
            "A security header meant to limit how the site can be embedded or how the "
            "browser guesses content types is missing or too permissive."
        ),
        could_cause=(
            "The page could be embedded by a hostile site to trick users, or the browser "
            "could treat a file as something more dangerous than intended."
        ),
        why_matters=(
            "These headers close off well-known tricks like clickjacking and content "
            "sniffing, so setting them correctly removes easy avenues of attack."
        ),
    ),
    "WEB-HEADER-004": PlainExplanation(
        means=(
            "A security header that hardens the browser's behaviour is missing or set to "
            "a weaker value than recommended."
        ),
        could_cause=(
            "The browser applies fewer protections than it could, leaving a little more "
            "room for an attacker to exploit another weakness."
        ),
        why_matters=(
            "Hardening headers are quick to add and reduce the blast radius if something "
            "else goes wrong, which is why they are considered good practice."
        ),
    ),
    "WEB-SQLI-001": PlainExplanation(
        means=(
            "The application appears to build a database query directly from text a user "
            "typed, instead of keeping the data and the query instructions separate."
        ),
        could_cause=(
            "A crafted input could change what the database does — reading records that "
            "should be private, bypassing a login, or in the worst case altering or "
            "deleting data."
        ),
        why_matters=(
            "SQL injection is one of the most serious and long-standing web weaknesses, "
            "because it can expose or damage the data the whole application is built on."
        ),
    ),
    "WEB-XSS-001": PlainExplanation(
        means=(
            "The application let user-supplied input become active code running in the "
            "browser, instead of being shown as harmless text. How a confirmed result is "
            "established depends on the mode: in simulated mode it is confirmed from "
            "built-in synthetic responses, whereas in local laboratory mode it is "
            "confirmed only when a real headless browser is observed executing the "
            "injected script — reflection of the input alone is never enough there."
        ),
        could_cause=(
            "An attacker could craft a link or input that runs their script in another "
            "user's browser — stealing their session, acting as them, or defacing the page "
            "they see."
        ),
        why_matters=(
            "Cross-site scripting turns a trusted page into a delivery vehicle for an "
            "attacker's code, which is why confirmed cases are treated seriously."
        ),
    ),
}


def plain_explanation(rule_id: str | None) -> PlainExplanation:
    """Return the plain-language explanation for a rule, or a safe generic one."""
    if rule_id is None:
        return _GENERIC
    return _EXPLANATIONS.get(rule_id.strip(), _GENERIC)
