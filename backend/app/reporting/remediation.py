"""Stage 2G remediation knowledge base and technical guidance registry."""

from __future__ import annotations

from typing import Mapping

from .contracts import (
    HUMAN_VERIFICATION_ADVISORY,
    RemediationGuidance,
    SeverityLevel,
)

# Registry of technical remediation guidance keyed by remediation_reference
_REMEDIATION_REGISTRY: dict[str, RemediationGuidance] = {
    "REM-2C/v1/WEB-TRANSPORT-001": RemediationGuidance(
        reference="REM-2C/v1/WEB-TRANSPORT-001",
        title="Enforce HTTPS Transport Security",
        summary=(
            "Cleartext HTTP transport transmits sensitive session tokens, credentials, and "
            "application data without encryption, exposing communications to eavesdropping "
            "and active man-in-the-middle (MitM) interception."
        ),
        configuration_example=(
            "# Nginx: redirect all HTTP traffic to HTTPS\n"
            "server {\n"
            "    listen 80 default_server;\n"
            "    server_name _;\n"
            "    return 301 https://$host$request_uri;\n"
            "}\n\n"
            "# Apache (.htaccess / virtualhost):\n"
            "RewriteEngine On\n"
            "RewriteCond %{HTTPS} !=on\n"
            "RewriteRule ^/?(.*) https://%{SERVER_NAME}/$1 [R=301,L]"
        ),
        verification_steps=(
            "Execute 'curl -I http://<host>/' and verify that the response returns an "
            "HTTP 301 or 308 redirect to an 'https://' location."
        ),
        caveats=(
            "Ensure valid TLS certificates are installed and renewed before enforcing redirect. "
            "Verify reverse proxies or ingress controllers behind load balancers correctly "
            "forward 'X-Forwarded-Proto' to avoid infinite redirect loops."
        ),
        priority=1,
        severity=SeverityLevel.HIGH,
    ),
    "REM-2C/v1/WEB-HEADER-002": RemediationGuidance(
        reference="REM-2C/v1/WEB-HEADER-002",
        title="Implement Content-Security-Policy (CSP)",
        summary=(
            "Content-Security-Policy (CSP) restricts unauthorized resource loading and script "
            "execution, mitigating Cross-Site Scripting (XSS), data injection, and malicious "
            "frame embeddings."
        ),
        configuration_example=(
            "# HTTP Response Header (Standard Baseline):\n"
            "Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; font-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self';"
        ),
        verification_steps=(
            "Inspect HTTP response headers via browser DevTools or 'curl -I https://<host>/' "
            "and confirm 'Content-Security-Policy' is present with valid recognized directives. "
            "Test in 'Content-Security-Policy-Report-Only' mode first to monitor violations."
        ),
        caveats=(
            "Deploying a restrictive CSP without prior auditing of inline scripts or external CDNs "
            "can disrupt valid application features. Always test in Report-Only mode with a designated "
            "reporting endpoint before activating full enforcement."
        ),
        priority=2,
        severity=SeverityLevel.HIGH,
    ),
    "REM-2C/v1/WEB-HEADER-004": RemediationGuidance(
        reference="REM-2C/v1/WEB-HEADER-004",
        title="Implement Framing Protection (Anti-Clickjacking)",
        summary=(
            "Without framing restrictions, malicious third-party origins can render the target "
            "within an opaque or hidden iframe, tricking authenticated users into clicking "
            "unintended interface elements (clickjacking)."
        ),
        configuration_example=(
            "# Modern CSP Directive (Recommended):\n"
            "Content-Security-Policy: frame-ancestors 'none';\n\n"
            "# Legacy HTTP Response Header (Compatibility Fallback):\n"
            "X-Frame-Options: DENY"
        ),
        verification_steps=(
            "Verify 'frame-ancestors' directive in CSP or 'X-Frame-Options: DENY' in response headers. "
            "Test loading the target inside an HTML <iframe> on another origin to confirm the browser "
            "refuses framing."
        ),
        caveats=(
            "'frame-ancestors' supersedes 'X-Frame-Options' in modern browsers, but 'X-Frame-Options' "
            "should be retained for legacy clients. If legitimate framing by specific partners is "
            "required, replace 'none' with the explicit allowed origin URIs."
        ),
        priority=3,
        severity=SeverityLevel.MEDIUM,
    ),
    "REM-2C/v1/WEB-HEADER-003": RemediationGuidance(
        reference="REM-2C/v1/WEB-HEADER-003",
        title="Enable HTTP Strict Transport Security (HSTS)",
        summary=(
            "HSTS informs user agents to connect exclusively via HTTPS for a specified duration, "
            "preventing protocol downgrade attacks and cookie hijacking on subsequent visits."
        ),
        configuration_example=(
            "# HTTP Response Header (Production Grade):\n"
            "Strict-Transport-Security: max-age=31536000; includeSubDomains; preload"
        ),
        verification_steps=(
            "Check headers via 'curl -I https://<host>/' and verify 'Strict-Transport-Security' "
            "is emitted with 'max-age' >= 10368000 (120 days)."
        ),
        caveats=(
            "HSTS is strictly cached by browsers for the entire 'max-age' duration. Ensure all "
            "subdomains support HTTPS before enabling 'includeSubDomains'. Test initially with a "
            "short duration (e.g. max-age=300) before deploying a multi-month period."
        ),
        priority=4,
        severity=SeverityLevel.MEDIUM,
    ),
    "REM-2C/v1/WEB-HEADER-001": RemediationGuidance(
        reference="REM-2C/v1/WEB-HEADER-001",
        title="Enforce MIME Type Sniffing Prevention",
        summary=(
            "Missing 'X-Content-Type-Options: nosniff' allows user agents to override declared "
            "Content-Type headers and infer executable MIME types, enabling script execution "
            "via maliciously crafted uploads or media files."
        ),
        configuration_example=(
            "# HTTP Response Header:\n"
            "X-Content-Type-Options: nosniff"
        ),
        verification_steps=(
            "Execute 'curl -I https://<host>/' and confirm 'X-Content-Type-Options: nosniff' "
            "is returned across all HTML, JavaScript, CSS, and API endpoints."
        ),
        caveats=(
            "Ensure that server assets are delivered with correct Content-Type response headers, "
            "as strict browsers will block incorrectly labeled stylesheets or scripts when 'nosniff' is active."
        ),
        priority=5,
        severity=SeverityLevel.LOW,
    ),
    "REM-2C/v1/WEB-SQLI-001": RemediationGuidance(
        reference="REM-2C/v1/WEB-SQLI-001",
        title="Use Parameterized Database Queries",
        summary=(
            "Input that becomes part of a SQL statement can change what the statement does. "
            "An attacker could read, change or delete data. Send every value to the database "
            "as a bound parameter, and never build SQL by joining strings."
        ),
        configuration_example=(
            "# Python (DB-API): the value is never part of the SQL text\n"
            "cursor.execute(\"SELECT name FROM products WHERE id = ?\", (product_id,))\n\n"
            "# SQLAlchemy\n"
            "session.scalars(select(Product).where(Product.id == product_id))"
        ),
        verification_steps=(
            "Review every query that uses the named parameter and confirm that it is bound. "
            "Add an automated test that sends a quote character and expects a normal response."
        ),
        caveats=(
            "Table and column names cannot be bound; choose them from a fixed list. Also give the "
            "database account only the rights it needs, and hide database errors from users. "
            "Neither replaces parameterized queries."
        ),
        priority=1,
        severity=SeverityLevel.CRITICAL,
    ),
    "REM-2C/v1/WEB-XSS-001": RemediationGuidance(
        reference="REM-2C/v1/WEB-XSS-001",
        title="Encode Output for Its HTML Context",
        summary=(
            "Input that is returned without encoding can add script to the page. An attacker could "
            "then act as the user who opens a prepared link. Encode every value for the place where "
            "it appears: element text, attribute, script or URL."
        ),
        configuration_example=(
            "# Jinja2: keep automatic escaping on, and do not use the 'safe' filter on input\n"
            "env = Environment(autoescape=True)\n\n"
            "# React: render the value as text; avoid dangerouslySetInnerHTML\n"
            "<p>{searchTerm}</p>"
        ),
        verification_steps=(
            "Submit a harmless value that contains quotes and angle brackets, and confirm in the page "
            "source that they appear encoded in every place where the value is returned."
        ),
        caveats=(
            "HTML encoding is not enough inside scripts, event handlers or URLs. A strict "
            "Content-Security-Policy limits the damage but does not replace encoding."
        ),
        priority=1,
        severity=SeverityLevel.HIGH,
    ),
}

# Bidirectional association between remediation reference and rule ID
_REMEDIATION_TO_RULE: dict[str, str] = {
    "REM-2C/v1/WEB-TRANSPORT-001": "WEB-TRANSPORT-001",
    "REM-2C/v1/WEB-HEADER-002": "WEB-HEADER-002",
    "REM-2C/v1/WEB-HEADER-004": "WEB-HEADER-004",
    "REM-2C/v1/WEB-HEADER-003": "WEB-HEADER-003",
    "REM-2C/v1/WEB-HEADER-001": "WEB-HEADER-001",
    "REM-2C/v1/WEB-SQLI-001": "WEB-SQLI-001",
    "REM-2C/v1/WEB-XSS-001": "WEB-XSS-001",
}

_RULE_TO_REMEDIATION_REF: dict[str, str] = {
    rule_id: ref for ref, rule_id in _REMEDIATION_TO_RULE.items()
}


def get_remediation_guidance(
    remediation_reference: str | None,
    rule_id: str | None = None,
) -> RemediationGuidance:
    """Retrieve actionable remediation guidance with strict reference-rule validation.

    Ensures:
    - A remediation reference must belong to the finding's rule.
    - Mismatched or invalid references are rejected and fall back safely to manual review
      with clear notices, without applying incorrect templates.
    - Preserves deterministic behavior.
    """
    clean_ref = (remediation_reference or "").strip()
    clean_rule = (rule_id or "").strip()

    # Case 1: Both reference and rule provided -> validate match
    if clean_ref and clean_rule:
        expected_ref = _RULE_TO_REMEDIATION_REF.get(clean_rule)
        expected_rule = _REMEDIATION_TO_RULE.get(clean_ref)

        # Reference belongs to a different rule or does not match rule's expected reference
        if (expected_rule is not None and expected_rule != clean_rule) or (
            expected_ref is not None and clean_ref != expected_ref
        ):
            return RemediationGuidance(
                reference=clean_ref,
                title=f"Remediation Mismatch Review Required ({clean_rule})",
                summary=(
                    f"Remediation reference '{clean_ref}' does not match finding rule '{clean_rule}'. "
                    "Remediation guidance is withheld and manual security review is required to prevent misconfiguration."
                ),
                configuration_example="# Remediation configuration unavailable due to reference-rule mismatch.",
                verification_steps="Validate finding rule and remediation reference mapping before remediation.",
                caveats="Do not apply mismatched remediation templates. Verify finding rule directly.",
                priority=99,
                severity=SeverityLevel.INFORMATIONAL,
                advisory_notice=HUMAN_VERIFICATION_ADVISORY,
            )

    # Case 2: Matching registered reference
    if clean_ref and clean_ref in _REMEDIATION_REGISTRY:
        return _REMEDIATION_REGISTRY[clean_ref]

    # Case 3: Rule provided without reference -> lookup standard reference
    if clean_rule:
        mapped_ref = _RULE_TO_REMEDIATION_REF.get(clean_rule)
        if mapped_ref and mapped_ref in _REMEDIATION_REGISTRY:
            return _REMEDIATION_REGISTRY[mapped_ref]

    # Case 4: Safe fallback for unknown or unmapped references
    safe_ref = clean_ref or f"UNKNOWN-RULE/{clean_rule or 'GENERIC'}"
    return RemediationGuidance(
        reference=safe_ref,
        title=f"Manual Security Review Required ({safe_ref})",
        summary=(
            "An observation was registered without a matching automated remediation template. "
            "Security engineers should review the finding evidence and evaluate appropriate mitigations."
        ),
        configuration_example="# Configuration guidance requires manual review based on system architecture.",
        verification_steps="Perform targeted security review and test against application specifications.",
        caveats="Do not apply unverified configuration flags without consulting official vendor documentation.",
        priority=99,
        severity=SeverityLevel.INFORMATIONAL,
        advisory_notice=HUMAN_VERIFICATION_ADVISORY,
    )
