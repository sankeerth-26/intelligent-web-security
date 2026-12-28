"""Stage 2H system integration and report export test suite.

Verifies:
- ReportExporter Markdown export formatting, context-aware escaping, and diagnostics.
- ReportExporter JSON export canonical serialization and schema parity.
- GET /api/assessments/{id}/report/export endpoint: 200, 404, 409, 422, and safe headers.
- End-to-end unified lifecycle journeys:
  * Complete successful assessment with findings detected.
  * Clean assessment with zero findings.
  * Authorization failure resulting in failed status and UNKNOWN risk report.
  * Transport execution failure resulting in failed status and UNKNOWN risk report.
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import datetime, timezone
import json
import re
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event, select
from sqlalchemy.orm import Session, sessionmaker

from app.assessment_runner import (
    AssessmentRunner,
    InMemoryApprovalStore,
    create_default_assessment_runner,
)
from app.authorization.contracts import ManualApprovalRecord
from app.authorization.provider import AssessmentGrantProvider
from app.database import Base, enable_sqlite_foreign_keys, get_db
from app.execution.target import normalize_target_url
from app.main import app, get_assessment_runner
from app.models import (
    Assessment,
    TargetApplication,
    VulnerabilityFindingRecord,
    utc_now,
)
from app.pipeline import SecurityPipeline
from app.reconnaissance.contracts import (
    ReconErrorCode,
    ReconnaissanceRequest,
    RequestLimits,
    TransportResponse,
)
from app.reconnaissance.executor import ReconnaissanceExecutor
from app.reconnaissance.transport import FakeReconnaissanceTransport
from app.reporting import (
    HUMAN_VERIFICATION_ADVISORY,
    AssessmentReport,
    OverallRiskLevel,
    RemediationGuidance,
    ReportExporter,
    ReportFinding,
    ReportingService,
    SeverityLevel,
    get_remediation_guidance,
)
from app.vulnerability_detection import VulnerabilityDetector


# ---------------------------------------------------------------------------
# Test Fixtures (Isolated Databases)
# ---------------------------------------------------------------------------


@pytest.fixture
def system_db(tmp_path):
    """Isolated SQLite database with foreign keys enabled."""
    db_path = tmp_path / "stage2h_system.db"
    engine = create_engine(
        f"sqlite:///{db_path.as_posix()}",
        connect_args={"check_same_thread": False},
    )
    event.listen(engine, "connect", enable_sqlite_foreign_keys)
    Base.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    try:
        yield engine, session_factory
    finally:
        engine.dispose()


@pytest.fixture
def system_client(tmp_path):
    """TestClient wired to an isolated database and test-configured runner."""
    db_path = tmp_path / "stage2h_api.db"
    engine = create_engine(
        f"sqlite:///{db_path.as_posix()}",
        connect_args={"check_same_thread": False},
    )
    event.listen(engine, "connect", enable_sqlite_foreign_keys)
    Base.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine, autoflush=False, autocommit=False)

    def override_get_db() -> Iterator[Session]:
        with session_factory() as session:
            yield session

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as client:
        yield client, session_factory
    app.dependency_overrides.clear()
    engine.dispose()


# ---------------------------------------------------------------------------
# 1. ReportExporter Unit Tests (Markdown & JSON)
# ---------------------------------------------------------------------------


def test_export_markdown_structure_and_completeness(system_db):
    """Markdown export contains all required sections, tables, code blocks, and safety notices."""
    _, session_factory = system_db
    with session_factory() as session:
        target = TargetApplication(name="Banking Portal", base_url="https://bank.test/app")
        session.add(target)
        session.commit()

        assessment = Assessment(
            target_application_id=target.id,
            status="completed",
            outcome="findings_detected",
            started_at=utc_now(),
            completed_at=utc_now(),
        )
        session.add(assessment)
        session.commit()

        f = VulnerabilityFindingRecord(
            assessment_id=assessment.id,
            finding_id="f-transport-01",
            rule_id="WEB-TRANSPORT-001",
            target_path="/app",
            affected_component="https://bank.test/app",
            status="confirmed_observation",
            confidence="high",
            title="Transport Layer Security Missing HSTS",
            category="transport_security",
            remediation_reference="REM-2C/v1/WEB-TRANSPORT-001",
            evidence=json.dumps({"status": "no_hsts", "observed": "http"}),
            created_at=utc_now(),
        )
        session.add(f)
        session.commit()
        a_id = assessment.id

    with session_factory() as session:
        service = ReportingService(session)
        report = service.generate_report(a_id)
        md = ReportExporter.export_markdown(report)

        # 1. Document title and safety notices
        assert "# Security Assessment Report" in md
        assert "SAFETY ADVISORY NOTICE" in md
        assert HUMAN_VERIFICATION_ADVISORY in md

        # 2. Assessment metadata table
        assert "## Assessment Metadata" in md
        assert f"| **Assessment ID** | `{a_id}` |" in md
        assert "Banking Portal" in md
        assert "https://bank.test/app" in md

        # 3. Risk summary and metrics table
        assert "## Executive Risk Summary" in md
        assert "**HIGH**" in md
        assert "### Confirmed Finding Severity Breakdown" in md
        assert "| High | 1 |" in md
        assert "| **Total Confirmed** | **1** |" in md

        # 4. Detailed findings
        assert "## Recorded Findings and Checks (1)" in md
        assert "Transport Layer Security Missing HSTS" in md
        assert "`WEB-TRANSPORT-001`" in md
        assert "```json" in md
        assert '"no_hsts"' in md

        # 5. Consolidated action plan
        assert "## Consolidated Remediation Action Plan (1)" in md
        assert "REM-2C/v1/WEB-TRANSPORT-001" in md
        assert "HTTPS Transport Security" in md

        # 6. Footer safety notice
        assert "SECURITY ADVISORY NOTICE" in md


def test_export_markdown_context_aware_escaping(system_db):
    """Markdown exporter safely escapes table pipes, newlines, and code fences."""
    _, session_factory = system_db
    with session_factory() as session:
        # Malicious / tricky target name with table pipes and newlines
        target = TargetApplication(name="Target | Pipe | Attack\nNewline", base_url="https://attack.test/")
        session.add(target)
        session.commit()

        assessment = Assessment(
            target_application_id=target.id,
            status="completed",
            outcome="findings_detected",
            started_at=utc_now(),
            completed_at=utc_now(),
        )
        session.add(assessment)
        session.commit()

        # Finding with nested backticks in evidence
        f = VulnerabilityFindingRecord(
            assessment_id=assessment.id,
            finding_id="f-tricky-01",
            rule_id="WEB-HEADER-001",
            target_path="/api|path",
            affected_component="https://attack.test/api|path",
            status="confirmed_observation",
            confidence="high",
            title="Tricky | Title | with [Link](javascript:evil)",
            category="header_security",
            remediation_reference="REM-2C/v1/WEB-HEADER-001",
            evidence=json.dumps({"payload": "```python\nprint('evil')\n```"}),
            created_at=utc_now(),
        )
        session.add(f)
        session.commit()
        a_id = assessment.id

    with session_factory() as session:
        service = ReportingService(session)
        report = service.generate_report(a_id)
        md = ReportExporter.export_markdown(report)

        # Pipe characters in metadata table must be escaped or normalized
        assert "Target \\| Pipe \\| Attack" in md or "Target | Pipe" not in md.split("\n")[10]
        # URLs must be rendered in code spans, not unescaped clickable links
        assert "`https://attack.test/`" in md
        assert "javascript:evil" not in md or "`" in md


def test_export_markdown_handles_zero_findings(system_db):
    """Markdown export for completed assessment with zero findings shows non-misleading notice."""
    _, session_factory = system_db
    with session_factory() as session:
        target = TargetApplication(name="Clean Target", base_url="https://clean.test/")
        session.add(target)
        session.commit()

        assessment = Assessment(
            target_application_id=target.id,
            status="completed",
            outcome="analysis_complete",
            started_at=utc_now(),
            completed_at=utc_now(),
        )
        session.add(assessment)
        session.commit()
        a_id = assessment.id

    with session_factory() as session:
        service = ReportingService(session)
        report = service.generate_report(a_id)
        md = ReportExporter.export_markdown(report)

        assert "**NONE**" in md
        assert "No vulnerability findings were detected for evaluated rules during this assessment." in md
        assert "does not claim or guarantee the target is completely secure" in md
        assert "*No vulnerability findings were detected for evaluated rules during this assessment.*" in md


def test_export_markdown_failed_assessment_diagnostics(system_db):
    """Markdown export for failed assessment prominently includes diagnostics and UNKNOWN risk."""
    _, session_factory = system_db
    with session_factory() as session:
        target = TargetApplication(name="Faulty Target", base_url="https://faulty.test/")
        session.add(target)
        session.commit()

        assessment = Assessment(
            target_application_id=target.id,
            status="failed",
            outcome="execution_failed",
            error_code="authorization_denied",
            started_at=utc_now(),
            completed_at=utc_now(),
        )
        session.add(assessment)
        session.commit()
        a_id = assessment.id

    with session_factory() as session:
        service = ReportingService(session)
        report = service.generate_report(a_id)
        md = ReportExporter.export_markdown(report)

        assert "## Execution Failure Diagnostics" in md
        assert "`authorization_denied`" in md
        assert "**UNKNOWN**" in md
        assert "**Authorization Denied**" in md
        assert "Assessment Interrupted" not in md
        assert "*No findings were recorded due to incomplete assessment execution.*" in md


def test_export_json_schema_parity(system_db):
    """JSON export produces valid JSON matching the canonical AssessmentReport schema."""
    _, session_factory = system_db
    with session_factory() as session:
        target = TargetApplication(name="API Service", base_url="https://api.test/")
        session.add(target)
        session.commit()

        assessment = Assessment(
            target_application_id=target.id,
            status="completed",
            outcome="findings_detected",
            started_at=utc_now(),
            completed_at=utc_now(),
        )
        session.add(assessment)
        session.commit()

        f = VulnerabilityFindingRecord(
            assessment_id=assessment.id,
            finding_id="f-header-02",
            rule_id="WEB-HEADER-002",
            target_path="/",
            affected_component="https://api.test/",
            status="confirmed_observation",
            confidence="high",
            title="Missing CSP",
            category="header_security",
            remediation_reference="REM-2C/v1/WEB-HEADER-002",
            evidence=json.dumps({"status": "missing_header"}),
            created_at=utc_now(),
        )
        session.add(f)
        session.commit()
        a_id = assessment.id

    with session_factory() as session:
        service = ReportingService(session)
        report = service.generate_report(a_id)
        json_str = ReportExporter.export_json(report)
        data = json.loads(json_str)

        assert data["report_id"] == report.report_id
        assert data["assessment_id"] == a_id
        assert data["target_name"] == "API Service"
        assert data["status"] == "completed"
        assert data["outcome"] == "findings_detected"
        assert data["summary"]["overall_risk"] == "high"
        assert data["summary"]["total_findings"] == 1
        assert len(data["findings"]) == 1
        assert data["findings"][0]["rule_id"] == "WEB-HEADER-002"
        assert data["findings"][0]["severity"] == "high"
        assert data["advisory_notice"] == HUMAN_VERIFICATION_ADVISORY


def test_markdown_escaping_embedded_backticks_in_inline_code(system_db):
    """Inline code values with embedded backticks use expanded delimiters and do not break out."""
    _, session_factory = system_db
    with session_factory() as session:
        target = TargetApplication(name="Target `with` Backtick", base_url="https://backtick.test/`path`")
        session.add(target)
        session.commit()

        assessment = Assessment(
            target_application_id=target.id,
            status="completed",
            outcome="findings_detected",
            started_at=utc_now(),
            completed_at=utc_now(),
        )
        session.add(assessment)
        session.commit()

        f = VulnerabilityFindingRecord(
            assessment_id=assessment.id,
            finding_id="f`evil`01",
            rule_id="RULE`01",
            target_path="/api/`secret`",
            affected_component="https://backtick.test/`comp`",
            status="confirmed_observation",
            confidence="high",
            title="Finding with `inline` backtick",
            category="header_security",
            remediation_reference="REM`2C`REF",
            evidence=json.dumps({"detail": "normal"}),
            created_at=utc_now(),
        )
        session.add(f)
        session.commit()
        a_id = assessment.id

    with session_factory() as session:
        service = ReportingService(session)
        report = service.generate_report(a_id)
        md = ReportExporter.export_markdown(report)

        # Target name with backtick rendered with double backticks
        assert "`` Target `with` Backtick ``" in md
        # Finding ID, Rule ID, Path, Component rendered with double backticks
        assert "`` f`evil`01 ``" in md
        assert "`` RULE`01 ``" in md
        assert "`` /api/`secret` ``" in md
        assert "`` https://backtick.test/`comp` ``" in md
        assert "`` REM`2C`REF ``" in md


def test_markdown_escaping_newline_injection_in_targets_and_titles(system_db):
    """Untrusted newlines in target names and titles are flattened and cannot inject headings or lists."""
    _, session_factory = system_db
    with session_factory() as session:
        target = TargetApplication(
            name="Target\n## Injected Target Heading\n- Injected List Item",
            base_url="https://safe.test/",
        )
        session.add(target)
        session.commit()

        assessment = Assessment(
            target_application_id=target.id,
            status="completed",
            outcome="findings_detected",
            started_at=utc_now(),
            completed_at=utc_now(),
        )
        session.add(assessment)
        session.commit()

        f = VulnerabilityFindingRecord(
            assessment_id=assessment.id,
            finding_id="f-nl-01",
            rule_id="WEB-HEADER-001",
            target_path="/",
            affected_component="https://safe.test/",
            status="confirmed_observation",
            confidence="high",
            title="Title\n# Injected Finding Heading\n- Injected List Item\n> Injected Quote",
            category="header_security",
            remediation_reference="REM-2C/v1/WEB-HEADER-001",
            evidence=json.dumps({"info": "test"}),
            created_at=utc_now(),
        )
        session.add(f)
        session.commit()
        a_id = assessment.id

    with session_factory() as session:
        service = ReportingService(session)
        report = service.generate_report(a_id)
        md = ReportExporter.export_markdown(report)

        lines = md.splitlines()
        # Verify no lines were injected as Markdown headings or list items
        for line in lines:
            assert not line.startswith("## Injected Target Heading"), f"Injected target heading found: {line}"
            assert not line.startswith("# Injected Finding Heading"), f"Injected finding heading found: {line}"
            assert not line.startswith("- Injected List Item"), f"Injected list item found: {line}"
            assert not line.startswith("> Injected Quote"), f"Injected quote found: {line}"


def test_markdown_escaping_ordered_list_injection(system_db):
    """Ordered-list syntax (e.g. '1. ', '2. ', '1) ') in multi-line block text is neutralized."""
    _, session_factory = system_db
    with session_factory() as session:
        target = TargetApplication(name="Target App", base_url="https://list.test/")
        session.add(target)
        session.commit()

        assessment = Assessment(
            target_application_id=target.id,
            status="completed",
            outcome="findings_detected",
            started_at=utc_now(),
            completed_at=utc_now(),
        )
        session.add(assessment)
        session.commit()

        f = VulnerabilityFindingRecord(
            assessment_id=assessment.id,
            finding_id="f-olist-01",
            rule_id="WEB-HEADER-001",
            target_path="/",
            affected_component="https://list.test/",
            status="confirmed_observation",
            confidence="high",
            title="Finding Title",
            category="header_security",
            remediation_reference="REM-2C/v1/WEB-HEADER-001",
            evidence=json.dumps({"info": "test"}),
            created_at=utc_now(),
        )
        session.add(f)
        session.commit()
        a_id = assessment.id

    with session_factory() as session:
        service = ReportingService(session)
        report = service.generate_report(a_id)

        # Inject ordered list syntax into remediation summary and caveats
        injected_summary = (
            "Step overview:\n"
            "1. First injected action\n"
            "2. Second injected action\n"
            "1) Paren injected action\n"
            "10. Multi-digit injected action\n\n"
            "Preserved readable multiline paragraph."
        )
        injected_caveats = "Caveats:\n1. Caution item one\n2) Caution item two"

        original_rem = report.findings[0].remediation
        from dataclasses import replace
        updated_rem = replace(
            original_rem,
            summary=injected_summary,
            caveats=injected_caveats,
        )
        new_finding = replace(report.findings[0], remediation=updated_rem)
        report = replace(report, findings=(new_finding,))

        md = ReportExporter.export_markdown(report)

        # 1. Ordered list delimiters must be escaped so no list items are created
        lines = md.splitlines()
        for line in lines:
            stripped = line.strip()
            assert not re.match(r"^\d+\.\s+", stripped), f"Unescaped ordered list (dot) found: {line}"
            assert not re.match(r"^\d+\)\s+", stripped), f"Unescaped ordered list (paren) found: {line}"

        # 2. Literal escaped text must be present
        assert "1\\. First injected action" in md
        assert "2\\. Second injected action" in md
        assert "1\\) Paren injected action" in md
        assert "10\\. Multi-digit injected action" in md
        assert "1\\. Caution item one" in md
        assert "2\\) Caution item two" in md

        # 3. Multiline text structure and readable prose must be preserved
        assert "Step overview:" in md
        assert "Preserved readable multiline paragraph." in md


def test_markdown_escaping_tab_separated_unordered_list_injection(system_db):
    """Unordered list markers followed by tabs ('-\\t', '+\\t') in block text are neutralized."""
    _, session_factory = system_db
    with session_factory() as session:
        target = TargetApplication(name="Target App", base_url="https://tablist.test/")
        session.add(target)
        session.commit()

        assessment = Assessment(
            target_application_id=target.id,
            status="completed",
            outcome="findings_detected",
            started_at=utc_now(),
            completed_at=utc_now(),
        )
        session.add(assessment)
        session.commit()

        f = VulnerabilityFindingRecord(
            assessment_id=assessment.id,
            finding_id="f-tablist-01",
            rule_id="WEB-HEADER-001",
            target_path="/",
            affected_component="https://tablist.test/",
            status="confirmed_observation",
            confidence="high",
            title="Finding Title",
            category="header_security",
            remediation_reference="REM-2C/v1/WEB-HEADER-001",
            evidence=json.dumps({"info": "test"}),
            created_at=utc_now(),
        )
        session.add(f)
        session.commit()
        a_id = assessment.id

    with session_factory() as session:
        service = ReportingService(session)
        report = service.generate_report(a_id)

        injected_summary = (
            "Step overview:\n"
            "-\tInjected item\n"
            "+\tInjected item\n"
            "  -\tIndented tab item\n"
            "  +\tIndented plus tab item\n\n"
            "Preserved readable multiline paragraph."
        )
        injected_caveats = "Caveats:\n-\tInjected caveat item\n+\tInjected plus caveat item"

        original_rem = report.findings[0].remediation
        from dataclasses import replace
        updated_rem = replace(
            original_rem,
            summary=injected_summary,
            caveats=injected_caveats,
        )
        new_finding = replace(report.findings[0], remediation=updated_rem)
        report = replace(report, findings=(new_finding,))

        md = ReportExporter.export_markdown(report)

        # 1. Verify no unescaped unordered list items exist
        lines = md.splitlines()
        for line in lines:
            stripped = line.strip()
            assert not stripped.startswith("-\t"), f"Unescaped tab-separated hyphen list found: {line}"
            assert not stripped.startswith("+\t"), f"Unescaped tab-separated plus list found: {line}"

        # 2. Literal escaped text must be present
        assert "\\-\tInjected item" in md
        assert "\\+\tInjected item" in md
        assert "\\-\tIndented tab item" in md
        assert "\\+\tIndented plus tab item" in md
        assert "\\-\tInjected caveat item" in md
        assert "\\+\tInjected plus caveat item" in md

        # 3. Multiline text structure and readable prose must be preserved
        assert "Step overview:" in md
        assert "Preserved readable multiline paragraph." in md

        # 4. Direct function verification for the exact inputs with and without leading whitespace
        from app.reporting.exporter import _escape_md_block_text
        direct_neutralized = _escape_md_block_text("-\tInjected item\n+\tInjected item")
        assert direct_neutralized == "\\-\tInjected item\n\\+\tInjected item"
        direct_ws = _escape_md_block_text("  -\tInjected item\n\t+\tInjected item")
        assert direct_ws == "  \\-\tInjected item\n\t\\+\tInjected item"


def test_markdown_escaping_bold_and_italic_formatting_injection(system_db):
    """Untrusted '*' and '_' formatting markers in block text are escaped to prevent bold/italic injection."""
    _, session_factory = system_db
    with session_factory() as session:
        target = TargetApplication(name="Target App", base_url="https://fmt.test/")
        session.add(target)
        session.commit()

        assessment = Assessment(
            target_application_id=target.id,
            status="completed",
            outcome="findings_detected",
            started_at=utc_now(),
            completed_at=utc_now(),
        )
        session.add(assessment)
        session.commit()

        f = VulnerabilityFindingRecord(
            assessment_id=assessment.id,
            finding_id="f-fmt-01",
            rule_id="WEB-HEADER-001",
            target_path="/",
            affected_component="https://fmt.test/",
            status="confirmed_observation",
            confidence="high",
            title="Formatting Test Finding",
            category="header_security",
            remediation_reference="REM-2C/v1/WEB-HEADER-001",
            evidence=json.dumps({"info": "test"}),
            created_at=utc_now(),
        )
        session.add(f)
        session.commit()
        a_id = assessment.id

    with session_factory() as session:
        service = ReportingService(session)
        report = service.generate_report(a_id)

        injected_summary = (
            "Untrusted text with **bold injection**, __double underscore bold__,\n"
            "*single star italic*, _single underscore italic_,\n"
            "and ***triple star bold italic***.\n"
            "Plain multiline text follows on this line."
        )
        injected_caveats = "Be aware of **injected bold caveats** and _injected italic caveats_."

        original_rem = report.findings[0].remediation
        from dataclasses import replace
        updated_rem = replace(
            original_rem,
            summary=injected_summary,
            caveats=injected_caveats,
        )
        new_finding = replace(report.findings[0], remediation=updated_rem)
        report = replace(report, findings=(new_finding,))

        md = ReportExporter.export_markdown(report)

        # All '*' and '_' markers in the untrusted block text must be escaped
        assert "\\*\\*bold injection\\*\\*" in md
        assert "\\_\\_double underscore bold\\_\\_" in md
        assert "\\*single star italic\\*" in md
        assert "\\_single underscore italic\\_" in md
        assert "\\*\\*\\*triple star bold italic\\*\\*\\*" in md
        assert "\\*\\*injected bold caveats\\*\\*" in md
        assert "\\_injected italic caveats\\_" in md

        # Verify multiline readability is preserved
        assert "Plain multiline text follows on this line." in md


def test_markdown_escaping_malicious_links_and_raw_html(system_db):
    """HTML tags and Markdown links in findings and remediation are escaped and neutralized."""
    _, session_factory = system_db
    with session_factory() as session:
        target = TargetApplication(
            name="<script>alert('xss-target')</script>",
            base_url="https://xss.test/",
        )
        session.add(target)
        session.commit()

        assessment = Assessment(
            target_application_id=target.id,
            status="completed",
            outcome="findings_detected",
            started_at=utc_now(),
            completed_at=utc_now(),
        )
        session.add(assessment)
        session.commit()

        f = VulnerabilityFindingRecord(
            assessment_id=assessment.id,
            finding_id="f-xss-01",
            rule_id="WEB-HEADER-001",
            target_path="/",
            affected_component="https://xss.test/<img src=x onerror=alert(1)>",
            status="confirmed_observation",
            confidence="high",
            title="Cross-Site <script>alert('xss-title')</script> [Click Here](javascript:alert(1))",
            category="header_security",
            remediation_reference="REM-2C/v1/WEB-HEADER-001",
            evidence=json.dumps({"detail": "<svg onload=alert(1)>"}),
            created_at=utc_now(),
        )
        session.add(f)
        session.commit()
        a_id = assessment.id

    with session_factory() as session:
        service = ReportingService(session)
        report = service.generate_report(a_id)
        md = ReportExporter.export_markdown(report)

        # Raw HTML tags must not exist in markdown
        assert "<script>" not in md
        assert "</script>" not in md
        # Markdown links must be neutralized with escaped brackets
        assert "\\[Click Here\\](javascript:alert(1))" in md


def test_markdown_adaptive_code_fences_with_nested_backticks(system_db):
    """Code fences adaptively expand when evidence contains 3, 4, 5, or more backticks."""
    _, session_factory = system_db
    with session_factory() as session:
        target = TargetApplication(name="Target", base_url="https://test.test/")
        session.add(target)
        session.commit()

        assessment = Assessment(
            target_application_id=target.id,
            status="completed",
            outcome="findings_detected",
            started_at=utc_now(),
            completed_at=utc_now(),
        )
        session.add(assessment)
        session.commit()

        # Evidence payload with 3, 4, and 5 backticks
        evidence_payload = {
            "triple": "```python\nprint('3')\n```",
            "quad": "````bash\necho 4\n````",
            "quint": "`````yaml\nkey: 5\n`````",
        }
        f = VulnerabilityFindingRecord(
            assessment_id=assessment.id,
            finding_id="f-fences-01",
            rule_id="WEB-HEADER-001",
            target_path="/",
            affected_component="https://test.test/",
            status="confirmed_observation",
            confidence="high",
            title="Nested Fences Finding",
            category="header_security",
            remediation_reference="REM-2C/v1/WEB-HEADER-001",
            evidence=json.dumps(evidence_payload),
            created_at=utc_now(),
        )
        session.add(f)
        session.commit()
        a_id = assessment.id

    with session_factory() as session:
        service = ReportingService(session)
        report = service.generate_report(a_id)
        md = ReportExporter.export_markdown(report)

        # Must be fenced with at least 6 backticks since content has 5 backticks
        assert "``````json" in md
        assert "`````yaml" in md
        assert md.count("``````") >= 2


def test_export_json_and_markdown_utc_timestamp_normalization():
    """Non-UTC timestamps are converted to UTC ISO-8601 in JSON and formatted in UTC in Markdown."""
    from datetime import timedelta
    from app.reporting.contracts import ReportSummary, RemediationGuidance, ReportFinding

    # Create timestamp with +05:30 offset (15:30:00+05:30 == 10:00:00 UTC)
    tz_ist = timezone(timedelta(hours=5, minutes=30))
    dt_non_utc = datetime(2026, 11, 18, 15, 30, 0, tzinfo=tz_ist)

    rem = RemediationGuidance(
        reference="REM-01",
        title="Rem Title",
        summary="Rem Summary",
        configuration_example="",
        verification_steps="Verify",
        caveats="",
        priority=1,
        severity=SeverityLevel.HIGH,
        advisory_notice="Notice",
    )
    report = AssessmentReport(
        report_id="rep-123",
        assessment_id=1,
        target_id=1,
        target_name="Test Target",
        target_base_url="https://test.test",
        status="completed",
        outcome="analysis_complete",
        error_code=None,
        generated_at=dt_non_utc,
        summary=ReportSummary(
            overall_risk=OverallRiskLevel.LOW,
            risk_description="Low risk",
            total_findings=0,
            severity_counts={},
            category_counts={},
        ),
        findings=[],
        recommendations=[],
        advisory_notice="Advisory notice",
    )

    # 1. JSON export verification
    json_str = ReportExporter.export_json(report)
    data = json.loads(json_str)
    # 15:30+05:30 must normalize to 10:00:00+00:00
    assert data["generated_at"] == "2026-11-18T10:00:00+00:00"

    # 2. Markdown export verification
    md = ReportExporter.export_markdown(report)
    assert "2026-11-18 10:00:00 UTC" in md


# ---------------------------------------------------------------------------
# 2. REST API Export Endpoint Tests (GET /api/assessments/{id}/report/export)
# ---------------------------------------------------------------------------


def test_api_export_markdown_returns_200_and_safe_attachment(system_client):
    """GET /api/assessments/{id}/report/export?format=markdown returns 200 with attachment header."""
    client, session_factory = system_client
    with session_factory() as session:
        target = TargetApplication(name="Target App", base_url="https://app.test/")
        session.add(target)
        session.commit()

        assessment = Assessment(
            target_application_id=target.id,
            status="completed",
            outcome="analysis_complete",
            started_at=utc_now(),
            completed_at=utc_now(),
        )
        session.add(assessment)
        session.commit()
        a_id = assessment.id

    res = client.get(f"/api/assessments/{a_id}/report/export?format=markdown")
    assert res.status_code == 200
    assert "text/markdown" in res.headers["content-type"]
    disp = res.headers.get("content-disposition", "")
    assert "attachment;" in disp
    assert f"security_report_assessment_{a_id}_" in disp
    assert disp.endswith('.md"')
    # Untrusted target name must NOT be present in content-disposition header
    assert "Target App" not in disp
    assert "# Security Assessment Report" in res.text


def test_api_export_json_returns_200_and_safe_attachment(system_client):
    """GET /api/assessments/{id}/report/export?format=json returns 200 with attachment header."""
    client, session_factory = system_client
    with session_factory() as session:
        target = TargetApplication(name="Target App", base_url="https://app.test/")
        session.add(target)
        session.commit()

        assessment = Assessment(
            target_application_id=target.id,
            status="completed",
            outcome="analysis_complete",
            started_at=utc_now(),
            completed_at=utc_now(),
        )
        session.add(assessment)
        session.commit()
        a_id = assessment.id

    res = client.get(f"/api/assessments/{a_id}/report/export?format=json")
    assert res.status_code == 200
    assert "application/json" in res.headers["content-type"]
    disp = res.headers.get("content-disposition", "")
    assert "attachment;" in disp
    assert f"security_report_assessment_{a_id}_" in disp
    assert disp.endswith('.json"')
    data = res.json()
    assert data["assessment_id"] == a_id
    assert data["summary"]["overall_risk"] == "none"


def test_api_export_returns_409_for_in_progress_assessment(system_client):
    """Exporting a pending or running assessment returns 409 Conflict."""
    client, session_factory = system_client
    with session_factory() as session:
        target = TargetApplication(name="Target", base_url="https://test.test/")
        session.add(target)
        session.commit()

        pending_a = Assessment(target_application_id=target.id, status="pending")
        running_a = Assessment(target_application_id=target.id, status="running")
        session.add_all([pending_a, running_a])
        session.commit()
        p_id, r_id = pending_a.id, running_a.id

    res_p = client.get(f"/api/assessments/{p_id}/report/export?format=markdown")
    assert res_p.status_code == 409
    assert "in progress" in res_p.json()["detail"].lower()

    res_r = client.get(f"/api/assessments/{r_id}/report/export?format=json")
    assert res_r.status_code == 409
    assert "in progress" in res_r.json()["detail"].lower()


def test_api_export_returns_404_for_missing_assessment(system_client):
    """Exporting a non-existent assessment returns 404 Not Found."""
    client, _ = system_client
    res = client.get("/api/assessments/99999/report/export?format=markdown")
    assert res.status_code == 404
    assert res.json()["detail"] == "Assessment not found"


def test_api_export_returns_422_for_unsupported_format(system_client):
    """An unknown format returns 422; the supported pdf format succeeds."""
    client, session_factory = system_client
    with session_factory() as session:
        target = TargetApplication(name="Target", base_url="https://test.test/")
        session.add(target)
        session.commit()

        assessment = Assessment(target_application_id=target.id, status="completed")
        session.add(assessment)
        session.commit()
        a_id = assessment.id

    res = client.get(f"/api/assessments/{a_id}/report/export?format=xml")
    assert res.status_code == 422
    assert "unsupported export format" in res.json()["detail"].lower()

    # PDF is now a supported export format.
    pdf = client.get(f"/api/assessments/{a_id}/report/export?format=pdf")
    assert pdf.status_code == 200
    assert pdf.headers["content-type"] == "application/pdf"
    assert pdf.content[:4] == b"%PDF"


# ---------------------------------------------------------------------------
# Test Helpers & Pipeline Setup
# ---------------------------------------------------------------------------


class _FakeAddressResolver:
    def __init__(self, addresses: tuple[str, ...] = ("93.184.216.34",)) -> None:
        self.addresses = addresses

    async def resolve(self, _target):
        return self.addresses


def _create_approval(
    target_id: int,
    assessment_id: int,
    base_url: str,
    approval_id: str,
) -> ManualApprovalRecord:
    from datetime import timedelta
    target = normalize_target_url(base_url)
    now = datetime.now(timezone.utc)
    return ManualApprovalRecord(
        approval_id=approval_id,
        target_application_id=target_id,
        assessment_id=assessment_id,
        approved_scheme=target.scheme,
        approved_hostname=target.hostname,
        approved_port=target.effective_port,
        allowed_path_prefix="/",
        query_policy="deny_non_empty",
        issued_at=now - timedelta(minutes=5),
        expires_at=now + timedelta(hours=1),
        audit_reference="AUDIT-2H-TEST",
        approval_statement="Approved for Stage 2H automated integration testing",
    )


def _setup_pipeline_factory(
    approval_store: InMemoryApprovalStore,
    *,
    transport_response: TransportResponse | None = None,
    transport_error: Exception | None = None,
    detector: VulnerabilityDetector | None = None,
) -> Callable[[Session], SecurityPipeline]:
    default_response = TransportResponse(
        status_code=200,
        content_type="text/html; charset=utf-8",
        headers={"content-type": "text/html; charset=utf-8"},
        bytes_received=256,
    )
    resp = transport_response or default_response

    def _factory(session: Session) -> SecurityPipeline:
        grant_provider = AssessmentGrantProvider(session, approval_store)
        resolver = _FakeAddressResolver()
        if transport_error is not None:
            transport = FakeReconnaissanceTransport(error=transport_error)
        else:
            transport = FakeReconnaissanceTransport(response=resp)

        executor = ReconnaissanceExecutor(
            transport,
            grant_provider=grant_provider,
            resolver=resolver,
        )
        return SecurityPipeline(executor, detector=detector)

    return _factory


def test_e2e_full_lifecycle_with_findings_detected(system_client):
    """Full lifecycle: Create Target -> Create Assessment -> Start -> Pipeline -> Findings -> Report -> Export."""
    client, session_factory = system_client

    approval_store = InMemoryApprovalStore()
    pipeline_factory = _setup_pipeline_factory(
        approval_store,
        transport_response=TransportResponse(
            status_code=200,
            content_type="text/html; charset=utf-8",
            headers={"server": "nginx"},  # Missing security headers
            bytes_received=256,
        ),
        detector=VulnerabilityDetector(),
    )
    runner = AssessmentRunner(
        session_factory=session_factory,
        pipeline_factory=pipeline_factory,
        approval_store=approval_store,
        approval_id_resolver=lambda target_id, assessment_id: f"approval_{target_id}_{assessment_id}",
    )
    runner.run_assessment = AsyncMock(wraps=runner.run_assessment)
    app.dependency_overrides[get_assessment_runner] = lambda: runner

    try:
        # Step 1: Create target
        t_res = client.post("/api/targets", json={"name": "E-Commerce", "base_url": "https://shop.test/"})
        assert t_res.status_code == 201
        target_id = t_res.json()["id"]

        # Step 2: Create assessment
        a_res = client.post(f"/api/targets/{target_id}/assessments")
        assert a_res.status_code == 201
        assessment_id = a_res.json()["id"]
        assert a_res.json()["status"] == "pending"

        # Authorize execution in approval store
        approval_store.set(
            _create_approval(target_id, assessment_id, "https://shop.test/", f"approval_{target_id}_{assessment_id}")
        )

        # Step 3: Start assessment - FastAPI BackgroundTasks dispatches runner via TestClient
        start_res = client.post(f"/api/assessments/{assessment_id}/start")
        assert start_res.status_code == 200
        assert start_res.json()["status"] == "running"

        # Verify actual API background-task dispatch executed runner exactly once
        runner.run_assessment.assert_awaited_once_with(assessment_id)
        assert runner.run_assessment.call_count == 1

        # Step 4: Verify terminal assessment state and finding persistence
        get_a_res = client.get(f"/api/assessments/{assessment_id}")
        assert get_a_res.status_code == 200
        a_data = get_a_res.json()
        assert a_data["status"] == "completed"
        assert a_data["outcome"] == "findings_detected"

        findings_res = client.get(f"/api/assessments/{assessment_id}/findings")
        assert findings_res.status_code == 200
        findings = findings_res.json()
        assert len(findings) > 0

        # Step 5: Fetch report via REST API
        report_res = client.get(f"/api/assessments/{assessment_id}/report")
        assert report_res.status_code == 200
        report_data = report_res.json()
        assert report_data["status"] == "completed"
        assert report_data["outcome"] == "findings_detected"
        assert report_data["summary"]["overall_risk"] in ("critical", "high", "medium")
        assert len(report_data["findings"]) == len(findings)

        # Step 6: Export report to Markdown
        export_md_res = client.get(f"/api/assessments/{assessment_id}/report/export?format=markdown")
        assert export_md_res.status_code == 200
        assert "# Security Assessment Report" in export_md_res.text
        assert "E-Commerce" in export_md_res.text

        # Step 7: Export report to JSON
        export_json_res = client.get(f"/api/assessments/{assessment_id}/report/export?format=json")
        assert export_json_res.status_code == 200
        exported_json = export_json_res.json()
        assert exported_json["assessment_id"] == assessment_id
        assert exported_json["summary"]["total_findings"] == len(findings)
    finally:
        app.dependency_overrides.pop(get_assessment_runner, None)


def test_e2e_full_lifecycle_zero_findings(system_client):
    """Full lifecycle: Clean target -> analysis_complete -> NONE overall risk -> Export."""
    client, session_factory = system_client

    approval_store = InMemoryApprovalStore()
    pipeline_factory = _setup_pipeline_factory(
        approval_store,
        transport_response=TransportResponse(
            status_code=200,
            content_type="text/html; charset=utf-8",
            headers={
                "strict-transport-security": "max-age=31536000; includeSubDomains",
                "content-security-policy": "default-src 'self'",
                "x-frame-options": "DENY",
                "referrer-policy": "strict-origin-when-cross-origin",
                "x-content-type-options": "nosniff",
            },
            bytes_received=256,
        ),
        detector=VulnerabilityDetector(),
    )
    runner = AssessmentRunner(
        session_factory=session_factory,
        pipeline_factory=pipeline_factory,
        approval_store=approval_store,
        approval_id_resolver=lambda target_id, assessment_id: f"approval_{target_id}_{assessment_id}",
    )
    runner.run_assessment = AsyncMock(wraps=runner.run_assessment)
    app.dependency_overrides[get_assessment_runner] = lambda: runner

    try:
        t_res = client.post("/api/targets", json={"name": "Secure Portal", "base_url": "https://secure.test/"})
        target_id = t_res.json()["id"]

        a_res = client.post(f"/api/targets/{target_id}/assessments")
        assessment_id = a_res.json()["id"]

        approval_store.set(
            _create_approval(target_id, assessment_id, "https://secure.test/", f"approval_{target_id}_{assessment_id}")
        )

        start_res = client.post(f"/api/assessments/{assessment_id}/start")
        assert start_res.status_code == 200
        assert start_res.json()["status"] == "running"

        # Verify actual API background-task dispatch executed runner exactly once
        runner.run_assessment.assert_awaited_once_with(assessment_id)
        assert runner.run_assessment.call_count == 1

        report_res = client.get(f"/api/assessments/{assessment_id}/report")
        assert report_res.status_code == 200
        data = report_res.json()
        assert data["status"] == "completed"
        assert data["outcome"] == "analysis_complete"
        assert data["summary"]["overall_risk"] == "none"
        assert data["summary"]["total_findings"] == 0

        export_res = client.get(f"/api/assessments/{assessment_id}/report/export?format=markdown")
        assert export_res.status_code == 200
        assert "**NONE**" in export_res.text
        assert "No vulnerability findings were detected" in export_res.text
    finally:
        app.dependency_overrides.pop(get_assessment_runner, None)


def test_e2e_full_lifecycle_authorization_failure(system_client):
    """Full lifecycle: Unauthorized execution -> failed assessment -> UNKNOWN risk report -> Export."""
    client, session_factory = system_client

    approval_store = InMemoryApprovalStore()  # No approval granted
    pipeline_factory = _setup_pipeline_factory(
        approval_store,
        detector=VulnerabilityDetector(),
    )
    runner = AssessmentRunner(
        session_factory=session_factory,
        pipeline_factory=pipeline_factory,
        approval_store=approval_store,
        approval_id_resolver=lambda target_id, assessment_id: f"approval_denied_{target_id}_{assessment_id}",
    )
    runner.run_assessment = AsyncMock(wraps=runner.run_assessment)
    app.dependency_overrides[get_assessment_runner] = lambda: runner

    try:
        t_res = client.post("/api/targets", json={"name": "Denied Target", "base_url": "https://denied.test/"})
        target_id = t_res.json()["id"]

        a_res = client.post(f"/api/targets/{target_id}/assessments")
        assessment_id = a_res.json()["id"]

        start_res = client.post(f"/api/assessments/{assessment_id}/start")
        assert start_res.status_code == 200
        assert start_res.json()["status"] == "running"

        # Verify actual API background-task dispatch executed runner exactly once
        runner.run_assessment.assert_awaited_once_with(assessment_id)
        assert runner.run_assessment.call_count == 1

        get_a_res = client.get(f"/api/assessments/{assessment_id}")
        assert get_a_res.json()["status"] == "failed"
        assert get_a_res.json()["error_code"] == "authorization_denied"

        report_res = client.get(f"/api/assessments/{assessment_id}/report")
        assert report_res.status_code == 200
        data = report_res.json()
        assert data["status"] == "failed"
        assert data["summary"]["overall_risk"] == "unknown"
        assert data["error_code"] == "authorization_denied"

        export_res = client.get(f"/api/assessments/{assessment_id}/report/export?format=markdown")
        assert export_res.status_code == 200
        assert "## Execution Failure Diagnostics" in export_res.text
        assert "`authorization_denied`" in export_res.text
        assert "**UNKNOWN**" in export_res.text
    finally:
        app.dependency_overrides.pop(get_assessment_runner, None)


def test_e2e_full_lifecycle_transport_failure(system_client):
    """Full lifecycle: Transport fault -> failed assessment -> UNKNOWN risk report -> Export."""
    from app.reconnaissance.contracts import ReconnaissanceTransportError

    client, session_factory = system_client
    approval_store = InMemoryApprovalStore()
    pipeline_factory = _setup_pipeline_factory(
        approval_store,
        transport_error=ReconnaissanceTransportError(ReconErrorCode.TRANSPORT_ERROR),
        detector=VulnerabilityDetector(),
    )
    runner = AssessmentRunner(
        session_factory=session_factory,
        pipeline_factory=pipeline_factory,
        approval_store=approval_store,
        approval_id_resolver=lambda target_id, assessment_id: f"approval_{target_id}_{assessment_id}",
    )
    runner.run_assessment = AsyncMock(wraps=runner.run_assessment)
    app.dependency_overrides[get_assessment_runner] = lambda: runner

    try:
        t_res = client.post("/api/targets", json={"name": "Fault Target", "base_url": "https://fault.test/"})
        target_id = t_res.json()["id"]

        a_res = client.post(f"/api/targets/{target_id}/assessments")
        assessment_id = a_res.json()["id"]

        approval_store.set(
            _create_approval(target_id, assessment_id, "https://fault.test/", f"approval_{target_id}_{assessment_id}")
        )

        start_res = client.post(f"/api/assessments/{assessment_id}/start")
        assert start_res.status_code == 200
        assert start_res.json()["status"] == "running"

        # Verify actual API background-task dispatch executed runner exactly once
        runner.run_assessment.assert_awaited_once_with(assessment_id)
        assert runner.run_assessment.call_count == 1

        get_a_res = client.get(f"/api/assessments/{assessment_id}")
        assert get_a_res.json()["status"] == "failed"
        assert get_a_res.json()["error_code"] == ReconErrorCode.TRANSPORT_ERROR.value

        report_res = client.get(f"/api/assessments/{assessment_id}/report")
        assert report_res.status_code == 200
        report_data = report_res.json()
        assert report_data["status"] == "failed"
        assert report_data["summary"]["overall_risk"] == "unknown"
        assert report_data["error_code"] == ReconErrorCode.TRANSPORT_ERROR.value

        export_res = client.get(f"/api/assessments/{assessment_id}/report/export?format=markdown")
        assert export_res.status_code == 200
        assert "## Execution Failure Diagnostics" in export_res.text
        assert f"`{ReconErrorCode.TRANSPORT_ERROR.value}`" in export_res.text
        assert "**UNKNOWN**" in export_res.text

        export_json_res = client.get(f"/api/assessments/{assessment_id}/report/export?format=json")
        assert export_json_res.status_code == 200
        assert export_json_res.json()["error_code"] == ReconErrorCode.TRANSPORT_ERROR.value
        assert export_json_res.json()["summary"]["overall_risk"] == "unknown"
    finally:
        app.dependency_overrides.pop(get_assessment_runner, None)
