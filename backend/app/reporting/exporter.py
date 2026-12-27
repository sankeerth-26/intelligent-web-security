"""Stage 2H report exporter: formats AssessmentReport into Markdown and JSON."""

from __future__ import annotations

from dataclasses import asdict
from datetime import datetime, timezone
import json
import re
from typing import Any

from .contracts import (
    HUMAN_VERIFICATION_ADVISORY,
    AssessmentReport,
    FindingClassification,
    OverallRiskLevel,
    SeverityLevel,
    checks_were_evaluated,
    unevaluated_cause,
)

# Failures with a specific cause. Any other error code is a general failure.
_FAILURE_LABELS: dict[str | None, tuple[str, str]] = {
    None: (
        "Marked as Failed",
        "This assessment was marked as failed before it recorded a result.",
    ),
    "authorization_denied": (
        "Authorization Denied",
        "No valid approval covers this target, so nothing was assessed",
    ),
    "scope_denied": (
        "Outside Approved Scope",
        "The target URL is outside the approved scope, so nothing was assessed",
    ),
    "interrupted": (
        "Assessment Interrupted",
        "The backend stopped before this assessment finished",
    ),
    "authorization_expired": (
        "Authorization Expired",
        "The approval ended during the run, so the remaining requests were not sent",
    ),
    "cancelled": (
        "Assessment Cancelled",
        "The run was stopped, so the remaining requests were not sent",
    ),
    "lab_unreachable": (
        "Lab Application Unreachable",
        "The local application did not answer correctly or in time",
    ),
    "target_not_recognized": (
        "Lab Application Not Recognized",
        "The configured address did not answer like the expected application",
    ),
}
_GENERAL_FAILURE = ("Assessment Failed", "This assessment terminated with an error")


def _sanitize_single_line(text: Any) -> str:
    """Flatten newlines and carriage returns into spaces and trim whitespace."""
    if text is None:
        return ""
    s = str(text).strip()
    return re.sub(r"[\r\n]+", " ", s)


def _format_inline_code(text: Any, in_table: bool = False) -> str:
    """Format text as a secure Markdown inline code span, protecting against embedded backticks."""
    if text is None:
        return "—"
    s = _sanitize_single_line(text)
    if not s:
        return "—"
    # Neutralize HTML characters even inside code spans
    s = s.replace("<", "&lt;").replace(">", "&gt;")
    if in_table:
        s = s.replace("|", "\\|")
    backtick_runs = re.findall(r"`+", s)
    max_run = max((len(run) for run in backtick_runs), default=0)
    delim = "`" * (max_run + 1 if max_run > 0 else 1)
    if s.startswith("`") or s.endswith("`") or len(delim) > 1:
        return f"{delim} {s} {delim}"
    return f"{delim}{s}{delim}"


def _escape_md_inline(text: Any) -> str:
    """Escape text for safe inclusion inline in headings, bold labels, and list item titles.

    Prevents newline injection, HTML tag execution, Markdown link creation, and formatting breakouts.
    """
    if text is None:
        return ""
    s = _sanitize_single_line(text)
    s = s.replace("\\", "\\\\")
    s = s.replace("<", "&lt;").replace(">", "&gt;")
    s = s.replace("[", "\\[").replace("]", "\\]")
    s = s.replace("`", "\\`").replace("*", "\\*").replace("_", "\\_")
    s = s.replace("#", "\\#").replace("|", "\\|").replace("~", "\\~")
    return s


def _escape_md_block_text(text: Any) -> str:
    """Escape multi-line descriptive text (summaries, caveats, verification steps).

    Prevents HTML execution, Markdown link creation, bold/italic formatting injection,
    and block-level Markdown injections (headings, lists, quotes, rules) while preserving
    readable multiline text.
    """
    if text is None:
        return ""
    s = str(text).replace("\r\n", "\n").replace("\r", "\n")
    s = s.replace("\\", "\\\\")
    s = s.replace("<", "&lt;").replace(">", "&gt;")
    s = s.replace("[", "\\[").replace("]", "\\]")
    s = s.replace("`", "\\`")
    s = s.replace("*", "\\*").replace("_", "\\_")

    lines: list[str] = []
    for line in s.split("\n"):
        stripped = line.lstrip()
        leading_ws = line[:len(line) - len(stripped)]
        if stripped.startswith("#"):
            line = f"{leading_ws}\\{stripped}"
        elif stripped.startswith(">"):
            line = f"{leading_ws}\\{stripped}"
        elif re.match(r"^[-+]\s", stripped):
            line = f"{leading_ws}\\{stripped}"
        elif stripped in ("---", "==="):
            line = f"{leading_ws}\\{stripped}"
        elif re.match(r"^\d+([.)])\s+", stripped):
            numbered_line = re.sub(
                r"^(\d+)([.)])(\s+)",
                r"\1\\\2\3",
                stripped,
            )
            line = leading_ws + numbered_line

        lines.append(line)
    return "\n".join(lines)


def _escape_md_table_cell(text: Any, as_code: bool = False) -> str:
    """Escape text for safe inclusion within a Markdown table cell."""
    if text is None:
        return "—"
    if as_code:
        return _format_inline_code(text, in_table=True)
    s = _sanitize_single_line(text)
    if not s:
        return "—"
    s = s.replace("\\", "\\\\").replace("<", "&lt;").replace(">", "&gt;").replace("[", "\\[").replace("]", "\\]")
    s = s.replace("|", "\\|")
    return s


def _fence_code(code: str, lang: str = "") -> str:
    """Safely fence a code block, choosing a fence delimiter strictly longer than any backtick sequence."""
    clean = str(code).strip() if code else ""
    backtick_runs = re.findall(r"`+", clean)
    max_run = max((len(run) for run in backtick_runs), default=0)
    fence_len = max(3, max_run + 1)
    fence = "`" * fence_len
    return f"{fence}{lang}\n{clean}\n{fence}"


class ReportExporter:
    """Exports an AssessmentReport dataclass into structured Markdown or canonical JSON."""

    @staticmethod
    def export_markdown(report: AssessmentReport) -> str:
        """Render a publication-ready, secure Markdown document from an AssessmentReport."""
        lines: list[str] = []

        # Document Header
        lines.append("# Security Assessment Report")
        lines.append("")
        lines.append(f"> **{_escape_md_inline(report.mode_notice)}**")
        lines.append("")
        lines.append(f"> **SAFETY ADVISORY NOTICE**")
        lines.append(f"> {_escape_md_block_text(report.advisory_notice)}")
        lines.append("")

        # Metadata Table
        if isinstance(report.generated_at, datetime):
            gen_dt = report.generated_at
            if gen_dt.tzinfo is None:
                gen_dt = gen_dt.replace(tzinfo=timezone.utc)
            else:
                gen_dt = gen_dt.astimezone(timezone.utc)
            gen_time = gen_dt.strftime("%Y-%m-%d %H:%M:%S UTC")
        else:
            gen_time = str(report.generated_at)

        lines.append("## Assessment Metadata")
        lines.append("")
        lines.append("| Property | Value |")
        lines.append("| :--- | :--- |")
        lines.append(f"| **Report ID** | {_escape_md_table_cell(report.report_id, as_code=True)} |")
        lines.append(f"| **Assessment ID** | {_escape_md_table_cell(report.assessment_id, as_code=True)} |")
        lines.append(f"| **Target Name** | {_escape_md_table_cell(report.target_name, as_code=True)} |")
        lines.append(f"| **Target URL** | {_escape_md_table_cell(report.target_base_url, as_code=True)} |")
        lines.append(f"| **Execution Mode** | {_escape_md_table_cell(report.execution_mode, as_code=True)} |")
        if report.lab_profile:
            lines.append(f"| **Lab Profile** | {_escape_md_table_cell(report.lab_profile, as_code=True)} |")
        if report.target_version:
            lines.append(f"| **Application Version** | {_escape_md_table_cell(report.target_version, as_code=True)} |")
        for check in report.not_evaluated:
            lines.append(f"| **Not Evaluated** | {_escape_md_table_cell(check)} |")
        lines.append(f"| **Execution Status** | {_escape_md_table_cell(report.status, as_code=True)} |")
        lines.append(f"| **Outcome** | {_escape_md_table_cell(report.outcome or 'none', as_code=True)} |")
        if report.error_code:
            lines.append(f"| **Error Code** | {_escape_md_table_cell(report.error_code, as_code=True)} |")
        lines.append(f"| **Generated At** | {gen_time} |")
        lines.append("")

        # Failure Diagnostics Section (when status is failed or outcome is failure)
        if report.status == "failed" or report.outcome in ("execution_failed", "execution_timed_out"):
            lines.append("## Execution Failure Diagnostics")
            lines.append("")
            lines.append("> [!WARNING]")
            label, cause = _FAILURE_LABELS.get(report.error_code or None, _GENERAL_FAILURE)
            if report.error_code:
                cause = f"{cause} ({_format_inline_code(report.error_code)})."
            lines.append(f"> **{label}**: {cause}")
            lines.append("> Automated security observations could not be reliably collected or evaluated.")
            lines.append(f"> Overall risk is conservatively classified as **{report.summary.overall_risk.upper()}**.")
            lines.append("")

        checks_missing = report.status == "completed" and not checks_were_evaluated(
            report.status, report.outcome
        )
        if checks_missing:
            lines.append("## No Security Checks Evaluated")
            lines.append("")
            lines.append("> [!WARNING]")
            lines.append(f"> {unevaluated_cause(report.outcome)}")
            lines.append("> Do not read it as a clean assessment.")
            lines.append("")

        # Executive Risk Summary
        lines.append("## Executive Risk Summary")
        lines.append("")
        lines.append(f"- **Overall Risk Level**: **{report.summary.overall_risk.upper()}**")
        lines.append(f"- **Risk Description**: {_escape_md_block_text(report.summary.risk_description)}")
        lines.append("")

        # Severity Breakdown Table
        lines.append("### Finding Classification")
        lines.append("")
        lines.append("| Classification | Count |")
        lines.append("| :--- | :--- |")
        lines.append(f"| Confirmed | {report.summary.confirmed_findings} |")
        lines.append(f"| Potential (needs review) | {report.summary.potential_findings} |")
        lines.append(f"| Inconclusive (not a finding of weakness) | {report.summary.inconclusive_findings} |")
        lines.append(f"| **Total Recorded** | **{report.summary.total_findings}** |")
        lines.append("")
        lines.append("### Confirmed Finding Severity Breakdown")
        lines.append("")
        lines.append("| Severity Level | Count |")
        lines.append("| :--- | :--- |")
        lines.append(f"| Critical | {report.summary.severity_counts.get('critical', 0)} |")
        lines.append(f"| High | {report.summary.severity_counts.get('high', 0)} |")
        lines.append(f"| Medium | {report.summary.severity_counts.get('medium', 0)} |")
        lines.append(f"| Low | {report.summary.severity_counts.get('low', 0)} |")
        lines.append(f"| Informational | {report.summary.severity_counts.get('informational', 0)} |")
        lines.append(f"| **Total Confirmed** | **{report.summary.confirmed_findings}** |")
        lines.append("")

        # Findings Section
        lines.append(f"## Recorded Findings and Checks ({len(report.findings)})")
        lines.append("")
        if not report.findings:
            if checks_missing:
                lines.append("*No security checks were evaluated, so there are no results to report.*")
            elif report.status == "completed":
                lines.append("*No vulnerability findings were detected for evaluated rules during this assessment.*")
            else:
                lines.append("*No findings were recorded due to incomplete assessment execution.*")
            lines.append("")
        else:
            for idx, finding in enumerate(report.findings, start=1):
                lines.append(f"### {idx}. {_escape_md_inline(finding.title)}")
                lines.append("")
                lines.append(f"- **Finding ID**: {_format_inline_code(finding.finding_id)}")
                lines.append(f"- **Rule ID**: {_format_inline_code(finding.rule_id)}")
                lines.append(f"- **Category**: {_format_inline_code(finding.category)}")
                lines.append(f"- **Classification**: {_format_inline_code(finding.classification)}")
                if finding.classification == FindingClassification.INCONCLUSIVE:
                    lines.append("- **Sentinel Severity**: not rated, because the check was inconclusive")
                else:
                    lines.append(f"- **Sentinel Severity**: {_format_inline_code(finding.severity)}")
                if finding.cvss is None:
                    lines.append(f"- **CVSS 3.1 Base Score**: {_escape_md_block_text(finding.cvss_note)}")
                else:
                    lines.append(
                        "- **CVSS 3.1 Base Score (scenario-based estimate)**: "
                        f"{finding.cvss.score:.1f} {finding.cvss.rating}"
                    )
                    lines.append(f"- **CVSS Vector**: {_format_inline_code(finding.cvss.vector)}")
                    lines.append(f"- **CVSS Note**: {_escape_md_block_text(finding.cvss_note)}")
                lines.append(f"- **Confidence**: {_format_inline_code(finding.confidence)}")
                lines.append(f"- **Affected Component**: {_format_inline_code(finding.affected_component)}")
                lines.append(f"- **Target Path**: {_format_inline_code(finding.target_path)}")
                lines.append(f"- **Observation Status**: {_format_inline_code(finding.status)}")
                lines.append("")

                if finding.evidence_summary:
                    lines.append(f"**Evidence Summary:** {_escape_md_block_text(finding.evidence_summary)}")
                    lines.append("")

                if finding.evidence:
                    lines.append("**Technical Evidence:**")
                    lines.append("")
                    evidence_str = json.dumps(finding.evidence, indent=2) if isinstance(finding.evidence, dict) else str(finding.evidence)
                    lines.append(_fence_code(evidence_str, "json"))
                    lines.append("")

                if finding.classification == FindingClassification.INCONCLUSIVE:
                    continue

                rem_title = _escape_md_inline(finding.remediation.title)
                lines.append(f"**Remediation Action ({rem_title}):**")
                lines.append("")
                lines.append(_escape_md_block_text(finding.remediation.summary))
                lines.append("")
                lines.append(f"- **Verification Steps**: {_escape_md_block_text(finding.remediation.verification_steps)}")
                if finding.remediation.caveats:
                    lines.append(f"- **Caution / Caveats**: {_escape_md_block_text(finding.remediation.caveats)}")
                lines.append("")

        # Consolidated Remediation Action Plan
        if report.recommendations:
            lines.append(f"## Consolidated Remediation Action Plan ({len(report.recommendations)})")
            lines.append("")
            for idx, rec in enumerate(report.recommendations, start=1):
                lines.append(f"### Plan Item {idx}: {_escape_md_inline(rec.title)}")
                lines.append("")
                lines.append(f"- **Reference**: {_format_inline_code(rec.reference)}")
                lines.append(f"- **Priority Tier**: {_format_inline_code(rec.priority)}")
                lines.append(f"- **Sentinel Severity**: {_format_inline_code(rec.severity)}")
                lines.append("")
                lines.append(_escape_md_block_text(rec.summary))
                lines.append("")
                if rec.configuration_example:
                    lines.append("**Recommended Configuration Example:**")
                    lines.append("")
                    lines.append(_fence_code(rec.configuration_example))
                    lines.append("")
                lines.append(f"- **Verification Procedure**: {_escape_md_block_text(rec.verification_steps)}")
                if rec.caveats:
                    lines.append(f"- **Technical Caveats**: {_escape_md_block_text(rec.caveats)}")
                lines.append("")

        # Document Footer Safety Notice
        lines.append("---")
        lines.append("")
        lines.append("> **SECURITY ADVISORY NOTICE**")
        lines.append(f"> {HUMAN_VERIFICATION_ADVISORY}")
        lines.append("")

        return "\n".join(lines)

    @staticmethod
    def export_json(report: AssessmentReport) -> str:
        """Render a canonical, schema-parity JSON string from an AssessmentReport."""
        def _serialize_value(val: Any) -> Any:
            if isinstance(val, datetime):
                if val.tzinfo is None:
                    val = val.replace(tzinfo=timezone.utc)
                else:
                    val = val.astimezone(timezone.utc)
                return val.isoformat()
            if isinstance(val, (SeverityLevel, OverallRiskLevel)):
                return val.value
            if isinstance(val, dict):
                return {k: _serialize_value(v) for k, v in val.items()}
            if isinstance(val, (list, tuple)):
                return [_serialize_value(v) for v in val]
            if hasattr(val, "__dataclass_fields__"):
                return {k: _serialize_value(v) for k, v in asdict(val).items()}
            return val

        raw_dict = asdict(report)
        normalized = _serialize_value(raw_dict)
        return json.dumps(normalized, indent=2, ensure_ascii=False)
