"""PDF exporter: renders an AssessmentReport into a professional, multi-page PDF.

The PDF reuses the exact data of the structured report. It invents no findings,
no evidence, and no CVSS values, and it produces no single numerical security
score: overall security is described only in terms of the checks that were
performed. Confirmed observations are kept visibly distinct from the
scenario-based CVSS estimates.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    BaseDocTemplate,
    Flowable,
    Frame,
    HRFlowable,
    KeepTogether,
    PageTemplate,
    Paragraph,
    Preformatted,
    Spacer,
    Table,
    TableStyle,
)
from reportlab.pdfgen import canvas as canvas_module

from .contracts import AssessmentReport, FindingClassification, ReportFinding
from .explanations import plain_explanation

# Brand palette (kept close to the dashboard theme).
_INK = colors.HexColor("#17243a")
_NAVY = colors.HexColor("#13203a")
_ACCENT = colors.HexColor("#2f57cf")
_SOFT = colors.HexColor("#55647b")
_LINE = colors.HexColor("#d5deec")
_PLANE = colors.HexColor("#f2f5fb")

_SEVERITY_COLORS: dict[str, colors.Color] = {
    "critical": colors.HexColor("#7c1a0d"),
    "high": colors.HexColor("#96301f"),
    "medium": colors.HexColor("#735000"),
    "low": colors.HexColor("#2a49a8"),
    "informational": colors.HexColor("#4a586b"),
}
_CLASS_COLORS: dict[str, colors.Color] = {
    "confirmed": colors.HexColor("#96301f"),
    "potential": colors.HexColor("#735000"),
    "inconclusive": colors.HexColor("#4a586b"),
}


def _esc(text: Any) -> str:
    """Escape text for a ReportLab paragraph and turn newlines into line breaks."""
    if text is None:
        return ""
    s = str(text).replace("\r\n", "\n").replace("\r", "\n")
    return escape(s).replace("\n", "<br/>")


class _NumberedCanvas(canvas_module.Canvas):
    """Canvas that prints 'Page X of Y' once the total page count is known."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._saved_states: list[dict[str, Any]] = []

    def showPage(self) -> None:  # noqa: N802 (ReportLab API)
        self._saved_states.append(dict(self.__dict__))
        self._startPage()

    def save(self) -> None:
        total = len(self._saved_states)
        for state in self._saved_states:
            self.__dict__.update(state)
            self._draw_footer(total)
            super().showPage()
        super().save()

    def _draw_footer(self, total: int) -> None:
        self.saveState()
        self.setStrokeColor(_LINE)
        self.setLineWidth(0.5)
        self.line(18 * mm, 14 * mm, A4[0] - 18 * mm, 14 * mm)
        self.setFont("Helvetica", 7.5)
        self.setFillColor(_SOFT)
        self.drawString(
            18 * mm,
            10 * mm,
            "Sentinel - Intelligent Web Security | Confidential security assessment",
        )
        self.drawRightString(
            A4[0] - 18 * mm, 10 * mm, f"Page {self._pageNumber} of {total}"
        )
        self.restoreState()


class _BrandHeader(Flowable):
    """The branded title block drawn at the very top of the first page."""

    def __init__(self, width: float, risk_label: str) -> None:
        super().__init__()
        self.width = width
        self.height = 26 * mm
        self._risk = risk_label

    def draw(self) -> None:
        c = self.canv
        c.saveState()
        c.setFillColor(_NAVY)
        c.roundRect(0, 0, self.width, self.height, 3 * mm, fill=1, stroke=0)
        # Brand mark.
        c.setFillColor(_ACCENT)
        c.roundRect(5 * mm, 8 * mm, 10 * mm, 10 * mm, 2 * mm, fill=1, stroke=0)
        c.setFillColor(colors.white)
        c.setFont("Helvetica-Bold", 13)
        c.drawCentredString(10 * mm, 10.6 * mm, "S")
        c.setFont("Helvetica-Bold", 15)
        c.drawString(19 * mm, 15 * mm, "Sentinel Security Assessment Report")
        c.setFont("Helvetica", 9)
        c.setFillColor(colors.HexColor("#a9b8d3"))
        c.drawString(19 * mm, 9.5 * mm, "Intelligent Web Security")
        c.setFont("Helvetica-Bold", 9)
        c.setFillColor(colors.white)
        c.drawRightString(self.width - 5 * mm, 11 * mm, self._risk)
        c.restoreState()


def _styles() -> dict[str, ParagraphStyle]:
    base = getSampleStyleSheet()
    body = ParagraphStyle(
        "Body", parent=base["BodyText"], fontName="Helvetica", fontSize=9.5,
        leading=13.5, textColor=_INK, spaceAfter=4, alignment=TA_LEFT,
    )
    return {
        "body": body,
        "small": ParagraphStyle(
            "Small", parent=body, fontSize=8, leading=11, textColor=_SOFT,
        ),
        "h1": ParagraphStyle(
            "H1", parent=body, fontName="Helvetica-Bold", fontSize=13, leading=16,
            textColor=_NAVY, spaceBefore=12, spaceAfter=6,
        ),
        "h2": ParagraphStyle(
            "H2", parent=body, fontName="Helvetica-Bold", fontSize=11, leading=14,
            textColor=_INK, spaceBefore=8, spaceAfter=3,
        ),
        "label": ParagraphStyle(
            "Label", parent=body, fontName="Helvetica-Bold", fontSize=8,
            leading=11, textColor=_SOFT,
        ),
        "mono": ParagraphStyle(
            "Mono", parent=body, fontName="Courier", fontSize=7.5, leading=10,
            textColor=_INK,
        ),
    }


def _section_number(n: int) -> str:
    return f"{n}."


class ReportPdfExporter:
    """Renders an AssessmentReport dataclass into PDF bytes."""

    @staticmethod
    def export_pdf(report: AssessmentReport) -> bytes:
        from io import BytesIO

        st = _styles()
        buffer = BytesIO()
        doc = BaseDocTemplate(
            buffer, pagesize=A4,
            leftMargin=18 * mm, rightMargin=18 * mm,
            topMargin=16 * mm, bottomMargin=20 * mm,
            title=f"Sentinel Security Assessment Report #{report.assessment_id}",
            author="Sentinel - Intelligent Web Security",
        )
        frame = Frame(
            doc.leftMargin, doc.bottomMargin, doc.width, doc.height, id="main"
        )
        doc.addPageTemplates([PageTemplate(id="all", frames=[frame])])

        story: list[Flowable] = []
        risk = report.summary.overall_risk.value.upper()
        story.append(_BrandHeader(doc.width, f"OVERALL RISK: {risk}"))
        story.append(Spacer(1, 6 * mm))

        n = _counter()

        _info_block(story, report, st)
        _mode_note(story, report, st)

        _executive_summary(story, report, st, next(n))
        _scope(story, report, st, next(n))
        _overall_security(story, report, st, next(n))
        _checks_performed(story, report, st, next(n))
        _findings(story, report, st, next(n))
        _recommendations(story, report, st, next(n))
        _not_evaluated(story, report, st, next(n))
        _limitations(story, report, st, next(n))

        doc.build(story, canvasmaker=_NumberedCanvas)
        return buffer.getvalue()


def _counter():
    i = 0
    while True:
        i += 1
        yield i


def _h1(story: list[Flowable], st: dict[str, ParagraphStyle], num: int, text: str) -> None:
    story.append(Paragraph(f"{_section_number(num)} {escape(text)}", st["h1"]))
    story.append(HRFlowable(width="100%", thickness=0.6, color=_LINE, spaceAfter=4))


def _kv_table(rows: list[tuple[str, str]], st: dict[str, ParagraphStyle], width: float) -> Table:
    data = [
        [Paragraph(escape(k), st["label"]), Paragraph(_esc(v), st["body"])]
        for k, v in rows
    ]
    t = Table(data, colWidths=[42 * mm, width - 42 * mm])
    t.setStyle(
        TableStyle(
            [
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("TOPPADDING", (0, 0), (-1, -1), 2),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    return t


def _info_block(story, report: AssessmentReport, st) -> None:
    gen = report.generated_at
    if isinstance(gen, datetime):
        gen = (gen if gen.tzinfo else gen.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)
        gen_str = gen.strftime("%Y-%m-%d %H:%M:%S UTC")
    else:
        gen_str = str(gen)
    rows = [
        ("Report ID", report.report_id),
        ("Assessment ID", str(report.assessment_id)),
        ("Target", report.target_name),
        ("Target URL", report.target_base_url),
        ("Execution mode", report.execution_mode),
    ]
    if report.lab_profile:
        rows.append(("Lab profile", report.lab_profile))
    if report.target_version:
        rows.append(("Application version", report.target_version))
    rows += [
        ("Status", report.status),
        ("Outcome", report.outcome or "none"),
        ("Generated at", gen_str),
    ]
    width = A4[0] - 36 * mm
    story.append(_kv_table(rows, st, width))
    story.append(Spacer(1, 2 * mm))


def _mode_note(story, report: AssessmentReport, st) -> None:
    _callout(story, st, report.mode_notice, _ACCENT, colors.HexColor("#eef2ff"))


def _callout(story, st, text: str, bar: colors.Color, bg: colors.Color) -> None:
    if not text:
        return
    para = Paragraph(_esc(text), st["body"])
    t = Table([[para]], colWidths=[A4[0] - 36 * mm])
    t.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), bg),
                ("LINEBEFORE", (0, 0), (0, -1), 2.5, bar),
                ("LEFTPADDING", (0, 0), (-1, -1), 8),
                ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.append(t)
    story.append(Spacer(1, 3 * mm))


def _executive_summary(story, report: AssessmentReport, st, num: int) -> None:
    _h1(story, st, num, "Executive summary")
    s = report.summary
    story.append(Paragraph(_esc(s.risk_description), st["body"]))
    story.append(Spacer(1, 2 * mm))
    cells = [
        ("Overall risk", report.summary.overall_risk.value.upper()),
        ("Confirmed", str(s.confirmed_findings)),
        ("Potential", str(s.potential_findings)),
        ("Inconclusive", str(s.inconclusive_findings)),
        ("Total recorded", str(s.total_findings)),
    ]
    header = [Paragraph(f"<b>{escape(k)}</b>", st["small"]) for k, _ in cells]
    values = [Paragraph(f"<b>{escape(v)}</b>", st["body"]) for _, v in cells]
    width = (A4[0] - 36 * mm) / len(cells)
    t = Table([header, values], colWidths=[width] * len(cells))
    t.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), _PLANE),
                ("BOX", (0, 0), (-1, -1), 0.5, _LINE),
                ("INNERGRID", (0, 0), (-1, -1), 0.5, _LINE),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.append(t)
    story.append(Spacer(1, 2 * mm))


def _scope(story, report: AssessmentReport, st, num: int) -> None:
    _h1(story, st, num, "Target and assessment scope")
    rows = [
        ("Target name", report.target_name),
        ("Target URL", report.target_base_url),
        ("Execution mode", report.execution_mode),
    ]
    if report.lab_profile:
        rows.append(("Lab profile", report.lab_profile))
    if report.target_version:
        rows.append(("Observed version", report.target_version))
    story.append(_kv_table(rows, st, A4[0] - 36 * mm))
    story.append(Spacer(1, 1 * mm))
    story.append(
        Paragraph(
            "Only the target above was assessed, and only through the checks of the "
            "active mode and profile. Nothing outside this scope was contacted.",
            st["small"],
        )
    )
    story.append(Spacer(1, 2 * mm))


def _overall_security(story, report: AssessmentReport, st, num: int) -> None:
    _h1(story, st, num, "Overall security assessment")
    risk = report.summary.overall_risk.value
    story.append(
        Paragraph(f"Overall risk level: <b>{escape(risk.upper())}</b>", st["body"])
    )
    story.append(Paragraph(_esc(report.summary.risk_description), st["body"]))
    story.append(Spacer(1, 1 * mm))
    story.append(
        Paragraph(
            "This rating reflects only the checks that were performed in this mode. It is "
            "not a complete measure of the target's security, and Sentinel does not "
            "produce a single numerical security score. Where the overall result is "
            "'unknown' or 'none', that means the performed checks did not confirm a "
            "weakness: it does not prove the target is secure.",
            st["small"],
        )
    )
    story.append(Spacer(1, 2 * mm))


def _checks_performed(story, report: AssessmentReport, st, num: int) -> None:
    _h1(story, st, num, "Checks performed")
    counts = report.summary.category_counts
    if counts:
        story.append(
            Paragraph(
                "The checks below recorded a result during this assessment "
                "(a confirmed, potential or inconclusive observation):",
                st["body"],
            )
        )
        data = [[Paragraph("<b>Check category</b>", st["small"]),
                 Paragraph("<b>Recorded results</b>", st["small"])]]
        for category, count in sorted(counts.items()):
            label = category.replace("_", " ").capitalize()
            data.append([Paragraph(escape(label), st["body"]),
                         Paragraph(str(count), st["body"])])
        t = Table(data, colWidths=[(A4[0] - 36 * mm) * 0.7, (A4[0] - 36 * mm) * 0.3])
        t.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), _PLANE),
                    ("BOX", (0, 0), (-1, -1), 0.5, _LINE),
                    ("INNERGRID", (0, 0), (-1, -1), 0.5, _LINE),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("TOPPADDING", (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                    ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ]
            )
        )
        story.append(t)
    else:
        story.append(
            Paragraph(
                "No individual check recorded a result to report here. See the "
                "'Checks not evaluated' and 'Limitations' sections for why.",
                st["body"],
            )
        )
    story.append(Spacer(1, 1 * mm))
    story.append(
        Paragraph(
            "Checks that ran and found nothing do not appear as results. A check not "
            "listed here is covered by the 'Checks not evaluated' section rather than "
            "treated as a pass.",
            st["small"],
        )
    )
    story.append(Spacer(1, 2 * mm))


def _badge_row(finding: ReportFinding, st) -> Table:
    cls = finding.classification
    sev = (
        "not rated"
        if cls == FindingClassification.INCONCLUSIVE
        else finding.severity.value
    )
    chips = [
        (f"Classification: {cls}", _CLASS_COLORS.get(cls, _SOFT)),
        (f"Severity: {sev}", _SEVERITY_COLORS.get(finding.severity.value, _SOFT)),
        (f"Confidence: {finding.confidence}", _SOFT),
    ]
    cells = []
    style_cmds = [
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
    ]
    for i, (text, color) in enumerate(chips):
        cells.append(Paragraph(f'<font color="white"><b>{escape(text)}</b></font>',
                               ParagraphStyle("chip", fontName="Helvetica", fontSize=7.5,
                                              leading=10, textColor=colors.white)))
        style_cmds.append(("BACKGROUND", (i, 0), (i, 0), color))
    width = (A4[0] - 36 * mm) / len(chips)
    t = Table([cells], colWidths=[width] * len(chips))
    t.setStyle(TableStyle(style_cmds))
    return t


def _finding_block(finding: ReportFinding, index: int, st) -> list[Flowable]:
    # The heading cluster (title through the first explanation line) is kept together so a
    # finding never starts with an orphaned heading at a page foot. The rest flows freely,
    # which lets a finding begin on the current page instead of leaving it half empty.
    pe = plain_explanation(finding.rule_id)
    head: list[Flowable] = [
        Paragraph(f"{index}. {escape(finding.title)}", st["h2"]),
        Paragraph(
            f"Rule {escape(finding.rule_id)} | {escape(finding.category)} | "
            f"{escape(finding.affected_component)}",
            st["small"],
        ),
        Spacer(1, 1 * mm),
        _badge_row(finding, st),
        Spacer(1, 1.5 * mm),
        Paragraph("What this means", st["label"]),
        Paragraph(_esc(pe.means), st["body"]),
    ]
    out: list[Flowable] = [KeepTogether(head)]
    out.append(Paragraph("What it could cause", st["label"]))
    out.append(Paragraph(_esc(pe.could_cause), st["body"]))
    out.append(Paragraph("Why it matters", st["label"]))
    out.append(Paragraph(_esc(pe.why_matters), st["body"]))
    out.append(Spacer(1, 1 * mm))

    # CVSS.
    if finding.cvss is None:
        out.append(Paragraph(f"<b>CVSS:</b> {_esc(finding.cvss_note)}", st["small"]))
    else:
        out.append(
            Paragraph(
                f"<b>CVSS 3.1 base score (scenario-based estimate):</b> "
                f"{finding.cvss.score:.1f} {escape(finding.cvss.rating)}",
                st["body"],
            )
        )
        out.append(Paragraph(f"Vector: {escape(finding.cvss.vector)}", st["mono"]))
        out.append(Paragraph(_esc(finding.cvss_note), st["small"]))
    out.append(Spacer(1, 1 * mm))

    # Evidence.
    out.append(Paragraph("Evidence", st["label"]))
    if finding.evidence_summary:
        out.append(Paragraph(_esc(finding.evidence_summary), st["body"]))
    if finding.evidence:
        raw = (
            json.dumps(finding.evidence, indent=2)
            if isinstance(finding.evidence, dict)
            else str(finding.evidence)
        )
        out.append(_evidence_box(raw, st))
    elif not finding.evidence_summary:
        out.append(Paragraph("No structured evidence was recorded for this finding.", st["small"]))
    out.append(Spacer(1, 1 * mm))

    # Remediation (not for inconclusive).
    if finding.classification != FindingClassification.INCONCLUSIVE:
        out.append(Paragraph("Recommended remediation", st["label"]))
        out.append(Paragraph(f"<b>{escape(finding.remediation.title)}</b>", st["body"]))
        out.append(Paragraph(_esc(finding.remediation.summary), st["body"]))
        out.append(
            Paragraph(f"<b>Verification:</b> {_esc(finding.remediation.verification_steps)}",
                      st["small"])
        )
        if finding.remediation.caveats:
            out.append(
                Paragraph(f"<b>Caution:</b> {_esc(finding.remediation.caveats)}", st["small"])
            )
    else:
        out.append(
            Paragraph(
                "This check was inconclusive, so no remediation is recommended: the "
                "evidence neither confirmed nor ruled out a weakness.",
                st["small"],
            )
        )
    out.append(HRFlowable(width="100%", thickness=0.4, color=_LINE, spaceBefore=4, spaceAfter=4))
    return out


def _evidence_box(raw: str, st) -> Table:
    pre = Preformatted(raw, st["mono"], maxLineLength=95)
    t = Table([[pre]], colWidths=[A4[0] - 36 * mm])
    t.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#1c2b47")),
                ("TEXTCOLOR", (0, 0), (-1, -1), colors.whitesmoke),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    # Preformatted uses its own style colour; force light text via a light mono style.
    pre.style = ParagraphStyle("monoLight", parent=st["mono"], textColor=colors.whitesmoke)
    return t


_GROUPS = [
    (FindingClassification.CONFIRMED, "Confirmed findings"),
    (FindingClassification.POTENTIAL, "Potential findings (need manual review)"),
    (FindingClassification.INCONCLUSIVE, "Inconclusive checks"),
]


def _findings(story, report: AssessmentReport, st, num: int) -> None:
    _h1(story, st, num, f"Findings ({len(report.findings)})")
    if not report.findings:
        story.append(
            Paragraph(
                "No findings were recorded. For a completed assessment this means the "
                "evaluated checks did not detect a weakness; it is not a guarantee of "
                "security. See 'Checks not evaluated'.",
                st["body"],
            )
        )
        story.append(Spacer(1, 2 * mm))
        return
    index = 0
    for classification, heading in _GROUPS:
        group = [f for f in report.findings if f.classification == classification]
        if not group:
            continue
        story.append(Paragraph(f"{escape(heading)} ({len(group)})", st["h2"]))
        for finding in group:
            index += 1
            story.extend(_finding_block(finding, index, st))
    story.append(Spacer(1, 1 * mm))


def _recommendations(story, report: AssessmentReport, st, num: int) -> None:
    _h1(story, st, num, "Recommended remediation and priorities")
    if not report.recommendations:
        story.append(
            Paragraph(
                "No remediation actions are recommended, because no confirmed or "
                "potential weakness was recorded.",
                st["body"],
            )
        )
        story.append(Spacer(1, 2 * mm))
        return
    story.append(
        Paragraph(
            "Actions are ordered by remediation priority (tier 1 is the most urgent).",
            st["small"],
        )
    )
    data = [[
        Paragraph("<b>Priority</b>", st["small"]),
        Paragraph("<b>Action</b>", st["small"]),
        Paragraph("<b>Severity</b>", st["small"]),
    ]]
    for rec in report.recommendations:
        data.append([
            Paragraph(f"Tier {rec.priority}", st["body"]),
            Paragraph(f"<b>{escape(rec.title)}</b><br/>{_esc(rec.summary)}", st["body"]),
            Paragraph(escape(rec.severity.value), st["body"]),
        ])
    width = A4[0] - 36 * mm
    t = Table(data, colWidths=[18 * mm, width - 42 * mm, 24 * mm], repeatRows=1)
    t.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), _PLANE),
                ("BOX", (0, 0), (-1, -1), 0.5, _LINE),
                ("INNERGRID", (0, 0), (-1, -1), 0.5, _LINE),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.append(t)
    story.append(Spacer(1, 2 * mm))


def _not_evaluated(story, report: AssessmentReport, st, num: int) -> None:
    _h1(story, st, num, "Checks not evaluated")
    if not report.not_evaluated:
        story.append(
            Paragraph(
                "Every check of the active mode was evaluated for this assessment.",
                st["body"],
            )
        )
        story.append(Spacer(1, 2 * mm))
        return
    story.append(
        Paragraph(
            "<b>The following were not evaluated. This does not mean the application is "
            "safe from them:</b>",
            st["body"],
        )
    )
    for item in report.not_evaluated:
        story.append(Paragraph(_esc(item), st["body"], bulletText="-"))
    story.append(Spacer(1, 2 * mm))


def _limitations(story, report: AssessmentReport, st, num: int) -> None:
    _h1(story, st, num, "Limitations and methodology")
    story.append(Paragraph("Methodology", st["label"]))
    story.append(
        Paragraph(
            "Sentinel runs a fixed set of detection rules. No machine-learning or AI "
            "model is used, and no result is generated or guessed. Assessments run in "
            "one of two clearly separated modes: a simulated mode that reads synthetic "
            "responses and contacts no real target, and a local laboratory mode that, "
            "after an explicit one-time approval, contacts only one pre-configured "
            "application on this computer. Sentinel is not a general website scanner.",
            st["body"],
        )
    )
    story.append(Paragraph("CVSS estimates", st["label"]))
    story.append(
        Paragraph(
            "CVSS 3.1 base scores shown in this report are scenario-based estimates "
            "derived from each rule's assumed vector, not measurements of the specific "
            "target. They are kept separate from the confirmed observations that are the "
            "actual evidence of a finding.",
            st["body"],
        )
    )
    story.append(Paragraph("Limitations", st["label"]))
    story.append(
        Paragraph(
            "The absence of a finding is not proof of security. Only the checks listed "
            "under 'Checks performed' were exercised, against the single target in scope. "
            "See 'Checks not evaluated' for what was out of scope for this run.",
            st["body"],
        )
    )
    story.append(Spacer(1, 2 * mm))
    _callout(
        story, st,
        "Safety advisory notice: " + report.advisory_notice,
        colors.HexColor("#735000"), colors.HexColor("#fff6df"),
    )
