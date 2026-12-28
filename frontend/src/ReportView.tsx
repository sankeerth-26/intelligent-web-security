import { useState } from 'react'
import { downloadAssessmentReportExport, type AssessmentReport, type ExportFormat } from './api'
import {
  BarList,
  ClassificationBadge,
  CvssChart,
  CvssDetails,
  HeaderMatrix,
  ModeBadge,
  RiskPill,
  SecurityCategoryCards,
  SeverityBadge,
  SeverityDonut,
  severityBars,
} from './components'
import { plainExplanation } from './content/explanations'
import {
  categoryLabel,
  checksWereEvaluated,
  errorMessage,
  failureMessage,
  formatTimestamp,
  modeLabels,
  modeOf,
  notEvaluatedMessage,
  statusLabels,
} from './format'

const exportLabels: Record<ExportFormat, string> = {
  markdown: 'Export Markdown',
  json: 'Export JSON',
  pdf: 'Download PDF',
}

export function ReportView({
  report,
  onClose,
  onDelete,
}: {
  report: AssessmentReport
  onClose?: () => void
  onDelete?: () => void
}) {
  const [exporting, setExporting] = useState<ExportFormat | null>(null)
  const [exportError, setExportError] = useState('')
  const { summary } = report
  const mode = modeOf(report)

  async function handleExport(format: ExportFormat) {
    setExporting(format)
    setExportError('')
    let downloadUrl: string | null = null
    try {
      const { blob, filename } = await downloadAssessmentReportExport(report.assessment_id, format)
      downloadUrl = window.URL.createObjectURL(blob)
      const link = document.createElement('a')
      link.href = downloadUrl
      link.download = filename
      document.body.appendChild(link)
      link.click()
      document.body.removeChild(link)
      const urlToRevoke = downloadUrl
      window.setTimeout(() => window.URL.revokeObjectURL(urlToRevoke), 500)
    } catch (err) {
      if (downloadUrl) window.URL.revokeObjectURL(downloadUrl)
      setExportError(errorMessage(err))
    } finally {
      setExporting(null)
    }
  }

  return (
    <div
      className="report-container"
      role="region"
      aria-label={`Report for Assessment #${report.assessment_id}`}
    >
      <div className="report-header">
        <div className="report-title-group">
          <h4>Security Assessment Report</h4>
          <RiskPill risk={summary.overall_risk} />
          <ModeBadge item={report} />
        </div>
        <div className="report-actions">
          {(['pdf', 'markdown', 'json'] as const).map((format) => (
            <button
              key={format}
              className={`button button--export ${format === 'pdf' ? 'button--primary' : 'button--quiet'}`}
              onClick={() => void handleExport(format)}
              disabled={exporting !== null}
            >
              {exporting === format ? 'Preparing…' : exportLabels[format]}
            </button>
          ))}
          {onDelete && (
            <button className="button button--export button--danger" onClick={onDelete}>
              Delete assessment
            </button>
          )}
          {onClose && (
            <button className="text-button" onClick={onClose}>
              Close
            </button>
          )}
        </div>
      </div>

      {exportError && (
        <p className="notice notice--error" role="alert">
          {exportError}
        </p>
      )}

      <p className={`notice notice--${mode}`} role="note">
        {mode === 'unknown'
          ? 'It is not known how these results were produced. Do not rely on them.'
          : report.mode_notice}
      </p>

      <dl className="report-facts">
        <div>
          <dt>Target</dt>
          <dd>{report.target_name}</dd>
        </div>
        <div>
          <dt>URL</dt>
          <dd>{report.target_base_url}</dd>
        </div>
        <div>
          <dt>Assessment status</dt>
          <dd>{statusLabels[report.status]}</dd>
        </div>
        <div>
          <dt>Mode</dt>
          <dd>{modeLabels[mode]}</dd>
        </div>
        {report.target_version && (
          <div>
            <dt>Application version</dt>
            <dd>{report.target_version}</dd>
          </div>
        )}
        {report.lab_profile && (
          <div>
            <dt>Lab profile</dt>
            <dd>{report.lab_profile}</dd>
          </div>
        )}
        <div>
          <dt>Generated</dt>
          <dd>{formatTimestamp(report.generated_at)}</dd>
        </div>
      </dl>

      {report.status === 'failed' && (
        <p className="notice notice--failure" role="note">
          {failureMessage(report)}
        </p>
      )}
      {report.status === 'completed' && !checksWereEvaluated(report) && (
        <p className="notice notice--warning" role="note">
          {notEvaluatedMessage(report)}
        </p>
      )}

      <p className="report-desc">{summary.risk_description}</p>

      {report.not_evaluated?.length > 0 && (
        <div className="notice notice--warning notice--list" role="note">
          <strong>Not evaluated. This does not mean that the application is safe:</strong>
          <ul>
            {report.not_evaluated.map((check) => (
              <li key={check}>{check}</li>
            ))}
          </ul>
        </div>
      )}

      {report.status === 'completed' && (
        <>
          <section className="report-section report-overview" aria-label="Security overview">
            <h4>Security overview</h4>
            <div className="report-overview__grid">
              <SeverityDonut report={report} />
              <dl className="report-overview__facts">
                <div>
                  <dt>Overall risk</dt>
                  <dd className={`risk-text risk-text--${summary.overall_risk}`}>
                    {summary.overall_risk}
                  </dd>
                </div>
                <div>
                  <dt>Total findings</dt>
                  <dd>{summary.total_findings}</dd>
                </div>
                <div>
                  <dt>Execution mode</dt>
                  <dd>{modeLabels[mode]}</dd>
                </div>
                <div>
                  <dt>Assessed target</dt>
                  <dd>{report.target_name}</dd>
                </div>
                <div>
                  <dt>Completion status</dt>
                  <dd>{statusLabels[report.status]}</dd>
                </div>
              </dl>
            </div>
          </section>

          <section className="report-section" aria-label="Security categories">
            <h4>Security categories</h4>
            <p className="field-hint">
              Each card reflects this assessment only. A check with no finding in its evaluated scope
              is never reported as passed; unevaluated checks are shown as Not evaluated.
            </p>
            <SecurityCategoryCards report={report} />
          </section>

          <section className="report-section" aria-label="HTTP security headers">
            <h4>HTTP security headers</h4>
            <p className="field-hint">
              Present, missing or ineffective only where the evidence supports it; otherwise Not
              evaluated.
            </p>
            <HeaderMatrix report={report} />
          </section>

          <section className="report-section" aria-label="CVSS base scores">
            <h4>CVSS base scores</h4>
            <p className="field-hint">
              Standard CVSS 3.1 scale (0.0–10.0). CVSS rating is distinct from the Sentinel severity
              shown on each finding.
            </p>
            <CvssChart report={report} />
          </section>
        </>
      )}

      {report.summary.category_counts &&
        Object.keys(report.summary.category_counts).length > 0 && (
          <section className="report-section" aria-label="Checks performed">
            <h4>Checks performed</h4>
            <p className="field-hint">
              Checks that recorded a result during this assessment. Checks that are not listed
              here were not evaluated rather than passed — see the limitations below.
            </p>
            <ul className="checks-performed">
              {Object.entries(report.summary.category_counts).map(([category, count]) => (
                <li key={category}>
                  <span>{categoryLabel(category)}</span>
                  <span className="checks-performed__count">
                    {count} recorded {count === 1 ? 'result' : 'results'}
                  </span>
                </li>
              ))}
            </ul>
          </section>
        )}

      {/* Zero counts would look like a clean result if no check was evaluated. */}
      {(checksWereEvaluated(report) || report.findings.length > 0) && (
        <div className="report-metrics">
          {[
            { label: 'Confirmed', value: summary.confirmed_findings },
            { label: 'Potential', value: summary.potential_findings },
            { label: 'Inconclusive', value: summary.inconclusive_findings },
          ].map(({ label, value }) => (
            <div className="report-metric-card" key={label}>
              <div className="report-metric-card__value">{value}</div>
              <div className="report-metric-card__label">{label}</div>
            </div>
          ))}
        </div>
      )}

      {summary.confirmed_findings > 0 && (
        <>
          <h4>Confirmed findings by severity</h4>
          <BarList
            label="Confirmed findings by severity"
            bars={severityBars(summary.severity_counts)}
          />
        </>
      )}

      {report.findings.length > 0 && (
        <>
          <h4>Findings and checks ({report.findings.length})</h4>
          <ul className="report-findings-list">
            {report.findings.map((finding) => (
              <li key={finding.id} className="report-finding-card">
                <div className="report-finding-card__header">
                  <h5 className="report-finding-card__title">{finding.title}</h5>
                  <div className="report-finding-card__meta">
                    <ClassificationBadge value={finding.classification} />
                    <span className="field-hint">Sentinel severity</span>
                    <SeverityBadge
                      severity={finding.severity}
                      classification={finding.classification}
                    />
                  </div>
                </div>
                <p className="field-hint">
                  {categoryLabel(finding.category)} · <code>{finding.affected_component}</code> · Rule{' '}
                  <code>{finding.rule_id}</code> · {finding.confidence} confidence
                </p>
                {(() => {
                  const exp = plainExplanation(finding.rule_id)
                  return (
                    <div className="plain-explanation">
                      <p>
                        <strong>What this means:</strong> {exp.means}
                      </p>
                      <p>
                        <strong>What it could cause:</strong> {exp.couldCause}
                      </p>
                      <p>
                        <strong>Why it matters:</strong> {exp.whyMatters}
                      </p>
                    </div>
                  )
                })()}
                {finding.evidence_summary && (
                  <p className="report-finding-card__evidence">
                    <strong>Evidence:</strong> {finding.evidence_summary}
                  </p>
                )}
                <div className="report-cvss" role="group" aria-label="CVSS 3.1 base score">
                  <span className="field-hint">CVSS 3.1 base score</span>
                  <CvssDetails item={finding} />
                </div>
                {finding.classification === 'inconclusive' ? (
                  <p className="field-hint">
                    The evidence was missing or contradictory, so this check neither found nor ruled
                    out a weakness.
                  </p>
                ) : (
                  <div className="report-remediation-box">
                    <h5>Action: {finding.remediation.title}</h5>
                    <p>{finding.remediation.summary}</p>
                    <p className="field-hint">
                      <strong>Verification:</strong> {finding.remediation.verification_steps}
                    </p>
                    {finding.remediation.caveats && (
                      <p className="report-caveats">
                        <strong>Caution:</strong> {finding.remediation.caveats}
                      </p>
                    )}
                  </div>
                )}
                {finding.evidence && (
                  <details className="evidence">
                    <summary>Evidence</summary>
                    <pre>{JSON.stringify(finding.evidence, null, 2)}</pre>
                  </details>
                )}
              </li>
            ))}
          </ul>
        </>
      )}

      {report.recommendations.length > 0 && (
        <div className="report-recommendations-section">
          <h4>Remediation plan ({report.recommendations.length})</h4>
          <ul className="report-recommendations-list">
            {report.recommendations.map((item) => (
              <li key={item.reference} className="report-finding-card">
                <div className="report-finding-card__header">
                  <h5 className="report-finding-card__title">{item.title}</h5>
                  <div className="report-finding-card__meta">
                    <span className="field-hint">Sentinel severity</span>
                    <SeverityBadge severity={item.severity} />
                  </div>
                </div>
                <p className="field-hint">{item.summary}</p>
                {item.configuration_example && (
                  <div className="report-remediation-box">
                    <h5>Recommended configuration</h5>
                    <pre>{item.configuration_example}</pre>
                  </div>
                )}
                <p className="field-hint">
                  <strong>Verification:</strong> {item.verification_steps}
                </p>
                {item.caveats && (
                  <p className="field-hint">
                    <strong>Caution:</strong> {item.caveats}
                  </p>
                )}
              </li>
            ))}
          </ul>
        </div>
      )}

      <div className="advisory-notice-box" role="note">
        <strong>Safety Advisory Notice:</strong>
        {report.advisory_notice}
      </div>
    </div>
  )
}
