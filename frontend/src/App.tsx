import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react'
import {
  ApiError,
  createAssessment,
  createTarget,
  downloadAssessmentReportExport,
  getAssessmentReport,
  getAssessments,
  getHealth,
  getTargets,
  startAssessment,
  type Assessment,
  type AssessmentReport,
  type AssessmentStatus,
  type ExportFormat,
  type Target,
} from './api'

type ConnectionState = 'checking' | 'connected' | 'disconnected'

const statusLabels: Record<AssessmentStatus, string> = {
  pending: 'Pending',
  running: 'Running',
  completed: 'Completed',
  failed: 'Failed',
}

function errorMessage(error: unknown): string {
  return error instanceof ApiError
    ? error.message
    : 'Something went wrong. Please try again.'
}

function isHttpUrl(value: string): boolean {
  try {
    const url = new URL(value)
    return (url.protocol === 'http:' || url.protocol === 'https:') && Boolean(url.hostname)
  } catch {
    return false
  }
}

function formatTimestamp(value: string | null): string {
  if (!value) return '—'
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString()
}

export default function App() {
  const [connection, setConnection] = useState<ConnectionState>('checking')
  const [targets, setTargets] = useState<Target[]>([])
  const [selectedTargetId, setSelectedTargetId] = useState<number | null>(null)
  const [assessments, setAssessments] = useState<Assessment[]>([])
  const [targetsLoading, setTargetsLoading] = useState(true)
  const [assessmentsLoading, setAssessmentsLoading] = useState(false)
  const [targetSaving, setTargetSaving] = useState(false)
  const [assessmentSaving, setAssessmentSaving] = useState(false)
  const [startingAssessmentId, setStartingAssessmentId] = useState<number | null>(null)
  const [targetError, setTargetError] = useState('')
  const [targetFormError, setTargetFormError] = useState('')
  const [assessmentError, setAssessmentError] = useState('')
  const [targetSuccess, setTargetSuccess] = useState('')
  const [assessmentSuccess, setAssessmentSuccess] = useState('')
  const [name, setName] = useState('')
  const [baseUrl, setBaseUrl] = useState('')
  const [activeReport, setActiveReport] = useState<AssessmentReport | null>(null)
  const [loadingReportId, setLoadingReportId] = useState<number | null>(null)
  const [reportError, setReportError] = useState<{ assessmentId: number; message: string } | null>(null)
  const [exportingFormat, setExportingFormat] = useState<string | null>(null)
  const [exportError, setExportError] = useState<string | null>(null)
  const reportRequestSeqRef = useRef<number>(0)

  const handleToggleReport = async (assessmentId: number) => {
    if (activeReport?.assessment_id === assessmentId) {
      setActiveReport(null)
      setReportError(null)
      setExportError(null)
      return
    }
    const seq = ++reportRequestSeqRef.current
    setLoadingReportId(assessmentId)
    setReportError(null)
    setExportError(null)
    try {
      const report = await getAssessmentReport(assessmentId)
      if (seq === reportRequestSeqRef.current) {
        setActiveReport(report)
      }
    } catch (err) {
      if (seq === reportRequestSeqRef.current) {
        setReportError({ assessmentId, message: errorMessage(err) })
      }
    } finally {
      if (seq === reportRequestSeqRef.current) {
        setLoadingReportId(null)
      }
    }
  }

  const handleExportReport = async (assessmentId: number, format: ExportFormat) => {
    setExportingFormat(`${assessmentId}_${format}`)
    setExportError(null)
    let downloadUrl: string | null = null
    try {
      const { blob, filename } = await downloadAssessmentReportExport(assessmentId, format)
      downloadUrl = window.URL.createObjectURL(blob)
      const link = document.createElement('a')
      link.href = downloadUrl
      link.download = filename
      document.body.appendChild(link)
      link.click()
      document.body.removeChild(link)
      const urlToRevoke = downloadUrl
      window.setTimeout(() => {
        window.URL.revokeObjectURL(urlToRevoke)
      }, 500)
    } catch (err) {
      if (downloadUrl) {
        window.URL.revokeObjectURL(downloadUrl)
      }
      setExportError(errorMessage(err))
    } finally {
      setExportingFormat(null)
    }
  }

  const refreshTargets = useCallback(async (preferredId?: number) => {
    setTargetsLoading(true)
    setTargetError('')
    try {
      const result = await getTargets()
      setTargets(result)
      setSelectedTargetId((currentId) => {
        if (preferredId !== undefined && result.some((item) => item.id === preferredId)) {
          return preferredId
        }
        if (currentId !== null && result.some((item) => item.id === currentId)) {
          return currentId
        }
        return result[0]?.id ?? null
      })
    } catch (error) {
      setTargetError(errorMessage(error))
    } finally {
      setTargetsLoading(false)
    }
  }, [])

  useEffect(() => {
    void refreshTargets()
  }, [refreshTargets])

  useEffect(() => {
    let active = true

    async function checkBackend() {
      try {
        const payload = await getHealth()
        if (active) setConnection(payload.status === 'ok' ? 'connected' : 'disconnected')
      } catch {
        if (active) setConnection('disconnected')
      }
    }

    void checkBackend()
    const intervalId = window.setInterval(checkBackend, 5000)
    return () => {
      active = false
      window.clearInterval(intervalId)
    }
  }, [])

  useEffect(() => {
    setActiveReport(null)
    setReportError(null)
    setExportError(null)
    if (selectedTargetId === null) {
      setAssessments([])
      setAssessmentsLoading(false)
      setAssessmentError('')
      return
    }

    let active = true
    setAssessments([])
    setAssessmentsLoading(true)
    setAssessmentError('')
    setAssessmentSuccess('')

    getAssessments(selectedTargetId)
      .then((result) => {
        if (active) setAssessments(result)
      })
      .catch((error: unknown) => {
        if (active) setAssessmentError(errorMessage(error))
      })
      .finally(() => {
        if (active) setAssessmentsLoading(false)
      })

    return () => {
      active = false
    }
  }, [selectedTargetId])

  async function handleCreateTarget(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setTargetFormError('')
    setTargetSuccess('')

    const trimmedName = name.trim()
    const trimmedUrl = baseUrl.trim()
    if (!trimmedName || trimmedName.length > 160) {
      setTargetFormError('Enter a name between 1 and 160 characters.')
      return
    }
    if (!trimmedUrl || trimmedUrl.length > 2048 || !isHttpUrl(trimmedUrl)) {
      setTargetFormError('Enter an absolute HTTP or HTTPS URL with a hostname (up to 2048 characters).')
      return
    }

    setTargetSaving(true)
    try {
      const target = await createTarget({ name: trimmedName, base_url: trimmedUrl })
      setName('')
      setBaseUrl('')
      setTargetSuccess(`Target “${target.name}” was saved. Its URL was not contacted.`)
      await refreshTargets(target.id)
    } catch (error) {
      setTargetFormError(errorMessage(error))
    } finally {
      setTargetSaving(false)
    }
  }

  async function handleCreateAssessment() {
    if (selectedTargetId === null) return
    const targetId = selectedTargetId
    setAssessmentSaving(true)
    setAssessmentError('')
    setAssessmentSuccess('')
    try {
      const created = await createAssessment(targetId)
      if (selectedTargetId === targetId) {
        setAssessments((current) => [...current, created])
        setAssessmentSuccess(`Assessment #${created.id} was created as pending.`)
      }
    } catch (error) {
      setAssessmentError(errorMessage(error))
    } finally {
      setAssessmentSaving(false)
    }
  }

  async function refreshAssessmentList(targetId: number, preserveError = false) {
    setAssessmentsLoading(true)
    if (!preserveError) setAssessmentError('')
    try {
      const result = await getAssessments(targetId)
      if (selectedTargetId === targetId) setAssessments(result)
    } catch {
      setAssessmentError('The assessment list could not be refreshed. Try again.')
    } finally {
      setAssessmentsLoading(false)
    }
  }

  async function handleStartAssessment(assessmentId: number) {
    if (startingAssessmentId !== null || selectedTargetId === null) return
    const targetId = selectedTargetId
    setStartingAssessmentId(assessmentId)
    setAssessmentError('')
    setAssessmentSuccess('')
    try {
      const updated = await startAssessment(assessmentId)
      if (selectedTargetId === targetId) {
        setAssessments((current) =>
          current.map((item) => (item.id === assessmentId ? updated : item)),
        )
        setAssessmentSuccess(`Assessment #${assessmentId} is now running.`)
      }
    } catch (error) {
      if (error instanceof ApiError && error.status === 409) {
        setAssessmentError('The assessment state changed. Refreshing its status.')
        await refreshAssessmentList(targetId, true)
      } else if (error instanceof ApiError && error.status === 404) {
        setAssessmentError('Assessment not found. Refreshing the assessment list.')
        await refreshAssessmentList(targetId, true)
      } else {
        setAssessmentError(errorMessage(error))
      }
    } finally {
      setStartingAssessmentId(null)
    }
  }

  const selectedTarget = targets.find((target) => target.id === selectedTargetId) ?? null

  return (
    <main className="app-shell">
      <header className="app-header">
        <div className="brand-lockup">
          <div className="brand-mark" aria-hidden="true">IW</div>
          <div>
            <p className="eyebrow">Development workspace</p>
            <h1>Intelligent Web Security</h1>
          </div>
        </div>
        <div className={`connection connection--${connection}`} role="status" aria-live="polite">
          <span className="connection-dot" aria-hidden="true" />
          {connection === 'checking' && 'Checking backend…'}
          {connection === 'connected' && 'Backend Connected'}
          {connection === 'disconnected' && 'Backend Disconnected'}
        </div>
      </header>

      <p className="intro">
        Manage target and assessment metadata. Saving or starting an assessment does not contact a target or run a scan.
      </p>

      <section className="workspace-grid" aria-label="Target and assessment workspace">
        <section className="panel" aria-labelledby="targets-heading">
          <div className="panel-heading">
            <div>
              <p className="eyebrow">Workspace</p>
              <h2 id="targets-heading">Targets</h2>
            </div>
            <button className="button button--quiet" onClick={() => void refreshTargets()} disabled={targetsLoading}>
              Refresh
            </button>
          </div>

          {targetsLoading && <p className="state-message">Loading targets…</p>}
          {targetError && (
            <div className="notice notice--error" role="alert">
              <span>{targetError}</span>
              <button className="text-button" onClick={() => void refreshTargets()}>Try again</button>
            </div>
          )}
          {!targetsLoading && !targetError && targets.length === 0 && (
            <div className="empty-state">
              <h3>No targets yet</h3>
              <p>Add a target to store its name and URL as metadata.</p>
            </div>
          )}

          {targets.length > 0 && (
            <ul className="target-list" aria-label="Saved targets">
              {targets.map((target) => (
                <li key={target.id}>
                  <button
                    className={`target-option${selectedTargetId === target.id ? ' target-option--selected' : ''}`}
                    onClick={() => setSelectedTargetId(target.id)}
                    aria-pressed={selectedTargetId === target.id}
                  >
                    <span className="target-option__name">{target.name}</span>
                    <span className="target-option__url">{target.base_url}</span>
                  </button>
                </li>
              ))}
            </ul>
          )}

          <form className="target-form" onSubmit={handleCreateTarget} noValidate>
            <h3>Add a target</h3>
            <label htmlFor="target-name">Name</label>
            <input
              id="target-name"
              name="name"
              value={name}
              onChange={(event) => setName(event.target.value)}
              maxLength={160}
              required
              autoComplete="off"
            />
            <label htmlFor="target-url">Base URL</label>
            <input
              id="target-url"
              name="base_url"
              type="url"
              value={baseUrl}
              onChange={(event) => setBaseUrl(event.target.value)}
              maxLength={2048}
              placeholder="https://example.com"
              required
              autoComplete="url"
            />
            <p className="field-hint">Metadata only. The URL is never contacted.</p>
            {targetFormError && <p className="inline-error" role="alert">{targetFormError}</p>}
            {targetSuccess && <p className="inline-success" role="status">{targetSuccess}</p>}
            <button className="button button--primary" type="submit" disabled={targetSaving}>
              {targetSaving ? 'Saving target…' : 'Save target'}
            </button>
          </form>
        </section>

        <section className="panel assessment-panel" aria-labelledby="assessments-heading">
          <div className="panel-heading">
            <div>
              <p className="eyebrow">Selected target</p>
              <h2 id="assessments-heading">Assessments</h2>
            </div>
            <div className="panel-actions">
              {selectedTarget && (
                <button
                  className="button button--quiet"
                  onClick={() => void refreshAssessmentList(selectedTarget.id)}
                  disabled={assessmentsLoading}
                >
                  Refresh
                </button>
              )}
              <button
                className="button button--primary"
                onClick={() => void handleCreateAssessment()}
                disabled={!selectedTarget || assessmentSaving || assessmentsLoading}
              >
                {assessmentSaving ? 'Creating…' : 'New assessment'}
              </button>
            </div>
          </div>

          {!selectedTarget && !targetsLoading && (
            <div className="empty-state">
              <h3>Select a target</h3>
              <p>Choose a saved target to view or create its assessments.</p>
            </div>
          )}
          {selectedTarget && (
            <>
              <div className="selected-target">
                <span>{selectedTarget.name}</span>
                <code>{selectedTarget.base_url}</code>
              </div>
              {assessmentsLoading && <p className="state-message">Loading assessments…</p>}
              {assessmentError && <p className="notice notice--error" role="alert">{assessmentError}</p>}
              {assessmentSuccess && <p className="notice notice--success" role="status">{assessmentSuccess}</p>}
              {!assessmentsLoading && !assessmentError && assessments.length === 0 && (
                <div className="empty-state empty-state--compact">
                  <h3>No assessments yet</h3>
                  <p>Create an assessment record to track its lifecycle status.</p>
                </div>
              )}
              {assessments.length > 0 && (
                <ul className="assessment-list" aria-label="Assessments for selected target">
                  {assessments.map((assessment) => (
                    <li className="assessment-card" key={assessment.id}>
                      <div className="assessment-card__top">
                        <h3>Assessment #{assessment.id}</h3>
                        <span className={`status-pill status-pill--${assessment.status}`}>
                          {statusLabels[assessment.status]}
                        </span>
                      </div>
                      <dl className="timestamps">
                        <div><dt>Created</dt><dd>{formatTimestamp(assessment.created_at)}</dd></div>
                        <div><dt>Started</dt><dd>{formatTimestamp(assessment.started_at)}</dd></div>
                        <div><dt>Completed</dt><dd>{formatTimestamp(assessment.completed_at)}</dd></div>
                      </dl>
                      {assessment.status === 'pending' && (
                        <button
                          className="button button--secondary"
                          onClick={() => void handleStartAssessment(assessment.id)}
                          disabled={startingAssessmentId !== null}
                        >
                          {startingAssessmentId === assessment.id ? 'Starting…' : 'Start assessment'}
                        </button>
                      )}
                      {(assessment.status === 'completed' || assessment.status === 'failed') && (
                        <button
                          className="button button--secondary"
                          onClick={() => void handleToggleReport(assessment.id)}
                          disabled={loadingReportId === assessment.id}
                        >
                          {loadingReportId === assessment.id
                            ? 'Loading report…'
                            : activeReport?.assessment_id === assessment.id
                            ? 'Hide report'
                            : 'View report'}
                        </button>
                      )}
                      {reportError?.assessmentId === assessment.id && (
                        <p className="notice notice--error" role="alert">{reportError.message}</p>
                      )}
                      {activeReport?.assessment_id === assessment.id && (
                        <div className="report-container" role="region" aria-label={`Report for Assessment #${assessment.id}`}>
                          <div className="report-header">
                            <div className="report-title-group">
                              <h4>Security Assessment Report</h4>
                              <span className={`risk-pill risk-pill--${activeReport.summary.overall_risk}`}>
                                Risk: {activeReport.summary.overall_risk}
                              </span>
                            </div>
                            <div className="report-actions">
                              <button
                                className="button button--quiet button--export"
                                onClick={() => void handleExportReport(assessment.id, 'markdown')}
                                disabled={exportingFormat === `${assessment.id}_markdown`}
                                title="Download human-readable Markdown security report"
                              >
                                {exportingFormat === `${assessment.id}_markdown` ? 'Exporting…' : 'Export Markdown'}
                              </button>
                              <button
                                className="button button--quiet button--export"
                                onClick={() => void handleExportReport(assessment.id, 'json')}
                                disabled={exportingFormat === `${assessment.id}_json`}
                                title="Download machine-readable JSON security report"
                              >
                                {exportingFormat === `${assessment.id}_json` ? 'Exporting…' : 'Export JSON'}
                              </button>
                              <button
                                className="text-button"
                                onClick={() => {
                                  setActiveReport(null)
                                  setReportError(null)
                                  setExportError(null)
                                }}
                              >
                                Close
                              </button>
                            </div>
                          </div>

                          {exportError && (
                            <p className="notice notice--error" role="alert">{exportError}</p>
                          )}

                          <p className="report-desc">{activeReport.summary.risk_description}</p>

                          <div className="report-metrics">
                            <div className="report-metric-card">
                              <div className="report-metric-card__value">{activeReport.summary.total_findings}</div>
                              <div className="report-metric-card__label">Total Findings</div>
                            </div>
                            <div className="report-metric-card">
                              <div className="report-metric-card__value">{activeReport.summary.severity_counts.critical || 0}</div>
                              <div className="report-metric-card__label">Critical</div>
                            </div>
                            <div className="report-metric-card">
                              <div className="report-metric-card__value">{activeReport.summary.severity_counts.high || 0}</div>
                              <div className="report-metric-card__label">High</div>
                            </div>
                            <div className="report-metric-card">
                              <div className="report-metric-card__value">{activeReport.summary.severity_counts.medium || 0}</div>
                              <div className="report-metric-card__label">Medium</div>
                            </div>
                            <div className="report-metric-card">
                              <div className="report-metric-card__value">{activeReport.summary.severity_counts.low || 0}</div>
                              <div className="report-metric-card__label">Low</div>
                            </div>
                          </div>

                          {activeReport.findings.length > 0 && (
                            <>
                              <h4>Identified Findings ({activeReport.findings.length})</h4>
                              <ul className="report-findings-list">
                                {activeReport.findings.map((finding) => (
                                  <li key={finding.id} className="report-finding-card">
                                    <div className="report-finding-card__header">
                                      <h5 className="report-finding-card__title">{finding.title}</h5>
                                      <div className="report-finding-card__meta">
                                        <span className={`severity-badge severity-badge--${finding.severity}`}>
                                          {finding.severity}
                                        </span>
                                        <span className={`confidence-badge confidence-badge--${finding.confidence}`}>
                                          confidence: {finding.confidence}
                                        </span>
                                      </div>
                                    </div>
                                    <p className="field-hint">
                                      Component: <code>{finding.affected_component}</code> | Rule: <code>{finding.rule_id}</code>
                                    </p>
                                    <div className="report-remediation-box">
                                      <h5>Action: {finding.remediation.title}</h5>
                                      <p>{finding.remediation.summary}</p>
                                      <p className="field-hint"><strong>Verification:</strong> {finding.remediation.verification_steps}</p>
                                      {finding.remediation.caveats && (
                                        <p className="report-caveats"><strong>Caution:</strong> {finding.remediation.caveats}</p>
                                      )}
                                    </div>
                                  </li>
                                ))}
                              </ul>
                            </>
                          )}

                          {activeReport.recommendations && activeReport.recommendations.length > 0 && (
                            <div className="report-recommendations-section">
                              <h4>Consolidated Remediation Action Plan ({activeReport.recommendations.length})</h4>
                              <ul className="report-recommendations-list">
                                {activeReport.recommendations.map((rec, idx) => (
                                  <li key={rec.reference || idx} className="report-finding-card">
                                    <div className="report-finding-card__header">
                                      <h5 className="report-finding-card__title">{rec.title}</h5>
                                      <span className={`severity-badge severity-badge--${rec.severity}`}>
                                        {rec.severity}
                                      </span>
                                    </div>
                                    <p>{rec.summary}</p>
                                    {rec.configuration_example && (
                                      <div className="report-remediation-box">
                                        <h5>Recommended Configuration</h5>
                                        <pre>{rec.configuration_example}</pre>
                                      </div>
                                    )}
                                    <p className="field-hint"><strong>Verification:</strong> {rec.verification_steps}</p>
                                    {rec.caveats && (
                                      <p className="report-caveats"><strong>Caution:</strong> {rec.caveats}</p>
                                    )}
                                  </li>
                                ))}
                              </ul>
                            </div>
                          )}

                          <div className="advisory-notice-box" role="note">
                            <strong>Safety Advisory Notice:</strong>
                            {activeReport.advisory_notice}
                          </div>
                        </div>
                      )}
                    </li>
                  ))}
                </ul>
              )}
            </>
          )}
        </section>
      </section>

      <footer>Authorized development environment · Lifecycle actions update metadata only</footer>
    </main>
  )
}
