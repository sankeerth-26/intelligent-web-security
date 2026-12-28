import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react'
import {
  ApiError,
  createAssessment,
  createTarget,
  deleteAssessment,
  deleteTarget,
  failAssessment,
  getAssessmentReport,
  getAssessments,
  getTargets,
  startAssessment,
  type Assessment,
  type AssessmentReport,
  type SystemInfo,
  type Target,
} from '../api'
import { ConfirmDialog } from '../ConfirmDialog'
import { EmptyState, ErrorNotice, ModeBadge, PageHeader, StatusPill } from '../components'
import {
  checksWereEvaluated,
  errorMessage,
  failureMessage,
  formatTimestamp,
  hasCredentials,
  isFinished,
  modeOf,
  notEvaluatedMessage,
} from '../format'
import { usePolling } from '../hooks'
import { LabApprovalDialog } from '../LabApprovalDialog'
import { ReportView } from '../ReportView'

const STALLED_AFTER_MS = 60_000

function isHttpUrl(value: string): boolean {
  try {
    const url = new URL(value)
    return (url.protocol === 'http:' || url.protocol === 'https:') && Boolean(url.hostname)
  } catch {
    return false
  }
}

function isStalled(assessment: Assessment): boolean {
  return (
    assessment.status === 'running' &&
    assessment.started_at !== null &&
    Date.now() - new Date(assessment.started_at).getTime() > STALLED_AFTER_MS
  )
}

/** Says why a pending assessment cannot be started here, or returns null if it can. */
function startObstacle(assessment: Assessment, system: SystemInfo | null): string | null {
  const mode = modeOf(assessment)
  if (mode === 'simulated') return null
  if (mode === 'unknown') {
    return 'This assessment has a mode that this dashboard does not know, so it cannot be started here.'
  }
  if (!system) return 'The local lab settings are not available, so this assessment cannot be approved.'
  if (!system.local_lab) {
    return 'Local lab mode is off, so this assessment cannot be approved or started.'
  }
  if (assessment.lab_profile !== system.local_lab.profile) {
    return 'The lab profile has changed since this assessment was created. Create a new assessment.'
  }
  return null
}

export function TargetsPage({ system }: { system: SystemInfo | null }) {
  const [targets, setTargets] = useState<Target[]>([])
  const [selectedTargetId, setSelectedTargetId] = useState<number | null>(null)
  const [assessments, setAssessments] = useState<Assessment[]>([])
  const [targetsLoading, setTargetsLoading] = useState(true)
  const [assessmentsLoading, setAssessmentsLoading] = useState(false)
  const [targetSaving, setTargetSaving] = useState(false)
  const [assessmentSaving, setAssessmentSaving] = useState(false)
  const [startingAssessmentId, setStartingAssessmentId] = useState<number | null>(null)
  const [startedAssessmentId, setStartedAssessmentId] = useState<number | null>(null)
  const [approving, setApproving] = useState<Assessment | null>(null)
  const [targetError, setTargetError] = useState('')
  const [targetFormError, setTargetFormError] = useState('')
  const [assessmentError, setAssessmentError] = useState('')
  const [pollFailed, setPollFailed] = useState(false)
  const [targetSuccess, setTargetSuccess] = useState('')
  const [assessmentSuccess, setAssessmentSuccess] = useState('')
  const [name, setName] = useState('')
  const [baseUrl, setBaseUrl] = useState('')
  const [pendingDelete, setPendingDelete] = useState<
    { kind: 'target'; id: number; name: string } | { kind: 'assessment'; id: number } | null
  >(null)
  const [activeReport, setActiveReport] = useState<AssessmentReport | null>(null)
  const [loadingReportId, setLoadingReportId] = useState<number | null>(null)
  const [reportError, setReportError] = useState<{ assessmentId: number; message: string } | null>(
    null,
  )

  // Requests outlive the render that started them. These refs hold the current
  // values so that a late response is never applied to another target.
  const targetSequence = useRef(0)
  const selectedRef = useRef<number | null>(null)
  const listSequence = useRef(0)
  const reportSequence = useRef(0)

  const closeReport = useCallback(() => {
    reportSequence.current += 1
    setActiveReport(null)
    setLoadingReportId(null)
    setReportError(null)
  }, [])

  const refreshTargets = useCallback(async (preferredId?: number) => {
    const sequence = ++targetSequence.current
    setTargetsLoading(true)
    setTargetError('')
    try {
      const result = await getTargets()
      if (sequence !== targetSequence.current) return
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
      if (sequence === targetSequence.current) setTargetError(errorMessage(error))
    } finally {
      if (sequence === targetSequence.current) setTargetsLoading(false)
    }
  }, [])

  /** Fetches the list; the result is dropped if anything newer has happened. */
  const fetchAssessments = useCallback(async (targetId: number) => {
    const sequence = ++listSequence.current
    const result = await getAssessments(targetId)
    if (sequence === listSequence.current && selectedRef.current === targetId) {
      setAssessments(result)
      setPollFailed(false)
    }
  }, [])

  useEffect(() => {
    void refreshTargets()
  }, [refreshTargets])

  useEffect(() => {
    selectedRef.current = selectedTargetId
    listSequence.current += 1
    closeReport()
    setAssessments([])
    setAssessmentError('')
    setAssessmentSuccess('')
    setStartedAssessmentId(null)
    setApproving(null)
    setPollFailed(false)
    if (selectedTargetId === null) {
      setAssessmentsLoading(false)
      return
    }

    let active = true
    setAssessmentsLoading(true)
    fetchAssessments(selectedTargetId)
      .catch((error: unknown) => {
        if (active) setAssessmentError(errorMessage(error))
      })
      .finally(() => {
        if (active) setAssessmentsLoading(false)
      })
    return () => {
      active = false
      selectedRef.current = null
    }
  }, [selectedTargetId, fetchAssessments, closeReport])

  usePolling(
    async () => {
      const targetId = selectedTargetId
      if (targetId === null) return
      try {
        await fetchAssessments(targetId)
      } catch {
        if (selectedRef.current === targetId) setPollFailed(true)
      }
    },
    assessments.some((item) => item.status === 'running'),
  )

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
      setTargetFormError(
        'Enter an absolute HTTP or HTTPS URL with a hostname (up to 2048 characters).',
      )
      return
    }
    if (hasCredentials(trimmedUrl)) {
      setTargetFormError('Remove the username and password from the URL, then save again.')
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

  async function handleCreateAssessment(targetId: number) {
    setAssessmentSaving(true)
    setAssessmentError('')
    setAssessmentSuccess('')
    try {
      const created = await createAssessment(targetId)
      if (selectedRef.current === targetId) {
        listSequence.current += 1
        setAssessments((current) => [...current, created])
        setAssessmentSuccess(`Assessment #${created.id} was created as pending.`)
      }
    } catch (error) {
      if (selectedRef.current === targetId) setAssessmentError(errorMessage(error))
    } finally {
      setAssessmentSaving(false)
    }
  }

  async function refreshAssessmentList(targetId: number, preserveError = false) {
    setAssessmentsLoading(true)
    if (!preserveError) setAssessmentError('')
    try {
      await fetchAssessments(targetId)
    } catch {
      if (selectedRef.current === targetId) {
        setAssessmentError('The assessment list could not be refreshed. Try again.')
      }
    } finally {
      if (selectedRef.current === targetId) setAssessmentsLoading(false)
    }
  }

  // Throws on failure (404/409) so the confirm dialog can show the reason and stay open.
  async function handleDeleteTarget(targetId: number) {
    await deleteTarget(targetId)
    setPendingDelete(null)
    // refreshTargets reselects a remaining target, or clears the selection if none are left.
    await refreshTargets()
  }

  async function handleDeleteAssessment(targetId: number, assessmentId: number) {
    await deleteAssessment(assessmentId)
    setPendingDelete(null)
    if (activeReport?.assessment_id === assessmentId) closeReport()
    await refreshAssessmentList(targetId)
  }

  function showStarted(targetId: number, updated: Assessment) {
    if (selectedRef.current !== targetId) return
    listSequence.current += 1
    setAssessments((current) => current.map((item) => (item.id === updated.id ? updated : item)))
    setStartedAssessmentId(updated.id)
  }

  async function handleStartAssessment(targetId: number, assessmentId: number) {
    if (startingAssessmentId !== null) return
    setStartingAssessmentId(assessmentId)
    setAssessmentError('')
    setAssessmentSuccess('')
    try {
      showStarted(targetId, await startAssessment(assessmentId))
    } catch (error) {
      if (selectedRef.current !== targetId) return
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

  async function handleMarkFailed(targetId: number, assessmentId: number) {
    setAssessmentError('')
    try {
      await failAssessment(assessmentId)
    } catch (error) {
      // A conflict means the run finished in the meantime; the refresh shows it.
      if (!(error instanceof ApiError && error.status === 409)) {
        if (selectedRef.current === targetId) setAssessmentError(errorMessage(error))
        return
      }
    }
    if (selectedRef.current === targetId) await refreshAssessmentList(targetId)
  }

  async function handleToggleReport(assessmentId: number) {
    const isOpen = activeReport?.assessment_id === assessmentId
    closeReport()
    if (isOpen) return
    const sequence = ++reportSequence.current
    setLoadingReportId(assessmentId)
    try {
      const report = await getAssessmentReport(assessmentId)
      if (sequence === reportSequence.current) setActiveReport(report)
    } catch (err) {
      if (sequence === reportSequence.current) {
        setReportError({ assessmentId, message: errorMessage(err) })
      }
    } finally {
      if (sequence === reportSequence.current) setLoadingReportId(null)
    }
  }

  const selectedTarget = targets.find((target) => target.id === selectedTargetId) ?? null
  const startedIsRunning = assessments.some(
    (item) => item.id === startedAssessmentId && item.status === 'running',
  )

  return (
    <>
      <PageHeader
        title="Targets and assessments"
        description="Register a target, then create and start an assessment for it."
      />

      <div className="workspace-grid">
        <section className="panel" aria-labelledby="targets-heading">
          <div className="panel-heading">
            <h2 id="targets-heading">Targets</h2>
            <button
              className="button button--quiet"
              onClick={() => void refreshTargets()}
              disabled={targetsLoading}
            >
              Refresh
            </button>
          </div>

          {targetsLoading && <p className="state-message">Loading targets…</p>}
          {targetError && (
            <ErrorNotice message={targetError} onRetry={() => void refreshTargets()} />
          )}
          {!targetsLoading && !targetError && targets.length === 0 && (
            <EmptyState title="No targets yet">Add a target to store its name and URL.</EmptyState>
          )}

          {targets.length > 0 && (
            <ul className="target-list" aria-label="Saved targets">
              {targets.map((target) => (
                <li key={target.id} className="target-list__item">
                  <button
                    className={`target-option${selectedTargetId === target.id ? ' target-option--selected' : ''}`}
                    onClick={() => setSelectedTargetId(target.id)}
                    aria-pressed={selectedTargetId === target.id}
                  >
                    <span className="target-option__name">{target.name}</span>
                    <span className="target-option__url">{target.base_url}</span>
                  </button>
                  <button
                    className="button button--danger button--delete target-list__delete"
                    aria-label={`Delete target ${target.name}`}
                    onClick={() =>
                      setPendingDelete({ kind: 'target', id: target.id, name: target.name })
                    }
                  >
                    Delete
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
              placeholder="https://example.com/"
              required
              autoComplete="off"
            />
            <p className="field-hint">
              Saving does not contact the URL. Do not enter secrets: common names for passwords,
              tokens and keys are rejected, but not every secret is recognized. Other query values
              are saved, but hidden here and in reports.
            </p>
            {system?.local_lab && (
              <div className="examples">
                <span className="field-hint">Use the configured local lab:</span>
                <button
                  type="button"
                  className="chip chip--lab"
                  onClick={() => {
                    if (!system.local_lab) return
                    setName(system.local_lab.application)
                    setBaseUrl(system.local_lab.origin)
                  }}
                >
                  {system.local_lab.application}
                </button>
              </div>
            )}
            {targetFormError && (
              <p className="inline-error" role="alert">
                {targetFormError}
              </p>
            )}
            {targetSuccess && (
              <p className="inline-success" role="status">
                {targetSuccess}
              </p>
            )}
            <button className="button button--primary" type="submit" disabled={targetSaving}>
              {targetSaving ? 'Saving target…' : 'Save target'}
            </button>
          </form>
        </section>

        <section className="panel assessment-panel" aria-labelledby="assessments-heading">
          <div className="panel-heading">
            <h2 id="assessments-heading">Assessments</h2>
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
                onClick={() => selectedTarget && void handleCreateAssessment(selectedTarget.id)}
                disabled={!selectedTarget || assessmentSaving || assessmentsLoading}
              >
                {assessmentSaving ? 'Creating…' : 'New assessment'}
              </button>
            </div>
          </div>

          {!selectedTarget && !targetsLoading && (
            <EmptyState title="Select a target">
              Choose a saved target to view or create its assessments.
            </EmptyState>
          )}
          {selectedTarget && (
            <>
              <div className="selected-target">
                <span>{selectedTarget.name}</span>
                <code>{selectedTarget.base_url}</code>
              </div>
              {assessmentsLoading && <p className="state-message">Loading assessments…</p>}
              {assessmentError && (
                <p className="notice notice--error" role="alert">
                  {assessmentError}
                </p>
              )}
              {pollFailed && (
                <p className="notice notice--warning" role="status">
                  The status could not be updated. Retrying automatically.
                </p>
              )}
              {assessmentSuccess && (
                <p className="notice notice--success" role="status">
                  {assessmentSuccess}
                </p>
              )}
              {startedIsRunning && (
                <p className="notice notice--success" role="status">
                  Assessment #{startedAssessmentId} is now running.
                </p>
              )}
              {!assessmentsLoading && !assessmentError && assessments.length === 0 && (
                <EmptyState title="No assessments yet">
                  Create an assessment, then start it to run the checks.
                </EmptyState>
              )}
              {assessments.length > 0 && (
                <ul className="assessment-list" aria-label="Assessments for selected target">
                  {assessments.map((assessment) => (
                    <li className="assessment-card" key={assessment.id}>
                      <div className="assessment-card__top">
                        <h3>Assessment #{assessment.id}</h3>
                        <div className="badge-row">
                          <ModeBadge item={assessment} />
                          <StatusPill status={assessment.status} />
                        </div>
                      </div>
                      <dl className="timestamps">
                        <div>
                          <dt>Created</dt>
                          <dd>{formatTimestamp(assessment.created_at)}</dd>
                        </div>
                        <div>
                          <dt>Started</dt>
                          <dd>{formatTimestamp(assessment.started_at)}</dd>
                        </div>
                        <div>
                          <dt>Finished</dt>
                          <dd>{formatTimestamp(assessment.completed_at)}</dd>
                        </div>
                      </dl>
                      {assessment.status === 'failed' && (
                        <p className="notice notice--failure">
                          {failureMessage(assessment)}
                          {assessment.error_code === 'authorization_denied' &&
                            modeOf(assessment) === 'simulated' &&
                            system !== null && (
                            <>
                              {' '}
                              {system.simulation_mode
                                ? 'Simulation mode approves only hosts that end in .test.'
                                : 'Simulation mode is off.'}
                            </>
                          )}
                        </p>
                      )}
                      {assessment.status === 'completed' && !checksWereEvaluated(assessment) && (
                        <p className="notice notice--warning">{notEvaluatedMessage(assessment)}</p>
                      )}
                      {isStalled(assessment) && (
                        <div className="notice notice--warning">
                          <span>
                            This run has taken more than a minute and may have been interrupted.
                          </span>
                          <button
                            className="text-button"
                            onClick={() => void handleMarkFailed(selectedTarget.id, assessment.id)}
                          >
                            Mark as failed
                          </button>
                        </div>
                      )}
                      {/* A lab session ends after 45 seconds, so waiting for the notice
                          above would leave no way to stop a run. */}
                      {assessment.status === 'running' &&
                        modeOf(assessment) === 'local_lab' &&
                        !isStalled(assessment) && (
                          <button
                            className="button button--secondary"
                            onClick={() => void handleMarkFailed(selectedTarget.id, assessment.id)}
                          >
                            Stop run
                          </button>
                        )}
                      {assessment.status === 'pending' &&
                        (startObstacle(assessment, system) !== null ? (
                          <p className="notice notice--warning">
                            {startObstacle(assessment, system)}
                          </p>
                        ) : modeOf(assessment) === 'local_lab' ? (
                          <button
                            className="button button--secondary"
                            onClick={() => {
                              setAssessmentError('')
                              setAssessmentSuccess('')
                              setApproving(assessment)
                            }}
                          >
                            Review and approve
                          </button>
                        ) : (
                          <button
                            className="button button--secondary"
                            onClick={() =>
                              void handleStartAssessment(selectedTarget.id, assessment.id)
                            }
                            disabled={startingAssessmentId !== null}
                          >
                            {startingAssessmentId === assessment.id
                              ? 'Starting…'
                              : 'Start assessment'}
                          </button>
                        ))}
                      {isFinished(assessment) && (
                        <div className="assessment-card__actions">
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
                          <button
                            className="button button--danger button--delete"
                            onClick={() =>
                              setPendingDelete({ kind: 'assessment', id: assessment.id })
                            }
                          >
                            Delete assessment
                          </button>
                        </div>
                      )}
                      {reportError?.assessmentId === assessment.id && (
                        <p className="notice notice--error" role="alert">
                          {reportError.message}
                        </p>
                      )}
                      {activeReport?.assessment_id === assessment.id && (
                        <ReportView
                          report={activeReport}
                          onClose={closeReport}
                          onDelete={() =>
                            setPendingDelete({ kind: 'assessment', id: assessment.id })
                          }
                        />
                      )}
                    </li>
                  ))}
                </ul>
              )}
            </>
          )}
        </section>
      </div>

      {approving && selectedTarget && system?.local_lab && (
        <LabApprovalDialog
          // Changed lab settings start over, so that nothing unseen can be approved.
          key={`${approving.id} ${JSON.stringify(system.local_lab)}`}
          assessment={approving}
          targetName={selectedTarget.name}
          lab={system.local_lab}
          onStarted={(updated) => {
            setApproving(null)
            showStarted(selectedTarget.id, updated)
          }}
          onClose={() => {
            setApproving(null)
            void refreshAssessmentList(selectedTarget.id)
          }}
        />
      )}

      {pendingDelete?.kind === 'target' && (
        <ConfirmDialog
          key={`delete-target-${pendingDelete.id}`}
          title={`Delete target ${pendingDelete.name}?`}
          message="This permanently removes the target and all of its assessments and findings. This cannot be undone."
          confirmLabel="Delete target"
          onConfirm={() => handleDeleteTarget(pendingDelete.id)}
          onClose={() => setPendingDelete(null)}
        />
      )}
      {pendingDelete?.kind === 'assessment' && (
        <ConfirmDialog
          key={`delete-assessment-${pendingDelete.id}`}
          title={`Delete assessment #${pendingDelete.id}?`}
          message="This permanently removes the assessment, its findings and its report. This cannot be undone."
          confirmLabel="Delete assessment"
          onConfirm={() =>
            selectedTarget
              ? handleDeleteAssessment(selectedTarget.id, pendingDelete.id)
              : Promise.resolve()
          }
          onClose={() => setPendingDelete(null)}
        />
      )}
    </>
  )
}
