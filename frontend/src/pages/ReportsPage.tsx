import { useCallback, useState } from 'react'
import { deleteAssessment, getAllAssessments, getAssessmentReport, getTargets } from '../api'
import { ConfirmDialog } from '../ConfirmDialog'
import {
  EmptyState,
  ErrorNotice,
  ModeBadge,
  ModeFilter,
  PageHeader,
  StatusPill,
} from '../components'
import {
  checksWereEvaluated,
  failureMessage,
  formatTimestamp,
  isFinished,
  modeOf,
  notEvaluatedMessage,
  type Mode,
} from '../format'
import { useLoad } from '../hooks'
import { ReportView } from '../ReportView'

async function loadReportList() {
  const [assessments, targets] = await Promise.all([getAllAssessments(), getTargets()])
  return { assessments: assessments.filter(isFinished), targets }
}

function ReportList() {
  const { data, error, loading, reload } = useLoad(loadReportList)
  const targets = new Map(data?.targets.map((target) => [target.id, target]))
  const [mode, setMode] = useState<Mode | ''>('')
  const visible = data?.assessments.filter((item) => !mode || modeOf(item) === mode) ?? []

  return (
    <>
      <PageHeader
        title="Reports"
        description="One report for each finished assessment. Open a report to read or export it."
      >
        {data && data.assessments.length > 0 && (
          <div className="filters">
            <ModeFilter value={mode} onChange={setMode} items={data.assessments} />
          </div>
        )}
        <button className="button button--quiet" onClick={() => void reload()} disabled={loading}>
          Refresh
        </button>
      </PageHeader>
      {error && <ErrorNotice message={error} onRetry={() => void reload()} />}
      {!data && !error && <p className="state-message">Loading reports…</p>}
      {data && data.assessments.length === 0 && (
        <EmptyState title="No reports yet">
          A report becomes available when an assessment completes or fails.
        </EmptyState>
      )}
      {data && data.assessments.length > 0 && visible.length === 0 && (
        <EmptyState title="No reports in this mode">Choose another mode to see more.</EmptyState>
      )}
      {visible.length > 0 && (
        <section className="panel" aria-label="Reports">
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th scope="col">Report</th>
                  <th scope="col">Target</th>
                  <th scope="col">Mode</th>
                  <th scope="col">Status</th>
                  <th scope="col">Finished</th>
                </tr>
              </thead>
              <tbody>
                {visible.map((item) => {
                  const target = targets.get(item.target_application_id)
                  return (
                    <tr key={item.id}>
                      <td>
                        <a href={`#/reports/${item.id}`}>Assessment #{item.id}</a>
                      </td>
                      <td>
                        <strong>{target?.name ?? 'Unknown target'}</strong>
                        <code>{target?.base_url}</code>
                      </td>
                      <td>
                        <ModeBadge item={item} />
                      </td>
                      <td>
                        <StatusPill status={item.status} />
                        {item.status === 'failed' && (
                          <p className="field-hint">{failureMessage(item)}</p>
                        )}
                        {item.status === 'completed' && !checksWereEvaluated(item) && (
                          <p className="field-hint">{notEvaluatedMessage(item)}</p>
                        )}
                      </td>
                      <td>{formatTimestamp(item.completed_at)}</td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </>
  )
}

function ReportDetail({ assessmentId }: { assessmentId: number }) {
  const load = useCallback(() => getAssessmentReport(assessmentId), [assessmentId])
  const { data, error, reload } = useLoad(load)
  const [confirmingDelete, setConfirmingDelete] = useState(false)

  return (
    <>
      <PageHeader
        title={`Report for assessment #${assessmentId}`}
        description="Built from the findings stored for this assessment."
      >
        <a className="button button--quiet" href="#/reports">
          All reports
        </a>
      </PageHeader>
      {error && <ErrorNotice message={error} onRetry={() => void reload()} />}
      {!data && !error && <p className="state-message">Loading report…</p>}
      {data && <ReportView report={data} onDelete={() => setConfirmingDelete(true)} />}
      {confirmingDelete && (
        <ConfirmDialog
          title={`Delete assessment #${assessmentId}?`}
          message="This permanently removes the assessment, its findings and its report. This cannot be undone."
          confirmLabel="Delete assessment"
          onConfirm={async () => {
            await deleteAssessment(assessmentId)
            // The report is gone; return to the list.
            window.location.hash = '#/reports'
          }}
          onClose={() => setConfirmingDelete(false)}
        />
      )}
    </>
  )
}

export function ReportsPage({ assessmentId }: { assessmentId: number | null }) {
  return assessmentId === null ? (
    <ReportList />
  ) : (
    <ReportDetail key={assessmentId} assessmentId={assessmentId} />
  )
}
