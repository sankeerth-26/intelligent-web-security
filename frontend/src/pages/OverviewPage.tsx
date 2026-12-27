import { getAllAssessments, getFindings, getTargets, type SeverityLevel } from '../api'
import {
  BarList,
  EmptyState,
  ErrorNotice,
  PageHeader,
  SimulatedBadge,
  StatTile,
  StatusPill,
  severityBars,
} from '../components'
import {
  checksWereEvaluated,
  failureMessage,
  formatTimestamp,
  isFinished,
  notEvaluatedMessage,
  statusLabels,
} from '../format'
import { useLoad, usePolling } from '../hooks'

async function loadOverview() {
  const [targets, assessments, findings] = await Promise.all([
    getTargets(),
    getAllAssessments(),
    getFindings(),
  ])
  return { targets, assessments, findings }
}

export function OverviewPage() {
  const { data, error, loading, reload, refresh } = useLoad(loadOverview)
  usePolling(refresh, data?.assessments.some((item) => item.status === 'running') ?? false)

  const header = (
    <PageHeader
      title="Overview"
      description="Totals across every target and assessment stored in this workspace."
    >
      <button className="button button--quiet" onClick={() => void reload()} disabled={loading}>
        Refresh
      </button>
    </PageHeader>
  )

  if (!data) {
    return (
      <>
        {header}
        {error ? (
          <ErrorNotice message={error} onRetry={() => void reload()} />
        ) : (
          <p className="state-message">Loading overview…</p>
        )}
      </>
    )
  }

  const { targets, assessments, findings } = data
  const confirmed = findings.filter((item) => item.classification === 'confirmed')
  const potential = findings.filter((item) => item.classification === 'potential').length
  const inconclusive = findings.filter((item) => item.classification === 'inconclusive').length
  const severityCounts: Partial<Record<SeverityLevel, number>> = {}
  for (const item of confirmed) {
    severityCounts[item.severity] = (severityCounts[item.severity] ?? 0) + 1
  }
  const targetNames = new Map(targets.map((target) => [target.id, target.name]))
  const finished = assessments.filter(isFinished).length

  return (
    <>
      {header}
      {error && <ErrorNotice message={error} onRetry={() => void reload()} />}

      <section className="stat-grid" aria-label="Workspace totals">
        <StatTile label="Targets" value={targets.length} note="Registered" href="#/targets" />
        <StatTile
          label="Assessments"
          value={assessments.length}
          note={`${finished} finished`}
          href="#/targets"
        />
        <StatTile
          label="Confirmed findings"
          value={confirmed.length}
          note="Synthetic data, all runs"
          href="#/findings"
        />
        <StatTile
          label="Needs review"
          value={potential + inconclusive}
          note={`${potential} potential, ${inconclusive} inconclusive`}
          href="#/findings"
        />
      </section>

      <div className="two-columns">
        <section className="panel" aria-labelledby="severity-heading">
          <h2 id="severity-heading">Confirmed findings by severity</h2>
          {confirmed.length > 0 ? (
            <BarList label="Confirmed findings by severity" bars={severityBars(severityCounts)} />
          ) : (
            <EmptyState title="No confirmed findings">
              {assessments.some(checksWereEvaluated)
                ? 'No assessment that evaluated the checks has confirmed a weakness.'
                : 'No assessment has evaluated the security checks yet.'}
            </EmptyState>
          )}
        </section>
        <section className="panel" aria-labelledby="status-heading">
          <h2 id="status-heading">Assessments by status</h2>
          <BarList
            label="Assessments by status"
            bars={(['pending', 'running', 'completed', 'failed'] as const).map((status) => ({
              key: status,
              label: statusLabels[status],
              value: assessments.filter((item) => item.status === status).length,
            }))}
          />
        </section>
      </div>

      <section className="panel" aria-labelledby="recent-heading">
        <div className="panel-heading">
          <h2 id="recent-heading">Recent assessments</h2>
          <SimulatedBadge />
        </div>
        {assessments.length === 0 ? (
          <EmptyState title="No assessments yet">
            <a href="#/targets">Add a target</a> and start an assessment to see it here.
          </EmptyState>
        ) : (
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th scope="col">Assessment</th>
                  <th scope="col">Target</th>
                  <th scope="col">Status</th>
                  <th scope="col">Result</th>
                  <th scope="col">Created</th>
                </tr>
              </thead>
              <tbody>
                {assessments.slice(0, 8).map((item) => {
                  const own = findings.filter((finding) => finding.assessment_id === item.id)
                  const counts = (['confirmed', 'potential', 'inconclusive'] as const).map(
                    (kind) => `${own.filter((f) => f.classification === kind).length} ${kind}`,
                  )
                  return (
                    <tr key={item.id}>
                      <td>
                        {isFinished(item) ? (
                          <a href={`#/reports/${item.id}`}>#{item.id}</a>
                        ) : (
                          `#${item.id}`
                        )}
                      </td>
                      <td>{targetNames.get(item.target_application_id) ?? 'Unknown target'}</td>
                      <td>
                        <StatusPill status={item.status} />
                      </td>
                      <td>
                        {item.status === 'failed'
                          ? failureMessage(item)
                          : item.status !== 'completed'
                            ? 'No result yet'
                            : !checksWereEvaluated(item)
                              ? notEvaluatedMessage(item)
                              : own.length > 0
                                ? counts.join(', ')
                                : 'No findings from the evaluated checks'}
                      </td>
                      <td>{formatTimestamp(item.created_at)}</td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </>
  )
}
