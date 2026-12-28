import { Fragment, useState } from 'react'
import { getFindings } from '../api'
import {
  ClassificationBadge,
  CvssDetails,
  EmptyState,
  ErrorNotice,
  FindingDetail,
  FindingsCategorySummary,
  FindingsOverview,
  ModeBadge,
  ModeFilter,
  PageHeader,
  SeverityBadge,
} from '../components'
import {
  categoryLabel,
  classificationLabels,
  formatTimestamp,
  modeOf,
  severityOrder,
  type Mode,
} from '../format'
import { useLoad } from '../hooks'

export function FindingsPage() {
  const { data, error, loading, reload } = useLoad(getFindings)
  const [category, setCategory] = useState('')
  const [classification, setClassification] = useState('')
  const [severity, setSeverity] = useState('')
  const [targetId, setTargetId] = useState('')
  const [mode, setMode] = useState<Mode | ''>('')

  const findings = data ?? []
  const targets = [...new Map(findings.map((item) => [item.target_id, item.target_name]))]
  const categories = [...new Set(findings.map((item) => item.category))].sort()
  const visible = findings.filter(
    (item) =>
      (!mode || modeOf(item) === mode) &&
      (!category || item.category === category) &&
      (!classification || item.classification === classification) &&
      // An inconclusive check has no severity, so a severity filter excludes it.
      (!severity || (item.severity === severity && item.classification !== 'inconclusive')) &&
      (!targetId || item.target_id === Number(targetId)),
  )

  // An overall-risk figure is only honest when a single target is in view (see item 5).
  const visibleTargetIds = new Set(visible.map((item) => item.target_id))
  const singleTargetName = visibleTargetIds.size === 1 ? visible[0].target_name : null

  // Which findings have their full detail expanded (a full-width row below each one).
  const [expanded, setExpanded] = useState<Set<number>>(new Set())
  const toggleExpanded = (id: number) =>
    setExpanded((prev) => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })

  return (
    <>
      <PageHeader
        title="Findings"
        description="Every recorded check result that was not a clean pass, across all assessments."
      >
        <button className="button button--quiet" onClick={() => void reload()} disabled={loading}>
          Refresh
        </button>
      </PageHeader>

      {error && <ErrorNotice message={error} onRetry={() => void reload()} />}
      {!data && !error && <p className="state-message">Loading findings…</p>}

      {data && findings.length === 0 && (
        <EmptyState title="No findings recorded">
          Findings appear here when an assessment observes a weakness or cannot reach a conclusion.
        </EmptyState>
      )}

      {findings.length > 0 && (
        <>
          <dl className="definitions">
            <div>
              <dt>Confirmed</dt>
              <dd>The evidence shows the weakness, in simulated data or in the local lab.</dd>
            </div>
            <div>
              <dt>Potential</dt>
              <dd>There are signs, but no proof. Review by hand.</dd>
            </div>
            <div>
              <dt>Inconclusive</dt>
              <dd>The evidence was not enough to decide.</dd>
            </div>
          </dl>

          <div className="filters">
            <ModeFilter value={mode} onChange={setMode} items={findings} />
            <label>
              Category
              <select value={category} onChange={(e) => setCategory(e.target.value)}>
                <option value="">All</option>
                {categories.map((value) => (
                  <option key={value} value={value}>
                    {categoryLabel(value)}
                  </option>
                ))}
              </select>
            </label>
            <label>
              Classification
              <select value={classification} onChange={(e) => setClassification(e.target.value)}>
                <option value="">All</option>
                {Object.entries(classificationLabels).map(([value, label]) => (
                  <option key={value} value={value}>
                    {label}
                  </option>
                ))}
              </select>
            </label>
            <label>
              Sentinel severity
              <select value={severity} onChange={(e) => setSeverity(e.target.value)}>
                <option value="">All</option>
                {severityOrder.map((value) => (
                  <option key={value} value={value}>
                    {value[0].toUpperCase() + value.slice(1)}
                  </option>
                ))}
              </select>
            </label>
            <label>
              Target
              <select value={targetId} onChange={(e) => setTargetId(e.target.value)}>
                <option value="">All</option>
                {targets.map(([id, targetName]) => (
                  <option key={id} value={id}>
                    {targetName}
                  </option>
                ))}
              </select>
            </label>
            <span className="filters__count" role="status">
              Showing {visible.length} of {findings.length}
            </span>
          </div>

          {visible.length === 0 ? (
            <EmptyState title="No matching findings">Change the filters to see more.</EmptyState>
          ) : (
            <>
            <FindingsOverview
              findings={visible}
              totalRecorded={findings.length}
              singleTargetName={singleTargetName}
            />

            <section className="report-section" aria-label="Findings by category">
              <h4>Findings by category</h4>
              <p className="field-hint">
                Recorded findings in view only. An empty category is not a pass; each report shows
                what that assessment did and did not evaluate.
              </p>
              <FindingsCategorySummary findings={visible} />
            </section>

            <section className="panel" aria-label="Findings">
              <div className="table-scroll">
                <table>
                  <thead>
                    <tr>
                      <th scope="col">Finding</th>
                      <th scope="col">Mode</th>
                      <th scope="col">Category</th>
                      <th scope="col">Classification</th>
                      <th scope="col">Sentinel severity</th>
                      <th scope="col">CVSS 3.1 base score</th>
                      <th scope="col">Target</th>
                      <th scope="col">Report</th>
                      <th scope="col">Recorded</th>
                    </tr>
                  </thead>
                  <tbody>
                    {visible.map((item) => {
                      const isOpen = expanded.has(item.id)
                      return (
                      <Fragment key={item.id}>
                      <tr>
                        <td className="finding-cell">
                          <strong>{item.title}</strong>
                          <code>{item.rule_id}</code>
                          {item.evidence_summary && (
                            <p className="field-hint">{item.evidence_summary}</p>
                          )}
                          {item.classification !== 'inconclusive' && (
                            <p className="field-hint">
                              <strong>Action:</strong> {item.remediation_title}
                            </p>
                          )}
                          <button
                            type="button"
                            className="text-button finding-expand__toggle"
                            aria-expanded={isOpen}
                            onClick={() => toggleExpanded(item.id)}
                          >
                            {isOpen ? 'Hide full detail' : 'Full detail'}
                          </button>
                        </td>
                        <td>
                          <ModeBadge item={item} />
                        </td>
                        <td>{categoryLabel(item.category)}</td>
                        <td>
                          <ClassificationBadge value={item.classification} />
                          <p className="field-hint">{item.confidence} confidence</p>
                        </td>
                        <td>
                          <SeverityBadge
                            severity={item.severity}
                            classification={item.classification}
                          />
                        </td>
                        <td className="cvss-cell">
                          <CvssDetails item={item} />
                        </td>
                        <td>
                          <strong>{item.target_name}</strong>
                          <code>{item.affected_component}</code>
                        </td>
                        <td>
                          <a href={`#/reports/${item.assessment_id}`}>#{item.assessment_id}</a>
                        </td>
                        <td className="nowrap">{formatTimestamp(item.created_at)}</td>
                      </tr>
                      {isOpen && (
                        <tr className="finding-detail-row">
                          <td colSpan={9}>
                            <FindingDetail item={item} />
                          </td>
                        </tr>
                      )}
                      </Fragment>
                      )
                    })}
                  </tbody>
                </table>
              </div>
            </section>
            </>
          )}
        </>
      )}
    </>
  )
}
