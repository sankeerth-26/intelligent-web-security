import type { ReactNode } from 'react'
import type {
  AssessmentReport,
  AssessmentStatus,
  CvssAssessment,
  FindingClassification,
  FindingOverview,
  OverallRiskLevel,
  SeverityLevel,
} from './api'
import {
  classificationLabels,
  modeBadgeLabels,
  modeLabels,
  modeOf,
  severityOrder,
  statusLabels,
  type Mode,
} from './format'
import { plainExplanation } from './content/explanations'
import {
  categoryViews,
  confirmedSeverityDistribution,
  cvssBand,
  headerViews,
  scoredFindings,
  type CheckStatus,
} from './content/reportAnalysis'

export function PageHeader({
  title,
  description,
  children,
}: {
  title: string
  description: string
  children?: ReactNode
}) {
  return (
    <header className="page-header">
      <div>
        <h1>{title}</h1>
        <p>{description}</p>
      </div>
      {children && <div className="panel-actions">{children}</div>}
    </header>
  )
}

export function StatusPill({ status }: { status: AssessmentStatus }) {
  return <span className={`status-pill status-pill--${status}`}>{statusLabels[status]}</span>
}

export function RiskPill({ risk }: { risk: OverallRiskLevel }) {
  return <span className={`risk-pill risk-pill--${risk}`}>Risk: {risk}</span>
}

export function ClassificationBadge({ value }: { value: FindingClassification }) {
  return (
    <span className={`class-badge class-badge--${value}`}>{classificationLabels[value]}</span>
  )
}

/** Severity is only meaningful once a check has observed something. */
export function SeverityBadge({
  severity,
  classification = 'confirmed',
}: {
  severity: SeverityLevel
  classification?: FindingClassification
}) {
  if (classification === 'inconclusive') {
    return <span className="severity-badge severity-badge--unrated">Not rated</span>
  }
  return <span className={`severity-badge severity-badge--${severity}`}>{severity}</span>
}

/** Plain text without a severity colour, because CVSS and Sentinel severity can differ. */
export function CvssDetails({ item }: { item: CvssAssessment }) {
  if (!item.cvss) return <span>{item.cvss_note}</span>
  return (
    <>
      <strong>
        {item.cvss.score.toFixed(1)} {item.cvss.rating} (scenario-based estimate)
      </strong>
      <code className="cvss-vector">{item.cvss.vector}</code>
      <p className="field-hint">{item.cvss_note}</p>
    </>
  )
}

const modeDescriptions: Record<Mode, string> = {
  simulated: 'Uses synthetic data; the target is not contacted',
  local_lab: 'Uses responses of the one approved application on this computer',
  unknown: 'The backend reported a mode that this dashboard does not know',
}

export function ModeBadge({ item }: { item: { execution_mode: string } }) {
  const mode = modeOf(item)
  return (
    <span
      className={`mode-badge mode-badge--${mode}`}
      title={`${modeLabels[mode]} — ${modeDescriptions[mode]}`}
    >
      {modeBadgeLabels[mode]}
    </span>
  )
}

/** An empty value means all modes. */
export function ModeFilter({
  value,
  onChange,
  items,
}: {
  value: Mode | ''
  onChange: (mode: Mode | '') => void
  items: { execution_mode: string }[]
}) {
  const modes: Mode[] = ['simulated', 'local_lab']
  if (value === 'unknown' || items.some((item) => modeOf(item) === 'unknown')) modes.push('unknown')
  return (
    <label>
      Mode
      <select value={value} onChange={(event) => onChange(event.target.value as Mode | '')}>
        <option value="">All</option>
        {modes.map((mode) => (
          <option key={mode} value={mode}>
            {modeLabels[mode]}
          </option>
        ))}
      </select>
    </label>
  )
}

export function StatTile({
  label,
  value,
  note,
  href,
}: {
  label: string
  value: number
  note: string
  href: string
}) {
  return (
    <a className="stat-tile" href={href}>
      <span className="stat-tile__label">{label}</span>
      <span className="stat-tile__value">{value.toLocaleString()}</span>
      <span className="stat-tile__note">{note}</span>
    </a>
  )
}

export function EmptyState({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="empty-state">
      <h3>{title}</h3>
      <p>{children}</p>
    </div>
  )
}

export function ErrorNotice({ message, onRetry }: { message: string; onRetry: () => void }) {
  return (
    <div className="notice notice--error" role="alert">
      <span>{message}</span>
      <button className="text-button" onClick={onRetry}>
        Try again
      </button>
    </div>
  )
}

export type Bar = { key: string; label: string; value: number }

/** Horizontal bars with every value printed, so the list is its own table. */
export function BarList({ label, bars }: { label: string; bars: Bar[] }) {
  const max = Math.max(1, ...bars.map((bar) => bar.value))
  return (
    <ul className="bar-list" aria-label={label}>
      {bars.map((bar) => (
        <li key={bar.key} title={`${bar.label}: ${bar.value}`}>
          <span className="bar-list__label">{bar.label}</span>
          <span className="bar-list__track" aria-hidden="true">
            {bar.value > 0 && (
              <span
                className={`bar-list__bar bar-list__bar--${bar.key}`}
                style={{ width: `${(bar.value / max) * 100}%` }}
              />
            )}
          </span>
          <span className="bar-list__value">{bar.value}</span>
        </li>
      ))}
    </ul>
  )
}

export function severityBars(counts: Partial<Record<SeverityLevel, number>>): Bar[] {
  return severityOrder.map((severity) => ({
    key: severity,
    label: severity[0].toUpperCase() + severity.slice(1),
    value: counts[severity] ?? 0,
  }))
}

// --- report visualizations (presentation-only, from the existing report contract) ----

const SEVERITY_COLOR: Record<string, string> = {
  critical: '#c62d26',
  high: '#d7662f',
  medium: '#cf9512',
  low: '#3858bf',
  informational: '#8792a6',
}

/** A native-SVG donut of the confirmed-finding severity distribution, with a legend. */
export function SeverityDonut({ report }: { report: AssessmentReport }) {
  const { counts, total } = confirmedSeverityDistribution(report)
  return <SeverityDonutView counts={counts} total={total} />
}

/** The donut itself, driven by a severity→count map. Reused wherever confirmed counts are known. */
export function SeverityDonutView({
  counts,
  total,
}: {
  counts: Partial<Record<string, number>>
  total: number
}) {
  const present = severityOrder.filter((s) => (counts[s] ?? 0) > 0)
  const r = 54
  const c = 2 * Math.PI * r
  let offset = 0
  const summary = present.length
    ? present.map((s) => `${counts[s]} ${s}`).join(', ')
    : 'no confirmed findings'
  return (
    <div className="donut">
      <svg viewBox="0 0 140 140" className="donut__svg" role="img"
           aria-label={`Confirmed findings by severity: ${summary}`}>
        <circle cx="70" cy="70" r={r} className="donut__track" />
        {total > 0 &&
          present.map((s) => {
            const value = counts[s] ?? 0
            const dash = (value / total) * c
            const seg = (
              <circle
                key={s}
                cx="70"
                cy="70"
                r={r}
                className="donut__seg"
                stroke={SEVERITY_COLOR[s]}
                strokeDasharray={`${dash} ${c - dash}`}
                strokeDashoffset={-offset}
              />
            )
            offset += dash
            return seg
          })}
        <text x="70" y="64" className="donut__total">{total}</text>
        <text x="70" y="84" className="donut__caption">confirmed</text>
      </svg>
      <ul className="donut__legend">
        {present.length === 0 && <li className="field-hint">No confirmed findings to chart.</li>}
        {present.map((s) => (
          <li key={s}>
            <span className="donut__swatch" style={{ background: SEVERITY_COLOR[s] }} aria-hidden="true" />
            <span className="donut__legend-label">{s[0].toUpperCase() + s.slice(1)}</span>
            <span className="donut__legend-value">{counts[s]}</span>
          </li>
        ))}
      </ul>
    </div>
  )
}

const CHECK_STATUS_CLASS: Record<CheckStatus, string> = {
  issue: 'check-status--issue',
  clear: 'check-status--clear',
  not_evaluated: 'check-status--none',
}

/** Four security category cards reflecting the selected assessment. */
export function SecurityCategoryCards({ report }: { report: AssessmentReport }) {
  const views = categoryViews(report)
  return (
    <div className="category-cards">
      {views.map((v) => (
        <div className={`category-card ${CHECK_STATUS_CLASS[v.status]}`} key={v.key}>
          <div className="category-card__label">{v.label}</div>
          <div className={`check-status ${CHECK_STATUS_CLASS[v.status]}`}>{v.statusLabel}</div>
          {v.status === 'issue' && (
            <div className="category-card__count">
              {v.findingCount} {v.findingCount === 1 ? 'finding' : 'findings'}
              {v.simulated && <span className="synthetic-tag">synthetic evidence</span>}
              {v.browserObserved && <span className="observed-tag">browser-observed</span>}
            </div>
          )}
        </div>
      ))}
    </div>
  )
}

const HEADER_STATUS_CLASS: Record<string, string> = {
  present: 'check-status--clear',
  missing_or_ineffective: 'check-status--issue',
  not_evaluated: 'check-status--none',
}

/** Security-header matrix: present / missing-or-ineffective / not evaluated, from evidence. */
export function HeaderMatrix({ report }: { report: AssessmentReport }) {
  const rows = headerViews(report)
  return (
    <table className="header-matrix">
      <thead>
        <tr>
          <th scope="col">Security header</th>
          <th scope="col">Status</th>
        </tr>
      </thead>
      <tbody>
        {rows.map((h) => (
          <tr key={h.name}>
            <td><code>{h.name}</code></td>
            <td>
              <span className={`check-status ${HEADER_STATUS_CLASS[h.status]}`}>{h.statusLabel}</span>
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  )
}

const CVSS_RANGES = [
  { label: 'Informational', hint: '0.0', band: 'informational' },
  { label: 'Low', hint: '0.1–3.9', band: 'low' },
  { label: 'Medium', hint: '4.0–6.9', band: 'medium' },
  { label: 'High', hint: '7.0–8.9', band: 'high' },
  { label: 'Critical', hint: '9.0–10.0', band: 'critical' },
]

/** Horizontal CVSS chart using only actual scores; unscored findings are not invented. */
export function CvssChart({ report }: { report: AssessmentReport }) {
  const scored = scoredFindings(report)
  const unscored = report.findings.length - scored.length
  return (
    <div className="cvss-chart">
      {scored.length === 0 ? (
        <p className="field-hint">
          No finding in this assessment carries a CVSS score, so there is nothing to chart. Unscored
          findings are never given an invented score.
        </p>
      ) : (
        <ul className="cvss-bars" aria-label="CVSS base scores by finding">
          {scored.map((f) => (
            <li key={f.id} title={`${f.title}: CVSS ${f.score.toFixed(1)} ${f.rating}`}>
              <span className="cvss-bars__label">{f.title}</span>
              <span className="cvss-bars__track" aria-hidden="true">
                <span
                  className="cvss-bars__bar"
                  style={{ width: `${(f.score / 10) * 100}%`, background: SEVERITY_COLOR[cvssBand(f.score).band] }}
                />
              </span>
              <span className="cvss-bars__value">
                {f.score.toFixed(1)} <span className="cvss-bars__rating">{f.bandLabel} (CVSS)</span>
                <span className="field-hint cvss-bars__sentinel">Sentinel severity: {f.sentinelSeverity}</span>
              </span>
            </li>
          ))}
        </ul>
      )}
      <ul className="cvss-legend" aria-hidden="true">
        {CVSS_RANGES.map((range) => (
          <li key={range.band}>
            <span className="donut__swatch" style={{ background: SEVERITY_COLOR[range.band] }} />
            {range.label} <span className="field-hint">{range.hint}</span>
          </li>
        ))}
      </ul>
      {scored.length > 0 && unscored > 0 && (
        <p className="field-hint">
          {unscored === 1
            ? '1 further finding is omitted from this chart because it is not CVSS-scored.'
            : `${unscored} further findings are omitted from this chart because they are not CVSS-scored.`}{' '}
          CVSS rating is distinct from Sentinel severity.
        </p>
      )}
    </div>
  )
}

// --- main Findings page (aggregates assessments; everything scoped to the current filter) ---

const FINDING_CATEGORIES: { key: string; label: string }[] = [
  { key: 'transport_security', label: 'HTTPS & transport security' },
  { key: 'header_security', label: 'HTTP security headers' },
  { key: 'sql_injection', label: 'SQL injection (SQLi)' },
  { key: 'cross_site_scripting', label: 'Cross-site scripting (XSS)' },
]

function confirmedCounts(findings: FindingOverview[]): {
  counts: Record<string, number>
  total: number
} {
  const counts: Record<string, number> = {}
  let total = 0
  for (const f of findings) {
    if (f.classification !== 'confirmed') continue
    counts[f.severity] = (counts[f.severity] ?? 0) + 1
    total += 1
  }
  return { counts, total }
}

function highestConfirmedSeverity(findings: FindingOverview[]): SeverityLevel | null {
  for (const s of severityOrder) {
    if (findings.some((f) => f.classification === 'confirmed' && f.severity === s)) return s
  }
  return null
}

/**
 * A compact, scoped overview of the findings currently in view. It never derives one
 * overall risk across unrelated targets: that figure appears only when a single target
 * is in scope; otherwise the reader is pointed to each target's own report.
 */
export function FindingsOverview({
  findings,
  totalRecorded,
  singleTargetName,
}: {
  findings: FindingOverview[]
  totalRecorded: number
  singleTargetName: string | null
}) {
  const { counts, total } = confirmedCounts(findings)
  const confirmed = findings.filter((f) => f.classification === 'confirmed').length
  const needsReview = findings.filter((f) => f.classification !== 'confirmed').length
  const topSeverity = highestConfirmedSeverity(findings)
  const scored = findings.filter((f) => f.cvss != null)

  const categoryBars = FINDING_CATEGORIES.map((cat) => ({
    key: cat.key,
    label: cat.label,
    value: findings.filter((f) => f.category === cat.key).length,
  }))

  return (
    <section className="panel findings-overview" aria-label="Findings overview">
      <p className="field-hint findings-overview__scope">
        {singleTargetName
          ? `Scoped to ${singleTargetName}. Covering the ${findings.length} of ${totalRecorded} findings in view.`
          : `Covering the ${findings.length} of ${totalRecorded} findings matching the current filters. Multiple targets are in view, so each target's overall risk stays on its own report.`}
      </p>
      <div className="findings-overview__grid">
        <dl className="report-overview__facts findings-overview__facts">
          <div>
            <dt>Overall risk</dt>
            <dd>
              {singleTargetName ? (
                <span className={`risk-text risk-text--${topSeverity ?? 'none'}`}>
                  {topSeverity ?? 'none in view'}
                </span>
              ) : (
                <span className="field-hint">Per target — see each report</span>
              )}
            </dd>
          </div>
          <div>
            <dt>Findings in view</dt>
            <dd>{findings.length}</dd>
          </div>
          <div>
            <dt>Confirmed</dt>
            <dd>{confirmed}</dd>
          </div>
          <div>
            <dt>Needs review</dt>
            <dd>{needsReview}</dd>
          </div>
        </dl>

        <div className="findings-overview__chart">
          <h5>Confirmed severity</h5>
          <SeverityDonutView counts={counts} total={total} />
        </div>

        <div className="findings-overview__chart">
          <h5>Findings by category</h5>
          <BarList label="Findings by security category" bars={categoryBars} />
        </div>

        <div className="findings-overview__chart findings-overview__chart--wide">
          <h5>CVSS base scores</h5>
          {scored.length === 0 ? (
            <p className="field-hint">
              No finding in view carries a CVSS score, so there is nothing to chart. Unscored
              findings are never given an invented score.
            </p>
          ) : (
            <ul className="cvss-bars" aria-label="CVSS base scores in view">
              {scored.map((f) => {
                const score = f.cvss!.score
                const band = cvssBand(score)
                return (
                  <li key={f.id} title={`${f.title}: CVSS ${score.toFixed(1)} ${f.cvss!.rating}`}>
                    <span className="cvss-bars__label">{f.title}</span>
                    <span className="cvss-bars__track" aria-hidden="true">
                      <span
                        className="cvss-bars__bar"
                        style={{ width: `${(score / 10) * 100}%`, background: SEVERITY_COLOR[band.band] }}
                      />
                    </span>
                    <span className="cvss-bars__value">
                      {score.toFixed(1)} <span className="cvss-bars__rating">{band.label} (CVSS)</span>
                      <span className="field-hint cvss-bars__sentinel">
                        Sentinel severity: {f.severity}
                      </span>
                    </span>
                  </li>
                )
              })}
            </ul>
          )}
        </div>
      </div>
    </section>
  )
}

/**
 * Category summary cards for the findings in view. These show recorded findings only.
 * Absence of a finding here is never shown as a pass — the aggregate list does not carry
 * the per-assessment "not evaluated" scope, which stays on each report.
 */
export function FindingsCategorySummary({ findings }: { findings: FindingOverview[] }) {
  return (
    <div className="category-cards">
      {FINDING_CATEGORIES.map((cat) => {
        const inCat = findings.filter((f) => f.category === cat.key)
        const confirmed = inCat.filter((f) => f.classification === 'confirmed').length
        const modes = new Set(inCat.map((f) => modeOf(f)))
        const status = inCat.length > 0 ? 'issue' : 'not_evaluated'
        return (
          <div className={`category-card ${CHECK_STATUS_CLASS[status]}`} key={cat.key}>
            <div className="category-card__label">{cat.label}</div>
            <div className={`check-status ${CHECK_STATUS_CLASS[status]}`}>
              {inCat.length > 0
                ? `${confirmed} confirmed of ${inCat.length} recorded`
                : 'No finding in current view'}
            </div>
            {inCat.length > 0 && (
              <div className="category-card__count">
                {modes.has('simulated') && <span className="synthetic-tag">synthetic</span>}
                {modes.has('local_lab') && <span className="observed-tag">local lab</span>}
              </div>
            )}
          </div>
        )
      })}
    </div>
  )
}

/** A PDF-inspired detail panel for one finding, from the fields the findings list carries. */
export function FindingDetail({ item }: { item: FindingOverview }) {
  const explain = plainExplanation(item.rule_id)
  const rated = item.classification !== 'inconclusive'
  return (
    <div className="finding-detail">
      <div className="finding-detail__block">
        <h6>What this means</h6>
        <p>{explain.means}</p>
      </div>
      <div className="finding-detail__block">
        <h6>What it could cause</h6>
        <p>{explain.couldCause}</p>
      </div>
      <div className="finding-detail__block">
        <h6>Why it matters</h6>
        <p>{explain.whyMatters}</p>
      </div>
      <div className="finding-detail__block">
        <h6>CVSS base score</h6>
        <CvssDetails item={item} />
      </div>
      <div className="finding-detail__block">
        <h6>Evidence</h6>
        <p>{item.evidence_summary ?? 'No evidence summary was recorded for this finding.'}</p>
      </div>
      {rated && (
        <div className="finding-detail__block">
          <h6>Recommended remediation</h6>
          <p>{item.remediation_title}</p>
        </div>
      )}
    </div>
  )
}
