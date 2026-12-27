import type { ReactNode } from 'react'
import type {
  AssessmentStatus,
  CvssAssessment,
  FindingClassification,
  OverallRiskLevel,
  SeverityLevel,
} from './api'
import {
  classificationLabels,
  modeLabels,
  modeOf,
  severityOrder,
  statusLabels,
  type Mode,
} from './format'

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
    <span className={`mode-badge mode-badge--${mode}`} title={modeDescriptions[mode]}>
      {modeLabels[mode]}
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
