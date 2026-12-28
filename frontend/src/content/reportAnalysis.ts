/**
 * Pure, presentation-only analysis of an existing AssessmentReport. It derives
 * category, header and CVSS views ONLY from the response contract already sent by
 * the backend — it adds no scanning, invents no score, and never represents an
 * unevaluated check as passed. All functions are deterministic and side-effect free.
 */

import type { AssessmentReport, ReportFinding, SeverityLevel } from '../api'
import { checksWereEvaluated, modeOf, severityOrder } from '../format'

/** The one lab signal that means a real headless browser was observed executing. */
export const BROWSER_OBSERVED_XSS_SIGNAL = 'lab_xss_executed_with_run_marker'

export type CheckStatus = 'issue' | 'clear' | 'not_evaluated'

export type CategoryView = {
  key: string
  label: string
  status: CheckStatus
  /** Synthetic (simulated) evidence rather than a real observation. */
  simulated: boolean
  /** A real browser observed the behaviour (local lab XSS only). */
  browserObserved: boolean
  findingCount: number
  statusLabel: string
}

export type HeaderStatus = 'present' | 'missing_or_ineffective' | 'not_evaluated'

export type HeaderView = {
  name: string
  status: HeaderStatus
  statusLabel: string
}

export type ScoredFinding = {
  id: number
  title: string
  ruleId: string
  score: number
  rating: string
  sentinelSeverity: SeverityLevel
  band: SeverityLevel
  bandLabel: string
}

const CATEGORY_RULES: { key: string; label: string; rules: string[]; keyword?: RegExp }[] = [
  { key: 'transport_security', label: 'HTTPS & transport security', rules: ['WEB-TRANSPORT-001'] },
  {
    key: 'header_security',
    label: 'HTTP security headers',
    rules: ['WEB-HEADER-001', 'WEB-HEADER-002', 'WEB-HEADER-003', 'WEB-HEADER-004'],
  },
  {
    key: 'sql_injection',
    label: 'SQL injection (SQLi)',
    rules: ['WEB-SQLI-001'],
    keyword: /sql injection/i,
  },
  {
    key: 'cross_site_scripting',
    label: 'Cross-site scripting (XSS)',
    rules: ['WEB-XSS-001'],
    keyword: /cross-site scripting/i,
  },
]

/** Headers we can speak to, mapped to the rule that evaluates each (null = no rule). */
const HEADER_RULES: { name: string; rule: string | null }[] = [
  { name: 'Content-Security-Policy', rule: 'WEB-HEADER-002' },
  { name: 'Strict-Transport-Security', rule: 'WEB-HEADER-003' },
  { name: 'X-Content-Type-Options', rule: 'WEB-HEADER-001' },
  { name: 'X-Frame-Options', rule: 'WEB-HEADER-004' },
  { name: 'Referrer-Policy', rule: null },
]

const STATUS_LABELS: Record<CheckStatus, string> = {
  issue: 'Issue detected',
  clear: 'No issue detected within evaluated scope',
  not_evaluated: 'Not evaluated',
}

function findingsFor(report: AssessmentReport, rules: string[]): ReportFinding[] {
  return report.findings.filter((f) => rules.includes(f.rule_id))
}

function isSyntheticEvidence(f: ReportFinding): boolean {
  return (f.evidence as { synthetic?: unknown } | null)?.synthetic === true
}

function isBrowserObserved(f: ReportFinding): boolean {
  const ev = f.evidence as { synthetic?: unknown; signal?: unknown } | null
  return ev?.synthetic === false || ev?.signal === BROWSER_OBSERVED_XSS_SIGNAL
}

/** True only when the backend says this specific check was NOT evaluated. */
function categoryNotEvaluated(
  report: AssessmentReport,
  keyword: RegExp | undefined,
  rulesRan: boolean,
): boolean {
  if (!rulesRan) return true
  if (!keyword) return false
  return (report.not_evaluated ?? []).some((line) => keyword.test(line))
}

export function categoryViews(report: AssessmentReport): CategoryView[] {
  const rulesRan = checksWereEvaluated(report)
  const simulatedMode = modeOf(report) === 'simulated'
  return CATEGORY_RULES.map(({ key, label, rules, keyword }) => {
    const findings = findingsFor(report, rules)
    if (findings.length > 0) {
      const simulated = simulatedMode || findings.some(isSyntheticEvidence)
      const browserObserved = findings.some(isBrowserObserved)
      let statusLabel = STATUS_LABELS.issue
      if (simulated) statusLabel = 'Simulated finding'
      else if (browserObserved) statusLabel = 'Issue detected (browser-observed)'
      return {
        key,
        label,
        status: 'issue' as const,
        simulated,
        browserObserved,
        findingCount: findings.length,
        statusLabel,
      }
    }
    const status: CheckStatus = categoryNotEvaluated(report, keyword, rulesRan)
      ? 'not_evaluated'
      : 'clear'
    const statusLabel =
      status === 'clear' && simulatedMode
        ? 'No issue detected within evaluated scope (simulated)'
        : STATUS_LABELS[status]
    return { key, label, status, simulated: false, browserObserved: false, findingCount: 0, statusLabel }
  })
}

export function headerViews(report: AssessmentReport): HeaderView[] {
  const rulesRan = checksWereEvaluated(report)
  return HEADER_RULES.map(({ name, rule }) => {
    if (rule === null) {
      return { name, status: 'not_evaluated' as const, statusLabel: 'Not evaluated' }
    }
    const hasFinding = report.findings.some((f) => f.rule_id === rule)
    if (hasFinding) {
      return { name, status: 'missing_or_ineffective' as const, statusLabel: 'Missing or ineffective' }
    }
    if (!rulesRan) return { name, status: 'not_evaluated' as const, statusLabel: 'Not evaluated' }
    return { name, status: 'present' as const, statusLabel: 'Present' }
  })
}

export function cvssBand(score: number): { band: SeverityLevel; label: string } {
  if (score >= 9.0) return { band: 'critical', label: 'Critical' }
  if (score >= 7.0) return { band: 'high', label: 'High' }
  if (score >= 4.0) return { band: 'medium', label: 'Medium' }
  if (score > 0.0) return { band: 'low', label: 'Low' }
  return { band: 'informational', label: 'Informational' }
}

/** Only findings that actually carry a CVSS score. Unscored findings are excluded. */
export function scoredFindings(report: AssessmentReport): ScoredFinding[] {
  return report.findings
    .filter((f) => f.cvss !== null)
    .map((f) => {
      const { band, label } = cvssBand(f.cvss!.score)
      return {
        id: f.id,
        title: f.title,
        ruleId: f.rule_id,
        score: f.cvss!.score,
        rating: f.cvss!.rating,
        sentinelSeverity: f.severity,
        band,
        bandLabel: label,
      }
    })
}

/** Confirmed-only severity distribution, ordered, with a total. */
export function confirmedSeverityDistribution(
  report: AssessmentReport,
): { order: SeverityLevel[]; counts: Record<string, number>; total: number } {
  const counts = report.summary.severity_counts ?? {}
  const total = severityOrder.reduce((sum, s) => sum + (counts[s] ?? 0), 0)
  return { order: severityOrder, counts, total }
}
