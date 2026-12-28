import {
  ApiError,
  type Assessment,
  type AssessmentStatus,
  type FindingClassification,
  type SeverityLevel,
} from './api'

export const statusLabels: Record<AssessmentStatus, string> = {
  pending: 'Pending',
  running: 'Running',
  completed: 'Completed',
  failed: 'Failed',
}

export const classificationLabels: Record<FindingClassification, string> = {
  confirmed: 'Confirmed',
  potential: 'Potential',
  inconclusive: 'Inconclusive',
}

export type Mode = 'simulated' | 'local_lab' | 'unknown'

// Presentation labels for the execution mode. The stored values stay 'simulated'/'local_lab';
// only what the operator sees is renamed (simulated → Current, local_lab → Local).
export const modeLabels: Record<Mode, string> = {
  simulated: 'Current',
  local_lab: 'Local',
  unknown: 'Unknown mode',
}

/** Short labels for the on-screen mode badge; kept in step with the full labels above. */
export const modeBadgeLabels: Record<Mode, string> = {
  simulated: 'Current',
  local_lab: 'Local',
  unknown: 'Unknown mode',
}

/** An unexpected value is shown as unknown, never as one of the known modes. */
export function modeOf(item: { execution_mode: string }): Mode {
  const value = item.execution_mode
  return value === 'simulated' || value === 'local_lab' ? value : 'unknown'
}

/** For example "3 current, 1 local". */
export function modeCounts(items: { execution_mode: string }[]): string {
  const count = (mode: Mode) => items.filter((item) => modeOf(item) === mode).length
  const unknown = count('unknown')
  return (
    `${count('simulated')} current, ${count('local_lab')} local` +
    (unknown > 0 ? `, ${unknown} unknown mode` : '')
  )
}

const categoryLabels: Record<string, string> = {
  transport_security: 'Transport security',
  header_security: 'Security headers',
  sql_injection: 'SQL injection',
  cross_site_scripting: 'Cross-site scripting (XSS)',
}

export function categoryLabel(category: string): string {
  return categoryLabels[category] ?? category.replaceAll('_', ' ')
}

export const severityOrder: SeverityLevel[] = ['critical', 'high', 'medium', 'low', 'informational']

/**
 * True if a URL has a username or password part, even an empty one. Works on the
 * text because the URL parser hides empty parts. The backend applies the same rule.
 */
export function hasCredentials(url: string): boolean {
  return /^\s*(?:[a-z][a-z0-9+.-]*:)?[\\/]*[^\\/?#]*@/i.test(url.replace(/[\t\r\n]/g, ''))
}

export function errorMessage(error: unknown): string {
  return error instanceof ApiError
    ? error.message
    : 'Something went wrong. Please try again.'
}

export function formatTimestamp(value: string | null): string {
  if (!value) return '—'
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString()
}

export function isFinished(assessment: Assessment): boolean {
  return assessment.status === 'completed' || assessment.status === 'failed'
}

/**
 * True only if the detection rules ran to the end. An assessment completed by
 * hand has no outcome, and its lack of findings says nothing about the target.
 */
export function checksWereEvaluated(
  assessment: Pick<Assessment, 'status' | 'outcome'>,
): boolean {
  return (
    assessment.status === 'completed' &&
    (assessment.outcome === 'findings_detected' || assessment.outcome === 'analysis_complete')
  )
}

/** Only a run records an outcome, so a completion without one was made by hand. */
export function notEvaluatedMessage(assessment: Pick<Assessment, 'outcome'>): string {
  const cause = assessment.outcome === null ? 'Completed by hand.' : 'Not enough evidence.'
  return `${cause} No security checks were evaluated. This is not a clean result.`
}

const failureMessages: Record<string, string> = {
  authorization_denied:
    'Authorization denied. No valid approval covers this target, so nothing was assessed.',
  scope_denied:
    'Outside the approved scope. The URL path or query string is not permitted, so nothing was assessed.',
  unsafe_destination:
    'Destination blocked. Local, private and metadata addresses cannot be assessed.',
  transport_error: 'The simulated response could not be retrieved, so no checks were run.',
  timed_out: 'The assessment timed out before any evidence was collected.',
  interrupted:
    'Interrupted. The backend stopped before this assessment finished. Create a new one to try again.',
  invalid_request: 'The target URL cannot be assessed. Check the address of this target.',
  response_too_large: 'The response exceeded the size limit, so no checks were run.',
  invalid_response_metadata: 'The response was malformed, so no checks were run.',
  lab_unreachable:
    'The local lab application did not answer correctly or in time, so no checks were run.',
  target_not_recognized:
    'The configured address did not answer like the expected lab application, so no checks were run.',
  authorization_expired:
    'The authorization ended during the run, so the remaining requests were not sent. Create a new assessment to try again.',
  cancelled: 'The run was stopped, so the remaining requests were not sent.',
}

/** Where the general wording would be wrong for a lab run. */
const labFailureMessages: Record<string, string> = {
  authorization_denied:
    'Authorization denied. No valid approval was open for this lab run, so nothing was contacted.',
  unsafe_destination:
    'Destination blocked. The connection did not match the configured lab address.',
  timed_out: 'The lab run reached its time limit, so the remaining requests were not sent.',
}

export function failureMessage(
  assessment: Pick<Assessment, 'error_code' | 'execution_mode'>,
): string {
  if (assessment.error_code) {
    return (
      (modeOf(assessment) === 'local_lab' ? labFailureMessages[assessment.error_code] : undefined) ??
      failureMessages[assessment.error_code] ??
      'The assessment stopped because of an internal error. Create a new one to try again.'
    )
  }
  return 'This assessment was marked as failed before it recorded a result.'
}
