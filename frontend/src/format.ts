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
}

export function failureMessage(assessment: Pick<Assessment, 'error_code'>): string {
  if (assessment.error_code) {
    return (
      failureMessages[assessment.error_code] ??
      'The assessment stopped because of an internal error. Create a new one to try again.'
    )
  }
  return 'This assessment was marked as failed before it recorded a result.'
}
