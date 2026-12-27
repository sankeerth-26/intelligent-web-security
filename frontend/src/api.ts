export type HealthResponse = { status: 'ok' }

export type Target = {
  id: number
  name: string
  base_url: string
  created_at: string
}

export type AssessmentStatus = 'pending' | 'running' | 'completed' | 'failed'

export type Assessment = {
  id: number
  target_application_id: number
  status: AssessmentStatus
  created_at: string
  started_at: string | null
  completed_at: string | null
  outcome: string | null
  error_code: string | null
  execution_mode: string
}

export type TargetInput = {
  name: string
  base_url: string
}

export class ApiError extends Error {
  readonly status: number | null

  constructor(message: string, status: number | null = null) {
    super(message)
    this.name = 'ApiError'
    this.status = status
  }
}

export const apiBaseUrl = (
  import.meta.env.VITE_API_BASE_URL || 'http://localhost:8000'
).replace(/\/$/, '')

/** Explains a rejected target URL. The backend never repeats the submitted value. */
async function validationMessage(response: Response): Promise<string> {
  try {
    const { detail } = (await response.json()) as {
      detail: { type: string; loc: (string | number)[]; msg: string }[]
    }
    const error = detail.find((item) => item.type === 'value_error' && item.loc[1] === 'base_url')
    if (error) return `The URL ${error.msg.replace(/^Value error, /, '')}.`
  } catch {
    // Fall back to the general message.
  }
  return 'Some submitted values are invalid. Check them and try again.'
}

async function requestJson<T>(path: string, init?: RequestInit): Promise<T> {
  let response: Response
  try {
    response = await fetch(`${apiBaseUrl}${path}`, init)
  } catch {
    throw new ApiError('Unable to reach the backend. Check the connection and try again.')
  }

  if (!response.ok) {
    const message =
      response.status === 404
        ? 'The requested item could not be found.'
        : response.status === 409
          ? 'The assessment state has changed. Refresh and try again.'
          : response.status === 422
            ? await validationMessage(response)
            : 'The backend could not complete the request. Try again.'
    throw new ApiError(message, response.status)
  }

  try {
    return (await response.json()) as T
  } catch {
    throw new ApiError('The backend returned an unreadable response.', response.status)
  }
}

export function getHealth(): Promise<HealthResponse> {
  return requestJson('/api/health')
}

export function getTargets(): Promise<Target[]> {
  return requestJson('/api/targets')
}

export function createTarget(input: TargetInput): Promise<Target> {
  return requestJson('/api/targets', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(input),
  })
}

export function getAssessments(targetId: number): Promise<Assessment[]> {
  return requestJson(`/api/targets/${targetId}/assessments`)
}

export function createAssessment(targetId: number): Promise<Assessment> {
  return requestJson(`/api/targets/${targetId}/assessments`, { method: 'POST' })
}

export function startAssessment(assessmentId: number): Promise<Assessment> {
  return requestJson(`/api/assessments/${assessmentId}/start`, { method: 'POST' })
}

export function getAllAssessments(): Promise<Assessment[]> {
  return requestJson('/api/assessments')
}

export function failAssessment(assessmentId: number): Promise<Assessment> {
  return requestJson(`/api/assessments/${assessmentId}/fail`, { method: 'POST' })
}

export type FindingClassification = 'confirmed' | 'potential' | 'inconclusive'

export type FindingOverview = {
  id: number
  assessment_id: number
  target_id: number
  target_name: string
  rule_id: string
  title: string
  category: string
  classification: FindingClassification
  severity: SeverityLevel
  confidence: string
  affected_component: string
  target_path: string
  created_at: string
  execution_mode: string
  evidence_summary: string | null
  remediation_title: string
}

export function getFindings(): Promise<FindingOverview[]> {
  return requestJson('/api/findings')
}

export type SystemInfo = {
  environment: string
  database_available: boolean
  execution_mode: string
  simulation_mode: boolean
  live_scanning_available: boolean
  transport: string
  rules: { rule_id: string; title: string; category: string; severity: SeverityLevel }[]
  simulation_targets: { url: string; description: string }[]
}

export function getSystemInfo(): Promise<SystemInfo> {
  return requestJson('/api/system')
}

export type SeverityLevel = 'critical' | 'high' | 'medium' | 'low' | 'informational'

export type OverallRiskLevel = 'critical' | 'high' | 'medium' | 'low' | 'none' | 'unknown'

export type RemediationGuidance = {
  reference: string
  title: string
  summary: string
  configuration_example: string
  verification_steps: string
  caveats: string
  priority: number
  severity: SeverityLevel
  advisory_notice: string
}

export type ReportFinding = {
  id: number
  finding_id: string
  rule_id: string
  title: string
  category: string
  severity: SeverityLevel
  confidence: string
  affected_component: string
  target_path: string
  status: string
  evidence: Record<string, unknown> | null
  evidence_summary: string | null
  remediation: RemediationGuidance
  classification: FindingClassification
  created_at: string | null
}

export type ReportSummary = {
  overall_risk: OverallRiskLevel
  risk_description: string
  total_findings: number
  severity_counts: Record<string, number>
  category_counts: Record<string, number>
  confirmed_findings: number
  potential_findings: number
  inconclusive_findings: number
}

export type AssessmentReport = {
  report_id: string
  assessment_id: number
  target_id: number
  target_name: string
  target_base_url: string
  status: AssessmentStatus
  outcome: string | null
  error_code: string | null
  generated_at: string
  summary: ReportSummary
  findings: ReportFinding[]
  recommendations: RemediationGuidance[]
  advisory_notice: string
  execution_mode: string
  simulation_notice: string
}

export async function getAssessmentReport(assessmentId: number): Promise<AssessmentReport> {
  try {
    return await requestJson<AssessmentReport>(`/api/assessments/${assessmentId}/report`)
  } catch (error) {
    if (error instanceof ApiError && error.status === 409) {
      throw new ApiError('This assessment has not finished, so it has no report yet.', 409)
    }
    throw error
  }
}

export type ExportFormat = 'markdown' | 'json'

export async function downloadAssessmentReportExport(
  assessmentId: number,
  format: ExportFormat = 'markdown',
): Promise<{ blob: Blob; filename: string }> {
  const url = `${apiBaseUrl}/api/assessments/${assessmentId}/report/export?format=${encodeURIComponent(format)}`
  let response: Response
  try {
    response = await fetch(url)
  } catch {
    throw new ApiError('Unable to reach the backend. Check the connection and try again.')
  }

  if (!response.ok) {
    const message =
      response.status === 404
        ? 'Assessment report not found.'
        : response.status === 409
          ? 'The assessment state has changed. Reports can only be exported for completed or failed assessments.'
          : response.status === 422
            ? 'Unsupported report export format.'
            : 'The report export could not be generated. Try again.'
    throw new ApiError(message, response.status)
  }

  const disposition = response.headers.get('content-disposition') || ''
  const filenameMatch = disposition.match(/filename="?([^";]+)"?/)
  const filename = filenameMatch ? filenameMatch[1] : `security_report_assessment_${assessmentId}.${format === 'markdown' ? 'md' : 'json'}`
  const blob = await response.blob()
  return { blob, filename }
}
