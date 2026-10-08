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
            ? 'Some submitted values are invalid. Check them and try again.'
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
