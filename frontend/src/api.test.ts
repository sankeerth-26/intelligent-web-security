import { afterEach, describe, expect, it, vi } from 'vitest'
import {
  ApiError,
  apiBaseUrl,
  createAssessment,
  createTarget,
  getAssessments,
  getHealth,
  getTargets,
  startAssessment,
} from './api'

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })
}

afterEach(() => {
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
})

describe('frontend API helpers', () => {
  it('uses the configured API base URL and constructs endpoint paths', async () => {
    const fetchMock = vi.fn().mockImplementation(() => Promise.resolve(jsonResponse([])))
    vi.stubGlobal('fetch', fetchMock)

    await getTargets()
    await getAssessments(12)
    await createAssessment(12)
    await startAssessment(42)

    expect(apiBaseUrl).toBe(
      (import.meta.env.VITE_API_BASE_URL || 'http://localhost:8000').replace(/\/$/, ''),
    )
    expect(fetchMock).toHaveBeenNthCalledWith(1, `${apiBaseUrl}/api/targets`, undefined)
    expect(fetchMock).toHaveBeenNthCalledWith(
      2,
      `${apiBaseUrl}/api/targets/12/assessments`,
      undefined,
    )
    expect(fetchMock).toHaveBeenNthCalledWith(
      3,
      `${apiBaseUrl}/api/targets/12/assessments`,
      { method: 'POST' },
    )
    expect(fetchMock).toHaveBeenNthCalledWith(
      4,
      `${apiBaseUrl}/api/assessments/42/start`,
      { method: 'POST' },
    )
  })

  it('parses successful JSON for health and target creation', async () => {
    const target = {
      id: 3,
      name: 'Example',
      base_url: 'https://example.test',
      created_at: '2026-10-08T10:00:00Z',
    }
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(jsonResponse({ status: 'ok' }))
      .mockResolvedValueOnce(jsonResponse(target, 201))
    vi.stubGlobal('fetch', fetchMock)

    await expect(getHealth()).resolves.toEqual({ status: 'ok' })
    await expect(
      createTarget({ name: 'Example', base_url: 'https://example.test' }),
    ).resolves.toEqual(target)
    expect(fetchMock).toHaveBeenLastCalledWith(`${apiBaseUrl}/api/targets`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'Example', base_url: 'https://example.test' }),
    })
  })

  it('uses a safe message for HTTP errors without exposing backend details', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(
        jsonResponse({ detail: 'database password and internal traceback' }, 500),
      ),
    )

    let caught: unknown
    try {
      await getTargets()
    } catch (error) {
      caught = error
    }
    expect(caught).toMatchObject({
      name: 'ApiError',
      status: 500,
      message: 'The backend could not complete the request. Try again.',
    })
    expect((caught as Error).message).not.toMatch(/database password|traceback/i)
  })

  it('preserves the 409 status for lifecycle conflict handling', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(jsonResponse({ detail: 'conflict' }, 409)))

    await expect(startAssessment(9)).rejects.toMatchObject({
      status: 409,
      message: 'The assessment state has changed. Refresh and try again.',
    })
  })

  it('maps network errors to a safe API error', async () => {
    vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new Error('socket internals')))

    let caught: unknown
    try {
      await createAssessment(4)
    } catch (error) {
      caught = error
    }
    expect(caught).toBeInstanceOf(ApiError)
    expect((caught as Error).message).toBe(
      'Unable to reach the backend. Check the connection and try again.',
    )
  })
})
