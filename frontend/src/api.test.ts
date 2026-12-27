import { afterEach, describe, expect, it, vi } from 'vitest'
import {
  ApiError,
  apiBaseUrl,
  approveLabAssessment,
  createAssessment,
  createTarget,
  downloadAssessmentReportExport,
  failAssessment,
  getAllAssessments,
  getAssessmentReport,
  getAssessments,
  getFindings,
  getHealth,
  getSystemInfo,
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

  it('constructs the dashboard endpoint paths', async () => {
    const fetchMock = vi.fn().mockImplementation(() => Promise.resolve(jsonResponse([])))
    vi.stubGlobal('fetch', fetchMock)

    await getAllAssessments()
    await getFindings()
    await getSystemInfo()
    await failAssessment(42)

    expect(fetchMock.mock.calls).toEqual([
      [`${apiBaseUrl}/api/assessments`, undefined],
      [`${apiBaseUrl}/api/findings`, undefined],
      [`${apiBaseUrl}/api/system`, undefined],
      [`${apiBaseUrl}/api/assessments/42/fail`, { method: 'POST' }],
    ])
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

  it('sends only the address and confirmation that the backend supplied', async () => {
    const fetchMock = vi.fn().mockImplementation(() => Promise.resolve(jsonResponse({}, 201)))
    vi.stubGlobal('fetch', fetchMock)

    await approveLabAssessment(9, {
      origin: 'http://127.0.0.1:3000',
      application: 'Lab app',
      profile: 'lab-1',
      requests: ['GET /'],
      max_requests: 10,
      approval_seconds: 300,
      confirmation: 'I confirm',
    })
    await startAssessment(9)

    expect(fetchMock.mock.calls).toEqual([
      [
        `${apiBaseUrl}/api/assessments/9/lab-approval`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: '{"origin":"http://127.0.0.1:3000","confirmation":"I confirm"}',
        },
      ],
      [`${apiBaseUrl}/api/assessments/9/start`, { method: 'POST' }],
    ])
  })

  it.each([
    [409, 'lab_not_configured', /Local lab mode is off/],
    [403, 'approval_not_local', /did not come from the dashboard on this computer/],
    [409, 'lab_address_mismatch', /does not match the lab address/],
    [409, 'assessment_not_approvable', /can no longer be approved/],
    [409, 'approval_missing', /No approval was found/],
    [409, 'approval_expired', /approval expired/],
    [409, 'approval_already_used', /already started, so its approval is used/],
    [409, 'lab_busy', /Another local lab assessment is running/],
  ])('explains the refusal %s %s without backend text', async (status, code, message) => {
    const body = { detail: { code, message: 'internal wording' } }
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(jsonResponse(body, status)))
    const error = await startAssessment(9).catch((caught: unknown) => caught)
    expect(error).toMatchObject({ status, code })
    expect((error as Error).message).toMatch(message)
    expect((error as Error).message).not.toContain('internal wording')
  })

  it.each(['new_code', 'constructor', 7])('does not trust an unknown refusal code: %s', async (code) => {
    const body = { detail: { code, message: 'internal wording' } }
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(jsonResponse(body, 409)))
    await expect(startAssessment(9)).rejects.toMatchObject({
      code: null,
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

  it('fetches assessment report from the report endpoint', async () => {
    const mockReport = {
      report_id: 'report_42_1_20261117',
      assessment_id: 42,
      target_id: 1,
      target_name: 'Test App',
      target_base_url: 'https://test.app',
      status: 'completed',
      outcome: 'findings_detected',
      generated_at: '2026-11-17T21:45:00Z',
      summary: {
        overall_risk: 'high',
        risk_description: 'High risk detected',
        total_findings: 1,
        severity_counts: { high: 1 },
        category_counts: { header_security: 1 },
      },
      findings: [],
      recommendations: [],
      advisory_notice: 'Human verification required',
    }
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse(mockReport))
    vi.stubGlobal('fetch', fetchMock)

    const result = await getAssessmentReport(42)
    expect(result).toEqual(mockReport)
    expect(fetchMock).toHaveBeenCalledWith(`${apiBaseUrl}/api/assessments/42/report`, undefined)
  })

  it('explains that an unfinished assessment has no report', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(jsonResponse({ detail: 'running' }, 409)))
    await expect(getAssessmentReport(42)).rejects.toMatchObject({
      status: 409,
      message: 'This assessment has not finished, so it has no report yet.',
    })
  })

  it('downloads assessment report export in markdown or json format', async () => {
    const mockContent = '# Report Markdown'
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(mockContent, {
        status: 200,
        headers: {
          'Content-Type': 'text/markdown; charset=utf-8',
          'Content-Disposition': 'attachment; filename="security_report_assessment_42_20261118.md"',
        },
      }),
    )
    vi.stubGlobal('fetch', fetchMock)

    const { blob, filename } = await downloadAssessmentReportExport(42, 'markdown')
    expect(filename).toBe('security_report_assessment_42_20261118.md')
    expect(await blob.text()).toBe(mockContent)
    expect(fetchMock).toHaveBeenCalledWith(
      `${apiBaseUrl}/api/assessments/42/report/export?format=markdown`,
    )
  })

  it('explains a rejected target URL and falls back to a general message', async () => {
    const reply = (body: unknown) =>
      vi.stubGlobal('fetch', vi.fn().mockResolvedValue(jsonResponse(body, 422)))
    const input = { name: 'T', base_url: 'https://example.test/?token=s3cret' }
    const error = { type: 'value_error', loc: ['body', 'base_url'] }

    reply({ detail: [{ ...error, msg: 'Value error, must not contain passwords' }] })
    await expect(createTarget(input)).rejects.toThrow('The URL must not contain passwords.')

    const general = 'Some submitted values are invalid. Check them and try again.'
    for (const body of [
      { detail: [{ ...error, loc: ['body', 'name'], msg: 'other' }] },
      { detail: 'text' },
      null,
    ]) {
      reply(body)
      await expect(createTarget(input)).rejects.toThrow(general)
    }
  })

  it('throws ApiError with descriptive message when export request fails with 409', async () => {
    const fetchMock = vi.fn().mockResolvedValue(new Response('In progress', { status: 409 }))
    vi.stubGlobal('fetch', fetchMock)

    await expect(downloadAssessmentReportExport(42, 'markdown')).rejects.toThrow(
      'The assessment state has changed. Reports can only be exported for completed or failed assessments.',
    )
  })
})
