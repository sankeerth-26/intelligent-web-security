import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { ApiError, type Assessment, type Target } from './api'
import App from './App'

const api = vi.hoisted(() => ({
  getHealth: vi.fn(),
  getSystemInfo: vi.fn(),
  getTargets: vi.fn(),
  createTarget: vi.fn(),
  getAssessments: vi.fn(),
  createAssessment: vi.fn(),
  startAssessment: vi.fn(),
  getAssessmentReport: vi.fn(),
  downloadAssessmentReportExport: vi.fn(),
}))

vi.mock('./api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('./api')>()
  return { ...actual, ...api }
})

const target: Target = {
  id: 1,
  name: 'Example target',
  base_url: 'https://example.test',
  created_at: '2026-10-08T10:00:00Z',
}

const secondTarget: Target = {
  id: 2,
  name: 'Second target',
  base_url: 'https://second.example.test',
  created_at: '2026-10-08T10:00:00Z',
}

function assessment(id: number, status: Assessment['status']): Assessment {
  return {
    id,
    target_application_id: target.id,
    status,
    created_at: '2026-10-08T10:00:00Z',
    started_at: status === 'pending' ? null : '2026-10-08T10:01:00Z',
    completed_at:
      status === 'completed' || status === 'failed' ? '2026-10-08T10:02:00Z' : null,
    outcome: null,
    error_code: null,
    execution_mode: 'simulated',
  }
}

beforeEach(() => {
  for (const mock of Object.values(api)) mock.mockReset()
  window.location.hash = '#/targets'
  api.getHealth.mockResolvedValue({ status: 'ok' })
  api.getSystemInfo.mockResolvedValue({
    environment: 'test',
    database_available: true,
    execution_mode: 'simulated',
    simulation_mode: false,
    live_scanning_available: false,
    transport: 'FakeReconnaissanceTransport',
    rules: [],
    simulation_targets: [],
  })
  api.getTargets.mockResolvedValue([target])
  api.createTarget.mockResolvedValue(target)
  api.getAssessments.mockResolvedValue([])
  api.createAssessment.mockResolvedValue(assessment(10, 'pending'))
  api.startAssessment.mockResolvedValue(assessment(10, 'running'))
})

describe('target and assessment workspace', () => {
  it('shows the target loading state until the request completes', async () => {
    let resolveTargets: (value: Target[]) => void = () => undefined
    api.getTargets.mockReturnValue(
      new Promise<Target[]>((resolve) => {
        resolveTargets = resolve
      }),
    )
    render(<App />)

    expect(screen.getByText('Loading targets…')).not.toBeNull()
    resolveTargets([])
    expect(await screen.findByText('No targets yet')).not.toBeNull()
  })

  it('loads targets and presents the empty target state', async () => {
    api.getTargets.mockResolvedValue([])
    render(<App />)

    expect(await screen.findByText('No targets yet')).not.toBeNull()
    expect(await screen.findByText('Backend Connected')).not.toBeNull()
  })

  it('creates a target and selects it for assessment loading', async () => {
    const user = userEvent.setup()
    api.getTargets.mockResolvedValueOnce([]).mockResolvedValueOnce([target])
    api.createTarget.mockResolvedValue(target)
    render(<App />)

    await user.type(await screen.findByLabelText('Name'), 'Example target')
    await user.type(screen.getByLabelText('Base URL'), 'https://example.test')
    await user.click(screen.getByRole('button', { name: 'Save target' }))

    expect(await screen.findByRole('button', { name: /^Example target/ })).not.toBeNull()
    expect(await screen.findByText('No assessments yet')).not.toBeNull()
    expect(api.createTarget).toHaveBeenCalledWith({
      name: 'Example target',
      base_url: 'https://example.test',
    })
    expect(api.getAssessments).toHaveBeenCalledWith(target.id)
    expect(screen.getByText(/URL was not contacted/)).not.toBeNull()
  })

  it('shows a safe error when target creation fails', async () => {
    const user = userEvent.setup()
    api.getTargets.mockResolvedValue([])
    api.createTarget.mockRejectedValue(new ApiError('safe validation message', 422))
    render(<App />)

    await user.type(await screen.findByLabelText('Name'), 'Example')
    await user.type(screen.getByLabelText('Base URL'), 'https://example.test')
    await user.click(screen.getByRole('button', { name: 'Save target' }))

    expect(await screen.findByRole('alert')).not.toBeNull()
    expect(screen.getByRole('alert').textContent).toContain('safe validation message')
  })

  it('rejects invalid target input before making an API request', async () => {
    const user = userEvent.setup()
    api.getTargets.mockResolvedValue([])
    render(<App />)

    await user.type(await screen.findByLabelText('Name'), 'Example')
    await user.type(screen.getByLabelText('Base URL'), 'ftp://example.test')
    await user.click(screen.getByRole('button', { name: 'Save target' }))

    expect((await screen.findByRole('alert')).textContent).toContain('absolute HTTP or HTTPS URL')
    expect(api.createTarget).not.toHaveBeenCalled()
  })

  it.each([
    'https://alice:hunter2@example.test/',
    'https://hunter2@example.test/',
    'https://@example.test/',
  ])('rejects credentials in a target URL without repeating them (%s)', async (url) => {
    const user = userEvent.setup()
    api.getTargets.mockResolvedValue([])
    render(<App />)

    await user.type(await screen.findByLabelText('Name'), 'Example')
    await user.type(screen.getByLabelText('Base URL'), url)
    await user.click(screen.getByRole('button', { name: 'Save target' }))

    const alert = await screen.findByRole('alert')
    expect(alert.textContent).toContain('Remove the username and password')
    expect(document.body.textContent).not.toContain('hunter2')
    expect(api.createTarget).not.toHaveBeenCalled()
  })

  it('explains why the backend rejected a URL without repeating it', async () => {
    const user = userEvent.setup()
    const message = 'The URL must not contain passwords, tokens, keys or signatures.'
    api.createTarget.mockRejectedValue(new ApiError(message, 422))
    render(<App />)

    await user.type(await screen.findByLabelText('Name'), 'Example')
    await user.type(screen.getByLabelText('Base URL'), 'https://example.test/?token=s3cret')
    await user.click(screen.getByRole('button', { name: 'Save target' }))

    expect((await screen.findByRole('alert')).textContent).toBe(message)
    expect(document.body.textContent).not.toContain('s3cret')
  })

  it('shows only the masked URL after a target with a query is saved', async () => {
    const user = userEvent.setup()
    const masked = 'https://example.test/?ref=[redacted]'
    const saved = { ...target, base_url: masked }
    api.getTargets.mockResolvedValueOnce([]).mockResolvedValue([saved])
    api.createTarget.mockResolvedValue(saved)
    render(<App />)

    await user.type(await screen.findByLabelText('Name'), 'Example')
    const field = screen.getByLabelText('Base URL') as HTMLInputElement
    expect(field.autocomplete).toBe('off')
    await user.type(field, 'https://example.test/?ref=s3cret')
    await user.click(screen.getByRole('button', { name: 'Save target' }))

    expect((await screen.findAllByText(masked)).length).toBeGreaterThan(0)
    expect(field.value).toBe('')
    expect(document.body.innerHTML).not.toContain('s3cret')
  })

  it('loads assessments when another target is selected', async () => {
    const user = userEvent.setup()
    api.getTargets.mockResolvedValue([target, secondTarget])
    api.getAssessments.mockImplementation(async (targetId: number) =>
      targetId === target.id ? [assessment(11, 'pending')] : [assessment(12, 'running')],
    )
    render(<App />)

    expect(await screen.findByText('Assessment #11')).not.toBeNull()
    await user.click(screen.getByRole('button', { name: /^Second target/ }))

    expect(await screen.findByText('Assessment #12')).not.toBeNull()
    expect(api.getAssessments).toHaveBeenLastCalledWith(secondTarget.id)
  })

  it('creates an assessment and displays its pending status', async () => {
    const user = userEvent.setup()
    api.createAssessment.mockResolvedValue(assessment(15, 'pending'))
    render(<App />)

    await user.click(await screen.findByRole('button', { name: 'New assessment' }))

    expect(await screen.findByText('Assessment #15')).not.toBeNull()
    expect(screen.getByText('Pending')).not.toBeNull()
    expect(api.createAssessment).toHaveBeenCalledWith(target.id)
  })

  it('shows an assessment loading state while its request is pending', async () => {
    api.getAssessments.mockReturnValue(new Promise<Assessment[]>(() => undefined))
    render(<App />)

    expect(await screen.findByText('Loading assessments…')).not.toBeNull()
  })

  it('shows an error when assessment creation fails', async () => {
    const user = userEvent.setup()
    api.createAssessment.mockRejectedValue(new ApiError('safe server message', 500))
    render(<App />)

    await user.click(await screen.findByRole('button', { name: 'New assessment' }))

    expect(await screen.findByRole('alert')).not.toBeNull()
    expect(screen.getByRole('alert').textContent).toContain('safe server message')
  })

  it('renders all statuses and only offers Start for pending assessments', async () => {
    api.getAssessments.mockResolvedValue([
      assessment(21, 'pending'),
      assessment(22, 'running'),
      assessment(23, 'completed'),
      assessment(24, 'failed'),
    ])
    const { container } = render(<App />)

    expect(await screen.findByText('Pending')).not.toBeNull()
    expect(screen.getByText('Running')).not.toBeNull()
    expect(screen.getByText('Failed')).not.toBeNull()
    expect(container.querySelector('.status-pill--completed')?.textContent).toBe('Completed')
    expect(container.querySelector('.status-pill--failed')?.textContent).toBe('Failed')
    expect(screen.getAllByRole('button', { name: 'Start assessment' })).toHaveLength(1)
    expect(screen.getByRole('button', { name: 'Start assessment' })).not.toBeNull()
  })

  it('starts a pending assessment and updates its status', async () => {
    const user = userEvent.setup()
    api.getAssessments.mockResolvedValue([assessment(10, 'pending')])
    api.startAssessment.mockResolvedValue(assessment(10, 'running'))
    render(<App />)

    await user.click(await screen.findByRole('button', { name: 'Start assessment' }))

    expect(await screen.findByText('Running')).not.toBeNull()
    expect(api.startAssessment).toHaveBeenCalledWith(10)
    expect(await screen.findByText('Assessment #10 is now running.')).not.toBeNull()
    expect(screen.queryByRole('button', { name: 'Start assessment' })).toBeNull()
  })

  it('refreshes the assessment list after a 409 conflict', async () => {
    const user = userEvent.setup()
    api.getAssessments
      .mockResolvedValueOnce([assessment(10, 'pending')])
      .mockResolvedValueOnce([assessment(10, 'running')])
    api.startAssessment.mockRejectedValue(
      new ApiError('The assessment state has changed. Refresh and try again.', 409),
    )
    render(<App />)

    await user.click(await screen.findByRole('button', { name: 'Start assessment' }))

    expect((await screen.findByRole('alert')).textContent).toContain('state changed')
    expect(await screen.findByText('Running')).not.toBeNull()
    expect(api.getAssessments).toHaveBeenCalledTimes(2)
  })

  it('shows a safe not-found message and refreshes after a 404', async () => {
    const user = userEvent.setup()
    api.getAssessments.mockResolvedValue([assessment(10, 'pending')])
    api.startAssessment.mockRejectedValue(new ApiError('not found', 404))
    render(<App />)

    await user.click(await screen.findByRole('button', { name: 'Start assessment' }))

    expect((await screen.findByRole('alert')).textContent).toContain('Assessment not found')
    expect(api.getAssessments).toHaveBeenCalledTimes(2)
  })

  it('shows a safe network error when Start fails', async () => {
    const user = userEvent.setup()
    api.getAssessments.mockResolvedValue([assessment(10, 'pending')])
    api.startAssessment.mockRejectedValue(
      new ApiError('Unable to reach the backend. Check the connection and try again.'),
    )
    render(<App />)

    await user.click(await screen.findByRole('button', { name: 'Start assessment' }))

    expect((await screen.findByRole('alert')).textContent).toContain('Unable to reach the backend')
    expect(screen.queryByText(/socket|traceback|internal/i)).toBeNull()
  })

  it('prevents duplicate starts while a request is pending', async () => {
    const user = userEvent.setup()
    let resolveStart: (value: Assessment) => void = () => undefined
    api.getAssessments.mockResolvedValue([assessment(10, 'pending')])
    api.startAssessment.mockReturnValue(
      new Promise<Assessment>((resolve) => {
        resolveStart = resolve
      }),
    )
    render(<App />)

    const startButton = await screen.findByRole('button', { name: 'Start assessment' })
    await user.click(startButton)
    expect((screen.getByRole('button', { name: 'Starting…' }) as HTMLButtonElement).disabled).toBe(true)
    await user.click(screen.getByRole('button', { name: 'Starting…' }))
    expect(api.startAssessment).toHaveBeenCalledTimes(1)

    resolveStart(assessment(10, 'running'))
    await waitFor(() => expect(screen.getByText('Running')).not.toBeNull())
  })

  it('renders View report button for completed assessments and displays report details', async () => {
    const user = userEvent.setup()
    api.getAssessments.mockResolvedValue([assessment(10, 'completed')])
    const mockReport = {
      report_id: 'report_10_1_20261117',
      assessment_id: 10,
      target_id: 1,
      target_name: 'Example target',
      target_base_url: 'https://example.test',
      status: 'completed',
      outcome: 'findings_detected',
      error_code: null,
      generated_at: '2026-10-08T10:05:00Z',
      summary: {
        overall_risk: 'high',
        risk_description: 'High-priority security vulnerabilities were detected.',
        total_findings: 1,
        severity_counts: { critical: 0, high: 1, medium: 0, low: 0, informational: 0 },
        category_counts: { header_security: 1 },
        confirmed_findings: 1,
        potential_findings: 0,
        inconclusive_findings: 0,
      },
      execution_mode: 'simulated',
      mode_notice: 'SIMULATED ASSESSMENT: the target was never contacted.',
      findings: [
        {
          id: 1,
          finding_id: 'f-1',
          rule_id: 'WEB-HEADER-002',
          title: 'Missing Content-Security-Policy',
          category: 'header_security',
          severity: 'high',
          confidence: 'high',
          affected_component: 'https://example.test/app',
          target_path: '/app',
          status: 'confirmed_observation',
          classification: 'confirmed',
          evidence: { status: 'missing_header' },
          cvss: null,
          cvss_note: 'Not scored — a missing header is not a proven vulnerability.',
          remediation: {
            reference: 'REM-2C/v1/WEB-HEADER-002',
            title: 'Implement Content-Security-Policy (CSP)',
            summary: 'Define an explicit Content-Security-Policy to mitigate XSS.',
            configuration_example: "Content-Security-Policy: default-src 'self';",
            verification_steps: 'Inspect response headers with curl.',
            caveats: 'Audit inline scripts before enforcing.',
            priority: 2,
            severity: 'high',
            advisory_notice: 'Human verification required.',
          },
        },
      ],
      recommendations: [],
      advisory_notice: 'Remediation recommendations are automated technical guidance.',
    }
    api.getAssessmentReport.mockResolvedValue(mockReport)
    render(<App />)

    const viewReportButton = await screen.findByRole('button', { name: 'View report' })
    expect(viewReportButton).not.toBeNull()

    await user.click(viewReportButton)
    expect(api.getAssessmentReport).toHaveBeenCalledWith(10)

    expect(await screen.findByText('Security Assessment Report')).not.toBeNull()
    expect(screen.getByText('Risk: high')).not.toBeNull()
    expect(screen.getByText(/SIMULATED ASSESSMENT/)).not.toBeNull()
    expect(screen.getByText(/High-priority security vulnerabilities were detected/)).not.toBeNull()
    expect(screen.getByText('Missing Content-Security-Policy')).not.toBeNull()
    expect(screen.getByText(/^Not scored — a missing header/)).not.toBeNull()
    expect(screen.getByText(/Safety Advisory Notice/)).not.toBeNull()

    // Clicking Hide report collapses the report view
    const hideReportButton = screen.getByRole('button', { name: 'Hide report' })
    await user.click(hideReportButton)
    expect(screen.queryByText('Security Assessment Report')).toBeNull()
  })

  it('shows a visible error message under the assessment card when report fetch fails', async () => {
    const user = userEvent.setup()
    api.getAssessments.mockResolvedValue([assessment(10, 'completed')])
    api.getAssessmentReport.mockRejectedValue(
      new ApiError('Report generation failed for assessment 10.'),
    )
    render(<App />)

    const viewReportButton = await screen.findByRole('button', { name: 'View report' })
    await user.click(viewReportButton)

    const alert = await screen.findByRole('alert')
    expect(alert.textContent).toContain('Report generation failed for assessment 10.')
    expect(screen.queryByText('Security Assessment Report')).toBeNull()
  })

  it('renders Export Markdown and Export JSON buttons and triggers report download', async () => {
    const user = userEvent.setup()
    api.getAssessments.mockResolvedValue([assessment(10, 'completed')])
    const mockReport = {
      assessment_id: 10,
      target_id: 1,
      target_name: 'Example target',
      target_url: 'https://example.test',
      assessment_status: 'completed',
      error_code: null,
      generated_at: '2026-10-08T10:05:00Z',
      summary: {
        overall_risk: 'low',
        risk_description: 'Low-risk security posture.',
        total_findings: 0,
        severity_counts: { critical: 0, high: 0, medium: 0, low: 0, informational: 0 },
        category_counts: {},
      },
      findings: [],
      recommendations: [],
      advisory_notice: 'Advisory notice.',
    }
    api.getAssessmentReport.mockResolvedValue(mockReport)

    const createObjectURLMock = vi.fn().mockReturnValue('blob:test-url')
    const revokeObjectURLMock = vi.fn()
    window.URL.createObjectURL = createObjectURLMock
    window.URL.revokeObjectURL = revokeObjectURLMock

    api.downloadAssessmentReportExport.mockResolvedValue({
      blob: new Blob(['# Report'], { type: 'text/markdown' }),
      filename: 'security_report_assessment_10_20261008T100500Z.md',
    })

    render(<App />)

    const viewReportButton = await screen.findByRole('button', { name: 'View report' })
    await user.click(viewReportButton)

    const exportMarkdownBtn = await screen.findByRole('button', { name: 'Export Markdown' })
    const exportJsonBtn = screen.getByRole('button', { name: 'Export JSON' })
    expect(exportMarkdownBtn).not.toBeNull()
    expect(exportJsonBtn).not.toBeNull()

    await user.click(exportMarkdownBtn)
    expect(api.downloadAssessmentReportExport).toHaveBeenCalledWith(10, 'markdown')
    expect(createObjectURLMock).toHaveBeenCalled()
    await waitFor(() => expect(revokeObjectURLMock).toHaveBeenCalledWith('blob:test-url'))

    api.downloadAssessmentReportExport.mockResolvedValue({
      blob: new Blob(['{"schema_version":"1.0"}'], { type: 'application/json' }),
      filename: 'security_report_assessment_10_20261008T100500Z.json',
    })
    await user.click(exportJsonBtn)
    expect(api.downloadAssessmentReportExport).toHaveBeenCalledWith(10, 'json')
  })

  it('offers a Download PDF button that requests the pdf export', async () => {
    const user = userEvent.setup()
    api.getAssessments.mockResolvedValue([assessment(10, 'completed')])
    api.getAssessmentReport.mockResolvedValue({
      assessment_id: 10,
      target_id: 1,
      target_name: 'Example target',
      target_base_url: 'https://example.test',
      status: 'completed',
      outcome: 'findings_detected',
      error_code: null,
      generated_at: '2026-10-08T10:05:00Z',
      summary: {
        overall_risk: 'low',
        risk_description: 'Low-risk security posture.',
        total_findings: 0,
        severity_counts: { critical: 0, high: 0, medium: 0, low: 0, informational: 0 },
        category_counts: {},
        confirmed_findings: 0,
        potential_findings: 0,
        inconclusive_findings: 0,
      },
      execution_mode: 'simulated',
      mode_notice: 'SIMULATED ASSESSMENT.',
      findings: [],
      recommendations: [],
      advisory_notice: 'Advisory notice.',
      not_evaluated: [],
    })

    window.URL.createObjectURL = vi.fn().mockReturnValue('blob:test-url')
    window.URL.revokeObjectURL = vi.fn()
    api.downloadAssessmentReportExport.mockResolvedValue({
      blob: new Blob(['%PDF-1.4'], { type: 'application/pdf' }),
      filename: 'security_report_assessment_10.pdf',
    })

    render(<App />)
    await user.click(await screen.findByRole('button', { name: 'View report' }))
    const pdfBtn = await screen.findByRole('button', { name: 'Download PDF' })
    await user.click(pdfBtn)
    expect(api.downloadAssessmentReportExport).toHaveBeenCalledWith(10, 'pdf')
  })

  it('renders a visible error notice when report export fails', async () => {
    const user = userEvent.setup()
    api.getAssessments.mockResolvedValue([assessment(10, 'completed')])
    const mockReport = {
      assessment_id: 10,
      target_id: 1,
      target_name: 'Example target',
      target_url: 'https://example.test',
      assessment_status: 'completed',
      error_code: null,
      generated_at: '2026-10-08T10:05:00Z',
      summary: {
        overall_risk: 'low',
        risk_description: 'Low-risk security posture.',
        total_findings: 0,
        severity_counts: { critical: 0, high: 0, medium: 0, low: 0, informational: 0 },
        category_counts: {},
      },
      findings: [],
      recommendations: [],
      advisory_notice: 'Advisory notice.',
    }
    api.getAssessmentReport.mockResolvedValue(mockReport)
    api.downloadAssessmentReportExport.mockRejectedValue(
      new ApiError(
        'The assessment state has changed. Reports can only be exported for completed or failed assessments.',
        409,
      ),
    )

    render(<App />)

    const viewReportButton = await screen.findByRole('button', { name: 'View report' })
    await user.click(viewReportButton)

    const exportMarkdownBtn = await screen.findByRole('button', { name: 'Export Markdown' })
    await user.click(exportMarkdownBtn)

    const alert = await screen.findByRole('alert')
    expect(alert.textContent).toContain(
      'The assessment state has changed. Reports can only be exported for completed or failed assessments.',
    )
  })

  it('safely revokes object URL if an operation fails after URL creation', async () => {
    const user = userEvent.setup()
    api.getAssessments.mockResolvedValue([assessment(10, 'completed')])
    const mockReport = {
      assessment_id: 10,
      target_id: 1,
      target_name: 'Example target',
      target_url: 'https://example.test',
      assessment_status: 'completed',
      error_code: null,
      generated_at: '2026-10-08T10:05:00Z',
      summary: {
        overall_risk: 'low',
        risk_description: 'Low-risk security posture.',
        total_findings: 0,
        severity_counts: { critical: 0, high: 0, medium: 0, low: 0, informational: 0 },
        category_counts: {},
      },
      findings: [],
      recommendations: [],
      advisory_notice: 'Advisory notice.',
    }
    api.getAssessmentReport.mockResolvedValue(mockReport)

    const createObjectURLMock = vi.fn().mockReturnValue('blob:fail-cleanup-url')
    const revokeObjectURLMock = vi.fn()
    window.URL.createObjectURL = createObjectURLMock
    window.URL.revokeObjectURL = revokeObjectURLMock

    api.downloadAssessmentReportExport.mockResolvedValue({
      blob: new Blob(['# Report'], { type: 'text/markdown' }),
      filename: 'report.md',
    })

    render(<App />)

    const viewReportButton = await screen.findByRole('button', { name: 'View report' })
    await user.click(viewReportButton)

    const exportMarkdownBtn = await screen.findByRole('button', { name: 'Export Markdown' })

    vi.spyOn(document.body, 'appendChild').mockImplementationOnce(() => {
      throw new Error('Simulated DOM failure')
    })

    await user.click(exportMarkdownBtn)

    expect(createObjectURLMock).toHaveBeenCalled()
    expect(revokeObjectURLMock).toHaveBeenCalledWith('blob:fail-cleanup-url')
    const alert = await screen.findByRole('alert')
    expect(alert.textContent).toContain('Something went wrong. Please try again.')
  })
})
