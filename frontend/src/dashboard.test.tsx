import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { ApiError, type Assessment, type FindingOverview, type SystemInfo, type Target } from './api'
import App from './App'
import { parseRoute } from './hooks'

const api = vi.hoisted(() => ({
  getHealth: vi.fn(),
  getSystemInfo: vi.fn(),
  getTargets: vi.fn(),
  createTarget: vi.fn(),
  getAssessments: vi.fn(),
  getAllAssessments: vi.fn(),
  getFindings: vi.fn(),
  createAssessment: vi.fn(),
  startAssessment: vi.fn(),
  failAssessment: vi.fn(),
  getAssessmentReport: vi.fn(),
  downloadAssessmentReportExport: vi.fn(),
}))

vi.mock('./api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('./api')>()
  return { ...actual, ...api }
})

const CREATED = '2026-10-08T10:00:00Z'

function target(id: number): Target {
  return { id, name: `Target ${id}`, base_url: `https://t${id}.test/`, created_at: CREATED }
}

function assessment(
  id: number,
  targetId: number,
  status: Assessment['status'],
  extra: Partial<Assessment> = {},
): Assessment {
  return {
    id,
    target_application_id: targetId,
    status,
    created_at: CREATED,
    started_at: status === 'pending' ? null : new Date().toISOString(),
    completed_at: null,
    outcome: status === 'completed' ? 'findings_detected' : null,
    error_code: null,
    execution_mode: 'simulated',
    ...extra,
  }
}

function finding(id: number, extra: Partial<FindingOverview>): FindingOverview {
  return {
    id,
    assessment_id: 5,
    target_id: 1,
    target_name: 'Target 1',
    rule_id: 'WEB-HEADER-002',
    title: `Finding ${id}`,
    category: 'header_security',
    classification: 'confirmed',
    severity: 'high',
    confidence: 'high',
    affected_component: 'https://t1.test/shop',
    target_path: '/shop',
    created_at: CREATED,
    execution_mode: 'simulated',
    evidence_summary: null,
    remediation_title: 'Set a policy',
    cvss: null,
    cvss_note: 'Not scored — a missing header is not a proven vulnerability.',
    ...extra,
  }
}

const system: SystemInfo = {
  environment: 'test',
  database_available: true,
  execution_mode: 'simulated',
  simulation_mode: true,
  live_scanning_available: false,
  transport: 'FakeReconnaissanceTransport',
  rules: [
    { rule_id: 'WEB-HEADER-002', title: 'CSP rule', category: 'header_security', severity: 'high' },
  ],
  simulation_targets: [{ url: 'https://compliant.test/', description: 'Compliant' }],
  local_lab: null,
}

function open(hash: string) {
  window.location.hash = hash
  return render(<App />)
}

async function advance(ms: number) {
  await act(async () => {
    await vi.advanceTimersByTimeAsync(ms)
  })
}

function deferred<T>() {
  let resolve: (value: T) => void = () => undefined
  const promise = new Promise<T>((r) => {
    resolve = r
  })
  return { promise, resolve }
}

beforeEach(() => {
  for (const mock of Object.values(api)) mock.mockReset()
  api.getHealth.mockResolvedValue({ status: 'ok' })
  api.getSystemInfo.mockResolvedValue(system)
  api.getTargets.mockResolvedValue([target(1), target(2)])
  api.getAssessments.mockResolvedValue([])
  api.getAllAssessments.mockResolvedValue([])
  api.getFindings.mockResolvedValue([])
})

afterEach(() => {
  vi.useRealTimers()
})

describe('assessment lifecycle refresh', () => {
  it('polls every two seconds while running and stops at a terminal state', async () => {
    vi.useFakeTimers()
    api.getAssessments
      .mockResolvedValueOnce([assessment(10, 1, 'running')])
      .mockResolvedValueOnce([assessment(10, 1, 'running')])
      .mockResolvedValue([
        assessment(10, 1, 'failed', { error_code: 'authorization_denied' }),
      ])
    open('#/targets')
    await advance(0)
    expect(screen.getByText('Running')).not.toBeNull()
    expect(api.getAssessments).toHaveBeenCalledTimes(1)

    await advance(1999)
    expect(api.getAssessments).toHaveBeenCalledTimes(1)
    await advance(1)
    expect(api.getAssessments).toHaveBeenCalledTimes(2)
    await advance(2000)
    expect(screen.getByText('Failed')).not.toBeNull()
    expect(screen.getByText(/Authorization denied/)).not.toBeNull()

    await advance(20_000)
    expect(api.getAssessments).toHaveBeenCalledTimes(3)
  })

  it('keeps retrying after a failed refresh without losing the list', async () => {
    vi.useFakeTimers()
    api.getAssessments
      .mockResolvedValueOnce([assessment(10, 1, 'running')])
      .mockRejectedValueOnce(new ApiError('offline'))
      .mockResolvedValue([assessment(10, 1, 'completed')])
    open('#/targets')
    await advance(0)
    await advance(2000)
    expect(screen.getByText(/Retrying automatically/)).not.toBeNull()
    expect(screen.getByText('Running')).not.toBeNull()
    await advance(2000)
    expect(screen.queryByText(/Retrying automatically/)).toBeNull()
    expect(screen.getByRole('button', { name: 'View report' })).not.toBeNull()
  })

  it('offers to end a run that looks interrupted', async () => {
    api.getAssessments
      .mockResolvedValueOnce([assessment(10, 1, 'running', { started_at: CREATED })])
      .mockResolvedValue([assessment(10, 1, 'failed')])
    api.failAssessment.mockResolvedValue(assessment(10, 1, 'failed'))
    open('#/targets')
    fireEvent.click(await screen.findByRole('button', { name: 'Mark as failed' }))
    expect(await screen.findByText(/marked as failed before/)).not.toBeNull()
    expect(api.failAssessment).toHaveBeenCalledWith(10)
  })

  it('explains an interrupted run', async () => {
    api.getAssessments.mockResolvedValue([
      assessment(10, 1, 'failed', { error_code: 'interrupted' }),
    ])
    open('#/targets')
    expect(await screen.findByText(/^Interrupted\./)).not.toBeNull()
  })
})

describe('target association', () => {
  it('ignores a list response that arrives after another target is selected', async () => {
    const slow = deferred<Assessment[]>()
    api.getAssessments.mockImplementation((id: number) =>
      id === 1 ? slow.promise : Promise.resolve([assessment(22, 2, 'pending')]),
    )
    open('#/targets')
    fireEvent.click(await screen.findByRole('button', { name: /^Target 2/ }))
    expect(await screen.findByText('Assessment #22')).not.toBeNull()
    await act(async () => slow.resolve([assessment(11, 1, 'pending')]))
    expect(screen.queryByText('Assessment #11')).toBeNull()
    expect(screen.getByText('Assessment #22')).not.toBeNull()
  })

  it('does not add a created assessment to a newly selected target', async () => {
    const slow = deferred<Assessment>()
    api.createAssessment.mockReturnValue(slow.promise)
    open('#/targets')
    await screen.findByText('No assessments yet')
    fireEvent.click(screen.getByRole('button', { name: 'New assessment' }))
    fireEvent.click(screen.getByRole('button', { name: /^Target 2/ }))
    await act(async () => slow.resolve(assessment(77, 1, 'pending')))
    expect(await screen.findByText('No assessments yet')).not.toBeNull()
    expect(screen.queryByText('Assessment #77')).toBeNull()
  })

  it('does not open a report that was requested for another target', async () => {
    const slow = deferred<unknown>()
    api.getAssessments.mockImplementation(async (id: number) => [
      assessment(id === 1 ? 11 : 22, id, 'completed'),
    ])
    api.getAssessmentReport.mockReturnValue(slow.promise)
    open('#/targets')
    fireEvent.click(await screen.findByRole('button', { name: 'View report' }))
    fireEvent.click(screen.getByRole('button', { name: /^Target 2/ }))
    await screen.findByText('Assessment #22')
    await act(async () => slow.resolve({ assessment_id: 22 }))
    expect(screen.queryByText('Security Assessment Report')).toBeNull()
  })
})

describe('completed without evaluated checks', () => {
  const unevaluated = assessment(7, 1, 'completed', { outcome: null })
  const message = /No security checks were evaluated\. This is not a clean result/

  it.each([
    ['#/overview', null],
    ['#/overview', 'insufficient_evidence'],
    ['#/reports', null],
    ['#/targets', null],
  ])('is not shown as clean on %s with outcome %s', async (hash, outcome) => {
    const item = { ...unevaluated, outcome }
    api.getAllAssessments.mockResolvedValue([item])
    api.getAssessments.mockResolvedValue([item])
    open(hash)
    const shown = await screen.findByText(message)
    expect(shown.textContent).toMatch(outcome ? /^Not enough evidence\./ : /^Completed by hand\./)
    expect(screen.queryByText(/0 confirmed|No findings from/)).toBeNull()
    expect(screen.queryByText(/has confirmed a weakness/)).toBeNull()
  })

  it('still shows an evaluated clean assessment as zero findings', async () => {
    api.getAllAssessments.mockResolvedValue([
      assessment(8, 1, 'completed', { outcome: 'analysis_complete' }),
    ])
    open('#/overview')
    expect(await screen.findByText('No findings from the evaluated checks')).not.toBeNull()
    expect(screen.queryByText(message)).toBeNull()
  })

  it.each([
    ['authorization_denied', /^Authorization denied\./],
    ['interrupted', /^Interrupted\./],
    ['transport_error', /could not be retrieved/],
    [null, /was marked as failed/],
  ])('names the cause of a failure in the report (%s)', async (errorCode, cause) => {
    api.getAssessmentReport.mockResolvedValue({
      assessment_id: 7,
      status: 'failed',
      outcome: 'execution_failed',
      error_code: errorCode,
      generated_at: CREATED,
      summary: { overall_risk: 'unknown', risk_description: 'Unknown.', confirmed_findings: 0 },
      findings: [],
      recommendations: [],
    })
    open('#/reports/7')
    expect(await screen.findByText(cause)).not.toBeNull()
    expect(screen.queryByText('Confirmed')).toBeNull()
  })

  it('hides zero counts in the report', async () => {
    api.getAssessmentReport.mockResolvedValue({
      assessment_id: 7,
      status: 'completed',
      outcome: null,
      generated_at: CREATED,
      summary: { overall_risk: 'unknown', risk_description: 'Unknown.', confirmed_findings: 0 },
      findings: [],
      recommendations: [],
    })
    open('#/reports/7')
    expect(await screen.findByText(message)).not.toBeNull()
    expect(screen.getByText('Risk: unknown')).not.toBeNull()
    expect(screen.queryByText('Confirmed')).toBeNull()
  })
})

describe('SQL injection and XSS results', () => {
  const sqli = finding(1, {
    rule_id: 'WEB-SQLI-001',
    title: 'SQL Injection in Simulated Response',
    category: 'sql_injection',
    severity: 'critical',
    evidence_summary: 'Parameter id: A quote character caused a database error.',
    remediation_title: 'Use Parameterized Database Queries',
  })
  const script = '<img src=x onerror="window.hacked=1"><script>window.hacked=1</script>'

  function report(extra: object) {
    return {
      assessment_id: 7,
      target_name: 'T',
      target_base_url: 'https://t.test/',
      status: 'completed',
      outcome: 'findings_detected',
      error_code: null,
      generated_at: CREATED,
      execution_mode: 'simulated',
      mode_notice: 'SIMULATED ASSESSMENT: the target was never contacted.',
      summary: {
        overall_risk: 'critical',
        risk_description: 'Critical.',
        severity_counts: { critical: 1 },
        confirmed_findings: 1,
        potential_findings: 0,
        inconclusive_findings: 0,
      },
      findings: [
        {
          ...sqli,
          evidence: { parameter: 'id', synthetic: true },
          remediation: { title: 'Use Parameterized Database Queries', summary: 'Bind values.' },
          ...extra,
        },
      ],
      recommendations: [],
    }
  }

  it('shows category, severity, confidence, evidence and action in the list', async () => {
    api.getFindings.mockResolvedValue([sqli])
    open('#/findings')
    const row = (await screen.findByText(sqli.title)).closest('tr')
    for (const text of [
      'WEB-SQLI-001',
      'SQL injection',
      'Confirmed',
      'high confidence',
      'critical',
      'A quote character caused a database error.',
      'Action: Use Parameterized Database Queries',
    ]) {
      expect(row?.textContent).toContain(text)
    }
    expect(within(row as HTMLElement).getByText('Current')).not.toBeNull()
  })

  it('filters by category', async () => {
    api.getFindings.mockResolvedValue([
      sqli,
      finding(2, { category: 'cross_site_scripting' }),
      finding(3, {}),
    ])
    open('#/findings')
    fireEvent.change(await screen.findByLabelText('Category'), {
      target: { value: 'cross_site_scripting' },
    })
    expect(screen.getByText('Showing 1 of 3')).not.toBeNull()
    expect(screen.getByText('Finding 2')).not.toBeNull()
    expect(screen.queryByText(sqli.title)).toBeNull()
  })

  it('offers no action for an inconclusive check', async () => {
    api.getFindings.mockResolvedValue([{ ...sqli, classification: 'inconclusive' }])
    open('#/findings')
    expect(await screen.findByText('Not rated')).not.toBeNull()
    expect(screen.queryByText('Action:')).toBeNull()
  })

  it('shows the same details, the status and the simulation notice in the report', async () => {
    api.getAssessmentReport.mockResolvedValue(report({}))
    open('#/reports/7')
    const view = await screen.findByRole('region', { name: 'Report for Assessment #7' })
    for (const text of [
      'Assessment statusCompleted',
      'SQL injection',
      'critical',
      'high confidence',
      'A quote character caused a database error.',
      'Action: Use Parameterized Database Queries',
      'never contacted',
    ]) {
      expect(view.textContent).toContain(text)
    }
  })

  it('shows markup in stored values as text and never as elements', async () => {
    const hostile = { title: script, evidence_summary: script, evidence: { parameter: script } }
    api.getFindings.mockResolvedValue([{ ...sqli, ...hostile, target_name: script }])
    api.getAssessmentReport.mockResolvedValue(report(hostile))
    const list = open('#/findings')
    expect((await screen.findAllByText(script)).length).toBeGreaterThan(1)
    expect(list.container.querySelector('script, img')).toBeNull()
    window.location.hash = '#/reports/7'
    await screen.findByRole('region', { name: 'Report for Assessment #7' })
    expect(list.container.querySelector('script, img')).toBeNull()
    expect('hacked' in window).toBe(false)
  })

  it('states that these checks are simulated, or off without simulation mode', async () => {
    const page = open('#/system')
    const row = async () =>
      (await screen.findByText('SQL injection and XSS checks')).closest('tr')?.textContent
    expect(await row()).toContain('Simulated')
    page.unmount()
    api.getSystemInfo.mockResolvedValue({ ...system, simulation_mode: false })
    open('#/system')
    expect(await row()).toContain('Off')
  })
})

describe('CVSS', () => {
  const vector = 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N'
  const scored = finding(1, {
    severity: 'high',
    cvss: { version: '3.1', score: 4.8, rating: 'Medium', vector },
    cvss_note: 'Scenario-based estimate, not verified impact on this target.',
  })
  const unscored = finding(2, {})

  it('has its own column, apart from severity and confidence', async () => {
    api.getFindings.mockResolvedValue([scored, unscored])
    open('#/findings')
    const table = await screen.findByRole('table')
    const headers = within(table).getAllByRole('columnheader').map((cell) => cell.textContent)
    const [first, second] = within(table).getAllByRole('row').slice(1)
    const cell = (row: HTMLElement, name: string) =>
      within(row).getAllByRole('cell')[headers.indexOf(name)].textContent

    expect(cell(first, 'Sentinel severity')).toBe('high')
    expect(cell(first, 'Classification')).toContain('high confidence')
    expect(cell(first, 'CVSS 3.1 base score')).toBe(
      `4.8 Medium (scenario-based estimate)${vector}${scored.cvss_note}`,
    )
    expect(cell(second, 'CVSS 3.1 base score')).toBe(unscored.cvss_note)
  })

  it('keeps the severity filter on Sentinel severity', async () => {
    api.getFindings.mockResolvedValue([scored])
    open('#/findings')
    const filter = await screen.findByLabelText('Sentinel severity')
    fireEvent.change(filter, { target: { value: 'medium' } })
    expect(screen.getByText('Showing 0 of 1')).not.toBeNull()
    fireEvent.change(filter, { target: { value: 'high' } })
    expect(screen.getByText('Showing 1 of 1')).not.toBeNull()
  })

  it('shows a whole score with one decimal, and zero as a score', async () => {
    const score = (value: number, rating: 'None' | 'Critical') => ({
      cvss: { version: '3.1', score: value, rating, vector },
    })
    api.getFindings.mockResolvedValue([
      finding(1, score(10, 'Critical')),
      finding(2, score(0, 'None')),
    ])
    open('#/findings')
    // Scope to the CVSS column cells: the overview chart and each row's expandable detail
    // also print scores, so assert on the column that formats them.
    const table = await screen.findByRole('table')
    const scoreCells = within(table)
      .getAllByRole('cell')
      .filter((cell) => cell.className.includes('cvss-cell'))
    expect(scoreCells.some((cell) => /^10\.0 Critical/.test(cell.textContent ?? ''))).toBe(true)
    expect(scoreCells.some((cell) => /^0\.0 None/.test(cell.textContent ?? ''))).toBe(true)
  })

  it('is shown on each finding of a report, and never on the overall risk', async () => {
    api.getAssessmentReport.mockResolvedValue({
      assessment_id: 7,
      status: 'completed',
      outcome: 'findings_detected',
      generated_at: CREATED,
      execution_mode: 'simulated',
      summary: {
        overall_risk: 'high',
        risk_description: 'High.',
        severity_counts: { high: 2 },
        confirmed_findings: 2,
        potential_findings: 0,
        inconclusive_findings: 0,
      },
      findings: [scored, unscored].map((item) => ({ ...item, remediation: { title: 'Fix' } })),
      recommendations: [],
    })
    open('#/reports/7')
    const [first, second] = await screen.findAllByRole('group', { name: 'CVSS 3.1 base score' })
    expect(first.textContent).toContain(
      `4.8 Medium (scenario-based estimate)${vector}${scored.cvss_note}`,
    )
    expect(second.textContent).toBe(`CVSS 3.1 base score${unscored.cvss_note}`)
    expect(screen.getByText('Risk: high')).not.toBeNull()
    expect(screen.getAllByText('Sentinel severity')).toHaveLength(2)
  })
})

describe('dashboard pages', () => {
  it('reloads the configuration after the backend comes back', async () => {
    vi.useFakeTimers()
    api.getHealth
      .mockResolvedValueOnce({ status: 'ok' })
      .mockRejectedValueOnce(new ApiError('offline'))
      .mockResolvedValue({ status: 'ok' })
    api.getSystemInfo
      .mockResolvedValueOnce({ ...system, simulation_mode: false })
      .mockResolvedValue(system)
    open('#/overview')
    await advance(0)
    expect(screen.getByText(/Simulation mode is off/)).not.toBeNull()
    await advance(5000)
    expect(screen.getByText('Backend Disconnected')).not.toBeNull()
    await advance(5000)
    expect(screen.getByText(/Simulation mode is on/)).not.toBeNull()
    await advance(15_000)
    expect(api.getSystemInfo).toHaveBeenCalledTimes(2)
  })

  it('stops all timers when it is closed', async () => {
    vi.useFakeTimers()
    api.getAssessments.mockResolvedValue([assessment(10, 1, 'running')])
    const { unmount } = open('#/targets')
    await advance(0)
    unmount()
    expect(vi.getTimerCount()).toBe(0)
  })

  it('names the page in the title and offers a skip link', async () => {
    open('#/findings')
    await screen.findByText('No findings recorded')
    expect(document.title).toBe('Findings — Sentinel')
    fireEvent.click(screen.getByRole('button', { name: 'Skip to main content' }))
    expect(document.activeElement).toBe(screen.getByRole('main'))
  })

  it('keeps a new target when an older target list arrives late', async () => {
    const slow = deferred<Target[]>()
    api.getTargets.mockReturnValueOnce(slow.promise).mockResolvedValue([target(1), target(3)])
    api.createTarget.mockResolvedValue(target(3))
    open('#/targets')
    fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'Target 3' } })
    fireEvent.change(screen.getByLabelText('Base URL'), { target: { value: 'https://t3.test/' } })
    fireEvent.click(screen.getByRole('button', { name: 'Save target' }))
    const created = await screen.findByRole('button', { name: /^Target 3/ })
    await act(async () => slow.resolve([target(1)]))
    expect(created.isConnected).toBe(true)
    expect(created.getAttribute('aria-pressed')).toBe('true')
  })

  it('parses routes and falls back to the overview', () => {
    expect(parseRoute('#/reports/12')).toEqual({ page: 'reports', id: 12 })
    expect(parseRoute('#/reports/x1')).toEqual({ page: 'reports', id: null })
    expect(parseRoute('')).toEqual({ page: 'overview', id: null })
    expect(parseRoute('#/unknown')).toEqual({ page: 'overview', id: null })
    expect(parseRoute('#/knowledge')).toEqual({ page: 'knowledge', id: null })
  })

  it('shows the Security Knowledge section from the navigation', async () => {
    open('#/overview')
    const nav = screen.getByRole('navigation', { name: 'Main' })
    window.location.hash = '#/knowledge'
    expect(
      await screen.findByRole('heading', { name: 'Security Knowledge', level: 1 }),
    ).not.toBeNull()
    expect(screen.getByRole('heading', { name: 'HTTP versus HTTPS' })).not.toBeNull()
    expect(screen.getByRole('heading', { name: 'CVSS' })).not.toBeNull()
    expect(within(nav).getByText('Security Knowledge').getAttribute('aria-current')).toBe('page')
  })

  it('marks the active page and changes page from the navigation', async () => {
    open('#/overview')
    const nav = screen.getByRole('navigation', { name: 'Main' })
    expect(within(nav).getByText('Overview').getAttribute('aria-current')).toBe('page')
    window.location.hash = '#/system'
    expect(await screen.findByRole('heading', { name: 'Capabilities' })).not.toBeNull()
    expect(within(nav).getByText('System').getAttribute('aria-current')).toBe('page')
    expect(within(nav).getByText('Overview').getAttribute('aria-current')).toBeNull()
  })

  it('derives overview totals from backend data and keeps inconclusive checks apart', async () => {
    api.getAllAssessments.mockResolvedValue([assessment(5, 1, 'completed')])
    api.getFindings.mockResolvedValue([
      finding(1, { severity: 'high' }),
      finding(2, { severity: 'low' }),
      finding(3, { classification: 'potential' }),
      finding(4, { classification: 'inconclusive' }),
      finding(5, { classification: 'inconclusive' }),
    ])
    open('#/overview')
    const totals = await screen.findByRole('region', { name: 'Workspace totals' })
    expect(within(totals).getByText('Confirmed findings').nextSibling?.textContent).toBe('2')
    expect(within(totals).getByText('Needs review').nextSibling?.textContent).toBe('3')
    const bars = screen.getByRole('list', { name: 'Confirmed findings by severity' })
    expect(within(bars).getByTitle('High: 1')).not.toBeNull()
    expect(screen.getByText('2 confirmed, 1 potential, 2 inconclusive')).not.toBeNull()
  })

  it('does not show a run with only inconclusive checks as free of findings', async () => {
    api.getAllAssessments.mockResolvedValue([
      assessment(5, 1, 'completed', { outcome: 'analysis_complete' }),
    ])
    api.getFindings.mockResolvedValue([finding(1, { classification: 'inconclusive' })])
    open('#/overview')
    expect(await screen.findByText('0 confirmed, 0 potential, 1 inconclusive')).not.toBeNull()
    expect(screen.queryByText(/No findings from/)).toBeNull()
  })

  it('refreshes the overview while an assessment is running', async () => {
    vi.useFakeTimers()
    api.getAllAssessments
      .mockResolvedValueOnce([assessment(5, 1, 'running')])
      .mockResolvedValue([assessment(5, 1, 'completed')])
    open('#/overview')
    await advance(0)
    await advance(2000)
    expect(screen.getByRole('link', { name: '#5' })).not.toBeNull()
    await advance(10_000)
    expect(api.getAllAssessments).toHaveBeenCalledTimes(2)
  })

  it('shows an error with a working retry', async () => {
    api.getFindings.mockRejectedValueOnce(new ApiError('Backend offline'))
    open('#/findings')
    expect((await screen.findByRole('alert')).textContent).toContain('Backend offline')
    fireEvent.click(screen.getByRole('button', { name: 'Try again' }))
    expect(await screen.findByText('No findings recorded')).not.toBeNull()
    expect(screen.queryByRole('alert')).toBeNull()
  })

  it('does not rate inconclusive checks and filters by classification', async () => {
    api.getFindings.mockResolvedValue([
      finding(1, {}),
      finding(2, { classification: 'inconclusive', target_name: 'Other', target_id: 2 }),
    ])
    open('#/findings')
    expect(await screen.findByText('Not rated')).not.toBeNull()
    fireEvent.change(screen.getByLabelText('Classification'), { target: { value: 'confirmed' } })
    await waitFor(() => expect(screen.queryByText('Finding 2')).toBeNull())
    expect(screen.getByText('Finding 1')).not.toBeNull()
    expect(screen.getByText('Showing 1 of 2')).not.toBeNull()
  })

  it('lists only finished assessments as reports', async () => {
    api.getAllAssessments.mockResolvedValue([
      assessment(3, 1, 'completed'),
      assessment(2, 1, 'pending'),
    ])
    open('#/reports')
    expect(await screen.findByRole('link', { name: 'Assessment #3' })).not.toBeNull()
    expect(screen.queryByText('Assessment #2')).toBeNull()
  })

  it('states simulated and unavailable capabilities', async () => {
    open('#/system')
    const row = (await screen.findByText('Live website scanning')).closest('tr')
    expect(row?.textContent).toContain('Not available')
    expect(screen.getByText(/Simulation mode is on for hosts ending in .test/)).not.toBeNull()
  })

  it('no longer offers simulated-example shortcuts and uses a neutral placeholder', async () => {
    // The backend still lists simulation targets; the targets form no longer surfaces them.
    open('#/targets')
    const url = (await screen.findByLabelText('Base URL')) as HTMLInputElement
    expect(screen.queryByText('Use a simulated example:')).toBeNull()
    expect(screen.queryByRole('button', { name: 'compliant.test' })).toBeNull()
    expect(url.placeholder).toBe('https://example.com/')
  })

})
