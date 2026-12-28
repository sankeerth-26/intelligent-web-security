import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { StrictMode } from 'react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { ApiError, type Assessment, type LocalLab, type SystemInfo } from './api'
import App from './App'

const api = vi.hoisted(() => ({
  getHealth: vi.fn(),
  getSystemInfo: vi.fn(),
  getTargets: vi.fn(),
  createTarget: vi.fn(),
  getAssessments: vi.fn(),
  getAllAssessments: vi.fn(),
  getFindings: vi.fn(),
  createAssessment: vi.fn(),
  approveLabAssessment: vi.fn(),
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
// Simulated mode is shown as "Current" and local_lab as "Local" everywhere.
const LAB_BADGE = 'Local'

const lab: LocalLab = {
  origin: 'http://127.0.0.1:3000',
  application: 'OWASP Juice Shop',
  profile: 'lab-1',
  requests: ['GET /rest/admin/application-version', 'GET /'],
  max_requests: 10,
  approval_seconds: 300,
  confirmation: 'I am authorized to assess this local application',
}

const system: SystemInfo = {
  environment: 'test',
  database_available: true,
  execution_mode: 'simulated',
  simulation_mode: true,
  live_scanning_available: false,
  transport: 'FakeReconnaissanceTransport',
  rules: [],
  simulation_targets: [],
  local_lab: lab,
}

function assessment(id: number, extra: Partial<Assessment> = {}): Assessment {
  return {
    id,
    target_application_id: 1,
    status: 'pending',
    created_at: CREATED,
    started_at: null,
    completed_at: null,
    outcome: null,
    error_code: null,
    execution_mode: 'local_lab',
    lab_profile: 'lab-1',
    target_version: null,
    ...extra,
  }
}

const done = { status: 'completed', outcome: 'analysis_complete' } as const
const oneOfEach = [
  assessment(1, { ...done, execution_mode: 'simulated', lab_profile: null }),
  assessment(2, done),
  assessment(3, { ...done, execution_mode: 'future_mode', lab_profile: null }),
]

function finding(id: number, execution_mode: string) {
  return {
    id,
    assessment_id: id,
    target_id: 1,
    target_name: 'Lab',
    rule_id: 'WEB-HEADER-002',
    title: `Finding ${id}`,
    category: 'header_security',
    classification: 'confirmed',
    severity: 'high',
    confidence: 'high',
    affected_component: 'x',
    target_path: '/',
    created_at: CREATED,
    execution_mode,
    evidence_summary: null,
    remediation_title: 'Set a policy',
    cvss: null,
    cvss_note: 'Not scored — a missing header is not a proven vulnerability.',
  }
}

function report(extra: object) {
  return {
    assessment_id: 2,
    target_name: 'Lab',
    target_base_url: lab.origin,
    status: 'completed',
    outcome: 'analysis_complete',
    error_code: null,
    generated_at: CREATED,
    summary: {
      overall_risk: 'none',
      risk_description: 'No findings.',
      severity_counts: {},
      confirmed_findings: 0,
      potential_findings: 0,
      inconclusive_findings: 0,
    },
    findings: [],
    recommendations: [],
    execution_mode: 'local_lab',
    mode_notice: 'LOCAL LAB ASSESSMENT: real responses of a lab application.',
    lab_profile: 'lab-1',
    target_version: '20.5.0',
    not_evaluated: ['SQL injection', 'Cross-site scripting'],
    ...extra,
  }
}

function approval(extra: object = {}) {
  return {
    assessment_id: 5,
    origin: lab.origin,
    application: lab.application,
    max_requests: 10,
    expires_at: new Date(Date.now() + 300_000).toISOString(),
    ...extra,
  }
}

function refusal(code: string, status = 409) {
  return new ApiError(`refused: ${code}`, status, code)
}

function open(hash: string) {
  window.location.hash = hash
  return render(<App />)
}

async function openDialog() {
  open('#/targets')
  fireEvent.click(await screen.findByRole('button', { name: 'Review and approve' }))
  return screen.getByRole('dialog', { name: 'Approve local lab assessment #5' })
}

const button = (name: string) => screen.getByRole('button', { name }) as HTMLButtonElement
const checkbox = () => screen.getByRole('checkbox') as HTMLInputElement

async function approve() {
  fireEvent.click(checkbox())
  fireEvent.click(button('Approve'))
  await screen.findByRole('button', { name: 'Start assessment' })
}

beforeEach(() => {
  for (const mock of Object.values(api)) mock.mockReset()
  api.getHealth.mockResolvedValue({ status: 'ok' })
  api.getSystemInfo.mockResolvedValue(system)
  api.getTargets.mockResolvedValue([
    { id: 1, name: 'Lab', base_url: lab.origin, created_at: CREATED },
    { id: 2, name: 'Other', base_url: 'https://other.test/', created_at: CREATED },
  ])
  api.getAssessments.mockResolvedValue([assessment(5)])
  api.getAllAssessments.mockResolvedValue([])
  api.getFindings.mockResolvedValue([])
  api.approveLabAssessment.mockImplementation(async () => approval())
})

afterEach(() => {
  vi.useRealTimers()
})

describe('mode labels', () => {
  it.each(['#/overview', '#/reports', '#/findings'])(
    'labels every row and filters by mode on %s',
    async (hash) => {
      api.getAllAssessments.mockResolvedValue(oneOfEach)
      api.getFindings.mockResolvedValue([
        finding(1, 'simulated'),
        finding(2, 'local_lab'),
        finding(3, 'future_mode'),
      ])
      open(hash)
      const rows = async () => within(await screen.findByRole('table')).getAllByRole('row').slice(1)
      const labels = ['Current', LAB_BADGE, 'Unknown mode']
      const shown = await rows()
      expect(shown).toHaveLength(3)
      shown.forEach((row, index) => {
        for (const label of labels) {
          expect(within(row).queryAllByText(label)).toHaveLength(label === labels[index] ? 1 : 0)
        }
      })

      for (const [value, label] of [
        ['simulated', 'Current'],
        ['local_lab', LAB_BADGE],
        ['unknown', 'Unknown mode'],
      ]) {
        fireEvent.change(screen.getByLabelText('Mode'), { target: { value } })
        const [row, ...others] = await rows()
        expect(others).toHaveLength(0)
        expect(within(row).getByText(label)).not.toBeNull()
      }
    },
  )

  it('labels each assessment on the targets page', async () => {
    api.getAssessments.mockResolvedValue(oneOfEach)
    open('#/targets')
    const list = await screen.findByRole('list', { name: 'Assessments for selected target' })
    const cards = within(list).getAllByRole('listitem')
    expect(within(cards[0]).getByText('Current')).not.toBeNull()
    expect(within(cards[1]).getByText(LAB_BADGE)).not.toBeNull()
    expect(within(cards[2]).getByText('Unknown mode')).not.toBeNull()
  })

  it('splits the overview totals by mode and says when they are combined', async () => {
    api.getAllAssessments.mockResolvedValue(oneOfEach.slice(0, 2))
    api.getFindings.mockResolvedValue([finding(1, 'simulated'), finding(2, 'local_lab')])
    open('#/overview')
    const totals = await screen.findByRole('region', { name: 'Workspace totals' })
    expect(within(totals).getByText('2 finished; 1 current, 1 local')).not.toBeNull()
    expect(within(totals).getByText('1 current, 1 local')).not.toBeNull()
    expect(screen.getByText(/combine current and local results/)).not.toBeNull()

    fireEvent.change(screen.getByLabelText('Mode'), { target: { value: 'local_lab' } })
    expect(within(totals).getByText('Confirmed findings').nextSibling?.textContent).toBe('1')
    expect(within(totals).getByText('0 current, 1 local')).not.toBeNull()
    expect(screen.queryByText(/combine current and local results/)).toBeNull()
  })

  it('shows the notice, version and unevaluated checks in a lab report', async () => {
    api.getAssessmentReport.mockResolvedValue(report({}))
    open('#/reports/2')
    const view = await screen.findByRole('region', { name: 'Report for Assessment #2' })
    // "Local" is now the label everywhere in the report: the mode badge, the facts "Mode"
    // field and the security-overview "Execution mode" field.
    expect(within(view).getAllByText(LAB_BADGE)).toHaveLength(3)
    expect(within(view).getByText(/^LOCAL LAB ASSESSMENT/).className).toContain('local_lab')
    expect(within(view).getByText('20.5.0')).not.toBeNull()
    expect(within(view).getByText(/does not mean that the application is safe/)).not.toBeNull()
    expect(within(view).getByText('SQL injection')).not.toBeNull()
    expect(within(view).getByText('Cross-site scripting')).not.toBeNull()
    expect(view.textContent).not.toMatch(/simulated/i)
  })

  it('does not vouch for a report with an unknown mode', async () => {
    api.getAssessmentReport.mockResolvedValue(
      report({ execution_mode: 'future_mode', mode_notice: 'SIMULATED ASSESSMENT' }),
    )
    open('#/reports/2')
    expect(await screen.findByText(/not known how these results were produced/)).not.toBeNull()
    expect(screen.queryByText('SIMULATED ASSESSMENT')).toBeNull()
  })
})

describe('current mode', () => {
  const banner = () => screen.getAllByRole('note')[0].textContent

  it('names the one lab address only while the lab is on', async () => {
    const page = open('#/system')
    await screen.findByRole('heading', { name: 'Local lab limits' })
    expect(banner()).toContain(`can contact ${lab.application} at ${lab.origin}`)
    expect(banner()).not.toContain('no website is contacted')
    for (const request of lab.requests) expect(screen.getByText(request)).not.toBeNull()
    page.unmount()

    api.getSystemInfo.mockResolvedValue({ ...system, local_lab: null })
    open('#/system')
    const row = (await screen.findByText('Local lab assessments')).closest('tr')
    expect(row?.textContent).toContain('Off')
    expect(banner()).toContain('no website is contacted')
    expect(document.body.textContent).not.toContain(lab.origin)
  })

  it.each([
    ['the lab is off', null, 'Off'],
    ['the default profile is active', 'juice-shop-1', 'Off'],
    ['an unknown profile is active', 'juice-shop-sqli-2', 'Off'],
    ['the SQL injection profile is active', 'juice-shop-sqli-1', 'On'],
  ])('describes the SQL injection test correctly when %s', async (_case, profile, state) => {
    const cells = async (name: string) => {
      const row = (await screen.findByText(name)).closest('tr') as HTMLElement
      return within(row).getAllByRole('cell').map((cell) => cell.textContent)
    }
    for (const simulation_mode of [true, false]) {
      const local_lab = profile ? { ...lab, profile } : null
      api.getSystemInfo.mockResolvedValue({ ...system, simulation_mode, local_lab })
      const page = open('#/system')

      const [, shownState, detail] = await cells('SQL injection test in the local lab')
      expect(shownState).toBe(state)
      if (state === 'On') {
        expect(detail).toContain('Profile juice-shop-sqli-1 is active. An approved run sends')
        expect(detail).toContain('XSS is not tested. This setting is not a test result.')
      } else {
        expect(detail).toContain('Available only with the local lab and its separate profile juice-shop-sqli-1')
        expect(detail).not.toContain('sends')
        expect(detail?.includes('do not test for SQL injection')).toBe(profile !== null)
      }
      expect(detail).not.toMatch(/demonstrated|verified|proven/i)

      // The simulated checks have their own row, which does not depend on the lab.
      const simulated = await cells('SQL injection and XSS checks')
      expect(simulated[1]).toBe(simulation_mode ? 'Simulated' : 'Off')
      expect(simulated[2]).toContain('They test no real application.')
      expect(simulated[2]).not.toMatch(/lab/i)
      page.unmount()
    }
  })

  it('makes no claim while the configuration is unknown', async () => {
    api.getSystemInfo.mockRejectedValue(new ApiError('offline'))
    open('#/overview')
    await screen.findByText('No assessments yet')
    expect(banner()).toContain('not known yet')
    expect(banner()).not.toMatch(/simulated|contacted/)
  })
})

describe('approval dialog', () => {
  it('shows every fixed detail and offers nothing to edit', async () => {
    const dialog = await openDialog()
    for (const text of [
      '#5 for Lab',
      lab.application,
      lab.origin,
      ...lab.requests,
      'At most 10 for this run',
      'Expires 5 minutes after you approve, for one start',
      lab.confirmation,
    ]) {
      expect(dialog.textContent).toContain(text)
    }
    const inputs = dialog.querySelectorAll('input, select, textarea')
    expect(inputs).toHaveLength(1)
    expect(inputs[0]).toBe(checkbox())
  })

  it('shows each test input as plain text before approval', async () => {
    const requests = [
      ...lab.requests,
      "GET /rest/products/search?q=apple' (test input: one quote)",
      "GET /rest/products/search?q=apple%' AND '1%'='1 (test input: true)",
      'GET /<img src=x> (test input: markup)',
    ]
    api.getSystemInfo.mockResolvedValue({ ...system, local_lab: { ...lab, requests } })
    const dialog = await openDialog()
    const list = within(dialog).getByRole('list', { name: 'Fixed requests' })
    const shown = within(list).getAllByRole('listitem').map((item) => item.textContent)
    expect(shown).toEqual(requests)
    expect(dialog.querySelector('img')).toBeNull()
    expect(api.approveLabAssessment).not.toHaveBeenCalled()
  })

  it('opens in development mode, where React runs effects twice', async () => {
    window.location.hash = '#/targets'
    render(
      <StrictMode>
        <App />
      </StrictMode>,
    )
    fireEvent.click(await screen.findByRole('button', { name: 'Review and approve' }))
    expect(screen.getByRole('dialog').textContent).toContain(lab.origin)
  })

  it('needs the confirmation, then a separate start', async () => {
    const running = assessment(5, { status: 'running', started_at: new Date().toISOString() })
    api.startAssessment.mockResolvedValue(running)
    const dialog = await openDialog()
    expect(checkbox().checked).toBe(false)
    expect(button('Approve').disabled).toBe(true)
    fireEvent.click(button('Approve'))
    expect(api.approveLabAssessment).not.toHaveBeenCalled()
    expect(screen.queryByRole('button', { name: 'Start assessment' })).toBeNull()

    api.getAssessments.mockResolvedValue([running])
    await approve()
    expect(api.approveLabAssessment.mock.calls).toEqual([[5, lab]])
    expect(api.startAssessment).not.toHaveBeenCalled()
    expect(dialog.textContent).toMatch(/Valid until .+, for one start/)
    expect(dialog.textContent).toMatch(/Time left to start: [45]:\d\d/)

    fireEvent.click(button('Start assessment'))
    fireEvent.click(button('Starting…'))
    expect(await screen.findByText('Assessment #5 is now running.')).not.toBeNull()
    expect(api.startAssessment.mock.calls).toEqual([[5]])
    expect(screen.queryByRole('dialog')).toBeNull()
  })

  it('cannot approve twice or be cancelled while the backend is answering', async () => {
    api.approveLabAssessment.mockReturnValue(new Promise(() => undefined))
    const dialog = await openDialog()
    fireEvent.click(checkbox())
    fireEvent.click(button('Approve'))
    fireEvent.click(button('Approving…'))
    expect(api.approveLabAssessment).toHaveBeenCalledTimes(1)
    expect(button('Cancel').disabled).toBe(true)
    fireEvent(dialog, new Event('cancel', { cancelable: true }))
    expect(screen.queryByRole('dialog')).not.toBeNull()
  })

  it.each([
    'lab_not_configured',
    'approval_not_local',
    'lab_address_mismatch',
    'assessment_not_approvable',
    'approval_already_used',
  ])('explains the rejected approval %s and offers no start', async (code) => {
    api.approveLabAssessment.mockRejectedValue(refusal(code))
    await openDialog()
    fireEvent.click(checkbox())
    fireEvent.click(button('Approve'))
    expect((await screen.findByRole('alert')).textContent).toBe(`refused: ${code}`)
    expect(screen.queryByRole('button', { name: /^(Approve|Start assessment)$/ })).toBeNull()
    fireEvent.click(button('Close'))
    await waitFor(() => expect(api.getAssessments).toHaveBeenCalledTimes(2))
    expect(api.startAssessment).not.toHaveBeenCalled()
  })

  it.each([
    { assessment_id: 6 },
    { origin: 'http://127.0.0.1:4000' },
    { max_requests: 11 },
  ])('does not use an approval that differs from what was shown: %o', async (extra) => {
    api.approveLabAssessment.mockResolvedValue(approval(extra))
    await openDialog()
    fireEvent.click(checkbox())
    fireEvent.click(button('Approve'))
    expect((await screen.findByRole('alert')).textContent).toContain('does not match')
    expect(screen.queryByRole('button', { name: 'Start assessment' })).toBeNull()
  })

  it.each(['approval_missing', 'approval_expired'])(
    'asks for a new confirmation when the start reports %s',
    async (code) => {
      api.startAssessment.mockRejectedValue(refusal(code))
      await openDialog()
      await approve()
      fireEvent.click(button('Start assessment'))
      expect((await screen.findByRole('alert')).textContent).toBe(`refused: ${code}`)
      expect(checkbox().checked).toBe(false)
      expect(button('Approve').disabled).toBe(true)
      expect(screen.queryByRole('button', { name: 'Start assessment' })).toBeNull()
    },
  )

  it('keeps the approval while another lab run is active', async () => {
    api.startAssessment.mockRejectedValue(refusal('lab_busy'))
    await openDialog()
    await approve()
    fireEvent.click(button('Start assessment'))
    await screen.findByRole('alert')
    expect(button('Start assessment').disabled).toBe(false)
    expect(api.approveLabAssessment).toHaveBeenCalledTimes(1)
  })

  it('says that the previous run may still be stopping', async () => {
    const real = await vi.importActual<typeof import('./api')>('./api')
    const body = JSON.stringify({ detail: { code: 'lab_busy', message: 'internal wording' } })
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response(body, { status: 409 })))
    api.startAssessment.mockImplementation(real.startAssessment)
    try {
      await openDialog()
      await approve()
      fireEvent.click(button('Start assessment'))
      expect((await screen.findByRole('alert')).textContent).toMatch(/running or still stopping/)
      expect(button('Start assessment').disabled).toBe(false)
    } finally {
      vi.unstubAllGlobals()
    }
  })

  it('ends after a reused approval and never starts by itself again', async () => {
    api.startAssessment.mockRejectedValue(refusal('approval_already_used'))
    await openDialog()
    await approve()
    fireEvent.click(button('Start assessment'))
    await screen.findByRole('alert')
    expect(screen.queryByRole('button', { name: /^(Approve|Start assessment)$/ })).toBeNull()
    expect(api.startAssessment).toHaveBeenCalledTimes(1)
  })

  it('says so when it is unclear whether the run started', async () => {
    api.startAssessment.mockRejectedValue(new ApiError('Unable to reach the backend.'))
    await openDialog()
    await approve()
    fireEvent.click(button('Start assessment'))
    expect((await screen.findByRole('alert')).textContent).toContain('not clear whether')
    expect(screen.queryByRole('button', { name: 'Start assessment' })).toBeNull()
  })

  it('removes the start button when the approval time ends', async () => {
    vi.useFakeTimers()
    open('#/targets')
    await act(async () => vi.advanceTimersByTimeAsync(0))
    fireEvent.click(button('Review and approve'))
    fireEvent.click(checkbox())
    fireEvent.click(button('Approve'))
    await act(async () => vi.advanceTimersByTimeAsync(298_000))
    expect(button('Start assessment')).not.toBeNull()
    await act(async () => vi.advanceTimersByTimeAsync(3000))
    expect(screen.queryByRole('button', { name: 'Start assessment' })).toBeNull()
    expect(screen.getByRole('alert').textContent).toContain('approval expired')
    expect(checkbox().checked).toBe(false)
  })

  it.each(['', 'not a time', '2020-01-01T00:00:00Z'])(
    'treats an approval with the expiry "%s" as expired',
    async (expires_at) => {
      api.approveLabAssessment.mockResolvedValue(approval({ expires_at }))
      await openDialog()
      fireEvent.click(checkbox())
      fireEvent.click(button('Approve'))
      expect((await screen.findByRole('alert')).textContent).toContain('approval expired')
      expect(screen.queryByRole('button', { name: 'Start assessment' })).toBeNull()
    },
  )
})

describe('prevention of incorrect lab starts', () => {
  it.each([
    ['the lab is off', { local_lab: null }, {}, /Local lab mode is off/],
    ['the profile changed', {}, { lab_profile: 'lab-0' }, /lab profile has changed/],
    ['the mode is unknown', {}, { execution_mode: 'future_mode' }, /does not know/],
  ])('offers no approval and no start when %s', async (_name, settings, extra, message) => {
    api.getSystemInfo.mockResolvedValue({ ...system, ...settings })
    api.getAssessments.mockResolvedValue([assessment(5, extra)])
    open('#/targets')
    expect(await screen.findByText(message)).not.toBeNull()
    expect(screen.queryByRole('button', { name: /Review and approve|Start assessment/ })).toBeNull()
  })

  it('offers no lab action while the configuration is unknown', async () => {
    api.getSystemInfo.mockRejectedValue(new ApiError('offline'))
    open('#/targets')
    expect(await screen.findByText(/settings are not available/)).not.toBeNull()
    expect(screen.queryByRole('button', { name: /Review and approve|Start assessment/ })).toBeNull()
  })

  it('starts a simulated assessment without a lab approval', async () => {
    const simulated = assessment(5, { execution_mode: 'simulated', lab_profile: null })
    api.getAssessments.mockResolvedValue([simulated])
    api.startAssessment.mockResolvedValue({ ...simulated, status: 'running' })
    open('#/targets')
    fireEvent.click(await screen.findByRole('button', { name: 'Start assessment' }))
    await waitFor(() => expect(api.startAssessment.mock.calls).toEqual([[5]]))
    expect(api.approveLabAssessment).not.toHaveBeenCalled()
    expect(screen.queryByRole('dialog')).toBeNull()
  })

  it('creates an assessment without choosing a mode', async () => {
    api.createAssessment.mockResolvedValue(assessment(6))
    open('#/targets')
    await screen.findByText('Assessment #5')
    fireEvent.click(button('New assessment'))
    await screen.findByText('Assessment #6')
    expect(api.createAssessment.mock.calls).toEqual([[1]])
  })

  it('fills the form with the address from the backend', async () => {
    open('#/targets')
    fireEvent.click(await screen.findByRole('button', { name: lab.application }))
    expect((screen.getByLabelText('Base URL') as HTMLInputElement).value).toBe(lab.origin)
  })

  it('stops a running lab assessment at once', async () => {
    api.getAssessments
      .mockResolvedValueOnce([
        assessment(5, { status: 'running', started_at: new Date().toISOString() }),
      ])
      .mockResolvedValue([assessment(5, { status: 'failed', error_code: 'cancelled' })])
    api.failAssessment.mockResolvedValue({})
    open('#/targets')
    fireEvent.click(await screen.findByRole('button', { name: 'Stop run' }))
    expect(await screen.findByText(/The run was stopped/)).not.toBeNull()
    expect(api.failAssessment.mock.calls).toEqual([[5]])
  })

  it.each([
    ['lab_unreachable', /did not answer correctly or in time/],
    ['target_not_recognized', /did not answer like the expected lab application/],
    ['authorization_expired', /authorization ended during the run/],
    ['unsafe_destination', /did not match the configured lab address/],
    ['authorization_denied', /No valid approval was open for this lab run/],
  ])('explains the failed lab run %s', async (error_code, message) => {
    api.getAssessments.mockResolvedValue([assessment(5, { status: 'failed', error_code })])
    open('#/targets')
    const text = (await screen.findByText(message)).textContent
    expect(text).not.toMatch(/simulat/i)
  })
})
