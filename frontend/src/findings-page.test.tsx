import { fireEvent, render, screen, within } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import type { FindingOverview } from './api'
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

function finding(id: number, extra: Partial<FindingOverview> = {}): FindingOverview {
  return {
    id,
    assessment_id: 5,
    target_id: 1,
    target_name: 'SauceDemo',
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
    evidence_summary: 'A required header was absent.',
    remediation_title: 'Set a policy',
    cvss: null,
    cvss_note: 'Not scored — a missing header is not a proven vulnerability.',
    ...extra,
  }
}

beforeEach(() => {
  for (const mock of Object.values(api)) mock.mockReset()
  api.getHealth.mockResolvedValue({ status: 'ok' })
  api.getSystemInfo.mockResolvedValue({
    environment: 'test',
    database_available: true,
    execution_mode: 'simulated',
    simulation_mode: true,
    live_scanning_available: false,
    transport: 'FakeReconnaissanceTransport',
    rules: [],
    simulation_targets: [],
    local_lab: null,
  })
  api.getTargets.mockResolvedValue([])
  api.getAssessments.mockResolvedValue([])
  api.getAllAssessments.mockResolvedValue([])
  api.getFindings.mockResolvedValue([])
})

function open(hash: string) {
  window.location.hash = hash
  return render(<App />)
}

describe('findings page overview', () => {
  it('shows a scoped overview with an overall risk for a single target', async () => {
    api.getFindings.mockResolvedValue([
      finding(1, {
        severity: 'critical',
        cvss: { version: '3.1', score: 9.1, rating: 'Critical', vector: 'CVSS:3.1/x' },
      }),
      finding(2, { severity: 'medium', classification: 'potential' }),
    ])
    open('#/findings')
    const overview = await screen.findByRole('region', { name: 'Findings overview' })
    // Single target → an overall-risk figure is shown, taken from the highest confirmed severity.
    expect(within(overview).getByText('Overall risk').nextSibling?.textContent).toContain('critical')
    expect(within(overview).getByText('Scoped to SauceDemo', { exact: false })).not.toBeNull()
    // The donut and a scored CVSS bar are present.
    expect(within(overview).getByRole('img', { name: /Confirmed findings by severity/ })).not.toBeNull()
    expect(within(overview).getByText(/9\.1/)).not.toBeNull()
  })

  it('does not derive one overall risk across unrelated targets', async () => {
    api.getFindings.mockResolvedValue([
      finding(1, { target_id: 1, target_name: 'SauceDemo' }),
      finding(2, { target_id: 2, target_name: 'DBIT' }),
    ])
    open('#/findings')
    const overview = await screen.findByRole('region', { name: 'Findings overview' })
    expect(within(overview).getByText(/Per target/)).not.toBeNull()
    expect(within(overview).getByText(/Multiple targets are in view/)).not.toBeNull()
  })

  it('states honestly that no score is charted when none is scored', async () => {
    api.getFindings.mockResolvedValue([finding(1)])
    open('#/findings')
    const overview = await screen.findByRole('region', { name: 'Findings overview' })
    expect(within(overview).getByText(/No finding in view carries a CVSS score/)).not.toBeNull()
  })
})

describe('findings page details', () => {
  it('expands a finding into a PDF-style detail with remediation', async () => {
    api.getFindings.mockResolvedValue([finding(1)])
    open('#/findings')
    fireEvent.click(await screen.findByRole('button', { name: 'Full detail' }))
    for (const heading of [
      'What this means',
      'What it could cause',
      'Why it matters',
      'CVSS base score',
      'Evidence',
      'Recommended remediation',
    ]) {
      expect(screen.getByText(heading)).not.toBeNull()
    }
  })

  it('offers no remediation in the detail of an inconclusive check', async () => {
    api.getFindings.mockResolvedValue([finding(1, { classification: 'inconclusive' })])
    open('#/findings')
    fireEvent.click(await screen.findByRole('button', { name: 'Full detail' }))
    expect(screen.queryByText('Recommended remediation')).toBeNull()
    expect(screen.getByText('What this means')).not.toBeNull()
  })
})

describe('findings page category summary', () => {
  it('shows recorded counts and never a pass for an empty category', async () => {
    api.getFindings.mockResolvedValue([finding(1, { category: 'header_security' })])
    open('#/findings')
    const region = await screen.findByRole('region', { name: 'Findings by category' })
    // The category with a finding states the confirmed/recorded count.
    expect(within(region).getByText('1 confirmed of 1 recorded')).not.toBeNull()
    // An empty category is explicitly "No finding in current view", not a pass.
    expect(within(region).getAllByText('No finding in current view').length).toBeGreaterThan(0)
  })

  it('shows the short mode badge in the table', async () => {
    api.getFindings.mockResolvedValue([finding(1, { execution_mode: 'local_lab' })])
    open('#/findings')
    const row = (await screen.findByText('Finding 1')).closest('tr') as HTMLElement
    expect(within(row).getByText('Local')).not.toBeNull()
    expect(within(row).queryByText('Local lab assessment')).toBeNull()
  })
})
