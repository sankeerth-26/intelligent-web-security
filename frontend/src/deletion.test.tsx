import { fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { ApiError, type Assessment, type SystemInfo, type Target } from './api'
import App from './App'

const api = vi.hoisted(() => ({
  getHealth: vi.fn(),
  getSystemInfo: vi.fn(),
  getTargets: vi.fn(),
  createTarget: vi.fn(),
  deleteTarget: vi.fn(),
  getAssessments: vi.fn(),
  deleteAssessment: vi.fn(),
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

function assessment(id: number, status: Assessment['status']): Assessment {
  return {
    id,
    target_application_id: 1,
    status,
    created_at: CREATED,
    started_at: status === 'pending' ? null : CREATED,
    completed_at: status === 'completed' ? CREATED : null,
    outcome: status === 'completed' ? 'findings_detected' : null,
    error_code: null,
    execution_mode: 'simulated',
  }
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
  local_lab: null,
}

beforeEach(() => {
  for (const mock of Object.values(api)) mock.mockReset()
  api.getHealth.mockResolvedValue({ status: 'ok' })
  api.getSystemInfo.mockResolvedValue(system)
  api.getTargets.mockResolvedValue([target(1)])
  api.getAssessments.mockResolvedValue([])
  api.getAllAssessments.mockResolvedValue([])
  api.getFindings.mockResolvedValue([])
})

function open(hash: string) {
  window.location.hash = hash
  return render(<App />)
}

describe('target deletion', () => {
  it('confirms, calls the API and refreshes the list', async () => {
    api.getTargets.mockResolvedValueOnce([target(1)]).mockResolvedValue([])
    api.deleteTarget.mockResolvedValue(undefined)
    open('#/targets')

    fireEvent.click(await screen.findByRole('button', { name: 'Delete target Target 1' }))
    const dialog = screen.getByRole('dialog', { name: 'Delete target Target 1?' })
    fireEvent.click(within(dialog).getByRole('button', { name: 'Delete target' }))

    await waitFor(() => expect(api.deleteTarget).toHaveBeenCalledWith(1))
    expect(await screen.findByText('No targets yet')).not.toBeNull()
  })

  it('keeps the dialog open and shows the reason when deletion is refused', async () => {
    api.deleteTarget.mockRejectedValue(
      new ApiError('This cannot be deleted while a related assessment is pending or running.', 409),
    )
    open('#/targets')

    fireEvent.click(await screen.findByRole('button', { name: 'Delete target Target 1' }))
    const dialog = screen.getByRole('dialog', { name: 'Delete target Target 1?' })
    fireEvent.click(within(dialog).getByRole('button', { name: 'Delete target' }))

    expect(await within(dialog).findByRole('alert')).not.toBeNull()
    expect(within(dialog).getByText(/pending or running/)).not.toBeNull()
    // The target is still listed because nothing was removed.
    expect(screen.getByRole('button', { name: 'Delete target Target 1' })).not.toBeNull()
  })
})

describe('assessment deletion', () => {
  it('deletes a finished assessment from the targets page', async () => {
    api.getAssessments.mockResolvedValue([assessment(5, 'completed')])
    api.deleteAssessment.mockResolvedValue(undefined)
    open('#/targets')

    const card = (await screen.findByText('Assessment #5')).closest('.assessment-card') as HTMLElement
    fireEvent.click(within(card).getByRole('button', { name: 'Delete assessment' }))
    const dialog = screen.getByRole('dialog', { name: 'Delete assessment #5?' })
    fireEvent.click(within(dialog).getByRole('button', { name: 'Delete assessment' }))

    await waitFor(() => expect(api.deleteAssessment).toHaveBeenCalledWith(5))
  })

  it('deletes from the report page and returns to the reports list', async () => {
    api.getAssessmentReport.mockResolvedValue({
      assessment_id: 5,
      status: 'completed',
      outcome: 'findings_detected',
      generated_at: CREATED,
      execution_mode: 'simulated',
      summary: {
        overall_risk: 'high',
        risk_description: 'High.',
        severity_counts: { high: 1 },
        confirmed_findings: 1,
        potential_findings: 0,
        inconclusive_findings: 0,
      },
      findings: [],
      recommendations: [],
    })
    api.deleteAssessment.mockResolvedValue(undefined)
    open('#/reports/5')

    const view = await screen.findByRole('region', { name: 'Report for Assessment #5' })
    fireEvent.click(within(view).getByRole('button', { name: 'Delete assessment' }))
    const dialog = screen.getByRole('dialog', { name: 'Delete assessment #5?' })
    fireEvent.click(within(dialog).getByRole('button', { name: 'Delete assessment' }))

    await waitFor(() => expect(api.deleteAssessment).toHaveBeenCalledWith(5))
    await waitFor(() => expect(window.location.hash).toBe('#/reports'))
  })
})
