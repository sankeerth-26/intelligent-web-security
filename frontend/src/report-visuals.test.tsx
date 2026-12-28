import { render, screen, within } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import type { AssessmentReport, ReportFinding } from './api'
import {
  categoryViews,
  confirmedSeverityDistribution,
  cvssBand,
  headerViews,
  scoredFindings,
} from './content/reportAnalysis'
import { CvssChart, HeaderMatrix, SecurityCategoryCards, SeverityDonut } from './components'

function finding(over: Partial<ReportFinding>): ReportFinding {
  return {
    id: 1,
    finding_id: 'f',
    rule_id: 'WEB-HEADER-002',
    title: 'A finding',
    category: 'header_security',
    severity: 'high',
    confidence: 'high',
    affected_component: 'https://x/',
    target_path: '/',
    status: 'confirmed_observation',
    classification: 'confirmed',
    evidence: null,
    evidence_summary: null,
    remediation: {
      reference: 'R',
      title: 'Fix',
      summary: 's',
      configuration_example: '',
      verification_steps: 'v',
      caveats: '',
      priority: 1,
      severity: 'high',
      advisory_notice: '',
    },
    cvss: null,
    cvss_note: 'Not scored — n/a',
    created_at: null,
    ...over,
  }
}

function report(over: Partial<AssessmentReport>, findings: ReportFinding[] = []): AssessmentReport {
  return {
    report_id: 'r',
    assessment_id: 1,
    target_id: 1,
    target_name: 'T',
    target_base_url: 'https://x/',
    status: 'completed',
    outcome: 'findings_detected',
    error_code: null,
    generated_at: '2026-01-01T00:00:00Z',
    summary: {
      overall_risk: 'high',
      risk_description: 'd',
      total_findings: findings.length,
      severity_counts: { critical: 0, high: 1, medium: 0, low: 0, informational: 0 },
      category_counts: {},
      confirmed_findings: findings.length,
      potential_findings: 0,
      inconclusive_findings: 0,
    },
    findings,
    recommendations: [],
    advisory_notice: 'a',
    execution_mode: 'simulated',
    mode_notice: 'SIMULATED ASSESSMENT: the target was never contacted.',
    lab_profile: null,
    target_version: null,
    not_evaluated: [],
    ...over,
  }
}

describe('cvssBand', () => {
  it('maps the standard CVSS ranges', () => {
    expect(cvssBand(0).label).toBe('Informational')
    expect(cvssBand(3.9).label).toBe('Low')
    expect(cvssBand(4.0).label).toBe('Medium')
    expect(cvssBand(6.1).label).toBe('Medium')
    expect(cvssBand(7.0).label).toBe('High')
    expect(cvssBand(9.0).label).toBe('Critical')
  })
})

describe('categoryViews', () => {
  it('a simulated assessment: finding -> issue (simulated); empty -> clear, never passed', () => {
    const r = report({ execution_mode: 'simulated' }, [
      finding({ id: 1, rule_id: 'WEB-HEADER-002', category: 'header_security' }),
      finding({
        id: 2,
        rule_id: 'WEB-XSS-001',
        category: 'cross_site_scripting',
        evidence: { synthetic: true },
      }),
    ])
    const v = Object.fromEntries(categoryViews(r).map((c) => [c.key, c]))
    expect(v.header_security.status).toBe('issue')
    expect(v.cross_site_scripting.status).toBe('issue')
    expect(v.cross_site_scripting.simulated).toBe(true)
    expect(v.cross_site_scripting.statusLabel).toBe('Simulated finding')
    expect(v.sql_injection.status).toBe('clear')
    expect(v.transport_security.status).toBe('clear')
  })

  it('a lab assessment: browser-observed XSS, and SQLi flagged not-evaluated stays not evaluated', () => {
    const r = report(
      {
        execution_mode: 'local_lab',
        lab_profile: 'juice-shop-xss-1',
        not_evaluated: [
          'SQL injection (no test input is sent)',
          'cross-site scripting in any input other than q of #/search',
        ],
      },
      [
        finding({
          id: 3,
          rule_id: 'WEB-XSS-001',
          category: 'cross_site_scripting',
          evidence: { synthetic: false, signal: 'lab_xss_executed_with_run_marker' },
        }),
      ],
    )
    const v = Object.fromEntries(categoryViews(r).map((c) => [c.key, c]))
    expect(v.cross_site_scripting.status).toBe('issue')
    expect(v.cross_site_scripting.browserObserved).toBe(true)
    expect(v.cross_site_scripting.simulated).toBe(false)
    expect(v.sql_injection.status).toBe('not_evaluated') // flagged, no finding
  })

  it('an assessment that did not evaluate checks shows everything as not evaluated', () => {
    const r = report({ status: 'completed', outcome: null }, [])
    for (const c of categoryViews(r)) expect(c.status).toBe('not_evaluated')
  })
})

describe('headerViews', () => {
  it('maps findings to missing/ineffective, silence to present, and Referrer-Policy to not evaluated', () => {
    const r = report({}, [finding({ rule_id: 'WEB-HEADER-002' })])
    const h = Object.fromEntries(headerViews(r).map((x) => [x.name, x]))
    expect(h['Content-Security-Policy'].status).toBe('missing_or_ineffective')
    expect(h['Strict-Transport-Security'].status).toBe('present')
    expect(h['Referrer-Policy'].status).toBe('not_evaluated')
  })

  it('when no checks ran, headers are not evaluated (never present)', () => {
    const r = report({ status: 'completed', outcome: null }, [])
    for (const x of headerViews(r)) expect(x.status).toBe('not_evaluated')
  })
})

describe('scoredFindings + distribution', () => {
  it('excludes unscored findings and never invents a score', () => {
    const r = report({}, [
      finding({ id: 1, rule_id: 'WEB-HEADER-002', cvss: null }),
      finding({
        id: 2,
        rule_id: 'WEB-XSS-001',
        cvss: { version: '3.1', score: 6.1, rating: 'Medium', vector: 'CVSS:3.1/...' },
      }),
    ])
    const scored = scoredFindings(r)
    expect(scored).toHaveLength(1)
    expect(scored[0].score).toBe(6.1)
    expect(scored[0].bandLabel).toBe('Medium')
  })

  it('confirmed severity distribution reads severity_counts', () => {
    const d = confirmedSeverityDistribution(report({}))
    expect(d.total).toBe(1)
    expect(d.counts.high).toBe(1)
  })
})

describe('rendering', () => {
  it('donut announces the distribution; category cards and header matrix render', () => {
    const r = report({}, [finding({ rule_id: 'WEB-HEADER-002' })])
    const { container } = render(
      <>
        <SeverityDonut report={r} />
        <SecurityCategoryCards report={r} />
        <HeaderMatrix report={r} />
      </>,
    )
    expect(screen.getByRole('img', { name: /Confirmed findings by severity/ })).not.toBeNull()
    expect(screen.getByText('HTTP security headers')).not.toBeNull()
    expect(screen.getByText('SQL injection (SQLi)')).not.toBeNull()
    // Referrer-Policy has no rule, so it is Not evaluated, never present.
    const table = container.querySelector('.header-matrix')!
    const refRow = within(table as HTMLElement).getByText('Referrer-Policy').closest('tr')!
    expect(within(refRow).getByText('Not evaluated')).not.toBeNull()
  })

  it('CVSS chart shows the honest message when nothing is scored', () => {
    render(<CvssChart report={report({}, [finding({ cvss: null })])} />)
    expect(screen.getByText(/No finding in this assessment carries a CVSS score/)).not.toBeNull()
  })
})
