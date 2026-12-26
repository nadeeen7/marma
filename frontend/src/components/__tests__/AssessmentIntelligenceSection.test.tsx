import { render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { beforeAll, describe, expect, it } from 'vitest'

import { AssessmentIntelligenceSection } from '@/components/AssessmentIntelligenceSection'
import type { IntelligenceOverviewResponse } from '@/lib/api'

beforeAll(() => {
  if (typeof globalThis.ResizeObserver === 'undefined') {
    globalThis.ResizeObserver = class {
      observe() {}
      unobserve() {}
      disconnect() {}
    }
  }
})

const SAMPLE_INTELLIGENCE: IntelligenceOverviewResponse = {
  scope: 'target',
  project_id: 'proj-1',
  target_id: 'targ-1',
  latest_scan_id: 'scan-1',
  assessed_targets: 1,
  assessed: true,
  score: 86,
  grade: 'B',
  open_findings: 2,
  severity_breakdown: { critical: 0, high: 1, medium: 1, low: 0 },
  status_breakdown: { open: 2, fixed: 1, accepted: 0, false_positive: 0 },
  check_coverage: { passed: 3, finding: 2, skipped: 4, failed: 0 },
  remediation_progress: {
    open: 2,
    fixed: 1,
    accepted: 0,
    false_positive: 0,
    total: 3,
    remediation_pct: 33.3,
  },
  owasp_coverage: [
    {
      category: 'API1:2023',
      name: 'Broken Object Level Authorization',
      status: 'vulnerable',
      label: 'Vulnerable / Open',
      open_findings: 1,
      total_findings: 1,
      passed_checks: 0,
      skipped_checks: 0,
      highest_severity: 'high',
    },
    {
      category: 'API8:2023',
      name: 'Security Misconfiguration',
      status: 'passed',
      label: 'Passed',
      open_findings: 0,
      total_findings: 1,
      passed_checks: 1,
      skipped_checks: 0,
      highest_severity: null,
    },
    {
      category: 'API4:2023',
      name: 'Unrestricted Resource Consumption',
      status: 'skipped',
      label: 'Skipped / Not Tested',
      open_findings: 0,
      total_findings: 0,
      passed_checks: 0,
      skipped_checks: 1,
      highest_severity: null,
    },
  ],
  cwe_distribution: [
    {
      cwe: 'CWE-639',
      count: 1,
      open_count: 1,
      severity_breakdown: { high: 1 },
      status_breakdown: { open: 1 },
    },
  ],
  endpoint_risk: [
    {
      endpoint: '/identity/api/v2/vehicle/{vehicleId}/location',
      open_findings: 1,
      total_findings: 1,
      risk_score: 10,
      highest_severity: 'high',
      severity_breakdown: { high: 1 },
    },
  ],
  last_assessed_at: '2026-12-25T11:00:00Z',
  calculated_at: '2026-12-25T11:05:00Z',
}

describe('AssessmentIntelligenceSection', () => {
  it('renders posture, remediation, OWASP states, CWE, endpoint risk, and check coverage', () => {
    render(
      <MemoryRouter>
        <AssessmentIntelligenceSection
          data={SAMPLE_INTELLIGENCE}
          isPending={false}
          isError={false}
        />
      </MemoryRouter>,
    )

    expect(screen.getByText('86/100')).toBeInTheDocument()
    expect(screen.getByText('B')).toBeInTheDocument()
    expect(screen.getByText(/latest-assessment open/i)).toBeInTheDocument()
    expect(screen.getByText(/Latest completed assessment per target/i)).toBeInTheDocument()
    expect(screen.getByText('33.3% fixed')).toBeInTheDocument()
    expect(screen.getByText('API1:2023')).toBeInTheDocument()
    expect(screen.getByText('Vulnerable / Open (1)')).toBeInTheDocument()
    expect(screen.getAllByText('Passed').length).toBeGreaterThanOrEqual(2)
    expect(screen.getByText('Skipped / Not Tested')).toBeInTheDocument()
    expect(screen.getByText('/identity/api/v2/vehicle/{vehicleId}/location')).toBeInTheDocument()
    expect(screen.getByLabelText('CWE distribution chart')).toBeInTheDocument()
  })

  it('renders explicit unassessed state without fabricating an A grade', () => {
    render(
      <MemoryRouter>
        <AssessmentIntelligenceSection
          data={{ ...SAMPLE_INTELLIGENCE, assessed: false, score: null, grade: 'N/A' }}
          isPending={false}
          isError={false}
        />
      </MemoryRouter>,
    )

    expect(screen.getByText('Unassessed')).toBeInTheDocument()
    expect(screen.getByText('No completed assessment yet')).toBeInTheDocument()
    expect(screen.queryByText('A')).not.toBeInTheDocument()
  })

  it('renders loading and error states cleanly in dark and light themes', () => {
    const { rerender } = render(
      <MemoryRouter>
        <div className="dark">
          <AssessmentIntelligenceSection isPending={true} isError={false} />
        </div>
      </MemoryRouter>,
    )
    expect(screen.getByText('Assessment Intelligence')).toBeInTheDocument()

    rerender(
      <MemoryRouter>
        <div className="light">
          <AssessmentIntelligenceSection
            isPending={false}
            isError={true}
            errorMessage="Backend unavailable"
          />
        </div>
      </MemoryRouter>,
    )
    expect(screen.getByText(/Failed to load assessment intelligence/i)).toBeInTheDocument()
    expect(screen.getByText(/Backend unavailable/i)).toBeInTheDocument()
  })
})
