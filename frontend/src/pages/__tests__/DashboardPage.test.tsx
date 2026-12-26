import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'

import { ToastProvider } from '@/components/ToastProvider'
import { api } from '@/lib/api'
import { DashboardPage } from '@/pages/DashboardPage'

beforeAll(() => {
  if (typeof globalThis.ResizeObserver === 'undefined') {
    globalThis.ResizeObserver = class {
      observe() {}
      unobserve() {}
      disconnect() {}
    }
  }
})

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>()
  return {
    ...actual,
    api: {
      ...actual.api,
      healthDetails: vi.fn(),
      listProjects: vi.fn(),
      listTargets: vi.fn(),
      listScans: vi.fn(),
      listFindings: vi.fn(),
      getIntelligenceOverview: vi.fn(),
      getTargetScorecard: vi.fn(),
    },
  }
})

function renderDashboard(themeClass: 'dark' | 'light') {
  document.documentElement.classList.remove('dark', 'light')
  document.documentElement.classList.add(themeClass)
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <QueryClientProvider client={qc}>
      <ToastProvider>
        <MemoryRouter>
          <DashboardPage />
        </MemoryRouter>
      </ToastProvider>
    </QueryClientProvider>,
  )
}

describe('DashboardPage KPI consistency', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    vi.mocked(api.healthDetails).mockResolvedValue({
      status: 'ok',
      backend: { status: 'ok' },
      database: { status: 'ok', detail: null },
      ai_service: { status: 'ok', provider: 'ollama', optional: true, detail: null },
    })
    vi.mocked(api.listProjects).mockResolvedValue([])
    vi.mocked(api.listTargets).mockResolvedValue([
      {
        id: 't-1',
        project_id: 'p-1',
        name: 'crAPI',
        base_url: 'http://127.0.0.1:8888',
        allowed_hosts: ['127.0.0.1'],
        authorized_confirmed: true,
        authorized_at: null,
        tech_stack: null,
        spec_source: null,
        created_at: '2026-01-01T00:00:00Z',
        updated_at: '2026-01-01T00:00:00Z',
      },
    ])
    vi.mocked(api.listScans).mockResolvedValue([
      {
        id: 's-1',
        target_id: 't-1',
        status: 'completed',
        config: {},
        totals: { passed: 1, finding: 1, skipped: 0, failed: 0 },
        started_at: '2026-01-01T00:00:00Z',
        finished_at: '2026-01-01T00:01:00Z',
        created_at: '2026-01-01T00:00:00Z',
        updated_at: '2026-01-01T00:01:00Z',
      },
    ])
    vi.mocked(api.listFindings).mockResolvedValue([
      {
        id: 'f-1',
        scan_id: 's-1',
        check_result_id: 'cr-1',
        check_id: 'bola',
        title: 'BOLA',
        severity: 'high',
        confidence: 'high',
        owasp_category: 'API1:2023',
        cwe: 'CWE-639',
        description: 'desc',
        impact: 'imp',
        remediation: 'rem',
        status: 'open',
        fingerprint: 'fp-1',
        created_at: '2026-01-01T00:00:00Z',
        updated_at: '2026-01-01T00:00:00Z',
      },
      {
        id: 'f-old',
        scan_id: 's-old',
        check_result_id: 'cr-old',
        check_id: 'cors',
        title: 'Old CORS',
        severity: 'medium',
        confidence: 'high',
        owasp_category: 'API8:2023',
        cwe: 'CWE-942',
        description: 'desc',
        impact: 'imp',
        remediation: 'rem',
        status: 'open',
        fingerprint: 'fp-old',
        created_at: '2025-12-01T00:00:00Z',
        updated_at: '2025-12-01T00:00:00Z',
      },
    ])
    vi.mocked(api.getIntelligenceOverview).mockResolvedValue({
      scope: 'workspace',
      project_id: null,
      target_id: null,
      latest_scan_id: null,
      assessed_targets: 1,
      assessed: true,
      score: 90,
      grade: 'B',
      open_findings: 1,
      severity_breakdown: { critical: 0, high: 1, medium: 0, low: 0 },
      status_breakdown: { open: 1, fixed: 0, accepted: 0, false_positive: 0 },
      check_coverage: { passed: 1, finding: 1, skipped: 0, failed: 0 },
      remediation_progress: {
        open: 1,
        fixed: 0,
        accepted: 0,
        false_positive: 0,
        total: 1,
        remediation_pct: 0,
      },
      owasp_coverage: [],
      cwe_distribution: [],
      endpoint_risk: [],
      last_assessed_at: '2026-01-01T00:01:00Z',
      calculated_at: '2026-01-01T00:02:00Z',
    })
    vi.mocked(api.getTargetScorecard).mockResolvedValue({
      target_id: 't-1',
      scan_id: 's-1',
      score: 90,
      grade: 'B',
      open_findings: 1,
      deductions: { critical: 0, high: 10, medium: 0, low: 0, total: 10 },
      severity_breakdown: { critical: 0, high: 1, medium: 0, low: 0 },
      grade_cap: { applied: true, reason: 'open High', maximum_grade: 'B' },
      calculated_at: '2026-01-01T00:02:00Z',
    })
  })

  it.each(['dark', 'light'] as const)(
    'distinguishes Historical Open Findings from Latest Assessment Open Findings in %s theme',
    async (theme) => {
      renderDashboard(theme)

      await waitFor(() => {
        expect(screen.getByText('Historical Open Findings')).toBeInTheDocument()
      })
      expect(screen.getByText(/0 critical · 1 high · all scans/i)).toBeInTheDocument()
      expect(screen.getByText('Distribution across historical open findings')).toBeInTheDocument()
      expect(screen.getByText(/1 latest-assessment open/i)).toBeInTheDocument()
      expect(document.documentElement.classList.contains(theme)).toBe(true)
    },
  )
})
