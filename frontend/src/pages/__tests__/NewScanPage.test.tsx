import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { ToastProvider } from '@/components/ToastProvider'
import { api } from '@/lib/api'
import { NewScanPage } from '@/pages/NewScanPage'

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>()
  return {
    ...actual,
    api: {
      ...actual.api,
      listTargets: vi.fn(),
      listAuthProfiles: vi.fn(),
      listChecks: vi.fn(),
      createScan: vi.fn(),
    },
  }
})

function renderWizard(initialUrl = '/scans/new') {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  })
  return render(
    <QueryClientProvider client={client}>
      <ToastProvider>
        <MemoryRouter initialEntries={[initialUrl]}>
          <Routes>
            <Route path="/scans/new" element={<NewScanPage />} />
            <Route path="/scans/:scanId" element={<div>Live Scan Route Reached</div>} />
            <Route path="/targets/:targetId" element={<div>Target Authorize Route</div>} />
          </Routes>
        </MemoryRouter>
      </ToastProvider>
    </QueryClientProvider>,
  )
}

describe('NewScanPage', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    vi.mocked(api.listTargets).mockResolvedValue([
      {
        id: 't-unauth',
        project_id: 'p-1',
        name: 'Unauthorized API',
        base_url: 'http://localhost:9000',
        spec_source: 'none',
        authorized_confirmed: false,
        authorized_at: null,
        allowed_hosts: ['localhost'],
        created_at: '2026-01-01T00:00:00Z',
        updated_at: '2026-01-01T00:00:00Z',
      },
      {
        id: 't-auth',
        project_id: 'p-1',
        name: 'Authorized API',
        base_url: 'http://localhost:8080',
        spec_source: 'file',
        authorized_confirmed: true,
        authorized_at: '2026-01-01T00:00:00Z',
        allowed_hosts: ['localhost'],
        created_at: '2026-01-01T00:00:00Z',
        updated_at: '2026-01-01T00:00:00Z',
      },
    ])
    vi.mocked(api.listAuthProfiles).mockResolvedValue([
      {
        id: 'ap-1',
        target_id: 't-auth',
        label: 'Alice',
        type: 'bearer',
        header_name: 'Authorization',
        role_hint: 'user',
        extra: {},
        has_secret: true,
        secret_hint: '••••1234',
        created_at: '2026-01-01T00:00:00Z',
        updated_at: '2026-01-01T00:00:00Z',
      },
    ])
    vi.mocked(api.listChecks).mockResolvedValue([
      {
        id: 'bola',
        name: 'BOLA',
        owasp: 'API1:2023',
        description: 'Broken Object Level Authorization',
        intrusive: false,
        requires: ['two_auth_profiles'],
      },
      {
        id: 'rate_limit',
        name: 'Rate Limiting',
        owasp: 'API4:2023',
        description: 'Burst rate limit probe',
        intrusive: true,
        requires: ['endpoints'],
      },
    ])
    vi.mocked(api.createScan).mockResolvedValue({
      id: 'scan-999',
      target_id: 't-auth',
      status: 'queued',
      config: {},
      started_at: null,
      finished_at: null,
      totals: { passed: 0, finding: 0, skipped: 0, failed: 0 },
      created_at: '2026-01-01T00:00:00Z',
      updated_at: '2026-01-01T00:00:00Z',
    })
  })

  it('blocks unauthorized target and requires explicit intrusive opt-in before submitting', async () => {
    const user = userEvent.setup()
    renderWizard()

    // Select unauthorized target -> Next stays disabled and warning banner appears
    await user.click(await screen.findByRole('button', { name: /Unauthorized API/i }))
    expect(screen.getByText(/Target is not authorized for scanning/i)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /Next/i })).toBeDisabled()

    // Switch to authorized target -> Step 2 (Auth Profiles)
    await user.click(screen.getByRole('button', { name: /^Authorized API/i }))
    await user.click(screen.getByRole('button', { name: /Next/i }))

    await user.click(await screen.findByText('Alice'))
    await user.click(screen.getByRole('button', { name: /Next/i }))

    // Step 3: intrusive check is disabled until opt-in toggle is checked
    const rateLimitCheckbox = await screen.findByRole('checkbox', { name: /Rate Limiting/i })
    expect(rateLimitCheckbox).toBeDisabled()

    await user.click(screen.getByRole('checkbox', { name: /Enable intrusive checks/i }))
    expect(rateLimitCheckbox).not.toBeDisabled()
    await user.click(rateLimitCheckbox)

    await user.click(screen.getByRole('button', { name: /Next/i }))

    // Step 4: Review and Start scan
    expect(screen.getByText(/Step 4: Intensity & Review/i)).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: /Start scan/i }))

    await waitFor(() => {
      expect(api.createScan).toHaveBeenCalledWith({
        target_id: 't-auth',
        checks: ['bola', 'rate_limit'],
        auth_profile_ids: ['ap-1'],
        include_intrusive: true,
        rate_limit_rps: 5,
        delay_ms: 0,
      })
    })
    expect(await screen.findByText('Live Scan Route Reached')).toBeInTheDocument()
  })
})
