import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { ToastProvider } from '@/components/ToastProvider'
import { api } from '@/lib/api'
import { RepeaterPage } from '@/pages/RepeaterPage'

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>()
  return {
    ...actual,
    api: {
      ...actual.api,
      listTargets: vi.fn(),
      listAuthProfiles: vi.fn(),
    },
  }
})

function renderRepeater() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <QueryClientProvider client={qc}>
      <ToastProvider>
        <MemoryRouter>
          <RepeaterPage />
        </MemoryRouter>
      </ToastProvider>
    </QueryClientProvider>,
  )
}

describe('RepeaterPage', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    vi.mocked(api.listTargets).mockResolvedValue([
      {
        id: 't-1',
        project_id: 'p-1',
        name: 'OWASP crAPI (Local Lab)',
        base_url: 'http://127.0.0.1:8888',
        allowed_hosts: ['127.0.0.1'],
        authorized_confirmed: true,
        authorized_at: null,
        tech_stack: null,
        spec_source: null,
        created_at: '2026-01-01T00:00:00Z',
        updated_at: '2026-01-01T00:00:00Z',
      },
      {
        id: 't-2',
        project_id: 'p-1',
        name: 'VAmPI',
        base_url: 'http://127.0.0.1:5000',
        allowed_hosts: ['127.0.0.1'],
        authorized_confirmed: true,
        authorized_at: null,
        tech_stack: null,
        spec_source: null,
        created_at: '2026-01-01T00:00:00Z',
        updated_at: '2026-01-01T00:00:00Z',
      },
    ])
    vi.mocked(api.listAuthProfiles).mockImplementation(async (targetId: string) => {
      if (targetId === 't-1') {
        return [
          {
            id: 'ap-1',
            target_id: 't-1',
            label: 'User A',
            type: 'jwt',
            header_name: null,
            role_hint: 'user',
            refresh_endpoint: null,
            has_refresh_token: false,
            secret_hint: '••••abcd',
            extra: {},
            has_secret: true,
            created_at: '2026-01-01T00:00:00Z',
            updated_at: '2026-01-01T00:00:00Z',
          },
        ]
      }
      return [
        {
          id: 'ap-2a',
          target_id: 't-2',
          label: 'User 1',
          type: 'bearer',
          header_name: null,
          role_hint: 'user',
          refresh_endpoint: null,
          has_refresh_token: false,
          secret_hint: '••••1111',
          extra: {},
          has_secret: true,
          created_at: '2026-01-01T00:00:00Z',
          updated_at: '2026-01-01T00:00:00Z',
        },
        {
          id: 'ap-2b',
          target_id: 't-2',
          label: 'User 2',
          type: 'bearer',
          header_name: null,
          role_hint: 'admin',
          refresh_endpoint: null,
          has_refresh_token: false,
          secret_hint: '••••2222',
          extra: {},
          has_secret: true,
          created_at: '2026-01-01T00:00:00Z',
          updated_at: '2026-01-01T00:00:00Z',
        },
      ]
    })
  })

  it('auto-populates base_url and single auth profile, while preserving user-edited URLs', async () => {
    renderRepeater()

    const urlInput = screen.getByLabelText('Request URL') as HTMLInputElement
    const targetSelect = screen.getByLabelText('Target (scope lock)') as HTMLSelectElement
    const authSelect = screen.getByLabelText('Auth Profile') as HTMLSelectElement

    await waitFor(() => {
      expect(urlInput.value).toBe('http://127.0.0.1:8888')
      expect(authSelect.value).toBe('ap-1')
    })

    // Switching target while URL is untouched updates URL and resets multi-profile auth to anonymous
    fireEvent.change(targetSelect, { target: { value: 't-2' } })
    await waitFor(() => {
      expect(urlInput.value).toBe('http://127.0.0.1:5000')
      expect(authSelect.value).toBe('')
    })

    // User edits URL -> switching target again preserves the edited URL
    fireEvent.change(urlInput, { target: { value: 'http://127.0.0.1:5000/users/v1' } })
    fireEvent.change(targetSelect, { target: { value: 't-1' } })
    await waitFor(() => {
      expect(authSelect.value).toBe('ap-1')
    })
    expect(urlInput.value).toBe('http://127.0.0.1:5000/users/v1')
  })
})
