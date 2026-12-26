import { afterEach, describe, expect, it, vi } from 'vitest'

import { API_BASE_URL, ApiError, api } from '@/lib/api/client'

describe('API client connectivity and error handling', () => {
  afterEach(() => {
    vi.restoreAllMocks()
  })

  it('converts network TypeError (backend stopped) into actionable ApiError', async () => {
    vi.spyOn(globalThis, 'fetch').mockRejectedValue(new TypeError('Failed to fetch'))

    await expect(api.health()).rejects.toMatchObject({
      name: 'ApiError',
      status: 0,
      detail: `Cannot reach Marma backend at ${API_BASE_URL}. Verify the backend server is running.`,
    })
  })

  it('converts AbortError (timeout) into 408 ApiError', async () => {
    vi.spyOn(globalThis, 'fetch').mockRejectedValue(
      new DOMException('The operation was aborted.', 'AbortError'),
    )

    await expect(api.health()).rejects.toMatchObject({
      name: 'ApiError',
      status: 408,
      detail: 'Request timed out. The server took too long to respond.',
    })
  })

  it('recovers cleanly when backend becomes available again', async () => {
    const fetchMock = vi
      .spyOn(globalThis, 'fetch')
      .mockRejectedValueOnce(new TypeError('Failed to fetch'))
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ status: 'ok' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json', 'X-Request-ID': 'req-ok-1' },
        }),
      )

    await expect(api.health()).rejects.toBeInstanceOf(ApiError)
    const ok = await api.health()
    expect(ok).toEqual({ status: 'ok' })
    expect(fetchMock).toHaveBeenCalledTimes(2)
  })
})
