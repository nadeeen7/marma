import { describe, expect, it } from 'vitest'

import {
  computeScanProgressPercent,
  createInitialScanProgressState,
  reduceScanEvent,
} from '@/lib/scanEvents'

describe('scanEvents reducer', () => {
  it('tracks live check transitions, request count, totals, and completion', () => {
    let state = createInitialScanProgressState('queued')
    expect(state.done).toBe(false)
    expect(computeScanProgressPercent(state, 2)).toBe(0)

    state = reduceScanEvent(state, { event_type: 'scan_started', scan_id: 's-1' })
    expect(state.scanStatus).toBe('running')

    state = reduceScanEvent(state, {
      event_type: 'check_started',
      scan_id: 's-1',
      check_id: 'bola',
    })
    expect(state.checks.bola.status).toBe('running')

    state = reduceScanEvent(state, {
      event_type: 'http_exchange',
      scan_id: 's-1',
      message: 'GET http://localhost/items/1 -> 200',
    })
    expect(state.requestCount).toBe(1)
    expect(state.lastExchange).toContain('items/1')

    state = reduceScanEvent(state, {
      event_type: 'finding_created',
      scan_id: 's-1',
      check_id: 'bola',
      totals: { passed: 0, finding: 1, skipped: 0, failed: 0 },
    })
    expect(state.findingsCount).toBe(1)
    expect(state.totals.finding).toBe(1)

    state = reduceScanEvent(state, {
      event_type: 'check_completed',
      scan_id: 's-1',
      check_id: 'bola',
      status: 'finding',
      totals: { passed: 0, finding: 1, skipped: 0, failed: 0 },
    })
    expect(state.checks.bola.status).toBe('finding')
    expect(computeScanProgressPercent(state, 2)).toBe(50)

    state = reduceScanEvent(state, {
      event_type: 'check_completed',
      scan_id: 's-1',
      check_id: 'rate_limit',
      status: 'skipped',
      message: 'intrusive check disabled',
      totals: { passed: 0, finding: 1, skipped: 1, failed: 0 },
    })
    expect(state.checks.rate_limit.status).toBe('skipped')
    expect(state.checks.rate_limit.message).toBe('intrusive check disabled')

    state = reduceScanEvent(state, {
      event_type: 'scan_completed',
      scan_id: 's-1',
      totals: { passed: 0, finding: 1, skipped: 1, failed: 0 },
    })
    expect(state.done).toBe(true)
    expect(state.scanStatus).toBe('completed')
    expect(computeScanProgressPercent(state, 2)).toBe(100)
  })

  it('captures failure messages and cancelled status', () => {
    const failed = reduceScanEvent(createInitialScanProgressState('running'), {
      event_type: 'scan_failed',
      scan_id: 's-2',
      message: 'database error',
    })
    expect(failed.done).toBe(true)
    expect(failed.scanStatus).toBe('failed')
    expect(failed.error).toBe('database error')

    const cancelled = reduceScanEvent(createInitialScanProgressState('running'), {
      event_type: 'scan_cancelled',
      scan_id: 's-3',
    })
    expect(cancelled.done).toBe(true)
    expect(cancelled.scanStatus).toBe('cancelled')
  })
})
