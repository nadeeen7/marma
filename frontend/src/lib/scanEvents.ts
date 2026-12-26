import type { CheckResultStatus, ScanStatus } from '@/lib/api/types'

export interface ScanProgressEvent {
  event_type: string
  scan_id: string
  status?: string | null
  check_id?: string | null
  message?: string | null
  totals?: Record<string, number>
  timestamp?: string
}

export interface LiveCheckEntry {
  check_id: string
  status: 'running' | CheckResultStatus
  message: string | null
}

export interface ScanProgressState {
  scanStatus: ScanStatus
  totals: { passed: number; finding: number; skipped: number; failed: number }
  checks: Record<string, LiveCheckEntry>
  requestCount: number
  lastExchange: string | null
  findingsCount: number
  done: boolean
  error: string | null
}

export function createInitialScanProgressState(
  initialStatus: ScanStatus = 'queued',
  initialTotals?: Record<string, number>,
): ScanProgressState {
  return {
    scanStatus: initialStatus,
    totals: {
      passed: initialTotals?.passed ?? 0,
      finding: initialTotals?.finding ?? 0,
      skipped: initialTotals?.skipped ?? 0,
      failed: initialTotals?.failed ?? 0,
    },
    checks: {},
    requestCount: 0,
    lastExchange: null,
    findingsCount: 0,
    done:
      initialStatus === 'completed' || initialStatus === 'failed' || initialStatus === 'cancelled',
    error: null,
  }
}

export function reduceScanEvent(
  state: ScanProgressState,
  event: ScanProgressEvent,
): ScanProgressState {
  const nextTotals = event.totals
    ? {
        passed: event.totals.passed ?? state.totals.passed,
        finding: event.totals.finding ?? state.totals.finding,
        skipped: event.totals.skipped ?? state.totals.skipped,
        failed: event.totals.failed ?? state.totals.failed,
      }
    : state.totals

  switch (event.event_type) {
    case 'scan_started':
      return {
        ...state,
        scanStatus: 'running',
        totals: nextTotals,
        done: false,
      }

    case 'check_started': {
      if (!event.check_id) return { ...state, totals: nextTotals }
      return {
        ...state,
        scanStatus: 'running',
        totals: nextTotals,
        checks: {
          ...state.checks,
          [event.check_id]: {
            check_id: event.check_id,
            status: 'running',
            message: null,
          },
        },
      }
    }

    case 'check_completed': {
      if (!event.check_id) return { ...state, totals: nextTotals }
      const rawStatus = (event.status ?? 'passed') as CheckResultStatus
      const status: CheckResultStatus =
        rawStatus === 'passed' ||
        rawStatus === 'finding' ||
        rawStatus === 'skipped' ||
        rawStatus === 'failed'
          ? rawStatus
          : 'passed'
      return {
        ...state,
        totals: nextTotals,
        checks: {
          ...state.checks,
          [event.check_id]: {
            check_id: event.check_id,
            status,
            message: event.message ?? null,
          },
        },
      }
    }

    case 'http_exchange':
      return {
        ...state,
        totals: nextTotals,
        requestCount: state.requestCount + 1,
        lastExchange: event.message ?? state.lastExchange,
      }

    case 'finding_created':
      return {
        ...state,
        totals: nextTotals,
        findingsCount: state.findingsCount + 1,
      }

    case 'scan_completed':
      return {
        ...state,
        scanStatus: 'completed',
        totals: nextTotals,
        done: true,
      }

    case 'scan_cancelled':
      return {
        ...state,
        scanStatus: 'cancelled',
        totals: nextTotals,
        done: true,
      }

    case 'scan_failed':
      return {
        ...state,
        scanStatus: 'failed',
        totals: nextTotals,
        done: true,
        error: event.message ?? 'Scan failed',
      }

    default:
      return { ...state, totals: nextTotals }
  }
}

export function computeScanProgressPercent(
  state: ScanProgressState,
  totalPlannedChecks: number,
): number {
  if (state.done) return 100
  const finished = Object.values(state.checks).filter((c) => c.status !== 'running').length
  if (totalPlannedChecks <= 0) {
    return state.scanStatus === 'running' ? 15 : 0
  }
  return Math.min(99, Math.round((finished / totalPlannedChecks) * 100))
}
