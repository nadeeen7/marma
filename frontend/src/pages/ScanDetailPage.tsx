import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ArrowLeft, ArrowRight, Ban, Radio, ShieldAlert } from 'lucide-react'
import { useEffect, useMemo, useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import { Cell, Pie, PieChart, ResponsiveContainer, Tooltip } from 'recharts'

import { AttackChainGraph } from '@/components/AttackChainGraph'
import { CopyableId } from '@/components/CopyableId'
import { DataTable, type DataTableColumn } from '@/components/DataTable'
import { EmptyState } from '@/components/EmptyState'
import { HttpViewer } from '@/components/HttpViewer'
import { SeverityBadge } from '@/components/SeverityBadge'
import { Skeleton, TableSkeleton } from '@/components/Skeleton'
import { StatusBadge } from '@/components/StatusBadge'
import { useToast } from '@/components/ToastProvider'
import { Button } from '@/components/ui/button'
import {
  api,
  type FindingRead,
  type FindingStatus,
  type HttpLogRead,
  type Severity,
} from '@/lib/api'
import {
  computeScanProgressPercent,
  createInitialScanProgressState,
  reduceScanEvent,
  type ScanProgressEvent,
  type ScanProgressState,
} from '@/lib/scanEvents'
import { cn } from '@/lib/utils'

type ScanTab = 'live' | 'results' | 'chain' | 'traffic'

const SEVERITY_COLORS: Record<Severity, string> = {
  critical: 'var(--severity-critical)',
  high: 'var(--severity-high)',
  medium: 'var(--severity-medium)',
  low: 'var(--severity-low)',
  info: 'var(--severity-info)',
}

const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low', 'info']
const FINDING_STATUSES: FindingStatus[] = ['open', 'fixed', 'accepted', 'false_positive']

export function ScanDetailPage() {
  const { scanId = '' } = useParams()
  const queryClient = useQueryClient()
  const { pushToast } = useToast()

  const [tab, setTab] = useState<ScanTab>('live')
  const [severityFilter, setSeverityFilter] = useState<string>('')
  const [statusFilter, setStatusFilter] = useState<string>('')
  const [selectedLog, setSelectedLog] = useState<HttpLogRead | null>(null)
  const [liveState, setLiveState] = useState<ScanProgressState>(() =>
    createInitialScanProgressState('queued'),
  )

  const scanQuery = useQuery({
    queryKey: ['scan', scanId],
    queryFn: () => api.getScan(scanId),
    enabled: Boolean(scanId),
  })

  const isFinished =
    scanQuery.data?.status === 'completed' ||
    scanQuery.data?.status === 'failed' ||
    scanQuery.data?.status === 'cancelled' ||
    liveState.done

  const checkResultsQuery = useQuery({
    queryKey: ['scan-check-results', scanId],
    queryFn: () => api.listScanCheckResults(scanId),
    enabled: Boolean(scanId && isFinished),
  })

  const findingsQuery = useQuery({
    queryKey: ['findings', scanId],
    queryFn: () => api.listFindings({ scan_id: scanId }),
    enabled: Boolean(scanId),
    refetchInterval: isFinished ? false : 3000,
  })

  const httpLogQuery = useQuery({
    queryKey: ['scan-http-log', scanId],
    queryFn: () => api.listScanHttpLog(scanId),
    enabled: Boolean(scanId && (tab === 'traffic' || isFinished)),
    refetchInterval: tab === 'traffic' && !isFinished ? 2000 : false,
  })

  const attackChainsQuery = useQuery({
    queryKey: ['scan-attack-chains', scanId],
    queryFn: () => api.getScanAttackChains(scanId),
    enabled: Boolean(scanId && tab === 'chain'),
  })

  // Connect to SSE stream for live updates.
  useEffect(() => {
    if (!scanId) return
    const source = new EventSource(api.scanEventsUrl(scanId))
    const eventNames = [
      'scan_started',
      'check_started',
      'check_completed',
      'http_exchange',
      'finding_created',
      'scan_completed',
      'scan_cancelled',
      'scan_failed',
      'message',
    ]

    const handleEvent = (event: MessageEvent<string>) => {
      try {
        const payload = JSON.parse(event.data) as ScanProgressEvent
        setLiveState((prev) => reduceScanEvent(prev, payload))
        if (
          payload.event_type === 'scan_completed' ||
          payload.event_type === 'scan_cancelled' ||
          payload.event_type === 'scan_failed'
        ) {
          source.close()
          void queryClient.invalidateQueries({ queryKey: ['scan', scanId] })
          void queryClient.invalidateQueries({ queryKey: ['findings', scanId] })
          void queryClient.invalidateQueries({ queryKey: ['scan-check-results', scanId] })
          void queryClient.invalidateQueries({ queryKey: ['scan-http-log', scanId] })
          if (payload.event_type === 'scan_completed') {
            setTab('results')
          }
        }
      } catch {
        // Ignore malformed keepalive frames.
      }
    }

    for (const name of eventNames) {
      source.addEventListener(name, handleEvent as EventListener)
    }
    source.onerror = () => {
      source.close()
    }

    return () => {
      for (const name of eventNames) {
        source.removeEventListener(name, handleEvent as EventListener)
      }
      source.close()
    }
  }, [scanId, queryClient])

  const cancelMutation = useMutation({
    mutationFn: () => api.cancelScan(scanId),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['scan', scanId] })
      pushToast({ title: 'Cancellation requested', variant: 'default' })
    },
  })

  const plannedChecksCount = useMemo(() => {
    const raw = scanQuery.data?.config?.checks
    return Array.isArray(raw) ? raw.length : 0
  }, [scanQuery.data])

  const displayTotals =
    scanQuery.data?.status && isFinished
      ? {
          passed: scanQuery.data.totals?.passed ?? liveState.totals.passed,
          finding: scanQuery.data.totals?.finding ?? liveState.totals.finding,
          skipped: scanQuery.data.totals?.skipped ?? liveState.totals.skipped,
          failed: scanQuery.data.totals?.failed ?? liveState.totals.failed,
        }
      : liveState.totals

  const displayStatus = scanQuery.data && isFinished ? scanQuery.data.status : liveState.scanStatus
  const progressPercent = computeScanProgressPercent(
    { ...liveState, done: isFinished },
    plannedChecksCount,
  )

  const checkEntries = useMemo(() => {
    if (isFinished && checkResultsQuery.data && checkResultsQuery.data.length > 0) {
      return checkResultsQuery.data.map((r) => ({
        key: r.id,
        check_id: r.check_id,
        status: r.status,
        message: r.skip_reason ?? r.error_message ?? null,
      }))
    }
    return Object.values(liveState.checks).map((c) => ({
      key: c.check_id,
      check_id: c.check_id,
      status: c.status,
      message: c.message,
    }))
  }, [isFinished, checkResultsQuery.data, liveState.checks])

  const filteredFindings = useMemo(() => {
    return (findingsQuery.data ?? []).filter((f) => {
      if (severityFilter && f.severity !== severityFilter) return false
      if (statusFilter && f.status !== statusFilter) return false
      return true
    })
  }, [findingsQuery.data, severityFilter, statusFilter])

  const severityChartData = useMemo(() => {
    const counts = new Map<Severity, number>()
    for (const f of findingsQuery.data ?? []) {
      counts.set(f.severity, (counts.get(f.severity) ?? 0) + 1)
    }
    return SEVERITIES.map((sev) => ({
      name: sev.toUpperCase(),
      key: sev,
      value: counts.get(sev) ?? 0,
      color: SEVERITY_COLORS[sev],
    })).filter((entry) => entry.value > 0)
  }, [findingsQuery.data])

  const findingColumns: DataTableColumn<FindingRead>[] = useMemo(
    () => [
      {
        id: 'severity',
        header: 'Severity',
        accessor: (f) => f.severity,
        cell: (f) => <SeverityBadge severity={f.severity} />,
        sortable: true,
      },
      {
        id: 'title',
        header: 'Title',
        accessor: (f) => f.title,
        cell: (f) => (
          <Link
            to={`/findings/${f.id}`}
            className="font-medium text-foreground hover:text-status-active hover:underline"
          >
            {f.title}
          </Link>
        ),
        sortable: true,
      },
      {
        id: 'owasp',
        header: 'OWASP',
        accessor: (f) => f.owasp_category ?? '',
        cell: (f) => <span className="font-mono text-xs">{f.owasp_category ?? '—'}</span>,
        sortable: true,
      },
      {
        id: 'status',
        header: 'Status',
        accessor: (f) => f.status,
        cell: (f) => <StatusBadge status={f.status} />,
        sortable: true,
      },
      {
        id: 'open',
        header: '',
        accessor: () => '',
        cell: (f) => (
          <div className="flex justify-end">
            <Link
              to={`/findings/${f.id}`}
              className="inline-flex items-center gap-1 text-xs font-medium whitespace-nowrap text-status-active hover:underline"
            >
              <span>Inspect</span>
              <ArrowRight className="size-3.5" />
            </Link>
          </div>
        ),
      },
    ],
    [],
  )

  const trafficColumns: DataTableColumn<HttpLogRead>[] = useMemo(
    () => [
      {
        id: 'method',
        header: 'Method',
        accessor: (row) => row.request_method,
        cell: (row) => (
          <span className="font-mono text-xs font-semibold text-status-active">
            {row.request_method}
          </span>
        ),
        sortable: true,
      },
      {
        id: 'url',
        header: 'URL',
        accessor: (row) => row.request_url,
        cell: (row) => (
          <span className="block max-w-md truncate font-mono text-xs">{row.request_url}</span>
        ),
        sortable: true,
      },
      {
        id: 'status',
        header: 'Status',
        accessor: (row) => row.response_status ?? 0,
        cell: (row) => (
          <span className="font-mono text-xs">{row.response_status ?? row.error ?? '—'}</span>
        ),
        sortable: true,
      },
      {
        id: 'time',
        header: 'Time',
        accessor: (row) => row.response_time_ms ?? 0,
        cell: (row) => (
          <span className="font-mono text-xs text-muted-foreground">
            {row.response_time_ms != null ? `${row.response_time_ms} ms` : '—'}
          </span>
        ),
        sortable: true,
      },
      {
        id: 'view',
        header: '',
        accessor: () => '',
        cell: (row) => (
          <Button variant="ghost" size="xs" onClick={() => setSelectedLog(row)}>
            Inspect
          </Button>
        ),
      },
    ],
    [],
  )

  if (scanQuery.isPending) {
    return (
      <div className="mx-auto max-w-6xl space-y-6">
        <Skeleton className="h-8 w-64" />
        <TableSkeleton rows={4} />
      </div>
    )
  }

  if (scanQuery.isError || !scanQuery.data) {
    return (
      <div className="mx-auto max-w-4xl space-y-4">
        <Link
          to="/scans"
          className="inline-flex items-center gap-1.5 text-sm text-muted-foreground hover:text-foreground"
        >
          <ArrowLeft className="size-4" />
          Back to Scans
        </Link>
        <div className="rounded-lg border border-status-danger-border bg-status-danger-bg p-4 text-sm text-status-danger">
          Failed to load scan: {scanQuery.error?.message ?? 'Scan not found'}
        </div>
      </div>
    )
  }

  return (
    <div className="mx-auto max-w-6xl space-y-8">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2.5">
            <h1 className="text-[28px] leading-tight font-bold tracking-tight">Scan Details</h1>
            <StatusBadge status={displayStatus} />
          </div>
          {scanId && <CopyableId id={scanId} />}
        </div>

        <div className="flex items-center gap-2">
          {!isFinished && (
            <Button
              variant="destructive"
              size="sm"
              disabled={cancelMutation.isPending}
              onClick={() => cancelMutation.mutate()}
            >
              <Ban className="size-4" />
              <span>{cancelMutation.isPending ? 'Cancelling...' : 'Cancel scan'}</span>
            </Button>
          )}
          {isFinished && tab !== 'results' && (
            <Button size="sm" onClick={() => setTab('results')}>
              View Results
            </Button>
          )}
        </div>
      </div>

      {/* Summary Cards */}
      <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
        {[
          { label: 'Passed', value: displayTotals.passed, tone: 'text-status-success' },
          { label: 'Findings', value: displayTotals.finding, tone: 'text-severity-high' },
          { label: 'Skipped', value: displayTotals.skipped, tone: 'text-status-neutral' },
          { label: 'Failed', value: displayTotals.failed, tone: 'text-status-danger' },
        ].map((card) => (
          <div key={card.label} className="rounded-xl border border-border bg-card p-4">
            <p className="text-xs font-medium text-muted-foreground">{card.label}</p>
            <p className={cn('mt-1 text-2xl font-semibold tabular-nums', card.tone)}>
              {card.value}
            </p>
          </div>
        ))}
      </div>

      {/* Tabs */}
      <div className="flex items-center gap-1 border-b border-border">
        {[
          { id: 'live' as const, label: 'Live Progress' },
          { id: 'results' as const, label: `Results (${findingsQuery.data?.length ?? 0})` },
          { id: 'chain' as const, label: 'Attack Chain' },
          {
            id: 'traffic' as const,
            label: `Traffic (${httpLogQuery.data?.length ?? liveState.requestCount})`,
          },
        ].map((item) => (
          <button
            key={item.id}
            type="button"
            onClick={() => setTab(item.id)}
            className={cn(
              'border-b-2 px-4 py-2 text-sm font-medium transition-colors',
              tab === item.id
                ? 'border-status-active text-foreground'
                : 'border-transparent text-muted-foreground hover:text-foreground',
            )}
          >
            {item.label}
          </button>
        ))}
      </div>

      {/* Tab 1: Live Progress */}
      {tab === 'live' && (
        <section className="space-y-5 rounded-xl border border-border bg-card p-5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-sm font-medium">
              <Radio
                className={cn(
                  'size-4',
                  isFinished ? 'text-status-success' : 'animate-pulse text-status-active',
                )}
              />
              <span>{isFinished ? 'Scan finished' : 'Streaming live scan events (SSE)'}</span>
            </div>
            <span className="font-mono text-xs text-muted-foreground">
              Requests sent: {httpLogQuery.data?.length ?? liveState.requestCount}
            </span>
          </div>

          <div className="space-y-1.5">
            <div className="h-2.5 w-full overflow-hidden rounded-full bg-muted">
              <div
                className="h-full rounded-full bg-status-active transition-all duration-300"
                style={{ width: `${progressPercent}%` }}
              />
            </div>
            <div className="flex justify-between text-xs text-muted-foreground">
              <span>{progressPercent}%</span>
              {liveState.lastExchange && (
                <span className="max-w-md truncate font-mono">{liveState.lastExchange}</span>
              )}
            </div>
          </div>

          {liveState.error && (
            <div className="rounded-lg border border-status-danger-border bg-status-danger-bg p-3 text-xs text-status-danger">
              {liveState.error}
            </div>
          )}

          <div className="space-y-2">
            <h2 className="text-base font-semibold tracking-tight">Per-check Status</h2>
            {checkEntries.length === 0 ? (
              <p className="text-xs text-muted-foreground">Waiting for check events...</p>
            ) : (
              <div className="space-y-1.5">
                {checkEntries.map((entry) => (
                  <div
                    key={entry.key}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-background/60 px-3.5 py-2.5"
                  >
                    <div className="min-w-0">
                      <p className="font-mono text-xs font-medium">{entry.check_id}</p>
                      {entry.message && (
                        <p className="mt-0.5 text-xs text-muted-foreground">{entry.message}</p>
                      )}
                    </div>
                    <StatusBadge status={entry.status} />
                  </div>
                ))}
              </div>
            )}
          </div>
        </section>
      )}

      {/* Tab 2: Results */}
      {tab === 'results' && (
        <div className="space-y-6">
          <div className="grid items-start gap-6 md:grid-cols-3">
            <div className="rounded-xl border border-border bg-card p-6">
              <h2 className="text-base font-semibold tracking-tight">Severity Breakdown</h2>
              {severityChartData.length === 0 ? (
                <p className="mt-6 text-center text-xs text-muted-foreground">
                  No findings recorded for this scan.
                </p>
              ) : (
                <div className="mt-4 space-y-4">
                  <div className="relative mx-auto h-44 w-44">
                    <ResponsiveContainer width="100%" height="100%">
                      <PieChart>
                        <Pie
                          data={severityChartData}
                          dataKey="value"
                          nameKey="name"
                          cx="50%"
                          cy="50%"
                          innerRadius={50}
                          outerRadius={74}
                          paddingAngle={2}
                          stroke="none"
                        >
                          {severityChartData.map((entry) => (
                            <Cell key={entry.key} fill={entry.color} />
                          ))}
                        </Pie>
                        <Tooltip
                          contentStyle={{
                            backgroundColor: 'var(--popover)',
                            borderColor: 'var(--border)',
                            borderRadius: '0.5rem',
                            color: 'var(--popover-foreground)',
                            fontSize: '0.75rem',
                          }}
                        />
                      </PieChart>
                    </ResponsiveContainer>
                    <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
                      <span className="font-mono text-2xl font-bold tracking-tight tabular-nums">
                        {findingsQuery.data?.length ?? 0}
                      </span>
                      <span className="text-[11px] font-medium tracking-wide text-muted-foreground uppercase">
                        Total
                      </span>
                    </div>
                  </div>

                  <ul className="space-y-1.5" aria-label="Scan severity legend">
                    {severityChartData.map((entry) => (
                      <li
                        key={entry.key}
                        className="flex items-center justify-between rounded-md px-2 py-1 text-xs"
                      >
                        <span className="flex items-center gap-2">
                          <span
                            className="size-2.5 shrink-0 rounded-full"
                            style={{ backgroundColor: entry.color }}
                          />
                          <span className="font-medium capitalize text-foreground">
                            {entry.name}
                          </span>
                        </span>
                        <span className="font-mono font-semibold text-foreground tabular-nums">
                          {entry.value}
                        </span>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </div>

            <div className="space-y-4 rounded-xl border border-border bg-card p-6 md:col-span-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 className="text-base font-semibold tracking-tight">Findings</h2>
                <div className="flex items-center gap-2">
                  <select
                    aria-label="Filter by severity"
                    value={severityFilter}
                    onChange={(e) => setSeverityFilter(e.target.value)}
                    className="h-8 rounded-lg border border-input bg-background px-2 text-xs"
                  >
                    <option value="">All severities</option>
                    {SEVERITIES.map((s) => (
                      <option key={s} value={s}>
                        {s}
                      </option>
                    ))}
                  </select>
                  <select
                    aria-label="Filter by status"
                    value={statusFilter}
                    onChange={(e) => setStatusFilter(e.target.value)}
                    className="h-8 rounded-lg border border-input bg-background px-2 text-xs"
                  >
                    <option value="">All statuses</option>
                    {FINDING_STATUSES.map((s) => (
                      <option key={s} value={s}>
                        {s}
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              {findingsQuery.isPending && <TableSkeleton rows={4} />}
              {findingsQuery.isSuccess && filteredFindings.length === 0 && (
                <EmptyState
                  icon={ShieldAlert}
                  title="No matching findings"
                  description="No findings matched the current filters."
                />
              )}
              {findingsQuery.isSuccess && filteredFindings.length > 0 && (
                <DataTable
                  data={filteredFindings}
                  columns={findingColumns}
                  getRowKey={(f) => f.id}
                  searchPlaceholder="Search findings..."
                />
              )}
            </div>
          </div>
        </div>
      )}

      {/* Tab 3: Traffic */}
      {tab === 'traffic' && (
        <div className="space-y-4 rounded-xl border border-border bg-card p-5">
          <h2 className="text-base font-semibold tracking-tight">HTTP Traffic Log</h2>
          {httpLogQuery.isPending && <TableSkeleton rows={5} />}
          {httpLogQuery.isError && (
            <div className="rounded-lg border border-status-danger-border bg-status-danger-bg p-4 text-sm text-status-danger">
              Failed to load traffic log: {httpLogQuery.error.message}
            </div>
          )}
          {httpLogQuery.isSuccess && httpLogQuery.data.length === 0 && (
            <EmptyState
              title="No HTTP traffic logged"
              description="Requests sent during this scan will appear here."
            />
          )}
          {httpLogQuery.isSuccess && httpLogQuery.data.length > 0 && (
            <DataTable
              data={httpLogQuery.data}
              columns={trafficColumns}
              getRowKey={(r) => r.id}
              searchPlaceholder="Search method, path, or status..."
            />
          )}

          {selectedLog && (
            <div className="space-y-2 border-t border-border pt-4">
              <div className="flex items-center justify-between">
                <h3 className="text-sm font-semibold">Selected Exchange</h3>
                <div className="flex items-center gap-2">
                  <Link
                    to={`/repeater?scanId=${scanId}&method=${encodeURIComponent(
                      selectedLog.request_method,
                    )}&url=${encodeURIComponent(selectedLog.request_url)}`}
                  >
                    <Button variant="outline" size="xs">
                      Open in Repeater
                    </Button>
                  </Link>
                  <Button variant="ghost" size="xs" onClick={() => setSelectedLog(null)}>
                    Close
                  </Button>
                </div>
              </div>
              <HttpViewer data={selectedLog} />
            </div>
          )}
        </div>
      )}

      {/* Attack Chain Tab */}
      {tab === 'chain' && (
        <div className="space-y-4">
          {attackChainsQuery.isPending && <TableSkeleton rows={4} />}
          {attackChainsQuery.isError && (
            <div className="rounded-lg border border-status-danger-border bg-status-danger-bg p-4 text-sm text-status-danger">
              Failed to load attack chains: {attackChainsQuery.error.message}
            </div>
          )}
          {attackChainsQuery.isSuccess && (
            <AttackChainGraph
              nodes={attackChainsQuery.data.nodes}
              edges={attackChainsQuery.data.edges}
            />
          )}
        </div>
      )}
    </div>
  )
}
