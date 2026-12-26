import { useQuery } from '@tanstack/react-query'
import { ArrowRight, GitCompareArrows } from 'lucide-react'
import { useMemo, useState } from 'react'
import { Link } from 'react-router-dom'

import { DataTable, type DataTableColumn } from '@/components/DataTable'
import { EmptyState } from '@/components/EmptyState'
import { SeverityBadge } from '@/components/SeverityBadge'
import { TableSkeleton } from '@/components/Skeleton'
import { StatusBadge } from '@/components/StatusBadge'
import { api, type CompareFindingItem } from '@/lib/api'
import { cn } from '@/lib/utils'

type CompareBucket = 'all' | 'new' | 'fixed' | 'still_open'

interface BucketRow extends CompareFindingItem {
  bucket: 'new' | 'fixed' | 'still_open'
}

const BUCKET_META: Record<'new' | 'fixed' | 'still_open', { label: string; badgeClass: string }> = {
  new: {
    label: 'New',
    badgeClass: 'border-severity-high-border bg-severity-high-bg text-severity-high',
  },
  fixed: {
    label: 'Fixed',
    badgeClass: 'border-status-success-border bg-status-success-bg text-status-success',
  },
  still_open: {
    label: 'Still open',
    badgeClass: 'border-severity-medium-border bg-severity-medium-bg text-severity-medium',
  },
}

export function CompareScansPage() {
  const [targetId, setTargetId] = useState('')
  const [scanAId, setScanAId] = useState('')
  const [scanBId, setScanBId] = useState('')
  const [selectedBucket, setSelectedBucket] = useState<CompareBucket>('all')

  const targetsQuery = useQuery({
    queryKey: ['targets'],
    queryFn: () => api.listTargets(),
  })

  const activeTargetId = targetId || targetsQuery.data?.[0]?.id || ''

  const scansQuery = useQuery({
    queryKey: ['scans', activeTargetId],
    queryFn: () => api.listScans(activeTargetId || undefined),
    enabled: Boolean(activeTargetId),
  })

  const targetScans = scansQuery.data ?? []
  const effectiveA = scanAId || targetScans[1]?.id || targetScans[0]?.id || ''
  const effectiveB = scanBId || targetScans[0]?.id || ''

  const compareEnabled = Boolean(effectiveA && effectiveB && effectiveA !== effectiveB)

  const compareQuery = useQuery({
    queryKey: ['compare', effectiveA, effectiveB],
    queryFn: () => api.compareScans(effectiveA, effectiveB),
    enabled: compareEnabled,
  })

  const targetLabel = useMemo(() => {
    const t = (targetsQuery.data ?? []).find((x) => x.id === activeTargetId)
    return t?.name ?? ''
  }, [targetsQuery.data, activeTargetId])

  const allRows: BucketRow[] = useMemo(() => {
    if (!compareQuery.data) return []
    return [
      ...compareQuery.data.new.map((item) => ({ ...item, bucket: 'new' as const })),
      ...compareQuery.data.fixed.map((item) => ({ ...item, bucket: 'fixed' as const })),
      ...compareQuery.data.still_open.map((item) => ({ ...item, bucket: 'still_open' as const })),
    ]
  }, [compareQuery.data])

  const visibleRows = useMemo(() => {
    if (selectedBucket === 'all') return allRows
    return allRows.filter((row) => row.bucket === selectedBucket)
  }, [allRows, selectedBucket])

  const columns: DataTableColumn<BucketRow>[] = useMemo(
    () => [
      {
        id: 'change',
        header: 'Delta',
        accessor: (row) => row.bucket,
        cell: (row) => (
          <span
            className={cn(
              'inline-flex items-center rounded-md border px-2 py-0.5 text-[11px] font-semibold whitespace-nowrap',
              BUCKET_META[row.bucket].badgeClass,
            )}
          >
            {BUCKET_META[row.bucket].label}
          </span>
        ),
        sortable: true,
      },
      {
        id: 'severity',
        header: 'Severity',
        accessor: (row) => row.severity,
        cell: (row) => <SeverityBadge severity={row.severity} />,
        sortable: true,
      },
      {
        id: 'title',
        header: 'Finding',
        accessor: (row) => `${row.title} ${row.fingerprint}`,
        cell: (row) => (
          <div className="min-w-0">
            <Link
              to={`/findings/${row.id}`}
              className="font-medium text-foreground hover:text-primary hover:underline"
            >
              {row.title}
            </Link>
            <p className="mt-0.5 font-mono text-[11px] text-muted-foreground">
              FP: {row.fingerprint.slice(0, 16)}&hellip;
            </p>
          </div>
        ),
        sortable: true,
      },
      {
        id: 'owasp',
        header: 'OWASP',
        accessor: (row) => row.owasp_category ?? '',
        cell: (row) => (
          <span className="font-mono text-xs text-muted-foreground">
            {row.owasp_category ?? '—'}
          </span>
        ),
        sortable: true,
      },
      {
        id: 'status',
        header: 'Status',
        accessor: (row) => row.status,
        cell: (row) => <StatusBadge status={row.status} />,
        sortable: true,
      },
      {
        id: 'open',
        header: '',
        accessor: () => '',
        cell: (row) => (
          <div className="flex justify-end">
            <Link
              to={`/findings/${row.id}`}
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

  return (
    <div className="mx-auto max-w-6xl space-y-8">
      <div>
        <h1 className="text-[28px] leading-tight font-bold tracking-tight">Compare Scans</h1>
        <p className="mt-1 text-sm text-muted-foreground">
          Compare two scans of the same target by finding fingerprint (retest after fix).
        </p>
      </div>

      {/* Controls */}
      <section className="grid gap-4 rounded-[10px] border border-border bg-card p-6 shadow-card md:grid-cols-3">
        <div>
          <label
            htmlFor="cmp-target"
            className="mb-1.5 block text-xs font-medium text-muted-foreground"
          >
            Target
          </label>
          <select
            id="cmp-target"
            value={activeTargetId}
            onChange={(e) => {
              setTargetId(e.target.value)
              setScanAId('')
              setScanBId('')
            }}
            className="h-9 w-full rounded-lg border border-input bg-background px-2.5 text-sm"
          >
            {(targetsQuery.data ?? []).map((t) => (
              <option key={t.id} value={t.id}>
                {t.name}
              </option>
            ))}
          </select>
        </div>

        <div>
          <label
            htmlFor="cmp-scan-a"
            className="mb-1.5 block text-xs font-medium text-muted-foreground"
          >
            Baseline Scan (A)
          </label>
          <select
            id="cmp-scan-a"
            value={effectiveA}
            onChange={(e) => setScanAId(e.target.value)}
            className="h-9 w-full rounded-lg border border-input bg-background px-2.5 text-sm"
          >
            {targetScans.map((s) => (
              <option key={s.id} value={s.id}>
                {s.status} &mdash; {new Date(s.created_at).toLocaleString()} (
                {s.totals?.finding ?? 0} findings)
              </option>
            ))}
          </select>
        </div>

        <div>
          <label
            htmlFor="cmp-scan-b"
            className="mb-1.5 block text-xs font-medium text-muted-foreground"
          >
            Comparison Scan (B)
          </label>
          <select
            id="cmp-scan-b"
            value={effectiveB}
            onChange={(e) => setScanBId(e.target.value)}
            className="h-9 w-full rounded-lg border border-input bg-background px-2.5 text-sm"
          >
            {targetScans.map((s) => (
              <option key={s.id} value={s.id}>
                {s.status} &mdash; {new Date(s.created_at).toLocaleString()} (
                {s.totals?.finding ?? 0} findings)
              </option>
            ))}
          </select>
        </div>
      </section>

      {targetsQuery.isLoading ||
      scansQuery.isLoading ||
      (compareEnabled && compareQuery.isLoading) ? (
        <TableSkeleton rows={4} />
      ) : targetsQuery.isError ? (
        <div className="rounded-[10px] border border-status-danger-border bg-status-danger-bg p-6 text-sm text-status-danger">
          Failed to load targets: {targetsQuery.error.message}
        </div>
      ) : scansQuery.isError ? (
        <div className="rounded-[10px] border border-status-danger-border bg-status-danger-bg p-6 text-sm text-status-danger">
          Failed to load scans: {scansQuery.error.message}
        </div>
      ) : targetScans.length < 2 ? (
        <div className="mx-auto max-w-xl">
          <EmptyState
            className="py-8 shadow-card"
            icon={GitCompareArrows}
            title="Need at least 2 scans to compare"
            description={`Run a second scan against ${targetLabel || 'this target'} to compare New, Fixed, and Still-open findings.`}
          />
        </div>
      ) : compareQuery.isError ? (
        <div className="rounded-[10px] border border-status-danger-border bg-status-danger-bg p-6 text-sm text-status-danger">
          Comparison failed: {compareQuery.error.message}
        </div>
      ) : compareQuery.data ? (
        <div className="space-y-6">
          {/* Summary KPI Filter Cards */}
          <div className="grid gap-4 md:grid-cols-4">
            {(
              [
                {
                  key: 'all',
                  label: 'All Compared',
                  count: allRows.length,
                  sub: 'Combined delta view',
                  tone: 'text-foreground',
                },
                {
                  key: 'new',
                  label: 'New Findings',
                  count: compareQuery.data.new.length,
                  sub: 'Introduced in Scan B',
                  tone: 'text-severity-high',
                },
                {
                  key: 'fixed',
                  label: 'Fixed Findings',
                  count: compareQuery.data.fixed.length,
                  sub: 'Resolved since Scan A',
                  tone: 'text-status-success',
                },
                {
                  key: 'still_open',
                  label: 'Still-open Findings',
                  count: compareQuery.data.still_open.length,
                  sub: 'Present in both scans',
                  tone: 'text-severity-medium',
                },
              ] as const
            ).map((card) => {
              const active = selectedBucket === card.key
              return (
                <button
                  key={card.key}
                  type="button"
                  onClick={() => setSelectedBucket(card.key)}
                  className={cn(
                    'rounded-[10px] border bg-card p-5 text-left shadow-card transition-colors',
                    active
                      ? 'border-primary bg-surface-elevated'
                      : 'border-border hover:border-primary/40 hover:bg-surface-elevated/60',
                  )}
                >
                  <p className="text-xs font-semibold tracking-wider text-muted-foreground uppercase">
                    {card.label}
                  </p>
                  <p className={cn('mt-2 font-mono text-2xl font-bold tabular-nums', card.tone)}>
                    {card.count}
                  </p>
                  <p className="mt-1 text-xs text-muted-foreground">{card.sub}</p>
                </button>
              )
            })}
          </div>

          {/* Full-width Findings Comparison Table */}
          <section className="space-y-4 rounded-[10px] border border-border bg-card p-6 shadow-card">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="text-base font-semibold tracking-[0.2px]">Comparison Results</h2>
              <span className="font-mono text-xs text-muted-foreground">
                Showing {visibleRows.length} of {allRows.length} finding(s)
              </span>
            </div>

            <DataTable
              data={visibleRows}
              columns={columns}
              getRowKey={(row) => `${row.bucket}-${row.id}`}
              searchPlaceholder="Search findings by title, OWASP, or fingerprint..."
              emptyTitle="No findings in this category"
              emptyDescription="Select another comparison filter above to inspect findings."
            />
          </section>
        </div>
      ) : null}
    </div>
  )
}
