import { useQuery } from '@tanstack/react-query'
import { ArrowRight, ShieldAlert } from 'lucide-react'
import { useMemo, useState } from 'react'
import { Link } from 'react-router-dom'

import { DataTable, type DataTableColumn } from '@/components/DataTable'
import { EmptyState } from '@/components/EmptyState'
import { SeverityBadge } from '@/components/SeverityBadge'
import { TableSkeleton } from '@/components/Skeleton'
import { StatusBadge } from '@/components/StatusBadge'
import { api, type FindingRead, type FindingStatus, type Severity } from '@/lib/api'

const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low', 'info']
const STATUSES: FindingStatus[] = ['open', 'fixed', 'accepted', 'false_positive']

export function FindingsPage() {
  const [severity, setSeverity] = useState<string>('')
  const [status, setStatus] = useState<string>('')

  const findingsQuery = useQuery({
    queryKey: ['findings', severity, status],
    queryFn: () =>
      api.listFindings({
        severity: (severity || undefined) as Severity | undefined,
        status: (status || undefined) as FindingStatus | undefined,
      }),
  })

  const columns: DataTableColumn<FindingRead>[] = useMemo(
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
        id: 'confidence',
        header: 'Confidence',
        accessor: (f) => f.confidence,
        cell: (f) => <span className="text-xs capitalize">{f.confidence}</span>,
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
              className="inline-flex items-center gap-1 text-xs font-medium text-status-active hover:underline"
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
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-[28px] leading-tight font-bold tracking-tight">Findings</h1>
          <p className="mt-1 text-sm text-muted-foreground">
            Triage findings across scans, inspect redacted evidence, and replay requests.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <select
            aria-label="Filter findings by severity"
            value={severity}
            onChange={(e) => setSeverity(e.target.value)}
            className="h-9 rounded-lg border border-input bg-background px-3 text-sm focus:border-ring focus:ring-2 focus:ring-ring/40 focus:outline-none"
          >
            <option value="">All severities</option>
            {SEVERITIES.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
          <select
            aria-label="Filter findings by status"
            value={status}
            onChange={(e) => setStatus(e.target.value)}
            className="h-9 rounded-lg border border-input bg-background px-3 text-sm focus:border-ring focus:ring-2 focus:ring-ring/40 focus:outline-none"
          >
            <option value="">All statuses</option>
            {STATUSES.map((s) => (
              <option key={s} value={s}>
                {s.replace('_', ' ')}
              </option>
            ))}
          </select>
        </div>
      </div>

      {findingsQuery.isPending && <TableSkeleton rows={5} />}
      {findingsQuery.isError && (
        <div className="rounded-lg border border-status-danger-border bg-status-danger-bg p-4 text-sm text-status-danger">
          Failed to load findings: {findingsQuery.error.message}
        </div>
      )}
      {findingsQuery.isSuccess && findingsQuery.data.length === 0 && (
        <EmptyState
          icon={ShieldAlert}
          title="No findings found"
          description="Run an authorized scan to discover API security issues."
        />
      )}
      {findingsQuery.isSuccess && findingsQuery.data.length > 0 && (
        <DataTable
          data={findingsQuery.data}
          columns={columns}
          getRowKey={(f) => f.id}
          searchPlaceholder="Search findings..."
        />
      )}
    </div>
  )
}
