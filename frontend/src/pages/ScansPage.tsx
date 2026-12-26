import { useQuery } from '@tanstack/react-query'
import { Activity, ArrowRight, GitCompareArrows, Plus } from 'lucide-react'
import { useMemo } from 'react'
import { Link } from 'react-router-dom'

import { CopyableId } from '@/components/CopyableId'
import { DataTable, type DataTableColumn } from '@/components/DataTable'
import { EmptyState } from '@/components/EmptyState'
import { TableSkeleton } from '@/components/Skeleton'
import { StatusBadge } from '@/components/StatusBadge'
import { Button } from '@/components/ui/button'
import { api, type ScanRead } from '@/lib/api'

export function ScansPage() {
  const scansQuery = useQuery({
    queryKey: ['scans'],
    queryFn: () => api.listScans(),
  })

  const targetsQuery = useQuery({
    queryKey: ['targets'],
    queryFn: () => api.listTargets(),
  })

  const targetNames = useMemo(() => {
    const map = new Map<string, string>()
    for (const t of targetsQuery.data ?? []) {
      map.set(t.id, t.name)
    }
    return map
  }, [targetsQuery.data])

  const columns: DataTableColumn<ScanRead>[] = useMemo(
    () => [
      {
        id: 'status',
        header: 'Status',
        accessor: (s) => s.status,
        cell: (s) => <StatusBadge status={s.status} />,
        sortable: true,
      },
      {
        id: 'target',
        header: 'Target & Run',
        accessor: (s) => `${targetNames.get(s.target_id) ?? s.target_id} ${s.id}`,
        cell: (s) => (
          <div>
            <Link
              to={`/scans/${s.id}`}
              className="font-medium text-foreground hover:text-primary hover:underline"
            >
              {targetNames.get(s.target_id) ?? 'Unknown Target'}
            </Link>
            <CopyableId id={s.id} />
          </div>
        ),
        sortable: true,
      },
      {
        id: 'findings',
        header: 'Findings',
        accessor: (s) => s.totals?.finding ?? 0,
        className: 'text-right font-mono tabular-nums',
        sortable: true,
      },
      {
        id: 'created_at',
        header: 'Created',
        accessor: (s) => s.created_at,
        cell: (s) => (
          <span className="text-xs text-muted-foreground">
            {new Date(s.created_at).toLocaleString()}
          </span>
        ),
        sortable: true,
      },
      {
        id: 'actions',
        header: '',
        accessor: () => '',
        cell: (s) => (
          <div className="flex justify-end">
            <Link
              to={`/scans/${s.id}`}
              className="inline-flex items-center gap-1 text-xs font-medium text-status-active hover:underline"
            >
              <span>Open</span>
              <ArrowRight className="size-3.5" />
            </Link>
          </div>
        ),
      },
    ],
    [targetNames],
  )

  return (
    <div className="mx-auto max-w-6xl space-y-8">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-[28px] leading-tight font-bold tracking-tight">Scans</h1>
          <p className="mt-1 text-sm text-muted-foreground">
            Launch new scans with the wizard and review historical runs.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Link to="/scans/compare">
            <Button variant="outline" size="sm">
              <GitCompareArrows className="size-4" strokeWidth={1.75} />
              <span>Compare Scans</span>
            </Button>
          </Link>
          <Link to="/scans/new">
            <Button size="sm">
              <Plus className="size-4" strokeWidth={1.75} />
              <span>New Scan</span>
            </Button>
          </Link>
        </div>
      </div>

      {scansQuery.isPending && <TableSkeleton rows={4} />}
      {scansQuery.isError && (
        <div className="rounded-lg border border-status-danger-border bg-status-danger-bg p-4 text-sm text-status-danger">
          Failed to load scans: {scansQuery.error.message}
        </div>
      )}
      {scansQuery.isSuccess && scansQuery.data.length === 0 && (
        <EmptyState
          icon={Activity}
          title="No scans yet"
          description="Use the New Scan wizard to start your first authorized API security scan."
          action={
            <Link to="/scans/new">
              <Button size="sm">New Scan</Button>
            </Link>
          }
        />
      )}
      {scansQuery.isSuccess && scansQuery.data.length > 0 && (
        <DataTable
          data={scansQuery.data}
          columns={columns}
          getRowKey={(s) => s.id}
          searchPlaceholder="Filter scans..."
        />
      )}
    </div>
  )
}
